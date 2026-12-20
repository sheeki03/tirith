#!/usr/bin/env python3
"""Validate, resolve, and propose immutable ThreatDB source pins."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from graphlib import CycleError, TopologicalSorter
import hashlib
from http.client import IncompleteRead
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import socket
import ssl
from typing import Any, Protocol
import urllib.error
import urllib.request


SOURCE_ORDER = (
    "ossf_malicious_packages",
    "datadog_malicious_software_packages",
    "ecosystems_typosquatting_dataset",
)
EXPECTED_REPOSITORIES = {
    "ossf_malicious_packages": "ossf/malicious-packages",
    "datadog_malicious_software_packages": (
        "DataDog/malicious-software-packages-dataset"
    ),
    "ecosystems_typosquatting_dataset": "ecosyste-ms/typosquatting-dataset",
}
ALLOWED_POLICIES = {"default_branch_head", "latest_assign_ids"}
HEX_COMMIT = re.compile(r"^[0-9a-f]{40}$")
UTC_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
COMMITS_PER_PAGE = 100
MAX_COMMIT_PAGES = 10
# The fallback reads only Git metadata. Never fetch a branch, blobs, a working
# tree, hooks or URLs supplied in an upstream response.
MAX_HISTORY_PAGES = 25
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_GIT_BYTES = 64 * 1024 * 1024
MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
GIT_MODES = {
    "040000": "tree", "100644": "blob", "100755": "blob",
    "120000": "blob", "160000": "commit",
}
# Only local, bounded reasons go in a held assessment and its review report.
GIT_HOLDS = {
    "deadline": "GitHub observation transport exceeded overall 120s deadline",
    "read_deadline": "GitHub observation deadline exceeded",
    "budget": "Git metadata byte budget exhausted",
    "response": "GitHub observation exceeded response byte cap",
    "rate": "GitHub API rate limit exhausted",
    "transport": "GitHub API transport retry budget exhausted",
    "pages": "Git ancestry page limit reached",
    "missing_pin": "Git history did not return the pinned commit",
    "no_path": "Git history did not link the candidate to the pinned commit",
    "incomplete": "Git ancestry incomplete",
    "truncated": "Git root tree truncated",
}
# GitHub answers 422 when it cannot build a comparison in time ("Sorry, this
# diff is taking too long to generate"). Every other permanent status from the
# compare endpoint stays fatal.
COMPARISON_UNAVAILABLE_STATUSES = frozenset({422})


class PinError(RuntimeError):
    """A fail-closed pin manifest or discovery error."""


class GitEvidenceUnavailable(PinError):
    """A bounded Git walk could not prove the comparison."""


class GitHubStatusError(PinError):
    """GitHub answered with a permanent, non-retryable HTTP status."""

    def __init__(self, status: int, endpoint: str) -> None:
        super().__init__(f"GitHub API permanent HTTP {status} for {endpoint}")
        self.status = status


class ComparisonUnavailable(GitHubStatusError):
    """GitHub answered but cannot compare a pin with its candidate.

    This says nothing about either commit: the timestamp lag still holds, only
    the commit count and changed-file evidence are missing.
    """

    def __init__(self, status: int, endpoint: str) -> None:
        super().__init__(status, endpoint)
        self.reason = f"github_http_{status}"


def comparison_status_error(status: int, endpoint: str) -> PinError:
    if status in COMPARISON_UNAVAILABLE_STATUSES:
        return ComparisonUnavailable(status, endpoint)
    return GitHubStatusError(status, endpoint)


class JsonClient(Protocol):
    def commits(
        self, repository: str, page: int = 1, *, history_head: str | None = None
    ) -> tuple[list[Any], bool]: ...

    def compare(self, repository: str, base: str, head: str) -> Any: ...

    def git_data(self, endpoint: str) -> Any: ...


def parse_timestamp(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not UTC_TIMESTAMP.fullmatch(value):
        raise PinError(
            f"{label} must be an RFC3339 UTC timestamp with second precision"
        )
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError as error:
        raise PinError(f"{label} is not a valid UTC timestamp") from error


def format_timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_manifest(document: Any) -> dict[str, Any]:
    if not isinstance(document, dict) or set(document) != {"schema_version", "sources"}:
        raise PinError("pin manifest must contain only schema_version and sources")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise PinError("unsupported pin manifest schema_version")
    sources = document["sources"]
    if not isinstance(sources, dict) or set(sources) != set(SOURCE_ORDER):
        raise PinError("pin manifest does not contain the exact required sources")

    expected_fields = {
        "candidate_policy",
        "commit",
        "commit_timestamp",
        "max_lag_hours",
        "repository",
        "selected_at",
    }
    for source_name in SOURCE_ORDER:
        source = sources[source_name]
        if not isinstance(source, dict) or set(source) != expected_fields:
            raise PinError(f"{source_name} has unexpected or missing fields")
        if source["repository"] != EXPECTED_REPOSITORIES[source_name]:
            raise PinError(f"{source_name} repository is not the reviewed upstream")
        if not isinstance(source["candidate_policy"], str) or source["candidate_policy"] not in ALLOWED_POLICIES:
            raise PinError(f"{source_name} has an unsupported candidate policy")
        if (
            source_name == "ossf_malicious_packages"
            and source["candidate_policy"] != "latest_assign_ids"
        ):
            raise PinError("OpenSSF must select a completed Assign IDs boundary")
        if (
            source_name != "ossf_malicious_packages"
            and source["candidate_policy"] != "default_branch_head"
        ):
            raise PinError(f"{source_name} must track the default-branch head")
        if not isinstance(source["commit"], str) or not HEX_COMMIT.fullmatch(
            source["commit"]
        ):
            raise PinError(f"{source_name} commit must be lowercase 40-hex")
        commit_time = parse_timestamp(
            source["commit_timestamp"], f"{source_name} commit_timestamp"
        )
        selected_time = parse_timestamp(
            source["selected_at"], f"{source_name} selected_at"
        )
        if commit_time > selected_time:
            raise PinError(f"{source_name} was selected before its commit existed")
        max_lag = source["max_lag_hours"]
        if isinstance(max_lag, bool) or not isinstance(max_lag, int):
            raise PinError(f"{source_name} max_lag_hours must be an integer")
        if not 1 <= max_lag <= 8760:
            raise PinError(f"{source_name} max_lag_hours is outside the safe range")
    return document


def read_bytes(path: Path) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(MAX_DOCUMENT_BYTES + 1)
    if len(data) > MAX_DOCUMENT_BYTES:
        raise PinError(f"{path} exceeds the document byte limit")
    return data


def parse_json(data: bytes | bytearray, label: str) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = {}
        for key, value in pairs:
            if key in result:
                raise PinError(f"{label} contains duplicate fields")
            result[key] = value
        return result

    def invalid_constant(_: str) -> None:
        raise PinError(f"{label} contains a non-finite number")

    try:
        return json.loads(data, object_pairs_hook=unique, parse_constant=invalid_constant)
    except (ValueError, RecursionError) as error:
        raise PinError(f"{label} JSON schema failure") from error


def load_manifest(path: Path) -> dict[str, Any]:
    return validate_manifest(parse_json(read_bytes(path), "pin manifest"))


def atomic_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as staged:
        staged.write(content)
        staged.flush()
        os.fsync(staged.fileno())
        staged_path = Path(staged.name)
    os.replace(staged_path, path)


def json_text(document: Any) -> str:
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def write_json(path: Path, document: Any) -> None:
    atomic_write(path, json_text(document))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PinError("GitHub API redirect refused")


def _commits_endpoint(repository: str, page: int, history_head: str | None) -> str:
    ref = f"sha={history_head}&" if history_head is not None else ""
    return f"/repos/{repository}/commits?{ref}per_page={COMMITS_PER_PAGE}&page={page}"


def _commit_page(entries: Any, link: str | None = None) -> tuple[list[Any], bool]:
    if not isinstance(entries, list) or len(entries) > COMMITS_PER_PAGE:
        raise PinError("malformed GitHub commit page")
    # A short page need not be the last page. Use only the relation, never
    # the URL; reconstruct the next request with the same repository and SHA.
    if link is not None:
        return entries, bool(entries) and bool(re.search(r';\s*rel="next"', link, re.I))
    return entries, len(entries) == COMMITS_PER_PAGE


class GitHubClient:
    def __init__(self, token: str | None) -> None:
        self.token = token
        self.deadline = time.monotonic() + 120
        self.git_bytes_left = MAX_GIT_BYTES
        self.opener = urllib.request.build_opener(NoRedirect())

    def _get(self, endpoint: str, *, git: bool = False, paginated: bool = False) -> Any:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "tirith-threatdb-pin-watcher/1",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(
            f"https://api.github.com{endpoint}", headers=headers
        )
        limit_error = GitEvidenceUnavailable if git else PinError
        # Diagnostics identify the operation, never a request path or ref.
        if paginated:
            operation = "commit history" if git else "commits"
        else:
            operation = "Git tree" if git else "comparison"
        for attempt in range(3):
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise limit_error(GIT_HOLDS["deadline"])
            if git and not self.git_bytes_left:
                raise GitEvidenceUnavailable(GIT_HOLDS["budget"])
            try:
                with self.opener.open(request, timeout=min(30, remaining)) as response:
                    if response.status != 200:
                        raise PinError(f"GitHub API permanent HTTP {response.status} for {operation}")
                    data = bytearray()
                    # A socket timeout alone does not bound a trickling response.
                    while True:
                        available = MAX_RESPONSE_BYTES - len(data)
                        if git:
                            available = min(available, self.git_bytes_left)
                        chunk = response.read1(min(65536, available + 1))
                        if time.monotonic() >= self.deadline:
                            raise limit_error(GIT_HOLDS["read_deadline"])
                        if git:
                            self.git_bytes_left = max(0, self.git_bytes_left - len(chunk))
                        if len(chunk) > available:
                            raise limit_error(GIT_HOLDS["response"])
                        if not chunk:
                            break
                        data.extend(chunk)
                    document = parse_json(data, f"GitHub API response for {operation}")
                    if paginated:
                        return _commit_page(document, response.headers.get("Link"))
                    return document
            except urllib.error.HTTPError as error:
                # HTTPError owns the response body. Only the status and headers are needed.
                error.close()
                retryable = error.code in {408, 429, 500, 502, 503, 504}
                category = "rate_limit" if error.code == 429 else "transport"
                retry_after = error.headers.get("Retry-After")
                if error.code == 403 and error.headers.get("X-RateLimit-Remaining") == "0":
                    retryable = True
                    category = "rate_limit"
                    try:
                        retry_after = str(max(0, int(error.headers["X-RateLimit-Reset"]) - int(time.time())))
                    except (KeyError, ValueError, TypeError):
                        retryable = False
                if not retryable:
                    raise GitHubStatusError(error.code, operation) from error
            except (urllib.error.URLError, TimeoutError, ConnectionError, IncompleteRead,
                    ssl.SSLCertVerificationError) as error:
                reason = getattr(error, "reason", error)
                retryable = isinstance(reason, (TimeoutError, ConnectionError, IncompleteRead)) or (
                    isinstance(reason, socket.gaierror) and reason.errno == socket.EAI_AGAIN
                )
                if not retryable:
                    raise PinError(f"GitHub API identity or non-transient transport failure for {operation}") from error
                if git and isinstance(reason, IncompleteRead):
                    # Discard the entire attempt, but charge bytes read before
                    # read1 raised as well as the chunks already returned.
                    self.git_bytes_left = max(0, self.git_bytes_left - len(reason.partial))
                category, retry_after = "transport", None
            # A socket timeout can consume the last of the budget without
            # returning a chunk for the read deadline check above.
            remaining = self.deadline - time.monotonic()
            if category == "transport" and remaining <= 0:
                raise limit_error(GIT_HOLDS["deadline"])
            if git and not self.git_bytes_left:
                raise GitEvidenceUnavailable(GIT_HOLDS["budget"])
            delay = retry_delay(retry_after, attempt, remaining)
            if delay is None:
                if git:
                    reason = "rate" if category == "rate_limit" else category
                    raise GitEvidenceUnavailable(GIT_HOLDS[reason])
                raise PinError(f"GitHub API {category} failure exhausted bounded recovery for {operation}")
            time.sleep(delay)
        raise PinError("GitHub observation recovery exhausted")

    def commits(
        self, repository: str, page: int = 1, *, history_head: str | None = None
    ) -> tuple[list[Any], bool]:
        return self._get(
            _commits_endpoint(repository, page, history_head),
            git=history_head is not None,
            paginated=True,
        )

    def compare(self, repository: str, base: str, head: str) -> Any:
        endpoint = f"/repos/{repository}/compare/{base}...{head}"
        try:
            return self._get(endpoint)
        except GitHubStatusError as error:
            raise comparison_status_error(error.status, "comparison") from error

    def git_data(self, endpoint: str) -> Any:
        return self._get(endpoint, git=True)


def retry_delay(retry_after: str | None, attempt: int, remaining: float) -> float | None:
    if attempt >= 2:
        return None
    if retry_after is None:
        delay = float(2**attempt)
    else:
        try:
            delay = float(int(retry_after))
        except (ValueError, OverflowError):
            try:
                parsed = parsedate_to_datetime(retry_after)
                if parsed.tzinfo is None:
                    return None
                delay = max(0.0, parsed.timestamp() - time.time())
            except (ValueError, TypeError, OverflowError):
                return None
    return delay if 0 <= delay < remaining else None


def source_observation(item: dict[str, Any]) -> dict[str, Any]:
    observation = {
        "pinned_commit": item["old_commit"],
        "candidate_commit": item["candidate"]["commit"],
        "candidate_timestamp": item["candidate"]["commit_timestamp"],
        "ahead_by": item.get("comparison", {}).get("ahead_by") if item["changed"] else 0,
        "max_lag_hours": item["max_lag_hours"],
        "review_required": item["changed"],
    }
    if "comparison_unavailable" in item:
        observation["comparison_unavailable"] = item["comparison_unavailable"]
    return observation


def observation_document(selected_at: str, changes: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "checked_at": selected_at,
        "sources": {item["source"]: source_observation(item) for item in changes},
    }


def discovery_client(arguments: argparse.Namespace) -> JsonClient:
    if arguments.api_fixture:
        return FixtureClient(arguments.api_fixture)
    return GitHubClient(os.environ.get("GITHUB_TOKEN"))


def command_observe(arguments: argparse.Namespace) -> int:
    manifest = load_manifest(arguments.manifest)
    selected_at = arguments.now or format_timestamp(datetime.now(timezone.utc))
    changes = assess_sources(manifest, discovery_client(arguments), selected_at)
    write_json(arguments.result, observation_document(selected_at, changes))
    return 0


class FixtureClient:
    def __init__(self, path: Path) -> None:
        self.document = parse_json(read_bytes(path), "API fixture")

    def git_data(self, endpoint: str) -> Any:
        try:
            return self.document["git"][endpoint]
        except (KeyError, TypeError) as error:
            raise PinError(f"API fixture has no Git data for {endpoint}") from error

    def commits(
        self, repository: str, page: int = 1, *, history_head: str | None = None
    ) -> tuple[list[Any], bool]:
        if history_head is not None:
            return _commit_page(self.git_data(_commits_endpoint(repository, page, history_head)))
        try:
            fixture = self.document["commits"][repository]
        except (KeyError, TypeError) as error:
            raise PinError(f"API fixture has no commits for {repository}") from error
        if isinstance(fixture, dict):
            return _commit_page(fixture.get(str(page), []))
        return _commit_page(fixture if page == 1 else [])

    def compare(self, repository: str, base: str, head: str) -> Any:
        key = f"{repository}:{base}...{head}"
        try:
            comparison = self.document["comparisons"][key]
        except (KeyError, TypeError) as error:
            raise PinError(f"API fixture has no comparison for {key}") from error
        # {"http_status": N} replays a permanent GitHub answer for this compare.
        if isinstance(comparison, dict) and "http_status" in comparison:
            if type(comparison["http_status"]) is not int or len(comparison) != 1:
                raise PinError("malformed fixture HTTP status")
            raise comparison_status_error(comparison["http_status"], "comparison")
        return comparison


def normalized_commit(entry: Any, repository: str) -> dict[str, str]:
    try:
        sha = entry["sha"]
        commit = entry["commit"]
        timestamp = commit["committer"]["date"]
        subject = commit["message"].splitlines()[0]
    except (KeyError, IndexError, TypeError, AttributeError) as error:
        raise PinError(f"{repository} returned malformed commit metadata") from error
    if not isinstance(sha, str) or not HEX_COMMIT.fullmatch(sha):
        raise PinError(f"{repository} returned a non-immutable commit id")
    parsed = parse_timestamp(timestamp, f"{repository} candidate timestamp")
    if not isinstance(subject, str) or not subject.strip():
        raise PinError(f"{repository} returned an empty commit subject")
    return {
        "commit": sha,
        "commit_timestamp": format_timestamp(parsed),
        "subject": subject.strip(),
    }


def discover_candidate(source: dict[str, Any], client: JsonClient) -> dict[str, str]:
    repository = source["repository"]
    default_head = source["candidate_policy"] == "default_branch_head"
    seen = set()
    for page in range(1, MAX_COMMIT_PAGES + 1):
        entries, more = client.commits(repository, page)
        for entry in entries:
            sha = object_id(entry.get("sha") if isinstance(entry, dict) else None)
            if sha in seen:
                raise PinError(f"{repository} returned a duplicate commit")
            seen.add(sha)
        if default_head:
            if not entries:
                raise PinError(f"{repository} returned no default-branch commits")
            return normalized_commit(entries[0], repository)
        for entry in entries:
            candidate = normalized_commit(entry, repository)
            if candidate["subject"] == "Assign IDs":
                return candidate
        if not more:
            break
    raise PinError(f"{repository} returned no completed Assign IDs boundary")


def object_id(value: Any) -> str:
    if not isinstance(value, str) or not HEX_COMMIT.fullmatch(value):
        raise PinError("Git object id must be lowercase 40-hex")
    return value


def _ancestors(parents: dict[str, list[str]], start: str) -> set[str]:
    # Include named parents at the page boundary, even without their records.
    seen = {start}
    pending = [start]
    while pending:
        for parent in parents.get(pending.pop(), ()):
            if parent not in seen:
                seen.add(parent)
                pending.append(parent)
    return seen


def history_count(parents: dict[str, list[str]], base: str, head: str) -> int | None:
    """Count reachable(head) minus reachable(base), only if provably exact."""
    try:
        TopologicalSorter(parents).prepare()
    except CycleError as error:
        raise PinError("Git history contains a cycle") from error
    if base not in parents:
        return None
    ahead = _ancestors(parents, head)
    if base not in ahead:
        return None
    old = _ancestors(parents, base)
    ahead.difference_update(old)
    if not ahead <= parents.keys():
        return None

    # A merge may join a branch forked *before* the pin. A missing parent on
    # the pin's side could conceal that branch in the old history. Stop early
    # only if every such edge is already upstream of each new branch (Git is
    # acyclic). Checking the oldest new nodes suffices for all descendants.
    boundary = old.difference(parents)
    if boundary:
        for sha in ahead:
            links = parents[sha]
            if base in links or any(parent in ahead for parent in links):
                continue
            if not boundary <= _ancestors(parents, sha):
                return None
    return len(ahead)


def _validate_root_entry(path: Any, entry: Any) -> None:
    if (
        not isinstance(path, str) or path in ("", ".", "..") or "/" in path or "\0" in path
        or not isinstance(entry, dict) or not isinstance(entry.get("mode"), str)
        or entry["mode"] not in GIT_MODES
    ):
        raise PinError("invalid Git root entry name or mode")
    object_id(entry.get("sha"))


def root_tree(client: JsonClient, repository: str, sha: str) -> dict[str, Any]:
    document = client.git_data(f"/repos/{repository}/git/trees/{sha}")
    if (
        not isinstance(document, dict)
        or document.get("sha") != sha
        or not isinstance(document.get("tree"), list)
        or type(document.get("truncated")) is not bool
    ):
        raise PinError("invalid or mismatched Git tree")
    if document["truncated"]:
        raise GitEvidenceUnavailable(GIT_HOLDS["truncated"])
    entries = {}
    for entry in document["tree"]:
        if not isinstance(entry, dict):
            raise PinError("invalid Git tree entry")
        path, mode = entry.get("path"), entry.get("mode")
        _validate_root_entry(path, entry)
        if path in entries or GIT_MODES[mode] != entry.get("type"):
            raise PinError("duplicate Git root entry or invalid type")
        entries[path] = {"mode": mode, "sha": entry["sha"]}
    return entries


def git_comparison(
    client: JsonClient, source: dict[str, Any], candidate: dict[str, str]
) -> dict[str, Any]:
    repository = source["repository"]
    if repository not in EXPECTED_REPOSITORIES.values():
        raise PinError("unreviewed Git upstream")
    base, head = object_id(source["commit"]), object_id(candidate["commit"])
    if head == base:
        raise PinError("Git comparison requires distinct commits")
    parents: dict[str, list[str]] = {}
    trees: dict[str, str] = {}
    for page in range(1, MAX_HISTORY_PAGES + 1):
        # The history endpoint accepts a commit SHA, not just a branch. Walk
        # the returned parent edges; page order and dates are not ancestry.
        entries, more = client.commits(repository, page, history_head=head)
        for entry in entries:
            commit = normalized_commit(entry, repository)
            sha = commit["commit"]
            if (not parents and sha != head) or sha in parents:
                raise PinError("Git history has a wrong head or duplicate commit")
            links = entry.get("parents")
            if not isinstance(links, list) or not all(isinstance(p, dict) for p in links):
                raise PinError("malformed Git parents")
            parents[sha] = [object_id(p.get("sha")) for p in links]
            if len(set(parents[sha])) != len(links) or sha in parents[sha]:
                raise PinError("invalid Git parent links")
            if sha in (base, head):
                expected = source if sha == base else candidate
                if commit["commit_timestamp"] != expected["commit_timestamp"] or (
                    sha == head and commit["subject"] != candidate["subject"]
                ):
                    raise PinError("Git commit metadata differs from the pin or candidate")
                tree = entry["commit"].get("tree")
                if not isinstance(tree, dict):
                    raise PinError("Git commit missing its tree")
                trees[sha] = object_id(tree.get("sha"))
        count = history_count(parents, base, head)
        if count is not None:
            break
        if not more:
            if base not in parents:
                raise GitEvidenceUnavailable(GIT_HOLDS["missing_pin"])
            if base not in _ancestors(parents, head):
                raise GitEvidenceUnavailable(GIT_HOLDS["no_path"])
            raise GitEvidenceUnavailable(GIT_HOLDS["incomplete"])
    else:
        raise GitEvidenceUnavailable(GIT_HOLDS["pages"])

    before = root_tree(client, repository, trees[base])
    after = before if trees[base] == trees[head] else root_tree(client, repository, trees[head])
    # Every directory entry identifies its entire subtree. Summarize root
    # entries, not a made-up count of changed files in those subtrees.
    changes = {
        path: {"before": before.get(path), "after": after.get(path)}
        for path in sorted(before.keys() | after.keys())
        if before.get(path) != after.get(path)
    }
    if not changes and trees[base] != trees[head]:
        raise PinError("different Git trees returned identical entries")
    return {
        "ahead_by": count,
        "total_commits": count,
        "compare_url": f"https://github.com/{repository}/compare/{base}...{head}",
        "root_trees": {"base": trees[base], "head": trees[head], "changes": changes},
    }


def summarize_comparison(
    repository: str, base: str, head: str, document: Any
) -> dict[str, Any]:
    if not isinstance(document, dict) or document.get("status") != "ahead":
        raise PinError(
            f"{repository} candidate is not strictly ahead of the pinned commit"
        )
    ahead_by = document.get("ahead_by")
    total_commits = document.get("total_commits")
    files = document.get("files")
    if (
        isinstance(ahead_by, bool)
        or not isinstance(ahead_by, int)
        or ahead_by < 1
        or isinstance(total_commits, bool)
        or not isinstance(total_commits, int)
        or total_commits != ahead_by
        or type(document.get("behind_by", 0)) is not int
        or document.get("behind_by", 0) != 0
        or not isinstance(files, list)
    ):
        raise PinError(f"{repository} returned malformed comparison metadata")
    for key in ("base_commit", "merge_base_commit"):
        if key in document and (
            not isinstance(document[key], dict) or document[key].get("sha") != base
        ):
            raise PinError(f"{repository} comparison does not identify the pinned base")
    if "commits" in document:
        # GitHub can return a suffix of a large comparison. Its size is not
        # the ahead count, but it must end at the requested head.
        commits = document["commits"]
        if (not isinstance(commits, list) or not commits or len(commits) > total_commits
                or not isinstance(commits[-1], dict) or commits[-1].get("sha") != head):
            raise PinError(f"{repository} comparison does not identify the candidate head")
        seen = {base}
        for commit in commits:
            sha = object_id(commit.get("sha") if isinstance(commit, dict) else None)
            if sha in seen:
                raise PinError(f"{repository} comparison repeats a commit")
            seen.add(sha)
    statuses: Counter[str] = Counter()
    prefixes: Counter[str] = Counter()
    filenames = set()
    for file in files:
        if not isinstance(file, dict):
            raise PinError(f"{repository} returned a malformed changed file")
        status = file.get("status")
        filename = file.get("filename")
        if not isinstance(status, str) or not status or not isinstance(filename, str) or not filename:
            raise PinError(f"{repository} returned incomplete changed-file metadata")
        if filename in filenames:
            raise PinError(f"{repository} comparison repeats a changed file")
        filenames.add(filename)
        statuses[status] += 1
        prefixes[filename.split("/", 1)[0]] += 1
    return {
        "ahead_by": ahead_by,
        "compare_url": f"https://github.com/{repository}/compare/{base}...{head}",
        "files_returned": len(files),
        "files_truncated": len(files) >= 300,
        "path_prefixes": dict(sorted(prefixes.items())),
        "status_counts": dict(sorted(statuses.items())),
        "total_commits": total_commits,
    }


def assessment(
    name: str, source: dict[str, Any], candidate: dict[str, str], selected_time: datetime
) -> dict[str, Any]:
    if not isinstance(candidate, dict) or set(candidate) != {"commit", "commit_timestamp", "subject"}:
        raise PinError(f"{name} malformed candidate")
    changed = object_id(candidate["commit"]) != source["commit"]
    subject = candidate["subject"]
    if not isinstance(subject, str) or not subject.strip() or (
        source["candidate_policy"] == "latest_assign_ids" and subject != "Assign IDs"
    ):
        raise PinError(f"{name} invalid candidate subject")
    candidate_time = parse_timestamp(candidate["commit_timestamp"], f"{name} candidate timestamp")
    pinned_time = parse_timestamp(source["commit_timestamp"], f"{name} pinned timestamp")
    if selected_time < parse_timestamp(source["selected_at"], f"{name} pin selection time"):
        raise PinError(f"{name} selection predates the reviewed pin")
    if candidate_time > selected_time:
        raise PinError(f"{name} candidate is newer than the selection time")
    if not changed and candidate_time != pinned_time:
        raise PinError(f"{name} candidate timestamp disagrees with the pin")
    # Committer dates need not increase along parent links. Only the lag
    # metric is clamped; a changed SHA still needs independent ancestry proof.
    lag_hours = max(0.0, (candidate_time - pinned_time).total_seconds()) / 3600
    return {
        "candidate": candidate,
        "changed": changed,
        "lag_hours": lag_hours,
        "max_lag_hours": source["max_lag_hours"],
        "old_commit": source["commit"],
        "old_commit_timestamp": source["commit_timestamp"],
        "policy": source["candidate_policy"],
        "proposed": False,
        "repository": source["repository"],
        "source": name,
        "stale": lag_hours > source["max_lag_hours"],
    }


def assess_sources(
    manifest: dict[str, Any], client: JsonClient, selected_at: str, *, git_fallback: bool = False
) -> list[dict[str, Any]]:
    selected_time = parse_timestamp(selected_at, "selection time")
    changes = []
    for name in SOURCE_ORDER:
        source = manifest["sources"][name]
        candidate = discover_candidate(source, client)
        item = assessment(name, source, candidate, selected_time)
        changes.append(item)
        if not item["changed"]:
            continue
        repository, base, head = source["repository"], source["commit"], candidate["commit"]
        try:
            comparison = client.compare(repository, base, head)
        except ComparisonUnavailable as error:
            item["comparison_unavailable"] = error.reason
        else:
            item["comparison"] = summarize_comparison(repository, base, head, comparison)
            item["proposed"] = True

    # Complete ordinary observations before spending any remaining transport
    # budget on a 422. No malformed or other permanent error is a fallback.
    for item in changes:
        if "comparison_unavailable" not in item:
            continue
        name = item["source"]
        if git_fallback:
            try:
                item["comparison"] = git_comparison(
                    client, manifest["sources"][name], item["candidate"]
                )
            except GitEvidenceUnavailable as error:
                item["git_unavailable"] = str(error)
            else:
                del item["comparison_unavailable"]
                item["proposed"] = True
                continue
        warning = (
            f"{name}: GitHub HTTP 422; lag comes from commit timestamps. "
            f"Keeping pin {item['old_commit'][:12]} instead of {item['candidate']['commit'][:12]}."
        )
        if "git_unavailable" in item:
            warning += f" {item['git_unavailable']}."
        print(f"threatdb_source_pins.py: warning: {warning}", file=sys.stderr)
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print("::warning title=ThreatDB source pin not updated::" + annotation_text(warning))
    return changes


def proposed_manifest(
    manifest: dict[str, Any], changes: list[dict[str, Any]], selected_at: str
) -> dict[str, Any]:
    sources = manifest["sources"].copy()
    for item in changes:
        if not item["proposed"]:
            raise PinError("cannot combine an unproved source")
        name, candidate = item["source"], item["candidate"]
        if sources[name] is not manifest["sources"][name]:
            raise PinError("duplicate source requested")
        sources[name] = {
            **sources[name],
            "commit": candidate["commit"],
            "commit_timestamp": candidate["commit_timestamp"],
            "selected_at": selected_at,
        }
    return validate_manifest({**manifest, "sources": sources})


def update_pins(
    manifest: dict[str, Any], client: JsonClient, selected_at: str
) -> tuple[bool, list[dict[str, Any]]]:
    changes = assess_sources(manifest, client, selected_at)
    eligible = [item for item in changes if item["proposed"]]
    if eligible:
        manifest.update(proposed_manifest(manifest, eligible, selected_at))
    return bool(eligible), changes


def annotation_text(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def markdown_code(value: str) -> str:
    return value.replace("`", "'").replace("\r", " ").replace("\n", " ")


def render_report(selected_at: str, changes: list[dict[str, Any]]) -> str:
    lines = [
        "## ThreatDB source-pin refresh",
        "",
        f"Generated at `{selected_at}` by the read-only source watcher.",
        "The watcher has no ThreatDB signing key, release permission, or auto-merge step.",
        "",
        "| Source | State | Pinned | Candidate | Lag | Policy |",
        "|---|---:|---|---|---:|---|",
    ]
    for item in changes:
        if "comparison_unavailable" in item:
            state = "skipped (stale)" if item["stale"] else "skipped"
        elif item["stale"]:
            state = "stale"
        else:
            state = "update" if item["proposed"] else "current"
        candidate = item["candidate"]
        lines.append(
            "| {source} | {state} | `{old}` | `{new}` | {lag:.1f}h / {limit}h | `{policy}` |".format(
                source=item["source"],
                state=state,
                old=item["old_commit"][:12],
                new=candidate["commit"][:12],
                lag=item["lag_hours"],
                limit=item["max_lag_hours"],
                policy=item["policy"],
            )
        )
    lines.extend(["", "### Review evidence", ""])
    for item in changes:
        candidate = item["candidate"]
        lines.extend(
            [
                f"#### `{item['source']}`",
                "",
                f"- repository: `{item['repository']}`",
                f"- candidate: `{candidate['commit']}` at `{candidate['commit_timestamp']}`",
                f"- subject: `{markdown_code(candidate['subject'])}`",
            ]
        )
        comparison = item.get("comparison")
        if comparison:
            lines.extend(
                [
                    f"- compare: {comparison['compare_url']}",
                    f"- commits: {comparison['ahead_by']} ahead ({comparison['total_commits']} in comparison)",
                ]
            )
            if "root_trees" in comparison:
                trees = comparison["root_trees"]
                lines.extend([
                    f"- Git ancestry after HTTP 422; root trees: `{trees['base']}` → `{trees['head']}`",
                    f"- changed root entries (not a file count): `{markdown_code(json.dumps(sorted(trees['changes'])))}`",
                ])
            else:
                lines.extend([
                    f"- file statuses returned: `{markdown_code(json.dumps(comparison['status_counts'], sort_keys=True))}`",
                    f"- changed path prefixes: `{markdown_code(json.dumps(comparison['path_prefixes'], sort_keys=True))}`",
                    f"- GitHub file list truncated: `{str(comparison['files_truncated']).lower()}`",
                ])
        elif "comparison_unavailable" in item:
            lines.append(
                f"- not proposed: GitHub could not compare it with pin "
                f"`{item['old_commit'][:12]}` (`{item['comparison_unavailable']}`); "
                "the pin stays until a reviewer updates it by hand"
            )
            if "git_unavailable" in item:
                lines.append(f"- Git comparison withheld: {item['git_unavailable']}")
        else:
            lines.append("- no change")
        lines.append("")
    lines.extend(
        [
            "### Required review",
            "",
            "Do not auto-merge. This is discovery evidence only. Validate each revision against the reviewed pins and recompile the exact combined selection before review.",
            "",
        ]
    )
    return "\n".join(lines)


def command_validate(arguments: argparse.Namespace) -> int:
    load_manifest(arguments.manifest)
    return 0


def command_resolve(arguments: argparse.Namespace) -> int:
    manifest = load_manifest(arguments.manifest)
    fields: list[str] = []
    for source_name in SOURCE_ORDER:
        source = manifest["sources"][source_name]
        fields.extend(
            [source["commit"], source["commit_timestamp"], source["selected_at"]]
        )
    print("\t".join(fields))
    return 0


def command_update(arguments: argparse.Namespace) -> int:
    manifest = load_manifest(arguments.manifest)
    selected_at = arguments.now or format_timestamp(datetime.now(timezone.utc))
    changed, changes = update_pins(manifest, discovery_client(arguments), selected_at)
    if changed:
        write_json(arguments.manifest, manifest)
    report = render_report(selected_at, changes)
    atomic_write(arguments.report, report)
    result = discovery_result(selected_at, changes)
    write_json(arguments.result, result)
    print(json.dumps(result, sort_keys=True))
    return 0


def discovery_result(selected_at: str, changes: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "changed": any(item["proposed"] for item in changes),
        "changed_sources": [item["source"] for item in changes if item["proposed"]],
        "selected_at": selected_at,
        "skipped_sources": [
            item["source"] for item in changes if "comparison_unavailable" in item
        ],
        "stale_sources": [item["source"] for item in changes if item["stale"]],
        "upstream_observations": observation_document(selected_at, changes),
    }


def candidate_files(
    baseline: bytes, manifest: dict[str, Any], selected_at: str, changes: list[dict[str, Any]]
) -> dict[str, bytes]:
    files = {}
    assessments = {}
    for item in changes:
        name = item["source"]
        row = item.copy()
        if item["proposed"]:
            data = json_text(proposed_manifest(manifest, [item], selected_at)).encode()
            files[f"{name}.json"] = data
            row["candidate_sha256"] = hashlib.sha256(data).hexdigest()
            row["state"] = "candidate"
        else:
            row["state"] = "held" if item["changed"] else "current"
        assessments[name] = row
    result = {
        "schema_version": 1,
        "baseline_sha256": hashlib.sha256(baseline).hexdigest(),
        "assessments": assessments,
        **discovery_result(selected_at, changes),
    }
    data = json_text(result).encode()
    report = render_report(selected_at, changes)
    files["report.md"] = (report + f"\nResult SHA-256: `{hashlib.sha256(data).hexdigest()}`\n").encode()
    files["result.json"] = data
    return files


def command_candidates(arguments: argparse.Namespace) -> int:
    directory = arguments.output_dir
    if directory.is_symlink() or (directory.exists() and any(directory.iterdir())):
        raise PinError("candidate directory must be new or empty")
    baseline = read_bytes(arguments.manifest)
    manifest = validate_manifest(parse_json(baseline, "pin manifest"))
    selected_at = arguments.now or format_timestamp(datetime.now(timezone.utc))
    changes = assess_sources(
        manifest, discovery_client(arguments), selected_at, git_fallback=arguments.git_fallback
    )
    files = candidate_files(baseline, manifest, selected_at, changes)
    directory.mkdir(parents=True, exist_ok=True)
    # Exclusive creation protects the input, including against path aliases.
    # Write result.json last: an interrupted bundle is never combinable.
    for filename, data in files.items():
        with (directory / filename).open("xb") as stream:
            stream.write(data)
    return 0


def _validate_root_changes(trees: Any) -> None:
    if not isinstance(trees, dict) or set(trees) != {"base", "head", "changes"}:
        raise PinError("invalid Git tree evidence")
    base, head = object_id(trees["base"]), object_id(trees["head"])
    changes = trees["changes"]
    if not isinstance(changes, dict) or bool(changes) != (base != head):
        raise PinError("Git root changes disagree with tree identities")
    for path, change in changes.items():
        if (not isinstance(change, dict) or set(change) != {"before", "after"}
                or change["before"] == change["after"]):
            raise PinError("invalid Git root change")
        for entry in change.values():
            if entry is not None:
                _validate_root_entry(path, entry)
                if set(entry) != {"mode", "sha"}:
                    raise PinError("invalid Git root entry fields")


def replay_assessments(
    manifest: dict[str, Any], selected_at: str, assessments: Any
) -> list[dict[str, Any]]:
    if not isinstance(assessments, dict) or set(assessments) != set(SOURCE_ORDER):
        raise PinError("incomplete candidate assessments")
    selected_time = parse_timestamp(selected_at, "selection time")
    changes = []
    for name in SOURCE_ORDER:
        row = assessments[name]
        if not isinstance(row, dict):
            raise PinError(f"malformed {name} assessment")
        source = manifest["sources"][name]
        item = assessment(name, source, row.get("candidate"), selected_time)
        changes.append(item)
        if not item["changed"]:
            continue
        if row.get("comparison_unavailable") == "github_http_422":
            item["comparison_unavailable"] = "github_http_422"
            if "git_unavailable" in row:
                if row["git_unavailable"] not in GIT_HOLDS.values():
                    raise PinError("invalid Git evidence hold reason")
                item["git_unavailable"] = row["git_unavailable"]
            continue
        proof = row.get("comparison")
        url = f"https://github.com/{source['repository']}/compare/{source['commit']}...{item['candidate']['commit']}"
        if (
            not isinstance(proof, dict) or proof.get("compare_url") != url
            or type(proof.get("ahead_by")) is not int or proof["ahead_by"] < 1
            or type(proof.get("total_commits")) is not int or proof["total_commits"] != proof["ahead_by"]
        ):
            raise PinError(f"missing or mismatched {name} ancestry evidence")
        common = {"compare_url", "ahead_by", "total_commits"}
        if "root_trees" in proof:
            if set(proof) != common | {"root_trees"}:
                raise PinError(f"invalid {name} tree evidence")
            _validate_root_changes(proof["root_trees"])
        else:
            files = proof.get("files_returned")
            if (
                set(proof) != common | {"status_counts", "path_prefixes", "files_returned", "files_truncated"}
                or type(files) is not int or files < 0
                or proof["files_truncated"] is not (files >= 300)
            ):
                raise PinError(f"invalid {name} comparison evidence")
            for counts in (proof["status_counts"], proof["path_prefixes"]):
                if (not isinstance(counts, dict)
                        or any(type(n) is not int or n < 1 for n in counts.values())
                        or sum(counts.values()) != files):
                    raise PinError(f"invalid {name} changed-file counts")
        item["comparison"] = proof
        item["proposed"] = True
    return changes


def load_candidates(
    manifest_path: Path, directory: Path
) -> tuple[dict[str, Any], str, list[dict[str, Any]]]:
    baseline = read_bytes(manifest_path)
    manifest = validate_manifest(parse_json(baseline, "pin manifest"))
    result_path = directory / "result.json"
    if directory.is_symlink() or result_path.is_symlink() or not result_path.is_file():
        raise PinError("candidate directory must contain a regular result.json")
    data = read_bytes(result_path)
    result = parse_json(data, "candidate result")
    if not isinstance(result, dict) or result.get("baseline_sha256") != hashlib.sha256(baseline).hexdigest():
        raise PinError("candidate baseline differs from the reviewed manifest")
    selected_at = result.get("selected_at")
    changes = replay_assessments(manifest, selected_at, result.get("assessments"))

    # Reconstruct every file, including the untouched pins and the digest of
    # each one-source manifest. These are local consistency checks, not a
    # signature: consume only discovery artifacts from the trusted job.
    expected = candidate_files(baseline, manifest, selected_at, changes)
    for name in SOURCE_ORDER:
        filename = f"{name}.json"
        if filename not in expected and ((directory / filename).exists() or (directory / filename).is_symlink()):
            raise PinError(f"unexpected candidate for {name}")
    for filename, contents in expected.items():
        path = directory / filename
        if path.is_symlink() or not path.is_file() or (
            data if path == result_path else read_bytes(path)
        ) != contents:
            raise PinError(f"candidate artifact mismatch: {filename}")
    return manifest, selected_at, changes


def command_combine(arguments: argparse.Namespace) -> int:
    requested = set(arguments.source)
    if len(requested) != len(arguments.source):
        raise PinError("duplicate source requested")
    manifest, selected_at, changes = load_candidates(arguments.manifest, arguments.candidates)
    eligible = [item for item in changes if item["source"] in requested and item["proposed"]]
    if len(eligible) != len(requested):
        raise PinError("requested source is not an eligible change")
    combined = proposed_manifest(manifest, eligible, selected_at)
    with arguments.output.open("xb") as stream:
        stream.write(json_text(combined).encode())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser("validate")
    validate.add_argument("manifest", type=Path)
    validate.set_defaults(handler=command_validate)

    resolve = subparsers.add_parser("resolve")
    resolve.add_argument("manifest", type=Path)
    resolve.set_defaults(handler=command_resolve)

    update = subparsers.add_parser("update")
    update.add_argument("manifest", type=Path)
    update.add_argument("--api-fixture", type=Path)
    update.add_argument("--now")
    update.add_argument("--report", type=Path, required=True)
    update.add_argument("--result", type=Path, required=True)
    update.set_defaults(handler=command_update)

    observe = subparsers.add_parser("observe", help="report upstream lag without adopting any pins")
    observe.add_argument("manifest", type=Path)
    observe.add_argument("--api-fixture", type=Path)
    observe.add_argument("--now")
    observe.add_argument("--result", type=Path, required=True)
    observe.set_defaults(handler=command_observe)

    candidates = subparsers.add_parser("candidates", help="write independent read-only candidate artifacts")
    candidates.add_argument("manifest", type=Path)
    candidates.add_argument("--output-dir", type=Path, required=True)
    candidates.add_argument("--api-fixture", type=Path)
    candidates.add_argument("--now")
    candidates.add_argument("--git-fallback", action="store_true", help="try bounded Git history and trees on compare HTTP 422")
    candidates.set_defaults(handler=command_candidates)

    combine = subparsers.add_parser("combine", help="combine an explicitly selected subset for validation")
    combine.add_argument("manifest", type=Path)
    combine.add_argument("--candidates", type=Path, required=True)
    combine.add_argument("--source", action="append", choices=SOURCE_ORDER, required=True)
    combine.add_argument("--output", type=Path, required=True)
    combine.set_defaults(handler=command_combine)
    return parser


def main() -> int:
    parser = build_parser()
    arguments = parser.parse_args()
    try:
        return arguments.handler(arguments)
    except (PinError, OSError) as error:
        parser.error(str(error))
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
