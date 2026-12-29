#!/usr/bin/env python3
"""Check one proposed ThreatDB change, or run a trusted publisher step.

Use trusted code/key and a full local Git graph. --source is the pinned main
commit before the run, --main the freshly observed head, --candidate the exact
proposed commit. Check manifest first, then index or retire. Capture --before
once before changing the rolling release and --after afresh after each fallback
step. Each private directory contains release.json (gh release view
threatdb-current --json tagName,assets) and the listed discovery/baseline files.
Also download the proposed generation's databases into --after, including both
retained baseline databases on retirement. Missing files are not evidence of
retirement. Snapshots and head observations must come from the trusted caller.

The checked change must still compare-and-set exactly expected_main -> candidate,
never rebase/retry. On failure or ambiguous readback reconcile both surfaces;
this check does not replace source qualification, cold verification or pruning
controls. Use --result STATUS FINAL_MAIN with the same inputs to check readback.

The phase CLI above is read-only. Only `workflow` uses the existing main job's
authority. It requires an existing mutable threatdb-current prerelease, canonical
signed current-channel pointers and exact, complete inventories. Sealed-only or
schema-v1 installations need a separately reviewed migration, including both
baseline assets, before this publisher can run. Never bootstrap or retag here.
"""

from __future__ import annotations

import argparse
from email.parser import BytesHeaderParser
from email.utils import parsedate_to_datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import tempfile
from time import monotonic, time
from typing import NamedTuple
from urllib.parse import quote


SPEC = importlib.util.spec_from_file_location(
    "transition", Path(__file__).with_name("check-threatdb-manifest-transition.py")
)
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)
VERIFY = CHECK.VERIFY
MANIFEST, INDEX, BASELINE = CHECK.MANIFEST, CHECK.INDEX, CHECK.BASELINE
require = VERIFY.require


REPOSITORY = "sheeki03/tirith"
TAG = "threatdb-current"
REF = "refs/heads/main"
PENDING = "threatdb-transaction-"
BACKUP = PENDING + "old-"
EVIDENCE_LIMIT = 1 << 20
PUBLICATION_ERRORS = (KeyError, OSError, ValueError, TypeError, OverflowError, RecursionError,
                      subprocess.SubprocessError)


class Inventory(NamedTuple):
    release_id: int | None
    assets: dict[str, dict]

    @classmethod
    def parse(cls, document, *, live=False):
        require(document.get("tagName") == TAG and type(document.get("assets")) is list,
                "missing or wrong rolling-release inventory")
        ident = document.get("id")
        # The standalone file checker can also consume gh release view output.
        # The publisher always uses numeric REST IDs, including for deletion.
        if live or ident is not None:
            require(type(ident) is int and ident > 0, "missing release identity")
        assets, ids = {}, set()
        for row in document["assets"]:
            require(type(row) is dict and type(row.get("name")) is str and
                    type(row.get("size")) is int and row["size"] >= 0, "invalid release asset record")
            name = row["name"]
            require(name not in assets and (not CHECK.protected(name) or name in CHECK.PROTECTED),
                    "ambiguous release asset name")
            asset_id = row.get("id")
            if ident is not None:
                require(type(asset_id) is int and asset_id > 0 and asset_id not in ids and
                        row.get("state") == "uploaded" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name),
                        "incomplete or ambiguous release asset")
                ids.add(asset_id)
            # Download counts and timestamps are not asset identities.
            assets[name] = {k: row.get(k) for k in ("size", "id", "digest", "state")}
        return cls(ident, assets)

    def save(self, directory):
        directory.mkdir(mode=0o700)
        rows = [dict(row, name=name) for name, row in self.assets.items()]
        (directory / "release.json").write_bytes(VERIFY.canonical({"tagName": TAG, "id": self.release_id,
                                                                  "assets": rows}))

    def size(self, name):
        return self.assets.get(name, {}).get("size")

    def fingerprint(self):
        # Bind all asset IDs, sizes, states and digests, independent of API order.
        return hashlib.sha256(VERIFY.canonical(self)).hexdigest()


class Release(NamedTuple):
    pointers: dict[str, CHECK.Pointer]
    inventory: Inventory


def release(directory: Path, key: bytes) -> Release:
    require(stat.S_ISDIR(directory.lstat().st_mode), "expected a release snapshot directory")
    listing = Inventory.parse(VERIFY.object_document(CHECK.read_file(directory / "release.json", 4 << 20)))
    require(MANIFEST in listing.assets, "missing fallback manifest")
    pointers = {}
    for name in CHECK.PROTECTED:
        path = directory / name
        if name not in listing.assets:
            require(not path.exists() and not path.is_symlink(), "file contradicts release inventory")
            continue
        data = CHECK.read_file(path)
        require(len(data) == listing.size(name), "release pointer size mismatch")
        pointers[name] = CHECK.signed_pointer(name, data, key)
    return Release(pointers, listing)


def single_change(repo: Path, parent: str, child: str, path: str) -> None:
    parents = CHECK.git(repo, "rev-list", "--parents", "-n", "1", CHECK.commit_id(child)).split()
    require(parents == [child.encode(), CHECK.commit_id(parent).encode()],
            "main moved or candidate is not a single direct child")
    require(CHECK.changes(repo, parent, child) == [path], "unexpected changed paths or rename")


def previous_generation(primary, before):
    # A failed prior push can leave either surface ahead. Never choose a winner
    # among conflicting signed identities, even when the new sequence is higher.
    declarations, indexes = {}, {}
    for pointer in (*primary.values(), *before.pointers.values()):
        if len(pointer.assets) == 2:
            require(indexes.setdefault(pointer.sequence, pointer) == pointer,
                    "conflicting signed indexes at the same sequence")
        for asset in pointer.assets:
            identity = (pointer.sequence, asset["format"])
            require(declarations.setdefault(identity, asset) == asset,
                    "conflicting prior asset identity")
            filename = asset["filename"]
            require(before.inventory.size(filename) == asset["size"], "prior immutable asset missing or changed")
            digest = before.inventory.assets[filename]["digest"]
            require(digest is None or digest == "sha256:" + asset["sha256"], "prior asset digest changed")
    return max(sequence for sequence, _ in declarations), indexes[max(indexes)] if indexes else None


class Change(NamedTuple):
    expected_main: str
    candidate: str

    def confirm(self, status: int, final_main: str) -> None:
        require(status == 0 and final_main == self.candidate,
                "change failed or main diverged; hold for reconciliation before pruning")


def immutable_names(generation):
    return (f"tirith-threatdb-{generation}.dat", f"threatdb-source-provenance-{generation}.json",
            f"tirith-threatdb-v2-{generation}.dat", f"threatdb-source-integrity-{generation}.json")


def check_proposal(repo: Path, key: bytes, prior: Release, pointers, *, phase: str, source: str,
                   main: str, candidate: str, sequence: int, generation: str, v2: str):
    """Check the proposed contents BEFORE touching either surface, and again on readback."""
    require(v2 in ("true", "false") and phase in ("manifest", "index" if v2 == "true" else "retire"),
            "phase conflicts with normalized v2 activation gate")
    VERIFY.integer(sequence, VERIFY.MAX_SEQUENCE, "build sequence")
    require(re.fullmatch(r"[1-9][0-9]*-[1-9][0-9]*", generation), "invalid run and attempt")
    if phase == "manifest":
        require(main == source, "main moved before manifest publication")
        single_change(repo, source, candidate, MANIFEST)
    else:
        # Do not accept a new base, even if it has identical pointer contents.
        single_change(repo, source, main, MANIFEST)
        if phase != "retire" or main != candidate:
            single_change(repo, main, candidate, INDEX)

    original = CHECK.primary(repo, source, key)
    proposed = CHECK.primary(repo, candidate, key)
    maximum, retained = previous_generation(original, prior)
    legacy = proposed[MANIFEST]
    require(maximum < sequence == legacy.sequence, "stale or unexpected signed generation")
    require(VERIFY.asset_declaration(legacy.assets[0], 1) == generation,
            "manifest is for a different run or attempt")
    require(not prior.inventory.assets.keys() & set(immutable_names(generation)),
            "new generation reuses an immutable asset")
    require(pointers[MANIFEST] == legacy, "primary and fallback manifests disagree")
    validate = [legacy]
    if phase == "manifest":
        for name in (INDEX, BASELINE):
            require(pointers.get(name) == prior.pointers.get(name),
                    "v1 publication also changed fallback v2 state")
    elif phase == "index":
        index = proposed.get(INDEX)
        require(index is not None and index.sequence == sequence and
                index == pointers.get(INDEX) == pointers.get(BASELINE),
                "v2 index and retained baseline must identify this exact generation")
        validate = [index]  # Includes the identical v1 declaration checked by primary().
    else:
        require(INDEX not in proposed and INDEX not in pointers,
                "retire the fallback index before the primary index")
        require(pointers.get(BASELINE) == retained,
                "retirement did not retain the newest exact signed v2 baseline")
        if retained is not None:
            validate.append(retained)

    return Change(main, candidate), validate


def prepare(repo: Path, key: bytes, *, before: Path, after: Path, **proposal) -> Change:
    """Bind the exact change to a fresh release snapshot; no implicit other edits."""
    prior, current = release(before, key), release(after, key)
    change, validate = check_proposal(repo, key, prior, current.pointers, **proposal)
    phase = proposal["phase"]
    names = immutable_names(proposal["generation"])
    allowed = {MANIFEST, *names[:2]}
    if phase != "manifest":
        allowed.update((BASELINE, INDEX))
    if phase == "index":
        allowed.update(names[2:])
    old, new = prior.inventory, current.inventory
    require(old.release_id == new.release_id, "rolling release identity changed")
    # A displaced pointer is still the exact old asset, not an arbitrary
    # addition to the inventory. Only an ID-bearing snapshot can prove this.
    for name in CHECK.PROTECTED & allowed:
        backup = BACKUP + name
        if backup in new.assets:
            require(old.release_id is not None and backup not in old.assets and
                    new.assets[backup] == old.assets.get(name), "unexpected pending pointer backup")
            allowed.add(backup)
    for name in (old.assets.keys() | new.assets.keys()) - allowed:
        require(old.assets.get(name) == new.assets.get(name), "unrelated release asset changed")
    for pointer in validate:
        for asset in pointer.assets:
            require(new.size(asset["filename"]) == asset["size"], "missing or truncated release asset")
            VERIFY.validate_asset(asset, pointer.sequence, key,
                                  lambda url, cap: CHECK.read_file(after / url.rsplit("/", 1)[1], cap))
    return change


class Git:
    """Only push the checked object, never HEAD, a rebased commit or other refs."""

    def __init__(self, repo, remote="origin", env=None):
        self.repo, self.remote, self.env = repo, remote, env

    def run(self, *args, check=True):
        return subprocess.run(["git", "--no-replace-objects", *args], cwd=self.repo,
                              env=self.env, check=check, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=90)

    def main(self):
        line = self.run("ls-remote", "--refs", "--exit-code", self.remote, REF).stdout.decode()
        sha, ref = line.rstrip("\n").split("\t")
        require(ref == REF, "ambiguous remote main")
        return CHECK.commit_id(sha)

    def head(self):
        return CHECK.commit_id(self.run("rev-parse", "HEAD").stdout.decode().strip())

    def candidate(self, phase, sequence, key):
        if phase == "retire":
            if INDEX not in CHECK.primary(self.repo, self.head(), key):
                return self.head()
            self.run("rm", "--", INDEX)
            message = "chore: retire threatdb v2 index"
        else:
            self.run("add", "--", MANIFEST if phase == "manifest" else INDEX)
            label = "manifest" if phase == "manifest" else "v2 index"
            message = f"chore: update threatdb {label} to v{sequence}"
        self.run("-c", "user.name=github-actions[bot]", "-c",
                 "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                 "commit", "-m", message)
        return self.head()

    def push(self, target, expected_main, *options):
        result = self.run("-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential",
                          "push", *options, "--porcelain", "--no-follow-tags",
                          f"--force-with-lease={REF}:{expected_main}", self.remote,
                          f"{target}:{REF}", check=False)
        return result.returncode, [line.split(b"\t")[:2] for line in result.stdout.splitlines() if b"\t" in line]

    def submit(self, change):
        if change.candidate == change.expected_main:
            return 0  # Already retired; still needs both readbacks.
        status, updates = self.push(change.candidate, change.expected_main)
        # Git may report "up-to-date" even on a lost lease. A real direct
        # fast-forward of just this ref is the only accepted write receipt.
        return status or int(updates != [[b" ", f"{change.candidate}:{REF}".encode()]])

    def confirm_push_access(self, expected):
        # The API reports the same roles for a read-only and a writing job
        # token. GitHub's receive service refuses the first one, so ask it
        # about the commit main already has. A dry run sends no update.
        status, updates = self.push(expected, expected, "--dry-run")
        require(status == 0 and updates == [[b"=", f"{expected}:{REF}".encode()]],
                "job token cannot push to main, or main moved")


class GitHub:
    """Use the main job's token. No release/tag creation, clobber or delete by name."""

    root = f"repos/{REPOSITORY}/releases"
    installation = "installation/repositories?per_page=2"

    def _authorization_get(self, path, deadline):
        # One bounded page per endpoint, sharing a deadline. Never ask for
        # Administration access, infer an unprotected branch from a 404, or
        # follow a pagination URL supplied by the response.
        command = ["gh", "api", "--hostname", "github.com", "--method", "GET", "--include",
                   "-H", "Cache-Control: no-cache", "-H", "X-GitHub-Api-Version: 2022-11-28",
                   path if path == self.installation else f"repos/{REPOSITORY}{path}"]
        data = bytearray()
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as process:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - monotonic()
                        require(remaining > 0 and selector.select(remaining), "main authorization timed out")
                        block = os.read(process.stdout.fileno(), min(65536, EVIDENCE_LIMIT + 1 - len(data)))
                        if not block:
                            break
                        data.extend(block)
                        require(len(data) <= EVIDENCE_LIMIT, "oversized main authorization response")
                require(process.wait(timeout=max(0, deadline - monotonic())) == 0,
                        "main authorization request failed")
            finally:
                if process.poll() is None:
                    process.kill()
        return data

    def authorize_main(self, expected):
        """The existing direct publisher supports only a positively unprotected main.

        This does not show that the token can write: see Git.confirm_push_access.
        """
        require(os.environ.get("THREATDB_REF_PROTECTED") == "false" and os.environ.get("GH_TOKEN") and
                os.environ.get("GH_HOST", "github.com") == "github.com",
                "protected or unknown workflow ref or publisher identity")
        started, deadline = time(), monotonic() + 30

        def read(path):
            raw = self._authorization_get(path, deadline)
            parts = re.split(rb"\r?\n\r?\n", raw, maxsplit=1)
            require(len(parts) == 2, "missing main authorization headers")
            status, _, fields = parts[0].partition(b"\n")
            headers = BytesHeaderParser().parsebytes(fields)
            require(re.fullmatch(rb"HTTP/(?:1\.1|2(?:\.0)?) 200(?: OK)?\r?", status) and
                    not headers.defects and len(headers.get_all("Date", [])) == 1 and
                    headers.get_all("Age", []) in ([], ["0"]) and "Warning" not in headers and
                    "Link" not in headers, "incomplete or cached main authorization response")
            date = parsedate_to_datetime(headers["Date"])
            require(date.tzinfo is not None and started - 5 <= date.timestamp() <= time() + 5 and
                    monotonic() < deadline, "stale main authorization response")
            return parts[1]

        repository = VERIFY.object_document(read(""))
        permissions = repository.get("permissions")
        require(repository.get("full_name") == REPOSITORY and type(repository.get("id")) is int and
                repository["id"] > 0 and str(repository["id"]) == os.environ.get("GITHUB_REPOSITORY_ID") and
                repository.get("default_branch") == "main" and repository.get("archived") is False and
                repository.get("disabled") is False and type(permissions) is dict and
                permissions.keys() <= {"admin", "maintain", "push", "triage", "pull"} and
                all(type(role) is bool for role in permissions.values()) and
                permissions.get("admin") is False,
                "expected a non-admin publisher on the workflow repository")

        # Those roles are a person's. GitHub reports every one as false for a
        # job token, whatever the job may write. Only an installation token can
        # read this inventory, and a job token covers the workflow repository.
        scope = VERIFY.object_document(read(self.installation))
        covered = scope.get("repositories")
        require(type(scope.get("total_count")) is int and scope["total_count"] == 1 and
                type(covered) is list and len(covered) == 1 and type(covered[0]) is dict and
                covered[0].get("id") == repository["id"] and covered[0].get("full_name") == REPOSITORY,
                "expected the job token of the workflow repository")

        # Effective branch rules include inherited rules but do not attest
        # actor exemptions. Never rely on a bypass. Check push rules separately.
        rulesets = json.loads(read("/rulesets?includes_parents=true&per_page=100"),
                              object_pairs_hook=CHECK.reject_duplicate_keys)
        require(type(rulesets) is list and len(rulesets) < 100, "incomplete ruleset inventory")
        seen = set()
        for row in rulesets:
            require(type(row) is dict and row.get("enforcement") in ("active", "disabled", "evaluate"),
                    "incomplete ruleset inventory")
            if "id" in row or "target" not in row:
                ident = row.get("id")
                require(type(ident) is int and 0 < ident < 2**63 and ident not in seen,
                        "invalid or duplicate ruleset inventory ID")
                seen.add(ident)
            if "target" not in row:
                # A summary need not describe the target. Resolve only its ID
                # on this repository, never a URL from the response. The same
                # deadline, freshness and completeness checks cover the detail.
                detail = VERIFY.object_document(read(f"/rulesets/{ident}"))
                require(type(detail.get("id")) is int and detail["id"] == ident and
                        detail.get("enforcement") == row["enforcement"] and
                        all(detail.get(field) == row[field] for field in ("source", "source_type") if field in row),
                        "inconsistent ruleset inventory detail")
                row = detail
            require(row.get("target") in ("branch", "tag", "push"), "incomplete ruleset inventory")
            require(not (row["target"] == "push" and row["enforcement"] == "active"),
                    "active push ruleset; direct publication unsupported")
        require(json.loads(read("/rules/branches/main?per_page=100")) == [],
                "active or unknown main branch rules; direct publication unsupported")

        # Read the branch last and bind the decision to the exact lease parent.
        branch = VERIFY.object_document(read("/branches/main"))
        commit, protection = branch.get("commit"), branch.get("protection")
        require(branch.get("name") == "main" and type(commit) is dict and
                commit.get("sha") == CHECK.commit_id(expected), "stale or mismatched main branch")
        require(branch.get("protected") is False and type(protection) is dict and
                protection.keys() == {"enabled", "required_status_checks"} and protection["enabled"] is False and
                protection["required_status_checks"] == {"enforcement_level": "off", "contexts": [], "checks": []},
                "protected or unknown main branch; direct publication unsupported")

    @staticmethod
    def release_id(data):
        ident = data.get("id")
        require(data.get("tag_name") == TAG and data.get("draft") is False and
                data.get("prerelease") is True and data.get("immutable") is False and
                type(ident) is int and ident > 0, "expected an existing mutable rolling prerelease")
        return ident

    def view(self):
        data = VERIFY.object_document(subprocess.check_output(
            ["gh", "api", f"{self.root}/tags/{TAG}"], timeout=45, stderr=subprocess.DEVNULL))
        ident = self.release_id(data)
        pages = json.loads(subprocess.check_output(
            ["gh", "api", "--paginate", "--slurp", f"{self.root}/{ident}/assets?per_page=100"],
            timeout=90, stderr=subprocess.DEVNULL))
        require(type(pages) is list and pages and all(type(page) is list for page in pages),
                "incomplete release listing")
        return Inventory.parse({"id": ident, "tagName": TAG, "assets": [r for page in pages for r in page]},
                               live=True)

    def cold_failure(self, generation):
        # The run and attempt come from the signed immutable filename, not
        # from the last failed build (which may itself have failed at snapshot).
        run, attempt = generation.split("-")
        origin = VERIFY.object_document(subprocess.check_output([
            "gh", "api", f"repos/{REPOSITORY}/actions/runs/{run}/attempts/{attempt}",
        ], timeout=45, stderr=subprocess.DEVNULL))
        path = ".github/workflows/threatdb.yml"
        require(origin["id"] == int(run) and origin["run_attempt"] == int(attempt) and
                origin["repository"]["full_name"] == origin["head_repository"]["full_name"] == REPOSITORY and
                origin["head_branch"] == "main" and origin["event"] in ("schedule", "workflow_dispatch") and
                origin["path"] in (path, path + "@main") and origin["status"] == "completed" and
                origin["conclusion"] == "failure", "not a failed main publication attempt")
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["gh", "run", "download", run, "--repo", REPOSITORY,
                            "--name", f"threatdb-operations-{generation}", "--dir", directory],
                           check=True, timeout=90, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            def evidence(name):
                return VERIFY.object_document(CHECK.read_file(Path(directory) / name, EVIDENCE_LIMIT))

            report = evidence("threatdb-run-report.json")
            readback = evidence("threatdb-transaction-readback.json")
        require(report["run_id"] == run and report["run_attempt"] == int(attempt) and
                report["failed_phases"] == ["cold_verify"] and readback["generation"] == generation and
                readback["source"] == origin["head_sha"], "missing matching cold verification failure")
        return readback

    def get(self, ident):
        return subprocess.check_output(["gh", "api", "-H", "Accept: application/octet-stream",
                                        f"{self.root}/assets/{ident}"], timeout=150, stderr=subprocess.DEVNULL)

    def add(self, release_id, path):
        # gh release upload would resolve the tag again after the guard.
        # POST creates only; a duplicate name or a vanished ID must fail.
        require(type(release_id) is int and release_id > 0, "missing upload release identity")
        url = f"https://uploads.github.com/{self.root}/{release_id}/assets?name={quote(path.name)}"
        subprocess.run(["gh", "api", "--silent", "--method", "POST", url,
                        "-H", "Content-Type: application/octet-stream", "--input", str(path)],
                       check=True, timeout=180, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def rename(self, ident, name):
        subprocess.run(["gh", "api", "--silent", "--method", "PATCH", f"{self.root}/assets/{ident}",
                        "-f", "name=" + name], check=True, timeout=45,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def remove(self, ident):
        subprocess.run(["gh", "api", "--silent", "--method", "DELETE", f"{self.root}/assets/{ident}"],
                       check=True, timeout=45, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def authorize(git, api, main):
    """Policy, publisher identity and write access, each read again for every step."""
    api.authorize_main(main)
    git.confirm_push_access(main)


class Rolling:
    """Track every permitted inventory delta, including temporary pointer names."""

    def __init__(self, git, api, listing, main):
        self.git, self.api, self.listing, self.main = git, api, listing, main

    def guard(self):
        require(self.api.view() == self.listing, "rolling release changed; reconcile before continuing")
        require(self.git.main() == self.main, "main moved; reconcile before continuing")

    def read(self, name, cap=CHECK.MAX_POINTER, *, expected_digest=None):
        row = self.listing.assets.get(name)
        require(row and 0 < row["size"] <= cap, "missing or oversized release asset")
        data = self.api.get(row["id"])
        require(len(data) == row["size"], "release bytes disagree with inventory")
        if row["digest"] is not None or expected_digest is not None:
            digest = hashlib.sha256(data).hexdigest()
            require(row["digest"] is None or row["digest"] == "sha256:" + digest,
                    "release bytes disagree with inventory")
            require(expected_digest is None or digest == expected_digest,
                    "uploaded bytes differ; refusing to move discovery")
        return data

    def snapshot(self, directory, validate=()):
        self.guard()
        self.listing.save(directory)
        for name in CHECK.PROTECTED & self.listing.assets.keys():
            (directory / name).write_bytes(self.read(name))
        for pointer in validate:
            for asset in pointer.assets:
                name = asset["filename"]
                (directory / name).write_bytes(self.read(name, asset["size"]))
        self.guard()

    def upload(self, path, cap, *, digest=None):
        name = path.name
        require(name not in CHECK.PROTECTED, "discovery pointers must be staged before promotion")
        require(name not in self.listing.assets, "refusing to overwrite a release asset")
        # Database bytes were already validated locally. Bind the download to
        # the signed digest, not a second potentially different local read.
        if digest is None:
            digest = hashlib.sha256(CHECK.read_file(path, cap)).hexdigest()
        self.guard()
        if name.startswith(PENDING):
            authorize(self.git, self.api, self.main)
        self.api.add(self.listing.release_id, path)
        now = self.api.view()
        row = now.assets.get(name)
        require(row and now == Inventory(self.listing.release_id, self.listing.assets | {name: row}),
                "unexpected changes during upload")
        self.listing = now
        self.read(name, cap, expected_digest=digest)

    def move(self, name, target=None):
        rows = self.listing.assets.copy()
        row = rows.pop(name)
        self.guard()
        # Includes displacement, promotion, exact-ID restoration and retirement.
        # Cleanup of unrelated immutables or old backups never moves discovery.
        if name in CHECK.PROTECTED or target in CHECK.PROTECTED:
            authorize(self.git, self.api, self.main)
        if target is None:
            self.api.remove(row["id"])
        else:
            require(target not in rows, "pointer destination occupied")
            self.api.rename(row["id"], target)
            rows[target] = row
        self.listing = Inventory(self.listing.release_id, rows)
        self.guard()

    def replace(self, name, pointer, staging):
        # GitHub has no atomic replace for an asset. Upload and read back under
        # an unused name first. The displaced manifest is also the durable
        # interruption marker across both Git changes and cold verification.
        exists = name in self.listing.assets
        if exists and self.read(name) == pointer.raw:
            return
        pending = staging / (PENDING + "new-" + name)
        backup = BACKUP + name
        pending.write_bytes(pointer.raw)
        self.upload(pending, CHECK.MAX_POINTER)
        staged = self.listing
        try:
            if exists:
                operation = "pointer displacement"
                self.move(name, backup)
            operation = "pointer promotion"
            self.move(pending.name, name)
            operation = "pointer readback"
            require(self.read(name) == pointer.raw, "new discovery pointer failed readback")
        except PUBLICATION_ERRORS as primary:
            # A timeout is ambiguous. Restore only the exact displaced asset
            # into an empty slot, never overwrite another writer or retry a CAS.
            primary.exchange_context = operation
            if exists:
                rows = staged.assets.copy()
                rows[backup] = rows.pop(name)
                displaced = Inventory(staged.release_id, rows)
                recovery = "rollback inventory probe"
                try:
                    if self.api.view() == displaced:
                        recovery = "rollback restore"
                        self.listing = displaced
                        self.move(backup, name)
                except PUBLICATION_ERRORS as secondary:
                    # Re-raise the original object, not a recovery exception or
                    # a wrapper. Only trusted labels reach the workflow log.
                    primary.exchange_context += f"; {recovery} failed: {VERIFY.failure_summary(secondary)}"
            raise


class Publication:
    def __init__(self, git, api, state, key, source, generation, v2):
        self.git, self.api, self.state, self.key = git, api, state, key
        self.repo = git.repo
        self.source = CHECK.commit_id(source)
        self.generation, self.v2 = generation, v2
        self.before = state / "before"

    def capture(self):
        require(self.git.head() == self.source, "checkout is not the workflow source")
        primary = CHECK.primary(self.repo, self.source, self.key)
        listing = self.api.view()
        if any(name.startswith(PENDING) for name in listing.assets):
            listing = self._resume_v1(primary, listing)
        Rolling(self.git, self.api, listing, self.source).snapshot(self.before)
        prior = release(self.before, self.key)
        # Also catch interruptions predating the durable marker. Compare each
        # discovery pointer with its peer, not with an older retained baseline
        # or a deliberately older generation in the other format.
        require(all(primary.get(name) == prior.pointers.get(name) for name in (MANIFEST, INDEX)),
                "split discovery pointers; reconcile both surfaces first")
        previous_generation(primary, prior)
        authorize(self.git, self.api, self.source)
        main = self.state / "main"
        main.mkdir()
        for name, pointer in primary.items():
            (main / name).write_bytes(pointer.raw)

    def _resume_v1(self, primary, listing):
        """Finish only a confirmed v1-only exchange that failed at cold verification."""
        hold = "interrupted pointer exchange; reconcile both surfaces first"
        marker = BACKUP + MANIFEST
        require(self.v2 == "false" and set(primary) == {MANIFEST} and
                listing.assets.keys() & CHECK.PROTECTED == {MANIFEST} and
                {n for n in listing.assets if n.startswith(PENDING)} == {marker}, hold)
        rolling = Rolling(self.git, self.api, listing, self.source)
        current = primary[MANIFEST]
        previous = CHECK.signed_pointer(MANIFEST, rolling.read(marker), self.key)
        require(previous.sequence < current.sequence and rolling.read(MANIFEST) == current.raw, hold)
        generation = VERIFY.asset_declaration(current.assets[0], 1)
        proof = self.api.cold_failure(generation)
        require(proof.get("confirmed_inventory_sha256") == listing.fingerprint(), hold)
        # Source pins and watch lists may advance main overnight. The most
        # recent discovery change must still be the exact confirmed commit.
        published = CHECK.commit_id(proof["confirmed_main"])
        parent = CHECK.commit_id(proof["source"])
        require(CHECK.git(self.repo, "log", "--first-parent", "-1", "--format=%H",
                          self.source, "--", MANIFEST, INDEX).strip() == published.encode(), hold)
        single_change(self.repo, parent, published, MANIFEST)
        require(CHECK.primary(self.repo, parent, self.key) == {MANIFEST: previous} and
                CHECK.primary(self.repo, published, self.key) == primary, hold)

        recovery = self.state / "recovery"
        rolling.snapshot(recovery)
        asset = previous.assets[0]
        VERIFY.validate_asset(asset, previous.sequence, self.key,
                              lambda url, cap: rolling.read(asset["filename"], asset["size"]))
        VERIFY.verify_with_propagation_retry(current.sequence, False, self.key, VERIFY.fetch,
                                            expected_directory=recovery, probe=VERIFY.public_index)
        cold = recovery / "cold"
        health = self.install_cold(cold)
        VERIFY.verify_cold_client(health, cold / "data", current.assets[0], current.sequence,
                                  self.key, CHECK.read_file)
        authorize(self.git, self.api, self.source)
        rolling.move(marker)
        print(f"Reverified {generation} on both public surfaces and a fresh client; cleared its v1 backup.")
        return rolling.listing

    def install_cold(self, cold):
        # Recovery runs during snapshot. Never forward its write token, user
        # configuration or a cached installation to the public client.
        cold.mkdir(mode=0o700)
        for name in ("config", "data", "state"):
            (cold / name).mkdir()
        env = {"PATH": os.environ["PATH"], "HOME": str(cold),
               "XDG_CONFIG_HOME": str(cold / "config"), "XDG_DATA_HOME": str(cold / "data"),
               "XDG_STATE_HOME": str(cold / "state"),
               "TIRITH_THREATDB_PATH": str(cold / "data/tirith-threatdb.dat"),
               "TIRITH_THREATDB_SUPPLEMENTAL_PATH": str(cold / "data/supplemental.dat")}
        command = [str(self.repo / "target/release/tirith"), "threat-db"]
        subprocess.run([*command, "update"], cwd=cold, env=env, check=True, timeout=300)
        return VERIFY.object_document(subprocess.check_output([*command, "health", "--json"],
                                                              cwd=cold, env=env, timeout=60))

    def receipt(self, phase):
        return VERIFY.object_document(CHECK.read_file(self.state / (phase + ".confirmed")))

    def publish(self, phase, sequence):
        prior = release(self.before, self.key)
        if phase == "manifest":
            previous, main = prior, self.source
        else:
            main = self.receipt("manifest")["candidate"]
            previous = release(self.state / "manifest-post", self.key)
        rolling = Rolling(self.git, self.api, previous.inventory, main)
        rolling.guard()
        require(self.git.head() == main, "checkout changed after publication check")
        # A snapshot or prior phase never grants the next phase authority.
        authorize(self.git, self.api, main)
        candidate = self.git.candidate(phase, sequence, self.key)
        proposal = dict(phase=phase, source=self.source, main=main, candidate=candidate,
                        generation=self.generation, sequence=sequence, v2=self.v2)
        pointers = previous.pointers.copy()
        if phase == "manifest":
            pointers[MANIFEST] = CHECK.signed_pointer(MANIFEST, CHECK.read_file(self.repo / MANIFEST), self.key)
        else:
            if phase == "index":
                pointers[INDEX] = CHECK.signed_pointer(INDEX, CHECK.read_file(self.repo / INDEX), self.key)
            else:
                pointers.pop(INDEX, None)
            if (self.repo / BASELINE).exists():
                pointers[BASELINE] = CHECK.signed_pointer(BASELINE, CHECK.read_file(self.repo / BASELINE), self.key)
        change, validate = check_proposal(self.repo, self.key, prior, pointers, **proposal)
        for pointer in validate:
            for asset in pointer.assets:
                def download(url, cap):
                    name = url.rsplit("/", 1)[1]
                    if pointer.sequence == sequence:
                        return CHECK.read_file(self.repo / name, cap)
                    return rolling.read(name, cap)
                VERIFY.validate_asset(asset, pointer.sequence, self.key, download)

        staging = self.state / (phase + "-staging")
        staging.mkdir()
        names = immutable_names(self.generation)
        if phase != "retire":
            database, evidence = names[:2] if phase == "manifest" else names[2:]
            declaration = pointers[MANIFEST if phase == "manifest" else INDEX].assets[-1]
            rolling.upload(self.repo / database, declaration["size"], digest=declaration["sha256"])
            rolling.upload(self.repo / evidence, EVIDENCE_LIMIT)
        if phase == "manifest":
            rolling.replace(MANIFEST, pointers[MANIFEST], staging)
        else:
            if BASELINE in pointers:
                rolling.replace(BASELINE, pointers[BASELINE], staging)
            if phase == "index":
                rolling.replace(INDEX, pointers[INDEX], staging)
            elif INDEX in previous.pointers:
                # Both retained databases were authenticated above. Never remove
                # the fallback until the exact retained record is readable.
                require(rolling.read(BASELINE) == pointers[BASELINE].raw, "retained baseline changed")
                rolling.move(INDEX)

        def inspect(suffix):
            after = self.state / (phase + suffix)
            rolling.snapshot(after, validate)
            observed = prepare(self.repo, self.key, before=self.before, after=after, **proposal)
            require(observed == change, "checked commit changed between observations")
            rolling.guard()

        inspect("-pre")
        # No read can reserve policy atomically with a push. A late refusal
        # leaves the transaction marker in place for independent reconciliation.
        authorize(self.git, self.api, main)
        status = self.git.submit(change)
        change.confirm(status, self.git.main())
        rolling.main = candidate
        inspect("-post")
        (self.state / (phase + ".confirmed")).write_bytes(VERIFY.canonical(proposal))

    def verify_cold(self, verification, health):
        phase = "index" if self.v2 == "true" else "retire"
        proposal = self.receipt(phase)
        require(proposal["source"] == self.source and proposal["generation"] == self.generation and
                proposal["phase"] == phase and proposal["v2"] == self.v2, "wrong publication receipt")
        after = self.state / (phase + "-post")
        current = release(after, self.key)
        expected = current.pointers[INDEX if phase == "index" else MANIFEST]
        selected = expected.assets[-1]  # signed_pointer orders the index by format.
        require(VERIFY.asset_declaration(selected, 2 if phase == "index" else 1) == self.generation and
                verification.get("status") == "verified" and
                verification.get("sequence") == proposal["sequence"] == expected.sequence,
                "missing or failed public verification for this attempt")
        require({(row["surface"], row["url"], row["sha256"], row["format"], row["sequence"])
                 for row in verification["checked"]} ==
                {(surface, asset["url"], asset["sha256"], asset["format"], expected.sequence)
                 for surface in ("primary", "fallback") for asset in expected.assets},
                "verified bytes do not match this generation")
        if phase == "retire":
            require(verification.get("v2_retired") is True, "unconfirmed public retirement")
        VERIFY.verify_cold_client(health, self.state / "cold" / "data", selected,
                                  expected.sequence, self.key, CHECK.read_file)
        return proposal, after, current

    def prune(self, verification, health):
        # Re-open the installation: an earlier successful step is not proof
        # that these bytes or the checked publication are still current.
        proposal, after, current = self.verify_cold(verification, health)
        change = prepare(self.repo, self.key, before=self.before, after=after, **proposal)
        require(BACKUP + MANIFEST in current.inventory.assets, "missing transaction marker")
        rolling = Rolling(self.git, self.api, current.inventory, change.candidate)
        rolling.guard()
        # Retain the previous verified generation too, even if its run ID
        # falls outside KEEP (e.g. a rerun followed by a new scheduled build).
        protected = set()
        for pointers in (CHECK.primary(self.repo, self.source, self.key),
                         release(self.before, self.key).pointers, current.pointers,
                         CHECK.primary(self.repo, change.candidate, self.key)):
            for pointer in pointers.values():
                protected.update(asset["filename"] for asset in pointer.assets)
        selector = Path(__file__).with_name("select-threatdb-prune-assets.sh")
        stale = subprocess.check_output(["bash", str(selector), str(after / "release.json"), "3",
                                         *sorted(protected)], timeout=30, text=True).splitlines()
        for name in stale:
            require(name in rolling.listing.assets and name not in protected and
                    re.fullmatch(r"(?:tirith-threatdb-(?:v2-)?[0-9]+-[0-9]+\.dat|"
                                 r"threatdb-source-(?:provenance|integrity)-[0-9]+-[0-9]+\.json)", name),
                    "unrecognized or protected prune selection")
            rolling.move(name)  # Recheck both surfaces and this exact deletion before the next.
        # Last of all, release the hold on new attempts. prepare() proved
        # these IDs were displaced by this transaction, not another writer.
        for name in (INDEX, BASELINE, MANIFEST):
            if BACKUP + name in rolling.listing.assets:
                rolling.move(BACKUP + name)

    def observe(self):
        """Best-effort independent observations, even when a mutation failed mid-request."""
        report = {"source": self.source, "generation": self.generation, "reconciliation_required": True}

        def summary(pointers):
            return {name: {"sequence": pointer.sequence, "sha256": hashlib.sha256(pointer.raw).hexdigest(),
                           "assets": [a["filename"] for a in pointer.assets]}
                    for name, pointer in pointers.items()}

        try:
            report["main"] = self.git.main()
            if report["main"] != self.git.head():
                self.git.run("fetch", "--no-tags", "--quiet", self.git.remote, REF)
            report["primary"] = summary(CHECK.primary(self.repo, report["main"], self.key))
        except PUBLICATION_ERRORS as error:
            report["primary_error"] = type(error).__name__
        try:
            listing = self.api.view()
            report["release_id"] = listing.release_id
            report["pending"] = [name for name in listing.assets if name.startswith(PENDING)]
            report["present"] = sorted(CHECK.PROTECTED & listing.assets.keys())
            # A live listing alone cannot prove which ID the failed run
            # displaced. Only the checked, post-push snapshot can do that.
            if self.v2 == "false" and (self.state / "retire.confirmed").is_file():
                receipt = self.receipt("retire")
                if receipt["main"] == receipt["candidate"]:
                    confirmed = release(self.state / "retire-post", self.key)
                    report["confirmed_main"] = receipt["candidate"]
                    report["confirmed_inventory_sha256"] = confirmed.inventory.fingerprint()
            rolling = Rolling(self.git, self.api, listing, self.source)
            report["fallback"] = summary({name: CHECK.signed_pointer(name, rolling.read(name), self.key)
                                          for name in report["present"]})
        except PUBLICATION_ERRORS as error:
            report["fallback_error"] = type(error).__name__
        return report


def workflow(step):
    env = os.environ
    require(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_REPOSITORY") == REPOSITORY and
            env.get("GITHUB_REF") == REF and env.get("GITHUB_EVENT_NAME") in ("schedule", "workflow_dispatch") and
            env.get("GITHUB_WORKFLOW_REF") == f"{REPOSITORY}/.github/workflows/threatdb.yml@{REF}",
            "requires the trusted main publication workflow")
    generation = env["GITHUB_RUN_ID"] + "-" + env["GITHUB_RUN_ATTEMPT"]
    tx = Publication(Git(Path.cwd()), GitHub(), Path(env["THREATDB_TRANSACTION_DIR"]),
                     CHECK.PUBLIC_KEY.read_bytes(), env["GITHUB_SHA"], generation, env["ENABLE_THREATDB_V2"])
    if step == "snapshot":
        tx.capture()
    elif step == "observe":
        output = Path(env["RUNNER_TEMP"]) / "threatdb-transaction-readback.json"
        output.write_bytes(VERIFY.canonical(tx.observe()) + b"\n")
    elif step in ("cold", "prune"):
        temp = Path(env["RUNNER_TEMP"])
        health = temp / "threatdb-cold-client-health.json"
        if step == "cold":
            health.write_bytes(VERIFY.canonical(tx.install_cold(tx.state / "cold")) + b"\n")
        check = tx.verify_cold if step == "cold" else tx.prune
        check(VERIFY.object_document(CHECK.read_file(temp / "threatdb-publication-verification.json", EVIDENCE_LIMIT)),
              VERIFY.object_document(CHECK.read_file(health, EVIDENCE_LIMIT)))
    else:
        tx.publish(step, int(env["BUILD_SEQUENCE"]))


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    if argv[:1] == ["workflow"]:
        parser.add_argument("step", choices=("snapshot", "manifest", "index", "retire", "cold", "prune", "observe"))
        step = parser.parse_args(argv[1:]).step
        try:
            workflow(step)
            return 0
        except PUBLICATION_ERRORS as error:
            detail = VERIFY.failure_summary(error)
            if context := getattr(error, "exchange_context", None):
                detail += f" during {context}"
            print(f"ThreatDB publication halted at {step}: {detail}; reconcile both surfaces before retrying",
                  file=sys.stderr)
            return 1
    parser.add_argument("phase", choices=("manifest", "index", "retire"))
    for name in ("source", "main", "candidate", "generation"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--sequence", required=True, type=int)
    parser.add_argument("--v2", required=True, choices=("true", "false"))
    parser.add_argument("--before", required=True, type=Path)
    parser.add_argument("--after", required=True, type=Path)
    parser.add_argument("--result", nargs=2, metavar=("STATUS", "FINAL_MAIN"))
    args = vars(parser.parse_args(argv))
    result = args.pop("result")
    try:
        change = prepare(Path.cwd(), CHECK.PUBLIC_KEY.read_bytes(), **args)
        if result:
            change.confirm(int(result[0]), result[1])
        print(json.dumps(change._asdict()))
        return 0
    except PUBLICATION_ERRORS as error:
        print(f"ThreatDB change refused: {VERIFY.failure_summary(error)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
