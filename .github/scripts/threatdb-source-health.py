#!/usr/bin/env python3
"""Assess ThreatDB watcher evidence offline or read retained Actions evidence with --workflow."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
from typing import Any, NamedTuple
import zipfile
import zlib

import threatdb_source_pins as pins


FAILURES = {"failure", "cancelled", "timed_out", "startup_failure", "action_required", "stale"}
MANIFEST_PATH = ".github/threatdb-source-pins.json"
PAGE_SIZE = 100
# Separate budgets: a producer with a long history cannot starve the other.
MAX_QUERIES = 36
MAX_REPORT_BYTES = 1 << 20
DEFAULT_MAX_HOURS = 36


def age_seconds(value: str, now: datetime, label: str) -> int:
    delta = now - pins.parse_timestamp(value, label)
    if delta.total_seconds() < 0:
        raise pins.PinError(f"{label} is in the future")
    return int(delta.total_seconds())


def failure_streak(document: Any, now: datetime) -> int | None:
    """Count distinct completed watcher runs, not deliveries of the same run."""
    if not isinstance(document, dict) or not isinstance(document.get("workflow_runs"), list):
        raise pins.PinError("expected GitHub workflow_runs, newest first")
    seen = set()
    previous = now
    failures = 0
    recovered = False
    for run in document["workflow_runs"]:
        if not isinstance(run, dict) or type(run.get("id")) is not int or run["id"] <= 0:
            raise pins.PinError("invalid watcher run identity")
        if run["id"] in seen:
            raise pins.PinError("duplicate watcher run")
        seen.add(run["id"])
        if "created_at" in run:
            created = pins.parse_timestamp(run["created_at"], "watcher run creation")
            if created > previous:
                raise pins.PinError("watcher runs must be newest first and not in the future")
            previous = created
        conclusion = run.get("conclusion")
        if run.get("status") in ("queued", "requested", "waiting", "pending", "in_progress") and conclusion is None:
            continue
        if run.get("status", "completed") != "completed" or not isinstance(conclusion, str):
            raise pins.PinError("missing watcher conclusion")
        if conclusion == "success":
            recovered = True
        elif conclusion in FAILURES:
            if not recovered:
                failures += 1
        elif conclusion not in ("neutral", "skipped"):
            raise pins.PinError("unknown watcher conclusion")
    return failures if failures or recovered else None


def observation_rows(document: Any, now: datetime) -> tuple[str | None, dict[str, Any]]:
    # Accept both the direct observer and the discovery/publication run report.
    if isinstance(document, dict) and "upstream_observations" in document:
        document = document["upstream_observations"]
    if document is None:
        return None, {}
    if (
        not isinstance(document, dict)
        or type(document.get("schema_version")) is not int or document["schema_version"] != 1
        or not isinstance(document.get("sources"), dict)
        or not document["sources"].keys() <= set(pins.SOURCE_ORDER)
    ):
        raise pins.PinError("invalid upstream observations")
    checked = document.get("checked_at")
    age_seconds(checked, now, "observation time")
    return checked, document["sources"]


def source_health(
    source: dict[str, Any], observation: Any, checked: str | None, now: datetime
) -> dict[str, Any]:
    pinned_age = age_seconds(source["commit_timestamp"], now, "pin timestamp")
    selection_age = age_seconds(source["selected_at"], now, "pin selection")
    result = {
        "pinned_commit": source["commit"],
        "commit_timestamp": source["commit_timestamp"],
        "selected_at": source["selected_at"],
        "max_lag_hours": source["max_lag_hours"],
        "revision_age_seconds": pinned_age,
        "last_observation_at": None,
        "observation_age_seconds": None,
        "known_upstream_lag_seconds": None,
        "upstream_commits_ahead": None,
        "comparison_unavailable": None,
        "reviewed_pin_adoption_required": None,
        "lag_exceeds_reviewed_budget": None,
    }
    if checked is None:
        return result
    if not isinstance(observation, dict):
        raise pins.PinError("malformed source observation")
    observed_age = age_seconds(checked, now, "observation time")
    if pins.object_id(observation.get("pinned_commit")) != source["commit"] or observed_age > selection_age:
        # Evidence about a superseded selection cannot measure this pin.
        return result
    changed = pins.object_id(observation.get("candidate_commit")) != source["commit"]
    candidate_age = age_seconds(observation.get("candidate_timestamp"), now, "candidate time")
    if (
        candidate_age < observed_age or (not changed and candidate_age != pinned_age)
        or observation.get("review_required") is not changed
        or type(observation.get("max_lag_hours")) is not int
        or observation["max_lag_hours"] != source["max_lag_hours"]
        or "ahead_by" not in observation
    ):
        raise pins.PinError("observation conflicts with the reviewed pin or clock")
    ahead = observation["ahead_by"]
    reason = observation.get("comparison_unavailable")
    if ahead is None:
        if not changed or reason != "github_http_422":
            raise pins.PinError("missing comparison evidence")
    elif type(ahead) is not int or ahead < 0 or (ahead > 0) != changed or reason is not None:
        raise pins.PinError("inconsistent comparison evidence")
    # Committer clocks can run backwards. Clamp only the duration, not the evidence.
    lag = max(0, pinned_age - candidate_age)
    result.update({
        "last_observation_at": checked,
        "observation_age_seconds": observed_age,
        "known_upstream_lag_seconds": lag,
        "upstream_commits_ahead": ahead,
        "comparison_unavailable": reason,
        "reviewed_pin_adoption_required": changed,
        "lag_exceeds_reviewed_budget": lag > source["max_lag_hours"] * 3600,
    })
    return result


def _measurements(manifest, document, now, *, baseline=None):
    checked, rows = observation_rows(document, now)
    matched = {}
    for name, row in rows.items():
        current = manifest["sources"][name]
        base = current if baseline is None else baseline["sources"][name]
        health = source_health(base, row, checked, now)
        if health["last_observation_at"] is None:
            if baseline is not None:
                raise pins.PinError("observation does not match the producer's reviewed base")
        elif base == current:
            # Approval of one source does not invalidate the other measurements.
            matched[name] = health
    return checked, matched


def _summary(manifest, now, failures, checked, publisher, watcher, max_hours, *,
             validated_at=None, adopted_at=None, published_at=None):
    alerts = []
    if failures is not None and failures >= 2:
        alerts.append({"kind": "watcher_failures"})
    sources = {}
    degraded = failures != 0
    for name in pins.SOURCE_ORDER:
        health = publisher.get(name) or source_health(manifest["sources"][name], None, None, now)
        age = health["observation_age_seconds"]
        if age is None:
            alerts.append({"kind": "missing_observation", "source": name})
        elif age > max_hours * 3600:
            alerts.append({"kind": "stale_observation", "source": name})
        # A manual trial can measure lag, never refresh publisher coverage.
        if name in watcher:
            newer = watcher[name]
            newer["last_observation_at"] = health["last_observation_at"]
            newer["observation_age_seconds"] = age
            health = newer
        sources[name] = health
        if health["lag_exceeds_reviewed_budget"]:
            alerts.append({"kind": "lag_budget_exceeded", "source": name})
        if health["upstream_commits_ahead"] is None:
            degraded = True

    # These events may refer to different transactions. Never derive one from
    # another, from a reviewed selection time, or from a recent database build.
    events = {
        "last_validation_at": validated_at,
        "last_adoption_at": adopted_at,
        "last_publication_at": published_at,
    }
    for label, value in events.items():
        if value is not None:
            age_seconds(value, now, label)
    return {
        "schema_version": 1,
        "checked_at": pins.format_timestamp(now),
        "status": "alert" if alerts else "degraded" if degraded else "healthy",
        "alerts": alerts,
        "consecutive_watcher_failures": failures,
        "last_observation_at": checked,
        "max_observation_hours": max_hours,
        **events,
        "sources": sources,
    }


def report(arguments: argparse.Namespace) -> dict[str, Any]:
    now = pins.parse_timestamp(arguments.now, "current time")
    manifest = pins.load_manifest(arguments.manifest)
    if not 1 <= arguments.max_observation_hours <= 8760:
        raise pins.PinError("max-observation-hours must be between 1 and 8760")
    runs = pins.parse_json(pins.read_bytes(arguments.watcher_runs), "watcher history")
    failures = failure_streak(runs, now)
    document = None
    if arguments.observations is not None:
        try:
            document = pins.parse_json(pins.read_bytes(arguments.observations), "observations")
        except FileNotFoundError:
            pass  # A missing observation artifact is itself an alert.
    checked, publisher = _measurements(manifest, document, now)
    return _summary(manifest, now, failures, checked, publisher, {}, arguments.max_observation_hours,
                    validated_at=arguments.validated_at, adopted_at=arguments.adopted_at,
                    published_at=arguments.published_at)


def _positive(value):
    return type(value) is int and 0 < value < 2**53


def _time(row, field):
    value = row.get(field)
    # Only Actions job/step windows admit fractions and numeric offsets. Keep
    # the producer's checked_at and finished_at on the strict UTC contract.
    if field in ("started_at", "completed_at") and isinstance(value, str) and re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6}Z|(?:\.\d{1,6})?[+-]\d\d:\d\d)", value, re.ASCII
    ):
        fmt = "%Y-%m-%dT%H:%M:%S.%f%z" if "." in value else "%Y-%m-%dT%H:%M:%S%z"
        try:
            return datetime.strptime(value, fmt).astimezone(timezone.utc)
        except (ValueError, OverflowError) as error:
            raise pins.PinError(f"{field} is not a valid Actions timestamp") from error
    return pins.parse_timestamp(value, field)


def _window(row, earliest, latest):
    start, end = _time(row, "started_at"), _time(row, "completed_at")
    if row.get("status") != "completed" or not earliest <= start <= end <= latest:
        raise pins.PinError("inconsistent job or step timestamps")
    return start, end


class _Attempt(NamedTuple):
    number: int
    observation: tuple[datetime, datetime]
    validation: tuple[datetime, datetime] | None
    upload: tuple[datetime, datetime]


def _attempt(run, job, watcher):
    number = job.get("run_attempt")
    if (not _positive(number) or number > run["run_attempt"] or type(job.get("run_id")) is not int
            or job["run_id"] != run["id"] or job.get("head_sha") != run["head_sha"]):
        raise pins.PinError("job does not belong to the selected run")
    if job.get("status") != "completed" or job.get("conclusion") == "skipped":
        return None
    steps = job.get("steps")
    if not isinstance(steps, list) or not all(isinstance(step, dict) for step in steps):
        raise pins.PinError("missing job steps")

    def step(name):
        matches = [item for item in steps if item.get("name") == name]
        if len(matches) > 1:
            raise pins.PinError("ambiguous producer step")
        return matches[0] if matches else {}

    observe = step("Discover independently proven revisions" if watcher
                   else "Observe upstream lag without adopting source pins")
    retain = step("Upload sanitized trial reports and any matched review pair" if watcher
                  else "Retain operational evidence")
    if observe.get("conclusion") != "success" or retain.get("conclusion") != "success":
        return None
    start, end = _window(job, _time(run, "created_at"), _time(run, "updated_at"))
    observation = _window(observe, start, end)
    validation = None
    if watcher:
        trial = step("Validate independent candidates and recompile the exact successful subset")
        if trial.get("conclusion") not in ("success", "failure"):
            raise pins.PinError("missing completed trial")
        validation = _window(trial, observation[1], end)
    return _Attempt(number, observation, validation, _window(retain, (validation or observation)[1], end))


def _member(data, name):
    # Never extract a review pair, checkout, or path supplied by an archive.
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = [entry for entry in archive.infolist() if entry.filename == name]
            if len(entries) != 1:
                raise pins.PinError("missing or ambiguous evidence file")
            entry = entries[0]
            if (not 0 < entry.file_size <= MAX_REPORT_BYTES or stat.S_ISLNK(entry.external_attr >> 16)
                    or entry.flag_bits & 1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)):
                raise pins.PinError("invalid evidence file")
            return pins.parse_json(archive.read(entry), "retained observations")
    except (zipfile.BadZipFile, OSError, EOFError, NotImplementedError, UnicodeError, zlib.error) as error:
        raise pins.PinError("invalid evidence archive") from error


def _base(data):
    return pins.validate_manifest(pins.parse_json(data, "reviewed base")), hashlib.sha256(data).hexdigest()


class _RequestFailure(pins.PinError):
    """A locally classified failure, safe to report without gh output."""


class _History:
    """Select evidence from bounded Actions responses. Only the workflow supplies a remote reader."""

    def __init__(self, repository, read, now, bases, *, watcher=False, workflow="threatdb.yml"):
        self.repository = repository
        self.read = read
        self.now = now
        self.bases = bases
        self.watcher = watcher
        self.workflow = "threatdb-source-pins.yml" if watcher else workflow
        self.retained_since = now - timedelta(days=7 if watcher else 30)
        self.remaining = MAX_QUERIES
        self.errors: list[str] = []

    def record_error(self, error):
        # Keep the first failure even if later attempts also fail or exhaust
        # the query budget. Repeated failures need only one diagnostic.
        message = str(error)
        if message not in self.errors:
            self.errors.append(message)

    def _get(self, endpoint, label, *, raw=False):
        if not self.remaining:
            raise pins.PinError(f"{label}: history query budget exhausted")
        self.remaining -= 1
        try:
            data = self.read(endpoint, raw=raw)
        except pins.PinError as error:
            reason = str(error) if isinstance(error, _RequestFailure) else "request failed"
            raise pins.PinError(f"{label}: {reason}") from error
        if not data:
            raise pins.PinError(f"{label}: empty response")
        if len(data) > pins.MAX_RESPONSE_BYTES:
            raise pins.PinError(f"{label}: response exceeds byte cap")
        return data

    def _page(self, endpoint, key):
        sep = "&" if "?" in endpoint else "?"
        label = "Actions " + key.replace("_", " ")
        data = self._get(f"actions/{endpoint}{sep}per_page={PAGE_SIZE}", label)
        page = pins.parse_json(data, label)
        rows = page.get(key) if isinstance(page, dict) else None
        if (not isinstance(rows, list) or len(rows) > PAGE_SIZE or not all(isinstance(row, dict) for row in rows)
                or type(page.get("total_count")) is not int or page["total_count"] < len(rows)):
            raise pins.PinError(f"{label}: invalid page")
        if page["total_count"] > len(rows):
            # Reruns keep their original creation date and can start up to 30
            # days later. Never claim complete history across a clipped window.
            if (key != "workflow_runs" or len(rows) != PAGE_SIZE or
                    min(_time(row, "created_at") for row in rows) > self.retained_since - timedelta(days=31)):
                raise pins.PinError(f"{label}: history exceeds the bounded page")
        return rows

    def runs(self, status):
        rows = self._page(f"workflows/{self.workflow}/runs?branch=main&status={status}", "workflow_runs")
        trusted = {}
        path = f".github/workflows/{self.workflow}"
        paths = (path, path + "@main")
        for row in rows:
            if (row.get("path") not in paths or row.get("head_branch") != "main"
                    or not all(isinstance(row.get(key), dict) and row[key].get("full_name") == self.repository
                               for key in ("repository", "head_repository"))
                    or row.get("event") not in ("schedule", "workflow_dispatch") or row.get("status") != "completed"
                    or (status == "success" and row.get("conclusion") != "success")
                    or not _positive(row.get("id")) or not _positive(row.get("run_attempt"))):
                continue
            pins.object_id(row.get("head_sha"))
            if row["id"] in trusted or not _time(row, "created_at") <= _time(row, "updated_at") <= self.now:
                raise pins.PinError("duplicate run or inconsistent run times")
            trusted[row["id"]] = row
        if not trusted:
            raise pins.PinError("no trusted completed runs")
        return sorted(trusted.values(), key=lambda r: (r["updated_at"], r["id"]), reverse=True)

    def _artifact(self, run, attempt, artifacts):
        name = ("threatdb-pin-validation" if self.watcher
                else f"threatdb-operations-{run['id']}-{attempt.number}")
        # The watcher's name is shared by reruns. Bind creation to the exact
        # successful upload step, then download by immutable ID, never by name.
        matches = [a for a in artifacts if a.get("name") == name and
                   attempt.upload[0] <= _time(a, "created_at") <= attempt.upload[1]]
        if len(matches) != 1:
            raise pins.PinError("missing or ambiguous retained artifact")
        artifact = matches[0]
        owner = artifact.get("workflow_run")
        if (not isinstance(owner, dict) or type(owner.get("id")) is not int or owner["id"] != run["id"]
                or owner.get("head_branch") != "main" or owner.get("head_sha") != run["head_sha"]
                or not _positive(artifact.get("id")) or not _positive(artifact.get("size_in_bytes"))
                or artifact["size_in_bytes"] > pins.MAX_RESPONSE_BYTES or artifact.get("expired") is not False
                or _time(artifact, "expires_at") <= self.now):
            raise pins.PinError("expired or mismatched retained artifact")
        data = self._get(f"actions/artifacts/{artifact['id']}/zip", "Actions artifact archive")
        if len(data) != artifact["size_in_bytes"] or artifact.get("digest") != "sha256:" + hashlib.sha256(data).hexdigest():
            raise pins.PinError("incomplete or conflicting artifact bytes")
        member = "result.json" if self.watcher else "threatdb-upstream-observations.json"
        return artifact["id"], _member(data, member)

    def _sample(self, run, attempt, artifacts, manifest):
        artifact, document = self._artifact(run, attempt, artifacts)
        sha = run["head_sha"]
        if sha not in self.bases:
            self.bases[sha] = _base(self._get(
                f"contents/{MANIFEST_PATH}?ref={sha}", "Actions reviewed manifest", raw=True
            ))
        baseline, digest = self.bases[sha]
        if self.watcher:
            if (not isinstance(document, dict) or type(document.get("schema_version")) is not int
                    or document["schema_version"] != 1 or document.get("test_only") is not True
                    or document.get("checkout") != sha or document.get("baseline_sha256") != digest
                    or not attempt.validation[0] <= _time(document, "finished_at") <= attempt.validation[1]):
                raise pins.PinError("trial does not match the reviewed checkout or validation window")
            observation = document.get("upstream_observations")
        else:
            observation = document
        if (not isinstance(observation, dict) or "upstream_observations" in observation or not observation.get("sources")
                or not attempt.observation[0] <= _time(observation, "checked_at") <= attempt.observation[1]
                or (self.watcher and document.get("selected_at") != observation["checked_at"])):
            raise pins.PinError("missing observation or mismatched discovery time")
        checked, rows = _measurements(manifest, observation, self.now, baseline=baseline)
        origin = {
            "producer": "watcher" if self.watcher else "publisher", "run_id": run["id"],
            "run_attempt": attempt.number, "artifact_id": artifact, "checked_at": checked,
            "observer_completed_at": pins.format_timestamp(attempt.observation[1]),
        }
        for row in rows.values():
            row["lag_observation"] = origin
        return origin, rows

    def observations(self, runs, manifest, publisher):
        # updated_at is only an upper bound, not an observation. For lag, an
        # older manual result may still be newest for a source omitted later.
        newest = {name: row["last_observation_at"] for name, row in publisher.items()}
        selected, rows = None, {}
        cutoff = min(newest.values()) if len(newest) == len(pins.SOURCE_ORDER) else ""
        for run in runs:
            if _time(run, "updated_at") < self.retained_since or run["updated_at"] <= cutoff:
                break
            try:
                path = f"runs/{run['id']}"
                jobs = self._page(f"{path}/jobs?filter=all", "jobs")
                attempts = [_attempt(run, job, self.watcher) for job in jobs]
                if run.get("conclusion") == "success" and not any(a and a.number == run["run_attempt"] for a in attempts):
                    self.record_error("Actions jobs: successful run missing its observer or retention step")
                retained = [a for a in attempts if a and a.upload[1] >= self.retained_since
                            and pins.format_timestamp(a.observation[1]) > cutoff]
                if not retained:
                    continue
                if len({a.number for a in retained}) != len(retained):
                    raise pins.PinError("duplicate observation attempt")
                artifacts = self._page(f"{path}/artifacts", "artifacts")
            except pins.PinError as error:
                self.record_error(error)
                if not self.remaining:
                    break
                continue
            for attempt in sorted(retained, key=lambda a: (a.observation[1], a.number), reverse=True):
                if pins.format_timestamp(attempt.observation[1]) <= cutoff:
                    break
                try:
                    origin, sample = self._sample(run, attempt, artifacts, manifest)
                except pins.PinError as error:
                    self.record_error(error)
                    continue
                if not self.watcher:
                    if not selected or origin["observer_completed_at"] > cutoff:
                        selected, rows = origin, sample
                        cutoff = origin["observer_completed_at"]
                    break
                for name, row in sample.items():
                    if origin["checked_at"] > newest.get(name, ""):
                        newest[name] = origin["checked_at"]
                        rows[name] = row
                if len(newest) == len(pins.SOURCE_ORDER):
                    cutoff = min(newest.values())
        return selected, rows


def workflow_report(path, repository, revision, read, now):
    """Keep publication, observation, manual measurements and watchdog failures independent."""
    manifest, digest = _base(pins.read_bytes(path))
    bases = {pins.object_id(revision): (manifest, digest)}
    publisher = _History(repository, read, now, bases, watcher=False)
    watcher = _History(repository, read, now, bases, watcher=True)
    errors = {}
    publication = None
    try:
        run = publisher.runs("success")[0]
        publication = {key: run[key] for key in ("id", "run_attempt", "updated_at")}
    except pins.PinError as error:
        errors["publication"] = str(error)
    selected, published = None, {}
    try:
        selected, published = publisher.observations(publisher.runs("completed"), manifest, {})
    except pins.PinError as error:
        publisher.record_error(error)
    if publisher.errors or not selected:
        errors["publisher"] = "; ".join(publisher.errors) or "no retained publisher observation"
    failures, manual = None, {}
    try:
        runs = watcher.runs("completed")
        _, manual = watcher.observations(runs, manifest, published)
        by_creation = sorted(runs, key=lambda r: (r["created_at"], r["id"]), reverse=True)
        failures = failure_streak({"workflow_runs": by_creation}, now)
    except pins.PinError as error:
        watcher.record_error(error)
    if watcher.errors or failures is None:
        errors["watcher"] = "; ".join(watcher.errors) or "no conclusive watcher history"
    result = _summary(manifest, now, failures, selected and selected["checked_at"], published, manual,
                      DEFAULT_MAX_HOURS)
    # The job for the warn-only list keeps no evidence. Its own result is the signal.
    watch_list = _History(repository, read, now, bases, workflow="threatdb-watch-list.yml")
    try:
        by_creation = sorted(watch_list.runs("completed"), key=lambda r: (r["created_at"], r["id"]), reverse=True)
        if (failure_streak({"workflow_runs": by_creation}, now) or 0) >= 2:
            result["alerts"].append({"kind": "watch_list_failures"})
            result["status"] = "alert"
    except pins.PinError as error:
        errors["watch_list"] = str(error)
    result.update(publication_workflow=publication, publisher_observation=selected, collection_errors=errors)
    if errors:
        result["status"] = "alert"
    return result


def _workflow(now):
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repository) or repository.endswith(("/.", "/..")):
        raise pins.PinError("invalid GITHUB_REPOSITORY")

    # Only _History constructs endpoints, from fixed paths and validated IDs.
    def read(endpoint, *, raw):
        command = ["gh", "api", "--method", "GET"]
        if raw:
            command.extend(["-H", "Accept: application/vnd.github.raw+json"])
        try:
            with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as diagnostics:
                try:
                    subprocess.run([*command, f"repos/{repository}/{endpoint}"], timeout=7, check=True,
                                   stdin=subprocess.DEVNULL, stdout=output, stderr=diagnostics)
                except subprocess.CalledProcessError as error:
                    # Never forward stderr, the command, or a partial body. Only
                    # recognize gh's numeric HTTP status in a bounded prefix.
                    diagnostics.seek(0)
                    status = re.search(rb"^gh: [^\r\n]*\(HTTP ([45][0-9]{2})\)\r?$",
                                       diagnostics.read(4096), re.MULTILINE)
                    reason = f"gh exit {error.returncode}"
                    if status:
                        reason += f" (HTTP {int(status[1])})"
                    raise _RequestFailure(reason) from error
                output.seek(0)
                return output.read(pins.MAX_RESPONSE_BYTES + 1)
        except subprocess.TimeoutExpired as error:
            raise _RequestFailure("gh timeout") from error
        except OSError as error:
            raise _RequestFailure("gh I/O failure") from error
        except subprocess.SubprocessError as error:
            raise _RequestFailure("gh request failed") from error

    return workflow_report(Path(MANIFEST_PATH), repository, os.environ.get("GITHUB_SHA"), read, now)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    workflow = argv == ["--workflow"]
    now = datetime.now(timezone.utc)
    parser = argparse.ArgumentParser(description=__doc__, epilog="Use --workflow alone in the source health job.")
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--observations", type=Path, help="observer JSON or operational report")
    parser.add_argument("--watcher-runs", type=Path, required=True, help="GitHub workflow_runs, newest first")
    parser.add_argument("--max-observation-hours", type=int, default=DEFAULT_MAX_HOURS)
    parser.add_argument("--now", default=pins.format_timestamp(now))
    for event in ("validated", "adopted", "published"):
        parser.add_argument(f"--{event}-at", help="explicit event time (UTC, second precision)")
    try:
        result = _workflow(now) if workflow else report(parser.parse_args(argv))
    except (pins.PinError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2 if workflow else None, sort_keys=True))
    return int(result["status"] == "alert" or result["consecutive_watcher_failures"] is None)


if __name__ == "__main__":
    raise SystemExit(main())
