#!/usr/bin/env python3
"""Offline tests for the ThreatDB watcher alert contract."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import threatdb_source_pins as pins


ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT / "fixtures" / "threatdb-source-pins.json"
SPEC = importlib.util.spec_from_file_location("health", ROOT / "threatdb-source-health.py")
HEALTH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HEALTH)
OSSF, DATADOG, ECOSYSTEMS = pins.SOURCE_ORDER
NOW = "2026-09-10T00:00:00Z"
REPO = "owner/project"
REVISION = "b" * 40
YESTERDAY = "2026-09-09T00:00:00Z"
RECENT = "2026-09-09T22:00:00Z"
LATER = "2026-09-09T23:00:00Z"
FIRST_BREACH = "2026-09-02T18:32:58Z"
BASE = MANIFEST.read_bytes()
WATCH_LIST = ".github/workflows/threatdb-watch-list.yml"


def workflow_run(number, *, watcher=False, **changes):
    workflow = "threatdb-source-pins.yml" if watcher else "threatdb.yml"
    return {
        "id": number, "run_attempt": 1, "status": "completed", "conclusion": "success",
        "path": f".github/workflows/{workflow}", "event": "workflow_dispatch", "head_branch": "main",
        "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO},
        "head_sha": REVISION, "created_at": "2026-09-01T00:00:00Z", "updated_at": NOW, **changes,
    }


def is_watcher(run):
    return run["path"].partition("@")[0].endswith("source-pins.yml")


def evidence_job(run, observer="success", *, checked=None, completed=None, **changes):
    def step(name, start, end, conclusion="success"):
        return {"name": name, "status": "completed", "conclusion": conclusion, "started_at": start, "completed_at": end}

    finish = run["updated_at"]
    checked = checked or finish
    completed = completed or checked
    if is_watcher(run):
        steps = [
            step("Discover independently proven revisions", checked, completed, observer),
            step("Validate independent candidates and recompile the exact successful subset", completed, finish,
                 run["conclusion"]),
            step("Upload sanitized trial reports and any matched review pair", finish, finish),
        ]
    else:
        steps = [
            step("Observe upstream lag without adopting source pins", checked, completed, observer),
            step("Retain operational evidence", finish, finish),
        ]
    return {
        "run_id": run["id"], "run_attempt": run["run_attempt"], "status": "completed",
        "head_sha": run["head_sha"], "conclusion": run["conclusion"], "steps": steps,
        "started_at": checked, "completed_at": finish, **changes,
    }


class LocalActions:
    """The actual Actions selector reads only these local pages and immutable archives."""

    def __init__(self):
        self.runs = {}
        self.jobs = {}
        self.artifacts = {}
        self.bodies = {}
        self.calls = []
        self.unavailable = set()
        self.watch_list = [workflow_run(900, path=WATCH_LIST)]

    def add(self, run, observation=None, *, job=None, review=None, base=BASE):
        number = run["id"]
        if number not in self.runs or run["run_attempt"] > self.runs[number]["run_attempt"]:
            # Like Actions, the workflow list shows only the latest attempt.
            self.runs[number] = run
        if job is None:
            job = (evidence_job(run, "skipped") if observation is None else
                   evidence_job(run, checked=observation["checked_at"]))
        self.jobs.setdefault(number, []).append(job)
        if observation is None:
            return
        if run["head_sha"] != REVISION:
            self.bodies[f"contents/.github/threatdb-source-pins.json?ref={run['head_sha']}"] = base
        if is_watcher(run):
            name, member = "threatdb-pin-validation", "result.json"
            document = {
                "schema_version": 1, "test_only": True, "checkout": run["head_sha"],
                "baseline_sha256": hashlib.sha256(base).hexdigest(), "selected_at": observation["checked_at"],
                "finished_at": run["updated_at"], "upstream_observations": observation,
                "status": "eligible", "proposal_sources": [OSSF], "stale_sources": [OSSF], **(review or {}),
            }
        else:
            name = f"threatdb-operations-{number}-{run['run_attempt']}"
            member, document = "threatdb-upstream-observations.json", observation
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(member, json.dumps(document))
        data = stream.getvalue()
        identity = number * 100 + run["run_attempt"]
        artifact = {
            "name": name, "id": identity, "size_in_bytes": len(data), "expired": False,
            "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
            "created_at": run["updated_at"], "expires_at": "2026-09-15T00:00:00Z",
            "workflow_run": {"id": number, "head_branch": "main", "head_sha": run["head_sha"]},
        }
        self.artifacts.setdefault(number, []).append(artifact)
        self.bodies[f"actions/artifacts/{identity}/zip"] = data
        return artifact

    def pages(self):
        def page(path, key, values):
            route = "actions/" + path + ("&" if "?" in path else "?") + "per_page=100"
            self.bodies[route] = json.dumps({"total_count": len(values), key: values[:100]}).encode()

        for workflow, status in [("threatdb-source-pins.yml", "completed"), ("threatdb.yml", "completed"),
                                 ("threatdb.yml", "success")]:
            rows = [r for r in self.runs.values() if is_watcher(r) == ("pins" in workflow)
                    and (status == "completed" or r["conclusion"] == "success")]
            page(f"workflows/{workflow}/runs?branch=main&status={status}", "workflow_runs", rows)
        page("workflows/threatdb-watch-list.yml/runs?branch=main&status=success", "workflow_runs", self.watch_list)
        for number, jobs in self.jobs.items():
            page(f"runs/{number}/jobs?filter=all", "jobs", jobs)
            page(f"runs/{number}/artifacts", "artifacts", self.artifacts.get(number, []))

    def report(self):
        self.pages()

        def read(path, *, raw):
            self.calls.append(path)
            if path in self.unavailable:
                raise pins.PinError("Actions evidence request failed")
            if raw != path.startswith("contents/"):
                raise AssertionError("wrong response format")
            return self.bodies[path]

        return HEALTH.workflow_report(MANIFEST, REPO, REVISION, read, pins.parse_timestamp(NOW, "now"))


class SourceHealthTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runs = self.root / "watcher-runs.json"
        self.observations = self.root / "observation.json"
        self.history("success")
        self.rows = {}
        for name, source in pins.load_manifest(MANIFEST)["sources"].items():
            self.rows[name] = {
                "pinned_commit": source["commit"], "candidate_commit": source["commit"],
                "candidate_timestamp": source["commit_timestamp"], "ahead_by": 0,
                "review_required": False, "max_lag_hours": source["max_lag_hours"],
            }
        self.document = {"schema_version": 1, "checked_at": NOW, "sources": self.rows}

    def history(self, *conclusions):
        runs = [{"id": 100 - index, "conclusion": value} for index, value in enumerate(conclusions)]
        self.runs.write_text(json.dumps({"workflow_runs": runs}))

    def check_health(self, *options, expected=0, missing=False):
        if not missing:
            self.observations.write_text(json.dumps(self.document))
        argv = [str(MANIFEST), "--now", NOW, "--watcher-runs", str(self.runs),
                "--observations", str(self.observations), *options]
        before = {path: path.read_bytes() for path in self.root.iterdir()}
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = HEALTH.main(argv)
            except SystemExit as error:
                code = error.code
        self.assertEqual(code, expected, err.getvalue())
        self.assertEqual(before, {path: path.read_bytes() for path in self.root.iterdir()})
        if expected == 2:
            self.assertEqual(out.getvalue(), "")
            return None
        return json.loads(out.getvalue())

    def measurement(self, checked, candidate=None):
        rows = self.rows.copy()
        if candidate:
            rows[OSSF] = dict(rows[OSSF], candidate_commit="a" * 40, candidate_timestamp=candidate,
                              review_required=True, ahead_by=1)
        return dict(self.document, checked_at=checked, sources=rows)

    def test_workflow_cli_keeps_partial_evidence_on_get_timeout(self):
        api = LocalActions()
        api.add(workflow_run(1, watcher=True, updated_at=YESTERDAY))
        api.add(workflow_run(20, head_sha="c" * 40, updated_at=RECENT), self.measurement(RECENT))
        api.pages()
        manifest = self.root / HEALTH.MANIFEST_PATH
        manifest.parent.mkdir()
        manifest.write_bytes(BASE)

        def get(command, *, stdout, timeout, **options):
            self.assertEqual(command[:4], ["gh", "api", "--method", "GET"])
            path = command[-1].removeprefix(f"repos/{REPO}/")
            if path in api.unavailable:
                raise subprocess.TimeoutExpired(command, timeout)
            if path.startswith("contents/"):
                self.assertIn("Accept: application/vnd.github.raw+json", command)
            stdout.write(api.bodies[path])

        env = {"GITHUB_REPOSITORY": REPO, "GITHUB_SHA": REVISION}
        with contextlib.chdir(self.root), patch.dict(os.environ, env, clear=True), \
                patch.object(HEALTH.subprocess, "run", get), patch.object(HEALTH, "datetime", wraps=HEALTH.datetime) as clock:
            clock.now.return_value = pins.parse_timestamp(NOW, "now")
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(HEALTH.main(["--workflow"]), 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "healthy")
            api.unavailable.add("actions/workflows/threatdb.yml/runs?branch=main&status=success&per_page=100")
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(HEALTH.main(["--workflow"]), 1)
            report = json.loads(output.getvalue())
            self.assertEqual(report["collection_errors"], {"publication": "Actions workflow runs: gh timeout"})
            self.assertIsNone(report["publication_workflow"])
            self.assertEqual(report["last_observation_at"], RECENT)
            self.assertEqual(report["alerts"], [])
            os.environ["GITHUB_REPOSITORY"] = "owner/project/other"
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as invalid:
                HEALTH.main(["--workflow"])
            self.assertEqual(invalid.exception.code, 2)

    def test_failed_streams_keep_first_endpoint_stale_evidence_and_watcher_holds(self):
        api = LocalActions()
        api.add(workflow_run(1, watcher=True, conclusion="stale"))
        api.add(workflow_run(2, watcher=True, conclusion="failure"))
        stale = self.measurement("2026-09-08T11:59:59Z", FIRST_BREACH)
        stale["sources"][DATADOG] = dict(self.rows[DATADOG], candidate_commit="c" * 40,
                                          candidate_timestamp="2026-08-31T04:05:00Z", review_required=True,
                                          ahead_by=None, comparison_unavailable="github_http_422")
        api.add(workflow_run(20, updated_at=YESTERDAY), stale)
        api.add(workflow_run(21, head_sha="d" * 40), self.measurement(NOW))
        for number in (22, 23, 24):
            api.add(workflow_run(number), self.measurement(NOW))
        api.pages()
        manifest = self.root / HEALTH.MANIFEST_PATH
        manifest.parent.mkdir()
        manifest.write_bytes(BASE)

        def get(command, *, stdout, stderr, **options):
            path = command[-1].removeprefix(f"repos/{REPO}/")
            if path.startswith(("actions/runs/24/jobs?", "actions/runs/23/artifacts?")):
                # Even a usable body cannot survive a failed gh process.
                stdout.write(api.bodies[path])
                status = 403 if "/jobs?" in path else 404
                stderr.write(f"gh: private https://example.invalid/package/path token=private (HTTP {status})\n".encode())
                raise subprocess.CalledProcessError(1, command)
            if path == "actions/artifacts/2201/zip":
                stdout.write(b"x" * (pins.MAX_RESPONSE_BYTES + 1))
            elif path.startswith("contents/"):
                raise OSError("private path")
            else:
                stdout.write(api.bodies[path])

        env = {"GITHUB_REPOSITORY": REPO, "GITHUB_SHA": REVISION}
        with contextlib.chdir(self.root), patch.dict(os.environ, env, clear=True), \
             patch.object(HEALTH.subprocess, "run", get), patch.object(pins, "MAX_RESPONSE_BYTES", 8192), \
             contextlib.redirect_stderr(io.StringIO()) as stderr:
            report = HEALTH._workflow(pins.parse_timestamp(NOW, "now"))
        self.assertEqual(stderr.getvalue(), "")
        self.assertNotIn("private", json.dumps(report))
        self.assertEqual(report["collection_errors"], {
            "publisher": "Actions jobs: gh exit 1 (HTTP 403); Actions artifacts: gh exit 1 (HTTP 404); "
                         "Actions artifact archive: response exceeds byte cap; Actions reviewed manifest: gh I/O failure",
        })
        self.assertEqual(report["status"], "alert")
        self.assertEqual(report["publisher_observation"]["run_id"], 20)
        self.assertEqual(report["consecutive_watcher_failures"], 2)
        self.assertEqual(report["alerts"], [
            {"kind": "watcher_failures"}, {"kind": "stale_observation", "source": OSSF},
            {"kind": "lag_budget_exceeded", "source": OSSF},
            {"kind": "stale_observation", "source": DATADOG},
            {"kind": "stale_observation", "source": ECOSYSTEMS},
        ])
        held = report["sources"][DATADOG]
        self.assertEqual(held["observation_age_seconds"], 36 * 3600 + 1)
        self.assertEqual(held["known_upstream_lag_seconds"], 0)
        self.assertEqual(held["comparison_unavailable"], "github_http_422")
        self.assertIsNone(held["upstream_commits_ahead"])
        self.assertTrue(held["reviewed_pin_adoption_required"])
        self.assertIsNone(report["last_adoption_at"])

    def test_actions_windows_preserve_fractional_offsets_and_exact_bounds(self):
        window = {"status": "completed", "started_at": "2020-01-20T09:42:40.000-08:00",
                  "completed_at": "2020-01-20T18:42:40.125+01:00"}
        earliest = pins.parse_timestamp("2020-01-20T17:42:40Z", "start")
        latest = pins.parse_timestamp("2020-01-20T17:42:41Z", "end")
        start, end = HEALTH._window(window, earliest, latest)
        self.assertEqual(start, earliest)
        self.assertEqual((end - start).total_seconds(), 0.125)
        with self.assertRaises(pins.PinError):
            HEALTH._window(window, earliest, earliest)
        for value in ("2020-01-20T17:42:40.000", "2020-01-20T17:42:40+00:60"):
            with self.subTest(value=value), self.assertRaises(pins.PinError):
                HEALTH._window(dict(window, started_at=value), earliest, latest)

    def test_only_main_qualified_workflow_paths_supply_evidence(self):
        api = LocalActions()
        publisher = ".github/workflows/threatdb.yml"
        watcher = ".github/workflows/threatdb-source-pins.yml"
        api.add(workflow_run(20, path=publisher + "@main", updated_at=RECENT), self.measurement(RECENT))
        api.add(workflow_run(21, path=publisher + "@main-extra"), self.measurement(NOW))
        api.add(workflow_run(30, watcher=True, path=watcher + "@main"), self.measurement(LATER, FIRST_BREACH))
        api.add(workflow_run(31, watcher=True, path=watcher + "@other"), self.measurement(NOW))
        report = api.report()
        self.assertEqual(report["collection_errors"], {})
        self.assertEqual(report["publication_workflow"]["id"], 20)
        self.assertEqual(report["publisher_observation"]["run_id"], 20)
        self.assertEqual(report["sources"][OSSF]["lag_observation"]["run_id"], 30)
        self.assertEqual(report["alerts"], [{"kind": "lag_budget_exceeded", "source": OSSF}])

    def test_failed_attempt_observation_supersedes_recent_success_at_first_breach(self):
        api = LocalActions()
        api.add(workflow_run(1, watcher=True, updated_at=YESTERDAY))
        api.add(workflow_run(20, updated_at=YESTERDAY), self.measurement(YESTERDAY, "2026-09-02T17:32:57Z"))
        api.add(workflow_run(19, run_attempt=2, conclusion="failure", updated_at=LATER),
                self.measurement(RECENT, "2026-09-02T19:32:57Z"))
        api.add(workflow_run(21, conclusion="failure"))
        # Finishing later is not a later observation.
        api.add(workflow_run(22, conclusion="failure"), self.measurement(YESTERDAY))
        for number, changes in enumerate([
            {"repository": {"full_name": "other/project"}}, {"head_repository": {"full_name": "fork/project"}},
            {"head_branch": "other"}, {"path": ".github/workflows/other.yml"}, {"event": "pull_request"},
            {"status": "in_progress"}, {"run_attempt": 0},
        ], start=30):
            api.add(workflow_run(number, **changes), self.measurement(NOW))
        result = api.report()
        self.assertEqual(result["collection_errors"], {})
        self.assertEqual(result["publication_workflow"], {"id": 20, "run_attempt": 1, "updated_at": YESTERDAY})
        selected = result["publisher_observation"]
        self.assertEqual((selected["run_id"], selected["run_attempt"]), (19, 2))
        self.assertEqual(result["alerts"], [{"kind": "lag_budget_exceeded", "source": OSSF}])
        self.assertEqual(result["sources"][OSSF]["known_upstream_lag_seconds"], 49 * 3600)
        self.assertIsNone(result["last_publication_at"])

    def test_skipped_rerun_keeps_exact_earlier_attempt_and_first_breach(self):
        api = LocalActions()
        api.add(workflow_run(1, watcher=True, updated_at=YESTERDAY))
        api.add(workflow_run(20, updated_at=YESTERDAY), self.measurement(YESTERDAY))
        first = workflow_run(21, updated_at=LATER, conclusion="failure")
        artifact = api.add(first, self.measurement(RECENT, FIRST_BREACH),
                           job=evidence_job(first, checked=RECENT, completed=LATER))
        api.add(workflow_run(21, run_attempt=2, conclusion="failure"))
        result = api.report()
        self.assertEqual(result["collection_errors"], {})
        self.assertEqual(result["publisher_observation"], {
            "producer": "publisher", "run_id": 21, "run_attempt": 1, "artifact_id": artifact["id"],
            "checked_at": RECENT, "observer_completed_at": LATER,
        })
        self.assertEqual(result["alerts"], [{"kind": "lag_budget_exceeded", "source": OSSF}])
        self.assertEqual(result["sources"][OSSF]["observation_age_seconds"], 7200)
        self.assertEqual(result["publication_workflow"]["id"], 20)

    def test_empty_or_failed_watcher_history_keeps_lag_alert_and_fails_collection(self):
        for mode in ("empty", "other_branch", "unavailable"):
            with self.subTest(mode=mode):
                api = LocalActions()
                api.add(workflow_run(22), self.measurement(NOW, FIRST_BREACH))
                if mode == "other_branch":
                    api.add(workflow_run(1, watcher=True, head_branch="other"))
                if mode == "unavailable":
                    api.unavailable.add("actions/workflows/threatdb-source-pins.yml/runs?branch=main&status=completed&per_page=100")
                result = api.report()
                self.assertIn("watcher", result["collection_errors"])
                self.assertIsNone(result["consecutive_watcher_failures"])
                self.assertEqual(result["alerts"], [{"kind": "lag_budget_exceeded", "source": OSSF}])

    def test_a_watch_list_without_a_recent_refresh_is_reported(self):
        def refreshed(when):
            return [workflow_run(901, path=WATCH_LIST, updated_at=when)]

        for runs, alerts, errors in ((refreshed("2026-09-09T00:00:00Z"), [], []),
                                     (refreshed("2026-09-08T00:00:00Z"), ["stale_watch_list"], []),
                                     ([], [], ["watch_list"])):
            with self.subTest(runs=runs):
                api = LocalActions()
                api.watch_list = runs
                api.add(workflow_run(22), self.measurement(NOW))
                api.add(workflow_run(1, watcher=True))
                result = api.report()
                self.assertEqual([a["kind"] for a in result["alerts"] if a["kind"].endswith("watch_list")], alerts)
                self.assertEqual([name for name in result["collection_errors"] if name == "watch_list"], errors)
                if alerts or errors:
                    self.assertEqual(result["status"], "alert")

    def test_no_successful_publication_still_evaluates_lag_and_watcher_streak(self):
        api = LocalActions()
        for i in (2, 3):
            api.add(workflow_run(i, watcher=True, conclusion="failure"))
        api.add(workflow_run(23, conclusion="failure"), self.measurement(NOW, FIRST_BREACH))
        result = api.report()
        self.assertIsNone(result["publication_workflow"])
        self.assertIn("publication", result["collection_errors"])
        self.assertEqual(result["publisher_observation"]["run_id"], 23)
        self.assertCountEqual(result["alerts"], [
            {"kind": "watcher_failures"}, {"kind": "lag_budget_exceeded", "source": OSSF},
        ])

    def test_unavailable_publication_and_mismatched_attempt_do_not_hide_watcher_failures(self):
        failed = workflow_run(24, run_attempt=2, conclusion="failure")
        for job in (None, evidence_job(failed, run_attempt=1), evidence_job(failed, run_id=25)):
            with self.subTest(job=job):
                api = LocalActions()
                for i in (2, 3):
                    api.add(workflow_run(i, watcher=True, conclusion="failure"))
                api.add(failed, self.measurement(NOW), job=job)
                if job is None:
                    api.unavailable.add("actions/runs/24/jobs?filter=all&per_page=100")
                result = api.report()
                self.assertIsNone(result["publisher_observation"])
                self.assertEqual(result["consecutive_watcher_failures"], 2)
                self.assertCountEqual(result["alerts"], [{"kind": "watcher_failures"}] + [
                    {"kind": "missing_observation", "source": name} for name in pins.SOURCE_ORDER
                ])
                self.assertIsNone(result["sources"][OSSF]["known_upstream_lag_seconds"])

    def test_successful_manual_trial_alerts_one_second_over_without_crediting_adoption(self):
        api = LocalActions()
        api.add(workflow_run(20, updated_at=RECENT), self.measurement(RECENT, "2026-09-02T18:32:57Z"))
        api.add(workflow_run(30, watcher=True), self.measurement(LATER, FIRST_BREACH))
        result = api.report()
        self.assertEqual(result["collection_errors"], {})
        self.assertEqual(result["alerts"], [{"kind": "lag_budget_exceeded", "source": OSSF}])
        self.assertEqual(result["consecutive_watcher_failures"], 0)
        self.assertEqual(result["last_observation_at"], RECENT)
        for event in ("adoption", "publication", "validation"):
            self.assertIsNone(result[f"last_{event}_at"])
        source = result["sources"][OSSF]
        self.assertEqual(source["known_upstream_lag_seconds"], 48 * 3600 + 1)
        self.assertTrue(source["reviewed_pin_adoption_required"])
        self.assertEqual(source["observation_age_seconds"], 7200)
        self.assertEqual(source["lag_observation"]["producer"], "watcher")
        self.assertEqual(source["lag_observation"]["checked_at"], LATER)

    def test_successive_manual_attempts_use_newest_matching_row_even_when_partial(self):
        api = LocalActions()
        api.add(workflow_run(20, updated_at=YESTERDAY), self.measurement(YESTERDAY))
        first = self.measurement(RECENT)
        first["sources"][DATADOG] = dict(self.rows[DATADOG], candidate_commit="d" * 40,
                                        candidate_timestamp="2026-09-07T04:05:02Z", review_required=True,
                                        ahead_by=None, comparison_unavailable="github_http_422")
        api.add(workflow_run(30, watcher=True, updated_at=RECENT), first)
        second = self.measurement(LATER, FIRST_BREACH)
        del second["sources"][DATADOG]
        api.add(workflow_run(30, watcher=True, run_attempt=2, updated_at=LATER, conclusion="failure"),
                second, review={"status": "partial", "proposal_sources": [ECOSYSTEMS], "failed_sources": [OSSF]})
        api.add(workflow_run(31, watcher=True, conclusion="failure"))
        result = api.report()
        self.assertEqual(result["collection_errors"], {})
        self.assertEqual(result["consecutive_watcher_failures"], 2)
        self.assertCountEqual(result["alerts"], [
            {"kind": "watcher_failures"}, {"kind": "lag_budget_exceeded", "source": OSSF},
            {"kind": "lag_budget_exceeded", "source": DATADOG},
        ])
        sources = result["sources"]
        self.assertEqual(sources[OSSF]["lag_observation"]["run_attempt"], 2)
        self.assertEqual(sources[DATADOG]["lag_observation"]["run_attempt"], 1)
        self.assertIsNone(sources[DATADOG]["upstream_commits_ahead"])
        self.assertEqual(sources[DATADOG]["comparison_unavailable"], "github_http_422")

    def test_successive_manual_runs_recover_only_the_sources_measured_again(self):
        api = LocalActions()
        api.add(workflow_run(20, updated_at=YESTERDAY), self.measurement(YESTERDAY))
        earlier = self.measurement(RECENT, FIRST_BREACH)
        earlier["sources"][DATADOG] = dict(self.rows[DATADOG], candidate_commit="d" * 40,
                                          candidate_timestamp="2026-09-01T04:05:01Z", review_required=True,
                                          ahead_by=None, comparison_unavailable="github_http_422")
        api.add(workflow_run(30, watcher=True, updated_at=RECENT, conclusion="failure"), earlier,
                review={"status": "partial", "skipped_sources": [DATADOG]})
        later = self.measurement(LATER)
        del later["sources"][DATADOG]
        api.add(workflow_run(31, watcher=True), later,
                review={"status": "current", "proposal_sources": [], "stale_sources": []})
        result = api.report()
        self.assertEqual(result["collection_errors"], {})
        self.assertEqual(result["alerts"], [])
        self.assertEqual(result["status"], "degraded")
        self.assertEqual(result["consecutive_watcher_failures"], 0)
        sources = result["sources"]
        self.assertEqual(sources[OSSF]["lag_observation"]["run_id"], 31)
        self.assertEqual(sources[OSSF]["known_upstream_lag_seconds"], 0)
        self.assertEqual(sources[DATADOG]["lag_observation"]["run_id"], 30)
        self.assertIsNone(sources[DATADOG]["upstream_commits_ahead"])
        self.assertEqual(sources[DATADOG]["known_upstream_lag_seconds"], 86400)

    def test_manual_recovery_does_not_refresh_missing_or_stale_publisher_sources(self):
        api = LocalActions()
        published = self.measurement("2026-09-08T11:59:59Z")
        del published["sources"][OSSF]
        api.add(workflow_run(20, updated_at=YESTERDAY), published)
        api.add(workflow_run(30, watcher=True), self.measurement(LATER, FIRST_BREACH))
        result = api.report()
        self.assertCountEqual(result["alerts"], [
            {"kind": "missing_observation", "source": OSSF}, {"kind": "lag_budget_exceeded", "source": OSSF},
            *[{"kind": "stale_observation", "source": name} for name in (DATADOG, ECOSYSTEMS)],
        ])
        self.assertIsNone(result["sources"][OSSF]["observation_age_seconds"])
        self.assertEqual(result["sources"][ECOSYSTEMS]["observation_age_seconds"], 36 * 3600 + 1)

    def test_partial_approval_only_supersedes_the_changed_base(self):
        api = LocalActions()
        api.add(workflow_run(20, updated_at=YESTERDAY), self.measurement(YESTERDAY))
        old = json.loads(BASE)
        old["sources"][DATADOG]["commit"] = "e" * 40
        manual = self.measurement(RECENT, FIRST_BREACH)
        manual["sources"][DATADOG] = dict(self.rows[DATADOG], pinned_commit="e" * 40, candidate_commit="d" * 40,
                                         candidate_timestamp="2026-09-07T04:05:02Z", review_required=True, ahead_by=1)
        api.add(workflow_run(30, watcher=True, head_sha="c" * 40), manual, base=json.dumps(old).encode())
        result = api.report()
        self.assertEqual(result["collection_errors"], {})
        self.assertEqual(result["alerts"], [{"kind": "lag_budget_exceeded", "source": OSSF}])
        self.assertEqual(result["sources"][DATADOG]["lag_observation"]["producer"], "publisher")
        self.assertIsNone(result["last_adoption_at"])

    def test_late_trial_completion_and_untrusted_runs_do_not_replace_newer_measurements(self):
        api = LocalActions()
        api.add(workflow_run(20, updated_at=RECENT), self.measurement(RECENT, FIRST_BREACH))
        trial = workflow_run(30, watcher=True)
        api.add(trial, self.measurement(YESTERDAY), job=evidence_job(trial, checked=YESTERDAY, completed=LATER))
        api.add(workflow_run(31, watcher=True, event="pull_request"), self.measurement(LATER))
        api.add(workflow_run(32, watcher=True, head_repository={"full_name": "other/project"}), self.measurement(NOW))
        result = api.report()
        self.assertEqual(result["collection_errors"], {})
        self.assertEqual(result["alerts"], [{"kind": "lag_budget_exceeded", "source": OSSF}])
        self.assertEqual(result["sources"][OSSF]["lag_observation"]["run_id"], 20)

    def test_bad_manual_bindings_fail_collection_without_losing_valid_lag_or_streak(self):
        for fault in ("checkout", "baseline_sha256", "selected_at", "finished_at", "fractional_finish", "discovery",
                      "owner", "upload", "digest", "expired", "pin", "empty", "name"):
            with self.subTest(fault=fault):
                api = LocalActions()
                api.add(workflow_run(20, updated_at=YESTERDAY), self.measurement(YESTERDAY, FIRST_BREACH))
                api.add(workflow_run(31, watcher=True, conclusion="failure"))
                run = workflow_run(30, watcher=True, conclusion="failure", updated_at=LATER)
                document = self.measurement(RECENT)
                if fault == "pin":
                    document["sources"][OSSF] = dict(self.rows[OSSF], pinned_commit="d" * 40)
                if fault == "empty":
                    document["sources"] = {}
                job = evidence_job(run, checked=LATER if fault == "discovery" else RECENT)
                review = {"status": "failed", "proposal_sources": []}
                if fault in ("checkout", "baseline_sha256", "selected_at", "finished_at"):
                    review[fault] = {"checkout": "c" * 40, "baseline_sha256": "d" * 64,
                                     "selected_at": YESTERDAY, "finished_at": NOW}[fault]
                if fault == "fractional_finish":
                    review["finished_at"] = "2026-09-09T23:00:00.000Z"
                artifact = api.add(run, document, job=job, review=review)
                if fault == "owner":
                    artifact["workflow_run"]["id"] += 1
                if fault == "upload":
                    artifact["created_at"] = YESTERDAY
                if fault in ("digest", "expired", "name"):
                    artifact[fault] = {"digest": "sha256:" + "0" * 64, "expired": True, "name": "other"}[fault]
                result = api.report()
                self.assertIn("watcher", result["collection_errors"])
                self.assertCountEqual(result["alerts"], [
                    {"kind": "watcher_failures"}, {"kind": "lag_budget_exceeded", "source": OSSF},
                ])

    def test_empty_success_is_not_a_measurement(self):
        api = LocalActions()
        api.add(workflow_run(20, updated_at=YESTERDAY), self.measurement(YESTERDAY))
        api.add(workflow_run(30, watcher=True))
        result = api.report()
        self.assertEqual(result["consecutive_watcher_failures"], 0)
        self.assertEqual(result["status"], "alert")
        self.assertIn("watcher", result["collection_errors"])
        self.assertEqual(result["sources"][OSSF]["lag_observation"]["run_id"], 20)

    def test_history_limits_and_incomplete_pages_cannot_return_green(self):
        for truncated in (True, False):
            with self.subTest(truncated=truncated):
                api = LocalActions()
                api.add(workflow_run(20, updated_at=YESTERDAY), self.measurement(YESTERDAY))
                if truncated:
                    for attempt in range(1, 102):
                        api.add(workflow_run(30, watcher=True, run_attempt=attempt))
                else:
                    for number in range(30, 80):
                        api.add(workflow_run(number, watcher=True))
                result = api.report()
                self.assertLessEqual(len(api.calls), HEALTH.MAX_QUERIES + 6)
                self.assertIn("watcher", result["collection_errors"])
                self.assertEqual(result["status"], "alert")
                self.assertEqual(result["publisher_observation"]["run_id"], 20)
        empty = LocalActions().report()
        self.assertEqual(empty["status"], "alert")
        self.assertIsNone(empty["last_observation_at"])
        self.assertIsNone(empty["consecutive_watcher_failures"])

    def test_first_over_budget_second_and_unchanged_old_revision(self):
        # The fixture OpenSSF pin is 2026-08-31T18:32:57Z with a 48 h budget.
        self.rows[OSSF].update(candidate_commit="a" * 40, review_required=True,
                               candidate_timestamp="2026-09-02T18:32:57Z", ahead_by=3)
        result = self.check_health()
        self.assertEqual(result["status"], "healthy")
        old = result["sources"][ECOSYSTEMS]
        self.assertGreater(old["revision_age_seconds"], 720 * 3600)
        self.assertEqual(old["known_upstream_lag_seconds"], 0)
        self.assertFalse(old["reviewed_pin_adoption_required"])
        self.rows[OSSF]["candidate_timestamp"] = "2026-09-02T18:32:58Z"
        result = self.check_health(expected=1)
        self.assertEqual(result["alerts"], [{"kind": "lag_budget_exceeded", "source": OSSF}])
        self.assertEqual(result["sources"][OSSF]["known_upstream_lag_seconds"], 48 * 3600 + 1)

    def test_older_candidate_clock_does_not_replace_ancestry_evidence(self):
        row = self.rows[OSSF]
        row["candidate_timestamp"] = "2026-08-31T18:32:56Z"
        self.check_health(expected=2)  # Same SHA must have the same timestamp.
        row.update(candidate_commit="a" * 40, review_required=True)
        self.check_health(expected=2)  # A different SHA cannot have zero commits ahead.
        row["ahead_by"] = 1
        source = self.check_health()["sources"][OSSF]
        self.assertEqual(source["commit_timestamp"], "2026-08-31T18:32:57Z")
        self.assertEqual(source["known_upstream_lag_seconds"], 0)
        self.assertEqual(source["upstream_commits_ahead"], 1)
        self.assertTrue(source["reviewed_pin_adoption_required"])
        row.update(ahead_by=None, comparison_unavailable="github_http_422")
        held = self.check_health()
        self.assertEqual(held["status"], "degraded")
        self.assertIsNone(held["sources"][OSSF]["upstream_commits_ahead"])
        self.assertTrue(held["sources"][OSSF]["reviewed_pin_adoption_required"])
        self.assertIsNone(held["last_adoption_at"])

    def test_unknown_ahead_count_is_not_zero_or_an_adoption(self):
        self.rows[DATADOG].update(candidate_commit="a" * 40, review_required=True,
                                  candidate_timestamp="2026-09-01T04:05:01Z", ahead_by=None,
                                  comparison_unavailable="github_http_422")
        self.document = {"upstream_observations": self.document}
        result = self.check_health()
        self.assertEqual(result["status"], "degraded")
        self.assertIsNone(result["last_adoption_at"])
        source = result["sources"][DATADOG]
        self.assertIsNone(source["upstream_commits_ahead"])
        self.assertTrue(source["reviewed_pin_adoption_required"])
        self.assertEqual(source["known_upstream_lag_seconds"], 86400)
        self.rows[DATADOG]["candidate_timestamp"] = "2026-09-09T00:00:00Z"
        alerts = self.check_health(expected=1)["alerts"]
        self.assertEqual(alerts, [{"kind": "lag_budget_exceeded", "source": DATADOG}])
        self.rows[DATADOG]["ahead_by"] = 0
        self.check_health(expected=2)

    def test_failure_streak_breaks_only_on_success_and_does_not_double_count_runs(self):
        self.history("failure", "success", "failure")
        result = self.check_health()
        self.assertEqual(result["consecutive_watcher_failures"], 1)
        self.assertEqual(result["status"], "degraded")
        self.history("timed_out", "cancelled", "success", "failure")
        result = self.check_health(expected=1)
        self.assertEqual(result["alerts"], [{"kind": "watcher_failures"}])
        self.assertEqual(result["consecutive_watcher_failures"], 2)
        self.history("success", "failure", "failure")
        self.assertEqual(self.check_health()["consecutive_watcher_failures"], 0)
        self.history()
        self.assertIsNone(self.check_health(expected=1)["consecutive_watcher_failures"])
        self.runs.write_text(json.dumps({"workflow_runs": [{"id": 3, "conclusion": "failure"}] * 2}))
        self.check_health(expected=2)

    def test_stale_and_missing_evidence_alert_separately_even_during_watcher_failures(self):
        self.document["checked_at"] = "2026-09-09T00:00:00Z"
        result = self.check_health("--max-observation-hours", "24")
        self.assertFalse(result["alerts"])
        self.document["checked_at"] = "2026-09-08T23:59:59Z"
        del self.rows[DATADOG]
        self.rows[ECOSYSTEMS]["pinned_commit"] = "f" * 40
        self.history("failure", "failure")
        result = self.check_health("--max-observation-hours", "24", expected=1)
        self.assertCountEqual(result["alerts"], [
            {"kind": "watcher_failures"}, {"kind": "stale_observation", "source": OSSF},
            {"kind": "missing_observation", "source": DATADOG},
            {"kind": "missing_observation", "source": ECOSYSTEMS},
        ])
        for name in (DATADOG, ECOSYSTEMS):
            self.assertIsNone(result["sources"][name]["known_upstream_lag_seconds"])
            self.assertIsNone(result["sources"][name]["lag_exceeds_reviewed_budget"])

    def test_recent_publication_or_validation_never_refreshes_missing_observations(self):
        validated, adopted = "2026-09-03T10:00:00Z", "2026-09-04T11:00:00Z"
        result = self.check_health("--validated-at", validated, "--adopted-at", adopted,
                                   "--published-at", NOW, missing=True, expected=1)
        self.assertIsNone(result["last_observation_at"])
        self.assertEqual(result["last_validation_at"], validated)
        self.assertEqual(result["last_adoption_at"], adopted)
        self.assertEqual(result["last_publication_at"], NOW)
        self.assertCountEqual(result["alerts"], [
            {"kind": "missing_observation", "source": name} for name in pins.SOURCE_ORDER
        ])
        self.assertTrue(all(row["upstream_commits_ahead"] is None for row in result["sources"].values()))

    def test_future_and_malformed_evidence_is_never_healthy(self):
        self.document["checked_at"] = "2026-09-10T00:00:01Z"
        self.check_health(expected=2)
        self.document["checked_at"] = NOW
        self.rows[OSSF]["max_lag_hours"] = 720
        self.check_health(expected=2)
        self.rows[OSSF]["max_lag_hours"] = 48
        self.rows[OSSF]["ahead_by"] = False
        self.check_health(expected=2)
        self.rows[OSSF]["ahead_by"] = 0
        self.check_health("--validated-at", "2026-09-10T00:00:01Z", expected=2)
        self.runs.write_text('{"workflow_runs":[],"workflow_runs":[]}')
        self.check_health(expected=2)


if __name__ == "__main__":
    unittest.main()
