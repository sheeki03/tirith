#!/usr/bin/env python3
"""Deterministic tests for the ThreatDB source-pin watcher."""

from __future__ import annotations

import contextlib
import copy
import hashlib
from http.client import IncompleteRead
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import call, patch
import urllib.error
import ssl


SCRIPT_DIR = Path(__file__).resolve().parent
MANIFEST = SCRIPT_DIR / "fixtures" / "threatdb-source-pins.json"
SPEC = importlib.util.spec_from_file_location(
    "threatdb_source_pins", SCRIPT_DIR / "threatdb_source_pins.py"
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load threatdb_source_pins.py")
PINS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PINS)


def commit(sha: str, timestamp: str, subject: str) -> dict[str, object]:
    return {
        "sha": sha,
        "commit": {
            "committer": {"date": timestamp},
            "message": subject,
        },
    }


class InterruptedResponse(io.BytesIO):
    """Deliver a valid JSON prefix, then fail instead of signalling EOF."""

    status = 200
    tail = b"private stream detail"

    def read1(self, size):
        chunk = super().read1(size)
        if not chunk:
            raise IncompleteRead(self.tail, 1)
        return chunk


class ThreatDbSourcePinsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest = PINS.load_manifest(MANIFEST)
        self.old_ossf = self.manifest["sources"]["ossf_malicious_packages"]["commit"]
        self.old_datadog = self.manifest["sources"][
            "datadog_malicious_software_packages"
        ]["commit"]
        self.typosquat = self.manifest["sources"]["ecosystems_typosquatting_dataset"][
            "commit"
        ]
        self.typosquat_timestamp = self.manifest["sources"][
            "ecosystems_typosquatting_dataset"
        ]["commit_timestamp"]
        self.new_ossf = "a" * 40
        self.transient_ossf = "b" * 40
        self.new_datadog = "c" * 40
        self.fixture = {
            "commits": {
                "ossf/malicious-packages": [
                    commit(
                        self.transient_ossf,
                        "2026-09-01T01:10:00Z",
                        "Ingest OSV - Cloud Storage",
                    ),
                    commit(self.new_ossf, "2026-09-01T01:08:00Z", "Assign IDs"),
                ],
                "DataDog/malicious-software-packages-dataset": [
                    commit(self.new_datadog, "2026-09-01T00:30:00Z", "Sync manifests")
                ],
                "ecosyste-ms/typosquatting-dataset": [
                    commit(
                        self.typosquat,
                        self.typosquat_timestamp,
                        "Add tools and API information",
                    )
                ],
            },
            "comparisons": {
                (f"ossf/malicious-packages:{self.old_ossf}...{self.new_ossf}"): {
                    "status": "ahead",
                    "ahead_by": 4,
                    "total_commits": 4,
                    "files": [
                        {"status": "added", "filename": "osv/malicious/npm/a.json"},
                        {"status": "modified", "filename": "config/config.toml"},
                    ],
                },
                (
                    "DataDog/malicious-software-packages-dataset:"
                    f"{self.old_datadog}...{self.new_datadog}"
                ): {
                    "status": "ahead",
                    "ahead_by": 2,
                    "total_commits": 2,
                    "files": [
                        {"status": "modified", "filename": "samples/npm/manifest.json"}
                    ],
                },
            },
        }

    def fixture_client(self, directory: Path):
        fixture_path = directory / "api.json"
        fixture_path.write_text(json.dumps(self.fixture), encoding="utf-8")
        return PINS.FixtureClient(fixture_path)

    def datadog_compare_answers(self, status: int) -> None:
        key = (
            "DataDog/malicious-software-packages-dataset:"
            f"{self.old_datadog}...{self.new_datadog}"
        )
        self.fixture["comparisons"][key] = {"http_status": status}

    def run_cli(self, directory: Path, *arguments: str, now: str = "2026-09-01T02:00:00Z") -> tuple[int, str]:
        fixture_path = directory / "api.json"
        fixture_path.write_text(json.dumps(self.fixture), encoding="utf-8")
        argv = ["threatdb_source_pins.py", *arguments]
        if arguments[0] != "combine":
            argv.extend(["--api-fixture", str(fixture_path), "--now", now])
        stderr = io.StringIO()
        stdout = io.StringIO()
        with patch.object(PINS.sys, "argv", argv), contextlib.redirect_stderr(
            stderr
        ), contextlib.redirect_stdout(stdout):
            try:
                code = PINS.main()
            except SystemExit as error:
                code = error.code
        self.last_stdout = stdout.getvalue()
        return code, stderr.getvalue()

    def test_manifest_resolves_exact_required_sources(self) -> None:
        self.assertEqual(set(self.manifest["sources"]), set(PINS.SOURCE_ORDER))
        for source_name in PINS.SOURCE_ORDER:
            source = self.manifest["sources"][source_name]
            self.assertRegex(source["commit"], r"^[0-9a-f]{40}$")

    def test_production_manifest_is_valid_independently_of_fixture_revisions(self) -> None:
        PINS.load_manifest(SCRIPT_DIR.parent / "threatdb-source-pins.json")

    def test_update_skips_transient_ossf_ingestion_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            client = self.fixture_client(Path(temporary))
            changed, changes = PINS.update_pins(
                self.manifest, client, "2026-09-01T02:00:00Z"
            )
            self.assertTrue(changed)
            self.assertEqual(
                self.manifest["sources"]["ossf_malicious_packages"]["commit"],
                self.new_ossf,
            )
            self.assertNotEqual(
                self.manifest["sources"]["ossf_malicious_packages"]["commit"],
                self.transient_ossf,
            )
            self.assertEqual(
                self.manifest["sources"]["datadog_malicious_software_packages"][
                    "commit"
                ],
                self.new_datadog,
            )
            self.assertEqual(
                [item["source"] for item in changes if item["changed"]],
                [
                    "ossf_malicious_packages",
                    "datadog_malicious_software_packages",
                ],
            )
            report = PINS.render_report("2026-09-01T02:00:00Z", changes)
            self.assertIn("osv", report)
            self.assertIn("samples", report)
            self.assertIn("Do not auto-merge", report)

            changed_again, _ = PINS.update_pins(
                self.manifest, client, "2026-09-01T02:05:00Z"
            )
            self.assertFalse(changed_again)

    def test_ossf_assign_ids_discovery_paginates_past_transient_commits(self) -> None:
        transient_page = [
            commit(
                f"{index + 1:040x}",
                "2026-09-01T01:10:00Z",
                "Ingest OSV - Cloud Storage",
            )
            for index in range(PINS.COMMITS_PER_PAGE)
        ]
        self.fixture["commits"]["ossf/malicious-packages"] = {
            "1": transient_page,
            "2": [commit(self.new_ossf, "2026-09-01T01:08:00Z", "Assign IDs")],
        }

        with tempfile.TemporaryDirectory() as temporary:
            client = self.fixture_client(Path(temporary))
            candidate = PINS.discover_candidate(
                self.manifest["sources"]["ossf_malicious_packages"], client
            )

        self.assertEqual(candidate["commit"], self.new_ossf)
        self.assertEqual(candidate["subject"], "Assign IDs")

    def test_ossf_rejects_overlapping_pages_even_if_an_assign_boundary_follows(self):
        first = [
            commit(f"{index + 1:040x}", "2026-09-01T01:10:00Z", "Transient")
            for index in range(PINS.COMMITS_PER_PAGE)
        ]
        self.fixture["commits"]["ossf/malicious-packages"] = {
            "1": first,
            "2": [first[-1], commit(self.new_ossf, "2026-09-01T01:08:00Z", "Assign IDs")],
        }
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(PINS.PinError, "duplicate commit"):
                PINS.discover_candidate(
                    self.manifest["sources"][PINS.SOURCE_ORDER[0]],
                    self.fixture_client(Path(temporary)),
                )

    def test_manifest_rejects_unreviewed_repository_and_bad_metadata(self) -> None:
        wrong_repository = copy.deepcopy(self.manifest)
        wrong_repository["sources"]["ossf_malicious_packages"]["repository"] = (
            "attacker/malicious-packages"
        )
        with self.assertRaises(PINS.PinError):
            PINS.validate_manifest(wrong_repository)

        bad_commit = copy.deepcopy(self.manifest)
        bad_commit["sources"]["ossf_malicious_packages"]["commit"] = "A" * 40
        with self.assertRaises(PINS.PinError):
            PINS.validate_manifest(bad_commit)

        selected_too_early = copy.deepcopy(self.manifest)
        selected_too_early["sources"]["ossf_malicious_packages"]["selected_at"] = (
            "2020-01-01T00:00:00Z"
        )
        with self.assertRaises(PINS.PinError):
            PINS.validate_manifest(selected_too_early)

    def test_comparison_must_be_strictly_ahead(self) -> None:
        with self.assertRaises(PINS.PinError):
            PINS.summarize_comparison(
                "ossf/malicious-packages",
                self.old_ossf,
                self.new_ossf,
                {"status": "diverged", "ahead_by": 1, "total_commits": 1, "files": []},
            )

    def test_compare_suffix_must_be_unique_and_end_at_the_exact_head(self):
        repo = "ossf/malicious-packages"
        metadata = {
            "status": "ahead", "ahead_by": 2700, "total_commits": 2700,
            "files": [{"status": "modified", "filename": "samples/range.json"}],
            "commits": [{"sha": "e" * 40}, {"sha": self.new_ossf}],
        }
        summary = PINS.summarize_comparison(repo, self.old_ossf, self.new_ossf, metadata)
        self.assertEqual(summary["ahead_by"], 2700)
        for override in (
            {"commits": metadata["commits"] * 2},
            {"commits": [{"sha": self.old_ossf}, {"sha": self.new_ossf}]},
            {"commits": list(reversed(metadata["commits"]))},
            {"files": metadata["files"] * 2},
        ):
            with self.subTest(override=override), self.assertRaises(PINS.PinError):
                PINS.summarize_comparison(repo, self.old_ossf, self.new_ossf, metadata | override)

    def test_observation_does_not_adopt_pins_and_old_unchanged_is_current(self) -> None:
        original = copy.deepcopy(self.manifest)
        with tempfile.TemporaryDirectory() as temporary:
            client = self.fixture_client(Path(temporary))
            _, changes = PINS.update_pins(copy.deepcopy(self.manifest), client, "2026-09-01T02:00:00Z")
        document = PINS.observation_document("2026-09-01T02:00:00Z", changes)
        self.assertEqual(self.manifest, original)
        old = document["sources"]["ecosystems_typosquatting_dataset"]
        self.assertFalse(old["review_required"])
        self.assertEqual(old["ahead_by"], 0)
        pending = document["sources"]["ossf_malicious_packages"]
        self.assertTrue(pending["review_required"])
        self.assertEqual(pending["pinned_commit"], self.old_ossf)

    def test_earlier_descendant_keeps_its_timestamp_and_zero_lag_through_replay(self):
        datadog = PINS.SOURCE_ORDER[1]
        repo = self.manifest["sources"][datadog]["repository"]
        earlier = "2026-08-31T04:04:01Z"  # One minute before the pinned commit.
        self.fixture["commits"][repo] = [commit(self.new_datadog, earlier, "Sync manifests")]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "observations.json"
            code, error = self.run_cli(root, "observe", str(MANIFEST), "--result", str(path))
            self.assertEqual(code, 0, error)
            observed = json.loads(path.read_bytes())["sources"][datadog]
            self.assertEqual(observed["candidate_timestamp"], earlier)
            self.assertEqual(observed["ahead_by"], 2)
            self.assertTrue(observed["review_required"])

            # The same revision proved by parent edges after a 422 must agree
            # with the direct comparison and survive independent bundle replay.
            self.git_fixture()
            _, result = self.candidates(root, "--git-fallback")
            self.assertEqual(result["upstream_observations"]["sources"][datadog], observed)
            row = result["assessments"][datadog]
            self.assertEqual(row["lag_hours"], 0)
            self.assertFalse(row["stale"])
            code, error = self.combine(root, datadog)
            self.assertEqual(code, 0, error)
            pin = PINS.load_manifest(root / "combined.json")["sources"][datadog]
            self.assertEqual((pin["commit"], pin["commit_timestamp"]), (self.new_datadog, earlier))

    def test_observe_rejects_changed_dates_for_same_sha_and_future_candidates(self):
        repo = self.manifest["sources"][PINS.SOURCE_ORDER[1]]["repository"]
        for sha, timestamp in (
            (self.old_datadog, "2026-08-31T04:04:01Z"),
            (self.old_datadog, "2026-09-01T00:30:00Z"),
            (self.new_datadog, "2026-09-01T02:00:01Z"),
        ):
            with self.subTest(timestamp=timestamp), tempfile.TemporaryDirectory() as temporary:
                self.fixture["commits"][repo] = [commit(sha, timestamp, "Sync manifests")]
                root = Path(temporary)
                path = root / "observations.json"
                code, _ = self.run_cli(root, "observe", str(MANIFEST), "--result", str(path))
                self.assertEqual(code, 2)
                self.assertFalse(path.exists())

    def test_observe_records_a_compare_github_cannot_generate_and_exits_zero(self) -> None:
        self.datadog_compare_answers(422)
        # CI itself runs under Actions; outside it no annotation is printed.
        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            PINS.os.environ, {"GITHUB_ACTIONS": "false"}
        ):
            directory = Path(temporary)
            result = directory / "observations.json"
            code, stderr = self.run_cli(
                directory, "observe", str(MANIFEST), "--result", str(result)
            )
            self.assertEqual(code, 0, stderr)
            document = json.loads(result.read_text(encoding="utf-8"))
        datadog = document["sources"]["datadog_malicious_software_packages"]
        self.assertIsNone(datadog["ahead_by"])
        self.assertEqual(datadog["comparison_unavailable"], "github_http_422")
        self.assertTrue(datadog["review_required"])
        self.assertEqual(datadog["pinned_commit"], self.old_datadog)
        self.assertEqual(datadog["candidate_commit"], self.new_datadog)
        self.assertEqual(datadog["candidate_timestamp"], "2026-09-01T00:30:00Z")
        ossf = document["sources"]["ossf_malicious_packages"]
        self.assertEqual(ossf["ahead_by"], 4)
        self.assertNotIn("comparison_unavailable", ossf)
        self.assertIn("datadog_malicious_software_packages", stderr)
        self.assertIn("HTTP 422", stderr)
        self.assertNotIn("::warning", self.last_stdout)

    def test_report_keeps_staleness_visible_for_a_skipped_source(self) -> None:
        item = {
            "candidate": {
                "commit": "b" * 40,
                "commit_timestamp": "2026-10-15T08:38:07Z",
                "subject": "update",
            },
            "comparison_unavailable": "github_http_422",
            "lag_hours": 816.0,
            "max_lag_hours": 168,
            "old_commit": "a" * 40,
            "policy": "latest_successful_upstream_commit",
            "proposed": False,
            "repository": "DataDog/malicious-software-packages-dataset",
            "source": "datadog_malicious_software_packages",
            "stale": True,
        }
        rendered = PINS.render_report("2026-10-16T00:00:00Z", [item])
        self.assertIn(
            "| datadog_malicious_software_packages | skipped (stale) |", rendered
        )

    def test_actions_runs_annotate_a_source_github_cannot_compare(self) -> None:
        self.datadog_compare_answers(422)
        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            PINS.os.environ, {"GITHUB_ACTIONS": "true"}
        ):
            directory = Path(temporary)
            result = directory / "observations.json"
            code, stderr = self.run_cli(
                directory, "observe", str(MANIFEST), "--result", str(result)
            )
        self.assertEqual(code, 0, stderr)
        annotations = [
            line for line in self.last_stdout.splitlines() if line.startswith("::warning")
        ]
        self.assertEqual(len(annotations), 1, self.last_stdout)
        self.assertTrue(
            annotations[0].startswith("::warning title=ThreatDB source pin not updated::")
        )
        self.assertIn("datadog_malicious_software_packages", annotations[0])
        self.assertIn("HTTP 422", annotations[0])

    def test_watcher_skips_an_uncomparable_source_and_proposes_the_rest(self) -> None:
        self.datadog_compare_answers(422)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            manifest = directory / "pins.json"
            shutil.copy(MANIFEST, manifest)
            report = directory / "report.md"
            result = directory / "result.json"
            code, stderr = self.run_cli(
                directory, "update", str(manifest),
                "--report", str(report), "--result", str(result),
            )
            self.assertEqual(code, 0, stderr)
            proposed = PINS.load_manifest(manifest)["sources"]
            outcome = json.loads(result.read_text(encoding="utf-8"))
            rendered = report.read_text(encoding="utf-8")
        self.assertEqual(proposed["ossf_malicious_packages"]["commit"], self.new_ossf)
        self.assertEqual(
            proposed["datadog_malicious_software_packages"],
            self.manifest["sources"]["datadog_malicious_software_packages"],
        )
        self.assertTrue(outcome["changed"])
        self.assertEqual(outcome["changed_sources"], ["ossf_malicious_packages"])
        self.assertEqual(
            outcome["skipped_sources"], ["datadog_malicious_software_packages"]
        )
        self.assertIn("| datadog_malicious_software_packages | skipped |", rendered)
        self.assertIn("not proposed", rendered)
        self.assertIn("github_http_422", rendered)

    def test_watcher_writes_nothing_when_the_only_moved_source_is_uncomparable(self) -> None:
        self.datadog_compare_answers(422)
        self.fixture["commits"]["ossf/malicious-packages"] = [
            commit(
                self.old_ossf,
                self.manifest["sources"]["ossf_malicious_packages"]["commit_timestamp"],
                "Assign IDs",
            )
        ]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            manifest = directory / "pins.json"
            shutil.copy(MANIFEST, manifest)
            result = directory / "result.json"
            code, stderr = self.run_cli(
                directory, "update", str(manifest),
                "--report", str(directory / "report.md"), "--result", str(result),
            )
            self.assertEqual(code, 0, stderr)
            self.assertEqual(manifest.read_bytes(), MANIFEST.read_bytes())
            outcome = json.loads(result.read_text(encoding="utf-8"))
        self.assertFalse(outcome["changed"])
        self.assertEqual(outcome["changed_sources"], [])

    def test_other_compare_failures_and_unproven_candidates_still_fail(self) -> None:
        self.datadog_compare_answers(404)
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            with self.assertRaisesRegex(PINS.PinError, "HTTP 404") as raised:
                PINS.update_pins(
                    copy.deepcopy(self.manifest),
                    self.fixture_client(directory),
                    "2026-09-01T02:00:00Z",
                )
            self.assertNotIsInstance(raised.exception, PINS.ComparisonUnavailable)
            result = directory / "observations.json"
            code, _ = self.run_cli(
                directory, "observe", str(MANIFEST), "--result", str(result)
            )
            self.assertEqual(code, 2)
            self.assertFalse(result.exists())

        key = (
            "DataDog/malicious-software-packages-dataset:"
            f"{self.old_datadog}...{self.new_datadog}"
        )
        self.fixture["comparisons"][key] = {
            "status": "diverged", "ahead_by": 2, "total_commits": 2, "files": [],
        }
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(PINS.PinError, "strictly ahead"):
                PINS.update_pins(
                    copy.deepcopy(self.manifest),
                    self.fixture_client(Path(temporary)),
                    "2026-09-01T02:00:00Z",
                )

    def candidates(self, root, *options):
        target = root / "discovery"
        code, stderr = self.run_cli(
            root, "candidates", str(MANIFEST), "--output-dir", str(target), *options
        )
        self.assertEqual(code, 0, stderr)
        return target, json.loads((target / "result.json").read_bytes())

    def combine(self, root, *sources, baseline=MANIFEST, output="combined.json"):
        return self.run_cli(
            root, "combine", str(baseline), "--candidates", str(root / "discovery"),
            *(arg for name in sources for arg in ("--source", name)),
            "--output", str(root / output),
        )

    def test_independent_candidates_and_explicit_subset_are_deterministic(self):
        original = MANIFEST.read_bytes()
        ossf, datadog, unchanged = PINS.SOURCE_ORDER
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, result = self.candidates(root)
            self.assertEqual(result["baseline_sha256"], hashlib.sha256(original).hexdigest())
            self.assertEqual(result["changed_sources"], [ossf, datadog])
            self.assertFalse((directory / f"{unchanged}.json").exists())
            self.assertEqual(result["assessments"][unchanged]["state"], "current")
            second_root = root / "repeat"
            second_root.mkdir()
            other, _ = self.candidates(second_root)
            for path in directory.iterdir():
                self.assertEqual(path.read_bytes(), (other / path.name).read_bytes())
            for name, new in ((ossf, self.new_ossf), (datadog, self.new_datadog)):
                path = directory / f"{name}.json"
                self.assertEqual(result["assessments"][name]["candidate_sha256"],
                                 hashlib.sha256(path.read_bytes()).hexdigest())
                sources = PINS.load_manifest(path)["sources"]
                self.assertEqual(sources[name]["commit"], new)
                for key in PINS.SOURCE_ORDER:
                    if key != name:
                        self.assertEqual(sources[key], self.manifest["sources"][key])
                code, error = self.combine(root, name, output=f"{name}.json")
                self.assertEqual(code, 0, error)
                self.assertEqual((root / path.name).read_bytes(), path.read_bytes())
            code, error = self.combine(root, datadog, ossf)
            self.assertEqual(code, 0, error)
            combined = PINS.load_manifest(root / "combined.json")["sources"]
            self.assertEqual(combined[ossf]["commit"], self.new_ossf)
            self.assertEqual(combined[datadog]["commit"], self.new_datadog)
            self.assertEqual(combined[unchanged], self.manifest["sources"][unchanged])
            code, error = self.combine(root, ossf, datadog, output="other.json")
            self.assertEqual(code, 0, error)
            self.assertEqual((root / "other.json").read_bytes(), (root / "combined.json").read_bytes())
            self.assertEqual(MANIFEST.read_bytes(), original)

    def test_preflight_validates_even_when_only_change_is_held(self):
        ossf, datadog, _ = PINS.SOURCE_ORDER
        self.fixture["commits"]["ossf/malicious-packages"] = [
            commit(self.old_ossf, self.manifest["sources"][ossf]["commit_timestamp"], "Assign IDs")
        ]
        self.datadog_compare_answers(422)
        with tempfile.TemporaryDirectory() as temporary:
            directory, result = self.candidates(Path(temporary))
            manifest, selected_at, changes = PINS.load_candidates(MANIFEST, directory)
            self.assertEqual(manifest, self.manifest)
            self.assertEqual(selected_at, result["selected_at"])
            self.assertEqual([item["source"] for item in changes if item["changed"]], [datadog])
            self.assertFalse(any(item["proposed"] for item in changes))
            result["skipped_sources"] = []
            PINS.write_json(directory / "result.json", result)
            with self.assertRaisesRegex(PINS.PinError, "artifact mismatch"):
                PINS.load_candidates(MANIFEST, directory)

    def test_combine_rejects_stale_baseline_unrelated_edits_and_existing_outputs(self):
        ossf, datadog, unchanged = PINS.SOURCE_ORDER
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, result = self.candidates(root)
            accepted = root / "accepted.json"
            accepted.write_bytes(MANIFEST.read_bytes())
            self.assertEqual(self.combine(root, ossf, output=accepted.name)[0], 2)
            self.assertEqual(accepted.read_bytes(), MANIFEST.read_bytes())
            later = copy.deepcopy(self.manifest)
            later["sources"][unchanged]["commit"] = "9" * 40
            accepted.write_text(json.dumps(later))
            self.assertEqual(self.combine(root, ossf, baseline=accepted)[0], 2)
            for sources in ((ossf, ossf), (unchanged,), ("../other",)):
                self.assertEqual(self.combine(root, *sources)[0], 2)
            path = directory / f"{ossf}.json"
            original = path.read_bytes()
            tampered = json.loads(original)
            tampered["sources"][datadog]["commit"] = self.new_datadog
            PINS.write_json(path, tampered)
            self.assertEqual(self.combine(root, ossf)[0], 2)
            path.write_bytes(original)
            result["assessments"][ossf]["source"] = datadog
            PINS.write_json(directory / "result.json", result)
            self.assertEqual(self.combine(root, ossf)[0], 2)
            self.assertFalse((root / "combined.json").exists())

    def test_candidates_refuse_malformed_comparison_without_a_partial_bundle(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "discovery"
            for bad in ({"http_status": 404}, {"status": "diverged"}, {
                "status": "ahead", "ahead_by": 2, "total_commits": 2, "files": [],
                "base_commit": {"sha": self.old_ossf},
            }):
                key = next(k for k in self.fixture["comparisons"] if k.startswith("DataDog/"))
                self.fixture["comparisons"][key] = bad
                code, _ = self.run_cli(
                    root, "candidates", str(MANIFEST), "--output-dir", str(target), "--git-fallback"
                )
                self.assertEqual(code, 2)
                self.assertFalse(target.exists())

    def git_fixture(self):
        self.datadog_compare_answers(422)
        source = self.manifest["sources"][PINS.SOURCE_ORDER[1]]
        repo = source["repository"]
        prefix = f"/repos/{repo}"
        base = commit(self.old_datadog, source["commit_timestamp"], "old")
        head = copy.deepcopy(self.fixture["commits"][repo][0])
        branch = commit("e" * 40, "2026-09-01T00:01:00Z", "branch")
        head["parents"] = [{"sha": self.old_datadog}, {"sha": branch["sha"]}]
        branch["parents"] = [{"sha": self.old_datadog}]
        base["parents"] = []
        evidence = {}
        for entry, sha, child in ((base, "1" * 40, "3" * 40), (head, "2" * 40, "4" * 40)):
            entry["commit"]["tree"] = {"sha": sha}
            evidence[f"{prefix}/git/trees/{sha}"] = {
                "sha": sha, "truncated": False,
                "tree": [{"type": "tree", "mode": "040000", "path": "samples", "sha": child}],
            }
        self.fixture["git"] = evidence
        history = [head, branch, base]
        evidence[f"{prefix}/commits?sha={self.new_datadog}&per_page=100&page=1"] = history
        return history, evidence[f"{prefix}/git/trees/{'2' * 40}"]

    def test_git_fallback_counts_both_merge_paths_and_binds_exact_root_trees(self):
        self.git_fixture()
        datadog = PINS.SOURCE_ORDER[1]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory, result = self.candidates(root, "--git-fallback")
            row = result["assessments"][datadog]
            self.assertEqual(row["state"], "candidate")
            comparison = row["comparison"]
            self.assertEqual(comparison["ahead_by"], 2)
            trees = comparison["root_trees"]
            self.assertEqual((trees["base"], trees["head"]), ("1" * 40, "2" * 40))
            sample = trees["changes"]["samples"]
            self.assertEqual((sample["before"]["sha"], sample["after"]["sha"]),
                             ("3" * 40, "4" * 40))
            self.assertNotIn("files_returned", comparison)
            code, error = self.combine(root, datadog)
            self.assertEqual(code, 0, error)
            self.assertEqual((directory / f"{datadog}.json").read_bytes(),
                             (root / "combined.json").read_bytes())

    def test_git_fallback_counts_pre_pin_branch_not_its_shared_history(self):
        history, _ = self.git_fixture()
        head, side, base = history
        common = commit("7" * 40, "2026-08-28T00:00:00Z", "Shared ancestor")
        common["parents"] = [{"sha": "8" * 40}]
        base["parents"] = [{"sha": common["sha"]}]
        side["parents"] = [{"sha": common["sha"]}]
        side["commit"]["committer"]["date"] = "2026-08-29T00:00:00Z"
        # The first page is short, and the Link URL must never be requested.
        source = self.manifest["sources"][PINS.SOURCE_ORDER[1]]
        prefix = f"/repos/{source['repository']}"
        history_path = f"{prefix}/commits?sha={self.new_datadog}&per_page=100&page="
        replies = {
            history_path + "1": ([head, base], '<https://example.invalid/ignored>; rel="next"'),
            history_path + "2": ([side, common], '<https://example.invalid/ignored>; rel="prev"'),
        }
        for sha in ("1" * 40, "2" * 40):
            path = f"{prefix}/git/trees/{sha}"
            replies[path] = (self.fixture["git"][path], None)

        def reply(request, timeout):
            path = request.full_url.removeprefix("https://api.github.com")
            body, link = replies.pop(path)
            response = io.BytesIO(json.dumps(body).encode())
            response.status = 200
            response.headers = {"Link": link}
            return response

        client = PINS.GitHubClient(None)
        with patch.object(client.opener, "open", side_effect=reply):
            comparison = PINS.git_comparison(
                client, source, PINS.normalized_commit(head, source["repository"])
            )
        self.assertEqual(comparison["ahead_by"], 2)
        self.assertEqual(comparison["root_trees"]["changes"]["samples"]["after"]["sha"], "4" * 40)

    def test_git_fallback_excludes_commits_hidden_behind_a_second_pin_parent(self):
        # A cut on a different path from the pin might lead back to the
        # putative side branch. Its count is unknown until that cut closes.
        graph = {"head": ["base", "side"], "base": ["shared", "cut"], "side": ["shared"]}
        self.assertIsNone(PINS.history_count(graph, "base", "head"))
        graph["cut"] = ["side"]
        self.assertEqual(PINS.history_count(graph, "base", "head"), 1)
        graph["cut"] = ["shared"]
        self.assertEqual(PINS.history_count(graph, "base", "head"), 2)
        graph["shared"] = []
        self.assertEqual(PINS.history_count(graph, "base", "head"), 2)

    def test_preflight_rejects_inconsistent_root_changes_even_with_matching_report(self):
        self.git_fixture()
        datadog = PINS.SOURCE_ORDER[1]
        with tempfile.TemporaryDirectory() as temporary:
            directory, _ = self.candidates(Path(temporary), "--git-fallback")
            manifest, selected, changes = PINS.load_candidates(MANIFEST, directory)
            trees = next(item for item in changes if item["source"] == datadog)["comparison"]["root_trees"]
            trees["changes"]["samples"]["after"] = trees["changes"]["samples"]["before"]
            files = PINS.candidate_files(MANIFEST.read_bytes(), manifest, selected, changes)
            for name, data in files.items():
                (directory / name).write_bytes(data)
            with self.assertRaisesRegex(PINS.PinError, "invalid Git root change"):
                PINS.load_candidates(MANIFEST, directory)

    def assert_datadog_held(self, root, directory, result, reason):
        ossf, datadog, unchanged = PINS.SOURCE_ORDER
        self.assertTrue(result["changed"])
        self.assertEqual(result["changed_sources"], [ossf])
        self.assertEqual(result["skipped_sources"], [datadog])
        self.assertEqual(result["assessments"][unchanged]["state"], "current")
        held = result["assessments"][datadog]
        self.assertEqual(held["state"], "held")
        self.assertEqual(held["comparison_unavailable"], "github_http_422")
        self.assertEqual(held.get("git_unavailable"), reason)
        self.assertIsNone(result["upstream_observations"]["sources"][datadog]["ahead_by"])
        self.assertFalse((directory / f"{datadog}.json").exists())
        self.assertEqual(self.combine(root, datadog)[0], 2)
        code, error = self.combine(root, ossf)
        self.assertEqual(code, 0, error)
        combined = PINS.load_manifest(root / "combined.json")["sources"]
        self.assertEqual(combined[ossf]["commit"], self.new_ossf)
        self.assertEqual(combined[datadog], self.manifest["sources"][datadog])

    def test_unknown_git_evidence_holds_only_the_affected_source(self):
        holds = {
            "disabled": None,
            "unknown_parent": "Git ancestry incomplete",
            "unrelated": "Git history did not link the candidate to the pinned commit",
            "missing_pin": "Git history did not return the pinned commit",
            "truncated": "Git root tree truncated",
            "page_limit": "Git ancestry page limit reached",
        }
        for failure, reason in holds.items():
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                history, tree = self.git_fixture()
                options = ["--git-fallback"]
                if failure == "disabled":
                    options = []
                elif failure == "unknown_parent":
                    history[1]["parents"] = [{"sha": "8" * 40}]
                elif failure == "unrelated":
                    history[0]["parents"] = []
                elif failure == "missing_pin":
                    history.pop()
                elif failure == "truncated":
                    tree["truncated"] = True
                else:
                    history.pop()
                    history.extend(commit(f"{i:040x}", "2026-08-31T00:00:00Z", "side") | {"parents": []}
                                   for i in range(1, 99))
                root = Path(temporary)
                with patch.object(PINS, "MAX_HISTORY_PAGES", 1):
                    directory, result = self.candidates(root, *options)
                self.assert_datadog_held(root, directory, result, reason)

    def test_git_malformed_identity_and_graph_are_not_treated_as_422(self):
        for failure in ("wrong_head", "timestamp", "cycle", "tree_id", "duplicate_path", "mode",
                        "duplicate_parent", "duplicate_commit"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                history, tree = self.git_fixture()
                if failure == "wrong_head":
                    history[0]["sha"] = "5" * 40
                elif failure == "timestamp":
                    history[2]["commit"]["committer"]["date"] = "2026-08-31T04:00:01Z"
                elif failure == "cycle":
                    history[1]["parents"] = [{"sha": self.new_datadog}]
                elif failure == "tree_id":
                    tree["sha"] = "6" * 40
                elif failure == "duplicate_path":
                    tree["tree"] *= 2
                elif failure == "duplicate_parent":
                    history[0]["parents"] *= 2
                elif failure == "duplicate_commit":
                    history.append(history[-1])
                else:
                    tree["tree"][0]["mode"] = "100644"
                root = Path(temporary)
                code, _ = self.run_cli(root, "candidates", str(MANIFEST),
                                       "--output-dir", str(root / "out"), "--git-fallback")
                self.assertEqual(code, 2)
                self.assertFalse((root / "out").exists())

    def test_git_transport_refuses_unreviewed_names_redirects_and_exhausted_budgets(self):
        source = self.manifest["sources"][PINS.SOURCE_ORDER[1]]
        client = PINS.GitHubClient(None)
        with self.assertRaisesRegex(PINS.PinError, "upstream"):
            PINS.git_comparison(client, {**source, "repository": "other/repo"}, source)
        with self.assertRaisesRegex(PINS.PinError, "40-hex"):
            PINS.git_comparison(client, source, {"commit": "main"})
        with self.assertRaisesRegex(PINS.PinError, "redirect"):
            PINS.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.invalid")
        client.git_bytes_left = 3
        response = io.BytesIO(b"true")
        response.status = 200
        with patch.object(client.opener, "open", return_value=response):
            with self.assertRaisesRegex(PINS.GitEvidenceUnavailable, "byte cap"):
                client.git_data("/x")
        client.deadline = 0
        with self.assertRaisesRegex(PINS.GitEvidenceUnavailable, "deadline"):
            client.git_data("/x")

    def test_rate_exhaustion_is_a_distinct_hold_only_in_optional_git_evidence(self):
        self.git_fixture()
        for status, headers in (
            (429, {"Retry-After": "3600"}),
            (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "3600"}),
        ):
            error = urllib.error.HTTPError(
                "https://example.invalid/private", status, "untrusted detail", headers, None
            )
            with self.subTest(status=status), tempfile.TemporaryDirectory() as temporary:
                client = PINS.GitHubClient(None)
                root = Path(temporary)
                with patch.object(client.opener, "open", side_effect=error), patch.object(
                    PINS.time, "time", return_value=0
                ), patch.object(PINS.FixtureClient, "git_data", side_effect=client.git_data):
                    with self.assertRaisesRegex(PINS.PinError, "rate_limit") as raised:
                        client.compare("o/r", self.old_datadog, self.new_datadog)
                    self.assertNotIsInstance(raised.exception, PINS.GitEvidenceUnavailable)
                    directory, result = self.candidates(root, "--git-fallback")
                self.assertNotIn("untrusted detail", (directory / "report.md").read_text())
                self.assert_datadog_held(root, directory, result, "GitHub API rate limit exhausted")

    def test_optional_git_deadline_preserves_proved_siblings(self):
        self.git_fixture()
        for error, budget, reason in (
            (TimeoutError("private"), 1, "deadline"),
            (urllib.error.URLError(TimeoutError("private")), 1, "deadline"),
            # A full 30s socket timeout leaves too little time for the first 1s backoff.
            (TimeoutError("private"), 30.5, "transport"),
        ):
            with self.subTest(error=type(error), budget=budget), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                client = PINS.GitHubClient(None)

                def expire(request, timeout):
                    clock.return_value += timeout
                    raise error

                with patch.object(PINS.time, "monotonic", return_value=client.deadline - budget) as clock, \
                     patch.object(PINS.time, "sleep") as sleep, \
                     patch.object(client.opener, "open", side_effect=expire), \
                     patch.object(PINS.FixtureClient, "git_data", side_effect=client.git_data):
                    directory, result = self.candidates(root, "--git-fallback")
                    client.deadline = clock.return_value + budget
                    with self.assertRaisesRegex(PINS.PinError, reason) as raised:
                        client.compare("o/r", self.old_datadog, self.new_datadog)
                    self.assertNotIsInstance(raised.exception, PINS.GitEvidenceUnavailable)
                    sleep.assert_not_called()
                self.assert_datadog_held(root, directory, result, PINS.GIT_HOLDS[reason])

    def test_optional_git_retry_exhaustion_preserves_proved_siblings(self):
        self.git_fixture()
        for failure in ("reset", "503"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                client = PINS.GitHubClient(None)

                def refuse(request, timeout):
                    if failure == "reset":
                        raise urllib.error.URLError(ConnectionResetError("private"))
                    raise urllib.error.HTTPError(request.full_url, 503, "private", {}, None)

                with patch.object(PINS.time, "monotonic", return_value=client.deadline - 60), \
                     patch.object(PINS.time, "sleep") as sleep, \
                     patch.object(client.opener, "open", side_effect=refuse) as opener, \
                     patch.object(PINS.FixtureClient, "git_data", side_effect=client.git_data):
                    directory, result = self.candidates(root, "--git-fallback")
                    self.assertEqual(opener.call_count, 3)
                    self.assertEqual(sleep.call_args_list, [call(1), call(2)])
                    with self.assertRaisesRegex(PINS.PinError, "transport") as raised:
                        client.compare("o/r", self.old_datadog, self.new_datadog)
                    self.assertNotIsInstance(raised.exception, PINS.GitEvidenceUnavailable)
                    self.assertEqual(opener.call_count, 6)
                self.assertNotIn("private", (directory / "report.md").read_text())
                self.assert_datadog_held(root, directory, result, PINS.GIT_HOLDS["transport"])

    def test_interrupted_history_holds_only_the_affected_rollback_or_stale_candidate(self):
        _, datadog, _ = PINS.SOURCE_ORDER
        repo = self.manifest["sources"][datadog]["repository"]
        for timestamp, lag, stale in (
            ("2026-08-31T04:05:00Z", 0, False),
            ("2026-09-07T04:05:02Z", 168 * 3600 + 1, True),
        ):
            with self.subTest(timestamp=timestamp), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                directory = root / "discovery"
                self.fixture["commits"][repo] = [commit(self.new_datadog, timestamp, "Sync manifests")]
                history, _ = self.git_fixture()
                body = json.dumps(history).encode()
                responses = [InterruptedResponse(body) for _ in range(3)]
                client = PINS.GitHubClient(None)
                with patch.object(client.opener, "open", side_effect=responses) as opener, \
                     patch.object(PINS.time, "sleep") as sleep, \
                     patch.object(PINS.FixtureClient, "git_data", side_effect=client.git_data):
                    code, error = self.run_cli(root, "candidates", str(MANIFEST), "--output-dir",
                                               str(directory), "--git-fallback", now="2026-09-10T00:00:00Z")
                self.assertEqual(code, 0, error)
                self.assertEqual(opener.call_count, 3)
                self.assertEqual(sleep.call_args_list, [call(1), call(2)])
                self.assertTrue(all(response.closed for response in responses))
                self.assertEqual(client.git_bytes_left,
                                 PINS.MAX_GIT_BYTES - 3 * (len(body) + len(InterruptedResponse.tail)))
                report = (directory / "report.md").read_text()
                result = json.loads((directory / "result.json").read_bytes())
                self.assertNotIn("private stream detail", error + self.last_stdout + report + json.dumps(result))
                self.assertEqual(result["stale_sources"], [datadog] if stale else [])
                self.assertIn(f"| {datadog} | {'skipped (stale)' if stale else 'skipped'} |", report)
                row = result["assessments"][datadog]
                self.assertEqual(row["lag_hours"], lag / 3600)
                self.assertEqual(row["candidate"]["commit_timestamp"], timestamp)
                self.assertNotIn("comparison", row)
                self.assert_datadog_held(root, directory, result, PINS.GIT_HOLDS["transport"])

    def test_interrupted_compare_restarts_from_scratch_or_fails_closed(self):
        for recover in (True, False):
            with self.subTest(recover=recover):
                client = PINS.GitHubClient(None)
                responses = [InterruptedResponse(b'{"ahead_by":99}') for _ in range(2)]
                final = io.BytesIO(b'{"ahead_by":2}') if recover else InterruptedResponse(b'{"ahead_by":99}')
                final.status = 200
                responses.append(final)
                with patch.object(client.opener, "open", side_effect=responses) as opener, \
                     patch.object(PINS.time, "sleep") as sleep:
                    if recover:
                        self.assertEqual(client.compare("private/repo", self.old_datadog, self.new_datadog),
                                         {"ahead_by": 2})
                    else:
                        with self.assertRaises(PINS.PinError) as raised:
                            client.compare("private/repo", self.old_datadog, self.new_datadog)
                        self.assertNotIsInstance(raised.exception, PINS.GitEvidenceUnavailable)
                        self.assertEqual(str(raised.exception),
                                         "GitHub API transport failure exhausted bounded recovery for comparison")
                self.assertEqual(opener.call_count, 3)
                self.assertEqual(sleep.call_args_list, [call(1), call(2)])
                self.assertTrue(all(response.closed for response in responses))

    def test_interrupted_body_cannot_spend_the_git_byte_budget_twice(self):
        client = PINS.GitHubClient(None)
        response = InterruptedResponse(b"[]")
        client.git_bytes_left = 2 + len(response.tail)
        with patch.object(client.opener, "open", return_value=response) as opener, \
             patch.object(PINS.time, "sleep") as sleep:
            with self.assertRaisesRegex(PINS.GitEvidenceUnavailable, "byte budget exhausted"):
                client.commits("private/repo", history_head=self.new_datadog)
        self.assertTrue(response.closed)
        self.assertEqual(opener.call_count, 1)
        sleep.assert_not_called()

    def test_optional_git_history_recovers_on_final_attempt(self):
        history, _ = self.git_fixture()
        repo = self.manifest["sources"][PINS.SOURCE_ORDER[1]]["repository"]
        body = io.BytesIO(b"untrusted detail")
        unavailable = urllib.error.HTTPError("https://example.invalid", 503, "private", {}, body)
        response = io.BytesIO(json.dumps(history).encode())
        response.status = 200
        response.headers = {}
        client = PINS.GitHubClient(None)
        with patch.object(client.opener, "open", side_effect=[TimeoutError(), unavailable, response]), \
             patch.object(PINS.time, "sleep") as sleep:
            entries, more = client.commits(repo, history_head=self.new_datadog)
        self.assertEqual(entries, history)
        self.assertFalse(more)
        self.assertEqual(sleep.call_args_list, [call(1), call(2)])
        self.assertTrue(body.closed)
        self.assertTrue(response.closed)

    def test_live_client_treats_only_a_compare_422_as_unavailable(self) -> None:
        def refusal(status: int) -> urllib.error.HTTPError:
            return urllib.error.HTTPError(
                "https://api.github.com/x", status, "refused", {}, None
            )

        with patch.object(PINS.urllib.request.OpenerDirector, "open", side_effect=refusal(422)) as opener:
            with self.assertRaises(PINS.ComparisonUnavailable) as raised:
                PINS.GitHubClient(None).compare("o/r", "a" * 40, "b" * 40)
            self.assertEqual(raised.exception.reason, "github_http_422")
            self.assertEqual(opener.call_count, 1)
        for status, call in [
            (404, lambda client: client.compare("o/r", "a" * 40, "b" * 40)),
            (422, lambda client: client.commits("o/r")),
            (422, lambda client: client.git_data("/x")),
            (403, lambda client: client.git_data("/x")),
            (404, lambda client: client.git_data("/x")),
        ]:
            with patch.object(PINS.urllib.request.OpenerDirector, "open", side_effect=refusal(status)):
                with self.assertRaises(PINS.GitHubStatusError) as raised:
                    call(PINS.GitHubClient(None))
                self.assertNotIsInstance(raised.exception, PINS.ComparisonUnavailable)

    def test_retry_obeys_server_backoff_and_overall_deadline(self) -> None:
        self.assertEqual(PINS.retry_delay("4", 0, 10), 4)
        self.assertIsNone(PINS.retry_delay("12", 0, 10))
        self.assertIsNone(PINS.retry_delay("bad", 0, 10))
        self.assertIsNone(PINS.retry_delay("0", 2, 10))
        with patch.object(PINS.time, "time", return_value=0):
            self.assertEqual(PINS.retry_delay("Thu, 01 Jan 1970 00:00:04 GMT", 0, 10), 4)

    def test_rate_limit_recovers_but_schema_and_identity_fail_once(self) -> None:
        response = io.BytesIO(b'{"ok":true}')
        response.status = 200
        limited = urllib.error.HTTPError("https://api.github.com/x", 429, "limited", {"Retry-After": "0"}, None)
        with patch.object(PINS.urllib.request.OpenerDirector, "open", side_effect=[limited, response]) as opener, patch.object(PINS.time, "sleep"):
            self.assertEqual(PINS.GitHubClient(None)._get("/x"), {"ok": True})
            self.assertEqual(opener.call_count, 2)
        for git in (False, True):
            with self.subTest(git=git):
                client = PINS.GitHubClient(None)
                invalid = io.BytesIO(b'<html>not metadata</html>')
                invalid.status = 200
                with patch.object(client.opener, "open", return_value=invalid) as opener:
                    with self.assertRaisesRegex(PINS.PinError, "schema") as raised:
                        client._get("/x", git=git)
                    self.assertNotIsInstance(raised.exception, PINS.GitEvidenceUnavailable)
                    self.assertEqual(opener.call_count, 1)
                identity = ssl.SSLCertVerificationError("untrusted")
                for failure in (identity, urllib.error.URLError(identity)):
                    with patch.object(client.opener, "open", side_effect=failure) as opener:
                        with self.assertRaisesRegex(PINS.PinError, "identity") as raised:
                            client._get("/private", git=git)
                        self.assertNotIsInstance(raised.exception, PINS.GitEvidenceUnavailable)
                        self.assertNotIn("private", str(raised.exception))
                        self.assertNotIn("untrusted", str(raised.exception))
                        self.assertEqual(opener.call_count, 1)


if __name__ == "__main__":
    unittest.main()
