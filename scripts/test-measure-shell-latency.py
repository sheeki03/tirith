#!/usr/bin/env python3
"""Inert controls for the paired runner; no network, installations or PTY measurements."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().with_name("measure-shell-latency.py")
SPEC = importlib.util.spec_from_file_location("latency", SCRIPT)
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)

OK = ("running 1 test\ntest protected_shell_latency ... ok\n"
      "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.01s\n")


def fixture():
    return {"schema_version": 1, "shell": "zsh", "profile": "offline", "workload": "printf_builtin",
            "activation": "managed-init", "startup_ns": 100,
            "first_ns": 30, "warm_ns": [10, 20], "block_ns": 80, "custom_block_ns": 90,
            "decision_ns": {"warning": 20, "approval_prompt": 40, "ack_response": 60},
            "db_state": "offline_miss", "db_sequence": None, "db_sha256": None, "db_stale": None,
            "controls": {"allow": True, "block": True, "subsequent_allow": True,
                         "custom": True, "audit": True, "receipt": True}}


def reference_fixture():
    return {"schema_version": 1, "shell": "zsh", "profile": "unprotected", "workload": "printf_builtin",
            "startup_ns": 35, "first_ns": 8, "warm_ns": [4, 5], "cohort": "unprotected",
            "ordered_effects": True, "advisory_only": True, "sessions": 1, "samples_per_phase": 2,
            "counts": {"ordered_effects": 3, "verdicts_before_exit": 0, "same_round_reclaimed_acks": 0}}


def sidecar(binding):
    return {"schema_version": 1, "status": "complete", "scope": "driver_tree", "binding_sha256": binding,
            "resources": {"cpu_ns": 500, "peak_rss_bytes": 600, "process_launches": 13,
                          "filesystem_writes": 47, "lock_acquisitions": 11,
                          "lock_wait_ns": 78, "detached_processes": 1}}


class Admission(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.report = self.root / "driver.json"

    def read(self, row, profile="offline", digest=None, **options):
        self.report.write_text(json.dumps(row))
        return RUNNER.observation(self.report, "zsh", profile, 2, digest, **options)

    def test_subject_matches_native_literals_without_splitting_quoted_paths(self):
        for shell, component, encoded in (
                ("fish", r"double\\backslash", r"double\\\\backslash"),
                ("fish", "mixed\\'apostrophe", r"mixed\\\'apostrophe"),
                ("fish", "trailing\\", "trailing\\\\"),
                ("fish", "white space\tand\nnewline", "white space\tand\nnewline"),
                ("fish", "line\r\nsource extra", "line\r\nsource extra"),
                ("zsh", "native's $dir\nfile", r"native'\''s $dir" + "\nfile")):
            with self.subTest(shell=shell, component=component):
                base = self.root.resolve() / shell
                binary = base / component / "tirith"
                hooks = binary.parent / "shell/lib"
                hooks.mkdir(parents=True)
                hook = hooks / RUNNER.HOOKS[shell]
                hook.write_text("inert")
                prefix = "set -g _TIRITH_INIT_VERSION " if shell == "fish" else "_TIRITH_INIT_VERSION="
                cleanup = "set -e _TIRITH_INIT_VERSION" if shell == "fish" else "unset _TIRITH_INIT_VERSION"
                quoted = f"{base}/{encoded}"
                source = f"source '{quoted}/shell/lib/{hook.name}' --tirith-executable '{quoted}/tirith'"
                binary.write_text(f"#!/bin/sh\ncat <<'INIT'\n{prefix}'0.0.1'\n{source}\n{cleanup}\nINIT\n")
                binary.chmod(0o700)
                self.assertEqual(RUNNER.subject(binary, hooks, shell), (binary, hooks))

    def test_fish_rejects_a_different_hook_or_executable_and_extra_sources(self):
        root = self.root.resolve()
        binary, hooks = root / "tirith", root / "lib"
        hooks.mkdir()
        hook = hooks / "fish-hook.fish"
        hook.write_text("inert")
        source = f"source '{hook}' --tirith-executable '{binary}'"
        for wrong in (source.replace(str(hook), "lib/fish-hook.fish"), source.replace(str(binary), "/other/tirith"),
                      source + "\n" + source):
            binary.write_text("#!/bin/sh\ncat <<'INIT'\nset -g _TIRITH_INIT_VERSION '0.0.1'\n"
                              f"{wrong}\nset -e _TIRITH_INIT_VERSION\nINIT\n")
            binary.chmod(0o700)
            with self.subTest(source=wrong), self.assertRaisesRegex(RUNNER.Refused, "hook does not match"):
                RUNNER.subject(binary, hooks, "fish")

    def test_exit_zero_without_the_one_ignored_test_is_not_success(self):
        for text, code in ((OK.replace("1 passed", "0 passed"), 0),
                           (OK.replace("0 ignored", "1 ignored"), 0),
                           (OK.replace("protected_shell_latency", "another_case"), 0),
                           (OK + "skipping: unsupported shell\n", 0), (OK + OK, 0), (OK, 7)):
            with self.subTest(text=text, code=code), self.assertRaises(RUNNER.Refused):
                RUNNER.test_passed(subprocess.CompletedProcess([], code, text))

    def test_no_hook_requires_its_exact_driver_and_ordered_effects_without_verdicts(self):
        row = reference_fixture()
        self.assertEqual(self.read(row, "unprotected")["warm_ns"], [4, 5])
        with self.assertRaises(RUNNER.Refused):
            RUNNER.test_passed(subprocess.CompletedProcess([], 0, OK), RUNNER.REFERENCE)
        with self.assertRaises(RUNNER.Refused):
            self.read(row)
        for change in ({"ordered_effects": 1}, {"advisory_only": False}, {"cohort": "concurrent"},
                       {"sessions": True}, {"samples_per_phase": 3}, {"controls": fixture()["controls"]},
                       {"activation": "managed-init"},
                       {"startup_ns": 0}, {"warm_ns": [1]}, {"db_state": "offline_miss"},
                       {"counts": dict(row["counts"], ordered_effects=2)},
                       {"counts": dict(row["counts"], verdicts_before_exit=1)},
                       {"counts": dict(row["counts"], same_round_reclaimed_acks=False)}):
            with self.subTest(change=change), self.assertRaises(RUNNER.Refused):
                self.read({**row, **change}, "unprotected")

    def test_failure_labels_are_allowlisted_and_bound_to_test_kind(self):
        failure = {"schema_version": 1, "status": "failed", "case": "Approve", "stage": "prompt response"}
        for change, reference, accepted in (({}, False, True), ({}, True, False),
                                            ({"advisory_only": True}, True, True),
                                            ({"advisory_only": True}, False, False),
                                            ({"stage": "private-fixture-text"}, False, False),
                                            ({"case": "Approve\nprivate-fixture-text"}, False, False),
                                            ({"status": "passed"}, False, False)):
            event = {}
            self.report.write_text(json.dumps({**failure, **change}))
            RUNNER.retain_failure(self.report, event, reference)
            self.assertEqual(event, {"driver_case": "Approve", "driver_stage": "prompt response"} if accepted else {})

    def test_protected_success_requires_managed_activation(self):
        row = fixture()
        del row["activation"]
        for change in ({}, {"activation": "direct"}, {"activation": True}):
            with self.subTest(change=change), self.assertRaises(RUNNER.Refused):
                self.read({**row, **change})

    def test_every_protection_control_must_be_true_not_truthy(self):
        for key in fixture()["controls"]:
            for value in (None, False, 1, "yes"):
                row = fixture()
                if value is None:
                    del row["controls"][key]
                else:
                    row["controls"][key] = value
                with self.subTest(key=key, value=value), self.assertRaises(RUNNER.Refused):
                    self.read(row)

    def test_refuses_bad_counts_non_durations_and_wrong_identity(self):
        for key, bad in (("schema_version", True), ("shell", "fish"), ("profile", "custom"),
                         ("first_ns", True), ("warm_ns", []), ("warm_ns", [1, 2, 3]),
                         ("warm_ns", [1, 0]), ("warm_ns", [None, 1]), ("startup_ns", -1),
                         ("decision_ns", {"warning": False}), ("db_state", "offline_hit"),
                         ("workload", None), ("workload", "external"),
                         ("degraded", True), ("skipped", True), ("fallback", True)):
            with self.subTest(key=key, bad=bad), self.assertRaises(RUNNER.Refused):
                self.read({**fixture(), key: bad})

    def test_missing_duplicate_oversized_and_linked_evidence(self):
        def read():
            return RUNNER.observation(self.report, "zsh", "offline", 2, None)

        with self.assertRaises(RUNNER.Refused):
            read()
        self.report.write_text('{"shell":"fish",' + json.dumps(fixture())[1:])
        with self.assertRaises(ValueError):
            read()
        self.report.write_text(json.dumps(fixture()) + " " * RUNNER.MAX_REPORT)
        with self.assertRaises(RUNNER.Refused):
            read()
        self.report.rename(self.root / "old")
        self.report.symlink_to(self.root / "old")
        (self.root / "old").write_text(json.dumps(fixture()))
        with self.assertRaises(RUNNER.Refused):
            read()

    def test_freshness_and_identity_are_not_inferred_from_profile(self):
        for profile in ("default", "custom"):
            row = dict(fixture(), profile=profile, db_state="verified_not_due", db_sha256="f" * 64,
                       db_sequence=123, db_stale=False)
            self.assertFalse(self.read(row, profile, "f" * 64)["db_stale"])
            for change in ({"db_sha256": "0" * 64}, {"db_state": "offline_hit"},
                           {"db_sequence": None}, {"db_stale": 0}):
                with self.subTest(profile=profile, change=change), self.assertRaises(RUNNER.Refused):
                    self.read({**row, **change}, profile, "f" * 64)

    def test_release_requires_the_fresh_signed_generation_in_every_session(self):
        verified = {"sha256": "f" * 64, "sequence": 123}
        row = dict(fixture(), profile="default", db_state="verified_not_due", db_sha256=verified["sha256"],
                   db_sequence=123, db_stale=False, decision_ns=dict.fromkeys(RUNNER.DECISIONS, 20))
        self.assertFalse(self.read(row, "default", verified["sha256"], verified=verified, release=True)["db_stale"])
        for change in ({"db_stale": True}, {"db_sequence": 124}, {"db_sha256": "a" * 64}):
            altered = {**row, **change}
            with self.subTest(change=change), self.assertRaises(RUNNER.Refused):
                self.read(altered, "default", altered["db_sha256"], verified=verified, release=True)
        stale = self.read(dict(row, db_stale=True), "default", verified["sha256"], verified=verified)
        self.assertTrue(stale["db_stale"])

    def test_database_staging_rejects_evidence_aliases_before_download(self):
        output = self.root / "evidence"
        output.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(output, target_is_directory=True)
        args = SimpleNamespace(profile="default", fetch_db=True, output=output)
        with patch.object(RUNNER, "fetch_database", side_effect=AssertionError("unexpected download")):
            for name in ("report.json.tmp", "comparison-01-baseline.jsonl"):
                with self.subTest(name=name), patch.dict(os.environ, TIRITH_LATENCY_DB=str(alias / name)), \
                        self.assertRaisesRegex(RUNNER.Refused, "database would overlap evidence"):
                    RUNNER.database(args)

    def test_download_does_not_follow_arbitrary_redirects(self):
        for url in ("http://release-assets.githubusercontent.com/github-production-release-asset/x",
                    "https://release-assets.githubusercontent.com.example.org/github-production-release-asset/x",
                    "https://release-assets.githubusercontent.com@localhost/github-production-release-asset/x",
                    "https://release-assets.githubusercontent.com/unrelated", "file:///tmp/other"):
            with self.subTest(url=url), self.assertRaises(RUNNER.Refused):
                RUNNER.ReleaseRedirect().redirect_request(None, None, 302, "", {}, url)


class ReleaseIdentity(unittest.TestCase):
    def setUp(self):
        target = "x86_64-unknown-linux-gnu"
        self.env = {"GITHUB_SHA": "a" * 40, "GITHUB_WORKFLOW_SHA": "a" * 40,
                    "BASELINE_SHA": RUNNER.RELEASE_SHA, "DRIVER_SHA": "c" * 40,
                    "GITHUB_RUN_ID": "128", "GITHUB_RUN_ATTEMPT": "3"}
        self.report = {key.lower(): value for key, value in self.env.items()}
        names = ("runner harness shell driver_test process_owner package_verifier resource_reader "
                 "resource_observer evidence_verifier database database_manifest database_key database_verifier "
                 "candidate_lock driver_lock candidate_binary baseline_hook candidate_hook "
                 "baseline_tirith.sh candidate_tirith.sh")
        inputs = {key: hashlib.sha256(key.encode()).hexdigest() for key in names.split()}
        inputs.update(baseline_lock=RUNNER.BASELINE_LOCK_SHA256, baseline_manifest=RUNNER.RELEASE_MANIFEST_SHA256,
                      baseline_archive=RUNNER.PUBLISHED[target]["archive_sha256"],
                      baseline_binary=RUNNER.PUBLISHED[target]["binary_sha256"])
        inputs["baseline_.hooks-version"] = inputs["candidate_.hooks-version"] = hashlib.sha256(b"0.5.0\n").hexdigest()
        self.env.update(TIRITH_LATENCY_DRIVER_SHA=self.env["DRIVER_SHA"],
                        BASELINE_LOCK_SHA256=RUNNER.BASELINE_LOCK_SHA256)
        self.report.update(mode="full", profile="default", sha256=inputs,
                           baseline_kind="published-v0.5.0", baseline_target=target, baseline_version="0.5.0",
                           host={"system": "Linux", "machine": "x86_64"}, resource_source="linux-strace",
                           verified_database={"sha256": inputs["database"], "sequence": 123})
        RUNNER.release_inputs(self.report, self.env)

    def test_required_incomplete_replay_retains_the_reason_and_stops_before_candidate(self):
        def sample(args, subject, samples, children, event, kind, binding):
            if kind == "resources":
                raise RUNNER.OBSERVER.UnmeasuredLockWait
            if kind == "unprotected":
                row = reference_fixture()
                row["samples_per_phase"] = samples
                row["counts"]["ordered_effects"] = samples + 1
            else:
                row = dict(fixture(), profile="default", db_state="verified_not_due", db_stale=False,
                           db_sequence=123, db_sha256=args.db_hash, decision_ns=dict.fromkeys(RUNNER.DECISIONS, 20))
            row["warm_ns"] = [10] * samples
            return RUNNER.project_observation(row, "zsh", row["profile"], samples, args.db_hash,
                                              self.report["verified_database"], True)

        self.report.update(item_id="03", shell="zsh", status="incomplete", qualification="incomplete")
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(RUNNER, "identities", return_value=self.report["sha256"]), \
                patch.object(RUNNER, "run_arm", RUNNER.arm), patch.object(RUNNER, "session", sample), \
                patch.object(RUNNER, "adopt_orphans", return_value=False):
            args = SimpleNamespace(output=Path(directory), smoke=False, release=True, observer=True, shell="zsh",
                                   profile="default", db_hash=self.report["sha256"]["database"])
            path = args.output / "report.json"
            RUNNER.measure(args, self.report, path)
            pair, = json.loads(path.read_text())["pairs"]
            self.assertEqual(pair["phase"], "calibration")
            self.assertNotIn("resource_evidence", pair["arms"]["repeat"])
            baseline = pair["arms"]["baseline"]
            self.assertEqual(baseline["status"], "passed")
            self.assertEqual(baseline["unprotected"]["status"], "passed")
            evidence = baseline["resource_evidence"]
            event = json.loads((args.output / evidence["evidence_location"]).read_text())
            self.assertEqual(event["status"], "incomplete")
            self.assertEqual(event["reason"], "unmeasured lock retry interval")
            self.assertEqual(self.report["reason"], event["reason"])
            for key in ("status", "cohort_status", "resource_status", "qualification"):
                self.assertEqual(self.report[key], "incomplete")
            self.assertNotIn("measured_gate", self.report)

    def test_rejects_bootstrap_even_if_pins_and_run_labels_agree(self):
        for changes in ({"DRIVER_SHA": self.env["GITHUB_SHA"]},
                        {"BASELINE_SHA": self.env["GITHUB_SHA"]},
                        {"BASELINE_SHA": "3a1a806ce4f20f824f6dccdb0898b8f8345ad39c"},
                        {"DRIVER_SHA": self.env["BASELINE_SHA"]},
                        {"GITHUB_WORKFLOW_SHA": "d" * 40}):
            env = {**self.env, **changes}
            env["TIRITH_LATENCY_DRIVER_SHA"] = env["DRIVER_SHA"]
            report = {**self.report, **{key.lower(): value for key, value in changes.items()}}
            with self.subTest(changes=changes), self.assertRaises(RUNNER.Refused):
                RUNNER.release_inputs(report, env)

    def test_release_labels_cannot_bless_changed_published_inputs(self):
        for key in ("baseline_lock", "baseline_manifest", "baseline_archive", "baseline_binary",
                    "baseline_.hooks-version"):
            hashes = {**self.report["sha256"], key: "f" * 64}
            env = {**self.env, "BASELINE_LOCK_SHA256": hashes["baseline_lock"]}
            with self.subTest(key=key), self.assertRaises(RUNNER.Refused):
                RUNNER.release_inputs(dict(self.report, sha256=hashes), env)

    def test_rejects_unpinned_driver_wrong_lock_and_unbound_run(self):
        for changes in ({"TIRITH_LATENCY_DRIVER_SHA": ""}, {"TIRITH_LATENCY_DRIVER_SHA": "d" * 40},
                        {"BASELINE_LOCK_SHA256": "0" * 64}, {"GITHUB_RUN_ATTEMPT": "4"},
                        {"GITHUB_SHA": "e" * 40}, {"GITHUB_RUN_ID": ""}):
            with self.subTest(changes=changes), self.assertRaises(RUNNER.Refused):
                RUNNER.release_inputs(self.report, {**self.env, **changes})

    def test_distinct_source_labels_do_not_turn_identical_subjects_into_an_improvement(self):
        hashes = self.report["sha256"]
        hashes.update(candidate_binary=hashes["baseline_binary"], candidate_hook=hashes["baseline_hook"])
        with self.assertRaises(RUNNER.Refused):
            RUNNER.release_inputs(self.report, self.env)

    def test_wrong_profile_or_missing_inputs_cannot_qualify(self):
        for change in ({"mode": "smoke"}, {"profile": "offline"}, {"verified_database": None},
                       {"baseline_kind": "development"}, {"baseline_version": "0.4.2"},
                       {"baseline_target": "aarch64-unknown-linux-gnu"},
                       {"verified_database": {"sequence": 123, "sha256": "d" * 64}},
                       {"sha256": {k: v for k, v in self.report["sha256"].items() if k != "harness"}}):
            with self.subTest(change=change), self.assertRaises(RUNNER.Refused):
                RUNNER.release_inputs({**self.report, **change}, self.env)


class ObserverAdmission(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "resources.json"
        self.arm = {"case_id": "comparison-01-baseline", "subject": "baseline",
                    "evidence_digest": "a" * 64, "unprotected": {"evidence_digest": "b" * 64}}
        self.report = {"measurement_id": "a" * 32, "github_run_attempt": "2", "shell": "zsh",
                       "host": {"system": "Linux"}, "sha256": {"baseline_hook": "c" * 64},
                       "sessions_per_arm": 100, "warm_per_session": 5}
        self.binding = RUNNER.resource_binding(self.report, self.arm)

    def write(self, row):
        self.path.write_text(json.dumps(row))
        return "resource-sha256: " + hashlib.sha256(self.path.read_bytes()).hexdigest()

    def test_tampering_cross_arm_replay_and_unbound_inputs_are_rejected(self):
        receipt = self.write(sidecar(self.binding))
        for change in ({"measurement_id": "a" * 31 + "b"}, {"shell": "bash"}, {"host": {"system": "Darwin"}},
                       {"github_run_attempt": "3"}, {"warm_per_session": 4}, {"sessions_per_arm": 1},
                       {"sha256": {"baseline_hook": "d" * 64}}):
            binding = RUNNER.resource_binding({**self.report, **change}, self.arm)
            with self.subTest(change=change), self.assertRaises(RUNNER.Refused):
                RUNNER.resource_sidecar(self.path, receipt, binding)
        for change in ({"case_id": "comparison-02-baseline"}, {"subject": "candidate"},
                       {"evidence_digest": "d" * 64}, {"unprotected": {"evidence_digest": "e" * 64}}):
            binding = RUNNER.resource_binding(self.report, {**self.arm, **change})
            with self.subTest(change=change), self.assertRaises(RUNNER.Refused):
                RUNNER.resource_sidecar(self.path, receipt, binding)
        for output in ("", receipt + "\n" + receipt, receipt + "x"):
            with self.subTest(output=output), self.assertRaises(RUNNER.Refused):
                RUNNER.resource_sidecar(self.path, output, self.binding)
        row = sidecar(self.binding)
        row["resources"]["lock_wait_ns"] += 1
        self.write(row)
        with self.assertRaises(RUNNER.Refused):
            RUNNER.resource_sidecar(self.path, receipt, self.binding)

    def test_receipt_alone_cannot_bless_partial_or_invalid_measurements(self):
        row = sidecar(self.binding)
        for change in ({"status": "degraded"}, {"scope": "leader"}, {"schema_version": True},
                       {"raw_output": "private-fixture-text"}, {"resources": {}},
                       {"resources": dict(row["resources"], process_launches=0)},
                       {"resources": dict(row["resources"], process_launches=1)},
                       {"resources": dict(row["resources"], lock_acquisitions=0)},
                       {"resources": dict(row["resources"], lock_wait_ns=False)},
                       {"resources": dict(row["resources"], detached_processes=None)},
                       {"resources": dict(row["resources"], filesystem_writes=-2)}):
            receipt = self.write({**row, **change})
            with self.subTest(change=change), self.assertRaises(RUNNER.Refused):
                RUNNER.resource_sidecar(self.path, receipt, self.binding)

    def test_native_trace_counts_calls_not_distinct_pids_or_terminal_writes(self):
        trace = RUNNER.OBSERVER.Trace()
        for event in (b'10 execve(0x1, 0x2, 0x3) = 0 <0.000000007>',
                      b'11 execve(0x1, 0x2, 0x3) = 0 <0.000000011>',
                      b'11 execveat(0x1, 0x2, 0x3, 0x4, 0x5) = 0 <0.000000009>',
                      b'11 execve(0x1, 0x2, 0x3) = -1 ENOENT (not found) <0.000000015>',
                      b'11 setsid() = 11 <0.000000005>',
                      b'11 write(1</dev/pts/0<char 136:0>>, ""..., 3) = 3 <0.000000011>',
                      b'11 writev(1<pipe:[2]>, [{iov_base=""..., iov_len=3}], 1) = 3 <0.000000011>',
                      b'11 write(3</fixture/log>, ""..., 2) = 2 <0.000000003>',
                      b'11 write(3</fixture/log>, ""..., 2) = -1 ENOSPC (full) <0.000000010>',
                      b'11 copy_file_range(5</fixture/in>, NULL, 4</fixture/out>, NULL, 88, 0) = 88 <0.000000005>',
                      b'11 flock(5</fixture/lock>, LOCK_EX|LOCK_NB) = 0 <0.000000031>',
                      b'11 flock(5</fixture/lock>, LOCK_UN) = 0 <0.000000099>',
                      b'11 fcntl(5</fixture/lock>, F_SETLKW, {l_type=F_WRLCK}) = 0 <1.000000009>',
                      b'11 fcntl(5</fixture/lock>, F_SETLK, {l_type=F_UNLCK}) = 0 <0.000000099>'):
            trace.event(event)
        self.assertEqual(trace.counters([11, 13]), {"process_launches": 3, "lock_wait_ns": 1_000_000_040,
                                                    "lock_acquisitions": 2, "filesystem_writes": 2,
                                                    "detached_processes": 2})
        with self.assertRaises(RUNNER.OBSERVER.Incomplete):
            trace.counters(None)

    @staticmethod
    def native_runner(data, status):
        # Feed the anonymous trace pipe in-process, without invoking a tracer.
        def run(argv, env, timeout):
            writer = int(Path(argv[argv.index("-o") + 1]).name)
            with os.fdopen(os.dup(writer), "wb") as pipe:
                pipe.write(data)
            return subprocess.CompletedProcess([], status, OK if not status else "private-fixture-text")

        return run

    @classmethod
    def native_replay(cls, data, status=0):
        return RUNNER.OBSERVER.observe(cls.native_runner(data, status), "fixture-tracer", ["fixture-driver"], {}, 2)

    def test_native_probe_requires_success_and_a_traced_launch(self):
        launch = b"10 execve(0x1, 0x2, 0x3) = 0 <0.000000001>\n"
        self.assertTrue(RUNNER.OBSERVER.supported(self.native_runner(launch, 0), "fixture-tracer"))
        for data, status in ((b"", 1), (launch, 1), (b"", 0), (launch + b"truncated", 0),
                             (b"10 execve(0x1, 0x2, 0x3) = -1 (errno 2) <0.000000001>\n", 0)):
            with self.subTest(data=data, status=status):
                self.assertFalse(RUNNER.OBSERVER.supported(self.native_runner(data, status), "fixture-tracer"))

    NATIVE_START = b"""\
   10 execve(0xffffbeef1230, 0xffffbeef1240, 0xffffbeef1250) = 0 <0.000000001>
   11 execve(0x1, 0x2, 0x3) = 0x0 <0.000000002>
   12 execveat(0xffffff9c, 0x1, 0x2, 0x3, 0) = 0 <0.000000003>
   11 setsid() = 11 <0.000000004>
"""

    def test_native_replay_rejects_malformed_launches_and_session_records(self):
        complete = self.NATIVE_START + b"""\
   11 execveat(0, 0x1, 0x2, 0x3, 0x1000) = -1 (errno 2) <0.000000005>
   11 setsid() = -1 EPERM (Operation not permitted) <0.000000006>
   11 write(3</fixture/log>, ""..., 2) = 2 <0.000000007>
   11 flock(5</fixture/lock>, LOCK_EX) = 0 <0.000000008>
"""
        result, trace = self.native_replay(complete)
        RUNNER.test_passed(result)
        self.assertEqual(trace.counters([])["process_launches"], 3)
        # A bad record invalidates even an otherwise sufficient observation.
        for bad in (b"execve() = 0", b"execve(0x1, 0x2) = 0", b"execve(0x1, 0x2, 0x3, 0x4) = 0",
                    b"execve(0x, 0x2, 0x3) = 0", b"execve(0x1, 0x0, 0x3) = 0",
                    b"execve(0x1, 0x2, 0x123456789abcdef00) = 0", b"execve(0x1, 0x2, ...) = 0",
                    b"execve(private-fixture-text, 0x2, 0x3) = -1 (errno 2)",
                    b"execveat() = 0", b"execveat(0x1, 0x2, 0x3, 0x4) = 0",
                    b"execveat(0, 0x1, 0x2, 0x3, 0, 0) = 0", b"execveat(0, 0x1, 0x2, 0xg, 0) = 0",
                    b"execveat(, 0x1, 0x2, 0x3, 0) = 0", b"execveat(0, 0x1, 0x2, 0x3, ) = 0",
                    b"setsid(0) = 11", b"setsid( ) = 11", b"setsid() = 0", b"execve(0x1, 0x2, 0x3) = 1"):
            with self.subTest(bad=bad):
                result, trace = self.native_replay(complete + b"11 " + bad + b" <0.000000009>\n")
                RUNNER.test_passed(result)
                self.assertIsNone(trace)

    def test_native_lock_retries_leave_wait_unmeasured_even_after_success(self):
        start = self.NATIVE_START + b'11 write(3</fixture/log>, ""..., 2) = 2 <0.000000007>\n'
        for operation, error in (
                (b"flock(5</fixture/lock>, LOCK_EX|LOCK_NB)", b"EAGAIN (Resource temporarily unavailable)"),
                (b"flock(5</fixture/lock>, LOCK_SH|LOCK_NB)", b"EWOULDBLOCK (Operation would block)"),
                (b"fcntl(5</fixture/lock>, F_SETLK, {l_type=F_WRLCK})", b"EACCES (Permission denied)"),
                (b"fcntl(5</fixture/lock>, F_OFD_SETLK, {l_type=F_RDLCK})", b"EAGAIN (Try again)"),
                (b"flock(5</fixture/lock>, LOCK_EX)", b"EINTR (Interrupted system call)")):
            failed = b"11 %s = -1 %s <0.000000023>\n" % (operation, error)
            acquired = b"11 %s = 0 <0.000000024>\n" % operation
            for attempts in (1, 2):
                with self.subTest(operation=operation, attempts=attempts):
                    result, trace = self.native_replay(start + failed * attempts + acquired)
                    RUNNER.test_passed(result)
                    with self.assertRaises(RUNNER.OBSERVER.UnmeasuredLockWait) as caught:
                        trace.counters([11])
                    self.assertEqual(RUNNER.reason(caught.exception), "unmeasured lock retry interval")

    def test_native_replay_decodes_returned_devices_socket_arrows_and_flags(self):
        result, trace = self.native_replay(self.NATIVE_START + b"""\
   11 fcntl(0</dev/pts/0<char 136:0>>, F_DUPFD_CLOEXEC, 10) = 10</dev/pts/0<char 136:0>> <0.000032667>
   11 fcntl(10</dev/pts/0<char 136:0>>, F_GETFL) = 0x8002 (flags O_RDWR|O_LARGEFILE) <0.000000010>
   11 fcntl(1<pipe:[101]>, F_DUPFD, 11) = 11<pipe:[101]> <0.000000011>
   11 fcntl(5</fixture/file (deleted)>, F_DUPFD, 12) = 12</fixture/file (deleted)> <0.000000012>
   11 fcntl(6<UNIX-STREAM:[101->102]>, F_DUPFD, 13) = 13<UNIX-STREAM:[101->102]> <0.000000013>
   11 fcntl(3<{eventfd-count=0, eventfd-id=8, eventfd-semaphore=0}>, F_DUPFD_CLOEXEC, 25) = 25<{eventfd-count=0, eventfd-id=8, eventfd-semaphore=0}> <0.000068333>
   11 write(25<{eventfd-count=0xa, eventfd-id=9, eventfd-semaphore=1}>, ""..., 8) = 8 <0.000126833>
   11 fcntl(12</fixture/file (deleted)>, F_GETFD) = 0x1 (flags FD_CLOEXEC) <0.000000014>
   11 fcntl(14, F_GETFD) = -1 EBADF (Bad file descriptor) <0.000000015>
   11 write(13<UNIX-STREAM:[101->102,"/fixture/sock"]>, ""..., 3) = 3 <0.000000016>
   11 write(6<TCPv6:[[::1]:1234->[::1]:4321]>, ""..., 3) = 3 <0.000000017>
   11 write(7<socket:[223]>, ""..., 3) = 3 <0.000000018>
   11 write(8</dev/fixture<block 8:0>>, ""..., 3) = 3 <0.000000019>
   11 write(12</fixture/file (deleted)>, ""..., 3) = 3 <0.000000020>
   11 splice(5</fixture/in, name>, NULL, 4<pipe:[103]>, NULL, 3, 0) = 3 <0.000000021>
   11 copy_file_range(5</fixture/in, name>, [0 => 3], 4</fixture/out>, NULL, 3, 0) = 3 <0.000000022>
   11 fcntl(5</fixture/lock>, F_OFD_SETLKW, {l_type=F_RDLCK, l_whence=SEEK_SET, l_start=0, l_len=0}) = 0 <0.000000024>
   11 fcntl(5</fixture/lock>, F_OFD_SETLK, {l_type=F_UNLCK}) = 0 <0.000000025>
""")
        RUNNER.test_passed(result)
        self.assertEqual(trace.counters([11]), {"process_launches": 3, "filesystem_writes": 2,
                                               "lock_acquisitions": 1, "lock_wait_ns": 24,
                                               "detached_processes": 1})

    def test_native_replay_counts_deleted_files_but_not_pty_master_writes(self):
        result, trace = self.native_replay(self.NATIVE_START + b"""\
   11 write(3</dev/pts/ptmx<char 5:2 @/dev/pts/1>>, ""..., 1) = 1 <0.000004000>
   11 fcntl(3</dev/pts/ptmx<char 5:2 @/dev/pts/1>>, F_DUPFD_CLOEXEC, 10) = 10</dev/pts/ptmx<char 5:2 @/dev/pts/1>> <0.000004000>
   11 write(10</dev/pts/ptmx<char 5:2 @/dev/pts/1>>, ""..., 2) = 2 <0.000003000>
   11 fcntl(5</tmp/inert.lock>(deleted), F_GETFD) = 0x1 (flags FD_CLOEXEC) <0.000003000>
   11 fcntl(5</tmp/inert.lock>(deleted), F_DUPFD, 12) = 12</tmp/inert.lock>(deleted) <0.000004000>
   11 flock(5</tmp/inert.lock>(deleted), LOCK_EX) = 0 <0.000000041>
   11 write(12</tmp/inert.lock>(deleted), ""..., 3) = 3 <0.000000020>
   11 flock(5</tmp/inert.lock>(deleted), LOCK_UN) = 0 <0.000003000>
   11 write(6</fixture/log>, ""..., 2) = 2 <0.000000003>
   11 write(7</dev/pts/0<char 136:0>>(deleted), ""..., 1) = 1 <0.000000012>
""")
        RUNNER.test_passed(result)
        self.assertEqual(trace.counters([11]), {"process_launches": 3, "filesystem_writes": 2,
                                               "lock_acquisitions": 1, "lock_wait_ns": 41,
                                               "detached_processes": 1})

    def test_malformed_descriptor_annotations_reject_arguments_and_results(self):
        trace = RUNNER.OBSERVER.Trace()
        valid = b"</fixture/private-fixture-text>"
        for bad in (b"</dev/pts/ptmx<char 5:2 @/dev/pts/1>",
                    b"</dev/pts/ptmx<char 5:2 @/dev/pts/>>",
                    b"</dev/pts/ptmx<char 5:2 @/dev/pts/12345678901>>",
                    b"</dev/pts/ptmx<char 5:2 @/dev/pts/1/extra>>",
                    b"</dev/pts/ptmx<char 5:2 @/tmp/1>>",
                    b"</dev/pts/ptmx<block 5:2 @/dev/pts/1>>",
                    b"</dev/pts/ptmx<char 136:0 @/dev/pts/1>>",
                    b"</tmp/inert.lock>(deleted",
                    b"</tmp/inert.lock>(deleted)(deleted)",
                    b"</tmp/inert.lock>(removed)",
                    b"<{eventfd-count=0x, eventfd-id=8, eventfd-semaphore=0}>",
                    b"<{eventfd-count=0, eventfd-id=-1, eventfd-semaphore=0}>",
                    b"<{eventfd-count=0, eventfd-id=8, eventfd-semaphore=2}>",
                    b"<{eventfd-count=0, eventfd-id=8, eventfd-semaphore=0, extra=1}>",
                    b"<pipe:[101]>(deleted)"):
            for arg, returned in ((bad, valid), (valid, bad)):
                line = b"11 fcntl(3%s, F_DUPFD, 10) = 10%s <0.000004000>" % (arg, returned)
                with self.subTest(annotation=bad, argument=arg == bad):
                    with self.assertRaises(RUNNER.OBSERVER.Incomplete) as caught:
                        trace.event(line)
                    self.assertNotIn("private-fixture-text", RUNNER.reason(caught.exception))

    def test_bad_record_drains_past_pipe_capacity_without_hiding_driver_failure(self):
        # A reader that stops at the first malformed line breaks the writer.
        for bad in (b"private-fixture-text", b"x" * (RUNNER.OBSERVER.MAX_LINE + 1)):
            with self.subTest(size=len(bad)):
                result, trace = self.native_replay(bad + b"\n" + b"x" * (1024 * 1024), status=8)
                self.assertIsNone(trace)
                with self.assertRaisesRegex(RUNNER.Refused, "^PTY test failed$"):
                    RUNNER.test_passed(result)

    def test_bad_traces_cannot_be_misreported_as_no_activity(self):
        trace = RUNNER.OBSERVER.Trace()
        with self.assertRaises(RUNNER.OBSERVER.Incomplete):
            trace.counters([])
        for line in (b'11 write(3, ""..., 5) = 5 <0.001000000>', b'11 flock(3, LOCK_EX <unfinished ...>',
                     b'11 write(3<unknown>, ""..., 5) = 5 <0.001000000>',
                     b'11 write(3</dev/pts/0<char 136:0>, ""..., 5) = 5 <0.001000000>',
                     b'11 write(3<UNIX-STREAM:[101->]>, ""..., 5) = 5 <0.001000000>',
                     b'11 write(3</fixture/out>, ""..., 5) = 5</fixture/out> <0.001000000>',
                     b'11 fcntl(3, F_DUPFD, 4) = 4</dev/pts/0<char 136:0> <0.000032667>',
                     b'11 fcntl(3, F_DUPFD, 4) = 4</dev/pts/0<char unknown>> <0.000032667>',
                     b'11 fcntl(3, F_DUPFD, 4) = 4<socket:[100]>> <0.000032667>',
                     b'11 fcntl(3, F_GETFL) = 0x8002 (flags O_RDWR <0.000000010>',
                     b'11 fcntl(3, F_SETLK) = 0 <0.000000001>',
                     b'11 unexpected(3, F_GETFD) = 0 <0.000000001>',
                     b'private-fixture-text', b'12 fcntl(4, F_SETLKW, 0x1) = 0 <0.000000001>'):
            with self.subTest(line=line), self.assertRaises(RUNNER.OBSERVER.Incomplete):
                trace.event(line)

    def test_trace_stream_rejects_truncation_without_publishing_the_line(self):
        reader, writer = os.pipe()
        with os.fdopen(writer, "wb") as output:
            output.write(b'17 execve(0x1, 0x2, 0x3) = 0 <0.000000007>\nprivate-fixture-text')
        with self.assertRaises(RUNNER.OBSERVER.Incomplete) as caught:
            RUNNER.OBSERVER.read_trace(os.fdopen(reader, "rb"), time.monotonic() + 1)
        self.assertNotIn("private-fixture-text", RUNNER.reason(caught.exception))

    def test_bound_sidecar_and_paired_startup_qualify_only_a_complete_gate(self):
        receipt = self.write(sidecar(self.binding))
        counters, _ = RUNNER.resource_sidecar(self.path, receipt, self.binding)
        evidence = {"binding_sha256": self.binding, "status": "passed", "errors": 0, "sessions": 1,
                    "database_stale": False, "resources": counters}
        baseline = Comparisons.arm()
        baseline.update(database_stale=False, resources={})
        baseline["timings_ns"]["startup_overhead"] = RUNNER.startup_overhead([120], [31], 1)
        for change in ({"binding_sha256": "d" * 64}, {"errors": 1}, {"sessions": 0}, {"status": "incomplete"}):
            with self.subTest(change=change), self.assertRaises(RUNNER.Refused):
                RUNNER.add_resources(baseline, {**evidence, **change}, 1, self.binding)
        RUNNER.add_resources(baseline, evidence, 1, self.binding)
        before = RUNNER.metrics(baseline)
        self.assertEqual(before["filesystem_writes"], 47)
        self.assertEqual(before["startup_overhead_p95_ns"], 89)
        after = dict(before, warm_p95_ns=50)
        limits = RUNNER.calibrate([RUNNER.improvement(before, before)] * 3)
        gate = RUNNER.thresholds(limits, [RUNNER.improvement(before, after)] * 3)
        self.assertEqual(gate["status"], "passed")
        for key in ("startup_overhead_p95_ns", "filesystem_writes"):
            trial = RUNNER.improvement(before, {**after, key: None})
            self.assertEqual(RUNNER.thresholds(limits, [trial] * 3)["status"], "incomplete")


class Comparisons(unittest.TestCase):
    def test_full_pairs_are_independent_and_calibration_precedes_the_candidate(self):
        batch = list(RUNNER.schedule(False))
        self.assertEqual([phase for phase, _, _ in batch], ["calibration"] * 3 + ["comparison"] * 3)
        for start, other in ((0, "repeat"), (3, "candidate")):
            self.assertEqual([order for _, _, order in batch[start:start + 3]],
                             [["baseline", other], [other, "baseline"], ["baseline", other]])

    def test_nearest_rank_pools_samples_not_session_percentiles(self):
        rows = [dict(fixture(), first_ns=i, warm_ns=list(range(5 * i, 5 * i - 5, -1)))
                for i in range(100, 0, -1)]
        stats = RUNNER.summarize(rows, 100, 5)
        self.assertEqual(stats["first"], {"count": 100, "p50": 50, "p95": 95, "p99": 99})
        self.assertEqual(stats["warm"], {"count": 500, "p50": 250, "p95": 475, "p99": 495})
        self.assertEqual(stats["block"]["p95"], 80)
        self.assertEqual(stats["warning"]["p95"], 20)
        with self.assertRaises(RUNNER.Refused):
            RUNNER.summarize(rows[:-1], 100, 5)
        rows[-1]["warm_ns"].pop()
        with self.assertRaises(RUNNER.Refused):
            RUNNER.summarize(rows, 100, 5)

    def test_absolute_objectives_show_misses_and_no_invented_startup_overhead(self):
        timings = {"warm": {"p50": 15_000_000, "p95": 70_000_000}, "startup": {"p95": 75_000_000}}
        local = RUNNER.objectives(timings, "default")
        self.assertTrue(local["warm_p50"]["initial_met"])
        self.assertFalse(local["warm_p50"]["stretch_met"])
        self.assertFalse(local["warm_p95"]["initial_met"])
        self.assertIsNone(local["startup_overhead"]["initial_met"])
        self.assertTrue(RUNNER.objectives(timings, "custom")["warm_p95"]["initial_met"])

    def test_startup_uses_signed_paired_deltas_not_two_percentiles(self):
        overhead = RUNNER.startup_overhead([10, 90, 45], [50, 40, 60], 3)
        self.assertEqual(overhead, {"count": 3, "p50": -15, "p95": 50, "p99": 50})
        goals = RUNNER.objectives({"startup_overhead": overhead}, "default")
        self.assertEqual(goals["startup_overhead"]["observed_ns"], 50)
        self.assertEqual(RUNNER.improvement({"startup": -10}, {"startup": -5}), {"startup": -50})
        with self.assertRaises(RUNNER.Refused):
            RUNNER.startup_overhead([20, 10], [3], 2)

    @staticmethod
    def arm(warm=100, **resources):
        timings = {key: {"p50": 5, "p95": 100} for key in RUNNER.TIMINGS}
        timings["warm"]["p95"] = warm
        counters = dict(cpu_ns=100, peak_rss_bytes=1000, process_launches=200, lock_wait_ns=0,
                        filesystem_writes=40, detached_processes=0)
        return {"timings_ns": timings, "resources": {**counters, **resources}}

    def test_each_missing_resource_blocks_even_a_large_improvement(self):
        baseline = RUNNER.metrics(self.arm())
        faster = RUNNER.metrics(self.arm(warm=10))
        unchanged = RUNNER.improvement(baseline, baseline)
        improved = RUNNER.improvement(baseline, faster)
        for key in ("cpu_ns", "peak_rss_bytes", "process_launches", "lock_wait_ns",
                    "filesystem_writes", "detached_processes"):
            incomplete = self.arm(warm=10)
            del incomplete["resources"][key]
            partial = RUNNER.improvement(baseline, RUNNER.metrics(incomplete))
            for calibration, trial in (([unchanged] * 3, [improved, partial, improved]),
                                       ([unchanged, {**unchanged, key: None}, unchanged], [improved] * 3)):
                with self.subTest(key=key):
                    gate = RUNNER.thresholds(RUNNER.calibrate(calibration), trial)
                    self.assertTrue(gate["target_exceeds_noise"])
                    self.assertEqual(gate["status"], "incomplete")
                    self.assertEqual(gate["unmeasured"], [key])

        # Omitting the whole scope cannot silently redefine the metric set.
        gate = RUNNER.thresholds({"warm_p95_ns": 1}, [{"warm_p95_ns": 90}] * 3)
        self.assertEqual(gate["status"], "incomplete")
        self.assertIn("detached_processes", gate["unmeasured"])

    def test_invalid_resource_values_are_not_evidence(self):
        for key, value in (("lock_wait_ns", False), ("detached_processes", -1),
                           ("process_launches", 0), ("cpu_ns", 0), ("filesystem_writes", "3")):
            with self.subTest(key=key, value=value), self.assertRaises(RUNNER.Refused):
                RUNNER.metrics(self.arm(**{key: value}))

    def test_regression_is_not_hidden_by_a_different_unmeasured_resource(self):
        baseline = RUNNER.metrics(self.arm(detached_processes=None))
        slower = RUNNER.metrics(self.arm(warm=50, filesystem_writes=44, detached_processes=None))
        calibration = RUNNER.calibrate([RUNNER.improvement(baseline, baseline)] * 3)
        gate = RUNNER.thresholds(calibration, [RUNNER.improvement(baseline, slower)] * 3)
        self.assertEqual(gate["status"], "failed")
        self.assertEqual(gate["unmeasured"], ["detached_processes"])
        self.assertEqual(gate["regressions"], ["filesystem_writes"])

    def test_median_must_beat_worst_absolute_noise_and_resources_cannot_regress(self):
        def change(warm, cpu):
            return RUNNER.improvement(RUNNER.metrics(self.arm()), RUNNER.metrics(self.arm(warm, cpu_ns=cpu)))

        unchanged = [change(106, 99), change(98, 103), change(103, 102)]
        calibration = RUNNER.calibrate(unchanged)
        trial = [change(10, 100), change(94, 100), change(98, 100)]
        tied = RUNNER.thresholds(calibration, trial)
        self.assertEqual(tied["tolerance_pct"]["warm_p95_ns"], 6)
        self.assertEqual(tied["status"], "inconclusive")
        trial[1] = change(90, 100)
        self.assertEqual(RUNNER.thresholds(calibration, trial)["status"], "passed")
        trial[0] = trial[1] = change(90, 104)
        result = RUNNER.thresholds(calibration, trial)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["regressions"], ["cpu_ns"])
        trial[0] = change(90, None)
        self.assertEqual(RUNNER.thresholds(calibration, trial)["status"], "incomplete")
        with self.assertRaises(RUNNER.Refused):
            RUNNER.calibrate(unchanged[:-1])
        with self.assertRaises(RUNNER.Refused):
            RUNNER.thresholds(calibration, trial[:-1])


class InertRunnerBoundary(unittest.TestCase):
    """Exercise CLI ownership, arm selection and retention, not Tirith itself."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.out = self.root / "evidence"
        self.private = self.root / "private"
        self.private.mkdir(mode=0o700)
        self.shell = "zsh" if sys.platform == "darwin" else "bash"
        self.driver = self.root / "fixture-driver"
        self.argv = [sys.executable, "-B", str(SCRIPT), "--smoke", "--harness", str(self.driver),
                     "--shell", self.shell, "--profile", "offline", "--output", str(self.out)]
        for arm in ("baseline", "candidate"):
            parent = self.root / (arm + " fixture")
            hooks = parent / "shell/lib"
            hooks.mkdir(parents=True)
            (hooks / RUNNER.HOOKS[self.shell]).write_text(arm)
            binary = parent / "tirith"
            binary.write_text('''#!/bin/sh
set -eu
printf "_TIRITH_INIT_VERSION='0.0.1'\\nsource '%s/lib/%s-hook.%s' --tirith-executable '%s'\\nunset _TIRITH_INIT_VERSION\\n" "$TIRITH_SHELL_DIR" "$3" "$3" "$0"
''')
            binary.chmod(0o700)
            self.argv += ["--" + arm, str(binary), "--" + arm + "-hooks", str(hooks)]

    def stage_fixture(self, fail=False, change_hook=False, bad_reference=False, observer=None):
        payload = dict(fixture(), shell=self.shell, untrusted_output="private-fixture-text")
        reference = dict(reference_fixture(), shell=self.shell, ordered_effects=not bad_reference)
        failure = {"schema_version": 1, "status": "failed", "case": "Approve", "stage": "prompt terminal mode"}
        alter = f'echo altered > "$TIRITH_CERTIFY_HOOK_DIR/{RUNNER.HOOKS[self.shell]}"' if change_hook else ":"
        self.driver.write_text(f'''#!/bin/sh
set -eu
test "$TIRITH_CERTIFY_SHELLS" = "$TIRITH_LATENCY_SHELL"
test -x "$TIRITH_CERTIFY_{self.shell.upper()}"
test "${{TIRITH_LATENCY_RESOURCE_REPORT-unset}}" = unset
test "${{TIRITH_LATENCY_RESOURCE_BINDING-unset}}" = unset
test "$TIRITH_LATENCY_SAMPLES" = 2
test "${{TIRITH_LOG-unset}}" = unset
test "${{TIRITH_OFFLINE-unset}}" = unset
test "${{TIRITH-unset}}" = unset
test ! -e "$TIRITH_LATENCY_REPORT"
mkdir "$TMPDIR/driver-fixture"
printf private-fixture-text > "$TMPDIR/driver-fixture/marker"
test "${{TIRITH_CERTIFY_BINARY%/*}}/shell/lib" = "$TIRITH_CERTIFY_HOOK_DIR"
if [ "$*" = '--ignored --exact unprotected_shell_latency --test-threads=1' ]; then
  test "$TIRITH_LATENCY_PROFILE" = unprotected
  test "${{TIRITH_LATENCY_DB-unset}}" = unset
  cat > "$TIRITH_LATENCY_REPORT" <<'REFERENCE'
{json.dumps(reference)}
REFERENCE
  cat <<'RESULT'
{OK.replace(RUNNER.TEST, RUNNER.REFERENCE)}RESULT
  exit 0
fi
test "$*" = '--ignored --exact protected_shell_latency --test-threads=1'
test "$TIRITH_LATENCY_PROFILE" = offline
case "$TIRITH_CERTIFY_BINARY" in
  *"/baseline fixture/tirith") {alter} ;;
  *"/candidate fixture/tirith")
    if {":" if fail else "false"}; then
      echo '{json.dumps(failure)}' > "$TIRITH_LATENCY_REPORT"
      echo private-fixture-text
      exit 8
    fi ;;
esac
cat > "$TIRITH_LATENCY_REPORT" <<'DATA'
{json.dumps(payload)}
DATA
cat <<'RESULT'
{OK}RESULT
''')
        self.driver.chmod(0o700)
        env = dict(os.environ, TIRITH="0", TIRITH_OFFLINE="1", TIRITH_LOG="0", TMPDIR=str(self.private))
        env.pop("TIRITH_LATENCY_DB", None)
        if observer:
            collector = self.root / "fixture-observer"
            collector.write_text(f'''#!{sys.executable} -I
import hashlib, json, os, subprocess, sys
from pathlib import Path
path = Path(os.environ.pop("TIRITH_LATENCY_RESOURCE_REPORT"))
binding = os.environ.pop("TIRITH_LATENCY_RESOURCE_BINDING")
assert not path.exists()
subprocess.run(sys.argv[1:], check=True)
row = {sidecar("")!r}
row["binding_sha256"] = binding
data = json.dumps(row).encode()
path.write_bytes(data)
print("resource-sha256:", hashlib.sha256(data).hexdigest())
if {observer == "tamper"!r}:
    path.write_bytes(data + b" ")
''')
            collector.chmod(0o700)
            self.argv += ["--resource-observer", str(collector)]
            env["TIRITH_LATENCY_OBSERVER_SHA256"] = ("0" * 64 if observer == "unreviewed"
                                                    else hashlib.sha256(collector.read_bytes()).hexdigest())
        return env

    def run_fixture(self, **options):
        env = self.stage_fixture(**options)
        result = subprocess.run(self.argv, env=env, text=True, capture_output=True, timeout=30)
        self.assertNotIn(str(self.root), result.stdout + result.stderr)
        report = json.loads((self.out / "report.json").read_text())
        for path in self.out.iterdir():
            body = path.read_text()
            self.assertNotIn("private-fixture-text", body)
            self.assertNotIn(str(self.root), body)
        return result, report

    def test_smoke_is_one_sanitized_pair_and_never_qualifies(self):
        result, report = self.run_fixture()
        self.assertEqual(result.returncode, 0, (result.stderr, report))
        self.assertEqual(list(self.private.rglob("driver-fixture")), [])
        self.assertFalse(report["speed_claim"])
        self.assertEqual(report["qualification"], "inconclusive")
        pair, = report["pairs"]
        self.assertEqual(pair["order"], ["baseline", "candidate"])
        for name, row in pair["arms"].items():
            self.assertEqual(row["sessions"], 1)
            self.assertEqual(row["warm_samples"], 2)
            self.assertEqual(row["child_diagnostics"]["waited_drivers"], 1)
            self.assertIsNone(row["resources"]["process_launches"])
            self.assertIsNone(row["resources"]["filesystem_writes"])
            self.assertIsNone(row["resources"]["detached_processes"])
            self.assertNotIn("timings_ns", row)
            self.assertEqual(report["sha256"][name + "_hook"], hashlib.sha256(name.encode()).hexdigest())
            evidence = (self.out / row["evidence_location"]).read_bytes()
            self.assertEqual(hashlib.sha256(evidence).hexdigest(), row["evidence_digest"])
            self.assertEqual(json.loads(evidence)["first_ns"], 30)
            bare = row["unprotected"]
            self.assertEqual(bare["sessions"], 1)
            self.assertEqual(bare["warm_samples"], 2)
            self.assertEqual(bare["child_diagnostics"]["waited_drivers"], 1)
            reference = json.loads((self.out / bare["evidence_location"]).read_text())
            self.assertEqual(reference["startup_ns"], 35)
            self.assertEqual(row["startup_overhead_ns"], 65)
            self.assertTrue(reference["advisory_only"])
            self.assertNotIn("controls", reference)
        self.assertNotIn("unprotected startup reference", report["unmeasured"])

    def test_no_hook_failure_cannot_be_silently_discarded(self):
        result, report = self.run_fixture(bad_reference=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(report["reason"], "invalid no-hook reference")
        self.assertEqual(report["pairs"][0]["arms"]["baseline"]["unprotected"]["errors"], 1)

    def test_independent_observer_replays_without_contributing_timing_samples(self):
        result, report = self.run_fixture(observer="pinned")
        self.assertEqual(result.returncode, 0, (result.stderr, report))
        self.assertIn("resources: passed", result.stdout)
        self.assertEqual(report["unmeasured"], [])
        self.assertEqual(report["qualification"], "inconclusive")
        bindings = set()
        for row in report["pairs"][0]["arms"].values():
            self.assertEqual(row["resources"]["process_launches"], 13)
            self.assertEqual(row["warm_samples"], 2)
            evidence = row["resource_evidence"]
            self.assertEqual(evidence["binding_sha256"], RUNNER.resource_binding(report, row))
            event = json.loads((self.out / evidence["evidence_location"]).read_text())
            self.assertNotIn("warm_ns", event)
            self.assertNotIn("startup_ns", event)
            self.assertTrue(event["controls"]["audit"])
            bindings.add(event["binding_sha256"])
        self.assertEqual(len(bindings), 2)

    def incomplete_native_smoke(self, tracer):
        # Exercise the real controls and file checkpoints without making this
        # test process a subreaper or relying on the host's strace installation.
        env = self.stage_fixture()
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env, clear=True), redirect_stdout(out), redirect_stderr(err), \
                patch.object(RUNNER, "_linux_tracer", return_value=tracer), \
                patch.object(RUNNER, "run_arm", RUNNER.arm), patch.object(RUNNER, "adopt_orphans", return_value=False):
            code = RUNNER.main([*self.argv[3:], "--observe-resources"])
        self.assertNotEqual(code, 0)
        self.assertIn("resources: incomplete", out.getvalue())
        report = json.loads((self.out / "report.json").read_text())
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["resource_status"], "incomplete")
        if tracer is None:
            self.assertIn("6.6+", report["resource_reason"])
            self.assertIn("--kill-on-exit", err.getvalue())
        self.assertEqual(report["cohort_status"], "passed")
        arms = report["pairs"][0]["arms"]
        self.assertEqual(set(arms), {"baseline", "candidate"})
        for arm in arms.values():
            self.assertEqual(arm["startup_overhead_ns"], 65)
            self.assertEqual(json.loads((self.out / arm["evidence_location"]).read_text())["warm_ns"], [10, 20])
        return arms

    def test_unavailable_tracer_does_not_pass_requested_resource_smoke(self):
        for arm in self.incomplete_native_smoke(None).values():
            self.assertNotIn("resource_evidence", arm)

    def test_incomplete_syscall_replays_preserve_both_timing_cohorts(self):
        for arm in self.incomplete_native_smoke(self.driver).values():
            evidence = arm["resource_evidence"]
            self.assertEqual(evidence["status"], "incomplete")
            self.assertEqual(evidence["reason"], "incomplete syscall observation")

    def test_rejects_unpinned_observer_before_starting_measurements(self):
        result, report = self.run_fixture(observer="unreviewed")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(report["reason"], "unreviewed resource observer")
        self.assertNotIn("pairs", report)

    def test_sidecar_mutation_preserves_timing_evidence_but_fails_gate(self):
        result, report = self.run_fixture(observer="tamper")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(report["reason"], "resource sidecar digest mismatch")
        baseline = report["pairs"][0]["arms"]["baseline"]
        self.assertEqual(baseline["status"], "passed")
        self.assertEqual(baseline["resource_evidence"]["status"], "failed")
        self.assertIsNone(baseline["resources"]["process_launches"])

    def test_changed_input_stops_before_the_other_arm(self):
        result, report = self.run_fixture(change_hook=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(report["reason"], "measurement input changed")
        self.assertEqual(list(report["pairs"][0]["arms"]), ["baseline"])

    def test_smoke_cannot_be_requested_as_release_evidence(self):
        self.argv.append("--release")
        result, report = self.run_fixture()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(report["status"], "failed")
        self.assertNotIn("pairs", report)

    def test_no_implicit_online_run_without_a_signed_database_fixture(self):
        self.argv[self.argv.index("offline")] = "default"
        result, report = self.run_fixture()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(report["reason"], "TIRITH_LATENCY_DB required")
        self.assertNotIn("pairs", report)

    def test_failed_candidate_preserves_the_first_arm_and_redacts_output(self):
        result, report = self.run_fixture(fail=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(report["status"], "failed")
        arms = report["pairs"][0]["arms"]
        self.assertEqual(arms["baseline"]["status"], "passed")
        self.assertEqual(arms["candidate"]["errors"], 1)
        self.assertEqual(arms["candidate"]["sessions"], 0)
        event = json.loads((self.out / arms["candidate"]["evidence_location"]).read_text())
        self.assertEqual(event["driver_case"], "Approve")
        self.assertEqual(event["driver_stage"], "prompt terminal mode")
        self.assertNotIn("private-fixture-text", result.stdout + result.stderr)
        kept, = self.private.rglob("driver-fixture")
        self.assertEqual(kept.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual((kept / "marker").read_text(), "private-fixture-text")


if __name__ == "__main__":
    unittest.main()
