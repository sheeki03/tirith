#!/usr/bin/env python3
"""Inert policy fixtures and an offline Cargo directory-source round trip."""

from copy import deepcopy
from datetime import date
import importlib.util
import io
import json
import os
from pathlib import Path
import select
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("health", Path(__file__).with_name("dependency-health.py"))
HEALTH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HEALTH)
TODAY = date(2026, 5, 17)
FIRST = "RUSTSEC-2025-9001"
SECOND = "RUSTSEC-2025-9002"


def review(advisory, deadline="2026-05-17", reason="Only the test reader uses this format."):
    return f"# {advisory} review-by: {deadline}; reason: {reason}"


def policy(ids, *notes):
    return "\n".join(["[advisories]", *notes, "ignore = " + json.dumps(ids)])


def results(deny, audit):
    return {case: (status, evidence) for case, status, _, evidence in HEALTH.policy_checks(deny, audit, TODAY)}


class AdvisoryPolicy(unittest.TestCase):
    def test_order_independent_and_review_deadline_inclusive(self):
        deny = policy([FIRST, SECOND], review(FIRST), review(SECOND, "2026-05-18"))
        for header in ("[advisories]", "[ advisories ]", '["advisories"]', "['advisories'] # exceptions"):
            with self.subTest(header=header):
                report = results(deny.replace("[advisories]", header), policy([SECOND, FIRST]))
                self.assertEqual(report["parity"][0], "passed")
                self.assertEqual(report["reviews"][0], "passed")
                self.assertEqual(report["reviews"][1]["reviews"][SECOND]["review_by"], "2026-05-18")

    def test_bidirectional_drift_ignores_comments_and_other_sections(self):
        deny = policy([FIRST], review(FIRST)) + f'\n[licenses]\nignore = ["{SECOND}"]'
        audit = policy([SECOND], f'# "{FIRST}"')
        status, evidence = results(deny, audit)["parity"]
        self.assertEqual(status, "failed")
        self.assertEqual(evidence, {"deny_only": [FIRST], "audit_only": [SECOND]})

    def test_duplicates_invalid_ids_and_broken_toml_are_not_empty_or_equal_sets(self):
        for broken in (policy([FIRST, FIRST]), policy([FIRST.lower()]), policy([FIRST + "x"]),
                       policy([42]), policy(FIRST), "[advisories]", "[advisories]\nignore = ["):
            with self.subTest(broken=broken):
                self.assertEqual(results(broken, policy([FIRST]))["parity"][0], "failed")
                self.assertEqual(results(policy([FIRST]), broken)["parity"][0], "failed")

    def test_missing_review_does_not_invalidate_equal_ignore_lists(self):
        deny = policy([FIRST, SECOND], review(FIRST)) + "\n[licenses]\n" + review(SECOND)
        report = results(deny, policy([FIRST, SECOND], review(SECOND)))
        self.assertEqual(report["parity"][0], "passed")
        self.assertEqual(report["reviews"][0], "incomplete")
        self.assertEqual(report["reviews"][1]["missing"], [SECOND])

    def test_multiline_value_cannot_supply_a_review_comment(self):
        deny = policy([FIRST]) + '\ncomment = """\n' + review(FIRST) + '\n"""'
        self.assertEqual(results(deny, policy([FIRST]))["reviews"][0], "failed")

    def test_header_in_multiline_value_does_not_move_a_review_between_sections(self):
        deny = policy([FIRST]) + '\n[licenses]\nnote = """\n["advisories"]\n"""\n' + review(FIRST)
        self.assertEqual(results(deny, policy([FIRST]))["reviews"][0], "incomplete")

    def test_expired_date_is_not_current(self):
        report = results(policy([FIRST], review(FIRST, "2026-05-16")), policy([FIRST]))
        status, detail = report["reviews"]
        self.assertEqual(status, "failed")
        self.assertIn(f"expired review for {FIRST}", detail["errors"])

    def test_malformed_date_empty_reason_and_duplicate_review_fail(self):
        for notes in ((review(FIRST, "2026-02-30"),), (review(FIRST, "20260517"),),
                      (review(FIRST, reason="  "),), (review(FIRST), review(FIRST))):
            with self.subTest(notes=notes):
                self.assertEqual(results(policy([FIRST], *notes), policy([FIRST]))["reviews"][0], "failed")

    def test_removed_exception_must_lose_its_note_too(self):
        report = results(policy([], review(FIRST)), policy([]))
        self.assertEqual(report["parity"][0], "passed")
        self.assertEqual(report["reviews"][0], "failed")

    def test_explicit_empty_lists_preserve_policy_evidence(self):
        report = results(policy([]), policy([]))
        self.assertEqual(report["parity"], ("passed", {"ids": []}))
        self.assertEqual(report["reviews"][0], "passed")
        self.assertEqual(report["reviews"][1]["reviews"], {})

    def test_empty_list_requires_an_explicit_matching_peer(self):
        empty = policy([])
        for other in ("", "[advisories]", "[licenses]\nignore = []", policy([FIRST], review(FIRST))):
            with self.subTest(other=other):
                self.assertEqual(results(empty, other)["parity"][0], "failed")
                self.assertEqual(results(other, empty)["parity"][0], "failed")
        self.assertEqual(results("[advisories]", "[advisories]")["parity"][0], "failed")


class LockedGraphs(unittest.TestCase):
    def test_floor_requires_the_matching_lane_rustc_and_cargo(self):
        for mode, floor, other in (("historical", "1.83.0", "1.89.0"), ("msrv", "1.89.0", "1.83.0")):
            for requested in (floor, other):
                for rustc in (floor, other):
                    for cargo in (floor, other):
                        with self.subTest(mode=mode, requested=requested, rustc=rustc, cargo=cargo):
                            info = {"rustc": f"rustc {rustc} (fixture)", "cargo": f"cargo {cargo} (fixture)"}
                            self.assertEqual(HEALTH.matches_floor(mode, requested, info),
                                             requested == rustc == cargo == floor)

    def test_each_workspace_has_its_own_lock_witness(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "fuzz").mkdir()
            locks = {}
            for path in ("Cargo.lock", "fuzz/Cargo.lock"):
                (root / path).write_text("version = 4\n")
                locks[path] = {"sha256": HEALTH.sha256(root / path)}
            self.assertEqual(HEALTH.lock_integrity(root, locks)[0], "passed")
            (root / "fuzz/Cargo.lock").write_text("version = 3\n")
            status, _, evidence = HEALTH.lock_integrity(root, locks)
            self.assertEqual(status, "failed")
            self.assertEqual(evidence["changed"], ["fuzz/Cargo.lock"])
            (root / "Cargo.lock").unlink()
            self.assertEqual(HEALTH.lock_integrity(root, locks)[::2], ("missing_evidence", None))

    def test_historical_builds_use_the_base_but_lock_integrity_attests_the_dispatch(self):
        for absent in (None, "candidate", "historical"):
            with self.subTest(absent=absent), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                base, candidate, output = root / "historical", root / "candidate", root / "reports"
                output.mkdir()
                graphs = {}
                for checkout, prefix in ((base, "historical."), (candidate, "")):
                    (checkout / "fuzz").mkdir(parents=True)
                    graph = graphs[checkout] = {}
                    for name, retained in (("Cargo.lock", "workspace.Cargo.lock"), ("fuzz/Cargo.lock", "fuzz.Cargo.lock")):
                        path = checkout / name
                        path.write_text(f"# {checkout.name}/{name}\nversion = 4\n")
                        graph[name] = {"path": prefix + retained, "sha256": HEALTH.sha256(path)}
                (base / "Cargo.toml").write_text('[workspace.package]\nversion = "0.5.0"\nrust-version = "1.83.0"\n')
                if absent:
                    (root / absent / "Cargo.lock").unlink()
                if absent == "candidate":
                    del graphs[candidate]["Cargo.lock"]
                index = {"locks": graphs[candidate]}
                git = [HEALTH.HISTORICAL["source_sha"], b""]
                tools = (b"rustc 1.83.0 (fixture)\nhost: fixture", b"cargo 1.83.0 (fixture)", b"", b"")
                results = [subprocess.CompletedProcess([], 0, stdout=data) for data in tools]
                with (patch.object(HEALTH, "ROOT", candidate),
                      patch.object(HEALTH, "HISTORICAL", dict(HEALTH.HISTORICAL, locks=graphs[base])),
                      patch.dict(os.environ, HISTORICAL_ROOT=str(base), RUST_STATUS="success"),
                      patch.object(HEALTH.subprocess, "check_output", side_effect=git),
                      patch.object(HEALTH, "run_probe", side_effect=results) as run):
                    rows = {name: (status, evidence) for name, status, _, evidence in
                            HEALTH.cargo_checks("historical", "1.83.0", output, index)}
                integrity = rows.pop("lock-integrity")
                self.assertEqual(set(rows), {"workspace-default", "workspace-all"})
                if absent == "historical":
                    self.assertNotIn("historical", index)
                    self.assertEqual(integrity, ("missing_evidence", None))
                    self.assertEqual(set(rows.values()), {("missing_evidence", None)})
                    self.assertFalse(run.called)
                    continue
                self.assertEqual([call.kwargs["cwd"] for call in run.call_args_list if "cwd" in call.kwargs], [base, base])
                self.assertEqual({status for status, _ in rows.values()}, {"passed"})
                for _, detail in rows.values():
                    self.assertEqual(detail["commands"][0]["argv"][:3], ["cargo", "+1.83.0", "check"])
                self.assertEqual(index["historical"]["locks"], graphs[base])
                for name, pin in graphs[base].items():
                    self.assertEqual((output / pin["path"]).read_bytes(), (base / name).read_bytes())
                self.assertEqual(integrity, ("missing_evidence", None) if absent else ("passed", graphs[candidate]))

    def test_release_build_requires_matching_core_even_if_cargo_could_compile(self):
        cli = '[[package]]\nname = "tirith"\nversion = "1.2.3"\ndependencies = ["tirith-core"]\n'
        with tempfile.TemporaryDirectory() as directory:
            lock = Path(directory) / "Cargo.lock"
            for version in ("1.2.3", "1.2.2"):
                lock.write_text(cli + f'[[package]]\nname = "tirith-core"\nversion = "{version}"\n')
                if version == "1.2.3":
                    self.assertEqual(HEALTH.cli_core(lock, version)["core"], version)
                else:
                    with self.assertRaisesRegex(ValueError, "matching"):
                        HEALTH.cli_core(lock, "1.2.3")

    def test_malformed_lock_entries_are_not_workspace_pairs(self):
        cli = '[[package]]\nname = "tirith"\nversion = "1.2.3"\ndependencies = "tirith-core"\n'
        core = '[[package]]\nname = "tirith-core"\nversion = "1.2.3"\n'
        with tempfile.TemporaryDirectory() as directory:
            lock = Path(directory) / "Cargo.lock"
            for text in ("", "package = 1", "package = [42]", "[[package]]", cli + core,
                         cli.replace('"tirith-core"', '["tirith-core"]') + core.replace('version = "1.2.3"', "")):
                with self.subTest(text=text):
                    lock.write_text(text)
                    with self.assertRaises(ValueError):
                        HEALTH.cli_core(lock, "1.2.3")


class MissingInputLocks(unittest.TestCase):
    def fixture(self, *, floor="1.89.0"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for parent in ("fuzz", ".cargo", ".github/workflows", "tools/qualification/rust"):
            (root / parent).mkdir(parents=True)
        (root / ".github/workflows/dependency-health.yml").write_text("name: fixture\n")
        (root / "Cargo.toml").write_text(f'[workspace.package]\nversion = "1.2.3"\nrust-version = "{floor}"\n')
        for path in ("deny.toml", ".cargo/audit.toml"):
            (root / path).write_text(policy([]))
        for path in (*HEALTH.LOCKS, HEALTH.VERIFIER_LOCK):
            (root / path).write_text(f"# {path}\nversion = 4\n")
        return root

    def observe(self, root, mode, *, packager="1.97.0"):
        output = root / "reports"
        toolchain = "1.89.0" if mode == "msrv" else "1.97.0"
        argv = ["health", mode, "--toolchain", toolchain, "--output", str(output)]
        with (patch.object(HEALTH, "ROOT", root), patch.object(HEALTH.sys, "argv", argv),
              patch.dict(os.environ, {"PACKAGE_TOOLCHAIN": packager, "PATH": str(root)}, clear=True),
              patch.object(HEALTH.subprocess, "check_output", return_value="a" * 40),
              patch.object(HEALTH, "tool_info", return_value={"cargo": f"cargo {toolchain}"})):
            self.assertEqual(HEALTH.main(), 1)
        index = json.loads((output / "index.json").read_text())
        for path, retained in index["locks"].items():
            self.assertEqual((output / retained["path"]).read_bytes(), (root / path).read_bytes())
            self.assertEqual(retained["sha256"], HEALTH.sha256(root / path))
        rows = {}
        for row in index["records"]:
            case = row["case_id"].split("/")[1]
            rows[case] = row
            if row["status"] in ("missing_evidence", "incomplete"):
                self.assertIsNone(row["evidence_location"])
                self.assertIsNone(row["evidence_digest"])
            else:
                self.assertIsNotNone(row["evidence_location"])
                self.assertEqual(row["evidence_digest"], HEALTH.sha256(output / row["evidence_location"]))
        return index, rows

    def probe(self, mode, missing, exit_code=0, *, floor=HEALTH.FLOORS["msrv"], packager=HEALTH.PACKAGE_TOOLCHAIN):
        root = self.fixture(floor=floor)
        for path in missing:
            (root / path).unlink()
        result = subprocess.CompletedProcess([], exit_code, stdout=b"offline fixture")
        with patch.object(HEALTH, "run_probe", return_value=result) as commands:
            index, rows = self.observe(root, mode, packager=packager)
        self.assertEqual(set(index["locks"]), set(HEALTH.LOCKS) - set(missing))
        for path in missing:
            self.assertFalse((root / path).exists())
            for row in rows.values():
                if row["status"] == "missing_evidence":
                    self.assertIn(path, row["reason"])
        statuses = {case: row["status"] for case, row in rows.items()}
        self.assertEqual(statuses.pop("lock-integrity"), "missing_evidence")
        return statuses, [call.args[0] for call in commands.call_args_list]

    def test_policy_input_failures_retain_sibling_and_review_disposition(self):
        inputs = {"deny": "deny.toml", "audit": ".cargo/audit.toml"}
        for name in inputs.values():
            for fault in ("missing", "unreadable", "undecodable", "malformed"):
                with self.subTest(name=name, fault=fault):
                    root = self.fixture()
                    target = root / name
                    if fault in ("missing", "unreadable"):
                        target.unlink()
                        if fault == "unreadable":
                            target.mkdir()
                        status = "missing_evidence"
                    else:
                        target.write_bytes(b"\xff" if fault == "undecodable" else b"[advisories")
                        status = "failed"
                    index, rows = self.observe(root, "policy")
                    self.assertEqual(index["policy_sha256"], {
                        k: HEALTH.sha256(root / p) for k, p in inputs.items() if (root / p).is_file()
                    })
                    self.assertEqual(rows["parity"]["status"], status)
                    self.assertIn(name, rows["parity"]["reason"])
                    self.assertEqual(rows["reviews"]["status"], "incomplete")
                    self.assertIsNone(rows["reviews"]["evidence_location"])

    def test_unreadable_lock_does_not_drop_other_witnesses(self):
        root = self.fixture()
        copy = HEALTH.shutil.copyfile

        def retain(source, destination):
            if source == root / "Cargo.lock":
                raise PermissionError("cannot read lock")
            return copy(source, destination)

        with patch.object(HEALTH.shutil, "copyfile", side_effect=retain):
            index, rows = self.observe(root, "policy")
        self.assertEqual(set(index["locks"]), {"fuzz/Cargo.lock"})
        self.assertEqual(rows["lock-integrity"]["status"], "missing_evidence")
        self.assertEqual(rows["reviews"]["status"], "passed")
        self.assertEqual(rows["parity"]["status"], "passed")

    def test_version_only_lock_preserves_release_package_probe_and_lock_witness(self):
        root = self.fixture()
        result = subprocess.CompletedProcess([], 1, stdout=b"packaging refused")
        with patch.object(HEALTH, "run_probe", return_value=result):
            _, rows = self.observe(root, "release")
        self.assertEqual(rows["cli"]["status"], "failed")
        self.assertIn("package array", rows["cli"]["reason"])
        self.assertEqual(rows["core-package"]["status"], "failed")
        detail = json.loads((root / "reports/core-package.json").read_text())
        command, = detail["commands"]
        self.assertEqual(command["argv"][:3], ["cargo", "+1.97.0", "package"])
        self.assertEqual(command["output"], "packaging refused")
        self.assertEqual(rows["lock-integrity"]["status"], "passed")

    @unittest.skipUnless(os.name == "posix", "Unix process group and FIFO witness")
    def test_stalled_second_probe_retains_first_record_and_stops_descendants(self):
        for close_output in (False, True):
            with self.subTest(close_output=close_output):
                self.stalled_probe(close_output)

    def stalled_probe(self, close_output):
        root = self.fixture()
        tool = root / "cargo-deny"
        tool.write_text(f"""#!/bin/sh
case "$*" in
    *fuzz/Cargo.toml*)
        echo 'fuzz started'
        {"exec 1>&- 2>&-" if close_output else ""}
        (printf x; exec /bin/sleep 5) > child.pipe &
        wait ;;
    *) echo 'workspace completed' ;;
esac
""")
        tool.chmod(0o700)
        os.mkfifo(root / "child.pipe")
        reader = os.open(root / "child.pipe", os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        with patch.object(HEALTH, "COMMAND_TIMEOUT", 0.5):
            _, rows = self.observe(root, "deny")
        self.assertEqual(os.read(reader, 1), b"x")
        self.assertTrue(select.select([reader], [], [], 1)[0], "stalled child still owns the pipe")
        self.assertEqual(os.read(reader, 1), b"")
        self.assertEqual(rows["workspace"]["status"], "passed")
        self.assertEqual(rows["fuzz"]["status"], "failed")
        self.assertIn("timed out", rows["fuzz"]["reason"])
        detail = json.loads((root / "reports/fuzz.json").read_text())
        self.assertIn("fuzz started", detail["commands"][0]["output"])
        self.assertEqual(rows["lock-integrity"]["status"], "passed")

    def test_policy_retains_both_observations_without_either_lock(self):
        for missing in (("Cargo.lock",), ("fuzz/Cargo.lock",), HEALTH.LOCKS):
            with self.subTest(missing=missing):
                statuses, commands = self.probe("policy", missing)
                self.assertEqual(statuses, {"parity": "passed", "reviews": "passed"})
                self.assertEqual(commands, [])

    def test_deny_checks_only_the_available_graph(self):
        graphs = {"workspace": "Cargo", "fuzz": "fuzz/Cargo", "verifier": "tools/qualification/rust/Cargo"}
        for blocked in ("workspace", "fuzz"):
            with self.subTest(blocked=blocked):
                statuses, commands = self.probe("deny", [graphs[blocked] + ".lock"])
                self.assertEqual(statuses, {case: "missing_evidence" if case == blocked else "passed"
                                            for case in graphs})
                self.assertEqual([command[command.index("--manifest-path") + 1] for command in commands],
                                 [path + ".toml" for case, path in graphs.items() if case != blocked])

    def test_deny_requires_the_verifier_lock(self):
        root = self.fixture()
        (root / HEALTH.VERIFIER_LOCK).unlink()
        result = subprocess.CompletedProcess([], 0, stdout=b"offline fixture")
        with patch.object(HEALTH, "run_probe", return_value=result) as commands:
            _, rows = self.observe(root, "deny")
        self.assertEqual({case: row["status"] for case, row in rows.items()},
                         {"workspace": "passed", "fuzz": "passed", "verifier": "missing_evidence",
                          "lock-integrity": "passed"})
        self.assertIn(HEALTH.VERIFIER_LOCK, rows["verifier"]["reason"])
        self.assertEqual(commands.call_count, 2)

    def test_published_consumer_is_independent_but_packaging_requires_workspace_lock(self):
        statuses, commands = self.probe("msrv", ["Cargo.lock"], exit_code=1)
        self.assertEqual(statuses, {"workspace-default": "missing_evidence", "workspace-all": "missing_evidence",
                                    "published": "failed", "packaged": "missing_evidence"})
        self.assertEqual(commands, [["cargo", "+1.89.0", "generate-lockfile"],
                                    ["cargo", "+1.89.0", "info", "--registry", "crates-io",
                                     "tirith@" + HEALTH.PUBLISHED_CORE]])

    def test_missing_lock_does_not_mask_a_wrong_floor_or_allow_an_unpinned_packager(self):
        statuses, commands = self.probe("msrv", ["Cargo.lock"], floor="1.83.0")
        self.assertEqual(statuses, {"workspace-default": "missing_evidence", "workspace-all": "missing_evidence",
                                    "published": "incomplete", "packaged": "missing_evidence"})
        self.assertEqual(commands, [])
        statuses, commands = self.probe("msrv", ["fuzz/Cargo.lock"], exit_code=1, packager="1.89.0")
        self.assertEqual(statuses, {"workspace-default": "failed", "workspace-all": "failed",
                                    "published": "failed", "packaged": "incomplete"})
        self.assertEqual([argv[2] for argv in commands], ["check", "check", "generate-lockfile", "info"])

    def test_missing_fuzz_lock_still_records_all_workspace_and_consumer_failures(self):
        statuses, commands = self.probe("msrv", ["fuzz/Cargo.lock"], exit_code=1)
        self.assertEqual(statuses, dict.fromkeys(("workspace-default", "workspace-all", "published", "packaged"),
                                                 "failed"))
        self.assertEqual([argv[2] for argv in commands],
                         ["check", "check", "generate-lockfile", "info", "package", "package"])
        self.assertEqual([argv[1] for argv in commands], ["+1.89.0"] * 4 + ["+1.97.0"] * 2)

    def test_failing_library_does_not_hide_independent_cli_exit_or_unsupported_graph(self):
        root = self.fixture()
        with patch.object(HEALTH, "run_probe", side_effect=[
            subprocess.CompletedProcess([], 0, stdout=b"locked workspace"),
            subprocess.CompletedProcess([], 0, stdout=b"locked all features"),
            subprocess.CompletedProcess([], 101, stdout=b"fresh edition unsupported"),
            subprocess.CompletedProcess([], 17, stdout=b"public CLI unavailable"),
            subprocess.CompletedProcess([], 42, stdout=b"core refused"),
            subprocess.CompletedProcess([], 19, stdout=b"workspace packaging refused"),
        ]):
            _, rows = self.observe(root, "msrv")
        for case, codes in (("published", (101, 17)), ("packaged", (42, 19))):
            detail = json.loads((root / f"reports/{case}.json").read_text())
            self.assertEqual(rows[case]["status"], "failed")
            self.assertEqual((detail["commands"][0]["exit_code"], detail["cli"]["commands"][0]["exit_code"]), codes)
            self.assertIn("api:", rows[case]["reason"])
            self.assertEqual(detail["api"]["commands"], [])
        self.assertEqual(rows["workspace-default"]["status"], "passed")
        self.assertEqual(rows["workspace-all"]["status"], "passed")

    def test_lanes_with_no_usable_input_run_no_cargo_commands(self):
        for mode, missing, cases in (("release", "Cargo.lock", ["cli", "core-package"]),
                                     ("development", "Cargo.lock", ["clippy"]),
                                     ("fuzz", "fuzz/Cargo.lock", ["compile-bins"])):
            with self.subTest(mode=mode):
                statuses, commands = self.probe(mode, [missing])
                self.assertEqual(statuses, dict.fromkeys(cases, "missing_evidence"))
                self.assertEqual(commands, [])


class ConsumerSource(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.project = self.root / "downstream"
        self.version = HEALTH.PUBLISHED_CORE

    def archive(self, extra=None, *, dependencies="", library=b"pub const SAMPLE: u8 = 7;\n"):
        payload = {
            "Cargo.toml": (f'[package]\nname = "tirith-core"\nversion = "{self.version}"\n'
                           'edition = "2021"\n[features]\ndefault = []\n' + dependencies).encode(),
            "src/lib.rs": library,
            "Cargo.lock": b"this is deliberately not the consumer lock",
        }
        if extra:
            payload[extra] = b"must not escape the directory source"
        path = self.root / "packaged.crate"
        with tarfile.open(path, "w:gz") as archive:
            for relative, data in payload.items():
                member = tarfile.TarInfo(f"tirith-core-{self.version}/{relative}")
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        return path

    def resolve(self):
        env = {**os.environ, "CARGO_HOME": str(self.root / "empty-cache"), "CARGO_NET_OFFLINE": "true"}
        subprocess.run(["cargo", "generate-lockfile", "--offline"], env=env, cwd=self.project, check=True)
        return self.project / "Cargo.lock"

    def test_packaged_core_resolves_as_its_own_registry_with_the_archive_checksum(self):
        archive = self.archive()
        checksum = HEALTH.consumer(self.project, self.version, archive)
        lock = self.resolve()
        core = HEALTH.registry_identity(lock, self.version, checksum)
        self.assertEqual(core["source"], "registry+" + HEALTH.CANDIDATE)
        self.assertEqual(core["checksum"], HEALTH.sha256(archive))
        with self.assertRaisesRegex(ValueError, "checksum"):
            HEALTH.registry_identity(lock, self.version, "0" * 64)
        with self.assertRaisesRegex(ValueError, "source"):
            HEALTH.registry_identity(lock, self.version, None)

    def test_downstream_libraries_compile_against_their_own_registry(self):
        checker = self.root / "consumer-check"
        subprocess.run(["rustc", "--edition=2021", Path(__file__).with_name("dependency-consumer.rs"),
                        "-o", checker], timeout=30, check=True)
        for local in (False, True):
            with self.subTest(local=local), tempfile.TemporaryDirectory(dir=self.root) as temp:
                scratch = Path(temp)
                project = scratch / "consumer"
                archive = self.archive()
                checksum = HEALTH.consumer(project, self.version, archive if local else None)
                if not local:
                    checksum = HEALTH.stage_package(archive, project, self.version)
                    (project / ".cargo/config.toml").write_text(
                        '[source.crates-io]\nreplace-with = "staged"\n[source.staged]\ndirectory = "vendor"\n')
                env = {**os.environ, "CARGO_HOME": str(scratch / "empty-cache"), "CARGO_NET_OFFLINE": "true",
                       "CARGO_TARGET_DIR": str(scratch / "target")}
                subprocess.run(["cargo", "generate-lockfile"], env=env, cwd=project, timeout=30, check=True)
                result = subprocess.run(["cargo", *HEALTH.LIBRARY_CHECK], cwd=project, env=env,
                                        capture_output=True, text=True, timeout=30, check=True)
                source = "registry+" + (HEALTH.CANDIDATE if local else HEALTH.CRATES_IO)
                lock = project / "Cargo.lock"
                output = HEALTH.scrub(result.stdout, scratch)
                artifacts = HEALTH.locked_artifacts(output, HEALTH.lock_packages(lock), "downstream")
                self.assertEqual(HEALTH.compiled_features(artifacts, self.version, source, "downstream"),
                                 {"tirith-core": ["default"], "downstream": []})
                graph = scratch / "consumer.graph"
                HEALTH.project_graph(graph, lock, HEALTH.compiler_artifacts(output))
                subprocess.run([checker, graph, self.version, source, checksum, "downstream"], timeout=10, check=True)

    def test_published_consumer_requires_one_local_downstream_with_a_direct_edge(self):
        HEALTH.consumer(self.project, self.version)
        checksum = HEALTH.stage_package(self.archive(), self.project, self.version)
        (self.project / ".cargo/config.toml").write_text(
            '[source.crates-io]\nreplace-with = "staged"\n[source.staged]\ndirectory = "vendor"\n')
        lock = self.resolve()
        source = "registry+" + HEALTH.CRATES_IO
        with self.assertRaisesRegex(ValueError, "checksum"):
            HEALTH.registry_identity(lock, self.version, None)
        self.enterContext(patch.object(HEALTH, "PUBLISHED_CORE_SHA256", checksum))
        self.assertEqual(HEALTH.registry_identity(lock, self.version, None),
                         {"source": source, "version": self.version, "checksum": checksum})
        core = (f'[[package]]\nname = "tirith-core"\nversion = "{self.version}"\n'
                f'source = "{source}"\nchecksum = "{checksum}"\n')
        root = '[[package]]\nname = "downstream"\nversion = "0.0.0"\n'
        edge = 'dependencies = ["tirith-core"]\n'
        bridge = '[[package]]\nname = "bridge"\nversion = "1.0.0"\n' + edge
        for invalid in ("", root, (root + edge) * 2, root.replace("0.0.0", "0.0.1") + edge,
                        root + f'source = "{source}"\n' + edge, root + 'dependencies = "tirith-core"\n',
                        root + 'dependencies = ["bridge"]\n' + bridge,
                        root + 'dependencies = ["tirith-core 9.9.9"]\n'):
            with self.subTest(invalid=invalid):
                lock.write_text(core + invalid)
                with self.assertRaisesRegex(ValueError, "downstream"):
                    HEALTH.registry_identity(lock, self.version, None)
        lock.write_text(root + edge + core * 2)
        with self.assertRaisesRegex(ValueError, "source"):
            HEALTH.registry_identity(lock, self.version, None)
        lock.write_text(root + edge + core.replace(f'"{checksum}"', "42"))
        with self.assertRaisesRegex(ValueError, "checksum"):
            HEALTH.registry_identity(lock, self.version, None)

    def cli_archive(self, checksum, dependency=None, extra=None, *, build=False):
        dependency = dependency or f'version = "{self.version}"'
        script = 'build = "build.rs"\n' if build else ''
        manifest = (f'[package]\nname = "tirith"\nversion = "{self.version}"\nedition = "2021"\n'
                    f'{script}[features]\ndefault = []\n[dependencies.tirith-core]\n{dependency}\n')
        embedded = (f'version = 4\n[[package]]\nname = "tirith"\nversion = "{self.version}"\n'
                    f'dependencies = ["tirith-core"]\n[[package]]\nname = "tirith-core"\n'
                    f'version = "{self.version}"\nsource = "registry+{HEALTH.CRATES_IO}"\n'
                    f'checksum = "{checksum}"\n')
        archive = self.root / "packaged-cli.crate"
        program = b"fn main() { let _: u8 = tirith_core::SAMPLE; }\n"
        payload = {"Cargo.toml": manifest.encode(), "Cargo.lock": embedded.encode(), "src/main.rs": program,
                   "src/bin/tirith-threatdb-compile.rs": program, "src/bin/tirith-package-approval-authority.rs": program}
        if build:
            payload["build.rs"] = b'fn main() { println!("cargo:rerun-if-changed=build.rs"); }\n'
        with tarfile.open(archive, "w:gz") as package:
            for name, data in payload.items():
                member = tarfile.TarInfo(f"tirith-{self.version}/{name}")
                member.size = len(data)
                package.addfile(member, io.BytesIO(data))
            if extra is not None:
                package.addfile(extra)
        return archive

    def cli_evidence(self, case):
        """Resolve and compile a real three-bin package against isolated directory sources."""
        staged = case == "packaged"
        project = self.root / "consumer"
        configure = HEALTH.stage_cli_core if staged else HEALTH.stage_package
        checksum = configure(self.archive(), project, self.version)
        config = project / ".cargo/config.toml"
        public = '[source.crates-io]\nreplace-with = "public"\n[source.public]\n'
        if staged:
            # Same name and version, different public bytes. A missing/private
            # patch must not pass just because the old package also compiles.
            stale = HEALTH.stage_package(self.archive("old.txt"), project / "public", self.version)
            self.assertNotEqual(stale, checksum)
            with config.open("a") as stream:
                stream.write(public + 'directory = "public/vendor"\n')
        else:
            config.write_text(public + 'directory = "vendor"\n')
        archive = self.cli_archive(checksum, build=staged)
        embedded = self.root / f"{case}-cli.packaged.Cargo.lock"
        lock, cli_build = HEALTH.cli_package(archive, self.version, project)
        embedded.write_bytes(lock)
        self.assertFalse((project / "Cargo.lock").exists())
        self.core_pin, self.cli_pin = checksum, HEALTH.sha256(archive)
        if not staged:
            for key, value in (("PUBLISHED_CORE_SHA256", checksum), ("PUBLISHED_CLI_SHA256", self.cli_pin),
                               ("PUBLISHED_CLI_LOCK_SHA256", HEALTH.sha256(embedded))):
                self.enterContext(patch.object(HEALTH, key, value))
        self.case = case
        commands = [dict(argv=argv, exit_code=0, output="") for argv in
                    HEALTH.cli_commands(case, self.version, "1.89.0", "1.97.0")]
        env = {**os.environ, "CARGO_HOME": str(self.root / "empty-cache"), "CARGO_NET_OFFLINE": "true",
               "CARGO_TARGET_DIR": str(self.root / "target")}
        for command in commands[1:]:
            result = subprocess.run(["cargo", *command["argv"][2:]], cwd=project, env=env, capture_output=True,
                                    text=True, timeout=30, check=True)
            command["output"] = HEALTH.scrub(result.stdout, self.root)
        resolved = self.root / f"{case}-cli.Cargo.lock"
        resolved.write_bytes((project / "Cargo.lock").read_bytes())
        source = "registry+" + (HEALTH.CANDIDATE if staged else HEALTH.CRATES_IO)
        identity = HEALTH.cli_registry_identity(resolved, self.version, source, checksum)
        artifacts = list(HEALTH.compiler_artifacts(commands[-1]["output"]))
        features = HEALTH.compiled_features(artifacts, self.version, source, "tirith", cli_build=cli_build)
        self.assertEqual(features, {"tirith": ["default"], "tirith-core": ["default"]})
        if staged:
            checker = self.root / "consumer-check"
            graph = self.root / "consumer.graph"
            HEALTH.project_graph(graph, resolved, artifacts)
            subprocess.run(["rustc", "--edition=2021", Path(__file__).with_name("dependency-consumer.rs"),
                            "-o", checker], timeout=30, check=True)
            subprocess.run([checker, graph, self.version, source, checksum, "cli-build"], timeout=10, check=True)
        cli = dict(commands=commands, version=self.version, package_sha256=self.cli_pin, features=features,
                   packaged_lock=dict(path=embedded.name, sha256=HEALTH.sha256(embedded)),
                   resolved_lock=dict(path=resolved.name, sha256=HEALTH.sha256(resolved)), core=identity)
        return dict(core=identity, cli=cli, package_sha256=checksum if staged else None)

    def admit(self, detail):
        HEALTH.check_cli_evidence(self.root, self.case, detail, self.version, "1.89.0", "1.97.0",
                                  self.core_pin, self.cli_pin)

    def assert_rejected_cli_lock_changes(self, detail, wrong_registry):
        cli = detail["cli"]
        receipt = cli["resolved_lock"]
        lock = self.root / receipt["path"]
        original = lock.read_bytes()
        packages = HEALTH.lock_packages(lock)
        tables = original.split(b"[[package]]")
        for name, field, before, after, reason in (
            ("tirith-core", "checksum", self.core_pin, "d" * 64, "checksum"),
            ("tirith-core", "version", self.version, "0.4.9", "source or version"),
            ("tirith-core", "source", cli["core"]["source"], "registry+" + wrong_registry, "source or version"),
            ("tirith", "dependencies", "tirith-core", "bridge", "direct tirith-core edge"),
        ):
            with self.subTest(package=name, field=field):
                # Cargo may wrap the dependency array. Change only the value in
                # the named table, not the identically spelled package name.
                i, = (i for i, package in enumerate(packages) if package["name"] == name)
                table = tables[i + 1]
                token = before.encode()
                self.assertEqual(table.count(token), 1)
                lock.write_bytes(original.replace(table, table.replace(token, after.encode()), 1))
                expected = deepcopy(packages)
                expected[i][field] = [after] if field == "dependencies" else after
                self.assertEqual(HEALTH.lock_packages(lock), expected)
                rebound = dict(receipt, sha256=HEALTH.sha256(lock))
                self.assertNotEqual(rebound["sha256"], receipt["sha256"])
                with self.assertRaisesRegex(ValueError, reason):
                    self.admit(dict(detail, cli=dict(cli, resolved_lock=rebound)))
        lock.write_bytes(original)

        # A valid lock cannot attest a compiled dependency absent from its graph.
        unlocked = dict(reason="compiler-artifact", package_id=f"registry+{HEALTH.CRATES_IO}#bridge@1.0.0",
                        target=dict(name="bridge", kind=["lib"]), features=[])
        command = cli["commands"][-1]
        with patch.dict(command, output=json.dumps(unlocked) + "\n" + command["output"]):
            with self.assertRaisesRegex(ValueError, "absent from lock"):
                self.admit(detail)

    def test_published_cli_refuses_an_old_core_or_wrong_checksum_even_with_updated_witnesses(self):
        detail = self.cli_evidence("published")
        self.admit(detail)
        self.assert_rejected_cli_lock_changes(detail, HEALTH.CANDIDATE)
        with self.assertRaisesRegex(ValueError, "package identity"):
            self.admit(dict(detail, cli=dict(detail["cli"], package_sha256="3" * 64)))

    def test_packaged_cli_requires_private_core_exact_features_and_its_own_successful_commands(self):
        detail = self.cli_evidence("packaged")
        self.admit(detail)
        cli = detail["cli"]
        for compiler, packager in (("1.83.0", "1.97.0"), ("1.89.0", "1.89.0")):
            with self.subTest(compiler=compiler, packager=packager):
                changed = deepcopy(detail)
                argv = HEALTH.cli_commands(self.case, self.version, compiler, packager)
                for command, args in zip(changed["cli"]["commands"], argv, strict=True):
                    command["argv"] = args
                with self.assertRaisesRegex(ValueError, "compiler or packager"):
                    HEALTH.check_cli_evidence(self.root, self.case, changed, self.version, compiler, packager,
                                              self.core_pin, self.cli_pin)
        for code in (1, False, None):
            for index in range(len(cli["commands"])):
                with self.subTest(code=code, index=index):
                    changed = deepcopy(detail)
                    changed["cli"]["commands"][index]["exit_code"] = code
                    with self.assertRaisesRegex(ValueError, "commands"):
                        self.admit(changed)
        for features in ([], ["default", "test-network-seams"], ["default", "default"], "default"):
            with self.subTest(features=features):
                changed = deepcopy(detail)
                changed["cli"]["features"]["tirith-core"] = features
                with self.assertRaisesRegex(ValueError, "feature"):
                    self.admit(changed)
        changed = deepcopy(detail)
        command = changed["cli"]["commands"][-1]
        command["output"] = command["output"].replace('["default"]', '["default","test-network-seams"]')
        with self.assertRaisesRegex(ValueError, "features"):
            self.admit(changed)
        self.assert_rejected_cli_lock_changes(detail, HEALTH.CRATES_IO)
        embedded = self.root / cli["packaged_lock"]["path"]
        embedded.write_bytes(embedded.read_bytes() + b"# altered after packaging\n")
        cli["packaged_lock"]["sha256"] = HEALTH.sha256(embedded)
        with self.assertRaisesRegex(ValueError, "embedded lock"):
            self.admit(detail)

    def test_cli_build_script_evidence_is_bound_to_the_packaged_source(self):
        detail = self.cli_evidence("packaged")
        command = detail["cli"]["commands"][-1]
        output = command["output"]
        script, = (line for line in output.splitlines(keepends=True)
                   if '"compiler-artifact"' in line and '<temp>/consumer/build.rs' in line)
        for replacement in ("", script * 2, script.replace("consumer/build.rs", "other/build.rs"),
                            script.replace("build-script-build", "different"), script.replace("custom-build", "bin")):
            with self.subTest(replacement=replacement[:60]), patch.dict(command, output=output.replace(script, replacement)):
                with self.assertRaises(ValueError):
                    self.admit(detail)

    def test_a_candidate_cli_names_its_exact_library_and_the_published_one_a_caret(self):
        caret, exact = f'version = "{self.version}"', f'version = "={self.version}"'
        self.assertFalse(HEALTH.cli_package(self.cli_archive("a" * 64, caret), self.version)[1])
        with self.assertRaisesRegex(ValueError, "normalized"):
            HEALTH.cli_package(self.cli_archive("a" * 64, exact), self.version)
        self.version = "9.8.7"
        archive = self.cli_archive("a" * 64, 'version = "=9.8.7"', build=True)
        self.assertTrue(HEALTH.cli_package(archive, self.version)[1])
        for loose in ('version = "9.8.7"', 'version = "=9.8.6"', 'version = ">=9.8.7"'):
            with self.subTest(loose=loose), self.assertRaisesRegex(ValueError, "normalized"):
                HEALTH.cli_package(self.cli_archive("a" * 64, loose), self.version)

    def test_cli_archive_forbids_path_overrides_links_and_unbounded_payloads(self):
        for dependency in ('version = "0.4.9"', f'version = "{self.version}"\npath = "../core"',
                           f'version = "{self.version}"\nfeatures = ["test-network-seams"]'):
            with self.subTest(dependency=dependency):
                with self.assertRaisesRegex(ValueError, "normalized"):
                    HEALTH.cli_package(self.cli_archive("a" * 64, dependency), self.version)
        link = tarfile.TarInfo(f"tirith-{self.version}/src/alias.rs")
        link.type, link.linkname = tarfile.SYMTYPE, "../../external"
        with self.assertRaisesRegex(ValueError, "member"):
            HEALTH.cli_package(self.cli_archive("a" * 64, extra=link), self.version)
        archive = self.cli_archive("a" * 64)
        for bound in ("MAX_CRATE", "MAX_UNPACKED", "MAX_MEMBERS"):
            with self.subTest(bound=bound), patch.object(HEALTH, bound, 1):
                with self.assertRaises(ValueError):
                    HEALTH.cli_package(archive, self.version)

    def test_workspace_api_selection_requires_matching_aliases_and_floor(self):
        manifest = self.root / "Cargo.toml"
        supported = 'chrono = "0.4"\nserde_yaml = "0.9"\n'
        proposed = 'jiff = "0.2.35"\nserde_yaml = { package = "yaml_serde", version = "0.10.7" }\n'
        for floor, deps, graph in (("1.89.0", proposed, "proposed"), ("1.89", proposed, None),
                                   ("1.83", supported, None), ("1.83.0", supported, None),
                                   ("1.83", proposed, None), ("1.89.0", supported, None),
                                   ("1.89.0", proposed.replace("serde_yaml =", "yaml_serde ="), None),
                                   ("1.89.0", proposed + 'chrono = "0.4"\n', None),
                                   ("1.89.0", proposed + 'extra = {package="yaml_serde", version="0.10"}\n', None)):
            with self.subTest(floor=floor, deps=deps):
                manifest.write_text(f'[workspace.package]\nrust-version = "{floor}"\n[workspace.dependencies]\n' + deps)
                if graph is None:
                    with self.assertRaisesRegex(ValueError, "unsupported"):
                        HEALTH.api_graph(self.root)
                else:
                    self.assertEqual(HEALTH.api_graph(self.root), graph)
        for graph, compiler in (("published", "1.83.0"), ("proposed", "1.83.0"),
                                ("supported", "1.83.0"), ("supported", "1.89.0")):
            with self.subTest(graph=graph, compiler=compiler), self.assertRaisesRegex(ValueError, "compiler"):
                HEALTH.api_commands(graph, compiler)

    def api_evidence(self, graph, *, broken=None):
        """Use the policy compiler offline; only the 1.89 job qualifies the real callers."""
        directory = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        workspace, scratch = root / "workspace", root / "api"
        public = graph == "published"
        trial = graph == "proposed"
        case = "published" if public else "packaged"
        compiler = "1.89.0"
        clock, yaml, instant = ("jiff", "yaml_serde", "Timestamp") if trial else ("chrono", "serde_yaml", "DateTime")
        # Both consumers are launched from the proposal, not the historical checkout.
        (workspace / "tools/qualification").mkdir(parents=True)
        (workspace / "Cargo.toml").write_text(
            '[workspace.package]\nrust-version = "1.89.0"\n[workspace.dependencies]\n'
            'jiff = "0.2.35"\nserde_yaml = {package="yaml_serde", version="0.10.7"}\n')
        program = workspace / "tools/qualification" / ("consumer_proposed.rs" if trial else "consumer_supported.rs")
        field = "" if public else ", InvalidField"
        arm = "MigrationError::InvalidField => false,"
        if public and broken != "InvalidField":
            arm = '#[cfg(not(feature = "published"))] ' + arm
        elif trial and broken == "InvalidField":
            arm = ""
        ty = "chrono::DateTime" if broken == "chrono" else f"{clock}::{instant}"
        program.write_text(f"""use tirith_core::{{Expiry, MigrationError}};
fn main() {{
    let deadline: {ty} = {clock}::{instant};
    let Expiry::Active(_) = Expiry::Active(deadline);
    assert!(match tirith_core::migrate_forward({yaml}::Value) {{
        MigrationError::InvalidVersion => true,
        {arm}
    }});
    println!("TIRITH_CONSUMER graph={graph} clock={clock} yaml={yaml} legacy_deadlines=2");
}}
""")
        library = (f"pub enum Expiry {{ Active({clock}::{instant}) }}\n"
                   f"pub enum MigrationError {{ InvalidVersion{field} }}\n"
                   f"pub fn migrate_forward(_: {yaml}::Value) -> MigrationError {{ MigrationError::InvalidVersion }}\n")
        archive = self.archive(dependencies=f'[dependencies]\n{clock} = {{ version = "*", default-features = false }}\n'
                                            f'{yaml} = "*"\n', library=library.encode())
        checksum = HEALTH.sha256(archive)
        if public:
            HEALTH.stage_package(archive, root / "public", self.version)
            self.enterContext(patch.object(HEALTH, "PUBLISHED_CORE_SHA256", checksum))
        else:
            staged = root / "library/target/package" / f"tirith-core-{self.version}.crate"
            staged.parent.mkdir(parents=True)
            HEALTH.shutil.copyfile(archive, staged)

        registry = "registry+" + HEALTH.CRATES_IO
        seed = (f'version = 4\n[[package]]\nname = "tirith"\nversion = "{self.version}"\n'
                f'dependencies = ["tirith-core"]\n[[package]]\nname = "tirith-core"\nversion = "{self.version}"\n'
                f'source = "{registry}"\nchecksum = "{checksum}"\ndependencies = ["{clock}", "{yaml}"]\n')
        vendor = root / "public/vendor"
        for name, version in ((clock, "0.2.35" if trial else "0.4.43"), (yaml, "0.10.7" if trial else "0.9.34+deprecated"),
                              ("serde_json", "1.0.157" if trial else "1.0.149"), ("tempfile", "3.24.0")):
            crate = vendor / f"{name}-{version}"
            (crate / "src").mkdir(parents=True)
            (crate / "Cargo.toml").write_text(
                f'[package]\nname = "{name}"\nversion = "{version}"\nedition = "2021"\n'
                '[features]\ndefault = []\nserde = []\nstd = []\n')
            (crate / "src/lib.rs").write_text(f"pub struct {instant if name == clock else 'Value'};\n")
            files = {path: HEALTH.sha256(crate / path) for path in ("Cargo.toml", "src/lib.rs")}
            pin = HEALTH.hashlib.sha256(json.dumps(files).encode()).hexdigest()
            (crate / ".cargo-checksum.json").write_text(json.dumps(dict(files=files, package=pin)))
            seed += f'[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "{registry}"\nchecksum = "{pin}"\n'
        home = scratch / "cargo-home"
        home.mkdir(parents=True)
        (home / "config.toml").write_text(
            '[net]\noffline = true\n[source.crates-io]\nreplace-with = "public"\n'
            f'[source.public]\ndirectory = {json.dumps(str(vendor))}\n')
        embedded = root / f"{case}-cli.packaged.Cargo.lock"
        embedded.write_text(seed)
        receipt = dict(path=embedded.name, sha256=HEALTH.sha256(embedded))
        if public:
            self.enterContext(patch.object(HEALTH, "PUBLISHED_CLI_LOCK_SHA256", receipt["sha256"]))
        core = dict(version=self.version, checksum=checksum,
                    source=registry if public else "registry+" + HEALTH.CANDIDATE)
        detail = dict(api=dict(commands=[]), cli=dict(packaged_lock=receipt), core=core,
                      package_sha256=None if public else checksum)
        run = HEALTH.run_probe

        def policy_compiler(argv, timeout, **options):
            if argv[0] in ("cargo", "rustc"):
                self.assertEqual(argv[1], "+" + compiler)
                argv = [argv[0], *argv[2:]]
            return run(argv, timeout, **options)

        args = (case, detail, scratch, compiler, root, self.version, HEALTH.time.monotonic() + 30)
        with patch.object(HEALTH, "ROOT", workspace), patch.object(HEALTH, "run_probe", policy_compiler):
            if broken:
                with self.assertRaisesRegex(ValueError, "cargo run exited"):
                    HEALTH.api_check(*args)
                command = detail["api"]["commands"][-1]
                self.assertNotEqual(command["exit_code"], 0)
                self.assertIn(broken, command["output"])
                self.assertNotIn("marker", detail["api"])
                return
            HEALTH.api_check(*args)
        pins = (self.version, compiler, checksum, HEALTH.sha256(program), graph)
        HEALTH.check_api_evidence(root, case, detail, *pins)
        return root, case, detail, pins

    def test_msrv_consumer_runs_supported_api_probe(self):
        _, _, detail, _ = self.api_evidence("published")
        for command in detail["api"]["commands"]:
            self.assertEqual(command["argv"][1], "+1.89.0")
            self.assertEqual(command["argv"][-2:], ["--features", "published"])
        run = detail["api"]["commands"][-1]
        self.assertEqual(run["output"].splitlines()[-1],
                         "TIRITH_CONSUMER graph=published clock=chrono yaml=serde_yaml legacy_deadlines=2")
        self.api_evidence("published", broken="InvalidField")

    def test_msrv_189_consumer_runs_proposed_api_probe(self):
        root, case, detail, pins = self.api_evidence("proposed")
        for command in detail["api"]["commands"]:
            self.assertEqual(command["argv"][1], "+1.89.0")
            self.assertNotIn("--features", command["argv"])
        run = detail["api"]["commands"][-1]
        self.assertEqual(run["output"].splitlines()[-1],
                         "TIRITH_CONSUMER graph=proposed clock=jiff yaml=yaml_serde legacy_deadlines=2")
        for change in ("exit", "boolean", "marker", "deadlines", "artifact", "binary", "feature", "source", "graph", "toolchain"):
            with self.subTest(change=change):
                altered = deepcopy(detail)
                api = altered["api"]
                command = api["commands"][-1]
                if change in ("exit", "boolean"):
                    command["exit_code"] = 101 if change == "exit" else False
                elif change == "marker":
                    command["output"] = command["output"].replace("clock=jiff", "clock=chrono")
                elif change == "deadlines":
                    command["output"] = command["output"].replace("legacy_deadlines=2", "legacy_deadlines=0")
                elif change == "artifact":
                    command["output"] = command["output"].replace("#yaml_serde@", "#serde_yaml@")
                elif change == "binary":
                    command["output"] = command["output"].replace("debug/tirith-graph-consumer", "debug/tirith")
                elif change == "feature":
                    api["features"]["tirith-graph-consumer"] = ["published"]
                elif change == "source":
                    api["source_sha256"] = "b" * 64
                elif change == "graph":
                    api["graph"] = "supported"
                else:
                    command["argv"][1] = "+1.83.0"
                with self.assertRaises(ValueError):
                    HEALTH.check_api_evidence(root, case, altered, *pins)
        lock = root / detail["api"]["resolved_lock"]["path"]
        original = lock.read_bytes()
        for before, after in ((b'"yaml_serde"', b'"serde_yaml"'), (pins[2].encode(), b"e" * 64),
                              (b'"0.2.35"', b'"0.2.36"'), (b'"tirith-core"', b'"bridge"')):
            with self.subTest(rehashed=before):
                lock.write_bytes(original.replace(before, after))
                altered = deepcopy(detail)
                altered["api"]["resolved_lock"]["sha256"] = HEALTH.sha256(lock)
                with self.assertRaises(ValueError):
                    HEALTH.check_api_evidence(root, case, altered, *pins)
        for broken in ("chrono", "InvalidField"):
            with self.subTest(broken=broken):
                self.api_evidence("proposed", broken=broken)

    def test_compiled_consumer_graph_controls(self):
        checker = self.root / "graph-tests"
        subprocess.run(["rustc", "--edition=2021", "--test", Path(__file__).with_name("dependency-consumer.rs"),
                        "-o", checker], timeout=30, check=True)
        subprocess.run([checker], timeout=10, check=True)

    def test_workspace_path_cannot_count_as_a_published_consumer(self):
        lock = self.root / "Cargo.lock"
        lock.write_text('[[package]]\nname = "downstream"\nversion = "0.0.0"\ndependencies = ["tirith-core"]\n'
                        '[[package]]\nname = "tirith-core"\nversion = "1.2.3"\n')
        with self.assertRaisesRegex(ValueError, "source"):
            HEALTH.registry_identity(lock, self.version, None)

    def test_packaged_member_cannot_escape_its_source(self):
        with self.assertRaisesRegex(ValueError, "member"):
            HEALTH.consumer(self.project, self.version, self.archive("../../escape"))
        self.assertFalse((self.project / "escape").exists())


if __name__ == "__main__":
    unittest.main()
