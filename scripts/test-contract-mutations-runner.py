#!/usr/bin/env python3
"""Negative controls for the mutation runner, without building any crate."""
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "mutations", Path(__file__).with_name("test-contract-mutations.py"))
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class ContractDiagnostics(unittest.TestCase):
    case = "verdict_matrix"
    success = ("running 1 test\nTIRITH_WITNESS verdict_matrix 124\n"
               "test verdict_matrix ... ok\n"
               "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out\n")
    failed = ("running 1 test\nTIRITH_MUTATION_FAILURE contract: verdict_matrix\n"
              "test verdict_matrix ... FAILED\n"
              "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 3 filtered out\n")
    assertion = ("thread 'verdict_matrix' (17) panicked at crates/tirith-core/tests/security_decisions.rs:50:9:\n"
                 "assertion `left == right` failed: contract: verdict_matrix Block + None, None\n"
                 "error: test failed, to rerun pass `-p tirith-core --test security_decisions`\n")

    def test_same_observation_cannot_credit_control_and_mutant(self):
        passed = dict(exit=0, stdout=self.success, stderr="")
        failed = dict(exit=101, stdout=self.failed, stderr=self.assertion)
        self.assertEqual(runner.outcome(self.case, passed, False), "passed")
        self.assertEqual(runner.outcome(self.case, passed, True), "survived")
        self.assertEqual(runner.outcome(self.case, failed, False), "failed")
        self.assertEqual(runner.outcome(self.case, failed, True), "killed")

    def test_approval_kills_require_the_application_assertion_and_its_stdout_marker(self):
        case = "approval_composition"
        marker = "TIRITH_MUTATION_FAILURE contract: approval_composition apply\n"
        failed = ("running 1 test\ntest approval_composition ... FAILED\n"
                  "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 3 filtered out\n")
        marked = failed.replace("test approval_composition", marker + "test approval_composition")
        panic = ("thread 'approval_composition' panicked at crates/tirith-core/tests/security_decisions.rs:205:21:\n"
                 "assertion `left == right` failed: contract: approval_composition apply ")
        for pair in ('(("allow", 0), ("warn", 0))', '(("allow", 0), ("allow", 1))'):
            diagnostic = panic + pair + "\n"
            for output in (marked, failed.replace("FAILED\n", marker + "FAILED\n")):
                result = dict(exit=101, stdout=output, stderr=diagnostic)
                self.assertEqual(runner.outcome(case, result, True), "killed")
                self.assertEqual(runner.outcome(case, result, False), "failed")

        check = panic.replace(":205:", ":175:").replace(" apply ", " check ")
        for output, diagnostic in ((failed, check), (marked, check), (marked, panic.replace("apply", "evidence")),
                                   (marked, panic.replace("apply", "apply_extra"))):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(runner.Inconclusive, "wrong_mutation_assertion"):
                runner.outcome(case, dict(exit=101, stdout=output, stderr=diagnostic), True)
        for output, diagnostic in ((failed, panic), (failed, marker + panic), (marked + marker, panic),
                                   (marked.replace(" apply", " check"), panic), (marked, panic + "\nerror: build failed\n")):
            with self.subTest(output=output, diagnostic=diagnostic), self.assertRaises(runner.Inconclusive):
                runner.outcome(case, dict(exit=101, stdout=output, stderr=diagnostic), True)

    def test_zero_cases_bad_witness_or_wrong_test_is_not_a_survivor(self):
        for output in ("running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored;\n",
                       self.success.replace("124", "0"), self.success.replace("124", "123"),
                       self.success.replace("test verdict_matrix", "test other"),
                       self.success.replace("TIRITH_WITNESS", "no_witness"),
                       self.success + "TIRITH_WITNESS verdict_matrix 124\n",
                       self.success + "TIRITH_MUTATION_FAILURE contract: verdict_matrix\n"):
            for mutant in (False, True):
                with self.subTest(output=output, mutant=mutant), self.assertRaises(runner.Inconclusive):
                    runner.outcome(self.case, dict(exit=0, stdout=output, stderr=""), mutant)

    def test_unrelated_failure_or_compiler_excerpt_is_not_a_kill(self):
        for code, output, diagnostic in (
                (101, "", "error: contract: verdict_matrix\n"),
                (101, self.failed, self.assertion.replace("contract: verdict_matrix", "contract: other")),
                (101, self.failed, self.assertion.replace("security_decisions.rs", "unrelated.rs")),
                (101, self.failed, self.assertion.replace("assertion `left == right` failed: ", "")),
                (101, self.failed, self.assertion + "error: unrelated failure\n"),
                (101, self.failed, self.assertion * 2),
                (101, self.success, self.assertion),
                (-9, self.failed, self.assertion)):
            with self.subTest(code=code, diagnostic=diagnostic), self.assertRaises(runner.Inconclusive):
                runner.outcome(self.case, dict(exit=code, stdout=output, stderr=diagnostic), True)


class BinaryIdentity(unittest.TestCase):
    unit = "1a2b3c4d5e6f7089"
    suffix = ".exe" if os.name == "nt" else ""
    name = f"security_decisions-{unit}{suffix}"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.work = self.root / "work"
        self.work.mkdir()
        self.target = self.root / "target"
        self.debug = self.target / "debug"
        self.old = self.debug / "deps" / self.name
        self.new = self.debug / "build" / "tirith-core" / self.unit / "out" / self.name

    def executable(self, path, body=b"fixture"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        path.chmod(0o700)

    def running(self, path):
        return f"     Running tests/security_decisions.rs ({path})\n"

    def test_digest_binds_the_single_reported_deps_or_package_unit_binary(self):
        self.executable(self.old, b"deps")
        self.executable(self.new, b"package unit")
        for path, body in ((self.old, b"deps"), (self.new, b"package unit")):
            with self.subTest(path=path):
                expected = hashlib.sha256(body).hexdigest()
                self.assertEqual(runner.binary_digest(self.running(path), self.work, self.target), expected)
                relative = path.relative_to(self.root)
                line = f"     Running crates/tirith-core/tests/security_decisions.rs ({relative.as_posix()})\n"
                self.assertEqual(runner.binary_digest(line, self.root, self.target), expected)

    def test_digest_rejects_foreign_layout_package_target_hash_or_suffix(self):
        build = self.debug / "build"
        for path in (
                self.root / "foreign" / "debug" / "deps" / self.name,
                self.debug / "other" / self.name,
                self.debug / "deps" / "nested" / self.name,
                build / "tirith_core" / self.unit / "out" / self.name,
                build / "tirith" / self.unit / "out" / self.name,
                build / "tirith-core" / "0f1e2d3c4b5a6978" / "out" / self.name,
                build / "tirith-core" / self.unit / "other" / self.name,
                self.new.with_name(f"tirith_core-{self.unit}{self.suffix}"),
                self.old.with_name(f"security_decisions-{self.unit[:-1]}{self.suffix}"),
                self.old.with_name(f"security_decisions-{self.unit}0{self.suffix}"),
                self.old.with_name(f"security_decisions-{self.unit.upper()}{self.suffix}"),
                self.old.with_name(f"security_decisions-{self.unit[:-1]}g{self.suffix}"),
                self.new.with_name(f"security_decisions-{self.unit}" + ("" if self.suffix else ".exe")),
                self.old.with_name(self.name + ".bak")):
            with self.subTest(path=path), self.assertRaisesRegex(runner.Inconclusive, "^unexpected_test_binary$"):
                self.executable(path)
                runner.binary_digest(self.running(path), self.work, self.target)

    def test_digest_requires_one_unambiguous_running_witness(self):
        self.executable(self.old)
        self.executable(self.new)
        witness = self.running(self.new)
        other = witness.replace("tests/security_decisions.rs", "tests/other.rs")
        for stderr in ("", other, witness * 2, witness + self.running(self.old), other + witness):
            with self.subTest(stderr=stderr), self.assertRaisesRegex(runner.Inconclusive, "^missing_test_binary$"):
                runner.binary_digest(stderr, self.work, self.target)

    def test_digest_never_searches_path_or_resolves_traversal(self):
        self.executable(self.old)
        (self.debug / "alias").mkdir()
        with patch.dict(os.environ, PATH=str(self.old.parent)):
            for path in (self.name, self.debug / "alias" / ".." / "deps" / self.name,
                         Path("..") / "target" / "debug" / "deps" / self.name):
                with self.subTest(path=path), self.assertRaisesRegex(runner.Inconclusive, "^unexpected_test_binary$"):
                    runner.binary_digest(self.running(path), self.work, self.target)

    def test_digest_rejects_missing_nonregular_or_nonexecutable_binary(self):
        with self.assertRaisesRegex(runner.Inconclusive, "^unexpected_test_binary$"):
            runner.binary_digest(self.running(self.new), self.work, self.target)
        self.new.mkdir(parents=True)
        with self.assertRaisesRegex(runner.Inconclusive, "^unexpected_test_binary$"):
            runner.binary_digest(self.running(self.new), self.work, self.target)
        self.executable(self.old)
        self.old.chmod(0o600)
        with self.assertRaisesRegex(runner.Inconclusive, "^unexpected_test_binary$"):
            runner.binary_digest(self.running(self.old), self.work, self.target)

    def test_digest_rejects_leaf_package_and_target_ancestor_aliases(self):
        self.executable(self.new)
        self.old.parent.mkdir()
        self.old.symlink_to(self.new)
        with self.assertRaisesRegex(runner.Inconclusive, "^unexpected_test_binary$"):
            runner.binary_digest(self.running(self.old), self.work, self.target)

        alias = self.work / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(runner.Inconclusive, "^unexpected_test_binary$"):
            runner.binary_digest(self.running(alias / self.new.relative_to(self.root)), self.work, alias / "target")

        package = self.debug / "build" / "tirith-core"
        moved = package.rename(self.root / "moved")
        package.symlink_to(moved, target_is_directory=True)
        with self.assertRaisesRegex(runner.Inconclusive, "^unexpected_test_binary$"):
            runner.binary_digest(self.running(self.new), self.work, self.target)


class Isolation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        self.decision = self.source / "decision.rs"
        self.decision.write_bytes(b"a > b")
        self.mutation = runner.Mutation("inert", Path("decision.rs"), b"a > b", b"a >= b")

    def test_failed_mutation_does_not_change_source_or_next_workspace(self):
        with self.assertRaisesRegex(RuntimeError, "interrupted"):
            with runner.workspace(self.source, self.mutation) as work:
                self.assertEqual((work / "decision.rs").read_bytes(), b"a >= b")
                self.assertEqual(self.decision.read_bytes(), b"a > b")
                (work / "extra").touch()
                raise RuntimeError("interrupted")
        self.assertFalse(work.exists())
        with runner.workspace(self.source) as control:
            self.assertEqual((control / "decision.rs").read_bytes(), b"a > b")
            self.assertFalse((control / "extra").exists())

    def test_ambiguous_or_missing_mutation_site_refuses_execution(self):
        for body, reason in ((b"a > b; a > b", "duplicate_site"), (b"a < b", "missing_site")):
            self.decision.write_bytes(body)
            with self.assertRaisesRegex(runner.Inconclusive, reason), runner.workspace(self.source, self.mutation):
                self.fail("invalid mutant reached execution")
            self.assertEqual(self.decision.read_bytes(), body)

    def populate_sources(self):
        for decision in (runner.VERDICT, runner.APPROVAL):
            (self.source / decision).parent.mkdir(parents=True, exist_ok=True)
            (self.source / decision).touch()
        for path in runner.source_files(self.source):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()

    def test_snapshot_includes_local_test_not_credentials_or_symlinks(self):
        self.populate_sources()
        for secret in (".env", "crates/tirith-core/assets/keys/threatdb-signing.key"):
            (self.source / secret).write_text("inert")
        harness = self.source / runner.HARNESS
        harness.write_text("local edit")
        copy = self.root / "copy"
        runner.snapshot(self.source, copy, source_sha=None, env={})
        self.assertEqual((copy / runner.HARNESS).read_text(), "local edit")
        self.assertFalse((copy / ".env").exists())
        self.assertFalse((copy / "crates/tirith-core/assets/keys/threatdb-signing.key").exists())
        harness.unlink()
        harness.symlink_to(self.source / ".env")
        with self.assertRaisesRegex(runner.Inconclusive, "unsafe_source"):
            runner.snapshot(self.source, self.root / "unsafe", source_sha=None, env={})

    def test_reviewed_snapshot_rejects_drift_even_if_checkout_is_restored(self):
        self.populate_sources()
        support = self.source / runner.CORE / "src/nested/support.rs"
        support.parent.mkdir()
        support.write_text("// support\n")
        approval = self.source / runner.APPROVAL
        approval.write_text("// reviewed\n")
        env = runner.native.isolated_env(self.root)
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="")

        def git(*args):
            result = runner.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                                 *args], self.source, env)
            self.assertEqual(result["exit"], 0, result["stderr"])
            return result["stdout"].strip()

        git("init", "-q", "--template=")
        git("add", ".")
        git("commit", "-qm", "fixture")
        sha = git("rev-parse", "HEAD")
        clean = self.root / "clean"
        runner.snapshot(self.source, clean, source_sha=sha, env=env)
        self.assertEqual((clean / runner.APPROVAL).read_text(), "// reviewed\n")
        self.assertEqual(git("status", "--porcelain"), "")

        approval.write_text("// changed after identity\n")
        changed = self.root / "changed"
        with self.assertRaisesRegex(runner.Inconclusive, "source_mismatch"):
            runner.snapshot(self.source, changed, source_sha=sha, env=env)
        local = self.root / "bootstrap"
        runner.snapshot(self.source, local, source_sha=None, env=env)
        self.assertEqual((local / runner.APPROVAL).read_text(), approval.read_text())
        approval.write_text("// reviewed\n")
        self.assertEqual(git("status", "--porcelain"), "")
        with self.assertRaisesRegex(runner.Inconclusive, "source_mismatch"):
            runner._verify_snapshot(self.source, changed, sha, env)

        support.unlink()
        with self.assertRaisesRegex(runner.Inconclusive, "source_mismatch"):
            runner.snapshot(self.source, self.root / "missing", source_sha=sha, env=env)

    def test_scratch_refuses_cargo_config_in_physical_tmpdir_or_ancestor(self):
        profile = self.root / "profile"
        temp = profile / "tmp"
        (temp / ".cargo").mkdir(parents=True)
        (profile / ".cargo/registry/cache").mkdir(parents=True)
        alias = self.root / "alias"
        alias.symlink_to(temp, target_is_directory=True)

        config = profile / ".cargo/config.toml"
        config.write_text('[build]\ntarget = "wasm32-unknown-unknown"\n')
        with self.assertRaisesRegex(runner.Inconclusive, "^inherited_cargo_config$"):
            runner._scratch_parent(alias, self.source)

        # A private cache is fine, but the legacy name must not inherit
        # configuration via a link, even when the target is outside the tree.
        external = self.root / "external.toml"
        config.rename(external)
        legacy = temp / ".cargo/config"
        legacy.symlink_to(external)
        with self.assertRaisesRegex(runner.Inconclusive, "^inherited_cargo_config$"):
            runner._scratch_parent(alias, self.source)
        legacy.unlink()
        # Only the fixture profile is under test; the host's own TMPDIR
        # may itself have configured ancestors.
        self.assertFalse(runner._has_cargo_config(profile))
        self.assertFalse(runner._has_cargo_config(temp))

    def test_report_is_private_exclusive_and_cannot_target_checkout(self):
        alias = self.root / "alias"
        alias.symlink_to(self.source, target_is_directory=True)
        with self.assertRaises(runner.Inconclusive):
            runner.report_file(alias / "report", self.source)
        report = self.root / "report"
        with runner.report_file(report, self.source) as output:
            output.write("first")
        self.assertEqual(stat.S_IMODE(report.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            runner.report_file(report, self.source)
        self.assertEqual(report.read_text(), "first")

    def test_shared_deadline_interrupts_a_stall_and_refuses_later_launches(self):
        deadline = time.monotonic() + 0.1
        child = "import time; print('partial', flush=True); time.sleep(1)"
        with self.assertRaisesRegex(runner.Inconclusive, "timeout"):
            runner.run([sys.executable, "-I", "-c", child], self.root, {"PATH": os.defpath},
                       timeout=5, deadline=deadline)
        row = dict(case_id="verdict_matrix", status="inconclusive", reason="not_run", exercised=0)
        runner.observe(row, self.source, {"PATH": ""}, 5, set(), deadline)
        self.assertEqual((row["status"], row["reason"], row["exercised"]), ("inconclusive", "timeout", 0))

    def test_native_deadline_cannot_count_partial_output(self):
        child = "import time; print('contract: verdict_matrix', flush=True); time.sleep(30)"
        with self.assertRaisesRegex(runner.Inconclusive, "timeout"):
            runner.run([sys.executable, "-I", "-c", child], self.root, {"PATH": os.defpath}, timeout=0.1)


if __name__ == "__main__":
    unittest.main()
