#!/usr/bin/env python3
"""Exercise the read-only candidate witness and identity steps with local job data."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import textwrap
import unittest


HERE = Path(__file__).resolve().parent
DISPATCH = runpy.run_path(str(HERE / "test-candidate-gates.py"))
body, job, digest = (DISPATCH[key] for key in ("body", "job", "digest"))
TARGETS = runpy.run_path(str(HERE / "release-compatibility.py"))["TARGETS"]
EVIDENCE_HELPER = str(HERE / "release-candidate-evidence.py")
LINUX_X64 = "x86_64-unknown-linux-gnu"
WINDOWS = "x86_64-pc-windows-msvc"
SHA = "a" * 40
IDENTITY = dict(source_sha=SHA, workflow_sha=SHA, run_id="123", run_attempt="2")


def checksum(name):
    return f"{digest(name)}  {name}"


def helper(arch):
    return checksum(f"tirith-{arch}-unknown-linux-gnu.tar.gz/tirith-package-approval-authority")


class CandidateProducers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.witness = body("fuzz.yml", "        id: witness")
        cls.identities = body("release.yml", "        id: identities")
        cls.inputs = body("release.yml", "        id: package_inputs")
        cls.legs = body("release.yml", "        id: legs")
        workflow = (HERE.parent / "workflows/release.yml").read_text()
        script = workflow.split("run: &release_witness |\n", 1)[1].split("\n\n", 1)[0]
        cls.release_witness = textwrap.dedent(script)

    def step(self, script, accepted=True, files=None, **changes):
        directory = tempfile.TemporaryDirectory(prefix="candidate evidence ")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.output = root / "output"
        self.output.touch()
        self.evidence = root / "candidate"
        for name, content in (files or {}).items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        env = dict(PATH=os.environ["PATH"], HOME=str(root), RUNNER_TEMP=str(root), GITHUB_OUTPUT=str(self.output),
                   GITHUB_WORKSPACE=str(HERE.parents[1]), EVIDENCE_HELPER=EVIDENCE_HELPER,
                   GITHUB_SHA=SHA, GITHUB_WORKFLOW_SHA=SHA, GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2")
        result = subprocess.run(["bash", "--noprofile", "--norc", "-c", script], timeout=10,
                                cwd=root, env={**env, **changes}, text=True, capture_output=True)
        self.assertEqual(result.returncode == 0, accepted, result.stderr + result.stdout)

    def test_fuzz_witness_requires_execution_and_lock_success_at_the_checked_out_revision(self):
        values = dict(TARGET="tokenizer_fish", CHECKOUT_SHA=SHA, PREFLIGHT="success", EXECUTION="success", LOCK="success")
        self.step(self.witness, **values)
        key, row = self.output.read_text().split("=", 1)
        self.assertEqual(key, "tokenizer_fish")
        self.assertEqual(json.loads(row), dict(IDENTITY, target=key, result="success"))
        for key, value in (("EXECUTION", "skipped"), ("EXECUTION", "failure"), ("PREFLIGHT", "skipped"),
                           ("LOCK", "failure"), ("LOCK", "skipped"), ("CHECKOUT_SHA", "b" * 40),
                           ("GITHUB_WORKFLOW_SHA", "b" * 40)):
            with self.subTest(key=key, value=value):
                self.step(self.witness, False, **{**values, key: value})
                self.assertEqual(self.output.read_text(), "")

    def release_jobs(self):
        distros = ("almalinux-8", "amazonlinux-2023", "rocky-9")
        matrix = {
            "build": TARGETS,
            "smoke-test": ("aarch64-apple-darwin", LINUX_X64, WINDOWS),
            "native-arm-runtime": ("aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl"),
            "android-runtime": ("aarch64-linux-android",),
            "linux-runtime-compat": [f"{distro}-{arch}" for distro in distros for arch in ("aarch64", "x86_64")],
            "rpm-runtime-compat": distros,
        }
        jobs = {name: job(receipt=dict(IDENTITY, target=name, result="success"))
                for name in ("enforcement-check", "completions")}
        for name, targets in matrix.items():
            jobs[name] = job(**{target: dict(IDENTITY, target=f"{name}-{target}", result="success")
                               for target in targets})
        return jobs

    def validate(self, jobs, accepted):
        self.step(self.legs, accepted, CHECKOUT_SHA=SHA, PRODUCERS=json.dumps(jobs))
        key, wire = self.output.read_text().split("=", 1)
        self.assertEqual(key, "observations")
        return json.loads(wire)

    def test_current_leg_receipts_survive_the_validation_handoff(self):
        jobs = self.release_jobs()
        for name, subject in (("completions", ""), ("build", WINDOWS),
                              ("linux-runtime-compat", "almalinux-8-aarch64")):
            self.step(self.release_witness, GITHUB_JOB=name, SUBJECT=subject, EXECUTION="success", SOURCE_SHA=SHA)
            key, wire = self.output.read_text().strip().split("=", 1)
            jobs[name]["outputs"][key] = wire
        self.step(self.inputs, GITHUB_JOB="npm-package-validation", PRODUCERS=json.dumps(jobs))
        rolled = self.validate({**jobs, **self.packages()}, True)
        for name, producer in jobs.items():
            for key, wire in producer["outputs"].items():
                leg = name if key == "receipt" else f"{name}-{key}"
                self.assertEqual(rolled[leg], json.loads(wire))
                self.assertEqual(rolled[leg], dict(IDENTITY, target=leg, result="success"))

    def test_validation_requires_final_conclusions_even_with_current_receipts(self):
        legs = self.release_jobs()
        jobs = {**legs, **self.packages()}
        expected = self.validate(jobs, True)
        for name in (*legs, "npm-package-validation", "build-deb", "build-rpm"):
            with self.subTest(producer=name):
                failed = dict(jobs[name], result="failure")
                self.assertEqual(self.validate({**jobs, name: failed}, False), expected)
        for result in ("skipped", "cancelled", None):
            with self.subTest(result=result):
                build = dict(outputs=jobs["build"]["outputs"])
                if result is not None:
                    build["result"] = result
                self.assertEqual(self.validate({**jobs, "build": build}, False), expected)

    def test_green_validation_rejects_mixed_attempts_and_partial_or_swapped_legs(self):
        for name, key, changes in (
            ("build", WINDOWS, dict(run_attempt="1")),
            ("native-arm-runtime", "aarch64-unknown-linux-musl", dict(run_attempt="1")),
            ("android-runtime", "aarch64-linux-android", dict(result="failure")),
            ("linux-runtime-compat", "rocky-9-aarch64", dict(target="linux-runtime-compat-rocky-9-x86_64")),
            ("rpm-runtime-compat", "amazonlinux-2023", dict(run_id="1")),
            ("smoke-test", LINUX_X64, dict(result="skipped")),
            ("completions", "receipt", dict(source_sha="b" * 40)),
            ("enforcement-check", "receipt", dict(workflow_sha="b" * 40)),
        ):
            with self.subTest(producer=name, target=key):
                jobs = {**self.release_jobs(), **self.packages()}
                outputs = jobs[name]["outputs"]
                changed = dict(json.loads(outputs[key]), **changes)
                outputs[key] = json.dumps(changed)
                rolled = self.validate(jobs, False)
                self.assertEqual(rolled[name if key == "receipt" else f"{name}-{key}"], changed)
        jobs = {**self.release_jobs(), **self.packages()}
        outputs = jobs["build"]["outputs"]
        del outputs[WINDOWS]
        self.assertNotIn("build-" + WINDOWS, self.validate(jobs, False))
        for bad in ("not JSON", '{"run_attempt":"1",' + json.dumps(dict(IDENTITY, target="build-" + WINDOWS,
                                                                        result="success"))[1:]):
            outputs[WINDOWS] = bad
            rolled = self.validate(jobs, False)
            self.assertIsNone(rolled["build-" + WINDOWS])
            self.assertEqual(rolled["build-" + LINUX_X64]["run_attempt"], "2")

    def test_linux_inputs_are_independent_of_windows_but_never_stale(self):
        jobs = self.release_jobs()
        jobs["build"]["result"] = "failure"
        jobs["smoke-test"] = {"result": "skipped"}
        # Even if the failing leg emitted its receipt, npm needs its final success.
        self.step(self.inputs, False, GITHUB_JOB="npm-package-validation", PRODUCERS=json.dumps(jobs))
        del jobs["build"]["outputs"][WINDOWS]
        for name in ("build-deb", "build-rpm"):
            self.step(self.inputs, GITHUB_JOB=name, PRODUCERS=json.dumps(jobs))
        self.step(self.inputs, False, GITHUB_JOB="npm-package-validation", PRODUCERS=json.dumps(jobs))
        jobs["build"]["result"] = "success"
        self.step(self.inputs, False, GITHUB_JOB="npm-package-validation", PRODUCERS=json.dumps(jobs))
        for producer, key in (("build", LINUX_X64), ("completions", "receipt")):
            jobs = self.release_jobs()
            outputs = jobs[producer]["outputs"]
            outputs[key] = json.dumps(dict(json.loads(outputs[key]), run_attempt="1"))
            for name in ("npm-package-validation", "build-deb", "build-rpm"):
                with self.subTest(stale=producer, consumer=name):
                    self.step(self.inputs, False, GITHUB_JOB=name, PRODUCERS=json.dumps(jobs))

    def test_linux_inputs_require_completed_build_and_successful_metadata(self):
        for producer, result in (("build", "skipped"), ("build", "cancelled"), ("build", ""),
                                 ("completions", "failure")):
            jobs = self.release_jobs()
            jobs[producer]["result"] = result
            for name in ("build-deb", "build-rpm"):
                with self.subTest(producer=producer, result=result, consumer=name):
                    self.step(self.inputs, False, GITHUB_JOB=name, PRODUCERS=json.dumps(jobs))

    def test_windows_smoke_failure_retains_independent_linux_packages_but_blocks_validation(self):
        jobs = self.release_jobs()
        self.step(self.release_witness, GITHUB_JOB="smoke-test", SUBJECT=WINDOWS, EXECUTION="failure", SOURCE_SHA=SHA)
        key, wire = self.output.read_text().strip().split("=", 1)
        jobs["smoke-test"]["result"] = "failure"
        jobs["smoke-test"]["outputs"][key] = wire
        for name in ("build-deb", "build-rpm"):
            self.step(self.inputs, GITHUB_JOB=name, PRODUCERS=json.dumps(jobs))
        packages = self.packages()
        rolled = self.validate({**jobs, **packages}, False)
        packages["release-validation"] = job(smoke="failure", observations=rolled)
        packages["release-validation"]["result"] = "failure"
        observed = self.collect(packages, True)
        self.assertEqual(observed["validation"]["observations"]["smoke-test-" + WINDOWS]["result"], "failure")
        self.assertIn(self.deb, self.checksums)
        self.assertIn(self.rpm, self.checksums)

    def test_npm_manifests_must_bind_the_scoped_name_to_the_right_platform(self):
        files = {}
        for path in (HERE.parents[1] / "npm").glob("*/package.json"):
            files[f"npm/{path.parent.name}/package.json"] = json.dumps(dict(json.loads(path.read_text()), version="1.2.3"))
        self.packages()
        files.update({"packs/" + row.split("  ")[1]: row for row in self.npm.splitlines()})
        command = 'PACK_DIR=packs python3 -IB "$EVIDENCE_HELPER" npm'
        self.step(command, VERSION="1.2.3", files=files)
        self.step(command, False, VERSION="1.2.3", files={**files, "packs/unrelated.tgz": "extra"})
        arm, x64 = "npm/linux-arm64/package.json", "npm/linux-x64/package.json"
        self.step(command, False, VERSION="1.2.3", files={**files, arm: files[x64], x64: files[arm]})
        alias = json.dumps(dict(name="sheeki03-tirith-linux-arm64", version="1.2.3"))
        self.step(command, False, VERSION="1.2.3", files={**files, arm: alias})

    def packages(self):
        targets = {target: dict(archive="tirith-" + target + (".zip" if target.endswith("msvc") else ".tar.gz"),
                                archive_sha256=digest(target), binary_sha256=digest(target + "-binary"))
                   for target in TARGETS}
        self.manifest = dict(schema_version=2, version="1.2.3", targets=targets)
        packs = ["tirith-1.2.3.tgz"] + [f"sheeki03-tirith-{platform}-1.2.3.tgz" for platform in
                                      ("linux-arm64", "linux-x64", "darwin-arm64", "darwin-x64", "win32-x64")]
        self.npm = "\n".join(map(checksum, packs))
        self.deb = checksum("tirith_1.2.3_amd64.deb")
        self.rpm = checksum("tirith-1.2.3-1.el9.x86_64.rpm")
        return {
            "release-validation": job(), "candidate-fuzz-gate": job(),
            "candidate-required-gates": job(run_attempt="2", artifact_id="47", artifact_digest=digest("platforms")),
            "npm-package-validation": job(**IDENTITY, version="1.2.3", archives=self.manifest, checksums=self.npm,
                                          aarch64=helper("aarch64"), x86_64=helper("x86_64")),
            "build-deb": job(**IDENTITY, checksum=self.deb), "build-rpm": job(**IDENTITY, checksum=self.rpm),
        }

    def collect(self, jobs, accepted, source="success", omit_lock=False):
        paths = [f".github/workflows/{name}.yml" for name in ("release", "fuzz", "candidate-gates")]
        paths.extend(["Cargo.lock", "fuzz/Cargo.lock"])
        self.source = [checksum(path) for path in paths]
        self.step(self.identities, accepted, PRODUCERS=json.dumps(jobs), PERFORMANCE_REQUIRED="false",
                  SOURCE_RESULT=source, SOURCE_DIGEST=digest("source") if source == "success" else "",
                  SOURCE_CHECKSUMS="\n".join(self.source[:-1] if omit_lock else self.source))
        self.checksums = (self.evidence / "checksums.txt").read_text()
        return json.loads((self.evidence / "observations.json").read_text())

    def test_runtime_failure_preserves_all_current_package_identities(self):
        jobs = self.packages()
        legs = self.release_jobs()
        legs["native-arm-runtime"]["result"] = "failure"
        rolled = self.validate({**legs, **jobs}, False)
        jobs["release-validation"] = job(native_arm="failure", observations=rolled)
        jobs["release-validation"]["result"] = "failure"
        observed = self.collect(jobs, True)
        self.assertEqual(observed["gates"]["release-validation"], "failure")
        self.assertEqual(observed["validation"]["native_arm"], "failure")
        arm = "native-arm-runtime-aarch64-unknown-linux-gnu"
        self.assertEqual(observed["validation"]["observations"][arm], dict(IDENTITY, target=arm, result="success"))
        self.assertEqual(json.loads((self.evidence / "release-compatibility.json").read_text()), self.manifest)
        self.assertEqual(self.checksums.splitlines(), [*self.source, *self.npm.splitlines(), helper("aarch64"),
                                                     helper("x86_64"), self.deb, self.rpm])
        provenance = (self.evidence / "provenance.txt").read_text()
        self.assertIn("required_gates_artifact_id: 47\n", provenance)
        self.assertIn(f"source_sha256: {digest('source')}\n", provenance)

    def test_missing_or_linked_helper_retains_only_unverified_producers(self):
        jobs = self.packages()
        with tempfile.TemporaryDirectory(prefix="candidate checkout ") as directory:
            link = Path(directory) / "helper.py"
            link.symlink_to(HERE / "release-candidate-evidence.py")
            for path in ("", str(link)):
                with self.subTest(helper=path):
                    self.step(self.identities, False, EVIDENCE_HELPER=path, PRODUCERS=json.dumps(jobs),
                              PERFORMANCE_REQUIRED="false", SOURCE_RESULT="skipped")
                    raw = self.evidence / "unverified-producers.json"
                    self.assertEqual(list(self.evidence.iterdir()), [raw])
                    self.assertEqual(json.loads(raw.read_text()), jobs)

    def test_missing_lock_blocks_qualification_but_preserves_packages(self):
        observed = self.collect(self.packages(), False, omit_lock=True)
        self.assertEqual(observed["source_identity"], "incomplete")
        self.assertIn(self.deb, self.checksums)
        self.assertIn(self.rpm, self.checksums)

    def test_partial_failure_keeps_completed_records_without_qualifying(self):
        jobs = self.packages()
        npm = jobs["npm-package-validation"]
        npm["result"] = "failure"
        del npm["outputs"]["x86_64"]
        jobs["build-deb"] = {"result": "cancelled"}
        jobs["candidate-required-gates"] = {"result": "skipped"}
        observed = self.collect(jobs, False, source="skipped")
        self.assertEqual(observed["gates"]["build-deb"], "cancelled")
        records = observed["packages"]["npm-package-validation"]["records"]
        self.assertEqual(records, dict(archives="passed", checksums="passed", aarch64="passed", x86_64="missing_evidence"))
        self.assertEqual(observed["packages"]["build-deb"]["records"], {"checksum": "missing_evidence"})
        self.assertEqual(self.checksums.splitlines(), [*self.npm.splitlines(), helper("aarch64"), self.rpm])
        self.assertEqual(json.loads((self.evidence / "release-compatibility.json").read_text()), self.manifest)

    def test_missing_package_or_conclusion_retains_completed_records_without_qualifying(self):
        jobs = self.packages()
        del jobs["npm-package-validation"]
        del jobs["build-rpm"]["result"]
        observed = self.collect(jobs, False)
        self.assertIsNone(observed["gates"]["build-rpm"])
        self.assertEqual(observed["packages"]["npm-package-validation"]["records"]["archives"], "missing_evidence")
        self.assertEqual(self.checksums.splitlines(), [*self.source, self.deb, self.rpm])

    def test_unbound_or_stale_package_cannot_borrow_the_other_producers_identity(self):
        for key in IDENTITY:
            with self.subTest(key=key):
                jobs = self.packages()
                jobs["build-rpm"]["outputs"][key] = "b" * 40 if key.endswith("sha") else "1"
                observed = self.collect(jobs, False)
                self.assertEqual(observed["packages"]["build-rpm"]["records"]["checksum"], "incomplete")
                self.assertNotIn(self.rpm, self.checksums)
                self.assertIn(self.deb, self.checksums)

    def test_six_distinct_hashes_cannot_substitute_an_unreviewed_npm_package(self):
        for index, bad in ((0, "tirith-root-1.2.3.tgz"), (-1, "other-tool-1.2.3.tgz"),
                           (-1, "sheeki03-tirith-win32-x64-1.2.2.tgz")):
            jobs = self.packages()
            packs = self.npm.splitlines()
            packs[index] = checksum(bad)
            jobs["npm-package-validation"]["outputs"]["checksums"] = "\n".join(packs)
            observed = self.collect(jobs, False)
            self.assertEqual(observed["packages"]["npm-package-validation"]["records"]["checksums"], "inconclusive")
            self.assertNotIn(bad, self.checksums)
            self.assertIn(self.deb, self.checksums)

    def test_pack_version_must_agree_with_the_reviewed_compatibility_manifest(self):
        jobs = self.packages()
        jobs["npm-package-validation"]["outputs"]["archives"] = json.dumps(dict(self.manifest, version="1.2.2"))
        observed = self.collect(jobs, False)
        self.assertEqual(observed["packages"]["npm-package-validation"]["records"]["archives"], "inconclusive")
        self.assertFalse((self.evidence / "release-compatibility.json").exists())

    def test_invalid_manifest_or_missing_checksums_cannot_qualify_a_green_job(self):
        for key, bad in (("archives", "not JSON"), ("archives", '{"targets":{}}'), ("checksums", ""),
                         ("checksums", "\n".join([checksum("duplicate.tgz")] * 6)), ("x86_64", helper("aarch64"))):
            with self.subTest(key=key, bad=bad):
                jobs = self.packages()
                jobs["npm-package-validation"]["outputs"][key] = bad
                observed = self.collect(jobs, False)
                status = observed["packages"]["npm-package-validation"]["records"][key]
                self.assertEqual(status, "inconclusive" if bad else "missing_evidence")
                self.assertIn(self.rpm, self.checksums)
                self.assertIn(self.deb, self.checksums)


if __name__ == "__main__":
    unittest.main()
