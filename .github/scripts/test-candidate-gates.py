#!/usr/bin/env python3
"""Exercise the dispatch scripts with local, synthetic Actions job outputs only."""

import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
REPO = "sheeki03/tirith"
SERVER = "https://github.com"
RUN = "12345"
ATTEMPT = "2"
DRIVER = "c" * 40
LATENCY_LANES = ("macos_zsh", "linux_bash", "linux_zsh", "linux_fish")
INVENTORY = "tests/fixtures/security/security-contracts.toml"


def body(workflow, selector):
    """Extract one literal run block; never interpret expressions or run other steps."""
    source = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
    steps = re.split(r"^      - ", source + "\n", flags=re.M)
    step, = (step for step in steps if selector in step.splitlines())
    script, = re.findall(r"^        run: \|\n((?:          .*\n|\n)+)", step, re.M)
    return textwrap.dedent(script)


def digest(label):
    return hashlib.sha256(label.encode()).hexdigest()


def job(**outputs):
    # All Actions outputs are strings, including each leg of a matrix inside
    # the reusable workflow's serialized jobs object.
    return {"result": "success", "outputs": {
        key: value if isinstance(value, str) else json.dumps(value) for key, value in outputs.items()}}


def observations(sha, pins, performance, latency, health):
    ids = itertools.count(100)
    checksums = json.loads(pins["checksums"])

    def receipt():
        artifact = str(next(ids))
        return {"artifact-id": artifact, "artifact-digest": digest(artifact),
                "artifact-url": f"{SERVER}/{REPO}/actions/runs/{RUN}/artifacts/{artifact}"}

    def native(platform, cases, groups):
        binary = digest(platform)
        row = dict(run_attempt=ATTEMPT, binary_sha256=binary, summary="success", adapters="skipped",
                   clients=dict(openclaw="success", ipython="success", npm_launcher="success"),
                   reports=dict.fromkeys(["targets", "hook", *cases], "valid"),
                   uploads={"keep_" + name: receipt() for name in ["targets", "hook", *groups]})
        row["reports"]["qualification_id"] = f"{platform}-{sha}-{RUN}-{ATTEMPT}"
        steps = ["inputs", "reports", "summary", *row["clients"], "targets", "hook", *cases, *row["uploads"]]
        steps.extend(["installer", "windows_runner"] if platform == "Windows" else ["unix_workspace", "unix_cli"])
        if platform == "Linux":
            steps.extend(["offline_tools", "capsule_receipt", "capsule", "offline", "offline_report", "offline_gate", "adapters"])
            row.update(adapters="success", offline=dict(producer="success", verification="success", status="passed",
                       binary_sha256=binary, harness_sha256=digest("harness"), report_sha256=digest("report")))
        row["outcomes"] = dict.fromkeys(steps, "success")
        return row

    ci = {name: job() for name in ("workflow-integrity", "fmt", "bash-53", "msrv", "android",
                                  "artifact-roundtrip-verify", "action-runtime-validation")}
    ci.update(clippy={"result": "skipped"}, deny={"result": "skipped"})
    ci["artifact-roundtrip-produce"] = job(attempt=ATTEMPT)
    ci["install-script"] = job(Linux=ATTEMPT, macOS=ATTEMPT)
    unix = ["unix_inventory", "coordination"]
    ci["test"] = job(Linux=native("Linux", ["trace", "private_env", "receipts", *unix], ["shell", "unix", "offline"]),
                     macOS=native("macOS", unix, ["unix"]), Windows=native("Windows", ["windows_workspace"], ["windows"]))

    def probe(lane, *cases):
        return dict(run_attempt=ATTEMPT, cases=[f"{lane}/{case}" for case in cases], upload=receipt())

    probes = job(policy=probe("policy", "parity", "reviews"),
                 deny=probe("deny-1.97.0", "workspace", "fuzz", "verifier", "lock-integrity"),
                 msrv_183=dict(probe("historical-1.83.0", *health["COMMANDS"]["historical"], "lock-integrity"),
                               historical=health["HISTORICAL"]),
                 msrv_189=probe("msrv-1.89.0", *health["COMMANDS"]["msrv"], "published", "packaged", "lock-integrity"),
                 development=probe("development-stable", "clippy", "lock-integrity"),
                 release=probe("release-1.97.0", "cli", "core-package", "lock-integrity"),
                 fuzz=probe("fuzz-nightly-2026-06-01", "compile-bins", "lock-integrity"))

    def console(host, scope):
        return dict(platform=host, scope=scope, source_sha=sha, workflow_sha=sha, run_id=RUN, run_attempt=ATTEMPT,
                    binary_sha256=digest(scope), upload=receipt(),
                    reports=[digest(scope + kind) for kind in ("interactive", "control")])

    consoles = job(Windows=console("Windows", "windows-conpty-psreadline"),
                   macOS=console("macOS", "posix-terminal-only"))
    base = job(run_attempt=ATTEMPT, mode="reviewed", sha="b" * 40)

    def security(platform, count):
        return dict(run_attempt=ATTEMPT, mode="reviewed", base_sha=base["outputs"]["sha"], platform=platform,
                    inventory_version=4, inventory_sha256=checksums[INVENTORY], base_inventory_sha256=digest("reviewed"),
                    checker_sha256=digest("checker"), lock_sha256=checksums["Cargo.lock"], version=pins["version"],
                    callers="passed", callers_sha256=digest(platform), expected=count, exercised=count, upload=receipt())

    decisions = job(Linux=dict(security("x86_64-unknown-linux-gnu", 243),
                               status="passed", decisions_sha256=digest("decisions")),
                    macOS=security("aarch64-apple-darwin", 242), Windows=security("x86_64-pc-windows-msvc", 168))
    needs = dict(identity=job(source_sha=sha, workflow_sha=sha, run_id=RUN, run_attempt=ATTEMPT, **pins),
                 ci=job(observations=ci), dependencies=job(observations={"observe": probes}),
                 powershell=job(observations={"evidence-controls": job(), "native": consoles}),
                 inventory=job(observations={"fixtures": job(), "base": base, "decisions": decisions}),
                 performance={"result": "skipped", "outputs": {}}, ceilings={"result": "skipped", "outputs": {}})
    if performance:
        def comparison(name):
            mac = name == "macos_zsh"
            target = "aarch64-apple-darwin" if mac else "x86_64-unknown-linux-gnu"
            published = latency.PUBLISHED[target]
            return dict(receipt(), lane=name, run_attempt=ATTEMPT, source_sha=sha, driver_sha=DRIVER,
                        qualification="passed", activation="managed-init", cohort_count=36,
                        runner_label="tirith-latency-macos-arm64" if mac else "tirith-latency-linux-x64",
                        resource_source="independent" if mac else "linux-strace",
                        observer_sha256=digest("collector" if mac else "strace"), report_sha256=digest(name),
                        cohorts_sha256=digest(name + "/cohorts"), baseline_kind="published-v0.5.0",
                        baseline_sha=latency.RELEASE_SHA, baseline_target=target,
                        baseline_manifest_sha256=latency.RELEASE_MANIFEST_SHA256,
                        baseline_lock_sha256=latency.BASELINE_LOCK_SHA256, baseline_hook_sha256=digest(name + "/old"),
                        baseline_archive_sha256=published["archive_sha256"], baseline_binary_sha256=published["binary_sha256"],
                        candidate_binary_sha256=digest(target + "/cli"), candidate_hook_sha256=digest(name + "/new"),
                        candidate_lock_sha256=checksums["Cargo.lock"], database_sha256=digest("db"), database_sequence=23)

        needs["performance"] = job(receipts={name: json.dumps(comparison(name)) for name in LATENCY_LANES})
        needs["ceilings"] = job(run_attempt=ATTEMPT, engine="success", allocations="success", upload=receipt())
    return needs, receipt()


class CandidateDispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Only the Ubuntu 24.04 dispatch job loads the Python 3.11+ fixtures.
        # The release producer controls also import body/job on Ubuntu 22.04.
        import tomllib
        cls.targets = [row["name"] for row in tomllib.loads((ROOT / "fuzz/Cargo.toml").read_text())["bin"]]
        cls.health = runpy.run_path(str(Path(__file__).with_name("dependency-health.py")))
        cls.release_legs = runpy.run_path(str(ROOT / ".github/scripts/release-candidate-evidence.py"))["RELEASE_LEGS"]
        fixtures = runpy.run_path(str(ROOT / "scripts/test-verify-shell-latency.py"))
        cls.latency, cls.fixture = fixtures["M"], fixtures["Fixture"]
        cls.scripts = {name: body("candidate-gates.yml", "        id: " + name)
                       for name in ("admit", "workspace", "pin", "dispatch", "collect", "require")}
        cls.scripts["release"] = body("release.yml", "name: Require every candidate gate")
        cls.scripts["fuzz"] = body("fuzz.yml", "        id: witness")
        for name in ("select", "verify", "receipt", "compare"):
            cls.scripts[name] = body("shell-latency.yml", "        id: " + name)
        # The workspace step reads the checkout itself. No git writes, remote, runner
        # credentials, network, package builds or uploads are needed.
        cls.head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True,
                                           env={"PATH": os.environ["PATH"]}).strip()
        # Neither endpoint is eligible as a performance candidate. Only workspace
        # inspects an actual checkout; use a distinct dispatch identity here.
        cls.sha = "a" * 40 if cls.head in (cls.latency.RELEASE_SHA, cls.latency.DEVELOPMENT_SHA) else cls.head

    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="candidate dispatch ")
        self.addCleanup(directory.cleanup)
        self.temp = Path(directory.name).resolve()
        self.output = self.temp / "step output"
        self.summary = self.temp / "step summary"
        self.index = self.temp / "platforms/index.json"
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.temp), RUNNER_TEMP=str(self.temp),
                        GITHUB_OUTPUT=str(self.output), GITHUB_STEP_SUMMARY=str(self.summary),
                        GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
                        GITHUB_WORKFLOW_REF=f"{REPO}/.github/workflows/release.yml@refs/heads/main",
                        GITHUB_SHA=self.sha, GITHUB_WORKFLOW_SHA=self.sha, GITHUB_REPOSITORY=REPO,
                        GITHUB_SERVER_URL=SERVER, GITHUB_RUN_ID=RUN, GITHUB_RUN_ATTEMPT=ATTEMPT,
                        PERFORMANCE_REQUIRED="true", TIRITH_LATENCY_DRIVER_SHA=DRIVER,
                        TIRITH_LATENCY_OBSERVER_SHA256=digest("collector"), TIRITH_LATENCY_DEDICATED_LINUX="true")

    def step(self, name, accepted=True, *, cwd=None, **changes):
        self.output.write_text("")
        self.summary.write_text("")
        if cwd is None:
            cwd = ROOT if name in ("workspace", "pin", "collect") else self.temp
        result = subprocess.run(["bash", "--noprofile", "--norc", "-c", self.scripts[name]],
                                cwd=cwd, env={**self.env, **changes},
                                timeout=10, capture_output=True, text=True)
        output = self.output.read_text()
        if accepted:
            self.assertEqual(result.returncode, 0, f"{name}: {result.stderr} {result.stdout}")
        else:
            self.assertNotEqual(result.returncode, 0, f"{name} accepted invalid evidence")
            if name == "verify":
                self.assertIn("CI-06 refused:", result.stderr)
            self.assertEqual(output, "")
            self.assertEqual(self.summary.read_text(), "")
        return output

    def sample(self, performance=True, *, files=ROOT):
        self.env["PERFORMANCE_REQUIRED"] = json.dumps(performance)
        self.step("admit")
        workspace = self.step("workspace", CHECKOUT_SHA=self.head, GITHUB_SHA=self.head, GITHUB_WORKFLOW_SHA=self.head)
        pin = self.step("pin", cwd=files)
        pins = dict(line.split("=", 1) for line in (workspace + pin).splitlines())
        self.needs, self.receipt = observations(self.sha, pins, performance, self.latency, self.health)

    def record(self, accepted=True, **changes):
        results = json.dumps(self.needs)
        self.step("dispatch", RESULTS=results)
        self.step("collect", accepted, RESULTS=results, **{"CHECKOUT_SHA": self.sha, **changes})

    def collect(self, performance=True):
        self.sample(performance)
        self.record()
        self.observed = json.loads(self.index.read_text())
        return self.observed

    def require(self, accepted=True, **changes):
        inputs = dict(COLLECT="success", RETENTION="success", RECEIPT=json.dumps(self.receipt),
                      IDENTITY=json.dumps(self.needs["identity"]["outputs"]))
        return self.step("require", accepted, **{**inputs, **changes})

    def reject(self, row, key, replacement=None):
        """Change one collected fact at a time, keeping every other producer green."""
        with self.subTest(key=key, replacement=replacement):
            original = row.pop(key)
            if replacement is not None:
                row[key] = replacement
            try:
                self.index.write_text(json.dumps(self.observed))
                self.require(False)
            finally:
                row[key] = original
                self.index.write_text(json.dumps(self.observed))

    @staticmethod
    def selected_files(performance):
        workflows = ["release", "fuzz", "candidate-gates", "ci", "dependency-health", "powershell-console", "security-contracts"]
        if performance:
            workflows.append("shell-latency")
        return ["Cargo.lock", "fuzz/Cargo.lock", INVENTORY, *(f".github/workflows/{name}.yml" for name in workflows)]

    def qualify(self, performance):
        observed = self.collect(performance)
        excluded = {row["case_id"]: row["status"] for row in observed["exclusions"]}
        expected = {"codex-host": "unsupported", "claude-host": "unsupported", "ci-clippy-and-deny": "skipped"}
        if not performance:
            expected["performance"] = "skipped"
        self.assertEqual(excluded, expected)
        selected = observed["identity"]["checksums"]
        files = self.selected_files(performance)
        self.assertEqual(selected, {path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest() for path in files})
        values = dict(line.split("=", 1) for line in self.require().splitlines())
        self.assertEqual(values["artifact_id"], self.receipt["artifact-id"])
        self.assertEqual(values["artifact_digest"], self.receipt["artifact-digest"])
        self.assertEqual(values["run_attempt"], ATTEMPT)
        uploads = [upload for row in observed["native"].values() for upload in row["uploads"].values()]
        uploads.extend(row["upload"] for group in ("probes", "consoles", "decisions") for row in observed[group].values())
        if performance:
            uploads.extend([*observed["latency"].values(), observed["ceilings"]["upload"]])
        uploads.append(self.receipt)
        self.assertCountEqual(json.loads(values["artifact_receipts"]),
                              [{key: upload[key] for key in ("artifact-id", "artifact-digest")} for upload in uploads])

        fuzz = {}
        for target in self.targets:
            output = self.step("fuzz", TARGET=target, CHECKOUT_SHA=self.sha, PREFLIGHT="success", EXECUTION="success", LOCK="success")
            name, witness = output.strip().split("=", 1)
            fuzz[name] = witness
        legs = {leg: dict(target=leg, result="success", source_sha=self.sha, workflow_sha=self.sha,
                          run_id=RUN, run_attempt=ATTEMPT) for leg in self.release_legs}
        release = dict(EVIDENCE_HELPER=str(ROOT / ".github/scripts/release-candidate-evidence.py"),
                       FUZZ_RESULT="success", FUZZ_OBSERVATIONS=json.dumps(fuzz),
                       RELEASE_OBSERVATIONS=json.dumps(legs),
                       REQUIRED_RESULT="success", VALIDATION_RESULT="success", IDENTITIES_RESULT="success",
                       NPM_RESULT="success", DEB_RESULT="success", RPM_RESULT="success",
                       RETENTION_RESULT="success", RETAIN_ARTIFACT_ID="999", RETAIN_ARTIFACT_DIGEST=digest("identities"),
                       RETAIN_ARTIFACT_URL=f"{SERVER}/{REPO}/actions/runs/{RUN}/artifacts/999",
                       GATES_ATTEMPT=values["run_attempt"], GATES_ARTIFACT_RECEIPTS=values["artifact_receipts"],
                       GATES_ARTIFACT_ID=values["artifact_id"], GATES_ARTIFACT_DIGEST=values["artifact_digest"])
        self.step("release", **release)
        return release

    def test_complete_nonpublishing_tag_dispatch(self):
        self.env.update(GITHUB_REF="refs/tags/v0.0.1", GITHUB_WORKFLOW_REF=f"{REPO}/.github/workflows/release.yml@refs/tags/v0.0.1")
        self.qualify(False)

    def test_complete_main_dispatch_and_release_handoff(self):
        release = self.qualify(True)
        for name, value in (("REQUIRED_RESULT", "skipped"), ("FUZZ_RESULT", "failure"), ("VALIDATION_RESULT", "cancelled"),
                            ("NPM_RESULT", "skipped"), ("DEB_RESULT", "failure"), ("RPM_RESULT", "cancelled"),
                            ("IDENTITIES_RESULT", "skipped"), ("IDENTITIES_RESULT", "failure"),
                            ("RETENTION_RESULT", "failure"), ("RETENTION_RESULT", ""), ("GATES_ATTEMPT", "1"),
                            ("RETAIN_ARTIFACT_ID", ""), ("RETAIN_ARTIFACT_DIGEST", "0" * 64),
                            ("RETAIN_ARTIFACT_URL", release["RETAIN_ARTIFACT_URL"].replace(RUN, "42")),
                            ("GATES_ARTIFACT_RECEIPTS", "[]"), ("GATES_ARTIFACT_ID", ""),
                            ("GATES_ARTIFACT_DIGEST", "0" * 64), ("GITHUB_WORKFLOW_SHA", "b" * 40)):
            with self.subTest(name=name, value=value):
                self.step("release", False, **{**release, name: value})
        legs = json.loads(release["RELEASE_OBSERVATIONS"])
        arm = "native-arm-runtime-aarch64-unknown-linux-gnu"
        witness = legs.pop(arm)
        self.step("release", False, **dict(release, RELEASE_OBSERVATIONS=json.dumps(legs)))
        legs[arm] = dict(witness, run_attempt="1")
        self.step("release", False, **dict(release, RELEASE_OBSERVATIONS=json.dumps(legs)))
        for upload in (self.receipt, self.observed["decisions"]["Windows"]["upload"]):
            self.step("release", False, **dict(release, RETAIN_ARTIFACT_ID=upload["artifact-id"],
                                               RETAIN_ARTIFACT_URL=upload["artifact-url"]))
            self.step("release", False, **dict(release, RETAIN_ARTIFACT_DIGEST=upload["artifact-digest"]))

    def test_release_requires_each_executed_fuzz_target_in_this_attempt(self):
        release = self.qualify(False)
        fuzz = json.loads(release["FUZZ_OBSERVATIONS"])
        name = self.targets[-1]
        witness = json.loads(fuzz.pop(name))
        self.step("release", False, **dict(release, FUZZ_OBSERVATIONS=json.dumps(fuzz)))
        for key, value in (("source_sha", "b" * 40), ("workflow_sha", "b" * 40), ("run_id", "1"), ("run_attempt", "1"),
                           ("result", "skipped"), ("target", self.targets[0])):
            with self.subTest(key=key):
                changed = {**fuzz, name: json.dumps({**witness, key: value})}
                self.step("release", False, **dict(release, FUZZ_OBSERVATIONS=json.dumps(changed)))
        for bad in ("not JSON", witness, '{"result":"skipped",' + json.dumps(witness)[1:]):
            self.step("release", False, **dict(release, FUZZ_OBSERVATIONS=json.dumps({**fuzz, name: bad})))
        duplicate = '{"' + name + '":"",' + release["FUZZ_OBSERVATIONS"][1:]
        self.step("release", False, **dict(release, FUZZ_OBSERVATIONS=duplicate))

    def test_identity_rejects_wrong_event_caller_ref_sha_and_attempt(self):
        for changes in (dict(GITHUB_EVENT_NAME="push"), dict(GITHUB_WORKFLOW_REF=f"{REPO}/.github/workflows/ci.yml@refs/heads/main"),
                        dict(GITHUB_REF="refs/heads/other"), dict(GITHUB_SHA="0" * 40, GITHUB_WORKFLOW_SHA="0" * 40),
                        dict(GITHUB_WORKFLOW_SHA="b" * 40), dict(GITHUB_RUN_ATTEMPT="0"), dict(GITHUB_RUN_ID=""),
                        dict(GITHUB_REF="refs/heads/other", GITHUB_WORKFLOW_REF=f"{REPO}/.github/workflows/release.yml@refs/heads/other")):
            with self.subTest(changes=changes):
                self.step("admit", False, **changes)
        self.step("workspace", False, GITHUB_SHA=self.head, GITHUB_WORKFLOW_SHA=self.head, CHECKOUT_SHA="b" * 40)
        self.step("workspace", False, GITHUB_SHA="b" * 40, GITHUB_WORKFLOW_SHA="b" * 40, CHECKOUT_SHA="b" * 40)

    def test_missing_fuzz_lock_retains_workspace_pins_and_console_observations(self):
        files = self.temp / "inputs"
        available = self.selected_files(False)
        available.remove("fuzz/Cargo.lock")
        for name in available:
            (files / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, files / name)
        self.sample(False, files=files)
        # A failed dependency lane uploads its own partial index, not a passing witness.
        failed = {"result": "failure", "outputs": {}}
        self.needs["dependencies"] = dict(job(observations={"observe": failed}), result="failure")
        self.record()
        observed = json.loads(self.index.read_text())
        self.assertEqual(observed["identity"]["checksums"],
                         {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in available})
        self.assertEqual(observed["dependency_jobs"], {"observe": "failure"})
        self.assertEqual(observed["probes"], {})
        self.assertEqual(set(observed["consoles"]), {"macOS", "Windows"})
        self.assertIn("artifact-id", observed["consoles"]["Windows"]["upload"])
        self.require(False)

    def test_incomplete_lock_pins_alone_hold_an_otherwise_green_dispatch(self):
        self.sample(False)
        identity = self.needs["identity"]["outputs"]
        pins = json.loads(identity["checksums"])
        del pins["fuzz/Cargo.lock"]
        identity["checksums"] = json.dumps(pins)
        self.record()
        self.require(False)

    def test_wrong_checkout_retains_dispatch_without_collecting(self):
        self.sample(False)
        self.record(False, CHECKOUT_SHA="b" * 40)
        dispatch = json.loads((self.index.parent / "dispatch.json").read_text())
        self.assertEqual(dispatch["source_sha"], self.sha)
        self.assertFalse(self.index.exists())
        self.assertFalse((self.index.parent / "partial.json").exists())

    def test_malformed_matrix_preserves_dispatch_but_cannot_publish_an_index(self):
        self.sample()
        self.needs["inventory"]["result"] = "cancelled"
        self.needs["ci"]["outputs"]["observations"] = "not JSON"
        self.record(False)
        dispatch = json.loads((self.temp / "platforms/dispatch.json").read_text())
        self.assertEqual(dispatch["gates"]["inventory"], "cancelled")
        self.assertFalse(self.index.exists())
        partial = json.loads((self.index.parent / "partial.json").read_text())
        self.assertEqual(partial["collection_errors"][0]["status"], "inconclusive")
        self.assertEqual(partial["collection_errors"][0]["producer"], "ci")
        self.assertIn("artifact-id", partial["probes"]["policy"]["upload"])

    def test_duplicate_security_observation_cannot_replace_a_failed_leg(self):
        self.sample(False)
        group = json.loads(self.needs["inventory"]["outputs"]["observations"])
        rows = group["decisions"]["outputs"]
        rows["Linux"] = '{"callers":"failed",' + rows["Linux"][1:]
        self.needs["inventory"] = job(observations=group)
        self.record(False)
        self.assertFalse(self.index.exists())
        partial = json.loads((self.index.parent / "partial.json").read_text())
        self.assertEqual(partial["decisions"]["Windows"], json.loads(rows["Windows"]))
        self.assertEqual(partial["decisions"]["Linux"], {})
        self.require(False, COLLECT="failure")

    def test_skipped_producer_is_retained_as_missing_not_inferred_from_other_jobs(self):
        self.sample(False)
        self.needs["powershell"] = {"result": "skipped", "outputs": {}}
        self.record()
        observed = json.loads(self.index.read_text())
        self.assertEqual(observed["gates"]["powershell"], "skipped")
        self.assertEqual(observed["consoles"], {})
        self.require(False)

    def test_missing_or_stale_producer_identity(self):
        data = self.collect()
        self.require(False, GITHUB_SHA="b" * 40)
        self.require(False, GITHUB_RUN_ATTEMPT="3")
        self.require(False, PERFORMANCE_REQUIRED="false")
        for name in ("source_sha", "workflow_sha", "run_id", "run_attempt"):
            self.reject(data["identity"], name)
            self.reject(data["identity"], name, "1")
        for name in list(data["identity"]["checksums"]):
            self.reject(data["identity"]["checksums"], name)
        self.reject(data["identity"]["checksums"], ".github/workflows/fuzz.yml", digest("wrong workflow"))
        for row in (data["probes"]["deny"], data["probes"]["msrv_183"], data["probes"]["msrv_189"],
                    data["consoles"]["macOS"], data["inventory_base"], *data["decisions"].values(),
                    data["native"]["Windows"], data["latency"]["linux_bash"], data["ceilings"]):
            self.reject(row, "run_attempt", "1")
        self.reject(data, "roundtrip_attempt", "1")
        self.reject(data["installer"], "Linux", "1")
        self.reject(data["native"]["macOS"]["reports"], "qualification_id", f"Linux-{self.sha}-{RUN}-{ATTEMPT}")
        self.reject(data["native"]["Linux"]["reports"], "qualification_id")

    def test_every_scoped_lane_is_mandatory(self):
        data = self.collect()
        for gate in list(data["gates"]):
            self.reject(data["gates"], gate, "skipped")
        for group in ("ci", "native", "installer", "probes", "console_jobs", "consoles", "inventory_jobs", "decisions", "latency"):
            for lane in list(data[group]):
                self.reject(data[group], lane)
        for probe in data["probes"].values():
            cases = probe["cases"]
            for index in range(len(cases)):
                self.reject(probe, "cases", cases[:index] + cases[index + 1:])
        deny = data["probes"]["deny"]
        self.reject(deny, "cases", [deny["cases"][0]] * len(deny["cases"]))
        for check in ("engine", "allocations"):
            self.reject(data["ceilings"], check, "failure")

    def test_historical_comparator_requires_exact_source_and_both_retained_locks(self):
        lane = self.collect()["probes"]["msrv_183"]
        self.reject(lane, "historical")
        self.reject(lane, "upload")
        historical = lane["historical"]
        self.reject(historical, "source_sha")
        self.reject(historical, "source_sha", self.latency.RELEASE_SHA)
        for path in self.health["HISTORICAL"]["locks"]:
            with self.subTest(path=path):
                pin = historical["locks"][path]
                self.reject(historical["locks"], path)
                self.reject(pin, "path", pin["path"].removeprefix("historical."))
                self.reject(pin, "sha256", digest(path))

    def test_unsupported_scopes_cannot_qualify_as_historical_or_candidate_cases(self):
        probes = self.collect(False)["probes"]
        lane, candidate = probes["msrv_183"], probes["msrv_189"]
        historical = lane["historical"]
        exclusions = historical["exclusions"]
        self.reject(historical, "exclusions")
        self.reject(historical, "exclusions", exclusions[::-1])
        for row in exclusions:
            with self.subTest(case=row["case_id"]):
                self.reject(row, "status", "passed")
                self.reject(row, "reason", "not selected")
                self.reject(lane, "cases", [*lane["cases"], "historical-1.83.0/" + row["case_id"]])
        self.reject(lane, "cases", [case.replace("msrv-1.89.0", "msrv-1.83.0") for case in candidate["cases"]])
        self.reject(probes, "msrv_189", dict(candidate, historical=historical))
        self.reject(candidate, "cases", [case.replace("/packaged", "/candidate-packaged-fresh")
                                         for case in candidate["cases"]])
        self.reject(candidate, "upload", lane["upload"])

    def test_smoke_needs_no_observer_or_database_and_cannot_downgrade_release(self):
        inputs = dict(PROTECTED_REF="true", DEDICATED_LINUX="false", MACOS_PIN="",
                      DISPATCH_PROFILE="offline-miss", DISPATCH_FULL="false", DISPATCH_BOOTSTRAP="true")
        direct = dict(GITHUB_WORKFLOW_REF=f"{REPO}/.github/workflows/shell-latency.yml@refs/heads/main",
                      TIRITH_LATENCY_DRIVER_SHA="")
        output = self.step("select", **inputs, **direct)
        selected = dict(line.split("=", 1) for line in output.splitlines())
        self.assertEqual((selected["scope"], selected["profile"], selected["full"], selected["macos"], selected["linux"]),
                         ("bootstrap", "offline-miss", "false", "macos-15", "ubuntu-24.04"))
        self.assertEqual(selected["baseline"], self.latency.DEVELOPMENT_SHA)
        self.assertEqual(selected["development"], self.latency.DEVELOPMENT_SHA)
        for endpoint in (self.latency.DEVELOPMENT_SHA, self.latency.RELEASE_SHA):
            self.step("select", False, **inputs, **direct, GITHUB_SHA=endpoint, GITHUB_WORKFLOW_SHA=endpoint)
        inputs["DEDICATED_LINUX"] = "true"
        for pin in ("", "0" * 64, "collector --arg", digest("collector") + "\n"):
            self.step("select", False, **{**inputs, "MACOS_PIN": pin})
        inputs["MACOS_PIN"] = digest("collector")
        self.step("select", False, **inputs, TIRITH_LATENCY_DRIVER_SHA=self.sha)
        self.step("select", False, **{**inputs, "PROTECTED_REF": "false"})
        output = self.step("select", **inputs)
        selected = dict(line.split("=", 1) for line in output.splitlines())
        self.assertEqual((selected["scope"], selected["profile"], selected["full"], selected["driver"]),
                         ("release", "default", "true", DRIVER))
        self.assertEqual(selected["baseline"], self.latency.RELEASE_SHA)
        self.assertEqual(selected["development"], self.latency.DEVELOPMENT_SHA)
        self.assertEqual((selected["macos"], selected["linux"]), ("tirith-latency-macos-arm64", "tirith-latency-linux-x64"))

    def test_release_requires_explicit_dedicated_linux_before_native_selection(self):
        inputs = dict(PROTECTED_REF="true", MACOS_PIN=digest("collector"))
        self.step("select", False, **inputs)
        for flag in ("", "false", "True", "1", "true\n"):
            with self.subTest(flag=flag):
                self.step("select", False, DEDICATED_LINUX=flag, **inputs)

    def latency_evidence(self, selected):
        class DispatchFixture(self.fixture):
            def arm(self, case, subject, offset):
                # The full fixture defaults to published bytes. Bind a direct
                # full dispatch to its rebuild before writing the first session.
                if self.env["SCOPE"] != "release" and self.report["release_required"]:
                    del self.hashes["baseline_archive"], self.hashes["baseline_manifest"]
                    self.hashes["baseline_binary"] = digest("development/" + self.report["baseline_target"])
                    del self.report["baseline_version"]
                    self.report.update(release_required=False, qualification="incomplete",
                                       baseline_kind="development-build", sha256=self.hashes.copy())
                return super().arm(case, subject, offset)
        dispatch = {key: self.env[key] for key in ("GITHUB_SHA", "GITHUB_WORKFLOW_SHA", "GITHUB_RUN_ID",
                                                   "GITHUB_RUN_ATTEMPT", "TIRITH_LATENCY_DRIVER_SHA")}
        dispatch.update(DRIVER_SHA=selected["driver"], BASELINE_SHA=selected["baseline"], SCOPE=selected["scope"],
                        PROFILE=selected["profile"], FULL=selected["full"])
        smoke = selected["full"] == "false"
        evidence = {}
        for lane in LATENCY_LANES:
            platform, shell = lane.split("_")
            system = "macOS" if platform == "macos" else "Linux"
            observer = "" if smoke else (selected["macos_pin"] if system == "macOS" else digest("strace"))
            directory = self.temp / selected["scope"] / lane
            directory.mkdir(parents=True)
            sample = DispatchFixture(directory, system, smoke=smoke, shell=shell,
                                     dispatch=dict(dispatch, OBSERVER_SHA256=observer))
            evidence[lane] = sample.verify()
        return evidence

    def check_latency_retention(self, receipts, labels):
        self.step("compare", RECEIPTS=json.dumps(receipts), **labels)

        def reject(lane, row):
            changed = {**receipts, lane: json.dumps(row)}
            self.step("compare", False, RECEIPTS=json.dumps(changed), **labels)

        for lane, value in receipts.items():
            with self.subTest(lane=lane, missing="lane"):
                remaining = receipts.copy()
                del remaining[lane]
                self.step("compare", False, RECEIPTS=json.dumps(remaining), **labels)
            for field in ("report_sha256", "cohorts_sha256"):
                with self.subTest(lane=lane, missing=field):
                    row = json.loads(value)
                    del row[field]
                    reject(lane, row)

        smoke = labels["FULL"] == "false"
        mac = json.loads(receipts["macos_zsh"])
        release = labels["SCOPE"] == "release"
        reject("macos_zsh", dict(mac, qualification="incomplete" if release else "passed"))
        if release:
            # Replaying a hosted matrix must fail even if all labels agree.
            hosted = {key: json.dumps(dict(json.loads(value), runner_label="ubuntu-24.04"))
                      if key.startswith("linux_") else value for key, value in receipts.items()}
            self.step("compare", False, RECEIPTS=json.dumps(hosted), **dict(labels, LINUX_LABEL="ubuntu-24.04"))
        wrong_mac = "tirith-latency-macos-arm64" if smoke else "macos-15"
        reject("macos_zsh", dict(mac, runner_label=wrong_mac))
        linux = json.loads(receipts["linux_fish"])
        wrong_linux = "tirith-latency-linux-x64" if labels["LINUX_LABEL"] == "ubuntu-24.04" else "ubuntu-24.04"
        for change in (dict(runner_label=wrong_linux), dict(source_sha=self.latency.RELEASE_SHA), dict(run_attempt="1"),
                       dict(driver_sha=DRIVER if smoke else self.sha), dict(database_sha256=digest("another database")),
                       dict(database_sequence=24), dict(report_sha256=mac["report_sha256"]),
                       dict(cohorts_sha256=mac["cohorts_sha256"]), dict(cohorts_sha256=mac["report_sha256"]),
                       {"artifact-id": mac["artifact-id"], "artifact-url": mac["artifact-url"]},
                       {"artifact-digest": mac["artifact-digest"]}):
            with self.subTest(change=change):
                reject("linux_fish", {**linux, **change})
        for field in ("artifact-id", "artifact-digest", "artifact-url", "database_sha256", "database_sequence"):
            with self.subTest(missing=field):
                row = linux.copy()
                del row[field]
                reject("linux_fish", row)

        # Agreement across lanes is not enough if all four have the wrong database state.
        database = dict(database_sha256=digest("db"), database_sequence=23) if smoke else dict(
            database_sha256=None, database_sequence=None)
        swapped = {key: json.dumps(dict(json.loads(value), **database)) for key, value in receipts.items()}
        self.step("compare", False, RECEIPTS=json.dumps(swapped), **labels)

    def test_latency_retention_requires_selected_runner_labels(self):
        smoke = dict(GITHUB_WORKFLOW_REF=f"{REPO}/.github/workflows/shell-latency.yml@refs/heads/main",
                     DISPATCH_PROFILE="offline-miss", DISPATCH_FULL="false", DISPATCH_BOOTSTRAP="true")
        diagnostic = dict(smoke, DISPATCH_PROFILE="default", DISPATCH_FULL="true", DISPATCH_BOOTSTRAP="false")
        for dispatch, scope, dedicated, macos, linux in (
                (smoke, "bootstrap", "true", "macos-15", "ubuntu-24.04"),
                (diagnostic, "diagnostic", "false", "tirith-latency-macos-arm64", "ubuntu-24.04"),
                ({}, "release", "true", "tirith-latency-macos-arm64", "tirith-latency-linux-x64")):
            with self.subTest(scope=scope, macos=macos, linux=linux):
                output = self.step("select", PROTECTED_REF="true", MACOS_PIN=digest("collector"),
                                   DEDICATED_LINUX=dedicated, **dispatch)
                selected = dict(line.split("=", 1) for line in output.splitlines())
                self.assertEqual((selected["scope"], selected["macos"], selected["linux"]), (scope, macos, linux))
                labels = dict(MACOS_LABEL=selected["macos"], LINUX_LABEL=selected["linux"], NATIVE_RESULT="success",
                              DRIVER_SHA=selected["driver"], PROFILE=selected["profile"], SCOPE=scope, FULL=selected["full"])
                receipts = {}
                for i, (lane, evidence) in enumerate(self.latency_evidence(selected).items(), 1):
                    receipt = self.step("receipt", KEY=lane, NATIVE_LABEL=macos if lane == "macos_zsh" else linux,
                                        EVIDENCE=json.dumps(evidence), ARTIFACT_ID=str(i), ARTIFACT_DIGEST=digest(str(i)),
                                        ARTIFACT_URL=f"{SERVER}/{REPO}/actions/runs/{RUN}/artifacts/{i}")
                    key, receipts_value = receipt.strip().split("=", 1)
                    receipts[key] = receipts_value
                self.check_latency_retention(receipts, labels)

    def test_latency_receipt_requires_complete_independently_observed_arms(self):
        path = self.temp / "measurements"
        path.mkdir()
        sample = self.fixture(path, "macOS")
        evidence = sample.verify()
        self.assertEqual(evidence["report_sha256"], hashlib.sha256((path / "report.json").read_bytes()).hexdigest())
        self.assertEqual(evidence["cohort_count"], 36)
        upload = dict(sample.env, MEASURED_HARNESS=str(path / "report.json"), NATIVE_LABEL="tirith-latency-macos-arm64",
                      ARTIFACT_ID="77", ARTIFACT_DIGEST="sha256:" + digest("artifact"), EVIDENCE=json.dumps(evidence),
                      ARTIFACT_URL=f'{SERVER}/{REPO}/actions/runs/{sample.env["GITHUB_RUN_ID"]}/artifacts/77')
        receipt = self.step("receipt", **upload).strip().split("=", 1)[1]
        self.assertEqual(json.loads(receipt)["artifact-digest"], digest("artifact"))
        self.step("receipt", False, **dict(upload, KEY="linux_zsh"))
        self.step("receipt", False, **dict(upload, GITHUB_RUN_ATTEMPT="1"))
        self.step("receipt", False, **dict(upload, GITHUB_SHA="b" * 40))
        self.step("receipt", False, **dict(upload, ARTIFACT_DIGEST="0" * 64))
        self.step("receipt", False, **dict(upload, ARTIFACT_URL=upload["ARTIFACT_URL"] + "/other"))
        report = sample.report
        gate = report["measured_gate"]
        arm = report["pairs"][0]["arms"]["baseline"]
        counters = arm["resources"]
        for row, key, bad in ((sample.env, "OBSERVER_SHA256", digest("replacement")), (sample.env, "RUNNER_OS", "Linux"),
                              (report, "pairs", report["pairs"][:-1]), (gate, "target_exceeds_noise", False),
                              (gate, "regressions", ["cpu_ns"]), (counters, "filesystem_writes", 0),
                              (counters, "lock_wait_ns", None), (arm["resource_evidence"]["resources"], "lock_acquisitions", 0),
                              (arm["unprotected"], "sessions", 99)):
            with self.subTest(key=key):
                good, row[key] = row[key], bad
                with self.assertRaises(ValueError):
                    sample.verify()
                row[key] = good

        for cohort in path.glob("*.jsonl"):
            cohort.unlink()
        with self.assertRaisesRegex(ValueError, "missing driver report"):
            sample.verify()
        # The actual shell step must refuse a report supplied as its own
        # driver instead of accepting a precomputed score or printing proof.
        (self.temp / "reviewed").symlink_to(ROOT, target_is_directory=True)
        self.step("verify", False, **upload)

        for system, smoke, expected in (("Linux", False, "passed"), ("Linux", True, "inconclusive")):
            directory = self.temp / expected
            directory.mkdir()
            sample = self.fixture(directory, system, smoke=smoke)
            proof = sample.verify()
            self.assertEqual(proof["qualification"], expected)
            if smoke:
                sample.env.update(SCOPE="release", FULL="true", PROFILE="offline-miss")
                with self.assertRaises(ValueError):
                    sample.verify()
            else:
                self.assertEqual(proof["resource_source"], "linux-strace")

    def test_latency_index_rejects_smoke_swapped_or_self_certified_receipts(self):
        rows = self.collect()["latency"]
        mac, linux = rows["macos_zsh"], rows["linux_zsh"]
        self.reject(mac, "qualification", "inconclusive")
        self.reject(rows, "macos_zsh", dict(mac, scope="diagnostic"))
        self.reject(mac, "observer_sha256", digest("replacement"))
        self.reject(mac, "driver_sha", self.sha)
        self.reject(mac, "source_sha", self.latency.RELEASE_SHA)
        self.reject(mac, "baseline_kind", "development-build")
        self.reject(mac, "baseline_sha", self.latency.DEVELOPMENT_SHA)
        self.reject(mac, "runner_label", "macos-15")
        self.reject(mac, "activation", "direct")
        self.reject(mac, "candidate_binary_sha256", mac["baseline_binary_sha256"])
        self.reject(mac, "candidate_lock_sha256", digest("other lock"))
        self.reject(mac, "cohort_count", 35)
        self.reject(mac, "cohorts_sha256", linux["cohorts_sha256"])
        self.reject(mac, "database_sequence", 24)
        self.reject(mac, "database_sha256", digest("other database"))
        for field in ("baseline_archive_sha256", "baseline_manifest_sha256", "baseline_binary_sha256", "baseline_lock_sha256"):
            self.reject(mac, field, digest("rebuilt"))
        for field in ("baseline_target", "baseline_archive_sha256", "baseline_binary_sha256"):
            self.reject(linux, field, mac[field])
        for field in ("cohorts_sha256", "baseline_hook_sha256", "candidate_hook_sha256", "candidate_binary_sha256"):
            self.reject(linux, field, "0" * 64)
        self.reject(linux, "resource_source", "independent")
        self.reject(linux, "lane", "linux_fish")
        self.reject(linux, "report_sha256", mac["report_sha256"])
        self.reject(linux, "observer_sha256")
        self.require(False, TIRITH_LATENCY_DRIVER_SHA="")
        self.require(False, TIRITH_LATENCY_OBSERVER_SHA256="")

    def test_latency_index_requires_dedicated_linux_and_distinct_uploads(self):
        rows = self.collect()["latency"]
        self.require(TIRITH_LATENCY_DEDICATED_LINUX="true")
        for lane in LATENCY_LANES:
            if lane.startswith("linux_"):
                self.reject(rows[lane], "runner_label", "ubuntu-24.04")
                self.reject(rows[lane], "runner_label", "tirith-latency-macos-arm64")
        bash = rows["linux_bash"]
        self.reject(rows["linux_fish"], "artifact-digest", bash["artifact-digest"])
        self.reject(rows, "linux_fish", {**rows["linux_fish"], "artifact-id": bash["artifact-id"],
                                         "artifact-url": bash["artifact-url"]})
        del self.env["TIRITH_LATENCY_DEDICATED_LINUX"]
        for label in ("tirith-latency-linux-x64", "ubuntu-24.04"):
            for lane, row in rows.items():
                if lane.startswith("linux_"):
                    row["runner_label"] = label
            self.index.write_text(json.dumps(self.observed))
            with self.subTest(label=label, flag=None):
                self.require(False)
            for flag in ("", "false", "True"):
                with self.subTest(label=label, flag=flag):
                    self.require(False, TIRITH_LATENCY_DEDICATED_LINUX=flag)

    def test_unselected_performance_is_excluded_not_inferred(self):
        del self.env["TIRITH_LATENCY_DEDICATED_LINUX"]
        data = self.collect(False)
        self.require(TIRITH_LATENCY_DRIVER_SHA="", TIRITH_LATENCY_OBSERVER_SHA256="")
        self.reject(data, "latency", {"linux_zsh": {"qualification": "passed"}})
        self.reject(data, "ceilings", {"engine": "success"})
        self.reject(data["gates"], "performance", "success")
        for host in ("Windows", "macOS"):
            self.reject(data["consoles"], host)

    def test_no_agent_offline_or_console_substitutions(self):
        data = self.collect()
        linux = data["native"]["Linux"]
        self.reject(linux, "adapters")
        for step in ("offline_tools", "capsule_receipt", "offline_gate", "targets", "keep_offline", "adapters"):
            self.reject(linux["outcomes"], step, "skipped")
        for client in list(linux["clients"]):
            self.reject(linux["clients"], client, "skipped")
        self.reject(linux["reports"], "private_env", "missing")
        self.reject(linux["uploads"], "keep_offline")
        self.reject(linux["offline"], "status", "unsupported")
        self.reject(linux["offline"], "verification", "failure")
        self.reject(linux["offline"], "binary_sha256", digest("other"))
        self.reject(linux["offline"], "report_sha256")
        windows = data["consoles"]["Windows"]
        self.reject(windows, "scope", "noninteractive-only")
        for field, wrong in (("platform", "macOS"), ("run_id", "1"), ("workflow_sha", "b" * 40), ("source_sha", "b" * 40)):
            self.reject(windows, field, wrong)
        self.reject(windows, "reports", [windows["reports"][0]] * 2)
        self.reject(data["consoles"]["macOS"], "reports", [])
        self.reject(data["consoles"]["macOS"], "reports", windows["reports"])

    def test_bootstrap_and_unproven_callers_stay_on_hold(self):
        data = self.collect()
        hosts = data["decisions"]
        decisions = hosts["Linux"]
        self.reject(data["inventory_base"], "mode", "bootstrap")
        self.reject(data["inventory_base"], "sha", self.sha)
        self.reject(data["inventory_jobs"], "base", "skipped")
        self.reject(decisions, "mode", "bootstrap")
        self.reject(decisions, "base_sha", self.sha)
        self.reject(decisions, "status", "incomplete")
        self.reject(decisions, "callers")
        self.reject(decisions, "callers", "failed")
        self.reject(decisions, "callers", "incomplete")
        for key in ("decisions_sha256", "callers_sha256"):
            self.reject(decisions, key)
            self.reject(decisions, key, "0" * 64)
            self.reject(decisions, key, "invalid")
        self.reject(decisions, "callers_sha256", decisions["decisions_sha256"])
        self.reject(hosts, "macOS", dict(hosts["macOS"], status="passed", decisions_sha256=digest("foreign decisions")))
        self.reject(hosts["Windows"], "callers_sha256", hosts["macOS"]["callers_sha256"])
        self.reject(hosts["Windows"], "platform", hosts["macOS"]["platform"])
        self.reject(hosts["Windows"], "callers", "incomplete")
        self.reject(hosts["macOS"], "base_sha", "d" * 40)
        for host, row in list(hosts.items()):
            self.reject(hosts, host, dict(row, expected=row["expected"] - 1, exercised=row["expected"] - 1))
            self.reject(row, "exercised", 0)
        for key in ("checker_sha256", "inventory_sha256", "base_inventory_sha256", "lock_sha256"):
            self.reject(hosts["macOS"], key, digest("other"))
            self.reject(hosts["macOS"], key, "0" * 64)
        self.reject(hosts["macOS"], "version", "9.8.7")
        self.reject(hosts["Windows"], "inventory_version", 3)
        for field, value in (("version", "9.8.7"), ("inventory_sha256", digest("other")), ("lock_sha256", digest("other"))):
            self.reject(data, "decisions", {host: {**row, field: value} for host, row in hosts.items()})

    def test_missing_failed_duplicate_or_foreign_retention(self):
        data = self.collect()
        for outcome in ("", "skipped", "cancelled", "failure"):
            self.require(False, RETENTION=outcome)
            self.require(False, COLLECT=outcome)
        self.require(False, RECEIPT="{}")
        hosts = data["decisions"]
        self.require(False, RECEIPT=json.dumps(hosts["Linux"]["upload"]))
        self.reject(hosts["Linux"], "upload")
        self.reject(hosts["macOS"], "upload", hosts["Windows"]["upload"])
        self.reject(hosts["macOS"]["upload"], "artifact-digest", hosts["Linux"]["upload"]["artifact-digest"])
        self.reject(hosts["Windows"]["upload"], "artifact-url", hosts["macOS"]["upload"]["artifact-url"])
        self.reject(data["consoles"]["macOS"], "upload", data["probes"]["policy"]["upload"])
        self.reject(data["probes"]["deny"]["upload"], "artifact-digest", "0" * 64)
        self.reject(data["ceilings"], "upload")
        receipt = data["latency"]["macos_zsh"]
        self.reject(receipt, "artifact-url", receipt["artifact-url"].replace(f"/runs/{RUN}/", "/runs/42/"))
        self.reject(receipt, "artifact-id", "123\nrun_attempt=1")


if __name__ == "__main__":
    unittest.main()
