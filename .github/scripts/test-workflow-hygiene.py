#!/usr/bin/env python3
"""Checks that keep the CI workflows small, honest and runnable.

Plain text parsing only (no PyYAML), so it runs on any hosted runner.
"""
import hashlib
import importlib.util
import itertools
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github/workflows").glob("*.yml"))
BENCH = ROOT / ".github/workflows/bench.yml"
RESOURCE_BENCH = ROOT / "crates/tirith-core/benches/resource_counts.rs"
CEILINGS = "crates/tirith-core/benches/resource_ceilings.json"
DASHBOARD_TESTS = ROOT / "crates/tirith/tests/control_dashboard.rs"
WINDOWS_COMMON = ROOT / ".github/scripts/windows-test-common.ps1"
WINDOWS_SELF_TEST = ROOT / ".github/scripts/test-windows-test-runner.ps1"
NATIVE_ARM = ROOT / ".github/workflows/native-arm-containment.yml"
NATIVE_ARM_STEP = "Native ARM syscall and breakpoint contracts"
CRATE_SOURCES = {
    "tirith-core": ("crates/tirith-core/src", "lib.rs"),
    "tirith": ("crates/tirith/src", "main.rs"),
}
# The clone flag table (checked as compiled BPF for both architectures) and the
# installed production filter, which only a native aarch64 kernel can exercise.
CLONE_POLICY_TESTS = (
    ("tirith-core", "capsule::linux::clone_policy::tests"),
    ("tirith-core", "capsule::linux::tests::production_policy_restricts_clone_flags_on_every_architecture"),
)


def text(path):
    return path.read_text(encoding="utf-8")


def native_arm_contract_tests():
    """The native ARM contracts step and its (package, test filter) pairs."""
    match = re.search(
        r"- name: " + re.escape(NATIVE_ARM_STEP) + r"\n(.*?)(?=\n      - name:|\Z)",
        text(NATIVE_ARM),
        re.S,
    )
    if match is None:
        raise AssertionError("native ARM contracts step not found")
    step = match.group(1)
    tests = re.findall(
        r"cargo test -p ([a-z-]+) (?:--lib|--bin [a-z-]+) --locked -j \d+ ([A-Za-z0-9_:]+) --",
        step,
    )
    return step, tests


def item_pattern(kind, name):
    visibility = r"(?:pub(?:\([^)]*\))?[ \t]+)?"
    return re.compile(r"^[ \t]*" + visibility + kind + r"[ \t]+" + re.escape(name) + r"\b[ \t]*([;{(<])", re.M)


def native_arm_attribute_problems(scope, start, label):
    """Attributes on the item at `start` that keep it from running on aarch64-unknown-linux-gnu."""
    problems = []
    for line in reversed(scope[:start].splitlines()):
        line = line.strip()
        if line.startswith("//"):
            continue
        if not line.startswith("#["):
            if line.endswith(")]"):
                problems.append(f"{label}: multi-line attribute not understood: {line}")
            break
        if line.startswith("#[ignore"):
            problems.append(f"{label}: ignored")
        if line.startswith("#[path"):
            problems.append(f"{label}: #[path] module not understood")
        if not line.startswith("#[cfg("):
            continue
        negated = re.findall(r"not\(([^()]*)\)", line)
        if any(re.search(r'"(?:aarch64|linux|gnu)"|\bunix\b', group) for group in negated):
            problems.append(f"{label}: {line} excludes native ARM Linux")
        rest = re.sub(r"not\([^()]*\)", "", line)
        if (
            ("target_arch" in rest and '"aarch64"' not in rest)
            or ("target_os" in rest and '"linux"' not in rest)
            or ("target_env" in rest and '"gnu"' not in rest)
            or re.search(r"\bwindows\b", rest)
        ):
            problems.append(f"{label}: {line} excludes native ARM Linux")
    return problems


def native_arm_filter_problems(package, test_filter):
    """Why `test_filter` would run no test on native aarch64-unknown-linux-gnu ([] when it resolves)."""
    source, root = CRATE_SOURCES[package]
    directory = ROOT / source
    segments = test_filter.split("::")
    if len(segments) == 1:
        # A bare name: a test function of that name somewhere in the crate.
        pattern = item_pattern("fn", test_filter)
        for path in sorted(directory.rglob("*.rs")):
            body = text(path)
            match = pattern.search(body)
            if match is not None:
                return native_arm_attribute_problems(body, match.start(), test_filter)
        return [f"{test_filter}: no fn {test_filter} in {source}"]
    scope = text(directory / root)
    for index, name in enumerate(segments):
        label = "::".join(segments[: index + 1])
        last = index == len(segments) - 1
        match = item_pattern("mod", name).search(scope)
        if match is None and last:
            match = item_pattern("fn", name).search(scope)
            if match is not None:
                return native_arm_attribute_problems(scope, match.start(), label)
        if match is None:
            return [f"{label}: not found"]
        problems = native_arm_attribute_problems(scope, match.start(), label)
        if problems:
            return problems
        if match.group(1) == ";":
            files = [directory / f"{name}.rs", directory / name / "mod.rs"]
            found = [path for path in files if path.is_file()]
            if not found:
                return [f"{label}: module file not found"]
            scope = text(found[0])
        else:
            # Inline module: search from its opening brace to the end of the
            # file. That also covers items after the module closes, which is
            # acceptable for a name check.
            scope = scope[match.end():]
        directory = directory / name
    return []


def without_action_pins(body):
    return "\n".join(line for line in body.splitlines() if "uses:" not in line)


def powershell_list(body, variable):
    match = re.search(r"\$" + variable + r" = @\((.*?)\n\s*\)", body, re.S)
    if match is None:
        raise AssertionError(f"${variable} list not found")
    return re.findall(r"'([A-Za-z0-9_]+)'", match.group(1))


class WorkflowHygiene(unittest.TestCase):
    def test_workflows_run_no_inline_python(self):
        # Workflow logic lives in reviewed, testable script files.
        pattern = re.compile(r"python3?\s+(-[A-Za-z]+\s+)*(-\s|-c\s|-$)|shell:\s*python", re.M)
        for path in WORKFLOWS:
            with self.subTest(workflow=path.name):
                self.assertIsNone(pattern.search(text(path)), "inline Python in workflow")

    def test_resource_ci_has_no_hash_runner_or_toolchain_pins(self):
        # Bug 10: a version bump or runner image refresh must not fail CI.
        body = without_action_pins(text(BENCH))
        self.assertIsNone(re.search(r"\b[0-9a-f]{40,64}\b", body), "hash pin in bench.yml")
        for pinned in ("ImageVersion ==", "expected_rustc", "admission", "cohort", "macos-"):
            self.assertNotIn(pinned, body)

    def test_resource_ceilings_cover_every_measured_workload(self):
        measured = re.findall(r'measure\(\s*"([a-z0-9_]+)"', text(RESOURCE_BENCH))
        self.assertTrue(measured, "no resource workloads found")
        self.assertEqual(len(measured), len(set(measured)))
        ceilings = json.loads(text(ROOT / CEILINGS))
        workloads = ceilings["workloads"]
        self.assertEqual(sorted(workloads), sorted(measured))
        for name, limits in workloads.items():
            with self.subTest(workload=name):
                self.assertEqual(sorted(limits), ["first_sample", "steady"])
                for phase in limits.values():
                    self.assertEqual(sorted(phase), ["allocation_requests", "requested_bytes"])
                    for value in phase.values():
                        self.assertIsInstance(value, int)
                        self.assertGreater(value, 0)
        bench = text(BENCH)
        self.assertIn("--bench resource_counts", bench)
        self.assertRegex(bench, r'--ceilings "?(\$GITHUB_WORKSPACE/)?' + re.escape(CEILINGS))

    def test_each_self_test_runs_once_per_pull_request(self):
        # Scheduled gates (for example the ThreatDB pin watcher) may re-run a
        # self-test before they publish; pull-request CI runs each one once.
        seen = {}
        pattern = re.compile(r"""python3?["']?\s+(?:-[BI]+\s+)*((?:\.github/scripts|scripts|tools/[a-z_]+)/test[-_][A-Za-z0-9_.-]+\.py)""")
        for path in WORKFLOWS:
            if not re.search(r"^  pull_request(_target)?:", text(path), re.M):
                continue
            for script in pattern.findall(text(path)):
                seen.setdefault(script, []).append(path.name)
        repeated = {script: where for script, where in seen.items() if len(where) > 1}
        self.assertEqual(repeated, {}, "self-test runs more than once")

    def test_referenced_repository_scripts_exist(self):
        pattern = re.compile(r"(?<![\w/.-])((?:\.github/scripts|scripts|tools|tests)/[A-Za-z0-9_./-]+\.(?:py|sh|ps1|mjs|json))")
        for path in WORKFLOWS:
            for referenced in sorted(set(pattern.findall(text(path)))):
                with self.subTest(workflow=path.name, path=referenced):
                    self.assertTrue((ROOT / referenced).is_file(), "missing referenced file")

    def test_every_tracked_lock_is_checked_or_excluded(self):
        tracked = subprocess.run(["git", "ls-files", "*Cargo.lock"], cwd=ROOT, check=True,
                                 capture_output=True, text=True).stdout.split()
        # A one-off research probe that no workflow builds.
        checked = set(tracked) - {"tools/rustsec-probe/Cargo.lock"}
        ci = text(ROOT / ".github/workflows/ci.yml")
        health = text(ROOT / ".github/scripts/dependency-health.py")
        updates = text(ROOT / ".github/dependabot.yml")
        for lock in sorted(checked):
            with self.subTest(lock=lock):
                folder = lock.removesuffix("Cargo.lock").rstrip("/")
                manifest = f"{folder}/Cargo.toml" if folder else "Cargo.toml"
                option = f" --manifest-path {manifest}" if folder else ""
                self.assertIn(f"run: cargo deny --locked{option} check\n", ci)
                self.assertIn(f"deny --locked --workspace --manifest-path {manifest} --config deny.toml check", health)
                self.assertIn(f'- package-ecosystem: "cargo"\n    directory: "/{folder}"\n', updates)

    def test_a_release_requires_the_dependency_gate(self):
        release = text(ROOT / ".github/workflows/release.yml")
        needs = re.search(r"^  release:\n(?:    .*\n)*?    needs: \[(.*)\]$", release, re.M)
        self.assertIn("dependency-gate", needs.group(1).split(", "))
        gate = re.search(r"^  dependency-gate:\n((?:    .*\n|\n)+)", release, re.M).group(1)
        self.assertIn("mode: [policy, deny]", gate)
        self.assertIn('dependency-health.py "$MODE"', gate)
        self.assertNotIn("continue-on-error", gate)
        version = re.search(r'CARGO_DENY_VERSION: "([0-9.]+)"', gate).group(1)
        self.assertIn(f'CARGO_DENY_VERSION: "{version}"', text(ROOT / ".github/workflows/dependency-health.yml"))
        self.assertIn(f'cargo install cargo-deny --version "={version}" --locked',
                      text(ROOT / ".github/workflows/ci.yml"))

    def test_android_target_is_compiled_in_ci(self):
        # Issue #261: Android/Termux code (the arboard gate, the Bionic errno
        # accessor, the cfg(target_os = "android") clipboard test) only builds
        # for an Android target, so CI must compile both crates and the
        # tirith-core test binary for one, or a regression goes unnoticed.
        ci = text(ROOT / ".github/workflows/ci.yml")
        for command in (
            "cargo check --locked -p tirith-core -p tirith --target aarch64-linux-android",
            "cargo test --no-run --locked -p tirith-core --target aarch64-linux-android",
        ):
            self.assertIn(command, ci)
        for variable in (
            "CC_aarch64_linux_android",
            "AR_aarch64_linux_android",
            "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER",
        ):
            self.assertRegex(ci, r"\b" + variable + r"[:=]")
        self.assertIn("targets: aarch64-linux-android", ci)
        clipboard = text(ROOT / "crates/tirith-core/src/clipboard.rs")
        self.assertIn('#[cfg(target_os = "android")]', clipboard)

    def test_native_arm_runs_the_clone_policy_tests(self):
        # R4.11: the clone flag table and the installed production filter are
        # exercised on a native aarch64 kernel, not only on x86_64 hosts.
        body = text(NATIVE_ARM)
        self.assertIn("runs-on: ubuntu-24.04-arm", body)
        self.assertIn('test "$(uname -m)" = aarch64', body)
        step, tests = native_arm_contract_tests()
        self.assertIn("if: matrix.target == 'aarch64-unknown-linux-gnu'", step)
        for required in CLONE_POLICY_TESTS:
            self.assertIn(required, tests)

    def test_native_arm_test_filters_name_tests_built_for_native_arm(self):
        # A cargo test filter that matches nothing still passes ("0 passed"),
        # so a renamed, moved, ignored or cfg-excluded test would silently stop
        # running in the native ARM job.
        step, tests = native_arm_contract_tests()
        self.assertEqual(step.count("cargo test "), len(tests), "unparsed cargo test line")
        self.assertGreaterEqual(len(tests), len(CLONE_POLICY_TESTS))
        for package, test_filter in tests:
            with self.subTest(package=package, test_filter=test_filter):
                self.assertEqual(native_arm_filter_problems(package, test_filter), [])

    def test_windows_required_dashboard_tests_exist(self):
        defined = set(re.findall(r"^fn ([a-z0-9_]+)\(", text(DASHBOARD_TESTS), re.M))
        required = powershell_list(text(WINDOWS_COMMON), "required")
        self_test = powershell_list(text(WINDOWS_SELF_TEST), "names")
        self.assertEqual(required, self_test, "runner and its self-test disagree")
        self.assertEqual(sorted(set(required) - defined), [], "required test was removed")


class SecurityContractsWorkflow(unittest.TestCase):
    """Exercise the shell's producer ordering and handoff without Cargo or an artifact service."""

    @classmethod
    def setUpClass(cls):
        workflow = text(ROOT / ".github/workflows/security-contracts.yml")
        cls.inventory = re.search(r"^  INVENTORY: (.+)$", workflow, re.M)[1]
        scripts = {}
        for step in re.split(r"^      - ", workflow + "\n", flags=re.M):
            name = re.search(r"^        id: (base|attempt|observed|retained)$", step, re.M)
            if name:
                scripts[name[1]] = re.search(r"^        run: \|\n((?:          .*\n|\n)+)", step, re.M)[1]
        # Run only these literal blocks, never the checkout actions, build or native binaries.
        cls.base = scripts["base"]
        cls.attempt = scripts["attempt"]
        body = scripts["observed"]
        cls.producers = "\n".join(re.findall(r"^          (?:digest|observe)\(\) \{\n.*?^          \}$", body, re.M | re.S))
        cls.host = re.search(r"^          case .*?^          esac$", body, re.M | re.S)[0]
        cls.bind = re.search(r"^          jq -en .*?^          ' > [^\n]+", body, re.M | re.S)[0]
        cls.retain = scripts["retained"]

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.out = self.root / "outputs"
        self.env = dict(PATH=os.environ["PATH"], GITHUB_SERVER_URL="https://example.test",
                        GITHUB_REPOSITORY="owner/project", GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2",
                        GITHUB_SHA="a" * 40, BASE_SHA="b" * 40, WORKFLOW_SHA="a" * 40, MODE="reviewed",
                        RUNNER_TEMP=str(self.root), GITHUB_OUTPUT=str(self.out), RUNNER_OS="Linux")

    def execute(self, script, **env):
        self.out.write_text("")
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + script], cwd=self.root,
                              env={**self.env, **env}, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=10)

    def git(self, *args, data=""):
        return subprocess.run(["git", *args], cwd=self.root, env=self.env, input=data, text=True,
                              check=True, capture_output=True, timeout=10).stdout.strip()

    def start_history(self):
        # Only inert trees in this temporary repository; no remotes, hooks or inherited Git settings.
        self.env.update(HOME=str(self.root), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_TEMPLATE_DIR="", GIT_ALLOW_PROTOCOL="", INVENTORY=self.inventory,
                        GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
                        GIT_AUTHOR_EMAIL="fixture@example.test", GIT_COMMITTER_EMAIL="fixture@example.test",
                        GIT_AUTHOR_DATE="2001-01-01T00:00:00Z", GIT_COMMITTER_DATE="2001-01-01T00:00:00Z")
        self.git("init", "-q", "--object-format=sha1", "--initial-branch=main")
        self.empty = self.git("write-tree")
        blob = self.git("hash-object", "-w", "--stdin", data="inventory_version = 4\n")
        self.git("update-index", "--add", "--cacheinfo", "100644", blob, self.inventory)
        self.tracked = self.git("write-tree")
        self.git("read-tree", "--empty")
        return self.revision("before introduction", inventory=False)

    def revision(self, name, *parents, inventory=True):
        links = [arg for parent in parents for arg in ("-p", parent)]
        return self.git("commit-tree", self.tracked if inventory else self.empty, "-m", name, *links)

    def assert_base(self, main, candidate, expected, mode="reviewed", **event):
        self.git("update-ref", "refs/remotes/origin/main", main)
        self.git("checkout", "-q", "--detach", candidate)
        summary = self.root / "summary"
        summary.write_text("")
        variables = dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/release",
                         GITHUB_SHA=candidate, GITHUB_STEP_SUMMARY=str(summary),
                         PUSH_HEAD=candidate, PUSH_DELETED="false")
        result = self.execute(self.base, **{**variables, **event})
        if expected is None:
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertEqual(text(self.out), "")
        else:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(text(self.out), f"sha={expected}\nmode={mode}\n")
            if mode == "bootstrap":
                self.assertIn("no release qualification", text(summary))

    def test_dispatch_uses_divergence_or_the_candidates_first_parent(self):
        approved = self.revision("approved", self.start_history())
        candidate = self.revision("branch", approved)
        main = self.revision("advanced main", approved)
        self.assert_base(main, candidate, approved)
        merged = self.revision("merged", main, candidate)
        self.assert_base(self.revision("later main", merged), merged, main)

    def test_base_refuses_unrelated_ambiguous_shallow_or_mismatched_history(self):
        approved = self.revision("approved", self.start_history())
        other = self.revision("other", approved)
        main = self.revision("main", approved)
        candidate = self.revision("candidate", main, other)
        self.assert_base(main, self.revision("unrelated"), None)
        self.assert_base(self.revision("cross merge", other, main), candidate, None)
        self.assert_base(main, candidate, None, GITHUB_SHA=other)
        (self.root / ".git/shallow").write_text(f"{approved}\n")
        self.assert_base(main, candidate, None)

    def test_pr_and_main_push_require_a_prior_base_on_both_histories(self):
        approved = self.revision("approved", self.start_history())
        proposed = self.revision("proposed", approved)
        merge = self.revision("PR merge", approved, proposed)
        main = self.revision("advanced main", approved)
        pr = dict(GITHUB_EVENT_NAME="pull_request", GITHUB_REF="refs/pull/1/merge")
        self.assert_base(main, merge, approved, **pr, GITHUB_BASE_REF="main", PR_BASE=approved)
        for invalid in (main, proposed, "HEAD"):
            with self.subTest(base=invalid):
                self.assert_base(main, merge, None, **pr, GITHUB_BASE_REF="main", PR_BASE=invalid)
        self.assert_base(approved, merge, approved, **pr, GITHUB_BASE_REF="topic", PR_BASE=proposed)
        pushed = self.revision("multi-commit push", main)
        push = dict(GITHUB_EVENT_NAME="push", GITHUB_REF="refs/heads/main")
        self.assert_base(pushed, pushed, approved, **push, PUSH_BASE=approved)
        self.assert_base(pushed, pushed, None, **push, PUSH_BASE=pushed)

    def test_only_the_introducing_main_push_can_exclude_its_new_inventory(self):
        initial = self.start_history()
        first = self.revision("introduce", initial)
        push = dict(GITHUB_EVENT_NAME="push", GITHUB_REF="refs/heads/main")
        self.assert_base(first, first, initial, "bootstrap", **push, PUSH_BASE=initial)
        self.assert_base(first, first, None)
        deleted = self.revision("delete", first, inventory=False)
        restored = self.revision("restore", deleted)
        self.assert_base(deleted, restored, None)
        self.assert_base(restored, restored, None, **push, PUSH_BASE=deleted)

    def test_qualification_push_never_approves_its_previous_branch_inventory(self):
        initial = self.start_history()
        first = self.revision("introduce", initial)
        later = self.revision("branch update", first)
        branch = dict(GITHUB_EVENT_NAME="push", GITHUB_REF="refs/heads/qualification/rust-cycle")
        self.assert_base(initial, first, initial, "bootstrap", **branch, PUSH_BASE="0" * 40)
        self.assert_base(initial, later, initial, "bootstrap", **branch, PUSH_BASE=first)
        self.assert_base(first, first, None, **branch, PUSH_BASE=initial)
        main = self.revision("main after introduction", first)
        candidate = self.revision("another branch update", later)
        self.assert_base(main, candidate, first, **branch, PUSH_BASE=later)
        for change in (dict(PUSH_HEAD=later), dict(PUSH_DELETED="true"), dict(GITHUB_REF="refs/heads/topic"),
                       dict(GITHUB_REF="refs/heads/qualification/rust-cycle/nested")):
            with self.subTest(change=change):
                self.assert_base(main, candidate, None, **{**branch, **change}, PUSH_BASE=later)

    def test_native_observations_require_a_comparison_from_this_attempt(self):
        current = self.execute(self.attempt, BASE_ATTEMPT=self.env["GITHUB_RUN_ATTEMPT"])
        self.assertEqual(current.returncode, 0, current.stderr)
        for attempt in ("1", ""):
            with self.subTest(base_attempt=attempt):
                refused = self.execute(self.attempt, BASE_ATTEMPT=attempt)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("Re-run all jobs", refused.stdout + refused.stderr)

    def test_mutation_failures_keep_direct_observations_and_the_first_failure(self):
        # Producers emit controlled exit statuses and a record of what each received.
        script = self.producers + r'''
        evidence=$PWD
        python=producer
        runner=mutation
        checker=contract
        callers=(--scope callers)
        decisions=(--scope decisions --binary pinned)
        runner_mode=(--bootstrap)
        identity=(--run-attempt 2)
        hash=(shasum -a 256)
        producer() {
          if [[ "$2" == mutation ]]; then
            printf '%s\n' "$TIRITH_MUTATION_BUDGET_SECONDS" > mutation.budget
            if [[ "$REPORT" == yes ]]; then printf '{"status":"failed"}' > "$4"; fi
            return "$MUTANT"
          fi
          [[ -z ${TIRITH_MUTATION_BUDGET_SECONDS+x} ]] || return 1
          printf '%s\n' "${@:3}" > "$5.args"
          if [[ "$5" == callers ]]; then return "$CALLER"; fi
          return "$DIRECT"
        }
        SECONDS=$ELAPSED
        observe
        '''
        for elapsed, caller, mutant, report, direct, first in (
                (0, 0, 7, "yes", 9, 7), (0, 0, 7, "no", 0, 7), (0, 5, 7, "yes", 9, 5),
                (0, 0, 0, "no", 0, 1), (0, 0, 0, "yes", 9, 9), (3600, 0, 124, "yes", 0, 124)):
            with self.subTest(elapsed=elapsed, caller=caller, mutant=mutant, report=report, direct=direct):
                for path in self.root.iterdir():
                    path.unlink()
                result = self.execute(script, ELAPSED=str(elapsed), CALLER=str(caller), MUTANT=str(mutant),
                                      REPORT=report, DIRECT=str(direct))
                self.assertEqual(result.returncode, first, result.stderr)
                budget = int(text(self.root / "mutation.budget"))
                if elapsed:
                    self.assertEqual(budget, 0)
                else:
                    self.assertGreater(budget, 0)
                args = text(self.root / "decisions.args").splitlines()
                self.assertEqual(args[:5], ["run", "--scope", "decisions", "--binary", "pinned"])
                if report == "yes":
                    path = self.root / "mutations.json"
                    self.assertEqual(args[args.index("--mutations") + 1], str(path))
                    self.assertEqual(args[args.index("--mutations-sha256") + 1], hashlib.sha256(path.read_bytes()).hexdigest())
                else:
                    self.assertEqual(args[5:], [])
                self.assertEqual(json.loads(text(self.root / "outcomes.json")),
                                 dict(callers=caller, mutation_runner=mutant, mutation_report=int(report == "no"),
                                      decisions=direct))

    def test_native_counts_indexes_and_receipts_are_bound_together(self):
        evidence = self.root / "security-contracts"
        evidence.mkdir()
        receipt = {"artifact-id": "41", "artifact-digest": "c" * 64,
                   "artifact-url": "https://example.test/owner/project/actions/runs/123/artifacts/41"}
        pins = {}
        for scope in ("callers", "decisions"):
            path = evidence / scope / "index.json"
            path.parent.mkdir()
            path.write_text(json.dumps({"scope": scope}))
            pins[scope] = hashlib.sha256(path.read_bytes()).hexdigest()
        common = dict(inventory_version=4, inventory_sha256="d" * 64, base_inventory_sha256="e" * 64,
                      checker_sha256="f" * 64, lock_sha256="1" * 64, version="0.5.0", toolchain="rustc 1.83.0",
                      status="passed", review_state="reviewed", source_sha=self.env["GITHUB_SHA"],
                      workflow_sha=self.env["WORKFLOW_SHA"], run_id=123, run_attempt=2, whole_host_scope=True)
        script = self.host + "\n" + self.bind
        for host, arch, platform, count in (("Linux", "X64", "x86_64-unknown-linux-gnu", 243),
                                            ("macOS", "ARM64", "aarch64-apple-darwin", 242),
                                            ("Windows", "X64", "x86_64-pc-windows-msvc", 168)):
            with self.subTest(host=host):
                callers = dict(common, scope="callers", platform=platform, index_sha256=pins["callers"],
                               evidence_location="callers/index.json", expected=count, exercised=count)
                direct = dict(common, scope="decisions", platform=platform, index_sha256=pins["decisions"],
                              evidence_location="decisions/index.json", expected=320, exercised=320)
                env = dict(RUNNER_OS=host, RUNNER_ARCH=arch, platform=platform, toolchain=common["toolchain"],
                           evidence=str(evidence), expected="passed", floor="4", base_pin=common["base_inventory_sha256"],
                           checker_pin=common["checker_sha256"], lock_pin=common["lock_sha256"],
                           criteria=json.dumps(dict(inventory_version=4, inventory_sha256=common["inventory_sha256"])),
                           direct=json.dumps(direct if host == "Linux" else None), callers_pin=pins["callers"],
                           decisions_pin=pins["decisions"] if host == "Linux" else "")
                for change in (dict(exercised=count - 1), dict(expected=count - 1, exercised=count - 1),
                               dict(run_attempt=1), dict(review_state="bootstrap"), dict(whole_host_scope=False)):
                    result = self.execute(script, **env, consumers=json.dumps({**callers, **change}))
                    self.assertNotEqual(result.returncode, 0, change)
                if host == "Linux":
                    for missing in (None, dict(direct, expected=316, exercised=316), dict(direct, whole_host_scope=False)):
                        result = self.execute(script, **{**env, "direct": json.dumps(missing)}, consumers=json.dumps(callers))
                        self.assertNotEqual(result.returncode, 0)
                result = self.execute(script, **env, consumers=json.dumps(callers))
                self.assertEqual(result.returncode, 0, result.stderr)
                pin = hashlib.sha256((evidence / "index.json").read_bytes()).hexdigest()
                retained = dict(RUNNER_OS=host, RECEIPT=json.dumps(receipt), INDEX_SHA256=pin)
                result = self.execute(self.retain, **retained)
                self.assertEqual(result.returncode, 0, result.stderr)
                leg, value = text(self.out).strip().split("=", 1)
                row = json.loads(value)
                self.assertEqual((leg, row["platform"], row["exercised"]), (host, platform, count))
                self.assertEqual((row["callers_sha256"], row["upload"]), (pins["callers"], receipt))
                self.assertEqual(row.get("decisions_sha256"), pins["decisions"] if host == "Linux" else None)
                for change in ({"RECEIPT": "{}"}, {"GITHUB_RUN_ATTEMPT": "3"}, {"GITHUB_RUN_ID": "124"}):
                    result = self.execute(self.retain, **{**retained, **change})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(text(self.out), "")
                index = evidence / ("decisions" if host == "Linux" else "callers") / "index.json"
                saved = index.read_bytes()
                index.write_text("{}")
                self.assertNotEqual(self.execute(self.retain, **retained).returncode, 0)
                self.assertEqual(text(self.out), "")
                index.write_bytes(saved)


class NativeWorkflow(unittest.TestCase):
    """Run the native job's admission and dispatch scripts with inert runner data."""

    @classmethod
    def setUpClass(cls):
        workflow = text(ROOT / ".github/workflows/ci.yml")
        job = re.search(r"^  test:\n(.*?)(?=^  \S|\Z)", workflow, re.M | re.S).group(1)
        cls.scripts = {}
        for step in re.split(r"^      - ", job, flags=re.M):
            name = re.search(r"^        id: (offline_report|offline_gate|witness)$", step, re.M)
            if name:
                cls.scripts[name[1]] = re.search(r"^        run: \|\n((?:          .*\n|\n)+)", step, re.M)[1]
        dependency = text(ROOT / ".github/workflows/dependency-health.yml").split("        id: witness\n")[1]
        cls.scripts["dependency"] = re.search(r"^        run: \|\n((?:          .*\n|\n)+)", dependency + "\n", re.M)[1]

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.env = dict(PATH=os.environ["PATH"], GITHUB_SERVER_URL="https://example.test",
                        GITHUB_REPOSITORY="owner/project", GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2",
                        GITHUB_SHA="a" * 40, RUNNER_OS="Linux", CLI_SHA="b" * 64, HARNESS_SHA="c" * 64,
                        GITHUB_OUTPUT=str(self.root / "outputs"), GITHUB_STEP_SUMMARY=str(self.root / "summary"))

    def execute(self, step, ok=True, **variables):
        outputs = self.root / "outputs"
        outputs.write_text("")
        result = subprocess.run(["bash", "-c", self.scripts[step]], cwd=self.root, env={**self.env, **variables},
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr)
        return dict(line.split("=", 1) for line in text(outputs).splitlines())

    def test_historical_comparator_cannot_replace_current_consumers(self):
        if sys.platform == "darwin":
            # The Ubuntu witness uses GNU sha256sum --check --strict.
            self.env["PATH"] = ("/opt/homebrew/opt/coreutils/libexec/gnubin:"
                                "/usr/local/opt/coreutils/libexec/gnubin:" + self.env["PATH"])
        root = self.root / "dependency-health"
        root.mkdir()
        base = "3a1a806ce4f20f824f6dccdb0898b8f8345ad39c"
        exclusions = ["candidate-locked", "published-fresh", "historical-packaged-fresh", "candidate-packaged-fresh"]
        (self.root / "fuzz").mkdir()

        def retain(prefix):
            pair = {}
            for name, filename in (("Cargo.lock", "workspace.Cargo.lock"), ("fuzz/Cargo.lock", "fuzz.Cargo.lock")):
                path = prefix + filename
                data = f"# {path} fixture\nversion = 4\n".encode()
                (root / path).write_bytes(data)
                if not prefix:
                    (self.root / name).write_bytes(data)
                pair[name] = dict(path=path, sha256=hashlib.sha256(data).hexdigest())
            return pair

        locks = retain("historical.")
        dispatch = retain("")
        scope = dict(source_sha=base, locks=locks,
                     exclusions=[dict(case_id=name, status="unsupported", reason="outside this lane")
                                 for name in exclusions])
        locked = ["workspace-default", "workspace-all", "lock-integrity"]

        def witness(slot, mode, checks, history=None, status="passed", ok=False, *,
                    pair=dispatch, integrity=None, integrity_path="lock-integrity.json", replay="success"):
            records = []
            for check in checks:
                if check == "lock-integrity":
                    location = integrity_path
                    data = json.dumps(pair if integrity is None else integrity).encode()
                else:
                    location = check + ".json"
                    data = json.dumps({"case": check}).encode()
                (root / location).write_bytes(data)
                records.append(dict(mode=mode, case_id=f"{mode}/{check}", status=status,
                                    source_sha=self.env["GITHUB_SHA"], platform="Linux-x86_64",
                                    run_id="123", run_attempt="2", evidence_location=location,
                                    evidence_digest=hashlib.sha256(data).hexdigest()))
            doc = dict(records=records)
            if pair is not None:
                doc["locks"] = pair
            if history is not None:
                doc["historical"] = history
            (root / "index.json").write_text(json.dumps(doc))
            outputs = self.execute("dependency", ok=ok, PROBE="success", RUNNER_TEMP=str(self.root), SLOT=slot,
                                   MODE="msrv" if slot == "msrv_189" else "historical",
                                   REPLAY=replay if slot == "msrv_189" else "skipped",
                                   HISTORICAL_SHA=base, UPLOAD='{"artifact-id":"7"}')
            if not ok:
                self.assertEqual(outputs, {})
                return
            result = json.loads(outputs[slot])
            self.assertEqual(result["cases"], [row["case_id"] for row in records])
            self.assertEqual(result.get("historical"), history)

        old, current = "historical-1.83.0", "msrv-1.89.0"
        consumers = locked + ["published", "packaged"]
        witness("msrv_183", old, locked, scope, ok=True)
        # A valid file left at the expected path cannot authorize a different record.
        witness("msrv_183", old, locked, scope, integrity_path="other.json")
        witness("msrv_183", old, locked, scope, pair=None, integrity=dispatch)
        witness("msrv_183", old, locked, scope, pair=locks)
        witness("msrv_183", old, locked, scope, integrity=locks)
        for name, retained in dispatch.items():
            with self.subTest(lock=name):
                witness("msrv_183", old, locked, scope, pair={k: v for k, v in dispatch.items() if k != name})
                swapped = {**dispatch, name: dict(retained, sha256=locks[name]["sha256"])}
                witness("msrv_183", old, locked, scope, pair=swapped)
                saved = root / retained["path"]
                checkout = self.root / name
                saved.unlink()
                witness("msrv_183", old, locked, scope)
                saved.symlink_to(checkout)
                witness("msrv_183", old, locked, scope)
                saved.unlink()
                saved.hardlink_to(checkout)
                witness("msrv_183", old, locked, scope)
                saved.unlink()
                # All evidence agrees internally, but the saved bytes belong to the base.
                saved.write_bytes((root / locks[name]["path"]).read_bytes())
                witness("msrv_183", old, locked, scope, pair=swapped)
                saved.write_bytes(checkout.read_bytes())
        for excluded in exclusions[1:]:
            with self.subTest(scope=excluded):
                changed = [dict(row, status="passed") if row["case_id"] == excluded else row
                           for row in scope["exclusions"]]
                witness("msrv_183", old, locked, dict(scope, exclusions=changed))
        witness("msrv_189", current, consumers, ok=True)
        for replay in ("skipped", "failure"):
            with self.subTest(replay=replay):
                witness("msrv_189", current, consumers, replay=replay)
        witness("msrv_183", old, locked)
        witness("msrv_183", old, locked, dict(scope, source_sha=self.env["GITHUB_SHA"]))
        witness("msrv_183", old, locked, dict(scope, exclusions=scope["exclusions"][:-1]))
        witness("msrv_183", old, locked, dict(scope, locks={"Cargo.lock": locks["Cargo.lock"]}))
        witness("msrv_183", old, locked, dict(scope, locks={
            **locks, "Cargo.lock": {**locks["Cargo.lock"], "sha256": locks["fuzz/Cargo.lock"]["sha256"]}}))
        witness("msrv_183", old, consumers, scope)
        witness("msrv_189", old, locked, scope)
        witness("msrv_189", current, consumers, scope)
        witness("msrv_189", current, consumers, status="unsupported")
        for check in consumers:
            witness("msrv_189", current, [name for name in consumers if name != check])

    def report(self):
        rows = []
        for route, profiles, stages in (
                ("cli", "hit miss advisory policy url refresh sinks", "check"),
                ("daemon", "hit miss policy url", "server check"),
                ("receipt", "hit miss policy", "register preflight consume")):
            for profile, mode in itertools.product(profiles.split(), ("online", "flag", "env")):
                processes = {name: dict(exit=0, io=dict(exec=1)) for name in stages.split()}
                decision = {"hit": "allow", "refresh": "allow", "url": "block", "advisory": "block"}.get(profile, "warn")
                processes["preflight" if route == "receipt" else "check"]["exit"] = {"allow": 0, "block": 1, "warn": 2}[decision]
                rules = {"hit": [], "refresh": [], "advisory": ["threat_osv_vulnerable"],
                         "url": ["plain_http_to_sink", "analysis_incomplete"],
                         "miss": ["package_lookup_incomplete"]}.get(profile, ["custom_rule_match"])
                row = dict(case=f"{route}-{profile}-{mode}", failures=[], stages=processes, decision=decision, rules=rules)
                if profile in ("miss", "url"):
                    for name, stage in processes.items():
                        if route != "daemon" or name != "check":
                            stage["dns_nxdomain"] = 0
                if profile == "miss" and route != "receipt":
                    row["gap_reason"] = "transport_failed" if mode == "online" else "offline"
                if profile == "policy":
                    row["policy_source"] = "local_not_remote"
                if route == "daemon":
                    processes["check"]["io"]["daemon_connect"] = 1
                if route == "receipt":
                    row["consumption"] = "committed"
                if profile == "sinks":
                    row["queued_redacted"] = True
                if mode == "online":
                    for stage, process in processes.items():
                        if stage == "register" or (route == "daemon" and stage == "check"):
                            continue
                        if profile in ("miss", "url"):
                            process["dns_nxdomain"] = 2
                            process["io"].update(network_socket=1, datagram=1)
                        elif profile == "policy":
                            process["io"].update(network_socket=1, network_connect=1, policy_connect=1)
                        elif profile == "refresh":
                            process["io"].update(exec=2, child_exec=1, failed_network_child=1, network_socket=1)
                        elif profile == "sinks":
                            process["io"].update(network_socket=2, network_connect=2,
                                                 audit_worker=1, audit_connect=1, webhook_connect=1)
                rows.append(row)
        stalled = dict(case="cli-miss-dns-stall", failures=[], decision="warn", rules=["package_lookup_incomplete"],
                       gap_reason="deadline_exhausted", limit_ms=2500,
                       stages=dict(check=dict(exit=2, elapsed_ms=1140, dns_unanswered=2,
                                              io=dict(exec=2, child_exec=1, network_socket=1, datagram=1))))
        return dict(schema_version=1, scope="linux-offline-check-attempts", platform="linux", isolation="preexisting",
                    workflow_event_revision=self.env["GITHUB_SHA"], binary_sha256=self.env["CLI_SHA"],
                    harness_sha256=self.env["HARNESS_SHA"], loopback_control="http_and_udp_observed",
                    passed=True, status="passed", results=rows, dns_stall_control=stalled)

    def test_offline_report_needs_the_current_full_disconnected_matrix(self):
        valid = self.report()
        duplicate = self.report()
        duplicate["results"][-1] = duplicate["results"][0]
        missing = self.report()
        del missing["results"][-1]["stages"]["consume"]
        attempted = self.report()
        attempted["results"][-1]["stages"]["consume"]["io"]["network_socket"] = 1
        silent = self.report()
        control = next(row for row in silent["results"] if row["case"] == "cli-miss-online")
        del control["stages"]["check"]["io"]["network_socket"]
        for i, (data, expected) in enumerate([
                (valid, "passed"), (None, "missing_evidence"), (b"{", "inconclusive"),
                (dict(valid, passed=False, status="unsupported", failure="namespace_unavailable", results=[]), "unsupported"),
                (dict(valid, passed=False, status="failed", failure="contract_failure"), "failed"),
                (dict(valid, failure="contract_failure"), "inconclusive"),
                (dict(valid, binary_sha256="d" * 64), "inconclusive"),
                (dict(valid, harness_sha256="d" * 64), "inconclusive"),
                (dict(valid, workflow_event_revision="d" * 40), "inconclusive"),
                (dict(valid, platform="darwin"), "inconclusive"), (dict(valid, loopback_control=None), "inconclusive"),
                (dict(valid, results=[]), "inconclusive"), (duplicate, "inconclusive"),
                (missing, "inconclusive"), (attempted, "inconclusive"), (silent, "inconclusive")]):
            with self.subTest(case=i):
                root = self.root / str(i)
                report = root / "offline/check/report.json"
                if data is not None:
                    report.parent.mkdir(parents=True)
                    report.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
                result = self.execute("offline_report", ok=expected == "passed", NATIVE_ROOT=str(root),
                                      PRODUCER="failure" if expected in ("unsupported", "failed") else "success")
                self.assertEqual(result["status"], expected)
                keep = root / "retain/offline"
                index = json.loads(text(keep / "index.json"))
                self.assertEqual(index["report"], expected)
                self.assertEqual(index["repository_url"], "https://example.test/owner/project")
                self.assertEqual((index["run_id"], index["run_attempt"]), ("123", "2"))
                if data is None:
                    self.assertIsNone(index["evidence_digest"])
                else:
                    digest = hashlib.sha256(report.read_bytes()).hexdigest()
                    self.assertEqual(result["report_sha256"], digest)
                    self.assertEqual(index["evidence_digest"], digest)
                    self.assertEqual((keep / "report.json").read_bytes(), report.read_bytes())

    def test_offline_report_rejects_wrong_dns_authority_or_missing_deadline(self):
        def reject(report, label, producer="success"):
            with self.subTest(case=label):
                root = self.root / label
                path = root / "offline/check/report.json"
                path.parent.mkdir(parents=True)
                path.write_text(json.dumps(report))
                result = self.execute("offline_report", ok=False, NATIVE_ROOT=str(root), PRODUCER=producer)
                self.assertEqual(result["status"], "inconclusive")

        reject(self.report(), "failed-producer", producer="failure")
        for case, authority in (("cli-url-online", "check"), ("daemon-miss-online", "server"),
                                ("receipt-miss-online", "preflight"), ("receipt-miss-online", "consume")):
            report = self.report()
            stages = next(row["stages"] for row in report["results"] if row["case"] == case)
            del stages[authority]["dns_nxdomain"]
            reject(report, f"{case}-{authority}-no-query")
        report = self.report()
        stages = next(row["stages"] for row in report["results"] if row["case"] == "daemon-miss-online")
        stages["check"]["dns_nxdomain"] = stages["server"].pop("dns_nxdomain")
        stages["check"]["io"].update(network_socket=1, datagram=1)
        stages["server"]["io"] = dict(exec=1)
        reject(report, "client-instead-of-daemon")
        report = self.report()
        row = next(row for row in report["results"] if row["case"] == "cli-miss-online")
        row["gap_reason"] = "deadline_exhausted"
        reject(report, "deadline-instead-of-transport")
        report = self.report()
        row = next(row for row in report["results"] if row["case"] == "receipt-miss-env")
        row["stages"]["consume"]["dns_nxdomain"] = 1
        reject(report, "offline-dns")
        report = self.report()
        del report["dns_stall_control"]
        reject(report, "missing-stall")
        report = self.report()
        del report["dns_stall_control"]["gap_reason"]
        reject(report, "missing-deadline")
        for label, change in (("wrong-deadline", dict(gap_reason="transport_failed")),
                              ("clean", dict(decision="allow", rules=[])), ("extended", dict(limit_ms=6000)),
                              ("failed-stall", dict(failures=["dns_stall_timeout"]))):
            report = self.report()
            report["dns_stall_control"].update(change)
            reject(report, label)
        for label, change in (("timeout", dict(elapsed_ms=2500)), ("no-query", dict(dns_unanswered=0)),
                              ("answered", dict(dns_nxdomain=2)), ("no-socket", dict(io=dict(exec=2, child_exec=1))),
                              ("not-finished", dict(io=dict(exec=1, network_socket=1, datagram=1))),
                              ("two-workers", dict(io=dict(exec=3, child_exec=2, network_socket=1, datagram=1))),
                              ("wrong-exit", dict(exit=0))):
            report = self.report()
            report["dns_stall_control"]["stages"]["check"].update(change)
            reject(report, label)

    def test_offline_upload_and_producer_are_independently_required(self):
        receipt = {"artifact-id": "5", "artifact-digest": "e" * 64,
                   "artifact-url": "https://example.test/owner/project/actions/runs/123/artifacts/5"}
        steps = dict(offline=dict(outcome="success"), keep_offline=dict(outcome="success", outputs=receipt),
                     offline_report=dict(outcome="success", outputs=dict(status="passed", report_sha256="f" * 64)))
        self.execute("offline_gate", RUN_STEPS=json.dumps(steps))
        for step, changes in (
                ("offline", dict(outcome="failure")), ("offline", dict(outcome="skipped")),
                ("offline_report", dict(outcome="failure")), ("offline_report", dict(outputs=dict(status="passed"))),
                ("offline_report", dict(outputs=dict(status="unsupported", report_sha256="f" * 64))),
                ("keep_offline", dict(outcome="failure")), ("keep_offline", dict(outcome="cancelled")),
                ("keep_offline", dict(outputs={})), ("keep_offline", dict(outputs={**receipt, "artifact-digest": ""})),
                ("keep_offline", dict(outputs={**receipt, "artifact-url": receipt["artifact-url"].replace("123", "122")})),
                ("keep_shell", dict(outcome="success", outputs=receipt))):
            with self.subTest(step=step, change=changes):
                bad = {**steps, step: {**steps.get(step, {}), **changes}}
                self.execute("offline_gate", ok=False, RUN_STEPS=json.dumps(bad))

    def test_dispatch_reports_each_platform_and_preserves_failed_observations(self):
        for platform in ("Linux", "macOS", "Windows"):
            with self.subTest(platform=platform):
                qualification = f'{platform}-{self.env["GITHUB_SHA"]}-123-2'
                steps = dict(inputs=dict(outputs=dict(cli_sha=self.env["CLI_SHA"])), summary=dict(outcome="failure"),
                             reports=dict(outputs=dict(qualification_id=qualification, hook="invalid")),
                             hook=dict(outcome="failure"), targets=dict(outcome="skipped"),
                             keep_hook=dict(outcome="cancelled"), keep_targets=dict(outcome="success",
                                                                                     outputs={"artifact-id": "9"}))
                if platform == "Linux":
                    steps.update(offline=dict(outcome="failure", outputs=dict(harness_sha256=self.env["HARNESS_SHA"])),
                                 offline_report=dict(outcome="failure", outputs=dict(status="unsupported", report_sha256="f" * 64)))
                outputs = self.execute("witness", RUNNER_OS=platform, RUN_STEPS=json.dumps(steps))
                self.assertEqual(set(outputs), {platform})
                lane = json.loads(outputs[platform])
                self.assertEqual(lane["reports"], steps["reports"]["outputs"])
                self.assertEqual(lane["summary"], "failure")
                self.assertEqual(lane["uploads"], {"keep_targets": {"artifact-id": "9"}})
                for name in ("hook", "targets", "keep_hook"):
                    self.assertEqual(lane["outcomes"][name], steps[name]["outcome"])
                if platform == "Linux":
                    self.assertEqual(lane["offline"], dict(producer="failure", verification="failure",
                                     status="unsupported", binary_sha256=self.env["CLI_SHA"],
                                     harness_sha256=self.env["HARNESS_SHA"], report_sha256="f" * 64))
                else:
                    self.assertNotIn("offline", lane)


class QualificationEvidence(unittest.TestCase):
    """Run the evidence policy on inert files; no native execution or artifact service."""

    @classmethod
    def setUpClass(cls):
        path = ROOT / '.github/scripts/qualification-evidence.py'
        spec = importlib.util.spec_from_file_location('qualification_evidence', path)
        cls.policy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.policy)
        spec = importlib.util.spec_from_file_location('qualification_fixtures', path.with_name('test-qualification-index.py'))
        cls.fixtures = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.fixtures)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.source = self.root / 'source'
        self.debug = self.source / 'target/debug'
        self.debug.mkdir(parents=True)
        self.identity = dict(source_sha='a' * 40, run_id='123', run_attempt='2', platform='Linux',
                             repository_url='https://example.test/owner/project')
        self.steps = {name: {'outcome': 'success'} for name in (
            'checkout evidence node openclaw ipython npm_launcher shells offline_tools trace private_env receipts '
            'toolchain cache unix_workspace capsule_receipt unix_inventory unix_cli inputs coordination targets hook '
            'capsule offline reports offline_report').split()}
        self.steps['reports']['outputs'] = dict.fromkeys(
            ('trace', 'private_env', 'receipts', 'unix_inventory', 'coordination', 'targets', 'hook'), 'valid')
        self.steps['reports']['outputs']['qualification_id'] = f'Linux-{"a" * 40}-123-2'
        self.steps['offline_report']['outputs'] = dict(status='passed', report_sha256='f' * 64)
        self.steps['adapters'] = {'outcome': 'skipped'}
        for artifact, group in enumerate(('shell', 'offline', 'unix', 'targets', 'hook'), start=1):
            self.steps['keep_' + group] = {'outcome': 'success', 'outputs': {
                'artifact-id': str(artifact), 'artifact-digest': 'b' * 64,
                'artifact-url': f'https://example.test/owner/project/actions/runs/123/artifacts/{artifact}'}}
        self.steps['offline_gate'] = {'outcome': 'success'}

    def save(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        data = value if isinstance(value, bytes) else json.dumps(value).encode()
        path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def image(self, name):
        path = self.debug / name
        digest = self.save(path, name.encode())
        path.chmod(0o700)
        return dict(path=str(path), size=path.stat().st_size, sha256=digest)

    @staticmethod
    def process(pid, stdout=''):
        return dict(pid=pid, exit=0, failure=None, stdout=stdout, cleanup=dict(
            leader_reaped=True, group_signaled_or_absent=True, group_members_exited=True, output_eof=True))

    @staticmethod
    def libtest_output(name):
        return (f'running 1 test\ntest {name} ... ok\n\n'
                'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n')

    def gate(self, job='success', *, dispatch=False):
        return self.policy.summary(self.identity, self.steps, job, service=lambda: 'unavailable', dispatch=dispatch)

    def test_linux_summary_reports_receipt_failure_before_a_later_hook_failure(self):
        self.steps['capsule_receipt']['outcome'] = 'failure'
        self.steps['hook']['outcome'] = 'failure'
        self.steps['reports']['outputs']['hook'] = 'failed'
        self.steps['reports']['outcome'] = 'failure'
        passed, summary = self.gate('failure')
        self.assertFalse(passed)
        self.assertIn('First problem: **capsule_receipt: failure**', summary)
        self.assertIn('| hook | failure | failed | success | failed | producer_failed |', summary)

    def test_linux_summary_identifies_observer_install_before_the_skipped_probe(self):
        self.steps['offline_tools']['outcome'] = 'failure'
        self.steps['offline']['outcome'] = 'skipped'
        self.steps['offline_report'] = dict(outcome='failure', outputs=dict(status='missing_evidence', report_sha256=''))
        self.steps['offline_gate']['outcome'] = 'failure'
        passed, summary = self.gate('failure')
        self.assertFalse(passed)
        self.assertIn('First problem: **offline_tools: failure**', summary)
        self.assertIn('| hook | success | valid | success | passed |', summary)

    def test_linux_adapters_are_required_only_for_dispatch(self):
        self.assertTrue(self.gate()[0])
        passed, summary = self.gate(dispatch=True)
        self.assertFalse(passed)
        self.assertIn('First problem: **adapters: skipped**', summary)
        self.steps['adapters']['outcome'] = 'success'
        self.assertTrue(self.gate(dispatch=True)[0])
        del self.steps['adapters']
        self.assertFalse(self.gate(dispatch=True)[0])

    def test_every_required_producer_report_and_receipt_is_independently_mandatory(self):
        # A green previous job status must never excuse an incomplete row.
        for producer, report, upload in itertools.product(
                ('success', 'failure'), ('valid', 'missing', 'invalid'), ('success', 'failure')):
            with self.subTest(producer=producer, report=report, upload=upload):
                self.steps['trace']['outcome'] = producer
                self.steps['reports']['outputs']['trace'] = report
                self.steps['keep_shell']['outcome'] = upload
                passed, summary = self.gate()
                self.assertEqual(passed, (producer, report, upload) == ('success', 'valid', 'success'))
                self.assertIn('| hook | success | valid | success | passed |', summary)
                if producer == 'failure':
                    self.assertIn('First problem: **trace: failure**', summary)
                elif report != 'valid':
                    self.assertIn(f'First problem: **trace: report {report}**', summary)
                elif upload == 'failure':
                    self.assertIn('First problem: **keep_shell: failure**', summary)
                    self.assertIn('service status: unavailable', summary)

    def test_required_skips_cancellation_and_unusable_upload_receipts(self):
        for step, state in [('targets', 'skipped'), ('hook', 'cancelled'), ('keep_targets', 'cancelled'),
                            ('keep_shell', 'skipped'), ('capsule_receipt', 'skipped'), ('offline_tools', 'skipped'),
                            ('offline', 'skipped'), ('offline_report', 'cancelled'), ('keep_offline', 'skipped'),
                            ('offline_gate', 'skipped')]:
            with self.subTest(step=step, state=state):
                self.steps[step]['outcome'] = state
                self.assertFalse(self.gate()[0])
                self.steps[step]['outcome'] = 'success'
        self.assertFalse(self.gate('cancelled')[0])
        receipt = self.steps['keep_hook']['outputs']
        url = receipt['artifact-url']
        for key, invalid in [('artifact-id', ''), ('artifact-id', '0'), ('artifact-id', '99'),
                             ('artifact-digest', 'not-a-digest'),
                             ('artifact-url', url.replace('/runs/123/', '/runs/122/')),
                             ('artifact-url', self.steps['keep_targets']['outputs']['artifact-url']),
                             ('artifact-url', url.replace('owner/project', 'other/project')),
                             ('artifact-url', url.replace('example.test', 'unrelated.test'))]:
            with self.subTest(key=key, invalid=invalid):
                original, receipt[key] = receipt[key], invalid
                self.assertFalse(self.gate()[0])
                receipt[key] = original
        self.steps['keep_hook'] = self.steps['keep_targets']
        self.assertFalse(self.gate()[0])

    def test_failed_report_collection_precedes_unchecked_reports(self):
        self.steps['reports'] = {'outcome': 'failure'}
        passed, summary = self.gate('failure')
        self.assertFalse(passed)
        self.assertIn('First problem: **reports: failure**', summary)
        self.assertIn('| trace | success | unchecked | success | inconclusive | report_unchecked |', summary)

    def test_stale_report_batch_and_later_upload_cannot_hide_a_producer_failure(self):
        self.identity['run_attempt'] = '3'
        passed, summary = self.gate()
        self.assertFalse(passed)
        self.assertIn('trace: report unchecked', summary)
        self.steps['unix_workspace']['outcome'] = 'failure'
        self.steps['keep_hook']['outcome'] = 'failure'
        passed, summary = self.gate('failure')
        self.assertFalse(passed)
        self.assertIn('First problem: **unix_workspace: failure**', summary)
        self.assertIn('| hook | success | unchecked | failure |', summary)

    def test_partial_failure_keeps_other_reports_and_only_safe_diagnostics(self):
        self.steps['trace']['outcome'] = 'failure'
        self.save('tirith-shell-trace.json', b'{\"private\": \"::error::sensitive')
        self.save('tirith-shell-private-environment.json', dict(
            cases=1, failures=[], native_processes=[self.process(42)],
            observed_events=[dict(name='startup', events=[dict(role='ordinary')])]))
        self.save('tirith-powershell-native/interactive/terminal.log', b'partial failure')
        self.save('tirith-powershell-native/interactive/bin/tirith', b'not a report')
        (self.root / 'tirith-shell-receipt-ack.json').symlink_to(self.root / 'tirith-shell-private-environment.json')
        states = self.policy.reports(self.root, self.identity, self.steps)
        self.assertEqual(states['trace'], 'invalid')
        self.assertEqual(states['private_env'], 'valid')
        self.assertEqual(states['receipts'], 'invalid')
        self.assertEqual(states['hook'], 'missing')
        shell = self.root / 'retain/shell'
        hook = self.root / 'retain/hook/tirith-powershell-native/interactive'
        self.assertEqual((hook / 'terminal.log').read_bytes(), b'partial failure')
        self.assertFalse((hook / 'bin').exists())
        self.assertFalse((shell / 'tirith-shell-receipt-ack.json').exists())
        self.assertEqual((shell / 'tirith-shell-trace.json').read_bytes(), b'{\"private\": \"::error::sensitive')
        index = json.loads(text(shell / 'index.json'))['checks']
        self.assertEqual(index[0]['reason'], 'producer_failed')
        self.assertIsNone(index[2]['evidence_digest'])
        for name, value in self.identity.items():
            self.assertEqual(index[1][name], value)
        self.steps['reports']['outputs'].update(states)
        self.steps['keep_shell']['outputs']['artifact-id'] = '::error::sensitive'
        passed, summary = self.gate('failure')
        self.assertFalse(passed)
        self.assertNotIn('sensitive', summary + text(shell / 'index.json'))

    def test_unix_image_admission_is_independent_of_workspace_and_each_other(self):
        self.steps['unix_workspace']['outcome'] = 'failure'
        cli, test = self.image('tirith'), self.image('deps/tirith-0123456789abcdef')
        artifact = dict(reason='compiler-artifact', executable=test['path'], profile=dict(test=True),
                        target=dict(name='tirith', kind=['bin']),
                        manifest_path=str(self.source / 'crates/tirith/Cargo.toml'))
        cargo = 'tirith-service-coordination/cargo.jsonl'
        transcript = json.dumps(artifact).encode() + b'\n'
        finished = b'{"reason":"build-finished","success":true}\n'
        complete = transcript + finished
        # A path string alone is not a checkout witness.
        self.save(cargo, complete)
        cli_only = {'cli_sha': cli['sha256']}
        self.assertEqual(self.policy.inputs(self.root, self.source, 'Linux', self.steps), cli_only)
        self.save(artifact['manifest_path'], b'[package]\nname = "tirith"\nversion = "0.0.0"\n')
        for broken in (transcript, transcript + finished[:-4], transcript + b'\xff', complete + finished,
                       transcript + b'{"reason":"build-finished","success":false,"success":true}\n',
                       transcript + b'{"reason":"build-finished","success":false}\n' + finished,
                       transcript + transcript + finished, complete + b'{}\n'):
            with self.subTest(transcript=broken):
                self.save(cargo, broken)
                self.assertEqual(self.policy.inputs(self.root, self.source, 'Linux', self.steps), cli_only)
        digest = self.save(cargo, complete)
        self.assertEqual(self.policy.inputs(self.root, self.source, 'Linux', self.steps),
                         dict(cli_only, inventory_sha=digest, test_sha=test['sha256']))
        Path(cli['path']).unlink()
        self.assertEqual(self.policy.inputs(self.root, self.source, 'Linux', self.steps),
                         {'inventory_sha': digest, 'test_sha': test['sha256']})
        self.steps['unix_inventory']['outcome'] = 'failure'
        self.assertEqual(self.policy.inputs(self.root, self.source, 'Linux', self.steps), {})

    def test_windows_post_build_failure_does_not_discard_valid_pinned_inputs(self):
        self.steps['windows_workspace'] = {'outcome': 'failure'}
        cli, test = self.image('tirith.exe'), self.image('deps/tirith-0123456789abcdef.exe')
        build = dict(cli=cli, runtime_paths=[str(self.debug)], artifacts=[
            dict(package_name='tirith', target='tirith', kind=['bin'], executable=test)])
        digest = self.save('tirith-windows-tests/inventory.json', build)
        pins = self.policy.inputs(self.root, self.source, 'Windows', self.steps)
        self.assertEqual(pins, {'inventory_sha': digest, 'cli_sha': cli['sha256'], 'test_sha': test['sha256']})
        self.save(cli['path'], b'changed')
        pins = self.policy.inputs(self.root, self.source, 'Windows', self.steps)
        self.assertEqual(pins, {'inventory_sha': digest, 'test_sha': test['sha256']})
        self.steps['windows_workspace']['outcome'] = 'skipped'
        self.assertEqual(self.policy.inputs(self.root, self.source, 'Windows', self.steps), {})

    def collect(self, case, names):
        destination = self.root / 'staged'
        row = self.policy.collect(self.root, destination, case, names, self.identity, self.steps)
        # Drop only the fixture's staged links so subsequent admissions start fresh.
        for name in names:
            (destination / name).unlink(missing_ok=True)
        return row

    def target_reports(self, windows=False):
        self.identity['platform'] = 'Windows' if windows else 'macOS'
        self.steps['inputs']['outputs'] = dict(test_sha='b' * 64, inventory_sha='c' * 64)
        names = self.policy.inventory(self.identity['platform'])['targets']['targets']
        output = self.libtest_output('cli::shell_target::native_tests::native_powershell_profile_matches_resolver')
        report = dict(status='native_targets_matched', passed=True, cases=[], automatic_adapter_qualified=False,
                      workflow_event_revision=self.identity['source_sha'])
        if windows:
            report.update(test_binary=dict(sha256='b' * 64), inventory=dict(sha256='c' * 64))
        else:
            report.update(test_binary_sha256='b' * 64, cargo_messages_sha256='c' * 64, powershell_sha256='a' * 64)
        for index, name in enumerate(names[1:3]):
            variant, pid = Path(name).parent.name, 42 + index
            config = str(self.root / Path(name).parent / 'config') if variant == 'private-xdg' else None
            digest = self.save(name, dict(
                status='native_target_matched', passed=True, scope='native_current_user_console_profile_resolution_only',
                profile_writes=False, profile_loaded=False, automatic_adapter_qualified=False, profile_unchanged=True,
                profile_before=dict(exists=False), profile_after=dict(exists=False), poisoned_user_module_not_loaded=True,
                shell=variant if windows else 'pwsh', xdg_config=config, native_executable=dict(sha256='a' * 64),
                test_binary=dict(sha256='b' * 64, pid=pid),
                child=dict(outcome='completed', success=True, supervised_cleanup_confirmed=True)))
            if windows:
                self.save(names[3 + index], output.encode())
                case = dict(shell=variant, passed=True, status='native_target_matched', executable=dict(sha256='a' * 64),
                            native_report=dict(sha256=digest), process=self.fixtures.windows_process(pid))
            else:
                case = dict(name=variant, passed=True, native_report_sha256=digest, cleanup_errors=[],
                            owned_process=self.process(pid, output))
            report['cases'].append(case)
        self.save(names[0], report)
        return names, report

    def test_report_identity_and_native_witnesses_are_required(self):
        names, report = self.target_reports()
        for changes, expected in [
                ({}, 'valid'), ({'workflow_event_revision': 'd' * 40}, 'invalid'),
                ({'passed': 1}, 'invalid'), ({'passed': False}, 'failed'),
                ({'test_binary_sha256': 'e' * 64}, 'invalid'), ({'powershell_sha256': 'f' * 64}, 'invalid'),
                ({'cargo_messages_sha256': 'e' * 64}, 'invalid'), ({'cases': report['cases'][:1]}, 'invalid')]:
            with self.subTest(changes=changes):
                self.save(names[0], {**report, **changes})
                self.assertEqual(self.collect('targets', names)['report'], expected)
        native = json.loads(text(self.root / names[1]))
        for changes in [dict(shell='powershell'), dict(scope='unrelated'), dict(xdg_config='/other'),
                        dict(child=dict(outcome='completed', success=False, supervised_cleanup_confirmed=True)),
                        dict(test_binary=dict(sha256='b' * 64, pid=91)), dict(profile_after=dict(exists=True))]:
            with self.subTest(native=changes):
                # The enclosing digest is valid even for these wrong native witnesses.
                report['cases'][0]['native_report_sha256'] = self.save(names[1], {**native, **changes})
                self.save(names[0], report)
                self.assertEqual(self.collect('targets', names)['report'], 'invalid')
        (self.root / names[1]).unlink()
        self.assertEqual(self.collect('targets', names)['report'], 'missing')

    def test_targets_require_one_named_test_on_each_platform(self):
        for windows in (False, True):
            names, report = self.target_reports(windows)
            self.assertEqual(self.collect('targets', names)['status'], 'passed')
            case = report['cases'][0]
            output = text(self.root / names[3]) if windows else case['owned_process']['stdout']
            for bad in ['', output.replace('1 passed', '0 passed'), output.replace('1 passed', '11 passed'),
                        output.replace('native_powershell_profile_matches_resolver', 'different_test'),
                        output.replace(' ... ok', ' ... ignored'), output * 2]:
                with self.subTest(windows=windows, stdout=bad):
                    if windows:
                        self.save(names[3], bad.encode())
                    else:
                        case['owned_process']['stdout'] = bad
                        self.save(names[0], report)
                    self.assertEqual(self.collect('targets', names)['report'], 'invalid')
            if windows:
                (self.root / names[3]).unlink()
                self.assertEqual(self.collect('targets', names)['report'], 'missing')

    def coordination_report(self):
        self.root /= self.policy.qualification_id(self.identity)
        names = self.policy.inventory('Linux')['unix']['coordination']
        pins, report = self.fixtures.coordination_report(self.root, self.identity['source_sha'])
        self.steps['inputs']['outputs'] = pins
        self.save(names[0], report)
        self.assertEqual(self.collect('coordination', names)['report'], 'valid')
        return names, report

    def test_coordination_needs_the_executed_test_and_its_process_identity(self):
        names, report = self.coordination_report()
        process = report['owned_process']
        output = process['stdout']
        for changes in (dict(pid=process['pid'] + 1), dict(stdout=output.replace('1 passed', '0 passed')),
                        dict(stdout=''), dict(argv=process['argv'][:-1]),
                        dict(stdout=output.replace(' ... \nTIRITH_SERVICE', ' ... TIRITH_SERVICE'))):
            with self.subTest(changes=changes):
                self.save(names[0], dict(report, owned_process=dict(process, **changes)))
                self.assertEqual(self.collect('coordination', names)['report'], 'invalid')

    def test_coordination_must_use_this_attempt_and_the_pinned_cargo_selection(self):
        names, report = self.coordination_report()
        fixture = Path(report['fixture_root']).relative_to(self.root)
        previous = self.policy.qualification_id(dict(self.identity, run_attempt='1'))
        for other in (self.root.with_name(previous), self.root.parent / 'other' / self.root.name):
            with self.subTest(other=other):
                self.save(names[0], dict(report, fixture_root=str(other / fixture)))
                self.assertEqual(self.collect('coordination', names)['report'], 'invalid')
        self.save(names[0], report)
        selected = json.loads(text(self.root / names[1]))
        self.save(names[1], dict(selected, source_revision='d' * 40))
        self.assertEqual(self.collect('coordination', names)['report'], 'invalid')

        # A matching selector and argv cannot substitute a different image for
        # the one which Cargo emitted in the independently pinned inventory.
        process = report['owned_process']
        swapped = str(Path(process['argv'][0]).with_name('tirith-other'))
        self.save(names[1], dict(selected, cargo_artifact=dict(selected['cargo_artifact'], executable=swapped)))
        self.save(names[0], dict(report, owned_process=dict(process, argv=[swapped, *process['argv'][1:]])))
        self.assertEqual(self.collect('coordination', names)['report'], 'invalid')
        cargo, = self.policy.inventory('Linux')['unix']['unix_inventory']
        self.save(cargo, text(self.root / cargo).replace(process['argv'][0], swapped).encode())
        self.assertEqual(self.collect('coordination', names)['report'], 'invalid')

    def test_coordination_cannot_reuse_a_service_or_expand_its_scope(self):
        names, report = self.coordination_report()
        process, observed = report['owned_process'], report['coordination']
        prefix = 'TIRITH_SERVICE_COORDINATION_RESULT '
        marker, = [line for line in process['stdout'].splitlines() if line.startswith(prefix)]
        for changes in (dict(fresh_service_id=observed['old_service_id']), dict(fresh_service_identity_required=False),
                        dict(same_test_binary_for_both_service_instances=False), dict(signed_update_verified=True),
                        dict(binary_replacement_verified=True), dict(final_byte_coverage=True)):
            with self.subTest(changes=changes):
                changed = dict(observed, **changes)
                stdout = process['stdout'].replace(marker, prefix + json.dumps(changed))
                self.save(names[0], dict(report, coordination=changed, owned_process=dict(process, stdout=stdout)))
                self.assertEqual(self.collect('coordination', names)['report'], 'invalid')
        stdout = process['stdout'].replace(marker, prefix + json.dumps(dict(observed, passed=1)))
        self.save(names[0], dict(report, owned_process=dict(process, stdout=stdout)))
        self.assertEqual(self.collect('coordination', names)['report'], 'invalid')

    def test_receipts_require_executed_methods_subcases_and_processes(self):
        names = self.policy.inventory('Linux')['shell']['receipts']
        report = dict(passed=True, fixture_removed=True, test_methods=1, subcases_invoked=1,
                      test_failures=[], processes=[self.process(42)])
        for changes, expected in [({}, 'valid'), (dict(test_methods=0), 'invalid'),
                                  (dict(subcases_invoked=0), 'invalid'), (dict(processes=[{}]), 'invalid'),
                                  (dict(processes=[]), 'invalid')]:
            with self.subTest(changes=changes):
                self.save(names[0], {**report, **changes})
                self.assertEqual(self.collect('receipts', names)['report'], expected)
        (self.root / names[0]).unlink()
        self.assertEqual(self.collect('receipts', names)['report'], 'missing')

    def windows_dashboard_inputs(self):
        self.identity['platform'] = 'Windows'
        self.steps['windows_workspace'] = {'outcome': 'success'}
        names = self.policy.inventory('Windows')['windows']['windows_workspace']
        return names, powershell_list(text(WINDOWS_COMMON), 'required')

    def save_dashboard(self, names, tests, *, passed=None):
        # Keep both witnesses consistent so a bad list must fail on its own merits.
        pins, report = self.fixtures.windows_workspace(self.root, names, tests, passed=passed)
        self.steps['inputs']['outputs'] = pins
        return report['standard_account']['worker']

    def test_windows_dashboard_requires_each_reviewed_test_in_a_bounded_list(self):
        names, required = self.windows_dashboard_inputs()
        for index, name in enumerate(required):
            with self.subTest(missing=name):
                replaced = required.copy()
                replaced[index] = 'other::' + name
                self.save_dashboard(names, replaced)
                self.assertEqual(self.collect('windows_workspace', names)['report'], 'invalid')
        full = required + [f'extra::case_{i}' for i in range(512 - len(required))]
        self.save_dashboard(names, full)
        self.assertEqual(self.collect('windows_workspace', names)['status'], 'passed')
        for label, tests in [('too many', [*full, 'one_more']), ('invalid name', [*required, 'not-a-test']),
                             ('case duplicate', [*required, required[0].upper()])]:
            with self.subTest(reason=label):
                self.save_dashboard(names, tests)
                self.assertEqual(self.collect('windows_workspace', names)['report'], 'invalid')

    def test_windows_dashboard_requires_success_and_both_negative_controls(self):
        names, required = self.windows_dashboard_inputs()
        dashboard = self.save_dashboard(names, required)
        row = self.collect('windows_workspace', names)
        self.assertEqual(row['status'], 'passed')
        self.assertEqual(len(row['files']), 6)
        self.save(names[3], dict(dashboard, listed_tests=required[::-1]))
        self.assertEqual(self.collect('windows_workspace', names)['report'], 'invalid')
        self.save_dashboard(names, required, passed=0)
        self.assertEqual(self.collect('windows_workspace', names)['report'], 'invalid')
        (self.root / names[3]).unlink()
        self.assertEqual(self.collect('windows_workspace', names)['report'], 'missing')
        self.save_dashboard(names, required)
        self.save(names[4], dict(success=True))
        self.assertEqual(self.collect('windows_workspace', names)['status'], 'inconclusive')
        self.save(names[4], dict(success=False, error='Pinned input changed'))
        self.save(names[5], dict(pid=0))
        self.assertEqual(self.collect('windows_workspace', names)['report'], 'invalid')

    def test_noninteractive_hook_evidence_cannot_qualify_a_posix_terminal(self):
        cases = ['noninteractive', 'command', 'file', 'encoded', 'noexit-redirected', 'payload-noexit']
        self.steps['inputs']['outputs'] = dict(cli_sha='a' * 64)
        names = self.policy.inventory('Windows')['hook']['hook']
        report = self.fixtures.hook_report('Windows', self.steps['inputs']['outputs'])
        self.assertCountEqual([row['case'] for row in report['results']], cases)
        self.identity['platform'] = 'Windows'
        self.save(names[0], dict(report, workflow_event_revision='d' * 40))
        self.assertEqual(self.collect('hook', names)['report'], 'invalid')
        self.save(names[0], report)
        for platform, expected in [('Windows', 'passed'), ('macOS', 'inconclusive')]:
            self.identity['platform'] = platform
            row = self.policy.collect(self.root, self.root / platform, 'hook', names, self.identity, self.steps)
            self.assertEqual(row['status'], expected)
            (self.root / platform / names[0]).unlink()

    def test_full_posix_hook_requires_every_editor_and_terminal_case(self):
        self.steps['inputs']['outputs'] = dict(cli_sha='a' * 64)
        names = self.policy.inventory('Linux')['hook']['hook']
        redirected = 'noninteractive command file encoded noexit-redirected payload-noexit'.split()
        terminal = ['terminal-' + name for name in
                    'noninteractive command file-payload-noexit encoded noexit-noninteractive'.split()]
        interactive = ('allowed-once hook-load-recorded-current blocked-never missing-checker-no-execution '
                       'checker-recovery unexpected-exit-existing-enter-fallback unexpected-exit-paste-not-inserted '
                       'missing-checker-paste-not-inserted paste-inserts-before-enter-executes-once '
                       'multiline-paste-retains-exact-text missing-temporary-storage-no-execution '
                       'temporary-storage-recovery').split()
        editor = ['editor-' + name for name in (
            'allowed-once wrapped-input blocked-never edit-after-block cancel-after-block wide-input combining-input '
            'multiline-paste selection before-display refused-paste edit-after-display selected-refusal cancel-edit '
            'paste-before-enter paste-enter-once').split()]
        report = self.fixtures.hook_report('Linux', self.steps['inputs']['outputs'])
        rows = report['results']
        console = report['editor_console']
        self.assertCountEqual([row['case'] for row in rows], redirected + terminal + interactive + editor)
        self.save(names[0], report)
        self.assertEqual(self.collect('hook', names)['status'], 'passed')
        for index, row in enumerate(rows):
            with self.subTest(missing=row['case']):
                self.save(names[0], dict(report, results=rows[:index] + rows[index+1:]))
                self.assertEqual(self.collect('hook', names)['report'], 'invalid')
        for changes in [dict(editor_console=dict(console, input_redirected=True)),
                        dict(workflow_event_revision='d' * 40), dict(results=rows[:-1] + [rows[0]]),
                        dict(results=rows[:-1] + [dict(case='paste-enter-once', passed=True)]),
                        dict(results=rows[:-1] + [dict(rows[-1], passed=False)]),
                        dict(scope='posix-terminal-only', results=rows[len(redirected) + len(terminal):])]:
            with self.subTest(fields=changes.keys()):
                self.save(names[0], {**report, **changes})
                self.assertEqual(self.collect('hook', names)['report'], 'invalid')

    def test_service_outage_is_not_assumed_from_an_upload_failure(self):
        for status, expected in [('operational', 'operational'), ('major_outage', 'unavailable'), ('other', 'unknown')]:
            data = json.dumps({'components': [{'name': 'Actions', 'status': status}]})
            self.assertEqual(self.policy.actions_status(data), expected)


if __name__ == "__main__":
    unittest.main()
