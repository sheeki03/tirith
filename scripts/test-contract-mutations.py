#!/usr/bin/env python3
"""Run the decision contracts against disposable, offline Cargo workspaces.

Run from the candidate checkout. Use a fresh report path outside the checkout.
--bootstrap includes local changes but never produces qualifying evidence.
Requires native Linux/macOS and a pre-populated crates.io cache.
"""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import time
from typing import NamedTuple

# Use the reviewed runner's bounded pipes, deadlines and owned process-group
# cleanup, not helper code or a Cargo configuration from the candidate.
sys.dont_write_bytecode = True
RUNNER = Path(__file__).resolve()
REVIEWED = RUNNER.parents[1]
SPEC = importlib.util.spec_from_file_location(
    "native", REVIEWED / "tools/qualification/mixed_audit_native.py")
native = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(native)

CORE = Path("crates/tirith-core")
_RUST_MEMBERS = (CORE, Path("crates/tirith-test-support"))
_FLAT_RS = (Path("crates/tirith/src/bin"), CORE / "benches")
_GIT = ("git", "--no-optional-locks", "--no-replace-objects", "-c", "core.fsmonitor=false")
HARNESS = CORE / "tests/security_decisions.rs"
VERDICT = CORE / "src/verdict.rs"
APPROVAL = CORE / "src/approval.rs"
CASES = {"verdict_matrix": 124, "approval_composition": 144}
ASSERTIONS = {"verdict_matrix": "contract: verdict_matrix",
              "approval_composition": "contract: approval_composition apply"}


class Mutation(NamedTuple):
    case: str
    file: Path
    before: bytes
    after: bytes


MUTATIONS = {
    "block_downgrade": Mutation("verdict_matrix", VERDICT,
        b"if derived.rank() > current.rank() {",
        b"if current == Action::Block || derived.rank() > current.rank() {"),
    "warn_ack_tie": Mutation("verdict_matrix", VERDICT,
        b"if derived.rank() > current.rank() {",
        b"if derived.rank() >= current.rank() {"),
    "fallback": Mutation("approval_composition", APPROVAL,
        b"fallback_rank(&metadata.fallback) > fallback_rank(existing_fallback)",
        b"fallback_rank(&metadata.fallback) < fallback_rank(existing_fallback)"),
    "timeout": Mutation("approval_composition", APPROVAL,
        b"existing_timeout == 0 || metadata.timeout_secs == 0",
        b"existing_timeout == 0 && metadata.timeout_secs == 0"),
}


class Inconclusive(Exception):
    """Only closed diagnostic codes, never Cargo output or filesystem paths."""


def _required_files(root):
    # The other members need manifests and real target entry points for locked
    # workspace resolution, but only core and its test support are built.
    yield root / "Cargo.toml"
    yield root / "Cargo.lock"
    for member in ("crates/tirith", "tools/license-server", "tools/policy-server", "tools/sign-license"):
        yield root / member / "Cargo.toml"
        yield root / member / "src/main.rs"
    yield root / "tools/policy-server/src/lib.rs"
    for member in _RUST_MEMBERS:
        yield root / member / "Cargo.toml"
    yield root / CORE / "build.rs"
    yield root / HARNESS
    yield root / CORE / "assets/keys/threatdb-verify.pub"
    yield root / CORE / "assets/dashboard/template.html"
    for name in ("bip39_english.txt", "confusables.txt", "credential_patterns.toml",
                 "known_domains.csv", "malicious_skill_sources.txt", "ocr_confusions.tsv",
                 "popular_repos.csv", "prompt_injection_seeds.txt", "public_suffix_list.dat",
                 "rule_explanations.toml", "share_patterns.toml", "text_confusables.txt"):
        yield root / CORE / "assets/data" / name


def source_files(root):
    yield from _required_files(root)
    for folder in _FLAT_RS:
        yield from (root / folder).glob("*.rs")
    for member in _RUST_MEMBERS:
        yield from (root / member / "src").rglob("*.rs")


def _verify_snapshot(root, destination, source_sha, env):
    # Enumerate the commit independently: a file deleted between status and
    # globbing must be detected just like an added or modified file.
    required = set(_required_files(Path()))
    trees = [member / "src" for member in _RUST_MEMBERS]
    listing = run([*_GIT, "ls-tree", "-rz", "--full-tree", source_sha, "--",
                   *required, *_FLAT_RS, *trees], root, env)
    if listing["exit"]:
        raise Inconclusive("source_mismatch")
    expected = {}
    for entry in listing["stdout"].split("\0"):
        if not entry:
            continue
        metadata, name = entry.split("\t", 1)
        path = Path(name)
        if path not in required and not (name.endswith(".rs") and
                (path.parent in _FLAT_RS or any(tree in path.parents for tree in trees))):
            continue
        mode, kind, blob = metadata.split()
        if mode not in ("100644", "100755") or kind != "blob" or path in expected:
            raise Inconclusive("unsafe_source")
        expected[path] = blob
    if expected.keys() != {path.relative_to(destination) for path in source_files(destination)}:
        raise Inconclusive("source_mismatch")
    # Hash the private copy, not a second read of the checkout. No clean
    # filters, index metadata, or checkout restoration can hide changed bytes.
    actual = run([*_GIT, "hash-object", "--no-filters", "--", *expected], destination, env)
    if actual["exit"] or actual["stdout"].splitlines() != list(expected.values()):
        raise Inconclusive("source_mismatch")


def snapshot(root, destination, *, source_sha, env):
    for source in source_files(root):
        if source.resolve(strict=True) != source or not source.is_file():
            raise Inconclusive("unsafe_source")
        target = destination / source.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    if source_sha is not None:
        _verify_snapshot(root, destination, source_sha, env)
    # The independent checker binds the two decision seams, harness and lock
    # to the bytes actually copied, including uncommitted bootstrap edits.
    digest = hashlib.sha256()
    for path in (Path("Cargo.lock"), APPROVAL, VERDICT, HARNESS):
        digest.update(bytes.fromhex(native.file_sha(destination / path)))
    return digest.hexdigest()


@contextmanager
def workspace(pristine, mutation=None):
    # Never edit/restore the checkout, even transiently. Fresh mtimes also
    # invalidate Cargo's local fingerprints when switching mutation sites.
    with tempfile.TemporaryDirectory(dir=pristine.parent) as directory:
        work = Path(directory)
        shutil.copytree(pristine, work, copy_function=shutil.copyfile, dirs_exist_ok=True)
        if mutation:
            path = work / mutation.file
            body = path.read_bytes()
            count = body.count(mutation.before)
            if count != 1:
                raise Inconclusive("missing_site" if not count else "duplicate_site")
            path.write_bytes(body.replace(mutation.before, mutation.after, 1))
        yield work


def outside_checkout(directory, root):
    directory = directory.resolve(strict=True)
    if directory.is_relative_to(root) or directory.is_relative_to(REVIEWED):
        raise Inconclusive("checkout_destination")
    return directory


def _has_cargo_config(directory):
    for name in (".cargo/config", ".cargo/config.toml"):
        try:
            (directory / name).lstat()
        except FileNotFoundError:
            continue
        return True
    return False


def _scratch_parent(directory, root):
    temp = outside_checkout(directory, root)
    # Cargo walks up from each workspace independently of CARGO_HOME. The
    # workspace and scratch are fresh, but their physical ancestors are not.
    if any(_has_cargo_config(path) for path in (temp, *temp.parents)):
        raise Inconclusive("inherited_cargo_config")
    return temp


def cargo_environment(scratch, root):
    env = native.isolated_env(scratch)
    # Do not pass registry credentials, wrappers, flags or an ambient target.
    # Reuse only offline public indexes and archives; extraction, config, locks
    # and all build products are private to this run.
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry"
    home = scratch / "cargo"
    for kind in ("index", "cache"):
        dest = home / "registry" / kind
        dest.mkdir(parents=True)
        for registry in (cache / kind).glob("index.crates.io-*"):
            (dest / registry.name).symlink_to(outside_checkout(registry, root), target_is_directory=True)
    bins = []
    for tool in ("cargo", "rustc"):
        path = shutil.which(tool)
        if not path:
            raise Inconclusive("missing_toolchain")
        bins.append(str(outside_checkout(Path(path).parent, root)))
    env.update(PATH=os.pathsep.join([*bins, env["PATH"]]),
               CARGO_HOME=str(home), CARGO_TARGET_DIR=str(scratch / "target"),
               CARGO_PROFILE_TEST_DEBUG="0", CARGO_INCREMENTAL="0",
               CARGO_CACHE_AUTO_CLEAN_FREQUENCY="never", CARGO_NET_OFFLINE="true",
               CARGO_TERM_COLOR="never", RUSTUP_AUTO_INSTALL="0", TIRITH_LOG="0",
               GIT_CONFIG_NOSYSTEM="1", GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1")
    if os.environ.get("CARGO_BUILD_JOBS", "").isdecimal():
        env["CARGO_BUILD_JOBS"] = os.environ["CARGO_BUILD_JOBS"]
    rustup = Path(os.environ.get("RUSTUP_HOME", Path.home() / ".rustup"))
    if rustup.is_dir():
        env["RUSTUP_HOME"] = str(outside_checkout(rustup, root))
    if "RUSTUP_TOOLCHAIN" in os.environ:
        env["RUSTUP_TOOLCHAIN"] = os.environ["RUSTUP_TOOLCHAIN"]
    return env


def run(argv, cwd, env, timeout=15, *, deadline=None):
    if deadline is not None:
        timeout = min(timeout, deadline - time.monotonic())
        if timeout <= 0:
            raise Inconclusive("timeout")
    job = native.Job("contract", argv, cwd, env, timeout=timeout)
    result, = native.finish([job])
    if result["failure"] or not all(result["cleanup"].values()):
        raise Inconclusive(result["failure"] or "process_cleanup")
    return result


def check_identity(root, scratch, env, args):
    head = run([*_GIT, "rev-parse", "--verify", "HEAD"], root, env)
    if head["exit"] or head["stdout"].strip() != args.source_sha:
        raise Inconclusive("source_mismatch")
    if not args.bootstrap:
        status = run([*_GIT, "status", "--porcelain=v1", "--untracked-files=normal"], root, env)
        if status["exit"] or status["stdout"]:
            raise Inconclusive("unclean_candidate")
    version = run(["rustc", "-vV"], scratch, env)
    lines = version["stdout"].splitlines()
    if version["exit"] or not lines or lines[0] != args.toolchain or f"host: {args.platform}" not in lines:
        raise Inconclusive("toolchain_mismatch")


def binary_digest(stderr, cwd, target):
    # An exact --test invocation must account for every Running line.
    lines = re.findall(r"^[ \t]*Running\b(.*)$", stderr, re.MULTILINE)
    if len(lines) != 1:
        raise Inconclusive("missing_test_binary")
    witness = re.fullmatch(r" (?:crates/tirith-core/)?tests/security_decisions\.rs \(([^\r\n]+)\)\r?",
                           lines[0].replace(os.sep, "/"))
    if not witness:
        raise Inconclusive("missing_test_binary")

    reported = Path(witness[1])
    suffix = r"\.exe" if os.name == "nt" else ""
    unit = re.fullmatch(r"security_decisions-([0-9a-f]{16})" + suffix, reported.name)
    if not unit or not target.is_absolute() or ".." in target.parts:
        raise Inconclusive("unexpected_test_binary")

    # Compare the spelling before resolving anything. Cargo 1.100 moved tests
    # from deps to a package directory keyed by the executable's own unit ID.
    debug = target / "debug"
    try:
        if not reported.is_absolute():
            debug = debug.relative_to(cwd)
        if witness[1] not in ((debug / "deps" / reported.name).as_posix(),
                              (debug / "build" / "tirith-core" / unit[1] / "out" / reported.name).as_posix()):
            raise Inconclusive("unexpected_test_binary")

        binary = cwd / reported
        for component in (*reversed(binary.parents), binary):
            info = component.lstat()
            expected = stat.S_ISREG if component == binary else stat.S_ISDIR
            if not expected(info.st_mode) or (os.name == "nt" and info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                raise Inconclusive("unexpected_test_binary")
        if not os.access(binary, os.X_OK):
            raise Inconclusive("unexpected_test_binary")
    except (OSError, ValueError) as error:
        raise Inconclusive("unexpected_test_binary") from error
    return native.file_sha(binary)


def outcome(case, result, mutant):
    stdout, stderr = result["stdout"], result["stderr"]
    assertion = ASSERTIONS[case]
    expected = (f"TIRITH_MUTATION_FAILURE {assertion}" if result["exit"]
                else f"TIRITH_WITNESS {case} {CASES[case]}")
    output = stdout + "\n" + stderr
    # A single-thread libtest may print the test prefix before println!.
    marked = re.search(rf"^(?:test {case} \.\.\. )?{re.escape(expected)}$", stdout, re.MULTILINE)
    transcript = stdout.replace(expected + "\n", "")
    if (transcript.splitlines().count("running 1 test") != 1
            or transcript.count("test result:") != 1):
        raise Inconclusive("missing_exact_test")
    if result["exit"] == 0:
        if not marked or output.count("TIRITH_WITNESS") != 1 or "TIRITH_MUTATION_FAILURE" in output:
            raise Inconclusive("missing_or_invalid_witness")
        if (f"test {case} ... ok" not in transcript.splitlines()
                or "test result: ok. 1 passed; 0 failed; 0 ignored;" not in transcript
                or "panicked at" in stderr):
            raise Inconclusive("invalid_success")
        return "survived" if mutant else "passed"
    # A diagnostic may quote the source, and the same test checks approval
    # before applying it. Only the designated assertion emits the marker.
    if (result["exit"] != 101 or f"test {case} ... FAILED" not in transcript.splitlines()
            or "test result: FAILED. 0 passed; 1 failed; 0 ignored;" not in transcript
            or "TIRITH_WITNESS" in output or stderr.count("panicked at") != 1
            or re.search(r"^error(?:\[.*?\])?: (?!test failed, to rerun pass )", stderr, re.MULTILINE)):
        raise Inconclusive("unrelated_failure")
    panic = (rf"^thread '{case}'(?: \(\d+\))? panicked at (?:[^\n]*/)?security_decisions\.rs:\d+:\d+:\n"
             rf"assertion `left == right` failed: {re.escape(assertion)}(?: |$)")
    if not re.search(panic, stderr, re.MULTILINE):
        raise Inconclusive("wrong_mutation_assertion")
    if not marked or output.count("TIRITH_MUTATION_FAILURE") != 1:
        raise Inconclusive("missing_or_invalid_failure_witness")
    return "killed" if mutant else "failed"


def observe(row, work, env, timeout, seen, deadline):
    case = row["case_id"]
    mutant = "mutation_id" in row
    try:
        result = run(["cargo", "test", "--offline", "--locked", "-p", "tirith-core",
                      "--test", "security_decisions", "--", case, "--exact", "--nocapture"],
                     work, env, timeout, deadline=deadline)
        if result["exit"] and "running 1 test" not in result["stdout"]:
            raise Inconclusive("build_or_launch_failure")
        digest = binary_digest(result["stderr"], work, Path(env["CARGO_TARGET_DIR"]))
        row["binary_sha256"] = digest
        verdict = outcome(case, result, mutant)
        if verdict == "killed" and digest in seen:
            raise Inconclusive("reused_binary")
        seen.add(digest)
        if mutant:
            row["outcome"] = verdict
            row["assertion"] = ASSERTIONS[case] if verdict == "killed" else ""
        else:
            row["exercised"] = CASES[case] if verdict == "passed" else 0
        success = verdict in ("passed", "killed")
        row.update(status="passed" if success else "failed", reason="" if success else verdict)
    except Inconclusive as error:
        row["reason"] = str(error)


def execute(report, root, scratch, args):
    env = cargo_environment(scratch, root)
    check_identity(root, scratch, env, args)
    pristine = scratch / "pristine"
    report["snapshot_sha256"] = snapshot(root, pristine, env=env,
                                         source_sha=None if args.bootstrap else args.source_sha)
    report["harness_sha256"] = native.file_sha(pristine / HARNESS)
    seen = set()
    with workspace(pristine) as work:
        for control in report["controls"]:
            observe(control, work, env, args.timeout, seen, args.deadline)
    passed = {row["case_id"] for row in report["controls"] if row["status"] == "passed"}
    for row in report["mutations"]:
        if row["case_id"] not in passed:
            row["reason"] = "missing_control"
            continue
        if args.deadline is not None and time.monotonic() >= args.deadline:
            row["reason"] = "timeout"
            continue
        try:
            with workspace(pristine, MUTATIONS[row["mutation_id"]]) as work:
                observe(row, work, env, args.timeout, seen, args.deadline)
        except Inconclusive as error:
            row["reason"] = str(error)


def qualify(root, args):
    pending = dict(status="inconclusive", reason="not_run", binary_sha256="")
    report = dict(schema_version=1, scope="decisions", source_sha=args.source_sha,
                  workflow_sha=args.workflow_sha, run_id=args.run_id, run_attempt=args.run_attempt,
                  platform=args.platform, toolchain=args.toolchain, runner_sha256=native.file_sha(RUNNER),
                  snapshot_sha256="", harness_sha256="", status="inconclusive", reason="",
                  controls=[dict(pending, case_id=case, exercised=0) for case in CASES],
                  mutations=[dict(pending, case_id=spec.case, mutation_id=name, assertion="",
                                  outcome="inconclusive") for name, spec in MUTATIONS.items()])
    try:
        temp = _scratch_parent(Path(os.environ.get("TMPDIR", "/tmp")), root)
        with tempfile.TemporaryDirectory(prefix="tirith-decisions-", dir=temp) as scratch:
            execute(report, root, Path(scratch), args)
        rows = report["controls"] + report["mutations"]
        failure = next((row for row in rows if row["status"] != "passed"), None)
        if failure:
            report.update(status=failure["status"], reason=failure["reason"])
        elif args.bootstrap:
            report.update(status="incomplete", reason="bootstrap")
        else:
            report["status"] = "passed"
    except Inconclusive as error:
        report["reason"] = str(error)
    except (OSError, RuntimeError, AssertionError):
        report["reason"] = "workspace_or_process_error"
    return report


def report_file(path, root):
    directory = outside_checkout(path.parent, root)
    fd = os.open(directory / path.name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid mutation runner arguments; see --help.\n")


def main():
    parser = Parser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--bootstrap", action="store_true")
    parser.add_argument("--timeout", type=int, default=600, help="seconds per Cargo invocation")
    for flag in ("source-sha", "workflow-sha", "platform", "toolchain"):
        parser.add_argument("--" + flag, required=True)
    for flag in ("run-id", "run-attempt"):
        parser.add_argument("--" + flag, type=int, required=True)
    args = parser.parse_args()
    # Share the workflow's remaining producer time across all six jobs. A
    # local run still has only the individual Cargo deadlines by default.
    budget = os.environ.get("TIRITH_MUTATION_BUDGET_SECONDS")
    if budget is not None and not re.fullmatch("[0-9]{1,9}", budget):
        parser.error("invalid mutation budget")
    args.deadline = None if budget is None else time.monotonic() + int(budget)
    if (min(args.run_id, args.run_attempt, args.timeout) < 1
            or not all(re.fullmatch("[0-9a-f]{40}", sha) for sha in (args.source_sha, args.workflow_sha))):
        parser.error("invalid run identity or timeout")
    root = Path.cwd().resolve()
    try:
        with report_file(args.report, root) as output:
            report = qualify(root, args)
            json.dump(report, output, indent=2, sort_keys=True)
            output.write("\n")
    except (Inconclusive, OSError):
        print("inconclusive: private_report_unavailable", file=sys.stderr)
        return 2
    for row in report["controls"] + report["mutations"]:
        print(row.get("mutation_id", row["case_id"]), row.get("outcome", row["status"]), row["reason"])
    print("decisions", report["status"], report["reason"])
    return 0 if report["status"] in ("passed", "incomplete") else 1


if __name__ == "__main__":
    sys.exit(main())
