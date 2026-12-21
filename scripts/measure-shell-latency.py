#!/usr/bin/env python3
"""Compare two protected shells and no-hook references using one pinned PTY driver.

TIRITH_LATENCY_DB must name an absolute signed database for default/custom.
Omit it for an offline miss. --fetch-db stages only this checkout's signed
release asset at that new path. No download is implicit. Use an empty output
directory. Diagnostics retain partial measurements. --release requires the
reviewed CI inputs, a full default cohort and complete resource accounting.
It also opts in to --observe-resources (Linux strace). A separately reviewed
--resource-observer can instead wrap each isolated diagnostic invocation.
Pin its bytes with TIRITH_LATENCY_OBSERVER_SHA256. See resource_sidecar for
the independent collector contract. No traced sample enters latency ranks.
"""

import argparse
from concurrent.futures import ProcessPoolExecutor
from contextlib import contextmanager
import ctypes
import hashlib
from http.client import HTTPException
import importlib.util
import json
import multiprocessing
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import stat
from statistics import median
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler

ROOT = Path(__file__).resolve().parents[1]
HOOKS = {"bash": "bash-hook.bash", "zsh": "zsh-hook.zsh", "fish": "fish-hook.fish"}
CONTROLS = ("allow", "block", "subsequent_allow", "custom", "audit", "receipt")
DECISIONS = ("warning", "warning_suppressed", "approval_prompt", "approval_response",
             "ack_prompt", "ack_response", "approval_reject", "approval_timeout", "ack_reject", "error")
TIMINGS = ("first", "warm", "startup", "startup_overhead", "block", "custom_block", *DECISIONS)
RESOURCES = ("cpu_ns", "peak_rss_bytes", "process_launches", "lock_wait_ns",
             "filesystem_writes", "detached_processes")
REQUIRED_METRICS = ("warm_p50_ns", *(name + "_p95_ns" for name in TIMINGS), *RESOURCES)
PAIRS, SESSIONS, WARM = 3, 100, 5
SESSION_TIMEOUT = 120
MAX_REPORT = 64 * 1024
TEST = "protected_shell_latency"
REFERENCE = "unprotected_shell_latency"
CASES = ("Setup", "First", "Warm", "Allow", "Pipe", "Custom", "Warning", "Suppressed", "Approve",
         "Reject", "Timeout", "Ack", "GrantThenDecline", "Error", "Populate", "Populated", "OneLeft",
         "AtCapacity", "OverCapacity", "Teardown")
STAGES = ("fixture", "spawn", "initial editor and protection state", "registration", "prepare",
          "exact editor buffer", "Enter", "approval prompt", "acknowledgement prompt", "prompt terminal mode",
          "prompt response", "refusal diagnostic", "protected editor after refusal", "first visible warning",
          "suppression notice", "execution-only signal", "editor after delivery", "overlapping delivery interval",
          "audit append", "receipt publication", "audit identity", "audit action", "audit rule and tier",
          "suppression audit", "ledger identity", "refused publication", "receipt channel and command",
          "receipt action", "receipt obligations", "discard without promotion", "unresolved shell observation",
          "committed receipt acknowledgement", "concurrent clean retirement", "retained registry evidence",
          "stage private receipt pair", "ordered effects and cleanup", "no-hook isolation", "database identity")
SYSTEM_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
RELEASE_SHA = "474eb36e848db48df42dd3522900ebf1dfb938b3"
DEVELOPMENT_SHA = "3a1a806ce4f20f824f6dccdb0898b8f8345ad39c"
BASELINE_LOCK_SHA256 = "c530f7189a5c690b843121961fe4c56707854d877a9b8f621b7162422468bdb4"
# From the signature-verified v0.5.0 checksums and release-compatibility.json.
# Do not discover a new release or accept a digest supplied by a subject.
RELEASE_MANIFEST_SHA256 = "23c1d44411e32c0cabb4107743e509af2c64981779b1854e099e953fb472c9d6"
PUBLISHED = {
    "aarch64-apple-darwin": {
        "archive": "tirith-aarch64-apple-darwin.tar.gz",
        "archive_sha256": "9de9d965cb528adb46bacca37f879347b075487b99119ad7dc1e732bdfd9c5f5",
        "binary_sha256": "e86179e44459fef0d0e8790cf1c12ccc9729b870557ebbd68adfee4eff6c6bbc",
    },
    "x86_64-unknown-linux-gnu": {
        "archive": "tirith-x86_64-unknown-linux-gnu.tar.gz",
        "archive_sha256": "e2a87b1fbb967e8d37bc9c3c19bcd97f7979c9253e2f600d9293fce4d86d07ce",
        "binary_sha256": "f85be2e601d26e2995bc85c9df7a85a2fff141f7166153b7e0f82a037a2a8835",
    },
}
NATIVE = {("Darwin", "arm64"): "aarch64-apple-darwin", ("Linux", "x86_64"): "x86_64-unknown-linux-gnu"}


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


# Reuse the package verifier's bounded child ownership/cleanup and the feed
# verifier's schema, immutable asset namespace, and signature checks.
CERT = module("certificate", "scripts/certify-shell-package.py")
FEED = module("publication", ".github/scripts/verify-threatdb-publication.py")
OBSERVER = module("observer", "scripts/shell-resource-observer.py")


class Refused(ValueError):
    """Only fixed, non-sensitive reasons from this runner may enter evidence."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


class ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        require(url.scheme == "https" and url.netloc == "release-assets.githubusercontent.com"
                and url.path.startswith("/github-production-release-asset/"), "unexpected release asset redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_database(path):
    key = (ROOT / "crates/tirith/assets/keys/threatdb-verify.pub").read_bytes()
    manifest = FEED.signed_document((ROOT / "threatdb-manifest.json").read_bytes(), key)
    asset = FEED.legacy_asset(manifest)
    # legacy_asset admits only a run-attempt asset in the fixed GitHub release.
    opener = build_opener(ProxyHandler({}), ReleaseRedirect())
    with opener.open(asset["url"], timeout=30) as response:
        data = response.read(asset["size"] + 1)
    verified = FEED.validate_asset(asset, manifest["version"], key, lambda url, limit: data)
    with path.open("xb") as output:
        output.write(data)
    return {"sha256": verified["sha256"], "sequence": verified["sequence"]}


def database(args):
    raw = os.environ.get("TIRITH_LATENCY_DB")
    if raw is None:
        require(args.profile == "offline" and not args.fetch_db, "TIRITH_LATENCY_DB required")
        return None, None
    path = Path(raw)
    require(path.is_absolute(), "TIRITH_LATENCY_DB must be absolute")
    # A staged asset must never be uploaded as a cohort or replaced by the
    # next atomic report checkpoint, even via an alias for the output root.
    require(not path.resolve().is_relative_to(args.output.resolve()), "database would overlap evidence")
    verified = fetch_database(path) if args.fetch_db else None
    require(path.is_file() and 172 <= path.stat().st_size <= FEED.MAX_DB, "invalid database file")
    return path.resolve(strict=True), verified


def shell_version(executable):
    with tempfile.TemporaryDirectory() as home:
        result = CERT.run([executable, "--version"], {"HOME": home, "PATH": SYSTEM_PATH, "LC_ALL": "C"})
    version = re.search(r"\b[0-9]+\.[0-9]+(?:\.[0-9]+)?\b", result.stdout)
    require(result.returncode == 0 and version, "native shell version unavailable")
    return version[0]


def _source_literal(shell, path):
    text = str(path)
    if shell == "fish":
        text = text.replace("\\", "\\\\").replace("'", "\\'")
    else:
        text = text.replace("'", "'\\''")
    return f"'{text}'"


def subject(binary, hooks, shell, published=None):
    require(binary.is_absolute() and hooks.is_absolute(), "binary and hook directory must be absolute")
    binary, hooks = binary.resolve(strict=True), hooks.resolve(strict=True)
    require(binary.name == "tirith" and binary.is_file() and os.access(binary, os.X_OK)
            and os.pathsep not in str(binary), "invalid Tirith executable")
    hook = hooks / HOOKS[shell]
    require(hooks.name == "lib" and stat.S_ISREG(hook.lstat().st_mode), "invalid native hook")
    if published:
        require(CERT.sha256(binary) == published["binary_sha256"], "wrong published binary")
    # Ask the binary to compare the selected hook to its *embedded* bytes.
    # Never evaluate the source command printed by init.
    with tempfile.TemporaryDirectory() as temp:
        env = CERT.isolated_env(Path(temp), binary)
        env.update(PATH=str(binary.parent) + os.pathsep + SYSTEM_PATH, TIRITH_SHELL_DIR=str(hooks.parent))
        for key in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
            Path(env[key]).mkdir()
        if published:
            version = CERT.run([binary, "--version"], env)
            require(version.returncode == 0 and version.stdout.strip() == "tirith 0.5.0",
                    "wrong published executable version")
        result = CERT.run([binary, "init", "--shell", shell], env)
    # Only the stamp is a single line. Both quoted arguments can contain
    # newlines; compare the original bytes, before CERT.run normalizes CR/LF.
    prefix = "set -g _TIRITH_INIT_VERSION " if shell == "fish" else "_TIRITH_INIT_VERSION="
    cleanup = "set -e _TIRITH_INIT_VERSION" if shell == "fish" else "unset _TIRITH_INIT_VERSION"
    stamp = result.stdout.partition("\n")[0]
    version = re.fullmatch(prefix + r"'([0-9]+\.[0-9]+\.[0-9]+[-+a-zA-Z0-9.]*)'", stamp)
    source = f"source {_source_literal(shell, hook)} --tirith-executable {_source_literal(shell, binary)}"
    frame = f"{stamp}\n{source}\n{cleanup}\n"
    require(result.returncode == 0 and version
            and result.qualification["merged_output_sha256"] == hashlib.sha256(frame.encode()).hexdigest(),
            "hook does not match the selected binary")
    marker = hooks.parent / ".hooks-version"
    if published:
        require(version[1] == "0.5.0" and stat.S_ISREG(marker.lstat().st_mode), "wrong published hooks")
    if marker.exists():
        require(marker.read_bytes() == (version[1] + "\n").encode(), "hook version mismatch")
    return binary, hooks


def identities(args):
    files = {"runner": Path(__file__), "harness": args.harness, "shell": args.executable,
             "evidence_verifier": ROOT / "scripts/verify-shell-latency.py",
             "process_owner": CERT.OWNER_HELPER, "package_verifier": Path(CERT.__file__),
             "driver_lock": ROOT / "Cargo.lock", "driver_test": ROOT / "crates/tirith/tests/shell_latency.rs",
             "resource_reader": Path(OBSERVER.__file__)}
    if args.release:
        directory = args.subjects["baseline"][0].parent
        files.update(baseline_manifest=directory / "release-compatibility.json",
                     baseline_archive=directory / PUBLISHED[args.baseline_target]["archive"])
    if args.observer:
        files["resource_observer"] = args.observer
    if args.db:
        files["database"] = args.db
    if args.fetch_db:
        files.update(database_manifest=ROOT / "threatdb-manifest.json", database_verifier=Path(FEED.__file__),
                     database_key=ROOT / "crates/tirith/assets/keys/threatdb-verify.pub")
    for name, (binary, hooks) in args.subjects.items():
        lock = getattr(args, name + "_lock")
        if lock is not None:
            files[name + "_lock"] = lock
        files[name + "_binary"] = binary
        files[name + "_hook"] = hooks / HOOKS[args.shell]
        for companion in (".hooks-version", "tirith.sh"):
            path = hooks.parent / companion
            if path.is_file():
                files[name + "_" + companion] = path
    return {name: CERT.sha256(path) for name, path in files.items()}


def release_inputs(report, env):
    """Cross-check the checkout, operator pin and staged bytes, never report labels alone."""
    require(report["mode"] == "full" and report["profile"] == "default", "full default cohort required")
    for key in ("GITHUB_SHA", "GITHUB_WORKFLOW_SHA", "BASELINE_SHA", "DRIVER_SHA",
                "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        value = env.get(key, "")
        require(re.fullmatch(r"[0-9a-f]{40}" if key.endswith("SHA") else r"[1-9][0-9]{0,19}", value)
                and value == report.get(key.lower()), "missing or inconsistent run identity")
    revisions = {report[key] for key in ("github_sha", "baseline_sha", "driver_sha")}
    require(len(revisions) == 3 and "0" * 40 not in revisions and DEVELOPMENT_SHA not in revisions
            and report["github_sha"] == report["github_workflow_sha"]
            and report["driver_sha"] == env.get("TIRITH_LATENCY_DRIVER_SHA"),
            "unreviewed or bootstrap comparison")
    host = report.get("host", {})
    target = NATIVE.get((host.get("system"), host.get("machine")))
    require(target and report.get("baseline_target") == target and report["baseline_sha"] == RELEASE_SHA
            and report.get("baseline_kind") == "published-v0.5.0" and report.get("baseline_version") == "0.5.0",
            "published native v0.5.0 control required")
    require(report.get("resource_source") == ("linux-strace" if host["system"] == "Linux" else "independent"),
            "native resource observer required")
    hashes = report["sha256"]
    for key in ("baseline_lock", "candidate_lock", "driver_lock", "runner", "driver_test", "harness",
                "process_owner", "package_verifier", "resource_reader", "shell", "database", "database_manifest",
                "database_verifier", "database_key", "baseline_binary", "candidate_binary",
                "baseline_hook", "candidate_hook", "baseline_tirith.sh", "candidate_tirith.sh",
                "baseline_.hooks-version", "candidate_.hooks-version", "resource_observer", "evidence_verifier"):
        require(re.fullmatch(r"[0-9a-f]{64}", hashes.get(key, "")) and hashes[key] != "0" * 64,
                "incomplete input identity")
    require(hashes["baseline_lock"] == env.get("BASELINE_LOCK_SHA256") == BASELINE_LOCK_SHA256,
            "unreviewed baseline lock")
    require(hashes.get("baseline_manifest") == RELEASE_MANIFEST_SHA256
            and hashes.get("baseline_archive") == PUBLISHED[target]["archive_sha256"]
            and hashes["baseline_binary"] == PUBLISHED[target]["binary_sha256"]
            and hashes["baseline_.hooks-version"] == hashlib.sha256(b"0.5.0\n").hexdigest(),
            "wrong published release inputs")
    require(hashes["baseline_binary"] != hashes["candidate_binary"], "identical protected binaries")
    db = report.get("verified_database")
    require(db and db["sha256"] == hashes["database"] and type(db["sequence"]) is int
            and db["sequence"] > 0, "signed database required")


def test_passed(result, test=TEST):
    lines = result.stdout.splitlines()
    summaries = [line for line in lines if line.startswith("test result:")]
    require(result.returncode == 0, "PTY test failed")
    require([line for line in lines if line.startswith("running ")] == ["running 1 test"]
            and [line for line in lines if line.startswith("test ") and " ... " in line] == [f"test {test} ... ok"]
            and len(summaries) == 1 and re.match(r"test result: ok\. 1 passed; 0 failed; 0 ignored;", summaries[0])
            and not re.search(r"\bskip(?:ping|ped)?\b", result.stdout, re.I), "missing or skipped PTY test")


def duration(value):
    require(type(value) is int and 0 < value <= SESSION_TIMEOUT * 1_000_000_000, "invalid duration")
    return value


def evidence_bytes(path, limit):
    require(path.exists(), "missing driver report")
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit,
            "invalid driver report file")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())), "driver report changed")
        data = stream.read(info.st_size + 1)
    require(len(data) == info.st_size, "driver report changed")
    return data


def document(path):
    return FEED.object_document(evidence_bytes(path, MAX_REPORT))


def retain_failure(path, event, reference):
    # Never replace the original test/ownership failure with a secondary parse
    # error, or copy libtest/panic output into an artifact.
    try:
        row = document(path)
    except (ValueError, OSError, RuntimeError):
        return
    if (type(row.get("schema_version")) is int and row["schema_version"] == 1
            and row.get("status") == "failed" and row.get("case") in CASES and row.get("stage") in STAGES
            and "activation" not in row
            and row.get("advisory_only", False) is reference):
        event.update(driver_case=row["case"], driver_stage=row["stage"])


def observation(path, shell, profile, samples, db_hash, verified=None, release=False):
    return project_observation(document(path), shell, profile, samples, db_hash, verified, release)


def project_observation(row, shell, profile, samples, db_hash, verified, release):
    require(type(row.get("schema_version")) is int and row["schema_version"] == 1
            and row.get("shell") == shell and row.get("profile") == profile,
            "wrong driver report identity")
    require(row.get("status", "passed") == "passed"
            and not any(row.get(key) for key in ("skipped", "degraded", "fallback", "errors")),
            "driver reported incomplete protection")
    require(row.get("workload") == "printf_builtin", "unexpected measurement workload")
    warm = row.get("warm_ns")
    require(isinstance(warm, list) and len(warm) == samples, "wrong warm sample count")
    result = {"schema_version": 1, "shell": shell, "profile": profile,
              "startup_ns": duration(row.get("startup_ns")), "first_ns": duration(row.get("first_ns")),
              "warm_ns": [duration(ns) for ns in warm], "workload": row["workload"]}
    if profile == "unprotected":
        counts = {"ordered_effects": samples + 1, "verdicts_before_exit": 0, "same_round_reclaimed_acks": 0}
        require(row.get("advisory_only") is True and row.get("cohort") == profile
                and row.get("ordered_effects") is True and row.get("counts") == counts
                and all(type(n) is int for n in row["counts"].values())
                and type(row.get("sessions")) is int and row["sessions"] == 1
                and type(row.get("samples_per_phase")) is int and row["samples_per_phase"] == samples
                and not any(key in row for key in ("activation", "controls", "db_state", "db_sha256", "db_sequence",
                                                  "db_stale", "block_ns", "custom_block_ns", "decision_ns")),
                "invalid no-hook reference")
        return dict(result, advisory_only=True, cohort=profile, counts=counts, ordered_effects=True,
                    sessions=1, samples_per_phase=samples)
    result.update(protection(row, profile, db_hash, verified, release))
    for name in ("block_ns", "custom_block_ns"):
        if name in row:
            result[name] = duration(row[name])
    decisions = row.get("decision_ns", {})
    require(isinstance(decisions, dict), "invalid decision evidence")
    result["decision_ns"] = {key: duration(decisions[key]) for key in DECISIONS if key in decisions}
    if release:
        require("block_ns" in result and "custom_block_ns" in result and len(result["decision_ns"]) == len(DECISIONS),
                "missing protected decision evidence")
    return result


def protection(row, profile, db_hash, verified, release):
    require("cohort" not in row and "advisory_only" not in row, "advisory driver result")
    require(row.get("activation") == "managed-init", "missing managed shell activation")
    controls = row.get("controls")
    require(isinstance(controls, dict) and all(controls.get(key) is True for key in CONTROLS),
            "missing or failed protection control")
    state = "verified_not_due" if profile != "offline" else ("offline_hit" if db_hash else "offline_miss")
    require(row.get("db_state") == state and row.get("db_sha256") == db_hash,
            "wrong database identity or update state")
    sequence, stale = row.get("db_sequence"), row.get("db_stale")
    if db_hash:
        require(type(sequence) is int and sequence > 0 and type(stale) is bool, "missing database evidence")
        if verified:
            require(sequence == verified["sequence"] and db_hash == verified["sha256"],
                    "signed database identity changed")
        if release:
            require(not stale, "stale database; diagnostic only")
    else:
        require(profile == "offline" and sequence is None and stale is None, "unexpected database evidence")
    # Never forward arbitrary driver output, command text, or identifiers.
    return dict(activation="managed-init", controls={key: controls[key] for key in CONTROLS},
                db_state=state, db_sha256=db_hash, db_sequence=sequence, db_stale=stale)


def digest(value):
    return hashlib.sha256(FEED.canonical(value)).hexdigest()


def cohort_binding(report, case, subject):
    # Bind even the uninstrumented samples to this run, subject and arm.
    return digest({**{key: report.get(key) for key in (
        "measurement_id", "github_sha", "github_workflow_sha", "github_run_id", "github_run_attempt",
        "driver_sha", "baseline_sha", "mode", "shell", "profile", "host", "verified_database", "sha256",
        "baseline_kind", "baseline_target", "resource_source", "sessions_per_arm", "warm_per_session")},
        "case_id": case, "subject": subject})


def resource_binding(report, result):
    # Replay only after both of this arm's timing files have been closed.
    return digest({"arm": cohort_binding(report, result["case_id"], result["subject"]),
                   "protected": result["evidence_digest"], "unprotected": result["unprotected"]["evidence_digest"]})


def valid_counter(key, value):
    minimum = 0 if key in ("lock_wait_ns", "detached_processes") else 1
    return type(value) is int and minimum <= value <= 2**63 - 1


def resource_sidecar(path, output, binding, event=None):
    """An independent collector receives the exact driver argv after argv[0].

    The pinned collector owns that invocation and its entire descendant tree.
    Remove TIRITH_LATENCY_RESOURCE_BINDING and TIRITH_LATENCY_RESOURCE_REPORT
    from the driver's environment. Forward the driver's test result and emit
    exactly one line 'resource-sha256: <lowercase sha256 of report bytes>'.
    Create the file at TIRITH_LATENCY_RESOURCE_REPORT with this shape:
      {"schema_version":1,"status":"complete","scope":"driver_tree",
       "binding_sha256":"<TIRITH_LATENCY_RESOURCE_BINDING>",
       "resources":{"cpu_ns":500,"peak_rss_bytes":600,"process_launches":13,
                    "filesystem_writes":47,"lock_acquisitions":11,
                    "lock_wait_ns":78,"detached_processes":1}}
    Counts are per invocation; CPU is total time and RSS the process high-water
    mark. Do not submit a partial observation as a zero. No free-standing file,
    self-declared checksum or subject-provided counters are accepted.
    """
    receipts = [line for line in output.splitlines() if line.startswith("resource-sha256:")]
    require(len(receipts) == 1 and re.fullmatch(r"resource-sha256: [a-f0-9]{64}", receipts[0]),
            "missing or ambiguous observer receipt")
    receipt = receipts[0].split()[1]
    data = evidence_bytes(path, MAX_REPORT)
    require(hashlib.sha256(data).hexdigest() == receipt, "resource sidecar digest mismatch")
    row = FEED.object_document(data)
    require(set(row) == {"schema_version", "status", "scope", "binding_sha256", "resources"}
            and type(row["schema_version"]) is int and row["schema_version"] == 1
            and row["status"] == "complete" and row["scope"] == "driver_tree"
            and row["binding_sha256"] == binding, "wrong or incomplete resource sidecar")
    counters = row["resources"]
    require(isinstance(counters, dict) and set(counters) == {*RESOURCES, "lock_acquisitions"}
            and all(valid_counter(k, v) for k, v in counters.items())
            and counters["process_launches"] >= 3, "invalid observer counters")
    if event is not None:
        # Only this closed schema of fixed labels, a challenge and counters
        # may be retained. Preserve its exact framing to recheck the receipt.
        event["sidecar"] = data.decode("utf-8")
    return counters, receipt


def adopt_orphans():
    # Only in the dedicated, single-arm worker. Linux re-parents orphaned
    # descendants here even if they left the original session/process group.
    if sys.platform != "linux":
        return False
    pr_set_child_subreaper = 36
    return ctypes.CDLL(None).prctl(pr_set_child_subreaper, 1, 0, 0, 0) == 0


def reap_orphans():
    # CERT has already reaped its owned leader. No other jobs run in this
    # worker. Never signal enumerated PIDs or infer an exit from an empty pipe.
    adopted = []
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return adopted
        if pid:
            require(len(adopted) < 4096, "too many adopted descendants")
            adopted.append(pid)
        else:
            time.sleep(0.01)
    raise Refused("descendant still running after driver cleanup")


@contextmanager
def _session_root(output):
    parent = Path(tempfile.gettempdir()).resolve()
    require(not parent.is_relative_to(output.resolve()), "private fixtures would overlap evidence")
    root = Path(tempfile.mkdtemp(prefix="tirith-latency-", dir=parent))
    # Only a normal return proves both owned command and PTY completion.
    # On failure the driver may have deliberately kept a fixture under TMPDIR.
    yield root
    shutil.rmtree(root)


def session(args, subject_name, samples, children, event, kind, binding):
    reference = kind == "unprotected"
    diagnostic = kind == "resources"
    test = REFERENCE if reference else TEST
    profile = "unprotected" if reference else args.profile
    binary, hooks = args.subjects[subject_name]
    if diagnostic and not args.resource_observer and children["adopted_descendants"] is None:
        raise OBSERVER.Incomplete
    with _session_root(args.output) as root:
        report = root / "session.json"  # Must not exist when the driver starts.
        env = {"HOME": str(root), "TMPDIR": str(root), "PATH": SYSTEM_PATH, "TERM": "xterm-256color",
               "TIRITH_CERTIFY_BINARY": str(binary), "TIRITH_CERTIFY_HOOK_DIR": str(hooks),
               "TIRITH_CERTIFY_SHELLS": args.shell, "TIRITH_CERTIFY_" + args.shell.upper(): str(args.executable),
               "TIRITH_LATENCY_SHELL": args.shell, "TIRITH_LATENCY_PROFILE": profile,
               "TIRITH_LATENCY_SAMPLES": str(samples), "TIRITH_LATENCY_REPORT": str(report)}
        if args.db and not reference:
            env["TIRITH_LATENCY_DB"] = str(args.db)
        command = [args.harness, "--ignored", "--exact", test, "--test-threads=1"]
        if diagnostic:
            challenge = digest({"arm": binding, "session": event["case_id"]})
            sidecar = root / "resources.json"
        try:
            if diagnostic and args.resource_observer:
                env.update(TIRITH_LATENCY_RESOURCE_REPORT=str(sidecar), TIRITH_LATENCY_RESOURCE_BINDING=challenge)
                result = CERT.run([args.observer, *command], env, SESSION_TIMEOUT)
            elif diagnostic:
                result, trace = OBSERVER.observe(CERT.run, args.observer, command, env, SESSION_TIMEOUT)
            else:
                result = CERT.run(command, env, SESSION_TIMEOUT)
            children["waited_drivers"] += 1
            if children["adopted_descendants"] is not None:
                adopted = reap_orphans()
                children["adopted_descendants"] += len(adopted)
            # Distinguish a tracer unable to start the driver from a failed
            # driver. A bad trace must never excuse skipped or failed controls.
            if (diagnostic and not args.resource_observer and "strace:" in result.stdout
                    and "running " not in result.stdout and not report.exists()):
                raise OBSERVER.Incomplete
            test_passed(result, test)
            row = observation(report, args.shell, profile, samples, args.db_hash, args.verified_db, args.release)
            if not diagnostic:
                return row
            if args.resource_observer:
                counters, event["sidecar_sha256"] = resource_sidecar(sidecar, result.stdout, challenge, event)
            else:
                if trace is None or "strace:" in result.stdout:
                    raise OBSERVER.Incomplete
                counters = trace.counters(adopted)
            # Do not mix instrumented startup, delivery or decision times with
            # the timing cohort. Validate all controls and DB evidence first.
            replay = {key: row[key] for key in ("schema_version", "shell", "profile", "workload", "activation",
                                                "controls", "db_state", "db_sha256", "db_stale", "db_sequence")}
            replay.update(resources=counters, warm_samples=len(row["warm_ns"]),
                          decisions=[key for key in ("block", "custom_block") if key + "_ns" in row]
                                    + list(row["decision_ns"]))
            return replay
        except FAILURES:
            retain_failure(report, event, reference)
            raise


def ranks(values):
    ordered = sorted(values)
    require(ordered, "empty timing series")
    # Nearest rank: ceil(n * percentile / 100), converted to a zero-based index.
    return {"count": len(ordered), **{f"p{p}": ordered[(len(ordered) * p - 1) // 100] for p in (50, 95, 99)}}


def summarize(rows, sessions, samples):
    require(len(rows) == sessions and all(len(row["warm_ns"]) == samples for row in rows),
            "incomplete session cohort")
    durations = {"warm": [value for row in rows for value in row["warm_ns"]]}
    for row in rows:
        for key in ("first", "startup", "block", "custom_block"):
            if key + "_ns" in row:
                durations.setdefault(key, []).append(row[key + "_ns"])
        for key, value in row.get("decision_ns", {}).items():
            durations.setdefault(key, []).append(value)
    require(all(len(values) == sessions for name, values in durations.items() if name != "warm"),
            "inconsistent session metrics")
    return {key: ranks(values) for key, values in durations.items()}


def objectives(timings, profile):
    # Never substitute absolute protected startup for a paired overhead.
    goals = {"first_p95": (150, 75), "startup_overhead": (100, 40),
             "warning_p95": (100, 40), "block_p95": (100, 40)}
    if profile == "custom":
        goals["warm_p95"] = (75, 25)
    else:
        goals.update(warm_p50=(20, 5), warm_p95=(50, 15))
    results = {}
    for metric, (initial, stretch) in goals.items():
        name, rank = (metric, "p95") if metric == "startup_overhead" else metric.rsplit("_", 1)
        ns = timings.get(name, {}).get(rank)
        results[metric] = {"observed_ns": ns, "initial_ms": initial, "stretch_ms": stretch,
                           "initial_met": None if ns is None else ns <= initial * 1_000_000,
                           "stretch_met": None if ns is None else ns <= stretch * 1_000_000}
    return results


def reason(error):
    if isinstance(error, Refused):
        return str(error)
    if isinstance(error, OBSERVER.UnmeasuredLockWait):
        return "unmeasured lock retry interval"
    if isinstance(error, OBSERVER.Incomplete):
        return "incomplete syscall observation"
    if isinstance(error, subprocess.TimeoutExpired):
        return "child timeout"
    return type(error).__name__  # Exception messages can contain paths, output and signed URLs.


FAILURES = (ValueError, OSError, RuntimeError, AssertionError, subprocess.SubprocessError, HTTPException)


def arm(args, case_id, subject_name, sessions, samples, kind="protected", binding=None):
    """Run in a fresh worker: ru_maxrss cannot be differenced across arms."""
    rows = []
    result = {"case_id": case_id, "subject": subject_name, "status": "incomplete", "errors": 0}
    children = {"waited_drivers": 0, "adopted_descendants": 0 if adopt_orphans() else None}
    path = args.output / (case_id + ".jsonl")
    with path.open("x", encoding="utf-8", buffering=1) as output:
        for number in range(1, sessions + 1):
            event = {"case_id": f"{case_id}-{number:03d}"}
            try:
                row = session(args, subject_name, samples, children, event, kind, binding)
                event.update(row, status="passed", binding_sha256=digest({"arm": binding, "session": event["case_id"]}))
                if kind != "resources":
                    # These cumulative, untraced observations are the source of
                    # Linux CPU/RSS, not the separately instrumented replay.
                    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
                    children.update(ru_inblock=usage.ru_inblock, ru_oublock=usage.ru_oublock,
                                    cpu_ns=round((usage.ru_utime + usage.ru_stime) * 1e9) or None,
                                    peak_rss_bytes=usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024) or None)
                event["child_diagnostics"] = children
                if not args.smoke and kind != "resources":
                    event["warm_percentiles_ns"] = ranks(row["warm_ns"])
                rows.append(row)
            except FAILURES as error:
                status = "incomplete" if isinstance(error, OBSERVER.Incomplete) else "failed"
                event.update(status=status, reason=reason(error))
                result.update(status=status, errors=1, reason=event["reason"])
            print(json.dumps(event, separators=(",", ":")), file=output)
            if result["errors"]:
                break
    result.update(sessions=len(rows), evidence_location=path.name, evidence_digest=CERT.sha256(path),
                  child_diagnostics=children)
    if kind != "unprotected":
        result["database_stale"] = any(row["db_stale"] is True for row in rows)
    if kind == "resources":
        result["binding_sha256"] = binding
        if not result["errors"]:
            counters = {key: (max if key == "peak_rss_bytes" else sum)(row["resources"][key] for row in rows)
                        for key in rows[0]["resources"]}
            result.update(status="passed", resources=counters)
        return result
    # CPU/RSS belong to the uninstrumented cohort. The no-hook reference
    # runs in its own accounting worker, never in the subject's child totals.
    if kind == "protected":
        result["resources"] = dict.fromkeys(RESOURCES)
        if children["adopted_descendants"] is not None or not args.observer:
            result["resources"].update(cpu_ns=children.get("cpu_ns"), peak_rss_bytes=children.get("peak_rss_bytes"))
    result["warm_samples"] = sum(len(row["warm_ns"]) for row in rows)
    if not result["errors"]:
        try:
            if not args.smoke:
                result["timings_ns"] = summarize(rows, sessions, samples)
            result["_startups"] = [row["startup_ns"] for row in rows]
            result["status"] = "passed"
        except Refused as error:
            result.update(status="failed", errors=1, reason=reason(error))
    return result


def schedule(smoke):
    for phase, other in (("calibration", "repeat"), ("comparison", "candidate")):
        if smoke and phase == "calibration":
            continue
        for index in range(1, (1 if smoke else PAIRS) + 1):
            order = ["baseline", other]
            if index % 2 == 0:
                order.reverse()
            yield phase, index, order


def metrics(result):
    timings = result["timings_ns"]
    values = {key + "_p95_ns": timings.get(key, {}).get("p95") for key in TIMINGS}
    values["warm_p50_ns"] = timings["warm"]["p50"]
    for name in RESOURCES:
        value = result["resources"].get(name)
        require(value is None or valid_counter(name, value), "invalid resource measurement")
        values[name] = value
    return values


def improvement(before, after):
    require(before.keys() == after.keys(), "inconsistent arm metrics")
    # Zero observed waits in both arms is evidence. A missing observation
    # or an increase from zero has no defensible percentage improvement.
    result = {}
    for key, value in before.items():
        other = after[key]
        if value is None or other is None or (not value and other):
            result[key] = None
        else:
            # A signed paired startup delta can be below zero. A larger
            # overhead is still a regression, never a sign-flipped win.
            result[key] = 100 * (value - other) / abs(value) if value else 0
    return result


def calibrate(pairs):
    require(len(pairs) == PAIRS, "incomplete calibration")
    keys = pairs[0].keys()
    require(all(row.keys() == keys for row in pairs), "inconsistent calibration metrics")
    limits = {}
    for key in keys:
        noise = [row[key] for row in pairs]
        limits[key] = None if None in noise else max(map(abs, noise))
    return limits


def thresholds(limits, comparisons):
    require(len(comparisons) == PAIRS, "incomplete paired comparisons")
    require(all(row.keys() == limits.keys() for row in comparisons), "inconsistent pair metrics")
    deltas, regressions = {}, []
    missing = [name for name in REQUIRED_METRICS if name not in limits]
    for key, limit in limits.items():
        changes = [row[key] for row in comparisons]
        if limit is None or None in changes:
            missing.append(key)
            continue
        deltas[key] = median(changes)
        if deltas[key] < -limit:
            regressions.append(key)
    target = "warm_p95_ns"
    improves = target in deltas and deltas[target] > limits[target]
    status = "failed" if regressions else "incomplete" if missing else "passed" if improves else "inconclusive"
    return {"status": status, "target": target, "tolerance_pct": limits, "median_improvement_pct": deltas,
            "regressions": regressions, "unmeasured": missing, "target_exceeds_noise": improves}


def run_arm(args, case, name, sessions, samples, kind, binding=None):
    # A new accounting process per cohort, never parallel benchmarking.
    with ProcessPoolExecutor(1, mp_context=multiprocessing.get_context("spawn")) as worker:
        return worker.submit(arm, args, case, name, sessions, samples, kind, binding).result()


def startup_overhead(protected, reference, sessions):
    require(len(protected) == len(reference) == sessions, "missing paired startup")
    # Rank the signed differences by corresponding session ordinal. Subtracting
    # unrelated p95 values would erase within-cohort variation.
    return ranks([left - right for left, right in zip(protected, reference)])


def add_resources(result, evidence, sessions, binding):
    require(evidence["status"] == "passed" and evidence["errors"] == 0
            and evidence["binding_sha256"] == binding and evidence["sessions"] == sessions,
            "incomplete diagnostic arm")
    counters = evidence["resources"]
    require(valid_counter("lock_acquisitions", counters.get("lock_acquisitions"))
            and counters["lock_acquisitions"] >= sessions, "missing lock observations")
    for key in RESOURCES:
        if key in counters:
            require(valid_counter(key, counters[key]), "invalid diagnostic arm counter")
            result["resources"][key] = counters[key]
    result["database_stale"] |= evidence["database_stale"]


def measure(args, report, path):
    def checkpoint(stage, fallback, *, replay=False):
        # Retain the exact stage before rejecting it. Its failure takes
        # precedence over a subsequent change to a measured input.
        CERT.save_report(path, report)
        valid = stage["status"] != "failed" if replay else stage["status"] == "passed"
        if replay and not valid:
            report["resource_status"] = "failed"
        require(valid, stage.get("reason", fallback))
        require(identities(args) == report["sha256"], "measurement input changed")

    def resource_coverage():
        arms = [result for pair in report["pairs"] for result in pair["arms"].values()]
        report["unmeasured"] = [key for key in RESOURCES if any(arm["resources"].get(key) is None for arm in arms)]
        report["resource_status"] = "incomplete" if report["unmeasured"] else "passed"
        return arms

    sessions, samples = (1, 2) if args.smoke else (SESSIONS, WARM)
    report.update(sessions_per_arm=sessions, warm_per_session=samples, pairs=[])
    deltas = {"calibration": [], "comparison": []}
    for phase, index, order in schedule(args.smoke):
        pair = {"phase": phase, "index": index, "order": order, "arms": {}}
        report["pairs"].append(pair)
        for label in order:
            case = f"{phase}-{index:02d}-{label}"
            name = "baseline" if label == "repeat" else label
            result = run_arm(args, case, name, sessions, samples, "protected", cohort_binding(report, case, name))
            starts = result.pop("_startups", None)
            result.update(item_id=report["item_id"], platform=report["host"]["system"],
                          mode=f"{args.shell}/{args.profile}/{report['mode']}",
                          source_sha=report.get("baseline_sha" if name == "baseline" else "github_sha"))
            pair["arms"][label] = result
            checkpoint(result, "invalid cohort")
            ref_case = case + "-unprotected"
            reference = run_arm(args, ref_case, name, sessions, samples, "unprotected",
                                cohort_binding(report, ref_case, name))
            bare = reference.pop("_startups", None)
            result["unprotected"] = reference
            checkpoint(reference, "invalid no-hook cohort")
            if args.smoke:
                result["startup_overhead_ns"] = starts[0] - bare[0]
            else:
                result["timings_ns"]["startup_overhead"] = startup_overhead(starts, bare, sessions)
                result["objectives"] = objectives(result["timings_ns"], args.profile)
        # Neither side of the pair is instrumented. Replay only after both
        # timing cohorts finish, with the same sample counts and controls.
        if args.observer:
            for label in order:
                result = pair["arms"][label]
                binding = resource_binding(report, result)
                evidence = run_arm(args, result["case_id"] + "-resources", result["subject"],
                                   sessions, samples, "resources", binding)
                result["resource_evidence"] = evidence
                checkpoint(evidence, "invalid diagnostic cohort", replay=True)
                if evidence["status"] == "passed":
                    add_resources(result, evidence, sessions, binding)
                elif args.release:
                    # No subsequent pair can recover this required observation.
                    # Keep the timing controls separate from the observer failure.
                    resource_coverage()
                    report.update(cohort_status="incomplete", status="incomplete", qualification="incomplete",
                                  reason=evidence["reason"])
                    return
        if not args.smoke:
            right = "repeat" if phase == "calibration" else "candidate"
            delta = improvement(metrics(pair["arms"]["baseline"]), metrics(pair["arms"][right]))
            pair["improvement_pct"] = delta
            deltas[phase].append(delta)
            if phase == "calibration" and index == PAIRS:
                # Freeze this host/profile's limits before the first candidate cohort.
                report["calibrated_tolerance_pct"] = calibrate(deltas[phase])
                CERT.save_report(path, report)
    report.update(cohort_status="passed", status="passed")
    arms = resource_coverage()
    if args.smoke and (args.observe_resources or args.resource_observer) and report["unmeasured"]:
        report["status"] = "incomplete"
    if not args.smoke:
        gate = thresholds(report["calibrated_tolerance_pct"], deltas["comparison"])
        if any(result["database_stale"] for result in arms):
            gate["reason"] = "stale database; diagnostic only"
            if gate["status"] == "passed":
                gate["status"] = "inconclusive"
        report.update(measured_gate=gate, status=gate["status"])
        if args.release:
            report["qualification"] = gate["status"]


def _linux_tracer():
    tracer = Path("/usr/bin/strace")
    if sys.platform == "linux" and tracer.is_file() and os.access(tracer, os.X_OK):
        tracer = tracer.resolve(strict=True)
        if OBSERVER.supported(CERT.run, tracer):
            return tracer
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     epilog=resource_sidecar.__doc__)
    for name in ("harness", "baseline", "baseline-hooks", "candidate", "candidate-hooks", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--shell", choices=HOOKS, required=True)
    parser.add_argument("--profile", choices=("default", "offline", "custom"), required=True)
    parser.add_argument("--smoke", action="store_true", help="one short pair, no percentile qualification")
    parser.add_argument("--baseline-lock", type=Path)
    parser.add_argument("--candidate-lock", type=Path)
    parser.add_argument("--release", action="store_true",
                        help="require the staged, published v0.5.0 control and full reviewed default comparison")
    parser.add_argument("--fetch-db", action="store_true", help="stage the signed release asset at TIRITH_LATENCY_DB")
    observer = parser.add_mutually_exclusive_group()
    observer.add_argument("--observe-resources", action="store_true",
                          help=OBSERVER.STRACE_REQUIRED)
    observer.add_argument("--resource-observer", type=Path, metavar="ABSOLUTE_PATH",
                          help="use a process-tree collector pinned by TIRITH_LATENCY_OBSERVER_SHA256")
    args = parser.parse_args(argv)
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    if args.output.is_symlink() or any(args.output.iterdir()):
        parser.error("use an empty, non-symlink output directory")
    path = args.output / "report.json"
    report = {"schema_version": 1, "item_id": "03", "started_at": int(time.time()), "status": "incomplete",
              "mode": "smoke" if args.smoke else "full", "shell": args.shell, "profile": args.profile,
              "host": {"system": platform.system(), "release": platform.release(), "machine": platform.machine(),
                       "logical_cpus": os.cpu_count(), "python": platform.python_version()},
              "measurement_id": os.urandom(16).hex(),
              "startup_scope": "Signed protected minus no-hook startup, paired by session ordinal",
              "resource_scope": "Waited children including driver, controls and reaped Linux adoptees",
              "unmeasured": [*RESOURCES, "unprotected startup reference"],
              "release_required": args.release,
              "qualification": "inconclusive" if args.smoke else "incomplete", "speed_claim": False}
    for key in ("GITHUB_SHA", "GITHUB_WORKFLOW_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
                "BASELINE_SHA", "DRIVER_SHA"):
        value = os.environ.get(key, "")
        if re.fullmatch(r"[0-9a-f]{40}" if key.endswith("SHA") else r"[0-9]{1,20}", value):
            report[key.lower()] = value
    CERT.save_report(path, report)
    try:
        args.baseline_target = NATIVE.get((report["host"]["system"], report["host"]["machine"]))
        report["baseline_target"] = args.baseline_target
        published = None
        if args.release:
            require(not args.smoke and args.profile == "default" and args.fetch_db,
                    "release requires full default comparison with a signed database")
            require(args.baseline_target and report.get("baseline_sha") == RELEASE_SHA,
                    "published native v0.5.0 control required")
            published = PUBLISHED[args.baseline_target]
            report.update(baseline_kind="published-v0.5.0", baseline_version="0.5.0")
        else:
            report["baseline_kind"] = "development-build" if report.get("baseline_sha") == DEVELOPMENT_SHA else "local"
        args.harness = args.harness.resolve(strict=True)
        require(args.harness.is_file() and os.access(args.harness, os.X_OK), "invalid harness executable")
        args.executable = CERT.shell_path(args.shell)
        require(args.executable is not None, "required native shell absent or unsupported")
        report["host"]["shell_version"] = shell_version(args.executable)
        args.db, args.verified_db = database(args)
        report["verified_database"] = args.verified_db
        args.subjects = {"baseline": subject(args.baseline, args.baseline_hooks, args.shell, published),
                         "candidate": subject(args.candidate, args.candidate_hooks, args.shell)}
        args.observer = None
        report["resource_source"] = "not requested"
        if args.resource_observer:
            require(args.resource_observer.is_absolute(), "resource observer must be absolute")
            args.observer = args.resource_observer.resolve(strict=True)
            require(args.observer.is_file() and os.access(args.observer, os.X_OK)
                    and not any(args.observer.samefile(other) for other in
                                (args.harness, args.executable, args.subjects["baseline"][0],
                                 args.subjects["candidate"][0])), "invalid independent resource observer")
            report.update(resource_source="independent",
                          resource_scope="Separate replay: complete protected driver tree including detached work")
        elif args.observe_resources or args.release:
            args.observer = _linux_tracer()
            if args.observer:
                report.update(resource_source="linux-strace",
                              resource_scope="Untraced waited CPU and peak RSS; separate protected-tree replay: "
                                             "successful execs, elapsed file lock acquisition syscalls, successful "
                                             "file write calls, new session leaders (including PTY) and reaped orphans")
            else:
                requirement = ("macOS release requires a pinned independent resource observer"
                               if args.release and report["host"]["system"] == "Darwin" else OBSERVER.STRACE_REQUIRED)
                report.update(resource_source="unsupported", resource_status="incomplete", resource_reason=requirement)
        report["sha256"] = identities(args)
        if args.resource_observer:
            require(report["sha256"]["resource_observer"] == os.environ.get("TIRITH_LATENCY_OBSERVER_SHA256"),
                    "unreviewed resource observer")
        args.db_hash = report["sha256"].get("database")
        if args.release:
            release_inputs(report, os.environ)
        CERT.save_report(path, report)
        measure(args, report, path)
    except FAILURES as error:
        report.update(cohort_status="failed", status="failed", reason=reason(error))
    report["completed_at"] = int(time.time())
    CERT.save_report(path, report)
    gate = report.get("measured_gate", {}).get("status", "not evaluated")
    requested = args.release or args.observe_resources or args.resource_observer is not None
    resources = report.get("resource_status", "not evaluated")
    detail = f"resources: {resources}; " if requested else ""
    print(f"cohorts: {report['cohort_status']}; {detail}measured gate: {gate}; "
          f"qualification: {report['qualification']}; no speed claim")
    if requested and resources != "passed":
        if "resource_reason" in report:
            print(report["resource_reason"], file=sys.stderr)
        return 1
    if args.release:
        return 0 if report["qualification"] == "passed" else 1
    return 0 if report["cohort_status"] == "passed" and report["status"] != "failed" else 1


if __name__ == "__main__":
    sys.exit(main())
