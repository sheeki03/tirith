#!/usr/bin/env python3
"""Stage the pinned shipping control, or verify retained CI-06 observations offline.

Verification derives all paths from the reviewed workflow, never from a report.
Only --stage-release downloads anything. Nothing in a receipt is executable.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import sys
import tarfile
from types import SimpleNamespace
from urllib.request import build_opener, ProxyHandler

SPEC = importlib.util.spec_from_file_location("latency", Path(__file__).with_name("measure-shell-latency.py"))
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
require = M.require
RELEASE = "https://github.com/sheeki03/tirith/releases/download/v0.5.0/"
HOSTS = {"Linux": ("Linux", "x86_64"), "macOS": ("Darwin", "arm64")}
FAILURES = M.FAILURES + (KeyError, TypeError, tarfile.TarError)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) and value != "0" * 64


def exact(actual, expected, reason):
    # JSON equality in Python would accept true for 1 and 0.0 for 0.
    require(M.FEED.canonical(actual) == M.FEED.canonical(expected), reason)


def download(opener, path, limit, expected):
    digest = hashlib.sha256()
    with opener.open(RELEASE + path.name, timeout=30) as response, path.open("xb") as out:
        while chunk := response.read(1024 * 1024):
            limit -= len(chunk)
            require(limit >= 0, "oversized release asset")
            digest.update(chunk)
            out.write(chunk)
    require(digest.hexdigest() == expected, "wrong published asset digest")


def unpack_binary(directory, pin):
    # The archive is authenticated before decompression. Never extract a tree,
    # follow a link, inherit tar modes or execute an archive-supplied path.
    binary = directory / "tirith"
    with tarfile.open(directory / pin["archive"], "r:gz") as archive:
        matches = [entry for entry in archive if entry.name == "tirith"]
        require(len(matches) == 1 and matches[0].isfile() and 0 < matches[0].size <= 256 * 1024 * 1024,
                "missing or ambiguous release executable")
        with archive.extractfile(matches[0]) as source, binary.open("xb") as out:
            while chunk := source.read(1024 * 1024):
                out.write(chunk)
    require(M.CERT.sha256(binary) == pin["binary_sha256"], "wrong published binary")
    binary.chmod(0o700)


def stage_release(directory):
    target = M.NATIVE.get((platform.system(), platform.machine()))
    require(target and directory.is_absolute(), "unsupported native control")
    pin = M.PUBLISHED[target]
    directory.mkdir(parents=True, mode=0o700)
    opener = build_opener(ProxyHandler({}), M.ReleaseRedirect())
    manifest = directory / "release-compatibility.json"
    download(opener, manifest, M.MAX_REPORT, M.RELEASE_MANIFEST_SHA256)
    document = M.document(manifest)
    require(document["schema_version"] == 2 and document["version"] == "0.5.0"
            and document["targets"][target] == pin, "wrong signed release target")
    download(opener, directory / pin["archive"], 64 * 1024 * 1024, pin["archive_sha256"])
    unpack_binary(directory, pin)


def _staged_paths(root, env):
    harness = Path(env["MEASURED_HARNESS"])
    require(harness.is_absolute() and not harness.is_symlink(), "wrong driver location")
    harness = harness.resolve(strict=True)
    require(harness.is_relative_to(root / "driver"), "wrong driver location")
    subjects = {name: (root / name / "target/release/tirith", root / name / "data/tirith/shell/lib")
                for name in ("baseline", "candidate")}
    for executable in (harness, subjects["candidate"][0]):
        require(executable.resolve(strict=True) == executable and executable.is_file()
                and os.access(executable, os.X_OK), "invalid staged executable")
    return harness, subjects


def _check_builds(env, hashes):
    # These pairs are frozen by the build step, before init or measurement.
    # A matching report and post-run filesystem alone cannot establish origin.
    require(env.get("CANDIDATE_BUILD") == f'{env["GITHUB_SHA"]}:{hashes["candidate_binary"]}'
            and env.get("DRIVER_BUILD") == f'{env["DRIVER_SHA"]}:{hashes["harness"]}',
            "wrong native build provenance")


def _preflight_builds(directory, env):
    harness, subjects = _staged_paths(directory.resolve(strict=True), env)
    _check_builds(env, {"candidate_binary": M.CERT.sha256(subjects["candidate"][0]),
                        "harness": M.CERT.sha256(harness)})


def staged_inputs(env):
    """Rehash the same staged subjects, driver, hooks, observer and database after the run."""
    host = HOSTS[env["RUNNER_OS"]]
    require(host == (platform.system(), platform.machine()), "wrong native host")
    root = Path(env["RUNNER_TEMP"]).resolve(strict=True)
    harness, subjects = _staged_paths(root, env)
    observer = None
    if env["FULL"] == "true":
        observer = Path("/usr/bin/strace" if host[0] == "Linux" else "/opt/tirith/bin/shell-resource-observer")
    db, verified = None, None
    if env["PROFILE"] != "offline-miss":
        db = root / "verified.dat"
        key = (M.ROOT / "crates/tirith/assets/keys/threatdb-verify.pub").read_bytes()
        manifest = M.FEED.signed_document((M.ROOT / "threatdb-manifest.json").read_bytes(), key)
        asset = M.FEED.legacy_asset(manifest)
        verified = {"sha256": asset["sha256"], "sequence": manifest["version"]}
    shell = env["FAMILY"]
    require(shell in M.HOOKS, "unsupported native shell")
    workspace = M.ROOT.parent
    executable = M.CERT.shell_path(shell)
    require(executable is not None, "missing native shell")
    args = SimpleNamespace(harness=harness, executable=executable, shell=shell, observer=observer,
                           db=db, fetch_db=db is not None, subjects=subjects, release=env["SCOPE"] == "release",
                           baseline_target=M.NATIVE[host], baseline_lock=workspace / "baseline/Cargo.lock",
                           candidate_lock=workspace / "candidate/Cargo.lock")
    return M.identities(args), verified


def check_run(report, env, hashes, database):
    full, release = env["FULL"] == "true", env["SCOPE"] == "release"
    require(env["FULL"] in ("true", "false") and env["SCOPE"] in ("release", "diagnostic", "bootstrap")
            and env["PROFILE"] in ("default", "custom", "offline-hit", "offline-miss"), "invalid dispatch")
    system, machine = HOSTS[env["RUNNER_OS"]]
    host = report["host"]
    shell = env["FAMILY"]
    require((host["system"], host["machine"]) == (system, machine) and shell in M.HOOKS
            and env["KEY"] == ("macos_zsh" if system == "Darwin" else "linux_" + shell)
            and (system != "Darwin" or shell == "zsh") and report["shell"] == shell
            and report["baseline_target"] == M.NATIVE[system, machine], "wrong native measurement lane")
    require(type(report["schema_version"]) is int and report["schema_version"] == 1 and report["item_id"] == "03"
            and report["profile"] == env["PROFILE"].split("-")[0] and report["release_required"] is release
            and report["cohort_status"] == "passed" and report["speed_claim"] is False
            and report["mode"] == ("full" if full else "smoke") and re.fullmatch("[a-f0-9]{32}", report["measurement_id"])
            and type(report["started_at"]) is type(report["completed_at"]) is int
            and 0 < report["started_at"] <= report["completed_at"], "invalid measurement identity")
    exact([report["sessions_per_arm"], report["warm_per_session"]],
          [M.SESSIONS, M.WARM] if full else [1, 2], "wrong cohort size")
    for key in ("GITHUB_SHA", "GITHUB_WORKFLOW_SHA", "BASELINE_SHA", "DRIVER_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT"):
        require(report[key.lower()] == env[key] and re.fullmatch(
            "[0-9a-f]{40}" if key.endswith("SHA") else "[1-9][0-9]{0,19}", env[key]), "wrong run identity")
    require(report["github_sha"] == report["github_workflow_sha"]
            and report["driver_sha"] == (env["GITHUB_SHA"] if env["SCOPE"] == "bootstrap" else env["TIRITH_LATENCY_DRIVER_SHA"])
            and report["baseline_sha"] == (M.RELEASE_SHA if release else M.DEVELOPMENT_SHA)
            and report["baseline_kind"] == ("published-v0.5.0" if release else "development-build"),
            "wrong driver or baseline")
    require(hashes == report["sha256"] and all(valid_hash(value) for value in hashes.values())
            and hashes["baseline_lock"] == env["BASELINE_LOCK_SHA256"] == M.BASELINE_LOCK_SHA256,
            "staged identity mismatch")
    _check_builds(env, hashes)
    exact(report["verified_database"], database, "wrong database generation")
    if env["PROFILE"] == "offline-miss":
        require(database is None and "database" not in hashes, "unexpected offline database")
    else:
        require(database and hashes["database"] == database["sha256"] and type(database["sequence"]) is int
                and database["sequence"] > 0, "missing signed database")
    if full:
        require(report["resource_source"] == ("linux-strace" if system == "Linux" else "independent")
                and hashes["resource_observer"] == env["OBSERVER_SHA256"], "wrong resource observer")
    else:
        require(report["resource_source"] == "not requested" and "resource_observer" not in hashes,
                "unexpected smoke observer")
    if release:
        M.release_inputs(report, env)


def check_children(children, previous, number, linux, replay):
    keys = {"waited_drivers", "adopted_descendants"}
    if not replay:
        keys.update(("cpu_ns", "peak_rss_bytes", "ru_inblock", "ru_oublock"))
    require(set(children) == keys and type(children["waited_drivers"]) is int
            and children["waited_drivers"] == number, "incomplete child accounting")
    for key, value in children.items():
        if key == "adopted_descendants" and not linux:
            require(value is None, "unexpected adoption counter")
        elif not linux and value is None and key in ("cpu_ns", "peak_rss_bytes"):
            require(previous.get(key) is None, "lost child counter")
        else:
            minimum = 1 if key in ("cpu_ns", "peak_rss_bytes") else 0
            require(type(value) is int and max(minimum, previous.get(key) or 0) <= value <= 2**63 - 1,
                    "invalid cumulative child usage")


def replay_row(event, report, receipts):
    counters = event["resources"]
    expected = {"process_launches", "lock_acquisitions", "filesystem_writes", "lock_wait_ns", "detached_processes"}
    row = dict(schema_version=1, shell=report["shell"], profile=report["profile"], workload="printf_builtin",
               warm_samples=report["warm_per_session"], decisions=["block", "custom_block", *M.DECISIONS],
               resources=counters)
    row.update(M.protection(event, report["profile"], report["sha256"].get("database"),
                            report["verified_database"], report["release_required"]))
    if report["resource_source"] == "independent":
        expected.update(("cpu_ns", "peak_rss_bytes"))
        sidecar = event["sidecar"]
        require(isinstance(sidecar, str) and len(sidecar) <= M.MAX_REPORT, "invalid observer record")
        data = sidecar.encode()
        receipt = sha(data)
        require(receipt == event["sidecar_sha256"] and receipt not in receipts, "wrong or replayed observer receipt")
        exact(M.FEED.object_document(data), dict(schema_version=1, status="complete", scope="driver_tree",
              binding_sha256=event["binding_sha256"], resources=counters), "wrong observer evidence")
        receipts.add(receipt)
        row.update(sidecar=sidecar, sidecar_sha256=receipt)
    require(set(counters) == expected and all(M.valid_counter(k, v) for k, v in counters.items())
            and counters["process_launches"] >= 3, "invalid replay counters")
    if report["resource_source"] == "linux-strace":
        require(counters["detached_processes"] >= 1, "missing Linux PTY session")
    return row


def cohort(directory, report, files, receipts, case, subject, kind, binding):
    sessions, samples = report["sessions_per_arm"], report["warm_per_session"]
    full, replay = report["mode"] == "full", kind == "resources"
    profile = "unprotected" if kind == "unprotected" else report["profile"]
    name = case + ".jsonl"
    per_session = 4096 + (2 * M.MAX_REPORT if replay and report["resource_source"] == "independent" else 0)
    data = M.evidence_bytes(directory / name, sessions * per_session)
    lines = data.split(b"\n")
    require(len(lines) == sessions + 1 and not lines.pop(), "missing or excess session records")
    files[name] = sha(data)
    rows, children = [], {}
    for number, line in enumerate(lines, 1):
        event = M.FEED.object_document(line)
        key = f"{case}-{number:03d}"
        check_children(event["child_diagnostics"], children, number, report["host"]["system"] == "Linux", replay)
        children = event["child_diagnostics"]
        if replay:
            row = replay_row(event, report, receipts)
        else:
            row = M.project_observation(event, report["shell"], profile, samples, report["sha256"].get("database"),
                                        report["verified_database"], report["release_required"])
            if full:
                row["warm_percentiles_ns"] = M.ranks(row["warm_ns"])
        row.update(case_id=key, status="passed", child_diagnostics=children,
                   binding_sha256=M.digest({"arm": binding, "session": key}))
        exact(event, row, "wrong session projection, order or binding")
        rows.append(row)
    result = dict(case_id=case, subject=subject, status="passed", errors=0, sessions=sessions,
                  evidence_location=name, evidence_digest=files[name], child_diagnostics=children)
    if kind != "unprotected":
        result["database_stale"] = any(row["db_stale"] is True for row in rows)
    if replay:
        result.update(binding_sha256=binding, resources={
            key: (max if key == "peak_rss_bytes" else sum)(row["resources"][key] for row in rows)
            for key in rows[0]["resources"]})
        return result, None
    result["warm_samples"] = sessions * samples
    if full:
        result["timings_ns"] = M.summarize(rows, sessions, samples)
    return result, [row["startup_ns"] for row in rows]


def measured_arm(directory, report, files, receipts, case, subject):
    def timed(name, kind):
        return cohort(directory, report, files, receipts, name, subject, kind, M.cohort_binding(report, name, subject))

    result, starts = timed(case, "protected")
    reference, bare = timed(case + "-unprotected", "unprotected")
    result.update(unprotected=reference, item_id=report["item_id"], platform=report["host"]["system"],
                  mode=f"{report['shell']}/{report['profile']}/{report['mode']}",
                  source_sha=report["baseline_sha" if subject == "baseline" else "github_sha"],
                  resources=dict.fromkeys(M.RESOURCES))
    children = result["child_diagnostics"]
    if report["resource_source"] != "independent":
        result["resources"].update(cpu_ns=children["cpu_ns"], peak_rss_bytes=children["peak_rss_bytes"])
    if report["mode"] == "smoke":
        result["startup_overhead_ns"] = starts[0] - bare[0]
    else:
        result["timings_ns"]["startup_overhead"] = M.startup_overhead(starts, bare, M.SESSIONS)
        result["objectives"] = M.objectives(result["timings_ns"], report["profile"])
        binding = M.resource_binding(report, result)
        evidence, _ = cohort(directory, report, files, receipts, case + "-resources", subject, "resources", binding)
        result["resource_evidence"] = evidence
        M.add_resources(result, evidence, M.SESSIONS, binding)
    return result


def check_cohorts(directory, report):
    smoke = report["mode"] == "smoke"
    files, receipts = {}, set()
    deltas = {"calibration": [], "comparison": []}
    stale, missing = False, set()
    schedule = list(M.schedule(smoke))
    require(len(report["pairs"]) == len(schedule), "wrong number of paired cohorts")
    for recorded, (phase, index, order) in zip(report["pairs"], schedule):
        pair = dict(phase=phase, index=index, order=order, arms={})
        for label in order:
            case = f"{phase}-{index:02d}-{label}"
            subject = "baseline" if label == "repeat" else label
            arm = measured_arm(directory, report, files, receipts, case, subject)
            pair["arms"][label] = arm
            stale |= arm["database_stale"]
            missing.update(key for key in M.RESOURCES if arm["resources"][key] is None)
        if not smoke:
            other = "repeat" if phase == "calibration" else "candidate"
            delta = M.improvement(M.metrics(pair["arms"]["baseline"]), M.metrics(pair["arms"][other]))
            pair["improvement_pct"] = delta
            deltas[phase].append(delta)
        exact(recorded, pair, "retained measurements disagree with cohort report")
    require({path.name for path in directory.iterdir()} == {"report.json", *files}, "unexpected evidence inventory")
    require(report["unmeasured"] == [key for key in M.RESOURCES if key in missing]
            and report["resource_status"] == ("incomplete" if missing else "passed"), "wrong resource coverage")
    if smoke:
        require(report["status"] == "passed" and report["qualification"] == "inconclusive"
                and "calibrated_tolerance_pct" not in report and "measured_gate" not in report, "invalid smoke score")
    else:
        limits = M.calibrate(deltas["calibration"])
        exact(report["calibrated_tolerance_pct"], limits, "wrong calibration")
        gate = M.thresholds(limits, deltas["comparison"])
        if stale:
            gate["reason"] = "stale database; diagnostic only"
            if gate["status"] == "passed":
                gate["status"] = "inconclusive"
        exact(report["measured_gate"], gate, "wrong calibrated score")
        require(not missing and not gate["unmeasured"] and not gate["regressions"]
                and report["status"] == gate["status"] and (gate["status"] == report["qualification"] == "passed"
                    if report["release_required"] else report["qualification"] == "incomplete"),
                "incomplete or unqualified comparison")
    return files


def verify(directory, env, hashes, database):
    require(directory.is_dir() and not directory.is_symlink(), "invalid evidence directory")
    data = M.evidence_bytes(directory / "report.json", 1024 * 1024)
    report_digest = sha(data)
    require(report_digest == env["MEASURED_REPORT_SHA256"], "measurement report changed")
    report = M.FEED.object_document(data)
    check_run(report, env, hashes, database)
    files = check_cohorts(directory, report)
    return dict(lane=env["KEY"], source_sha=report["github_sha"], run_attempt=report["github_run_attempt"],
                driver_sha=report["driver_sha"], qualification=report["qualification"], activation="managed-init",
                resource_source=report["resource_source"], observer_sha256=hashes.get("resource_observer"),
                report_sha256=report_digest, cohort_count=len(files), cohorts_sha256=M.digest(files),
                baseline_kind=report["baseline_kind"], baseline_sha=report["baseline_sha"],
                baseline_target=report["baseline_target"], baseline_lock_sha256=hashes["baseline_lock"],
                baseline_archive_sha256=hashes.get("baseline_archive"), baseline_manifest_sha256=hashes.get("baseline_manifest"),
                baseline_binary_sha256=hashes["baseline_binary"], baseline_hook_sha256=hashes["baseline_hook"],
                candidate_binary_sha256=hashes["candidate_binary"], candidate_hook_sha256=hashes["candidate_hook"],
                candidate_lock_sha256=hashes["candidate_lock"], database_sha256=hashes.get("database"),
                database_sequence=database["sequence"] if database else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--stage-release", action="store_true", help="download and stage only signed v0.5.0")
    mode.add_argument("--check-builds", action="store_true", help="check native builds before measurement")
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        if args.stage_release:
            stage_release(args.directory)
        elif args.check_builds:
            _preflight_builds(args.directory, os.environ)
        else:
            receipt = verify(args.directory, os.environ, *staged_inputs(os.environ))
            print("evidence=" + json.dumps(receipt, separators=(",", ":")))
    except FAILURES as error:
        # Never include a remote URL, file contents or untrusted field value in CI output.
        print(f"CI-06 refused: {M.reason(error)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
