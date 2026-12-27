#!/usr/bin/env python3
"""Retain unsigned dispatch observations separately from deciding qualification."""

import argparse
import json
import os
from pathlib import Path
import re


ARCHIVE_TARGETS = {
    "aarch64-apple-darwin", "x86_64-apple-darwin", "aarch64-unknown-linux-gnu",
    "aarch64-unknown-linux-musl", "aarch64-linux-android", "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
}
DISTROS = {"almalinux-8", "amazonlinux-2023", "rocky-9"}
LINUX_X64 = "x86_64-unknown-linux-gnu"
RELEASE_MATRIX = {
    "build": ARCHIVE_TARGETS,
    "smoke-test": {"aarch64-apple-darwin", LINUX_X64, "x86_64-pc-windows-msvc"},
    "native-arm-runtime": {"aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl"},
    "android-runtime": {"aarch64-linux-android"},
    "linux-runtime-compat": {f"{distro}-{arch}" for distro in DISTROS for arch in ("x86_64", "aarch64")},
    "rpm-runtime-compat": DISTROS,
}
RELEASE_CONTROLS = ("enforcement-check", "completions")
RELEASE_LEGS = set(RELEASE_CONTROLS) | {
    f"{job}-{target}" for job, targets in RELEASE_MATRIX.items() for target in targets
}
PACKAGE_JOBS = ("npm-package-validation", "build-deb", "build-rpm")
NPM_PACKAGES = {
    "tirith": "tirith",
    **{platform: f"@sheeki03/tirith-{platform}" for platform in
       ("darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64", "win32-x64")},
}
FUZZ_TARGETS = {
    "url_parser", "tokenizer_posix", "tokenizer_fish", "tokenizer_powershell", "extractor",
    "normalizer", "byte_scanner", "artifact_wheel", "npm_artifact", "lexical_path",
    "npm_command", "task_envelope", "web3_command", "workflow_artifact",
}
SOURCE_FILES = {
    ".github/workflows/release.yml", ".github/workflows/fuzz.yml", ".github/workflows/candidate-gates.yml",
    "Cargo.lock", "fuzz/Cargo.lock",
}


def require(condition, reason):
    if not condition:
        raise SystemExit("::error::candidate hold: " + reason)


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate observation key")
    return result


def decode(value):
    # Decode each producer separately so one malformed row cannot erase its siblings.
    if isinstance(value, str):
        try:
            return json.loads(value, object_pairs_hook=unique)
        except (ValueError, RecursionError):
            pass
    return None


def identity(env):
    return dict(source_sha=env["GITHUB_SHA"], workflow_sha=env["GITHUB_WORKFLOW_SHA"],
                run_id=env["GITHUB_RUN_ID"], run_attempt=env["GITHUB_RUN_ATTEMPT"])


def dispatch(env):
    current = identity(env)
    sha = current["source_sha"]
    require(re.fullmatch(r"[a-f0-9]{40}", sha) and sha != "0" * 40 and sha == current["workflow_sha"]
            and all(re.fullmatch(r"[1-9][0-9]*", current[key]) for key in ("run_id", "run_attempt")),
            "invalid candidate dispatch identity")
    return current


def outputs(jobs, name):
    return jobs.get(name, {}).get("outputs") or {}


def release_observations(jobs):
    # Keep the producer's original identity and execution result, including
    # failures. Never fill in the validator's current attempt for a missing leg.
    rows = {}
    for job in (*RELEASE_CONTROLS, *RELEASE_MATRIX):
        for key, wire in outputs(jobs, job).items():
            leg = job if key == "receipt" and job in RELEASE_CONTROLS else f"{job}-{key}"
            rows[leg] = decode(wire)
    return rows


def require_leg(current, leg, row):
    require(row == dict(current, target=leg, result="success"),
            f"missing, unsuccessful or stale leg: {leg}; rerun all candidate jobs")


def require_release(current, rows):
    require(isinstance(rows, dict) and rows.keys() == RELEASE_LEGS,
            "missing or unexpected release observations; rerun all candidate jobs")
    for leg, row in rows.items():
        require_leg(current, leg, row)


def validate(env):
    jobs = json.loads(env["PRODUCERS"], object_pairs_hook=unique)
    rows = release_observations(jobs)
    # Publish the partial roll-up even when the compatibility check fails.
    print("observations=" + json.dumps(rows, separators=(",", ":")))
    current = dispatch(env)
    # A witness describes execution, not the job's final conclusion. Native
    # ARM can pass its checks but fail to upload the evidence, for example.
    for name in (*RELEASE_CONTROLS, *RELEASE_MATRIX, *PACKAGE_JOBS):
        require(jobs.get(name, {}).get("result") == "success",
                f"missing or unsuccessful release producer: {name}")
    require_release(current, rows)
    for name in PACKAGE_JOBS:
        producer = outputs(jobs, name)
        require(all(producer.get(key) == value for key, value in current.items()),
                f"missing or stale package producer: {name}; rerun all candidate jobs")


def inputs(env):
    """Admit only the current archive inputs this package actually consumes."""
    name = env["GITHUB_JOB"]
    require(name in PACKAGE_JOBS, "unknown package consumer")
    current = dispatch(env)
    jobs = json.loads(env["PRODUCERS"], object_pairs_hook=unique)
    require(jobs.get("completions", {}).get("result") == "success", "missing package metadata")
    require_leg(current, "completions", decode(outputs(jobs, "completions").get("receipt")))
    builds = outputs(jobs, "build")
    result = jobs.get("build", {}).get("result")
    if name == "npm-package-validation":
        require(result == "success" and builds.keys() == ARCHIVE_TARGETS, "incomplete npm build matrix")
        targets = ARCHIVE_TARGETS
    else:
        # An unrelated matrix failure must not erase independent Linux evidence.
        # Only final validation requires every build and runtime to succeed.
        require(result in ("success", "failure"), "missing or interrupted Linux build")
        targets = (LINUX_X64,)
    for target in targets:
        require_leg(current, "build-" + target, decode(builds.get(target)))


def pack_names(version):
    return {f"{name.removeprefix('@').replace('/', '-')}-{version}.tgz" for name in NPM_PACKAGES.values()}


def npm(env):
    # Scoped and unscoped names can flatten to the same tarball basename.
    # Check both the per-platform source identities and the exact output set.
    root = Path("npm")
    require({path.name for path in root.iterdir() if path.is_dir()} == NPM_PACKAGES.keys(),
            "unexpected npm package directories")
    for directory, name in NPM_PACKAGES.items():
        manifest = decode((root / directory / "package.json").read_text())
        require(isinstance(manifest, dict) and manifest.get("name") == name and manifest.get("version") == env["VERSION"],
                f"incorrect npm identity for {directory}")
    packs = {path.name for path in Path(env["PACK_DIR"]).glob("*.tgz")}
    require(packs == pack_names(env["VERSION"]), "missing or unexpected npm tarballs")


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) and value != "0" * 64


def archives(value, version):
    payload = decode(value)
    if not isinstance(payload, dict) or payload.get("version") != version or payload.get("schema_version") != 2:
        return False
    targets = payload.get("targets")
    return isinstance(targets, dict) and targets.keys() == ARCHIVE_TARGETS and all(
        isinstance(row, dict) and digest(row.get("archive_sha256")) and digest(row.get("binary_sha256"))
        and row.get("archive") == "tirith-" + target + (".zip" if target.endswith("msvc") else ".tar.gz")
        for target, row in targets.items())


def checksums(value, expected):
    rows = [line.partition("  ") for line in value.splitlines()]
    return (len(rows) == len(expected) and {name for _, _, name in rows} == expected
            and all(digest(sha) for sha, _, _ in rows))


def checksum(value, pattern):
    sha, _, name = value.partition("  ")
    return digest(sha) and re.fullmatch(pattern, name)


def reports(version):
    # release-compatibility.py independently checks the version against the
    # workspace manifest. Bind the pack filenames to that same producer input.
    valid = version and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
    packs = pack_names(version)
    return {
        "npm-package-validation": {
            "archives": lambda v: valid and archives(v, version),
            "checksums": lambda v: valid and checksums(v, packs),
            "aarch64": lambda v: checksum(v, r"tirith-aarch64-unknown-linux-gnu\.tar\.gz/tirith-package-approval-authority"),
            "x86_64": lambda v: checksum(v, r"tirith-x86_64-unknown-linux-gnu\.tar\.gz/tirith-package-approval-authority"),
        },
        "build-deb": {"checksum": lambda v: checksum(v, r"tirith_[\w.-]+_amd64\.deb")},
        "build-rpm": {"checksum": lambda v: checksum(v, r"tirith-[\w.-]+\.x86_64\.rpm")},
    }


def collect(env):
    jobs = json.loads(env["PRODUCERS"], object_pairs_hook=unique)
    current = identity(env)
    directory = Path(env["RUNNER_TEMP"]) / "candidate"
    directory.mkdir()
    platform = outputs(jobs, "candidate-required-gates")
    validation = outputs(jobs, "release-validation")
    validation["observations"] = decode(validation.get("observations"))
    conclusions = {name: job.get("result") for name, job in jobs.items()}
    observed = dict(current, schema_version=1, source_result=env["SOURCE_RESULT"],
                    gates=conclusions, validation=validation,
                    fuzz=outputs(jobs, "candidate-fuzz-gate").get("observations"), packages={})

    source = (env["SOURCE_RESULT"] == "success" and digest(env["SOURCE_DIGEST"])
              and checksums(env["SOURCE_CHECKSUMS"], SOURCE_FILES))
    observed["source_identity"] = "passed" if source else "incomplete"
    lines = [env["SOURCE_CHECKSUMS"]] if source else []
    # A failed runtime validator does not own the package observations. Keep
    # each current record even when another producer or its sibling failed.
    complete = source
    version = outputs(jobs, "npm-package-validation").get("version")
    for name, records in reports(version).items():
        producer = outputs(jobs, name)
        actual = {key: producer.get(key) for key in current}
        status = {}
        observed["packages"][name] = dict(actual, records=status)
        for key, valid in records.items():
            value = producer.get(key)
            if not value:
                status[key] = "missing_evidence"
            elif actual != current:
                status[key] = "incomplete"
            elif not valid(value):
                status[key] = "inconclusive"
            else:
                status[key] = "passed"
                if key == "archives":
                    (directory / "release-compatibility.json").write_text(value + "\n")
                else:
                    lines.append(value)
        if conclusions.get(name) != "success" or any(s != "passed" for s in status.values()):
            complete = False

    (directory / "observations.json").write_text(json.dumps(observed, indent=2) + "\n")
    if lines:
        (directory / "checksums.txt").write_text("\n".join(lines) + "\n")
    (directory / "provenance.txt").write_text(
        "Unsigned candidate provenance only. Not release approval.\n"
        f"source_revision: {current['source_sha']}\n"
        f"source_sha256: {env['SOURCE_DIGEST'] if source else ''}\n"
        f"workflow_revision: {current['workflow_sha']}\n"
        f"run: {current['run_id']}/{current['run_attempt']}\n"
        f"performance_required: {env['PERFORMANCE_REQUIRED']}\n"
        f"required_gates_attempt: {platform.get('run_attempt', '')}\n"
        f"required_gates_artifact_id: {platform.get('artifact_id', '')}\n"
        f"required_gates_artifact_sha256: {platform.get('artifact_digest', '')}\n")
    if not complete:
        raise SystemExit("::error::missing, stale or incomplete candidate identities; rerun all candidate jobs")


def receipt(artifact, sha256):
    require(isinstance(artifact, str) and re.fullmatch(r"[1-9][0-9]{0,18}", artifact) and digest(sha256),
            "invalid artifact ID or digest")
    return artifact, sha256


def require_candidate(env):
    for gate in ("FUZZ", "REQUIRED", "VALIDATION", "NPM", "DEB", "RPM", "IDENTITIES", "RETENTION"):
        require(env[gate + "_RESULT"] == "success", gate + " did not succeed")

    current = dispatch(env)
    run, attempt = current["run_id"], current["run_attempt"]
    require_release(current, decode(env.get("RELEASE_OBSERVATIONS")))
    observations = decode(env["FUZZ_OBSERVATIONS"])
    require(isinstance(observations, dict) and observations.keys() == FUZZ_TARGETS, "incomplete fuzz matrix")
    for target, value in observations.items():
        require_leg(current, target, decode(value))

    require(env["GATES_ATTEMPT"] == attempt, "stale platform evidence")
    platform = receipt(env["GATES_ARTIFACT_ID"], env["GATES_ARTIFACT_DIGEST"])
    receipts = decode(env["GATES_ARTIFACT_RECEIPTS"])
    performance = env["PERFORMANCE_REQUIRED"]
    require(performance in ("true", "false"), "missing performance scope")
    # candidate-gates.yml: 11 native uploads, 7 probes, 2 consoles, 3
    # decisions and the index, plus 4 comparisons and ceilings when selected.
    expected = 24 + (5 if performance == "true" else 0)
    require(isinstance(receipts, list) and len(receipts) == expected and all(
        isinstance(row, dict) and row.keys() == {"artifact-id", "artifact-digest"} for row in receipts),
        "missing or unexpected platform receipts")
    prior = [receipt(row["artifact-id"], row["artifact-digest"]) for row in receipts]
    require(platform in prior and len({key for key, _ in prior}) == len({sha for _, sha in prior}) == expected,
            "unbound platform index or duplicate receipt")
    artifact, retained = receipt(env["RETAIN_ARTIFACT_ID"], env["RETAIN_ARTIFACT_DIGEST"].removeprefix("sha256:"))
    require(all(artifact != key and retained != sha256 for key, sha256 in prior), "reused identity artifact")
    expected_url = f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{run}/artifacts/{artifact}"
    require(env["RETAIN_ARTIFACT_URL"] == expected_url, "foreign candidate identity artifact")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = {"inputs": inputs, "npm": npm, "validate": validate, "collect": collect, "require": require_candidate}
    parser.add_argument("command", choices=commands)
    commands[parser.parse_args().command](os.environ)
