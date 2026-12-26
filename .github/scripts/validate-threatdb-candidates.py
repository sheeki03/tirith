#!/usr/bin/env python3
"""Test independently discovered ThreatDB pins; emit review evidence, never a release."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile

import threatdb_adoption as adoption
import threatdb_source_pins as pins

MAX_DB = 256 << 20
V1_HEADER = struct.Struct("<8sIQQ12I32s64s")
# Prefer Homebrew's GNU coreutils and Python over Apple's system versions.
# Never add a caller-supplied PATH or a virtualenv's bin directory.
TOOL_PATH = "/usr/bin:/bin:/usr/local/bin"
if sys.platform == "darwin":
    brew = "/opt/homebrew" if os.uname().machine == "arm64" else "/usr/local"
    TOOL_PATH = (f"{brew}/opt/coreutils/libexec/gnubin:{brew}/bin:"
                 f"{brew}/opt/python@3.11/libexec/bin:/usr/bin:/bin")
SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
MANIFEST = ROOT / ".github/threatdb-source-pins.json"
NOTICE = ROOT / "NOTICE"
FETCH = SCRIPTS / "fetch-threatdb-sources.sh"
PIN_TOOL = SCRIPTS / "threatdb_source_pins.py"
BUILD_INPUTS = (
    MANIFEST, NOTICE, FETCH, PIN_TOOL, Path(__file__).resolve(), adoption.CONFIRMED,
    SCRIPTS / "threatdb_adoption.py", SCRIPTS / "hash-threatdb-tree.py", ROOT / "Cargo.lock", ROOT / "Cargo.toml",
    ROOT / "crates/tirith/src/bin/tirith_threatdb_compile.rs",
    ROOT / "crates/tirith/src/bin/tirith_threatdb_compile/go_inventory.rs",
    ROOT / "crates/tirith/src/bin/tirith_threatdb_compile/go_review.rs",
    ROOT / "crates/tirith/assets/data/ossf_partial_records.json",
    ROOT / "crates/tirith/assets/data/shared_services.txt",
    ROOT / "crates/tirith/assets/data/withheld_package_claims.txt",
    ROOT / "crates/tirith-core/src/threatdb.rs",
    ROOT / "crates/tirith/assets/data/popular_packages.csv",
    ROOT / "crates/tirith/assets/data/web3_package_anchors.csv",
)
GIT_SOURCES = {
    "ossf_malicious_packages": ("ossf-mp", "Apache-2.0 AND CC-BY-4.0"),
    "datadog_malicious_software_packages": ("dd-mp", "Apache-2.0"),
    "ecosystems_typosquatting_dataset": ("typosquats", "CC0-1.0"),
}
FEEDS = {
    "registry_version_snapshot": ("registry-versions.json", 128 << 20),
    "feodo_tracker_ipblocklist": ("feodo.txt", 16 << 20),
    "cisa_known_exploited_vulnerabilities": ("cisa-kev.json", 64 << 20),
}
OSSF, DD, TYPO = pins.SOURCE_ORDER
POPULAR = "popular_package_comparison_index"
FEODO = "feodo_tracker_ipblocklist"
CISA = "cisa_known_exploited_vulnerabilities"
FETCH_SOURCES = {
    **{directory: key for key, (directory, _) in GIT_SOURCES.items()},
    "feodo": FEODO, "cisa-kev": CISA, "registry": "registry_version_snapshot",
    "anchors": "web3_package_anchors", "compiler": "compiler", "transaction": "transaction",
}
PREFLIGHT_STEPS = {
    "manifest", "configuration", "reuse", "required", "identity", "limits", "validate",
    "non_regular", "file_cap", "byte_cap", "active_records", "csv_records",
}
FETCH_STEPS = PREFLIGHT_STEPS | {
    "clone", "download", "revision_fetch", "checkout", "sparse", "head", "timestamp",
    "hash", "snapshot", "version", "provenance", "transfer",
}
PARSER_MINIMUM = {OSSF: 100, DD: 100, TYPO: 100, FEODO: 1, CISA: 100, POPULAR: 50}
# Public test vector: 32 bytes of 0x2a, never inherited from the caller.
TEST_KEY = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio="
INPUT_ERRORS = (OSError, ValueError, TypeError, KeyError, RecursionError,
                pins.PinError, subprocess.SubprocessError)


class Refused(ValueError):
    """Only fixed, local failure categories may go into an artifact."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def failure(report, error):
    report["status"] = "failed"
    if isinstance(error, Refused):
        report["failure"] = str(error)
    elif isinstance(error, subprocess.CalledProcessError):
        step = report.get("fetch_step")
        category = "preflight" if step in PREFLIGHT_STEPS else "command_failed"
        if error.returncode == 124 or (step == "download" and error.returncode == 28):
            category = "timeout"
        report.update(failure=category, exit_code=error.returncode)
    elif isinstance(error, subprocess.TimeoutExpired):
        report["failure"] = "timeout"
    else:
        report["failure"] = "missing_or_invalid_input"


def size(path, limit):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "invalid_file")
    return info.st_size


def digest(path, limit=1 << 20):
    size(path, limit)
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            value.update(chunk)
    return value.hexdigest()


def document(path):
    size(path, 1 << 20)
    data = pins.parse_json(path.read_bytes(), path.name)
    require(isinstance(data, dict), "invalid_document")
    return data


def run(command, work, timeout, *, stdout=subprocess.DEVNULL, **extra):
    # No caller credentials, proxy, shell startup files, ref overrides, or
    # workflow command files. Only the bounded fetch transaction may use Git HTTPS.
    env = {
        "PATH": TOOL_PATH,
        "HOME": str(work), "TMPDIR": str(work), "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_ALLOW_PROTOCOL": "https" if "THREATDB_FETCH_OUTPUT_DIR" in extra else "",
        **extra,
    }
    return subprocess.run(command, cwd=work, env=env, check=True, timeout=timeout,
                          stdin=subprocess.DEVNULL, stdout=stdout, stderr=subprocess.DEVNULL)


def proposed_notice(approved, proposed):
    size(NOTICE, 1 << 20)
    original = NOTICE.read_bytes().decode("utf-8")
    updated = original
    for key, (_, spdx) in GIT_SOURCES.items():
        pin = approved["sources"][key]
        source = f"  Source: https://github.com/{pin['repository']}\n"
        revision = source + "  Pinned revision: "
        old = revision + pin["commit"] + "\n"
        require(original.count(source) == 1 and re.search(
            re.escape(old) + r"  License: [^\n]+\(" + re.escape(spdx) + r"\)\n", original
        ), "notice_drift")
        updated = updated.replace(old, revision + proposed["sources"][key]["commit"] + "\n")
    return updated


def load_trials(candidates, result):
    try:
        approved, selected, changes = pins.load_candidates(MANIFEST, candidates)
    except pins.PinError as error:
        # PinError may include upstream text. Only translate known local errors.
        if str(error) == "candidate baseline differs from the reviewed manifest":
            raise Refused("stale_baseline") from error
        raise Refused("incomplete_discovery") from error
    result.update(pins.discovery_result(selected, changes), baseline_sha256=digest(MANIFEST))
    result["proofs"] = {}
    trials = {}
    for item in changes:
        if not item["proposed"]:
            continue
        key = item["source"]
        path = candidates / f"{key}.json"
        proof = item["comparison"]
        if "root_trees" in proof:
            trees = proof["root_trees"]
            result["proofs"][key] = {"method": "git_history", "base_tree": trees["base"],
                                     "head_tree": trees["head"], "changed_root_entries": len(trees["changes"])}
        else:
            result["proofs"][key] = {"method": "github_compare", "files_truncated": proof["files_truncated"]}
        trials[key] = (path, pins.proposed_manifest(approved, [item], selected))
    return approved, trials


def combine(candidates, work, keys):
    # Revalidate the original bundle against the still-reviewed pins after
    # the individual trials. Never merge from mutable fetch directories.
    path = work / "combined.json"
    command = ["python3", PIN_TOOL, "combine", MANIFEST, "--candidates", candidates]
    for key in keys:
        command.extend(["--source", key])
    run([*command, "--output", path], work, 15)
    return path, pins.validate_manifest(document(path))


def checkout_identity(checkout, pin, work):
    require(stat.S_ISDIR(checkout.lstat().st_mode) and
            stat.S_ISDIR((checkout / ".git").lstat().st_mode), "invalid_checkout")
    # No remote access, commit messages or filenames. Bind both object IDs and
    # the committer time to the actual checkout, not to a proposed manifest.
    git = ["git", "-C", checkout]
    origin = run([*git, "config", "--local", "--get-all", "remote.origin.url"],
                 work, 15, stdout=subprocess.PIPE).stdout
    require(origin == f"https://github.com/{pin['repository']}.git\n".encode(), "checkout_mismatch")
    # Resolve HEAD once: the tree and timestamp must describe that same commit,
    # including when this checkout is revalidated before a later trial.
    identity = run([*git, "show", "-s", "--no-notes", "--no-show-signature",
                    "--format=%H%n%T%n%ct", "HEAD", "--"], work, 15, stdout=subprocess.PIPE).stdout
    timestamp = int(pins.parse_timestamp(pin["commit_timestamp"], "checkout").timestamp())
    match = re.fullmatch(pin["commit"].encode() + rb"\n([0-9a-f]{40})\n" + f"{timestamp}\n".encode(),
                         identity)
    require(match is not None, "checkout_mismatch")
    readme = checkout / "README.md"
    return {
        "root_tree": match[1].decode("ascii"),
        "license_sha256": digest(checkout / "LICENSE"),
        "readme_sha256": digest(readme) if readme.exists() or readme.is_symlink() else None,
    }


def source_evidence(root, manifest, report):
    provenance = root / "source-provenance.json"
    data = document(provenance)
    require(type(data["schema_version"]) is int and data["schema_version"] == 2 and
            re.fullmatch(r"[0-9A-Za-z.+-]{1,80}", data["compiler_version"]),
            "invalid_provenance")
    report["source_transaction_sha256"] = digest(provenance)
    report["compiler_version"] = data["compiler_version"]
    transaction_time = pins.parse_timestamp(data["retrieved_at"], "fetch")
    report["retrieved_at"] = pins.format_timestamp(transaction_time)
    immutable = {}
    for key, (directory, spdx) in GIT_SOURCES.items():
        pin, entry = manifest["sources"][key], data[key]
        require(entry["ref"] == entry["commit"] == pin["commit"] and
                entry["commit_timestamp"] == pin["commit_timestamp"] and
                entry["pin_selected_at"] == pin["selected_at"] and entry["spdx"] == spdx and
                entry["source_url"] == f"https://github.com/{pin['repository']}.git", "pin_mismatch")
        require(re.fullmatch(r"[0-9a-f]{64}", entry["content_sha256"]) and
                entry["content_sha256"] != "0" * 64 and
                all(type(entry[k]) is int and entry[k] > 0 for k in ("files", "bytes")),
                "invalid_provenance")
        immutable[key] = {
            **{k: entry[k] for k in ("commit", "commit_timestamp", "pin_selected_at", "content_sha256", "files", "bytes")},
            **checkout_identity(root / directory, pin, root.parent),
        }
    rows = data[TYPO]["rows"]
    require(immutable[DD]["files"] == 2 and immutable[TYPO]["files"] == 1 and
            type(rows) is int and rows >= PARSER_MINIMUM[TYPO], "invalid_provenance")
    immutable[TYPO]["rows"] = rows
    report["immutable"] = immutable
    # Rolling bytes may legitimately differ on the combined refetch. Bind each
    # transaction separately; the compiler verifies the complete Git trees.
    rolling = {}
    for key, (filename, limit) in FEEDS.items():
        entry, path = data[key], root / filename
        require(type(entry["bytes"]) is int and entry["bytes"] == size(path, limit) and
                entry["sha256"] == digest(path, limit),
                "snapshot_mismatch")
        rolling[key] = {"sha256": entry["sha256"], "bytes": entry["bytes"]}
        if key in (FEODO, CISA):
            # These timestamps belong to the individual downloads, not the
            # later source transaction or registry snapshot. Never substitute either.
            completion = root / f"{filename}.download"
            size(completion, 96)
            content_sha, timestamp = completion.read_text(encoding="ascii").split()
            completed = pins.parse_timestamp(timestamp, key)
            require(content_sha == entry["sha256"] and completed <= transaction_time,
                    "download_evidence_mismatch")
            rolling[key]["retrieved_at"] = pins.format_timestamp(completed)
    registry = data["registry_version_snapshot"]
    require(registry["ossf_commit"] == immutable["ossf_malicious_packages"]["commit"] and
            type(registry["packages"]) is int and 0 <= registry["packages"] <= 2000,
            "registry_mismatch")
    rolling["registry_version_snapshot"].update(
        packages=registry["packages"], retrieved_at=pins.format_timestamp(
            pins.parse_timestamp(registry["retrieved_at"], "registry")))
    report["rolling"] = rolling
    return immutable


def parser_evidence(sources, report):
    require(isinstance(sources, dict) and sources.keys() == PARSER_MINIMUM.keys(),
            "invalid_parser_counts")
    counts = {}
    for key, floor in PARSER_MINIMUM.items():
        row = sources[key]
        accepted, rejected, details = row["accepted"], row["rejected"], row["details"]
        require(isinstance(details, dict) and all(type(n) is int and 0 <= n < 2**64
                for n in (accepted, rejected, *details.values())) and accepted >= floor,
                "invalid_parser_counts")
        counts[key] = {"accepted": accepted, "rejected": rejected}
    report["counts"] = counts
    # Report only known numeric categories. Unknown ecosystems, withdrawn
    # records and pseudo-packages are deliberate exclusions, not parse errors.
    ossf, dd, typo = (sources[key]["details"] for key in pins.SOURCE_ORDER)
    excluded = ("withdrawn", "non_malicious", "unknown_ecosystem")
    withheld = ("unsupported_ecosystem", "pseudo_package", "withheld_by_review")
    require(0 < ossf["input_records"] <= report["immutable"][OSSF]["files"] and
            ossf["unsupported_confirmed_shapes"] == ossf["snapshot_failures"] == 0 and
            counts[OSSF]["rejected"] == sum(ossf[key] for key in excluded) and
            dd["files_read"] == 2 and dd["files_rejected"] == counts[DD]["rejected"] == 0 and
            counts[TYPO]["rejected"] == sum(typo[key] for key in withheld) and
            counts[TYPO]["accepted"] + counts[TYPO]["rejected"] + typo["deduplicated"] ==
            report["immutable"][TYPO]["rows"] and
            all(counts[key]["rejected"] == 0 for key in (FEODO, CISA, POPULAR)),
            "parser_coverage_mismatch")
    report["parser_details"] = {
        OSSF: {k: ossf[k] for k in ("input_records", "reviewed_partial_records",
                                 "shared_service_indicators_withheld", *excluded)},
        DD: {"files_read": dd["files_read"]},
        TYPO: {k: typo[k] for k in (*withheld, "deduplicated")},
    }


def compiler_evidence(metadata, database, sequence, report):
    data = document(metadata)
    require(type(data["schema_version"]) is int and data["schema_version"] == 1 and
            data["compiler_version"] == report["compiler_version"] and
            data["source_transaction_sha256"] == report["source_transaction_sha256"] and
            data["registry_snapshot_sha256"] == report["rolling"]["registry_version_snapshot"]["sha256"],
            "compiler_binding_mismatch")
    report["compiler_metadata_sha256"] = digest(metadata)
    parsed = pins.parse_timestamp(data["parsed_at"], "compile")
    report["parsed_at"] = pins.format_timestamp(parsed)
    parser_evidence(data["sources"], report)
    # The compiler verifies signatures, reader round-trip and source/section
    # losses. Check the actual v1 layout and bind it to this metadata/build.
    length = size(database, MAX_DB)
    require(length > V1_HEADER.size, "incomplete_database")
    with database.open("rb") as stream:
        header = stream.read(V1_HEADER.size)
    require(len(header) == V1_HEADER.size, "incomplete_database")
    magic, version, timestamp, generation, *sections, signer, signature = V1_HEADER.unpack(header)
    offsets, counts = sections[::2], sections[1::2]
    require(magic == b"TIRITHDB" and version == 1 and generation == sequence and
            timestamp == int(parsed.timestamp()) and any(signer) and any(signature) and
            offsets[0] == V1_HEADER.size and offsets[-1] + counts[-1] == length and
            all(start + count * width <= end for start, count, width, end in
                zip(offsets, counts, (8, 8, 5, 8, 8), offsets[1:])) and
            offsets[2] + counts[2] * 5 == offsets[3], "incomplete_database")
    accepted = report["counts"]
    require(accepted[DD]["accepted"] <= counts[0] <= accepted[OSSF]["accepted"] + accepted[DD]["accepted"] and
            counts[2] >= accepted[FEODO]["accepted"] and counts[3] == accepted[TYPO]["accepted"] and
            counts[4] == accepted[POPULAR]["accepted"], "database_counts_mismatch")
    report["test_database"] = {
        "format": version, "sequence": sequence, "bytes": length, "sha256": digest(database, MAX_DB),
        "signer_sha256": signer.hex(), "packages": counts[0], "hostnames": counts[1], "ips": counts[2],
        "typosquats": counts[3], "popular": counts[4],
    }


def fetch_failure(scratch, report):
    # Never parse or expose remote stderr, Git messages, URLs or local paths.
    marker = scratch / ".fetch-step"
    report.update(fetch_source="transaction", fetch_step="fetch")
    try:
        size(marker, 96)
        source, step = marker.read_text(encoding="ascii").split()
    except (OSError, ValueError):
        return
    if source in FETCH_SOURCES and step in FETCH_STEPS:
        report.update(fetch_source=FETCH_SOURCES[source], fetch_step=step)


@contextmanager
def trial_inputs(work, cache, manifest, report):
    """Lend only qualified Git checkouts. Everything else is trial-local."""
    qualified = {}
    with tempfile.TemporaryDirectory(dir=work) as temp:
        scratch = Path(temp)
        incoming = scratch / ".verified"
        incoming.mkdir()
        root = scratch / "tirith-threatdb-sources"
        borrowed = {}
        digests = []
        try:
            for key in pins.SOURCE_ORDER:
                pin = manifest["sources"][key]
                previous = cache.pop((key, pin["commit"]), None)
                if previous is None:
                    digests.append("-")
                    continue
                # The key, directory and digest come from this process's passed
                # trials, never a caller path, proposal field or on-disk index.
                report.update(fetch_source=key, fetch_step="reuse")
                path, evidence = previous
                identity = checkout_identity(path, pin, scratch)
                require(evidence["commit_timestamp"] == pin["commit_timestamp"] and
                        evidence["pin_selected_at"] == pin["selected_at"] and
                        all(evidence[k] == v for k, v in identity.items()), "immutable_input_drift")
                path.replace(incoming / GIT_SOURCES[key][0])
                borrowed[key] = previous
                digests.append(evidence["content_sha256"])
                del report["fetch_source"], report["fetch_step"]
            report["reused_sources"] = list(borrowed)
            yield scratch, digests
            # Reached only after provenance, compile, artifact and loss checks.
            # A failed candidate must never become an input to a later trial.
            if report["trial"] != "combined":
                for key, (directory, _) in GIT_SOURCES.items():
                    if key not in borrowed:
                        evidence = report["immutable"][key]
                        path = work / f"{report['trial']}-{directory}"
                        (root / directory).replace(path)
                        qualified[key, evidence["commit"]] = path, evidence
        finally:
            # On fetch failure bash returns loans to incoming; after its atomic
            # transfer the compiler-visible tree owns them. Drop a suspect or
            # interrupted loan rather than promoting the failed trial's data.
            for key, (path, evidence) in borrowed.items():
                if key == report.get("fetch_source"):
                    continue
                directory = GIT_SOURCES[key][0]
                checkout = (root if root.is_dir() else incoming) / directory
                if checkout.is_dir() and not checkout.is_symlink():
                    checkout.replace(path)
                    cache[key, evidence["commit"]] = path, evidence
    cache.update(qualified)


def trial(work, reports, compiler, label, path, manifest, control=None, *, cache, proof=None, expected=None,
          references=None):
    report = {"schema_version": 1, "trial": label, "phase": "inputs"}
    baseline = work / "reviewed.dat"
    sequence = 1 if control is None else 2
    try:
        report["pins_sha256"] = digest(path)
        report["phase"] = "fetch"
        with trial_inputs(work, cache, manifest, report) as (scratch, digests):
            try:
                run(["/bin/bash", FETCH, "--watcher", *digests], scratch, 660,
                    THREATDB_FETCH_OUTPUT_DIR=str(scratch), THREATDB_SOURCE_PINS_FILE=str(path),
                    THREATDB_COMPILER_BIN=str(compiler))
            except subprocess.SubprocessError:
                fetch_failure(scratch, report)
                raise
            root = scratch / "tirith-threatdb-sources"
            report["phase"] = "provenance"
            actual = source_evidence(root, manifest, report)
            if control is not None:
                reviewed = control["immutable"]
                if proof and proof["method"] == "git_history":
                    require(reviewed[label]["root_tree"] == proof["base_tree"] and
                            actual[label]["root_tree"] == proof["head_tree"], "tree_proof_mismatch")
                for key in GIT_SOURCES:
                    require(actual[key]["license_sha256"] == reviewed[key]["license_sha256"],
                            "license_drift")
                    if key != label:
                        require(actual[key] == (expected or reviewed)[key], "immutable_input_drift")
            report["phase"] = "compile"
            database = baseline if control is None else scratch / "candidate.dat"
            metadata = scratch / "compiler-metadata.json"
            command = [compiler, "--ossf", root / "ossf-mp", "--datadog", root / "dd-mp",
                       "--typosquats", root / "typosquats/typosquats.csv", "--feodo", root / "feodo.txt",
                       "--cisa-kev", root / "cisa-kev.json", "--registry-snapshots", root / "registry-versions.json",
                       "--source-provenance", root / "source-provenance.json", "--compiler-metadata", metadata,
                       "--sequence", str(sequence), "--sign-key-env", "TIRITH_WATCHER_SIGNING_KEY",
                       "--output", database]
            if control is not None:
                command.extend(["--baseline-v1", baseline])
            run(command, scratch, 300, TIRITH_WATCHER_SIGNING_KEY=TEST_KEY)
            report["phase"] = "artifacts"
            compiler_evidence(metadata, database, sequence, report)
            if control is not None:
                require(report["test_database"]["signer_sha256"] == control["test_database"]["signer_sha256"],
                        "signer_changed")
                # Include parser-only feeds (e.g. KEV) absent from the v1 sections.
                require(all(row["accepted"] * 2 >= control["counts"][key]["accepted"]
                            for key, row in report["counts"].items()), "source_loss")
            if references is not None:
                # Both databases use the reviewed compiler. This decides only
                # whether a person has to look, never whether the trial passed.
                report["adoption"] = adoption.judge(baseline, database, references)
        report.update(status="passed", phase="complete")
    except INPUT_ERRORS as error:
        failure(report, error)
    pins.write_json(reports / f"{label}.json", report)
    return report


def validate(compiler, candidates, work, stage, result, references=None):
    result["phase"] = "discovery"
    approved, singles = load_trials(candidates, result)
    result["phase"] = "attribution"
    proposed_notice(approved, approved)
    if not singles:
        if result["skipped_sources"]:
            result.update(status="failed", phase="discovery", failure="unproved_sources")
        else:
            result.update(status="current", phase="complete")
        return
    result["phase"] = "tools"
    require(compiler.is_absolute() and os.access(compiler, os.X_OK), "invalid_compiler")
    run(["python3", "-I", "-c", "import sys; sys.exit(sys.version_info < (3, 11))"], work, 10)

    def inputs():
        return {**{str(path.relative_to(ROOT)): digest(path) for path in BUILD_INPUTS},
                "compiler": digest(compiler, 512 << 20),
                "discovery": digest(candidates / "result.json", pins.MAX_DOCUMENT_BYTES)}

    result["phase"] = "inputs"
    result["inputs_sha256"] = inputs()
    reports = stage / "reports"
    # In-memory only, scoped to this test-key validation. Neither the v1
    # control nor any checkout is exported to the publisher or another run.
    cache = {}
    result["phase"] = "baseline"
    control = trial(work, reports, compiler, "baseline", MANIFEST, approved, cache=cache)
    require(control["status"] == "passed", "baseline_failed")
    expected = control["immutable"].copy()
    proposed = approved["sources"].copy()
    successful = result["successful_sources"]
    result["phase"] = "independent"
    for key, (path, manifest) in singles.items():
        report = trial(work, reports, compiler, key, path, manifest, control, cache=cache, proof=result["proofs"][key])
        if report["status"] == "passed":
            successful.append(key)
            expected[key] = report["immutable"][key]
            proposed[key] = manifest["sources"][key]
        else:
            result["failed_sources"].append(key)
    require(successful, "no_valid_candidates")
    result["phase"] = "combine"
    path, combined = combine(candidates, work, successful)
    require(combined["sources"] == proposed, "combined_pins_changed")
    matched = proposed_notice(approved, combined)
    final = trial(work, reports, compiler, "combined", path, combined, control, cache=cache, expected=expected,
                  references=references)
    require(final["status"] == "passed", "combined_failed")
    proposal = pins.read_bytes(path)
    require(inputs() == result["inputs_sha256"] and hashlib.sha256(proposal).hexdigest() == final["pins_sha256"] and
            digest(MANIFEST) == result["baseline_sha256"], "inputs_changed")
    result.update(phase="complete",
                  status="partial" if result["failed_sources"] or result["skipped_sources"] else "eligible",
                  hold=final["adoption"]["hold"] if references is not None else
                  [{"reason": "not_compared", "examples": []}],
                  proposal_sources=successful, pins_sha256=final["pins_sha256"],
                  notice_sha256=hashlib.sha256(matched.encode()).hexdigest())
    result["automatic"] = result["status"] == "eligible" and result["hold"] == []
    return proposal, matched


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler", "candidates", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--references", type=Path, help="lists from threatdb_adoption.py; without them a person decides")
    args = parser.parse_args()
    output = args.output.absolute()
    try:
        require(not output.is_symlink() and (not output.exists() or not any(output.iterdir())),
                "output_not_empty")
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
            work = Path(temporary)
            stage = work / "review"
            stage.mkdir()
            result = {"schema_version": 1, "test_only": True, "changed_sources": [], "stale_sources": [],
                      "skipped_sources": [], "successful_sources": [], "failed_sources": [], "proposal_sources": []}
            revision = os.environ.get("GITHUB_SHA", "")
            if pins.HEX_COMMIT.fullmatch(revision):
                result["checkout"] = revision
            try:
                pair = validate(args.compiler, args.candidates.absolute(), work, stage, result,
                                args.references and args.references.absolute())
            except INPUT_ERRORS as error:
                failure(result, error)
                result["automatic"] = False
                pair = None
            if pair is not None:
                (stage / "pins.json").write_bytes(pair[0])
                (stage / "NOTICE").write_text(pair[1], encoding="utf-8")
            result["finished_at"] = pins.format_timestamp(datetime.now(timezone.utc))
            pins.write_json(stage / "result.json", result)
            # No fetch directories, database bytes, subprocess logs or raw API
            # metadata are in this directory. Expose the pair or neither file.
            os.replace(stage, output)
    except (OSError, Refused):
        print("Cannot stage ThreatDB validation in a fresh output directory", file=sys.stderr)
        return 2
    print("ThreatDB test-key validation:", result["status"], result.get("failure", ""))
    return 0 if result["status"] in ("current", "eligible") else 1


if __name__ == "__main__":
    sys.exit(main())
