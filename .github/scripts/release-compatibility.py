#!/usr/bin/env python3
"""Bind non-executable upgrade compatibility facts to exact release payloads."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import zipfile

# The tag-only release job runs this with the runner image's default python3
# (3.10 on ubuntu-22.04), so it must not need tomllib or hashlib.file_digest
# (both 3.11). The enforcement-check job runs its tests on that image.

ASSET = "release-compatibility.json"
ARCHIVE_CAP = 64 * 1024 * 1024
BINARY_CAP = 256 * 1024 * 1024
UNPACKED_CAP = 512 * 1024 * 1024
TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "aarch64-unknown-linux-musl",
    "aarch64-linux-android",
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
)


def source_constant(source: str, name: str) -> int:
    matches = re.findall(rf"\bconst\s+{re.escape(name)}\s*:\s*u32\s*=\s*(\d+)\s*;", source)
    if len(matches) != 1:
        raise ValueError(f"cannot uniquely bind {name} to its implementation")
    return int(matches[0])


def source_readers(source: str, name: str, constants: dict[str, int]) -> tuple[int, ...]:
    """Accept only explicit Rust slices of literals or the reviewed constants."""
    matches = re.findall(rf"\bconst\s+{re.escape(name)}\s*:\s*&\[u32\]\s*=\s*&\[([^]]*)\]\s*;", source)
    if len(matches) != 1:
        raise ValueError(f"cannot uniquely bind {name} to its implementation")
    versions = []
    for item in matches[0].strip().removesuffix(",").split(","):
        token = item.strip()
        if token in constants:
            versions.append(constants[token])
        elif re.fullmatch(r"[0-9]+", token):
            versions.append(int(token))
        else:
            raise ValueError(f"unreviewed reader declaration in {name}")
    return tuple(versions)


# Every persisted-state contract version and the implementation constants it
# covers (owned-change journal schema, control-service protocol, team record
# schema and policy semantics, shell receipt schemas). A changed constant needs
# a new reviewed contract version, never an automatically widened claim.
STATE_CONTRACTS = {
    1: {"journal": 1, "protocol": 1, "team": 1, "semantics": 1, "receipts": (3, 4), "readers": (1,)},
    2: {"journal": 1, "protocol": 1, "team": 1, "semantics": 1, "receipts": (3, 4, 5, 6), "readers": (1, 2)},
}


def workspace_version(manifest: str) -> str:
    # Same reading as the workflow's awk resolvers: the one version key in the
    # [workspace.package] table.
    table = None
    versions = []
    for line in manifest.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            table = stripped
        elif table == "[workspace.package]":
            match = re.fullmatch(r'version\s*=\s*"([^"]+)"\s*(?:#.*)?', stripped)
            if match:
                versions.append(match.group(1))
    if len(versions) != 1:
        raise ValueError("cannot uniquely read the workspace release version")
    return versions[0]


def contract(root: Path, version: str) -> dict:
    actual = workspace_version((root / "Cargo.toml").read_text())
    if version != actual or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("release version must equal the workspace release version")
    core = root / "crates/tirith-core/src"
    cli = root / "crates/tirith/src/cli"
    policy = source_constant((core / "policy_migrations.rs").read_text(), "CURRENT_SCHEMA_VERSION")
    lock = source_constant((core / "mcp_lock.rs").read_text(), "MCP_LOCK_FORMAT_VERSION")
    grants = source_constant((core / "trust_grants.rs").read_text(), "STORE_VERSION")
    state = source_constant((cli / "lifecycle_formats.rs").read_text(), "STATE_CONTRACT_VERSION")
    readers = source_readers((cli / "release_compatibility.rs").read_text(), "STATE_CONTRACT_READ_VERSIONS", {})
    team = (core / "policy_team.rs").read_text()
    receipt = (core / "execution_state/shell_receipt.rs").read_text()
    schemas = {name: source_constant(receipt, name) for name in (
        "RECEIPT_SCHEMA_VERSION", "ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION",
        "OFFLINE_RECEIPT_SCHEMA_VERSION", "OFFLINE_ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION",
    )}
    implementation = {
        "journal": source_constant((cli / "setup/change_plan.rs").read_text(), "SCHEMA"),
        "protocol": source_constant((cli / "control/lifecycle.rs").read_text(), "PROTOCOL"),
        "team": source_constant(team, "SCHEMA_VERSION"),
        "semantics": source_constant(team, "POLICY_SEMANTICS_VERSION"),
        "receipts": tuple(schemas.values()),
        "readers": readers,
    }
    if (STATE_CONTRACTS.get(state) != implementation
            or source_readers(receipt, "SHELL_RECEIPT_READ_VERSIONS", schemas) != implementation["receipts"]):
        raise ValueError("persisted state implementation changed; bump STATE_CONTRACT_VERSION and review the compatibility contract before release")
    # A changed format needs a reviewed reader/migration contract, not an
    # automatically widened claim that every intervening version is supported.
    if (policy, lock, grants) != (2, 8, 1):
        raise ValueError("format implementation changed; review the compatibility contract before release")
    return {
        "schema_version": 2,
        "version": version,
        "policy_read_versions": [1, 2],
        "mcp_lock_read_versions": [4, 5, 6, 7, 8],
        "mcp_lock_authorize_versions": [8],
        "legacy_trust_read_versions": [1],
        "scoped_grant_read_versions": [1],
        "state_contract_versions": list(readers),
    }


def member_name(name: str) -> str:
    name = name.replace("\\", "/")
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or ":" in name or not path.parts:
        raise ValueError("archive member escapes its root")
    return str(path)


def archive_identity(path: Path, target: str) -> dict:
    if not path.is_file() or path.stat().st_size > ARCHIVE_CAP:
        raise ValueError(f"missing or oversized archive for {target}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    archive_sha = digest.hexdigest()
    binary_name = "tirith.exe" if target.endswith("windows-msvc") else "tirith"
    binary = None
    names = set()
    total = 0
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) > 4096:
                raise ValueError("archive member count exceeds limit")
            for entry in entries:
                name = member_name(entry.filename)
                if name in names:
                    raise ValueError("duplicate archive member")
                names.add(name)
                total += entry.file_size
                if total > UNPACKED_CAP or entry.file_size > BINARY_CAP:
                    raise ValueError("archive expands beyond limit")
                if stat.S_ISLNK(entry.external_attr >> 16):
                    raise ValueError("archive contains a symbolic link")
                mode = stat.S_IFMT(entry.external_attr >> 16)
                if mode not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ValueError("archive contains a special file")
                if mode == stat.S_IFDIR and not entry.is_dir():
                    raise ValueError("archive member type disagrees with its name")
                if name == binary_name and not entry.is_dir():
                    binary = archive.read(entry)
    else:
        with tarfile.open(path, "r:gz") as archive:
            for count, entry in enumerate(archive, 1):
                name = member_name(entry.name)
                if count > 4096 or name in names:
                    raise ValueError("duplicate or excessive archive members")
                names.add(name)
                total += entry.size
                if total > UNPACKED_CAP or entry.size > BINARY_CAP:
                    raise ValueError("archive expands beyond limit")
                if not entry.isfile() and not entry.isdir():
                    raise ValueError("archive contains a link or special file")
                if name == binary_name and entry.isfile():
                    stream = archive.extractfile(entry)
                    assert stream is not None
                    binary = stream.read(BINARY_CAP + 1)
    if not binary or len(binary) > BINARY_CAP:
        raise ValueError(f"archive lacks a bounded root {binary_name}")
    return {"archive": path.name, "archive_sha256": archive_sha, "binary_sha256": hashlib.sha256(binary).hexdigest()}


def build(root: Path, artifacts: Path, version: str) -> dict:
    document = contract(root, version)
    document["targets"] = {}
    for target in TARGETS:
        suffix = ".zip" if target.endswith("windows-msvc") else ".tar.gz"
        document["targets"][target] = archive_identity(artifacts / f"tirith-{target}{suffix}", target)
    return document


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    document = build(args.root, args.artifacts, args.version.removeprefix("v"))
    output = args.artifacts / ASSET
    output.write_text(json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n")
    print(f"wrote {ASSET}; include it in the signed checksums payload")


if __name__ == "__main__":
    main()
