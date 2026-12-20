#!/usr/bin/env python3

"""Check legacy manifest files, or guard an ordinary (non-publication) Git change.

File arguments check shape and monotonicity, not authority. --git uses committed
objects and the verifier/key beside this trusted script, never a PR worktree.
Only the separate publication transaction can propose changing a pointer.
"""

from __future__ import annotations

import base64
import binascii
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple


HERE = Path(__file__).resolve().parent
PUBLIC_KEY = HERE.parents[1] / "crates/tirith/assets/keys/threatdb-verify.pub"
SPEC = importlib.util.spec_from_file_location("verify", HERE / "verify-threatdb-publication.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)

MANIFEST = "threatdb-manifest.json"
INDEX = "threatdb-index-v2.json"
BASELINE = "threatdb-baseline-v2.json"  # Release only; never a third Git pointer.
PROTECTED = {MANIFEST, INDEX, BASELINE}
MAX_POINTER = 65_536


EXPECTED_KEYS = {"version", "sha256", "size", "url", "signature"}
ASSET_URL = re.compile(
    r"https://github\.com/sheeki03/tirith/releases/download/"
    r"(?:threatdb-latest|threatdb-current)/"
    r"tirith-threatdb-[1-9][0-9]*-[1-9][0-9]*\.dat\Z"
)
LOWER_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
MAX_SAFE_SEQUENCE = VERIFY.MAX_SEQUENCE


class ManifestError(ValueError):
    """Raised when a ThreatDB manifest violates the publication contract."""


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    document: dict[str, Any] = {}
    for key, value in pairs:
        if key in document:
            raise ManifestError(f"duplicate JSON key: {key}")
        document[key] = value
    return document


def read_file(path: Path, limit: int = MAX_POINTER) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ManifestError(f"{path}: expected a bounded regular file")
    with path.open("rb") as stream:
        data = stream.read(info.st_size + 1)
    if len(data) != info.st_size:
        raise ManifestError(f"{path}: file changed while reading")
    return data


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        data = read_file(path)
    except (OSError, ManifestError) as error:
        raise ManifestError(f"{path}: unreadable manifest: {error}") from error
    return _parse_manifest(data, path)[0]


def _parse_manifest(data: bytes, path: Path | str) -> tuple[dict[str, Any], bytes]:
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=reject_duplicate_keys)
    except (UnicodeError, json.JSONDecodeError, ManifestError) as error:
        raise ManifestError(f"{path}: unreadable manifest: {error}") from error

    if not isinstance(document, dict):
        raise ManifestError(f"{path}: manifest must be a JSON object")
    if set(document) != EXPECTED_KEYS:
        raise ManifestError(
            f"{path}: keys must be exactly {sorted(EXPECTED_KEYS)}"
        )

    version = document["version"]
    if type(version) is not int or not 0 <= version <= MAX_SAFE_SEQUENCE:
        raise ManifestError(f"{path}: version must be a safe non-negative integer")

    size = document["size"]
    if type(size) is not int or not 172 <= size <= VERIFY.MAX_DB:
        raise ManifestError(f"{path}: invalid database size")

    sha256 = document["sha256"]
    if not isinstance(sha256, str) or LOWER_SHA256.fullmatch(sha256) is None:
        raise ManifestError(f"{path}: sha256 must be 64 lowercase hex characters")

    url = document["url"]
    if not isinstance(url, str) or ASSET_URL.fullmatch(url) is None:
        raise ManifestError(f"{path}: URL is outside the rolling ThreatDB release")

    signature = document["signature"]
    if not isinstance(signature, str):
        raise ManifestError(f"{path}: signature must be base64 text")
    try:
        decoded_signature = base64.b64decode(signature, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ManifestError(f"{path}: signature is not valid base64") from error
    if len(decoded_signature) != 64 or base64.b64encode(decoded_signature).decode() != signature:
        raise ManifestError(f"{path}: signature must encode 64 bytes canonically")

    return document, decoded_signature


def validate_transition(base_path: Path, candidate_path: Path) -> None:
    base = load_manifest(base_path)
    candidate = load_manifest(candidate_path)
    if candidate["version"] < base["version"]:
        raise ManifestError(
            "ThreatDB manifest version regressed "
            f"from {base['version']} to {candidate['version']}"
        )
    if candidate["version"] == base["version"] and candidate != base:
        raise ManifestError(
            f"ThreatDB manifest equivocates at version {candidate['version']}"
        )
    if candidate["version"] > base["version"]:
        if not candidate["url"].startswith(VERIFY.FALLBACK):
            raise ManifestError("Cannot publish a new generation to the sealed legacy release")
        if candidate["url"] == base["url"]:
            raise ManifestError("New generation reuses an immutable asset URL")


class Pointer(NamedTuple):
    raw: bytes
    sequence: int
    assets: list[dict[str, Any]]


def signed_pointer(name: str, data: bytes, key: bytes) -> Pointer:
    document = VERIFY.signed_document(data.decode("utf-8"), key)
    if name == MANIFEST:
        asset = VERIFY.legacy_asset(document)
        return Pointer(data, document["version"], [asset])
    if name not in (INDEX, BASELINE):
        raise ManifestError("Unknown discovery document")
    assets = VERIFY.index_assets(document)
    if "min_tirith_version" in assets[0] or assets[1].get("min_tirith_version") != "0.4.0":
        raise ManifestError("Unexpected generation compatibility floor")
    return Pointer(data, document["sequence"], assets)


def git(repo: Path, *args: str) -> bytes:
    # No replace refs, lazy fetch, external diff helpers or caller Git overrides.
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args], cwd=repo, timeout=30,
        stdin=subprocess.DEVNULL,
        env={"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1",
             "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ALLOW_PROTOCOL": "",
             "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1"},
    )


def commit_id(value: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{40}", value) or value == "0" * 40:
        raise ManifestError("Expected a full commit SHA")
    return value


def protected(path: str) -> bool:
    return any(part.casefold().rstrip(" .") in PROTECTED
               for part in path.replace("\\", "/").split("/"))


def changes(repo: Path, base: str, candidate: str) -> list[str]:
    # A rename is a deletion AND an addition. Inspect the entire delta, not a
    # path-filtered diff, and do not split legal names at embedded newlines.
    data = git(repo, "diff-tree", "-r", "-z", "--name-only", "--no-renames",
               "--no-ext-diff", "--no-textconv", "--ignore-submodules=none",
               commit_id(base), commit_id(candidate), "--")
    return [os.fsdecode(path) for path in data.split(b"\0") if path]


def _inherited_manifest(data: bytes, key: bytes) -> Pointer:
    # Only after proving the pointer unchanged may we retain a sealed release.
    # Keep its actual signed URL for the generation comparison with the index.
    document, signature = _parse_manifest(data, MANIFEST)
    del document["signature"]
    VERIFY.verify_signature(VERIFY.canonical(document), signature, key)
    sequence = document.pop("version")
    document.update(format=1, filename=document["url"].rsplit("/", 1)[1])
    return Pointer(data, sequence, [document])


def primary(repo: Path, sha: str, key: bytes, *, unchanged_from: str | None = None) -> dict[str, Pointer]:
    if unchanged_from is not None and any(protected(path) for path in changes(repo, unchanged_from, sha)):
        raise ManifestError("Discovery changes require a checked publication transaction")
    if git(repo, "cat-file", "-t", commit_id(sha)) != b"commit\n":
        raise ManifestError("Expected a commit object")
    pointers = {}
    for row in git(repo, "ls-tree", "-r", "-t", "-z", "--full-tree", sha).split(b"\0"):
        if not row:
            continue
        metadata, raw_name = row.split(b"\t", 1)
        name = os.fsdecode(raw_name)
        if not protected(name):
            continue
        mode, kind, oid = metadata.split()
        if name not in (MANIFEST, INDEX) or name in pointers or (mode, kind) != (b"100644", b"blob"):
            raise ManifestError("Noncanonical ThreatDB pointer path or mode")
        blob = oid.decode("ascii")
        if not 0 < int(git(repo, "cat-file", "-s", blob)) <= MAX_POINTER:
            raise ManifestError("Invalid ThreatDB pointer size")
        data = git(repo, "cat-file", "blob", blob)
        if name == MANIFEST and unchanged_from is not None:
            pointers[name] = _inherited_manifest(data, key)
        else:
            pointers[name] = signed_pointer(name, data, key)
    if MANIFEST not in pointers:
        raise ManifestError("Missing primary legacy manifest")
    if INDEX in pointers:
        legacy, index = pointers[MANIFEST], pointers[INDEX]
        # The unconditional v1 commit may briefly be ahead of the v2 commit.
        if index.sequence > legacy.sequence or (
            index.sequence == legacy.sequence and index.assets[0] != legacy.assets[0]
        ):
            raise ManifestError("Primary generation disagrees with the legacy manifest")
    return pointers


def ordinary_change(repo: Path, base: str, candidate: str, key: bytes) -> None:
    primary(repo, candidate, key, unchanged_from=base)


def main(arguments: list[str]) -> int:
    try:
        if len(arguments) == 3 and arguments[0] == "--git":
            ordinary_change(Path.cwd(), arguments[1], arguments[2], PUBLIC_KEY.read_bytes())
            print("Ordinary change preserves signed ThreatDB discovery")
        elif len(arguments) == 1:
            manifest = load_manifest(Path(arguments[0]))
            print(f"ThreatDB manifest v{manifest['version']} has a valid shape")
        elif len(arguments) == 2:
            validate_transition(Path(arguments[0]), Path(arguments[1]))
            print("ThreatDB manifest transition is monotonic")
        else:
            print(
                f"usage: {Path(sys.argv[0]).name} [base-manifest] candidate-manifest"
                " | --git BASE_SHA CANDIDATE_SHA",
                file=sys.stderr,
            )
            return 64
    except (ValueError, OSError, RecursionError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
