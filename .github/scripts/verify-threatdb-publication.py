#!/usr/bin/env python3
"""Verify both published discovery surfaces with only the pinned public key.

Every reference is checked before pruning. Downloads are bounded, and successful
HTTP responses are validated once; invalid signatures/schema never trigger retry.
The CLI cold-cache smoke follows this independent publication consistency check.
"""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

PRIMARY = "https://raw.githubusercontent.com/sheeki03/tirith/main/"
FALLBACK = "https://github.com/sheeki03/tirith/releases/download/threatdb-current/"
MAX_POINTER = 65_536
MAX_DB = 256 * 1024 * 1024
MAX_SEQUENCE = 9_007_199_254_740_990


class PublicationLag(ValueError):
    """A verified discovery pointer has not propagated the expected generation."""


def canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def refusal(reason):
    # Only locally authored validation reasons may be published. Other
    # exceptions can include command arguments, paths or response contents.
    error = ValueError(reason)
    error.publication_reason = reason
    return error


def failure_summary(error):
    summary = type(error).__name__
    if isinstance(error, subprocess.CalledProcessError) and type(error.returncode) is int:
        summary += f" (exit {error.returncode})"
    if reason := getattr(error, "publication_reason", None):
        summary += f": {reason}"
    return summary


def require(condition, message):
    if not condition:
        raise refusal(message)


def object_document(data):
    def unique(pairs):
        result = {}
        for name, value in pairs:
            require(name not in result, "duplicate JSON key")
            result[name] = value
        return result
    def constant(_value):
        raise refusal("non-finite JSON number")
    result = json.loads(data, object_pairs_hook=unique, parse_constant=constant)
    require(type(result) is dict, "published document must be an object")
    return result


def integer(value, maximum, label):
    require(type(value) is int and 0 <= value <= maximum, label + " must be a bounded integer")
    return value


def verify_signature(payload, signature, key):
    if len(key) != 32 or len(signature) != 64:
        raise refusal("invalid Ed25519 key/signature length")
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "key.der").write_bytes(bytes.fromhex("302a300506032b6570032100") + key)
        (root / "payload").write_bytes(payload)
        (root / "signature").write_bytes(signature)
        result = subprocess.run([
            "openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
            "-inkey", str(root / "key.der"), "-rawin", "-in", str(root / "payload"),
            "-sigfile", str(root / "signature"),
        ], capture_output=True, timeout=30)
        if result.returncode:
            raise refusal("Ed25519 signature verification failed")


def signed_document(data, key):
    document = object_document(data)
    encoded = document.pop("signature", None)
    require(type(encoded) is str, "missing or invalid signature")
    signature = base64.b64decode(encoded, validate=True)
    verify_signature(canonical(document), signature, key)
    return document


def fetch(url, limit):
    # URLs are fixed discovery locations or validated same-release filenames.
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "response"
        subprocess.run([
            "curl", "-sSfL", "--proto", "=https", "--proto-redir", "=https",
            "--connect-timeout", "15", "--max-time", "120", "--max-filesize", str(limit),
            "--retry", "2", "--retry-connrefused", "--retry-max-time", "240",
            url, "-o", str(output),
        ], check=True, timeout=260, stderr=subprocess.DEVNULL)
        data = output.read_bytes()
        if len(data) > limit:
            raise refusal("published response exceeds byte cap")
        return data


def asset_declaration(asset, format_version):
    require(type(asset) is dict, "published asset must be an object")
    required = {"filename", "format", "sha256", "size", "url"}
    require(required <= set(asset) <= required | {"min_tirith_version"}, "published asset has wrong schema")
    require(type(asset["format"]) is int and asset["format"] == format_version,
            "published asset format has wrong schema")
    if "min_tirith_version" in asset:
        require(type(asset["min_tirith_version"]) is str and 0 < len(asset["min_tirith_version"]) <= 128,
                "published minimum client version has wrong schema")
    url, size, digest = asset["url"], asset["size"], asset["sha256"]
    if type(size) is not int or not 172 <= size <= MAX_DB:
        raise refusal("invalid published asset size")
    if type(digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise refusal("invalid published asset digest")
    prefix = "tirith-threatdb-" + ("v2-" if format_version == 2 else "")
    match = re.fullmatch(re.escape(prefix) + r"([1-9][0-9]*-[1-9][0-9]*)\.dat", asset["filename"]) if type(asset["filename"]) is str else None
    if type(url) is not str or not match or url != FALLBACK + asset["filename"]:
        raise refusal("asset is outside the expected immutable publication namespace")
    return match[1]


def legacy_asset(manifest):
    require(set(manifest) == {"sha256", "size", "url", "version"}, "legacy pointer has wrong schema")
    integer(manifest["version"], MAX_SEQUENCE, "legacy sequence")
    require(type(manifest["url"]) is str, "legacy asset URL must be text")
    asset = {name: manifest[name] for name in ("sha256", "size", "url")}
    asset.update(filename=manifest["url"][len(FALLBACK):], format=1)
    asset_declaration(asset, 1)
    return asset


def index_assets(index):
    require(set(index) == {"assets", "manifest_version", "sequence"} and
            type(index["manifest_version"]) is int and index["manifest_version"] == 2,
            "v2 pointer has wrong schema")
    integer(index["sequence"], MAX_SEQUENCE, "v2 sequence")
    assets = index["assets"]
    require(type(assets) is list and len(assets) == 2 and all(type(row) is dict for row in assets),
            "published index is not a complete generation")
    require(all(type(row.get("format")) is int for row in assets) and
            sorted(row["format"] for row in assets) == [1, 2], "published index is not a complete generation")
    generations = {asset_declaration(row, row["format"]) for row in assets}
    require(len(generations) == 1, "published index mixes immutable run generations")
    return sorted(assets, key=lambda row: row["format"])


def validate_asset(asset, sequence, key, download):
    asset_declaration(asset, asset["format"])
    url, size, digest = asset["url"], asset["size"], asset["sha256"]
    data = download(url, MAX_DB)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise refusal("published asset size/digest mismatch")
    if data[:8] != b"TIRITHDB" or int.from_bytes(data[20:28], "little") != sequence:
        raise refusal("published database identity/sequence mismatch")
    format_version = int.from_bytes(data[8:12], "little")
    if format_version != asset["format"] or data[76:108] != hashlib.sha256(key).digest():
        raise refusal("published database format mismatch")
    verify_signature(data[:108] + data[172:], data[108:172], key)
    return {"url": url, "sha256": digest, "format": format_version, "sequence": sequence}


def verify_cold_client(health, directory, asset, sequence, key, read_file):
    # A legacy fallback can have both the same sequence and verified source
    # evidence. Bind the reader's actual path and bytes to the intended format.
    v2 = asset["format"] == 2
    path = directory / ("tirith-threatdb-v2.dat" if v2 else "tirith-threatdb.dat")
    require(health.get("installed") is True and health.get("path") == str(path) and
            health.get("signature_valid") is True and health.get("error") is None and
            health.get("build_sequence") == sequence, "unexpected cold-client installation")
    if v2:
        freshness = health.get("freshness")
        require(type(freshness) is dict and
                freshness.get("source_evidence") == "signature_verified_for_installed_database" and
                type(freshness.get("sources")) is list and freshness["sources"] and
                all(type(row) is dict for row in freshness["sources"]),
                "missing cold-client signed source evidence")
    validate_asset(asset, sequence, key, lambda _url, cap: read_file(path, cap))


def public_index(url):
    # Only an explicit public 404 confirms retirement. Keep a bounded 200 body
    # from this same request so that a cache hit can be authenticated.
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "index"
        status = subprocess.check_output([
            "curl", "-sSL", "--proto", "=https", "--proto-redir", "=https",
            "--connect-timeout", "15", "--max-time", "45", "--max-filesize", str(MAX_POINTER),
            "--retry", "2", "--retry-connrefused", "--retry-max-time", "45",
            "--output", str(output), "--write-out", "%{http_code}", url,
        ], timeout=95, stderr=subprocess.DEVNULL)
        if status != b"200":
            return status, None
        with output.open("rb") as response:
            return status, response.read(MAX_POINTER + 1)


def verify_retirement(sequence, key, previous_directory, probe):
    # Capture required identical signed indexes on both surfaces. An older
    # retained baseline is not evidence that its index was live on either one.
    retired = None
    for label, prefix in [("primary", PRIMARY), ("fallback", FALLBACK)]:
        status, data = probe(prefix + "threatdb-index-v2.json")
        if status == b"404":
            continue
        code = status.decode("ascii") if re.fullmatch(rb"[0-9]{3}", status) else "unknown"
        require(status == b"200" and previous_directory is not None,
                f"{label} v2 retirement is not confirmed by a public 404 (HTTP {code})")
        if retired is None:
            path = previous_directory / "threatdb-index-v2.json"
            require(path.is_file(), "unexpected public v2 index without a prior discovery pointer")
            with path.open("rb") as previous:
                retired = previous.read(MAX_POINTER + 1)
            require(len(retired) <= MAX_POINTER, "previous v2 index exceeds byte cap")
            index = signed_document(retired, key)
            index_assets(index)
            require(index["sequence"] < sequence, "retiring index is not an earlier generation")
        require(data == retired, label + " v2 index differs from the retired discovery pointer")
    # Never let a cached primary hide a failed or conflicting fallback.
    if retired is not None:
        raise PublicationLag("the retired v2 index is still publicly visible")


def verify_publication(sequence, v2_enabled, key, download=fetch, *, expected_directory=None,
                       previous_directory=None, probe=public_index):
    integer(sequence, MAX_SEQUENCE, "expected sequence")
    require(type(v2_enabled) is bool, "v2 mode must be boolean")
    # Validate every signed pointer's complete declaration before classifying
    # propagation lag. An earlier primary must not hide an invalid fallback.
    surfaces = []
    identities = {}
    lag = False
    for label, prefix in [("primary", PRIMARY), ("fallback", FALLBACK)]:
        manifest_bytes = download(prefix + "threatdb-manifest.json", MAX_POINTER)
        manifest = signed_document(manifest_bytes, key)
        legacy = legacy_asset(manifest)
        if expected_directory is not None and manifest["version"] == sequence:
            require(manifest_bytes == (expected_directory / "threatdb-manifest.json").read_bytes(),
                    label + " manifest differs from the checked commit")
        documents = [("legacy", manifest["version"], manifest)]
        index, assets = None, []
        if v2_enabled:
            index_bytes = download(prefix + "threatdb-index-v2.json", MAX_POINTER)
            index = signed_document(index_bytes, key)
            assets = index_assets(index)
            if expected_directory is not None and index["sequence"] == sequence:
                require(index_bytes == (expected_directory / "threatdb-index-v2.json").read_bytes(),
                        label + " index differs from the checked commit")
            documents.append(("v2", index["sequence"], index))
            if index["sequence"] == manifest["version"]:
                require(all(legacy[name] == assets[0][name] for name in legacy),
                        "legacy and v2 pointers disagree at the same sequence")
        for kind, observed, document in documents:
            require(observed <= sequence, label + " pointer exposes an unexpected future generation")
            identity = canonical(document)
            previous = identities.setdefault((kind, observed), identity)
            require(previous == identity, "primary and fallback pointers equivocate at the same sequence")
            lag |= observed < sequence
        surfaces.append((label, legacy, index, assets))
    retiring = expected_directory is not None and not v2_enabled
    if retiring:
        verify_retirement(sequence, key, previous_directory, probe)
    if lag:
        raise PublicationLag("a verified discovery pointer still exposes an earlier generation")
    checked = []
    for label, legacy, index, assets in surfaces:
        checked.append({"surface": label, **validate_asset(legacy, sequence, key, download)})
        if v2_enabled:
            for asset in assets:
                checked.append({"surface": label, **validate_asset(asset, sequence, key, download)})
            generation = asset_declaration(assets[0], 1)
            integrity = signed_document(download(FALLBACK + f"threatdb-source-integrity-{generation}.json", 1024 * 1024), key)
            provenance = object_document(download(FALLBACK + f"threatdb-source-provenance-{generation}.json", 1024 * 1024))
            require(type(provenance.get("schema_version")) is int and provenance["schema_version"] == 2 and
                    type(provenance.get("compiler_parse")) is dict and
                    type(provenance["compiler_parse"].get("schema_version")) is int and
                    provenance["compiler_parse"]["schema_version"] == 1, "unsupported source provenance schema")
            compiler = provenance.pop("compiler_parse")
            provenance.pop("integrity_bindings")
            expected = {"sequence", "manifest_version", "source_transaction_sha256", "registry_snapshot_sha256",
                        "compiler_metadata_sha256", "v1_filename", "v1_sha256", "v2_filename", "v2_sha256"}
            require(set(integrity) == expected, "published source evidence has wrong schema")
            require(all(type(integrity[name]) is str and re.fullmatch(r"[0-9a-f]{64}", integrity[name])
                        for name in expected if name.endswith("_sha256")), "published source evidence has invalid digest fields")
            if integer(integrity["sequence"], MAX_SEQUENCE, "source evidence sequence") != sequence or type(integrity["manifest_version"]) is not int or integrity["manifest_version"] != 1:
                raise refusal("published source evidence generation mismatch")
            if hashlib.sha256(canonical(provenance) + b"\n").hexdigest() != integrity["source_transaction_sha256"] or hashlib.sha256(canonical(compiler)).hexdigest() != integrity["compiler_metadata_sha256"]:
                raise refusal("published provenance integrity mismatch")
            for asset in assets:
                if integrity[f"v{asset['format']}_sha256"] != asset["sha256"] or integrity[f"v{asset['format']}_filename"] != asset["filename"]:
                    raise refusal("source evidence does not bind published generation")
    report = {"schema_version": 1, "status": "verified", "sequence": sequence, "checked": checked}
    if retiring:
        report["v2_retired"] = True
    return report


def verify_with_propagation_retry(sequence, v2_enabled, key, download=fetch, sleep=time.sleep,
                                  *, expected_directory=None, previous_directory=None, probe=public_index):
    # Raw GitHub discovery responses advertise a five-minute cache lifetime.
    # Allow that cache to expire, but only for authenticated older pointers.
    retry_delays = (10, 20, 30, 60, 120, 120)
    for attempt in range(len(retry_delays) + 1):
        try:
            return verify_publication(sequence, v2_enabled, key, download, expected_directory=expected_directory,
                                      previous_directory=previous_directory, probe=probe)
        except PublicationLag:
            if attempt == len(retry_delays):
                raise
            sleep(retry_delays[attempt])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sequence", type=int, required=True)
    parser.add_argument("--v2", choices=["true", "false"], required=True)
    parser.add_argument("--verify-key", type=Path, required=True)
    parser.add_argument("--expected-directory", type=Path,
                        help="Require exact checked pointer bytes and, when disabled, public v2 retirement")
    parser.add_argument("--previous-directory", type=Path,
                        help="Allow propagation lag only for the exact signed index captured before retirement")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        report = verify_with_propagation_retry(args.sequence, args.v2 == "true", args.verify_key.read_bytes(),
                                               expected_directory=args.expected_directory,
                                               previous_directory=args.previous_directory)
        code = 0
    except (ValueError, OSError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as error:
        category = ("propagation_timeout" if isinstance(error, PublicationLag) else
                    "transport_or_verifier_failure" if isinstance(error, (OSError, subprocess.SubprocessError)) else
                    "invalid_publication")
        report = {"schema_version": 1, "status": "refused", "sequence": args.sequence,
                  "failure_class": category, "error": failure_summary(error)[:2048]}
        code = 1
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
