#!/usr/bin/env python3
"""Read-only CI-05 / DEP-01 probes. Python 3.11+, no third-party modules.

The sole review register is a standalone comment per ignored ID in deny.toml's
[advisories] section: # RUSTSEC-YYYY-NNNN review-by: YYYY-MM-DD; reason: text
The deadline is inclusive, in UTC. The comments never grant an exception.
"""

import argparse
from datetime import date, datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import zlib


ROOT = Path(__file__).resolve().parents[2]
LOCKS = ("Cargo.lock", "fuzz/Cargo.lock")
# The evidence verifier is a detached build tool. Only the deny lane reads its lock.
VERIFIER_LOCK = "tools/qualification/rust/Cargo.lock"
FLOORS = {"historical": "1.83.0", "msrv": "1.89.0"}
PACKAGE_TOOLCHAIN = "1.97.0"
# The workflow and both candidate locks still belong to the dispatch SHA.
# This separate input identifies exactly what the historical compiler builds.
HISTORICAL = {
    "source_sha": "3a1a806ce4f20f824f6dccdb0898b8f8345ad39c",
    "locks": {
        "Cargo.lock": {"path": "historical.workspace.Cargo.lock",
                       "sha256": "c530f7189a5c690b843121961fe4c56707854d877a9b8f621b7162422468bdb4"},
        "fuzz/Cargo.lock": {"path": "historical.fuzz.Cargo.lock",
                            "sha256": "923a25c73afdc18c67106a7d2fda7bc325db744c48a9364fa85cd78aa1ac9032"},
    },
    "exclusions": [
        {"case_id": "candidate-locked", "status": "unsupported", "reason": "candidate requires Rust 1.89.0"},
        *({"case_id": case, "status": "unsupported", "reason": "fresh resolution can require edition2024"}
          for case in ("published-fresh", "historical-packaged-fresh", "candidate-packaged-fresh")),
    ],
}
COMMAND_TIMEOUT = 15 * 60
PUBLISHED_CORE = "0.5.0"  # Released comparator, independent of the proposed workspace version.
# Reviewed crates.io archives, independent of the resolution under test.
PUBLISHED_CORE_SHA256 = "33e6cfda23d53374360495a87d28658d9a4c8c69a335f8ab61f4a4c3f1e91064"
PUBLISHED_CLI_SHA256 = "fdc0cae9ccc41c3b672e82926b7a915e4ffe64b4b3afc8f4cba0d18cee2a8fad"
PUBLISHED_CLI_LOCK_SHA256 = "377b57ec9bcfaaf7cdb2e853bdade41343c0fa23d80a4db27676d390d8e6f633"
CLI_BINARIES = ("tirith", "tirith-threatdb-compile", "tirith-package-approval-authority")
LIBRARY_CHECK = ["check", "--locked", "--lib", "--message-format=json", "--quiet"]
API_BIN = "tirith-graph-consumer"
API_TYPES = {"published": ("chrono", "serde_yaml"), "proposed": ("jiff", "yaml_serde")}
API_TYPE_NAMES = ("chrono", "jiff", "serde_yaml", "yaml_serde")
MAX_LOG = 4 << 20
MAX_LOCK = 2 << 20
MAX_CRATE = 64 << 20
MAX_UNPACKED = 128 << 20
MAX_MEMBERS = 8192
CRATES_IO = "https://github.com/rust-lang/crates.io-index"
CANDIDATE = "https://tirith-candidate.invalid/index"  # Identity only; replaced by a directory source.
ADVISORY = r"RUSTSEC-[0-9]{4}-[0-9]{4}"
REVIEW = re.compile(rf"# ({ADVISORY}) review-by: ([0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}); reason: (\S.*)")

# Keep the locked baseline, fresh consumers and release compiler separate. In
# particular, --all-targets means Cargo targets on the recorded native host.
WORKSPACE_CHECKS = {
    "workspace-default": "check --locked --workspace",
    "workspace-all": "check --locked --workspace --all-targets --all-features",
}
COMMANDS = {
    "deny": {
        "workspace": "deny --locked --workspace --manifest-path Cargo.toml --config deny.toml check",
        "fuzz": "deny --locked --workspace --manifest-path fuzz/Cargo.toml --config deny.toml check",
        "verifier": "deny --locked --workspace --manifest-path tools/qualification/rust/Cargo.toml --config deny.toml check",
    },
    "historical": WORKSPACE_CHECKS,
    "msrv": WORKSPACE_CHECKS,
    "development": {"clippy": "clippy --locked --workspace --all-targets -- -D warnings"},
    "release": {
        "cli": "build --release --locked --bins --package tirith",
        "core-package": "package --locked --package tirith-core",
    },
    "fuzz": {"compile-bins": "check --locked --manifest-path fuzz/Cargo.toml --workspace --bins"},
}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ignored(text, name):
    try:
        advisories = tomllib.loads(text).get("advisories")
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"{name}: {error}") from error
    values = advisories.get("ignore") if isinstance(advisories, dict) else None
    if not isinstance(values, list):
        raise ValueError(f"{name}: expected [advisories].ignore array")
    ids = set()
    for value in values:
        if not isinstance(value, str) or not re.fullmatch(ADVISORY, value):
            raise ValueError(f"{name}: invalid RustSec ID")
        if value in ids:
            raise ValueError(f"{name}: duplicate {value}")
        ids.add(value)
    return ids


def reviews(text, active, today):
    notes, errors = {}, []
    in_advisories = False
    lines = text.split("\n")
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if line.startswith("["):
            try:
                advisory_header = tomllib.loads(line) == {"advisories": {}}
                if advisory_header != in_advisories:
                    # A table-looking line inside a multiline value cannot
                    # change sections: the prefix would be unfinished.
                    tomllib.loads("\n".join(lines[:number]))
            except tomllib.TOMLDecodeError:
                continue
            in_advisories = advisory_header
        if not (in_advisories and line.startswith("#") and "review-by:" in line):
            continue
        match = REVIEW.fullmatch(line)
        if not match:
            errors.append(f"malformed review at deny.toml:{number}")
            continue
        advisory, deadline, reason = match.groups()
        lines[number - 1] = ""
        if advisory in notes:
            errors.append(f"duplicate review for {advisory}")
        notes[advisory] = {"review_by": deadline, "reason": reason}
        if advisory not in active:
            errors.append(f"obsolete review for {advisory}")
        try:
            if date.fromisoformat(deadline) < today:
                errors.append(f"expired review for {advisory}")
        except ValueError:
            errors.append(f"invalid review date for {advisory}")
    # Removing comments cannot change a TOML value. A note embedded in a
    # multiline string is data, not a review, even if it starts in column one.
    if notes and tomllib.loads("\n".join(lines)) != tomllib.loads(text):
        errors.append("review embedded in a TOML value")
    missing = sorted(active - notes.keys())
    evidence = {"as_of_utc": today.isoformat(), "reviews": notes, "missing": missing, "errors": errors}
    if errors:
        return "failed", errors[0], evidence
    if missing:
        return "incomplete", f"missing dated review for {', '.join(missing)}", evidence
    return "passed", f"{len(notes)} active exceptions have current reviews", evidence


def policy_checks(deny, audit, today):
    try:
        left = ignored(deny, "deny.toml")
        right = ignored(audit, ".cargo/audit.toml")
    except ValueError as error:
        yield "parity", "failed", str(error), {"error": str(error)}
        yield "reviews", "incomplete", "invalid exception inventory", None
        return
    delta = {"deny_only": sorted(left - right), "audit_only": sorted(right - left)}
    if left != right:
        yield "parity", "failed", "RustSec ignore lists differ", delta
    else:
        yield "parity", "passed", f"{len(left)} matching RustSec IDs", {"ids": sorted(left)}
    yield "reviews", *reviews(deny, left | right, today)


def policy_observations(root, index):
    texts, problems = {}, []
    hashes = index["policy_sha256"] = {}
    for key, name in (("deny", "deny.toml"), ("audit", ".cargo/audit.toml")):
        try:
            raw = (root / name).read_bytes()
        except OSError as error:
            problems.append(f"cannot read {name}: {error.strerror}")
            continue
        hashes[key] = hashlib.sha256(raw).hexdigest()
        try:
            texts[key] = raw.decode("utf-8")
        except UnicodeDecodeError:
            problems.append(f"{name}: invalid UTF-8")
    if problems:
        reason = "; ".join(problems)
        if len(hashes) < 2:
            yield "parity", "missing_evidence", reason, None
        else:
            yield "parity", "failed", reason, {"error": reason}
        yield "reviews", "incomplete", "unavailable exception inventory", None
        return
    yield from policy_checks(texts["deny"], texts["audit"], datetime.now(timezone.utc).date())


def bounded_file(path, limit):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or getattr(info, "st_reparse_tag", 0)
            or not 0 < info.st_size <= limit):
        raise ValueError("unsafe or oversized consumer evidence file")
    return path


class CrateStream:
    """Bound expanded bytes before tarfile can allocate for a member or extended header."""

    def __init__(self, stream):
        self.stream = stream
        self.remaining = MAX_UNPACKED

    def read(self, size):
        chunk = self.stream.read(min(size, self.remaining + 1))
        self.remaining -= len(chunk)
        if self.remaining < 0:
            raise ValueError("expanded package exceeds limit")
        return chunk


def crate_members(archive, name, version):
    prefix = f"{name}-{version}"
    seen = set()
    try:
        with gzip.open(bounded_file(archive, MAX_CRATE), "rb") as compressed:
            stream = CrateStream(compressed)
            with tarfile.open(fileobj=stream, mode="r|") as package:
                for member in package:
                    path = Path(member.name)
                    if (len(seen) >= MAX_MEMBERS or not member.isfile() or member.issparse()
                            or not 0 <= member.size <= MAX_UNPACKED or len(path.parts) < 2
                            or path.parts[0] != prefix or ".." in path.parts or "\\" in member.name
                            or path.as_posix() != member.name or path in seen):
                        raise ValueError("unexpected package member")
                    seen.add(path)
                    with package.extractfile(member) as source:
                        yield path.relative_to(prefix), source
            # Also charge trailing compressed data and check the gzip trailer.
            while stream.read(65536):
                pass
    except (EOFError, gzip.BadGzipFile, tarfile.TarError, zlib.error, OverflowError, RecursionError) as error:
        raise ValueError("invalid package archive") from error


def stage_package(archive, project, version):
    """Use only cargo package's normalized archive, never a checkout or path dependency."""
    destination = project / "vendor" / f"tirith-core-{version}"
    files = {}
    for relative, source in crate_members(archive, "tirith-core", version):
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            shutil.copyfileobj(source, output)
        files[relative.as_posix()] = sha256(target)
    if "Cargo.toml" not in files:
        raise ValueError("package lacks a normalized manifest")
    with bounded_file(destination / "Cargo.toml", MAX_LOCK).open("rb") as manifest:
        document = tomllib.load(manifest)
    package, features = document.get("package"), document.get("features")
    if (not isinstance(package, dict) or package.get("name") != "tirith-core" or package.get("version") != version
            or not isinstance(features, dict) or features.get("default") != []):
        raise ValueError("wrong normalized core package or default features")
    checksum = sha256(archive)
    with (destination / ".cargo-checksum.json").open("x") as output:
        json.dump({"files": files, "package": checksum}, output)
    # Replace only the private registry. Its transitive dependencies must still
    # resolve from the real crates.io index, not a vendor copy of the repo lock.
    (project / ".cargo").mkdir(exist_ok=True)
    (project / ".cargo/config.toml").write_text(
        f'[registries.candidate]\nindex = "{CANDIDATE}"\n'
        f'[source.candidate]\nregistry = "{CANDIDATE}"\nreplace-with = "staged"\n'
        '[source.staged]\ndirectory = "vendor"\n'
    )
    return checksum


def stage_cli_core(archive, project, version):
    checksum = stage_package(archive, project, version)
    # Preserve Cargo's normalized CLI manifest byte for byte. The override must
    # resolve as a checksummed package in the private registry, not a path.
    with (project / ".cargo/config.toml").open("a") as config:
        config.write(f'[patch.crates-io]\ntirith-core = {{ registry = "candidate", version = "={version}" }}\n')
    return checksum


def cli_package(archive, version, project=None):
    """Inspect the normalized CLI. Only the producer materializes files, never its lock."""
    metadata = {}
    has_build = False
    for relative, source in crate_members(archive, "tirith", version):
        name = relative.as_posix()
        if name == "build.rs":
            has_build = True
        if name in (".cargo/config", ".cargo/config.toml"):
            raise ValueError("unexpected packaged Cargo configuration")
        if name in ("Cargo.toml", "Cargo.lock"):
            metadata[name] = source.read(MAX_LOCK + 1)
            if len(metadata[name]) > MAX_LOCK:
                raise ValueError("oversized packaged manifest or lock")
        if project is not None and name != "Cargo.lock":
            target = project / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as output:
                if name in metadata:
                    output.write(metadata[name])
                else:
                    shutil.copyfileobj(source, output)
    manifest = tomllib.loads(metadata.get("Cargo.toml", b"").decode())
    package = manifest.get("package")
    dependencies = manifest.get("dependencies")
    features = manifest.get("features")
    # Since 0.5.3 the CLI names its library exactly. The published 0.5.0 used a caret.
    exact = version if version == PUBLISHED_CORE else "=" + version
    if (not isinstance(package, dict) or package.get("name") != "tirith" or package.get("version") != version
            or "workspace" in package or any(key in manifest for key in ("workspace", "patch", "replace"))
            or not isinstance(dependencies, dict) or dependencies.get("tirith-core") != {"version": exact}
            or not isinstance(features, dict) or features.get("default") != [] or not metadata.get("Cargo.lock")):
        raise ValueError("wrong normalized CLI package, core dependency or default features")
    if (has_build and package.get("build") != "build.rs") or (
            not has_build and package.get("build", False) is not False):
        raise ValueError("CLI build script does not match the normalized archive")
    return metadata["Cargo.lock"], has_build


def consumer(project, version, archive=None):
    (project / "src").mkdir(parents=True)
    checksum = stage_package(archive, project, version) if archive else None
    registry = ', registry = "candidate"' if archive else ''
    (project / "Cargo.toml").write_text(
        '[package]\nname = "downstream"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n'
        f'[dependencies]\ntirith-core = {{ version = "={version}"{registry} }}\n'
    )
    (project / "src/lib.rs").write_text("pub use tirith_core;\n")
    return checksum


def api_graph(root):
    """Select from the subject manifest, never the runner's compiler or environment."""
    with bounded_file(root / "Cargo.toml", MAX_LOCK).open("rb") as manifest:
        workspace = tomllib.load(manifest).get("workspace", {})
    if not isinstance(workspace, dict):
        raise ValueError("missing workspace API declarations")
    package, dependencies = workspace.get("package"), workspace.get("dependencies")
    if not isinstance(package, dict) or not isinstance(dependencies, dict):
        raise ValueError("missing workspace API declarations")
    types = {}
    for alias, spec in dependencies.items():
        name = spec.get("package", alias) if isinstance(spec, dict) else alias
        if alias in API_TYPE_NAMES or name in API_TYPE_NAMES:
            types[alias] = name
    if package.get("rust-version") == FLOORS["msrv"] and types == {"jiff": "jiff", "serde_yaml": "yaml_serde"}:
        return "proposed"
    raise ValueError("ambiguous or unsupported workspace API graph")


def api_marker(graph):
    clock, yaml = API_TYPES[graph]
    return f"TIRITH_CONSUMER graph={graph} clock={clock} yaml={yaml} legacy_deadlines=2"


def api_features(graph):
    return {"tirith-core": ["default"], API_BIN: ["published"] if graph == "published" else []}


def api_commands(graph, toolchain):
    if graph not in API_TYPES or toolchain != FLOORS["msrv"]:
        raise ValueError("unsupported API graph or compiler")
    prefix = ["cargo", "+" + toolchain]
    features = ["--features", "published"] if graph == "published" else []
    # Resolve the new root against a copy of the archived lock. Unlike
    # generate-lockfile, tree preserves usable pins and fetches the host graph.
    return [[*prefix, "tree", "--depth", "0", "--quiet", *features],
            [*prefix, "run", "--locked", "--offline", "--bin", API_BIN, "--message-format=json", "--quiet", *features]]


def api_consumer(project, version, graph, source, archive=None):
    if (graph not in API_TYPES or (graph == "published") != (archive is None)
            or (graph == "published" and version != PUBLISHED_CORE)):
        raise ValueError("wrong API archive selection")
    (project / "src").mkdir(parents=True)
    checksum = PUBLISHED_CORE_SHA256 if archive is None else stage_package(archive, project, version)
    if (checksum == PUBLISHED_CORE_SHA256) != (graph == "published"):
        raise ValueError("stale API core archive")
    registry = '' if archive is None else ', registry = "candidate"'
    if graph == "proposed":
        floor, features = FLOORS["msrv"], ""
        dependencies = ('jiff = { version = "0.2.35", default-features = false, features = ["std", "serde"] }\n'
                        'yaml_serde = "0.10.7"\nserde_json = "1.0.157"\n')
    else:
        floor, features = "1.83", "[features]\npublished = []\n"
        dependencies = 'chrono = { version = "0.4", features = ["serde"] }\nserde_yaml = "0.9"\nserde_json = "1"\n'
    (project / "Cargo.toml").write_text(
        f'[package]\nname = "{API_BIN}"\nversion = "0.0.0"\nedition = "2021"\nrust-version = "{floor}"\n'
        f'{features}[dependencies]\ntirith-core = {{ version = "={version}"{registry} }}\n'
        f'{dependencies}tempfile = "3"\n'
    )
    shutil.copyfile(bounded_file(source, MAX_LOCK), project / "src/main.rs")
    return checksum


def lock_packages(lock):
    with lock.open("rb") as stream:
        packages = tomllib.load(stream).get("package")
    if not isinstance(packages, list) or not packages:
        raise ValueError(f"{lock.name}: expected a nonempty package array")
    for package in packages:
        if not isinstance(package, dict) or not all(
                isinstance(package.get(key), str) and package[key] for key in ("name", "version")):
            raise ValueError(f"{lock.name}: each package needs a name and version")
    return packages


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) and value != "0" * 64


def registry_core(packages, version, source, checksum):
    cores = [p for p in packages if p["name"] == "tirith-core"]
    if len(cores) != 1 or cores[0].get("source") != source or cores[0]["version"] != version:
        raise ValueError("unexpected tirith-core source or version in consumer lock")
    if not digest(checksum) or cores[0].get("checksum") != checksum:
        raise ValueError("tirith-core checksum missing or different from expected archive")
    return {"source": source, "version": version, "checksum": checksum}


def registry_identity(lock, version, checksum):
    packages = lock_packages(lock)
    source = "registry+" + (CANDIDATE if checksum is not None else CRATES_IO)
    core = registry_core(packages, version, source, checksum if checksum is not None else PUBLISHED_CORE_SHA256)
    if checksum is None and version != PUBLISHED_CORE:
        raise ValueError("unexpected published core version")
    # The generated local root has one direct dependency. Cargo records the
    # bare name when it resolves to exactly one package in the graph.
    roots = [p for p in packages if p["name"] == "downstream"]
    if (len(roots) != 1 or roots[0].get("version") != "0.0.0" or "source" in roots[0]
            or "checksum" in roots[0] or roots[0].get("dependencies") != ["tirith-core"]):
        raise ValueError("expected downstream 0.0.0 with a direct dependency on tirith-core")
    return core


def cli_root(packages, version):
    cli = [p for p in packages if p["name"] == "tirith"]
    dependencies = cli[0].get("dependencies") if len(cli) == 1 else None
    if (not isinstance(dependencies, list) or not all(isinstance(name, str) for name in dependencies)
            or [name for name in dependencies if name.partition(" ")[0] == "tirith-core"] != ["tirith-core"]
            or cli[0]["version"] != version or "source" in cli[0] or "checksum" in cli[0]):
        raise ValueError("expected one matching local CLI with a direct tirith-core edge")


def cli_core(lock, version):
    packages = lock_packages(lock)
    cli_root(packages, version)
    cores = [p for p in packages if p["name"] == "tirith-core"]
    if len(cores) != 1 or cores[0]["version"] != version or "source" in cores[0] or "checksum" in cores[0]:
        raise ValueError("CLI and core are not the matching workspace pair")
    return {"cli": version, "core": version}


def cli_registry_identity(lock, version, source, checksum):
    return _cli_registry_identity(lock_packages(lock), version, source, checksum)


def _cli_registry_identity(packages, version, source, checksum):
    cli_root(packages, version)
    for package in packages:
        if package["name"] not in ("tirith", "tirith-core") and (
                package.get("source") != "registry+" + CRATES_IO or not digest(package.get("checksum"))):
            raise ValueError("unversioned or non-registry CLI dependency")
    return registry_core(packages, version, source, checksum)


def lock_integrity(root, locks):
    missing, changed = [], []
    for path in LOCKS:
        current = root / path
        try:
            digest = sha256(current) if path in locks and current.is_file() else None
        except OSError:
            digest = None
        if digest is None:
            missing.append(path)
        elif digest != locks[path]["sha256"]:
            changed.append(path)
    if missing:
        return "missing_evidence", f"missing or unreadable lockfile: {', '.join(missing)}", None
    if changed:
        return "failed", f"lock drift: {', '.join(changed)}", {"changed": changed}
    return "passed", "repository locks unchanged", locks


def historical_workspace(output):
    location = os.getenv("HISTORICAL_ROOT")
    if not location:
        raise ValueError("missing historical checkout")
    root = Path(location).resolve()
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=30).strip()
    if root == ROOT or source != HISTORICAL["source_sha"]:
        raise ValueError("wrong historical checkout")
    missing = [path for path in HISTORICAL["locks"] if not (root / path).is_file()]
    if missing:
        raise FileNotFoundError(f"missing historical lockfile: {', '.join(missing)}")
    if subprocess.check_output(["git", "--no-optional-locks", "status", "--porcelain", "--ignored"],
                               cwd=root, timeout=30):
        raise ValueError("historical checkout is not pristine")
    for path, pin in HISTORICAL["locks"].items():
        retained = output / pin["path"]
        shutil.copyfile(root / path, retained)
        if sha256(retained) != pin["sha256"]:
            raise ValueError(f"wrong historical lock: {path}")
    return root


def scrub(text, scratch):
    # Cargo canonicalizes and URL-encodes package IDs (including a symlinked /tmp).
    resolved = scratch.resolve()
    text = text.replace(resolved.as_uri(), "file://<temp>").replace(str(resolved), "<temp>")
    for path, label in ((scratch, "<temp>"), (ROOT, "<repo>"), (Path.home(), "<home>")):
        text = text.replace(str(path), label)
    return text


def read_output(process, timeout):
    if os.name != "posix":
        output, _ = process.communicate(timeout=timeout)
        if len(output) > MAX_LOG:
            raise ValueError("probe output exceeds limit")
        return output
    deadline = time.monotonic() + timeout
    output = bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise subprocess.TimeoutExpired(process.args, timeout, output=output)
            chunk = os.read(process.stdout.fileno(), 65536)
            if not chunk:
                break
            if len(output) + len(chunk) > MAX_LOG:
                raise ValueError("probe output exceeds limit")
            output.extend(chunk)
    try:
        process.wait(timeout=max(0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired as error:
        # EOF is not process exit. Keep diagnostics already read before a stall.
        raise subprocess.TimeoutExpired(process.args, timeout, output=output) from error
    return output


def run_probe(argv, timeout, **options):
    # Cargo can leave rustc, build scripts or a plugin holding the output pipe.
    # Kill the whole group and reap the leader without waiting for another EOF.
    process = subprocess.Popen(argv, stdout=subprocess.PIPE, start_new_session=os.name == "posix", **options)
    try:
        output = read_output(process, timeout)
    except (subprocess.TimeoutExpired, KeyboardInterrupt, ValueError, OSError):
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            pass
        process.wait(timeout=5)
        raise
    finally:
        process.stdout.close()
    return subprocess.CompletedProcess(argv, process.returncode, stdout=output)


def cargo(detail, scratch, toolchain, command, deadline, *, cwd=None):
    # Don't forward workflow environment files, tokens, user Cargo overrides or
    # toolchain selection to build scripts. Every consumer starts with no cache.
    env = {key: os.environ[key] for key in ("HOME", "PATH", "RUSTUP_HOME") if key in os.environ}
    env.update(CARGO_TARGET_DIR=str(scratch / "target"), CARGO_TERM_COLOR="never")
    if cwd is None:
        cwd = ROOT
    elif cwd != ROOT:
        env.update(CARGO_HOME=str(scratch / "cargo-home"))
    args = command.split() if isinstance(command, str) else command
    if args[0] == "deny":
        # Invoke the version-checked binary on PATH directly. Cargo's plugin
        # lookup can prefer an unrelated installation in CARGO_HOME/bin.
        argv = ["cargo-deny", *args[1:]]
        env["RUSTUP_TOOLCHAIN"] = toolchain
    else:
        argv = ["cargo", f"+{toolchain}", *args]
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError(f"probe budget exhausted before cargo {args[0]}")
    try:
        result = run_probe(argv, min(COMMAND_TIMEOUT, remaining), cwd=cwd, env=env, stderr=subprocess.STDOUT)
        code, output = result.returncode, result.stdout
    except subprocess.TimeoutExpired as error:
        code, output = None, error.stdout or b""
    detail["commands"].append({"argv": argv, "exit_code": code,
                               "output": scrub(output.decode(errors="replace"), scratch)})
    if code != 0:
        outcome = "timed out" if code is None else f"exited {code}"
        raise ValueError(f"cargo {args[0]} {outcome}; see command diagnostics")


def cli_commands(case, version, toolchain, packager):
    if case == "packaged":
        # Cargo's workspace packaging overlay stages the matching core before
        # resolving the CLI, even when that version is not on crates.io yet.
        prepare = ["cargo", "+" + packager, "package", "--locked", "--no-verify",
                   "--package", "tirith-core", "--package", "tirith"]
    elif case == "published" and version == PUBLISHED_CORE:
        prepare = ["cargo", "+" + toolchain, "info", "--registry", "crates-io", "tirith@" + version]
    else:
        raise ValueError("unknown CLI consumer")
    commands = [prepare, ["cargo", "+" + toolchain, "generate-lockfile"]]
    if case == "published":
        # 0.5.0 accepts any later 0.5 library, and 0.5.3 changed the API.
        commands.append(["cargo", "+" + toolchain, "update", "--package", "tirith-core", "--precise", version])
    return [*commands, ["cargo", "+" + toolchain, "check", "--locked", "--bins", "--message-format=json", "--quiet"]]


def _cargo_message(line):
    def unique(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("duplicate Cargo message key")
        return fields

    message = json.loads(line, object_pairs_hook=unique)
    if not isinstance(message, dict):
        raise ValueError("invalid Cargo message")
    return message


def _artifact(message):
    target = message.get("target")
    package = message.get("package_id")
    features = message.get("features")
    if (not isinstance(target, dict) or not isinstance(target.get("name"), str)
            or not isinstance(package, str) or not isinstance(target.get("kind"), list)
            or not isinstance(features, list) or not all(isinstance(f, str) for f in features)):
        raise ValueError("invalid compiler artifact")
    return package, target["name"], target["kind"], features


def compiler_artifacts(output):
    finished = False
    for line in output.splitlines():
        if not line.startswith("{"):  # Cargo also reports diagnostics on stderr.
            continue
        if finished:
            raise ValueError("Cargo record after build completion")
        message = _cargo_message(line)
        if message.get("reason") == "build-finished":
            if message.get("success") is not True:
                raise ValueError("unsuccessful consumer build")
            finished = True
        elif message.get("reason") == "compiler-artifact":
            artifact = _artifact(message)
            if artifact[1] == "downstream" and (
                    message["target"].get("src_path") != "<temp>/consumer/src/lib.rs"
                    or message.get("executable") is not None):
                raise ValueError("wrong downstream library source or executable")
            if artifact[0].startswith("path+file://<temp>/consumer#tirith@") and artifact[2] == ["custom-build"]:
                if message["target"].get("src_path") != "<temp>/consumer/build.rs" or message.get("executable") is not None:
                    raise ValueError("wrong CLI build script source or executable")
            yield artifact
    if not finished:
        raise ValueError("missing Cargo build completion")


def compiled_features(artifacts, version, source, root, *, cli_build=False):
    core = f"{source}#tirith-core@{version}"
    if root == "downstream":
        local = "path+file://<temp>/consumer#downstream@0.0.0"
        required = {"downstream": (local, ["lib"], [])}
    elif root == "tirith":
        local = f"path+file://<temp>/consumer#tirith@{version}"
        required = {name: (local, ["bin"], ["default"]) for name in CLI_BINARIES}
    else:
        raise ValueError("unknown fresh consumer")
    required["tirith_core"] = (core, ["lib"], ["default"])
    observed = {}
    for package, name, kind, features in artifacts:
        if package == core and kind == ["custom-build"] and features == ["default"]:
            continue
        if cli_build and package == local and name == "build-script-build" and kind == ["custom-build"]:
            if features != ["default"]:
                raise ValueError("wrong CLI build script features")
            cli_build = False
            continue
        if name in required:
            if required.pop(name) != (package, kind, features):
                raise ValueError("wrong compiled target, package or features")
            observed["tirith-core" if package == core else root] = features
        elif (package == local or package == core or "#tirith-core@" in package or f"#{root}@" in package
              or not package.startswith("registry+" + CRATES_IO + "#")):
            raise ValueError("unexpected compiled package")
    if required or cli_build:
        raise ValueError("missing consumer or core compiler artifact")
    return observed


def locked_artifacts(output, packages, root):
    # Replay the Rust producer's lock membership check without executing evidence.
    locked = set()
    for package in packages:
        if package["name"] == root:
            continue
        if (package["name"] != "tirith-core" and
                (package.get("source") != "registry+" + CRATES_IO or not digest(package.get("checksum")))):
            raise ValueError("unversioned or non-registry dependency")
        locked.add(f'{package["source"]}#{package["name"]}@{package["version"]}')
    if len(locked) != len(packages) - 1:
        raise ValueError("duplicate locked package")
    for artifact in compiler_artifacts(output):
        if artifact[0].startswith("registry+") and artifact[0] not in locked:
            raise ValueError("compiled package absent from lock")
        yield artifact


def check_cli_evidence(root, case, detail, version, toolchain, packager, expected_core_sha256, expected_cli_sha256):
    """Read-only admission: compare to independent archive pins, not producer claims."""
    if toolchain != FLOORS["msrv"] or packager != PACKAGE_TOOLCHAIN:
        raise ValueError("wrong CLI consumer compiler or packager")
    cli = detail["cli"]
    if (set(cli) != {"commands", "version", "package_sha256", "features", "packaged_lock", "resolved_lock", "core"}
            or cli["version"] != version or not digest(expected_core_sha256) or not digest(expected_cli_sha256)
            or cli["package_sha256"] != expected_cli_sha256 or expected_core_sha256 == expected_cli_sha256):
        raise ValueError("wrong CLI package identity")
    commands = cli["commands"]
    if (not isinstance(commands, list)
            or [c["argv"] for c in commands] != cli_commands(case, version, toolchain, packager)
            or not all(set(c) == {"argv", "exit_code", "output"} and type(c["exit_code"]) is int
                       and c["exit_code"] == 0 and isinstance(c["output"], str)
                       and len(c["output"].encode()) <= MAX_LOG for c in commands)):
        raise ValueError("wrong CLI commands or unsuccessful CLI probe")
    public = "registry+" + CRATES_IO
    if case == "published":
        if ((expected_core_sha256, expected_cli_sha256) != (PUBLISHED_CORE_SHA256, PUBLISHED_CLI_SHA256)
                or detail["package_sha256"] is not None):
            raise ValueError("wrong published package pins")
        source = public
    else:
        if (detail["package_sha256"] != expected_core_sha256 or expected_core_sha256 == PUBLISHED_CORE_SHA256
                or expected_cli_sha256 == PUBLISHED_CLI_SHA256):
            raise ValueError("wrong staged package pins")
        source = "registry+" + CANDIDATE
    cli_build = False  # The pinned published comparator has no CLI build script.
    for key, suffix, registry in (("packaged_lock", ".packaged", public), ("resolved_lock", "", source)):
        path = bounded_file(root / f"{case}-cli{suffix}.Cargo.lock", MAX_LOCK)
        if cli[key] != {"path": path.name, "sha256": sha256(path)}:
            raise ValueError("wrong retained CLI lock")
        packages = lock_packages(path)
        identity = _cli_registry_identity(packages, version, registry, expected_core_sha256)
        if key == "packaged_lock" and case == "published" and cli[key]["sha256"] != PUBLISHED_CLI_LOCK_SHA256:
            raise ValueError("wrong published CLI lock")
        if key == "packaged_lock" and case == "packaged":
            archive = bounded_file(root / "packaged-cli.crate", MAX_CRATE)
            if sha256(archive) != expected_cli_sha256:
                raise ValueError("wrong normalized CLI archive or embedded lock")
            embedded, cli_build = cli_package(archive, version)
            if embedded != path.read_bytes():
                raise ValueError("wrong normalized CLI archive or embedded lock")
    if cli["core"] != identity or detail["core"] != identity:
        raise ValueError("CLI and library resolved different core packages")
    artifacts = locked_artifacts(commands[-1]["output"], packages, "tirith")
    if cli["features"] != compiled_features(artifacts, version, source, "tirith", cli_build=cli_build):
        raise ValueError("wrong CLI feature evidence")


def _api_seed(root, case, detail, version, checksum):
    # A fresh resolver failure must not erase this historical comparison.
    # Use the normalized archive's lock, never either fresh consumer lock.
    seed = bounded_file(root / f"{case}-cli.packaged.Cargo.lock", MAX_LOCK)
    pin = sha256(seed)
    if (not isinstance(detail.get("cli"), dict)
            or detail["cli"].get("packaged_lock") != {"path": seed.name, "sha256": pin}
            or (case == "published" and pin != PUBLISHED_CLI_LOCK_SHA256)):
        raise ValueError("wrong API seed lock")
    packages = lock_packages(seed)
    _cli_registry_identity(packages, version, "registry+" + CRATES_IO, checksum)
    return seed, packages


def _api_lock(packages, seed, version, graph, checksum):
    public = "registry+" + CRATES_IO
    source = public if graph == "published" else "registry+" + CANDIDATE
    core = registry_core(packages, version, source, checksum)
    clock, yaml = API_TYPES[graph]
    dependencies = {clock, yaml, "serde_json", "tempfile", "tirith-core"}
    roots = [p for p in packages if p["name"] == API_BIN]
    edges = roots[0].get("dependencies") if len(roots) == 1 else None
    if (not isinstance(edges, list) or not all(isinstance(edge, str) for edge in edges)
            or sorted(edges) != sorted(dependencies) or roots[0]["version"] != "0.0.0"
            or "source" in roots[0] or "checksum" in roots[0]):
        raise ValueError("wrong API consumer root or direct dependencies")
    for records in (seed, packages):
        core_edges = next(p for p in records if p["name"] == "tirith-core").get("dependencies")
        if (not isinstance(core_edges, list) or not all(isinstance(edge, str) for edge in core_edges)
                or sorted(e for e in core_edges if e.partition(" ")[0] in API_TYPE_NAMES)
                != sorted((clock, yaml))):
            raise ValueError("wrong API clock or YAML edge")
    # The CLI-only closure may disappear, but no replacement registry input
    # is eligible, even if the new resolution also builds on this compiler.
    pins = {(p["name"], p["version"], p["checksum"]) for p in seed if p["name"] != "tirith"}
    seen = set()
    for p in packages:
        name = p["name"]
        if name == API_BIN:
            continue
        if ((name != "tirith-core" and p.get("source") != public) or not digest(p.get("checksum"))
                or (name, p["version"], p["checksum"]) not in pins or (name, p["version"]) in seen):
            raise ValueError("wrong or unseeded API dependency")
        seen.add((name, p["version"]))
        if name in dependencies:
            dependencies.remove(name)
        elif name in (clock, yaml, "serde_json", "tempfile"):
            raise ValueError("ambiguous API dependency")
    if dependencies:
        raise ValueError("missing API dependency")
    return core


def _api_artifacts(output, packages, graph):
    local = f"path+file://<temp>/consumer#{API_BIN}@0.0.0"
    locked = {f'{p["source"]}#{p["name"]}@{p["version"]}': p["name"] for p in packages if p["name"] != API_BIN}
    clock, yaml = API_TYPES[graph]
    required = {API_BIN, "tirith-core", clock, yaml, "serde_json", "tempfile"}
    features = api_features(graph)
    lines = iter(output.splitlines())
    for line in lines:
        if not line.startswith("{"):
            if "TIRITH_CONSUMER" in line:
                raise ValueError("premature API marker")
            continue
        message = _cargo_message(line)
        if message.get("reason") == "build-finished":
            if (message.get("success") is not True or next(lines, None) != api_marker(graph)
                    or next(lines, None) is not None):
                raise ValueError("unsuccessful API build or wrong runtime marker")
            break
        if message.get("reason") != "compiler-artifact":
            continue
        package, name, kind, enabled = artifact = _artifact(message)
        dep = API_BIN if package == local else locked.get(package)
        if dep is None:
            raise ValueError("compiled API package absent from lock")
        if dep == API_BIN or name == API_BIN:
            if (dep != API_BIN or name != API_BIN or API_BIN not in required or kind != ["bin"]
                    or enabled != features[API_BIN] or message["target"].get("src_path") != "<temp>/consumer/src/main.rs"
                    or message.get("executable") != "<temp>/target/debug/" + API_BIN):
                raise ValueError("wrong API binary, source or features")
            required.remove(API_BIN)
        elif dep == "tirith-core" or name == "tirith_core":
            if dep != "tirith-core" or enabled != features["tirith-core"]:
                raise ValueError("wrong compiled API core or features")
            if kind != ["custom-build"]:
                if kind != ["lib"] or name != "tirith_core" or dep not in required:
                    raise ValueError("wrong API core target")
                required.remove(dep)
        elif kind == ["lib"] and dep in (clock, yaml, "serde_json", "tempfile"):
            if (name != dep or (dep == clock and "serde" not in enabled)
                    or (dep == "jiff" and ("std" not in enabled or "default" in enabled))):
                raise ValueError("wrong API type or dependency features")
            required.discard(dep)
        yield artifact
    else:
        raise ValueError("missing API build completion")
    if required:
        raise ValueError("missing API compiler artifact")


def check_api_evidence(root, case, detail, version, toolchain, expected_core_sha256, expected_source_sha256, graph):
    """Passive replay only. The reviewer selects the graph, source bytes and archive."""
    api = detail.get("api")
    if (case not in ("published", "packaged") or graph not in API_TYPES
            or (case == "published") != (graph == "published")
            or (case == "published") != (expected_core_sha256 == PUBLISHED_CORE_SHA256)
            or (case == "published" and version != PUBLISHED_CORE)
            or not digest(expected_core_sha256) or not digest(expected_source_sha256)
            or "package_sha256" not in detail
            or detail["package_sha256"] != (None if case == "published" else expected_core_sha256)
            or not isinstance(api, dict)
            or set(api) != {"graph", "source_sha256", "core", "commands", "marker", "features", "resolved_lock"}
            or api["graph"] != graph or api["source_sha256"] != expected_source_sha256
            or api["features"] != api_features(graph) or api["marker"] != api_marker(graph)):
        raise ValueError("wrong API graph, source, archive or features")
    commands = api["commands"]
    expected = api_commands(graph, toolchain)
    if (not isinstance(commands, list) or len(commands) != len(expected)
            or not all(isinstance(c, dict) and set(c) == {"argv", "exit_code", "output"} and c["argv"] == argv
                       and type(c["exit_code"]) is int and c["exit_code"] == 0
                       and isinstance(c["output"], str) and len(c["output"]) <= MAX_LOG
                       and len(c["output"].encode()) <= MAX_LOG for c, argv in zip(commands, expected))):
        raise ValueError("wrong API commands or unsuccessful API probe")
    lock = bounded_file(root / f"{case}-api.Cargo.lock", MAX_LOCK)
    if api["resolved_lock"] != {"path": lock.name, "sha256": sha256(lock)}:
        raise ValueError("wrong retained API lock")
    _, seed = _api_seed(root, case, detail, version, expected_core_sha256)
    packages = lock_packages(lock)
    core = _api_lock(packages, seed, version, graph, expected_core_sha256)
    if api["core"] != core or detail.get("core") != core:
        raise ValueError("API and library resolved different core packages")
    for _ in _api_artifacts(commands[-1]["output"], packages, graph):
        pass  # Validate to completion without retaining or executing any artifact.


def project_graph(graph, lock, artifacts):
    with graph.open("x", encoding="utf-8") as stream:
        def record(*fields):
            if any(not isinstance(f, str) or any(c in f for c in "\r\n\t") for f in fields):
                raise ValueError("invalid Cargo graph field")
            print(*fields, sep="\t", file=stream)

        for p in lock_packages(lock):
            record("lock", p["name"], p["version"], p.get("source", ""), p.get("checksum", ""))
        for package, name, kind, features in artifacts:
            record("artifact", package, name, json.dumps(kind), json.dumps(features))


def compiled_graph(scratch, toolchain, deadline, lock, commands, version, core, *, consumer="tirith", cli_build=False):
    """Project structured Cargo output for the selected compiler's offline Rust check."""
    graph = scratch / "consumer.graph"
    output = commands[-1]["output"]
    if consumer in API_TYPES:
        artifacts = _api_artifacts(output, lock_packages(lock), consumer)
    else:
        artifacts = list(compiler_artifacts(output))
    project_graph(graph, lock, artifacts)
    binary = scratch / ("dependency-consumer.exe" if os.name == "nt" else "dependency-consumer")
    source = Path(__file__).with_name("dependency-consumer.rs").resolve()
    env = {key: os.environ[key] for key in ("HOME", "PATH", "RUSTUP_HOME") if key in os.environ}
    mode = ["cli-build"] if cli_build else ([] if consumer == "tirith" else [consumer])
    for argv in (["rustc", "+" + toolchain, "--edition=2021", str(source), "-o", str(binary)],
                 [str(binary), str(graph), version, core["source"], core["checksum"], *mode]):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("probe budget exhausted before compiled graph check")
        try:
            result = run_probe(argv, min(60, remaining), cwd=scratch, env=env, stderr=subprocess.STDOUT)
        except subprocess.TimeoutExpired as error:
            raise ValueError("compiled graph check timed out") from error
        if result.returncode:
            raise ValueError("compiled graph check failed: " + scrub(result.stdout[:1024].decode(errors="replace"), scratch))
    if consumer in API_TYPES:
        return api_features(consumer)
    return compiled_features(artifacts, version, core["source"], consumer, cli_build=cli_build)


def cli_check(case, detail, scratch, toolchain, output, version, deadline):
    scratch.mkdir(parents=True)
    project = scratch / "consumer"
    cli = detail["cli"]
    prepare, *resolve, check = cli_commands(case, version, toolchain, os.getenv("PACKAGE_TOOLCHAIN"))
    cli["version"] = version
    cargo(cli, scratch, prepare[1][1:], prepare[2:], deadline, cwd=ROOT if case == "packaged" else scratch)
    if case == "packaged":
        packages = scratch / "target/package"
        archive = packages / f"tirith-{version}.crate"
        checksum = stage_cli_core(packages / f"tirith-core-{version}.crate", project, version)
        if checksum == PUBLISHED_CORE_SHA256 or ("package_sha256" in detail and checksum != detail["package_sha256"]):
            raise ValueError("staged core differs from independent core package or is stale")
        source = "registry+" + CANDIDATE
    else:
        archives = list((scratch / "cargo-home/registry/cache").glob(f"*/tirith-{version}.crate"))
        if len(archives) != 1:
            raise ValueError("expected exactly one downloaded public CLI archive")
        archive, = archives
        checksum = PUBLISHED_CORE_SHA256
        source = "registry+" + CRATES_IO
    cli["package_sha256"] = sha256(bounded_file(archive, MAX_CRATE))
    if (cli["package_sha256"] == PUBLISHED_CLI_SHA256) != (case == "published"):
        raise ValueError("wrong CLI archive checksum")
    if case == "packaged":
        shutil.copyfile(archive, output / "packaged-cli.crate")
    embedded = output / f"{case}-cli.packaged.Cargo.lock"
    lock, cli_build = cli_package(archive, version, project)
    embedded.write_bytes(lock)
    cli["packaged_lock"] = {"path": embedded.name, "sha256": sha256(embedded)}
    if case == "published" and cli["packaged_lock"]["sha256"] != PUBLISHED_CLI_LOCK_SHA256:
        raise ValueError("wrong published CLI lock")
    cli_registry_identity(embedded, version, "registry+" + CRATES_IO, checksum)
    for command in resolve:
        cargo(cli, scratch, toolchain, command[2:], deadline, cwd=project)
    retained = output / f"{case}-cli.Cargo.lock"
    shutil.copyfile(bounded_file(project / "Cargo.lock", MAX_LOCK), retained)
    cli["resolved_lock"] = {"path": retained.name, "sha256": sha256(retained)}
    cli["core"] = cli_registry_identity(retained, version, source, checksum)
    cargo(cli, scratch, toolchain, check[2:], deadline, cwd=project)
    cli["features"] = compiled_graph(scratch, toolchain, deadline, retained, cli["commands"], version, cli["core"],
                                     cli_build=cli_build)


def fresh_check(case, detail, scratch, toolchain, output, version, deadline):
    project = scratch / "consumer"
    archive = None
    if case == "packaged":
        # Verification here would test the package lock, not the consumer. The
        # release lane independently verifies the package with the release Cargo.
        cargo(detail, scratch, os.environ["PACKAGE_TOOLCHAIN"],
              "package --locked --no-verify --package tirith-core", deadline)
        archive = scratch / "target/package" / f"tirith-core-{version}.crate"
    else:
        version = PUBLISHED_CORE
    checksum = consumer(project, version, archive)
    detail.update(core_version=version, package_sha256=checksum)
    cargo(detail, scratch, toolchain, "generate-lockfile", deadline, cwd=project)
    lock = project / "Cargo.lock"
    retained = output / f"{case}.Cargo.lock"
    shutil.copyfile(bounded_file(lock, MAX_LOCK), retained)
    detail["resolved_lock"] = {"path": retained.name, "sha256": sha256(retained)}
    detail["core"] = registry_identity(retained, version, checksum)
    cargo(detail, scratch, toolchain, LIBRARY_CHECK, deadline, cwd=project)
    if sha256(bounded_file(lock, MAX_LOCK)) != detail["resolved_lock"]["sha256"]:
        raise ValueError("downstream lock changed during compilation")
    detail["features"] = compiled_graph(scratch, toolchain, deadline, retained, detail["commands"], version,
                                        detail["core"], consumer="downstream")


def api_check(case, detail, scratch, toolchain, output, version, deadline):
    api = detail["api"]
    graph = api["graph"] = "published" if case == "published" else api_graph(ROOT)
    resolve, run = api_commands(graph, toolchain)
    program = "consumer_proposed.rs" if graph == "proposed" else "consumer_supported.rs"
    source = ROOT / "tools/qualification" / program
    api["source_sha256"] = sha256(bounded_file(source, MAX_LOCK))
    archive = None
    if case == "packaged":
        # Either producer can supply the bytes; the embedded lock must pin them.
        package = f"target/package/tirith-core-{version}.crate"
        archive = scratch.parent / "library" / package
        if not archive.exists():
            archive = scratch.parent / "cli" / package
    project = scratch / "consumer"
    checksum = api_consumer(project, version, graph, source, archive)
    if case == "packaged" and detail.get("package_sha256", checksum) != checksum:
        raise ValueError("staged API archive changed")
    seed, packages = _api_seed(output, case, detail, version, checksum)
    lock = project / "Cargo.lock"
    shutil.copyfile(seed, lock)
    cargo(api, scratch, toolchain, resolve[2:], deadline, cwd=project)
    retained = output / f"{case}-api.Cargo.lock"
    shutil.copyfile(bounded_file(lock, MAX_LOCK), retained)
    api["resolved_lock"] = {"path": retained.name, "sha256": sha256(retained)}
    api["core"] = _api_lock(lock_packages(retained), packages, version, graph, checksum)
    cargo(api, scratch, toolchain, run[2:], deadline, cwd=project)
    if (sha256(bounded_file(lock, MAX_LOCK)) != api["resolved_lock"]["sha256"]
            or sha256(bounded_file(project / "src/main.rs", MAX_LOCK)) != api["source_sha256"]):
        raise ValueError("API source or lock changed during execution")
    api["features"] = compiled_graph(scratch, toolchain, deadline, retained, api["commands"], version,
                                     api["core"], consumer=graph)
    api["marker"] = api_marker(graph)


def consumer_checks(case, detail, scratch, toolchain, output, version, deadline):
    # A fresh resolution, the normalized CLI and the seeded, executable API
    # consumer answer different questions. Always retain each outcome.
    if case == "published":
        version = PUBLISHED_CORE
    detail["cli"] = {"commands": []}
    detail["api"] = {"commands": []}
    failures = []
    for label, probe in (("library", fresh_check), ("cli", cli_check), ("api", api_check)):
        try:
            probe(case, detail, scratch / label, toolchain, output, version, deadline)
        except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError, RecursionError) as error:
            failures.append(f"{label}: {scrub(str(error), scratch)}")
    if failures:
        raise ValueError("; ".join(failures))


def matches_floor(mode, toolchain, info):
    expected = FLOORS[mode]
    return (toolchain == expected and info["rustc"].startswith(f"rustc {expected} ")
            and info["cargo"].startswith(f"cargo {expected} "))


def tool_info(mode, toolchain):
    if os.environ.get("RUST_STATUS", "success") != "success":
        raise ValueError("Rust toolchain installation failed")
    if mode == "deny" and os.environ.get("DENY_STATUS", "success") != "success":
        raise ValueError("cargo-deny installation or version check failed")

    def version(*argv):
        result = run_probe(argv, 30)
        result.check_returncode()
        return result.stdout.decode().strip()

    rustc = version("rustc", f"+{toolchain}", "-vV")
    target = rustc.partition("host: ")[2].partition("\n")[0].rstrip("\r")
    if not target:
        raise ValueError("rustc did not report its host")
    info = {"rustc": rustc, "target": target, "cargo": version("cargo", f"+{toolchain}", "--version")}
    if mode in FLOORS and not matches_floor(mode, toolchain, info):
        raise ValueError(f"{mode} requires Rust and Cargo {FLOORS[mode]}")
    if mode == "deny":
        info["cargo_deny"] = version("cargo-deny", "--version")
        if info["cargo_deny"] != f"cargo-deny {os.getenv('CARGO_DENY_VERSION')}":
            raise ValueError("cargo-deny version mismatch")
        info["cargo_deny_sha256"] = sha256(Path(shutil.which("cargo-deny")))
    return info


def cargo_checks(mode, toolchain, output, index):
    # Shared across every command, with two minutes left in the workflow
    # step for cleanup and the final lock witness even if a probe stalls.
    deadline = time.monotonic() + (14 if mode == "deny" else 24) * 60
    cases = list(COMMANDS[mode])
    if mode == "msrv":
        cases.extend(("published", "packaged"))
    workspace, locks = ROOT, index["locks"]
    if mode == "historical":
        # Only a pristine, pinned base can supply these two checks. A missing
        # dispatch lock fails lock-integrity, not an independent base build.
        try:
            workspace = historical_workspace(output)
        except (OSError, subprocess.SubprocessError, ValueError) as error:
            status = "missing_evidence" if isinstance(error, FileNotFoundError) else "incomplete"
            for case in (*cases, "lock-integrity"):
                yield case, status, f"historical graph unavailable: {error}", None
            return
        index["historical"] = HISTORICAL
        locks = HISTORICAL["locks"]
    version = tool_error = None
    with tempfile.TemporaryDirectory() as directory:
        base = Path(directory)
        for case in cases:
            # Only the published consumer starts independently of both locks.
            # The packaged consumer first builds an archive with --locked.
            lock = "fuzz/Cargo.lock" if mode == "fuzz" or case == "fuzz" else "Cargo.lock"
            if case == "verifier":
                lock = VERIFIER_LOCK
            retained = lock in locks or case == "verifier"
            if case != "published" and not (retained and (workspace / lock).is_file()):
                yield case, "missing_evidence", f"missing or unreadable lockfile: {lock}", None
                continue
            if time.monotonic() >= deadline:
                yield case, "incomplete", "Cargo probe budget exhausted", None
                continue
            if case == "packaged" and (os.getenv("PACKAGE_TOOLCHAIN") != PACKAGE_TOOLCHAIN
                                       or os.environ.get("PACKAGER_STATUS", "success") != "success"):
                yield case, "incomplete", "release packager unavailable", None
                continue
            if "tools" not in index and tool_error is None:
                try:
                    if mode in FLOORS or mode == "release":
                        package = tomllib.loads((workspace / "Cargo.toml").read_text())["workspace"]["package"]
                        if mode == "msrv" and package.get("rust-version") != FLOORS[mode]:
                            raise ValueError("proposed workspace floor differs from the consumer lane")
                        version = package["version"]
                    index["tools"] = tool_info(mode, toolchain)
                except (KeyError, OSError, subprocess.SubprocessError, ValueError) as error:
                    tool_error = f"prerequisite unavailable: {error}"
            if tool_error:
                yield case, "incomplete", tool_error, None
                continue
            detail = {"commands": []}
            scratch = base / case if case in ("published", "packaged") else base
            try:
                if case == "cli":
                    detail["matched_workspace_versions"] = cli_core(ROOT / "Cargo.lock", version)
                if mode == "msrv" and case in ("published", "packaged"):
                    consumer_checks(case, detail, scratch, toolchain, output, version, deadline)
                else:
                    cargo(detail, scratch, toolchain, COMMANDS[mode][case], deadline, cwd=workspace)
                if case == "cli":
                    manifest = tomllib.loads((ROOT / "crates/tirith/Cargo.toml").read_text())
                    detail["binaries"] = {b["name"]: sha256(base / "target/release" / b["name"])
                                          for b in manifest["bin"]}
                elif case == "core-package":
                    detail["package_sha256"] = sha256(base / "target/package" / f"tirith-core-{version}.crate")
            except FileNotFoundError as error:
                yield case, "missing_evidence", scrub(str(error), base), None
            except (ValueError, OSError, tarfile.TarError) as error:
                yield case, "failed", scrub(str(error), base), detail
            else:
                yield case, "passed", "completed recorded Cargo commands", detail
    if mode == "historical":
        historical = lock_integrity(workspace, HISTORICAL["locks"])
        if historical[0] != "passed":
            yield "lock-integrity", *historical
            return
    yield "lock-integrity", *lock_integrity(ROOT, index["locks"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["policy", *COMMANDS])
    parser.add_argument("--toolchain")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not args.toolchain and args.mode != "policy":
        parser.error("--toolchain is required for Cargo checks")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        parser.error("use an empty evidence directory")
    source_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=30).strip()
    if source_sha != os.environ.get("GITHUB_SHA", source_sha):
        parser.error("checkout does not match the requested SHA")
    mode = args.mode
    lane = mode if mode == "policy" else f"{mode}-{args.toolchain}"
    identity = {"item_id": "29" if mode in ("policy", "deny") else "22", "mode": lane,
                "source_sha": source_sha, "platform": f"{platform.system()}-{platform.machine()}",
                "run_id": os.getenv("GITHUB_RUN_ID"), "run_attempt": os.getenv("GITHUB_RUN_ATTEMPT")}
    index = {"schema_version": 1, "records": [], "harness_sha256": sha256(Path(__file__)),
             "workflow_sha256": sha256(ROOT / ".github/workflows/dependency-health.yml"),
             "python": platform.python_version(), "locks": {}}
    for path in LOCKS:
        saved = output / ("fuzz.Cargo.lock" if path.startswith("fuzz/") else "workspace.Cargo.lock")
        try:
            if not (ROOT / path).is_file():
                continue
            shutil.copyfile(ROOT / path, saved)
            index["locks"][path] = {"path": saved.name, "sha256": sha256(saved)}
        except OSError:
            saved.unlink(missing_ok=True)
    if mode == "policy":
        checks = policy_observations(ROOT, index)
        if len(index["locks"]) != len(LOCKS):
            # A healthy policy lane has only parity and reviews. Preserve both
            # observations but make a missing repository witness fail the lane.
            checks = (*checks, ("lock-integrity", *lock_integrity(ROOT, index["locks"])))
    else:
        checks = cargo_checks(mode, args.toolchain, output, index)

    for case, status, reason, evidence in checks:
        location = digest = None
        if evidence is not None:
            location = f"{case}.json"
            (output / location).write_text(json.dumps(evidence, indent=2) + "\n")
            digest = sha256(output / location)
        row = {**identity, "case_id": f"{lane}/{case}", "status": status, "reason": reason,
               "evidence_location": location, "evidence_digest": digest}
        index["records"].append(row)
        (output / "index.json").write_text(json.dumps(index, indent=2) + "\n")
        print(f"{row['case_id']}: {status} ({reason})", flush=True)
        if summary := os.getenv("GITHUB_STEP_SUMMARY"):
            with open(summary, "a") as stream:
                stream.write(f"- `{row['case_id']}`: **{status}** ({reason})\n")
    return 0 if index["records"] and all(row["status"] == "passed" for row in index["records"]) else 1


if __name__ == "__main__":
    sys.exit(main())
