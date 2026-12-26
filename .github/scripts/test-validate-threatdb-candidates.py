#!/usr/bin/env python3
"""Exercise local watcher transactions. Pass --compiler /path/to/tirith-threatdb-compile
to run the same inputs and fault cases through the real signed v1 compiler.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

import threatdb_source_pins as pins

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
OSSF, DD, TYPO = pins.SOURCE_ORDER
UPSTREAM = {
    OSSF: ("ossf-mp", "Apache-2.0 AND CC-BY-4.0"), DD: ("dd-mp", "Apache-2.0"), TYPO: ("typosquats", "CC0-1.0")
}
FEODO = "feodo_tracker_ipblocklist"
CISA = "cisa_known_exploited_vulnerabilities"
REGISTRY = "registry_version_snapshot"
POPULAR = "popular_package_comparison_index"
ANCHOR = Path("crates/tirith/assets/data/web3_package_anchors.csv")
NATIVE_COMPILER = None
NEW_DATE = "2026-09-03T12:00:00Z"
WHEN = "2026-09-04T00:00:00Z"
UNTRUSTED = "::warning::untrusted-fixture-text"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def local_revision(parent, key, timestamp, previous=None):
    """Two actual commits per upstream, with no remotes, global config or hooks."""
    checkout = parent / "source"
    if previous:
        shutil.copytree(parent / previous, checkout)
    else:
        checkout.mkdir()
    env = {
        "HOME": str(parent), "PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ALLOW_PROTOCOL": "",
        "GIT_AUTHOR_DATE": timestamp, "GIT_COMMITTER_DATE": timestamp,
    }

    def git(*args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", *args],
            cwd=checkout, env=env, text=True, timeout=5,
        ).strip()

    if not previous:
        git("init", "-q", "--template=")
        git("remote", "add", "origin", f"https://github.com/{pins.EXPECTED_REPOSITORIES[key]}.git")
        (checkout / "LICENSE").write_text("fixture license\n")
        (checkout / "README.md").write_text("attribution\n")
    count = 101 if previous else 100
    if key == OSSF:
        active = checkout / "osv/malicious/npm"
        for index in range(100 if previous else 0, count):
            record = f"MAL-2099-{index:04d}"
            pins.write_json(active / f"{record}.json", {"id": record, "affected": [{
                "package": {"ecosystem": "npm", "name": f"fixture-ossf-{index}"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}],
            }]})
    elif key == DD:
        for ecosystem in ("npm", "pypi"):
            n = count if ecosystem == "npm" else 100
            pins.write_json(checkout / f"samples/{ecosystem}/manifest.json",
                            {f"fixture-dd-{i}": None for i in range(n)})
    else:
        with (checkout / "typosquats.csv").open("w", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["malicious_package", "target_package", "ecosystem",
                             "registry", "classification", "source"])
            for index in [*range(count), 0]:
                writer.writerow([f"fixture-{index}", "other", "npm", "registry", "other", "fixture"])
            writer.writerow(["same", "same", "npm", "registry", "other", "fixture"])
            writer.writerow(["reviewed-real-package", "other", "pypi", "registry", "other", "fixture"])
    git("add", "--all")
    git("commit", "-qm", "Assign IDs" if key == OSSF else "fixture revision")
    revision, tree = git("rev-parse", "HEAD", "HEAD^{tree}").splitlines()
    entries = []
    for line in git("ls-tree", "HEAD").splitlines():
        mode, kind, oid, name = line.split()
        entries.append({"path": name, "mode": mode, "type": kind, "sha": oid})
    checkout.rename(parent / revision)
    return revision, tree, entries


def summary(root, files):
    digest = hashlib.sha256()
    length = 0
    for path in sorted(files):
        content = path.read_bytes()
        length += len(content)
        digest.update(str(path.relative_to(root)).encode() + b"\0" + sha(content).encode() + b"\0")
    return {"files": len(files), "bytes": length, "content_sha256": digest.hexdigest()}


def fixture_fetch(history, faults):
    if "TIRITH_WATCHER_SIGNING_KEY" in os.environ:
        return 40
    selected = load(Path(os.environ["THREATDB_SOURCE_PINS_FILE"]))["sources"]
    reviewed = load(ROOT / "reviewed.json")["sources"]
    changes = [key for key in UPSTREAM if selected[key] != reviewed[key]]
    label = "baseline" if not changes else changes[0]
    if len(changes) > 1 or any(row["changes"] == changes for row in history):
        label = "combined"
    fault = faults.get(label)
    root = Path(os.environ["THREATDB_FETCH_OUTPUT_DIR"]) / "tirith-threatdb-sources"
    if sys.argv[2] != "--watcher" or len(sys.argv) != 6:
        return 40
    expected = dict(zip(pins.SOURCE_ORDER, sys.argv[3:]))
    borrowed = [key for key in pins.SOURCE_ORDER if expected[key] != "-"]
    history.append({"changes": changes, "label": label, "scratch": str(root), "compiled": False,
                    "borrowed": borrowed})
    pins.write_json(ROOT / "history.json", history)
    faults_by_step = {
        "fetch": ("ossf-mp clone", 41), "sparse_timeout": ("ossf-mp sparse", 124),
        "git_failure": ("dd-mp revision_fetch", 128), "too_large": ("ossf-mp file_cap", 1),
        "curl_timeout": ("feodo download", 28), "registry_timeout": ("registry snapshot", 124),
        "registry_refused": ("registry snapshot", 1),
        "invalid_marker": (UNTRUSTED + " clone", 128),
    }
    if fault in faults_by_step:
        marker, status = faults_by_step[fault]
        (root.parent / ".fetch-step").write_text(marker)
        print(UNTRUSTED, file=sys.stderr)
        return status
    root.mkdir()
    version = "0.5.0"
    if (ROOT / "native-compiler").is_symlink():
        version = subprocess.check_output([ROOT / "native-compiler", "--version"],
                                          text=True, timeout=5).split()[-1]
    data = {"compiler_version": version, "schema_version": 2, "retrieved_at": WHEN}
    for key, (directory, spdx) in UPSTREAM.items():
        pin = selected[key]
        dest = root / directory
        revision = reviewed[key] if fault == "wrong_head" else pin
        if key in borrowed:
            (root.parent / ".verified" / directory).replace(dest)
        else:
            shutil.copytree(ROOT.parent / revision["commit"], dest)
        if key in changes and fault == "license":
            (dest / "LICENSE").write_text("different")
        if key == OSSF:
            files = list((dest / "osv").rglob("*.json"))
            if fault == "tree_drift":
                (dest / "osv/extra.json").write_bytes(b"{}")
                files.append(dest / "osv/extra.json")
        elif key == DD:
            files = list((dest / "samples").glob("*/manifest.json"))
        else:
            files = [dest / "typosquats.csv"]
        data[key] = {
            "ref": pin["commit"], "commit": pin["commit"], "commit_timestamp": pin["commit_timestamp"],
            "pin_selected_at": pin["selected_at"], "source_url": f"https://github.com/{pin['repository']}.git",
            "spdx": spdx, **summary(dest, files),
        }
        if key in borrowed and data[key]["content_sha256"] != expected[key]:
            (root.parent / ".fetch-step").write_text(f"{directory} reuse")
            return 1
        if key == TYPO:
            data[key]["rows"] = len(files[0].read_text().splitlines()) - 1
    if fault == "wrong_pin":
        data[TYPO]["commit"] = "d" * 40
    if fault == "build_drift":
        (ROOT / "Cargo.lock").write_text("different build inputs")
    anchor = ROOT / ANCHOR
    data["web3_package_anchors"] = {
        "source_url": f"repository:{ANCHOR}", "spdx": "LicenseRef-Package-Name-Facts",
        **summary(anchor.parent, [anchor]),
    }
    # Rolling feed bytes need not be identical across independent transactions.
    (root / "feodo.txt").write_text(f"# retrieval {len(history)}\n192.0.2.1\n")
    pins.write_json(root / "cisa-kev.json", {
        "vulnerabilities": [{"cveID": f"CVE-2099-{i:04d}"} for i in range(1, 251)],
    })
    for key, file, url, license_id, minute in (
        (FEODO, "feodo.txt", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
         "LicenseRef-abuse-ch-terms", 56),
        (CISA, "cisa-kev.json", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
         "LicenseRef-US-Government-Work", 54),
    ):
        content = (root / file).read_bytes()
        data[key] = {"source_url": url, "spdx": license_id, "files": 1,
                     "sha256": sha(content), "bytes": len(content)}
        completed = f"2026-09-03T23:{minute}:{len(history):02d}Z"
        if fault == "future_download" and key == CISA:
            completed = "2026-09-04T00:00:01Z"
        (root / f"{file}.download").write_text(f"{data[key]['sha256']} {completed}\n")
    if fault == "missing_download":
        (root / "feodo.txt.download").unlink()
    elif fault == "swapped_download":
        shutil.copyfile(root / "feodo.txt.download", root / "cisa-kev.json.download")
    snapshot = root / "registry-versions.json"
    retrieved_at = f"2026-09-03T23:59:{len(history):02d}Z"
    pins.write_json(snapshot, {"schema_version": 2, "ossf_commit": selected[OSSF]["commit"],
                               "retrieved_at": retrieved_at, "packages": []})
    data[REGISTRY] = {
        "ossf_commit": selected[OSSF]["commit"], "retrieved_at": retrieved_at, "packages": 0,
        "source_urls": ["https://registry.npmjs.org/", "https://pypi.org/pypi/"],
        "spdx": "LicenseRef-Registry-Metadata", "sha256": sha(snapshot.read_bytes()),
        "bytes": snapshot.stat().st_size,
    }
    pins.write_json(root / "source-provenance.json", data)
    return 0


def contract_artifacts(args, sequence):
    """Pre-build orchestration fixtures; the signed reader round trip uses --compiler."""
    ossf = sum(len(load(path)["affected"]) for path in
               (Path(args["--ossf"]) / "osv/malicious").rglob("MAL-*.json"))
    dd = sum(len(load(path)) for path in (Path(args["--datadog"]) / "samples").glob("*/manifest.json"))
    with Path(args["--typosquats"]).open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    accepted = {r["malicious_package"] for r in rows if r["malicious_package"] != r["target_package"]}
    accepted.remove("reviewed-real-package")
    ips = sum(not line.startswith("#") for line in Path(args["--feodo"]).read_text().splitlines())
    kev = len(load(Path(args["--cisa-kev"]))["vulnerabilities"])

    def counts(n, rejected=0, **details):
        return {"accepted": n, "rejected": rejected, "details": details}

    meta = {
        "schema_version": 1, "compiler_version": "0.5.0", "parsed_at": WHEN,
        "source_transaction_sha256": sha(Path(args["--source-provenance"]).read_bytes()),
        "registry_snapshot_sha256": sha(Path(args["--registry-snapshots"]).read_bytes()),
        "sources": {
            OSSF: counts(ossf, input_records=ossf, withdrawn=0, non_malicious=0, unknown_ecosystem=0,
                         unsupported_confirmed_shapes=0, reviewed_partial_records=0, snapshot_failures=0,
                         shared_service_indicators_withheld=0, direct_whole_package_claims=ossf),
            DD: counts(dd, files_read=2, files_rejected=0),
            TYPO: counts(len(accepted), 2, unsupported_ecosystem=0, pseudo_package=1, withheld_by_review=1,
                         deduplicated=1),
            FEODO: counts(ips), CISA: counts(kev), POPULAR: counts(50),
        },
    }
    # Independent layout oracle: physical v1 sections and a terminal string table.
    # The signer and signature are opaque here, not a cryptographic assertion.
    header = bytearray(172)
    struct.pack_into("<8sIQQ", header, 0, b"TIRITHDB", 1, int(pins.parse_timestamp(WHEN, "test").timestamp()), sequence)
    header[76:108] = bytes(range(32))
    header[108:] = bytes(range(64))
    for i, (n, width) in enumerate(((ossf + dd, 40), (0, 8), (ips, 5), (len(accepted), 32), (50, 24), (4, 1))):
        struct.pack_into("<II", header, 28 + 8 * i, len(header), n)
        header.extend(bytes(n * width))
    return meta, header


def fixture_compiler():
    # This executable also provides the local fetch transaction. The runner
    # must not leak ambient credentials or accept caller-selected revisions.
    fetch = sys.argv[1] == "fixture-fetch"
    if (Path.cwd() != Path(os.environ["HOME"]).resolve() or
            ROOT in (Path.cwd(), Path.cwd().parent) or sys.version_info < (3, 11) or
            os.environ["GIT_ALLOW_PROTOCOL"] != ("https" if fetch else "") or
            os.environ["GIT_TERMINAL_PROMPT"] != "0" or os.environ["GIT_CONFIG_NOSYSTEM"] != "1" or
            {"GITHUB_TOKEN", "GH_TOKEN", "TIRITH_THREATDB_SIGNING_KEY", "BASH_ENV", "HTTPS_PROXY",
             "THREATDB_OSSF_MP_REF", "GITHUB_OUTPUT", "GIT_DIR"}.intersection(os.environ)):
        return 42
    history = load(ROOT / "history.json")
    faults = load(ROOT / "faults.json")
    if fetch:
        return fixture_fetch(history, faults)
    args = dict(zip(sys.argv[1::2], sys.argv[2::2]))
    if base64.b64decode(os.environ[args["--sign-key-env"]]) != bytes([42]) * 32:
        return 43
    row = history[-1]
    sequence = int(args["--sequence"])
    if row["changes"]:
        previous = Path(args["--baseline-v1"]).read_bytes()
        if args["--baseline-v1"] == args["--output"]:
            return 44
        if not (sequence == 2 and int.from_bytes(previous[20:28], "little") == 1):
            return 44
    elif sequence != 1 or "--baseline-v1" in args:
        return 45
    row["compiled"] = True
    pins.write_json(ROOT / "history.json", history)
    fault = faults.get(row["label"])
    if fault == "compile":
        print(UNTRUSTED, file=sys.stderr)
        return 46
    if fault == "timeout":
        return 124
    if fault == "no_artifacts":
        return 0
    metadata, output = Path(args["--compiler-metadata"]), Path(args["--output"])
    if (ROOT / "native-compiler").is_symlink():
        subprocess.run([ROOT / "native-compiler", *sys.argv[1:]], check=True, timeout=10)
        if not fault:
            return 0
        meta, db = load(metadata), bytearray(output.read_bytes())
    else:
        meta, db = contract_artifacts(args, sequence)
    if fault == "binding":
        meta["source_transaction_sha256"] = "0" * 64
    elif fault == "missing_counts":
        del meta["sources"][DD]
    elif fault == "loss":
        meta["sources"][CISA]["accepted"] = 124
    elif fault == "skipped":
        meta["sources"][DD]["details"]["files_read"] = 1
    elif fault == "bad_detail":
        meta["sources"][OSSF]["details"]["snapshot_failures"] = UNTRUSTED
    elif fault == "truncated":
        db.pop()
    elif fault == "version":
        db[8] = 2
    elif fault == "sequence":
        db[20] = 1
    elif fault == "timestamp":
        db[12] ^= 1
    elif fault == "sections":
        db[44:48] = db[52:56]
    elif fault == "signer":
        db[76] ^= 1
    # Simulate mutation between a passing compiler invocation and the next
    # trial. The watcher must recheck the retained tree, not trust a hit.
    checkout = Path(args["--ossf"])
    if fault == "poison_content":
        (checkout / "osv/malicious/npm/MAL-2099-0000.json").write_bytes(b"{}")
    elif fault == "poison_license":
        (checkout / "LICENSE").write_text("changed after compilation")
    elif fault == "poison_head":
        (checkout / ".git/HEAD").write_text(load(ROOT / "reviewed.json")["sources"][OSSF]["commit"] + "\n")
    elif fault == "poison_origin":
        subprocess.run(["git", "-C", checkout, "config", "remote.origin.url", "https://other.invalid/"],
                       check=True, timeout=5)
    pins.write_json(metadata, meta)
    output.write_bytes(db)
    return 0


class CandidateValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        parent = tempfile.TemporaryDirectory()
        cls.addClassCleanup(parent.cleanup)
        cls.local = Path(parent.name).resolve()
        cls.approved = load(SCRIPTS / "fixtures/threatdb-source-pins.json")
        cls.new, cls.trees, cls.entries = {}, {}, {}
        for key, pin in cls.approved["sources"].items():
            pin["commit"], old_tree, before = local_revision(cls.local, key, pin["commit_timestamp"])
            cls.new[key], new_tree, after = local_revision(cls.local, key, NEW_DATE, pin["commit"])
            cls.trees[key] = {"base": old_tree, "head": new_tree}
            cls.entries[key] = {"base": before, "head": after}

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=self.local)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.scripts = self.root / ".github/scripts"
        self.scripts.mkdir(parents=True)
        for name in ("threatdb_source_pins.py", "threatdb_adoption.py", "validate-threatdb-candidates.py"):
            shutil.copyfile(SCRIPTS / name, self.scripts / name)
        self.compiler = self.scripts / "fixture-compiler"
        shutil.copyfile(__file__, self.compiler)
        self.compiler.chmod(0o700)
        if NATIVE_COMPILER is not None:
            (self.root / "native-compiler").symlink_to(NATIVE_COMPILER)
        (self.scripts / "fetch-threatdb-sources.sh").write_text("""\
set -euo pipefail
deadline=$(command -v gtimeout || command -v timeout)
"$deadline" --signal=TERM --kill-after=1s 3s sha256sum "$THREATDB_SOURCE_PINS_FILE" >/dev/null
exec "$THREATDB_COMPILER_BIN" fixture-fetch "$@"
""")
        for name in ("Cargo.lock", "Cargo.toml", ".github/scripts/hash-threatdb-tree.py",
                     ".github/threatdb-confirmed-blocks.txt",
                     "crates/tirith/src/bin/tirith_threatdb_compile.rs", "crates/tirith-core/src/threatdb.rs",
                     "crates/tirith/src/bin/tirith_threatdb_compile/go_inventory.rs",
                     "crates/tirith/src/bin/tirith_threatdb_compile/go_review.rs",
                     "crates/tirith/assets/data/ossf_partial_records.json",
                     "crates/tirith/assets/data/shared_services.txt",
                     "crates/tirith/assets/data/withheld_package_claims.txt",
                     "crates/tirith/assets/data/popular_packages.csv"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("inert input\n")
        shutil.copyfile(ROOT / ANCHOR, self.root / ANCHOR)
        self.manifest = self.root / ".github/threatdb-source-pins.json"
        pins.write_json(self.manifest, self.approved)
        pins.write_json(self.root / "reviewed.json", self.approved)
        self.notice = self.root / "NOTICE"
        self.original = self.notice_for(self.approved)
        self.notice.write_text(self.original)
        self.candidates = self.root / "candidates"
        self.output = self.root / "review"

    def notice_for(self, manifest):
        # An unrelated revision must not be rewritten by global SHA substitution.
        text = "Unrelated upstream: " + self.approved["sources"][OSSF]["commit"] + "\n"
        for key, entry in manifest["sources"].items():
            text += (f"  Source: https://github.com/{entry['repository']}\n"
                     f"  Pinned revision: {entry['commit']}\n  License: Fixture ({UPSTREAM[key][1]})\n")
        return text

    def discover(self, changed=(OSSF, DD), held=(), history_trees=None):
        fixture = {"commits": {}, "comparisons": {}}
        for key, pin in self.approved["sources"].items():
            repository = pin["repository"]
            old = pin["commit"]
            new = self.new[key] if key in changed else old
            date = NEW_DATE if key in changed else pin["commit_timestamp"]
            fixture["commits"][repository] = [{"sha": new, "commit": {
                "committer": {"date": date}, "message": "Assign IDs" if key == OSSF else UNTRUSTED,
            }}]
            if key in changed:
                fixture["comparisons"][f"{repository}:{old}...{new}"] = (
                    {"http_status": 422} if key in held else
                    {"status": "ahead", "ahead_by": 1, "total_commits": 1, "files": []})
        options = []
        if history_trees:
            # An HTTP 422 answered by exact local history, never a timestamp inference.
            options.append("--git-fallback")
            pin = self.approved["sources"][DD]
            repo, head = pin["repository"], self.new[DD]
            remote = fixture["git"] = {}
            commits = []
            for field in ("head", "base"):
                tree = history_trees[field]
                remote[f"/repos/{repo}/git/trees/{tree}"] = {
                    "sha": tree, "truncated": False, "tree": self.entries[DD][field],
                }
                current = field == "head"
                commits.append({
                    "sha": head if current else pin["commit"],
                    "parents": [{"sha": pin["commit"]}] if current else [],
                    "commit": {"message": UNTRUSTED, "tree": {"sha": tree},
                               "committer": {"date": NEW_DATE if current else pin["commit_timestamp"]}},
                })
            remote[f"/repos/{repo}/commits?sha={head}&per_page={pins.COMMITS_PER_PAGE}&page=1"] = commits
        api = self.root / "api.json"
        pins.write_json(api, fixture)
        subprocess.run([sys.executable, self.scripts / "threatdb_source_pins.py", "candidates", self.manifest,
                        "--output-dir", self.candidates, "--api-fixture", api, "--now", WHEN, *options],
                       check=True, cwd=self.root, capture_output=True, timeout=10)

    def validate(self, faults=None, expected=0, options=()):
        pins.write_json(self.root / "faults.json", faults or {})
        pins.write_json(self.root / "history.json", [])
        startup = self.scripts / "startup"
        startup.write_text("exit 66\n")
        env = dict(os.environ, GH_TOKEN="inert", GITHUB_TOKEN="inert", THREATDB_OSSF_MP_REF="wrong",
                   PATH=f".:{self.scripts}", BASH_ENV=str(startup), GIT_DIR="wrong", HTTPS_PROXY="inert",
                   TIRITH_THREATDB_SIGNING_KEY="inert", TIRITH_WATCHER_SIGNING_KEY="wrong", GITHUB_OUTPUT="inert")
        result = subprocess.run([sys.executable, self.scripts / "validate-threatdb-candidates.py",
                                 "--compiler", self.compiler, "--candidates", self.candidates, "--output", self.output,
                                 *options],
                                cwd=self.scripts, env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        self.assertNotIn(UNTRUSTED, result.stdout + result.stderr)
        self.history = load(self.root / "history.json")
        for row in self.history:
            self.assertFalse(Path(row["scratch"]).parent.parent.exists())
        for path in self.output.rglob("*"):
            if path.is_file():
                self.assertNotIn(UNTRUSTED, path.read_text())
        return load(self.output / "result.json")

    def assert_no_pair(self):
        self.assertFalse((self.output / "pins.json").exists())
        self.assertFalse((self.output / "NOTICE").exists())

    def test_exact_combination_reuses_verified_trees_with_matched_notice_and_only_review_files(self):
        self.discover()
        self.output = self.root / "fresh" / "review"
        result = self.validate()
        self.assertEqual(result["status"], "eligible")
        self.assertEqual(result["stale_sources"], [OSSF])
        self.assertEqual(result["proposal_sources"], [OSSF, DD])
        # Without comparison lists the trial can pass, but a person decides.
        self.assertFalse(result["automatic"])
        self.assertEqual(result["hold"], [{"reason": "not_compared", "examples": []}])
        self.assertEqual([row["changes"] for row in self.history if row["compiled"]], [[], [OSSF], [DD], [OSSF, DD]])
        self.assertEqual([row["borrowed"] for row in self.history], [[], [DD, TYPO], [OSSF, TYPO], [OSSF, DD, TYPO]])
        reports = [load(self.output / f"reports/{key}.json") for key in ("baseline", OSSF, DD, "combined")]
        self.assertEqual([r["reused_sources"] for r in reports], [row["borrowed"] for row in self.history])
        for feed in (FEODO, REGISTRY):
            self.assertEqual(len({r["rolling"][feed]["sha256"] for r in reports}), 4)
        # CISA returns identical bytes each trial, but completes anew before
        # Feodo, even though Feodo was launched first. Registry work finishes last.
        self.assertEqual(len({r["rolling"][CISA]["sha256"] for r in reports}), 1)
        for index, report in enumerate(reports, 1):
            rolling = report["rolling"]
            self.assertEqual(rolling[CISA]["retrieved_at"], f"2026-09-03T23:54:{index:02d}Z")
            self.assertEqual(rolling[FEODO]["retrieved_at"], f"2026-09-03T23:56:{index:02d}Z")
            self.assertEqual(rolling[FEODO]["sha256"], sha(f"# retrieval {index}\n192.0.2.1\n".encode()))
            self.assertEqual(rolling[REGISTRY]["retrieved_at"], f"2026-09-03T23:59:{index:02d}Z")
            self.assertEqual(report["retrieved_at"], WHEN)
        self.assertEqual(reports[2]["immutable"][OSSF], reports[0]["immutable"][OSSF])
        self.assertEqual(reports[3]["immutable"][OSSF], reports[1]["immutable"][OSSF])
        expected = {"result.json", "pins.json", "NOTICE"}
        expected.update(f"reports/{key}.json" for key in ("baseline", OSSF, DD, "combined"))
        self.assertEqual({str(p.relative_to(self.output)) for p in self.output.rglob("*") if p.is_file()}, expected)
        pair = load(self.output / "pins.json")
        # The fetcher's resolve command consumes a complete one-change manifest,
        # not the corresponding assessment from discovery's result.json.
        for key, report in zip((OSSF, DD), reports[1:3]):
            candidate = self.candidates / f"{key}.json"
            sources = {**self.approved["sources"], key: pair["sources"][key]}
            self.assertEqual(pins.load_manifest(candidate), {**self.approved, "sources": sources})
            self.assertEqual(report["pins_sha256"], sha(candidate.read_bytes()))
        combined = reports[-1]
        self.assertEqual(combined["pins_sha256"], sha((self.output / "pins.json").read_bytes()))
        self.assertEqual(combined["counts"][DD], {"accepted": 201, "rejected": 0})
        self.assertEqual(combined["parser_details"][TYPO]["deduplicated"], 1)
        self.assertEqual(combined["immutable"][OSSF]["root_tree"], self.trees[OSSF]["head"])
        self.assertEqual(combined["test_database"]["format"], 1)
        self.assertEqual(combined["test_database"]["packages"], 302)
        self.assertEqual(combined["test_database"]["sequence"], 2)
        self.assertEqual((self.output / "NOTICE").read_text(), self.notice_for(pair))
        self.assertEqual(self.notice.read_text(), self.original)
        self.assertEqual(load(self.manifest), self.approved)

    def test_unproved_and_failed_sources_stay_reviewed_without_masking_failure(self):
        self.discover(changed=(OSSF, DD, TYPO), held=(DD,))
        result = self.validate({OSSF: "compile"}, expected=1)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["failed_sources"], [OSSF])
        self.assertEqual(result["skipped_sources"], [DD])
        self.assertIsNone(result["upstream_observations"]["sources"][DD]["ahead_by"])
        self.assertEqual(result["proposal_sources"], [TYPO])
        self.assertEqual([row["changes"] for row in self.history], [[], [OSSF], [TYPO], [TYPO]])
        proposed = load(self.output / "pins.json")
        for key in (OSSF, DD):
            self.assertEqual(proposed["sources"][key], self.approved["sources"][key])
        self.assertEqual((self.output / "NOTICE").read_text(), self.notice_for(proposed))
        self.assertEqual(load(self.output / f"reports/{OSSF}.json")["phase"], "compile")

    def test_partial_after_two_fetch_failures_reuses_only_passed_revisions(self):
        self.discover(changed=(OSSF, DD, TYPO))
        result = self.validate({OSSF: "sparse_timeout", DD: "git_failure"}, expected=1)
        self.assertEqual((result["status"], result["failed_sources"], result["proposal_sources"]),
                         ("partial", [OSSF, DD], [TYPO]))
        self.assertEqual([row["borrowed"] for row in self.history],
                         [[], [DD, TYPO], [OSSF, TYPO], [OSSF, DD], [OSSF, DD, TYPO]])
        self.assertEqual([row["label"] for row in self.history if row["compiled"]], ["baseline", TYPO, "combined"])
        for key, step, failure, code in ((OSSF, "sparse", "timeout", 124), (DD, "revision_fetch", "command_failed", 128)):
            report = load(self.output / f"reports/{key}.json")
            self.assertEqual((report["fetch_source"], report["fetch_step"], report["failure"], report["exit_code"]),
                             (key, step, failure, code))
        combined = load(self.output / "reports/combined.json")
        for key in (OSSF, DD):
            self.assertEqual(combined["immutable"][key]["commit"], self.approved["sources"][key]["commit"])
        self.assertEqual(combined["immutable"][TYPO]["commit"], self.new[TYPO])

    def test_registry_refusal_withholds_only_ossf_without_package_evidence(self):
        self.discover(changed=(OSSF, DD, TYPO))
        result = self.validate({OSSF: "registry_refused"}, expected=1)
        self.assertEqual((result["status"], result["failed_sources"], result["proposal_sources"]),
                         ("partial", [OSSF], [DD, TYPO]))
        failed = load(self.output / f"reports/{OSSF}.json")
        self.assertEqual((failed["fetch_source"], failed["fetch_step"], failed["failure"]),
                         (REGISTRY, "snapshot", "command_failed"))
        self.assertNotIn("rolling", failed)
        self.assertNotIn("counts", failed)
        self.assertEqual([row["changes"] for row in self.history if row["compiled"]],
                         [[], [DD], [TYPO], [DD, TYPO]])
        proposal = load(self.output / "pins.json")["sources"]
        self.assertEqual(proposal[OSSF], self.approved["sources"][OSSF])
        for key in (DD, TYPO):
            self.assertEqual(proposal[key]["commit"], self.new[key])

    def test_missing_swapped_or_future_download_evidence_blocks_compilation(self):
        self.discover(changed=(OSSF, DD, TYPO))
        faults = {OSSF: "missing_download", DD: "swapped_download", TYPO: "future_download"}
        result = self.validate(faults, expected=1)
        self.assertEqual(result["failed_sources"], list(faults))
        self.assertEqual([row["label"] for row in self.history if row["compiled"]], ["baseline"])
        for key in faults:
            report = load(self.output / f"reports/{key}.json")
            self.assertEqual(report["phase"], "provenance")
            self.assertEqual(report["failure"], "missing_or_invalid_input" if key == OSSF
                             else "download_evidence_mismatch")
        self.assert_no_pair()

    def test_fetch_diagnostics_allow_only_local_source_and_stage_names(self):
        self.discover(changed=(DD,))
        for fault, source, step, category in (
            ("too_large", OSSF, "file_cap", "preflight"), ("curl_timeout", FEODO, "download", "timeout"),
            ("registry_timeout", REGISTRY, "snapshot", "timeout"),
            ("invalid_marker", "transaction", "fetch", "command_failed"),
        ):
            with self.subTest(fault=fault):
                self.output = self.root / fault
                self.validate({"baseline": fault}, expected=1)
                report = load(self.output / "reports/baseline.json")
                self.assertEqual((report["fetch_source"], report["fetch_step"], report["failure"]),
                                 (source, step, category))
                self.assert_no_pair()

    def test_tampered_passed_checkout_cannot_reach_combined_compiler(self):
        self.discover(changed=(OSSF,))
        for fault in ("poison_content", "poison_license", "poison_head", "poison_origin"):
            with self.subTest(fault=fault):
                self.output = self.root / fault
                result = self.validate({OSSF: fault}, expected=1)
                self.assertEqual(result["failure"], "combined_failed")
                report = load(self.output / "reports/combined.json")
                self.assertEqual((report["fetch_source"], report["fetch_step"]), (OSSF, "reuse"))
                self.assertEqual([row["label"] for row in self.history if row["compiled"]], ["baseline", OSSF])
                self.assert_no_pair()

    def test_workflow_withholds_review_until_main_is_verified(self):
        self.discover(changed=(OSSF, DD), held=(DD,))
        self.output = self.root / "threatdb-review"
        self.assertEqual(self.validate(expected=1)["proposal_sources"], [OSSF])

        # Execute the review step alone. The upload requires this step to succeed
        # even when a partial proposal made the preceding validation step fail.
        workflow = (ROOT / ".github/workflows/threatdb-source-pins.yml").read_text()
        step = workflow.split("\n        id: review\n", 1)[1].split("\n      - ", 1)[0]
        script = step.split("        run: |\n", 1)[1]
        summary = self.root / "summary"
        gh = self.scripts / "gh"
        gh.write_text('#!/bin/sh\nprintf "%s\\n" "$FIXTURE_HEAD"\nexit "$FIXTURE_STATUS"\n')
        gh.chmod(0o700)
        (self.scripts / "timeout").symlink_to(shutil.which("timeout") or shutil.which("gtimeout"))
        (self.scripts / "jq").symlink_to(shutil.which("jq"))
        checkout = "a" * 40
        for head, status, reason in (
                ("b" * 40, 0, "main changed since checkout"),
                (checkout, 1, "could not verify"),
                ("", 0, "could not verify"),
                (checkout, 0, None)):
            with self.subTest(head=head, status=status):
                summary.write_text("")
                outputs = self.root / "outputs"
                outputs.write_text("")
                env = dict(PATH=str(self.scripts), RUNNER_TEMP=str(self.root), GITHUB_STEP_SUMMARY=str(summary),
                           GITHUB_OUTPUT=str(outputs),
                           GITHUB_REPOSITORY="owner/project", GITHUB_SHA=checkout,
                           FIXTURE_HEAD=head, FIXTURE_STATUS=str(status))
                result = subprocess.run(["/bin/bash", "-c", script], env=env, cwd=self.root,
                                        capture_output=True, text=True, timeout=5)
                text = summary.read_text()
                self.assertIn(f"Unproved: {DD}", text, result.stderr)
                if reason:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("validation: withheld", text)
                    self.assertIn(reason, text)
                    self.assertNotIn("validation: partial", text)
                    self.assertNotIn("Reviewable:", text)
                    self.assertEqual(outputs.read_text(), "")
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("validation: partial", text)
                    self.assertIn(f"Reviewable: {OSSF}", text)
                    self.assertIn("Needs a person: not_compared", text)
                    self.assertEqual(outputs.read_text(), "automatic=false\n")

    def test_missing_comparison_lists_leave_the_trials_valid_and_the_decision_to_a_person(self):
        self.discover(changed=(TYPO,))
        result = self.validate(options=("--references", self.root / "missing"))
        self.assertEqual((result["status"], result["proposal_sources"]), ("eligible", [TYPO]))
        self.assertIs(result["automatic"], False)
        self.assertTrue(result["hold"][0]["reason"].startswith("no_comparison:"))
        report = load(self.output / "reports/combined.json")
        self.assertEqual((report["status"], report["adoption"]["hold"]), ("passed", result["hold"]))

    def test_no_changes_needs_neither_network_nor_compiler(self):
        self.discover(changed=())
        self.compiler.unlink()
        result = self.validate()
        self.assertEqual((result["status"], result["phase"], result["changed"]), ("current", "complete", False))
        self.assertEqual(self.history, [])
        self.assert_no_pair()

    def test_held_only_is_not_healthy(self):
        self.compiler.unlink()
        for held in ((DD,), pins.SOURCE_ORDER):
            with self.subTest(held=held):
                self.candidates = self.root / f"candidates-{len(held)}"
                self.output = self.root / f"review-{len(held)}"
                self.discover(changed=held, held=held)
                result = self.validate(expected=1)
                self.assertEqual((result["status"], result["failure"]), ("failed", "unproved_sources"))
                self.assertEqual(result["skipped_sources"], list(held))
                self.assertFalse(result["changed"])
                for key in held:
                    self.assertIsNone(result["upstream_observations"]["sources"][key]["ahead_by"])
                self.assertEqual(self.history, [])
                self.assert_no_pair()

    def test_held_discovery_must_still_be_complete_and_not_symlinked(self):
        self.discover(changed=(DD,), held=(DD,))
        original = self.candidates
        self.candidates = self.root / "alias"
        self.candidates.symlink_to(original, target_is_directory=True)
        self.assertEqual(self.validate(expected=1)["phase"], "discovery")
        self.assertEqual(self.history, [])
        self.assert_no_pair()
        self.output = self.root / "missing-report"
        self.candidates = original
        (original / "report.md").unlink()
        self.assertEqual(self.validate(expected=1)["failure"], "incomplete_discovery")
        self.assertEqual(self.history, [])
        self.assert_no_pair()

    def test_history_proof_must_match_both_checked_out_trees(self):
        for field in ("base", "head", None):
            with self.subTest(field=field):
                self.candidates = self.root / f"candidates-{field}"
                self.output = self.root / f"trees-{field}"
                trees = self.trees[DD].copy()
                if field:
                    trees[field] = "b" * 40
                self.discover(changed=(DD,), held=(DD,), history_trees=trees)
                result = self.validate(expected=1 if field else 0)
                if field:
                    self.assertEqual(load(self.output / f"reports/{DD}.json")["failure"], "tree_proof_mismatch")
                    self.assert_no_pair()
                else:
                    self.assertEqual(result["proposal_sources"], [DD])

    def test_changed_reviewed_baseline_is_rejected_before_fetch(self):
        self.discover()
        with self.manifest.open("a") as file:
            file.write("\n")
        self.assertEqual(self.validate(expected=1)["failure"], "stale_baseline")
        self.assertEqual(self.history, [])
        self.assert_no_pair()

    def test_partial_discovery_does_not_qualify_an_unrelated_subset(self):
        self.discover()
        (self.candidates / f"{DD}.json").unlink()
        self.assertEqual(self.validate(expected=1)["status"], "failed")
        self.assertEqual(self.history, [])
        self.assert_no_pair()

    def test_build_input_drift_withholds_an_otherwise_valid_pair(self):
        self.discover(changed=(DD,))
        result = self.validate({"combined": "build_drift"}, expected=1)
        self.assertEqual(result["failure"], "inputs_changed")
        self.assertEqual(result["proposal_sources"], [])
        self.assert_no_pair()

    def test_notice_must_match_the_reviewed_repository_and_pin(self):
        self.discover()
        self.notice.write_text(self.original.replace("Pinned revision: ", "Pinned revision: x", 1))
        self.assertEqual(self.validate(expected=1)["failure"], "notice_drift")
        self.assertEqual(self.history, [])
        self.assert_no_pair()

    def test_fetch_or_attribution_failure_cannot_advance_that_source(self):
        self.discover()
        result = self.validate({OSSF: "fetch", DD: "license"}, expected=1)
        self.assertEqual(result["failed_sources"], [OSSF, DD])
        self.assertEqual(load(self.output / f"reports/{DD}.json")["failure"], "license_drift")
        self.assertEqual([row["label"] for row in self.history if row["compiled"]], ["baseline"])
        self.assert_no_pair()

    def test_mismatched_snapshots_or_incomplete_metadata_fail_closed(self):
        self.discover(changed=(OSSF, DD, TYPO))
        result = self.validate({OSSF: "wrong_pin", DD: "binding", TYPO: "missing_counts"}, expected=1)
        self.assertEqual(result["failed_sources"], [OSSF, DD, TYPO])
        self.assertEqual(load(self.output / f"reports/{OSSF}.json")["failure"], "pin_mismatch")
        self.assertEqual(load(self.output / f"reports/{DD}.json")["failure"], "compiler_binding_mismatch")
        self.assert_no_pair()

    def test_inconsistent_or_lossy_parser_evidence_is_not_reviewable(self):
        self.discover(changed=(OSSF, DD, TYPO))
        faults = {OSSF: "bad_detail", DD: "skipped", TYPO: "loss"}
        result = self.validate(faults, expected=1)
        self.assertEqual(result["failed_sources"], list(faults))
        for key, category in zip(faults, ("invalid_parser_counts", "parser_coverage_mismatch", "source_loss")):
            report = load(self.output / f"reports/{key}.json")
            self.assertEqual((report["phase"], report["failure"]), ("artifacts", category))
        self.assert_no_pair()

    def test_checkout_and_compiler_failures_preserve_sanitized_categories(self):
        self.discover(changed=(OSSF, DD, TYPO))
        faults = {OSSF: "wrong_head", DD: "timeout", TYPO: "no_artifacts"}
        self.validate(faults, expected=1)
        for key, phase, failure in ((OSSF, "provenance", "checkout_mismatch"),
                                    (DD, "compile", "timeout"),
                                    (TYPO, "artifacts", "missing_or_invalid_input")):
            report = load(self.output / f"reports/{key}.json")
            self.assertEqual((report["phase"], report["failure"]), (phase, failure))
        self.assert_no_pair()

    def test_combined_trial_cannot_reuse_single_successes_or_incomplete_output(self):
        self.discover(changed=(OSSF,))
        for fault in ("tree_drift", "compile", "truncated", "version", "sequence", "timestamp", "sections", "signer"):
            with self.subTest(fault=fault):
                self.output = self.root / fault
                result = self.validate({"combined": fault}, expected=1)
                self.assertEqual(result["successful_sources"], [OSSF])
                self.assertEqual(result["failure"], "combined_failed")
                self.assertEqual(result["proposal_sources"], [])
                self.assert_no_pair()


if __name__ == "__main__":
    if Path(__file__).name == "fixture-compiler":
        sys.exit(fixture_compiler())
    if sys.argv[1:2] == ["--compiler"]:
        NATIVE_COMPILER = Path(sys.argv[2]).resolve(strict=True)
        del sys.argv[1:3]
    unittest.main()
