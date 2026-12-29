#!/usr/bin/env python3
"""Exercise checked changes against private, file-only Git repositories, never a real release."""

import base64
from concurrent.futures import ThreadPoolExecutor
from email.utils import formatdate
import hashlib
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import NamedTuple
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit


SPEC = importlib.util.spec_from_file_location(
    "transaction", Path(__file__).with_name("threatdb-publication-transaction.py")
)
TX = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TX)
MANIFEST, INDEX, BASELINE = TX.MANIFEST, TX.INDEX, TX.BASELINE
CONTEXTS = ("Build", "Rust CI")


def legacy(files):
    name = json.loads(files[MANIFEST])["url"].rsplit("/", 1)[1]
    return {MANIFEST: files[MANIFEST], name: files[name]}


class ReleaseStore(TX.GitHub):
    """Local release and read-only policy responses; no live GitHub calls."""

    def __init__(self, files):
        self.publisher = {"THREATDB_REF_PROTECTED": "false", "GH_TOKEN": "inert", "GITHUB_REPOSITORY_ID": "17"}
        # The roles GitHub reports for a job token, observed on 2026-12-26 with
        # contents: write and, identically, with contents: read.
        self.repository = {"full_name": TX.REPOSITORY, "id": 17, "default_branch": "main",
                           "archived": False, "disabled": False, "permissions": dict.fromkeys(
                               ("admin", "maintain", "push", "triage", "pull"), False)}
        self.installed = {"total_count": 1, "repositories": [self.repository]}
        self.branch = {"name": "main", "protected": False, "protection": {"enabled": False,
                       "required_status_checks": {"enforcement_level": "off", "contexts": [], "checks": []}}}
        self.rulesets = [{"id": 17, "source": TX.REPOSITORY, "target": "tag", "enforcement": "active"}]
        self.ruleset_details = {}
        self.rules = []
        self.metadata = {"id": 42, "tag_name": "threatdb-current", "draft": False,
                         "prerelease": True, "immutable": False}
        self.rows = {}
        self.next_id = 1
        self.deleted = []
        for name, data in files.items():
            self.put(name, data)

    def authorize_main(self, expected):
        with patch.dict(os.environ, self.publisher, clear=True):
            super().authorize_main(expected)

    def _authorization_get(self, path, deadline):
        if path == "/branches/main":
            document = {"commit": {"sha": self.head()}} | self.branch
        elif path.startswith("/rulesets/"):
            document = self.ruleset_details[path]
        else:
            document = {"": self.repository, self.installation: self.installed,
                        "/rulesets?includes_parents=true&per_page=100": self.rulesets,
                        "/rules/branches/main?per_page=100": self.rules}[path]
        headers = f"HTTP/2.0 200 OK\r\nDate: {formatdate(usegmt=True)}\r\n\r\n"
        return headers.encode() + TX.VERIFY.canonical(document)

    def view(self):
        assets = [{"id": ident, "name": name, "state": "uploaded", "size": len(data),
                   "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
                  for ident, (name, data) in self.rows.items()]
        return TX.Inventory.parse({"id": TX.GitHub.release_id(self.metadata),
                                   "tagName": self.metadata["tag_name"], "assets": assets}, live=True)

    def files(self):
        return dict(self.rows.values())

    def cold_failure(self, generation):
        if not hasattr(self, "readback") or self.readback["generation"] != generation:
            raise ValueError("missing proof; reconcile both surfaces first")
        return self.readback

    def get(self, ident):
        return self.rows[ident][1]

    def put(self, name, data):
        if name in self.files():
            raise FileExistsError(name)
        self.rows[self.next_id] = (name, data)
        self.next_id += 1

    def add(self, release_id, path):
        if release_id != self.metadata["id"]:
            raise FileNotFoundError("captured release no longer exists")
        self.put(path.name, path.read_bytes())

    def rename(self, ident, name):
        if name in self.files():
            raise FileExistsError(name)
        self.rows[ident] = (name, self.get(ident))

    def remove(self, ident):
        name, _ = self.rows.pop(ident)
        self.deleted.append(name)


class CountedStore(ReleaseStore):
    """Log every fallback mutation request, even one that then fails."""

    def __init__(self, files):
        self.log = []
        super().__init__(files)

    def add(self, release_id, path):
        self.log.append("fallback")
        super().add(release_id, path)

    def rename(self, ident, name):
        self.log.append("fallback")
        super().rename(ident, name)

    def remove(self, ident):
        self.log.append("fallback")
        super().remove(ident)


class CheckedGit(TX.Git):
    """The owner-side caller, for disposable file remotes only.

    Hold the publisher between creating the exact commit and its first fallback
    write until the compiled verifier accepts that commit's receipts and a fresh
    head. checks() returns SYNTHETIC receipts: this is not hosted evidence, a
    live route or permission to publish. during() lets another writer interfere.
    used holds the (run, job) pairs that earlier phases consumed.
    """

    def __init__(self, repo, remote, env, *, phase, accepted, checks, log, used=(), during=lambda moment: None):
        super().__init__(repo, remote, env)
        self.phase, self.accepted, self.checks, self.log, self.during = phase, accepted, checks, log, during
        self.used = list(used)

    def proposal(self, receipts, observed, used=None):
        return [["source", self.pinned], *(["require", name] for name in CONTEXTS),
                *(["used", *pair] for pair in (self.used if used is None else used)),
                ["proposal", self.phase, *self.binding, observed], *receipts]

    def candidate(self, phase, sequence, key):
        self.pinned = self.head()
        candidate = super().candidate(phase, sequence, key)
        if candidate == self.pinned:
            # No index to retire: no commit, no receipts and no write to hold.
            noop = [["source", candidate], *(["require", name] for name in CONTEXTS),
                    ["noop", self.phase, candidate, self.main()]]
            TX.require(self.accepted(noop, "--before-write"), "unchecked publication proposal")
            self.log.append("checked")
            return candidate
        self.binding = self.run("rev-parse", candidate + "^").stdout.decode().strip(), candidate
        self.receipts = self.checks(*self.binding)
        self.during("checks")
        self.observed = self.main()
        TX.require(self.accepted(self.proposal(self.receipts, self.observed), "--before-write"),
                   "unchecked publication proposal")
        self.log.append("checked")
        self.during("acceptance")
        return candidate

    def submit(self, change):
        self.log.append("main")
        return super().submit(change)


class Surfaces(NamedTuple):
    """Both sides as read back, never as planned."""
    head: str
    inventory: str
    writes: int
    contents: tuple


class TransactionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.remote = self.root / "main.git"
        self.work = self.root / "writer"
        # Drop inherited credentials, repository/config overrides and hooks.
        self.env = {
            "PATH": os.environ["PATH"], "HOME": str(self.root), "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TEMPLATE_DIR": "", "GIT_ALLOW_PROTOCOL": "file",
            "GIT_TERMINAL_PROMPT": "0", "GIT_AUTHOR_NAME": "fixture", "GIT_COMMITTER_NAME": "fixture",
            "GIT_AUTHOR_EMAIL": "test@example.invalid", "GIT_COMMITTER_EMAIL": "test@example.invalid",
        }
        for path, flags in ((self.remote, ["--bare"]), (self.work, [])):
            self.git(self.root, "init", "-q", "--initial-branch=main", "--object-format=sha1", *flags, str(path))
        self.private = self.root / "fixture.der"
        self.private.write_bytes(bytes.fromhex("302e020100300506032b657004220420") + bytes([37]) * 32)
        self.key = subprocess.check_output([
            "openssl", "pkey", "-inform", "DER", "-in", str(self.private), "-pubout", "-outform", "DER",
        ], env=self.env)[-32:]
        self.old = self.generation(7, "70-1")
        self.new = self.generation(8, "80-1")
        self.source = self.commit({MANIFEST: self.old[MANIFEST], "NOTICE": b"keep\n"})
        self.git(self.work, "push", "-q", str(self.remote), "HEAD:refs/heads/main")

    def sign(self, data):
        payload = self.root / "payload"
        payload.write_bytes(data)
        return subprocess.check_output([
            "openssl", "pkeyutl", "-sign", "-inkey", str(self.private), "-keyform", "DER",
            "-rawin", "-in", str(payload),
        ], env=self.env)

    def signed(self, document):
        payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
        signature = base64.b64encode(self.sign(payload)).decode()
        return json.dumps({**document, "signature": signature}).encode() + b"\n"

    def generation(self, sequence, run):
        files, assets = {}, []
        for fmt in (1, 2):
            name = f"tirith-threatdb-{'v2-' if fmt == 2 else ''}{run}.dat"
            header = bytearray(108)
            header[:8] = b"TIRITHDB"
            header[8:12] = fmt.to_bytes(4, "little")
            header[20:28] = sequence.to_bytes(8, "little")
            header[76:108] = hashlib.sha256(self.key).digest()
            body = b"inert transaction fixture " + run.encode()
            data = bytes(header) + self.sign(header + body) + body
            files[name] = data
            fields = {"url": TX.VERIFY.FALLBACK + name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            assets.append({**fields, "format": fmt, "filename": name})
            if fmt == 1:
                files[MANIFEST] = self.signed({**fields, "version": sequence})
            else:
                assets[-1]["min_tirith_version"] = "0.4.0"
        files[INDEX] = files[BASELINE] = self.signed({"assets": assets, "manifest_version": 2, "sequence": sequence})
        return files

    def snapshot(self, files):
        directory = Path(tempfile.mkdtemp(dir=self.root))
        assets = []
        for name, data in files.items():
            (directory / name).write_bytes(data)
            assets.append({"name": name, "size": len(data)})
        (directory / "release.json").write_text(json.dumps({"tagName": "threatdb-current", "assets": assets}))
        return directory

    def git(self, repo, *args, check=True):
        return subprocess.run(["git", *args], cwd=repo, env=self.env, check=check,
                              capture_output=True, timeout=15, stdin=subprocess.DEVNULL)

    def head(self):
        return self.git(self.remote, "rev-parse", "refs/heads/main").stdout.decode().strip()

    def clone(self):
        other = self.root / "second-writer"
        self.git(self.root, "clone", "-q", "--no-local", str(self.remote), str(other))
        return other

    def commit(self, files, repo=None):
        repo = repo or self.work
        for name, data in files.items():
            path = repo / name
            if data is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-qm", "synthetic change")
        return self.git(repo, "rev-parse", "HEAD").stdout.decode().strip()

    def proposal(self, candidate, **overrides):
        args = dict(phase="manifest", source=self.source, main=self.head(), candidate=candidate,
                    sequence=8, generation="80-1", v2="true", before=self.snapshot(legacy(self.old)),
                    after=self.snapshot(legacy(self.old) | legacy(self.new)))
        return args | overrides

    def prepare(self, args, repo=None):
        return TX.prepare(repo or self.work, self.key, **args)

    def submit(self, change, repo=None):
        # Exercise the same exact lease and push receipt as the main job, with
        # protocols restricted to this disposable file-only repository.
        git = TX.Git(repo or self.work, str(self.remote), self.env)
        change.confirm(git.submit(change), self.head())

    def publish(self):
        args = self.proposal(self.commit({MANIFEST: self.new[MANIFEST]}))
        self.submit(self.prepare(args))
        args.update(phase="index", main=self.head(), candidate=self.commit({INDEX: self.new[INDEX]}),
                    after=self.snapshot(legacy(self.old) | self.new))
        self.submit(self.prepare(args))
        self.assertEqual(self.git(self.remote, "show", f"main:{INDEX}").stdout, self.new[INDEX])

    def next_manifest(self, v2):
        self.publish()
        source = self.head()
        next_gen = self.generation(9, "90-1")
        prior = legacy(self.old) | self.new
        args = self.proposal(self.commit({MANIFEST: next_gen[MANIFEST]}), source=source,
                             before=self.snapshot(prior), after=self.snapshot(prior | legacy(next_gen)),
                             sequence=9, generation="90-1", v2=v2)
        self.submit(self.prepare(args))
        args.update(main=self.head())
        return args, prior, next_gen

    def test_publish_add_and_replace_signed_index(self):
        args, prior, next_gen = self.next_manifest("true")
        args.update(phase="index", candidate=self.commit({INDEX: next_gen[INDEX]}),
                    after=self.snapshot(prior | next_gen))
        self.submit(self.prepare(args))
        for name in (MANIFEST, INDEX):
            self.assertEqual(self.git(self.remote, "show", f"main:{name}").stdout, next_gen[name])
        self.assertEqual(self.git(self.remote, "show", "main:NOTICE").stdout, b"keep\n")

    def test_rollback_retires_fallback_first_preserving_exact_signed_baseline_and_assets(self):
        args, prior, next_gen = self.next_manifest("false")
        candidate = self.commit({INDEX: None})
        args.update(phase="retire", candidate=candidate)
        retired = prior | legacy(next_gen)
        del retired[INDEX]
        replacement = self.generation(8, "80-2")
        broken = "tirith-threatdb-v2-80-1.dat"
        for invalid in (retired | {INDEX: self.new[INDEX]},
                        {k: v for k, v in retired.items() if k != BASELINE},
                        retired | {BASELINE: replacement[BASELINE]},
                        retired | {broken: b"X" + retired[broken][1:]}):
            with self.assertRaises(ValueError):
                self.prepare(args | {"after": self.snapshot(invalid)})
        # An incomplete download is not a negative release-asset observation.
        (args["after"] / INDEX).unlink()
        with self.assertRaises(OSError):
            self.prepare(args)
        args["after"] = self.snapshot(retired)
        with self.assertRaisesRegex(ValueError, "activation gate"):
            self.prepare(args | {"v2": "true"})
        self.assertEqual(self.head(), args["main"])
        self.submit(self.prepare(args))
        names = self.git(self.remote, "ls-tree", "--name-only", "main").stdout.splitlines()
        self.assertNotIn(INDEX.encode(), names)
        self.assertNotIn(BASELINE.encode(), names)
        self.assertEqual(self.git(self.remote, "show", f"main:{MANIFEST}").stdout, next_gen[MANIFEST])
        self.assertEqual((args["after"] / BASELINE).read_bytes(), self.new[INDEX])

    def test_already_retired_primary_still_requires_fallback_retirement(self):
        prior = self.old
        args = self.proposal(self.commit({MANIFEST: self.new[MANIFEST]}), v2="false",
                             before=self.snapshot(prior), after=self.snapshot(prior | legacy(self.new)))
        self.submit(self.prepare(args))
        args.update(phase="retire", main=self.head())
        with self.assertRaisesRegex(ValueError, "fallback index"):
            self.prepare(args)
        retired = prior | legacy(self.new)
        del retired[INDEX]
        change = self.prepare(args | {"after": self.snapshot(retired)})
        self.assertEqual(change.expected_main, change.candidate)
        change.confirm(0, self.head())

    def test_main_movement_disallows_rebase_even_for_unrelated_content(self):
        other = self.clone()
        args = self.proposal(self.commit({MANIFEST: self.new[MANIFEST]}))
        checked_before_move = self.prepare(args)
        moved = self.commit({"NOTICE": b"independent update"}, other)
        self.git(other, "push", "-q", str(self.remote), "HEAD:refs/heads/main")
        with self.assertRaisesRegex(ValueError, "main moved"):
            self.prepare(args | {"main": self.head()})
        with self.assertRaisesRegex(ValueError, "hold for reconciliation"):
            self.submit(checked_before_move)
        self.assertEqual(self.head(), moved)
        self.assertEqual(self.git(self.remote, "show", "main:NOTICE").stdout, b"independent update")

    def test_cas_lost_after_check_even_when_push_would_fast_forward(self):
        args = self.proposal(self.commit({MANIFEST: self.new[MANIFEST]}))
        self.submit(self.prepare(args))
        args.update(phase="index", main=self.head(), candidate=self.commit({INDEX: self.new[INDEX]}),
                    after=self.snapshot(legacy(self.old) | self.new))
        change = self.prepare(args)
        # Simulate a competing rollback to an ancestor in the isolated remote.
        self.git(self.remote, "update-ref", "refs/heads/main", self.source, change.expected_main)
        with self.assertRaisesRegex(ValueError, "hold for reconciliation"):
            self.submit(change)
        self.assertEqual(self.head(), self.source)

    def test_equal_remote_candidate_is_not_a_successful_compare_and_set(self):
        change = self.prepare(self.proposal(self.commit({MANIFEST: self.new[MANIFEST]})))
        self.git(self.work, "push", "-q", str(self.remote), "HEAD:refs/heads/main")
        with self.assertRaisesRegex(ValueError, "hold for reconciliation"):
            self.submit(change)
        self.assertEqual(self.head(), change.candidate)

    def test_rejected_push_leaves_prior_main_and_requires_reconciliation(self):
        change = self.prepare(self.proposal(self.commit({MANIFEST: self.new[MANIFEST]})))
        hook = self.remote / "hooks" / "pre-receive"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o700)
        with self.assertRaisesRegex(ValueError, "hold for reconciliation"):
            self.submit(change)
        self.assertEqual(self.head(), self.source)
        self.assertEqual(self.git(self.remote, "show", f"main:{MANIFEST}").stdout, self.old[MANIFEST])
        with self.assertRaises(ValueError):
            change.confirm(0, self.head())

    def test_two_checked_writers_only_one_wins(self):
        other = self.clone()
        competing = self.generation(8, "80-2")
        one = self.prepare(self.proposal(self.commit({MANIFEST: self.new[MANIFEST]})))
        two = self.prepare(self.proposal(self.commit({MANIFEST: competing[MANIFEST]}, other),
                                         generation="80-2", after=self.snapshot(legacy(self.old) | legacy(competing))), other)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = {pool.submit(self.submit, plan, repo): plan for plan, repo in ((one, self.work), (two, other))}
        self.assertEqual([plan.candidate for f, plan in futures.items() if not f.exception()], [self.head()])
        loser, = [f.exception() for f in futures if f.exception()]
        self.assertIsInstance(loser, ValueError)
        self.assertIn("hold for reconciliation", str(loser))

    def test_older_release_does_not_allow_rollback_of_newer_primary(self):
        current = self.commit({MANIFEST: self.new[MANIFEST]})
        self.submit(self.prepare(self.proposal(current)))
        # A lagging fallback cannot lower the floor set by the primary.
        replay = self.generation(8, "80-2")
        before = legacy(self.old) | {"tirith-threatdb-80-1.dat": self.new["tirith-threatdb-80-1.dat"]}
        args = self.proposal(self.commit({MANIFEST: replay[MANIFEST]}), source=current, generation="80-2",
                             before=self.snapshot(before), after=self.snapshot(before | legacy(replay)))
        with self.assertRaisesRegex(ValueError, "stale"):
            self.prepare(args)
        self.assertEqual(self.head(), current)

    def test_stale_sequence_on_fallback_or_retained_baseline(self):
        fresh = self.generation(9, "90-1")
        args = self.proposal(self.commit({MANIFEST: self.new[MANIFEST]}))
        for name in (MANIFEST, INDEX, BASELINE):
            prior = legacy(self.old) | {name: fresh[name]} | {k: v for k, v in fresh.items() if k.endswith(".dat")}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "stale"):
                self.prepare(args | {"before": self.snapshot(prior), "after": self.snapshot(prior | legacy(self.new))})
        with self.assertRaisesRegex(ValueError, "run or attempt"):
            self.prepare(args | {"generation": "80-2"})
        self.assertEqual(self.head(), self.source)

    def test_wrong_signature_or_signed_cross_generation_index_is_refused(self):
        bad = json.loads(self.new[MANIFEST])
        bad["signature"] = base64.b64encode(bytes(64)).decode()
        with self.assertRaisesRegex(ValueError, "signature"):
            self.prepare(self.proposal(self.commit({MANIFEST: json.dumps(bad).encode()})))
        self.git(self.work, "switch", "--detach", self.source)
        args = self.proposal(self.commit({MANIFEST: self.new[MANIFEST]}))
        self.submit(self.prepare(args))
        wrong = json.loads(self.new[INDEX])
        del wrong["signature"]
        wrong["assets"][0]["sha256"] = "0" * 64
        forged = self.signed(wrong)
        args.update(phase="index", main=self.head(), candidate=self.commit({INDEX: forged}),
                    after=self.snapshot(legacy(self.old) | self.new | {INDEX: forged, BASELINE: forged}))
        with self.assertRaisesRegex(ValueError, "disagrees"):
            self.prepare(args)
        self.assertEqual(self.head(), args["main"])

    def test_ordinary_and_publication_paths_refuse_hidden_changes_and_renames(self):
        ordinary = self.commit({"NOTICE": b"unrelated"})
        TX.CHECK.ordinary_change(self.work, self.source, ordinary, self.key)
        for files in ({MANIFEST: self.new[MANIFEST], "unrelated\nfile": b"extra"},
                      {MANIFEST: None, "moved/" + MANIFEST: self.old[MANIFEST]},
                      {"nested/" + INDEX.upper(): self.new[INDEX]}, {BASELINE: self.new[BASELINE]},
                      {INDEX: self.new[INDEX]}, {MANIFEST: self.new[MANIFEST], "NOTICE": None}):
            self.git(self.work, "switch", "--detach", self.source)
            candidate = self.commit(files)
            with self.subTest(paths=list(files)), self.assertRaisesRegex(ValueError, "checked publication"):
                TX.CHECK.ordinary_change(self.work, self.source, candidate, self.key)
            with self.assertRaisesRegex(ValueError, "unexpected changed paths"):
                self.prepare(self.proposal(candidate))
        self.assertEqual(self.head(), self.source)

    def test_pointer_must_be_a_regular_nonexecutable_git_blob(self):
        path = self.work / MANIFEST
        path.unlink()
        path.symlink_to("NOTICE")
        with self.assertRaisesRegex(ValueError, "path or mode"):
            self.prepare(self.proposal(self.commit({})))
        self.git(self.work, "switch", "--detach", self.source)
        path.write_bytes(self.new[MANIFEST])
        self.git(self.work, "add", "--chmod=+x", MANIFEST)
        self.git(self.work, "commit", "-qm", "executable pointer")
        candidate = self.git(self.work, "rev-parse", "HEAD").stdout.decode().strip()
        with self.assertRaisesRegex(ValueError, "path or mode"):
            self.prepare(self.proposal(candidate))


    def workflow(self, v2, prior=None, store=ReleaseStore, run="80-1"):
        api = store(legacy(self.old) if prior is None else prior)
        api.head = self.head
        state = Path(tempfile.mkdtemp(dir=self.root))
        tx = TX.Publication(TX.Git(self.work, str(self.remote), self.env), api, state,
                            self.key, self.source, run, v2)
        tx.capture()
        for name, data in (self.new if v2 == "true" else legacy(self.new)).items():
            (self.work / name).write_bytes(data)
        if v2 == "false" and prior and (INDEX in prior or BASELINE in prior):
            (self.work / BASELINE).write_bytes(prior.get(INDEX) or prior[BASELINE])
        source = {"schema_version": 2, "retrieved_at": "2026-01-01T00:00:00Z"}
        compiler = {"schema_version": 1, "sources": {}}
        metadata = TX.VERIFY.canonical({**source, "compiler_parse": compiler, "integrity_bindings": {}})
        (self.work / f"threatdb-source-provenance-{run}.json").write_bytes(metadata)
        if v2 == "true":
            sidecar = {"manifest_version": 1, "sequence": 8, "registry_snapshot_sha256": "0" * 64,
                       "source_transaction_sha256": hashlib.sha256(TX.VERIFY.canonical(source) + b"\n").hexdigest(),
                       "compiler_metadata_sha256": hashlib.sha256(TX.VERIFY.canonical(compiler)).hexdigest()}
            for asset in json.loads(self.new[INDEX])["assets"]:
                for key in ("filename", "sha256"):
                    sidecar[f"v{asset['format']}_{key}"] = asset[key]
            (self.work / f"threatdb-source-integrity-{run}.json").write_bytes(self.signed(sidecar))
        return tx

    def cold_evidence(self, tx, *, fallback=False):
        def download(url, cap):
            if url.startswith(TX.VERIFY.PRIMARY):
                return self.git(self.remote, "show", "main:" + url.removeprefix(TX.VERIFY.PRIMARY)).stdout
            return tx.api.files()[url.removeprefix(TX.VERIFY.FALLBACK)]

        def probe(url):
            if url.startswith(TX.VERIFY.PRIMARY):
                present = self.git(self.remote, "ls-tree", "main", INDEX).stdout
            else:
                present = INDEX in tx.api.files()
            return (b"200", download(url, TX.CHECK.MAX_POINTER)) if present else (b"404", None)

        enabled = tx.v2 == "true"
        sequence = json.loads(self.new[MANIFEST])["version"]
        report = TX.VERIFY.verify_publication(sequence, enabled, self.key, download,
                                               expected_directory=tx.state / ("index-post" if enabled else "retire-post"),
                                               previous_directory=tx.before, probe=probe)
        # Install only after successful public verification. The same signed
        # integrity sidecar authenticates either member of a dual generation.
        fmt = 2 if enabled and not fallback else 1
        asset = next(row for row in report["checked"] if row["format"] == fmt)
        directory = tx.state / "cold" / "data"
        directory.mkdir(parents=True)
        installed = directory / ("tirith-threatdb-v2.dat" if fmt == 2 else "tirith-threatdb.dat")
        installed.write_bytes(download(asset["url"], TX.VERIFY.MAX_DB))
        health = {"build_sequence": sequence, "signature_valid": True, "error": None,
                  "installed": True, "path": str(installed)}
        if enabled:
            health["freshness"] = {"source_evidence": "signature_verified_for_installed_database",
                                   "sources": [{"name": "fixture"}]}
        return report, health

    def next_attempt(self, tx):
        git = TX.Git(self.clone(), str(self.remote), self.env)
        return TX.Publication(git, tx.api, Path(tempfile.mkdtemp(dir=self.root)), self.key,
                              self.head(), "80-2", tx.v2)

    def activate_old_primary(self):
        self.source = self.commit({INDEX: self.old[INDEX]})
        self.git(self.work, "push", "-q", str(self.remote), "HEAD:refs/heads/main")

    def test_unconfirmed_mutability_or_wrong_channel_stops_before_upload(self):
        for field, value in (("immutable", None), ("immutable", True), ("prerelease", False),
                             ("draft", True), ("tag_name", "threatdb-latest")):
            api = ReleaseStore(legacy(self.old))
            if value is None:
                del api.metadata[field]
            else:
                api.metadata[field] = value
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "mutable rolling"):
                self.workflow("false", store=lambda _: api)
            self.assertEqual(api.files(), legacy(self.old))
            self.assertEqual(self.head(), self.source)

    def test_direct_publisher_never_assumes_admin_or_ruleset_bypass(self):
        tx = self.workflow("false")
        api = tx.api
        before = api.view()
        status = {"type": "required_status_checks", "ruleset_id": 14, "parameters": {
            "required_status_checks": [{"context": "fixture", "integration_id": 15368}]}}
        for label, field, value, reason in (
            ("protected event", "publisher", api.publisher | {"THREATDB_REF_PROTECTED": "true"}, "workflow ref"),
            ("unknown event", "publisher", api.publisher | {"THREATDB_REF_PROTECTED": ""}, "workflow ref"),
            ("missing token", "publisher", api.publisher | {"GH_TOKEN": ""}, "publisher identity"),
            ("other repository", "repository", api.repository | {"id": 18}, "workflow repository"),
            ("administrator", "repository", api.repository | {"permissions": {"push": True, "admin": True}},
             "non-admin"),
            ("missing role", "repository", api.repository | {"permissions": {"push": True}}, "non-admin"),
            ("unknown role", "repository", api.repository | {"permissions": {"admin": False, "owner": False}},
             "non-admin"),
            ("unclear role", "repository", api.repository | {"permissions": {"admin": False, "push": None}},
             "non-admin"),
            ("redacted", "repository", api.repository | {"permissions": None}, "non-admin"),
            ("other installation", "installed", {"total_count": 1, "repositories": [api.repository | {"id": 18}]},
             "job token"),
            ("renamed installation", "installed", {"total_count": 1, "repositories": [
                api.repository | {"full_name": "other/repository"}]}, "job token"),
            ("wider installation", "installed", {"total_count": 2, "repositories": [
                api.repository, api.repository | {"id": 18}]}, "job token"),
            ("hidden installation", "installed", {"total_count": 2, "repositories": [api.repository]}, "job token"),
            ("empty installation", "installed", {"total_count": 0, "repositories": []}, "job token"),
            ("boolean count", "installed", {"total_count": True, "repositories": [api.repository]}, "job token"),
            ("no inventory", "installed", {"message": "Resource not accessible"}, "job token"),
            ("archived", "repository", api.repository | {"archived": True}, "workflow repository"),
            ("stale head", "branch", api.branch | {"commit": {"sha": "0" * 40}}, "stale or mismatched"),
            ("different branch", "branch", api.branch | {"name": "other"}, "stale or mismatched"),
            ("classic", "branch", api.branch | {"protected": True}, "protected or unknown main"),
            ("unreadable", "branch", api.branch | {"protected": 0}, "protected or unknown main"),
            ("redacted protection", "branch", api.branch | {"protection": {}}, "protected or unknown main"),
            ("admin exempt", "branch", api.branch | {"protection": {"enabled": False, "required_status_checks":
             {"enforcement_level": "non_admins", "contexts": ["fixture"], "checks": []}}}, "protected or unknown main"),
            ("required check", "rules", [status], "main branch rules"),
            ("explicit exemption", "rules", [status | {"bypass_actors": [{"actor_type": "Integration"}]}],
             "main branch rules"),
            ("unknown rule", "rules", [{"type": "new_rule"}], "main branch rules"),
            ("unreadable rules", "rules", None, "main branch rules"),
            ("inherited push", "rulesets", [{"target": "push", "enforcement": "active",
                                             "source_type": "Organization"}], "push ruleset"),
            ("missing enforcement", "rulesets", [{"target": "push"}], "ruleset inventory"),
        ):
            with self.subTest(case=label), patch.object(api, field, value):
                with self.assertRaisesRegex(ValueError, reason):
                    tx.publish("manifest", 8)
                self.assertEqual(api.view(), before)
                self.assertEqual(self.head(), self.source)
                self.assertEqual(tx.git.head(), self.source)
                self.assertFalse((tx.state / "manifest.confirmed").exists())

    def test_job_token_without_write_access_stops_before_any_change(self):
        # GitHub answers a read-only job token with 403 at its receive service,
        # although every API answer equals the one for a writing token.
        class ReadOnly(TX.Git):
            def run(self, *args, check=True):
                if "push" in args:
                    pushes.append(args)
                    return subprocess.CompletedProcess(args, 128, b"", b"")
                return super().run(*args, check=check)

        pushes = []
        tx = self.workflow("false")
        before = tx.api.view()
        tx.git = ReadOnly(self.work, str(self.remote), self.env)
        with self.assertRaisesRegex(ValueError, "cannot push to main"):
            tx.publish("manifest", 8)
        attempt = self.next_attempt(tx)
        attempt.git = ReadOnly(attempt.repo, str(self.remote), self.env)
        with self.assertRaisesRegex(ValueError, "cannot push to main"):
            attempt.capture()
        self.assertEqual(len(pushes), 2)
        self.assertTrue(all("--dry-run" in args for args in pushes))
        self.assertEqual(tx.api.view(), before)
        self.assertEqual(self.head(), self.source)

    def test_push_access_check_changes_nothing_and_needs_the_exact_main(self):
        git = TX.Git(self.clone(), str(self.remote), self.env)
        refs = self.git(self.remote, "for-each-ref").stdout
        git.confirm_push_access(self.source)
        self.assertEqual(self.git(self.remote, "for-each-ref").stdout, refs)
        # The same call for a new commit would be a real update, so it is refused.
        (git.repo / "next.txt").write_text("next\n")
        self.git(git.repo, "add", "next.txt")
        self.git(git.repo, "commit", "-q", "-m", "next")
        with self.assertRaisesRegex(ValueError, "main moved"):
            git.confirm_push_access(git.head())
        self.assertEqual(self.git(self.remote, "for-each-ref").stdout, refs)
        self.git(git.repo, "push", "-q", str(self.remote), "HEAD:refs/heads/main")
        with self.assertRaisesRegex(ValueError, "main moved"):
            git.confirm_push_access(self.source)
        self.assertEqual(self.head(), git.head())

    def test_incomplete_ruleset_summaries_cannot_hide_active_push_or_justify_writes(self):
        tx = self.workflow("false")
        api = tx.api
        before = api.view()
        summary = {"id": 17, "source": TX.REPOSITORY, "enforcement": "active"}
        detail = summary | {"target": "tag"}
        for label, rows, response in (
            ("missing ID", [{"enforcement": "active"}], detail),
            ("boolean ID", [summary | {"id": True}], detail),
            ("untrusted path", [summary | {"id": "17/../18"}], detail),
            ("duplicate ID", [summary, summary], detail),
            ("different ID", [summary], detail | {"id": 18}),
            ("different source", [summary], detail | {"source": "other/repository"}),
            ("changed enforcement", [summary], detail | {"enforcement": "disabled"}),
            ("missing target", [summary], summary),
            ("unknown target", [summary], detail | {"target": "unknown"}),
            ("active push with bypass", [summary],
             detail | {"target": "push", "bypass_actors": [{"actor_type": "Integration"}]}),
        ):
            with self.subTest(case=label), patch.object(api, "rulesets", rows), \
                    patch.object(api, "ruleset_details", {"/rulesets/17": response}):
                with self.assertRaisesRegex(ValueError, "ruleset"):
                    tx.publish("manifest", 8)
                self.assertEqual(api.view(), before)
                self.assertEqual(tx.git.head(), self.source)
                self.assertEqual(self.head(), self.source)
        api.rulesets = [summary]
        get = api._authorization_get

        def unavailable(path, deadline):
            if path == "/rulesets/17":
                raise subprocess.TimeoutExpired("gh", 30)
            return get(path, deadline)

        with patch.object(api, "_authorization_get", unavailable), self.assertRaises(subprocess.TimeoutExpired):
            tx.publish("manifest", 8)
        self.assertEqual(api.view(), before)
        self.assertEqual(tx.git.head(), self.source)
        self.assertEqual(self.head(), self.source)

    def test_main_authorization_rejects_stale_incomplete_and_failed_reads(self):
        tx = self.workflow("true")
        before = tx.api.view()
        good = tx.api._authorization_get("", 0)
        for label, response in (
            ("not found", good.replace(b"200 OK", b"404 Not Found")),
            ("no date", good.replace(b"Date:", b"Other:")),
            ("old", good.split(b"Date:")[0] + b"Date: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n" +
             TX.VERIFY.canonical(tx.api.repository)),
            ("cached", good.replace(b"Date:", b"Age: 1\r\nDate:")),
            ("truncated", good.replace(b"Date:", b'Link: </next>; rel="next"\r\nDate:')),
            ("ambiguous", good.replace(b'"push":false', b'"push":true,"push":false')),
            ("malformed", good[:-1]),
        ):
            with self.subTest(case=label), patch.object(tx.api, "_authorization_get", return_value=response):
                with self.assertRaises(ValueError):
                    tx.publish("manifest", 8)
                self.assertEqual(tx.api.view(), before)
                self.assertEqual(self.head(), self.source)
        with patch.object(tx.api, "_authorization_get", side_effect=subprocess.TimeoutExpired("gh", 30)):
            with self.assertRaises(subprocess.TimeoutExpired):
                tx.publish("manifest", 8)
        with patch.object(TX, "monotonic", side_effect=[0, 31]):
            with self.assertRaisesRegex(ValueError, "stale main authorization"):
                tx.publish("manifest", 8)
        self.assertEqual(tx.api.view(), before)
        self.assertEqual(self.head(), self.source)

    def test_authorization_transport_uses_only_bounded_repository_gets(self):
        api = ReleaseStore(legacy(self.old))
        api.head = lambda: self.source
        api.rulesets = [
            {"id": 17, "source": TX.REPOSITORY, "enforcement": "active",
             "_links": {"self": {"href": "https://example.invalid/untrusted"}}},
            {"id": 19, "source": TX.REPOSITORY, "enforcement": "disabled"},
        ]
        api.ruleset_details = {
            "/rulesets/17": {"id": 17, "source": TX.REPOSITORY, "target": "tag", "enforcement": "active"},
            "/rulesets/19": {"id": 19, "source": TX.REPOSITORY, "target": "push", "enforcement": "disabled"},
        }
        popen = subprocess.Popen
        requests = []

        def respond(command, **kwargs):
            self.assertEqual(command[:-1], ["gh", "api", "--hostname", "github.com", "--method", "GET",
                                            "--include", "-H", "Cache-Control: no-cache",
                                            "-H", "X-GitHub-Api-Version: 2022-11-28"])
            prefix = "repos/" + TX.REPOSITORY
            path = command[-1]
            if path != "installation/repositories?per_page=2":
                self.assertTrue(path.startswith(prefix))
                path = path[len(prefix):]
            requests.append(path)
            data = api._authorization_get(path, 0)
            return popen([sys.executable, "-I", "-c", "import sys; sys.stdout.buffer.write(" + repr(data) + ")"],
                         env=self.env, **kwargs)

        with patch.dict(os.environ, api.publisher, clear=True), patch.object(TX.subprocess, "Popen", respond):
            TX.GitHub().authorize_main(self.source)
            self.assertEqual(requests, ["", "installation/repositories?per_page=2",
                                        "/rulesets?includes_parents=true&per_page=100",
                                        "/rulesets/17", "/rulesets/19",
                                        "/rules/branches/main?per_page=100", "/branches/main"])
            with patch.object(TX, "EVIDENCE_LIMIT", 64), self.assertRaisesRegex(ValueError, "oversized"):
                TX.GitHub().authorize_main(self.source)

    def test_new_protection_after_staging_blocks_manifest_displacement(self):
        class ProtectedAfterUpload(ReleaseStore):
            def add(self, release_id, path):
                super().add(release_id, path)
                if path.name == TX.PENDING + "new-" + MANIFEST:
                    self.branch["protected"] = True

        tx = self.workflow("false", store=ProtectedAfterUpload)
        original = tx.api.view().assets[MANIFEST]
        with self.assertRaisesRegex(ValueError, "protected or unknown main"):
            tx.publish("manifest", 8)
        self.assertEqual(tx.api.view().assets[MANIFEST], original)
        self.assertEqual(tx.api.files()[MANIFEST], self.old[MANIFEST])
        self.assertEqual(self.head(), self.source)
        self.assertIn(TX.PENDING + "new-" + MANIFEST, tx.observe()["pending"])

    def test_lost_authorization_read_before_promotion_restores_only_after_fresh_check(self):
        class InterruptedExchange(ReleaseStore):
            def rename(self, ident, name):
                super().rename(ident, name)
                if name == TX.BACKUP + MANIFEST:
                    self.fail_read = True

            def _authorization_get(self, path, deadline):
                if getattr(self, "fail_read", False):
                    self.fail_read = False
                    raise OSError("interrupted policy read")
                return super()._authorization_get(path, deadline)

        tx = self.workflow("false", store=InterruptedExchange)
        original = tx.api.view().assets[MANIFEST]
        with self.assertRaisesRegex(OSError, "interrupted policy read"):
            tx.publish("manifest", 8)
        self.assertEqual(tx.api.view().assets[MANIFEST], original)
        self.assertEqual(tx.api.files()[MANIFEST], self.old[MANIFEST])
        self.assertEqual(self.head(), self.source)
        self.assertIn(TX.PENDING + "new-" + MANIFEST, tx.observe()["pending"])

    def test_confirmed_manifest_does_not_authorize_index(self):
        self.activate_old_primary()
        tx = self.workflow("true", self.old)
        tx.publish("manifest", 8)
        before, primary = tx.api.view(), self.head()
        tx.api.rules = [{"type": "pull_request"}]
        with self.assertRaisesRegex(ValueError, "main branch rules"):
            tx.publish("index", 8)
        self.assertEqual(tx.api.view(), before)
        self.assertEqual(self.head(), primary)
        self.assertEqual(tx.api.files()[INDEX], self.old[INDEX])
        self.assertFalse((tx.state / "index.confirmed").exists())

    def test_protected_rollback_stops_before_creating_baseline_or_removing_index(self):
        self.activate_old_primary()
        prior = {name: data for name, data in self.old.items() if name != BASELINE}
        tx = self.workflow("false", prior)
        tx.publish("manifest", 8)
        before, primary = tx.api.view(), self.head()
        tx.api.branch["protected"] = True
        with self.assertRaisesRegex(ValueError, "protected or unknown main"):
            tx.publish("retire", 8)
        self.assertEqual(tx.api.view(), before)
        self.assertEqual(self.head(), primary)
        self.assertEqual(tx.api.files()[INDEX], self.old[INDEX])
        self.assertFalse((tx.state / "retire.confirmed").exists())

    def test_rollback_rechecks_rules_after_retaining_baseline(self):
        class ProtectedAfterRetention(ReleaseStore):
            def rename(self, ident, name):
                super().rename(ident, name)
                if name == BASELINE:
                    self.rules = [{"type": "update"}]

        self.activate_old_primary()
        prior = {name: data for name, data in self.old.items() if name != BASELINE}
        tx = self.workflow("false", prior, ProtectedAfterRetention)
        tx.publish("manifest", 8)
        primary = self.head()
        with self.assertRaisesRegex(ValueError, "main branch rules"):
            tx.publish("retire", 8)
        self.assertEqual(tx.api.files()[BASELINE], self.old[INDEX])
        self.assertEqual(tx.api.files()[INDEX], self.old[INDEX])
        self.assertEqual(self.head(), primary)
        self.assertEqual(tx.api.deleted, [])

    def test_protection_after_exchange_stops_push_and_preserves_repair_marker(self):
        class ProtectedAfterPromotion(ReleaseStore):
            def rename(self, ident, name):
                super().rename(ident, name)
                if name == MANIFEST:
                    self.branch["protected"] = True

        tx = self.workflow("false", store=ProtectedAfterPromotion)
        with self.assertRaisesRegex(ValueError, "protected or unknown main"):
            tx.publish("manifest", 8)
        self.assertEqual(self.head(), self.source)
        self.assertEqual(tx.api.files()[MANIFEST], self.new[MANIFEST])
        self.assertEqual(tx.api.files()[TX.BACKUP + MANIFEST], self.old[MANIFEST])
        self.assertFalse((tx.state / "manifest.confirmed").exists())
        with self.assertRaisesRegex(ValueError, "reconcile"):
            self.next_attempt(tx).capture()

    def test_phase_three_current_legacy_generation_refresh_needs_no_v2_records(self):
        # Same active channel, filename and sequence as the Phase 3 release.
        # The actual bytes and key are local, inert test material.
        sequence = 1797654330232
        self.old = legacy(self.generation(sequence, "50442392406-1"))
        self.new = legacy(self.generation(sequence + 1, "80-1"))
        self.source = self.commit({MANIFEST: self.old[MANIFEST]})
        self.git(self.work, "push", "-q", str(self.remote), "HEAD:refs/heads/main")
        tx = self.workflow("false", self.old)
        tx.publish("manifest", sequence + 1)
        primary = self.head()
        tx.publish("retire", sequence + 1)
        tx.prune(*self.cold_evidence(tx))
        self.assertEqual(self.head(), primary)
        self.assertEqual(self.git(self.remote, "show", "main:" + MANIFEST).stdout, self.new[MANIFEST])
        self.assertFalse(self.git(self.remote, "ls-tree", "main", INDEX, BASELINE).stdout)
        self.assertEqual(tx.api.files().keys(), self.old.keys() | self.new.keys() |
                         {"threatdb-source-provenance-80-1.json"})
        self.assertEqual(tx.api.files()["tirith-threatdb-50442392406-1.dat"],
                         self.old["tirith-threatdb-50442392406-1.dat"])
        self.assertEqual(tx.api.files()[MANIFEST], self.new[MANIFEST])

    def test_v1_only_refresh_preserves_older_baseline_without_reactivating_v2(self):
        retained = {name: data for name, data in self.generation(6, "5-1").items()
                    if name not in (INDEX, MANIFEST)}
        prior = legacy(self.old) | retained
        for run in range(10, 14):
            prior[f"tirith-threatdb-v2-{run}-1.dat"] = b"old unreferenced generation"
        tx = self.workflow("false", prior)
        tx.publish("manifest", 8)
        tx.publish("retire", 8)
        tx.prune(*self.cold_evidence(tx))
        for name, data in retained.items():
            self.assertEqual(tx.api.files()[name], data)
        self.assertNotIn(INDEX, tx.api.files())
        self.assertNotIn("tirith-threatdb-v2-10-1.dat", tx.api.files())
        self.assertEqual(tx.api.files()[MANIFEST], self.new[MANIFEST])

    def test_old_dual_format_index_schema_requires_migration_not_a_v1_database(self):
        index = json.loads(self.old[INDEX])
        del index["signature"], index["manifest_version"]
        historical = json.loads(self.signed(index))
        historical["manifest_version"] = 1
        for name in (INDEX, BASELINE):
            prior = {k: v for k, v in self.old.items() if k not in (INDEX, BASELINE)}
            prior[name] = TX.VERIFY.canonical(historical)
            api = ReleaseStore(prior)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "signature"):
                self.workflow("false", prior, store=lambda _: api)
            self.assertEqual(api.files(), prior)
            self.assertEqual(self.head(), self.source)

    def test_publish_then_cleanup_protects_previous_rerun_and_both_formats(self):
        self.activate_old_primary()
        prior = self.old.copy()
        for generation in ("10-1", "100-1", "101-1", "102-1"):
            for name in TX.immutable_names(generation):
                prior[name] = b"unreferenced"
        prior["threatdb-source-provenance-70-1.json"] = b"previous"
        tx = self.workflow("true", prior)
        tx.publish("manifest", 8)
        self.assertEqual(tx.api.files()[INDEX], self.old[INDEX])
        self.assertEqual(self.git(self.remote, "show", "main:" + MANIFEST).stdout, self.new[MANIFEST])
        tx.publish("index", 8)
        tx.prune(*self.cold_evidence(tx))
        files = tx.api.files()
        for name in (MANIFEST, INDEX, BASELINE):
            self.assertEqual(files[name], self.new[name])
        self.assertFalse(any(name.startswith(TX.PENDING) for name in files))
        for name in TX.immutable_names("10-1"):
            self.assertNotIn(name, files)
        for generation in ("80-1", "100-1", "101-1", "102-1"):
            self.assertTrue(set(TX.immutable_names(generation)) <= files.keys())
        for name in ("tirith-threatdb-70-1.dat", "tirith-threatdb-v2-70-1.dat",
                     "threatdb-source-provenance-70-1.json"):
            self.assertEqual(files[name], prior[name])

    def test_rollback_creates_missing_baseline_before_retirement(self):
        self.activate_old_primary()
        prior = {name: data for name, data in self.old.items() if name != BASELINE}
        tx = self.workflow("false", prior)
        tx.publish("manifest", 8)
        tx.publish("retire", 8)
        tx.prune(*self.cold_evidence(tx))
        self.assertEqual(tx.api.files()[BASELINE], self.old[INDEX])
        self.assertNotIn(INDEX, tx.api.files())
        self.assertFalse(self.git(self.remote, "ls-tree", "main", INDEX, BASELINE).stdout)
        self.assertEqual(tx.api.files()["tirith-threatdb-v2-70-1.dat"], self.old["tirith-threatdb-v2-70-1.dat"])

    def test_failed_exchange_restores_exact_previous_id_and_stops(self):
        class FailedPromotion(ReleaseStore):
            def rename(self, ident, name):
                if name == MANIFEST and self.rows[ident][0].startswith(TX.PENDING + "new-"):
                    raise OSError("interrupted promotion")
                super().rename(ident, name)

        tx = self.workflow("false", store=FailedPromotion)
        original = tx.api.view().assets[MANIFEST]
        with self.assertRaisesRegex(OSError, "interrupted promotion"):
            tx.publish("manifest", 8)
        self.assertEqual(tx.api.view().assets[MANIFEST], original)
        self.assertEqual(tx.api.files()[MANIFEST], self.old[MANIFEST])
        self.assertEqual(self.head(), self.source)
        with self.assertRaises(FileNotFoundError):
            tx.prune({}, {})
        self.assertEqual(tx.api.deleted, [])

    def failed_recovery(self, stage):
        primary = subprocess.TimeoutExpired(["gh", "private-argument"], 45, stderr=b"private-response")
        secondary = OSError("private-rollback-message")

        class InterruptedExchange(ReleaseStore):
            interrupted = False

            def rename(self, ident, name):
                if name == MANIFEST:
                    if self.rows[ident][0] == TX.PENDING + "new-" + MANIFEST:
                        self.interrupted = True
                        raise primary
                    raise secondary
                super().rename(ident, name)

            def view(self):
                if self.interrupted and stage == "inventory probe":
                    self.interrupted = False
                    raise secondary
                return super().view()

        tx = self.workflow("false", store=InterruptedExchange)
        original = tx.api.view().assets[MANIFEST]
        with self.assertRaises(subprocess.TimeoutExpired) as failure:
            tx.publish("manifest", 8)
        self.assertIs(failure.exception, primary)
        self.assertEqual(self.head(), self.source)
        self.assertFalse((tx.state / "manifest.confirmed").exists())
        self.assertNotIn(MANIFEST, tx.api.files())
        self.assertEqual(tx.api.view().assets[TX.BACKUP + MANIFEST], original)
        self.assertEqual(tx.api.files()[TX.PENDING + "new-" + MANIFEST], self.new[MANIFEST])
        self.assertEqual(tx.api.deleted, [])
        with patch.object(TX, "workflow", side_effect=primary), patch.object(sys, "stderr", StringIO()) as log:
            self.assertEqual(TX.main(["workflow", "manifest"]), 1)
        self.assertIn("manifest: TimeoutExpired during pointer promotion", log.getvalue())
        self.assertIn(f"rollback {stage} failed: OSError", log.getvalue())
        self.assertIn("reconcile both surfaces", log.getvalue())
        self.assertNotIn("private-", log.getvalue())

    def test_rollback_probe_failure_preserves_primary_error_and_pending_assets(self):
        self.failed_recovery("inventory probe")

    def test_rollback_restore_failure_preserves_primary_error_and_pending_assets(self):
        self.failed_recovery("restore")

    def test_replace_release_between_guard_and_add(self):
        class Recreated(ReleaseStore):
            def add(self, release_id, path):
                # Exercise the real upload adapter, routing its request only
                # to this local store. No gh process or credentials are used.
                with patch.object(TX.subprocess, "run", self.run):
                    TX.GitHub().add(release_id, path)

            def run(self, args, **options):
                # Recreate the release at the instant the request is sent.
                self.metadata["id"] += 1
                url, = (arg for arg in args if arg.startswith("https://uploads.github.com/"))
                destination = int(urlsplit(url).path.split("/")[-2])
                super().add(destination, Path(args[args.index("--input") + 1]))

        tx = self.workflow("false", store=Recreated)
        with self.assertRaisesRegex(FileNotFoundError, "captured release"):
            tx.publish("manifest", 8)
        self.assertEqual(tx.api.files(), legacy(self.old))
        self.assertEqual(self.head(), self.source)

    def test_partial_upload_never_exposes_missing_bytes(self):
        class MissingBytes(ReleaseStore):
            def add(self, release_id, path):
                self.put(path.name, path.read_bytes()[:-1])

        tx = self.workflow("false", store=MissingBytes)
        with self.assertRaisesRegex(ValueError, "uploaded bytes differ"):
            tx.publish("manifest", 8)
        self.assertEqual(tx.api.files()[MANIFEST], self.old[MANIFEST])
        self.assertEqual(self.head(), self.source)
        self.assertEqual(tx.api.deleted, [])

    def test_upload_readback_checks_inventory_and_signed_digest_independently(self):
        name = "tirith-threatdb-80-1.dat"
        path = self.work / name
        data = self.new[name]
        expected = json.loads(self.new[MANIFEST])["sha256"]
        git = TX.Git(self.work, str(self.remote), self.env)

        class Store(ReleaseStore):
            def view(self):
                listing = super().view()
                if name in listing.assets:
                    listing.assets[name]["digest"] = inventory_digest
                return listing

        for inventory_digest, payload, error in (
            ("sha256:" + "0" * 64, data, "disagree with inventory"),
            (None, b"X" + data[1:], "uploaded bytes differ"),
            (None, data, None),
        ):
            with self.subTest(inventory=inventory_digest, error=error):
                api = Store(legacy(self.old))
                rolling = TX.Rolling(git, api, api.view(), self.source)
                path.write_bytes(payload)
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        rolling.upload(path, len(data), digest=expected)
                else:
                    rolling.upload(path, len(data), digest=expected)
                    self.assertEqual(rolling.read(name), data)
                self.assertEqual(api.files()[MANIFEST], self.old[MANIFEST])

    def test_signed_v2_size_or_digest_mismatch_preserves_v1_and_previous_index(self):
        self.activate_old_primary()
        tx = self.workflow("true", self.old)
        tx.publish("manifest", 8)
        manifest_head = self.head()
        before = tx.api.view()
        for field in ("size", "sha256"):
            with self.subTest(field=field):
                index = json.loads(self.new[INDEX])
                del index["signature"]
                v1, v2 = index["assets"]
                v2[field] = v2["size"] + 1 if field == "size" else v1["sha256"]
                stale = self.signed(index)
                for name in (INDEX, BASELINE):
                    (self.work / name).write_bytes(stale)
                with self.assertRaises(ValueError):
                    tx.publish("index", 8)
                self.assertEqual(self.head(), manifest_head)
                self.assertEqual(tx.api.view(), before)
                readback = tx.observe()
                for surface in ("primary", "fallback"):
                    self.assertEqual(readback[surface][MANIFEST]["sequence"], 8)
                    self.assertEqual(readback[surface][INDEX]["sequence"], 7)
                self.assertEqual(readback["fallback"][BASELINE]["sequence"], 7)
                with self.assertRaises(FileNotFoundError):
                    tx.prune({}, {})
                self.git(self.work, "switch", "--detach", manifest_head)

    def test_rejected_cas_records_mismatched_surfaces_and_holds_cleanup(self):
        tx = self.workflow("false")
        hook = self.remote / "hooks" / "pre-receive"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o700)
        with self.assertRaisesRegex(ValueError, "hold for reconciliation"):
            tx.publish("manifest", 8)
        readback = tx.observe()
        self.assertEqual(readback["primary"][MANIFEST]["sequence"], 7)
        self.assertEqual(readback["fallback"][MANIFEST]["sequence"], 8)
        self.assertIn(TX.BACKUP + MANIFEST, readback["pending"])
        self.assertEqual(tx.api.files()[TX.BACKUP + MANIFEST], self.old[MANIFEST])
        before = tx.api.view()
        with self.assertRaisesRegex(ValueError, "reconcile"):
            self.next_attempt(tx).capture()
        self.assertEqual(tx.api.view(), before)
        with self.assertRaises(FileNotFoundError):
            tx.publish("retire", 8)
        with self.assertRaises(FileNotFoundError):
            tx.prune({}, {})
        self.assertIn("tirith-threatdb-70-1.dat", tx.api.files())

    def test_refused_snapshot_retains_independent_workflow_readback_without_writes(self):
        backup = TX.BACKUP + MANIFEST
        for prior, reason, sequence, pending in (
            (legacy(self.old) | {backup: self.old[MANIFEST]}, "interrupted pointer exchange", 7, [backup]),
            (legacy(self.old) | legacy(self.new), "split discovery", 8, []),
        ):
            with self.subTest(reason=reason):
                state = Path(tempfile.mkdtemp(dir=self.root))
                api = ReleaseStore(prior)
                before = api.view()
                tx = TX.Publication(TX.Git(self.work, str(self.remote), self.env), api, state,
                                    self.key, self.source, "80-1", "false")
                key = state / "fixture.pub"
                key.write_bytes(self.key)
                env = {**self.env, "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": TX.REPOSITORY,
                       "GITHUB_REF": TX.REF, "GITHUB_EVENT_NAME": "workflow_dispatch",
                       "GITHUB_WORKFLOW_REF": f"{TX.REPOSITORY}/.github/workflows/threatdb.yml@{TX.REF}",
                       "GITHUB_RUN_ID": "80", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": self.source,
                       "ENABLE_THREATDB_V2": "false", "THREATDB_TRANSACTION_DIR": str(state),
                       "RUNNER_TEMP": str(state)}
                with patch.dict(os.environ, env, clear=True), patch.object(TX.CHECK, "PUBLIC_KEY", key), \
                        patch.object(TX, "Publication", return_value=tx):
                    with self.assertRaisesRegex(ValueError, reason):
                        TX.workflow("snapshot")
                    TX.workflow("observe")
                readback = json.loads((state / "threatdb-transaction-readback.json").read_bytes())
                self.assertTrue(readback["reconciliation_required"])
                self.assertEqual(readback["primary"][MANIFEST]["sequence"], 7)
                self.assertEqual(readback["fallback"][MANIFEST]["sequence"], sequence)
                self.assertEqual(readback["pending"], pending)
                self.assertEqual(api.view(), before)
                self.assertEqual(self.head(), self.source)

    def test_unmarked_split_discovery_requires_reconciliation(self):
        self.activate_old_primary()
        older = self.generation(6, "60-1")
        databases = {name: data for name, data in older.items() if name.endswith(".dat")}
        for name in (MANIFEST, INDEX):
            prior = self.old | databases | {name: older[name]}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "split discovery"):
                self.workflow("true", prior)
        with self.assertRaisesRegex(ValueError, "split discovery"):
            self.workflow("false", {k: v for k, v in self.old.items() if k != INDEX})

    def test_upgrade_from_an_older_retired_baseline(self):
        older = self.generation(6, "60-1")
        retained = {name: data for name, data in older.items() if name not in (MANIFEST, INDEX)}
        tx = self.workflow("true", legacy(self.old) | retained)
        tx.publish("manifest", 8)
        tx.publish("index", 8)
        tx.prune(*self.cold_evidence(tx))
        self.assertEqual(tx.api.files()[INDEX], self.new[INDEX])
        self.assertEqual(tx.api.files()["tirith-threatdb-v2-60-1.dat"], older["tirith-threatdb-v2-60-1.dat"])
        self.next_attempt(tx).capture()

    def test_release_drift_before_first_write_or_main_drift_before_second_stops(self):
        tx = self.workflow("true")
        row = tx.api.view().assets[MANIFEST]
        tx.api.remove(row["id"])
        tx.api.put(MANIFEST, self.old[MANIFEST])  # Even an identical replacement has a different ID.
        with self.assertRaisesRegex(ValueError, "rolling release changed"):
            tx.publish("manifest", 8)
        self.assertEqual(tx.api.files(), legacy(self.old))

        tx = self.workflow("true")
        tx.publish("manifest", 8)
        before = tx.api.view()
        other = self.clone()
        moved = self.commit({"NOTICE": b"independent"}, other)
        self.git(other, "push", "-q", str(self.remote), "HEAD:refs/heads/main")
        with self.assertRaisesRegex(ValueError, "main moved"):
            tx.publish("index", 8)
        self.assertEqual(self.head(), moved)
        self.assertEqual(tx.api.view(), before)

    def test_release_drift_after_successful_cas_does_not_confirm_or_prune(self):
        self.activate_old_primary()
        tx = self.workflow("false", self.old)
        tx.publish("manifest", 8)
        manifest_head = self.head()

        class ChangedAfterPush(TX.Git):
            def submit(self, change):
                status = super().submit(change)
                tx.api.put("concurrent.json", b"another writer")
                return status

        tx.git = ChangedAfterPush(self.work, str(self.remote), self.env)
        with self.assertRaisesRegex(ValueError, "rolling release changed"):
            tx.publish("retire", 8)
        with self.assertRaises(FileNotFoundError):
            tx.prune({}, {})
        self.assertNotEqual(self.head(), manifest_head)
        self.assertFalse(self.git(self.remote, "ls-tree", "main", INDEX).stdout)
        self.assertIn("concurrent.json", tx.api.files())
        self.assertIn("tirith-threatdb-70-1.dat", tx.api.files())
        # Even matching discovery after the push is not a confirmed change.
        with self.assertRaisesRegex(ValueError, "reconcile"):
            self.next_attempt(tx).capture()

    def test_false_retirement_acknowledgement_keeps_primary_and_blocks_cleanup(self):
        class UnappliedDelete(ReleaseStore):
            def remove(self, ident):
                if self.rows[ident][0] == INDEX:
                    self.deleted.append(INDEX)
                else:
                    super().remove(ident)

        self.activate_old_primary()
        tx = self.workflow("false", self.old, UnappliedDelete)
        tx.publish("manifest", 8)
        with self.assertRaisesRegex(ValueError, "rolling release changed"):
            tx.publish("retire", 8)
        self.assertIn(INDEX, tx.api.files())
        self.assertEqual(self.git(self.remote, "show", "main:" + INDEX).stdout, self.old[INDEX])
        with self.assertRaises(FileNotFoundError):
            tx.prune({}, {})

    def test_cold_v2_download_falls_back_to_v1(self):
        stale = "threatdb-source-provenance-3-1.json"
        tx = self.workflow("true", legacy(self.old) | {stale: b"keep until verified"})
        tx.publish("manifest", 8)
        tx.publish("index", 8)
        report, health = self.cold_evidence(tx, fallback=True)
        before = tx.api.view()
        for check in (tx.verify_cold, tx.prune):
            with self.assertRaisesRegex(ValueError, "cold-client installation"):
                check(report, health)
        # Moving the signed fallback under the expected name is not sufficient.
        installed = Path(health["path"])
        expected = installed.with_name("tirith-threatdb-v2.dat")
        installed.rename(expected)
        health["path"] = str(expected)
        for check in (tx.verify_cold, tx.prune):
            with self.assertRaisesRegex(ValueError, "size/digest mismatch"):
                check(report, health)
        self.assertEqual(tx.api.view(), before)
        self.assertIn(stale, tx.api.files())
        with self.assertRaisesRegex(ValueError, "reconcile"):
            self.next_attempt(tx).capture()

    def test_prune_reopens_cold_bytes_and_refuses_a_superseded_attempt(self):
        tx = self.workflow("true")
        tx.publish("manifest", 8)
        tx.publish("index", 8)
        report, health = self.cold_evidence(tx)
        tx.verify_cold(report, health)
        before = tx.api.view()
        superseding = TX.Publication(tx.git, tx.api, tx.state, self.key, self.source, "80-2", "true")
        with self.assertRaisesRegex(ValueError, "wrong publication receipt"):
            superseding.prune(report, health)
        # A valid DB with the same format and sequence but different bytes
        # cannot inherit the original successful cold check.
        alternate = self.generation(8, "80-2")
        Path(health["path"]).write_bytes(alternate["tirith-threatdb-v2-80-2.dat"])
        with self.assertRaisesRegex(ValueError, "size/digest mismatch"):
            tx.prune(report, health)
        self.assertEqual(tx.api.view(), before)

    def test_noop_retirement_still_demands_cold_evidence_and_current_inventory(self):
        tx = self.workflow("false", legacy(self.old) | {"threatdb-source-provenance-3-1.json": b"stale"})
        tx.publish("manifest", 8)
        primary = self.head()
        tx.publish("retire", 8)
        self.assertEqual(self.head(), primary)
        report, health = self.cold_evidence(tx)
        before = tx.api.view()
        for invalid, client in ((report | {"v2_retired": False}, health),
                                (report | {"checked": []}, health),
                                (report, health | {"signature_valid": False}),
                                (report, health | {"build_sequence": 7})):
            with self.assertRaises(ValueError):
                tx.prune(invalid, client)
        self.assertEqual(tx.api.view(), before)
        tx.api.put("unrelated.json", b"new asset")
        with self.assertRaisesRegex(ValueError, "rolling release changed"):
            tx.prune(report, health)
        self.assertIn("threatdb-source-provenance-3-1.json", tx.api.files())

    def test_failed_database_cleanup_stops_before_sidecars(self):
        class FailedDelete(ReleaseStore):
            def remove(self, ident):
                if self.rows[ident][0] == "tirith-threatdb-1-1.dat":
                    raise OSError("cleanup interrupted")
                super().remove(ident)

        files = legacy(self.old)
        for run in range(1, 5):
            files[f"tirith-threatdb-{run}-1.dat"] = b"old database"
        files["threatdb-source-provenance-1-1.json"] = b"keep on failure"
        tx = self.workflow("false", files, FailedDelete)
        tx.publish("manifest", 8)
        tx.publish("retire", 8)
        with self.assertRaisesRegex(OSError, "cleanup interrupted"):
            tx.prune(*self.cold_evidence(tx))
        self.assertIn("threatdb-source-provenance-1-1.json", tx.api.files())
        self.assertIn("tirith-threatdb-1-1.dat", tx.api.files())
        self.assertIn(TX.BACKUP + MANIFEST, tx.api.files())

    def interrupted_refresh(self):
        tx = self.workflow("false")
        tx.publish("manifest", 8)
        tx.publish("retire", 8)
        tx.api.readback = tx.observe()
        return self.next_attempt(tx)

    def resume(self, attempt, *, status=b"404", installed=None, during=lambda: None):
        def download(url, cap):
            if url.startswith(TX.VERIFY.PRIMARY):
                return self.git(self.remote, "show", "main:" + url.removeprefix(TX.VERIFY.PRIMARY)).stdout
            return attempt.api.files()[url.removeprefix(TX.VERIFY.FALLBACK)]

        def install(cold):
            directory = cold / "data"
            directory.mkdir(parents=True)
            path = directory / "tirith-threatdb.dat"
            path.write_bytes(self.new["tirith-threatdb-80-1.dat"] if installed is None else installed)
            during()
            return {"build_sequence": 8, "signature_valid": True, "installed": True,
                    "path": str(path), "error": None}

        with patch.object(TX.VERIFY, "fetch", download), \
                patch.object(TX.VERIFY, "public_index", return_value=(status, None)), \
                patch.object(attempt, "install_cold", install):
            attempt.capture()

    def test_next_day_rechecks_interrupted_v1_before_continuing_publication(self):
        attempt = self.interrupted_refresh()
        old = attempt.api.view().assets.copy()
        marker = TX.BACKUP + MANIFEST
        del old[marker]
        # Overnight source adoption is allowed, changing discovery is not.
        attempt.source = self.commit({"NOTICE": b"new source\n"}, attempt.repo)
        self.git(attempt.repo, "push", "-q", str(self.remote), "HEAD:refs/heads/main")
        self.resume(attempt)
        self.assertEqual(attempt.api.deleted, [marker])
        self.assertEqual(attempt.api.view().assets, old)
        self.assertEqual(self.head(), attempt.source)
        self.assertEqual(TX.release(attempt.before, self.key).pointers[MANIFEST].sequence, 8)
        next_files = legacy(self.generation(9, "80-2"))
        for name, data in next_files.items():
            (attempt.repo / name).write_bytes(data)
        (attempt.repo / "threatdb-source-provenance-80-2.json").write_bytes(b"{}")
        attempt.publish("manifest", 9)
        self.assertEqual(attempt.api.files()[marker], self.new[MANIFEST])
        self.assertEqual(attempt.api.files()[MANIFEST], next_files[MANIFEST])
        self.assertEqual(self.git(self.remote, "show", "main:" + MANIFEST).stdout, next_files[MANIFEST])

    def test_recovery_distinguishes_confirmed_publication_from_later_observation(self):
        tx = self.workflow("false")
        tx.publish("manifest", 8)
        tx.publish("retire", 8)
        attempt = self.next_attempt(tx)
        published = attempt.source
        attempt.source = self.commit({"NOTICE": b"overnight\n"}, attempt.repo)
        self.git(attempt.repo, "push", "-q", str(self.remote), "HEAD:refs/heads/main")
        tx.api.readback = tx.observe()
        self.assertEqual(tx.api.readback["main"], attempt.source)
        self.assertEqual(tx.api.readback["confirmed_main"], published)
        self.resume(attempt)
        self.assertEqual(attempt.api.deleted, [TX.BACKUP + MANIFEST])

    def test_recovery_refuses_replayed_manifest_even_when_current_bytes_match(self):
        attempt = self.interrupted_refresh()
        self.commit({MANIFEST: self.old[MANIFEST]}, attempt.repo)
        attempt.source = self.commit({MANIFEST: self.new[MANIFEST]}, attempt.repo)
        self.git(attempt.repo, "push", "-q", str(self.remote), "HEAD:refs/heads/main")
        with self.assertRaisesRegex(ValueError, "reconcile"):
            self.resume(attempt)
        self.assertEqual(attempt.api.deleted, [])

    def test_recovery_cannot_accept_a_recreated_backup_or_missing_confirmation(self):
        attempt = self.interrupted_refresh()
        proof = attempt.api.readback
        attempt.api.readback = {k: v for k, v in proof.items() if k != "confirmed_inventory_sha256"}
        with self.assertRaisesRegex(ValueError, "reconcile"):
            self.resume(attempt)
        attempt.api.readback = proof
        marker = TX.BACKUP + MANIFEST
        attempt.api.remove(attempt.api.view().assets[marker]["id"])
        attempt.api.put(marker, self.old[MANIFEST])
        before = attempt.api.view()
        with self.assertRaisesRegex(ValueError, "reconcile"):
            self.resume(attempt)
        self.assertEqual(attempt.api.view(), before)

    def test_recovery_rechecks_public_retirement_cold_bytes_and_authority(self):
        attempt = self.interrupted_refresh()
        before = attempt.api.view()
        for reason, options in (("public 404", {"status": b"503"}),
                                ("size/digest mismatch", {"installed": self.old["tirith-threatdb-70-1.dat"]}),
                                ("protected or unknown main", {"during": lambda: attempt.api.branch.update(protected=True)})):
            with self.subTest(reason=reason):
                attempt.state = Path(tempfile.mkdtemp(dir=self.root))
                with self.assertRaisesRegex(ValueError, reason):
                    self.resume(attempt, **options)
                self.assertEqual(attempt.api.view(), before)
                self.assertEqual(self.head(), attempt.source)

    def test_recovery_does_not_delete_after_inventory_drift(self):
        attempt = self.interrupted_refresh()
        with self.assertRaisesRegex(ValueError, "rolling release changed"):
            self.resume(attempt, during=lambda: attempt.api.put("concurrent.json", b"new"))
        self.assertEqual(attempt.api.deleted, [])
        self.assertEqual(attempt.api.files()[TX.BACKUP + MANIFEST], self.old[MANIFEST])

    def test_recovery_evidence_must_be_from_the_exact_failed_cold_attempt(self):
        attempt = self.interrupted_refresh()
        origin = {"id": 80, "run_attempt": 1, "path": ".github/workflows/threatdb.yml",
                  "repository": {"full_name": TX.REPOSITORY}, "head_repository": {"full_name": TX.REPOSITORY},
                  "head_branch": "main", "head_sha": self.source, "event": "schedule",
                  "status": "completed", "conclusion": "failure"}
        report = {"run_id": "80", "run_attempt": 1, "failed_phases": ["cold_verify"]}

        def download(command, **kwargs):
            directory = Path(command[-1])
            (directory / "threatdb-run-report.json").write_bytes(TX.VERIFY.canonical(report))
            (directory / "threatdb-transaction-readback.json").write_bytes(TX.VERIFY.canonical(attempt.api.readback))

        with patch.object(subprocess, "check_output", side_effect=lambda *a, **kw: TX.VERIFY.canonical(origin)), \
                patch.object(subprocess, "run", download):
            api = TX.GitHub()
            path = origin["path"]
            for origin["path"] in (path, path + "@main"):
                self.assertEqual(api.cold_failure("80-1")["confirmed_main"], attempt.source)
            origin["path"] = path + "@main-extra"
            with self.assertRaises(ValueError):
                api.cold_failure("80-1")
            origin["path"] = path
            with self.assertRaises(ValueError):
                api.cold_failure("80-2")
            report["failed_phases"] = ["publish_legacy"]
            with self.assertRaises(ValueError):
                api.cold_failure("80-1")
            origin["event"] = "pull_request"
            report["failed_phases"] = ["cold_verify"]
            with self.assertRaises(ValueError):
                api.cold_failure("80-1")

    def test_public_rollback_requires_two_404s_and_exact_manifest_bytes(self):
        for failed in (TX.VERIFY.PRIMARY, TX.VERIFY.FALLBACK):
            for code in (b"200", b"403", b"500"):
                with self.subTest(surface=failed, status=code), self.assertRaisesRegex(ValueError, "public 404"):
                    TX.VERIFY.verify_retirement(8, self.key, None,
                                                lambda url: (code if url.startswith(failed) else b"404", None))
        other = self.generation(8, "80-2")
        with self.assertRaisesRegex(ValueError, "differs from the checked commit"):
            TX.VERIFY.verify_publication(8, False, self.key, lambda url, cap: other[MANIFEST],
                                         expected_directory=self.snapshot(self.new), probe=self.fail)

    def compile_verifier(self, *flags):
        verifier = self.root / "checked-publication"
        subprocess.run(["rustc", "--edition=2021", *flags, Path(__file__).with_name("checked-publication.rs"),
                        "-o", verifier], timeout=60, check=True)
        return verifier

    def test_compiled_publication_verifier_controls(self):
        subprocess.run([self.compile_verifier("--test")], timeout=10, check=True)

    def surfaces(self, api):
        assets = [(ident, name, hashlib.sha256(data).hexdigest()) for ident, (name, data) in api.rows.items()]
        files = {path: path.read_bytes() for path in self.remote.rglob("*") if path.is_file()}
        updates = self.git(self.remote, "reflog", "show", "--format=%H", TX.REF).stdout.splitlines()
        return Surfaces(self.head(), hashlib.sha256(TX.VERIFY.canonical([api.metadata, assets])).hexdigest(),
                        api.log.count("fallback") + len(updates), (files, api.rows.copy()))

    def rehearse(self, tx, accepted, name, run, sequence, used):
        """Refuse every faulty attempt on this remote, then publish the very same commit."""
        step = {"publish_index": "index", "retire_index": "retire"}.get(name, "manifest")
        parent = self.head()
        # Another writer's commit, prepared now so that moving the head adds no objects.
        other = self.git(self.remote, "commit-tree", "main^{tree}", "-p", "main", "-m", "other").stdout.decode().strip()

        def receipts(*binding):
            return [["check", name, *binding, context, "15368", str(run), "1", f"{run}0{job}", "completed", "success"]
                    for job, context in enumerate(CONTEXTS)]

        def edit(column, value, *, every=False):
            return lambda rows: [[*row[:column], value, *row[column + 1:]] if every or row is rows[-1] else row
                                 for row in rows]

        def attempt(fault, **options):
            tx.git = CheckedGit(self.work, str(self.remote), self.env, phase=name, accepted=accepted,
                                checks=lambda *binding: fault(receipts(*binding)), log=tx.api.log, used=used,
                                **options)
            tx.publish(step, sequence)

        def intact(rows):
            return rows

        refused = {}
        for reason, case, fault in (
            ("missing_checks", "one", lambda rows: rows[:-1]),
            ("missing_checks", "all", lambda rows: []),
            ("failed_checks", "failure", edit(10, "failure")),
            ("failed_checks", "incomplete", edit(9, "in_progress")),
            ("mixed_checks", "run", edit(6, "999")),
            ("mixed_checks", "attempt", edit(7, "2")),
            ("ambiguous_checks", "duplicate", lambda rows: rows + rows[-1:]),
            ("ambiguous_checks", "two runs", lambda rows: rows + edit(8, "9990")(edit(6, "999")(rows[-1:]))),
            ("ambiguous_checks", "two jobs", edit(4, CONTEXTS[0])),
            ("stale_checks", "parent", edit(2, other, every=True)),
            ("stale_checks", "candidate", edit(3, other, every=True)),
            ("moved_head", "checks", intact),
            ("moved_head", "acceptance", intact),
        ):
            # Stop at the first wrong answer: later attempts would only fail because of it.
            label = f"{name}: {reason} ({case})"
            before = self.surfaces(tx.api)

            def during(moment):
                nonlocal before
                if (reason, case) == ("moved_head", moment):
                    self.git(self.remote, "update-ref", TX.REF, other, parent)
                    before = self.surfaces(tx.api)

            # Once accepted, only the publisher's own guard can still see the movement.
            stopped = "main moved" if case == "acceptance" else "unchecked"
            with self.assertRaisesRegex(ValueError, stopped, msg=label):
                attempt(fault, during=during)
            after = self.surfaces(tx.api)
            self.assertEqual(after, before, label)
            refused[reason] = ["refused", name, reason, *tx.git.binding, before.head, after.head,
                               before.inventory, after.inventory, str(after.writes - before.writes)]
            # The same commit without this one fault is accepted.
            self.assertTrue(accepted(tx.git.proposal(receipts(*tx.git.binding), parent), "--before-write"), label)
            if reason == "moved_head":
                self.git(self.remote, "update-ref", TX.REF, parent, other)
            if case == "acceptance":
                (tx.state / f"{step}-staging").rmdir()  # Fails unless nothing was staged.
            self.git(self.work, "reset", "-q", parent)

        # A receipt that an earlier phase consumed is refused before any write.
        for column, value in zip((6, 8), used[-1] if used else ()):
            before = self.surfaces(tx.api)
            with self.assertRaisesRegex(ValueError, "unchecked", msg=f"{name}: replayed {value}"):
                attempt(edit(column, value, every=column == 6))
            self.assertEqual(self.surfaces(tx.api), before)
            self.assertTrue(accepted(tx.git.proposal(tx.git.receipts, parent, used=()), "--before-write"))
            self.git(self.work, "reset", "-q", parent)

        before, start = self.surfaces(tx.api), len(tx.api.log)
        attempt(intact)
        used += [(row[6], row[8]) for row in tx.git.receipts]
        after, events = self.surfaces(tx.api), tx.api.log[start:]
        self.assertEqual((events[0], set(events[1:-1]), events[-1]), ("checked", {"fallback"}, "main"))
        self.assertEqual(after.writes - before.writes, len(events) - 1)
        return [["change", name, *tx.git.binding, tx.git.observed, after.head, before.inventory, after.inventory],
                *tx.git.receipts, *refused.values()]

    def checker(self):
        verifier = self.compile_verifier()

        def accepted(rows, *mode):
            result = subprocess.run([verifier, *mode], input="".join("\t".join(row) + "\n" for row in rows).encode(),
                                    env=self.env, capture_output=True, timeout=10)
            # A crash is not a refusal.
            self.assertIn((result.returncode, result.stderr), ((0, b""), (1, b"invalid publication projection\n")))
            return result.returncode == 0

        return accepted

    def checked(self, tx, accepted, phase, run, **options):
        """Hold one phase behind the verifier, with receipts that it accepts."""
        def receipts(*binding):
            return [["check", phase, *binding, context, "15368", str(run), "1", f"{run}0{job}", "completed", "success"]
                    for job, context in enumerate(CONTEXTS)]

        tx.git = CheckedGit(self.work, str(self.remote), self.env, phase=phase, accepted=accepted,
                            checks=receipts, log=tx.api.log, **options)

    def test_checked_v1_only_refresh_and_noop_retirement(self):
        accepted = self.checker()
        tx = self.workflow("false", store=CountedStore)
        self.checked(tx, accepted, "publish_manifest", 11)
        tx.publish("manifest", 8)
        head, before = self.head(), self.surfaces(tx.api)
        self.checked(tx, accepted, "retire_index", 12)
        tx.publish("retire", 8)
        after = self.surfaces(tx.api)
        self.assertEqual((after.head, after.contents), (head, before.contents))
        self.assertEqual(tx.api.log[-1], "main")  # The publisher's empty compare-and-set.
        tx.prune(*self.cold_evidence(tx))
        # Nothing is left that would stop the next attempt.
        self.assertFalse([name for name in tx.api.files() if name.startswith(TX.PENDING)])
        self.next_attempt(tx)

        # The same retirement on a head that moved is refused.
        self.source, self.new = self.head(), self.generation(9, "90-1")
        tx = self.workflow("false", tx.api.files(), CountedStore, "90-1")
        self.checked(tx, accepted, "publish_manifest", 13)
        tx.publish("manifest", 9)
        other = self.git(self.remote, "commit-tree", "main^{tree}", "-p", "main", "-m", "other").stdout.decode().strip()
        self.checked(tx, accepted, "retire_index", 14)
        tx.git.main = lambda: other
        before = tx.api.view()
        with self.assertRaises(ValueError):
            tx.publish("retire", 9)
        self.assertEqual(tx.api.view(), before)

    def test_failures_after_the_verifier_accepts_leave_main_unpublished(self):
        class LostUpload(CountedStore):
            def add(self, release_id, path):
                self.log.append("fallback")
                self.put(path.name, path.read_bytes()[:-1])

        class LostExchange(CountedStore):
            def rename(self, ident, name):
                if name == MANIFEST and self.rows[ident][0].startswith(TX.PENDING + "new-"):
                    raise OSError("interrupted promotion")
                super().rename(ident, name)

        def unrelated_asset(tx):
            tx.git.during = lambda moment: moment == "acceptance" and tx.api.put("unrelated.json", b"new asset")

        def rejected_push(tx):
            hook = self.remote / "hooks" / "pre-receive"
            hook.parent.mkdir(exist_ok=True)
            hook.write_text("#!/bin/sh\nexit 1\n")
            hook.chmod(0o700)

        accepted = self.checker()
        for store, interfere, error, message, promoted in (
            (LostUpload, None, ValueError, "uploaded bytes differ", False),
            (LostExchange, None, OSError, "interrupted promotion", False),
            (CountedStore, unrelated_asset, ValueError, "rolling release changed", False),
            # The signed fallback is already live here, and the marker holds the next attempt.
            (CountedStore, rejected_push, ValueError, "hold for reconciliation", True),
        ):
            with self.subTest(message=message):
                self.git(self.work, "reset", "-q", "--hard", self.source)
                tx = self.workflow("false", store=store)
                self.checked(tx, accepted, "publish_manifest", 11)
                if interfere:
                    interfere(tx)
                with self.assertRaisesRegex(error, message):
                    tx.publish("manifest", 8)
                self.assertEqual(tx.api.log[0], "checked")
                self.assertEqual(self.head(), self.source)
                self.assertFalse((tx.state / "manifest.confirmed").exists())
                self.assertEqual(tx.api.files()[MANIFEST], (self.new if promoted else self.old)[MANIFEST])
                self.assertEqual(tx.api.deleted, [])

    def test_checked_publication_and_rollback_rehearsal(self):
        accepted = self.checker()
        # Each attempt recreates one identical commit, and the remote counts its own updates.
        self.env.update(GIT_AUTHOR_DATE="2026-01-01T00:00:00Z", GIT_COMMITTER_DATE="2026-01-01T00:00:00Z")
        self.git(self.remote, "config", "core.logAllRefUpdates", "true")
        store, start = CountedStore(legacy(self.old)), self.head()
        projection, used = [["source", start], *(["require", name] for name in CONTEXTS)], []
        for v2, sequence, generation, phases in (
            ("true", 8, "80-1", (("publish_manifest", 11), ("publish_index", 12))),
            ("false", 9, "90-1", (("rollback_manifest", 13), ("retire_index", 14))),
        ):
            self.source, self.new = self.head(), self.generation(sequence, generation)
            tx = self.workflow(v2, store.files(), lambda _: store, generation)
            for name, run in phases:
                projection += self.rehearse(tx, accepted, name, run, sequence, used)
            # Both public surfaces, then the installed bytes, before the old
            # records go. The cold client is simulated: no Tirith client runs.
            published = self.surfaces(store).inventory
            tx.prune(*self.cold_evidence(tx))
            if v2 == "true":
                projection.append(["cleanup", published, self.surfaces(store).inventory])
        self.assertTrue(accepted(projection))
        for index in range(len(projection)):
            self.assertFalse(accepted(projection[:index] + projection[index + 1:]), projection[index])
        self.assertEqual(self.git(self.remote, "rev-list", "--reverse", f"{start}..main").stdout.decode().split(),
                         [row[3] for row in projection if row[0] == "change"])
        self.assertEqual(self.git(self.remote, "show", "main:" + MANIFEST).stdout, self.new[MANIFEST])
        self.assertEqual(store.files()[MANIFEST], self.new[MANIFEST])
        self.assertFalse(self.git(self.remote, "ls-tree", "main", INDEX).stdout)
        self.assertNotIn(INDEX, store.files())
        self.assertEqual(json.loads(store.files()[BASELINE])["sequence"], 8)


if __name__ == "__main__":
    unittest.main()
