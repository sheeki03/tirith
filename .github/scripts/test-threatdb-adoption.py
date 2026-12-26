#!/usr/bin/env python3
"""Check which source updates may go in without a person, and that only those can."""

from __future__ import annotations

import base64
from datetime import datetime, time, timezone
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

import threatdb_adoption as adoption
import threatdb_source_pins as pins

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
OSSF, DATADOG, TYPOSQUATS = pins.SOURCE_ORDER
SITES = [f"site-{rank}.com" for rank in range(adoption.MIN_SITES)]
SUFFIXES = ["com", "net", "io", "co.uk", "github.io", "vercel.app", "*.compute.example", "!www.ck", "*.ck"]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def database(hosts=(), addresses=(), packages=(), typosquats=()):
    """The v1 sections this check reads. Packages: (ecosystem, name, every_version[, versions])."""
    index, strings = {"packages": b"", "hosts": b"", "typosquats": b""}, b""
    start = adoption.HEADER.size
    ip_index = b"".join(struct.pack("<IB", int(ipaddress.IPv4Address(ip)), 0) for ip in addresses)
    records = start + 8 * (len(packages) + len(hosts) + len(typosquats)) + len(ip_index)
    for ecosystem, name, every, *versions in packages:
        index["packages"] += struct.pack("<II", records + len(strings), 0)
        strings += (bytes([ecosystem]) + struct.pack("<H", len(name)) + name.encode() + bytes([0, 2, every]) +
                    struct.pack("<HI", *(versions or [0]), 0))
    for host in hosts:
        index["hosts"] += struct.pack("<II", records + len(strings), 0)
        strings += b"\0" + struct.pack("<H", len(host)) + host.encode() + b"\0"
    for ecosystem, name, target in typosquats:
        index["typosquats"] += struct.pack("<II", records + len(strings), 0)
        strings += bytes([ecosystem]) + b"".join(struct.pack("<H", len(text)) + text.encode() for text in (name, target))
    host_start = start + len(index["packages"])
    ip_start = host_start + len(index["hosts"])
    squat_start = ip_start + len(ip_index)
    end = records + len(strings)
    header = adoption.HEADER.pack(b"TIRITHDB", 1, 1, 1, start, len(packages), host_start, len(hosts),
                                  ip_start, len(addresses), squat_start, len(typosquats), end, 0, end, 0, b"k" * 32, b"s" * 64)
    return header + index["packages"] + index["hosts"] + ip_index + index["typosquats"] + strings


def write_references(directory):
    directory.mkdir()
    (directory / "sites.txt").write_text("\n".join(["popular.com", "login.example-cli.com", *SITES]) + "\n")
    for name in ("npm", "pypi"):
        (directory / f"{name}.txt").write_text(
            "\n".join([f"used-{name}", *(f"p{n}" for n in range(adoption.MIN_PACKAGES))]) + "\n")
    filler = [f"zone{n}.example" for n in range(adoption.MIN_SUFFIXES)]
    (directory / "suffixes.dat").write_text("// comment\n" + "\n".join([*SUFFIXES, *filler]) + "\n")


class ComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        write_references(cls.root / "lists")
        cls.known = adoption.References.load(cls.root / "lists")

    def judge(self, before, after, lists="lists"):
        (self.root / "before").write_bytes(before)
        (self.root / "after").write_bytes(after)
        return adoption.judge(self.root / "before", self.root / "after", self.root / lists)

    def reasons(self, **new):
        result = self.judge(database(), database(**new))
        return {row["reason"]: row["examples"] for row in result["hold"]}

    def test_database_sections_are_read_back(self):
        path = self.root / "database"
        path.write_bytes(database(["a.example.net"], ["203.0.113.9"], [(0, "@a/b", 1), (1, "c", 0, 7)],
                                  [(2, "nokogirii", "nokogiri")]))
        found = adoption.read_database(path)
        self.assertEqual(found.hosts, {"a.example.net"})
        self.assertEqual(found.addresses, {ipaddress.IPv4Address("203.0.113.9")})
        self.assertEqual(found.packages, {(0, "@a/b"): 0, (1, "c"): 7})
        self.assertEqual(found.typosquats, {(2, "nokogirii"): "nokogiri"})
        self.assertEqual(found.whole, {(0, "@a/b")})

    def test_an_ordinary_update_needs_nobody(self):
        old = [(0, f"bad-{n}", 1) for n in range(300)]
        before = database(["old.example.net"], ["45.61.0.1"], [*old, (0, "used-npm", 1)])
        after = database(["old.example.net", "evil-c2.net", "team.github.io", "bucket.aliyuncs.com"],
                         ["45.61.0.1", "45.61.0.2"],
                         [*old[1:], (0, "used-npm", 1), (0, "fresh-bad", 1), (1, "used-pypi", 0, 9)],
                         [(0, "used-npn", "used-npm")])
        result = self.judge(before, after)
        self.assertEqual(result["hold"], [])
        self.assertEqual(result["counts"]["hosts"], {"before": 1, "added": 3, "removed": 0})
        self.assertEqual(result["counts"]["packages"], {"before": 301, "added": 2, "removed": 1})

    def test_hosts_that_people_use_need_a_person(self):
        for host, reason in {
                "popular.com": "popular_site",
                "example-cli.com": "popular_site",  # blocks its popular subdomain too
                "github.com": "popular_site",  # from the reviewed list of this repository
                "upload.site-5.com": "part_of_a_known_site",
                "www.site-90000.com": "part_of_a_known_site",
                "downloads.eu.site-90000.com": "part_of_a_known_site",
                "sts.amazonaws.com": "part_of_a_known_site",
                "github.io": "whole_hosting_service",
                "vercel.app": "whole_hosting_service",
                "eu.compute.example": "whole_hosting_service",
                "bad_host": "unusual_host_name",
                "x" * 64 + ".com": "unusual_host_name"}.items():
            with self.subTest(host=host):
                self.assertEqual(list(self.reasons(hosts=[host])), [reason])

    def test_shared_and_special_addresses_need_a_person(self):
        for address in ("104.16.1.1", "151.101.1.1", "185.199.108.153", "8.8.8.8", "10.0.0.1", "169.254.169.254"):
            with self.subTest(address=address):
                self.assertEqual(list(self.reasons(addresses=[address])), ["shared_or_special_address"])

    def test_used_packages_need_a_person_only_when_every_version_is_blocked(self):
        self.assertEqual(self.reasons(packages=[(0, "used-npm", 0), (1, "used-pypi", 0)]), {})
        self.assertEqual(self.reasons(packages=[(0, "used-npm", 1), (1, "used-pypi", 1), (0, "used-pypi", 1)]),
                         {"used_package_blocked_in_every_version": ["used-npm", "used-pypi"]})
        # The same package can move from single versions to all of them.
        result = self.judge(database(packages=[(0, "used-npm", 0)]), database(packages=[(0, "used-npm", 1)]))
        self.assertEqual(result["hold"][0]["reason"], "used_package_blocked_in_every_version")

    def test_used_names_in_other_ecosystems(self):
        self.assertEqual(self.reasons(packages=[(3, "serde", 1), (3, "serdee", 1), (4, "example.org/bad", 1)]),
                         {"used_package_blocked_in_every_version": ["serde"]})
        # What a typosquat imitates is in use.
        self.assertEqual(self.reasons(packages=[(2, "nokogiri", 1)], typosquats=[(2, "nokogirii", "nokogiri")]),
                         {"used_package_blocked_in_every_version": ["nokogiri"]})

    def test_a_long_list_of_versions_needs_a_person(self):
        before = database(packages=[(0, "used-npm", 0, 3)])
        for versions, hold in {12: [], 13: ["used_package_blocked_in_many_versions"]}.items():
            result = self.judge(before, database(packages=[(0, "used-npm", 0, versions), (0, "bad", 0, 99)]))
            self.assertEqual([row["reason"] for row in result["hold"]], hold)

    def test_a_used_package_called_a_typosquat_needs_a_person(self):
        self.assertEqual(self.reasons(typosquats=[(0, "used-npm", "other"), (0, "used-npn", "used-npm")]),
                         {"used_package_called_a_typosquat": ["used-npm"]})

    def test_confirmed_blocks_do_not_need_a_person_again(self):
        new = dict(hosts=["www.site-90000.com"], addresses=["104.16.1.1"],
                   packages=[(0, "used-npm", 1), (1, "used-pypi", 0, 50)], typosquats=[(3, "serde", "serda")])
        self.assertEqual(len(self.reasons(**new)), 5)
        path = self.root / "confirmed"
        with mock.patch.object(adoption, "CONFIRMED", path):
            path.write_text("# seen\nhost www.site-90000.com\naddress 104.16.1.1\nnpm used-npm\npypi used-pypi\ncrates serde\n")
            self.assertEqual(self.reasons(**new), {})
            path.write_text("npm used-npm # note\n")
            self.assertEqual(list(self.reasons(**new)), ["no_comparison:invalid_confirmed"])
        self.assertIsInstance(adoption.confirmed_blocks(), set)

    def test_sudden_growth_and_losses_need_a_person(self):
        many = [f"host-{n}.example.net" for n in range(adoption.MAX_NEW["hosts"] + 1)]
        self.assertEqual(self.judge(database(), database(many[1:]))["hold"], [])
        self.assertEqual(self.judge(database(), database(many))["hold"][0]["reason"], "many_new_hosts")
        for name, value in {"hosts": [f"h{n}.example.net" for n in range(20)],
                            "addresses": [f"45.61.0.{n}" for n in range(20)],
                            "packages": [(0, f"bad-{n}", 1) for n in range(200)]}.items():
            limit = len(value) * adoption.MAX_LOST_PERCENT[name] // 100
            with self.subTest(name=name):
                before = database(**{name: value})
                self.assertEqual(self.judge(before, database(**{name: value[limit:]}))["hold"], [])
                self.assertEqual([row["reason"] for row in
                                  self.judge(before, database(**{name: value[limit + 1:]}))["hold"]],
                                 [f"many_lost_{name}"])

    def test_examples_cannot_carry_markup_links_or_long_lists(self):
        found = self.reasons(hosts=["<img src=x>.com", "[a](https://b)\n::error::.com"])["unusual_host_name"]
        self.assertTrue(all(set(text) <= set("abcdefghijklmnopqrstuvwxyz?/-_[.]") for text in found), found)
        self.assertNotIn(".com", "".join(found).replace("[.]", ""))
        many = [f"api.site-{n}.com" for n in range(adoption.EXAMPLES + 5)]
        found = self.reasons(hosts=many)["part_of_a_known_site"]
        self.assertEqual((len(found), found[-1]), (adoption.EXAMPLES + 1, "and 5 more"))

    def test_no_comparison_is_a_reason_to_hold(self):
        good = database(["evil-c2.net"])
        for before, after, lists in ((good, good, "missing"), (b"", good, "lists"), (good, good[:-3], "lists"),
                                     (good, b"X" + good[1:], "lists")):
            result = self.judge(before, after, lists)
            self.assertTrue(result["hold"][0]["reason"].startswith("no_comparison:"), result)
        for name in ("sites.txt", "npm.txt", "pypi.txt", "suffixes.dat"):
            with self.subTest(short=name):
                lists = self.root / f"short-{name}"
                shutil.copytree(self.root / "lists", lists)
                (lists / name).write_text("com\nexample.com\n")
                self.assertTrue(self.judge(good, good, lists.name)["hold"])

    def test_suffix_rules(self):
        for host, site in {"a.b.example-cli.com": "example-cli.com", "x.y.vercel.app": "y.vercel.app",
                           "a.shop.co.uk": "shop.co.uk", "co.uk": None, "a.www.ck": "www.ck", "x.ck": None}.items():
            self.assertEqual(self.known.suffixes.site(host), site, host)


class DownloadTests(unittest.TestCase):
    def lists(self, tamper=lambda files: None):
        counts = {f"p{n}": adoption.NPM_MONTHLY for n in range(adoption.MIN_PACKAGES)}
        counts.update({"rare": 12, "with space": 90_000, "odd": None})
        data = json.dumps(counts).encode()
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as stream:
            member = tarfile.TarInfo("package/counts.json")
            member.size = len(data)
            stream.addfile(member, io.BytesIO(data))
        ranking = io.BytesIO()
        with zipfile.ZipFile(ranking, "w") as stream:
            stream.writestr("top-1m.csv", "".join(f"{rank},{site}\r\n" for rank, site in enumerate(SITES, 1)))
        tarball = "https://registry.npmjs.org/download-counts/-/download-counts-1.0.0.tgz"
        files = {
            "https://tranco-list.eu/top-1m.csv.zip": ranking.getvalue(),
            "https://registry.npmjs.org/download-counts/latest": json.dumps({"dist": {
                "tarball": tarball, "integrity": "sha512-" + base64.b64encode(
                    hashlib.sha512(archive.getvalue()).digest()).decode()}}).encode(),
            tarball: archive.getvalue(),
            "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json": json.dumps(
                {"rows": [{"project": f"Q_{n}"} for n in range(adoption.MIN_PACKAGES)]}).encode(),
            "https://publicsuffix.org/list/public_suffix_list.dat": "\n".join(
                [*SUFFIXES, *(f"zone{n}.example" for n in range(adoption.MIN_SUFFIXES))]).encode(),
        }
        tamper(files)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        output = Path(temporary.name) / "lists"
        with mock.patch.object(adoption, "download", lambda url, cap: files[url]), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            return adoption.main(["references", "--output", str(output)]), output

    def test_lists_are_normalized(self):
        status, output = self.lists()
        self.assertEqual(status, 0)
        known = adoption.References.load(output)
        self.assertEqual(known.sites[:2], SITES[:2])
        self.assertIn((adoption.PYPI, "q-7"), known.popular)
        self.assertIn((adoption.NPM, "p7"), known.popular)
        self.assertNotIn((adoption.NPM, "rare"), known.popular)

    def test_changed_downloads_are_refused(self):
        def bytes_changed(files):
            files["https://registry.npmjs.org/download-counts/-/download-counts-1.0.0.tgz"] += b"x"

        def other_host(files):
            key = "https://registry.npmjs.org/download-counts/latest"
            files[key] = files[key].replace(b"registry.npmjs.org", b"registry.example.org")

        def other_order(files):
            ranking = io.BytesIO()
            with zipfile.ZipFile(ranking, "w") as stream:
                stream.writestr("top-1m.csv", "2,a.com\n1,b.com\n")
            files["https://tranco-list.eu/top-1m.csv.zip"] = ranking.getvalue()

        for tamper in (bytes_changed, other_host, other_order):
            with self.subTest(tamper.__name__):
                self.assertEqual(self.lists(tamper)[0], 1)


class AdoptionTests(unittest.TestCase):
    """Run the real commit and push against a local repository."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        self.repo, self.remote, self.review = base / "repo", base / "remote.git", base / "review"
        scripts = self.repo / ".github/scripts"
        scripts.mkdir(parents=True)
        shutil.copyfile(ROOT / ".github/threatdb-source-pins.json", self.repo / ".github/threatdb-source-pins.json")
        shutil.copyfile(ROOT / "NOTICE", self.repo / "NOTICE")
        environment = {"HOME": str(base), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        patch = mock.patch.dict(os.environ, environment)
        patch.start()
        self.addCleanup(patch.stop)
        self.git("init", "-q", "--bare", "-b", "main", str(self.remote), cwd=base)
        self.git("init", "-q", "-b", "main")
        self.git("remote", "add", "origin", str(self.remote))
        self.git("add", ".")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "base")
        self.git("push", "-q", "origin", "main")
        self.source = self.git("rev-parse", "HEAD")
        os.environ.update(GITHUB_SHA=self.source, GITHUB_REF="refs/heads/main")
        self.trials = load("trials", "validate-threatdb-candidates.py")
        self.publisher = load("publisher", "threatdb-publication-transaction.py")
        self.trials.MANIFEST = self.repo / ".github/threatdb-source-pins.json"
        self.trials.NOTICE = self.repo / "NOTICE"
        self.authorized = []
        self.publisher.authorize = lambda git, api, main: self.authorized.append(main)
        self.publisher.GitHub = lambda: None
        self.upstream, self.window = mock.Mock(return_value=True), (time(0), time(0))
        self.propose()

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.repo, check=True, capture_output=True, text=True,
                              timeout=20).stdout.strip()

    def propose(self, change=None, **result):
        approved = pins.load_manifest(self.trials.MANIFEST)
        proposed = json.loads(json.dumps(approved))
        proposed["sources"][OSSF].update(commit="a" * 40, commit_timestamp=proposed["sources"][OSSF]["selected_at"],
                                         selected_at=pins.format_timestamp(datetime.now(timezone.utc)))
        if change:
            change(proposed)
        self.review.mkdir(exist_ok=True)
        pins.write_json(self.review / "pins.json", proposed)
        (self.review / "NOTICE").write_text(self.trials.proposed_notice(approved, proposed))
        document = {"status": "eligible", "phase": "complete", "test_only": True, "checkout": self.source,
                    "automatic": True, "hold": [], "failed_sources": [], "skipped_sources": [],
                    "proposal_sources": [OSSF], "baseline_sha256": self.trials.digest(self.trials.MANIFEST),
                    "pins_sha256": self.trials.digest(self.review / "pins.json"), **result}
        pins.write_json(self.review / "result.json", document)

    def apply(self):
        with mock.patch.object(adoption, "ROOT", self.repo), \
                mock.patch.object(adoption, "published_upstream", self.upstream), \
                mock.patch.object(adoption, "BUILD_WINDOW", self.window), \
                mock.patch.object(adoption, "sibling", lambda name: {
                    "validate-threatdb-candidates.py": self.trials,
                    "threatdb-publication-transaction.py": self.publisher}[name]), \
                mock.patch.object(adoption.git, "__kwdefaults__", {"repo": self.repo}), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()) as errors:
            status = adoption.main(["apply", "--review", str(self.review)])
        return status, errors.getvalue()

    def main_tip(self):
        return self.git("rev-parse", "main", cwd=self.remote)

    def test_only_the_tested_pins_reach_main(self):
        self.assertEqual(self.apply(), (0, ""))
        tip = self.main_tip()
        self.assertEqual(self.git("rev-parse", f"{tip}^"), self.source)
        self.assertEqual(self.git("diff", "--name-only", self.source, tip).split(),
                         [".github/threatdb-source-pins.json", "NOTICE"])
        changed = [line for line in self.git("diff", "-U0", self.source, tip).splitlines()
                   if line.startswith("+") and not line.startswith("+++")]
        self.assertEqual(len(changed), 4, changed)
        self.assertEqual(self.git("log", "-1", "--format=%an|%s|%b", tip),
                         f"github-actions[bot]|chore(threatdb): update tested source pins|Sources: {OSSF}")
        self.assertEqual(self.authorized, [self.source] * 2)
        self.assertEqual([call.args[0]["commit"] for call in self.upstream.mock_calls], ["a" * 40])

    def test_anything_else_is_refused_before_a_commit(self):
        def older(proposed):
            proposed["sources"][OSSF].update(commit_timestamp="2020-01-01T00:00:00Z")

        def later(proposed):
            proposed["sources"][OSSF].update(selected_at="2999-01-01T00:00:00Z")

        def policy(proposed):
            proposed["sources"][OSSF]["max_lag_hours"] = 9_000

        def second(proposed):
            proposed["sources"][DATADOG].update(commit="b" * 40)

        cases = {
            "held": dict(hold=[{"reason": "popular_site", "examples": []}]), "manual": dict(automatic=False),
            "text": dict(automatic="true"), "partial": dict(status="partial"),
            "failed": dict(failed_sources=[DATADOG]), "skipped": dict(skipped_sources=[DATADOG]),
            "other_checkout": dict(checkout="c" * 40), "baseline": dict(baseline_sha256="0" * 64),
            "digest": dict(pins_sha256="0" * 64), "unnamed": dict(proposal_sources=[]),
            "older": dict(change=older), "later": dict(change=later), "policy": dict(change=policy), "second": dict(change=second),
        }
        for name, case in cases.items():
            with self.subTest(name):
                self.propose(**case)
                status, errors = self.apply()
                self.assertEqual(status, 1)
                self.assertIn("source pins stay unchanged", errors)
        for name in ("NOTICE", "pins.json"):
            with self.subTest(name):
                self.propose()
                with (self.review / name).open("a") as stream:
                    stream.write("\n")
                if name == "pins.json":
                    result = json.loads((self.review / "result.json").read_text())
                    result["pins_sha256"] = self.trials.digest(self.review / name)
                    pins.write_json(self.review / "result.json", result)
                self.assertEqual(self.apply()[0], 1)
        self.assertEqual((self.main_tip(), self.git("rev-parse", "HEAD")), (self.source, self.source))
        self.assertEqual(self.authorized, [])

    def test_an_unknown_revision_or_a_near_build_is_refused(self):
        self.upstream.return_value = False
        self.assertIn("not_on_the_default_branch", self.apply()[1])
        self.upstream.return_value, self.window = True, (time(0), time.max)
        self.assertIn("daily_build_is_near", self.apply()[1])
        self.assertEqual((self.main_tip(), self.authorized), (self.source, []))

    def test_an_error_after_the_push_does_not_claim_that_nothing_changed(self):
        with mock.patch.object(self.publisher.Git, "main", side_effect=TimeoutError):
            status, errors = self.apply()
        self.assertEqual(status, 1)
        self.assertIn("may have changed, look at main: TimeoutError", errors)
        self.assertNotEqual(self.main_tip(), self.source)

    def test_only_recent_commits_of_the_default_branch_count(self):
        pin = pins.load_manifest(ROOT / ".github/threatdb-source-pins.json")["sources"][OSSF]
        row = {"sha": pin["commit"], "commit": {"committer": {"date": pin["commit_timestamp"]}}}
        for rows, known in (([row], True), ([], False), ([{**row, "sha": "f" * 40}], False),
                            ([{**row, "commit": {"committer": {"date": "2020-01-01T00:00:00Z"}}}], False)):
            with mock.patch.object(adoption.subprocess, "run") as run:
                run.return_value.stdout = json.dumps(rows).encode()
                self.assertIs(adoption.published_upstream(pin), known)
            when = pin["commit_timestamp"]
            self.assertIn(f"repos/{pin['repository']}/commits?since={when}&until={when}&per_page=100",
                          run.call_args.args[0])

    def test_a_moved_main_wins(self):
        other = Path(self.repo.parent / "other")
        self.git("clone", "-q", str(self.remote), str(other), cwd=self.repo.parent)
        self.git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "--allow-empty", "-m", "new",
                 cwd=other)
        self.git("push", "-q", "origin", "main", cwd=other)
        tip = self.main_tip()
        self.assertEqual(self.apply()[0], 1)
        self.assertEqual(self.main_tip(), tip)

    def test_workflow_keeps_write_access_and_trials_apart(self):
        workflow = (ROOT / ".github/workflows/threatdb-source-pins.yml").read_text()
        trials, adopt = workflow.split("\n  adopt:\n")
        self.assertIn("permissions:\n  contents: read\n", trials)
        self.assertNotIn("write", trials.split("jobs:")[1])
        self.assertIn("if: needs.validate.outputs.automatic == 'true' && vars.ENABLE_THREATDB_V2 != 'true'\n", adopt)
        self.assertNotIn("SIGNING_KEY", workflow)
        self.assertNotIn("secrets.", workflow)


if __name__ == "__main__":
    unittest.main()
