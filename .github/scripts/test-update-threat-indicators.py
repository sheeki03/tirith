#!/usr/bin/env python3
"""Check which upstream records may enter the indicator lists."""

from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest import mock
import urllib.error
import zipfile

SCRIPTS = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("indicators", SCRIPTS / "update-threat-indicators.py")
lists = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(lists)
TODAY = datetime(2026, 12, 26, tzinfo=timezone.utc)


def rule(host="evil-c2.example", *, title=None, match=None, sid=2071000, created="2026_12_01", confidence="High",
         extra="", start="alert dns"):
    title = title or f"ET MALWARE Example CnC Domain in DNS Lookup ({host.replace('.', ' .')})"
    match = match or f'dns.query; bsize:{len(host)}; content:"{host}"; nocase;'
    return (f'{start} $HOME_NET any -> any any (msg:"{title}"; {match}{extra} classtype:trojan-activity; sid:{sid}; '
            f"rev:1; metadata:affected_product Any, created_at {created}, confidence {confidence}, updated_at {created};)")


class Known:
    """What people use, in small."""

    sites = ["popular.example", "login.used.example"]

    class suffixes:
        @staticmethod
        def site(host):
            return None if host == "hosting.example" else host


class DomainTests(unittest.TestCase):
    def test_a_rule_must_be_about_exactly_one_named_host(self):
        self.assertEqual(lists.rule_host(rule(), "2026_01_01"), ("evil-c2.example", 2071000))
        dotted = rule(match='dns.query; dotprefix; content:".evil-c2.example"; nocase; endswith;')
        self.assertEqual(lists.rule_host(dotted, "2026_01_01"), ("evil-c2.example", 2071000))
        for name, line in {
                "old": rule(created="2025_12_31"), "unsure": rule(confidence="Medium"),
                "paid": rule(sid=2800000), "gpl": rule(sid=3000),
                "other host": rule(match='dns.query; content:"github.example"; nocase;'),
                "two conditions": rule(extra=' content:"x";'),
                "bytes": rule(match='dns.query; content:"evil|2e|example"; nocase;'),
                "proxy": rule(title="ET MALWARE Residential Proxy Domain in DNS Lookup (evil-c2 .example)"),
                "no name": rule(title="ET MALWARE Example CnC Domain in DNS Lookup"),
                "address": rule(host="203.0.113.9"), "address at the end": rule(host="update.10.0.0.1"),
                "hexadecimal end": rule(host="evil.0x1f"), "not a host": rule(host="evil_c2"), "no metadata": rule().split("metadata:")[0] + ")"}.items():
            with self.subTest(name):
                self.assertIsNone(lists.rule_host(line, "2026_01_01"))

    def archive(self, lines, categories=lists.CATEGORIES):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as stream:
            for category in categories:
                stream.writestr(f"rules/emerging-{category}.rules", "\n".join(lines if category == "malware" else []))
        return data.getvalue()

    def test_used_sites_and_disabled_rules_stay_out(self):
        many = [f"bad-{n}.example" for n in range(lists.MIN_DOMAINS)]
        lines = [rule(host) for host in [*many, "popular.example", "used.example", "hosting.example"]]
        text = lists.domains(self.archive([*lines, rule("off.example", start="#alert dns"), rule(many[0], sid=2070000)]),
                             TODAY, Known)
        found = lists.rows(text)
        self.assertEqual({line.split()[2] for line in found}, set(many))
        self.assertIn(f"emerging-threats host {many[0]} 2070000", found)
        self.assertEqual(text.splitlines()[-len(many):], sorted(text.splitlines()[-len(many):]))

    def test_a_short_or_incomplete_download_is_refused(self):
        with self.assertRaisesRegex(lists.Refused, "too_few_domains"):
            lists.domains(self.archive([rule()]), TODAY, Known)
        with self.assertRaises(KeyError):
            lists.domains(self.archive([rule()], ["malware"]), TODAY, Known)

    def test_a_large_change_needs_a_person(self):
        old = "".join(f"line {n}\n" for n in range(100))
        self.assertTrue(lists.reasonable(old, old + "".join(f"new {n}\n" for n in range(25))))
        self.assertFalse(lists.reasonable(old, old + "".join(f"new {n}\n" for n in range(26))))
        self.assertFalse(lists.reasonable(old, "".join(old.splitlines(True)[26:])))

    def test_only_a_changed_list_is_pushed(self):
        same = lists.DOMAINS.read_text()
        one_more = same + "emerging-threats host zzz.example 2071000\n"
        for new, pushes in ((same, 0), (one_more, 1)):
            with mock.patch.object(lists, "download"), mock.patch.object(lists.adoption.References, "load"), \
                    mock.patch.object(lists, "domains", return_value=new), mock.patch("sys.stdout", io.StringIO()), \
                    mock.patch.object(lists.adoption, "commit_to_main") as push:
                self.assertEqual(lists.main(["domains", "--references", "lists", "--commit"]), 0)
            self.assertEqual(push.call_count, pushes)
            self.assertEqual(lists.DOMAINS.read_text(), same)
        self.assertEqual(push.call_args.args[0], {lists.DOMAINS: one_more.encode()})


class PackageTests(unittest.TestCase):
    def line(self, expression, ever=(), live=(), held=False, ecosystem="npm", name="package"):
        with mock.patch.object(lists, "registry", return_value=(set(ever), set(live), held)):
            return lists.package_line(("github", ecosystem, name, "GHSA-1", expression))

    def test_versions_are_compared_like_a_registry_does(self):
        for ecosystem, version, expression, inside in (
                ("npm", "1.10.0", "< 1.9.0", False), ("npm", "1.9.9", "< 1.10.0", True),
                ("npm", "2.0.0-rc.1", "< 2.0.0", True), ("npm", "2.0.0-rc.10", "> 2.0.0-rc.9", True),
                ("npm", "2.0.0", ">= 1.0.0, <= 2.0.0", True), ("npm", "0.33.0", ">= 0.16.0, <= 0.33.0", True),
                ("npm", "0.33.1", ">= 0.16.0, <= 0.33.0", False), ("npm", "1.0.0-a-b", "= 1.0.0-a", False),
                ("pypi", "2", "= 2.0.0", True), ("pypi", "1.0.1", "= 1.0.post1", False),
                ("pypi", "1.0-1", "= 1.0.post1", True), ("pypi", "1.0.post1", "> 1.0", True),
                ("pypi", "1.0.dev3", "< 1.0a1", True), ("pypi", "1.0a2", "< 1.0b1", True),
                ("pypi", "1.0rc1", "= 1.0-c1", True), ("pypi", "1.0rc1", "< 1.0", True),
                ("pypi", "1.0rc1.dev2", "< 1.0rc1", True), ("pypi", "1!0.1", "> 2026.12", True),
                # Unreadable: treat it as affected, so that a person looks.
                ("pypi", "2004d", "< 1.0", True)):
            self.assertEqual(lists.in_range(ecosystem, version, expression), inside, (version, expression))

    def test_releases_that_people_can_install_are_never_blocked(self):
        line, note = self.line("<= 2.0.0", ever=["1.0.0", "2.0.0", "3.0.0"], live=["1.0.0", "3.0.0"])
        self.assertIsNone(line)
        self.assertIn("1 of 2 installable releases", note)
        line, note = self.line(">= 0", ever=["1.0.0"], live=["1.0.0"])
        self.assertIsNone(line)

    def test_removed_releases_are_named_exactly(self):
        self.assertEqual(self.line(">= 2.0.0, <= 2.1.0", ever=["1.0.0", "2.1.0", "2.0.0", "3.0.0"], live=["1.0.0", "3.0.0"]),
                         ("github npm package GHSA-1 2.0.0 2.1.0", None))
        self.assertEqual(self.line("= 2.0.0", ever=["3.0.0"], live=["3.0.0"])[0], "github npm package GHSA-1 2.0.0")
        self.assertIsNone(self.line("<= 2.0.0")[0])

    def test_whole_packages(self):
        self.assertEqual(self.line(">= 0")[0], "github npm package GHSA-1 *")
        # npm holds the name with its own harmless release.
        self.assertEqual(self.line("<= 1.0.0", ever=["1.0.0", "0.0.1-security"], live=["0.0.1-security", "1.0.0"],
                                   held=True)[0], "github npm package GHSA-1 *")

    def test_a_version_name_alone_does_not_make_npm_the_owner(self):
        line, _ = self.line(">= 10.1.6, <= 10.1.7", ever=["10.1.5", "10.1.6", "10.1.7", "10.1.9-security"],
                            live=["10.1.5", "10.1.9-security"], held=True)
        self.assertEqual(line, "github npm package GHSA-1 10.1.6 10.1.7")

    def test_a_withdrawn_release_still_counts_as_installable(self):
        answer = {"releases": {"1.0": [{"yanked": False}], "1.1": [{"yanked": True}], "1.2": []}}
        with mock.patch.object(lists, "download", return_value=json.dumps(answer).encode()):
            self.assertEqual(lists.registry("pypi", "package"), ({"1.0", "1.1", "1.2"}, {"1.0", "1.1"}, False))
        answer = {"versions": [{"num": "1.0.0", "yanked": True}]}
        with mock.patch.object(lists, "download", return_value=json.dumps(answer).encode()):
            self.assertEqual(lists.registry("crates", "package"), ({"1.0.0"}, {"1.0.0"}, False))

    def test_names_are_spelled_like_the_client_looks_them_up(self):
        self.assertEqual(self.line(">= 0", ecosystem="crates", name="Bad_Crate")[0], "github crates bad-crate GHSA-1 *")
        self.assertEqual(self.line(">= 0", ecosystem="pypi", name="Bad_.Name")[0], "github pypi bad-name GHSA-1 *")
        self.assertEqual(self.line(">= 0", name="Old_Name")[0], "github npm Old_Name GHSA-1 *")

    def test_unusual_text_stops_the_run(self):
        for name in ("a b", "x\nreviewed", "../x", ""):
            with self.subTest(name), self.assertRaises(lists.Refused):
                self.line(">= 0", name=name)

    def test_a_registry_error_is_not_a_missing_package(self):
        def fail(code):
            return urllib.error.HTTPError("https://registry.example", code, "", {}, None)

        with mock.patch.object(lists, "download", side_effect=fail(404)):
            self.assertEqual(lists.registry("npm", "gone"), (set(), set(), False))
        with mock.patch.object(lists, "download", side_effect=fail(503)), self.assertRaises(urllib.error.HTTPError):
            lists.registry("npm", "unknown")


class WorkflowTests(unittest.TestCase):
    def test_the_watch_list_job_has_no_signing_key(self):
        workflow = (SCRIPTS.parent / "workflows/threatdb-watch-list.yml").read_text()
        self.assertNotIn("secrets.", workflow)
        self.assertIn("if: github.ref == 'refs/heads/main'", workflow)
        self.assertEqual(workflow.count("contents: write"), 1)


if __name__ == "__main__":
    unittest.main()
