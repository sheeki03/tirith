#!/usr/bin/env python3
"""Refresh the indicator lists that this repository keeps for the threat database.

domains   Emerging Threats Open rules: host names of malware, fake updates, ClickFix
          pages and phishing kits from the last year. Clients only warn about them.
packages  Reviewed GitHub advisories about malicious code, and RustSec's malicious
          crates. A record goes in only if it cannot block a release that people can
          install today; every other one is printed for a person to look at.

Downloads are untrusted text. They are parsed, never run.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import io
import json
import re
import subprocess
import sys
import tarfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

import threatdb_adoption as adoption

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "crates/tirith/assets/data"
DOMAINS, PACKAGES = DATA / "malware_domains.txt", DATA / "advisory_packages.txt"
RULES = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.zip"
RUSTSEC = "https://codeload.github.com/rustsec/advisory-db/tar.gz/refs/heads/main"
CATEGORIES = ("malware", "exploit_kit", "phishing")
# Only these numbers are under the BSD licence. The others are GPL or paid.
BSD_RULES = range(2_000_000, 2_800_000)
MAX_AGE = timedelta(days=365)
# A real top-level domain. Otherwise curl and browsers may read the name as an address.
TOP_LEVEL = re.compile(r"\.(?:[a-z]{2,63}|xn--[a-z0-9-]+)\Z")
MIN_DOMAINS, MAX_CHANGE_PERCENT = 700, 25

DOMAINS_HEADER = """\
# Host names of malware, fake updates, ClickFix pages and phishing kits.
# Clients warn about them; they do not block. Written by
# .github/scripts/update-threat-indicators.py, do not edit by hand.
#
# Source: Emerging Threats Open, https://rules.emergingthreats.net/open/
# Copyright (c) 2003-2026, Emerging Threats. All rights reserved. BSD License, see
# NOTICE. Only rules 2000000 to 2799999 with high confidence from the last 365 days
# whose title names exactly the host they match.
#
# source host NAME rule
"""
PACKAGES_HEADER = """\
# Malicious packages that neither OpenSSF nor Datadog has to know. Written by
# .github/scripts/update-threat-indicators.py; review the difference before a commit.
#
# github:  GitHub Advisory Database, reviewed advisories with CWE-506, CC-BY-4.0
# rustsec: RustSec Advisory Database, category "malicious", CC0-1.0
#
# source ecosystem package advisory releases (* is every release)
"""


class Refused(Exception):
    """The new data is not what this script expects."""


def expect(condition, reason):
    if not condition:
        raise Refused(reason)


def download(url: str, limit: int) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "tirith-threatdb"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read(limit + 1)
    expect(len(data) <= limit, "download_size")
    return data


# Domains


def rule_host(line: str, oldest: str):
    """The host of one DNS rule, or None if the rule is not exactly about one host."""
    sid, title = re.search(r"\bsid:(\d+);", line), re.search(r'\bmsg:"([^"]*)"', line)
    # `bsize` binds the length and `dotprefix` the start, so the rule matches this name only.
    match = re.search(r'dns\.query;(?: dotprefix;| bsize:\d+;)* content:"([^"|]+)";', line)
    fields = re.search(r"\bmetadata:([^;]*);", line)
    if not (sid and title and match and fields and int(sid[1]) in BSD_RULES and line.count("content:") == 1):
        return None
    metadata = dict(item.strip().split(" ", 1) for item in fields[1].split(",") if " " in item.strip())
    host = match[1].lower().removeprefix(".")
    named = re.search(r"\(([^()]*)\)\s*(?:in DNS Lookup)?\s*$", title[1])
    if (metadata.get("created_at", "") < oldest or metadata.get("confidence") != "High" or not named or
            re.sub(r"[\s\[\]]", "", named[1]).lower() != host or not adoption.HOST.fullmatch(host) or
            not TOP_LEVEL.search(host) or
            # Paid proxy networks: unwanted at work, but people install them on purpose.
            re.search(r"\bprox(?:y|ies)\b", title[1], re.I)):
        return None
    return host, int(sid[1])


def domains(rules: bytes, today: datetime, known: adoption.References) -> str:
    oldest = (today - MAX_AGE).strftime("%Y_%m_%d")
    found = {}
    with zipfile.ZipFile(io.BytesIO(rules)) as archive:
        for category in CATEGORIES:
            member = archive.getinfo(f"rules/emerging-{category}.rules")
            expect(member.file_size <= 64 << 20, "download_size")
            for line in archive.read(member).decode("utf-8", "replace").splitlines():
                if line.startswith("alert dns ") and (row := rule_host(line, oldest)):
                    found[row[0]] = min(row[1], found.get(row[0], row[1]))
    ranked = set(known.sites)
    parents = {".".join(labels[start:]) for labels in (site.split(".") for site in ranked)
               for start in range(len(labels) - 1)}
    hosts = {host: sid for host, sid in found.items()
             if host not in ranked and host not in parents and known.suffixes.site(host)}
    expect(len(hosts) >= MIN_DOMAINS, "too_few_domains")
    return DOMAINS_HEADER + "".join(f"emerging-threats host {host} {hosts[host]}\n" for host in sorted(hosts))


def rows(text: str) -> set:
    return {line for line in text.splitlines() if line and not line.startswith("#")}


def reasonable(old: str, new: str) -> bool:
    before, after = rows(old), rows(new)
    return max(len(after - before), len(before - after)) * 100 <= max(len(before), 1) * MAX_CHANGE_PERCENT


# Packages


# The Python version scheme, https://peps.python.org/pep-0440/
PYTHON_VERSION = re.compile(
    r"v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?"
    r"(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[a-z0-9._-]+)?", re.I)


def version_key(ecosystem: str, version: str):
    """Order versions like the registry does. None if the text is no such version."""
    if ecosystem == "pypi":
        if not (match := PYTHON_VERSION.fullmatch(version)):
            return None
        epoch, numbers, phase, phase_number, dash, post, post_number, dev, dev_number = match.groups()
        after = int(dash or post_number or 0) if dash or post else -1
        # A development version comes before the first alpha.
        rank = {"a": 0, "b": 1, "c": 2, "r": 2, "p": 2}[phase[0].lower()] if phase else -1 if dev and after < 0 else 3
        return (int(epoch or 0), release(numbers), rank, int(phase_number or 0), after,
                int(dev_number or 0) if dev else float("inf"))
    main, _, pre = version.partition("+")[0].partition("-")
    if not re.fullmatch(r"v?\d+(?:\.\d+)*", main):
        return None
    parts = [(0, int(part), "") if part.isdigit() else (1, 0, part) for part in pre.split(".")] if pre else []
    return release(main.removeprefix("v")), not pre, parts


def release(numbers: str) -> list[int]:
    found = [int(part) for part in numbers.split(".")]
    while len(found) > 1 and not found[-1]:
        found.pop()
    return found


def in_range(ecosystem: str, version: str, expression: str) -> bool:
    key = version_key(ecosystem, version)
    if key is None:
        # Count it as affected. Then a person decides if people can install it.
        return True
    compare = {"=": lambda a, b: a == b, "<": lambda a, b: a < b, "<=": lambda a, b: a <= b,
               ">": lambda a, b: a > b, ">=": lambda a, b: a >= b}
    for clause in expression.split(","):
        operator, _, limit = clause.strip().partition(" ")
        if not compare[operator](key, version_key(ecosystem, limit)):
            return False
    return True


def every_version(expression: str) -> bool:
    return expression.strip() in (">= 0", "> 0", ">= 0.0.0", "> 0.0.0", ">= 0.0.0-0")


def registry(ecosystem: str, name: str):
    """(every release ever, releases people can install, npm's own release is the latest)"""
    url = {"npm": f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}",
           "pypi": f"https://pypi.org/pypi/{urllib.parse.quote(name, safe='')}/json",
           "crates": f"https://crates.io/api/v1/crates/{urllib.parse.quote(name, safe='')}"}[ecosystem]
    try:
        body = json.loads(download(url, 128 << 20))
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return set(), set(), False
        raise
    if ecosystem == "npm":
        live = set(body.get("versions", {}))
        latest = body.get("dist-tags", {}).get("latest", "")
        return (set(body.get("time", {})) - {"created", "modified", "unpublished"}) | live, live, \
            latest.endswith("-security")
    # A withdrawn ("yanked") release still installs when somebody names it exactly.
    if ecosystem == "pypi":
        return set(body["releases"]), {version for version, files in body["releases"].items() if files}, False
    ever = {row["num"] for row in body["versions"]}
    return ever, ever, False


def github_records():
    """(source, ecosystem, name, advisory, range)"""
    pages = json.loads(subprocess.run(
        ["gh", "api", "--paginate", "--slurp", "/advisories?cwes=506&type=reviewed&per_page=100"],
        check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=180).stdout)
    for advisory in (row for page in pages for row in page):
        if advisory["withdrawn_at"]:
            continue
        for row in advisory["vulnerabilities"]:
            ecosystem = {"npm": "npm", "pip": "pypi", "rust": "crates"}.get(row["package"]["ecosystem"])
            if ecosystem:
                yield "github", ecosystem, row["package"]["name"], advisory["ghsa_id"], row["vulnerable_version_range"]


def rustsec_records():
    with tarfile.open(fileobj=io.BytesIO(download(RUSTSEC, 16 << 20)), mode="r:gz") as archive:
        for member in archive:
            if not (member.isreg() and re.fullmatch(r"[^/]+/crates/[^/]+/RUSTSEC-[0-9-]+\.md", member.name)):
                continue
            text = archive.extractfile(member).read().decode("utf-8")
            block = re.match(r"```toml\n(.*?)\n```\n", text, re.S)
            expect(block, "rustsec_format")
            data = tomllib.loads(block[1])
            advisory = data["advisory"]
            if advisory.get("withdrawn") or "malicious" not in advisory.get("categories", []):
                continue
            expect(advisory.get("license", "CC0-1.0") == "CC0-1.0", "rustsec_licence")
            # The unaffected and patched limits exist to name single releases. A person reads those.
            limits = data.get("versions", {}).get("unaffected", []) + data.get("versions", {}).get("patched", [])
            yield "rustsec", "crates", advisory["package"], advisory["id"], "see advisory" if limits else ">= 0"


def package_line(record):
    """(line for the list, note for a person); one of them is None"""
    source, ecosystem, name, advisory, expression = record
    ever, live, held = registry(ecosystem, name)
    # The spelling under which the client looks a package up.
    if ecosystem == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif ecosystem == "crates":
        name = name.replace("_", "-").lower()
    label = f"{source} {ecosystem} {name} {advisory}"
    if expression == "see advisory":
        return None, f"{label}: affects some releases only"
    affected = {version for version in ever if every_version(expression) or in_range(ecosystem, version, expression)}
    # npm took the name over only if nothing but its own release is left.
    held = held and all(version.endswith("-security") for version in live - affected)
    if (affected & live) and not held:
        return None, f"{label}: {len(affected & live)} of {len(live)} installable releases are in `{expression}`"
    # A name that the registry deleted can be taken again by an honest owner.
    single = re.fullmatch(r"= (\S+)", expression.strip())
    versions = sorted(affected, key=lambda text: (version_key(ecosystem, text) or (), text)) or \
        ([single[1]] if single else [])
    if held or every_version(expression):
        versions = ["*"]
    if not versions:
        return None, f"{label}: no known release in `{expression}`"
    expect(re.fullmatch(r"(?:@[a-z0-9._~-]+/)?[A-Za-z0-9._~-]+", name) and
           all(re.fullmatch(r"\*|\d[0-9A-Za-z.+!-]*", version) for version in versions), "unusual_package")
    return " ".join([label, *versions]), None


def packages() -> tuple[str, list[str]]:
    records = sorted({*github_records(), *rustsec_records()})
    with ThreadPoolExecutor(12) as pool:
        found = list(pool.map(package_line, records))
    lines = sorted({line for line, _ in found if line})
    return PACKAGES_HEADER + "\n".join(lines) + "\n", sorted({note for _, note in found if note})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("domains")
    command.add_argument("--references", type=Path, required=True, help="lists from threatdb_adoption.py")
    command.add_argument("--large-change", action="store_true", help="a person has looked at the difference")
    command.add_argument("--commit", action="store_true", help="push the new list to main, only in its workflow")
    commands.add_parser("packages")
    args = parser.parse_args(argv)
    if args.command == "domains":
        old = DOMAINS.read_text(encoding="utf-8") if DOMAINS.exists() else ""
        new = domains(download(RULES, 32 << 20), datetime.now(timezone.utc),
                      adoption.References.load(args.references))
        expect(args.large_change or reasonable(old, new), "large_change")
        change = f"{len(rows(new))} domains, {len(rows(new) - rows(old))} new, {len(rows(old) - rows(new))} removed"
        print(change)
        if not args.commit:
            DOMAINS.write_text(new, encoding="utf-8")
        elif rows(new) != rows(old):
            adoption.commit_to_main({DOMAINS: new.encode()}, "chore(threatdb): update the malware watch list", change)
    else:
        text, notes = packages()
        PACKAGES.write_text(text, encoding="utf-8")
        print(f"{len(rows(text))} packages. Left out, for a person:", *notes, sep="\n  ")
    return 0


if __name__ == "__main__":
    sys.exit(main())
