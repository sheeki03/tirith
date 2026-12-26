#!/usr/bin/env python3
"""Decide whether tested ThreatDB source pins may replace the reviewed ones without a person.

`references` downloads public lists of what people really use. They are only compared
with and never enter a database. `judge` reads the two test-key databases of one
validation: the reviewed pins and the combined candidate. Anything unusual that a client
would newly block holds the whole proposal for a person. Nothing here lowers a check of
the validation itself.

`apply` runs in a separate job. It repeats the binding to the reviewed files, commits
only the pin and attribution lines and pushes exactly that commit to the tested main.
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, time, timezone
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile
from typing import NamedTuple
import zipfile

import threatdb_source_pins as pins

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
POPULAR = [ROOT / "crates/tirith/assets/data" / name for name in ("popular_packages.csv", "web3_package_anchors.csv")]
KNOWN_DOMAINS = ROOT / "crates/tirith-core/assets/data/known_domains.csv"
SHARED_SERVICES = ROOT / "crates/tirith/assets/data/shared_services.txt"
CONFIRMED = ROOT / ".github/threatdb-confirmed-blocks.txt"

HEADER = struct.Struct("<8sIQQ12I32s64s")
HOST = re.compile(r"(?=.{1,253}\Z)[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63})+")
NPM, PYPI = 0, 1
ECOSYSTEMS = ("npm", "pypi", "rubygems", "crates", "go", "maven", "nuget", "packagist")

# An ordinary day brings a few hosts and up to some hundred packages. More is not
# proof of an error, only something to look at before it blocks commands.
MAX_NEW = {"hosts": 100, "addresses": 100, "packages": 3_000, "typosquats": 100}
MAX_LOST_PERCENT = {"hosts": 10, "addresses": 25, "packages": 1, "typosquats": 10}
MAX_NEW_VERSIONS = 10
MIN_SITES, MIN_PACKAGES, MIN_SUFFIXES = 100_000, 10_000, 5_000
MAX_SITES = 250_000
NPM_MONTHLY = 50_000
# A malicious subdomain of one of the most visited sites is more likely a service
# that malware used, for example an API or an upload host. Below a reviewed shared
# service it is one customer.
WELL_KNOWN = 10_000
# Usual names of download and update hosts. Malware reports list them because an
# install script used them. Below any ranked site they need a person.
SERVICE_LABELS = frozenset(
    "www api cdn dl get download downloads release releases registry index static assets files packages pkg pkgs "
    "repo install bootstrap services plugins cache dist mirror mirrors sts awscli release-assets".split())
EXAMPLES = 20
# The build at 04:15 UTC must find main where it was when GitHub scheduled it.
BUILD_WINDOW = time(3, 45), time(5, 0)

# Front ends that many unrelated sites share. One such address blocks them all.
SHARED_NETWORKS = [ipaddress.ip_network(network) for network in (
    # Cloudflare, https://www.cloudflare.com/ips-v4
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    # Fastly and GitHub, including Pages
    "151.101.0.0/16", "199.232.0.0/16", "140.82.112.0/20", "192.30.252.0/22", "185.199.108.0/22",
    # Public resolvers
    "1.1.1.0/24", "1.0.0.0/24", "8.8.8.0/24", "8.8.4.0/24", "9.9.9.0/24", "149.112.112.0/24",
    "208.67.222.0/24", "208.67.220.0/24",
)]


class Unreadable(ValueError):
    """The database or a comparison list is not what this check expects."""


class Unconfirmed(Exception):
    """The push began, so main may or may not have the new pins."""


def expect(condition, reason):
    if not condition:
        raise Unreadable(reason)


class Database(NamedTuple):
    hosts: frozenset
    addresses: frozenset
    packages: dict  # (ecosystem, name): number of versions listed
    whole: frozenset  # packages blocked in every version
    typosquats: dict  # (ecosystem, name): the name it imitates


def read_database(path: Path) -> Database:
    """Read the v1 sections. The caller has already bound these bytes to its build."""
    data = path.read_bytes()
    expect(len(data) >= HEADER.size, "short_database")
    magic, version, _, _, *sections, _, _ = HEADER.unpack_from(data)
    expect(magic == b"TIRITHDB" and version == 1, "unknown_database")
    (packages, package_count, hosts, host_count, ips, ip_count, typosquats, typosquat_count, *_) = sections

    def text(offset):
        size, = struct.unpack_from("<H", data, offset)
        end = offset + 2 + size
        expect(end <= len(data), "short_record")
        return data[offset + 2:end].decode("utf-8"), end

    try:
        found_hosts, found_packages, whole, squats = set(), {}, set(), {}
        for index in range(host_count):
            offset, _ = struct.unpack_from("<II", data, hosts + index * 8)
            found_hosts.add(text(offset + 1)[0])
        for index in range(package_count):
            offset, _ = struct.unpack_from("<II", data, packages + index * 8)
            name, cursor = text(offset + 1)
            found_packages[data[offset], name], = struct.unpack_from("<H", data, cursor + 3)
            if data[cursor + 2] & 1:
                whole.add((data[offset], name))
        for index in range(typosquat_count):
            offset, _ = struct.unpack_from("<II", data, typosquats + index * 8)
            name, cursor = text(offset + 1)
            squats[data[offset], name] = text(cursor)[0]
        found_ips = {ipaddress.IPv4Address(struct.unpack_from("<I", data, ips + index * 5)[0])
                     for index in range(ip_count)}
    except (struct.error, IndexError, UnicodeDecodeError) as error:
        raise Unreadable("short_record") from error
    expect(len(found_ips) == ip_count, "repeated_address")
    expect(len(squats) == typosquat_count and len(found_packages) == package_count, "repeated_package")
    return Database(frozenset(found_hosts), frozenset(found_ips), found_packages, frozenset(whole), squats)


class Suffixes:
    """Public Suffix List, with its private section: name.vercel.app is one customer."""

    def __init__(self, path):
        self.rules, self.wild, self.exceptions = set(), set(), set()
        for line in path.read_text(encoding="utf-8").splitlines():
            rule = line.split()[0].lower() if line.strip() and not line.startswith("//") else ""
            if not rule:
                continue
            rule = rule if rule.isascii() else rule.encode("idna").decode("ascii")
            if rule.startswith("!"):
                self.exceptions.add(rule[1:])
            elif rule.startswith("*."):
                self.wild.add(rule[2:])
            else:
                self.rules.add(rule)
        expect(len(self.rules) >= MIN_SUFFIXES and "github.io" in self.rules, "short_suffix_list")

    def suffix(self, host):
        labels = host.split(".")
        for start in range(len(labels)):
            name, parent = ".".join(labels[start:]), ".".join(labels[start + 1:])
            if name in self.exceptions:
                return parent
            if name in self.rules or (parent and parent in self.wild):
                return name
        return labels[-1]

    def site(self, host):
        """The registrable domain, or None when the host is itself a public suffix."""
        suffix = self.suffix(host)
        if host == suffix:
            return None
        return host[:-len(suffix) - 1].rsplit(".", 1)[-1] + "." + suffix


def read_sites(path: Path) -> list[str]:
    """One domain per line, most visited first."""
    sites = path.read_text(encoding="ascii").split()
    expect(all(HOST.fullmatch(site) for site in sites), "invalid_site_list")
    expect(len(sites) >= MIN_SITES, "short_site_list")
    return sites


def package_name(ecosystem, name):
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == PYPI else name


def read_packages(ecosystem: int, path: Path) -> set:
    """One package name per line."""
    names = {package_name(ecosystem, line.strip()) for line in
             path.read_text(encoding="utf-8").splitlines() if line.strip()}
    expect(len(names) >= MIN_PACKAGES, "short_package_list")
    return {(ecosystem, name) for name in names}


def shown(values):
    """Upstream text goes into a report only in a fixed alphabet, and never as a link."""
    safe = [re.sub(r"[^A-Za-z0-9@/._-]", "?", str(value))[:120].replace(".", "[.]") for value in sorted(values)]
    return safe[:EXAMPLES] + ([f"and {len(safe) - EXAMPLES} more"] if len(safe) > EXAMPLES else [])


def confirmed_blocks() -> set:
    """Holds that a person has looked at and found right, so they do not return every night."""
    lines = [line.split() for line in CONFIRMED.read_text(encoding="utf-8").splitlines()
             if line.strip() and not line.startswith("#")]
    expect(all(len(line) == 2 and line[0] in ("host", "address", *ECOSYSTEMS) for line in lines), "invalid_confirmed")
    return {(kind, name) for kind, name in lines}


def compare(before: Database, after: Database, known: References) -> dict:
    sites, popular, suffixes = known
    confirmed = confirmed_blocks()
    hold = []

    def held(reason, values=()):
        hold.append({"reason": reason, "examples": shown(values)})

    counts = {}
    for name in ("hosts", "addresses", "packages", "typosquats"):
        old, new = set(getattr(before, name)), set(getattr(after, name))
        added, removed = len(new - old), len(old - new)
        counts[name] = {"before": len(old), "added": added, "removed": removed}
        if added > MAX_NEW[name]:
            held(f"many_new_{name}")
        if removed * 100 > len(old) * MAX_LOST_PERCENT[name]:
            held(f"many_lost_{name}")

    new_hosts = {host for host in after.hosts - before.hosts if ("host", host) not in confirmed}
    reviewed = [line.split(",")[0].strip().lower() for line in KNOWN_DOMAINS.read_text(encoding="utf-8").splitlines()]
    ranked = set(sites) | set(reviewed)
    # A client also blocks every subdomain of a listed host.
    parents = {".".join(labels[start:]) for labels in (site.split(".") for site in sites)
               for start in range(len(labels) - 1)}
    services = {line.split()[1] for line in SHARED_SERVICES.read_text(encoding="utf-8").splitlines()
                if line.startswith("shared ")}
    first = set(sites[:WELL_KNOWN]) - services - {"slack.com"}  # NAME.slack.com is one customer.
    if odd := {host for host in new_hosts if not HOST.fullmatch(host)}:
        held("unusual_host_name", odd)
    if wide := {host for host in new_hosts - odd if suffixes.site(host) is None}:
        held("whole_hosting_service", wide)
    if visited := {host for host in new_hosts - odd - wide if host in ranked or host in parents}:
        held("popular_site", visited)

    def part_of_a_site(host):
        site, (label, _, parent) = suffixes.site(host), host.partition(".")
        return site in first or (label in SERVICE_LABELS and (site in ranked or parent in ranked | services))

    if part := {host for host in new_hosts - odd - wide - visited if part_of_a_site(host)}:
        held("part_of_a_known_site", part)
    if shared := {address for address in after.addresses - before.addresses
                  if ("address", str(address)) not in confirmed and
                  (not address.is_global or any(address in network for network in SHARED_NETWORKS))}:
        held("shared_or_special_address", shared)

    # Single bad versions of a used package are ordinary: the good ones still install.
    # The names in Tirith's own lists and those that typosquats imitate are in use too, also in
    # the ecosystems without a public list of downloads.
    used = popular | {(ecosystem, target) for squats in (before.typosquats, after.typosquats)
                      for (ecosystem, _), target in squats.items()}
    for path in POPULAR:
        rows = [line.split(",") for line in path.read_text(encoding="utf-8").splitlines()[1:] if line]
        used |= {(ECOSYSTEMS.index(kind), package_name(ECOSYSTEMS.index(kind), name.strip())) for kind, name, *_ in rows}
    names = {(number, name) for number, kind in enumerate(ECOSYSTEMS) for listed, name in confirmed if listed == kind}
    if blocked := {name for _, name in (after.whole - before.whole - names) & used}:
        held("used_package_blocked_in_every_version", blocked)
    # An open range becomes a long list of versions instead of "every version".
    if many := {package[1] for package in (used & after.packages.keys()) - names - after.whole
                if after.packages[package] - before.packages.get(package, 0) >= MAX_NEW_VERSIONS}:
        held("used_package_blocked_in_many_versions", many)
    if squats := {name for ecosystem, name in after.typosquats.keys() - before.typosquats.keys() - names
                  if (ecosystem, name) in used}:
        held("used_package_called_a_typosquat", squats)
    return {"counts": counts, "hold": hold}


def download(url: str, cap: int) -> bytes:
    data = subprocess.run(
        ["curl", "--fail", "--silent", "--location", "--proto", "=https", "--proto-redir", "=https", "--retry", "2",
         "--max-time", "240", "--max-filesize", str(cap), url],
        check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=800).stdout
    expect(0 < len(data) <= cap, "download_size")
    return data


def site_list() -> str:
    """Tranco, a research ranking that combines several providers over 30 days."""
    with zipfile.ZipFile(io.BytesIO(download("https://tranco-list.eu/top-1m.csv.zip", 32 << 20))) as archive:
        entry = archive.getinfo("top-1m.csv")
        expect(entry.file_size <= 64 << 20, "download_size")
        rows = archive.read(entry).decode("ascii").splitlines()[:MAX_SITES]
    expect(all(row.partition(",")[0] == str(rank) for rank, row in enumerate(rows, 1)), "invalid_site_list")
    return "\n".join(row.partition(",")[2].strip().lower() for row in rows)


def npm_list() -> str:
    """Names with real use months ago. A new malicious package cannot be among them."""
    release = json.loads(download("https://registry.npmjs.org/download-counts/latest", 1 << 20))["dist"]
    expect(re.fullmatch(r"https://registry\.npmjs\.org/download-counts/-/[a-z0-9.-]+\.tgz", release["tarball"]),
           "unexpected_download")
    data = download(release["tarball"], 96 << 20)
    expect(release["integrity"] == "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode(),
           "download_integrity")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = archive.getmember("package/counts.json")
        expect(member.isreg() and member.size <= 384 << 20, "download_size")
        counts = json.loads(archive.extractfile(member).read())
    return "\n".join(name for name, count in counts.items()
                     if type(count) is int and count >= NPM_MONTHLY and not re.search(r"\s", name))


def pypi_list() -> str:
    data = download("https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json", 8 << 20)
    return "\n".join(str(row["project"]) for row in json.loads(data)["rows"])


def suffix_list() -> str:
    return download("https://publicsuffix.org/list/public_suffix_list.dat", 4 << 20).decode("utf-8")


class References(NamedTuple):
    sites: list
    popular: set
    suffixes: Suffixes

    @classmethod
    def load(cls, directory: Path):
        return cls(read_sites(directory / "sites.txt"),
                   read_packages(NPM, directory / "npm.txt") | read_packages(PYPI, directory / "pypi.txt"),
                   Suffixes(directory / "suffixes.dat"))


def references(output: Path) -> None:
    output.mkdir()
    lists = {"sites.txt": site_list, "npm.txt": npm_list, "pypi.txt": pypi_list, "suffixes.dat": suffix_list}
    with ThreadPoolExecutor(len(lists)) as pool:
        for name, text in {name: pool.submit(read) for name, read in lists.items()}.items():
            (output / name).write_text(text.result() + "\n", encoding="utf-8")
    References.load(output)


def judge(before: Path, after: Path, directory: Path) -> dict:
    """A comparison that cannot be made is a reason to hold, not a failed validation."""
    try:
        return compare(read_database(before), read_database(after), References.load(directory))
    except (Unreadable, OSError, ValueError) as error:
        reason = str(error) if type(error) is Unreadable else "unreadable_input"
        return {"counts": None, "hold": [{"reason": f"no_comparison:{reason}", "examples": []}]}


def git(*args, repo=ROOT):
    return subprocess.run(["git", "--no-replace-objects", *args], cwd=repo, check=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, timeout=60).stdout


def checked_files(review: Path, trials, source: str) -> tuple[dict[Path, bytes], list[str]]:
    """Rebuild both files from the reviewed ones. The artifact only says which revisions passed."""
    result = trials.document(review / "result.json")
    expect(result.get("status") == "eligible" and result.get("phase") == "complete" and
           result.get("test_only") is True and result.get("checkout") == source and
           result.get("automatic") is True and result.get("hold") == [], "not_automatic")
    expect(not result.get("failed_sources") and not result.get("skipped_sources"), "incomplete_validation")
    approved = pins.validate_manifest(trials.document(trials.MANIFEST))
    expect(result.get("baseline_sha256") == trials.digest(trials.MANIFEST), "stale_baseline")
    proposal = pins.read_bytes(review / "pins.json")
    proposed = pins.validate_manifest(trials.document(review / "pins.json"))
    changed = [key for key in pins.SOURCE_ORDER if proposed["sources"][key] != approved["sources"][key]]
    expect(proposal == (json.dumps(proposed, indent=2, sort_keys=True) + "\n").encode(), "changed_format")
    expect(changed and sorted(changed) == sorted(result.get("proposal_sources", [])), "unexpected_sources")
    for key in changed:
        old, new = approved["sources"][key], proposed["sources"][key]
        expect({field for field in old if old[field] != new.get(field)} <=
               {"commit", "commit_timestamp", "selected_at"} and old.keys() == new.keys(), "changed_policy")
        expect(new["commit_timestamp"] >= old["commit_timestamp"] and
               old["selected_at"] <= new["selected_at"] <= pins.format_timestamp(datetime.now(timezone.utc)),
               "wrong_time")
    notice = trials.proposed_notice(approved, proposed).encode()
    expect(result.get("pins_sha256") == trials.digest(review / "pins.json") and
           notice == pins.read_bytes(review / "NOTICE"), "changed_proposal")
    return {trials.MANIFEST: proposal, trials.NOTICE: notice}, changed


def published_upstream(pin: dict) -> bool:
    """GitHub also serves commits of forks by number. The list has only those of the default branch."""
    when = pin["commit_timestamp"]
    listed = json.loads(subprocess.run(
        ["gh", "api", "--method", "GET", f"repos/{pin['repository']}/commits?since={when}&until={when}&per_page=100"],
        check=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60).stdout)
    return any(row["sha"] == pin["commit"] and row["commit"]["committer"]["date"] == when for row in listed)


def sibling(filename: str):
    spec = importlib.util.spec_from_file_location(filename.removesuffix(".py").replace("-", "_"), SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def commit_to_main(files: dict[Path, bytes], *message: str) -> str:
    """Push one commit with exactly these files to the main that was tested."""
    publisher = sibling("threatdb-publication-transaction.py")
    source = os.environ["GITHUB_SHA"]
    expect(os.environ.get("GITHUB_REF") == publisher.REF and git("rev-parse", "HEAD").decode().strip() == source,
           "wrong_checkout")
    start, end = BUILD_WINDOW
    expect(not start <= datetime.now(timezone.utc).time() < end, "daily_build_is_near")
    remote = publisher.Git(ROOT)
    publisher.authorize(remote, publisher.GitHub(), source)
    for path, data in files.items():
        path.write_bytes(data)
    names = sorted(str(path.relative_to(ROOT)) for path in files)
    git("add", "--", *names)
    git("-c", "user.name=github-actions[bot]", "-c",
        "user.email=41898282+github-actions[bot]@users.noreply.github.com", "commit", "-q",
        *(part for text in message for part in ("-m", text)))
    candidate = git("rev-parse", "HEAD").decode().strip()
    expect(git("rev-parse", "HEAD^").decode().strip() == source and
           git("diff", "--name-only", source, candidate).decode().split() == names, "unexpected_commit")
    publisher.authorize(remote, publisher.GitHub(), source)
    try:
        status, updates = remote.push(candidate, source)
        confirmed = (status == 0 and updates == [[b" ", f"{candidate}:{publisher.REF}".encode()]] and
                     remote.main() == candidate)
    except Exception as error:
        raise Unconfirmed(type(error).__name__) from error
    if not confirmed:
        raise Unconfirmed("push_not_confirmed")
    return candidate


def apply(review: Path) -> str:
    # The validator imports this file too.
    trials = sibling("validate-threatdb-candidates.py")
    files, changed = checked_files(review, trials, os.environ["GITHUB_SHA"])
    proposed = json.loads(files[trials.MANIFEST])["sources"]
    expect(all(published_upstream(proposed[key]) for key in changed), "not_on_the_default_branch")
    return commit_to_main(files, "chore(threatdb): update tested source pins", "Sources: " + ", ".join(changed))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("references").add_argument("--output", type=Path, required=True)
    commands.add_parser("apply").add_argument("--review", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "references":
            references(args.output.absolute())
            print("ThreatDB comparison lists are ready")
        else:
            print("ThreatDB source pins updated in", apply(args.review.absolute()))
    except Exception as error:  # Whatever went wrong, nothing may be adopted.
        reason = str(error) if type(error) in (Unreadable, Unconfirmed) else type(error).__name__
        effect = ("comparison lists are unavailable" if args.command == "references" else
                  "source pins may have changed, look at main" if type(error) is Unconfirmed else
                  "source pins stay unchanged")
        print(f"::error::ThreatDB {effect}: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
