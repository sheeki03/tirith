#!/usr/bin/env python3
"""Read the candidate workspace version or collect observations before retention."""

import argparse
import json
import os
from pathlib import Path
import re
import tomllib


def version():
    with open("Cargo.toml", "rb") as manifest:
        value = tomllib.load(manifest)["workspace"]["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.+-]+)?", value):
        raise SystemExit("invalid workspace version")
    print("version=" + value)


def unique(pairs):
    values = dict(pairs)
    if len(values) != len(pairs):
        raise ValueError("duplicate observation key")
    return values


def invalid_number(value):
    raise ValueError("only integer counts are supported")


def outputs(group, name):
    job = group.get(name)
    values = job.get("outputs") if isinstance(job, dict) else None
    return values if isinstance(values, dict) else {}


def collect():
    directory = Path(os.environ["RUNNER_TEMP"]) / "platforms"
    index = json.loads((directory / "dispatch.json").read_bytes())
    needs = json.loads(os.environ["RESULTS"], object_pairs_hook=unique)
    invalid = []

    # Nested Actions outputs are JSON strings. Decode each producer separately:
    # a malformed leg must not erase its siblings' retention receipts.
    def decode(name, wire):
        if wire is None or wire == "":
            return {}
        try:
            value = json.loads(wire, object_pairs_hook=unique, parse_constant=invalid_number,
                               parse_float=invalid_number)
            if isinstance(value, dict):
                return value
        except (TypeError, ValueError, RecursionError):
            pass
        invalid.append(dict(producer=name, status="inconclusive", reason="invalid observations"))
        return {}

    def jobs(name, field):
        group = decode(name, outputs(needs, name).get("observations"))
        index[field] = {key: job.get("result") if isinstance(job, dict) else None for key, job in group.items()}
        return group

    def lanes(name, group):
        return {key: decode(name + "/" + key, wire) for key, wire in group.items()}

    identity = outputs(needs, "identity")
    identity["checksums"] = decode("identity", identity.get("checksums"))
    ci = jobs("ci", "ci")
    dep = jobs("dependencies", "dependency_jobs")
    ps = jobs("powershell", "console_jobs")
    inv = jobs("inventory", "inventory_jobs")
    latency = decode("performance", outputs(needs, "performance").get("receipts"))
    ceilings = outputs(needs, "ceilings")
    if "upload" in ceilings:
        ceilings["upload"] = decode("ceilings", ceilings["upload"])
    index.update(identity=identity, native=lanes("ci", outputs(ci, "test")),
                 installer=outputs(ci, "install-script"),
                 roundtrip_attempt=outputs(ci, "artifact-roundtrip-produce").get("attempt"),
                 probes=lanes("dependencies", outputs(dep, "observe")),
                 consoles=lanes("powershell", outputs(ps, "native")),
                 inventory_base=outputs(inv, "base"), decisions=lanes("inventory", outputs(inv, "decisions")),
                 latency=lanes("performance", latency), ceilings=ceilings)
    if invalid:
        index["collection_errors"] = invalid
        (directory / "partial.json").write_text(json.dumps(index, indent=2) + "\n")
        raise SystemExit("::error::malformed platform observations; retained partial evidence only")
    (directory / "index.json").write_text(json.dumps(index, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("version", "collect"))
    if parser.parse_args().command == "version":
        version()
    else:
        collect()
