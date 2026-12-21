#!/usr/bin/env python3
"""Run the native pending-job update coordination check against the CLI test binary.

Usage: run-service-coordination.py <evidence-dir>

<evidence-dir>/cargo.jsonl must hold the JSON messages of
`cargo test --locked -p tirith --bin tirith --no-run --message-format=json`
run from the repository root. Writes <evidence-dir>/selected-test.json and the
native evidence under <evidence-dir>/native.
"""
import importlib.util
import json
import pathlib
import subprocess
import sys


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    output = pathlib.Path(sys.argv[1])
    source = pathlib.Path.cwd().resolve()
    spec = importlib.util.spec_from_file_location(
        "native", pathlib.Path(__file__).with_name("qualification-evidence.py"))
    native = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(native)
    selected = native.resolver.select_artifact((output / "cargo.jsonl").read_text(encoding="utf-8"), source)
    binary = pathlib.Path(selected["executable"])
    digest = native.executable_sha(source, binary)
    (output / "selected-test.json").write_text(json.dumps({
        "cargo_artifact": selected, "sha256": digest,
        "source_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "scope": "instrumented test fixture, not signed replacement or release qualification",
    }, indent=2) + "\n")
    subprocess.run([sys.executable, "-B", "tools/qualification/service_coordination_native.py",
                    "--test-executable", str(binary), "--sha256", digest,
                    "--output", str(output / "native")], check=True)


if __name__ == "__main__":
    main()
