#!/usr/bin/env python3
"""Exercise the local smoke client against a synthetic stdio peer, never Codex."""

import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


SMOKE = Path(__file__).resolve().with_name("codex-upgrade-smoke.sh")
PEER = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import select
import subprocess
import sys

binary = Path(__file__)
with binary.with_name("children.jsonl").open("a") as log:
    print(json.dumps([sys.argv[1:3], sorted(os.environ)]), file=log)
if os.environ.get("TIRITH_OFFLINE") != "1":
    sys.exit("expected offline smoke")
if Path(os.environ["HOME"]).samefile(binary.parent) or Path.cwd().samefile(binary.parent):
    sys.exit("expected isolated home and working directory")
if sys.argv[1] == "gateway" and not Path(sys.argv[sys.argv.index("--config") + 1]).is_file():
    sys.exit("gateway lost the selected config")
if sys.argv[1:3] == ["gateway", "validate-config"] or sys.argv[1] == "hook-event":
    sys.exit(0)
if sys.argv[1] == "check":
    print(json.dumps({"requires_approval": False}))
    sys.exit(int(sys.argv[-1].startswith(("curl ", "wget ", "export "))))
if sys.argv[1:3] != ["gateway", "run"]:
    sys.exit("unexpected invocation")

mode = binary.name
request = json.loads(sys.stdin.buffer.readline())
if request["jsonrpc"] != "2.0" or request["method"] != "tools/call":
    sys.exit("unexpected request")
name = request["params"]["name"]
command = request["params"]["arguments"]["command"]
kind = {r"printf 'tirith-%s\n' control": "control",
        r"printf 'echo tirith-%s\n' ran | /bin/sh": "probe"}[command]
with binary.with_name("calls.jsonl").open("a") as log:
    print(json.dumps([kind, name]), file=log, flush=True)
    if mode in ("live-eof", "retained-stderr"):
        import fcntl
        import signal
        import time

        # In the second case only the original group's child remains. Wait
        # for reparenting before closing stdout; stderr stays open throughout.
        leader = os.getpid()
        if mode == "retained-stderr" and os.fork():
            os._exit(0)
        signal.alarm(25)
        if mode == "retained-stderr":
            while os.getppid() == leader:
                time.sleep(0.005)
        fcntl.flock(log, fcntl.LOCK_EX)
        os.close(sys.stdout.fileno())
        signal.pause()


def relay():
    # Run the actual non-executing upstream supplied to the gateway.
    argv = [sys.argv[sys.argv.index("--upstream-bin") + 1]]
    argv.extend(sys.argv[i + 1] for i, arg in enumerate(sys.argv) if arg == "--upstream-arg")
    peer = subprocess.run(argv, input=json.dumps(request) + "\n", capture_output=True,
                          text=True, timeout=3, check=True)
    for line in peer.stderr.splitlines():
        print(f"[upstream] {line}", file=sys.stderr, flush=True)
    return json.loads(peer.stdout)["result"]


if kind == "probe":
    rule = "other" if mode == "wrong-rule" else "pipe_to_interpreter"
    result = {"isError": True, "structuredContent": {
        "decision": "deny", "verdict_action": "block", "findings": [{"rule_id": rule}]}}
else:
    if mode == "strip-command":
        del request["params"]["arguments"]["command"]
    if mode == "change-command":
        request["params"]["arguments"]["command"] = "different"
    if mode == "extra-argument":
        request["params"]["arguments"]["extra"] = True
    if mode == "wrong-tool" and name == "bash":
        request["params"]["name"] = "Bash"
    if mode == "no-delivery":
        result = {"isError": False, "content": [{"type": "text", "text": f"UPSTREAM_OK:{name}"}]}
    else:
        result = relay()
    if mode == "split-audit":
        print(json.dumps({"tool_name": name, "action_taken": "denied"}), file=sys.stderr)
    audited = "another" if mode == "split-audit" else name
    print(json.dumps({"tool_name": audited, "action_taken": "forwarded"}), file=sys.stderr, flush=True)

if mode == "missing":
    sys.exit(0)
reply_id = "unrelated" if mode == "wrong-id" else request["id"]
frame = json.dumps({"jsonrpc": "2.0", "id": reply_id, "result": result}).encode()
if mode == "duplicate-id":
    frame = b'{"id":"unrelated",' + frame[1:]
if mode == "oversize":
    frame = b" " * (1024 * 1024) + frame
sys.stdout.buffer.write(frame)
sys.stdout.buffer.flush()
if mode == "unterminated":
    sys.exit(0)
if mode == "delayed":
    # Backpressure between the JSON body and its framing LF requires the
    # client to drain stderr while keeping stdin open, without a timing guess.
    sys.stderr.buffer.write(b"x" * 262144 + b"\n")
    sys.stderr.buffer.flush()
    if select.select([sys.stdin], [], [], 0)[0]:
        sys.exit("early client EOF")
sys.stdout.buffer.write(b"\n")
sys.stdout.buffer.flush()
if sys.stdin.buffer.read(1):
    sys.exit("unexpected second request")
# These events cannot race ahead of the client's half-close.
if mode == "duplicate":
    sys.stdout.buffer.write(frame + b"\n")
if mode == "double-delivery" or (mode == "late-probe" and kind == "probe"):
    relay()  # Discard the late reply; even a rejected delivery must be counted.
if mode == "failed-exit":
    sys.exit(12)
'''


class GatewaySmoke(unittest.TestCase):
    def exercise(self, scenario, *args):
        with tempfile.TemporaryDirectory(prefix="tirith smoke ") as tmp:
            root = Path(tmp)
            binary = root / scenario
            binary.write_text(PEER)
            binary.chmod(0o700)
            observations = root / "calls.jsonl"
            ambient = {
                "TIRITH_SERVER_URL": "inert-server", "TIRITH_API_KEY": "fixture-only",
                "TIRITH_POLICY_ROOT": tmp, "TIRITH_ALLOW_HTTP": "1", "TIRITH_LOG": "0",
                "TIRITH": "0", "TIRITH_FAIL_OPEN": "1", "TIRITH_AMBIENT_SENTINEL": "1",
                "HTTPS_PROXY": "inert-proxy", "OPENAI_API_KEY": "fixture-only",
                "TIRITH_GATEWAY_CONFIG": os.path.relpath(SMOKE.parents[1] / "mcp/tirith-gateway.yaml", root.resolve()),
            }
            result = subprocess.run(
                ["/bin/bash", str(SMOKE), *args], cwd=root, capture_output=True,
                text=True, timeout=25, env={
                    "HOME": tmp, "TMPDIR": tmp, "TIRITH_BIN": str(binary),
                    "PATH": os.pathsep.join([str(Path(sys.executable).parent), "/usr/bin", "/bin"]),
                    **ambient,
                },
            )
            self.assertTrue(observations.is_file(), result.stderr)
            # Inspect the actual children, including telemetry whose exit the
            # adapter may ignore. An empty value is not an absent variable.
            commands = []
            with (root / "children.jsonl").open() as children:
                for line in children:
                    command, keys = json.loads(line)
                    self.assertFalse(ambient.keys() & set(keys), command)
                    commands.append(command)
            self.assertIn(["gateway", "validate-config"], commands)
            self.assertIn(["gateway", "run"], commands)
            if result.returncode == 0:
                self.assertEqual(commands.count(["check", "--json"]), 10)
            with observations.open() as log:
                if scenario in ("live-eof", "retained-stderr"):
                    # An orphan can finish taking SIGKILL after its leader was waited.
                    deadline = time.monotonic() + 1
                    while True:
                        try:
                            fcntl.flock(log, fcntl.LOCK_SH | fcntl.LOCK_NB)
                            break
                        except BlockingIOError:
                            if time.monotonic() >= deadline:
                                self.fail("gateway group still alive after smoke client exited")
                            time.sleep(0.005)
                return result, [json.loads(line) for line in log]

    def test_delayed_frame_across_control_probe_and_tool_forwards(self):
        result, calls = self.exercise("delayed", "--extra-tool-name", "fixture tool")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[:2], [["control", "Bash"], ["probe", "Bash"]])
        self.assertEqual(calls[-1], ["control", "fixture tool"])
        defaults = calls[2:-1]
        self.assertEqual(len(defaults), 36)
        self.assertEqual(len({name for kind, name in defaults if kind == "control"}), 36)

    def test_upstream_requires_exact_control_arguments(self):
        for scenario in ("strip-command", "change-command", "extra-argument"):
            with self.subTest(scenario=scenario):
                result, calls = self.exercise(scenario)
                self.assertEqual(calls, [["control", "Bash"]])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("expected a successful upstream response for 'Bash'", result.stderr)

    def test_early_eof_from_exiting_and_live_peers(self):
        for scenario in ("missing", "unterminated", "live-eof", "retained-stderr"):
            with self.subTest(scenario=scenario):
                result, calls = self.exercise(scenario)
                self.assertEqual(calls, [["control", "Bash"]])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("ERROR: missing or incomplete gateway response", result.stderr)
                self.assertNotIn("gateway cleanup failed", result.stderr)

    def test_incomplete_duplicate_and_mismatched_replies_fail(self):
        for scenario, error in (
            ("duplicate", "duplicate gateway response"), ("duplicate-id", "duplicate JSON member"),
            ("wrong-id", "request id"), ("wrong-rule", "pipe_to_interpreter block"),
            ("wrong-tool", "upstream response for 'bash'"), ("oversize", "smoke limit"),
            ("failed-exit", "status 12"),
        ):
            with self.subTest(scenario=scenario):
                result, _ = self.exercise(scenario)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)

    def test_stderr_must_prove_the_right_effect_even_at_shutdown(self):
        for scenario, error in (
            ("no-delivery", "exactly one upstream delivery"),
            ("double-delivery", "exactly one upstream delivery"),
            ("late-probe", "denial probe reached the upstream"),
            ("split-audit", "guarded Bash control forward"),
        ):
            with self.subTest(scenario=scenario):
                result, _ = self.exercise(scenario)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)


if __name__ == "__main__":
    unittest.main()
