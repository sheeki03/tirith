#!/usr/bin/env python3
"""GitHub Copilot CLI preToolUse hook — runs tirith check on shell tool calls.

Reads JSON from stdin (Copilot CLI hook protocol), parses the bash command
out of the JSON-encoded `toolArgs` field, and delegates to `tirith check
--json` for security analysis.

Approvals and mandatory acknowledgements are denied: this hook has no
confirmation channel. Warn-allow and TIRITH_FAIL_OPEN never bypass either gate.
Blocks (check exit 1) and deferred blocks (exit 4) are always denied.

Exit codes:
  0 — hook completed (decision in stdout JSON if any).
  Non-zero — never. Copilot ignores hook exit codes; the deny decision is
              communicated via stdout JSON.

Output (stdout):
  For deny:
    {"permissionDecision": "deny", "permissionDecisionReason": "..."}
  For a warning with TIRITH_HOOK_WARN_ACTION=ask:
    {"permissionDecision": "ask", "permissionDecisionReason": "..."}

For allow and a default warning, no stdout output is emitted: Copilot treats
empty output as no decision and applies its default behavior, so a warning is
never an approval. (Copilot's docs do not document a stderr-findings path for
preToolUse, so we don't rely on it.)

Environment:
  TIRITH_BIN              — path to tirith binary (default: "tirith")
  TIRITH_HOOK_WARN_ACTION — "allow" (default: no decision), "ask" (Copilot asks
                            the user to confirm), or "deny". Any other value
                            denies.
  TIRITH_FAIL_OPEN        — set to "1" to allow on missing binary / errors
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time


# Optional telemetry owns its child until exit, or a bounded kill/reap attempt.
# These waits do not extend the checker or host timeout.
HOOK_EVENT_WAIT_SECONDS = 0.25
HOOK_EVENT_REAP_SECONDS = 0.25
_HOOK_CHECK_DEADLINE = None


def deny(reason):
    """Print a deny decision and exit 0."""
    print(json.dumps({
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }))
    sys.exit(0)


def fail_action():
    """Return the fail action: deny (default, fail-closed) or allow (fail-open via env)."""
    return "allow" if os.environ.get("TIRITH_FAIL_OPEN") == "1" else "deny"


def fail_closed(reason):
    """Deny or allow based on TIRITH_FAIL_OPEN, for error/missing-binary paths."""
    if fail_action() == "deny":
        deny(reason)
    else:
        sys.exit(0)


def _hook_event(event, detail=None):
    """Log optional telemetry without leaving an ordinary background writer."""
    if (_HOOK_CHECK_DEADLINE is not None and
            time.monotonic() + HOOK_EVENT_WAIT_SECONDS + HOOK_EVENT_REAP_SECONDS >= _HOOK_CHECK_DEADLINE):
        return  # Telemetry cannot extend an exhausted check budget.
    tirith_bin = os.environ.get("TIRITH_BIN") or shutil.which("tirith") or "tirith"
    child = None
    try:
        cmd = [
            tirith_bin,
            "hook-event",
            "--integration",
            "copilot-cli",
            "--hook-type",
            "pre_tool_use",
            "--event",
            event,
        ]
        if detail:
            cmd.extend(["--detail", detail])
        child = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        child.wait(timeout=HOOK_EVENT_WAIT_SECONDS)
    except Exception:
        pass
    finally:
        if child is not None:
            try:
                if child.poll() is None:
                    try:
                        child.kill()
                    finally:
                        child.wait(timeout=HOOK_EVENT_REAP_SECONDS)
            except Exception:
                # A bounded wait cannot guarantee kernel reaping. Do not claim
                # cleanup or change the already selected security decision.
                print("tirith: optional hook telemetry unavailable", file=sys.stderr)


def _build_reason(stdout):
    """Extract finding titles from tirith JSON output into a human-readable string."""
    text = "Tirith security check failed"
    if stdout and stdout.strip():
        try:
            verdict = json.loads(stdout)
            findings = verdict.get("findings", []) if isinstance(verdict, dict) else []
            if isinstance(findings, list):
                parts = []
                for f in findings:
                    if not isinstance(f, dict):
                        continue
                    title = f.get("title") or f.get("rule_id", "unknown")
                    severity = f.get("severity", "")
                    if not isinstance(title, str):
                        continue
                    parts.append(f"[{severity}] {title}" if isinstance(severity, str) and severity else title)
                if parts:
                    text = "Tirith: " + "; ".join(parts)
        except (ValueError, RecursionError):
            text = stdout.strip()[:500]
    return text


def warn_action():
    """Return TIRITH_HOOK_WARN_ACTION: "allow" (default), "ask", "deny" or "invalid".

    An unrecognized value is "invalid", which is denied: a security setting
    that cannot be parsed fails closed rather than passing warnings.
    """
    value = (os.environ.get("TIRITH_HOOK_WARN_ACTION") or "allow").lower()
    return value if value in ("allow", "ask", "deny") else "invalid"


def invalid_warn_action_reason(warning_text):
    """Explain a denial caused by an unrecognized TIRITH_HOOK_WARN_ACTION."""
    value = os.environ.get("TIRITH_HOOK_WARN_ACTION", "")
    return (
        f"tirith: unrecognized TIRITH_HOOK_WARN_ACTION={value!r} "
        "(valid values: allow, ask, deny) — warning blocked for safety. "
        + warning_text
    )


def checker_error(returncode, reason):
    """Fail closed (or open) on a damaged response, never past an intact verdict.

    A warning the operator configured to gate (ask, deny, or an unrecognized
    value) stays denied when its response is damaged, so TIRITH_FAIL_OPEN
    cannot turn a gated warning into an allow.
    """
    if returncode == 2 and warn_action() != "allow":
        deny(reason)
    fail_closed(reason)


def _block_reason(returncode, stdout):
    """Describe a block; exit 4 is a deferred block awaiting `tirith pending` review."""
    reason = _build_reason(stdout)
    if returncode == 4:
        reason += " — blocked, pending review (deferred). Resolve with `tirith pending`."
    return reason


def _check_verdict(stdout):
    """Validate the approval contract before permitting analyzed execution."""
    try:
        verdict = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise ValueError("check returned invalid JSON") from error
    if not isinstance(verdict, dict) or not isinstance(verdict.get("requires_approval"), bool):
        raise ValueError(
            "check response is missing a boolean requires_approval; update tirith and re-run setup"
        )
    return verdict


def _approval_reason(verdict, stdout):
    """Use checker-redacted context, never the original secret-bearing command."""
    reason = "Tirith: approval or acknowledgement required"
    rule = verdict.get("approval_rule")
    if isinstance(rule, str) and rule:
        reason += f" ({rule})"
    reason += ". " + _build_reason(stdout)
    description = verdict.get("approval_description")
    if isinstance(description, str) and description:
        reason += ". " + description
    return (
        reason
        + " — blocked; this host hook cannot collect approval or acknowledgement. "
        "Review the command and retry from a Tirith-protected interactive shell to confirm it."
    )


SHELL_TOOLS = ("bash", "powershell")
# These send text to a shell session that is already running.
SHELL_INPUT_TOOLS = ("write_bash", "write_powershell")
# How such a call presses a key.
KEYS = re.compile(r"{(?:enter|up|down|left|right|backspace)}")


def _extract_command(data):
    """Pull the shell command out of Copilot's preToolUse stdin JSON.

    Copilot wire format: {timestamp, cwd, toolName, toolArgs}.
    `toolArgs` is a JSON-encoded *string* containing {"command": "..."}.

    Returns a (kind, value) tuple:
      ("allow", None)   — nothing for a shell to run, silent allow
      ("deny", reason)  — shell tool call with malformed payload, fail-closed
      ("check", cmd)    — shell tool call with extractable command, scan it

    Copilot CLI runs shell commands with `bash` on Unix and `powershell` on
    Windows.

    The tri-state separation matters: collapsing 'not a shell' and 'malformed
    shell payload' into a single None would let a shell call with a broken
    toolArgs slip through, which is the exact case this hook is meant to
    guard against.
    """
    tool = data.get("toolName")
    if not isinstance(tool, str) or not tool:
        return ("deny", "tirith: hook input names no tool — blocked for safety")
    if tool not in SHELL_TOOLS + SHELL_INPUT_TOOLS:
        return ("allow", None)
    raw = data.get("toolArgs", "")
    if isinstance(raw, str):
        try:
            args = json.loads(raw)
        except json.JSONDecodeError:
            return ("deny", "tirith: malformed toolArgs JSON for shell tool — blocked for safety")
    elif isinstance(raw, dict):
        args = raw
    else:
        return ("deny", "tirith: unexpected toolArgs type for shell tool — blocked for safety")
    if not isinstance(args, dict):
        return ("deny", "tirith: toolArgs did not decode to an object — blocked for safety")
    if tool in SHELL_INPUT_TOOLS:
        # GitHub's tool reference does not name the field that holds the text,
        # so check every text field. Keys alone type no text.
        fields = [value for value in args.values() if isinstance(value, str)]
        text = "\n".join(value for value in fields if KEYS.sub("", value).strip())
        text = text.replace("{enter}", "\n")
        return ("check", text) if text.strip() else ("allow", None)
    cmd = args.get("command")
    if isinstance(cmd, str) and cmd.strip():
        return ("check", cmd)
    return ("deny", "tirith: missing or empty 'command' in shell toolArgs — blocked for safety")


def main():
    global _HOOK_CHECK_DEADLINE
    _HOOK_CHECK_DEADLINE = None
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            fail_closed("tirith: empty hook input — blocked for safety")
            return
        data = json.loads(raw)
    except (json.JSONDecodeError, OSError):
        _hook_event("parse_error")
        fail_closed("tirith: failed to parse hook input — blocked for safety")
        return

    if not isinstance(data, dict):
        fail_closed("tirith: invalid hook input format — blocked for safety")
        return

    kind, value = _extract_command(data)
    if kind == "allow":
        # Not a shell tool call — silent allow.
        sys.exit(0)
    if kind == "deny":
        _hook_event("malformed_payload")
        fail_closed(value)
        return
    command = value

    tirith_bin = os.environ.get("TIRITH_BIN") or shutil.which("tirith") or "tirith"
    env = os.environ.copy()
    env["TIRITH_INTEGRATION"] = "copilot-cli"
    _HOOK_CHECK_DEADLINE = time.monotonic() + 10.0

    try:
        result = subprocess.run(
            [
                tirith_bin,
                "check",
                "--json",
                "--non-interactive",
                "--shell",
                "powershell" if data["toolName"].endswith("powershell") else "posix",
                "--",
                command,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            env=env,
        )
    except FileNotFoundError:
        fail_closed(f"tirith: {tirith_bin} not found — install tirith or set TIRITH_FAIL_OPEN=1")
        return
    except subprocess.TimeoutExpired:
        _hook_event("timeout")
        fail_closed("tirith: check timed out — blocked for safety")
        return
    except OSError as e:
        _hook_event("unexpected_exit", str(e))
        fail_closed(f"tirith: OS error running check — {e}")
        return

    if result.returncode not in (0, 1, 2, 3, 4):
        _hook_event("unexpected_exit", f"exit code {result.returncode}")
        fail_closed(f"tirith: unexpected exit code {result.returncode} — blocked for safety")
        return
    if result.returncode == 3:
        _hook_event("check_block")
        deny(_approval_reason({}, result.stdout))
    if result.returncode in (1, 4):
        # A block is a verdict, not a checker error, even with damaged output.
        # Exit 4 is a deferred block (pending review).
        _hook_event("check_block")
        deny(_block_reason(result.returncode, result.stdout))
    if not result.stdout.strip():
        _hook_event("unexpected_exit", f"exit code {result.returncode} with no output")
        checker_error(result.returncode, "tirith: check returned no output — blocked for safety")
        return
    try:
        verdict = _check_verdict(result.stdout)
    except ValueError as error:
        _hook_event("unexpected_exit", "invalid approval metadata")
        checker_error(result.returncode, f"tirith: {error} — blocked for safety")
        return
    if verdict["requires_approval"]:
        _hook_event("check_block")
        deny(_approval_reason(verdict, result.stdout))

    if result.returncode == 0:
        _hook_event("check_ok")
        sys.exit(0)

    if result.returncode == 2:
        action = warn_action()
        if action == "allow":
            # No decision: Copilot applies its default behavior, exactly as for
            # a clean command.
            _hook_event("warn_allowed")
            sys.exit(0)
        if action == "ask":
            _hook_event("warn_ask")
            print(json.dumps({
                "permissionDecision": "ask",
                "permissionDecisionReason": _build_reason(result.stdout),
            }))
            sys.exit(0)
        _hook_event("warn_denied")
        if action == "invalid":
            deny(invalid_warn_action_reason(_build_reason(result.stdout)))

    deny(_build_reason(result.stdout))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        if os.environ.get("TIRITH_FAIL_OPEN") == "1":
            sys.exit(0)
        print(json.dumps({
            "permissionDecision": "deny",
            "permissionDecisionReason": "tirith: unexpected hook error — blocked for safety",
        }))
        sys.exit(0)
