#!/usr/bin/env bash
# Tirith security hook for VS Code (PreToolUse)
# Same protocol as Claude Code but implemented as a shell script.
# Checks every PreToolUse call that carries a command, and denies a known shell
# tool that carries none.
# A warning is never an approval: by default it is answered without a
# permissionDecision (VS Code's own confirmation rules apply), with the
# warning in systemMessage (user) and additionalContext (model).
# TIRITH_HOOK_WARN_ACTION=ask asks the user to confirm, deny blocks, and any
# other value blocks.
# A decision is written twice: VS Code's Local runtime reads it inside
# hookSpecificOutput, and the Copilot runtime documents it at the top level.
set -uo pipefail  # No -e: we handle errors explicitly per command
# __TIRITH_BIN__ is replaced at setup time by resolve_tirith_bin() —
# either "tirith" (portable) or "/abs/path/to/tirith" (fallback)
TIRITH_BIN="${TIRITH_BIN:-__TIRITH_BIN__}"
TIRITH_PYTHON=__TIRITH_PYTHON__
_tirith_hook_event() {
  # Optional telemetry owns its child; no background shell job or PID timer.
  # Missing Python skips telemetry without changing the security decision.
  [ -x "$TIRITH_PYTHON" ] || return 0
  "$TIRITH_PYTHON" -I -S - "$TIRITH_BIN" vscode pre_tool_use "$@" >/dev/null 2>/dev/null <<'PY_TELEMETRY'
import subprocess
import sys
child = None
try:
    cmd = [sys.argv[1], "hook-event", "--integration", sys.argv[2],
           "--hook-type", sys.argv[3], "--event", sys.argv[4]]
    if len(sys.argv) > 5:
        cmd.extend(["--detail", sys.argv[5]])
    child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    child.wait(timeout=0.25)
except Exception:
    pass
finally:
    if child is not None:
        try:
            if child.poll() is None:
                try:
                    child.kill()
                finally:
                    child.wait(timeout=0.25)
        except Exception:
            sys.exit(1)
PY_TELEMETRY
  if [ "$?" -ne 0 ]; then
    printf '%s\n' 'tirith: optional hook telemetry unavailable' >&2
  fi
  return 0
}

# VS Code's own tools are run_in_terminal and create_and_run_task.
SHELL_TOOL_PATTERN="^(run_in_terminal|create_and_run_task|Bash|bash|shell|sh|zsh|powershell|pwsh|terminal|Terminal|terminal_exec|terminalExec)$"

deny() {
  "$TIRITH_PYTHON" -I -S -c "
import sys, json
reason = sys.argv[1]
print(json.dumps({'permissionDecision': 'deny', 'permissionDecisionReason': reason, 'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'deny', 'permissionDecisionReason': reason}}))
" "$1" 2>/dev/null || echo '{"permissionDecision":"deny","permissionDecisionReason":"Security check failed","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Security check failed"}}'
  exit 0
}

if [ -z "$TIRITH_BIN" ]; then
  if [ "${TIRITH_FAIL_OPEN:-}" = "1" ]; then exit 0; fi
  deny "tirith binary not found — install tirith or set TIRITH_FAIL_OPEN=1"
fi
if [ ! -x "$TIRITH_PYTHON" ]; then
  _tirith_hook_event python3_missing
  if [ "${TIRITH_FAIL_OPEN:-}" = "1" ]; then exit 0; fi
  # Cannot use deny() without the pinned interpreter — emit static JSON.
  echo '{"permissionDecision":"deny","permissionDecisionReason":"configured Python interpreter is unavailable — re-run tirith setup or set TIRITH_FAIL_OPEN=1","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"configured Python interpreter is unavailable — re-run tirith setup or set TIRITH_FAIL_OPEN=1"}}'
  exit 0
fi

INPUT=$(cat) || true  # guard: cat failure → empty string → deny path below

# Extract event, tool name, command state, and command from stdin JSON. The
# state line is "ok" only for a non-empty string command. A missing or blank
# command is "none", and any other value is "invalid". A known shell tool is
# denied below without a check unless its command is "ok".
# A command arrives in tool_input.command, in tool_input.task (a new VS Code
# task, whose arguments are put together here as VS Code does it), or as text
# for a running shell in some field of a write_bash or write_powershell call.
PARSED=$("$TIRITH_PYTHON" -I -S -c "
import sys, json, re, shlex
STRONG, WEAK = chr(39), chr(34)
WRITERS = ('write_bash', 'write_powershell')
KEYS = re.compile(r'{(?:enter|up|down|left|right|backspace)}')
def word(value):
    if len(value) > 1 and value[0] in (STRONG, WEAK) and value[0] == value[-1]:
        return value
    quote = None
    for ch in value:
        if ch == quote:
            quote = None
        elif quote is None and ch in (STRONG, WEAK):
            quote = ch
        elif quote is None and ch == ' ':
            return STRONG + value + STRONG
    return value
def task_line(task):
    command, args = task.get('command'), task.get('args')
    if command is None:
        return None
    parts = [command] + args if isinstance(args, list) else [command]
    if args is not None and not isinstance(args, list):
        return False
    if not all(isinstance(part, str) for part in parts):
        return False
    return ' '.join(map(word, parts)) if args else command
try:
    d = json.loads(sys.stdin.read())
    event = d.get('hook_event_name', d.get('hookEventName', '')) or ''
    tool = d.get('tool_name', d.get('toolName', '')) or ''
    ti = d.get('tool_input', d.get('toolInput', {}))
    known = tool in WRITERS + ('', 'send_to_terminal') or re.search(sys.argv[1], str(tool))
    found = []
    if isinstance(ti, dict):
        command = ti.get('command')
        if not known and not isinstance(command, str):
            # The tool is no shell. It may take the words of a command as a
            # list; any other value is nothing that a shell would run.
            words = isinstance(command, list) and all(isinstance(part, str) for part in command)
            command = ' '.join(map(shlex.quote, command)) if words else None
        found.append(command)
        if tool in WRITERS:
            # Keys alone type no text.
            fields = [value for value in ti.values() if isinstance(value, str) and KEYS.sub('', value).strip()]
            found.append('\n'.join(fields).replace('{enter}', '\n'))
        if isinstance(ti.get('task'), dict):
            found.append(task_line(ti['task']))
    elif ti is not None and tool in WRITERS + ('send_to_terminal',):
        found.append(False)
    found = [value for value in found if value is not None]
    text = all(isinstance(value, str) for value in found)
    cmd = '\n'.join(value for value in found if value.strip()) if text else ''
    ok = cmd != ''
    # One line each, so a newline in a name cannot shift the fields below.
    print(str(event).replace('\r', ' ').replace('\n', ' '))
    print(str(tool).replace('\r', ' ').replace('\n', ' '))
    print('ok' if ok else 'none' if text else 'invalid')
    print(cmd)
except Exception:
    print('')
    print('')
    print('')
    print('')
" "$SHELL_TOOL_PATTERN" <<< "$INPUT" 2>/dev/null)
PARSE_RC=$?

if [ "$PARSE_RC" -ne 0 ] || [ -z "$PARSED" ]; then
  _tirith_hook_event parse_error
  if [ "${TIRITH_FAIL_OPEN:-}" = "1" ]; then exit 0; fi
  deny "tirith: failed to parse hook input — blocked for safety"
fi

# Read the event, tool, and command-state lines; the command is the rest.
EVENT=$(echo "$PARSED" | head -n 1)
TOOL=$(echo "$PARSED" | sed -n '2p')
COMMAND_STATE=$(echo "$PARSED" | sed -n '3p')
COMMAND=$(echo "$PARSED" | tail -n +4)

# Only intercept PreToolUse, the one event this hook is registered for. A
# payload that names no event or no tool is damaged, not exempt. A host can
# rename its tools or add one, such as send_to_terminal, so any call that
# carries a command is checked. A blank one from another tool only presses
# Enter.
if [ -n "$EVENT" ] && [ "$EVENT" != "PreToolUse" ]; then
  exit 0
fi
if [ "$COMMAND_STATE" = "none" ] && [ -n "$TOOL" ] && ! echo "$TOOL" | grep -qE "$SHELL_TOOL_PATTERN"; then
  exit 0
fi
# A shell tool call without a string command cannot be checked; it is not a
# no-op the hook may silently allow.
if [ "$COMMAND_STATE" != "ok" ] || [ -z "$COMMAND" ]; then
  _tirith_hook_event parse_error "no command in shell tool input"
  if [ "${TIRITH_FAIL_OPEN:-}" = "1" ]; then exit 0; fi
  deny "tirith: no command found in hook input — blocked for safety"
fi

CHECK_SHELL=posix
case "$TOOL" in powershell|pwsh|write_powershell) CHECK_SHELL=powershell ;; esac
RESULT=$(TIRITH_INTEGRATION=vscode "$TIRITH_BIN" check --json --non-interactive --shell "$CHECK_SHELL" -- "$COMMAND" 2>/dev/null)
RC=$?  # No || true: we need the actual exit code. Without set -e, script continues safely.

# Helper: describe warning findings (severity, title, rule id, short fix)
_warning_summary() {
  "$TIRITH_PYTHON" -I -S -c "
import sys, json
try:
    v = json.loads(sys.stdin.read())
    parts = []
    for f in v.get('findings', []):
        if not isinstance(f, dict):
            continue
        rule = f.get('rule_id') if isinstance(f.get('rule_id'), str) else ''
        title = f.get('title') if isinstance(f.get('title'), str) and f.get('title') else (rule or 'unknown')
        sev = f.get('severity')
        part = '[%s] %s' % (sev, title) if isinstance(sev, str) and sev else title
        if rule and rule != title:
            part += ' (%s)' % rule
        fix = f.get('remediation')
        if isinstance(fix, str) and fix.strip():
            fix = ' '.join(fix.split())
            end = fix.find('. ')
            if end != -1:
                fix = fix[:end + 1]
            if len(fix) > 200:
                fix = fix[:197].rstrip() + '...'
            part += ' \u2014 fix: ' + fix
        parts.append(part)
    print('Tirith warning: ' + '; '.join(parts) if parts else 'Tirith warning: the security check reported a warning')
except Exception:
    print('Tirith warning: the security check reported a warning')
" <<< "$RESULT" 2>/dev/null || echo "Tirith warning: the security check reported a warning"
}

# Helper: extract finding titles from JSON result via python3
_findings_summary() {
  "$TIRITH_PYTHON" -I -S -c "
import sys, json
try:
    v = json.loads(sys.stdin.read())
    fs = v.get('findings', [])
    if fs:
        parts = []
        for f in fs:
            t = f.get('title', f.get('rule_id', 'unknown'))
            s = f.get('severity', '')
            parts.append('[%s] %s' % (s, t) if s else t)
        print('Tirith: ' + '; '.join(parts))
    else:
        print('Tirith: security check failed')
except Exception:
    print('Tirith: security check failed')
" <<< "$RESULT" 2>/dev/null || echo "Tirith: security check failed"
}

if [ "$RC" -eq 2 ]; then
  WARN_ACTION_RAW="${TIRITH_HOOK_WARN_ACTION:-allow}"
  WARN_ACTION=$(printf '%s' "$WARN_ACTION_RAW" | tr '[:upper:]' '[:lower:]')
  case "$WARN_ACTION" in
    allow|ask|deny) ;;
    # An unparseable security setting fails closed.
    *) WARN_ACTION="invalid" ;;
  esac
fi

# A successful/warning exit is not execution permission while a policy approval
# is pending. Malformed metadata is a checker error, not an ordinary warning.
if [ "$RC" -eq 0 ] || [ "$RC" -eq 2 ]; then
  APPROVAL_STATE=$("$TIRITH_PYTHON" -I -S -c "
import sys, json
v = json.loads(sys.stdin.read())
if not isinstance(v, dict) or type(v.get('requires_approval')) is not bool:
    sys.exit(1)
print('required' if v['requires_approval'] else 'none')
" <<< "$RESULT" 2>/dev/null)
  if [ "$?" -ne 0 ]; then
    _tirith_hook_event parse_error "invalid check approval metadata"
    if [ "${TIRITH_FAIL_OPEN:-}" = "1" ] && { [ "$RC" -ne 2 ] || [ "$WARN_ACTION" = "allow" ]; }; then exit 0; fi
    deny "Tirith: invalid approval metadata from security check — blocked for safety"
  fi
  if [ "$APPROVAL_STATE" = "required" ]; then
    _tirith_hook_event approval_required
    deny "Tirith: command requires policy approval. This hook cannot request approval; ask your operator to review the command in an approval-capable Tirith integration."
  fi
fi

if [ "$RC" -eq 0 ]; then
  _tirith_hook_event check_ok
  exit 0
elif [ "$RC" -eq 1 ] || [ "$RC" -eq 4 ]; then
  # Block — always deny. Exit 4 is a deferred block (pending review), never a
  # checker error eligible for fail-open.
  _tirith_hook_event check_block
  REASON=$(_findings_summary)
  deny "$REASON"
elif [ "$RC" -eq 2 ]; then
  REASON=$(_warning_summary)
  if [ "$WARN_ACTION" = "allow" ]; then
    # No permissionDecision: VS Code applies its own confirmation rules exactly
    # as for a clean command. systemMessage reaches the user and
    # additionalContext reaches the model.
    _tirith_hook_event warn_allowed
    WARN_JSON=$("$TIRITH_PYTHON" -I -S -c "
import sys, json
msg = sys.argv[1]
print(json.dumps({'systemMessage': msg, 'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'additionalContext': msg}}))
" "$REASON" 2>/dev/null) || true
    if [ -z "$WARN_JSON" ]; then
      echo '{"systemMessage":"Tirith warning: the security check reported a warning","hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"Tirith warning: the security check reported a warning"}}'
    else
      echo "$WARN_JSON"
    fi
    exit 0
  elif [ "$WARN_ACTION" = "ask" ]; then
    # The reason is shown to the user in the confirmation prompt.
    _tirith_hook_event warn_ask
    ASK_JSON=$("$TIRITH_PYTHON" -I -S -c "
import sys, json
msg = sys.argv[1]
print(json.dumps({'permissionDecision': 'ask', 'permissionDecisionReason': msg, 'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'ask', 'permissionDecisionReason': msg, 'additionalContext': msg}}))
" "$REASON" 2>/dev/null) || true
    if [ -z "$ASK_JSON" ]; then
      echo '{"permissionDecision":"ask","permissionDecisionReason":"Tirith warning: the security check reported a warning","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"Tirith warning: the security check reported a warning","additionalContext":"Tirith warning: the security check reported a warning"}}'
    else
      echo "$ASK_JSON"
    fi
    exit 0
  elif [ "$WARN_ACTION" = "invalid" ]; then
    _tirith_hook_event warn_denied "unrecognized warn action"
    deny "tirith: unrecognized TIRITH_HOOK_WARN_ACTION='$WARN_ACTION_RAW' (valid values: allow, ask, deny) — warning blocked for safety. $REASON"
  else
    # Treat warn as deny
    _tirith_hook_event warn_denied
    deny "$REASON"
  fi
elif [ "$RC" -eq 3 ]; then
  # WarnAck is an execution gate, not a checker failure eligible for fail-open.
  _tirith_hook_event warn_denied "warning acknowledgement required"
  deny "Tirith: command requires warning acknowledgement. This hook cannot collect it; review the command in an acknowledgement-capable Tirith integration."
else
  _tirith_hook_event unexpected_exit "exit code $RC"
  if [ "${TIRITH_FAIL_OPEN:-}" = "1" ]; then exit 0; fi
  deny "tirith returned unexpected exit code — blocked for safety"
fi
