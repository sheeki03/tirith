# Tirith + Codex

`tirith setup codex` registers Tirith's MCP tools behind a gateway. **It does
not install a Codex `PreToolUse` hook.** Starting Codex from a protected
terminal does not make its native shell commands pass through that terminal.

| Execution path | What can check it |
|---|---|
| Interactive terminal | A loaded Tirith hook checks input accepted by that shell. Bash preexec warns by default; `TIRITH_BASH_PREEXEC_ENFORCE=1` enables [conditional blocking](../../README.md#enforcement-by-shell). Neither mode intercepts Codex's own launches. |
| Non-interactive zsh | The optional `~/.zshenv` guard checks a non-empty `ZSH_EXECUTION_STRING` (for example `zsh -lc`) only when zsh reads that file and reaches the guard. `zsh -f`, a different `ZDOTDIR`, `TIRITH_ZSHENV_SKIP=1` or an IDE environment probe (`VSCODE_RESOLVING_ENVIRONMENT`) can skip it. |
| Native Codex shell tool | The host chooses the launcher. A profile-free `bash --noprofile --norc -c` with `BASH_ENV` unset reads neither the interactive hook nor `.zshenv`. Neither does a direct executable launch. A native veto needs a separately configured, trusted host hook covering that call. |
| Explicit `tirith_check_command` call | Cooperative analysis. The agent chooses whether to ask and whether to act on the verdict. |
| MCP `tools/call` routed through a gateway | The gateway can refuse a matched request **before forwarding**. It does not intercept native calls or connections to other servers. |

## Configure the user registration (Unix)

Run setup as the account that runs Codex, not with `sudo`. On Unix, the
validated Tirith and Codex executables and their resolved parent directories
must be owned by the effective user or root and pass the permission checks.
When running as root, that means root-owned, **not** another account's
user-installed binary. If refused, use the owning account or a trusted
system installation. Do not loosen permissions, change ownership of someone
else's tools, or expect `--force` to bypass validation.

```bash
tirith setup codex --dry-run
tirith setup codex
codex mcp get tirith-gateway
```

Setup is user-only. It also attempts interactive shell profile installation;
check for warnings and open a new terminal. On Unix it prints the zsh guard
by default. Use `tirith setup codex --install-zshenv` to install it for
**all qualifying zsh invocations**, not just Codex. A dry run cannot verify
existing registrations. Review any conflicting project entry before updating
the user registration with `--force`.

Check the effective entry from the intended workspace. Both the gateway and
its upstream `tirith mcp-server` should use the validated absolute Tirith
path. The `--config` argument names a specific `gateway-sha256-….yaml`
generation, not the legacy `gateway.yaml`. Do not edit a managed generation.

To guard another MCP server, route its connection through its own
`tirith gateway run --upstream-bin <absolute-server-path> --config <absolute-yaml-path>`
and remove any parallel direct route you do not intend to allow. In a private
copy of the [gateway configuration](../tirith-gateway.yaml), match the actual
tool name with `guarded_tools.pattern`, set the correct `shell`, and point
`command_paths` at the command fields relative to `params`. A matching name
alone does not prove the right input was inspected. Setup does not pass
`--filter-output`; enable response filtering separately with that flag or
`gateway_profile: secure`. The gateway refuses to run on Windows.

## Opt in to the native Bash hook

**Manual configuration only.** First confirm that your validated absolute
Tirith path supports `agent codex-pre-tool-use --help`. The [native host
trial](#native-host-trial) used a development binary, not a published
release. Neither the adapter nor `tirith setup codex` registers this hook.

For Codex CLI 0.177.4 on Unix, use the user configuration directory
(`$CODEX_HOME`, normally `~/.codex`). Set `features.hooks = true` at the
top level of `config.toml` (or `hooks = true` in an existing `[features]`
table). Merge this entry into `hooks.json` without duplicating an existing
guard. Replace the example path with the verified executable above; check
its resolved parents too. Use a shell-quoted absolute path, not a workspace
script, a `PATH` lookup or a command that interpolates tool input.

```json
{
  "hooks": {
    "PreToolUse": [{
      "matcher": "^Bash$",
      "hooks": [{
        "type": "command",
        "command": "exec '/opt/tirith/bin/tirith' agent codex-pre-tool-use --json-schema 3",
        "async": false,
        "timeout": 10,
        "onFailure": "block"
      }]
    }]
  }
}
```

Review and trust the exact command in Codex, then start a fresh session
**in the directory where you want the POSIX shell tool to run**. Keep the
hook synchronous. To opt out, remove only this entry.

- **Codex:** Set `"onFailure": "block"` on the command handler. The
  default let commands run when a registered handler failed. This setting
  cannot protect a missing, untrusted, disabled or unmatched hook.
- **Tirith:** Leave `TIRITH_FAIL_OPEN` unset for the adapter to deny invalid
  input and checker errors. If the adapter deliberately defers with exit 0,
  Codex sees no hook failure for `onFailure` to block.

Codex sends one JSON object on stdin, for example:

```json
{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"printf control"}}
```

The adapter accepts one nonblank, NUL-free `tool_input.command` string.
It accepts envelope metadata and optional `description` and `timeout` in
`tool_input`, not other argument shapes, shell overrides or command
arrays. The input limit is 1 MiB including metadata. The 5-second deadline includes
reading stdin; use `--timeout-ms` to shorten it and allow extra time in
the host for startup and delivery.

**Working directory:** The JSON registration does not set the hook's
directory. Tirith checks from the hook process's working directory. A
supplied event `cwd` must match it, even for a subdirectory. A mismatch
returns `tirith: invalid Codex hook input` by default, before command
analysis. Tirith never changes directory or selects policy from that field.
With Codex CLI 0.177.4 on macOS, a nested `workdir` override left the hook
at the session root but changed the event directory. With schemas 3 and 4
the adapter refused both calls, including the harmless control. The JSON
entry alone cannot align these directories.

Start a new session in the directory where tools should run. For example,
from the repository root:

```bash
cd -- ./subdirectory && codex
```

Omit the per-call override. Verify the control and probe there. Don't
enable `TIRITH_FAIL_OPEN` to work around a mismatch.

The adapter calls the same non-interactive POSIX preflight as
`check --no-daemon --offline --json`, in process, with agent origin
`codex`. It does not run the submitted command, search for another
checker or change settings. It uses cache-only threat enrichment and
skips background updates, webhooks and audit uploads. When enabled, the
local audit log records the verdict and origin, not the command text.

**The hook runs offline even when `TIRITH_OFFLINE` is unset.** It never
fetches from a configured legacy policy server. For a configured endpoint
and credential, `policy_fetch_fail_mode` determines the result: `open`
(default) uses local policy, `cached` tries the cache for that same endpoint
and credential before falling back to local policy, and `closed` refuses
even if the server is healthy. [Team enrollment](../../docs/team-policy.md)
uses its own cache and grace rules, not personal policy as a fallback.
See [offline troubleshooting](../../docs/troubleshooting.md#offline-checks-and-incomplete-package-lookups).

As with other non-interactive checks, a policy that explicitly permits a
`TIRITH=0` bypass can also bypass agent rules. Don't grant this to untrusted
agents.

- A refusal returns exit 0 and a JSON `permissionDecision: "deny"`.
  `tirith: blocked` without a rule name means the adapter could not
  identify an individual cause. `tirith: effective policy unavailable`
  indicates a policy refusal, not a command match.
- A clean result returns exit 0 with **empty stdout**, not approval.
- Ordinary warnings defer to Codex by default. The adapter returns exit 0
  with only a generic `systemMessage` in stdout JSON and the same notice
  on stderr, **no permission decision**. In a separate Codex CLI 0.177.4
  `exec` trial the host accepted the response but no notice was observed
  in the host JSONL or provider input. Don't assume an interactive display.
  `TIRITH_HOOK_WARN_ACTION=deny`, `ask` or an invalid value refuses warnings.
  The adapter never sends `ask`.
- Blocks, deferred blocks and required approvals or acknowledgements
  always deny. There is no approval channel here.
- Invalid or misrouted events, oversized input, checker errors and
  adapter timeouts deny by default. `TIRITH_FAIL_OPEN=1` explicitly
  defers on errors without a verdict. It never cancels a known refusal
  or relaxes a gated exit-2 response.

`--json-schema` selects the internal checker schema (3 by default, or 4),
not a different Codex response protocol.

## Verify each path separately

Use a disposable workspace and a test account with trusted startup files.
Set `TIRITH_OFFLINE=1` in the checker's environment. Submit these as **two
separate calls**, unchanged, on each POSIX route. Even if both run, the
commands only print text; neither writes files nor contacts the network.

1. Allow control: `printf 'tirith-%s\n' control`
2. Refusal probe: `printf 'echo tirith-%s\n' ran | /bin/sh`

Count exact lines in the command's **stdout**, not terminal input echo, a
diagnostic showing the command, or the assistant's reply. The control must
print `tirith-control` once. The second prints `tirith-ran` if it executes.
Under the default policy expect a `pipe_to_interpreter` block. Require both
an explicit refusal attributable to the layer under test and **zero**
execution markers. Silence, an unrelated sandbox error, a model declining to
make the call, or a checker verdict alone is not proof.

- **Interactive shell:** run `tirith doctor --verify-shell` and follow the
  [caller-shell challenge](../../docs/caller-shell-verification.md). That
  result applies only to the tested terminal.
- **Local upgrade smoke:** from a trusted checkout, set `TIRITH_BIN` to the
  registered executable and `GATEWAY_CONFIG` to the exact `--config` path.
  Run `scripts/codex-upgrade-smoke.sh --config "$GATEWAY_CONFIG"` with
  `TIRITH_BIN` exported. Add `--check-zshenv` to exercise the local zsh
  startup guard, or `--extra-tool-name NAME` to check another name. The
  script uses a local non-executing MCP upstream and also exercises the
  repository's Claude Code adapter. It does **not** run Codex.
- **Cooperative MCP:** explicitly call `tirith_check_command` with each
  command as data. Expect allow then block, not an execution decision.
- **Routed MCP:** use the real client and a test upstream that counts
  requests without executing them. Require one forwarded control and zero
  forwarded probes, with `result.isError: true`, a `structuredContent`
  decision of `deny` and the expected finding. Check each server and
  argument shape independently.

### Verify native refusal in Codex

Use the actual Codex shell tool, not an MCP check or a shell started by
hand. Verify that Codex loaded and trusted the
intended [Codex hook](https://developers.openai.com/codex/hooks#pretooluse).
The `PreToolUse` matcher `Bash` names the shell tool, not necessarily the
shell executable. Check the host's actual launcher and arguments. Repeat the
pair with the host launching profile-free Bash as described above, not a
nested Bash command inside guarded zsh. Without an effective native hook,
do not expect a Tirith refusal on that path.

For a positive result, observe Codex submit both calls, run the control
once, and reject the probe **before launch** with the hook's denial and no
execution marker. Look for `hookSpecificOutput` with
`hookEventName: "PreToolUse"`, `permissionDecision: "deny"` and the reason
`tirith: blocked (pipe_to_interpreter)`. An input or timeout error is not
a rule match. Do not pass through `tirith check` exit codes:
checker exit 2 can be a warning or an error. Test both JSON schemas (3 and 4)
against the [checker contract](../../docs/compatibility.md#exit-codes) and
[adapter decisions](mcp-only-agents.md#hook-and-plugin-decision-contract).

In isolation, keep the control working and simulate a missing executable,
malformed hook output and host timeout on the probe only. With
`"onFailure": "block"`, require a Codex `PreToolUse hook failed` refusal
and zero probe launches, not a Tirith rule finding. Test missing registration
and malformed adapter input separately. Record versions, platform, route,
response category and
execution or forwarding counts, not command text. If the probe runs, report
that route as unprotected.

### Native host trial

On macOS arm64, `codex exec` ran ten control/probe pairs using a local
scripted provider, a trusted user hook with a test observer when registered,
and non-login `/bin/bash -c` with `BASH_ENV` unset. Every control ran once.
These observations apply only to these binaries:

- Codex CLI 0.177.4, SHA-256 `6d04966587a2a8e4673cb93d1e2ea42c750b272b30abfa03c69e70a32012dd53`
- Tirith 0.5.0 **development build**, SHA-256 `8490f87ee473875181f4ead88cbca4517373d631e7c08e635726281881c48962`

| Probe condition | Default host policy | `"onFailure": "block"` |
|---|---|---|
| No hook registered | Ran once | No handler to configure |
| Working adapter, schemas 3 and 4 | Rule denial before launch for each | Not tested |
| Malformed input sent to Tirith (schema 3) | Input denial before launch | Not tested |
| Missing executable, malformed output to Codex, or host timeout (three separate cases) | Ran once in each case | Host denied each before launch |

To repeat the [trial](../../scripts/certify-codex-host.py) from a trusted
checkout on a disposable, unmanaged host, supply validated absolute paths
and a new output directory:

```bash
python3 -I scripts/certify-codex-host.py --codex "$CODEX_BIN" \
  --binary "$TIRITH_BIN" --output ./codex-trial
```

Inspect `codex-trial/report.json`: `marker_counts` is `[control, probe]`.
Exit 0 means all observations matched, **including the fail-open cases**.

For a separate directory check, use a fresh output directory and add
`--workdir-only`. For each schema the driver requests the absolute session
root, tries a nested `workdir` override, then starts Codex in that nested
directory without an override (`workdir.source: session`). All three use
`onFailure: block`. Compare
`workdir.requested` with `workdir.process` (hook directory) and
`workdir.payload` (event `cwd`), in control/probe order. A match requires
both locations to agree with the request, one control launch and a rule
denial before the probe launches. An input denial on the control is **not**
a match. The comparison exits nonzero if any route is unsupported, even
when the aligned session works. Inspect each row independently.
Use `--warnings-only` separately to inspect warning delivery.

The trial uses an isolated configuration, not your active registration.
It does not establish published-release behavior, managed-only coverage or
a real cross-user install. Test `allow_managed_hooks_only` separately (it
can exclude user hooks), and verify setup refuses another user's executable
before running it.
