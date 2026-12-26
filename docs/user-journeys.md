# Everyday workflows

Use these steps to protect a terminal or an agent, review a project, deal with a
block, upgrade and remove Tirith. The short `tirith` commands assume a trusted
installation. In PowerShell, [use its verified absolute path](#protect-a-powershell-console)
instead. Run `tirith version --provenance` to identify a known installation,
not to establish trust in an unexpected replacement.

On first use, run `tirith onboard`. It reports your environment, the coding
agents it found and what is still missing, and it changes nothing.
`tirith onboard --apply` asks before each step.

Run `tirith` to see the common tasks. `tirith -h` shows the same short task list,
and `tirith --help` adds every command by category. The list only prints
commands; it never runs them. In
scripts, call the commands directly, for example `tirith status --json` or
`tirith audit recent --limit 25 --json`.

## Find the right command

Every command below inspects or previews unless it says otherwise. Changes need
their own explicit command.

- **Check protection:** run `tirith status`. Add `--require-verified-blocking`
  to succeed only on fresh evidence of blocking. For Bash, Zsh and Fish,
  `tirith doctor --verify-shell` prints the harmless checks to run in the
  actual shell. [PowerShell diagnostics](#protect-a-powershell-console)
  cannot establish verified blocking.
- **Change profile:** run `tirith policy profile NAME --dry-run` to preview a
  profile. To compare it against your own commands first, prepare a rollout
  (`tirith policy rollout prepare --help`), inspect it with
  `tirith policy rollout show OPERATION_ID`, then run
  `tirith policy rollout activate OPERATION_ID`. `tirith policy rollout undo
  OPERATION_ID` undoes it. See [profiles and settings](profiles-and-settings.md)
  and [profile rollouts](policy-rollouts.md).
- **See recent activity:** `tirith audit recent --action block` lists recent
  blocks. `tirith why` explains the last one and `tirith explain --help`
  documents a rule. `tirith audit feedback --help` records whether you intended
  an operation; feedback is a review signal and never grants trust.
- **Resolve an exception:** `tirith trust explain PATTERN` shows an entry's
  scope and expiry. `tirith trust add --help` lists the narrow target, rule,
  expiry and reason options. `tirith trust revoke GRANT_ID` revokes one grant
  and reports any broader permissions that remain. See
  [trust grants](trust-grants.md).
- **Set up shells and agents:** `tirith setup recommended --help` covers the
  shell, profile and agent choices. `--plan-only` saves a review;
  `tirith policy operation OPERATION_ID` inspects it and `--action apply`
  applies it. Open a fresh terminal when asked, then verify the actual shell.
- **Open the dashboard:** run `tirith dashboard`. See [dashboard](dashboard.md).
- **Join a team policy:** see [team policy](team-policy.md).
- **Upgrade:** `tirith update --dry-run` previews the update (network access);
  `tirith update` starts the confirmed workflow. Review any changed PowerShell
  executable and refresh installed agent adapters; see [Upgrade](#upgrade).
- **Support and retention:** `tirith doctor --bundle` saves a reviewed support
  bundle privately and uploads nothing. `tirith audit rotate` saves a retention
  plan; `tirith audit rotate --operation-id OPERATION_ID --apply` applies it.
- **Remove shell hooks:** preview removal for the selected shell, then remove
  only the managed startup blocks. See [Remove](#remove).

## Protect a terminal

For Bash, Zsh or Fish, use the steps below. For PowerShell, use
[explicit console setup](#protect-a-powershell-console).

1. Install Tirith through your chosen channel. Ordinary installation, checks and
   shell protection need no sudo; see
   [installation permissions](install-privileges.md).
2. Preview, then apply personal setup as the intended user:

   ```sh
   tirith setup recommended --scope user --shell zsh --dry-run
   tirith setup recommended --scope user --shell zsh
   ```

   Choose `bash`, `zsh` or `fish`; without `--shell`, setup uses the shell you
   are in. The default profile is Balanced; add
   `--profile comfortable` or `--profile strict` to pick another one. Explicit
   manual settings are kept.
3. To review before applying, add `--plan-only --json`. Keep the operation UUID
   for status, retry, cancellation or owned undo:

   ```sh
   tirith policy operation OPERATION_UUID
   tirith policy operation OPERATION_UUID --action apply
   ```

   Cancel a pending plan or undo an applied change only when you mean to; these
   are alternatives, not follow-up steps:

   ```sh
   tirith policy operation OPERATION_UUID --action cancel
   tirith policy operation OPERATION_UUID --action undo
   ```

4. Open a fresh terminal. Run `tirith status` to confirm the loaded hook is
   `current`.
5. Run `tirith doctor --verify-shell` and follow its exact harmless challenge
   commands to observe blocking in this shell. See
   [caller-shell verification](caller-shell-verification.md).

For Nushell, preview `tirith setup shell --shell nushell --dry-run`, then
repeat without `--dry-run` to apply. Nushell is warn-only.

## Protect a PowerShell console

These instructions describe managed activation since 0.5.3. Installing
a package does not load or update a hook. If you already have a startup block
from 0.5.0 or 0.5.1, [review and repair it](#refresh-a-managed-powershell-profile)
before loading the profile with a replacement executable.

1. Work as the profile owner. If an old profile or checker is suspect, close
   hooked sessions and start a trusted PowerShell console with `-NoProfile`
   from outside them. Inspect startup files as text, without sourcing them.
   Before editing an existing profile, [save a private copy](#before-changing-a-powershell-profile).
   Review and remove old manual Tirith activation lines if you want managed
   setup. Do not pass an array of output lines to `Invoke-Expression` or
   dot-source a downloaded hook.
2. Verify the native executable through your trusted installation channel
   **before invoking it**, including for `--dry-run`. For Scoop check the
   destination of `apps\tirith\current\tirith.exe` in your installation,
   not a shim or a version directory that cleanup can delete. For the Windows
   installer use the installed `tirith.exe` under `%LOCALAPPDATA%\tirith\bin`;
   for Chocolatey use the package's actual executable under `tools`.
3. Substitute that absolute path in the example. Use `&` to invoke it and
   single quotes for a literal path (`O''Brien` represents `O'Brien`).
   Use `--shell pwsh` for PowerShell 7, including on Unix, or
   `--shell powershell` for Windows PowerShell 5.1.

   ```powershell
   $tirithExe = 'C:\Users\Sam O''Brien\scoop\apps\tirith\current\tirith.exe'
   & $tirithExe setup shell --shell pwsh --dry-run
   ```

   Check the preview against `$PROFILE.CurrentUserCurrentHost` in the intended
   console. Windows uses the native Documents folder, including redirection,
   with separate `PowerShell` and `WindowsPowerShell` directories. Stop if
   the file isn't the one your host loads. Setup targets the personal console
   profile, not every custom host, and refuses a profile inside a Git repository.
4. Apply the reviewed configuration and save the printed operation ID:

   ```powershell
   & $tirithExe setup shell --shell pwsh
   ```

   Setup saves the bundled hook in the profile. At startup the selected path
   (for Scoop, `current`) must resolve to the approved physical executable.
   The block checks the SHA-256 of the executable and the decoded hook, then
   loads those exact hook bytes and passes the physical path to the hook.
   It neither launches `init` nor reads a script from a child process.
   Keep the profile and installation directories trusted: these checks do not
   authenticate the publisher or monitor an already loaded shell.
5. Open a **new interactive console** of that edition, this time without
   `-NoProfile`. PSReadLine must load before the managed block. Set
   `$tirithExe` again to the verified path, then run `& $tirithExe doctor`.
   Inspect `$global:TIRITH_STATUS` in that console. `off` or `degraded` is
   not full protection. Even `blocks` is not proof of command delivery:
   [Enter and Ctrl+V are preflight checks](shell-hook-conformance.md#powershell-activation-and-editing).
   Windows hook freshness is `unknown`; `doctor --verify-shell` does not
   support PowerShell.

**Manual activation is separate.** `& $tirithExe init --shell pwsh` (or
`--shell powershell`) prints a script; it does not install a managed block.
Check the exit status and review any diagnostics separately. Only use the
complete, nonempty stdout of a successful invocation as one script, never
an array of lines. Do not combine it with managed setup. A legacy line that
just dot-sources `powershell-hook.ps1` lacks the `-TirithExecutable` argument
that current `init` supplies. On a fresh load the current hook stays off
rather than choosing an executable from `PATH`.
An exact manual invocation of the selected executable and edition that
collects the script with `Out-String` can be preserved as `preserve-manual`.
That is not a managed digest check or proof of activation.

**Repeating setup:** one identical managed block needs no edit. Setup refuses
ambiguous or conflicting manual activations, including a manual line alongside
a managed block, even with `--force`. Resolve these in a text editor first.
Broken markers also need manual review. For different or duplicate well-formed
managed blocks, follow the [repair steps](#refresh-a-managed-powershell-profile)
instead of appending another line.

## Protect an agent

1. Select the actual host and scope explicitly, preview, then apply:

   ```sh
   tirith setup codex --scope user --dry-run
   tirith setup codex --scope user
   ```

   For Codex on Unix this registers Tirith's MCP tools behind the gateway.
   It does not intercept native Bash calls. The [optional native hook](../mcp/clients/codex.md#opt-in-to-the-native-bash-hook)
   checks Bash offline and cannot fetch server-only rules. Check the
   [host integration matrix](../mcp/clients/mcp-only-agents.md) for the
   selected host, scope and required restart.
2. Restart the host and run a harmless check through it. Inspect the returned
   decision.

To set up the Claude Code Bash hook together with your shell, in the same
undoable plan:

```sh
tirith setup recommended --scope user --shell zsh --agent claude-code --dry-run
tirith setup recommended --scope user --shell zsh --agent claude-code
```

This writes the same hook script and `~/.claude/settings.json` handler as
`tirith setup claude-code`, so the two commands are interchangeable. Undoing the
operation (`tirith policy operation OPERATION_UUID --action undo`) removes only
the owned handler. If the plan created the hook script, undo leaves it as an
empty file; either setup command replaces that file without `--force`. If the
settings already run the Tirith hook but the script is missing, recommended
setup refuses; run `tirith setup claude-code` to restore it first. Reload
Claude Code after applying, then verify the hook.

### Install an agent skill

Tirith reads a skill before `npx skills add`, `gh skill install` and similar
commands install it. To look at one yourself first:

```sh
tirith check -- npx skills add example-org/skills
tirith scan ./path/to/skill
```

Tirith blocks a skill that hides code or comes from a known malicious source, and
asks when it cannot read everything. An agent cannot answer that question, so it
is refused there; run the command in your own terminal if you trust the source.
To refuse every skill install, run
`tirith policy setting block_skill_installs true`. See
[agent skills](troubleshooting.md#agent-skills).

## Inspect a project

Run from the project you want to review:

```sh
tirith review --json
tirith review --path package.json --path .mcp.json --json
tirith pkg inspect ./package.tgz --format json
tirith pkg diff ./old-package.tgz ./new-package.tgz --format json
```

Read the report before deciding what needs more review: exit status 2 can
accompany a complete report when findings or coverage gaps remain. The
dashboard's Overview page offers the same review and can recheck retained file
identities. For npm, `tirith install npm <pkg>` analyzes the request before
running npm. See [project review](project-review.md) and
[npm inspection](npm-inspection.md).

## Resolve an interruption

1. Read the recorded decision and every contributing finding:

   ```sh
   tirith audit recent --limit 20 --json
   tirith why --format json
   tirith policy tune --from-audit --format json
   ```

   Tuning reads at most 500 recent records within a 2 MiB history read and
   selects at most 50 private expectation records. It shows recurring blockers
   even when no relaxation is supported. With no audit history it reports
   `availability: absent`, exits 1 and suggests nothing.
2. Simulate the actual command. Historical examples are redacted, so supply
   the representative command yourself:

   ```sh
   tirith policy simulate 'echo representative-command' --shell posix --interactive --json
   ```

3. If a profile change fits, preview it and then apply it:

   ```sh
   tirith policy profile balanced --dry-run --json
   tirith policy profile balanced --json
   ```

   Use `comfortable` or `strict` instead of `balanced` as needed; `reset`
   removes profile-owned settings. Keep the operation UUID for status or undo.
4. Or add an exact rule-and-target exception after reviewing its constraints,
   for example `tirith trust add URL --rule RULE --ttl 1h`.
   `tirith trust explain URL` explains eligibility.

## Upgrade

For PowerShell, [save the profile](#before-changing-a-powershell-profile)
before replacement and [review the new executable](#refresh-a-managed-powershell-profile)
before normal startup.

```sh
tirith version --provenance
tirith update --dry-run
```

Use the owning package manager's update command for package-managed
installations. A self-replaceable personal installation can use `tirith update`;
a saved rollback uses `tirith update --rollback`. Review the candidate identity
and compatibility first. For Bash, Zsh and Fish, open a **new terminal** after
replacement and check the loaded hook with `tirith status`. Re-sourcing does
not update a running hook. If you set `TIRITH_SHELL_DIR`, check that it selects
the matching scripts or unset it before starting the new shell. A protocol
number alone does not guarantee the same recovery behavior.

### After an upgrade

1. Open a **new terminal**. Terminals that are already open still use the old
   hook. `tirith status` says whether this terminal's hook is current.
2. Run `tirith doctor`. It names the agent hooks that need a refresh; see
   [Refresh agent integrations](#refresh-agent-integrations).
3. If you use the daemon, run `tirith daemon stop`, then
   `tirith daemon start --detach`. A daemon from an older version keeps running,
   but Tirith ignores its answers and checks without it.
4. In PowerShell,
   [review and approve the new executable](#refresh-a-managed-powershell-profile).
   Until then the managed profile does not load the hook.

### Before changing a PowerShell profile

Close hooked consoles before replacing the executable. In a trusted console
started with `-NoProfile`, confirm `$PROFILE.CurrentUserCurrentHost` for the
edition you are changing. Before setup, repair or removal, save a copy of
the existing profile in a private directory outside startup paths and source
control. Check that you can read the copy as text without running it. If the
profile did not exist, note that instead. Keep the copy with your record of
the operation ID, previous executable path, physical target and independently
verified binary digest, if known. Profiles can contain secrets; do not share
them or the operation journal.

### Refresh a managed PowerShell profile

[Save the profile first](#before-changing-a-powershell-profile). Stay in
`-NoProfile` while reviewing the change.

- **0.5.0 and 0.5.1:** PowerShell rejects their saved startup block with
  `Cannot convert 'System.Object[]'`, so no command was checked. The block also
  runs `init` without checking the replacement. Do not load it against new bytes, even at the same path
  and version. Inspect it as text. Ordinary setup refuses to
  migrate it automatically; use the explicit repair below.
- **Managed setup since 0.5.3:** startup refuses a missing or changed
  executable or a changed hook. A switch of Scoop's `current` to a different
  physical target also requires review, even if the bytes are identical.
  Reopening does not approve a change. If the old path still works after a
  move, the profile can still point at the old copy.

Verify the intended new path and bytes **without running the replacement**.
For example, compare the file's SHA-256 with that of `tirith.exe` extracted
from an independently verified release archive, not the checksum of the ZIP
itself. If the change is
unexplained, stop and restore the trusted package. Do not evaluate its
output or use the suspect executable to verify itself.

Only after verification, set `$tirithExe` to the approved absolute path as in
[console setup](#protect-a-powershell-console). Preview the repair for each
configured edition, changing `pwsh` to `powershell` for Windows PowerShell 5.1:

```powershell
& $tirithExe setup shell --shell pwsh --force --dry-run
```

The preview leaves the profile unchanged. Check the target and existing
block. Only if you approve the replacement, repeat without `--dry-run`.
`--force` replaces changed or duplicate managed blocks with one activation;
it does not take over manual commands. Save the operation ID and inspect
the resulting profile as text. Then open a new normal console and repeat
the [activation checks](#protect-a-powershell-console).

[Undoing a profile change](#undo-a-powershell-profile-change) does not roll
back the **binary**. Check [persisted-state compatibility](compatibility.md#persisted-state-and-rollback)
before considering a rollback. A restored profile does not make a 0.5.0
reader compatible with newer state. If a compatible older release lacks
managed activation, remove the managed block before downgrading and follow
that release's instructions.

### Refresh agent integrations

Installed adapters are files that
`tirith setup` wrote, and upgrading the binary does not rewrite them:

```sh
tirith doctor                                 # marks outdated adapters STALE
tirith setup <host> --scope <scope> --force   # each STALE one
```

Run both from your home directory for user-scope adapters, and again from
inside each project where you ran project-scope setup. Restart each agent host
afterwards. Adapters installed by 0.4.x do not enforce the 0.5.0 approval
requirement until refreshed; see the
[0.5.0 release notes](release-notes-0.5.0.md).

The dashboard's Settings page shows the exact upgrade and rollback command for
your installation channel to copy into a terminal. Its "Refresh threat DB now"
button runs the same signed update as `tirith threat-db update`.

## Remove

1. Remove owned startup blocks before deleting the CLI. For PowerShell use
   [managed removal by absolute path](uninstall.md#remove-managed-powershell-activation)
   for each edition. For example, in Zsh:

   ```sh
   tirith setup shell --shell zsh --remove --dry-run
   tirith setup shell --shell zsh --remove
   ```

2. Review and remove any `tirith init` lines you added by hand, including in
   custom shell roots; managed removal keeps them.
3. Open a fresh terminal so the old hook is no longer loaded.
4. Remove agent integrations using the steps for that host in
   [uninstall](uninstall.md).
5. Remove Tirith through its owning package manager, or delete its user-owned
   standalone binary.

### Undo a PowerShell profile change

To reverse a specific setup, repair or removal, close hooked consoles and
start the intended edition with `-NoProfile`. Use the verified absolute
`$tirithExe` from [console setup](#protect-a-powershell-console) and the
actual operation UUID:

```powershell
& $tirithExe policy operation OPERATION_UUID
```

This reports status. Even `--json` does **not** show the old startup command
or executable identity. Review your [private pre-change copy](#before-changing-a-powershell-profile)
as text and verify what the old command would run now. If you have no copy,
prefer a new reviewed setup or removal. If you must undo without one, first
save the current profile and make sure no session will load the restored
profile before you can inspect it.

To proceed with undo, run:

```powershell
& $tirithExe policy operation OPERATION_UUID --action undo
```

Undo can restore an old startup command, not its executable. If it reports
a conflict, preserve intervening edits. **Stay in `-NoProfile`** and inspect
the resulting profile as text, comparing it with the earlier copy if
available. The block of 0.5.0 and 0.5.1 runs `init` without verifying the
replacement. Do not load it against changed bytes; [repair](#refresh-a-managed-powershell-profile)
or [remove](uninstall.md#remove-managed-powershell-activation) it first.
Open a normal console only after verifying the restored activation and its
executable or confirming that activation was removed.

## Review local data before sharing or deleting

- Preview a support bundle:
  `tirith doctor --bundle --bundle-preview --bundle-incident EVENT_UUID --json`.
  Add `--bundle-operation OPERATION_UUID` to include a saved setup operation.
  Drop `--bundle-preview` to save the freshly redacted selection privately.
  Nothing is uploaded; review the file before sharing it. The dashboard has the
  same selection and download flow.
- Plan audit rotation with `tirith audit rotate`. Its saved operation UUID
  identifies the retained segment.
- `tirith audit export-segment --segment-id UUID` prepares an exact private
  archive copy (not a redacted support report).
- `tirith audit delete-segment --segment-id UUID --acknowledge-irreversible`
  prepares deletion; add `--apply` only when you mean to delete. Deletion keeps a
  checkpoint and tombstone, leaves the active log intact, and has no undo.

## Limits

- Configured files, a current loaded hook and observed blocking are separate
  facts. Only `tirith doctor --verify-shell` (or
  `tirith status --require-verified-blocking`) observes blocking, and that
  evidence covers only the shell it ran in and expires.
- Native PowerShell and Nushell verification is not implied by successful
  configuration.
- MCP covers only the calls a host routes through it; it does not block native
  terminal tools. A diagnostic child process or a warn-only host does not prove
  that an integration can withhold an operation.
- Recommended setup can include Claude Code only, and only on macOS and Linux
  with a trusted `python3`; on Windows it refuses (use
  `tirith setup claude-code`). It refuses before changing anything when Claude
  managed settings are present, `CLAUDE_CONFIG_DIR` points elsewhere, hooks are
  disabled, the existing hook script was edited by hand, or the owned handler
  was customized. Use `tirith setup <tool>` for other hosts.
- Project review does not discover every workspace, start MCP servers, run hooks
  or install dependencies. Package inspection and comparison never authorize an
  installation, and `tirith pkg install` stays disabled on every host: flags,
  sudo and administrator access cannot enable it. `tirith pkg approve` issues no
  approvals, so installing sudo or the protected helper does not enable it.
- An expected-operation label does not make an operation safe or approved. A
  trust grant is only eligible where policy allows it; other restrictions can
  still block. Explicit manual settings and organization, remote, project and
  incident restrictions still apply after a profile change.
- The dashboard never replaces the binary and never asks for credentials or
  elevates. A protected system destination or an installed privileged helper
  can need administrator action.
- Uninstalling the binary does not delete local history or recovery data.
  Shared administrator-owned helper and key material needs the documented
  administrator cleanup once no user needs it.
- A support bundle's selection is bounded; an unavailable incident does not
  prove that the event never happened.
