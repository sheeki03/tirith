# Profiles and personal settings

A protection profile is a named, versioned set of personal policy settings. A
personal setting changes one field of your own policy. Both are previewed
first, saved as an undoable operation, and edit only the fields they own in
your policy file.

## Pick a profile

| Behavior | Comfortable v1 | Balanced v1 | Strict v1 |
| --- | --- | --- | --- |
| Existing High/Critical findings | Block retained | Block retained | Block retained |
| `non_standard_port`, `non_ascii_path` | Low | Low | Built-in Medium |
| `raw_ip_url` alone | Low | Medium advisory | Medium acknowledgement |
| `shortened_url`, `package_repo_mismatch` when not already blocked | Advisory | Selected confirmation, 120 seconds, timeout blocks | Warning acknowledgement |
| Other Medium findings | Advisory | Advisory | Warning acknowledgement |
| `analysis_incomplete`, `package_lookup_incomplete`, `wrapper_chain_too_deep` | Existing behavior | Existing behavior | Action override blocks |
| Internal failure | Open | Open | Closed |
| Interactive environment bypass | Permitted | Permitted | Disabled |
| Noninteractive environment bypass | Disabled | Disabled | Disabled |
| Scan complete coverage | Existing default | Existing default | Required |

Balanced is the default for `tirith setup recommended` and the recommendation
of `tirith onboard`.

1. Preview the profile:

   ```sh
   tirith policy profile balanced --dry-run --json
   ```

2. Apply it, and keep the returned operation ID:

   ```sh
   tirith policy profile balanced --json
   ```

3. To remove the settings the profile added, run
   `tirith policy profile reset --dry-run`, then without `--dry-run`.

To measure a profile against your own commands before activating it, use a
[reviewed rollout](policy-rollouts.md). In the dashboard, use the Protection
page.

## Change one setting

```sh
tirith policy setting strict_warn true --dry-run --json
tirith policy setting strict_warn true
tirith policy setting rule_severity HIGH --rule raw_ip_url --dry-run --json
tirith policy setting paranoia 4 --dry-run --json
tirith policy setting strict_warn reset
```

### All settings

Every setting also accepts `reset`, which removes your value.

| Setting | Values | What it does |
| --- | --- | --- |
| `strict_warn` | true, false | Ask before a command with a warning runs. Off by default: the warning is only shown. |
| `allow_bypass_env` | true, false | Let `TIRITH=0 COMMAND` skip the check in your terminal. On by default. |
| `allow_bypass_env_noninteractive` | true, false | Let `TIRITH=0` skip the check in scripts and agents too. Off by default. |
| `fail_mode` | open, closed | What happens when Tirith itself fails: `open` (default) runs the command, `closed` blocks it. |
| `paranoia` | 1, 2, 3, 4 | How much is reported. 1 (default) and 2 report Medium and above, 3 adds Low, 4 adds Info. |
| `rule_severity` | INFO, LOW, MEDIUM, HIGH, CRITICAL | The severity of one rule, named with `--rule RULE`. High and Critical block, Medium warns. |
| `block_skill_installs` | true, false | Refuse every agent-skill install and update. Off by default: a skill is [checked before its install](troubleshooting.md#agent-skills). |
| `osv_enabled` | true, false | Ask OSV about known vulnerabilities before a package is installed. It gets the package name and version. On by default. |
| `deps_dev_enabled` | true, false | Ask deps.dev and ecosyste.ms for facts such as the age of a package. They get the package name and version. On by default. If you turn off only this one, an install without an exact version always shows a warning. |
| `auto_update_hours` | 0 to 720 | Hours between automatic refreshes of the threat database. 24 by default. 0 turns them off: Tirith then learns about new malicious packages and sites only when you run `tirith threat-db update`. |
| `iac_require_plan_before_apply` | true, false | Block `terraform apply`, `tofu apply` and `pulumi up` without a saved plan that `tirith iac check-plan` has recorded. Off by default. |
| `context_guard_enabled` | true, false | Stop commands that could delete something in a cloud account or cluster that you labeled as production. On by default, but it needs [your labels](troubleshooting.md#label-your-production-accounts), which also says what Tirith cannot see for Terraform and Pulumi. |
| `env_guard_enabled` | true, false | Block a download that is piped into a shell while secrets such as API keys are set, and warn when the environment is sent over the network. Off by default. |
| `exec_guard_enabled` | true, false | Warn about a program in `/tmp` or inside the project, and block one when its folder is writable and stands before the system folders in `PATH`. Off by default. |
| `hooks_guard_enabled` | true, false | Check the hooks and scripts of a repository before a command that starts them. Off by default. |
| `scan_require_complete` | true, false | Let `tirith scan --ci` fail when it could not read a file that matters. Off by default. |
| `audit_flush_to_disk` | true, false | macOS: wait until the drive has stored each log entry before a command runs. Other systems always wait. Off by default. See [SECURITY.md](../SECURITY.md). |
| `baseline_enabled` | true, false | Add a note when a finding is new for you. It keeps a history on this computer, without host or folder names, and never changes a decision. Off by default. |
| `mcp_redact_injection` | true, false | When an MCP tool's answer is blocked only because of a prompt injection, remove that text and pass on the rest with a warning. Off by default. |

If you turn off both `osv_enabled` and `deps_dev_enabled`, `tirith check` sends
no package name to these services. The signed threat database on your computer
still works. Commands that you start with `--online` still ask the package
registry.

`tirith iac require-plan-before-apply on` edits the first policy file that it
finds, which can be the project's. `iac_require_plan_before_apply` always changes
your personal policy.

Names of your company's own packages are a list, not a setting. The cookbook
shows [how to protect them](cookbook.md#10-protect-your-internal-package-names).

### What the command prints

Without `--json`, the command prints a short summary: the preview, or the
operation ID, its state and how to inspect it.

The preview shows your before/after value, the current effective value and its
source, and whether your personal policy can affect that field at all.

A setting is an explicit personal override, even when it equals the profile
default. Switching or resetting the profile keeps it. `reset` on the setting
removes your value, and the value is inherited again.

## Check the result and undo

1. Run `tirith policy effective --runtime --json` to see the resulting values
   and their sources. (The dashboard reads them again after apply and undo.)
2. To undo, run `tirith policy operation OPERATION_ID --action undo`, or use
   Settings → Saved changes and recovery in the dashboard.

Saving edits only the lines of the owned fields: comments, blank lines, key
order, quoting, indentation and CRLF line endings elsewhere in the policy file
are kept. Undo restores the exact original bytes when the file still holds
exactly what the change wrote; otherwise it restores only the owned fields and
keeps your later edits.

## Limits

- Profiles set only the fields behind the table above: rule severities and
  actions, `fail_mode`, `allow_bypass_env`, `allow_bypass_env_noninteractive`,
  `strict_warn` and, for Strict, `scan.require_complete`. They do not change
  named `scan.profiles`, which integrations are set up, or how output looks.
  The legacy `paranoia` field is held at 1 by all three profiles.
- Every profile keeps unrelated detection, repository tightening, organization
  and remote policy restrictions, and incident restrictions. A finding that is
  already blocked stays blocked and cannot become approvable.
- Balanced uses per-rule approval and does not turn on global `strict_warn`. A
  caller without an interactive approval prompt refuses a pending
  confirmation; Strict's acknowledgements likewise depend on what the actual
  surface can ask.
- `package_repo_mismatch` needs the package analysis that emits it; a profile
  does not invent online evidence.
- An organization or remote policy can replace personal policy for a field,
  even when it does not set that field. The preview says so, and the dashboard
  disables those controls and explains where to make the change.
- Proposed personal values do not predict the final effective value; check
  `tirith policy effective --runtime` after the change. A warning setting never
  approves an independent hard block.
- A field inside a structure that cannot be edited in place safely (a
  flow-style `{...}` parent, an anchor or alias, tab indentation, a tab after
  the field's key, several YAML documents, or a key repeated in one mapping)
  is refused before anything is saved; the error shows the change as a diff of
  that field to make by hand. A leading `---`, a trailing `...` document-end
  marker and other fields written in flow style (also when their closing `]` or
  `}` is in the key's column) are kept as they are. A leading UTF-8 byte-order
  mark (PowerShell 5.1 and older Notepad write one) is kept too, unless the YAML
  parser could not read the edited file with it (a mark right before several
  keys); then the edited file is written without it.
- Undo checks fresh authorization, refuses a concurrent change to what it would
  restore, and never writes an old policy document over newer settings.
- Unsupported fields, values, rules and paths are refused. Compound values
  above 16 KiB are left out of field summaries and marked as omitted, not as
  unset.
- Shipped v1 profiles never change; a behavior change needs a new version. There
  is no automatic profile promotion and no observe-only profile.
