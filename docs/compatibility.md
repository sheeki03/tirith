# Compatibility and Stability

This matrix describes Tirith 0.5.5. The
[0.5.5 release notes](release-notes-0.5.5.md) cover what that release changes
and how to upgrade, the [0.5.4 release notes](release-notes-0.5.4.md) describe
package lookups and the first setup, the [0.5.3 release notes](release-notes-0.5.3.md) describe
agent skills and the move to Rust 1.89, the [0.5.0 release notes](release-notes-0.5.0.md) describe
the 0.5 line, and the [0.4.0 release notes](release-notes-0.4.0.md)
summarize the platform boundaries and publication contract it builds on.
[Everyday workflows](user-journeys.md) and [internals](internals.md) describe
the profiles, rollouts, trust grants, dashboard and team policy added in 0.5.0.

## Compatibility changes in 0.5.5

The policy format, the exit codes and the `tirith-core` functions of 0.5.4 did
not change. Rust callers need no change.

You can go back to 0.5.4: with `tirith update --rollback` if you upgraded with
`tirith update`, otherwise with your package manager. New terminals work right
away, in both directions. A terminal that was open during the change refuses
commands until you open a new one, as after every change of the program; in Bash
it can also stop checking, and says so.

- A build receipt leaves out `git.dirty` if the repository's own Git settings
  name a `clean` or `process` filter. Before, it started those filters to find
  out. It is also left out for a clean repository with submodules. A missing value
  means "unknown", not "clean".
- With `tirith hooks guard on`, Tirith does not download missing hooks of a
  partial clone (`git clone --filter`) any more. It refuses a checkout or merge
  that needs one. `git show <branch>:<hook file>` downloads the file; then try
  again.

## Compatibility changes in 0.5.4

**0.5.4 breaks the `tirith-core` library API, although only the patch number
moves**, as 0.5.3 did. Stay on the old library with `tirith-core = "=0.5.3"`, or
make these changes:

- `threatdb::ThreatSource` has the new variants `GithubAdvisory`, `RustSec` and
  `EmergingThreats`, so an exhaustive match needs arms for them, and
  `ThreatSource::ALL` has 16 entries. A record from `EmergingThreats` only warns;
  ask `only_warns()` before you block.
- `OsvLookupState` has the new variant `NotApplicable`. `ApiProvenance` and
  `OsvAdvisorySummary` have new fields.
- The closure in `ecosystem_scan::OnlineMode::Resolver` also gets the exact
  version, as `Option<&str>`.
- `registry_history::diff_and_transfer_recent` is replaced by `change_since`.

The policy format, the stored formats and the exit codes did not change, so you
can go back to 0.5.3: with `tirith update --rollback` if you upgraded with
`tirith update`, otherwise with your package manager. Two outputs did change:

- `tirith setup recommended --dry-run` and `--plan-only` print a short summary.
  Add `--json` for the full plan that they printed before.
- `tirith install --online` and `tirith ecosystem scan --online` look for known
  vulnerabilities now. They can warn or block where 0.5.3 reported success.

Clients up to 0.5.3 ignore threat database records with a source they do not
know, so one database serves all versions.

## Compatibility changes in 0.5.3

**0.5.3 breaks the `tirith-core` library API and needs Rust 1.89, although only
the patch number moves.** Cargo treats 0.5.1 and 0.5.3 as interchangeable, so
`cargo update` can move a Rust program that depends on `tirith-core = "0.5"` to
it. Stay on the old library with `tirith-core = "=0.5.1"`, or follow the
changes below. For the same reason, install an older command-line release from
source only with its lock file: `cargo install tirith --version 0.5.1 --locked`.
Without `--locked`, that build now fails. From 0.5.3 on, `tirith` names the exact
library version it was released with, so this cannot happen again. The stable
command-line promises below are not affected.

**Rust callers:** `tirith_core::policy_migrations::MigrationError` adds
`InvalidField { field, expected }`. This breaks exhaustive matches against
the enum of 0.5.0 and 0.5.1. Handle
`MigrationError::InvalidField { field, expected }` as a rejected policy:
`field` identifies the declaration and `expected` describes the required
shape. This is distinct from an invalid or unsupported schema version.

`RuleId` has six new variants for [agent skills](troubleshooting.md#agent-skills),
so an exhaustive match needs arms for them. `Policy` has the new fields
`block_skill_installs` and `audit_flush_to_disk`; a struct literal needs them or
`..Default::default()`.

`audit_aggregator::filter_records` is removed. Call `try_filter_records` and
handle its error: an unreadable bound or stored timestamp means the answer is
unknown. The removed function compared such values as text. For the same
reason `tirith audit export` and `tirith audit report` now exit 1 for a bound
such as `2026-01` or `2026-01-05T00:00:00`. Write a date (`2026-01-05`) or a
timestamp with an offset (`2026-01-05T00:00:00Z`).

`ThreatDbWriter::build`, `build_format` and `write_to` take a
`SigningKey` from `ed25519-dalek` 3, not 2. The key and signature bytes are the
same, so databases signed before the change still verify. Convert a key with
`SigningKey::from_bytes(&old_key.to_bytes())`.

**Policy authors:** the schema stays at 2. An absent `schema_version` still
means v1. In v1, top-level `internal_package_names` must be a list of
nonblank strings. Tirith merges them into `package_policy.internal_package_names`
in memory, preserving existing entries and each legacy name's coverage
across ecosystems. In **both v1 and v2**, each nested entry needs a nonblank
string `name` and, if present, a string or null `ecosystem`.

A policy that loaded in 0.5.1 can now be rejected **before migration**.
Examples include a v1 list such as `[tool, 123]`, an empty or whitespace-only
name, or a nested entry missing `name`. If the selected policy fails to load,
even a clean command blocks by default (`tirith check` exits 1). Look for
`policy_path_used: "fail-closed"` and `tirith-effective-policy-unavailable`.
Correct the reported field, run `tirith policy validate` on that policy and
retry the check. The loader does not edit the file.

**CLI callers:** when comparing verdicts, distinguish a [literal POSIX `LD_LIBRARY_PATH`
clear](troubleshooting.md#clearing-a-library-search-path) from a list with
empty components. Only the former avoids that assignment's loader finding.
A [numeric curl operand](troubleshooting.md#numeric-curl-destinations-and-ports)
can be a second host, not a port. Keep findings for each destination.

**Agent skills:** `tirith check` can return `requires_approval: true` with exit 2
for a command that installs an agent skill or runs a skill's script, with no
approval rule in your policy. The fallback is `block`. A caller that already
denies on `requires_approval: true` needs no change. Six rule IDs are new:
`skill_known_malicious`, `skill_hidden_code`, `skill_bundled_modules`,
`skill_runs_on_install`, `skill_unverified` and `skill_install_blocked`.

The policy key `block_skill_installs` is optional and defaults to `false`.
Tirith 0.5.1 and older do not know the key, so they do not enforce it. Upgrade
every machine that has to follow it.

**Audit log on macOS:** Tirith 0.5.1 waits until the drive has stored every audit
entry. Tirith 0.5.3 writes the entries in the same order but does not wait,
because that wait was most of the delay before a command. After a power cut
the last entries can be missing. Set the optional policy key
`audit_flush_to_disk: true` to keep the wait. It defaults to `false`, a repository
policy can only turn it on, and 0.5.1 ignores it. Linux and Windows still wait.

### Time and YAML migration

Tirith 0.5.3 requires Rust **1.89.0** for native builds and for Rust programs
that use `tirith-core`. The published 0.5.0 and 0.5.1 need **1.83.0**. The
ready-made programs do not need Rust at all. The patched DNS,
PDF, archive and signature libraries need Rust 1.85 to 1.88, so staying on 1.83
would mean excusing known advisories in every release.

In the [dependency checks](release-checklist.md#package-and-cli-evidence),
Rust 1.83.0 builds only the pristine pre-migration `main` checkout at
`3a1a806ce4f20f824f6dccdb0898b8f8345ad39c` with its original locks.
That historical comparison is neither a test of the published binaries nor
evidence that 0.5.3 or a fresh dependency resolution works on 1.83.0.

#### Updating a Rust caller

Use `jiff` 0.2 (Tirith uses 0.2.35 with `std` and `serde`). The types
are not interchangeable with `chrono`:

| Up to 0.5.1 | Since 0.5.3 | Examples in `tirith_core` |
|---|---|---|
| `chrono::DateTime<chrono::Utc>` | `jiff::Timestamp` | Clock supplied to `trust_grants::expiry`, `policy_rollout::ImpactRequest::now` and `history_aggregate::summarize` |
| `chrono::DateTime<chrono::Utc>` grant expiry | `utc::GrantDeadline` | `Expiry::Active` payload and `policy_rollout::ExceptionImpact::expires_at` |
| `chrono::Duration` | `jiff::SignedDuration` | Elapsed time from `now.duration_since(earlier)`; use checked arithmetic for deadlines |
| `chrono::NaiveDate` | `jiff::civil::Date` | `command_card::Card::not_expired` and `verify_against_trusted` take a date; `history_aggregate::AggregateReport` returns `window_start` and `window_end` as dates |

Replace `Utc::now()` with `Timestamp::now()` at the clock source. If the caller
injects time, keep passing that same instant through the decision. For example,
this fixed clock exercises a grant at its exact deadline:

```rust
use jiff::{SignedDuration, Timestamp};
use tirith_core::trust_grants::{expiry, Expiry};
use tirith_core::utc;

let now: Timestamp = utc::parse_rfc3339("2026-01-01T23:59:00.120Z").unwrap();
let deadline = now.checked_add(SignedDuration::from_secs(60)).unwrap();
let stored = "2026-01-02T01:00:00.120+01:00";
assert_eq!(expiry(Some(stored), now), Expiry::Active(deadline.into()));
assert_eq!(expiry(Some(stored), deadline), Expiry::Expired);
```

Use `utc::date(now)` for the UTC day. For raw YAML APIs such as
`policy_migrations::migrate_forward(&mut value)`, pass a `yaml_serde::Value`,
not a `Value` from the old `serde_yaml` package. To keep existing Rust imports,
use `serde_yaml = { package = "yaml_serde", version = "0.10.7" }` in your
manifest. The package change does not require a new policy schema or file name.

#### Stored timestamps and expiry

- `utc::parse_rfc3339` and `value.parse::<utc::GrantDeadline>()` require a padded
  `YYYY-MM-DD` date, `T`, `t` or a space, and `HH:MM:SS` with an optional
  decimal fraction. An offset is mandatory: `Z`, `z`, `+HH:MM` or `-HH:MM`.
  A negative offset may also use the Unicode minus sign (`−`, U+2212).
  Offsets must be less than 24 hours in magnitude. Compare instants, not
  strings. The reader keeps the first nine fractional digits without rounding.
- `utc::rfc3339` writes UTC with `+00:00` (for example,
  trust TTLs); `utc::rfc3339_z` and typed rollout fields write `Z`. Both
  use 0, 3, 6 or 9 fractional digits, so `.120` stays `.120`. Fixed-width
  `utc::seconds`, `utc::millis` and `utc::nanos` use 0, 3 and 9 digits with
  `Z`. `utc::normalize_rfc3339` preserves a nonzero numeric offset. Do not
  reformat signed records or use Jiff's default display as a wire encoder.
- Typed Serde fields such as `ImpactReport::evaluated_at` use `utc::wire`.
  For optional clock fields such as `ClientImpact::observed_at`,
  `#[serde(default, with = "tirith_core::utc::wire::option")]` accepts
  missing or null as `None`; an invalid value fails deserialization.
  The typed reader first tries `utc::parse_rfc3339`. Only its fallback for
  legacy timestamps is limited to 128 bytes, including padding. It also
  accepts signed years, unpadded components, surrounding whitespace,
  `UTC` (case-insensitive) and `±HHMM`. Seconds and an explicit offset are
  still required. For example, `2026-1-1 22:0:0-0200` reads back as
  `2026-01-02T00:00:00Z` in a typed field but is not a valid trust deadline.
- **Grant creation, expiry and revocation** preserve second `60` and the
  final civil day of 9999. A revocation remains inactive. Cleanup counts
  30 elapsed days of 86,400 seconds from the revocation, including the
  starting leap second if present. Expired grants are pruned first, even
  if recently revoked. Under storage pressure the oldest tombstones can
  also be removed sooner. A retention deadline outside the calendar is
  not a reason to remove a record early.
  `2016-12-31T23:59:60Z` sorts after `23:59:59.999999999Z` and before the
  next minute. `9999-12-31T23:59:59Z` remains an expiry, not permanent trust.
  For a stored report, `ExceptionImpact::expires_at` also accepts the bounded
  legacy spellings above. It serializes in UTC with grouped fractions and `Z`.
  Live grants still require the strict syntax. UTC conversion must fit the
  civil calendar; an offset crossing into year 10000 is refused.
- **Other clock fields**, including evaluation and client observation
  times, still reject second `60` and instants beyond
  `9999-12-30T22:00:00.999999999Z` after offset conversion. A previously
  readable record with one of these fields can still fail to load.
- `tirith trust add` defaults to 30 days. `--ttl` takes positive whole
  minutes, hours or days (`30m`, `1h`, `7d`); overflow is an error.
  A deadline expires at equality, even with a different offset. Only
  absent or null stored expiry means no deadline. Inspect `state` and
  `state_reason` in `tirith trust list --expired --format json`, not just
  `expires_at`: an invalid date can display as null. For a deliberate
  change to an unrevoked grant, `tirith trust expiry <id>` takes exactly
  one of `--ttl` or `--permanent`. Do not use permanence to work around
  a rejected date.
- A v2 task receipt also expires at equality; issuer clock skew gives no
  grace after expiry. By contrast, `tirith command-card create` takes an
  **inclusive UTC calendar date** with `--expires YYYY-MM-DD`. The date-only
  parser `utc::parse_date` accepts unpadded months and days but rejects a
  time of day. The timestamp fallback above does not apply to calendar dates.

**Before switching binaries**, retain the original reader and a consistent
private snapshot taken before the new version writes. On disposable copies,
use the old reader to identify previously valid records the new one rejects.
Also test the old reader on output of the new version. If either direction fails,
stop the upgrade. Unsupported timestamps require an explicit, reviewed
[migration and recovery rehearsal](release-checklist.md#time-and-yaml-migration)
with the old reader. Never round a leap second, substitute an expiry, delete
evidence or automatically roll back a live installation. A binary swap
cannot restore data.

### Preflight and unavailable policy

A standalone `tirith check` is preflight. Session escalation or correlation
can tighten the initial stateless policy decision. The check can record
warnings and audit entries, but neither runs the command nor records it as
executed. Even on an honored bypass, sanitized policy diagnostics go to
stderr for human and legacy `--approval-check` callers, leaving hook metadata
on stdout. When present, JSON diagnostics appear in `policy_diagnostics`
with `policy_diagnostics_count`.

If configured [fallbacks](troubleshooting.md#offline-checks-and-incomplete-package-lookups)
cannot supply a valid effective policy, `check` blocks even if a daemon
returned Allow. Look for `policy_path_used: "fail-closed"` and the
`tirith-effective-policy-unavailable` finding. A valid `fail_mode: closed`
setting alone is not a load error. If the scan target's policy is unavailable,
`ecosystem scan` refuses to score with defaults and directory `scan --ci`
fails even on an empty tree or with `--fail-on critical`.
Restore the required policy or correct the reported field before retrying.

`gateway run` checks **local policy** before starting the upstream. It
refuses startup if that policy cannot load. It does not fetch legacy remote
policy or apply `policy_fetch_fail_mode` at startup. With valid local policy
and `policy_fetch_fail_mode: closed`, an unreachable legacy server can block
`check` without preventing the gateway from starting. Startup is not a
verdict on any routed request.

### Persisted state and rollback

**Do not downgrade a live installation to a contract-1-only reader.**
Tirith 0.5.3 reads persisted-state contracts 1 and 2 but requires a
replacement that reads 2. Contract 2 adds offline shell receipts (5 before
acknowledgement, 6 after) alongside online receipts (3 and 4). These are
[storage formats](internals.md#signed-compatibility-artifact), not changes
to hook protocol v3 or `check` JSON schemas 3 and 4. Waiting for receipt
cleanup does not change the required contract.

- Before changing binaries, resolve pending operations with their originating
  client and retain it for owned undo. Do not run an incompatible client
  against newer state.
- On a self-replaceable installation, preview `tirith update --rollback --dry-run --json`.
  Rollback requires the saved executable, a matching compatibility receipt,
  readable local formats and a compatible reader. The local service must
  drain and any paired helper state must also be recoverable.
- If refused, keep the compatible binary, private records and permissions
  intact. Inspect `tirith version --provenance --json` and the preview's
  issues. Stay on the current build or use the owning installation channel
  to obtain a verified release that reads the retained state. There is no
  automatic conversion back to contract 1. After replacement, reload the host
  or start a **new shell process** and verify protection. In Bash, Zsh and
  Fish, `exec` can keep the old process identity but lose its private
  [receipt registration](troubleshooting.md#execution-receipts-unavailable-or-degraded)
  credential. Re-sourcing cannot recover it.

The isolated PowerShell test switches the signed 0.5.0 executable and a
different build at the same install location. It checks profile repair,
undo and refusal of an unapproved image, even with the same version label.
Restoring profile bytes does not test an older reader against newer state
or qualify a stateful rollback. [Review managed activation](troubleshooting.md#powershell-psreadline-conflicts)
separately.

## Compatibility changes in 0.5.1

**CLI callers:** In human output, built-in `Safer:` guidance for a download
piped to an interpreter now starts on its own line. This layout change does
not affect `check` exit codes or JSON schemas 3 and 4. Read `description`
and, when present, `remediation` rather than parsing terminal line breaks.
For `curl_pipe_shell`, `wget_pipe_shell`, `httpie_pipe_shell`, `xh_pipe_shell`
and `pipe_to_interpreter`, the decoded `description` can still contain a
newline before `Safer:`.

## Stability Tiers

Tirith subcommands fall into two stability tiers:

- **Stable** — flags, exit codes, and output format will not change in a
  backwards-incompatible way within a major version.
- **Experimental** — surface may change without notice while the command and
  its schema are still being shaped.

## Per-Command Stability Matrix

This table reflects the **current** state of each subcommand. It is descriptive,
not a promise of future classification — see "Graduation criteria" below for
what an experimental command must satisfy to move to stable.

| Command | Stability | Notes |
|---------|-----------|-------|
| `check` | Stable | Analyze a command before execution. Integration-critical (shell hooks, MCP). |
| `paste` | Stable | Analyze pasted content. |
| `score` | Stable | Risk-score a URL (`--explain` shows the deterministic factor breakdown). |
| `diff` | Stable | Compare a URL against known-good patterns. |
| `why` | Stable | Explain the last triggered rule. |
| `receipt` | Stable | Manage download receipts recorded by `tirith run`. |
| `init` | Stable | Initialize shell hooks. |
| `scan` | Experimental | File/directory scanning for hidden content and config poisoning. Integration-critical (CI, MCP). |
| `doctor` | Experimental | Installation and configuration diagnostics. Integration-critical. |
| `run` | Experimental | Remote-script inspection on Unix; live execution is Linux-only, sealed-descriptor-bound, and refused before download elsewhere. |
| `fetch` | Experimental | Server-side cloaking detection (Unix only). |
| `checkpoint` | Experimental | File checkpoint and rollback. |
| `gateway` | Experimental | MCP gateway proxy for AI-agent security. Request analysis and output filtering are bounded and fail closed, but enforcement covers only calls actually routed through the gateway. Output filtering runs only with `--filter-output` or the `secure` gateway profile. `gateway run` is Unix-only and refuses to start on Windows; `gateway validate-config` works on every platform. |
| `setup` | Experimental | Configure 19 named AI-agent hosts, plus `setup recommended` and `setup shell` (reviewed, undoable shell startup plans). A written artifact is not proof the host loaded it; run the per-host verification matrix after setup and upgrades. An upgrade does not rewrite installed agent adapters: `tirith doctor` marks outdated user-scope adapters and those of the project it runs in (from any directory inside it), and `tirith setup <host> --force` refreshes them. |
| `policy` | Experimental | Policy `init` / `validate` / `effective` / `test` / `tune`, personal `profile` and `setting` changes saved as undoable `operation`s, `rollout` and `simulate`, and the optional `team` client. |
| `trust` | Experimental | Manage trusted patterns: `add` / `list` / `explain` / `diff` / `remove` / `gc`, plus `expiry` / `revoke` / `migrate`. `add` needs `--rule` or `--all-rules` and writes scoped, expiring grants to `trust-grants.json`; scope visualization, per-entry `explain`, and a `diff` trail. |
| `dashboard` | Experimental | Authenticated loopback dashboard (`open`, `serve`, `export`). Not required for protection. |
| `review` | Experimental | Explicit, bounded, read-only review of a project's dependency, hook, AI-instruction and MCP files. |
| `warnings` | Experimental | Show accumulated session warnings. |
| `threat-db` | Experimental | Threat-DB `update` / `status` / `explain` / `sources` / `health` / `diff`. |
| `package risk` / `package explain` / `package scan` | Experimental | Advisory package-name, local-content, installed-tree, and optional registry-provenance analysis. Does not enforce an install. |
| `package inspect` | Experimental | Local-only verdict over wheel artifacts, artifact sets, or installed Python environments. No implicit download. |
| `pkg approve` | Experimental | Disabled with `pkg install`. Native-authority or request errors can come first. Otherwise it refuses with `private_input_execution_unqualified` and records no approval. |
| `pkg install` | Experimental | Disabled on every host. Valid requests receive `private_input_execution_unqualified` before resolution, quarantine, checkpoint or package execution. [Installing a helper or elevating](install-privileges.md) cannot enable it. Local inspection, `pkg verify-env`, ordinary checks and shell protection remain available. |
| `pkg verify-env` | Experimental | Read-only RECORD verification of an installed Python environment. |
| `pkg inspect` | Experimental | npm tarball inspection with exact hashes and bounded static evidence; nothing is extracted, installed or run. Inspection is not installation approval. |
| `pkg graph` / `pkg diff` / `pkg attest` / `pkg receipt` | Experimental | Provenance, differential, attestation-binding, and receipt evidence. Graph and attestation are not auto-allow decisions. |
| `mcp lock` / `mcp verify` / `mcp diff` | Experimental | Source-qualified MCP config and descriptor drift. `verify` is the gating command; `diff` is informational. |
| `daemon` | Experimental | Background daemon (Unix only). |
| `audit` | Experimental | Audit log export, stats, and compliance reports, plus `recent`, `feedback` (expectation labels, never trust) and reviewed segment retention (`rotate`, `export-segment`, `delete-segment`). |
| `activate` | Experimental | License key activation. |
| `license` | Experimental | License status and management. |
| `mcp-server` | Experimental | MCP server mode (JSON-RPC over stdio). |
| `lab` | Experimental | Adversarial training corpus runner. Offline. `--filter` narrows by tag; `--score` adds a 0-100 risk score per scenario. |
| `task check` | Preview | Diagnostic task-envelope assessment. Reports what an envelope would be allowed to do; executes, fetches, resolves, and writes nothing, and declares `enforceability: observe_only`. |
| `capsule run` | Experimental | Fail-closed contained run of an untrusted project. 0.5.0 supports native x86_64 and AArch64 Linux with required Landlock and seccomp controls; unsupported hosts or missing controls refuse before project copy/spawn, with no degraded fallback. Final integrated release-artifact qualification remains separate. |
| `browser audit` | Experimental | Read-only Chromium-family extension integrity audit. Chrome, Chromium, Brave, and Edge; Firefox and XPI are refused by name. |
| `pkg attest-npm` | Experimental | Point-in-time npm signature and provenance receipt over an installed project. |
| `attest` | Experimental | Point-in-time build and deployment receipts (`build`, `verify-build`, `deployment`, `verify-deployment`). |
| `completions` | Experimental | Shell completion generation (hidden). |
| `manpage` | Experimental | Man page generation (hidden). |

**Preview** is a tier below Experimental: the command is diagnostic, its output
is advisory rather than an enforcement decision, and its schema may change
without a deprecation cycle. `task check` is the only command at this tier.

The MCP tools exposed by `mcp-server` (`tirith_check_command`, `tirith_check_url`,
`tirith_check_paste`, `tirith_scan_file`, `tirith_scan_directory`,
`tirith_verify_mcp_config`, `tirith_fetch_cloaking`) are also treated as an
integration-critical surface for graduation purposes.

### The default MCP tool list is a frozen contract

`tools/list` on a default `tirith mcp-server` returns exactly the six tools
above, plus `tirith_fetch_cloaking` on Unix, in that order. The list is pinned
by a contract test, because clients cache it and a tool that appears
unannounced changes what an agent believes it may call.

A new tool therefore cannot simply be added to it. `tirith_check_task` is
**preview-gated**: it is absent from the default list, and a client that learned
the name elsewhere and called it anyway is refused BY NAME with
`tirith_check_task is a preview tool; set TIRITH_MCP_PREVIEW=1 to enable it`.

```bash
TIRITH_MCP_PREVIEW=1 tirith mcp-server   # advertises the preview tool too
```

Every object in the preview tool's input schema is
`additionalProperties: false`, so a client cannot smuggle an unmodelled field
past the bounded envelope parser.

## Graduation Criteria

An experimental command graduates to **stable** only once it satisfies all of
the following:

- **Stable JSON schema** — the `--format json` output has a fixed, documented
  schema. `schema_version` is emitted, and existing fields are not removed or
  retyped within a major version.
- **Golden snapshot tests** — representative inputs are covered by golden
  snapshot tests so output drift is caught in CI.
- **Versioned config/policy migration** — any config or policy keys the command
  reads have a defined migration path; format changes are versioned, not silent.
- **Exit-code compatibility promise** — the command's exit codes are documented
  and committed to (see "Exit Codes" below).
- **`--format json` consistency** — the JSON output is consistent with the
  shared output conventions used by the already-stable commands.
- **Backward-compatible MCP tool schemas** — for commands exposed through the
  MCP server, the corresponding tool input/output schemas evolve only in a
  backward-compatible way.
- **CLI deprecation policy** — flags and behaviors are removed only through a
  documented deprecation cycle, never abruptly.

These criteria are prioritised for the **experimental** integration-critical
surface — `scan`, `doctor`, and the MCP tools — because CI pipelines and AI
agents depend on them most directly. (`check` is already Stable; the
already-stable commands are held to these same guarantees as maintenance
invariants.) Other experimental commands graduate after that surface is locked
down.

## Exit Codes

Exit codes are stable:

| Code | Meaning |
|------|---------|
| 0    | Allow (no issues found) |
| 1    | Block (high/critical severity findings) |
| 2    | Warn (medium/low severity findings) |
| 3    | WarnAck — acknowledgement required (warn-ack hook protocol) |
| 4    | Deferred block — a non-critical block held for review (opt-in: `--defer` or `TIRITH_DEFER=1`, without a TTY) |

Exit code 3 is the warn-ack hook protocol path used by shell hooks under strict
warn mode, not the normal direct-CLI contract. Non-hook callers should not
normally see exit code 3. Exit code 4 appears only when the caller opts in to
deferral; a Critical finding still exits 1.

An exit code alone is not execution permission. Since 0.5.0, `tirith check`
JSON (schema 3 and 4) always carries a boolean `requires_approval`. It is
`true` for an active approval-rule gate, `WarnAck`, a required strict-warning
acknowledgement or, since 0.5.3, an open question about an
[agent skill](troubleshooting.md#agent-skills). It can accompany exit 0 or exit 2. A
caller that executes commands must deny on `requires_approval: true` instead
of branching on the exit code alone. The shipped agent adapters do so, and
they treat a missing or non-boolean value as a checker error.

For the separate [Hermes plugin](release-checklist.md#hermes-plugin-cutover),
check which gate the host actually loaded before enabling the plugin. A
catalog entry does not replace a legacy built-in gate. Verify one check
per call, not just the installed versions.

A usage error also exits 2: since 0.5.0, an option `tirith check` does not
know before the command (`tirith check --json --bogus -- cmd`) prints clap's
error on stderr and nothing on stdout. A caller that reads JSON should treat
exit 2 with empty stdout as an error, not a warning.

### Codex Bash hook (since 0.5.3)

`tirith agent codex-pre-tool-use` reads one `PreToolUse` event and checks
the POSIX command **offline**, even without `TIRITH_OFFLINE=1`. It never
fetches legacy remote policy. The [offline fallback](troubleshooting.md#offline-checks-and-incomplete-package-lookups)
applies even when the server is healthy: `open` uses local policy, `cached`
tries the matching cache first, and `closed` refuses. Enrolled team policy
has separate cache and grace rules.

`--json-schema` selects the internal check format, not the host protocol.
These responses all exit 0. **None grants permission.**

- JSON with `permissionDecision: "deny"` refuses the call. A block, deferred
  block, required approval or acknowledgement always denies.
- An ordinary warning defers by default. Stdout contains a JSON object with
  only `systemMessage`; stderr also carries a notice. There is no permission
  decision and no guarantee that the host displays the notice.
- A clean call defers with empty stdout. Bad input and checker errors deny
  by default. `TIRITH_FAIL_OPEN=1` can defer an error without a verdict,
  also with empty stdout. It never overrides an established refusal.

Start Codex in the intended working directory. An event `cwd` must match
the hook process's directory; it cannot redirect policy discovery. A
mismatch is invalid input, even for a subdirectory.

Neither `setup codex` nor this command installs the native hook. A gateway
only sees routed MCP calls, and an interactive shell hook does not cover
native Codex launches. Set [`onFailure: block`](../mcp/clients/codex.md#opt-in-to-the-native-bash-hook)
for handler failures. It cannot cover a missing registration or turn a
successful deferral into a refusal. [Verify each route separately](../mcp/clients/codex.md#verify-each-path-separately).

### Per-command exit codes are deliberately distinct

The table above is the `tirith check` contract. It is not shared. Commands that
report evidence rather than a verdict define their own codes, and each says so
in its own `--help`, so a script must read the contract for the command it
calls rather than assuming the check ladder.

| Command | 0 | 1 | 2 | 3 |
|---|---|---|---|---|
| `task check` | nothing denied, analysis complete | something denied, incomplete, or the envelope was partly rejected | usage or input error | not used |
| `capsule run` | contained, child exited 0 | a tirith decision: refused before launch, terminated after it, or a receipt that could not be recorded or anchored | usage or input error | contained, but the child exited non-zero |
| `browser audit` | no drift, and any JSON write succeeded | drift, including partial coverage with a baseline | usage error, or a JSON write failure with no drift | not used |
| `pkg attest-npm` | `clean` | `mismatch` | usage or input error | `partial` |
| `attest *` | `clean` | `mismatch` | usage or input error | `partial` |

The `3` for `pkg attest-npm` and `attest` is `partial` (incomplete evidence),
NOT a warn acknowledgement. Reusing `3` across unrelated meanings would be worse
than making the codes distinct, because a script that already handles `3` as
"acknowledge and continue" would treat incomplete evidence as an accepted
warning.

For `tirith clipboard scan --json`, require `status: "ok"` and a verdict
before treating content as checked. Both `empty` and `no_backend` can exit
0 without a verdict. [Android and Termux](android-termux.md) have no clipboard
backend; pass text directly to `tirith paste` instead.

## JSON Output

- Command-check JSON defaults to `schema_version: 3` with its existing fields. `tirith check --format json --json-schema 4` explicitly adds typed recovery advice; it keeps the same decision and exit code. Other commands retain their own documented schema versions.
- Version 3 changes: added `Info` severity level (maps to `Allow` action), added `httpie_pipe_shell` and `xh_pipe_shell` rule IDs
- Since 0.5.0 both versions always carry a boolean `requires_approval` (see "Exit Codes"). An honored `TIRITH=0` bypass prints the normal verdict with `action: "allow"`, `bypass_honored: true` and `requires_approval: false`
- JSON fields are additive only: new fields may appear in any release
- Existing fields will not be removed or change type within a major version
- The `findings` array structure is stable
- Evidence types may be extended (e.g., `homoglyph_analysis` with detailed character info)

## Rule IDs

- Rule IDs (e.g., `curl_pipe_shell`, `punycode_domain`) are stable identifiers
- Rule wording (title, description) may change
- New rules may be added in any release
- Rules will not be removed within a major version (they may be deprecated)

## Policy Format

- Both `policy.yaml` and `policy.yml` extensions are accepted (`.yaml` preferred)
- Policy format is additive: new keys may appear
- Existing keys keep their semantics within a major version. Check the
  [0.5.3 validation changes](#compatibility-changes-in-053) for
  malformed package declarations that older readers accepted.
- `web3_guard` and `task_gate` are optional top-level sections. Both default
  to inert, so omitting them does not enable either guard. See
  [web3 command guard](security/web3-command-guard.md) and
  [task envelope](task-envelope.md) for the field references
- Loading a policy migrates it in memory, not on disk. Unchanged policy bytes
  alone do not establish [rollback compatibility](#persisted-state-and-rollback).

## Document schemas

Content-addressed documents carry their own schema and format versions, so an
older binary reading a newer document fails explicitly instead of half-reading
it.

| Document | Schema field | Notes |
|---|---|---|
| Command card | `schema_version` | New authoring uses schema 3 with a shell-bound command digest instead of raw command text. Legacy schema 1/2 verification and explicit signing migration retain their own contracts; a valid legacy signature does not satisfy exact Web3 authorization |
| Browser extension baseline | `schema` plus an independent `format_version` | The hashing rules version is separate so a stale baseline reports one `schema_upgrade_required` entry rather than phantom drift on every extension |
| npm provenance receipt | `schema` | |
| Build receipt | `schema` | |
| Deployment receipt | `schema` | |
| Capsule run receipt | `schema` | |

All five share an envelope core (`schema`, `receipt_type`, content-addressed
`receipt_id`, `created_at`, `tirith_version`, `coverage`, `signature`), one
canonicalizer, and one signing routine. The capsule, npm, build, and deployment
receipts additionally carry `engine_build_sha`, `policy_projection_hash`,
`status`, `subject`, and `evidence`; the npm, build, and deployment receipts
carry `caveats`, which `validate` refuses to let a document drop.

Only the capsule run receipt is ELIGIBLE for anchoring in the audit hash chain,
because it is the only one written to a tirith-owned store. It is anchored when
an audit chain is configured, and left unanchored otherwise, including under
`TIRITH_LOG=0`; the run prints which happened. npm, build, and deployment
receipts say `audit_chain_anchored: false` and refuse to claim otherwise because
they are written to an operator-chosen path that the chain's anchor constructor
cannot accept. A browser baseline is signed/content-addressed but carries no
audit-chain-anchor claim; a command card is a separate signed document model.

## PowerShell parity

The following detection rules apply when `--shell powershell` is passed to
`tirith check` or when the shell hook detects a PowerShell session:

| Rule ID | Behavior detected |
|---------|-------------------|
| `base64_decode_execute` | `powershell -EncodedCommand <base64>` and `-enc` / `-ec` aliases |
| `pipe_to_interpreter` | `iwr url \| iex`, `irm url \| iex`, and full `Invoke-WebRequest` / `Invoke-RestMethod` forms |
| `ps_set_execution_policy_bypass` | `Set-ExecutionPolicy Bypass`, `powershell -ExecutionPolicy Bypass`, the `-ep` alias, and valid unambiguous `-ex…` prefixes |
| `ps_defender_exclusion` | `Add-MpPreference -ExclusionPath`, `-ExclusionProcess`, or `-ExclusionExtension`, including valid unambiguous parameter prefixes |
| `ps_inline_download_execute` | `iex (iwr https://…)` — inline download-execute form where `iex` is the leading command |

`tirith run` and `tirith fetch` are not exposed on Windows and do not apply to
PowerShell workflows. On Unix, `run --no-exec` is inspection-only; live
remote-script execution is Linux-only. Windows supports `tirith check`,
`tirith paste`, `tirith score` and the interactive PSReadLine handler in
`pwsh`. The handler checks Enter and Ctrl+V before delivery; it does not
issue protocol-v3 execution receipts.

**PowerShell changes in 0.5.3:** setup preserves a recognized manual
activation for the selected executable and shell without certifying it.
A conflicting manual invocation needs review even with `--force`. Check
the live Enter and Ctrl+V bindings after changing the profile. The hook
captures checker diagnostics, so verdict text can be plain even when a
direct terminal check uses color. Color does not indicate protection.

Support for the handler is distinct from a recorded native Windows
interactive qualification. Parsing PowerShell
commands, evaluating a profile in a script host or testing `pwsh` on Unix
does not demonstrate blocking, cursor and selection recovery, or redraw of
wrapped and multiline input in a Windows console. No such qualification is
claimed here. See [PowerShell troubleshooting](troubleshooting.md#powershell-psreadline-conflicts).

`tirith doctor --compat` reports PowerShell hook health when `pwsh`
(PowerShell 7+) or `powershell` (Windows PowerShell 5.1) is found on PATH:
PSReadLine availability plus the install/static compatibility state it can
observe. The hook's `$global:TIRITH_STATUS` is intentionally shell-local and is
not exported to child processes, so a separately launched doctor cannot infer
that live prompt value from the environment.
