# Release Checklist

Start with [published v0.5.0](https://github.com/sheeki03/tirith/releases/tag/v0.5.0)
and the [active decision register](implementation-plan.md#current-checkpoint).
Choose the [release class](implementation-plan.md#1-release-strategy) before
selecting changes. This checklist is not permission to merge, edit settings,
run a production workflow, sign, tag or publish.

## Release sequence

Substitute the release version for `<VERSION>` throughout (for example `0.4.2`,
tagged `v0.4.2`). Choose `<VERSION>` by the `tirith-core` library contract:
`tirith-core` is published on crates.io, and Cargo treats every `0.x.y` with the
same `x` as compatible, so if `[Unreleased]` → `Removed` lists any `tirith-core`
public API removal or other breaking library change, bump the minor version
(`0.4.x` → `0.5.0`), never only the patch version. The exceptions are 0.5.3
and 0.5.4: the owner chose these numbers for breaking releases on 2026-12-26. Do
not take them as a precedent. The changelog and release notes describe the final tree. The
workspace version stays on the previous release until the integration tree is
known, then the release commit performs the version and documentation
transition below:

1. Prepare the selected stack against the final default-branch tip on a
   separate candidate branch. Review the resulting tree, not only each
   stacked diff. Complete the applicable [Stage 0](web3-task-rollout.md#stage-0-before-merge-release-owner)
   holds **before** any authorized merge to `main`.
2. Resolve or explicitly defer every item under `[Unreleased]` → `Known issues`.
3. Run the required Linux, macOS, and Windows matrices on that exact tree,
   including native x86_64/AArch64 Linux containment and host-shaped hook tests.
4. Work through the Web3/task and ThreatDB v2 rollout playbooks below. The
   ThreatDB v2 playbook is staged across releases: its Phase 4 cutover is a
   separate decision gated by `ENABLE_THREATDB_V2`, not a release requirement
   (0.5.0 shipped with v2 publication disabled).
5. Change the workspace version to `<VERSION>` in BOTH root `Cargo.toml`
   lines (`[workspace.package] version` and the exact `=<VERSION>` of
   `tirith-core` in `[workspace.dependencies]`), regenerate `Cargo.lock` AND `fuzz/Cargo.lock` (a
   separate cargo workspace; `.github/workflows/fuzz.yml` runs
   `cargo +nightly fetch --manifest-path fuzz/Cargo.toml --locked` followed by
   `git diff --exit-code`, and fuzz-gate blocks the release job), regenerate
   generated documentation/fixtures through their owning commands, and confirm
   every package template is materialized from the tag as designed. Do not
   hand-edit generated capability or evidence files.
6. Move the changelog content from `[Unreleased]` to
   `[<VERSION>] - YYYY-MM-DD`, write `docs/release-notes-<VERSION>.md` (the
   release job publishes the GitHub Release body from that exact path and
   silently falls back to auto-generated commit titles when it is missing),
   retarget the release-notes links in `README.md`, `TIRITH.md`, and
   `docs/compatibility.md`, and ensure README installation text does not claim
   a registry has `<VERSION>` before that registry actually does.
7. Run [non-publishing candidate qualification](#non-publishing-candidate-qualification)
   on the final release commit. Review the retained evidence and the
   [release authority prerequisites](#release-authority-prerequisites) before
   pushing the protected `v<VERSION>` tag.

### Do not touch as part of a version bump

- `npm/*/package.json` and every `packaging/` template (Homebrew, Scoop, AUR,
  Chocolatey, RPM). The release workflow rewrites all of them from the tag, and
  their checked-in versions are deliberately stale placeholders.
- `V2_MIN_VERSION` in `.github/workflows/threatdb.yml`. It must equal the tag of
  the release that FIRST shipped the DB-B reader, which is 0.4.0. Bumping it on
  a patch release would strand every earlier 0.4.x client on the v1 asset.
- Version literals inside Rust sources and tests. Everything runtime-facing
  reads `env!("CARGO_PKG_VERSION")`; the rest are semver fixtures or
  `#[deprecated(since = ...)]` records of past events.
- ThreatDB pins and `NOTICE` are not part of the version bump. Review any
  change to `.github/threatdb-source-pins.json` and its matching attribution
  together. A watcher artifact does not authorize adoption.

### Tag timing

`release-authority` requires the tag to point at the current default-branch
commit. Scheduled ThreatDB updates can move `main`. Compare the remote tip
with the qualified SHA immediately before tagging. If they differ, stop and
qualify the new tip. Do not move or reuse a published tag.

## Non-publishing candidate qualification

Select the scope **before** the run. After review, an authorized maintainer
may dispatch [Release](../.github/workflows/release.yml) on a separate
nonpublishing candidate branch. Inspect nested workflows for write access
or inherited secrets; neither belongs in this path. A branch push is not
this dispatch. Requalify if the final `main` commit differs.

**Require an independently accepted base first.** An independent maintainer
must review the [inventory and controls](implementation-plan.md#verification-levels-and-independent-inventory)
in a distinct prior revision on `main`, before the change they judge.
Record that revision and the reviewed digests. For a dispatch already on
`main`, check the candidate's first parent. A technical comparison commit,
a local snapshot with matching bytes, a bootstrap run or the introducing
change itself cannot approve the base. Hold if the selected ancestor lacks
the accepted controls; do not regenerate expectations from the candidate.

**Before dispatching with `performance_required=true`**, obtain separate
approval for the protected `main` run and confirm all
[CI-06](../.github/workflows/shell-latency.yml) prerequisites:

1. Use protected `main`. Set the Actions variable `TIRITH_LATENCY_DRIVER_SHA`
   to the full 40-character lowercase commit SHA of an independently reviewed
   driver strictly between development `main` at
   `3a1a806ce4f20f824f6dccdb0898b8f8345ad39c` and the candidate. The driver's
   latency workflow must be byte-identical to the candidate's.
2. Provision an ephemeral native macOS arm64 runner labelled
   `tirith-latency-macos-arm64`, restricted to this protected workflow.
   Install an independently reviewed collector at
   `/opt/tirith/bin/shell-resource-observer`. It must be a regular executable
   at that exact physical path, not a symlink. The runner account must not
   be able to write to the file, `/opt`, `/opt/tirith` or `/opt/tirith/bin`.
3. Set the Actions variable `TIRITH_LATENCY_OBSERVER_SHA256` independently
   of the runner to the SHA-256 of the **reviewed collector executable**:
   exactly 64 lowercase hexadecimal digits, not all zero, without a prefix.
   Check the installed bytes against that pin. The collector must cover the
   entire driver process tree, including detached work, and return a bound
   report and digest for each resource replay. See the `--resource-observer`
   contract in [the measurement driver](../scripts/measure-shell-latency.py).
   The repository has [a collector for macOS](../scripts/shell-resource-observer-macos.py).
   Review it, then install it under the path above. It needs `/usr/bin/clang`
   and no administrator rights. It cannot follow `/bin/zsh`, because Apple's
   programs refuse its library: put another zsh, such as Homebrew's, first on
   the runner's `PATH`. It cannot follow fish either, because Tirith's fish
   hook starts `/bin/sh`. It ends as incomplete when it cannot follow a program.
4. Provision dedicated ephemeral Linux x86_64 runners labelled
   `tirith-latency-linux-x64`, restricted to this protected workflow.
   Install Bash, zsh, fish and `/usr/bin/strace` with `--kill-on-exit`
   (upstream 6.6+), nanosecond syscall times, descriptor decoding and
   ptrace access. Once authorized, set the Actions variable
   `TIRITH_LATENCY_DEDICATED_LINUX` to exactly `true`.

The release call forces a full default-profile comparison. If `main` is
unprotected, a pin is missing or malformed, or the Linux selector is not
`true`, admission fails before any native latency job runs. The workflow
does not provision dedicated runners or the macOS collector. Hold if either
runner class is unavailable or the observers cannot produce complete counters.

For the final `main` candidate with those prerequisites met:

```bash
gh workflow run release.yml --ref main -f performance_required=true
```

Use `-f performance_required=false` (the default) only for a scope that
excludes performance. The dispatch selects the commit; there is no separate
SHA or evidence input. Record the run ID from Actions, then inspect that run:

```bash
gh run view "$RUN_ID" --json event,headSha,attempt,conclusion,jobs
```

Require `workflow_dispatch`, the intended full SHA and a successful
**Candidate Release Qualification** job. A green build or **Release
Compatibility Validation** alone is insufficient. Check all three inputs:

- **Verify Candidate Fuzz Contracts** runs the [fuzz targets](../.github/workflows/fuzz.yml)
  on the same commit. Compiling fuzz binaries or a scheduled run is not a substitute.
- **Verify Candidate Required Gates** calls [Candidate platform gates](../.github/workflows/candidate-gates.yml).
  It requires Linux, macOS and Windows CI, installer and adapter controls,
  Linux offline evidence, [Dependency health](../.github/workflows/dependency-health.yml)
  for both lockfiles, [PowerShell console qualification](../.github/workflows/powershell-console.yml)
  and [Security decision contracts](../.github/workflows/security-contracts.yml).
  Windows ConPTY/PSReadLine and redirected controls are distinct; the macOS
  PTY and profile checks cannot stand in for Windows. Require all assigned
  native callers on Linux, macOS and Windows against the same accepted base,
  with three distinct upload receipts. Linux also runs the decision matrices
  and mutations. This does not certify the entire security register.
- **Release Compatibility Validation** requires the builds, archive smoke
  tests, native ARM containment, Linux runtime compatibility, npm assembly,
  Debian and RPM package checks described below.

Independently review the [artifact receipts and exclusions](ci-artifact-flow.md#candidate-evidence-and-retention)
and downloaded bytes for one source and workflow SHA, run ID and attempt.
Match the unsigned archive, executable, helper, npm pack, Debian and RPM
identities to their producers. A CLI tested in the workspace does not
identify the packaged bytes. Hold on missing, skipped or mismatched required
evidence or a failed upload. If attempts are mixed, rerun all candidate jobs,
not just the failed consumer. A dispatch, even on a tag, has no release
environment, production signing, attestation or publication authority.

### Package and CLI evidence

Match the [dependency health](../.github/workflows/dependency-health.yml)
evidence to the source under review. For each locked workspace, require
both default and all-target/all-feature checks, including the servers.
Retain the original workspace and fuzz locks from each checkout separately.

- **Historical comparison — Rust and Cargo 1.83.0.**
  Build only pristine pre-migration `main` at
  `3a1a806ce4f20f824f6dccdb0898b8f8345ad39c` with its pinned locks.
  The candidate's probe records the historical locks separately from the
  dispatch's lock-integrity evidence. Candidate builds and fresh resolutions
  are unsupported in this lane, not passes.
- **0.5.3 and later — Rust and Cargo 1.89.0.** Require the locked candidate
  workspace and fresh library and CLI checks for **both** pairs below.
  Use release Cargo **1.97.0** to produce the candidate archives, not to
  stand in for their 1.89.0 consumers. Keep the separate stable, release
  and pinned nightly fuzz checks.
- **A patch for the older 0.5.1 tree, if one is ever needed.** Require that patch's
  locked workspace and both fresh consumer pairs on **1.83.0**. Retain the
  separate 1.89.0 comparison on the supported graph. Neither the historical
  checkout nor the 1.89.0 graph can qualify the patch or waive a failed check.

For each release candidate, use these two package pairs:

- **Published:** use independently pinned crates.io `tirith-core` and
  `tirith` 0.5.0 archives and the pinned embedded CLI lock. These are not
  the signed platform executables used for runtime comparisons.
- **Packaged:** use the exact candidate's normalized `.crate` files from
  the release packager. Check the CLI against the matching checksummed
  core in an isolated registry, not the checkout, a path override or a
  same-version public core. Retain `packaged-cli.crate` and compare its
  embedded lock and both archive digests to independent expectations.

For **each** pair, require a fresh downstream library resolution and a
separate fresh CLI resolution without seeding either from an existing lock.
After it, pin `tirith-core` to 0.5.0 for the published CLI only: its caret
dependency otherwise selects a later 0.5 library with another API.
Retain their generated locks, the original CLI lock and the Cargo command
outcomes and compiler records. Check the direct core edge, registry, version,
checksum and default features against the [compiled graph](../.github/scripts/dependency-consumer.rs).
Require `tirith_core` and all three CLI binaries: `tirith`,
`tirith-threatdb-compile` and `tirith-package-approval-authority`. Preserve
both failures if both consumers fail. A successful package assembly or
`cargo check` is not an installed runtime test.

For the scoped human-output correction, retain the failing reference and
[CLI acceptance cases](implementation-plan.md#7-issue-register) for #295.
For a download piped to an interpreter, require the inert offline refusal
(exit 1), one trusted `Safer:` line before the existing `Fix:` line and
unchanged JSON schemas 3 and 4. A local pipe must not gain download guidance.
Do not count this as Windows editor or command-delivery evidence.

### Performance scope

`performance_required=true` adds independent engine time and allocation
ceilings and the full default-profile [Protected shell latency](../.github/workflows/shell-latency.yml)
comparison. A standalone latency dispatch rebuilds the development tree
for diagnostics only.

For a release, compare the candidate to the **published v0.5.0 executable**
(`474eb36e848db48df42dd3522900ebf1dfb938b3`), never a source rebuild.
Check each receipt for `baseline_kind: published-v0.5.0`, the native archive
and binary digests from the pinned, signature-verified release manifest,
and `activation: managed-init` using each binary's own private hooks.
A matching version or lockfile does not identify the shipping bytes.
Retain the report and all 36 JSONL cohorts
per lane (protected, no-hook and resource replay for each of 12 arms).
The verifier checks their digests, ordered sessions, signed database,
controls, resource accounting and recalculated ranks and noise limits.
If a release asset, observer or cohort is missing or mismatched, hold the
release and rerun the complete comparison. Do not substitute a diagnostic.

Require all four native comparisons (macOS arm64 zsh; Linux x86_64 Bash,
zsh and fish), fresh signed data, valid controls and paired no-hook startup
references. Check `runner_label` on each receipt: `tirith-latency-macos-arm64`
on macOS and `tirith-latency-linux-x64` on all three Linux lanes. The candidate
gate independently requires those labels and `TIRITH_LATENCY_DEDICATED_LINUX=true`.
Hosted Ubuntu is for smoke or standalone diagnostics only, never release evidence.

Warm p95 must improve beyond calibrated noise with no measured
regressions or missing metrics. The driver's built-in observer is Linux-only;
on macOS the installed collector supplies the counters, and without complete
macOS counters the selected gate cannot pass. Do not drop
that platform or change the scope to clear a failure. A standalone latency
dispatch, smoke run, bootstrap driver or component ceiling cannot establish
a release comparison or a general speedup.

## Feature-specific rollout playbooks

Some releases carry their own staged-enablement and back-out procedure. Work
through the playbook BEFORE the generic steps below, because a stage-0 item can
block the merge window itself.

- [Web3 and untrusted-task boundary, Stage 0](web3-task-rollout.md#stage-0-before-merge-release-owner):
  distinguish the deployed scheduled pin writer from this branch's manual,
  read-only replacement. Pause and drain the deployed writers under owner
  authority, not the independent source-health monitor. Follow the shadow
  build, Solana regression, MCP and policy checks there. Only the owner can
  authorize resumption of production publication; never blanket-enable jobs.
- [ThreatDB v2 rollout](threatdb-v2-rollout.md): the separate database-format
  playbook.
- [Time and YAML migration](#time-and-yaml-migration): mandatory for this
  Rust 1.89.0 candidate, including the rollback rehearsal.
- **Agent skill sources:** the binary ships
  [the reviewed list](../crates/tirith-core/assets/data/malicious_skill_sources.txt)
  as it is on the release commit. Read the reports named in it again before the
  tag; they are updated after publication. Add exact
  hosts, repositories and file hashes only, never a shared hosting domain or a
  name pattern. The ThreatDB job reads the same file, so hosts added later
  reach installed clients without a release. Repositories and file hashes do not,
  until the v2 database is published.

### Time and YAML migration

**Adopted on 2026-12-22 and released with 0.5.3.** This
tree requires Rust 1.89.0 and replaces `chrono` with `jiff` and `serde_yaml`
with `yaml_serde`. Both replacements change public Rust types and some
[readers](compatibility.md#time-and-yaml-migration). Complete all five checks
below on the exact release candidate. The 0.5.0 and 0.5.1 trees keep
Rust 1.83.0.

1. **Separate compiler evidence.** Require the historical comparison and
   the [package and CLI evidence](#package-and-cli-evidence).
   The candidate's native builds and fresh consumers require Rust 1.89.0.
   A standalone qualification tool tested on its own Rust 1.83.0 floor
   does not exercise the candidate workspace.
2. **Compare actual decisions.** Run `policy_migration_contract` and
   `yaml_compatibility` against both parsers. Include setup edits and undo,
   workflows, malformed documents, aliases, duplicate keys, tags, scalar
   types and bounds. Compare refusal and diagnostics, policy precedence,
   effective rules, verdict, approval and acknowledgement, not just parsing.
   Include blank legacy and nested package names and a missing nested `name`.
   Require refusal without mutation and a default `check` block (exit 1,
   `policy_path_used: "fail-closed"`) even on otherwise clean input.
3. **Exercise both directions on private, disposable copies.** Preserve the
   previous executable, rollback evidence and a consistent pre-upgrade
   snapshot before any candidate writes. Exercise the candidate on copies
   of previous-version data and the previous reader on copies of candidate
   output. Require both directions to work for every claimed rollback
   path. Require the updater to refuse a contract-1-only replacement
   when contract 2 is required, even with empty stores.
   Include policy and trust stores, rollout attachments, session history,
   audit logs and heads, receipts and replay state, and server databases.
   Check ordering, freshness, revocation and expiry immediately before,
   at and after deadlines. Compare signed bytes and verification results;
   never regenerate evidence to make a comparison pass.
4. **Record every difference for owner review.** Cover `Z`, `z`, numeric
   offsets including U+2212 minus, `T`, `t` and space separators, grouped
   and fixed fractions, pre-epoch times, UTC day changes, optional fields
   and legacy Serde-only spellings. Require `2016-12-31T23:59:60Z` and
   `9999-12-31T23:59:59Z` to remain valid grant deadlines across all three
   readers and writers. Compare exact report bytes, expiry at equality and
   the originating reader's recovery on each unchanged earlier bundle.
   Check grant creation and revocation separately from expiry: list active
   and revoked siblings, prepare and reopen a personal rollout without
   activating it, and verify a complete inventory and unchanged grant bytes.
   Compare tombstone retention immediately before, at and after 30 elapsed
   days, including a fractional leap second and a date near year 9999.
   Separately check for unsupported values in other timestamp fields.
   Stop on unsupported data or changed decisions. Require an explicit,
   owner-reviewed migration and recovery plan for affected records. Test it
   on copies with both readers. Never clamp an instant, remove an expiry or
   rewrite signed evidence. A clean new-write round trip is not sufficient.
5. **Rehearse recovery in isolation.** Restore a copy of the pre-upgrade
   snapshot with the old reader. Account for newer audit entries, revocations
   and replay decisions without losing or overwriting them. Retain both
   binaries, both sets of records and the originating client for its operation
   journal. Keep the release on hold if recovery cannot preserve decisions.
   Never automatically roll back a live installation or use a contract-1-only
   reader to recover contract-2 state. On a self-replaceable test installation,
   preview with `tirith update --rollback --dry-run --json`. This checks declared
   formats, not every stored value. Rehearse `tirith update --rollback` only
   with a compatible saved executable, matching evidence and successful
   [reader checks](compatibility.md#persisted-state-and-rollback). For managed
   test installs use the owning package manager under the same constraints.
   Reload the host and verify policy, trust and blocking behavior again.

### Platform and host evidence

[Native platform observations](../.github/workflows/native-platform-qualification.yml)
on `qualification/rust-*` are separate from candidate qualification and
installed-host evidence. On this line, require Rust 1.89.0 for the
native observation harnesses, CLI and Android link job. Keep
observations of the 0.5.1 tree on Rust 1.83.0. Hold each required host until
its own observations are available. Do not infer a pass from a cross-build,
hosted runner, private profile, emulation or another platform.

For [operator-run controls](../crates/tirith/tests/platform_qualification.rs),
obtain approval for the actual host and any mutations. Use a fresh private
`TIRITH_PLATFORM_ROOT`, the reviewed `TIRITH_PLATFORM_SOURCE_SHA` and the
absolute `TIRITH_PLATFORM_BINARY` with independently approved
`TIRITH_PLATFORM_SHA256`. Pin the applicable harnesses, shell, helpers and
prior executable separately. A digest reported by the subject is not
authorization. Select one exact ignored test at a time and require its
successful result and matching `<test>.json`. Retain sanitized observations,
not profile contents, terminal transcripts or commands.

- **Windows:** require `windows_console_and_redirected` on native x64 with
  PowerShell 7, ConPTY/PSReadLine and separate redirected controls.
  `native_powershell_profiles` and `signed_scoop_transition` exercise
  script hosts and private layouts, not installed startup. Authenticate
  the signed v0.5.0 archive and pin the extracted executable separately.
- **Installed Scoop:** `windows_installed_scoop_startup` changes the real
  profile and `current` selection. Use only an explicitly authorized,
  disposable standard account, not a filtered administrator, with no
  existing startup profiles. Preinstall the reviewed candidate and pin
  the Scoop manager and shim. Require installed startup, refusal on
  unapproved retarget or rollback, explicit repair, exact undo, restoration
  and profile cleanup. These fixture retargets do not run a package-manager
  upgrade. Verify actual installer, upgrade and rollback delivery separately
  under the [reader compatibility rules](compatibility.md#persisted-state-and-rollback).
- **Android:** the API 24 arm64 link job is not a runtime. Keep
  `android_emulator` separate from `android_device`, which needs an
  operator-selected physical arm64 device with locked, verified boot and
  pinned native test executables.
- **KDE:** `kde_kio_walk_up` requires a live affected KDE session, its
  Plasma and kio-fuse processes and a pre-provisioned isolated repository
  on the affected mount. Require stable unlisted-directory behavior and
  actual ancestor, user and organization policy decisions.

Use Python 3.11+ and a reviewed absolute executable path. The
[offline controls](../scripts/certify-platform-boundaries.py) send inert
input to the checker and use isolated configuration, not a live profile:

```bash
python3 -IB scripts/certify-platform-boundaries.py --binary "$TIRITH_BIN"
```

Retain the JSON report with the binary digest and build identity. Exit 0
covers the selected rows only. By default these are the stdin contract for
schemas 3 and 4 and refusal of malformed or unreadable named policies. Other
rows report `skipped` unless selected:

- **#261:** `--android` requires an Android runtime, the no-backend clipboard
  behavior and working stdin checks. Record device versus emulator separately.
  Cross-compilation, an emulator and a physical device are different evidence.
  The release publishes `tirith-aarch64-linux-android.tar.gz`. Its
  `android-runtime` job runs that archive in Termux's arm64 container, which
  has Android's C library but not its kernel.
- **#266:** `--kio-root "$KIO_ROOT"` requires an isolated empty view on the
  affected Linux filesystem where an unlisted policy name resolves as a
  directory. Require the user policy to remain effective. Ordinary absence
  is `unsupported`, not reproduction. Confirm the real KDE session, mount
  and repository discovery separately.
- **#272:** repeat `--hermes-root "$PLUGIN_ROOT"` for each isolated plugin
  search root. This checks for exactly one pristine reviewed provider across
  the supplied roots; it neither loads Hermes nor detects an active core gate.

For **#288**, follow the [Codex route checks](../mcp/clients/codex.md#verify-each-path-separately).
The candidate's local gateway and Claude adapter checks run neither host.
Test the installed interactive shell, native profile-free Bash and routed MCP
separately. Require one successful control and an attributable refusal with
zero probe launches or forwards. Record host, version, binary identity, route,
response category and counts, not command text. In the native trial exit 0
also covers expected fail-open observations. Check missing hooks, malformed
input/output, timeouts, managed-only settings and cross-user executable
refusal separately; a checker verdict alone proves no host denial.

### Hermes plugin cutover

The [reviewed v0.1.1 release and merged catalog entry](roadmap.md#hermes-delivery)
are separate from Tirith binary releases. For each new pairing:

1. Pipe inert input into `tirith check --json --non-interactive --shell posix`
   (no command argument). Verify the 0.5.0 contract, including the always-present
   boolean `requires_approval`; a version string alone is insufficient. Keep
   released 0.4.2 as the incompatible control and require the plugin to refuse it.
2. Run the plugin's Linux, macOS and Windows unit matrix and its real-binary
   checks against the final artifact. Validate all three hooks with the pinned
   minimum and current Hermes SDK revisions from the plugin CI. Exercise policy
   confirmation and strict warnings with no approver, and preserve unknown
   background input after overlapping calls, unanswered confirmation, timeout
   and late completion. Timing simulations qualify bookkeeping, not concurrent
   shell exploitation.
3. Compare the catalog entry, plugin source and installed bytes with the
   reviewed revision. Do not infer an installed or loaded plugin from catalog
   availability, or promise automatic migration.
4. On the chosen Hermes host, inspect whether the legacy core Tirith gate is
   actually present before enabling the external gate. Version ranges alone do
   not prove its absence. Confirm loaded hooks, capability checks, refusal and
   scoped approval with harmless input on the installed bytes.
5. Report corpus results as proposed scanner/hook decisions. Warning-only
   commands run by default; database-dependent rows require the relevant threat
   data. Neither a successful validator nor a green corpus proves that no attack
   executes.


## crates.io publish order

Publish `tirith-core` to crates.io **first**, then `tirith`. Run
`cargo package -p tirith-core --allow-dirty` and
`cargo package -p tirith --allow-dirty` locally before publishing.

Don't try to publish `tirith` while `tirith-core` on crates.io is
older than the workspace version: `cargo package -p tirith` resolves
the `tirith-core` dep from the registry (not the in-tree path) and
will fail with unresolved imports for any symbol added in the
current cycle (`agent_origin`, `ecosystem_scan`, `package_risk`, …).

The local `cargo build --workspace` succeeds anyway because the
workspace path takes precedence over the registry version for
in-tree builds. The cross-crate failure only shows up at `cargo
package` / `cargo publish` time, which is exactly the point where
publishing tirith-core first becomes a hard prerequisite.

Package and publish from a POSIX checkout (Linux or macOS; the release
workflow publishes from Ubuntu). Each crate's `LICENSE-AGPL` and `NOTICE` are
symlinks to the repository-root files, which `cargo package` stores as regular
files with the full text. A Windows checkout without symlink support turns
them into one-line path stubs, and the published crates would carry those
instead of the license. `cargo package -p <crate> --allow-dirty --list` must
list both files.

## Quick local check before tagging a release

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo package -p tirith-core --allow-dirty
cargo package -p tirith --allow-dirty   # may fail until tirith-core is published
```

## Release authority prerequisites

**Hold until an independent operator verifies effective controls.** A
ruleset name, a reviewer list or workflow YAML alone cannot protect a tag
whose creator can replace that workflow. Collect a fresh, private read-back
and independent review for the exact qualified `main` SHA:

- Require protected `main`, no bypasses and the actual required Actions
  checks passing on both the reviewed push and pull-request attempts.
  Confirm private reporting, secret scanning, push protection, Dependabot
  alerts and enabled, unpaused security updates. Record a response owner,
  alert access and noise review, credential boundaries and reviewer availability.
- Verify effective `v*` creation, update and deletion restrictions and
  match every permitted exception to the reviewed release maintainers.
  Require the `release` environment to admit **only** the `v*` tag policy,
  `can_admins_bypass: false` and one required-reviewer rule with independent
  available reviewers and literal `prevent_self_review: true`. Missing,
  false or redacted self-review protection is a hold even if names match.
- Require distinct [CodeQL](../.github/workflows/codeql.yml) Rust and Actions
  analyses on the protected `main` head. Bind each upload's `sarif_id` to
  its successful job ID, run and attempt from the original uploader result.
  Matching times or SHAs, a Tirith SARIF upload, PR results, or local
  no-upload analysis on an unprotected push or qualification branch do not
  satisfy this check.
- **Before changing branch enforcement**, independently rehearse an isolated
  checked route for each exact ThreatDB manifest, index and retirement
  commit. Require no fallback write on missing checks or a moved head,
  safe handling of partial failure and unrelated changes, and cold reads
  of both discovery surfaces after publication and rollback. Exercise the
  source watcher and its pin commit separately. The existing direct push is not this
  route. Hold incompatible changes; do not remove protections or grant a
  bot bypass. Follow [Stage 0](web3-task-rollout.md#stage-0-before-merge-release-owner)
  for any separately authorized production window.

The [offline control checker](../.github/scripts/check-release-controls.py)
describes the private snapshot, operator review and rehearsal digest. Use
the start of the review window in UTC (`YYYY-MM-DDTHH:MM:SSZ`):

```bash
python3 -B .github/scripts/check-release-controls.py "$SNAPSHOT" \
  --head "$CANDIDATE_SHA" --since "$SINCE"
```

Missing, redacted or stale evidence is a hold. A consistent snapshot does not
authenticate its inputs or authorize a release. Do not make dispatch-only jobs
required checks for events on which they never run.

Only a push of a protected `vMAJOR.MINOR.PATCH` tag triggers publication.
The tag run independently checks the default-branch tip, runs the tag-only
enforcement test, `fuzz-gate` and `dependency-gate` (advisories, licences and
sources for every shipped, fuzz and verifier lock), repeats release validation and routes
attestation and publication through the `release` environment. The tag jobs
do not consume candidate artifacts or enforce the maintainer's candidate
review. The installer
and self-updater accept the checksum signature only from the exact
`release.yml@refs/tags/<requested-tag>` OIDC identity; a valid signature from
another repository workflow or another release tag is not interchangeable.

Release versions are single-use. Before publishing, the workflow requires the
GitHub Release, both crates.io versions, all six npm versions, and all
version-specific container tags to be absent. A pre-existing version is a hard
conflict, not a successful rerun, and GitHub release assets are never replaced.
Recover a partially published release manually after comparing the published
bytes and provenance; do not delete or overwrite public artifacts to make a
workflow rerun green. Release runner labels and the Node toolchain use explicit
versions rather than moving `*-latest` or major-only selectors.

## Linux release compatibility contract

The two GNU tarballs are cross-linked with Zig against a GLIBC 2.28 ceiling.
Both shipped executables (`tirith` and
`tirith-package-approval-authority`) are scanned before packaging, and the
release workflow executes the packaged bytes on AlmaLinux 8, Amazon Linux
2023, and Rocky Linux 9. The x86_64 test runs natively; the aarch64 test runs
under a pinned QEMU/binfmt environment. A release is not compatible merely
because `tirith --version` starts: the runtime smoke also requires an exact
allow exit code, an exact block exit code, and the helper's fail-closed exit
code. GLIBC 2.28 is deliberate: Tirith and Rust's standard library reference
`memfd_create` and `statx`, so a 2.17 sysroot cannot link without an additional
raw-syscall shim. EL8 already ships GLIBC 2.28, and adding that shim would
increase release risk without expanding the supported target set.

Native aarch64 Linux uses a separate deny-all seccomp policy alongside Landlock;
the x86_64 extrasafe dependency remains architecture-specific. Each exact GNU
and musl release archive must pass the native ARM containment job, including
network/filesystem restrictions, resource limits and interruption cleanup.
For the GNU target the same job also runs the seccomp, `clone` flag policy
(including the installed production filter), ACL, breakpoint and parent-lifetime
contract tests on the native aarch64 kernel.
Missing required kernel controls still cause a pre-launch refusal. The QEMU
runtime compatibility checks cannot establish native seccomp enforcement: they
require an exit-1 refusal naming `network_raw_denied`, and any child output fails
that gate. Keep both the native containment and emulated compatibility checks.
The static musl build retains the cleanup walk's exact mount-ID proof through a
size- and offset-asserted Linux `statx` UAPI buffer because libc hides those
bindings for its default musl ABI. There is no `st_dev` fallback: an unavailable
syscall or missing mount-ID result remains a fail-closed cleanup error.

The `.deb` and `.rpm` packages must contain byte-identical copies of the
canonical x86_64 GNU tarball executables. Do not restore a distro-native RPM
rebuild: it raises the GLIBC floor and would invalidate `tirith verify-self`
for DNF installs. CI extracts both packages, compares both executables, scans
every packaged ELF, installs the packages, and repeats the runtime smoke.

Pull requests that affect release inputs and manual `workflow_dispatch` runs
execute these build/package/runtime gates without publishing. Only a pushed
protected `v*` tag on the current default-branch commit may run signing,
attestations, release upload, registry publication, or package-manager update
jobs, and each publishing job requires approval through the `release`
environment.

## Release pipeline (full sequence)

Push a `v*` tag → GitHub Actions workflow builds, compatibility-tests, then publishes to:

- GitHub Releases (signed checksums, install.sh, platform tarballs)
- crates.io (`cargo publish tirith-core` then `cargo publish tirith`)
- Homebrew (sheeki03/homebrew-tap — template sed'd from `packaging/homebrew/tirith.rb`)
- npm (6 packages — root + 5 platform, version from tag)
- Scoop (sheeki03/scoop-tirith — template sed'd from `packaging/scoop/tirith.json`)
- GHCR (x86_64 and arm64 images plus immutable version manifest; moving
  selectors advance only after version publication succeeds)
- Chocolatey (package push; availability remains pending until community
  moderation approves it)
- AUR (`PKGBUILD` and `.SRCINFO` generated from the release tag)

Homebrew core is separate from the tap publication. After the release exists,
follow [the Homebrew core update guide](homebrew-core.md) and verify the core
formula/bottles independently before describing `brew install tirith` as
serving the new version everywhere.

## Post-publication verification

- Verify the GitHub Release contains all six platform archives, the Debian
  and RPM packages, the installer, and the checksum manifest with its detached
  signature and certificate. Re-run verification against the downloaded public
  bytes, not the runner workspace. The current pipeline does not publish an
  SBOM attachment.
- Verify Debian and RPM build provenance through GitHub's artifact attestation
  service, binding the downloaded package digest to this repository's
  `release.yml`, the exact release tag, and its commit. These attestations are
  stored by GitHub, not attached as release files. npm provenance is published
  with each registry package and must be checked through that registry.
- Verify `tirith` and `tirith-core` at `<VERSION>` on crates.io and all six
  exact `<VERSION>` npm packages (the unscoped root `tirith` plus the five
  scoped `@sheeki03/tirith-*` platform packages; a scoped `@sheeki03/tirith` is
  absent by design). Test one clean and one blocked command through an installed npm
  platform wrapper.
- Verify the Homebrew tap, Scoop bucket, GHCR architecture manifest, and AUR
  package all resolve to the released checksums/digests.
- Record Chocolatey's moderation state honestly. `choco info tirith` is the
  source of truth for the approved community package; do not call the new
  version available there while it is still awaiting moderation.
- Run `tirith version --provenance`, `tirith verify-self`, and `tirith doctor`
  from representative package-manager installs and publish the final release
  notes only after those checks match the tag.
