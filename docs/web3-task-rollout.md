# Rollout and rollback: the Web3 and untrusted-task boundary

> **Use [Stage 0](#stage-0-before-merge-release-owner) for the current
> ThreatDB change window.** The feature rollout, measurements and
> [original evidence](release-evidence-web3-task-boundary.md) describe the
> 0.4.0 integration, not qualification of [published v0.5.0](https://github.com/sheeki03/tirith/releases/tag/v0.5.0)
> or a successor. See the [active decision register](implementation-plan.md#current-checkpoint)
> for open holds, [enforcement coverage](enforcement-coverage.md) and the
> [Web3 command guard](security/web3-command-guard.md) for current behavior.

This is the operator runbook for the release that adds the Web3 command guard,
the untrusted-task boundary, and the explicit audit and receipt commands. It
names who does what, what each stage must prove before the next one starts, and
exactly how to back out.

The companion documents are
[enforcement coverage](enforcement-coverage.md) for what each capability can
actually do, and [compatibility](compatibility.md) for the surface contracts.

## Roles

| Role | Owns |
|---|---|
| **Release owner** | the merge window, the ThreatDB workflow procedure, and the sign-off on this playbook |
| **Operator** | the user or org policy: whether `web3_guard` and `task_gate` are configured at all, and at what mode |
| **Repository** | may tighten. It can never authorize, name a trusted network, introduce a signer, relax an action, or loosen the task-gate mode |

## What is on by default

No new GATE becomes active, and no new configuration is required. But the Web3
detection rules are NOT gated on configuration, so an unconfigured installation
does get new findings after upgrade. A release owner must plan for that.

Measured on an installation with no policy file at all
(`"policy_path_used": null`):

| Command shape | Result |
|---|---|
| `cast send <addr> --value 1ether --rpc-url <endpoint> --keystore <path>` | **`warn`**, `web3_state_changing_command` MEDIUM |
| `cast send <addr> --unlocked --from <addr> --rpc-url <endpoint>` | **`warn`**, `web3_state_changing_command` MEDIUM |
| `forge script script/Deploy.s.sol --broadcast --rpc-url <endpoint>` | **`warn`**, `web3_state_changing_command` MEDIUM |
| `solana program deploy <path>` | **`warn`**, `web3_state_changing_command` MEDIUM |
| `anchor deploy --provider.cluster mainnet` | **`warn`**, `web3_state_changing_command` MEDIUM |
| `cast send <addr> --private-key <hex>` | `block`, `web3_signer_risk` CRITICAL plus the pre-existing `private_key_exposed` CRITICAL |
| `cast send <addr> --mnemonic "<words>"` | `block`, same pair |
| `cast send <addr> "transfer(address,uint256)" <addr> 1` (no endpoint, no signer) | `allow`, no findings |
| `cast call ...`, `solana transfer ... --keypair <path>` | `allow`, no findings |
| `npx hardhat run scripts/deploy.js --network mainnet` | `allow`, no findings |
| `forge create ...` | `allow`, no findings (no grammar arm; see the known limits) |

The practical upgrade impact is a new MEDIUM warn on the state-changing shapes
the grammar recognizes: `cast send` against an endpoint, `forge script
--broadcast`, `solana program deploy`, and `anchor deploy`. Foundry, Solana, and
Anchor users will see it on routine work, so Stage 1 below is a burn-in for that,
not a no-op. Hardhat `run` and `solana transfer` as probed do not trigger it.

`web3_signer_risk` reaches CRITICAL and blocks for raw key and mnemonic material
in argv. That is a new finding rather than a new refusal: the pre-existing
`private_key_exposed` rule already blocked those exact commands, so the change is
a clearer reason, not a newly forbidden operation.

Quieting it takes a USER or ORG policy. A repo-scoped `.tirith/policy.yaml`
cannot do it: `severity_overrides` is weakening, so it is neutralized. `tirith
check` warns on stderr that the field was ignored, `tirith policy effective`
lists `severity_overrides` under "Neutralized", and the finding stays MEDIUM at
action `warn`. In `~/.config/tirith/policy.yaml` or the org policy root, the
same override takes effect and the command returns `allow`:

```yaml
severity_overrides:
  web3_state_changing_command: low
```

Everything else in this release is genuinely inert until configured:

- `task_gate.mode` defaults to `off`, and an `off` gate does not even write an
  audit line.
- `web3_guard` defaults to no networks, no signers, no denials, and every action
  at `warn`. With no trusted networks declared, the unclassified-endpoint path
  does not fire at all.
- The seven curated `tirith policy init --template` policies mention neither
  `web3_guard` nor `task_gate`, so scaffolding a policy does not opt anyone in.
- `tirith_check_task` is absent from the default MCP `tools/list` and is refused
  by name without `TIRITH_MCP_PREVIEW=1`.
- `tirith task check`, `tirith capsule run`, `tirith browser audit`,
  `tirith pkg attest-npm`, and the four `tirith attest` subcommands never run
  implicitly. They are explicit commands with no daemon, no background monitor,
  and no scheduler.

What IS active immediately, because it is correctness rather than new authority:
ThreatDB publication correctness, byte-based content dispatch, exclusive PDF
routing, the global finding and output budgets, mandatory secret redaction,
repo-policy sanitation, and the Web3 detection findings themselves.

## Stage 0: before merge (release owner)

**Identify the deployed workflows before acting.** A branch checkout does not
change the schedules on `main`. At the reviewed upstream base
`6f406e88267e0b658eae5820fcc6a7bd73b6a6ee`, the pin watcher is still a
scheduled writer. Read back the live head, workflow definitions, enabled
states and outstanding runs; stop and reconcile any change to that baseline.

| Workflow | Trigger and authority | During the window |
|---|---|---|
| [Upstream pin watcher](https://github.com/sheeki03/tirith/blob/6f406e88267e0b658eae5820fcc6a7bd73b6a6ee/.github/workflows/threatdb-source-pins.yml) | Daily `37 2 * * *` UTC. Builds `tirith-threatdb-compile` and can push a branch and open or refresh a pin PR. | Pause the deployed writer. Never dispatch it as a read-only test or reuse an existing proposal. |
| [This branch's replacement](../.github/workflows/threatdb-source-pins.yml) | Same filename, daily `37 1 * * *` UTC or manual, `main` only. The trial job has `contents: read` and a test key. A second job with `contents: write` commits only the tested pins and `NOTICE`. See [how new source data gets in](threatdb-freshness.md#how-new-source-data-gets-in). | Pause it with the publisher: it can move `main`. A branch dispatch cannot exercise either job. |
| [Production publisher](../.github/workflows/threatdb.yml) | Daily `15 4 * * *` UTC or manual on `main`. Fetches again, signs and can change `threatdb-current` and `main`. | Pause separately. A manual run is a production write, not a dry run. |
| [Source health](../.github/workflows/threatdb-source-health.yml) | This branch defines daily `23 6 * * *` UTC and manual monitoring on `main`, read-only. | Leave monitoring in place where deployed. Neither a health report nor a new signature proves source adoption. |

1. **Obtain explicit release-owner authorization** for the named workflows,
   exact revision, operator, pause, drain and merge window. Record the prior
   states, signed generation and both discovery pointers. Have a second
   reviewer confirm them. Candidate review alone authorizes no workflow or
   settings change, merge, signer use, PR write or publication.
2. **Stop writes before draining runs.** Disable the publisher and the
   deployed write-capable watcher before the merge. Independently read back
   both disabled states. Account for every non-completed run, including
   queued and waiting runs; cancel under the approved procedure and confirm
   termination. Recheck the head, pointers and any proposal changes after
   drain. Hold on ambiguity. Keep the signed last-known-good database,
   snapshots and immutable assets available throughout.
3. **Shadow the exact compiler in isolation** with a test key, no production
   credentials and pinned live-shape snapshots. Record source revisions,
   compiler and lockfile identity, attribution, snapshot digests and per-source
   accepted, rejected, withdrawn and unresolved counts. Compare against the
   signed baseline. Test proposed pins individually and recompile the exact
   combined selection; keep accepted pins and `NOTICE` unchanged pending
   separate review. A stale head must yield no proposal.
4. **Run the `@solana/web3.js` boundary regression.** `1.95.5` clear, `1.95.6`
   malicious, `1.95.7` malicious, `1.95.8` clear. A patched version falsely
   blocked is a release stop. Verify backward compatibility loads: a
   pre-existing policy, a v1 command card, v1 and v2 databases, the frozen
   default MCP tool list and legacy receipts. Confirm PR CI needs no new
   external network.
5. **Keep the writers paused through review and any authorized merge.**
   Recheck the deployed workflow bytes and effective permissions at the new
   head. If the old scheduled writer is still deployed, leave it disabled.
   The replacement's trial job must have no write access and neither job a
   signing key or PR action. Its second job may change only the pin file and
   `NOTICE`, only after every trial passed on the current `main`. Require no
   commit for a stale or unusual proposal. Do not restore the old PR writer.
6. **Resume publication only by separate owner decision.** Require reviewed
   revisions, counts, signing configuration and an independently rehearsed
   [publication and rollback route](release-checklist.md#release-authority-prerequisites).
   This branch's direct publisher refuses protected or unknown `main`;
   do not weaken protection or exempt a bot to resume it. If the route is
   unavailable, hold. Otherwise, outside the cron window, re-enable only
   the authorized publisher and monitor one deliberate run before leaving
   it scheduled. Enabling it also restores its cron.
7. **Verify what clients receive.** Revalidate the new fetch, including
   rolling inputs, and check the higher signed sequence, format, sizes and
   hashes against both public discovery surfaces and a cold client. Record
   the new head. On drift or partial writes, pause again, retain evidence
   and [reconcile both pointers](threatdb-v2-rollout.md#phase-4-publish-and-rollback)
   before any retry. Never assume cancellation undid a write. A v1 refresh
   does not authorize v2 activation.

### Original feature scope (0.4.0)

**No new live feed and no new database format is enabled by this release.** No
Polkadot, MISP, PhishTank, ScamSniffer, or Chainabuse channel is activated, and
no ThreatDB v3 asset exists to shadow v2. What the compiler gained is
correctness on sources that were already in the workflow, the existing typosquat
input path wired through end to end, and a bounded, pinned package-version
snapshot fetched inside the same audited source transaction. Every one of those
is attributed in `NOTICE`.

## Stage 1: merge with safe defaults

Merge with everything above at its default. No gate becomes active without an
operator asking for it.

Do not skip burn-in here. As "What is on by default" records, the Web3 detection
rules are live on upgrade, so `cast send` against an endpoint, `forge script
--broadcast`, `solana program deploy`, and `anchor deploy` start returning a
MEDIUM `web3_state_changing_command` warn. Budget for that support load, and
have the user-scope `severity_overrides` snippet ready before you ship.

Confirm on the merged build:

- `tirith policy effective` on an installation with no `web3_guard` or
  `task_gate` section prints the inert defaults;
- `tirith mcp-server` advertises the frozen six-tool default list (seven on
  Unix, with `tirith_fetch_cloaking`), and not `tirith_check_task`;
- `tirith --help` lists `task`, `capsule`, and `attest`, and
  `every_command_is_categorized` passes.

## Stage 2: observation burn-in (operator)

Turn the boundary on in a recording mode and read what comes back.

```yaml
# user or org scope only
task_gate:
  mode: observe
```

**Know what observe mode actually records before you plan around it.** Only
an assessment that `BoundaryAssessment::is_recordable()` accepts is written,
and only these boundaries have a production writer:

- `gateway_forward`: the MCP gateway (`write_task_boundary_audit` in
  `crates/tirith/src/cli/gateway.rs`).
- `fetch_cloaking`: the MCP `tirith_fetch_cloaking` tool (the dispatcher's
  audit callback) and `tirith fetch`, through `cloaking::check_with_audit`.
- `remote_script_run`: `tirith run`, `tirith fetch --save`, the `tirith install`
  remote-URL path, command cards and the core runner, through
  `audit::log_task_boundary_assessment`.
- `package_manager_network` and `package_manager_execution`: the local
  `tirith install` authorization, through the same writer.
- `verify_self` and `self_update`: `tirith verify-self`, `tirith update` (not
  `--dry-run`, which records nothing) and the dashboard's ThreatDB refresh,
  through the same writer.

`config_write` and `capsule_preset_run` evaluate the gate but write no
assessment record. Running `tirith policy init` under `mode: observe` creates no
audit file anywhere. (`package_approval`, `package_resolve` and
`package_install_preparation` are retained wire tokens with no call site:
`pkg approve` and `pkg install` refuse.)

The records that do exist land in the standard audit chain, so read them with
`tirith audit` (and note `TIRITH_LOG=0` disables that chain entirely). For
`config_write` and `capsule_preset_run` there is nothing to read, so plan the
burn-in around the recording boundaries, or instrument those two outside
tirith. Adding records there is a behaviour change and therefore a future slice.

Optionally declare `web3_guard` networks and signers so the endpoint and signer
rules have something to compare against. Leave every `action_*` at `warn`.

Collect only privacy-safe aggregates: rule id, version, and action; the source
TRUST CLASS rather than source content; the secret TYPE, never a value, hash, or
prefix; the sink class; the Web3 tool, operation, and production or test class;
capability requested, allowed, and denied with a reason code; whether the parser
was complete; boundary requested versus achieved; the tier reached and elapsed
time; whether an evidence or work budget was hit; and the ThreatDB per-source
counters with the pinned revision.

Do not record wallet addresses, signer identifiers, mnemonics or their hashes,
raw RPC paths or credentials, raw commands, raw wallet or browser paths, task
bodies or source content, browser cookies, storage, or preferences, or build
source text. The redaction contract already keeps these out of tirith's own
surfaces; an aggregation pipeline built on top must not reintroduce them.

### Promotion gate: observe to enforce

Do not promote until all of these hold:

- no verified secret material in any output or persistent artifact;
- no false production-policy block in the reviewed corpus or in real use;
- no material wallet-path false-positive cluster;
- the incomplete rate is understood per tool and per boundary. The seven
  recording boundaries (Stage 2) can supply this from records; for
  `config_write` and `capsule_preset_run` it has to come from
  `tirith task check` against representative commands, or from your own
  instrumentation;
- CLI, MCP, and gateway decisions agree;
- hot-path budgets are met;
- every enforcing backend reports its required controls achieved;
- the operator has actually configured trusted networks, signers, and RPC
  matchers wherever production enforcement is wanted. An enforcing gate over an
  empty policy is not a security posture. Command-card keys belong on this list
  only if you set `require_command_card`: the engine then accepts a signed Web3
  card only from a key listed in `command_card_key_ids`, and an operation whose
  card cannot be approved blocks (see Stage 3, step 5).

## Stage 3: owned-boundary enforcement (operator)

Enable in this order, one step at a time, with burn-in between:

1. raw signer material and secret exfiltration stay enforced (they already are,
   through the existing block-level findings);
2. gateway config, persistence, and package effects;
3. the package and install boundary;
4. the run and capsule boundary, where the backend reports achieved
   containment;
5. production Web3 network, signer and destination requirements. Required
   exact command cards are enforced, but executable identity and artifact
   execution rechecks can make approval unavailable. Review the
   [current limits](security/web3-command-guard.md#command-cards-for-web3-operations)
   before requiring a card; a required but unavailable approval blocks;
6. the precise CI artifact-poisoning finding as a merge or release policy
   signal, if wanted.

```yaml
task_gate:
  mode: enforce
  effects_denied_for_untrusted_sources: [policy_change, package_install]
  action_incomplete_analysis: warn   # see the two notes below
```

**`action_incomplete_analysis: block` is narrower than it sounds, in both
directions.** Effect inference models the Web3 shell grammar and nothing else,
so nearly every ordinary SHELL command is incomplete. But the action only
applies when the assessment is incomplete
(`outcome_for` in `crates/tirith-core/src/task_boundary.rs`), and config-write
envelopes and the cloaking probe envelope always assess as complete (the
`ProposedAction::ConfigWrite` arm of `infer_effects_detailed_with_context` in
`crates/tirith-core/src/task.rs`; the probe envelope has no action). So `block`
refuses unmodelled shell at five boundaries (`capsule_preset_run`,
`gateway_forward`, `remote_script_run` covering both `tirith run <url>` and
`tirith install url <URL>`, `package_manager_network`, and
`package_manager_execution`), also refuses the narrative actions that
`gateway_forward` (unmodelled MCP tool calls), `verify_self` and `self_update`
(operations that name no destination file) submit, and changes nothing at config
writes or `fetch_cloaking`. `pkg approve` and `pkg install` refuse before any
boundary. That is a real
protection with a real cost, not a setting that breaks everything. Start at
`warn`, measure your own incomplete rate on the five shell boundaries, and
decide.

**`effects_denied_for_untrusted_sources` denies the effect unconditionally.**
The name suggests it discriminates by origin; at these boundaries it cannot.
`SourceKind::is_trusted` (`crates/tirith-core/src/task.rs`) returns `false`
for every kind, and every owned boundary passes `IngressAdapter::Unattributed`
or, for `verify_self` and `self_update`, `IngressAdapter::OperatorIngest` with
an `unknown` source, so the effect is filtered out on every call,
including the operator's own typed commands. With the snippet above,
`tirith policy init` refuses with "task gate refused this configuration write".
Under `mode: observe` it is allowed, so the mode is the only variable. Enable it deliberately, knowing it turns off those
commands for everyone on the host.

## Rollback

### Code and policy

- A trusted user or org policy reduces `task_gate.mode` from `enforce` to
  `observe` or `off`, and lowers any `web3_guard` action, at any time. A
  repository policy cannot.
- **Disabling enforcement never disables redaction, output caps, content
  dispatch, or feed correctness.** Those are not gated on any mode.
- Preview MCP advertisement is withdrawn by unsetting `TIRITH_MCP_PREVIEW`. The
  existing tool set is untouched.
- The explicit browser, npm, and receipt commands can be withheld from templates
  and internal documentation while receipt VERIFICATION continues to work on
  disk. Verification is read-only and does not depend on creation being enabled.
- Legacy policy parsing remains available. Tirith does not auto-write a
  schema-upgraded policy, so a binary rollback does not strand a user who never
  enabled the features.

### ThreatDB

- Retain the C01 correctness commit during any feature rollback. It is a
  publication-correctness fix, not part of the Web3 boundary.
- **Never repoint clients at a lower signed sequence.** Correct a bad source by
  publishing a NEW higher-sequence signed database that omits or withdraws the
  bad claim.
- Keep the last-known-good source snapshots and the immutable artifacts.
- Publication is already blocked when source counts collapse or explode, or when
  the Solana canary changes unexpectedly.
- There is no v3 asset to shadow v2 in this release.

### Receipts and preview surfaces

- Receipt verification stays read-only even when receipt creation is disabled.
- An unsupported newer receipt schema fails explicitly rather than being
  half-read.
- **Remove no user evidence during rollback.** Receipts already written are the
  operator's.
- The browser, npm, and attest commands have no background monitor or daemon to
  unwind.
- Untrusted-project ephemeral roots are cleaned or retained under the existing
  recoverable-failure policy, and the receipt reports which, with the location
  stated safely.

### Revert granularity

The stack is one commit per slice on purpose, so emergency response can retain
ThreatDB correctness, retain output safety, retain redaction, revert Web3
enforcement without removing Web3 detection, revert the task adapters without
removing the task diagnostics, disable one receipt or audit workstream
independently, and revert a documentation claim together with the feature commit
it describes. Do not squash before the security review and release window.

## Rollback triggers

Reduce enforcement or stop the release immediately on any of these:

- verified secret material in any output or persistent artifact;
- a production state-changing command incorrectly allowed under a complete
  trusted policy;
- a patched package falsely blocked, `@solana/web3.js@1.95.8` especially;
- a feed source-count collapse or explosion, or parser and schema drift;
- an MCP, CLI, or gateway decision divergence;
- a repository policy shown to enlarge authority;
- provenance receipt forgery, replay, or binding bypass;
- the capsule preset executing when a required control is unavailable;
- Tier-1 p95 over 2 ms, or a material hot-path regression;
- unbounded PDF, output, receipt, browser, or build resource behaviour;
- the browser audit reading prohibited private data;
- an SSRF, cross-origin, or private-network escape in deployment verification.

## See also

- [Enforcement coverage](enforcement-coverage.md)
- [Compatibility](compatibility.md)
- [Release checklist](release-checklist.md)
- [ThreatDB v2 rollout](threatdb-v2-rollout.md), the separate database-format playbook
