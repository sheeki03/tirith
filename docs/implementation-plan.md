# Tirith implementation plan and decision register

**2026-12-26 · version decision.** The owner named the next release **0.5.3** and approved publishing it after that day's ThreatDB run was checked. Where this register says *next minor line*, *next minor release* or *Rust 1.89 line*, it means the tree that is released as 0.5.3; where it says that 0.5.x keeps Rust 1.83, that holds for 0.5.0 and 0.5.1. The rule that a breaking library change needs a new minor number stays for later releases. [Its consequences for Rust callers](compatibility.md#compatibility-changes-in-053) are documented, and the published `tirith` crate now names its exact library version. The dated records below are unchanged.

**2026-12-27 · version decision.** The owner named the following release **0.5.4** and asked for it after the dashboard and the first setup show the new features. It also changes the library interface, so it is the second exception to that rule. **0.5.5** followed on the same day; it changes no library interface.

**Start with the [current state](#current-state).** It says what is released and what is left. The [32-item queue](#10-execution-order-and-working-procedure) holds the requirement and the state of each item. Everything under [handoff pause](#handoff-pause) and the [checkpoint of 23 December](#current-checkpoint) is the record of the work before 0.5.1 and is kept as it was written. This register grants no authority to push, merge, change settings, sign, tag or publish.

**Decision:** Rust owns the runtime and the required verification work. All 21 [security invariants](#required-invariant-register) are required. Kani is an optional additional verifier, never a prerequisite for a normal build or an interactive check.

This is the decision register for the 12 areas below, not the [published roadmap](roadmap.md), a vulnerability count or a replacement for the [release checklist](release-checklist.md).

## Current state

**2026-12-27 UTC.** Signed [v0.5.5](https://github.com/sheeki03/tirith/releases/tag/v0.5.5) is the current release. It followed [v0.5.4](release-notes-0.5.4.md) of the same day, [v0.5.3](release-notes-0.5.3.md) of 26 December, source `de3b4515`, [v0.5.1](release-notes-0.5.1.md) of 25 December and [v0.5.0](release-notes-0.5.0.md) of 2 November; there is no 0.5.2.

### What is done

| Work | Where | Released |
|---|---|---|
| Rust 1.89, dependency updates without exceptions, verified shell receipts (22–25) | #305 | 0.5.3 |
| Agent skill protection, with the option to refuse every install (32) | #305 | 0.5.3 |
| One Tirith start for an allowed command, a lazy threat database and optional waiting for the drive (11–13) | #306 | 0.5.3 |
| Reports #295 and #303 (10 and half of 18) | #308–#310 | 0.5.1 |
| Reports #288 and #293 (09, 15, 16) | #305 | 0.5.3 |
| Hooks for every shell tool of Claude Code, VS Code and Copilot CLI (20) | #311 | 0.5.1 |
| More ways to write a dangerous command | #321 | 0.5.3 |
| Ctrl-V in fish | #322 | 0.5.3 |
| New threat data pins, a publisher that proves its own token, and daily builds that pass again (04–06) | #306, #324 | With the database, for every version |
| 43 npm packages no longer blocked in every version | #325 | With the database, for every version |
| Tested source updates adopted every night, without a person | #326 | Does not need a release |
| Four more threat sources | #327 | Incident hosts with the database, for every version; the other three in 0.5.4 |
| Package lookups that need more than 500 ms finish in the background, and the next check uses the answer (#289, row 17). The limit for a command did not change | #328 | 0.5.4 |
| `tirith install --online` and `tirith ecosystem scan --online` ask OSV about known vulnerabilities. In 0.5.3 they never did | #330 | 0.5.4 |
| Packages are checked in more install commands, among them `python -m pip`, `uv add`, `uvx`, `pipx` and `poetry add` | #330 | 0.5.4 |
| Fewer false alarms for everyday commands, and more dangerous ones caught, now also in Git Bash on Windows. Both kinds are pinned in [`command_forms.jsonl`](../tests/fixtures/command_forms.jsonl) | #329 | 0.5.4 |
| The first setup and the [dashboard](dashboard.md) show every terminal, agent, setting and missing step, and say so when a shell refuses or only warns (20) | #331 | 0.5.4 |
| `exec zsh` and `exec fish` keep full protection, and an upgrade with open terminals no longer turns blocking off in Bash (14, #281) | #333 | 0.5.5 |
| [Android](android-termux.md): Tirith protects the shells in Termux, and releases get a download for arm64 (#261) | #334 | 0.5.5 |

### What is left

**Needs the owner**

| Item | Rows | Why |
|---|---|---|
| A second person who approves releases, or a written exception | 29 | `v*` tags are protected. The release environment has one reviewer, who can also approve their own release. |
| Independent acceptance of the 26 pending contract rows | 26, 27, 30 | The person who wrote the work cannot accept it. The review package is ready and unsent. |
| A dedicated Mac and a dedicated Linux machine, and the version to compare with | 03, 11–13, 21 | No speed claim without them. The harness still compares with 0.5.0. |
| A live VS Code window and a live Kiro session | 20 | Both need a signed-in account. |
| The date for turning on the v2 threat feed | 28 | Built and off. |

**Needs somebody else's machine or answer**

- #294 and #296 are fixed and closed. Nobody has confirmed them on the reporters' Windows installations, with Scoop and a later version, yet (08, 18).
- #261: a physical Android device; [an emulator runs in CI](../.github/workflows/android.yml). #266, closed: a KDE desktop with the affected file system.

**Can be done without a decision**

- Move the npm packages to trusted publishing before the current token ends, and the release jobs from Ubuntu 22.04 to 24.04 before GitHub removes the older image on 17 April 2027.
- Watch the first scheduled dependency check on 30 December. The first unattended night of source adoption, 27 December, passed.
- Show PowerShell messages in colour and without garbled characters in a console that does not use UTF-8 (#301, still open).
- Send audit uploads and webhook alerts from a background process, as package lookups now are.
- `exec` from Bash leaves the new shell in its older mode until a new terminal is opened. The reviewed contract INV-19 (`shell_registration`) requires this; a change needs an independently reviewed baseline first (14, #281).
- Compare a package with its repository in `tirith install` and the project scan too, not only in `tirith package risk`.
- Let the production label cover an account that a Terraform, OpenTofu or Pulumi command chooses itself, as in `AWS_PROFILE=prod terraform destroy`. Until then Tirith reads the account that is active in the terminal.
- Check the hooks of every coding agent in the real program after a setup, above all Cursor, whose project hook never started before 0.5.4 (20).
- Let `tirith setup claude-code` follow `CLAUDE_CONFIG_DIR`. Tirith says so today and does not write there.
- Full version ranges for Go modules (04), and a review of blocked packages below 5,000 downloads a month.
- A publishing route that works with a protected `main` (29).
- Tests of the state migration on Linux, Windows and team servers (31).

## Handoff pause

*History, written before 0.5.1. The [current state](#current-state) replaces it.*

**2026-12-22 UTC.** The owner resumed local implementation, and on 2026-12-23 approved the [local steps](#next-steps-and-owner-decisions) and a push. The three paused lanes are finished and committed locally; see the [local attempt](#local-attempt-after-the-pause). Two larger pieces followed: the [next minor line](#next-minor-branch) on Rust 1.89, with corrections from an adversarial review, and [agent skill protection](#12-agent-skill-protection). Release, publication, repository administration and external review distribution remain held. The next person should treat this file as the working register, not as a release candidate or an invitation to merge outside proposals.

### Start here

1. Read this [handoff](#handoff-pause), the [checkpoint](#current-checkpoint) and the [queue](#10-execution-order-and-working-procedure).
2. Identify the subject before reading any result. The last hosted observations are `2ad6e2a5a94312fe0d37d9b890d6896cbf389084` on Rust 1.83 and `2af0abb5475c9c65010c252e6c348d045531b92b` on Rust 1.89, the [fourteenth hosted attempt](#fourteenth-hosted-attempt). The [fifteenth](#fifteenth-hosted-attempt) had two failures in tests. The last local subjects are `8dcc998bfabe3090983ecdf207108f55d003ee18` on Rust 1.83, `7051e317ef422e4ae7e080442f16cb8eda7358f5` on the [next-minor branch](#next-minor-branch) and the tip of `owner/skill-protection-7051e317` with [skill protection](#12-agent-skill-protection). None is a shipping artifact.
3. The checkout currently on `release/v0.4.1` is historical. Do not use it as the development subject, and do not transfer its tests to 0.5 work.
4. Keep dirty local work separate from frozen evidence. Uncommitted files are not a candidate SHA.

### Subjects that must stay distinct

| Subject | Identity | What it is |
|---|---|---|
| Shipping | Signed [v0.5.0](https://github.com/sheeki03/tirith/releases/tag/v0.5.0), source `474eb36e848db48df42dd3522900ebf1dfb938b3` | The only published reference. |
| Reviewed upstream | `main` at `ff8ede81938ec2550e8db4e5ce5675ea02531571` | Baseline for new work. On 2026-12-23 `main` was two commits ahead, at `adbb5a689104a0339cc056d87bd86a77f68cccab`. Both change only `threatdb-manifest.json`, and the local branches merge with it without a conflict. Re-fetch before treating it as current. |
| Main-based integration | `owner/next-ff8ede8193`, tested at `8dcc998bfabe3090983ecdf207108f55d003ee18` | Local owner work. Later commits change documentation, the detached [evidence verifier's](../tools/qualification/rust/Cargo.toml) lock and its CI check, not the product workspace. Not hosted. |
| Last hosted observation | `qualification/observe-69dd51042d` at `2ad6e2a5a94312fe0d37d9b890d6896cbf389084` | [Tenth branch attempt](#tenth-hosted-attempt). Frozen. Release held. |
| Isolated Go/OpenSSF trial | `trial/registry-183-13fd94d610` at `07c4b32215c76ccaabb7f77e9af4dbd50d9f8d45` | Review-only reader and archive work. Local commit, not hosted. Not a client database. |
| Separate #295 patch | Five-file correction from `6f406e88` | Local 31 checks only. Not CI-08 admission. |
| Next minor line | `owner/next-189-d859c55c`, tested at `7051e317ef422e4ae7e080442f16cb8eda7358f5` | Local owner work on Rust 1.89, from `d859c55c`. Contains the floor change, the review corrections and the adapter fixes. Not hosted on its own, only with skill protection on top in the [twelfth hosted attempt](#twelfth-hosted-attempt). |
| Agent skill protection | `owner/skill-protection-7051e317` | On top of the next minor line: five fixes from its [second review](#second-review-of-the-next-minor-line) and [five feature commits](#12-agent-skill-protection). They replace the single local commit `e0e31f0e`, which was never pushed. All 27 jobs passed in the [twelfth hosted attempt](#twelfth-hosted-attempt). |
| Speed work | `owner/latency-b6d15a24` | On top of skill protection. [Six changes and one correction](#speed-work-on-the-next-minor-line) to the time per command, tested at `880b829f`, then [later work](#work-after-the-speed-commits), tested at `80c1d9b2`. Pushed on 2026-12-24. With four corrections it passed all 27 jobs in the [fourteenth hosted attempt](#fourteenth-hosted-attempt). |
| Fix for #303 | `owner/folder-lockout-2af0abb5` | On top of the speed work. Its first form is the subject of the [fifteenth hosted attempt](#fifteenth-hosted-attempt). |
| Isolated Rust 1.89 proposal | `a524f5c9..a7a72ff5` | Source of the new graph. Superseded by the next minor line. |

### Frozen evidence already collected

These results bind only their named subject. Do not move them onto a later dirty tree.

| Evidence | Result | Limit |
|---|---|---|
| [Tenth branch matrix](https://github.com/sheeki03/tirith/actions/runs/50907899696) | 26 of 27 jobs passed. All three workspaces and both Windows console jobs passed. | [Cargo Deny](https://github.com/sheeki03/tirith/actions/runs/50907899696/job/157144751485) failed on advisories. Do not add exceptions. |
| Hosted uploads | All 23 retained uploads matched run, size and digest. One was an opaque Docker build record. | Integrity is not a pass for the failed job. |
| Hosted native controls | Linux 548 CLI tests; Linux/macOS/Windows callers 243/242/168; both Windows console runs; native ARM 16+16. | Bootstrap caller indexes remain `incomplete`. Android linked without a device run. |
| Local independent replay on `2ad6e2a5` | Fresh uninstrumented run: 316 decisions, four killed mutants, 242 callers. | The first local attempt stayed `inconclusive` because the timeout mutant launch was not established. The later pass does not explain that failure. |
| Private review package | 126 contract rows, 26 still pending, 684 historical mappings. | Unsent. External handoff is not authorized. |
| Workspace tests | Branch and main-based trees each passed 10,530 top-level tests, 83 ignored, before the pause. | Those counts predate the three lanes. The [local attempt](#local-attempt-after-the-pause) has its own result, with failures. |

### Lanes finished after the pause

The receipt, publication and archive lanes each had one independent review and one round of corrections. The dependency lane was first reviewed later, with the [next-minor branch](#next-minor-branch). No review record is retained for these four lanes. None is hosted. The [handoff before these commits](#execution-record) stays in history.

| Lane | Commit | Established locally | Not established |
|---|---|---|---|
| Receipt metadata | `150dfc1d` | A validation makes two anchor descriptor queries instead of four. Path, lock, process, size and durable-write checks remain. A locked anchor whose length changes during the read is now refused; the unlocked status query does not use that check. | No latency result. The test counter sees identity checks, not every raw metadata call, so it does not measure the earlier 20 queries. |
| Publication rehearsal | `800398f8` | A **test-only** subclass of the real publisher calls the [offline verifier](../.github/scripts/checked-publication.rs). Four phases on a disposable file remote refused 52 faulty attempts with no write, then published and rolled back. | The live publisher and its workflow do not call the verifier. The rehearsal used an unprotected `main`, because the publisher refuses a protected one before it reaches this gate. Receipts and the cold client are synthetic. Branch enforcement stays held. |
| Dependencies | `8dcc998b` | Four advisories cleared in both locks on the 1.83 graph. | The advisory gate still fails; see [the current result](#6-dependency-and-toolchain-track). No 1.89 build used the new lock. |
| OpenSSF archive | `3c8524f3`, then `07c4b322` on the trial | The compiler builds and replays a review-only archive offline. Two builds gave the same digest. An independent reader matched it. | `missing_trial_proofs` and no production projection. Pins are unchanged. Ordinary v1 and v2 output was compared on a sample only; see [DB-01/02](#4-threatdb-recovery). |

### What is done, and what is not

Done enough to hand over, not enough to release:

- Rust remains the runtime and the required verification method. Kani is optional.
- The tenth hosted observation is recorded, including the Cargo Deny failure and the inconclusive first local mutation launch.
- Independent local replay of the frozen observation commit passed the selected decision, mutation and caller controls.
- The three lanes left at the pause are finished, reviewed and committed locally. The [local attempt](#local-attempt-after-the-pause) records their failures too.
- The [next minor line](#next-minor-branch) passes the advisory gate on all three locks with no exception. Its workspace tests ran on macOS and Linux ARM64, with failures that are listed there.
- The next minor line with skill protection passed all 27 jobs in the [twelfth hosted attempt](#twelfth-hosted-attempt).
- All three ThreatDB sources pass [test-key trials](#4-threatdb-recovery), alone and combined.
- [Agent skill protection](#12-agent-skill-protection) is built and was reviewed twice, by different reviewers. Every reported problem is corrected or listed as a limit.
- The private review brief exists and stays unsent.
- The [speed work](#speed-work-on-the-next-minor-line) of 2026-12-23 made ordinary commands much faster in local measurements. No qualified speedup exists, because the full cohorts on dedicated machines are missing.
- [Later work on the same branch](#work-after-the-speed-commits) starts Tirith once in Bash too, adopts the reviewed ThreatDB pins, adds a macOS resource collector and tests two agent hooks in the real Copilot program. It passed all 27 jobs in the [fourteenth hosted attempt](#fourteenth-hosted-attempt).

Still open, and still blocking a successor release:

- The same hosted result on the exact release candidate. The [fourteenth hosted attempt](#fourteenth-hosted-attempt) passed on a branch. Android has no device run.
- Publication of the new ThreatDB pins. They are [adopted on the speed branch](#4-threatdb-recovery); `main` and the published database still use the old ones.
- Checked publication and rollback before any branch-protection change.
- Independently accepted inventory on prior `main`. All 26 pending contract rows stay pending.
- Installed Scoop, physical Android, affected KDE/KIO, and native Windows editing confirmation.
- Dedicated full timing cohorts with resource observations, including macOS. The [collector](release-checklist.md#performance-scope) exists; the machines do not.
- Confidential dispositions. They stay outside this file.

### Next steps and owner decisions

**2026-12-23 UTC.** The owner approved the local steps, and a push in separate commits.

| Local step | State |
|---|---|
| 1. Two small corrections | Done. The Linux test sets `SHELL` (`55b00ef5`). Four commands on the OpenSSF trial refuse unrelated options before the subcommand (`07c4b322`). |
| 2. Full-size archive runs | Done on `07c4b322`; see [DB-01/02](#4-threatdb-recovery). |
| 3. Full contract replay with PowerShell | Done on `21b94eae`: 316 decisions, four killed mutants and all 242 callers, none skipped. The first attempt was `inconclusive`, because the mutation runner did not copy the new list of skill sources; that commit corrects it. |
| 4. [`scripts/check.sh`](../scripts/check.sh) from start to finish | Done on `21b94eae`. All checks passed. |
| 5. Fresh library and CLI consumers on Rust 1.89, packaged by 1.97.0 | Done on `21b94eae`. The published and the packaged pair both built, and the repository's locks did not change. |
| 6. Checksums for the retained logs of `7051e317` | Done, and for the logs of these runs. |
| 7. A new reviewer for the final difference | Done, in two parts: [the next minor line](#second-review-of-the-next-minor-line) and [skill protection](#second-independent-review). |

**Only the owner can decide:**

| Decision | Recommendation and reason |
|---|---|
| Push of the [speed work](#speed-work-on-the-next-minor-line) and [what followed](#work-after-the-speed-commits) | Approved on 2026-12-24, in separate commits, for the hosted checks of Windows, Linux x86_64 and Android. Done: [all 27 jobs passed](#fourteenth-hosted-attempt) at the second attempt. |
| Pull requests of the owner for this work | Approved on 2026-12-24. #305 has skill protection, #306 the speed work, and a third the fix for #303. They wait for 0.5.1, a patch release on Rust 1.83. |
| Release on Rust 1.89 | Decided on 2026-12-26: released as **0.5.3**, after 0.5.1. The [reasons](#6-dependency-and-toolchain-track) for the compiler are recorded. The recommendation was a new minor number. |
| Exception for RUSTSEC-2026-0491 | Do not extend it. It is valid up to and including **2026-12-26** and exists only on the Rust 1.83 integration branch. The next minor line does not need it. |
| New ThreatDB pins | Approved on 2026-12-23 and [adopted on the speed branch](#4-threatdb-recovery). They reach users only with a merge of this branch, because the OpenSSF pin needs its compiler. |
| The 26 pending contract rows | They need independent acceptance on `main`. |
| Repository rules | Protect `v*` tags. Do not protect `main` yet: the publisher refuses a protected `main`, so the daily ThreatDB job would stop. |
| Confidential dispositions, merge and release | Held. |

### Rules for the next owner

- Do not merge, cherry-pick or restyle open external proposals. Reimplement any useful requirement independently.
- Do not push, tag, publish, change repository settings, adopt source pins, or send the private brief without explicit owner authorization.
- Do not treat a local pass, a bootstrap inventory, or a dirty tree as qualification.
- Finish or reject one lane before starting the next, then collect new evidence on the resulting commit. Do not reuse the tenth-attempt receipts.

## Select the comparison subjects

| Subject | Identity and permitted use |
|---|---|
| Shipping behavior | **0.5.5 is the current release; the comparisons in this file were made with 0.5.0, and the owner still has to choose the next reference.** Signed [v0.5.0](https://github.com/sheeki03/tirith/releases/tag/v0.5.0), source `474eb36e848db48df42dd3522900ebf1dfb938b3`. Use the verified archive, executable and its own hooks, not a source rebuild or a matching version string. Older releases are historical inputs only. |
| Upstream source | Reviewed `main` at [`ff8ede81938ec2550e8db4e5ce5675ea02531571`](https://github.com/sheeki03/tirith/commit/ff8ede81938ec2550e8db4e5ce5675ea02531571). Only `threatdb-manifest.json` changed from the [branch base](https://github.com/sheeki03/tirith/commit/6f406e88267e0b658eae5820fcc6a7bd73b6a6ee). The [signed generation](#4-threatdb-recovery) was verified separately. Do not transfer branch evidence to a different commit. |
| Technical comparisons | Keep the separate #295 patch, the integrated Rust 1.83 changes, the earlier Rust 1.89 trial and the [next minor line](#next-minor-branch) distinct. None is a shipping artifact or an approved inventory base. If the exact source is unavailable, record that gap; do not substitute another revision. |
| Qualification | Pin the exact candidate and workflow revision, an [independently reviewed ancestor](#verification-levels-and-independent-inventory), and the toolchain, locks, harnesses and artifacts used. Do not transfer results between subjects. |

**Release identities.** Follow [release verification](../SECURITY.md#release-verification) with the exact tag `v0.5.0`. The signed file is `checksums.txt` (SHA-256 `2f964d7e315b4d6f848bfcf548b423dc33c312390b15cf513a4dd455a63997bd`). Its entry for `release-compatibility.json` is SHA-256 `23c1d44411e32c0cabb4107743e509af2c64981779b1854e099e953fb472c9d6`. Check the archive against the signed list and the extracted executable against the corresponding compatibility record. Neither metadata digest identifies an executable. Keep [unsigned candidate identities](ci-artifact-flow.md#candidate-evidence-and-retention) separate.

For an authorized baseline refresh, run the following in Bash from the repository root. This fetches the default branch without switching, merging or cleaning the current worktree.

```bash
(
  set -eu
  git fetch --no-tags origin main
  base=$(git rev-parse 'FETCH_HEAD^{commit}')
  live=$(gh api repos/sheeki03/tirith/commits/main --jq .sha)
  test "$base" = "$live" || { echo 'Main moved; refresh the baseline' >&2; exit 1; }
  printf 'Source: %s\n' "$base"
  gh api repos/sheeki03/tirith/releases/latest --jq .tag_name
)
```

If the full SHA or tag differs from the reviewed pair, stop and reconcile the delta. Use clean, separate checkouts for the reference, driver and candidate. Isolate outputs, fixtures and evidence. Do not run builds or competing benchmarks on a timing host.

### Qualification responsibilities

| Workstream | Queue ownership | Handoff and stop condition |
|---|---|---|
| A · Runtime latency and profiling · P0 | 03, 11–12, 17 | Attribute startup, helpers, detection and provider work separately. Pair the uninstrumented binary with its own hooks; reject cohorts missing enforcement, audit or resource observations. |
| B · Receipt durability, recovery and concurrency · P0 | 13–14 | Exercise contention, clocks, interruption and replay across preparation, consumption and ACK. Compare actual delivery with stored evidence. Never drop a durable write or reuse permission. |
| C · Rust invariants and independent verification · P0 | 26–27 | Own independent expectations, Rust controls and the evidence checker. Give D the required observations; keep the original inventory fixed and unqualified claims pending. |
| D · CI, Windows and platform qualification · P0 | 01–02, 08, 18, 20, 29 | Own workflow integration, native platform and installer evidence. Reject a skipped producer, wrong host or missing upload. A cross-build cannot qualify an installed host. |
| E · ThreatDB recovery and freshness · P1 | 04–06, 28 | Isolate each source and recompile the exact combination with a test key. Report source and publication health separately. No changes to accepted pins, attribution or production pointers. |
| F · Dependency migration and compatibility · P1 | 22–25 | Compare locked and fresh consumers, both dependency graphs and actual readers. Keep the 1.89 line separate from the 1.83 maintenance graph. |

**M · Maintainer** owns 07, 09–10, 15–16, 19, 21 and 30–31, compatibility decisions and integration. Assign one owner per shared primitive. Route urgent corrections independently of performance and feed changes. Compare optimizations only after the affected durability and invariant controls pass. A trial cannot change the supported graph.

**Evidence handoff.** Preserve native evidence in its original format. Index one record per expected check: `item_id`, `case_id`, `source_sha`, `platform`, `mode`, `status`, `evidence_digest`, `evidence_location` and `reason`. Use the [CI status vocabulary](#9-ci-and-release-evidence), not a boolean. Bind each record to its inventory version, toolchain, binary, harness and run/attempt where applicable. A missing artifact gets `missing_evidence` and no invented digest. Reject wrong identities, duplicate keys and missing required rows.

## Current checkpoint

*History, written before 0.5.1. The [current state](#current-state) replaces it.*

**2026-12-23 UTC · pushed branch passed all 27 hosted jobs · release held.** Signed **v0.5.0** remains the shipping reference. The [tenth branch attempt](#tenth-hosted-attempt) passed 26 of 27 jobs, including all three workspaces and both Windows console jobs. Cargo Deny failed. The [main-based integration](#receipt-and-installation-diagnostic), the observation branch and the [five-file #295 correction](#1-release-strategy) are distinct, unshipped subjects. The three lanes left after that observation are committed locally and have only the [local attempt](#local-attempt-after-the-pause). The next minor line and [skill protection](#12-agent-skill-protection) have their own [local results](#results-after-the-second-review--2026-12-23-utc) and passed all 27 jobs in the [twelfth hosted attempt](#twelfth-hosted-attempt). **The 0.5.x line keeps Rust 1.83.** The [next-minor branch](#next-minor-branch) requires 1.89.

Independent technical reviewers examined all 26 outstanding v4 records, discussed the missing evidence and accepted **only the bounded findings**. [All 26 remain formally pending](#verification-levels-and-independent-inventory). This is not acceptance of an inventory on prior `main`. Bootstrap cannot qualify a release.

| Workstream | What the staged evidence establishes | What still blocks qualification |
|---|---|---|
| A · Active; timing blocked | All 45 sessions in the [latest comparison](#receipt-and-installation-diagnostic) passed their applicable controls. The warm tail did not consistently improve against the matched parent. | No qualified timing result. Require dedicated full cohorts and complete resource observations, including macOS. Fewer receipt metadata queries are not a timing result. The [macOS resource collector](#the-macos-collector) is built; a dedicated Mac is missing. |
| B · Active | [Native controls](#pre-freeze-observations) exercised process death, publication failures, registry pressure and a race for one receipt across two processes. [Preparation](#receipt-and-installation-diagnostic) cost less on populated ledgers. The locked-anchor reader passed 143 receipt tests, with two ignored, in a separate run whose log does not name its commit. The [next-minor branch](#next-minor-branch) repeats them on a named one. | Repeat on the frozen source and on hosted Linux and macOS. Neither delivery nor power-loss safety follows from the model. |
| C · Active | [Local review and replay](#immediate-evidence-crosswalk) covered the selected pending locators, including three macOS opt-ins. | Missing proof for 18 broader obligations, five bounded comparisons and three explicit host cases. Require an independently accepted prior-`main` floor and fresh evidence. |
| D · Active; enforcement blocked | Read-back confirmed secret scanning, push protection, Dependabot alerts and security updates enabled, with updates unpaused. The [native branch checks](#tenth-hosted-attempt) passed. Checked publication and rollback passed a [test-only rehearsal](#lanes-finished-after-the-pause) on an unprotected file remote. | Require a passing dependency gate, a checked live route for publication and rollback, independent release review, actual standard-account Scoop and release retention. No further repository administration is authorized. |
| E · Active; publication needs a merge | [Five historical trials](#4-threatdb-recovery) passed with a pre-range OpenSSF cutoff. The isolated 1.83 and 1.89 readers agreed on all 1,014 keys for a different, later projection. The [archive rehearsal](#lanes-finished-after-the-pause) replayed that projection offline. All three current sources later [passed](#4-threatdb-recovery) alone and combined on the next minor line. | New pins are authorized and [adopted on the speed branch](#4-threatdb-recovery). `NOTICE` names both licences. `main` still has the old pins. |
| F · Active; migration blocked | Both locked graphs compiled on their respective toolchains. Two compatible updates cleared four advisories. The new [fresh-library checks](#6-dependency-and-toolchain-track) exercised both registries on 1.89. [Reader differences](#reader-comparisons-before-freeze) remain separate. | The [floor is decided](#6-dependency-and-toolchain-track): 1.89 for the next minor line, 1.83 for 0.5.x. Hosted consumers, state migration and rollback still need evidence on the exact release candidate. |

See the [12 areas and stop conditions](#stop-conditions-by-area) for the decisions these observations inform. A branch observation is not [CI-08 admission](#9-ci-and-release-evidence).

### Pre-freeze observations

These are separate selections on staged builds, not a single run. Counts can overlap. Do not add them, carry them to later changes or substitute them for hosted, platform or fresh downstream checks.

| Scope | Local result | Limit |
|---|---|---|
| Separate #295 patch · macOS ARM64, Rust 1.83 | **31 passed**: 10 output, five [core contracts](../crates/tirith-core/tests/c00_contracts.rs), four [CLI compatibility](../crates/tirith/tests/c00_cli_compatibility.rs), four [physical layout](../crates/tirith/tests/remediation_layout.rs) and eight state-contract/rollback tests. | Five files only. Keep the failing reference; not #294 redraw, installed Windows or general upgrade evidence. |
| Locked graphs | Stable Clippy passed on both. All targets and features checked on 1.83 for the supported graph and 1.89 for the trial. The supported Windows GNU cross-check passed. Separately, **623 selected native libtests passed on Rust 1.83 itself**. | Neither cross-compilation nor selected native tests qualify a platform or resolve a fresh consumer. |
| Process ownership · Linux ARM64 and macOS ARM64 | Natural and forced exits passed with positively corroborated process identity and group membership. On each host five `latency_rejects` controls passed: three ownership and two ledger/audit. | Inaccessible status for an unrelated Darwin process is not evidence of membership or ownership. See the [initial attempts](#runtime-and-native-hosts). |
| Receipts · Linux ARM64 | 146 core cases included actual `EFBIG`, process death before and after commit, two consumers, rollback, 255/256/257 pressure and audit controls. Nine separate live adapter checks covered evidence and session markers. | A file-size error is not disk exhaustion or power loss. |
| Receipt and audit corrections · Linux and macOS ARM64 | [Two sibling processes](../crates/tirith-core/src/execution_state/shell_receipt_storage_tests.rs) raced for one armed receipt in zsh, Bash Enter and fish: one grant, one anchored observation, no replay. The [CLI audit matrix](../crates/tirith/tests/offline_effect_contract.rs) exercised four decisions × online/offline × healthy/open failure. Eight writes succeeded, eight failed, and eight additional recovery checks passed. Both controls also passed on macOS with Rust 1.83. | These are local process and filesystem observations. An append failure is not a command denial. No successful remote upload is inferred. |
| Linux ARM64 resource smoke | Bash, zsh and fish passed the managed-init controls. [The observer](../scripts/shell-resource-observer.py) accounted for CPU, peak RSS, launches, file writes, lock syscall time and detached processes. The initial Fish replay rejected the expanded `eventfd` format; the corrected replay excluded event notifications from file-write counts. | Signed 0.5.0 versus a debug candidate. Different build profiles and short runs make this a check of the observer, not a speed comparison. Dedicated macOS and Linux x86_64 results remain open. |
| Shell and audit | 72 shell trace and 145 [privacy controls](../tests/shell-private-environment.py) passed locally. Six mixed signed-release/current writer cases passed, including a descriptor held across rotation with signed and unsigned logs. | Privacy is not interception. Require the actual writer record and lock interval, not an inferred kernel owner or an attempted stop. |
| Local inventory replay | **46/46** selected pending locators passed, including three macOS opt-ins. After correcting the counter labels and adding the audit matrix, **38/38** preselected macOS invocations yielded **48** observations replayed exactly. [Five bounded captures](#immediate-evidence-crosswalk) used separate stdout and stderr. The [standalone Rust verifier](../tools/qualification/rust/Cargo.toml) passed **38** tests each on stable and 1.83. | The Linux six-cell network observation is separate. None of these results approves v4 on prior `main`. |
| Isolated Linux ARM64 | Each graph passed **42/42** network-effect cases. Unanswered DNS returned **incomplete** at 993 ms and 1,005 ms respectively for supported and trial builds, within the 2,500 ms process ceiling. | The ceiling is not a provider budget or a latency claim. Recheck online witnesses as well as absence of forbidden offline effects. |
| Separate [Linux ARM64 observer](../crates/tirith/tests/offline_network_matrix.rs) | `native::combined_offline_io` passed all six cells: online control, offline flag and offline environment × hit/miss. Each covered direct CLI, daemon and registered receipt routes. | Not part of the macOS invocations. Routes are not additional cells. |

### Installed-host observations

For [#288](#7-issue-register), distinguish an installed host invoking a hook from an adapter returning the right answer, a routed MCP request, or a host displaying a warning. None qualifies a different route or deployment.

| Host or boundary | Observed behavior | Not established |
|---|---|---|
| Codex CLI 0.177.4 · macOS ARM64 | **10/10** primary cases matched. Missing registration allowed launch. Hook failure allowed by default; `onFailure: block` withheld launch. **2/2** warning responses included `systemMessage` on the wire. | No displayed warning observed. A response alone does not show enforcement or managed-policy coverage. |
| Codex working directory · schemas 3 and 4 | **4/6**, not a pass for direct overrides. When the hook and effective directories differed, the nested override rejected **both** commands under each schema (zero launches). In [aligned sessions](../mcp/clients/codex.md#opt-in-to-the-native-bash-hook) the control ran once and the probe was denied as required. | Do not weaken directory authority to allow an override. |
| Installed Claude 2.1.353 | Nine checks plus MCP-only and retained-host reload passed in isolated runs with a controlled provider. The local gateway separately guarded 36 tool names. | No real-model result. Gateway coverage is not host-native coverage. |
| Installed Hermes plugin v0.1.1 · Linux | On Hermes 0.21.5, 0.22.5 and 1.0.8, the three actual hooks produced allow/block/allow and delivered warnings exactly once with both the signed previous build and the staged build. Configuration was isolated without the older legacy gate. | The upstream current-version loader fixture remains incompatible. No installation rollout or evidence for overlapping gates. |
| PowerShell · macOS | **39/39** controller cases and seven activation cases passed. Same-slot replacement used the signed release and distinct same-version bytes. | Not a version upgrade, native Windows Console/ConPTY, standard-account Scoop or installed Windows profile qualification. |

The [native platform workflow](../.github/workflows/native-platform-qualification.yml) also ran on the qualification branch. Its partial results below do not establish installed-host coverage.

### First hosted attempt

These results bind only [a5c0babf8094](https://github.com/sheeki03/tirith/commit/a5c0babf8094ffac0f0d0485954bd3727e2dded0), attempt 1 of each named run. Keep the failures. Rerun the affected checks on any replacement commit rather than combining receipts.

| Check | Result and scope |
|---|---|
| [Branch matrix](https://github.com/sheeki03/tirith/actions/runs/50672456760) | **Failed: 14 jobs passed, 13 failed.** Verified the digests of all 22 retained uploads, including partial reports. Linux and macOS passed the portable and native profile controls. Android linked four ARM64 images, not a device run. Windows passed six redirected cases but the reference console reported redirected input. No interactive credit. |
| [Native ARM containment](https://github.com/sheeki03/tirith/actions/runs/50672493646) | GNU and musl each passed 16 cases. Both reports matched the exact source archive and harness. These were candidate artifacts, not published packages. |
| [Parser contracts](https://github.com/sheeki03/tirith/actions/runs/50672497580) and [CodeQL](https://github.com/sheeki03/tirith/actions/runs/50672456776) | All 14 parser jobs passed. Both read-only CodeQL jobs passed without uploads. This is not a default-branch analysis receipt. |
| Separate local evidence | 10,510 top-level workspace tests passed; 83 ignored. The external checker reconstructed 242 caller tests in 94 groups, 316 decisions and four mutation outcomes. Local replay does not replace the failed hosted caller jobs or approve the 26 outstanding rows. |
| Downstream builds | The locked 1.83 workspace and both archive-seeded API callers passed. Fresh 1.83 library and CLI resolution selected dependencies requiring edition 2024 for both published and packaged inputs. The same 1.89 consumer checks passed on the supported source. Neither result authorizes changing the minimum compiler. |

The hosted run exposed a different Cargo 1.100 test-image layout, new lint failures, shell capture and request-order failures, Windows runtime path and terminal problems, and a failing dependency-policy gate. Retain the original refusal criteria. Do not add policy exceptions, skip a host or treat a successful upload as a passing result.

### Corrections after the first attempt

These observations precede the next branch freeze. Retain results from the exact replacement SHA outside this file; do not infer them from these local checks.

- **Hosted tooling:** Cargo 1.100.1 placed test executables under a package and build unit instead of `debug/deps`. Check both supported layouts against the completed Cargo stream, including the package, target, unit, executable and separate runtime. The macOS service control ran with an actual new-layout image. Windows cross-compilation is not a ConPTY result.
- **Shell and provider behavior:** the corrected Bash fixtures passed 58 cases on both macOS Bash 3.2 and 5.3. On Ubuntu ARM64, 58 passed serially and again with four test threads. The prior EXIT callback ran once after two checks of the same line. The 16 default helper tests also passed there. The case with reordered provider requests and its affected callers passed locally without extending provider deadlines.
- **Remaining resolver regression:** one subsequent workspace run returned merged hosts-file answers where conflicting dotted and undotted aliases should have been refused. The [1.83 resolver](../crates/tirith-core/src/network/dns.rs) now separates the spellings as it reads aliases, before checking both families. Require the original conflict, equivalent and overflow cases and the real offline and online controls. The 1.89 proposal uses a different resolver.
- **Published Linux control only:** the signed v0.5.0 GNU archives and Debian and RPM packages each contained two ELFs within GLIBC 2.28. Both package attestations matched the tag, source and workflow. Each installed executable matched the x86_64 tarball. [Runtime smoke](../.github/scripts/smoke-linux-release.sh) passed in Debian 12, AlmaLinux 8, Amazon Linux 2023 and Rocky Linux 9 under x86_64 emulation on Linux ARM64. Neither the platform nor these bytes qualify a successor.

### Second hosted attempt

These observations belong to [a524f5c9ded0](https://github.com/sheeki03/tirith/commit/a524f5c9ded0ea5b8caaf28aea1e85a296107246), attempt 1 of each linked run. A later correction needs new evidence.

| Check | Result and remaining limit |
|---|---|
| [Branch matrix](https://github.com/sheeki03/tirith/actions/runs/50715743892) | **21 passed, six failed.** Verified all 23 uploads against their sizes and digests, including partial evidence and one opaque Docker build record. Linux and macOS workspace and install-script jobs passed. The Android job linked four ARM64 images only. |
| Native callers | The unapproved bootstrap exercised 242/242 macOS, 242/243 Linux and 165/168 Windows names. Linux missed the nested Fish case. Windows failed a policy path comparison and both activation callers. The Linux direct controls exercised 316 decisions and four mutations. No prior-`main` acceptance. |
| PowerShell and Windows | macOS passed the interactive controller. Six Windows redirected cases passed. ConPTY attached, but the **unhooked** combining-mark sample reported native column 12 and terminal column 11. No hooked editor result. Windows workspace tests also failed diagnostic target discovery and Scoop junction creation. The standard-account dashboard control passed, not an installed Scoop transition. |
| [Native ARM](https://github.com/sheeki03/tirith/actions/runs/50715778170), [parser runs](https://github.com/sheeki03/tirith/actions/runs/50715782486), [CodeQL](https://github.com/sheeki03/tirith/actions/runs/50715743887) | Both GNU and musl reports matched the pinned archive source and harness, with 16/16 cases each. All 14 parser targets completed with unchanged lockfiles. Both read-only CodeQL jobs passed; no analysis was uploaded. |
| Dependencies | Cargo Deny rejected the locked graph. Locked Rust 1.83 builds passed, but fresh published and packaged library and CLI builds failed. Cargo 1.83 could not parse the edition-2024 manifest of `idna_adapter 1.2.2`. An unused workspace bound cannot change published dependencies. Both pairs built with Rust 1.89; no floor change or additional exception is authorized. |

**Local evidence remains separate.** The supported workspace passed 10,514 top-level tests; the isolated migration passed 10,666. Each ignored 83. The standalone verifier replayed 48 observations from 38 macOS invocations, with all 46 additional locators and five bounded counters matched separately. A local caller run failed zsh helper drift; its isolated pass is not a 242/242 run. The Linux daemon flag/miss cell failed once. A separate run replayed all six cells across CLI, daemon and registered routes. Neither result replaces the first failure. The hosted x86_64 Linux controller passed all 42 network-effect cases.

**Correction scope.** On Ubuntu 24.04 with Fish 3.7.0, the original nested test never wrote `enter`. Fish 3 interpreted `bind enter` as a five-letter key sequence. Require literal `centered` and the original nested input intact, plus blocking and recovery on both Fish generations. Match zsh edits to command effects and subsequent prompts, not a quiet interval. Keep the Windows policy path comparison exact with native components. Exercise real NTFS junctions and trusted staged images. Require independent native and terminal cursor observations before and after hook activation, with an output boundary for each sample. Do not count synthetic geometry, a cross-build or a private layout as an installed Windows result.

**#285 diagnostic only.** In three managed zsh sessions per image, five warm submissions each, signed 0.5.0 measured 281.55 ms warm p50 and 291.64 ms p95; the second subject measured 212.81 ms and 226.02 ms. First-command, refusal and startup-overhead p95 on that subject were 256.41, 128.37 and 122.91 ms. The latest loader-only difference was smaller than repeat variation. All five objectives remain unmet. Require the [full comparison](#measurement-contract) on dedicated hosts before claiming a speedup.

### Third hosted attempt

[19d550943a62](https://github.com/sheeki03/tirith/commit/19d550943a62b4d2e3881f1347708924a3d030b4), attempt 1 of each linked run. This predates the [Apple Silicon diagnostic](#apple-silicon-diagnostic).

| Check | Result and limit |
|---|---|
| [Branch matrix](https://github.com/sheeki03/tirith/actions/runs/50730218608) | **23 passed, four failed.** All 23 uploads matched their recorded sizes and digests, including partial reports and one opaque build record. All three workspace jobs, installer checks and native Linux x86_64 containment passed. Android linked four images, not a device test. Cargo Deny still failed. |
| Caller observations | Linux exercised 243/243, Windows 168/168 and macOS 241/242. Linux also passed the 316 decisions, four mutation checks and 42 network cases. The macOS Bash overlap/logout case failed. Neither an isolated local pass nor a local 242/242 run supersedes it. Require Readline to acknowledge the empty buffer before logout; retain only a bounded source location for a failing PTY. |
| Windows | The script hosts, native profile resolution and real NTFS junction transition passed in private layouts with the signed 0.5.0 comparator. Not an installed Scoop upgrade. All six redirected controls passed. Both Windows jobs requiring interactive ConPTY failed. The unhooked editor retained the exact multiline text, but the rendered characters differed. Require UTF-8 input and output on the disposable console, then compare both independent screens and native cursor readings. |
| [Native ARM](https://github.com/sheeki03/tirith/actions/runs/50730268370), [parser runs](https://github.com/sheeki03/tirith/actions/runs/50730273204), [CodeQL](https://github.com/sheeki03/tirith/actions/runs/50730218514) | Both ARM targets passed 16 cases each against the same source archive. All 14 parser jobs passed their lock and execution checks. Both read-only CodeQL jobs passed without uploads. |

The independent local checker replayed 48 observations from 38 macOS invocations, all 46 pending locators and five bounded counter sets. The isolated Linux ARM64 run matched the six network cells separately. These results do not approve a prior inventory or qualify a release.

### Fourth hosted attempt

[d96bfcf5cfec](https://github.com/sheeki03/tirith/commit/d96bfcf5cfec66d795c06d53ed9a675871fc15dd), attempt 1 of each linked run. This branch includes the short-input and Apple Silicon changes. The [diagnostic measurements](#apple-silicon-diagnostic) are not a performance qualification of this commit.

| Check | Result and limit |
|---|---|
| [Branch matrix](https://github.com/sheeki03/tirith/actions/runs/50742222768) | **23 passed, four failed.** All 23 uploads matched their sizes and digests. Linux and Windows workspace jobs passed. macOS workspace, Windows native, Windows console and Cargo Deny failed. Android linked four images; no device was exercised. |
| Native callers | Linux 243/243, macOS 242/242 and Windows 168/168, including the previously missed Bash overlap. Linux also exercised 316 decisions, four mutations and 42 network cases. All three caller indexes remain `incomplete` on bootstrap. |
| macOS | The nested-shell cleanup and zsh session identity tests recorded `ESRCH` while observing exit. A reaped leader alone does not prove session closure. The independent local checker passed 242 names. A separate selected replay failed on Bash preexec teardown and the Rust verifier rejected the capture. Keep that rejection even though all 46 local locators and the separate Linux six-cell replay passed. |
| Windows | Private profile, signed prior-image junction transition and six redirected checks passed. The unhooked PowerShell 7.6.11 / PSReadLine 2.4.5 control reported UTF-8 and the intended multiline buffer, but the observed screen repeated text at a wrap. No hooked result. Require both consoles to measure the same cell widths before editing. Never accept extra text, changed selections or a different cursor. |
| [Native ARM](https://github.com/sheeki03/tirith/actions/runs/50742343014) and [CodeQL](https://github.com/sheeki03/tirith/actions/runs/50742222634) | GNU and musl each passed 16 cases on the same source archive. Both read-only analysis jobs passed without an upload. Neither is protected-branch evidence. |
| Local consumers | Both locked 1.83 workspace checks passed. Fresh 1.83 library checks stopped at `idna_adapter 1.2.2` (published) and `icu_provider 2.4.0` (packaged). Both CLI checks stopped at `clap_mangen 0.2.33`. These were edition-2024 manifest failures. The lock-seeded API tests passed; they do not resolve a fresh graph. Both pairs passed on 1.89. |

**Correction boundaries.** The Darwin [test owner](../crates/tirith/tests/pty_support/owned.rs) must obtain a birth and a positive exclusion for every nonleader still listed, including protected processes. A disappeared PID supplies neither. The [real child test](../crates/tirith/tests/shell_session_identity.rs) covers disappearance after the header read and an empty later lookup. Local natural exit, live worker, fork and Bash preexec controls passed on the correction. Neither a local pass nor a plausible race proves what happened in an earlier hosted process. Require a new native run.

### Fifth hosted attempt

[ae2e4b5b06d4](https://github.com/sheeki03/tirith/commit/ae2e4b5b06d427581b8d688a403bff5c16d77c06), attempt 1 of each linked run. This revision predates the [cold redaction change](#cold-redaction-diagnostic) and the report-path correction.

| Check | Result and limit |
|---|---|
| [Branch matrix](https://github.com/sheeki03/tirith/actions/runs/50758386099) | **25 passed, two failed.** All 23 retained uploads matched their expected identities, sizes and hashes. Linux, macOS and Windows workspace jobs passed. Android linked four images, not a device test. |
| [Windows editor](https://github.com/sheeki03/tirith/actions/runs/50758386099/job/156631417693) | PowerShell 7.6.11 / PSReadLine 2.4.5: 16 ConPTY cases, eight interactions and six redirected cases passed. Both editors independently measured columns `1, 3, 6`. The control produced no command effects; the hooked session produced exactly `typed`, then `pasted`. The separate macOS PTY passed 28 cases and eight interactions. |
| [Windows native batch](https://github.com/sheeki03/tirith/actions/runs/50758386099/job/156631417151) | **Failed.** The independent binary passed the private profile and signed-prior-image junction controls. Both console controllers completed, but the redirected report path differed from the one requested. Do not use the standalone editor result to fill this gap or infer a real Scoop installation. |
| Caller and network controls | Linux 243/243, macOS 242/242, Windows 168/168. All three bootstrap indexes remain `incomplete`. Linux exercised 316 decisions, four mutations and 42 network cases. |
| [Native ARM](https://github.com/sheeki03/tirith/actions/runs/50758570927) and [CodeQL](https://github.com/sheeki03/tirith/actions/runs/50758387455) | The source archive and harness matched both ARM reports, 16/16 each for GNU and musl. Both read-only analysis jobs passed without uploading. No protected-branch analysis credit. |
| [Cargo Deny](https://github.com/sheeki03/tirith/actions/runs/50758386099/job/156631417734) | **Failed** on advisories: 15 vulnerability diagnostics and one unmaintained diagnostic. Bans, licenses and sources passed. These are dependency diagnostics, not 16 confirmed Tirith defects. Do not add exemptions to pass. |

The independent local checker verified 242 macOS callers in 94 groups, 316 decisions and four mutation results. A separate Rust replay accepted 48 observations in 38 invocations, including the Bash preexec case rejected on the fourth attempt. The 46 pending locators and five bounded counter sets matched. The isolated Linux replay passed six cells separately. Neither these observations nor the 10,517 top-level local workspace passes (83 ignored) grant release approval.

**Report-path correction.** Keep the exact caller-selected Windows path in the [hook controller](../scripts/certify-powershell-hook.py) result. Resolving the fixture directory can change that spelling. Verify that the reported path identifies the file actually written. Reject a different file even with identical bytes. Keep the Rust consumer's exact path, input and report checks. Require a fresh native observation.

### Sixth hosted attempt

[62d12a07c2c0](https://github.com/sheeki03/tirith/commit/62d12a07c2c0aa26628878a1bceac87739fc73d2), attempt 1 of each linked run. This includes the one-pass redaction change and the report-path correction, not the subsequent editor readiness check.

| Check | Result and limit |
|---|---|
| [Branch matrix](https://github.com/sheeki03/tirith/actions/runs/50777242139) | **24 passed, three failed.** Verified all 23 retained uploads, including partial results. The Android job linked four images, not a device test. [Cargo Deny](https://github.com/sheeki03/tirith/actions/runs/50777242139/job/156694357879) failed again. |
| [Linux workspace job](https://github.com/sheeki03/tirith/actions/runs/50777242139/job/156694357677) | The full PowerShell check recorded 23 successful cases and four metadata fault controls. The unhooked editor displayed its first prompt but never reported generation two. No hooked editor result. The report checks also refused the partial evidence. |
| [Windows native batch](https://github.com/sheeki03/tirith/actions/runs/50777242139/job/156694356353) | Private profiles, signed-prior-image junction and portable controls passed. ConPTY invocation failed before the report checks. The redirected controller completed, but the test never reached its path assertion. This neither confirms nor disproves the path correction. |
| Separate console and caller jobs | 16 Windows interactive, six Windows redirected and 28 macOS interactive cases passed. Each interactive job also passed eight interactions. The bootstrap exercised Linux 243/243, macOS 242/242 and Windows 168/168 callers, with all three indexes `incomplete`. Linux also passed 316 decisions, four mutations and 42 network cases. |
| [Native ARM](https://github.com/sheeki03/tirith/actions/runs/50777427746) and [CodeQL](https://github.com/sheeki03/tirith/actions/runs/50777242191) | Both ARM reports matched the source archive, 16/16 cases per target. Both read-only analysis jobs passed without uploads. |

**Local, not hosted.** On the branch, 10,518 top-level workspace tests passed with 83 ignored. The independent checker verified 242 macOS callers, 316 decisions and four mutations. The 38 selected invocations yielded 48 verified observations. All 46 pending locators and five bounded counter sets matched. The separate isolated Linux ARM64 matrix failed on the online CLI cache miss. The Rust verifier refused the capture. The child passed alone; that is not a matrix pass.

**Correction scope.** A visible first prompt does not establish that PSReadLine owns the keyboard. Require an empty buffer, no selection, no clipboard reads and no effects before the first case in both editors. For a failed Windows batch keep only fixed outcome categories, numeric progress and source locations, not the terminal, command or path. Retain the original [Linux matrix](../crates/tirith/tests/offline_network_matrix.rs) failure: its child diagnostic did not identify the assertion. A later local diagnostic build passed three regular tests and all six cells without increasing deadlines. Neither result establishes the cause of the earlier failure.

**Pre-host cleanup correction.** In a separate local workspace run, Bash, Fish and noninteractive PowerShell exited successfully, but the observer could not establish empty sessions before the four-second cleanup deadline. Its last samples had no recorded members. That does not identify the cause. With the same observer, holding a second exited child did not prevent completion; starting an unrelated process during enumeration did.

The [test owner](../crates/tirith/tests/pty_support/owned.rs) now classifies newcomers once and requires a new closing list after doing so. A missing identity, changed birth or further unclassified arrival still prevents completion. It records the reason without reporting unrelated process identities. The deadline and final Darwin group check are unchanged. Separate selections passed 20 macOS and 16 isolated Linux ARM64 tests. A live worker in a different process group still prevented session closure. These are not hosted results.

### Seventh hosted attempt

[3529186e2ff7](https://github.com/sheeki03/tirith/commit/3529186e2ff7b14c6252b310d5803904097c2a30), attempt 1 of each linked run. This includes the empty-editor readiness check, not the subsequent timing change.

| Check | Result and limit |
|---|---|
| [Branch matrix](https://github.com/sheeki03/tirith/actions/runs/50813566278) | **24 passed, three failed.** Verified all 23 retained uploads, including partial reports. [Cargo Deny](https://github.com/sheeki03/tirith/actions/runs/50813566278/job/156817647533) failed. Android linked four images without a device run. |
| [Standalone Windows console](https://github.com/sheeki03/tirith/actions/runs/50813566278/job/156817647554) | 15 reference and 16 hooked editor samples, then six of eight interactions. The observed prompt-to-output interval for `timeout-block` fell 16 ms short of one second. An early decision and a delayed prompt read are indistinguishable here. Six redirected cases passed separately. |
| [Windows native batch](https://github.com/sheeki03/tirith/actions/runs/50813566278/job/156817647282) | The same timing assertion failed after five interactions. Both report paths matched. Only the redirected controller completed. The private profiles and signed-prior-image junction are not an installed Scoop upgrade. |
| Other native jobs | Linux and macOS each passed 39 PowerShell cases, eight interactions and four metadata fault controls. The standalone macOS editor passed 28 cases and eight interactions. Linux exercised 243/243 callers, macOS 242/242 and Windows 168/168. All three bootstrap indexes remain `incomplete`. Linux passed 316 decisions, four mutations and 42 network cases. |
| [Native ARM](https://github.com/sheeki03/tirith/actions/runs/50813655785) and [CodeQL](https://github.com/sheeki03/tirith/actions/runs/50813566275) | Both ARM reports matched the source archive. GNU and musl each passed 16 controls. Both read-only analysis jobs passed without uploads. |

**Local, not hosted.** The branch passed 10,520 top-level workspace tests with 83 ignored. Independent replay matched 242 macOS callers, 316 decisions, four mutation outcomes, 48 observations from 38 invocations, 46 locators and five bounded counter sets. The separate Linux ARM64 matrix passed all six cells. These selections overlap.

**Correction scope.** In the disposable [Windows editor](shell-hook-conformance.md#powershell-activation-and-editing), observe the complete pending prompt before letting the shipped hook start its clock. Require a full second without early visible output after release and a full second on the hook's own clock. Require all three unanswered cases in order, with the same process and clock frequency. Do not credit synchronization time, change the timeout or infer acknowledgement from approval. A local macOS PTY exercised both paths; only fresh Windows runs can qualify ConPTY.

### Eighth hosted attempt

[187b17ce8992](https://github.com/sheeki03/tirith/commit/187b17ce8992333f32a57731dcac5dad899dd13d), attempt 1 of each linked run. This includes the Windows timing observer, not the subsequent Linux fixture correction.

| Check | Result and limit |
|---|---|
| [Branch matrix](https://github.com/sheeki03/tirith/actions/runs/50836322803) | **25 passed, two failed.** All 23 retained uploads matched their expected identities, sizes and digests. [Cargo Deny](https://github.com/sheeki03/tirith/actions/runs/50836322803/job/156896465676) failed. Android linked four images without a device run. |
| [Windows console](https://github.com/sheeki03/tirith/actions/runs/50836322803/job/156896464644) and [native batch](https://github.com/sheeki03/tirith/actions/runs/50836322803/job/156896464665) | Each passed 16 interactive cases, eight interactions and six redirected cases. All three unanswered prompts in each run stayed open for the full second. The shortest hook-clock observations were 1,006.41 ms and 1,006.26 ms respectively. These are controlled timeout checks, not latency measurements. The signed v0.5.0 junction transition used a private layout, not installed Scoop. |
| [Linux workspace](https://github.com/sheeki03/tirith/actions/runs/50836322803/job/156896465456) | One CLI integration failure: the OS refused to launch a freshly copied shell stand-in with `ETXTBSY` (26). The failure preceded the child's assertions. Report validation and retention succeeded; the job still failed. |
| Separate native checks | Linux and macOS each passed 39 PowerShell cases, eight interactions and four metadata fault controls. The standalone macOS editor passed 28 cases and eight interactions. Linux exercised 243/243 callers, macOS 242/242 and Windows 168/168. The three bootstrap indexes remain `incomplete`. Linux passed 316 decisions, four mutations and 42 network cases. |
| [Native ARM](https://github.com/sheeki03/tirith/actions/runs/50836434921) and [CodeQL](https://github.com/sheeki03/tirith/actions/runs/50836322599) | GNU and musl each passed 16 cases on the verified source archive. Both read-only analysis jobs passed without uploading results. |

**Local, not hosted.** The branch passed 10,520 top-level workspace tests with 83 ignored. Independent checks matched 242 macOS callers, 316 decisions, four mutations, 48 observations in 38 invocations, 46 locators and five bounded counter sets. The separate Linux ARM64 replay passed all six cells after the pinned runtime image was restored. These selections overlap.

**Correction scope.** Use the [existing bounded launch guard](../crates/tirith/tests/cli_integration.rs) for the copied `pwsh` and `nu` stand-ins. Only a busy executable may delay launch. Never rerun an executed child, the registration attempts or a verdict. Require both wrong-family and wrong-PID refusals before checking registration in each shell. The hosted error does not identify the writer.

**Separate Linux ARM64 check.** The actual stand-ins passed both family checks. In a separate copy of the launch helper, holding a writer open caused kernel `ETXTBSY`. Releasing it allowed exactly one launch, including for a child exiting 26. A permanent writer exhausted 64 attempts with no launch, and a missing executable failed immediately. One unrelated rollback fixture could not prove Hermes ownership on tmpfs (`EOPNOTSUPP` for ACL inspection). With the same image, user and modes on an ACL-capable filesystem all six rollback cases passed. Keep the original refusal and the ownership check.

### Ninth hosted attempt

[69dd51042de0](https://github.com/sheeki03/tirith/commit/69dd51042de07caf77c2867b5a560c2f3fdcab59), attempt 1 of each linked run. Only the Linux launch guard and register changed since the eighth run. No local parser, cache conversion or subsequent test-isolation changes are part of this revision.

| Check | Result and limit |
|---|---|
| [Branch matrix](https://github.com/sheeki03/tirith/actions/runs/50859363894) | **26 passed, one failed.** All 23 uploads matched the run, attempt, size and digest. [Cargo Deny](https://github.com/sheeki03/tirith/actions/runs/50859363894/job/156976799304) reported 15 vulnerability diagnostics and one unmaintained diagnostic. Bans, licenses and sources passed. These are dependency diagnostics, not a count of confirmed Tirith defects. |
| [Linux workspace](https://github.com/sheeki03/tirith/actions/runs/50859363894/job/156976798706) | All 547 CLI integration tests passed, including the previously failed shell stand-in. Native report validation and retention passed. The job did not establish that the OS encountered a busy executable this time. |
| [Windows console](https://github.com/sheeki03/tirith/actions/runs/50859363894/job/156976798995) and [native batch](https://github.com/sheeki03/tirith/actions/runs/50859363894/job/156976798358) | Each passed 16 interactive cases, eight interactions, six redirected cases and the three full one-second approval windows. The signed-prior junction check used a private layout, not a standard-account Scoop install. |
| Other native controls | Linux and macOS each passed 39 PowerShell cases, eight interactions and four metadata fault controls. The separate macOS editor passed 28 cases and eight interactions. Linux passed 42 network cases, 316 decisions and four mutations. Linux exercised 243/243 callers, macOS 242/242 and Windows 168/168; all three bootstrap indexes remain `incomplete`. Android linked four images, not a device test. |
| [Native ARM](https://github.com/sheeki03/tirith/actions/runs/50859473465) and [CodeQL](https://github.com/sheeki03/tirith/actions/runs/50859363898) | Both source archive digests matched. GNU and musl each passed 16 cases. The Actions and Rust jobs passed without uploads. This does not establish protected-branch analysis. |

**Local branch checks.** The workspace passed 10,520 top-level tests, with 83 ignored. Independent checks matched 242 callers, 316 decisions, four mutations, 48 observations from 38 macOS invocations, 46 locators and five bounded counter sets. The separate Linux ARM64 matrix passed all six cells. Do not sum overlapping results.

### Tenth hosted attempt

[2ad6e2a5a943](https://github.com/sheeki03/tirith/commit/2ad6e2a5a94312fe0d37d9b890d6896cbf389084), attempt 1 of each linked run. This includes the managed hook, parser, cache, ledger, audit and popular-name changes. It retains the observation branch's discovery manifest, supported locks and bootstrap inventory. Neither the main-based checkout nor a separate dependency or feed trial inherits these results.

| Check | Result and limit |
|---|---|
| [Branch matrix](https://github.com/sheeki03/tirith/actions/runs/50907899696) | **26 passed, one failed.** All 23 retained uploads matched their run, size and digest; one was an opaque Docker build record. [Cargo Deny](https://github.com/sheeki03/tirith/actions/runs/50907899696/job/157144751485) failed on advisories: 15 vulnerability diagnostics and one unmaintained diagnostic. Bans, licenses and sources passed. Do not add exceptions to obtain a pass. |
| [Linux workspace](https://github.com/sheeki03/tirith/actions/runs/50907899696/job/157144751588) | All 548 CLI integration tests passed, as did native report validation and retention. The named checks included the earlier shell fixture, isolated work accounting, partial installs, crossed directories, late anchor drift and package-neighbor ordering. The [macOS](https://github.com/sheeki03/tirith/actions/runs/50907899696/job/157144751479) and [Windows](https://github.com/sheeki03/tirith/actions/runs/50907899696/job/157144751587) workspace jobs also passed. |
| [Windows console](https://github.com/sheeki03/tirith/actions/runs/50907899696/job/157144751174) and [native batch](https://github.com/sheeki03/tirith/actions/runs/50907899696/job/157144750720) | Each passed 16 ConPTY cases, eight interactions and six redirected cases. All three unanswered decisions in each run stayed open at least one second. Private profiles and a junction retarget from the signed v0.5.0 image do not establish installed Scoop delivery. |
| Other native controls | Linux and macOS each passed 39 PowerShell cases, eight interactions and four metadata fault controls. The separate macOS editor passed 28 cases and eight interactions. Linux passed 42 network cases, 316 decisions and four mutations. Linux exercised 243/243 callers, macOS 242/242 and Windows 168/168. All three bootstrap indexes remain `incomplete`. Android linked four images without running on a device. |
| [Native ARM](https://github.com/sheeki03/tirith/actions/runs/50907962358) and [CodeQL](https://github.com/sheeki03/tirith/actions/runs/50907899535) | The GNU and musl reports matched the frozen source archive, with 16 passes each. Both read-only analysis jobs passed. The upload job was skipped; there is no protected-branch analysis receipt from this run. |

**Local controls, separate from hosted attempt 1.** The branch and main-based workspaces each passed 10,530 top-level tests, with 83 ignored. The first independent local branch run did not establish that the timeout mutant launched. Keep that run `inconclusive`, not a survivor or a pass. An instrumented diagnostic did not reproduce the failure and earns no credit. A fresh uninstrumented run repeated the complete selection: 316 decisions passed, all four mutants failed at the expected assertions and 242 callers passed. The earlier launch failure remains unexplained.

The independent Rust replay verified 48 observations from 38 macOS invocations and a separate six-cell Linux ARM64 matrix. The 46 locators, five bounded counter sets and three host opt-ins are overlapping observations. The restricted [review handoff](#11-independent-security-review-handoff) relates these results to the original requirements without granting release credit.

### Local attempt after the pause

**2026-12-22 UTC · macOS ARM64 · Rust 1.83 · local only.** Subject `8dcc998bfabe3090983ecdf207108f55d003ee18`. The workspace ran on the same source, locks and build inputs just before they were committed; the contract replay, doctests and scripts ran on the clean commit. No hosted job, other platform or shipping artifact inherits these results.

| Check | Result and limit |
|---|---|
| Workspace | 10,609 top-level tests listed: **10,518 passed, nine failed, 82 ignored**. Test binaries and source were unchanged across the run. This is a failed run, explained below, not a pass. PowerShell was not on `PATH` as `pwsh`, and tests that need it return early, which the runner counts as a pass. |
| Doctests | Four passed and one was ignored. |
| Contract replay | All 316 decisions passed and all four mutants failed at their named assertions. All 242 macOS caller tests passed. An earlier replay reported one caller as `skipped` (241 of 242), because PowerShell was not on `PATH`. Bootstrap mode, so both reports stay `incomplete`. |
| Style and features | Stable formatting and workspace Clippy with warnings denied passed. All targets and features checked on 1.83 with the new lock. |
| Repository scripts | Every selected fixture passed, including 50 publication, 42 workflow, 53 contract-checker, 44 retention, 38 source-identity, 21 candidate and 34 dependency-health cases. The structural ledger, manifest transition, `actionlint` and link checks passed. |
| Advisory gate | **Failed** on both locks: 11 vulnerability diagnostics and one unmaintained diagnostic, down from 15 and one. Bans, licenses and sources passed. No exception was added. The output of this run was not kept (`missing_evidence`); the retained report is the earlier one with 15. |
| Evidence verifier | Its separate lock still carried three of the cleared advisories, and no gate checked it. Commit `30144aee` updates it and adds it to Cargo Deny. All 38 tests passed on 1.83 and on stable. |

**The nine failures.** Four passed twice when run alone: a CPU limit and a prompt marker wait under heavy load, a race between two tests that share a configuration directory, and an argument-size limit caused by the local runner. Do not relax those limits.

The other five are `protected_framing` cases in `shell_helper_portability`. They also fail with older binaries that predate these changes. The hook reported `capture cleanup failed`. The local agent session places its own `rm` wrapper first on `PATH`, and the fixture used that wrapper. The cases are `inconclusive` for this commit; they are not passes. The [next-minor branch](#next-minor-branch) ran them on Linux ARM64, where that wrapper is absent.

**Missing output.** No log was kept for the doctests, the repeated single runs, the older-binary comparison or the verifier tests above. Treat those statements as `missing_evidence`.

**Rejected runs.** A first workspace run is excluded in full, passes included: per-package builds replaced the CLI binary during the run. Builds under a temporary directory failed the npm attestation tests because Tirith refuses executables there by design. One dependency-health fixture failed once and then passed 11 repeats; the name was not captured, so treat a recurrence as real.

### Next-minor branch

**2026-12-22 UTC · Rust 1.89 · local only.** Branch `owner/next-189-d859c55c`, 12 commits from `d859c55c`, tested at `7051e317ef422e4ae7e080442f16cb8eda7358f5`. It carries the floor change, the corrections from an adversarial review and the agent adapter fixes. No hosted job, Windows, Linux x86_64 or Android run covers it.

**Review.** Independent reviewers reported 38 findings on the lanes above, the dependency proposal and this register. Two verifiers checked them against the code, and all 38 stood. Most are corrected. The rest are under **Not done**, in the [next steps](#next-steps-and-owner-decisions) and in [queue](#10-execution-order-and-working-procedure) rows 03 and 20. The corrections had no second review, by the one-round rule in [REVIEW.md](../REVIEW.md). Later checks against vendor documentation added the VS Code and Copilot CLI items below.

| Correction | Commit | Effect |
|---|---|---|
| Compiler floor and dependencies | `e592da00` | Rust 1.89. Patched DNS, PDF, archive, signature, date and YAML libraries. No advisory exception is left. `tirith-core` exposes new date and YAML types, so this needs the next minor line. |
| Data licences | `45b91f90` | `NOTICE` and the build provenance name both licences of the OpenSSF data. |
| Go records in ThreatDB | `61e677a8`, `ea3d26f7` | Three records are stored in part, as described below. Go versions that OpenSSF writes without `v` never matched an installed module; now they do. The file limit was nearly reached (243,756 of 250,000). It is now 400,000 files and 1 GiB, with a warning at 85%. |
| Claude Code, VS Code and Copilot CLI adapters | `ae43b410`, `7051e317` | `Monitor`, `PowerShell`, `run_in_terminal` and `powershell` calls ran **without a check**. They are now checked. VS Code setup registered the hook in a file that VS Code does not read; it now also writes `.github/hooks/tirith-vscode.json`. No live VS Code host was available. |
| License server | `b1cc55c6` | An unreadable stored clock blocked a revocation, so the key kept working. The key is now suspended and the delivery stays queued. |
| DNS and audit library | `8eb9b555` | Android no longer reaches a resolver path that panics. An empty DNS answer needs an SOA record. An audit query that cannot be evaluated is an error, not an empty result. |
| Release tag | `3189ec92` | A `v*` tag could publish while the advisory gate failed. The tag path now requires the dependency policy and all three locks. |
| Publication verifier | `c2951ad9` | It refused an ordinary v1-only refresh and accepted a replayed run or job and an unexplained cleanup. |
| Working rules | `24f7ab88` | [REVIEW.md](../REVIEW.md), [code owners](../.github/CODEOWNERS), [one check script](../scripts/check.sh) and a verify skill for coding agents. |

**Go records.** Three OpenSSF records name a range that v1 and v2 cannot store. [A reviewed list](../crates/tirith/assets/data/ossf_partial_records.json) binds each record's bytes to the published versions in that range and states what is not covered: pseudo-versions, and later releases or prereleases. A changed or unlisted record still stops the build. This is partial detection, not support for ranges.

| Check on `7051e317` | Result and limit |
|---|---|
| macOS ARM64 workspace | 10,781 tests listed: **10,692 passed, seven failed, 82 ignored**. A failed run, explained below. |
| Linux ARM64 workspace, in Docker | 10,871 tests listed: **10,786 passed, three failed, 82 ignored**. A failed run, explained below. |
| Doctests, formatting and Clippy | Four doctests passed and one was ignored. Formatting and workspace Clippy with warnings denied passed. |
| Repository checks | All 51 passed, including the advisory gate on all three locks. |
| Evidence verifier | 38 tests passed. The log does not name the compiler. |
| ThreatDB trials | Baseline, three single sources and their combination [passed](#4-threatdb-recovery) with the public test key. |

**The failures.** On macOS, five are the `protected_framing` cases that also failed in the [local attempt](#local-attempt-after-the-pause); they passed on Linux ARM64. The other two, `bash_preexec_warn_only_recovers_spent_receipt_without_duplicate_check` and `native_process_identity_keeps_the_full_executable_path`, passed when run alone. Both come from the local test runner, which passes long argument lists and runs programs side by side; see the [causes found later](#results-of-the-first-build--2026-12-23-utc). For the first, that cause is likely but was not reproduced on this commit. On Linux, `status_guarded_via_exported_signal_exits_zero` needed `SHELL`; the test now sets it. Two `tmpfs_acl` cases need a kernel option that Docker's kernel lacks.

PowerShell was not available in either run. Tests that need it can return early, which the runner counts as a pass.

#### Second review of the next minor line

**2026-12-23 UTC.** One new reviewer read `d859c55c..7051e317`. They found no way for a `v*` tag to publish past a failed gate, and no fault in the publication verifier or in the DNS, date, YAML, archive and PDF changes. The corrections are separate commits on `owner/skill-protection-7051e317`.

| Correction | Commit | What was wrong |
|---|---|---|
| Agent adapters | `2d6f965a` | VS Code's `create_and_run_task` and input sent to a running Copilot shell were not checked. On Windows, Copilot CLI runs a `powershell` hook command, and setup wrote only a `bash` one. A call without a tool or event name passed. An older Claude Code registration never gained `Monitor` and `PowerShell`; `--update-configs` now adds them, and `tirith doctor` reports it. |
| Audit dates | `c1d28b72` | `--since 2026-1-5` was compared as text and selected the wrong days. |
| License server | `b5583cfa` | A stored clock of another type failed the query, so the revocation fix was not reached. |
| Go records | `b2f12268` | A listed version in a spelling that no client looks up would have dropped a record without a sign. The candidate validator did not watch the reviewed list. |
| Linux test | `55b00ef5` | The test needed `SHELL`. |

**Still open.** The VS Code hook sees only the label of an existing task, not the command that `run_task` starts.

**Not done.**

- The contract replay, `scripts/check.sh` and the fresh-consumer lane did not run on `7051e317` itself. They ran later, on the commits on top of it; see the [local steps](#next-steps-and-owner-decisions).
- VS Code, Copilot CLI and Kiro were not tried in a live app. Copilot CLI was tried later; see [the results](#hooks-in-the-real-copilot-program).
- The checked publisher still has no live caller. The verifier cannot tell whether a receipt is from the latest attempt of a run; that needs the live route.
- The 50 ms warm p95 objective was unmet on this branch; see the later [speed work](#speed-work-on-the-next-minor-line).

### Eleventh hosted attempt

**2026-12-23 UTC · Rust 1.89 · hosted, not qualifying.** Subject `3f8bb7d65b8c8bd5d0ca18a654c6878ceaabbdae` on `qualification/rust-20261223-3f8bb7`. It contains the next minor line, its second review and [skill protection](#12-agent-skill-protection). [The run](https://github.com/sheeki03/tirith/actions/runs/51268759212) passed 25 of 27 jobs.

| Job | Result |
|---|---|
| Linux x86_64 workspace | 10,911 passed, none failed, 88 ignored |
| macOS workspace | 10,792 passed, none failed, 88 ignored. The five `protected_framing` cases that fail in the local session passed here |
| Rust 1.89.0 workspace, Linux | 10,948 passed, none failed, 88 ignored |
| Windows workspace | **Failed:** 9,175 passed, one failed, 18 ignored. All skill tests passed |
| Clippy | **Failed** on two lines |
| Cargo Deny | Passed on all three locks. This job failed in the tenth attempt |
| Contract jobs on Linux, macOS and Windows | Passed, with all four mutants killed. Bootstrap mode, so the indexes stay `incomplete` |
| PowerShell console on Windows and macOS | Passed |
| Android | Compiled and linked. No device run |

**The two failures.** Both are corrected, and the [twelfth hosted attempt](#twelfth-hosted-attempt) confirmed it.

- `shipped_partial_record_reviews_are_complete` edits an embedded JSON file. The Windows checkout had changed its line endings, so the edit found nothing. Commit `0eac7306` keeps this file and the list of skill sources byte-identical on every platform. Tirith read both files correctly in either form.
- Clippy 1.100.1 asked for two newer standard functions in Linux-only code. Local runs used 1.99.1 on macOS, which does not compile that code. Commit `3edcb0a2` follows both lints.

**CodeQL.** [Both jobs](https://github.com/sheeki03/tirith/actions/runs/51268759171) passed, with 220 Rust results and one workflow result. The hosted job keeps only the number, so the same version, 2.27.7, ran locally on the same commit. It gave 222 and one.

- None is in the skill code. 162 are in tests.
- Three of the other 60 are on lines that this branch changes: a session ID printed for Tirith's own hook, an error that is redacted first, and a webhook that is parsed only after its signature is verified. No correction is needed.
- The nine Windows pointer results follow a successful system call. The nonce result starts as zeros and is filled with random bytes on the next line.
- The other 47 say that a secret may reach the output. In 42 the source is the call in `redact_supported_secrets`, and the value that flows on is its cleaned text. The other five print a shortened session ID, a folder, fixed error codes, a count and a file path. This settles these results. It does not prove that every message is redacted.
- The workflow result concerns a checkout of an ancestor of `main` with read-only rights.

The upload job needs a protected `main`, so the repository has no stored CodeQL analysis.

### Twelfth hosted attempt

**2026-12-23 UTC · Rust 1.89 · hosted, not qualifying.** Subject `85f8b9160a7cd4e3e60d2d6561112452f46f0cfc` on `qualification/rust-20261223-85f8b9`: the previous subject with its two corrections. [The run](https://github.com/sheeki03/tirith/actions/runs/51275193778) passed **all 27 jobs**, the first attempt in this register to do so.

| Job | Result |
|---|---|
| Linux x86_64 workspace | 10,911 passed, none failed, 88 ignored |
| macOS workspace | 10,792 passed, none failed, 88 ignored |
| Windows workspace | 9,176 passed, none failed, 18 ignored |
| Rust 1.89.0 workspace, Linux | 10,948 passed, none failed, 88 ignored |
| Clippy, Cargo Deny, contracts, PowerShell consoles | Passed |
| Android | Compiled and linked. No device run |

[CodeQL](https://github.com/sheeki03/tirith/actions/runs/51275193810) again gave 220 and one results. Later commits on `owner/skill-protection-7051e317` change only this file.

**What this does not establish.** Every contract index is still in bootstrap mode, and the 26 rows are pending. No timing cohort, Android device, installed Scoop or live editor was involved. A branch run is not evidence for `main`, a release candidate or a shipping artifact.

### Thirteenth hosted attempt

**2026-12-24 UTC · Rust 1.89 · hosted, not qualifying.** Subject `da3c742fa9e992364618e6bd5313f252d8c620a0` on `qualification/rust-20261224-da3c74`. It adds the [speed work](#speed-work-on-the-next-minor-line) and [what followed it](#work-after-the-speed-commits). [The run](https://github.com/sheeki03/tirith/actions/runs/51543300556) passed 24 of 27 jobs. The Linux and Rust 1.89.0 workspaces each passed 10,933 tests, none failed.

| Failed job | Cause | Correction |
|---|---|---|
| Windows workspace: 9,183 passed, five failed | One fault in Tirith: setup refused a Kiro folder that Windows reports in its long form, `\\?\C:\…`. Four test mistakes: two expected a quoted Python, one mixed path separators, one flushed a file that was open only for reading | `2121f0f4`, `2af0abb5` |
| PowerShell 7 console on Windows | The test driver read a file while its rename was still finishing. Tirith had decided correctly | `1b1ae875`: only this Windows refusal is tried again, for at most two seconds |
| macOS workspace | All 10,820 Rust tests passed. The [collector's own test](../scripts/test-shell-resource-observer-macos.py) failed, because System Integrity Protection is off on that Mac | `3a753cea`, see [the collector](#work-after-the-speed-commits) |

[CodeQL](https://github.com/sheeki03/tirith/actions/runs/51543300486) gave 220 and one results, as before.

### Fourteenth hosted attempt

**2026-12-24 UTC · Rust 1.89 · hosted, not qualifying.** Subject `2af0abb5475c9c65010c252e6c348d045531b92b` on `qualification/rust-20261224-2af0ab`: the previous subject with its four corrections. [The run](https://github.com/sheeki03/tirith/actions/runs/51554604720) passed **all 27 jobs**.

| Job | Result |
|---|---|
| Linux x86_64 workspace | 10,933 passed, none failed, 88 ignored |
| macOS workspace | 10,820 passed, none failed, 88 ignored |
| Windows workspace | 9,188 passed, none failed, 18 ignored |
| Rust 1.89.0 workspace, Linux | 10,933 passed, none failed, 88 ignored |
| Clippy, Cargo Deny, contracts, PowerShell consoles | Passed |
| Android | Compiled and linked. No device run |

[CodeQL](https://github.com/sheeki03/tirith/actions/runs/51554604440) again gave 220 and one results. What the [twelfth attempt](#twelfth-hosted-attempt) does not establish, this one does not establish either.

### Fifteenth hosted attempt

**2026-12-24 UTC · Rust 1.89 · hosted, not qualifying.** Subject `5bc3bf0d614ba6f720f5fda9f66ae7165f06b44c` on `qualification/rust-20261224-5bc3bf`: the previous subject with the first fix for #303, ten updated actions and Cosign 2.6.6. [The run](https://github.com/sheeki03/tirith/actions/runs/51566800633) passed 25 of 27 jobs. The Rust 1.89.0 workspace passed 10,937 tests and Windows 9,188 tests, none failed.

| Failed job | Cause | Correction |
|---|---|---|
| Linux workspace: 10,936 passed, one failed | A race in the test that interrupts checks. A check removes the finished receipt of the one before it. When the last ones were all cut off, none was left to find | `14cfb53f`: the last check runs undisturbed |
| macOS workspace: 10,823 passed, one failed | A race in the session test. It asked for the session of a zsh that had already ended, and macOS does not answer that | `14cfb53f`: the fixture creates the session itself and does not ask |

Tirith was right in both. The Linux race was in the thirteenth and fourteenth subjects too and did not show there; the macOS one is older. [CodeQL](https://github.com/sheeki03/tirith/actions/runs/51566800511) passed. A review of the same subject changed the #303 fix afterwards, in `1b99b7dd`, so this run does not cover the final form. The pull request does.

### Earlier control results

These earlier observations describe only their original subjects. The [execution record](#execution-record) keeps failed attempts separate.

- **Commands and static inspection:** escaped key material and injected environment assignments remained findings; harmless delimiters, literal clears and option values stayed allowed. Later destinations remained visible. Both graphs inspected all 141 members of the reported wheel without loading it, with no findings or gaps. Exact EOF permitted a full hash; a short read did not. Evidence from separate members could not establish a chain.
- **Policy and providers:** authority was resolved before exclusion and I/O errors. Scoped exemptions preserved module case. Checks retained exact npm build distinctions and positive results on partial pages; a legacy negative could not establish absence. Public and mixed origins retained offline coverage gaps; loopback-only checks did not inherit a public lookup gap. Provider checks are not observations of network effects.
- **Workflow and dependency controls:** earlier local workflow, retention, dispatch and release fixtures passed after corrections. Fourteen matching advisory exceptions were current at the earlier check, not cleared. Both isolated 1.89 dependency-policy checks passed without exceptions. Recheck expiry, both locks, compiled consumers and the actual hosted attempt.

### Reproducing the observations

Use the [task locators](#10-execution-order-and-working-procedure) from a clean checkout at the selected revision. Keep the exact control list, expected outcomes and bounds independent of the outputs. For #295, run these on the separate patch and preserve the reference failure independently:

```bash
cargo +1.83.0 test --locked -p tirith-core --lib output::tests::issue_295_
cargo +1.83.0 test --locked -p tirith --test remediation_layout
cargo +1.83.0 test --locked -p tirith-core --test c00_contracts
cargo +1.83.0 test --locked -p tirith --test c00_cli_compatibility
```

These four filters do not include the eight separately selected state-contract/rollback cases. Require those as well, on the **patch's** contract-1 state, before comparing the 31 outcomes. Do not substitute tests for the integrated contract-2 migration.

On a suitable Linux host, require user and network namespaces, `iproute2`, `setpriv`, Python 3 and `strace` with `--kill-on-exit`. Use the [isolation controller](../scripts/certify-offline-effects.py) and `cargo test --locked -p tirith --test offline_network_matrix -- native::combined_offline_io --exact --nocapture --test-threads=1 --ignored`. Require one executed test, all route witnesses, the online control and complete teardown. Missing prerequisites leave the observation open.

Test the [offline verifier](../tools/qualification/rust/src/main.rs) separately with `cargo +1.83.0 test --locked --manifest-path tools/qualification/rust/Cargo.toml` and the same command on `+stable`. For [observation replay](../tools/qualification/rust/src/observe.rs), pin the plan and reviewed inventory before capture. Retain unmodified stdout and a controller receipt for each exact invocation, bound to the same build and attempt. Separate stderr from the transcript. Missing evidence, failed execution or unexpected observations cannot count as passes. Keep raw captures out of public reports.

### Acceptance gates

Apply these rules to the exact subject. The [earlier controls](#earlier-control-results) and [signed comparison](#signed-050-comparison) are not transferable.

| Boundary | Required outcome before closing |
|---|---|
| Command delivery and receipts | Failed consumption cannot deliver a command, including after recovery observes a previous commit. Check both retry clocks, binding to offline mode and acknowledgement, stale-policy refusal and the final approval decision. A signed executable swap is not persisted-state rollback: contract 2 reads 1 and 2, but a contract-1-only image cannot be admitted as a rollback reader for the new state. |
| Managed shells | Exercise the actual approved hook, physical target and image digest, profile conflict and operation undo. Preserve the live edit on cancellation, changed text or selection. Verify diagnostic streams and natural process exit independently of cleanup. |
| Policy and analysis | Refuse unavailable policy before client, scan, review or provider work. Retain later denied destinations, bounded byte omissions, per-invocation native facts and partial network outcomes. Recheck real adapters and the reported wheel, not just rule matches. |
| Build and release | Reject mixed attempts, missing native observations, stale or aliased uploads and a report without its underlying cohorts. Compare the signed **v0.5.0** archive to the candidate; keep development comparisons diagnostic. No upload or publication follows from a local success. |
| Updates and audit | Bind downloads to their observed bytes and times. Prove a rejected update never reaches the downloader and a valid control does. Rehearse partial publication, held writers and mixed-version rotation with the signed current release. |
| Proposed minor line only | Replay ambiguous stored dates, leases at expiry, archive readers, bounded reporting, trust UI and service clocks on the exact 1.89 candidate. The floor and the public types are [decided](#6-dependency-and-toolchain-track); a release is not authorized. |

### Shell startup and upgrade diagnostic

**2026-12-21 UTC · #281 and #285 · local only.** The [capability request](../crates/tirith/src/cli/check.rs) can return a fresh session ID with the receipt protocol, saving one process launch. Registration remains a separate direct child. A failed or malformed combined response cannot supply a session or select a protocol. Older binaries still use two requests. The [direct startup driver](../crates/tirith/tests/startup_components.rs) measures those requests separately, not the combined timing below.

A separate Rust process driver (`be23eb468eb1`) ran nine alternating rounds per probe shape on macOS ARM64, with 90 launches and 54 distinct IDs. Median paired savings against the parent were 15.24 ms for Bash and 13.25 ms for the working-directory probe used by Fish and zsh. These are process costs, not a terminal speedup.

The independent driver `49fb7b88abfb` checked 54 fresh terminals: three rounds per shell with no hook, signed v0.5.0, the earlier build, a matched parent, the trial and its identical repeat. All protected runs used their own hooks and verified generation `1797827330391`, with three warm submissions, audit, receipt, refusal, recovery, policy and ordered-effect checks. Local release-profile builds used Rust 1.97.0. The earlier binary `207c337d6a85` and rebuilt parent `d76de1adbe4f` had matching hooks but distinct executable bytes.

| Startup (ms) | Trial minus matched parent, median paired | Absolute trial vs identical repeat, median paired |
|---|---:|---:|
| Bash Enter | −15.16 | 33.14 |
| zsh | −8.92 | 29.89 |
| Fish | +2.16 | 4.41 |

The variation between identical images was larger than the change in every shell. Retain only the launch-count result. Do not infer better startup or warm command latency. On separate conformance runs two Linux batches hit the outer deadline; all 20 cases passed individually on the two guest images. One of 65 macOS PTY owners needed cleanup after leader exit and EOF. Cleanup passed; that session is not a natural-exit timing sample.

**Mixed installs.** Directly sourcing the published Bash script against the trial missed the required recovery instruction. That combination remains unsupported. For Bash, Fish and zsh, [managed initialization](../crates/tirith/src/cli/init.rs) now checks the requested installed script against the running CLI. An implicit mismatch uses a verified private bundle or emits no activation. A deliberate `TIRITH_SHELL_DIR` mismatch stays explicit with version unknown. Start a fresh shell after upgrade.

On a separate supported build, 234 selected checks passed with ten ignored. [Live Bash](../crates/tirith/tests/shell_conformance.rs) rejected an earlier verification after its private script changed, kept the evidence intact and delivered the next allowed line once. Full doctor and compatibility reports distinguished all six [on-disk sources](troubleshooting.md#shell-hooks-not-loading) without repairing a stale copy. This does not update an already loaded hook.

**Joined startup and upgrade check · macOS ARM64, Rust 1.83.** An explicit directory must contain a readable regular script for the requested shell. A missing script stops activation without falling back. If a package shares the private `shell` directory or just its `lib` directory, initialization selects a separate bundle. If both locations overlap the package, it stops before writing. [Read-only discovery](../crates/tirith/tests/check_request.rs) makes the same choice.

On this build, 17 selections passed 422 tests and reported 44 ignores. The separately selected session tests recorded 67 natural exits, each with EOF and native cleanup. These checks do not qualify timing. The same binary kept the task gate off, the Web3 defaults unchanged in all seven templates, and the seven default Unix MCP tools in order. It refused the preview-only task tool. With signed generation `1797827330391`, only `1.95.6` and `1.95.7` of `@solana/web3.js` versions `1.95.5`–`1.95.8` were listed as malicious. This is not a shadow publication or a rollback rehearsal.

### Integrated shell and provider diagnostic

**#285 and #289 · macOS ARM64, local only.** The [CLI parser](../crates/tirith/src/main.rs) builds only the shell command group for an exact first shell subcommand. Leading root flags, other commands, completions and the manual keep the full graph. In 15 paired Rust 1.97.0 measurements per operation, median parse savings were 0.44 ms for `check`, 0.37 ms for receipt consumption, 0.35 ms for capability and 0.39 ms for registration. The full-graph fallback difference was smaller than repeat variation. Each of 54 command cases matched the parent on exit, stdout and stderr, independently on Rust 1.83 and on the 1.97.0 release build.

The [cache reader](../crates/tirith-core/src/threatdb_api.rs) moves an already validated payload instead of reconstructing it. At 4,096 records, the isolated conversion went from 4,108 allocation requests (2,851,320 bytes) to zero. Reading, duplicate detection, bounds, typed decoding and the original deadlines still apply. One earlier offline check reported a cache miss at the limit. A separate instrumented run saw the cache read take 282 ms with 246 ms left in its service window. That demonstrates one way to miss, not the cause of the earlier result. An expired offline lookup now reports both facts; it does not claim the record was absent.

**Default logging, managed startup.** The unchanged external driver `49fb7b88abfb` ran 45 fresh terminals: three rounds per shell, a no-hook reference, signed v0.5.0 `e86179e44459`, matched parent `91653ff02ef6`, integrated image `ad93e11487f3` and an identical-image repeat. The nine no-hook sessions supplied the reference. All 36 protected sessions used their own hooks and the same verified generation `1797827330391` and passed receipt, audit, refusal, recovery, custom-policy and ordered-effect controls. Local images used Rust 1.97.0 release settings. Values are medians of the three session percentiles in ms. Each session had only three warm submissions, so its p95 is its maximum.

| Warm p50 / p95 | Signed v0.5.0 | Matched parent | Integrated | Identical repeat |
|---|---:|---:|---:|---:|
| Bash Enter | 323.74 / 345.58 | 217.17 / 220.88 | 213.21 / 225.34 | 216.28 / 225.01 |
| zsh | 271.47 / 277.97 | 190.23 / 205.50 | 184.03 / 192.23 | 178.28 / 178.70 |
| Fish | 287.65 / 297.71 | 183.50 / 187.66 | 183.06 / 190.78 | 180.32 / 191.27 |

The integrated p95 was worse than the parent for Bash and Fish. In zsh the 13.27 ms difference was smaller than the 13.53 ms gap between identical images. The 50 ms target remains unmet. Do not add isolated parse savings to the terminal results or treat this as a release speedup.

On the same source, 16 Rust 1.83 selections passed 376 tests, with 40 ignored invocations. The explicit session selection recorded 67 natural exits with EOF and native cleanup. The separate Linux ARM64 run passed five provider controls, ten parser and receipt cases and the six-cell [offline matrix](../crates/tirith/tests/offline_network_matrix.rs). The optimized Mac image kept the seven-template defaults, seven Unix MCP tools, preview refusal and signed package version boundaries. These results precede the additional cache and Linux fixture tests and do not qualify another revision.

**Separate cache boundary checks.** On macOS ARM64 (Rust 1.83 and the optimized 1.97.0 image) and isolated Linux ARM64, the [consumer test](../crates/tirith/tests/offline_network_matrix.rs) exercised complete and unmarked 4,096-record pages plus a 4,097-record page. The CLI and daemon retained the last in-bound KEV hit and blocked, distinguishing unknown coverage from proven overflow. Registered checks rejected a new positive and, under a fixture-only warning policy, changed evidence even when the action stayed `Warn`. Restoring the original page allowed one consumption, not replay. This is not proof that a large cache will always fit the time budget.

**Separate work-accounting failure.** On the local integration, a forced Tier-1 comparison charged 1,977 units in the eager path and 1,889 in the reused path. The original binary passed alone. With fixed inputs, 40 paired comparisons agreed. Forcing a previously loaded database to refresh after the alternate comment reading reproduced the difference: two charges for a 33-byte reading and its 11-byte nested command. Resetting the test cache as well as the fixture paths yielded 1,889 on both sides. This establishes a mechanism, not the timing of the original failure. [Isolate the fixture](../crates/tirith-core/src/engine.rs); do not change runtime refresh, work limits or the equality check.

### Receipt and installation diagnostic

**#281 and #285 · macOS ARM64 · local only.** [Receipt preparation](../crates/tirith-core/src/execution_state.rs) reuses an already validated binding only within one locked open. Both ledger slots are still checked, the sidecar is read independently and no durable write is removed. [Drift controls](../crates/tirith-core/src/execution_state/shell_receipt_storage_tests.rs) cover changed contents with the same instance and generation, a removed sidecar with a conflicting legacy marker, and a matching sidecar arriving late.

| Retained records | Previous preparation (ms) | Changed (ms) | Identical repeat (ms) |
|---:|---:|---:|---:|
| 0 | 0.478 | 0.467 | 0.472 |
| 1 | 0.503 | 0.490 | 0.479 |
| 32 | 3.086 | 2.796 | 2.789 |
| 200 | 5.204 | 3.770 | 3.847 |

The reductions at 32 and 200 records exceeded repeat variation in this interleaved Rust 1.97.0 preparation test. At one record the median paired difference was smaller than that variation. Separately, all 266 [canonical JSON](../crates/tirith-core/src/audit.rs) byte comparisons matched, including an insertion-ordered map build. At 200 synthetic records the median fell from 473 to 183 µs and allocation requests from 8,031 to 12. This measured instrumented rendering, not signing or writes. Do not add the two results.

**Managed installs.** Earlier setup wrote into packaged directories when `shell` and `lib` crossed and replaced a packaged loader if its library was absent. [Selection](../crates/tirith/src/cli/init.rs) now protects both directories of each discovered installation, including partial ones. [Diagnosis and activation](../crates/tirith/tests/check_request.rs) agree on the private location. If neither location is private, initialization refuses before publishing. Eight disposable layouts passed separately on Rust 1.83 and the optimized 1.97.0 image.

The macOS 1.83 selection passed 359 tests with 39 ignored invocations. The ten opt-in session tests recorded 67 natural exits with EOF and native cleanup. Linux ARM64 separately passed 71 selected tests, including the six-cell offline observation, with eight ignored invocations across the selections. Ignored invocations are not passes. The optimized CLI preserved the seven template defaults, Unix MCP tool order, preview refusal and signed package version boundaries.

**Default logging, managed startup.** The same external driver `49fb7b88abfb` ran 45 fresh terminals with generation `1797827330391`: nine no-hook references and 36 protected sessions. Each protected image used its own hooks and passed audit, receipt, refusal, recovery, policy and ordered-effect controls. Local builds used the Rust 1.97.0 release profile. Values are medians of three session percentiles in ms; p95 within each session is the maximum of only three warm submissions.

| Warm p50 / p95 | Signed v0.5.0 `e86179e44459` | Prior `ad93e11487f3` | Changed `65604349fb26` | Identical repeat |
|---|---:|---:|---:|---:|
| Bash Enter | 324.24 / 330.48 | 223.74 / 226.24 | 211.16 / 238.01 | 223.23 / 226.10 |
| zsh | 279.42 / 286.35 | 195.96 / 207.03 | 185.66 / 189.06 | 188.54 / 211.86 |
| Fish | 289.48 / 296.81 | 182.06 / 187.97 | 182.73 / 201.44 | 189.86 / 195.10 |

Bash and Fish p95 rose against the prior build. The zsh difference of 17.97 ms was smaller than the 22.80 ms gap between identical images. Even the zsh first-command maxima differed sharply (630.98 versus 288.20 ms). No end-to-end improvement is established for this change. The 50 ms target remains unmet.

**Package lookups · separate computation diagnostic.** The [popular-name reader](../crates/tirith-core/src/threatdb.rs) needs only distance one. It preserves physical record order and consults the overlay only if no primary neighbor matched. Exact membership is a separate question. The [scalar comparator](../crates/tirith-core/src/util.rs) agreed with the full-distance oracle for all 116,281 ordered pairs through length four over four Unicode scalars. The old and proposed methods also matched on 1,146 query cases over the 191 popular records from generation `1797827330391`.

An allocation-counting Rust 1.97.0 driver measured exact membership and near-name lookup together, not full command checks. For one absent name, allocation requests fell from 1,530 to zero on npm, 1,229 to 124 on PyPI and 1,120 to 146 on crates.io. No network request or end-to-end latency claim follows from these counts. This change was not part of the 45 sessions above.

On the separate 1.83 build, 629 selected tests passed across the reader, hostname, risk, command, CLI and coverage paths. Sixteen offline comparisons against the same signed database matched the previous CLI. The twelve `threat-db explain` responses matched byte for byte. Four `check` calls matched on status, decision and ordered findings, including a known malicious package and a typo with a separate similarity finding. No packages were installed or executed.

### Cold redaction diagnostic

**2026-12-21 UTC · #285 · local only.** A command blocked for piping output to an interpreter still needs redacted evidence. The [value scanner](../crates/tirith-core/src/sensitive_assets.rs) checks for a possible label before compiling the named matchers. It still scans unlabelled wallet data, reports incomplete analysis and checks bare URLs separately. No policy, audit, receipt, database or process boundary changed.

The first trial searched for one literal at a time. Reject it: before the first label, repeated short misses rose from 0.35 to 3.20 µs. The one-pass trial measured 0.17 µs against 0.35 µs. Both trials used an independent driver. The second matched all 2,267 reference rows: 202 first-use labels, 2,020 additional cases and 45 other controls, including Unicode, malformed inputs and exhaustion. The targeted Rust 1.83 run passed 936 tests.

Five fresh processes per measurement and build, alternating order, Rust 1.97.0 release profile on macOS ARM64. These medians cover individual calls, **not** process startup. The first labelled value still compiles the full matchers and cost 0.34 ms more.

| First-use operation (ms) | Parent | One pass |
|---|---:|---:|
| Pipe rule including evidence | 15.21 | 2.19 |
| Shell redaction, no label | 13.13 | 1.01 |
| Bare RPC URL | 13.69 | 1.88 |
| Named password value | 13.47 | 13.81 |

**Separate managed zsh diagnostic.** The external driver `49fb7b88abfb` used signed v0.5.0 `e86179e44459`, parent `d8a4042ff0f0` and one-pass `207c337d6a85` with their own hooks and the same verified database `1797827330391`. All 17 sessions passed their applicable controls, including three no-hook references. Protected cases required ordinary audit, receipt, refusal, recovery and ordered effects. The repeat used the identical one-pass executable.

| zsh (ms) | Signed v0.5.0 | Parent | One pass | Repeat |
|---|---:|---:|---:|---:|
| Warm p50 | 356.59 | 183.55 | 181.78 | 180.67 |
| Warm p95 | 428.30 | 203.31 | 202.81 | 188.71 |
| First command p95 | 448.87 | 239.17 | 228.89 | 186.17 |
| Refusal p50 | 221.01 | 112.12 | 98.75 | 95.36 |
| Refusal p95 | 234.17 | 121.14 | 139.86 | 104.36 |
| Startup overhead p95 | 168.25 | 234.54 | 159.18 | 113.95 |

Warm rows are medians of three session percentiles with five submissions each. The other rows have only three samples per build; p95 is the maximum. The single three-command custom-policy session per local build measured 178.35 vs 203.66 ms p95. Warm p95 differed by 14.10 ms between identical builds, more than the 0.50 ms improvement over the parent. Retain the cold computation result only. Neither this sample nor the [earlier diagnostic](#apple-silicon-diagnostic) establishes a release speedup.

### Apple Silicon diagnostic

**2026-12-21 UTC · #285 · not a release comparison.** The first change avoids initializing unrelated text matchers on short commands. The previous and revised Rust readers produced identical outputs for 756 synthetic inputs across six detection contexts and three redaction surfaces. Normalization, malformed inputs and exhaustion remain in scope.

The second change enables RustCrypto's runtime-selected SHA-2 backend in the macOS ARM64 CLI package. It keeps full signed-file verification at both decision boundaries. In an isolated Rust 1.97.0 comparison, nine calls per build verified the same public message in 25.15 ms and 13.05 ms respectively (medians). Both rejected changes at all three selected offsets. This is not a shell timing.

The external [PTY driver](../crates/tirith/tests/shell_latency.rs) ran the shipping binary and two separately compiled Rust 1.97.0 release builds with their own managed hooks, default logging, the same verified database (`1797827330391`) and no concurrent local build. Both local builds include the text change. Each used three fresh zsh sessions with five warm submissions each. The repeat used identical accelerated bytes. Verify allow, audit, receipt, block, subsequent allow and custom-policy controls before counting a session.

| macOS ARM64 zsh (ms) | Signed v0.5.0 | Stock backend | Accelerated | Repeat |
|---|---:|---:|---:|---:|
| Warm p50 | 279.33 | 203.98 | 174.70 | 180.14 |
| Warm p95 | 286.95 | 209.26 | 182.67 | 182.92 |
| First command p95 | 283.49 | 209.93 | 180.50 | 179.68 |
| Refusal p95 | 178.65 | 124.93 | 110.65 | 109.28 |
| Startup overhead p95 | 118.63 | 109.11 | 108.17 | 110.36 |

Warm rows are medians of session percentiles. With five commands p95 is the session maximum; the other p95 rows use only three observations each. The custom-policy smoke used one session of three warm submissions per local build (212.17 vs 187.73 ms p95). All [objectives](#measurement-contract) remain unmet. Do not extrapolate to other processors, shell modes or installations.

### Signed 0.5.0 comparison

**2026-12-20 UTC · diagnostic, before the final review fixes.** The macOS ARM64 comparison used the signed shipping image `e86179e44459`, prior image `3efd884920fb` and uninstrumented Rust 1.97.0 release-profile image `f480320902dd`. A separately compiled external PTY driver from unchanged upstream code (`49fb7b88abfb`) used the same verified database (`c36d0a9967c6`) for all arms. These digest prefixes distinguish measurements, not release pins.

Three independent zsh sessions per arm each supplied five warm samples. No-hook, repeated signed-baseline (A/A) and post-refusal allow controls passed. Maximum A/A warm p95 separation was **2.46%**. The table reports session percentile medians, not pooled command percentiles. With five warm samples, nearest-rank p95 is the maximum.

| zsh measurement (ms) | Signed v0.5.0 | Prior | Newer staged build |
|---|---:|---:|---:|
| Warm p50 | 281.60 | 225.20 | 212.69 |
| Warm p95 | 292.59 | 252.86 | 222.29 |
| First command p95 | 315.97 | 243.97 | 235.46 |
| Refusal p95 | 169.24 | 149.42 | 129.12 |
| Startup overhead p50 | 121.55 | 111.93 | 113.60 |
| Startup overhead p95 | 166.00 | 160.00 | 143.10 |

Startup overhead p50 was **slightly worse than the prior build**. The single custom-policy smoke had only two warm samples, the higher at 218.43 ms. The [objectives](#measurement-contract) were missed. Earlier A/A results varied substantially. No speed or release claim follows without dedicated full cohorts and complete resource evidence, including macOS.

- **Startup and direct diagnostics:** natural teardown passed on all nine [startup component](../crates/tirith/tests/startup_components.rs) arms. Separate offline medians of three on the corrected build were 70.02 ms for allow preflight, 72.32 ms for consume including ACK and 41.96 ms for registration. A damaged single-hook repair went from 72.86 to 24.81 ms; an unchanged hook from 20.71 to 20.68 ms. These independent measurements cannot be added to the end-to-end profile.
- **Process images per Enter:** Bash and zsh went from seven to six, modern fish from nine to seven. Minimum fish 3.5.1 needs eight. No protection was disabled, service added or synchronization removed.
- **[Concurrent sessions and pressure](../crates/tirith/tests/shell_latency.rs):** two, four and eight zsh sessions produced 10, 20 and 40 ordered effects respectively. Empty, 128, 255, 256 and 257 slots passed exact pressure and recovery checks: 270 verdicts, eight effects, retained evidence protected on refusal. A refusal is not delivery. Do not transfer earlier pressure timings.

**Separate post-attempt phase probe, before the loader change.** A disposable instrumented Rust 1.97.0 build ran three private offline sessions with the signed 11,977,927-byte database and three without it. The warm command still starts fresh processes. Median database work with the signed file was 30.35 ms during preflight and 29.69 ms during consumption. Preparing the contiguous verifier input took 1.82 and 1.70 ms within those intervals. On uniquely owned loads, [the cache](../crates/tirith-core/src/threatdb.rs) now rearranges the fixed header instead of copying all sections. Require the original authenticated bytes after loading, and independent rejection of changes to the header, signature and payload in both formats. Never reuse a previous verification or skip checking the database. The probe does not measure the new implementation or establish an end-to-end improvement.

**Paired allocation evidence, not shell speed.** Before and after builds used separate outputs, identical workloads and locks, and Rust 1.97.0 release settings. Both passed the original resource ceilings. The paired medians of three warm, instrumented, single-thread runs counted allocation plus reallocation requests. Of 37 workloads, **36 decreased and one tied**; none had a higher sampled median.

| Core workload | Before | After |
|---|---:|---:|
| Ordinary clean input | 838 | 516 |
| Regex miss | 5,069 | 4,230 |
| Nested miss | 8,703 | 7,542 |
| Valid 128-rule parse | 10,671 | 8,490 |
| Last-rule error | 11,343 | 8,523 |

### Execution record

**Attempt history only.** Keep failures with their corrections. A later pass does not erase an attempt, make two builds comparable or transfer its results to the [staged observations](#pre-freeze-observations).

#### Reference and release controls

- The published output reproduced an escaped separator. Earlier reference checks also exposed numeric option findings, literal empty library-path blocks and two static findings on the reported wheel and source. Keep those controls separate from the scoped #295 patch.
- Commit `6a770ef9` preserves this register as it stood at the pause, before the three lanes were finished.
- Workflow attempts exposed ShellCheck findings, prohibited inline Python, a dispatch expression error and rejected upload receipts. A historical check refused unprotected `main`; the [later settings read-back](#current-checkpoint) does not prove tag, review or publication authority. An earlier dependency scan reported 16 unexcepted diagnostics per graph, distinct from the dated exceptions.
- The published profile manager left a separator LF on undo. Retain it. A same-slot setup refused automatic replacement, explicit repair installed one block and rollback to changed bytes was refused.

#### Decision, caller and retention controls

- **Workspace count correction:** use the final result of each Cargo test or doctest target, checked against its declared test count. Earlier totals included six one-test subprocess reports in the first four local comparisons. Exclude those reports, not their parent tests. This correction changes no exit status, ignored count, decision matrix or selected caller count.

- Earlier inventories rejected concatenated Cargo streams, missing socket and migration witnesses, and two extra tests in the decision harness. A missing helper left 241/242 macOS names admitted. Supplying the real helper restored the selection; the absence control must still fail. None of those inventories approves v4.
- The first macOS replay mismatches were broken stderr, two expiry-journal cases and an extra Bash preexec event. Keep those four distinct from the corrected 47 observations. Earlier native-output counts needed separate stdout and stderr capture.
- Five early shell trials wrongly required a literal command in redacted audit output. Reject them. Input-admission and path checks also failed. A missing workflow helper, an unsupported Perl case-fold invocation and a GNU-only checksum option on BSD were harness failures, not grounds to skip checks.

#### Runtime and native hosts

- Earlier controls exposed block loss, approval fallback and clock errors, legacy migration loss, overstated static evidence and key-metadata false positives. Other failures came from a loopback race, omitted JSON coverage, a redacted path expectation, assumed process-cache identity and treating a ledger file as proof of authority. Check actual effects. ACK can advance generation without adding an observation.
- Stock Bash 3.2 rejected interactive sourcing. Nested shells missed entry readiness; a loaded native run missed timeout and editor evidence. Isolated controls used the original limits. Debug Linux `shell_session_identity` first failed without the canonical embedded hook path; strict registration failed with container PID 1 rather than a real unprivileged shell parent. Both passed with the required environments.
- Darwin status was unavailable for unrelated processes. The corrected controls require positive identity and membership evidence. Earlier gateway attempts lost a reply or failed early-EOF cleanup. Debug audit rotators missed the 250 ms held-writer deadline; do not relax it.
- Native PowerShell failed narrow redraw. A later combining-character mismatch also occurred with no hook, so compare independent screens rather than relaxing cursor checks. The Codex override failure and upstream Hermes loader fixture incompatibility remain [separate limits](#installed-host-observations).

#### Protected timing and resource diagnostics

- Earlier A/A samples were noisy and two signed comparisons had slower startup. A load-sensitive PTY fixture, translated LF instead of Enter, wrong offline profile names and an incorrect expectation of silence on a skipped policy fetch invalidated attempts. Preserve input flushing and diagnostics. Earlier startup teardown failed; the nine later natural exits are separate.
- **Excluded allocation attempt:** Cargo reused the comparator in both arms sharing one target directory. Only the separate-output pairs above count. Earlier Linux resource observation failed on decorated PTYs and unlinked files. A corrected smoke does not replace full macOS resource observations.
- **Cost attribution:** an isolated immutable-data worker added startup, authentication and IPC cost over direct warm matching. Reject deployment. **Durability decision:** interruption cases still require separate consume, ledger and ACK writes. Since 2026-12-23 these writes keep their order on macOS [without waiting for the drive](#speed-work-on-the-next-minor-line). Earlier provider diagnostics reduced mixed requests/clients from 12/12 to 9/1 and cold complete work from 5/5 to 4/1; warm and offline hits stayed at zero. Counts are not service timings.

#### Network and source recovery

- The first isolated run matched 34/42: seven offline transport attempts and one online daemon fallback. Later online controls still failed, including a trial overridden by ambient offline mode. A musl DNS refusal took about 5.68 seconds. Keep that regression, dotted/undotted host distinctions, stale page fixtures and both address families in scope.
- Earlier source attempts failed baseline fetch, ancestry comparison (HTTP 422), aggregate fetch deadlines, refetch or registry capture. Two publication size observations needed reconciliation. Three watcher fixtures exceeded the outer deadline under compilation; all 21 passed with the original deadline and single-read identity check. The [later source evidence](#4-threatdb-recovery) does not retroactively complete those attempts.

#### Dependency and reader comparisons

- Packaging refused a modified checkout; a later registry fetch failed. Fresh published and packaged consumers on Cargo 1.83 failed on edition-2024 manifests (`time-core`, `deranged` and, in a separate trial, `cpubits`). Neither a cached build nor a locked check resolves fresh consumption.
- Early trials exposed Clippy diagnostics, unresolved maintenance advisories, historical clock/comparator integration failures and a ZIP CRC rejection regression. Later isolated ZIP controls passed, including malformed streams, EOF and partial-prefix cases. The [reader comparison](#reader-comparisons-before-freeze) still excludes two historical dates from automatic migration.

Use `planned`, `active`, `parked`, `blocked`, `verified` and `released` as distinct states. Rows without a state are planned. Mark verified only with the exact source revision, affected surface, reproducible check, platform, result and durable evidence reference. Mark released only after confirming the distributed artifact. Changed inputs invalidate the affected evidence. Record failures and successes; keep user commands, sensitive inputs and machine paths out of this register.

### Reconstructing a comparison

Start from the reviewed upstream revision in a clean checkout. Select one item from the [queue](#10-execution-order-and-working-procedure), its prerequisites and its independent controls. Reproduce the baseline result before comparing the candidate. If a historic build, harness or input cannot be authenticated, mark its evidence unavailable and collect a new, separately identified attempt. Never modify the reference checkout to supply missing controls. Keep the [freeze record](#freeze-and-evidence-protocol) outside the subject tree.

## Stop conditions by area

| Area | Pre-freeze status | Required decision or stop condition |
|---|---|---|
| [1. Release](#1-release-strategy) | 0.5.1, 0.5.3, 0.5.4 and 0.5.5 shipped; #295 is part of all four. | Choose the class, establish all applicable gates and verify the exact default-branch head. Do not mix migration work into the patch. |
| [2. Latency](#2-shell-latency-and-modular-execution) | Protected samples and allocation comparisons are diagnostic. So are the local measurements of the [speed work](#speed-work-on-the-next-minor-line). | Require full paired cohorts and resources. Audit-disabled timing and refusal without a recovery control do not count. |
| [3. Rust contracts](#3-rust-only-security-contracts) | Independent local review, 26 formally pending. | Require the accepted prior inventory, each decision and obligation witness, and native evidence beyond finite bounds. |
| [4. ThreatDB](#4-threatdb-recovery) | New pins and compiler published on 2026-12-26. Tested updates are adopted every night. | Keep the last good revision when a trial fails or something unusual would be blocked. Three Go records stay partial. |
| [5. Repository controls](#5-security-operations-and-repository-controls) | Four settings observed; enforcement blocked. Publication rehearsed by a test-only caller with synthetic receipts and an unprotected `main`. | Prove a live checked route with minimal authority. No blanket automation exemption or further administration. |
| [6. Dependencies](#6-dependency-and-toolchain-track) | 0.5.3 requires Rust 1.89 and passes the advisory gate with no exception. | Require hosted fresh consumers, all three locks and reader compatibility on the release candidate. |
| [7. Issues](#7-issue-register) | Local corrections and host observations are scoped. | Require paired positive controls and end-to-end caller effects. Do not close an issue on adapter responses alone. |
| [8. Ownership](#8-independent-ownership) | Independent work only. | Preserve attribution and reporting access. No proposal is an implementation base. |
| [9. CI](#9-ci-and-release-evidence) | Hosted qualification and retention open. | Require exact nonempty native selections and independent producer, verification and upload evidence. Bootstrap cannot qualify. |
| [10. Integration](#10-execution-order-and-working-procedure) | 32 items tracked below. | One owner per shared primitive; keep comparisons attributable, changes reversible and holds explicit. |
| [11. Review](#11-independent-security-review-handoff) | Private package unsent. | Freeze this file with the subject. Keep later evidence separate; historical counts are not current vulnerability counts. |
| [12. Agent skills](#12-agent-skill-protection) | Released in 0.5.3 after two reviews and hosted runs on Windows, Linux and macOS. | Require hosted Windows and Linux runs. Do not claim that an inspected skill is safe. |

## 1. Release strategy

Choose the class **before** picking the version. Every class keeps all existing mandatory CI, native platform, packaging, signing, approval and publication gates. Apply the affected decision contracts to the exact candidate. A patch may omit unrelated new work, never required evidence. If multiple classes apply, take the union of their checks.

| Class | Intended scope | Additional conditions |
|---|---|---|
| Emergency security patch | Smallest compatible correction to the supported line, next unused patch version | A separately scoped fix on the existing supported branch retains all its required checks. A candidate using CI-08 must also supply its mandatory Windows and macOS console evidence, even with performance disabled. Require confidential disposition, regression, corrected result and affected callers. |
| Maintenance patch | Compatible reliability, setup and correctness changes | Relevant CI producer/retention controls, regression and compatibility cases, upgrade checks and user-facing limitations. |
| Performance release | Measured improvements and qualified compatible fixes | Maintenance gates plus comparable protected results, enforcement equivalence and resource limits under CI-06. No speed claim from an isolated engine run. |
| Architectural release | Compiler floor, dependency, state or public API migrations on a new minor line | Affected V1–V4 evidence, old/new reader and configuration compatibility, migration, rollback and supported-target matrix. |

No successor version is assigned here. Never reuse a published version. Breaking changes to the published 0.5 `tirith-core` library require the next minor line; preserve [stable CLI promises](compatibility.md) independently. Keep ThreatDB publication separate. A security fix mixed with an optimization must meet both sets of gates or be split.

**Current split, not release approval:**

- **Maintenance patch:** the separate five-file [#295 human-output correction](#7-issue-register) starts from `6f406e88`, not the integrated tree. Start `Safer:` on its own line for a download piped to an interpreter. Limit the change to the relevant command helpers, output template, rendering and unit cases, `remediation_layout` and matching changelog and compatibility text. Preserve 1.83 dependencies, public signatures, the old exhaustive Rust consumer, JSON 3/4, receipts 3/4 and persisted-state reader `[1]`. Require contract-1 upgrade and rollback evidence. Exclude the new compatibility generator and assertions requiring offline receipt formats. No #294 redraw, latency, policy or storage changes. The [31 local patch checks](#pre-freeze-observations) are necessary but insufficient.
- **Next minor:** jointly qualify `MigrationError::InvalidField`, policy migration and validation, offline receipts 5/6, compatibility generation and readers `[1, 2]`. Run `policy_migration_contract` and `contract_one_rollback_cannot_strand_offline_receipts`. Refuse a contract-1-only replacement even with empty stores; prove recovery with a compatible reader. The 1.89 floor and public date types are [decided](#6-dependency-and-toolchain-track); recovery of out-of-range historic values still needs a rehearsal on real state. [Agent skill protection](#12-agent-skill-protection) belongs to this line too.

Scope the correction, not the mandatory gates. Resolve affected dispositions first. If the selected workflow requires the reviewed v4 suite or fresh consumers, a bootstrap or failed consumer **blocks** the patch; do not waive it or import a breaking dependency change to clear it.

**Three decisions:** shipping a scoped release requires its class checks; inviting an audit requires an honest frozen evidence package; declaring the programme complete requires candidate evidence for INV-01–21 and the applicable historical closure gates. None implies the other two. See [section 11](#11-independent-security-review-handoff).

## 2. Shell latency and modular execution

**What is known.** [#285](https://github.com/sheeki03/tirith/issues/285) contains reporter observations, not a reproducible current baseline. The [hook client](../crates/tirith/src/cli/check.rs) excludes `--approval-check` from the ordinary daemon path. Receipt preparation and consumption each request full analysis, fresh policy and applicable inline enrichment; for an allowed command in zsh and fish, one process now does both. [Engine microbenchmarks](../crates/tirith-core/benches/perf.rs) exclude process startup, shell helpers and durable state. Do not subtract those numbers from interactive measurements to estimate savings.

### Measurement contract

**Separate driver from subject.** Use the signature-verified published executable for shipping comparisons. For diagnostics, build the unchanged reference in its untouched checkout. Build the test driver in a separate checkout. Select the exact binary and its own materialized hooks together through `TIRITH_CERTIFY_BINARY` and `TIRITH_CERTIFY_HOOK_DIR`; require the requested family via `TIRITH_CERTIFY_SHELLS`. Use [package certification](../scripts/certify-shell-package.py) for bundle identity and conformance, not as a stopwatch. Pin one driver revision for both arms. If instrumentation changes the binary, label that run diagnostic and repeat the end-to-end comparison on uninstrumented artifacts.

The [PTY helper](../crates/tirith/tests/pty_support/mod.rs) clears the environment, sets `TIRITH_LOG=0` and `TIRITH_OFFLINE=1`, and isolates HOME/XDG. Keep these defaults for conformance. Override them **inside the benchmark fixture**: remove `TIRITH_LOG` for normal logging and remove `TIRITH_OFFLINE` for normal online policy. Verify the local audit effect in the isolated data directory after the timed operation. No real user profiles, credentials, package installs or command history. Use controlled endpoints and synthetic data for provider cases; if substitution changes the binary or policy, label the result separately.

| Profile | Audit / network | What the row establishes |
|---|---|---|
| Unprotected shell | No hook | Shell and signal overhead only. Never a protected result. |
| Engine only | Off / off | Warm computation and allocation costs only. |
| Protected offline | On / cache only | Real local enforcement including audit and receipt I/O. Test hits and misses. |
| Protected default | On / normal defaults | Primary user-facing comparison. Use inert local commands and a fresh verified DB; separate update-due runs. Do not silently disable refresh. |
| Custom policy | On / same as default | Separate nonmatching, matching and mixed policies; prove activation with a matching control. |
| Package operation | On / controlled providers | Complete, slow, unavailable and truncated results. Count requests per provider and both receipt stages where reached. |
| Concurrent terminals | On / controlled | One, two, four and eight isolated shell sessions sharing the intended registry; check per-session delivery and contention. |
| State pressure | On / controlled | Empty, populated, one slot left, at capacity and over capacity. Distinguish correct refusal from successful delivery. |

**Clock and outcome.** Measure startup from process creation to an input-ready shell. Synchronize the typed buffer before timing Enter with a monotonic clock. Record the first protected line before probes warm the path; run controls afterwards in that session. A fresh process is not a cold OS cache. Include all processes actually reached, shell helpers, inline enrichment, locks, persistence and retirement. Exclude human think time only. Never infer elapsed time from `timings_ms`, an echo, a sleep or a polling interval.

| Decision | Timed endpoint | Independent correctness check |
|---|---|---|
| Allow | First execution-only signal from an inert command, correlated to this sample | Exactly one ordered effect through teardown and expected receipt/ledger observation for the active channel. |
| Warn | Warning rendered and permitted command delivered | Exercise first warning and intentional display suppression separately. Verify one effect and unchanged obligations. |
| Block | Refusal rendered and shell ready for the next input | No blocked effect, including delayed delivery. A subsequent untimed allowed control must execute once. Never wait for a blocked execution marker. |
| Approval | Prompt ready; separately, response submission to the final outcome | Grant, rejection, timeout and terminal error. Grant alone cannot satisfy a pending acknowledgement. |
| Acknowledgement | Confirmation ready; separately, response to final outcome | Acceptance delivers once only if all gates permit. Rejection or missing answer does not deliver. |
| Error | Explicit diagnostic and observable resulting protection state | Check documented refusal or visible degradation, then recovery. Never count a fallback as a successful protected sample. |

Use an event-driven signal that cannot occur in command echo. For builtins use an instrumented shell observation outside the submitted command or a separate marker fixture; appending commands or redirections can change which rules run. Preserve and report the actual workload class. Verify registered session/channel and durable state outside the timer. Do not equate an execution observation with completion of every component. Missing or duplicate effects, wrong channel, failed negative control, unexpected fallback or timeout invalidate the cohort. Retain failures, not just successful durations.

**Qualification protocol**

1. Smoke the driver with one session per available blocking mode: allow, block, subsequent allow and a custom-policy control. Verify the audit-enabled run actually logs. Missing required shells are blocked, not passing skips. Smoke results cannot qualify percentiles.
2. Start with macOS ARM64 zsh and Linux Bash enter, zsh and fish. Exercise enforcing Bash preexec separately from both Enter and warn-only preexec. Demand actual refusal and subsequent single delivery in each enforcing mode; warn-only is not a substitute. PowerShell requires native interactive preflight tests, not a fictitious v3 receipt. Vary cwd, policy, state and concurrency one dimension at a time.
3. For each claimed configuration and each binary, collect at least **100 independent first-command sessions** and **500 warm samples across at least five sessions** per paired comparison. Run at least **three** paired comparisons on the same host class, alternating which binary runs first. Reset fixtures between arms; keep toolchain, driver, DB, storage and inputs fixed. Schedule the full matrix on dedicated runners, not in routine developer tests.
4. Report counts, errors, per-session variation and nearest-rank p50/p95/p99 per profile, host and comparison. Report startup separately. Treat p99 on small samples as descriptive, never a release decision alone. Capture CPU time, peak resident memory, launch count, lock waits and filesystem writes, including detached work. Keep timings and synthetic case IDs only; no commands, tokens, environment dumps or raw PTY logs in public results.
5. Before candidate runs, calibrate noise with repeated unchanged-vs-unchanged pairs. Record per-host tolerances for latency and resources in the reviewed benchmark configuration. Require the target profile's median paired p95 improvement to exceed its noise tolerance and no required profile or resource to regress beyond its tolerance. An inconclusive comparison cannot support a speed claim. Always report the absolute objectives below, including misses. No relaxation of enforcement to meet them.

| Metric | Initial objective | Stretch objective |
|---|---:|---:|
| Warm local p50 | 20 ms | 5 ms |
| Warm local p95 | 50 ms | 15 ms |
| Warm custom-policy p95 | 75 ms | 25 ms |
| First protected command p95 | 150 ms | 75 ms |
| Shell startup overhead | 100 ms | 40 ms |
| Local warning/block decision p95 | 100 ms | 40 ms |

### Execution boundaries and work items

Modules are not themselves a performance improvement. Keep ordinary Rust calls and a single owner of each decision. Skip a computation only when none of its results or effects can affect the decision, evidence, diagnostics or required persistence. No plugin loader, runtime model call, permission cache or new privileged service.

**Dispatch contract:** separate input capture, fast-exit eligibility, detection, provider enrichment, policy decisions, presentation and durable execution. Keep these boundaries in existing modules where possible. For each conditional module specify inputs, applicability, permitted effects, result, failure policy, reuse lifetime, invalidation triggers and on/off tests. Reuse existing typed results; distinguish these four outcomes at each decision boundary without breaking stable wire formats:

| Outcome | Meaning and caller obligation |
|---|---|
| Not applicable | A specific policy or input condition excludes this work. Record the reason; never claim inspection. |
| Completed | The declared scope was evaluated. Both findings and a negative result are possible. |
| Incomplete | Evidence is partial, unavailable or over budget. Keep proven findings and the gap; apply the existing gap policy. |
| Failed | Evaluation could not produce a valid result. Preserve the error and apply the surface's documented failure policy, not an empty success. |

Test both selected and skipped paths:

- A forced pass may skip a predicate whose only output is “run the full pass.” It must still resolve current policy, preserve the raw and alternate readings, apply custom rules and account for the work actually performed. A shared budget exhausted by any required scan cannot yield a clean fast exit.
- A disabled provider need not extract its exclusive inputs. An enabled lookup that times out or misses the cache in offline mode is **incomplete**, not disabled or clean. Do not carry a completed decision across the receipt boundary.
- A silent display may avoid formatting. It cannot skip policy diagnostics, audit, an interaction or a durable write. Compare externally visible effects as well as the returned verdict.

| ID | Implementation and failure cases | Exit evidence |
|---|---|---|
| PERF-01 | Build the external baseline driver first. Separately attribute startup, policy resolution/compilation, detection, enrichment, audit, lock waits, receipt writes, consumption and retirement with opt-in stage durations/counts. | Validated baseline pair and diagnostic breakdown. No secrets in reports. No instrumentation-only production claims. |
| PERF-02 · active | Separate Tier-1 eligibility probes from mandatory detection. Reuse a byte scan or nested bodies only for identical input, shell state, ignored ranges and required coverage. Preserve the shared work bound. | Compare forced-to-forced and ordinary-to-ordinary decisions, obligations, evidence and incomplete outcomes. Exercise both [golden](../crates/tirith-core/tests/golden_fixtures.rs) and [cross-cutting](../crates/tirith-core/tests/c19_cross_cutting.rs) reachability checks, alternate comments, inert offsets, nesting, history, bypass and budget limits. |
| PERF-03 | Defer warning-only URL extraction and avoid display clones when no suppression occurs. Do not skip the policy-diagnostic drain, output sanitization, audit or mandatory interaction on a clean-looking result. | Clean, advisory, strict warning, block, invalid policy, failed writer and contextual suppression cases preserve output and exit contracts. |
| PERF-04 | Measure helper launches; consolidate framing work only if exact byte count, final newline, stdout/stderr separation, private ownership and direct-parent identity survive. | Real PTY, missing helper, malformed frame, changed buffer, interrupted capture, duplicate delivery and fish terminal-mode controls. |
| PERF-05 | Profile the [receipt registry](../crates/tirith-core/src/execution_state/shell_receipt.rs) under pressure. Separate optional orphan maintenance from exact capacity accounting only if lock order and identity checks remain intact. | Capacity at limit and over limit, parallel writers, interrupted publication, lost response and no deletion of live evidence. |
| PERF-06 | Resolve one complete trusted policy per evaluation; remove redundant copies and compilation. Build DSL context only for applicable rules. Do not reuse mutable inputs between preparation and consumption. | Change policy, trust, cwd, inherited state, custom rules and database between stages. Recheck or refuse; never reuse authorization. |
| PERF-07 · retain writes and order | Preserve the current durability protocol. Keep Consuming ahead of ledger mutation and terminal evidence non-replayable. On macOS a write barrier keeps this order; only the wait for the drive is gone, by [owner decision](#speed-work-on-the-next-minor-line). | Crash before/after each persistence boundary, uncertain result, retry, reconciliation and ACK. See *Durability decision*. |
| PERF-08 · reject deployment | The [opt-in isolated trial](../crates/tirith-core/tests/immutable_worker_cost.rs) measured a helper for immutable rule data. Do not install a background service. | See *Cost attribution*. Reconsider only with a material improvement over warm matching, an authenticated boundary and refusal-preserving fallback. No persistent final verdicts. |

Use [shell conformance](shell-hook-conformance.md), the existing receipt state tests and both golden and cross-cutting Tier-1 safeguards. A faster path that no longer blocks its negative control is a failed run, not an improvement.

### Speed work on the next minor line

**2026-12-23 UTC · local only, not qualified.** Branch `owner/latency-b6d15a24`, on top of [skill protection](#12-agent-skill-protection). A profile of one ordinary zsh command showed where the time went: about half was waiting for the drive, the rest was starting two Tirith processes, each reading the whole threat database, and starting small helper programs.

**Owner decision, 2026-12-23.** On macOS, Tirith no longer waits for the drive on every command. It still makes every write, in the same order. macOS keeps that order with a write barrier, so a power cut can lose the last entries but cannot leave a damaged or reordered state. A receipt names the running shell, which a power cut ends, so a lost entry cannot allow a second use. Organizations that need each audit entry on the drive before the command runs set `audit_flush_to_disk: true`. This replaces the earlier rule that every write waits. Linux and Windows are unchanged.

| Commit | Change | What stays the same |
|---|---|---|
| `0c37cf8e` | Write barrier instead of a full flush on macOS, and the `audit_flush_to_disk` setting. A repository policy can turn it on, not off. | Every record, its order and each interruption case. |
| `e1e190cb` | The zsh hook creates, reads and removes its two capture files itself. | Exact byte count, final newline, private ownership. The helper programs remain the fallback. |
| `696b3b6b` | Large secret and wallet patterns are built only for text that can match. | What they detect. |
| `5037ca19` | The threat database opens at the first lookup, not at every start. No new file format was needed. | Its signature and full check whenever it is used. A damaged database is now reported at the first lookup, by `tirith doctor` and by `tirith threat-db status`. |
| `926f6009` | AppKit and SystemConfiguration load only for the clipboard or a DNS lookup. | DNS and clipboard behavior. A test keeps the program free of other start-up libraries. |
| `4fb7c608` | In zsh and fish, an allowed command without any message starts Tirith once. The check makes the second, fresh decision and consumes its own receipt. | Both decisions, every durable step, and the second start for warnings, approvals and any failure. Bash keeps two starts, because it delivers the command after the check has ended. |

**Independent review.** One new reviewer tried to break the one-start commit in real zsh and fish terminals. They found no way to run a blocked, warned, approved or acknowledged command through it. Commit `880b829f` corrects what they found:

- The second decision could reuse the first one's threat database and cloud contexts. A database that arrived during a long checkpoint was missed. Both are now compared again first.
- A signal during the commit left an unfinished receipt that no shell could recover. Ctrl-C did this in earlier versions too. Terminal signals now wait for the durable writes.
- With `setopt errreturn`, the new zsh file handling refused every command.

The signal and `errreturn` corrections have tests that fail without them. The database comparison has a unit test, and the reviewer's case was replayed by hand: committed before, refused after. The cloud contexts use the existing invalidation and have no test of this path.

**Local result.** Apple M4, macOS, commit `880b829f`, a signed 12 MB threat database, default audit log. From Enter to the command's first effect in a real terminal, with [the interactive driver](../crates/tirith/tests/shell_latency.rs). Two sessions per shell and version with ten warm commands each, versions alternating, other programs running (load 5–17).

| Warm command, median / p95 in ms | Signed v0.5.0 | Before this work | After |
|---|---:|---:|---:|
| zsh | 289 / 340 | 181 / 197 | **31 / 33** |
| fish | 283 / 304 | 184 / 193 | **50 / 53** |
| bash, enter mode | 308 / 317 | 215 / 232 | **87 / 92** |

An earlier round on `4fb7c608` under a load of 17–34 gave medians of 43, 56 and 129 ms. `audit_flush_to_disk: true` adds about 12 ms.

| Check on `880b829f` | Result |
|---|---|
| macOS ARM64 workspace | 10,794 passed, seven failed, 87 ignored. All seven are `protected_framing` cases, which the local session's `rm` wrapper breaks |
| Linux ARM64 workspace, in Docker | 10,884 passed, two failed, 87 ignored. Both are the `tmpfs_acl` cases that need a kernel option. All `protected_framing` cases passed |
| Contract replay, macOS ARM64 | All 242 callers passed and all four mutants were killed. Bootstrap mode, so the indexes stay `incomplete` |
| Clippy 1.100.1 on macOS and Linux, repository checks | Passed |
| Windows, Linux x86_64, Android | Not run. They need a push |

**Limits.** This is a diagnostic, not a qualified cohort and not a speed claim. The sample is far below the [protocol](#measurement-contract), the machine was not dedicated, and no resources were observed. Linux and Windows were not timed. In this sample only zsh meets the 50 ms p95 objective, and no shell meets the 20 ms median objective.

**Open.**

- Bash started Tirith twice and four small helper programs per command. Both are [reduced since](#work-after-the-speed-commits).
- Hooks show a check's message only for a warning or a refusal. A notice for an allowed command, such as ignored fields of a repository policy, is not shown. This was so before.
- A Tirith process that is killed outright during the commit still leaves an unfinished receipt. Cleanup keeps such receipts on purpose, and 256 of them stop further commands. Decide whether a receipt of an ended shell may be removed.

### Work after the speed commits

**2026-12-23 and 24 UTC · local results only.** The same branch, `owner/latency-b6d15a24`, on top of `bf676b87`.

| Commit | Change |
|---|---|
| `e7f4a873` | Bash starts Tirith once for an ordinary command, like zsh and fish, and starts fewer helper programs: `rm` and two `stty` are left. |
| `c3833d2d` | The ThreatDB compiler never lists a shared service as a malicious host; see [the adoption](#4-threatdb-recovery). |
| `9516c3d1` | The speed work did not compile on Windows. An import is corrected. |
| `83be1c29` | `tirith setup copilot-cli --scope user` protects every folder. |
| `0724bd71` | The reviewed ThreatDB pins and `NOTICE`. |
| `637b1aa8` | The macOS resource collector, its test in CI and the release checklist. |
| `8e20119d` | Kiro: every documented name of the shell tool, and a hook file for every agent of Kiro CLI 3. |
| `382aee5f`, `6968604a`, `5a81839c`, `0346539f` | Corrections from [the review](#review-of-the-later-work). |
| `d743b58f`, `04e279b9` | Two corrections from [the full test runs](#checks-of-the-later-work). |
| `80c1d9b2` | One correction from [the timing harness](#the-macos-collector): a receipt message is one write, not up to five. |

**Bash.** An allowed command without any message starts Tirith once if nothing else runs between the check and the command. A second start remains for a warning, an approval, an older program, and for a `PROMPT_COMMAND` entry that comes before the hook.

| Shell, median (p95) from Enter to effect | Signed 0.5.0 | `04e279b9` |
|---|---:|---:|
| zsh | 299 ms (344) | 36 ms (42) |
| fish | 296 ms (379) | 54 ms (64) |
| Bash | 333 ms (651) | 76 ms (149) |

Fifty commands per value, alternating versions, on a Mac that was in use. So this is a diagnostic, not a claim. The objective is a p95 of 50 ms. Here zsh meets it; fish and Bash do not.

#### Hooks in the real Copilot program

Copilot CLI 1.0.129 ran on macOS with a local program in place of the model, so no account was needed. The model asked for a command that downloads and runs a script, followed by one that writes a marker file.

| Setup | Folder | Result |
|---|---|---|
| Project hook | Trusted | Refused with Tirith's reason. No marker file |
| Project hook, started in a subfolder | Trusted | Refused |
| Project hook, `copilot -p --allow-all-tools` or `--allow-all` | Not trusted | **Copilot skipped the hook and ran the command** |
| User hook, the same call | Not trusted | Refused |
| The file that `tirith setup vscode` writes | Trusted | Refused |
| Any of these, a harmless command | Any | Ran |

The third row is Copilot's rule, not a fault in the hook, but setup did not say so. It now does, and offers the user hook. VS Code documents the same runtime for its Copilot sessions, the same rule and the same user folder. No VS Code window was opened, and Kiro was not run because it needs an account.

#### The macOS collector

[The collector](../scripts/shell-resource-observer-macos.py) counts inside each process through a small library that it loads into the driver, the shell and Tirith. It needs no administrator rights. Apple's own programs refuse such a library, so it cannot follow `/bin/zsh`: the run then ends as incomplete, never as zero. With System Integrity Protection off, as on GitHub's Macs, they accept it and then lose it when they start another program, so a count could be too low and still look complete. The collector therefore never offers it to Apple's programs (`3a753cea`). [Its test](../scripts/test-shell-resource-observer-macos.py) compares the counts with programs whose work is known.

With it, the release harness ran on macOS for the first time: `04e279b9` against the signed 0.5.0, profile `default`, three pairs. It was scaled down to 10 sessions per arm instead of 100, on a Mac in use, with a threat database that the harness calls stale. The harness itself ends with "no speed claim".

| Per session or warm command | zsh 0.5.0 | zsh new | Bash 0.5.0 | Bash new |
|---|---:|---:|---:|---:|
| Warm command, median | 283 ms | 32 ms | 323 ms | 67 ms |
| Warm command, p95 | 364 ms | 51 ms | 410 ms | 78 ms |
| Program starts | 169 | 33 | 214 | 119 |
| Processor time | 4.1 s | 0.9 s | 4.9 s | 1.7 s |
| Peak memory | 73 MB | 35 MB | 73 MB | 35 MB |
| Lock acquisitions | 314 | 314 | 314 | 314 |
| Writes to files | 636 | 638 | 638 | 640 |

**The gate refused both shells**, for the stale database and for the two extra writes. Those were one error message that Tirith sent in five pieces instead of three; the writes to the log, receipts and session records were identical. After `80c1d9b2` a short run counts two fewer than 0.5.0 in both shells. The scaled run was not repeated on that commit.

**Limits.** On macOS only zsh is part of the release comparison. Fish ends as incomplete there, because its hook starts Apple's `/bin/sh`. An official result still needs 100 sessions per arm on the dedicated machines, which do not exist yet.

#### Recovery rehearsal on real state

The subject was a private copy of real macOS state, built up since version 0.3: an audit log, trust entries, checkpoints, session files and the installed threat database. The copies were deleted afterwards. The writing steps started with a new audit log.

| Step | Result |
|---|---|
| 0.4.1, the signed 0.5.0 and the new build read the untouched copy | Same counts for audit, trust, checkpoints and the database in all three |
| The new build writes: checks, a trust entry, an interactive zsh session | Audit chain valid. Private receipts in formats 5 and 6 |
| The signed 0.5.0 continues on that state | Reads the trust entry, extends the chain, refuses and runs commands correctly |
| 0.4.1 continues on that state | The same, except that it does not see the new trust entry. It can only refuse more. The entry is back after the upgrade |
| The new build returns after either | Chain valid. Every record it wrote before is unchanged |
| `tirith update --rollback --dry-run` with the signed 0.5.0 as the saved program | Refused: 0.5.0 does not read stored format 2. Both programs unchanged. A program that reads both formats is accepted |

So a manual downgrade kept the decisions in this sample. The updater still refuses it, because an older program cannot read the receipts of offline sessions, and that rule stays.

**Not covered.** Linux and Windows state, team servers and rollouts, revocations made by a newer version, and a downgrade while commands are running.

#### Review of the later work

One new reviewer worked on `bf676b87..8e20119d` and found nothing that runs a command twice or replays a receipt. Corrected:

- **Bash.** Another `PROMPT_COMMAND` entry before the hook could change the directory or the policy after the only decision. The hook now asks for one start only while it comes first. The new terminal test fails without this. **Load Tirith last in the startup file**, or Bash keeps two starts.
- A user's variable named `letters` could switch the Bash hook off.
- Enter did not answer a warning prompt in Bash's enter mode. This was so before.
- `tirith doctor` called Kiro and Copilot CLI current although the file that registers the hook was gone.
- The Kiro command could not start on Windows. Setup now writes one for `cmd.exe` and PowerShell, or refuses.
- The shared-service filter kept private and DNS addresses inside URLs.
- The collector called a run complete although a detached program's child, a silent fork or a killed program's memory was missing.

Not covered by the reviewer: Linux, Windows, live agents, and the one-start path on Bash 3.2, where enter mode did not start.

#### Checks of the later work

Local runs, all on `80c1d9b2` unless a row says otherwise. The hosted runs came later, in the [thirteenth](#thirteenth-hosted-attempt) and [fourteenth](#fourteenth-hosted-attempt) attempts.

| Check | Result |
|---|---|
| macOS arm64, all test programs | 10,803 passed, 7 failed, 87 skipped by default. The seven need the real `rm`, which this session replaces; they pass on Linux |
| Linux ARM64 in Docker | 10,893 passed, 2 failed, 87 skipped. The two need a kernel option that the container lacks |
| Live terminal sessions, at `04e279b9` | 10 of 10 on macOS and on Linux |
| Clippy 1.100.1 | Clean on macOS and Linux |
| Windows | Compiles, tests included. They ran only [on GitHub](#fourteenth-hosted-attempt) |
| Contract replay | Callers and decisions replayed, four of four planted faults caught. A bootstrap observation, so still `incomplete` |
| Repository checks | 51 of 51 passed |

**What the full runs found.** The first correction for Bash read one character of `PROMPT_COMMAND` instead of its first entry. It was safe, but Bash always used two starts again (`d743b58f`). And six live-session tests, which are skipped by default, had been out of date since the first speed commit; `scripts/check.sh --full` now runs them (`04e279b9`).

## 3. Rust-only security contracts

### Required methods

Adopt explicit contracts, type invariants, progress measures and visible trust assumptions from [Rattle's guide](https://github.com/anthropics/rattle/blob/main/rattle/docs/GUIDE.md) and [reference](https://github.com/anthropics/rattle/blob/main/rattle/docs/REFERENCE.md). Apply [Kani's harness approach](https://model-checking.github.io/kani/tutorial-first-steps.html) to actual Rust decisions, with [reachability checks](https://model-checking.github.io/kani/verification-results.html) and [counterexample replay](https://model-checking.github.io/kani/reference/experimental/concrete-playback.html). Implement the following with ordinary Rust types, unit and integration tests, and the existing fuzz and native harnesses. They are required deliverables of items 26 and 27.

| ID | Required implementation | What must be demonstrated |
|---|---|---|
| RUST-01 | Specify each decision at its owning function: valid inputs, authority, preconditions, postconditions, permitted effects and failure result. List assumptions about clocks, files, process identity, host behavior and external data. | Each caller either establishes the precondition or handles refusal. Test invalid inputs at the public boundary; do not simply filter them out of the harness. |
| RUST-02 | Use the existing typed states and checked constructors to make invalid transitions unrepresentable where practical. Validate serialized or externally supplied states before treating them as trusted. | Malformed or stale evidence cannot create authority. A caller cannot substitute an approval for acknowledgement or an observation for an execution. Production guards must not depend on `debug_assert!`. |
| RUST-03 | Separate deterministic decisions from I/O. Give test code a small, independent specification of the expected result and allowed state changes, not a second production implementation. | Exercise the real function and the consuming boundary. Compare input/output state and side effects, including what must remain unchanged. Name any stubbed boundary and exercise the real boundary separately. |
| RUST-04 | Define invariants for loops and recursion, a decreasing measure such as remaining bytes, steps or depth, and explicit arithmetic and resource limits. | Check initialization, each transition and exit, including zero, exact limit, one over, overflow and early error. Distinguish bounded refusal from successful completion. Never infer an I/O deadline from a loop bound. |
| RUST-05 | Enumerate all combinations for small finite decisions. For longer sequences, enumerate a declared event alphabet to a recorded depth; use boundary classes, property tests and fuzzing for larger inputs. | Record domain, exclusions, bound, expected and exercised case counts, and which results are sampled. Check order independence, idempotence and monotonicity only where the contract requires them. |
| RUST-06 | Check that the harness can actually reach the important outcomes. Include allowed and refused controls, invalid transitions and the failure path for every asserted guarantee. | Fail if no cases run, a required branch has no witness, or an assumption removes a required case. For an intentionally impossible state, test refusal at the nearest public constructor or transition. |
| RUST-07 | Minimize each discovered counterexample to an inert, deterministic input or event trace. Preserve the seed, relevant bounds and expected outcome. | Demonstrate the regression on the affected revision and its correction on the candidate. Replay without a solver, network dependency or production secrets. Keep confidential material out of public fixtures. |
| RUST-08 | Compare optimized and reference paths on equivalent frozen inputs. Then deliberately change mutable inputs across stages and exercise the actual OS, shell or provider boundary. | Compare findings, decision, obligations, completeness, provenance and permitted effects, not elapsed time or random IDs. A faster result with missing evidence fails. A behavior change needs its own reviewed contract, not a waived difference. |
| RUST-09 | Mutation-test the selected pure decision functions in isolated, disposable copies. Change a boundary comparison, obligation tie or transition guard one at a time. Never mutate a release checkout or publish mutant binaries. | The unchanged control passes and a named contract assertion fails for each non-equivalent mutant. Build failure, timeout or an unrelated failure is inconclusive. A survivor blocks that claim until the test is strengthened or equivalence is independently justified and recorded. |

### Verification levels and independent inventory

Use evidence tags, not a single score. A V5 result does not replace V4. Record the required tags per claim before implementation; never infer them from whichever jobs happened to run.

| Tag | Evidence | Required scope |
|---|---|---|
| V0 | Specification, owner, assumptions and exclusions | Every invariant before behavior changes; not a pass. |
| V1 | Passing direct and consumer regressions with positive and negative controls | Every changed contract. |
| V2 | Exhaustive cases within a declared finite domain or trace bound | Small decisions and bounded state models. Document the bound and omitted states. |
| V3 | Property, differential and targeted mutation evidence | Decision primitives, parser migrations and optimized paths. Use the production decision seam for mutation, not a duplicate oracle. |
| V4 | Actual host, filesystem, concurrency, network isolation or failure evidence | Each affected boundary and supported platform. A simulator is not native evidence. |
| V5 | Additional bounded symbolic result, with assumptions and reachability | Optional Kani run only. |

**Inventory design for 26–27 and CI-09.** C owns the [versioned inventory](../tests/fixtures/security/security-contracts.toml) and [separate checker](../.github/scripts/check-security-contracts.py); D owns [CI invocation](../.github/workflows/security-contracts.yml). The nested directory keeps these records out of the top-level golden fixture reader. Reuse the [frozen contract fixture pattern](../crates/tirith-core/tests/c00_contracts.rs). Keep expectations separate from observed reports. Each record must carry:

- Stable invariant and case IDs, production owner/function, callers, required platforms/modes, required V-tags and runnable test locators.
- Input classes or event alphabet, explicit bounds, exclusions with reasons, independent expected results, case counts, required outcome witnesses and selected mutations.
- Observations keyed by case, candidate SHA, binary and harness digests, platform, toolchain, workflow revision, run/attempt, status, evidence locator and any failure reason.

Bootstrap the inventory in a **test-only** change before the runtime change it judges. For the first version the maintainer checks all 21 IDs against this register and the actual callers. Mark unqualified rows pending, never green. Subsequent CI compares the candidate inventory to the last reviewed base, not to a list generated from the candidate tests. Require separate approval and a recorded rationale for deleted cases, looser expectations, smaller bounds, fewer platforms or new exclusions. The checker's own fixtures must reject a removed row, duplicate ID, wrong candidate, missing branch witness and zero-case report.

**v4 comparison scope.** The independently compared inventory is **unchanged**, SHA-256 `d7aa6c1e1c9dcb1744f4fb06d291425b8aadfe209a4e6d28defcaaf7e272d0aa`. Its 126 records cover 21 invariants: four decision matrices, 96 selected V1 caller groups and **26 formally pending** (18 broader obligations, five bounded comparisons and three explicit host cases). Independent technical review covered every pending row and its missing proof. Acceptance of bounded observations did **not** approve the inventory as a trusted prior-`main` baseline, change any expectation or close a row.

The matrices contain `124 + 12 + 36 + 144 = 316` cases. The separate `block_downgrade`, `warn_ack_tie`, `fallback` and `timeout` mutations are not four more decisions. Require an unchanged passing control and the named assertion failure for each; the hosted mutation leg is Linux only. The 245 unique caller tests overlap across hosts: 243 Linux, 242 macOS and 168 Windows assignments, not three disjoint populations.

For local comparison, bind the original tree and individual digests of the inventory, checker, runner and helpers independently of the candidate. If a recorded commit lacks the preserved working bytes, identify the snapshot separately. Equal bytes with independent provenance are acceptable; copying expectations from the candidate is not. Dirty or bootstrap observations remain incomplete. Hosted qualification needs the controls **independently accepted on prior `main`**, in a distinct ancestor before the qualifying change. For a dispatch on a candidate already on `main`, the workflow uses its first parent. Neither local comparison nor the introducing change can approve that floor.

### Required invariant register

All rows remain open until the required candidate evidence is attached. Existing tests count when they exercise the stated behavior; identify gaps before writing new ones. Each row needs a named production owner, a test locator, domain or bound, outcome witnesses and a candidate result. Record why a particular method is inapplicable rather than silently omitting it.

Use ordering only where it is meaningful: evidence can strengthen a decision; mandatory approval and acknowledgement are separate obligations. `Action::rank` groups Warn and WarnAck. A maximum numeric rank alone cannot uphold both obligations. Distinguish combining evidence from an explicitly authorized policy override. Unknown or incomplete evidence is not a negative result.

| ID | Contract to exercise | Minimum adversarial cases |
|---|---|---|
| INV-01 | Late findings cannot weaken an existing block. | All four actions, empty findings and all ordered severity pairs. Check WarnAck ties explicitly, not only `rank()`. |
| INV-02 | Repository policy cannot relax the trusted baseline. | Parse real YAML through sanitize and merge. Omitted vs false vs true, repeated application, allow/block overlap, authority order and approval fallback. |
| INV-03 | Approval requirements compose conservatively. | Ordered fallback pairs, missing/malformed metadata, timeout zero vs finite, explicit rejection and I/O error. |
| INV-04 | Approval is not acknowledgement. | Grant/reject/timeout crossed with mandatory acknowledgement accepted/rejected/missing; noninteractive adapters deny unsupported prompts. |
| INV-05 | A receipt cannot authorize twice. | Interleaved consume, crash, ACK, expiry, discard and replay using the actual state API. |
| INV-06 | Reconciliation recovers evidence, never permission. | Lost response before/after durable commit; conflict, missing ledger, stale generation, retry window boundary. |
| INV-07 | Offline check performs no prohibited outbound work. | CLI flag and environment, daemon and both receipt stages, cache hit/miss, remote policy, refresh, audit upload and webhook. Observe actual I/O in isolation. |
| INV-08 | Normal updates cannot replace an accepted generation with an older one. | Older/equal/newer, zero initialization, changed local source, explicit rollback authority and equal-sequence conflicting signed data. Separate cache replacement from signed update acceptance. |
| INV-09 | Exhaustion cannot be presented as complete. | Below/equal/above each cap, nested budget sharing, overflow and restoration after scope exit. Separate presentation truncation from incomplete detection. |
| INV-10 | Normalization supplements the original. | Raw only, alternate only, both, nested and mixed encodings. Preserve the raw rule when a transformed match duplicates it. |
| INV-11 | Display suppression cannot weaken enforcement. | Repeated warnings, escalated blocks, multiple authorities, approval and audit evidence before/after suppression. |
| INV-12 | Reuse cannot change the decision for identical inputs. | Compare cold/warm decisions; invalidate on policy, executable, session, directory, evidence or feed change. |
| INV-13 | Preflight, delivery and execution proof remain distinct. | No execution claim from a zero preflight exit, shell-boundary observation or missing evidence. |
| INV-14 | Drift invalidates authorization. | Changed command bytes, shell family, comment mode, cwd, process identity, policy, clock or registered binary. |
| INV-15 | A capability alone is not proof of runtime launch. | Native loader/import-only, ambiguous identifiers, real contextual paths, correlated argv and independent known-malicious evidence. |
| INV-16 | Skipped work cannot be reported as evaluated. | Disabled module, inapplicable input, complete negative, partial evidence and operational failure. Verify the downstream coverage field and decision. |
| INV-17 | Read-only diagnostics cannot change enforcement state or grant authority. | Compare policy, grants, registration and ledger before/after ordinary inspection and failed inspection. Separately identify authorized probe bookkeeping or explicit repairs; neither can silently widen permissions. |
| INV-18 | Optimization cannot reduce required audit coverage or durability. | Compare audit-enabled allow, warn, block, approval, offline queue and write-failure behavior. Preserve documented best-effort logging separately from mandatory execution-state persistence. |
| INV-19 | Sessions cannot inherit each other's authorization or evidence. | Overlapping terminals, nested shells, inherited session ID, cross-session token, simultaneous cleanup/consume, process restart and deliberate re-sourcing. |
| INV-20 | A migration cannot silently change trusted decision semantics. | Old/new parse and effective verdicts for omitted, malformed, conflicting and unknown fields. Require an explicit migration or refusal for a semantic change. |
| INV-21 | Missing, stale or incompatible evidence cannot qualify a release. | Wrong source, target, binary, version or run; skipped tests, stale reports, incomplete upload, duplicate rows and a valid digest for the wrong artifact. |

### Immediate evidence crosswalk

Use these Rust test filters and [inventory case IDs](../tests/fixtures/security/security-contracts.toml) to find the controls. Bounds and branch counts are expectations, not run totals. The last column records only reported macOS observations; **—** makes no result claim. The current-line release replay below uses the signed 0.5.0 artifact, not an earlier release. Independent maintainer approval of the baseline is still required. V0–V5 are evidence levels, not grades; no solver run is claimed. Neither logical coverage nor shell delivery confirms execution.

**Shipping baseline of these controls: signed published v0.5.0** (`474eb36e`). 0.5.3 has been released since; repeat them against it before the next qualification. The [upstream source](#select-the-comparison-subjects) also reports 0.5.0. Compare different builds, not invented release tags. Keep the synthetic `042` contract files as historical reader inputs only. They neither execute a 0.4.x binary nor qualify a shipping comparison.

**Five bounded observations, not five additional tests.** The five controls were recaptured from stdout with stderr kept separate. The counts below matched locally. On each applicable host require one successful, non-skipped invocation of the exact target and test, one ordered matrix marker and a reconstructed index bound to source, lock, toolchain, build, harness, runtime and attempt. Count the existing caller once. These observations are not formal acceptance of pending records or general V4 evidence.

| Pending comparison ← selected caller | Required observations |
|---|---|
| `mandatory_ack_scripts` ← `owned_interactions` | Five fallbacks × seven reachable wait/approval pairs × three ACK suffixes = **105**. Ten grants and two eligible timeouts with ACK, 51 blocks, 12 missing ACKs and 30 approval read errors. The 15 impossible timeout schedules are separate Unix refusal controls. |
| `live_receipt_words` ← `receipt_transitions` | **9,330 finite compositions**, not filesystem histories: 3,081 accepted, 5,349 refused, 127 first grants, 20 found and 753 absent. Check the replay subsets below. Only the 11 source traces exercise the native API. |
| `passive_inspections` ← `diagnostic_inspection` | **16 passive JSON comparisons**: eight cold and eight with authority, including four unavailable targets and four unreadable policies. Two refused simulations are separate. |
| `offline_audit_matrix` ← `offline_dispatch` | **16 cells in eight pairs**, comparing ordinary operation with lock contention: four each allow, warning, pending approval and denial; eight queued and eight refused appends. Exclude four additional flag controls. |
| `registered_audit_recovery` ← `registered_offline` | **Five single commits, five replay refusals, one commit after ledger restoration.** Four retain offline mode, one tightens it. Only the contended sequence has a failed append and withheld ledger. Keep that sequence separately observable: the frozen `restored_commit` count of five measures successful consumes, not restorations. |

For native checks, independently authorize the signed release and rebuilt candidate. Record both executable paths, distinct binary SHA-256 digests and actual reported versions. For the [Scoop transition](../crates/tirith/tests/powershell_activation.rs) supply the approved host's absolute `pwsh` path in `TIRITH_NATIVE_PROFILE_EXECUTABLE`, the verified 0.5.0 executable's absolute path in `TIRITH_SCOOP_PREVIOUS_EXE`, its **binary** digest in `TIRITH_SCOOP_PREVIOUS_SHA256` and `0.5.0` in `TIRITH_SCOOP_PREVIOUS_VERSION`. Run `cargo test --locked -p tirith --test powershell_activation -- --ignored --exact scoop_upgrade_and_downgrade_select_the_exact_installed_release`.

On Unix, use the release itself to create a private profile. Its unsealed v1 invocation cannot authenticate a replacement. Never source it against the candidate: require ordinary **setup** to refuse migration and `--force --dry-run` to leave it unchanged. Approve the verified candidate explicitly, undo the repair by operation ID to restore the exact v1 bytes, then rebuild the sealed profile. Test **startup** separately: switch to the verified release without repairing the candidate profile, require refusal, then restore the candidate and require clean activation. After removal and final rollback, a retained copy must still refuse the release. Preserve personal bytes, including the LF the 0.5.0 manager inserted.

| INV | Test filter or case ID | Bound and required witnesses | macOS observation |
|---|---|---|---|
| 01–03 | `security_decisions`: `verdict_matrix`, `late_evidence_order`, `repo_policy_tightening`, `approval_composition` | 124 action cases, 12 late merges, 36 YAML overlays, 144 fallback/wait pairs. Preserve blocks, ACK and trusted authority; zero wait dominates. | All four matrices passed; all four targeted mutants failed their expected assertions. |
| 03–04 | `owned_approval_and_acknowledgement_matrix`, `indefinite_wait_cannot_arm_on_timeout_even_with_ack` | 250 scripts; 105 reachable mandatory cases: 10 grants and 2 timeouts with ACK, 51 blocks, 42 errors. Separately, 15 invalid schedules, 12 refused arms and 4 grant-plus-ACK controls. | Approval controls passed; scripted prompts only. |
| 05 | `bounded_receipt_transition_cover`, `two_consumers_and_cleanup_preserve_one_live_observation` | 11 native API traces, 102 steps, 60 phase/event pairs. Pure composition at depths 1–5: 9,330 traces, 127 first grants; replay refused after commit (19), ACK (1) and discard (186). Check both concurrent identities separately. | Bounded traces passed. |
| 06 | `lost_response_recovery_matrix`, `receipt_and_retry_deadlines_are_exclusive_in_storage`, `terminal_crash` | Before/after commit × four ledger states × retry deadline −1/0/+1 ms. Found/absent/conflict/unavailable/stale: 3/3/6/6/6. Inspect journal, slots and anchor; refuse replay in all 24. Process death is separate. | 24 recovery cases passed. |
| 07, 18 | `offline_effect_contract`, `complete_review_requires_durable_bypass_audit` | Eight decision/audit pairs (16 cells) plus four flag controls. Preserve redacted queues; distinguish optional append failure from required audit or ledger refusal. Loopback does not establish egress isolation. | Disabled, durable and contended audit plus offline-effect controls passed. |
| 08 | `generation_cache`, `updater_generation`, `persisted_generation`, `changed_source_needs_explicit_rollback_to_replace_a_newer_signed_cache` | Keep 64 cache, 32 loader and 144 updater cells. Pinned 42 against floors 0/41/42/43 × original/relocated × normal/force: 12 installs, 2 current, 2 refusals; four conflicts never call the installer. Relocation alone retains 43. Explicitly forcing a signed install permits 43 → 42 at either destination, still subject to signature, format and sequence checks. Separately, ordinary cache access retains 43; `force_reload` can accept 42. | Persisted-generation controls passed; not a production feed lifecycle. |
| 09–10 | `scan_work_budget_tests`, `deobfuscate::tests`, `paste_consumers`, `c19_cross_cutting` | Six charge/exit classes × direct/nested; check shared credit and later fresh scans separately. Both decoders share a cap. Twelve seed samples × four paths retain raw and alternate evidence; distinguish incomplete scans from display loss. | The selected 19 INV-09 and 21 INV-10 caller checks passed. |
| 09 | `paste_limits` | Two exact tests. Seven decode inputs × three paths. Seven byte inputs × Exec/Paste × ordinary/forced: 0/15/16/17 selectors omit 0/0/0/1; 255/256/257 attempts ending in a Hangul filler omit 238/239/240 selectors but retain the filler. The cap is 16 per class; 12 classes can retain at most 192 details, not the aggregate ceiling of 256. | Both named callers passed. |
| 11 | `contextual_display_tests`, `receipt_privacy` → `check_contracts` | 12 rollups across first/repeat observations; require escalation, approval, ACK and audit through suppression. Two failed writes must surface. | 14 selected caller checks passed. |
| 12 | `gate_reuse` | Two exact tests. Compare eager and reused gates for six input/context pairs × five credit limits × ordinary/forced, plus nine byte, history and bypass comparisons per mode. Preserve work, exhaustion, ordered findings and partial evidence. | Both named callers passed. |
| 12, 14 | `provider_recapture`, `configuration_generation_drift_requires_a_new_authenticated_observation`, `shell_registration_recovery` → `drift` | Compare frozen inputs before drift. Eight armed traces target 24 refusals, eight restored commits and eight replay refusals across command, family, directory, image, policy and advisory changes. | After separating the ACK generation, all four drift controls passed. |
| 13 | `cycle_reader_compatibility` → `inv13`, `zsh_protocol_v3_delivery_and_ledger_conformance` | PowerShell preflight only; four registered channels stay unresolved even when a separate synthetic gateway request completes. Observe Zsh delivery separately. | 12 selected caller checks passed. |
| 13, 14, 19, 21 | `powershell_activation` → `pwsh_replacement`, `scoop_release_transition` | One opt-in test each. Check digest and version on every selection: five on Unix including the sealed-profile switch and return, three on Windows with explicitly selected init streams only. Use one slot for distinct 0.5.0 images, separate slots for a newer candidate. Refuse an unapproved physical target even with identical bytes, altered bytes, missing images and stale force. Private profiles do not qualify installer delivery, native Windows managed startup or interactive interception. | Distinct 0.5.0 images: v1 setup conflict, explicit repair and rollback refusal observed. |
| 15 | `native_formats_preserve_evidence_across_the_buffer_limit`, `native_context` | Eleven cases × four formats × buffered/streaming: 12 Allow, 32 incomplete-only Warn, 44 Block. A member hash can block without proving a launch chain. | The 88-case replay passed. Repeat after any change to the evidence classifier. |
| 16 | `threatdb_api::provider_contracts::coverage` | Seven inline samples, 16 expected loopback requests, ten cache-only samples and ten frozen explanations. Separate disabled/inapplicable, negative, positive, partial and failed lookups; retain offline gaps for eligible origins. | 23 selected callers passed. Public and mixed origins retained offline gaps; private-only inputs did not. |
| 17 | `diagnostic_state` | Absent/present × success/failure × four JSON inspection modes: compare authority and bytes. Separate refused simulations, probe bookkeeping and explicit reset. | 16 passive JSON comparisons passed. |
| 19 | `shell_conformance` → `live_sessions`, `shell_session_identity` | Bash Enter, Fish and Zsh × nested/re-source or overlap/logout/restart; at most two owners. Refuse foreign proof, preserve owner delivery and check effects after refusal. | All six native schedules passed after explicit readiness barriers and a literal shell path. |
| 20 | `policy_replay`, `policy_schema` | Five field classes × two schema shapes. Preserve authority on repeat or refuse; replay in the current reader does not qualify the previous reader. | 13 selected migration and policy caller checks passed. See the separate [cross-reader comparison](#reader-comparisons-before-freeze). |
| 21 | [Evidence checker](../.github/scripts/check-security-contracts.py), `qualification_identity` | 13 transaction classes. Accept only the exact candidate; reject missing, stale, duplicate or substituted evidence. Fixtures cannot qualify platform runs or retention. | Three release callers and both named negative identity controls passed. |

**Interpretation notes from independent review.** These clarify what the local witnesses establish. They do not edit v4, relax a required outcome or promote a pending record.

- **INV-09:** read the caller names as `analyze_inner_with_policy` and `analyze_file_with_pdf_coverage`; retain `capture_observed`. Four optional-cost refusals do not show four incomplete parents. Eight combined decode cuts do not cover every cap or final verdict. Independence of a fresh scan does not show that nested work refunds credit.
- **INV-11:** the 12 rollups are not 12 retained verdicts. **INV-13:** six profile observations comprise two managed, two plain and two prompt-enabled observations; they are not six equivalent delivery proofs.
- **INV-14:** no commit applies only to refusal before promotion. Failed delivery after promotion preserves the anchored observation, not permission. **INV-15:** four disjoint effects are not exhaustive.
- **INV-17:** the passive claim is limited to the tested JSON inspection paths. Implicit plain Unix Bash `doctor` can refresh the capability cache. **INV-19:** a trusted receipt in tested warn-only preexec does not establish enforcing session isolation.
- **INV-20:** the two rejected historical dates require the **originating reader**, published or supported as appropriate. A different older reader is not an established recovery path.

**Remaining evidence.** Keep the 18 broader records open beyond these samples. Require real prompt and delivery outcomes, session isolation and drift, interrupted retry and fault effects, isolated egress and worker teardown, signed generation changes, each detection cap and consumer differential, pagination and legacy-cache gaps, read-only state comparisons, audit durability and outstanding mutations. Compare actual previous and proposed policy readers and independently verify retained evidence. The three explicit host cases (`pwsh_profile_host`, `pwsh_replacement`, `scoop_release_transition`) require separately authorized native evidence. The macOS opt-ins do not establish installed Windows startup, PSReadLine behavior or Scoop delivery.

### Required first implementations

| Boundary | Work before changing it |
|---|---|
| [Verdict](../crates/tirith-core/src/verdict.rs), [approval](../crates/tirith-core/src/approval.rs), [policy](../crates/tirith-core/src/policy.rs) and [CLI interaction](../crates/tirith/src/cli/check.rs) | INV-01–04. Start with the table below. Separately permute overlapping approval rules, duplicate matches and real parsed policy overlays. Test every caller that can prompt, execute or deny. |
| [Engine](../crates/tirith-core/src/engine.rs), [extraction](../crates/tirith-core/src/extract.rs) and [output](../crates/tirith-core/src/output.rs) | INV-09–12, 16 and 18. Compare normal and forced paths only where their contracts agree. Assert raw/effective findings, diagnostics, approval and effects with modules on/off and budgets at the limit. |
| [Receipt state](../crates/tirith-core/src/execution_state/shell_receipt.rs) and [shell conformance](shell-hook-conformance.md) | INV-05, 06, 13, 14, 18 and 19. Check transitions, ledger identity, replay, cross-session isolation, process death and real I/O failure. |
| [Provider](../crates/tirith-core/src/threatdb_api.rs), [database](../crates/tirith-core/src/threatdb.rs) and [updater](../crates/tirith/src/cli/threatdb_cmd.rs) | INV-07–09, 12 and 16. Test admission and generation ordering, then observe real requests, cache state and installed generations. Explicit operator rollback is not a normal update. |
| [Native evidence](../crates/tirith-core/src/artifact/native.rs) | INV-13 and 15. Assert confidence, wording and caller decision for capability-only, contextual and independently corroborated controls. |
| [Diagnostics](../crates/tirith/src/cli/doctor.rs), [effective policy](../crates/tirith-core/src/policy_snapshot.rs) and [migration](../crates/tirith-core/src/policy_migrations.rs) | INV-02, 17 and 20. Compare persisted state, selected authority and observable decisions before and after inspection or migration. |
| [CI](../.github/workflows/ci.yml), [release](../.github/workflows/release.yml) and evidence checker | INV-21. Exercise the checker with failing evidence fixtures, then real platform results. A workflow success badge is not the expected inventory. |

**First independent oracle.** For `upgraded_action_from_findings`, cross four current actions with empty input, five single severities and all 25 ordered pairs: `4 × (1 + 5 + 25)` = **124 unique cases**. Select the column directly from the specified input severities. Do not call `rank`, the production aggregator or escalation code to compute expectations.

| Current action | Empty or Info only | Low or Medium, no higher | Any High or Critical |
|---|---|---|---|
| Allow | Allow | Warn | Block |
| Warn | Warn | Warn | Block |
| WarnAck | WarnAck | WarnAck | Block |
| Block | Block | Block | Block |

Test [late merging and escalation](../crates/tirith-core/src/escalation.rs) separately: an honored bypass, per-rule severity overrides, paranoia filtering, mandatory acknowledgement and noninteractive denial have distinct contracts. Assert the exact result and obligations, not just a number. This matrix alone does not qualify an adapter.

**Receipt qualification.** Begin with bounded traces over prepare, arm, consume, discard, reconcile and acknowledge. Cover each legal and prohibited state/event pair, including repeated events. Include successful paths through ACK and a subsequent replay attempt. Record trace depth and witnesses; use native API traces for each outcome in addition to the bounded model. At every step check the receipt state, evidence identity, ledger generation and authorization count. A fresh valid path must succeed once; permanent refusal is not a passing implementation. Reconciliation may report a prior durable commit but grants no new permission. ACK may change retention, not create another execution.

Interrupt before and after each durable publication, including Consuming, ledger commit, terminal publication and ACK. Exercise unavailable storage, concurrent consumers, missing transitions inside/outside the retry window, one slot left/full/over capacity, and clocks just before/at/after expiry, moving backwards or invalid. Expired authorization must fail while permitted cleanup remains possible. Check actual shell delivery separately; a committed observation is not proof of command completion.

Distinguish refusal **before** promotion from deadline failure **after** durable commit. In the latter case preserve the observation and prove owner-only reconciliation without grant, redelivery or lost evidence. Interrupt a retry itself and recheck both clocks, the anchor, journal and ledger. A successful reconciliation is not successful delivery.

### Optional tool, not optional coverage

Only the additional **Kani run** is optional. Consider it when there is a specific remaining question about a bounded Rust function. Use a pinned, credential-free job, the same production function, explicit assumptions, reachable assertions and passing [unwinding checks](https://model-checking.github.io/kani/tutorial-loop-unwinding.html). A timeout, unreachable check or insufficient bound is inconclusive. A counterexample requires disposition under RUST-07 regardless of which tool found it.

Plain Rust enumeration can cover every member of a declared finite domain. It does not reproduce symbolic verification, prove unbounded termination or establish a theorem about executable bytes. Do not label sampled tests as proofs. Neither Kani nor Rattle replaces native crash, filesystem, concurrency or terminal checks. No solver, model service or language migration belongs in the runtime path.

## 4. ThreatDB recovery

**2026-12-26 UTC · source updates without daily approval.** The watcher had failed 21 nights in a row, so new source data waited for someone to adopt it by hand. It now runs every night and [adopts a revision itself](threatdb-freshness.md#how-new-source-data-gets-in) when every trial passes and nothing unusual would be blocked. Otherwise the last good revisions stay, and the health report raises an alert after the second failed night.

The comparison was tried on the change between the databases of 25 and 26 December, which covers about 103 days of OpenSSF reports: 304 hosts, 73 addresses and 6,346 packages. Three packages with 50,000 or more monthly downloads would have needed a look. One of them, `@salesforce/cli`, was a real mistake that had gone out to users. A search of the whole database then found 43 npm packages that were blocked in every version without good reason, and one PyPI package wrongly called a typosquat. The compiler corrects them. Packages with fewer than 5,000 downloads a month were not reviewed.

**2026-12-26 UTC · more sources.** About 70 public lists were checked for licence, accuracy, age and overlap, and each result was checked a second time. Four were added as [lists in the repository](threatdb-freshness.md#lists-kept-in-this-repository):

| Source | Records | Effect |
|---|---|---|
| Emerging Threats Open, rules of the last 365 days | 1,513 host names | Warns; refreshed every night |
| GitHub reviewed advisories about malicious code | 465 packages | Blocks |
| RustSec, crates removed as malicious | 93 packages | Blocks |
| Talos, Huntress and Datadog incident reports | 203 hosts, read one by one | Blocks |

Nineteen package records were left out because people can still install an affected release or the record names no exact one, among them MetaMask's SDK, Bruno and OpenCV. The first three sources need a client that knows them, so they take effect with the release after 0.5.3. A warn-only name never hides a blocking entry for its parent domain or one from the user's own feeds, and custom rules and skill checks do not treat it as malicious.

Not added: crypto-phishing lists with too many wrong entries, lists without a licence or with a licence that does not allow redistribution, and lists of removed editor extensions, which nobody can install any more. NetAPI (#292) lists machines that attacked its sensors, not servers that commands fetch from. It includes addresses of cloud customers and of GitHub's own runners, so it is not used either.

**2026-12-26 UTC · the new publisher refused its first live run.** The [daily build](https://github.com/sheeki03/tirith/actions/runs/51895653200) with the adopted pins fetched every source, then stopped at the snapshot, before any write. Both discovery pointers stayed at the generation of 25 December. The publisher required `push: true` among the repository roles, but GitHub reports every role as false for a job token, whether or not the job can write. The fixtures had assumed another answer.

The publisher now identifies the job token by its installation, which must cover this repository only, and confirms write access with a dry-run push of the commit `main` already has. Tried on GitHub with real tokens, it accepted `contents: write` and refused `contents: read`; `main` did not move. The other policy checks are unchanged and passed against live answers. Upload, exchange, the cold client check and cleanup then ran live on 26 December in the [first successful build](https://github.com/sheeki03/tirith/actions/runs/51919688947) with this publisher.

**2026-12-21 UTC.** [Publication](https://github.com/sheeki03/tirith/actions/runs/50727238368) advanced to `1797827330391`. Both discovery pointers and a cold signed 0.5.0 client matched the new generation. The [pin watcher](https://github.com/sheeki03/tirith/actions/runs/50715672519) still rejected unsupported Go ranges. OpenSSF was 2,953 commits ahead, ecosyste.ms two, and Datadog's comparison returned HTTP 422. Observed revision lags were 100.8, 317.2 and 95.4 days respectively. No source adoption follows from successful publication.

The [watcher failure](https://github.com/sheeki03/tirith/actions/runs/50432787783) and [successful publication](https://github.com/sheeki03/tirith/actions/runs/50442392406) are compatible: signing an older selection does not update it. At the earlier snapshot, 15 watcher runs had failed since the last success. Observed revision lag was about 99/95/317 days against 2/7/30 day budgets for OpenSSF/Datadog/ecosyste.ms respectively. These are historical commit-time differences, not missed-package counts. Re-observe before adopting anything.

| ID | Work and acceptance |
|---|---|
| DB-01 | Reproduce the three [OpenSSF Go shapes](https://github.com/ossf/malicious-packages/tree/25ecc4c733d84c0531d080eb5498e1d196e5b734/osv/malicious/go) in inert fixtures: MAL-2026-21125 from `0.2.0`, MAL-2026-21955 from `0.1.3`, MAL-2026-21820 from sentinel `0` to exclusive `0.1.0`. Also cover true package-wide `0`, inclusive `last_affected`, exclusive `fixed`/`limit`, malformed or contradictory events, prereleases, pseudo-versions and case-sensitive module paths. Compare against [OSV](https://ossf.github.io/osv-schema/) and [Go](https://go.dev/ref/mod) semantics. |
| DB-02 | The [compiler](../crates/tirith/src/bin/tirith_threatdb_compile.rs) handles bounded snapshots for npm/PyPI, not Go. Normalize bare OSV versions at the appropriate boundary without weakening Go module identity. A Go proxy list omits pseudo-versions. Do not claim a complete range from that list or substitute a whole-package block. Require a defensible projection or a separately versioned range-capable reader/writer and compatibility plan. Keep refusing unsupported claims. |
| DB-03 | Validate each source proposal against the other accepted pins, then recompile the exact combined candidate. Datadog comparison returned HTTP 422 despite both revisions existing. Require bounded ancestry and tree evidence for exact commits or keep it unadopted. No timestamp-only fallback. Distinguish a partially adoptable set from a healthy watcher. |
| DB-04 | Produce new owner-reviewed pins and matching [NOTICE](../NOTICE) in a disposable checkout. Validate attribution drift, skipped/malformed sources and loss thresholds. Compile with a test key only. Never copy the old automation proposal. |
| DB-05 | Alert at the first budget breach or second consecutive watcher failure; alert separately when observations stop. Record last observation, validation, adoption and publication separately. Unknown comparison is not zero lag. Use [existing freshness fields](threatdb-freshness.md) when available and operational reports before sidecar rollout. Keep the [v2 decision](threatdb-v2-rollout.md) separate; preserve v1, signed anti-drop baseline, immutable assets and rollback pointers. |

**DB-02 · #292 · 2026-12-20 UTC · isolated Rust 1.89 review only.** All **1,014 npm/PyPI registry keys** were retained and consumed offline (756,113 bytes, SHA-256 `6746d02899abdcb8d2658566b7f81f7a3c0f1618a6d4bbe6374024dbec413a0b`). The remaining gap is at `source_proofs` with `missing_trial_proofs`: no independently complete five-trial bundle. Registry capture is no longer the missing step in this review.

- Of **243,380 input records**, 243,358 projected as accepted, 21 had unknown ecosystems and one was Git-only. The review included 26 Go claims. Three Go intervals still cannot be represented losslessly in production v1 or v2.
- The registry review counted 1,018 intervals, 854 open tails, 497 empty intervals, 373 unpublished exact versions, 48 exact versions not found, 21 whole-package absences and 1,645 versions. These are different measures, not additional input records.
- The isolated interval controls covered pseudo-versions, module case, bounds and mismatched receipts. They establish neither a supported OpenSSF build nor client adoption. Deployment would require a reviewed format, reader floor, cold update and rollback rehearsal.

**DB-02 · 2026-12-21 UTC · independent Rust 1.83 replay.** A separate local reader built against the unchanged 1.83 lock. Eight index tests, 114 compiler tests and five CLI cases passed. The reader ran without network, filesystem writes or child processes on an export of [the same OpenSSF revision](https://github.com/ossf/malicious-packages/tree/c026b6948c17d0834232fadf6c926efdb9aea6d0). It verified 243,756 files (474,657,685 bytes), consumed the retained snapshot and reproduced the earlier counts, indicator and projection digests, and all 26 Go claims, including three intervals. Only elapsed time and checkout versus export identification differed. It exited **1** with `missing_trial_proofs`. The offline review format is not installed in clients and cannot satisfy a production trial.

**DB-03/04 · 2026-12-20 UTC · partial.** In the fresh frozen test transaction, the accepted baseline, separate Datadog and ecosyste.ms candidates and their exact recombination passed. The joint test database contained **242,574 packages**. Accepted records rose from 50,145 to 52,208 for Datadog and 137 to 157 for ecosyste.ms. The latter's rejects rose from six to ten: unsupported ecosystems four to eight, pseudo-packages unchanged at two. Review-only pins SHA-256 `53b3e0eb92d57e339ebe6db766a7ac98880fa9fd81d0ce3f021463c4aff3657a`; matching NOTICE SHA-256 prefix `1c9eb03a7d2c`. Do not combine this pair with an earlier attempt.

**DB-02–04 · historical control only.** The last completed [OpenSSF assignment before the unsupported ranges](https://github.com/ossf/malicious-packages/commit/529e272efb81342b5328dfaf029d9ea44600362d) was 2,415 commits ahead of the accepted pin but 562 behind [the observed head](https://github.com/ossf/malicious-packages/commit/328ecd1cfb7d213cb5b83555ff1cb1b44315996b). The first sandbox lacked a compiler input. With that exact CSV available read-only, the unchanged v1 compiler passed the baseline, three single-source trials and their exact recombination. The combined database had 246,758 package entries versus 241,525 at baseline, **not** 5,233 confirmed new threats. The cutoff lagged by 17.7 days against a two-day budget. This is neither the later `c026b694` projection nor evidence for adopting either revision. Retain the four additional unsupported-ecosystem exclusions and the attribution hold.

**Cross-revision replay · held.** The unchanged offline Rust 1.83 reader checked all five original historical reports against the separately retained `c026b694` source and its registry snapshot. Individual report, bundle digest and independent-source checks passed. The reader consumed all 1,014 keys, preserved all 26 Go claims and refused the pairing at `loss_comparison` with `candidate_identity_drift` (exit 1). No network, writes or child processes were permitted. This is the expected refusal, not a new five-trial pass. It did not replay the historical registry bytes or reach the subsequent signer, loss and coverage checks.

**DB-01/02 · 2026-12-22 UTC · offline archive rehearsal.** On the trial checkout, the 1.83 compiler built a review-only archive from the same `c026b694` source and registry snapshot (56,854,331 bytes, SHA-256 prefix `906da097`). Two builds, 194 and 139 seconds against a 300-second limit, gave the same digest. It holds 203,393 indicators, 52,168 references, 243,332 non-Go records and one Go batch. All 73 selected queries returned the expected result, and an independent verifier matched the retained plan. Queries over 256 advisories are refused. Changed bytes, a re-signed Go batch and unrelated options were refused. These runs used a build made before the review fixes.

**Repeated on 2026-12-23** with a release build of `07c4b322`. Two builds, 117 and 114 seconds, again gave the same bytes (SHA-256 `906da097ab3ca113c33695a8614065fa5f2705aca715cb315304488ba9595dee`). All 73 query and refusal cases gave the expected result, and the independent Go verifier matched the plan.

Ordinary v1 and v2 output did not change, apart from build time and signature, **in a sample**: 10,723 of the 243,756 source files without the three Go interval records, and synthetic input for every other feed. Seven PyPI URLs in the snapshot were rewritten so that the older compiler would accept it. The trial and production compilers refuse each other's PyPI snapshots. Compile the full accepted baseline with both before merging the trial. Every replay still reports `missing_trial_proofs` and blocks production projection.

**DB-03/04 · 2026-12-22 UTC · fresh trials · partial.** The baseline, separate Datadog (`c8768edd`) and ecosyste.ms (`ccda8797`) trials and their exact recombination passed with the public test key. Accepted records matched the earlier trial: 52,208 and 157, with 242,574 packages combined. Rejects for ecosyste.ms again rose from six to ten. Review-only pins SHA-256 `9030c508cd3a912cc845139a2d9cdfe92cb36269026c31aaa2af361d6b8d5c93`; matching NOTICE SHA-256 prefix `1c9eb03a7d2c`. Observed lags were 95.4 and 317.2 days.

OpenSSF `e106e2fb`, 3,007 commits ahead with an observed lag of 101.8 days, was **refused** while preparing its registry snapshot. A separate fetch showed the reason: `MAL-2026-21125` has an open Go range that v1 and v2 cannot store. The compiler stops at the first such record, so this does not show whether the other two ranges remain. Nothing was adopted, and no pin or notice changed.

**DB-01–04 · 2026-12-22 UTC · all three sources passed.** The same three candidates were validated again on the [next-minor branch](#next-minor-branch) at `7051e317`, which accepts the three reviewed Go records in part. Every trial passed with the public test key, and the report is `eligible`.

| Trial | Packages in the test database | Accepted records against the baseline |
|---|---|---|
| Baseline | 241,525 | — |
| OpenSSF `e106e2fb` | 247,525 | 237,363 to 243,455. Three records stored in part. 22 rejected, as before. |
| Datadog `c8768edd` | 242,574 | 50,145 to 52,208 |
| ecosyste.ms `ccda8797` | 241,525 | 137 to 157. Rejects rose from six to ten. |
| All three combined | 247,683 | The same three changes. Sources share some packages, so the package counts do not add up. |

Review-only pins SHA-256 `55ca65052a3405a90c45caaa7e06c6b98da7610b8c5bc6d5712f9a540a0a868a`; matching NOTICE SHA-256 prefix `cb7539249ea1`. An earlier attempt at `522e8a7a` stopped on a fetch timeout while the machine was overloaded; it stays a failed attempt. Nothing was adopted from this trial, and no client received its data.

**DB-03/04 · 2026-12-23 UTC · adopted on the speed branch.** The sources were observed again and the trials repeated. A first round passed, but a review of its new network records found addresses such as `github.com`, `discord.com` and `api.telegram.org`. OpenSSF reports name them because malware used them. A client also matches every subdomain of a listed host, so the new data would have blocked `git clone` from GitHub. The compiler now withholds [a reviewed list of shared services](../crates/tirith/assets/data/shared_services.txt), their parent domains and every known-good domain. Exact malicious URLs on them stay listed. All trials then ran again with that compiler and passed; the report is `eligible`. They were repeated with the compiler of `04e279b9`, after [the review](#review-of-the-later-work) changed the filter, with the same numbers. Two repeats before that one stopped while downloading, one of them on a full disk, and stay failed attempts.

| Combined test database | Accepted pins | New pins |
|---|---:|---:|
| OpenSSF `2b36acc0`, accepted records | 237,363 | 243,538, three stored in part, 22 rejected as before |
| Datadog `c8768edd` | 50,145 | 52,208 |
| ecosyste.ms `ccda8797` | 137 | 157. Rejects rose from six to ten |
| Packages, all sources | 241,525 | 247,766 |
| Addresses of shared services withheld | — | 11 |

The owner approved the adoption. Pins SHA-256 `0f117b1955223bf1c3760d4afd6ebb4e59b50c4dec48343172828910553b78b3`, `NOTICE` SHA-256 `a12f16328dd927af6ee4bce0dec494392f9aff8240bf383f020b8b6ac23484f7`. Do not move the OpenSSF pin to `main` without this branch's compiler: the older one refuses the open Go ranges and has no filter. **For every later adoption, compare the new host names and addresses with the previous database and add shared services to the list first.** The published database already holds a few such names; the next build with this compiler drops them.

**Attribution conflict.** [OSV's data-source list](https://github.com/google/osv.dev/blob/1e9f3f6938b94c2b1eef4c4a25442d6dd579a881/docs/data.md#L53-L54) identifies OpenSSF Malicious Packages as Apache-2.0. The [accepted](https://github.com/ossf/malicious-packages/blob/fed4af1871531557d07163a06e148ddf3b643140/LICENSE) and [proposed](https://github.com/ossf/malicious-packages/blob/c026b6948c17d0834232fadf6c926efdb9aea6d0/LICENSE) repository licenses are byte-identical, but [NOTICE](../NOTICE) named only CC-BY-4.0 until the correction below. The aggregator's description is not a separate grant from the contributors. Keep the earlier snapshot failure and accepted pins unchanged.

**2026-12-22 UTC · correction.** The project's `LICENSE` is Apache-2.0 at both revisions. One of its feeds republishes GitHub Advisory Database records, which are CC-BY-4.0. `NOTICE` and the build provenance now name both. This corrects our notice; it is not legal advice, and no new data was adopted.

The five missing proofs are not a download retry. The [trial producer](../.github/scripts/validate-threatdb-candidates.py) requires a complete v1 test database for the baseline, three independent source changes and their exact combination. The affected OpenSSF single and combined inputs could not meet that contract before the reviewed partial records; on the next-minor branch they do. The offline archive reader has not been given those reports. A registry snapshot or an interval-only test file is not a v1 trial. Keep the two independently viable source changes separate from any new reader proposal.

**DB-05 · local freshness controls before freeze.** The selections passed: 48 publication, 21 operations, 25 health, 38 source-identity and 21 candidate-validation fixtures. They are not a production publication, an independent five-trial bundle or a substitute for fresh and hosted checks.

**Two transactions, two reports.** The candidate [watcher](../.github/workflows/threatdb-source-pins.yml) tests with read-only access and a test key. It retains review artifacts, not production database bytes. Since 26 December a second job commits fully tested pins; see the note below. The [publisher](../.github/workflows/threatdb.yml) fetches again. Never accept the test build as proof of what clients received.

| Input | Proposal validation | Production publication |
|---|---|---|
| Git pins, source configuration, compiler and attribution | Record exact revisions, compiler source, lockfile, relevant configuration and attribution digests. | Require identical reviewed inputs or repeat validation. Recheck the effective set immediately before publication. |
| Registry metadata and rolling feeds | Capture bounded snapshots, retrieval times, provenance, digests and counts for this build. | Fetch and record a new snapshot. Revalidate shape, freshness, limits, attribution, parser coverage and losses against the signed baseline. A changed rolling input is not an immutable-pin mismatch. |
| Database and generation | Test-key-only build, compatible readers, expected claims and negative controls. | Allocate a fresh monotonic sequence. Validate the actual generation, signature, format, size, digests and reader compatibility. Verify downloaded public bytes and discovery pointers with a cold client. |

If any production prerequisite fails, withhold the new pointer and keep the prior verified generation available. If interruption occurs after a pointer changes, reconcile both discovery surfaces using the rollout runbook before retrying. Record partial failures even when a separately qualified subset can advance. A successful v1 refresh is not authority to enable v2.

For #292, distinguish five Feodo IPs from all network indicators. NetAPI was evaluated on 2026-12-26 and [is not used](#4-threatdb-recovery); the issue was closed for that reason, and no other IP source is planned. Keep observed attack infrastructure separate from confirmed C2. No new blocking source without qualification.

## 5. Security operations and repository controls

- **SEC-01:** follow [SECURITY.md](../SECURITY.md) for acknowledgement and assessment against supported artifacts. Reconcile previous fixes, duplicates and version scope before implementing an independent correction. Keep confidential evidence outside public CI and this register.
- **SEC-02:** the [current read-back](#current-checkpoint) supersedes the earlier disabled-settings snapshot. Check alert access, response ownership and noise. Require actual Rust and Actions CodeQL analyses with private bindings from each upload to its run and attempt. A Tirith SARIF upload or matching SHA, workflow path and time window is insufficient. Test overlapping attempts; hold ambiguous attribution.
- **SEC-03:** [publication](../.github/workflows/threatdb.yml) can replace fallback discovery before directly pushing a pointer commit to `main`. An unchecked commit can be rejected after that write; ordinary PRs also reject pointer edits. **Hold branch enforcement** until an isolated rehearsal proves an independently checked route for each exact manifest, v2 index or retirement commit. A missing check or moved head must stop before a fallback write. Exercise concurrent movement, partial failure, rollback and cold reads of both discovery surfaces. Never exempt the bot.
- **SEC-04:** keep proposal generation separate from publication. The trial job has no write token, and neither watcher job has signing credentials or a PR action. The owner authorized daily adoption on 26 December: a second job rebuilds the two files from the reviewed ones, accepts only new revisions, times and the matching attribution, and pushes that one commit with a lease on the tested `main`. A held, partial, failed or stale result changes nothing.

**Release authority remains unconfirmed.** Independently verify effective `v*` creation, update and deletion restrictions, permitted tag maintainers and the tag-only release environment. Require available independent reviewers, no administrator bypass and literal `prevent_self_review: true`; reject false, missing or redacted values even with an identical reviewer list. A rule name or a list of reviewers is not proof of enforcement. No additional settings changes are authorized.

**2026-12-25 UTC.** The owner authorized one: a ruleset now stops creation, change and deletion of `v*` tags by anybody but the owner. The release environment is unchanged. It has one reviewer, allows self-review and an administrator bypass, so independent approval is still missing.

## 6. Dependency and toolchain track

The [deny policy](../deny.toml) and [audit configuration](../.cargo/audit.toml) contained 14 matching exceptions at the baseline, not 14 equivalent product defects. On the next minor line they contain none. Rust 1.89 is the floor of the next minor line; see the decision below. The reachable [Hickory advisory](https://rustsec.org/advisories/RUSTSEC-2026-0491.html) is cleared there and stays open on 1.83.

**2026-12-22 UTC · current advisories.** `serde_json` 1.0.157 and `url` 2.5.9 cleared RUSTSEC-2026-0649, -0650, -0659 and -0592 in both locks. The gate still reported 11 vulnerabilities on each: eight in the resolver, two in the archive reader and one in `curve25519-dalek`, plus unmaintained `chrono`. Only `hickory-resolver`, `zip` and `curve25519-dalek` name a fixed release, and those need Rust 1.85 to 1.88. The `hickory-proto` advisories have no fixed release of that crate and need the move to Hickory 0.26.2 or later. `chrono` has no fix at all: it had to be replaced, public types included. The 1.83 graph therefore **cannot pass without new exceptions**.

**2026-12-22 UTC · decision.** The owner delegated this choice. The next minor line requires **Rust 1.89**, replaces `chrono` and `serde_yaml`, and carries no advisory exception. The 0.5.x line keeps 1.83.0 and its published locks. The exception for RUSTSEC-2026-0491 is **not extended**. It is valid up to and including 2026-12-26; from the next day the review-date check also fails on any 1.83 branch. A 0.5.x patch would need its own dated decision. Reopen the floor only if a supported user cannot install a release that was built with a newer compiler; the minimum affects source builds and Rust callers, not the published binaries.

| ID | Separate change | Required evidence |
|---|---|---|
| DEP-01 | Record the matrix below before raising the floor. Qualify proposed dependency changes in isolation, not by changing all toolchains at once. | Publish compatibility delta and failure ownership. No blanket pin removal. |
| DEP-02 | Move resolver to a reviewed patched line (0.26.2 was the observed fix floor). | System DNS configuration, response bounds, timeouts, offline behavior and address classification remain correct. |
| DEP-03 | Upgrade PDF parser (0.42.0 observed fix floor). | Keep nesting, compressed-object, byte and extraction budgets; compare benign, malformed and partial documents. |
| DEP-04 | Qualify archive library migration separately (9.0.0 observed fix floor). | Keep member, size, ownership, path and link constraints; no new extraction to disk. |
| DEP-05 | Replace `chrono`, which has no fixed release. Qualify `time`, SQLite bindings and server compatibility separately. | Validate supported date/serialization behavior and server storage upgrade/rollback. |
| DEP-06 | Replace deprecated YAML only after differential evaluation. | Compare parse and refusal, selected authority, effective policy, action, approval, acknowledgement and diagnostics. Include duplicate keys, aliases, tags, scalar types, limits, invalid input, unknown fields, setup/workflow documents and scope precedence. Require explicit migration for intentional differences. |
| DEP-07 | Recheck transitive debt including `pin-utils`; synchronize exception removal. | Verify patched resolved versions in both relevant graphs. Keep reason and review date for residual exceptions. |

| Toolchain lane at the reviewed base | Independent qualification |
|---|---|
| Rust 1.83 current minimum and 1.89 candidate | Compare the unchanged locked workspace first, then the proposed graph. A candidate-only dependency failure on 1.83 is a compatibility delta, not permission to change the floor. Check server crates and target features. |
| Stable development | Keep formatting, Clippy and supported native test matrices separate from minimum-version claims. Android cross-compilation is not device qualification. |
| Release Rust 1.97.0 | Validate the [release targets](../.github/workflows/release.yml), assemblies, installed behavior, GNU compatibility, native ARM and package contents with the pinned release toolchain. |
| Fuzz `nightly-2026-06-01` | Use the separate [fuzz workflow](../.github/workflows/fuzz.yml) and `fuzz/Cargo.lock`. Reject unintended lock drift. A minimum-version decision does not retarget this compiler. |

In disposable directories, also perform fresh resolution without the workspace lock for a minimal downstream consumer of the published library and of the proposed packaged library. Use an isolated local registry for unpublished versions; do not mistake an in-tree path override for registry resolution. Record resolved versions, target/feature combinations and minimum compiler failures. Keep repository locks intact. Validate the CLI against its matching core; public publication remains core first, then CLI after registry availability.

**Current hold.** A successful locked build does not resolve the earlier edition-2024 failures of both fresh 1.83 library consumers. CI-08 requires default and all-target/all-feature workspace checks, [fresh library and CLI consumers](release-checklist.md#package-and-cli-evidence) for **each** published and packaged pair, and lock integrity on **both** 1.83 and 1.89. Check all three CLI binaries against the intended compiled core. On the next-minor branch, CI requires fresh consumers on 1.89 and checks 1.83 only on the historical graph and the evidence verifier; this has not run. Requalify the exact graph, including both advisory policies. Hold on a failure or expired exception. For the isolated date migration, retain the previous reader's leap-second and late-year-9999 cases; require a reviewed recovery path rather than silently coercing or discarding stored values. Policy migration and reader rollback remain separate decisions.

**Why a single pin is insufficient.** In the [fourth attempt](#fourth-hosted-attempt), Cargo 1.83 and 1.89 selected byte-identical fresh CLI lockfiles within each published and packaged pair. The successful 1.89 compiler streams identified the same **25 packages with edition-2024 targets** in both builds, including the CLI generator, URL processing, HTTP, document and time dependencies. This counts compiled packages, not advisories. An unused workspace bound does not constrain downstream consumers. Changing the unpublished pair also cannot repair the already published pair.

**Fresh-library evidence · local only.** [The consumer checker](../.github/scripts/dependency-consumer.rs) now requires a successful compiler stream with the expected downstream library, core origin, checksum, target and features for each pair. A lockfile alone cannot pass. The isolated 1.89 trial observed 295 compiled artifacts for the published library and 317 for the separately packaged proposal. The initial packaging request timed out fetching registry metadata; retain that failure separately. The supported dependency, index and workflow fixtures passed 34, 44 and 42 cases respectively on the policy compiler. The proposal passed 39, 52 and 43. These checks do not repair the fresh 1.83 failures or qualify a release.

### Reader comparisons before freeze

**2026-12-20 UTC · INV-20.** The [policy reader probe](../tools/qualification/policy_reader_probe.rs)
used one [corpus](../tests/fixtures/c00/policy-migration.toml) with three
readers built from v0.5.0 source, the corrected Rust 1.83 line and the isolated
Rust 1.89 proposal. Five classes in each of the legacy and nested forms
gave **10 primary cases**, plus **six diagnostic controls**. No difference
was observed between the supported and proposed readers in this selection.

Four outcomes deliberately differ from v0.5.0:

- The blank legacy v1 name and blank nested v2 `name` used to load. Both
  now reject the policy. A required policy fails closed even for a clean
  command; see [how to correct the file](compatibility.md#compatibility-changes-in-053).
- In both v1 overlaps (legacy first and nested first), a nested npm-only
  entry used to suppress the same unscoped name. Both readers now keep
  the unscoped declaration, preserving PyPI as well as npm coverage.
  This is a dependency-confusion risk check, not installation permission.

The separate [stored-record exchange](../tools/qualification/historical_reader_probe.rs)
used **three writers, six directed cross-reads and two original-reader
recoveries**. The Jiff proposal treated `2016-12-31T23:59:60Z` and
`9999-12-31T23:59:59Z` as invalid grant expiries and refused the affected
reports. Each recovery required the **originating reader** (published or
supported) to reopen its own unchanged records. The exchange
used isolated copies, not live homes or shell receipts. It does not qualify
a [live downgrade](compatibility.md#persisted-state-and-rollback).

**2026-12-21 UTC · external Rust 1.89 grant-reader trial.** An isolated proposal retained second `60` and the final civil day of 9999. The three-graph macOS ARM64 exchange passed with 15 disposable records per writer, all six directed reads and two original-reader recoveries. The independent verifier rejected older transcripts without a writer index digest and consistent substitution of a different index. This trial neither changes the supported graph nor establishes production migration, rollback or compatibility for other timestamps. Keep the earlier refusals above with their original reader.

The Rust 1.83 and 1.89 archive comparisons included the [static Rust baseline
consumer](../tools/qualification/consumer_supported.rs). Keep the [proposed
API consumer](../tools/qualification/consumer_proposed.rs) separate. Neither
replaces fresh resolution of both the library and CLI or independent
[compiled graph checks](../.github/scripts/dependency-consumer.rs).

## 7. Issue register

Numbers refer to the [public issue tracker](https://github.com/sheeki03/tirith/issues). No issue is closed by this document. #288, #293, #295 and #303 were closed on 2026-12-25; their rows stay as acceptance tests.

| Issue | Disposition and acceptance test |
|---|---|
| #285 | PERF-01–08. Require comparable default audit-enabled delivery and refusal results. Never substitute engine-only timings or degraded modes. **2026-12-27:** the reporter repeated their measurement with 0.5.4 on the same MacBook Air M2 and confirmed the fix: 48 ms per Enter in zsh instead of 249 ms, and no delay that they notice. This is one computer, not the comparison above. |
| #281 | In-place exec can retain PID/start identity but lose the bearer. Preserve one-time registration; require authenticated handover or a fresh process. Test double sourcing, concurrent shells, stale cleanup, expiry, visible failure and old-token rejection. Never replace a live registration solely by PID. **Done in 0.5.5:** the kernel shows whether another program runs in the process. Linux: a digest of `/proc/PID/auxv`. macOS: the PID version, which changes with every `exec`. Only this proof retires a registration; without it, registration is refused as before. Applies to zsh and fish. INV-19 (`shell_registration`) refuses to replace a live Bash registration, so `exec bash` stays degraded until an independently reviewed baseline changes that contract. |
| #292 | DB-01–05 before feed expansion. Distinguish source age, observed lag, unknown comparison, failed adoption and publication age. **Closed 2026-12-27:** no IP source is added. |
| #293 | The reported wheel result was on 0.4.1. Verify artifact and member identity and inspect statically without loading it. Pair OID identifiers and `self.node` with real contextual paths; distinguish loader capability from spawn plus separate argv, native payload evidence, known-malicious or ownership evidence, and partial coverage. Assert wording, confidence and caller action. Separately test delimiter-only constants vs synthetic key material. No package exception. |
| #296 | Follow the [native checks](#immediate-evidence-crosswalk) for same-slot replacement, upgrade and rollback. Test repeated setup, manual and quoted activation, relocation, cleanup and undo against existing profiles. Require exactly one trusted activation or explicit refusal. No implicit trust on rollback or untrusted PATH fallback. |
| #294 | Real Windows PSReadLine: wrapped and multiline input, wide and combining characters, cursor, selection, paste, narrow output, block, cancel and redraw. Assert buffer contents and cursor position as well as terminal output. |
| #295 | Retain the failing reference. Run `output::tests::issue_295_*`, all four `remediation_layout` cases on Unix, `c00_contracts`, `c00_cli_compatibility` and the separate eight contract-1 state/rollback cases. For the inert offline argv probe require exit 1, exactly one trusted `Safer:`/`Fix:` pair and unchanged JSON 3/4. Cover redirection, 16/40-column color on/off, UTF-8, embedded controls, forged separators, clipped probes, local pipes and cross-line redaction. Keep PSReadLine redraw separate. |
| #288 | Keep the [Codex guide](../mcp/clients/codex.md) aligned with [installed-host results](#installed-host-observations). Interactive shell, host-native tool and routed MCP calls are independent. Test actual host denial with profile-free Bash, missing hook, malformed input, timeout, managed configuration and cross-user executable refusal. [Codex hooks](https://developers.openai.com/codex/hooks) can fail open on host errors. Neither a wire warning nor a refused harmless control proves the intended behavior. |
| #289 | Compare the 0.4.2 report to current behavior. A 697 ms standalone HTTP success is not evidence the 500 ms inline package budget suffices. Measure per-provider requests and deadlines for single, repeated and mixed packages, slow first provider, hits/misses and offline mode. Preserve truncation, alternate readings, privacy, fair scheduling and explicit incomplete outcomes. Do not extend the ordinary command timeout. **2026-12-26:** a lookup that misses the 500 ms now finishes in a process of its own, and the next check has the answer. The limit did not change. |
| #255 | Retain both real curl destinations: `curl -sv 134744072` means `8.8.8.8`; `curl -sv example.com 8080` has a second host `0.0.31.144`, not a port. Preserve spelling, independent policy findings and [curl semantics](https://curl.se/docs/url-syntax.html). Separately fix real option values such as `git clone --depth 1` and `wget -t 3`. Cover attached/equal forms, `--`, unknown options, later URLs, multiple commands and URL-valued options. |
| #261 | Build portability shipped. The arm64 archive and [the runs on an emulator and in Termux's arm64 container](../.github/workflows/android.yml) came with 0.5.5. A physical device is still a separate, open check. |
| #266 | **Closed 2026-12-27.** Fix shipped, not confirmed on a KDE desktop. Keep genuine policy errors fail-closed. |
| #272 | **Closed 2026-12-27.** Plugin and [catalog update](https://github.com/NousResearch/hermes-agent/pull/148337) shipped. The [isolated installed-host checks](#installed-host-observations) exclude the legacy gate. Keep the upstream loader fixture incompatibility and duplicate-enforcement risk separate from plugin behavior. |
| #303 | Reproduced on signed 0.5.0 and corrected. zsh, fish and Bash enter mode refused every command, `cd` included, once the current directory was deleted. A rename did the same in zsh and fish. A receipt now names a deleted directory by device and inode, and the hooks pass the directory itself instead of `$PWD`. [Shell tests](../crates/tirith/tests/shell_conformance.rs) rename, delete, swap and recreate it, then require an allowed, a warned and a refused command. In a deleted directory the project's policy still applies, found by the name in `$PWD`. A receipt that a hook could not use can still be ended after its directory was lost, by the name that the shell has for it. A different directory stays refused, as the `consumption_drift` contract requires. Local runs of the first form, `5bc3bf0d`: Linux ARM64 10,897 passed, two failed for want of a kernel option; macOS 10,807 passed, seven failed because the session replaces `rm`, and those seven pass on Linux. |
| #280 | **Closed 2026-12-27.** No Packslip metadata until artifact naming, verification and rollback contracts are stable. |

**Adapter acceptance matrix for #288 and INV-03/04.** Cross the [stable check contract](compatibility.md) with each supported host's [decision protocol](../mcp/clients/mcp-only-agents.md). Exercise schemas 3 and 4, actual refusal and a harmless allowed control. Capture host/version, response category and side-effect count, not command text.

| `check` result | Expected handling by an executing adapter |
|---|---|
| Exit 0 or 2, valid JSON, `requires_approval: true` | Deny without a qualified approval channel, regardless of ordinary warning preferences. |
| Exit 0, valid JSON, `requires_approval: false` | No Tirith refusal. The host's own policy still applies. |
| Exit 2, valid warning, `requires_approval: false` | Apply the configured warn action. An unsupported confirmation request must not become permission. |
| Exit 1, 3 or 4 | Deny block, mandatory acknowledgement or deferred block, even when the JSON is lost. |
| Exit 0 or 2 with missing/malformed JSON or invalid approval field; checker timeout or launch failure | Checker error, not an ordinary warning. Test the documented default and explicit error policy separately. Exit 2 with empty stdout can be a usage error. Never apply error fallback to an established refusal. |

## 8. Independent ownership

Start from current upstream and independently stated requirements. Do not merge, cherry-pick, translate or strip attribution from any open proposal. Use original designs and fixtures; acknowledge reporters. Preserve existing notices and copyright history. Review commercial licensing rights separately from technical acceptance.

| Proposal references | Owner action, not a merge instruction |
|---|---|
| #251, #252, #254, #256, #258 | Own drafts, closed on 2026-12-27. Nearly all of their code is in `main`. |
| #262, #276, #279 | All closed; #262 and #279 on 2026-12-27 with thanks. Portability, npm handling and shell escaping already have shipped work. Check residual scope and preserve acknowledgements. The author closed #276 on 2026-12-24. Signed 0.5.0 and this branch both give the right answer in all 37 situations taken from it and its review. |
| #282 | **Closed 2026-12-27, replaced by 0.5.5.** Follow #281 authority requirements, not registration replacement. Its replacement flag is not needed: registration itself retires a zsh or fish that `exec` replaced. |
| #298, #299, #300 | Superseded by the released code. Closed on 2026-12-27 with thanks. |
| #301 | Open. 0.5.5 has neither its colours nor its UTF-8 output. Use the output requirements in section 7. |
| #302 | Shipped in 0.5.3. Closed on 2026-12-27 with thanks. Independently assess a genuinely empty library-path assignment vs search lists containing empty components, expansion, whitespace, nonempty values and mixed assignments. No unrelated rule suppression. |
| #253, #259 | Both closed. #253 held source pins of 4 December. Generate current source evidence and select current reviewed SHA-pinned tooling independently. Neither proposal establishes successful CI. |
| #304 | Replaces #259. All 12 pins match their upstream release tags. Ten are adopted here, in every workflow. CodeQL was already current, and `action-gh-release` is no longer used. Its three failed jobs come from `main`: Clippy, Cargo Deny and the Windows runner, all corrected here. Dependabot does not see `cosign-release`: it moves from 2.6.1 to 2.6.6, which verifies the signed 0.5.0 release and refuses a changed copy. |

Keep reporting channels open. Before restricting public PR creation to collaborators, confirm owner intent and test desired bot behavior. A nonpublishing qualification run grants no authority to change branches, proposals or permissions. SEC-04 applies even to a watcher test: never refresh #253 or reuse its branch. Any future authorized publication must use a fresh owner-controlled destination and stop on an existing proposal or branch collision.

## 9. CI and release evidence

The [later failed CI run](https://github.com/sheeki03/tirith/actions/runs/43092361641) had successful workspace steps followed by retention problems. The [preceding run](https://github.com/sheeki03/tirith/actions/runs/43062763023) also reported native macOS PowerShell failure. Neither supports a release-ready conclusion.

| ID | Change and gate |
|---|---|
| CI-01 · active | Separate independent producers from retention. Failed upload must not skip later qualifications. Never run consumers on missing producer output. Preserve the first error. |
| CI-02 · active | Retain partial reports on failure, bind required evidence to source, platform, run and attempt. Distinguish failed producer, invalid report, missing report, unavailable service, cancelled job and failed upload. Missing mandatory evidence still fails the gate. Test the failure combinations. |
| CI-03 | Qualify PowerShell profile and hook on macOS with an interactive PTY. Investigate the failing case rather than treating all failures as infrastructure. |
| CI-04 | Add Windows Console/ConPTY coverage. The existing Windows `--noninteractive-only` run does not exercise PSReadLine. Keep noninteractive coverage too. |
| CI-05 | Require scheduled and manual read-only dependency checks on workspace and fuzz locks using pinned tooling. On `main` pushes and PRs run the actual offline policy parity and review-expiry probe, not only its fixtures. Expired exceptions must fail. Establish actual code scanning separately. |
| CI-06 | Independent PTY workflow. Enforce valid cohorts and controls immediately, calibrated comparison thresholds for performance claims and the existing engine/allocation ceilings separately. Compare the signed published v0.5.0 executable (`474eb36e`) with the exact candidate for shipping. A [shell latency](../.github/workflows/shell-latency.yml) comparison against a rebuild of development commit `3a1a806ce4f20f824f6dccdb0898b8f8345ad39c` is diagnostic only. Both baselines report 0.5.0; record binary digests and each image’s own hooks. |
| CI-07 | Qualify SEC-03/04 before changing branch rules. Require checks that actually run on each relevant event. Review credential boundaries in [artifact flows](ci-artifact-flow.md). |
| CI-08 | Require an independently accepted floor on prior `main` before qualification. Branches are nonperformance only. Performance requires protected `main` and both dedicated runners. Keep protected-tag checks separate. No release on bootstrap. |
| CI-09 | Run the independently specified affected INV cases and callers without Kani. Compare expected vs executed IDs, counts, platforms, witnesses, mutations and artifact identities. Run the complete register for programme qualification. |

**Qualification result vocabulary:** `passed`, `failed`, `skipped`, `unsupported`, `incomplete`, `missing_evidence`, `inconclusive`. Only `passed` satisfies a required row. Reject stale or mismatched artifacts, a required skip, a missing witness, a cancelled producer or a required upload failure. Preserve the first error; run independent producers even after an upload failure. Never run dependent consumers on absent outputs. Report intentional exclusions against the preselected scope, not as passes. Keep diagnostic output scrubbed, access-controlled and retained long enough for review.

**Branch observations.** The [native platform workflow](../.github/workflows/native-platform-qualification.yml) is distinct from manual candidate qualification. For an authorized `qualification/rust-*` push, compare the event, checked-out source and workflow SHA. Require the [native tests](../crates/tirith/tests/platform_qualification.rs) `portable_platform_boundaries` and `native_powershell_profiles` on Linux, macOS and Windows, plus `signed_scoop_transition` and `windows_console_and_redirected` on Windows. Require exactly one non-skipped pass per selected invocation. Check the retained `native.json` for the correct platform, source, harness, binary, run and attempt before crediting any observation. Hosted Windows is not a standard-account Scoop installation. The separate Android ARM64 API 24 job is link-only. No hosted result is claimed here.

**Candidate versus tag.** The [release workflow](../.github/workflows/release.yml) calls [candidate gates](../.github/workflows/candidate-gates.yml) and a separate candidate fuzz job on manual dispatch. The tag gate remains independent. Local dispatch fixtures do not qualify a release. Require the same applicable contracts and [fuzz targets](../.github/workflows/fuzz.yml) against the exact candidate, along with native shell/agent tests, native ARM, both dependency graphs, packaging, installed runtime checks and applicable performance gates. Record source, workflow, lockfile, binary and package digests. No publishing credentials, production signing, registry writes or release environment in this path. No result from an unrelated scheduled job qualifies.

**CI-08 admission.** Local technical review is not the [independently accepted v4 floor](#verification-levels-and-independent-inventory) on prior `main`. Only after that floor exists and the run is separately authorized may a branch be used for **nonperformance, nonpublishing** qualification. For the scoped #295 correction select `performance_required=false`; this removes no console, contract, dependency or fuzz requirement. **Performance qualification is restricted to protected `main` with both dedicated runners.** A bootstrap or rehearsal cannot qualify a release.

Require all three native caller selections, Windows ConPTY/PSReadLine and redirected controls, macOS PTY and profile controls, and [fresh library and CLI consumers for both pairs](#6-dependency-and-toolchain-track). Inspect every nested workflow for inherited secrets and write permissions; negative fixtures must reject either. Bind producers, verification, retained bytes and distinct upload receipts to **one immutable SHA, run and attempt**. Reject missing or mixed attempts and independently review the retained evidence. Neither a `main` push nor a branch rehearsal qualifies a different final SHA.

At release, separately authorize the protected tag at the exact default-branch head, rerun tag-only enforcement and fuzz checks, and retain the release environment, signing, attestation and publication gates. Verify the downloaded public bytes and registry availability per the [release checklist](release-checklist.md). A partial publication is a hold for manual reconciliation, not permission to replace immutable artifacts.

## 10. Execution order and working procedure

IDs are stable, not a serial schedule. `Needs` lists prerequisite item outputs; `—` means independent after baseline selection. A lane can prepare fixtures in parallel with a prerequisite, but cannot accept its result before that prerequisite passes. Items 26–27 deliver the **inventory and checking mechanism** first, not completed verification of every future feature. Apply them incrementally per affected row. The scope and release rules below apply even when no numerical dependency is shown.

All rows use the [reviewed base](#select-the-comparison-subjects) unless an attempt identifies a different subject. Owners are the [qualification workstreams](#qualification-responsibilities); **M** is the maintainer. A locator identifies where to exercise a requirement, not a passing gate or an artifact receipt. Keep [attempt history](#execution-record) separate from [staged observations](#pre-freeze-observations). Holds preserve existing protections; never roll back by accepting missing evidence.

| ID | Needs | State · owner | Current scope and required outcome | Test or evidence locator | Rollback or hold |
|---|---|---|---|---|---|
| 01 | — | active · D | CI-01/02. Local fixtures do not establish hosted retention. Vary producer, report validity/absence and upload independently. Preserve first failure and run independent jobs. | [Workflow hygiene](../.github/scripts/test-workflow-hygiene.py), [retention](../.github/scripts/test-qualification-index.py) | Reject incomplete runs; revert retention changes as a unit. |
| 02 | 01 | active · D | CI-03/04. Both [tenth-attempt](#tenth-hosted-attempt) Windows console runs passed, including ordered clock evidence and all eight decisions. Repeat on the frozen release candidate. | [Hook](../scripts/certify-powershell-hook.py), [console](../scripts/certify-powershell-console.py) | Keep each unqualified host blocked. |
| 03 | — | active · A | PERF-01. Protected signed comparison and nine natural startup exits observed. Require full noise calibration on unchanged audit-enabled controls. The macOS [resource collector](release-checklist.md#performance-scope) is built and [tested](#the-macos-collector); it still needs a reviewer and a dedicated Mac. | [Signed comparison](#signed-050-comparison), `shell_latency`, `startup_components` | Discard invalid cohorts; rerun both arms. |
| 04 | — | active · E | DB-01/02. The two isolated readers reproduced all 26 Go claims. Production formats still cannot store three intervals; the [reviewed list](#next-minor-branch) stores their published versions in part, and the current trials passed. The [archive rehearsal](#4-threatdb-recovery) passed offline on the trial checkout. Full range support still needs a new format and a reader plan. | [Compiler](../crates/tirith/src/bin/tirith_threatdb_compile.rs) `go_` fixtures, [DB-02 status](#4-threatdb-recovery) | Keep reviewed OpenSSF pin; allow independent source trials. |
| 05 | — | done 2026-12-26 · E | DB-03, SEC-04. The watcher tests each source and their exact recombination every night and [adopts a tested revision](threatdb-freshness.md#how-new-source-data-gets-in). | [Candidate fixtures](../.github/scripts/test-validate-threatdb-candidates.py), [fresh trial](#4-threatdb-recovery) | Withhold stale or unproven proposals. |
| 06 | 04, 05 | done 2026-12-26 · E | DB-04. Pins, compiler and `NOTICE` are on `main`, and the [first build with them](#4-threatdb-recovery) is published. | [Candidate validation](../.github/scripts/validate-threatdb-candidates.py), [source holds](#4-threatdb-recovery) | Preserve accepted pins and `NOTICE`. Automatic adoption, authorized on 2026-12-26, stops at anything unusual. |
| 07 | — | active · M | SEC-01. Apply coordinated disclosure and route urgent corrections immediately to their scoped gate. | [Reporting policy](../SECURITY.md) | Withhold affected release pending disposition. |
| 08 | 02, 27 | active · D | #296. [Private Windows image binding, junction retarget and cleanup](#third-hosted-attempt) passed against the signed previous executable. Still require installed Scoop and a later version. | [powershell_activation](../crates/tirith/tests/powershell_activation.rs), `profile_lifecycle` | Undo only managed changes; preserve existing profiles. |
| 09 | — | done, 0.5.3 · M | #288, closed. Separate shell, host and routed coverage. Limit Codex guidance to aligned sessions; warnings observed on the wire only. The README no longer lists Codex among agents that use the hooked interactive shell. | [Coverage limits](enforcement-coverage.md), [host results](#installed-host-observations) | Withdraw unsupported claims. |
| 10 | 07; 18 for #295 | done, 0.5.1 and 0.5.3 · M | Scope emergencies independently. #295 is released. Both releases passed the tag gates, not CI-08 admission. The rule stays for the next urgent correction. | [Candidate dispatch](../.github/scripts/test-candidate-gates.py), [patch boundary](#1-release-strategy) | Exclude breaking changes; no tag until scoped gates pass. |
| 11 | 03, 27 | active · A | PERF-02 then PERF-03 separately. Paired allocation counts fell or tied; require protected timing improvement with unchanged decisions, obligations, diagnostics and audit. | `golden_fixtures`, `c19_cross_cutting`, `shell_false_positive_regressions`, [paired measurements](#signed-050-comparison) | Restore eager evaluation; isolate presentation changes. |
| 12 | 03, 27 | active · A | PERF-04. The [startup trial](#shell-startup-and-upgrade-diagnostic) removed one launch but did not establish a faster terminal. The [speed work](#speed-work-on-the-next-minor-line) removed the zsh helper programs and the second Tirith start, in Bash [later](#work-after-the-speed-commits). Retain exact framing, delivery, drift and failure checks. | [Stage profiler](../scripts/profile-protected-shell.py), `shell_helper_portability`, `shell_conformance` | Keep capture and helper boundaries on failure. |
| 13 | 03, 27 | active · B | PERF-05/06. Populated preparation cost fell in isolation. The locked-anchor reader makes two metadata queries per validation instead of four. Its drift, pressure and two-process controls passed on the [next-minor branch](#next-minor-branch). Repeat on the frozen source; measure time only in qualified cohorts. PERF-07: retain writes and their order; see the [owner decision](#speed-work-on-the-next-minor-line). PERF-08: reject the service. | `locked_capability_anchor_refuses_length_drift_even_for_valid_json`, `receipt_registry_microprofile`, `policy_integration`, `immutable_worker_cost`, [comparisons](#receipt-and-installation-diagnostic) | Retain exact accounting, durable writes and fresh checks. Revert the reader alone. |
| 14 | 27 | active · B | #281, INV-05/06/14/19. Require fresh sessions or authenticated recovery. Repeat the verified sibling race and write-failure controls on the frozen source. | `two_processes_consume_one_armed_receipt_exactly_once`, `local_audit_write_matrix_preserves_online_and_offline_preflight_decisions`, [native cases](#pre-freeze-observations) | Refuse uncertain recovery; require a fresh shell. |
| 15 | 27 | done, 0.5.3 · M | #293, closed. INV-13/15. Repeat the static wheel result with native facts, coverage gaps, caller action and positive controls. Do not execute artifacts. | [native_context](../crates/tirith/tests/native_context.rs), [earlier observations](#earlier-control-results) | Isolate classifier change; no package exception. |
| 16 | 27 | done, 0.5.3 · M | Separate credential detector: distinguish delimiters from complete synthetic key material through callers. | [key_material](../crates/tirith/tests/key_material.rs), [earlier observations](#earlier-control-results) | Revert detector change alone; retain material controls. |
| 17 | 03, 27 | done, 0.5.4 · A | #289, INV-07/09/12/16/18. Both isolated graphs passed 42 cases. Late lookups now finish in the background, and the traced stall control observes that process. Preserve request reductions, bounded cancellation and explicit coverage gaps. | `provider_request_diagnostics`, [offline effects](../scripts/certify-offline-effects.py), [network observations](#pre-freeze-observations) | Remove reuse independently; do not widen deadlines. |
| 18 | 27; 02 for #294 | active · D | #294: compare native editing against an independent control. #295 is closed: trusted layout, sanitized output and JSON are released. | [Console](../scripts/certify-powershell-console.py), [remediation_layout](../crates/tirith/tests/remediation_layout.rs), [patch controls](#pre-freeze-observations) | Isolate redraw from rendering; never relax cursor checks. |
| 19 | 27 | active · M | #255. Distinguish positionals, option values and later destinations. Qualify #302 literal clears separately from dynamic search lists. | [command_operand_contract](../crates/tirith/tests/command_operand_contract.rs), `curl_destination_extraction` | Revert each classification independently. |
| 20 | 09, 27 | active · D | #288. Retain Codex override failure, controlled-provider Claude limits and isolated Hermes results. Require each installed route, host error, trust and single-enforcement control. Three adapters ignored real shell tools, and the VS Code hook was registered where VS Code does not read hooks; both are corrected on the [next-minor branch](#next-minor-branch). [Copilot CLI was tried live](#hooks-in-the-real-copilot-program), and Kiro's hook now knows every documented name of the shell tool. **Open:** a live VS Code window and a live Kiro session. | [Codex](../scripts/certify-codex-host.py), [gateway](../scripts/codex-upgrade-smoke.sh), [installed hosts](#installed-host-observations) | Exclude unqualified hosts; keep adapter claims separate. |
| 21 | 03, 27 | blocked · M | Objectives missed despite natural startup teardown passing. Require protected `main`, both dedicated runners, full cohorts, the macOS collector from row 03, CI-06/08/09 and all performance-class checks. | [Signed comparison](#signed-050-comparison), [protected workflow](../.github/workflows/shell-latency.yml), `check-bench-budgets.sh` | No speed claim or performance release from scaled trials. |
| 22 | — | done, 0.5.3 · F | DEP-01. Separate locked and native 1.83 results from fresh published and packaged consumers and the opt-in 1.89 trial. **Decided 2026-12-22:** the next minor line requires 1.89, and 0.5.x keeps 1.83; see [the reasons](#6-dependency-and-toolchain-track). | [Dependency matrix](../.github/workflows/dependency-health.yml), [consumer hold](#6-dependency-and-toolchain-track) | Retain the published 1.83.0 floor and locks on 0.5.x. |
| 23 | 22, 27 | active · F | DEP-02. Migrated in 0.5.3; an empty answer without an SOA record is an error, not an absence. Still require system DNS, bounded failure, privacy, offline and address controls. A process ceiling is not a provider deadline. | [DNS](../crates/tirith-core/src/network/dns.rs), `offline_effect_contract` | Isolate resolver trial; retain long-wait regression. |
| 24 | 22, 27 | active · F | DEP-03/04/05. Separate PDF, archive, time and server storage trials passed locally and are integrated on the [next-minor branch](#next-minor-branch). Require hosted checks on the exact subject. | [Archive](../crates/tirith-core/src/artifact/archive.rs), parser and server storage tests | Hold unapproved compiler change; preserve storage rollback. |
| 25 | 22, 27 | active · F | DEP-06/07, INV-02/03/20. Review the [four policy differences and originating-reader recoveries](#reader-comparisons-before-freeze). The next minor line has no exceptions; every tracked lock is now checked, also on the release tag. | [policy_migration_contract](../crates/tirith-core/tests/policy_migration_contract.rs), `test-dependency-health.py` | Hold incompatible APIs and date ranges for minor-line review. |
| 26 | — | active · C | INV-01–21, RUST-01–04. Independent local review covered all 26 pending rows. Keep v4 unchanged and obtain independent acceptance on prior `main`. | [Inventory](../tests/fixtures/security/security-contracts.toml), `security_decisions`, [scope](#verification-levels-and-independent-inventory) | Reject unreviewed scope changes; bootstrap stays incomplete. |
| 27 | 26 | active · C | RUST-05–09, CI-09. Local bounded replay does not close a row. Qualify the checker, matrices, witnesses, mutations and replay on the exact subject. | [Checker](../.github/scripts/test-security-contracts.py), [mutations](../scripts/test-contract-mutations.py), [interpretation limits](#immediate-evidence-crosswalk) | Reject missing or failing callers; require independent approval. |
| 28 | 05 | active · E | DB-05. Local freshness fixtures passed. Require alerts on lag, failures and absent observations. Publication needs 06, applicable 27, authorized writes and a cold client. | [Source health](../.github/scripts/test-threatdb-source-health.py), [publication](../.github/scripts/test-threatdb-publication-transaction.py), [DB-05](#4-threatdb-recovery) | Keep verified generation and v1; reconcile partial pointer changes. |
| 29 | 01, 05, 27 | blocked · D | SEC-02–04, CI-05/07. Four settings confirmed. A test-only caller rehearsed checked publication, rollback, a v1-only refresh, replayed receipts and four failures after acceptance on an unprotected [file remote](#lanes-finished-after-the-pause). The publisher refuses a protected `main`, so [`CODEOWNERS`](../.github/CODEOWNERS) only requests reviews. `v*` tags are protected since 2026-12-25. Hold enforcement on `main` until a live checked route is proven; an independent release approval is still missing. | [Release controls](../.github/scripts/check-release-controls.py), [rehearsal](../.github/scripts/test-threatdb-publication-transaction.py), [read-back](#current-checkpoint) | No additional settings change or automation bypass. |
| 30 | — | active · M | The historical index was rebuilt from committed inputs and still reports `missing_evidence` for exact-head revalidation. Prepare the independent review handoff only on the frozen subject under section 11. | [Evidence index](../scripts/security-evidence-index.py), [ledger validator](security/remediation/validate_ledger.py) | Preserve history; withhold closure and handoff. |
| 31 | 22, 27 | blocked · M | The floor and public types are [decided](#6-dependency-and-toolchain-track) for the next minor line. Timestamp fields other than trust grants no longer read leap seconds or the last hours of 9999; [the recovery](compatibility.md#time-and-yaml-migration) was [rehearsed on a copy of real macOS state](#recovery-rehearsal-on-real-state); Linux, Windows and team servers were not. Contract 2 also bars live downgrade to the published contract-1 reader. Require CI-08/09 and a tested recovery path. | [Candidate gates](../.github/workflows/candidate-gates.yml), [reader rules](compatibility.md#persisted-state-and-rollback), `test-release-compatibility.py` | No floor, API or format cutover by default. |
| 32 | — | done, 0.5.3 · M | SKILL-01–06. Catch malicious agent skills before install, on disk and when run. Blocking every skill install is a separate choice, off by default. Built in five commits, `e0ebc50b` to `f5ce6a58`, and reviewed twice. Hosted skill tests passed on Windows, Linux and macOS in the [twelfth hosted attempt](#twelfth-hosted-attempt). The [section](#12-agent-skill-protection) lists the limits; a live VS Code window is still open (row 20). | [Skill protection](#12-agent-skill-protection), `skill_protection`, `onboard_choice` | Turn off the new rules by severity; the option is a single policy field. |

**Integration rules**

1. Pick a single falsifiable change. Declare the affected INV IDs, V-tags, platforms, cases, exclusions and expected failure before editing production code. Land check-only prerequisites independently. For a correction, retain the failing reference; for an optimization, retain a passing comparable reference.
2. Serialize changes to the same runtime boundary. Compare each optimization to its immediate accepted parent and the final combination to the original baseline. Review both the isolated delta and integrated candidate. Refresh evidence when its source, harness, configuration, artifact or platform changes.
3. Require all applicable checks and callers to pass. During initial checker construction or an urgent fix before its deployment, the maintainer must independently enumerate and verify the same affected cases and retain exact-candidate evidence; do not waive or override any existing required check. The checker cannot certify its own bootstrap.
4. Before freeze, update the checkpoint and each active item with ID, state, base, owner, affected files/surfaces, expectation, test locator, outcome, evidence reference, residual risk and rollback. Append failures as distinct attempts. No unrelated version bump or unapproved external action.

### First checks by lane

Run from the root of the selected checkout. These baseline entry points do not qualify the driver, verifier or candidate dispatch. Use the row-specific checks above as well. Do not run performance measurements alongside compilation on the same machine.

| Lane | Focused first checks | Acceptance |
|---|---|---|
| A | `cargo build --locked --release -p tirith --bin tirith` in the baseline checkout; `cargo test --locked -p tirith --test shell_conformance --no-run` in the driver checkout | Pair binary and hooks as in section 2. Verify required shells, actual delivery and audit effects before collecting samples. Building the harness is not a measurement. |
| B | `cargo test --locked -p tirith-core --lib bounded_receipt_transition_cover` and `cargo test --locked -p tirith --test shell_registration_recovery` | Separate model counts from native actions. Require a valid single consume as well as refused replay; then exercise interrupted storage and live sessions. |
| C | `cargo test --locked -p tirith-core --test c00_contracts --test policy_integration` and `cargo test --locked -p tirith --test c00_cli_compatibility` | Capture the unchanged contracts. Check matrix outcomes independently; a test count is not a matrix count. |
| D | `actionlint` on all workflows, `python3 .github/scripts/check-doc-links.py`, `python3 .github/scripts/test-workflow-hygiene.py`, `python3 scripts/test-certify-shell-package.py` and `python3 scripts/test-certify-powershell-hook.py` | Exercise report failure combinations and run native jobs separately. Record toolchain availability and gaps for 22. |
| E | `python3 .github/scripts/threatdb_source_pins.py validate .github/threatdb-source-pins.json`, `python3 .github/scripts/test_threatdb_source_pins.py` and `python3 .github/scripts/test-threatdb-operations.py` | Validate inert controls before any network-backed candidate work. These commands do not authorize the watcher or publisher. |
| F | `cargo +1.83.0 check --locked --workspace` and `cargo +1.89.0 check --locked --workspace` on the unchanged reference, then the [dependency matrix](#6-dependency-and-toolchain-track) | Record fresh published and packaged failures separately from locked results. Never switch the minimum compiler to make a probe pass. |
| M | Apply the [reporting policy](../SECURITY.md) against supported release artifacts and historical dispositions. | Record ownership, scope and deadlines through the designated channel. Keep sensitive inputs out of public evidence. |

For performance or contract work touching the engine, include `cargo test --locked -p tirith-core --test golden_fixtures --test c19_cross_cutting --test shell_false_positive_regressions`. For delivery changes include the affected CLI, shell conformance, session identity and privacy tests. Before a release, use the complete [release checklist](release-checklist.md), not this short list.

## 11. Independent security review handoff

**Handoff held · 2026-12-22 UTC.** The [tenth hosted attempt](#tenth-hosted-attempt) identifies an immutable branch revision, not an approved release. The unsent private brief maps 126 contract records, including separate review questions for all 26 pending rows. Its 684 historical mappings still lack independently accepted exact-head evidence. The [later local commits](#lanes-finished-after-the-pause) are not part of that subject. Neither technical review, the [settings read-back](#current-checkpoint) nor the [partial source trial](#4-threatdb-recovery) clears a release gate. Keep [failed attempts](#execution-record) alongside later observations without transferring results between builds, platforms or dependency trials. See the [work register](#10-execution-order-and-working-procedure) for ownership and holds.

### Public review index

Use the linked evidence for each question. The observations are pre-freeze, not one qualified build.
| Review area | Question to resolve before handoff |
|---|---|
| 1. [Supported versions](../SECURITY.md#supported-versions) and [comparison subjects](#select-the-comparison-subjects) | Can each target's executable, hooks and package digest be traced to one reviewed source, toolchain and workflow attempt, separately from signed v0.5.0? |
| 2. [Trust boundaries](threat-model.md#trust-boundaries) and [policy](../crates/tirith-core/src/policy.rs) | Which caller selects authority when the untrusted checkout, local cache and refreshed team policy disagree? Repeat the 36 overlays with actual consumers. |
| 3. [Enforcement limits](enforcement-coverage.md) and [network observations](#pre-freeze-observations) | Do isolated online controls still exercise transport, offline checks prohibit it and unanswered lookups remain incomplete on the selected binary? |
| 4. [Open issues](#7-issue-register) and [native evidence](../crates/tirith-core/src/artifact/native.rs) | Do `native_context` and `key_material` retain refusal for independent evidence without treating a capability alone as execution? Static inspection cannot establish safe execution. |
| 5. [Remediation ledger](security/remediation/README.md) and [DeepSec programme](security/deepsec-remediation/README.md) | Which root, fix revision, affected consumer, shipped version if any and exact-head revalidation support each mapping? Preserve 135 source records → 131 initial roots and separately 549 historical records → 483 reviewed obligations. These overlap and are not current vulnerability counts. |
| 6. [Rust contracts](#3-rust-only-security-contracts) and [inventory](#verification-levels-and-independent-inventory) | Can an independent reviewer reconstruct each required outcome against an accepted prior-`main` floor? Local discussion and bounded findings leave all 26 rows pending. |
| 7. [Hook registration](shell-hook-conformance.md#execution-evidence-contract) and [receipt state](../crates/tirith-core/src/execution_state/shell_receipt.rs) | Does one receipt authorize once across sibling processes and real faults before and after each write? Can reconciliation and ACK preserve evidence without recovering permission? |
| 8. [ThreatDB sources](#4-threatdb-recovery) and [reader rollout](threatdb-v2-rollout.md) | Who can authorize attribution and generation changes? Require the missing trial proofs, supported compilation, current input checks and reader replay. Registry retention is not adoption. |
| 9. [Installed hosts](#installed-host-observations) and [MCP gateway](../crates/tirith/src/cli/gateway.rs) | Does each route invoke one gate, deliver the control once and prevent the refused launch or forward? Test managed settings, warning display and working-directory mismatches separately. |
| 10. [Dated exceptions](../deny.toml) and [compatibility](#reader-comparisons-before-freeze) | Which exceptions remain current on both locks? Can fresh consumers build, and can the originating reader recover each rejected date without changing the record? |
| 11. [Platform matrix](release-checklist.md#platform-and-host-evidence) and [console controls](../scripts/certify-powershell-console.py) | Which results are native observations rather than fixtures, cross-builds or skips? Keep Windows ConPTY, redirected input, actual Scoop delivery, physical Android and affected KDE/KIO sessions separate. |
| 12. [Interactive measurements](#signed-050-comparison) and [full comparisons](release-checklist.md#performance-scope) | Does the full comparison exceed calibrated noise with all resource counters, including macOS, and unchanged enforcement? Natural startup exits and allocation samples alone cannot answer this. |
| 13. [Worker experiment](../crates/tirith-core/tests/immutable_worker_cost.rs) and [execution boundaries](#execution-boundaries-and-work-items) | Can restart, stale input or a lost reply change authority or audit durability? Retain direct calls and every durable transition; no resident worker. |
| 14. [Release controls](../.github/scripts/check-release-controls.py) and [retained evidence](ci-artifact-flow.md#candidate-evidence-and-retention) | Do protection and retained bytes independently match one exact eligible attempt? Which decisions need restricted review, and what evidence would change the disposition? |
| 15. [Agent skills](#12-agent-skill-protection) | Can a site, an archive, a link or a command spelling make Tirith inspect something other than what the installer accepts or the agent runs? Are the known limits stated where users read them? |

**Contract crosswalk.** For each INV-01–21 use the [production and caller map](#required-first-implementations) and the inventory's exact test locators. Attach RUST-01–04 authority, assumptions, effects and bounds; RUST-05–06 expected versus executed counts and branch witnesses; RUST-07–09 regression replay, differential results and mutation outcomes. Record exclusions and exact-candidate results by [V-tag](#verification-levels-and-independent-inventory). Finite enumeration, sampled callers, native observations and optional symbolic checks are distinct. For example, INV-05's 9,330 traces through depth five are established by a separate counter in the retained transcript, not by the libtest total or by 9,330 filesystem runs.

**Confidential routing.** Publish only stable IDs and sanitized decisions. Follow the [reporting policy](../SECURITY.md#reporting-a-vulnerability) for restricted review. Never infer an individual disposition from historical totals.

### Freeze and evidence protocol

1. **Before freeze:** finish this register and all subject files for the selected scope. A qualification branch does not authorize a version bump. For a separately approved release candidate, finish version, lockfile and release-note updates and coordinate an authorized publishing pause covering scheduled, manual and in-flight manifest/index writes. Record the reviewed base, candidate SHA, subject-tree hash, workflow revision and scope in an external evidence record. Do not try to put a commit's own SHA into that commit.
2. **At freeze:** stop editing this plan. The [validator](security/remediation/validate_ledger.py) excludes only `main.md`, `docs/security/remediation/**` and `docs/security/closure-evidence.json` from the subject hash. Neither this plan nor generated ThreatDB pointers are excluded. Do not broaden the exclusions. Any other committed change requires a new candidate and renewed qualification.
3. **After freeze:** append attempts through the authorized evidence mechanism; put confidential material in separate restricted storage. Even a permitted ledger-only successor is a new Git SHA. Check ancestry and subject identity for ledger validation, then separately require exact-head CI and release evidence for the actual tag target. If the default branch moves, stop and reassess before tagging.
4. **Handoff:** disclose the scoped evidence, open issues, limitations and untested platforms. A structural check is not closure. The historical `--release-candidate` gate requires every root at least `ready_to_merge` with exact stack evidence; `--merged-main` requires every root `merged_verified` with exact merge evidence and the committed closure bundle. Both reject active blockers and unresolved upstream candidates. Report unmet gates as such, never downgrade them to obtain a pass.
5. **After the release window:** restore the authorized feed schedule, observe a deliberate run and record public artifact verification separately. Resume progress edits only in the next development cycle. If anything was partially published, follow the single-use version and recovery rules in the release checklist.

Classify each item as reported, confirmed, implemented but unverified, verified on the candidate, shipped, duplicate, accepted limitation, invalidated or blocked on qualification. Map these reporting labels to the existing ledger rather than changing its schema. An imported `confirmed_open` row is reported, not a current reproduction; even `merged_verified` cannot establish shipment. Keep private reproductions, raw reports and sensitive validation materials in the agreed confidential channel, never in public source, logs or this file.

## 12. Agent skill protection

**Approved by the owner · 2026-12-22 UTC.** Built on 2026-12-23 on `owner/skill-protection-7051e317`, on top of the [next-minor branch](#next-minor-branch) at `7051e317`. Released in 0.5.3 on 2026-12-26.

| Commit | Part |
|---|---|
| `e0ebc50b` | Scan whole skill folders, recognize hidden code, and the list of known sources |
| `a1b194cc` | Read a skill before an installer runs |
| `cbf82ee7` | Check a skill's script before it runs |
| `faeba2ca` | The optional block on every install |
| `f5ce6a58` | Reviewed sources in the ThreatDB compiler |

They replace one local commit, `e0e31f0e`, which was never pushed. Results that name it describe the code before the second review.

**Why.** On 2026-12-21 [JFrog reported](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer) about 10,000 malicious skills offered through skills.sh. A skill is a folder of instructions and scripts for a coding agent. These asked the agent to run a bundled script. The script loaded a small package from the skill's own `node_modules`, which unpacked a long encoded string and ran it. Inert copies tested on the parent commit were not caught: the install gave only the general package warning, the run command was allowed, and `tirith scan` skipped `node_modules` and reported nothing.

### Work items

| ID | Requirement | Behavior |
|---|---|---|
| SKILL-01 | Hold every skill install | Recognize the `skills`, `add-skill`, `openskills`, `skillkit`, `clawhub` and `openclaw` installers, started directly or through a package runner, version manager or container command, and `gh skill install`. Download the skill as data, never run or extract it, inspect it, then decide. |
| SKILL-02 | Look inside skill folders | `tirith scan` reads everything in a folder that holds a `SKILL.md`, including `node_modules` and build folders. Folders outside a skill keep their existing exclusions. |
| SKILL-03 | Recognize the method, not the name | A long encoded string unpacked and run as code; a skill that ships its own `node_modules`; instructions to run a script on installation. |
| SKILL-04 | Check a skill script before it runs | When a command is about to run a file inside a skill folder, read that file and the local files it loads. For an installed skill, read the rest of its folder too. |
| SKILL-05 | Block known bad sources | One reviewed list of exact hosts, exact GitHub repositories and file hashes. It holds 49 reported hosts, 350 repositories and seven files. It ships in the binary, so it works offline, and the ThreatDB compiler can read the same file. |
| SKILL-06 | Optional: block every skill install | `block_skill_installs`, **default false**. Offered in `tirith onboard` and on the dashboard's Protection page; also `tirith policy setting block_skill_installs true`. |

### Decisions

| Situation | Result |
|---|---|
| `block_skill_installs: true` | Block installs and updates, even from a trusted source. No download. |
| Source or file on the known-bad list | Block, online or offline. An allowlist entry excuses it only when it names that listed source itself, not a whole host such as `github.com`. |
| A skill's instructions or scripts name a listed host or repository | Block. |
| An installer is present, but its source or verb cannot be settled | Ask, or block when `block_skill_installs` is on. |
| Inspection finds a hidden loader | Block. Ask when the encoded string is under 1,000 characters. |
| A file is mostly encoded data that it unpacks, and nothing shows what happens to the result | Ask. |
| Inspection finds only a weaker sign | Ask. |
| Private, too large, offline, slow or unreadable | Ask, and say which part was not read. |
| Inspected with no sign | No skill finding. This is not a claim that the skill is safe. |

"Ask" uses the existing approval contract with a `block` fallback, so an agent or gateway without a confirmation prompt refuses. A plain warning would not do: agent adapters pass warnings through by default.

### Constraints

- A repository policy may turn `block_skill_installs` on. It cannot turn off a value the user or organization set.
- The download uses the guarded client: public addresses only, no ambient proxy, checked redirects, fixed limits for time, bytes and entries. Offline mode sends nothing.
- Only the source named in the command is contacted, and the addresses that its own catalog lists, as the installer itself would. A listed bad host is never contacted. No user, project or policy data is sent.
- The download runs only for a recognized install. Ordinary commands gain no network work.
- Record exact hosts and repositories. Never list a shared hosting domain or a name pattern.
- Keep samples inert. No test may contain or run the original payload.

### Rules

| Rule | Severity | Source |
|---|---|---|
| `skill_known_malicious` | Critical | SKILL-05 |
| `skill_hidden_code` | High, or Medium when the encoded string is short or nothing visible runs it | SKILL-02, 03, 04 |
| `skill_install_blocked` | High | SKILL-06 |
| `skill_unverified` | Medium, asks | SKILL-01, 04 |
| `skill_bundled_modules` | Medium, asks before an install | SKILL-02, 03 |
| `skill_runs_on_install` | Medium, asks before an install | SKILL-02, 03 |

These six raise the total from 245 to 251 rules. The code is `crates/tirith-core/src/skills/`. The reviewed list is `crates/tirith-core/assets/data/malicious_skill_sources.txt`.

### Decisions made while building

- **Only the skill rules judge an install.** The older file rules raise High and Critical findings on genuine skills that discuss CSS, prompts or credentials, so they would block ordinary installs. They still run in `tirith scan`.
- **The database reuses the `exfil_endpoint` label** for listed hosts and repositories. A client ignores a label it does not know, so a new one would protect nobody who runs 0.5.0. A 0.5.0 client gets the hosts; repositories need this feature.
- **The switch is not part of a protection profile.** Shipped profile versions do not change.
- **`malicious-skill-test.invalid` is on the list** as a reserved name, so tests and users can check the block without naming a real malicious host.
- **139 reported repositories are left out.** They were deleted before anyone confirmed what they held.
- **The archive is compared with GitHub's own file list.** An archive can leave files out that a clone contains, so a difference asks.
- **Every skill a site lists is read,** also when `--skill` names one, because the installer matches names in more ways than the list shows.
- **A whole folder is read before a run only when the skill is installed,** meaning that its path contains a folder named `skills`. A project that keeps a `SKILL.md` at its top would otherwise be read before every command.

### Independent review

One reviewer who had not written the code tried to defeat it and to make it raise false alarms. They reported 12 problems. Every case they showed was reproduced, fixed and run again. What cannot be fixed is under the known limits.

| Area | What was wrong | Now |
|---|---|---|
| Hostile sites | Eight ways to show Tirith something other than what the installer accepts | Read as the installer reads it, or ask |
| GitHub | Files missing from the archive, pinned versions, the newest release, other spellings of a listed repository | Compared, resolved and matched |
| Commands | Installer and script spellings that were not recognized. `tirith commands run` skipped the download check | Recognized. The check runs there too |
| Loaders | Renamed functions, split strings, other file types, links out of the skill | Block or ask |
| Unread parts | Files that were too large or could not be opened were passed over in silence | Ask |
| False alarms | Pictures, WebAssembly, signing keys and unrelated shell lines | No finding |
| Repeated questions | Not from the review: the second skill question in a session did not show its reason | Every question shows its reason |
| Time | The daemon added two time limits together. One pattern was slow on large files | One shared limit. The check is about 20 times faster |

### Second independent review

A second reviewer read the finished feature. They had written none of it, knew the first review's results from this file, and compared Tirith with the source of `skills` 1.12.2. They reported 13 problems and five smaller points. All are corrected, and the reviewer's own scripts were run again on the old and the new build. Each reported case now ends in a finding or a question.

| Area | What was wrong | Now |
|---|---|---|
| Loader hidden by a comment | One source-map comment removed its whole line from the check | Only the map's own data is skipped |
| Broad allowlist entry | Allowing `github.com` let a listed repository through without a check | The entry must name the listed source |
| Folder changes | After `cd ../other`, Tirith read the wrong folder | `cd`, `pushd`, groups and folder options are followed |
| Unclear installs | A source from `xargs`, a variable or `Start-Process` gave no finding, and the block missed it too | Ask, or block with the switch on |
| Crafted archives | A tar or zip file could show Tirith other files than the installer unpacks | A strict reader. Anything unusual asks |
| Websites | Comments, old archives and nested addresses were read differently from the installer | Read by the installer's rules, or ask |
| Decoders | Standard decoders of Python, Windows, Deno, Ruby and the shell were missing | Recognized |
| Requests | A hostile catalog could send thousands of requests to another server | Names are checked. At most 256 files and 64 MB for each check |
| Unread files | One zero byte exempted a file, and large files skipped the hash list | The hash comes first. Then the file is judged or reported |
| Windows | Bare script names, `call`, `Start-Process` and missing extensions were not followed. A network path could be opened before a decision | Followed. Network paths are never opened |
| Time | Lookups before the decision had no limit | One second in total, then ask |

### Results of the first build · 2026-12-23 UTC

Local macOS ARM64 results for `e0e31f0e`, before the second review. They qualify nothing. The workspace suite ran on the same code as `e0e31f0e`; only this file differed. The browser suite and the onboarding check used a build from just before the last correction, which changed only how `tirith check` shows a repeated question. PowerShell was not available in these runs either.

| Check | Result |
|---|---|
| Inert copies of both waves: install, offline install, `git clone`, script run, payload host | All blocked |
| The reviewer's 36 loader variants | 23 blocked, 13 asked, none allowed |
| Eight hostile-site cases and two controls, compared with the genuine installer on a local server | Nine blocked, one asked. The installer accepted all ten |
| Installs from 26 genuine sources, release build | None blocked. 24 were read in full without a finding, most in under a second and the slowest in 3.8 seconds. `vercel/ai` asks because it is too large to download in time. `expo/skills` asks because part of it comes from another repository |
| Skill rules on 20 genuine skill repositories, 11,189 files | No finding |
| Running each of 2,346 files from popular npm packages as a skill script | One question: a tool that does run code it unpacks |
| Ordinary command latency, release build, this change against its parent | 20 against 19 ms. `npm install`: 52 against 49 ms |
| Running a script from a skill with 130 MB of bundled code | 0.85 seconds |
| Scan of 2,821 files, same builds | 12.4 to 13.2 seconds, parent 12.0 to 12.2 seconds |
| Dashboard browser suite with the new switch | 25 checks passed |
| Workspace test suite | 10,752 passed, 7 failed, 87 ignored |
| Repository check scripts | 51 passed |

None of the seven failures comes from this change:

- Five `protected_framing` tests need a terminal without the session's `rm` wrapper. They fail on the parent too.
- `bash_preexec_enforce_functions_prompt_array_and_receipt_cardinality` passes alone. The local runner starts several test programs at once, and a test in `cli_integration` hard-links the built binary. That changes the file's change time, which is part of Tirith's executable identity. Making such a link during the test reproduces the failure every time. `cargo test` runs test programs one after another.
- `native_process_identity_keeps_the_full_executable_path` reads the arguments of its own process. Tirith stops at 16 KiB by design, and the local runner passed more than that in test names. Run on its own, the test passes with a short list and fails with a 20 KB one, so load is not the cause.

**Repeat run · 2026-12-23 UTC.** After this file was updated, the suite ran again on the same code, with the two programs of the second case kept apart: **10,753 passed, six failed, 87 ignored**. The second case passed. The six are the other cases above.

### Results after the second review · 2026-12-23 UTC

Local results on the corrected code. They qualify nothing.

| Check | Result |
|---|---|
| The second reviewer's scripts, old and new build | Every reported case gives a finding or a question. A hostile catalog caused no request to another server, instead of 3,001. Memory peaked at 88 MB instead of 403 MB |
| Skill rules on 20 genuine skill repositories, about 11,170 files, release build | No finding |
| 2,346 files from popular npm packages, read as skill scripts | One question, as before: a tool that does run code it unpacks |
| macOS ARM64 workspace on `c231a08c`, with PowerShell | 10,869 tests: **10,777 passed, five failed, 87 ignored**. The five are the `protected_framing` cases that need a terminal without the session's `rm` wrapper. They pass on Linux |
| Linux ARM64 workspace on `c231a08c`, in Docker | 10,959 tests: **10,869 passed, three failed, 87 ignored**. Two `tmpfs_acl` cases need a kernel option that Docker's kernel lacks. `adversarial_iac_inputs_are_analyzed_in_linear_time` used 5.18 of 5 allowed seconds under full load and passed six times out of six alone. No commit here changes the code it measures |
| Contract replay, check script and fresh consumers | See the [local steps](#next-steps-and-owner-decisions) |
| Repository checks on `c231a08c` | 51 passed |
| Hosted jobs | All 27 passed in the [twelfth hosted attempt](#twelfth-hosted-attempt) |
| Time for one check, release build, median | `ls -la` 22 ms, `npm test` 21 ms, a skill script 29 ms, 400 file names 32 ms, a wide pattern 78 ms (slowest 355 ms) |

### Known limits

- A site can show Tirith one file and the installer another, or change it afterwards. SKILL-02 and SKILL-04 check the installed copy.
- A script that downloads its payload later contains no loader to recognize.
- A payload escapes when it hides behind a decoder of the author's own making, in pieces under 64 characters, or behind a picture's header. So does one that an unusual call runs, when ordinary code makes up more than two thirds of the file.
- A private repository, a source behind a proxy and a Git host other than GitHub cannot be read. Tirith asks.
- GitHub answers about 60 file-list questions an hour without a sign-in. After that, Tirith relies on the notes about missing parts in the repository's top folder. A note in a subfolder can then go unseen.
- A website's catalog is read up to 256 files and 64 MB. A larger one asks.
- Before a run, Tirith reads for at most one second and at most 1,500 files. The skill's own scripts come first and installed packages last. It asks when it could not read all of the own scripts, or when a script may load code from an unread part.
- Outside a folder named `skills`, only the script and what it loads are read before a run.
- A command whose file name comes from a variable that the command does not set is not followed.
- Copying or cloning a folder into place is not an install command. SKILL-02 and SKILL-04 still apply.
- Agents that do not route commands through Tirith are not covered.

### What is left

- Try the hooks in a live VS Code. Copilot CLI is [done](#hooks-in-the-real-copilot-program).
- Add new hosts and repositories to the reviewed list as reports confirm them. Entries are added by hand.
