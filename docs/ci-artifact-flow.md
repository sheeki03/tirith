# Cross-workflow artifact flow

`tirith scan` correlates a repository's GitHub Actions workflows and reports one
specific trust break: an untrusted contributor's workflow uploads a build
artifact, and a privileged `workflow_run` workflow downloads that artifact from
the triggering run and then executes, sources, PATH-mutates, publishes, or
deploys it.

This is the Safe and Bybit class of build-output compromise. The artifact is the
trust boundary, and CI is where it is usually forgotten.

## Why it is a repository post-pass

No single workflow file can prove a producer-to-consumer chain. The producer and
the consumer are different files, and the binding between them is an artifact
name plus a run id.

So `crates/tirith-core/src/rules/workflow_artifacts.rs` reduces each workflow to
a bounded `WorkflowModel` and `analyze_repository` correlates the models.
`crates/tirith-core/src/scan.rs` owns the plumbing; the analyzer itself reads
neither the filesystem nor the network, and every function in it is total, so a
malformed or hostile workflow yields no findings rather than a panic.

**Consequence an operator must know:** the post-pass runs only for a directory
scan, and "directory scan" is not the CLI alone. It lives inside `scan::scan`
(`scan.rs:276`, invoking `run_workflow_artifact_post_pass` at `:462`), so it runs
for `tirith scan` (`crates/tirith/src/cli/scan.rs:248`), the
`tirith_scan_directory` MCP tool (`call_scan_directory`,
`crates/tirith-core/src/mcp/tools.rs:862`), and both MCP scan resources
(`crates/tirith-core/src/mcp/resources.rs:154` and `:254`). An agent gating on
`tirith_scan_directory` gets the chain findings and the downgraded severity just
as the CLI does.

Per-file analysis never runs it: `tirith check` on a single workflow file, the
`tirith_scan_file` MCP tool via `scan_single_file_guarded`, and the LSP.

## What a High requires

`workflow_artifact_poisoning` (High) fires only for the complete proven chain:

```
fork/PR-reachable untrusted producer
  -> uploads an artifact under a statically known name
  -> privileged `workflow_run` consumer bound to the TRIGGERING run
  -> matching artifact identity
  -> execute / source / PATH-mutation / publish / deploy sink
```

Anything less is represented as INCOMPLETENESS, never guessed. Each of these
records an unresolved note instead of a finding: an expression, a wildcard, a
reusable workflow, a composite action, a matrix job, an `if:` condition, a
download mechanism or post-download command outside the modelled tables, an
artifact re-upload hop, a digest comparison whose expected value cannot be
placed, and a shell the analyzer cannot resolve.

Containment is what proves an execute, source, or PATH-mutation sink touched the
artifact's bytes, so the extraction directory has to be the REAL one.
`actions/download-artifact`, `dawidd6/action-download-artifact`, and
`gh run download` each fan every artifact of the run into its own
`<path>/<artifact-name>/` subdirectory unless they are given exactly one
artifact name, and the model follows that rule rather than assuming a flat
extraction.

An artifact re-upload hop is not followed. A `workflow_run` workflow that
downloads a cross-run artifact and then uploads one of its own is republishing
bytes of untrusted provenance under a NEW identity, and following that would
need taint propagation this pass does not do. A consumer bound to such a relay
is therefore bound to an artifact of unknown provenance, not of known-clean
provenance.

A digest comparison whose expected value came from INSIDE the downloaded tree
suppresses nothing. Naming it in the evidence is what tells the operator their
check is self-referential rather than absent.

## The presence-level rule, and its conditional downgrade

`workflow_run_trigger` is the pre-existing presence-level finding: this
repository has a privileged `workflow_run` workflow at all. It is High.

The post-pass may lower it to Medium, but only for a consumer it had COMPLETE
visibility into and proved no chain for. Completeness is destroyed by any
exhausted bound, any workflow that panicked, and any workflow that did not
parse, so a bounded scan degrades to "not proven either way" rather than to
"clean". A workflow that could not be parsed could be an untrusted producer, so
its mere presence removes the right to say no chain exists.

The lowering happens only in the post-pass, never in `rules::cifile`, because
the three per-file surfaces listed above cannot run the post-pass and must keep
the original severity. A downgrade there would have weakened `tirith check`, the
`tirith_scan_file` MCP tool, and the LSP.

## Bounds

| Bound | Value |
|---|---|
| workflows modelled per repository | 256 |
| aggregate YAML source retained | 32 MiB |
| aggregate steps modelled | 4096 |
| segments per `run:` body | 512 |
| words per segment | 256 |
| bytes per word | 4096 |

A dropped workflow gets its own typed coverage gap, which becomes an
`analysis_incomplete` finding through the normal driver path, plus one stderr
note per scan rather than one per workflow. A monorepo therefore cannot turn the
bound into thousands of diagnostic lines while losing nothing machine-readable.

## What this is not

- **Not enforcement.** This is a scanner finding. Tirith does not stop a
  workflow from running, does not talk to the GitHub API, and does not gate a
  merge. A CI job can fail on the finding through `tirith scan --ci` if an
  operator wires it that way.
- **Not a general Actions linter.** It answers one question about artifact
  provenance. Pinning, permissions, and secret exposure are covered by the
  existing `cifile` rules, separately.
- **Not taint propagation.** One hop is modelled. A relay is treated as unknown
  provenance rather than followed.

## Read-only branch observations

[Native platform observations](../.github/workflows/native-platform-qualification.yml)
runs on non-deletion pushes to `qualification/rust-*` in `sheeki03/tirith`.
The pushed commit must match the source and workflow SHAs. The native matrix,
Android link check, [CI](../.github/workflows/ci.yml),
[PowerShell console](../.github/workflows/powershell-console.yml) and
[security contracts](../.github/workflows/security-contracts.yml) run
independently in that push attempt, with read-only repository permissions
and no inherited secrets. Match each upload to its producer, SHA, run ID
and attempt. Android linking is not device execution, and hosted Windows
does not establish [installed Scoop startup](release-checklist.md#platform-and-host-evidence).

Check the security comparison base against `main`, not the previous
qualification branch tip. When the inventory is first introduced without
an independently reviewed baseline, `bootstrap` observations are
**incomplete**, even if every job succeeds. They cannot qualify a host.
No branch upload can fill a missing row in the separate
[CI-08 candidate dispatch](#candidate-evidence-and-retention), even at the
same commit. A push does not authorize publication.

## Candidate evidence and retention

This repository's [manual candidate run](release-checklist.md#non-publishing-candidate-qualification)
is separate from the scanner rule above. [Release](../.github/workflows/release.yml)
calls local reusable workflows at its own commit, not a privileged
`workflow_run` consumer of PR output. The candidate has read-only repository
permissions. Never pass it publication credentials or promote its archives
into the protected tag run.

### Follow one attempt

1. Start with the Actions event, source SHA, workflow SHA, run ID, attempt and
   selected performance scope. Both SHAs must equal the reviewed commit.
   Check each platform, toolchain, harness, lockfile and binary against the
   expected inputs for that producer. A CLI tested in CI is not necessarily
   the executable in a release archive.
2. In `candidate-platforms-<sha>-<run>-<attempt>`, `dispatch.json` records
   outcomes and exclusions. `index.json` collects the individual matrix
   observations and receipts **before the index itself is uploaded**. The
   [platform gate](../.github/workflows/candidate-gates.yml) checks coverage
   and retention after upload. Look for distinct positive artifact IDs,
   nonzero SHA-256 digests and URLs for those IDs in this repository and run.
3. In `candidate-identities-<sha>-<run>-<attempt>`, match the platform
   artifact ID, digest and attempt in `provenance.txt` to that upload.
   `release-compatibility.json` binds archive and executable hashes;
   `checksums.txt` covers workflow files, both locks, npm packs, GNU helpers
   and Debian/RPM packages. These unsigned files can survive an independent
   gate failure. Require the final **Candidate Release Qualification** result
   as well as the evidence.

For [security decision contracts](../.github/workflows/security-contracts.yml),
require **three distinct upload receipts** for native Linux, macOS and Windows
callers against the same independently reviewed base, inventory, checker and
lockfile. Each host must exercise its full assigned set. Linux alone also runs
the direct decisions and mutations. A Linux pass cannot fill a missing host,
and bootstrap observations cannot qualify any host.

A successful producer, a valid report and successful retention are three
different checks. Preserve the first failure and partial reports. A cancelled
producer is incomplete, an invalid native report is inconclusive, and missing
reports or failed required uploads mean missing evidence. An Actions service
notice neither attributes an upload failure nor waives it. Independent work
can continue; do not run a dependent check on missing inputs.

Only `passed` satisfies a required evidence row. The dispatch intentionally
skips CI's standalone Clippy and Deny jobs in favor of mandatory locked
development and workspace/fuzz deny probes. Performance is `skipped` when
not selected. The installed Codex and Claude hosts are `unsupported` in this
run, not tested by the local adapter controls. None of these exclusions
counts as a pass. Reject an unexpected skip, missing witness, duplicate
receipt, stale digest or result from another run or attempt, even at the
same SHA. Re-run the complete candidate rather than combining retries.

### Review downloaded evidence offline

Authenticate receipts independently and verify the downloaded archive bytes
**before** extracting each upload into its own fresh directory. An archive
digest is not the SHA-256 of its `index.json` or of a report inside it.
Keep evidence private and review it before retention expires. Do not execute
downloaded tools, source reports or copy raw diagnostics into public issues.

The Linux security upload contains both producer indexes. In the collector,
repeat its exact receipt for `<root>/decisions/index.json` and
`<root>/callers/index.json`, with **distinct** `index_sha256` values and
matching run, attempt, build and review identities. No other index pair may
share an upload. Never merge extracted directories from different hosts.

For native, decision, caller and dependency reports, use a reviewed copy of
the [qualification index checker](../.github/scripts/check-qualification-index.py)
with Python 3.11+. Supply a preselected inventory and a trusted collector's
post-verification receipt index outside the evidence tree. Pin both hashes
independently; neither file is the platform summary above.

```bash
python3 -IB .github/scripts/check-qualification-index.py \
  --inventory "$INVENTORY" --inventory-sha256 "$INVENTORY_SHA256" \
  --index "$RECEIPTS" --index-sha256 "$RECEIPTS_SHA256" \
  --evidence "$EVIDENCE" --source-sha "$CANDIDATE_SHA" --scope "$SCOPE"
```

The checker compares the exact producers, case IDs, modes, input identities
and witnesses for that scope. Do not derive the expected list from the
observed reports. A pass does not qualify unselected checks, the full
security register, package publication or signing.

## See also

- [Enforcement coverage](enforcement-coverage.md), the per-capability ledger
- [Threat model](threat-model.md)
