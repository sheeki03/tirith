# Threat-DB v2 staged rollout runbook

The threat database is a signed binary blob. Bumping its on-disk format is not a
single switch: an old binary handed a newer-format file rejects it, and
`ThreatDb::cached()` returns `None` on a load failure, which is fail-OPEN (every
DB-backed detection silently stops). So the v2 migration is staged so that no
client is ever served data it cannot read, and the v1 path is never removed until
adoption is high enough.

The mutable rolling channel is `threatdb-current`. The former
`threatdb-latest` release is sealed and retained as a last-known-good fallback;
it must not be deleted or reused.

This runbook covers the rollout sequence, the safety properties that make it
safe, and how the cutover is gated without any client telemetry.

## Phases

| Phase | PR | What changes | Feed serves | Client reads |
| --- | --- | --- | --- | --- |
| 1 | DB-A | Richer OpenSSF indicator parser, confidence fix. No format change. | v1 | v1 |
| 2 | DB-B | v1+v2 reader, dual-format writer, dual-manifest updater, per-format cache filenames. | v1 | v1 (v2-capable) |
| 3 | DB-C | Ship the v1+v2 client broadly. Feed still serves v1 only. Wait for adoption. | v1 | v1 (v2-capable, broadly deployed) |
| 4 | DB-D | Publish the v2 asset and the v2 index alongside v1. Keep serving v1 through a migration window. | v1 + v2 | v2 if capable, else v1 |

The order is deliberate: the v2-capable reader (Phase 2) and a broadly-deployed
client (Phase 3) must precede publishing any v2 data (Phase 4), so that by the
time v2 exists on the feed, the clients that select it can already read it, and
the clients that cannot still have v1.

Tirith 0.5.0 is in Phase 3. Clients since 0.4.0 carry the v1+v2 reader, the
feed serves v1 only, and v2 publication is not enabled. One visible effect is
that [source ages](threatdb-freshness.md) stay unavailable until Phase 4.

## Offline Go interval review (proposal only)

This trial is independent of Phase 4. Neither the updater nor `tirith check`
selects `.go-review` files. Use a disposable directory, explicit local
OpenSSF `MAL-*.json` records and a **test key only**. Do not use the release
key, the production cache or the publisher. To exercise the round trip with
self-contained fixtures, run `cargo test --locked -p tirith --test go_review`.

For a manual comparison use `tirith-threatdb-compile build-go-review` with
one `--record PATH` per input, a positive `--sequence`, a `--review-key-file`
and a new `--output PATH.go-review`. Keep the resulting source digest and
sequence. Reopen with `tirith-threatdb-compile query-go-review` using `--input`,
`--source-sha256`, the same `--sequence`, an independently supplied
`--public-key-file`, a case-sensitive `--module` and a concrete `--version`
such as `v0.2.0`. Both key files contain base64-encoded 32-byte values:
a test seed for the builder and its public key for the reader.

Check just below, at and above each boundary. `fixed` and `limit` exclude
the endpoint; `last_affected` includes it. An unpinned query can be
`unresolved`. `no_record` means no match in these inputs, not package safety.
Refuse a wrong key, sequence or source digest. Remove the local artifact to
end the trial. It must never replace a database, trigger a pin change or be
published as a v2 asset.

## Safety properties

These are implemented in DB-B and are what make the staged rollout safe:

- **Range-accepting reader.** `from_bytes` accepts `MIN_SUPPORTED_FORMAT_VERSION (1)` through `FORMAT_VERSION (2)`. A v1 file loads with every v2 lookup returning `None` (behaves exactly like today); a v2 file loads on the new binary; an old (v1-only) binary rejects a v2 file with `InvalidVersion`. The per-format cache filenames (next point) mean an old binary never loads a v2 file in the first place, and the staged publish order keeps v2 off the wire until v2-capable clients are widely deployed. If an old binary ever did read a v2 file, that rejection is fail-OPEN for that file's detections (per the fail-open note in the intro), not fail-safe, which is exactly why the per-format split below exists.
- **Per-format local cache filenames.** v1 keeps the canonical `tirith-threatdb.dat`; the new updater writes v2 to a distinct `tirith-threatdb-v2.dat` and never clobbers the v1 path. The loader prefers `tirith-threatdb-v2.dat` when present, parseable, and signature-valid (the primary resolver requires a valid signature, see the unsigned-v2 point below), else falls back to `tirith-threatdb.dat`. So a co-located old binary still reads its own v1 file and is never fail-opened by a shared cache. The same split applies to the supplemental DB.
- **One dual-format generation pointer.** Old clients keep verifying the legacy single-asset `threatdb-manifest.json` (`{sha256,size,url,version}` + detached signature), which keeps pointing at v1. New clients treat `threatdb-index-v2.json` as the authoritative immutable-generation commit point: signed schema v2 requires exactly one v1 and one v2 asset with distinct immutable filenames and URLs, and signs `manifest_version`, sequence, names, hashes, sizes, URLs, formats, and compatibility floors together. The client authenticates both raw-main and release candidates, chooses the greatest signed sequence, and rejects equal-sequence equivocation before selecting the highest compatible format. The compiler stages both databases, publishes their immutable filenames, and advances the index only after both are durable; a partial publication leaves only unreferenced assets. External legacy readers that bypass the index retain direct-path compatibility but do not receive pair-atomic semantics.
- **Signature and rollback preserved.** All v2 bytes (sections + descriptor trailer + the fixed EOF footer) live after `HEADER_SIZE`, so the existing Ed25519 signature and the rollback `build_sequence` cover them with no change to the signed range. A malformed v2 footer or trailer is rejected (`InvalidTrailer`), fail-closed for v2 data.
- **Unsigned v2 cannot shadow a good v1.** The primary resolver requires a valid signature; the unsigned supplemental overlay does not. So a structurally-valid but unsigned or wrong-key v2 planted beside a good v1 cannot shadow the v1 and fail open.
- **Rollback preserves the v2 anti-drop baseline.** `threatdb-baseline-v2.json` is a signed copy of the newest complete generation index under a filename clients never fetch. The workflow retains that record and its referenced immutable assets after deleting both discovery indexes, so a later reactivation still passes `--baseline-v2` and cannot silently republish a catastrophically truncated v2-only dataset.

## Gating the cutover without telemetry

tirith ships no analytics, crash reporting, or phone-home behavior
(`README.md`). Adoption is therefore never measured from clients. The Phase 4
cutover (publishing v2) is gated on a deliberate release window plus
non-telemetry signals only:

- GitHub release download counts for the version that first carries the v1+v2 reader.
- Issue and support reports.
- Manual confirmation that enough of the fleet is on a v2-capable build.

There is no fixed adoption percentage baked into code; the cutover is a human
decision made against the signals above.

The workflow is fail-closed by default. Phase 4 starts only when the repository
variable `ENABLE_THREATDB_V2` is exactly lowercase `true`; an unset variable,
`false`, or any other spelling normalizes to disabled. The existence of the
client release tag alone never activates publication.

Before publishing, the release operator confirms the v2 floor matches a real
release: the `min_tirith_version` set on the v2 index (the workflow's
`V2_MIN_VERSION`) must equal the tag of the release that first carried the v1+v2
reader, so the index never gates v2 behind a version no client can satisfy. DB-D
checks the exact remote ref `refs/tags/v${V2_MIN_VERSION}`. Confirm that tag
exists before enabling v2.

## Phase 4 publish and rollback

**Check publication authority first.** The direct publisher in
`threatdb.yml` requires a positively unprotected `main`, no effective rules
on `main`, no active push ruleset and a non-admin job token with push access.
GitHub reports the same roles for a read-only and a writing job token, so the
publisher confirms write access with a dry-run push of the commit `main`
already has. That sends no update.
It checks the exact head and live policy at snapshot and again before moving
discovery. Missing or inconsistent evidence stops the run. These checks also
apply to v1 refreshes and to **retirement with v2 disabled**.

On protected `main`, use only a separately approved and independently
[rehearsed checked route](release-checklist.md#release-authority-prerequisites)
for each exact manifest, index and retirement commit. Neither the direct
publisher nor an ordinary pull request is that route. If no route is available,
hold publication and preserve the signed pointers and assets. Do not weaken
protection, grant a bot bypass or change only the release copy.

**Phase 3 needs no v2 files.** With the gate off, the [publisher](../.github/workflows/threatdb.yml)
can refresh the signed v1 `threatdb-manifest.json` on `main` and the mutable
`threatdb-current` prerelease with only the current v1 database on that release.
Do not create a v2 index or baseline to start publication. If a previous rollout
left a signed `threatdb-baseline-v2.json`, keep it and both databases it names,
even when neither discovery surface has a v2 index.

The workflow checks the source commit, release inventory and signed pointers
before publishing. It reads back the uploaded v1 database before moving
the fallback manifest, then updates only the primary manifest on the exact
checked `main` commit. With the gate on, the v2 step separately verifies both
databases, publishes the retained baseline, and advances the fallback and
primary indexes in that order. A successful v1 refresh does not enable v2.

**If only the fresh-install check failed on a v1-only build**, the next
scheduled build checks the published generation again before starting a new
one. It requires the original run's confirmation, the same release asset IDs
and digests, and the same signed manifests in Git and on the release. It
verifies the previous database, checks both public downloads and both v2
404s, and installs the current database into an empty directory. Only then
does it remove the old manifest backup. It never rolls back `main` or
deletes a database during recovery. Missing evidence, v2 state or a second
pending asset still requires owner reconciliation.

**If either surface changes unexpectedly, stop.** A release asset exchange and
a Git push are not a single atomic operation. Inspect the run's
`threatdb-transaction-readback.json` when available. Compare the current `main`
commit, both signed discovery copies, the retained baseline and the immutable
assets against the checked generation. A missing response is not proof of
deletion. Preserve all referenced databases, source evidence and any
`threatdb-transaction-*` staging assets for owner reconciliation. Do not
rebase, rerun a stale workflow, overwrite a newer pointer or prune after a
failed or ambiguous change. Resume from the reconciled `main` head.

Rollback does not require a client release, but deleting data first is unsafe:
both the raw-main index and the rolling-release index are live discovery
pointers. The workflow runs daily and would also re-publish them while enabled.
To roll back, FIRST disable v2 publishing, then retire both pointers, and only
then remove unreferenced data:

1. Set the repository variable `ENABLE_THREATDB_V2` to `false` or delete it
   (Settings, then Secrets and variables, then Actions, then Variables). Only an
   exact lowercase `true` enables the v2 generate, publish, and commit steps.
2. Cancel any release/cron run that has not yet COMPLETED (queued, in-progress,
   waiting for deployment approval, pending, or requested). GitHub Actions reads
   repository variables at job-dispatch time, so a run already dispatched (or
   queued, or held `waiting` for an environment reviewer) before step 1 still
   completes with `ENABLE_THREATDB_V2=true` and would re-publish v2, silently
   undoing the rollback — a `waiting` run re-publishes the moment a reviewer
   approves it. Filter on "not completed" rather than an allowlist of states, so
   no non-terminal status is missed. List and cancel them first:
   `gh run list --workflow threatdb.yml --limit 100 --json databaseId,status --jq '.[] | select(.status != "completed") | .databaseId'`, then `gh run cancel <id>` for each.
3. Confirm all earlier runs have stopped and reconcile any partial exchange.
   Disabling v2 does **not** retire either index. Only if direct publication
   is authorized, dispatch `threatdb.yml` on `main` after the variable change
   and wait for success. On protected `main`, use the approved checked route
   above. If authority is unknown or the required route is unavailable, stop
   with v2 publishing disabled and escalate to the release owner. Do not
   delete the fallback index while waiting for a primary change.
4. Require the same order on either route: publish the next signed v1
   generation, retain the newest authenticated index as the non-discovery
   `threatdb-baseline-v2.json` with both databases, remove the exact fallback
   `threatdb-index-v2.json` from `threatdb-current`, then commit removal of
   the primary `threatdb-index-v2.json` on `main`. A refusal after any write
   requires reconciliation, not a retry or manual deletion.
5. Before cleanup, require public 404 responses for **both** retired indexes,
   verified signed v1 pointers and downloads, and a successful cold client.
   Let the authorized publisher retain the previous generation and both
   databases named by the signed baseline. Do not delete assets by pattern
   or bypass a failed cleanup check.

New clients then exhaust both absent v2-index candidates and fall back to the
legacy manifest. A successful legacy update installs and syncs the authenticated
v1 file first, then removes `tirith-threatdb-v2.dat` and syncs its containing
directory. Equal-sequence v2-to-v1 transitions are treated as a required format
switch rather than "already current". If local v2 retirement fails, the update
fails loudly and does not claim rollback success. Offline clients necessarily
keep their cached v2 until they next update; the signed v1 channel remains
available throughout.

**Index schema is not database format.** A schema-v1 *dual-format index*
omitted `manifest_version` from its signature. This is not the single-asset
legacy manifest used to serve a format-v1 database. Current clients reject
that old index signature and fall back to the legacy manifest.

If an old-schema dual-format index or retained record exists, or only the
sealed release is available, the publisher stops before changing either
surface. An owner must separately authenticate the old signed state, preserve
the greatest signed sequence and both assets of any retained generation,
and establish the mutable `threatdb-current` prerelease with its signed legacy
manifest. Any migrated dual-format index or retained baseline must use signed
schema v2, including `manifest_version`. Do not discard the old baseline,
retag `threatdb-latest` or enable v2 to work around a migration hold.

On reactivation, the workflow authenticates the retained record, verifies and
downloads its referenced v2 bytes, and supplies them as `--baseline-v2`. If the
record exists but that baseline cannot be materialized, publication fails rather
than treating reactivation as a baseline-free first launch. The compiler's
section-aware floor rejects a greater-than-50-percent loss, including complete
loss hidden behind stable v1 package totals.

## Exact-hash blocking behavior

Exact artifact/member-hash correlation is already wired into the default CLI
feature graph; it is not an off-by-default post-merge step. A known-malicious
artifact hash produces `ArtifactKnownMalicious` and a blocking verdict when a v2
database containing that record is active. A v1 database has no exact-hash
sections, so those lookups return no match while the legacy detection behavior
continues unchanged. The release workflow runs the focused release-profile
regression test before packaging so this security boundary cannot silently
disappear behind a feature change.
