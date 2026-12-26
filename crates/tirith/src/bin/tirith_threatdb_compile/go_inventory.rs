//! The caller pins an independently prepared immutable source statement (the
//! watcher's `immutable.ossf_malicious_packages` object). The digest covers even
//! files which are deliberately not OSV inputs. Inventory is offline; a separate
//! opt-in command can retain registry metadata, never trial proofs or DB assets.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use clap::Args;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tirith_core::threatdb::go_review::{encode, Claim, EndKind, Index};
use tirith_core::threatdb::{
    canonical_package_name, Confidence, Ecosystem, PackageThreatAssessment,
};
use tirith_core::util::{open_read_no_follow_capped, read_text_no_follow_capped, sha256_hex};
use tirith_core::version_intent::VersionIntent;

use super::{go_claim, parse_record, query_intent, ReviewAffected};
use crate::{
    fetch_all_bounded, fetch_registry_document, fetch_registry_snapshot_package, hash_source_file,
    materialize_ossf_claim, ossf_confidence, parse_osv_intervals, publish_staged_immutable,
    registry_client_builder, validate_commit, validate_drop, validate_lower_hex,
    validate_osv_value, validate_pin_timestamps, validate_utc_timestamp, FeedResult,
    OssfIndicators, OssfStats, OsvDatabaseSpecific, PendingOssfClaim, RegistryEndpoints,
    RegistryPackageKey, RegistryResponse, RegistrySnapshotDocument, RegistrySnapshotStore,
    RegistryVersionProvider, RegistryVersionSet, MAX_BOUNDED_PACKAGE_REQUESTS,
    MAX_REGISTRY_AGGREGATE_BYTES, MAX_SOURCE_PROVENANCE_BYTES, MIN_DATADOG_PACKAGES,
    MIN_OSSF_PACKAGES, MIN_TYPOSQUAT_RECORDS, REGISTRY_FETCH_CONCURRENCY, REGISTRY_REQUEST_BUDGET,
    REGISTRY_SNAPSHOT_SCHEMA_VERSION,
};

// The same limits as fetch-threatdb-sources.sh.
const MAX_FILES: usize = 400_000;
const MAX_BYTES: usize = 1 << 30;
const MAX_FILE: usize = 8 << 20;
const MAX_DIRS: usize = 500_000;
const MAX_DEPTH: usize = 32;
const MAX_PATH: usize = 2048;
const MAX_PATH_BYTES: usize = 64 << 20;
const MAX_CLAIMS: usize = 500_000;
const MAX_PENDING: usize = 20_000;
const MAX_PENDING_ITEMS: usize = 262_144;
const MAX_QUERY_HITS: usize = 256;
const DEADLINE: Duration = Duration::from_secs(300);
// Even with maximum-size strings and two-ended intervals, these bounds
// together fit within the existing review wire's 4 MiB envelope.
const BATCH_CLAIMS: usize = 256;
const BATCH_ITEMS: usize = 4096;
const OSSF: &str = "ossf_malicious_packages";
const DD: &str = "datadog_malicious_software_packages";
const TYPOS: &str = "ecosystems_typosquatting_dataset";
const REGISTRY: &str = "registry_version_snapshot";
const FEODO: &str = "feodo_tracker_ipblocklist";
const CISA: &str = "cisa_known_exploited_vulnerabilities";
const POPULAR: &str = "popular_package_comparison_index";

// Only fixed local reason codes, not errors containing paths or feed text,
// cross the review boundary. The command emits one bounded JSON document.
type Trial<T> = Result<T, &'static str>;

#[derive(Args)]
struct ReviewSource {
    /// Explicit, materialized checkout or immutable export containing osv/ and LICENSE.
    #[arg(long)]
    ossf: PathBuf,
    /// Independent JSON: commit, root_tree, files, bytes, content_sha256, license_sha256.
    /// Optional readme_sha256 and paired commit_timestamp / pin_selected_at are checked.
    #[arg(long)]
    identity: PathBuf,
    /// Independently expected lowercase SHA-256 of the identity file, not of a basename list.
    #[arg(long)]
    identity_sha256: String,
}

#[derive(Args)]
pub(crate) struct FetchRegistry {
    #[command(flatten)]
    source: ReviewSource,
    /// New local .json snapshot outside the source's osv/ and .git/ trees. Never overwritten.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Args)]
pub(crate) struct Inventory {
    #[command(flatten)]
    source: ReviewSource,
    /// Retained schema-2 snapshot. No registry is contacted when this is absent.
    #[arg(long, requires = "registry_sha256")]
    registry_snapshots: Option<PathBuf>,
    /// Independent SHA-256 of the retained snapshot.
    #[arg(long, requires = "registry_snapshots")]
    registry_sha256: Option<String>,
    /// Watcher reports directory: baseline, three individual sources and combined, each .json.
    #[arg(long, requires = "proofs_sha256")]
    proofs: Option<PathBuf>,
    /// Tree digest of the five report basenames and bytes, in the source-provenance format.
    #[arg(long, requires = "proofs")]
    proofs_sha256: Option<String>,
    /// Optional case-sensitive module to query across every verified batch.
    #[arg(long)]
    module: Option<String>,
    /// Concrete v-prefixed Go version, or an unresolved selector.
    #[arg(long, requires = "module")]
    version: Option<String>,
}

struct Clock(Instant, Duration);

impl Clock {
    fn check(&self) -> Trial<()> {
        if self.0.elapsed() >= self.1 {
            return Err("elapsed_cap");
        }
        Ok(())
    }
}

fn sha(value: &str) -> Trial<()> {
    validate_lower_hex(value, 32, "digest").map_err(|_| "invalid_sha256")
}

fn pinned_file(path: &Path, limit: usize, expected: &str) -> Trial<Vec<u8>> {
    sha(expected)?;
    let bytes =
        read_text_no_follow_capped(path, limit as u64).map_err(|_| "unreadable_or_over_cap")?;
    if bytes.is_empty() || sha256_hex(&bytes) != expected {
        return Err("digest_mismatch");
    }
    Ok(bytes)
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Identity {
    commit: String,
    root_tree: String,
    files: usize,
    bytes: usize,
    content_sha256: String,
    license_sha256: String,
    readme_sha256: Option<String>,
    commit_timestamp: Option<String>,
    pin_selected_at: Option<String>,
    rows: Option<usize>,
}

fn packed_branch(git: &Path, branch: &str) -> Trial<String> {
    let bytes =
        read_text_no_follow_capped(&git.join("packed-refs"), MAX_SOURCE_PROVENANCE_BYTES as u64)
            .map_err(|_| "invalid_head")?;
    let mut found = None;
    for line in bytes.split(|&b| b == b'\n') {
        if line.is_empty() || matches!(line[0], b'#' | b'^') {
            continue;
        }
        // Ref names elsewhere in the file need not be UTF-8. Match the entire
        // local branch name, not a tag, a remote branch or a name prefix.
        let (oid, tail) = line.split_at_checked(40).ok_or("invalid_head")?;
        let name = tail.strip_prefix(b" ").ok_or("invalid_head")?;
        if name.is_empty() || name.iter().any(|b| b.is_ascii_control() || *b == b' ') {
            return Err("invalid_head");
        }
        if name.strip_prefix(b"refs/heads/") == Some(branch.as_bytes()) {
            let oid = std::str::from_utf8(oid).map_err(|_| "invalid_head")?;
            validate_commit(oid, "packed head").map_err(|_| "invalid_head")?;
            if found.replace(oid).is_some() {
                return Err("invalid_head");
            }
        }
    }
    found.map(str::to_owned).ok_or("invalid_head")
}

fn branch_revision(git: &Path, branch: &str) -> Trial<String> {
    // Validate the entire name before even a missing parent can trigger a
    // packed lookup. A link or unreadable loose ref is never "absent".
    if branch.chars().any(|c| c.is_control() || c == ' ')
        || branch
            .split('/')
            .any(|part| matches!(part, "" | "." | "..") || part.contains(['\\', ':']))
    {
        return Err("invalid_head");
    }
    let mut path = git.to_path_buf();
    for part in ["refs", "heads"].into_iter().chain(branch.split('/')) {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(meta) if !meta.is_symlink() => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return packed_branch(git, branch),
            _ => return Err("invalid_head"),
        }
    }
    let bytes = read_text_no_follow_capped(&path, 64).map_err(|_| "invalid_head")?;
    String::from_utf8(bytes).map_err(|_| "invalid_head")
}

impl Identity {
    fn validate(&self, source: &str) -> Trial<()> {
        validate_commit(&self.commit, "commit").map_err(|_| "invalid_commit")?;
        validate_commit(&self.root_tree, "tree").map_err(|_| "invalid_root_tree")?;
        sha(&self.content_sha256)?;
        sha(&self.license_sha256)?;
        if let Some(readme) = &self.readme_sha256 {
            sha(readme)?;
        }
        validate_pin_timestamps(
            self.commit_timestamp.as_deref(),
            self.pin_selected_at.as_deref(),
            "source",
        )
        .map_err(|_| "invalid_pin_times")?;
        if self.files == 0 || self.bytes == 0 {
            return Err("empty_identity");
        }
        match source {
            OSSF if self.files > MAX_FILES => Err("file_cap"),
            OSSF if self.bytes > MAX_BYTES => Err("byte_cap"),
            OSSF if self.rows.is_none() => Ok(()),
            DD if self.files == 2 && self.bytes <= 64 << 20 && self.rows.is_none() => Ok(()),
            TYPOS
                if self.files == 1 && self.bytes <= 4 << 20 && self.rows.is_some_and(|n| n > 0) =>
            {
                Ok(())
            }
            _ => Err("invalid_source_counts"),
        }
    }

    fn check_checkout(&self, root: &Path) -> Trial<&'static str> {
        pinned_file(
            &root.join("LICENSE"),
            MAX_SOURCE_PROVENANCE_BYTES,
            &self.license_sha256,
        )
        .map_err(|_| "license_drift")?;
        if let Some(expected) = &self.readme_sha256 {
            pinned_file(
                &root.join("README.md"),
                MAX_SOURCE_PROVENANCE_BYTES,
                expected,
            )
            .map_err(|_| "readme_drift")?;
        }
        // An export has no object database. In that case the external pinned
        // statement binds the commit/tree to the independently checked bytes.
        let git = root.join(".git");
        match fs::symlink_metadata(&git) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok("pinned_export"),
            Ok(metadata) if metadata.is_dir() => (),
            _ => return Err("invalid_checkout"),
        }
        let head =
            read_text_no_follow_capped(&git.join("HEAD"), 1024).map_err(|_| "invalid_head")?;
        let head = std::str::from_utf8(&head)
            .map_err(|_| "invalid_head")?
            .trim_end_matches('\n');
        let revision = if let Some(branch) = head.strip_prefix("ref: refs/heads/") {
            branch_revision(&git, branch)?
        } else {
            head.to_owned()
        };
        if revision.trim_end_matches('\n') != self.commit {
            return Err("checkout_commit_drift");
        }
        Ok("pinned_checkout_head")
    }
}

#[derive(PartialEq, Eq)]
struct Stamp {
    len: usize,
    modified: SystemTime,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

impl Stamp {
    fn of(metadata: &fs::Metadata) -> Trial<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        if !metadata.is_file() {
            return Err("non_regular");
        }
        #[cfg(unix)]
        if metadata.nlink() != 1 {
            return Err("linked_input");
        }
        if metadata.len() > MAX_FILE as u64 {
            return Err("per_file_cap");
        }
        Ok(Self {
            len: metadata.len() as usize,
            modified: metadata.modified().map_err(|_| "invalid_metadata")?,
            #[cfg(unix)]
            inode: (
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            ),
        })
    }

    fn read(&self, path: &Path, bytes: &mut Vec<u8>) -> Trial<()> {
        let mut file =
            open_read_no_follow_capped(path, self.len as u64).map_err(|_| "input_drift")?;
        if Self::of(&file.metadata().map_err(|_| "invalid_metadata")?)? != *self {
            return Err("input_drift");
        }
        bytes.clear();
        (&mut file)
            .take(self.len as u64 + 1)
            .read_to_end(bytes)
            .map_err(|_| "read_failed")?;
        if bytes.len() != self.len
            || Self::of(&file.metadata().map_err(|_| "invalid_metadata")?)? != *self
        {
            return Err("input_drift");
        }
        Ok(())
    }
}

#[derive(Default, Serialize, PartialEq, Eq)]
struct Totals {
    files: usize,
    bytes: usize,
    directories: usize,
    path_bytes: usize,
    active_files: usize,
    excluded_files: usize,
}

fn active_name(relative: &str) -> Option<&str> {
    let name = relative
        .strip_prefix("osv/malicious/")?
        .rsplit('/')
        .next()?;
    (name.starts_with("MAL-") && name.ends_with(".json")).then_some(name)
}

fn walk(
    root: &Path,
    clock: &Clock,
    mut visit: impl FnMut(&str, Stamp) -> Trial<()>,
) -> Trial<Totals> {
    let mut total = Totals::default();
    for item in walkdir::WalkDir::new(root.join("osv"))
        .follow_links(false)
        .follow_root_links(false)
    {
        clock.check()?;
        let item = item.map_err(|_| "traversal_failed")?;
        if item.depth() > MAX_DEPTH {
            return Err("depth_cap");
        }
        let name = item
            .path()
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .ok_or("invalid_path")?;
        #[cfg(windows)]
        let normalized = name.replace('\\', "/");
        #[cfg(windows)]
        let name = normalized.as_str();
        if name.contains('\\') || name.chars().any(char::is_control) {
            return Err("invalid_path");
        }
        total.path_bytes += name.len();
        if name.len() > MAX_PATH || total.path_bytes > MAX_PATH_BYTES {
            return Err("path_cap");
        }
        if item.file_type().is_dir() {
            total.directories += 1;
            if total.directories > MAX_DIRS {
                return Err("directory_cap");
            }
            continue;
        }
        if !item.file_type().is_file() {
            return Err("non_regular");
        }
        let stamp = Stamp::of(&item.metadata().map_err(|_| "invalid_metadata")?)?;
        total.files += 1;
        total.bytes += stamp.len;
        if total.files > MAX_FILES {
            return Err("file_cap");
        }
        if total.bytes > MAX_BYTES {
            return Err("byte_cap");
        }
        if active_name(name).is_some() {
            total.active_files += 1;
        } else {
            total.excluded_files += 1;
        }
        visit(name, stamp)?;
    }
    if total.active_files == 0 {
        return Err("no_active_mal_files");
    }
    Ok(total)
}

// Keep the original stamps through a network fetch so a checkout that changed
// in flight cannot acquire a retained snapshot. Each pass must visit every
// original path exactly once, including excluded files.
struct SourceTree {
    root: PathBuf,
    binding: &'static str,
    totals: Totals,
    files: BTreeMap<String, (Stamp, bool)>,
}

impl SourceTree {
    fn check(&mut self, identity: &Identity, clock: &Clock) -> Trial<()> {
        let totals = walk(&self.root, clock, |name, stamp| {
            let (expected, visited) = self.files.get_mut(name).ok_or("input_drift")?;
            if *visited || *expected != stamp {
                return Err("input_drift");
            }
            *visited = true;
            Ok(())
        })?;
        if self.totals != totals || identity.check_checkout(&self.root)? != self.binding {
            return Err("input_drift");
        }
        for (_, visited) in self.files.values_mut() {
            *visited = false;
        }
        clock.check()
    }
}

#[derive(Default, Serialize, PartialEq, Eq)]
struct GoCounts {
    claims: usize,
    whole: usize,
    exact_versions: usize,
    intervals: usize,
    open_tails: usize,
    zero_start_closed: usize,
    fixed: usize,
    last_affected: usize,
    limit: usize,
    interval_claims: usize,
}

impl GoCounts {
    fn record(&mut self, claim: &Claim) {
        self.claims += 1;
        self.whole += usize::from(claim.whole);
        self.exact_versions += claim.versions.len();
        self.intervals += claim.intervals.len();
        self.interval_claims += usize::from(!claim.intervals.is_empty());
        for range in &claim.intervals {
            self.zero_start_closed += usize::from(range.introduced == "0" && range.end.is_some());
            match &range.end {
                None => self.open_tails += 1,
                Some((EndKind::Fixed, _)) => self.fixed += 1,
                Some((EndKind::LastAffected, _)) => self.last_affected += 1,
                Some((EndKind::Limit, _)) => self.limit += 1,
            }
        }
    }
}

fn query_kind(result: &PackageThreatAssessment) -> Trial<Option<&'static str>> {
    match result {
        PackageThreatAssessment::NoRecord => Ok(None),
        PackageThreatAssessment::ExactMatch(s) if s.all_versions_malicious => Ok(Some("whole")),
        PackageThreatAssessment::ExactMatch(_) => Ok(Some("exact_match")),
        PackageThreatAssessment::Unresolved { .. } => Ok(Some("unresolved")),
        // Go review compares concrete versions against OSV intervals, but
        // never solves a selector. Neither answer is valid evidence for a MAL.
        PackageThreatAssessment::ConstraintIntersectsAffected { .. }
        | PackageThreatAssessment::ConstraintExcludesAffected => {
            Err("unexpected_go_constraint_assessment")
        }
    }
}

struct Batches<'a> {
    source: &'a str,
    key: SigningKey,
    claims: Vec<Claim>,
    items: usize,
    batches: u64,
    bytes: u64,
    digest: Sha256,
    input: GoCounts,
    reopened: GoCounts,
    module: Option<&'a str>,
    intent: VersionIntent,
    hits: BTreeMap<String, &'static str>,
}

impl<'a> Batches<'a> {
    fn new(source: &'a str, module: Option<&'a str>, intent: VersionIntent) -> Self {
        Self {
            source,
            // Public deterministic test vector, never read from the environment.
            key: SigningKey::from_bytes(
                &Sha256::digest(b"Tirith offline Go inventory test key").into(),
            ),
            claims: Vec::new(),
            items: 0,
            batches: 0,
            bytes: 0,
            digest: Sha256::new(),
            input: GoCounts::default(),
            reopened: GoCounts::default(),
            module,
            intent,
            hits: BTreeMap::new(),
        }
    }

    fn push(&mut self, mut claim: Claim) -> Trial<()> {
        let items = claim.versions.len() + claim.intervals.len();
        if items > BATCH_ITEMS {
            return Err("go_claim_item_cap");
        }
        if self.claims.len() == BATCH_CLAIMS || self.items + items > BATCH_ITEMS {
            self.flush()?;
        }
        self.input.record(&claim);
        self.items += items;
        claim.versions.sort_unstable();
        claim.intervals.sort_unstable();
        self.claims.push(claim);
        Ok(())
    }

    fn flush(&mut self) -> Trial<()> {
        if self.claims.is_empty() {
            return Ok(());
        }
        self.batches += 1;
        self.claims.sort_unstable();
        // Keep the source model until after verification: equality tests every
        // ID, case-sensitive module, scope, exact spelling and interval end.
        let bytes = encode(self.claims.clone(), self.source, self.batches, &self.key)
            .map_err(|_| "go_claim_invalid_or_over_cap")?;
        let index = Index::open(&bytes, self.source, self.batches, &self.key.verifying_key())
            .map_err(|_| "go_batch_verification")?;
        if index.claims() != self.claims {
            return Err("go_round_trip_loss");
        }
        for claim in index.claims() {
            self.reopened.record(claim);
        }
        if let Some(module) = self.module {
            for (id, result) in index
                .assess_by_id(module, &self.intent)
                .map_err(|_| "invalid_query")?
            {
                let Some(kind) = query_kind(&result)? else {
                    continue;
                };
                // A large advisory can cross a batch boundary. An exact or
                // whole match must not be lost to another unresolved sibling.
                let hit = self.hits.entry(id.to_owned()).or_insert(kind);
                if kind == "whole" || *hit == "unresolved" {
                    *hit = kind;
                }
                if self.hits.len() > MAX_QUERY_HITS {
                    return Err("query_result_cap");
                }
            }
        }
        self.bytes += bytes.len() as u64;
        self.digest.update((bytes.len() as u64).to_le_bytes());
        self.digest.update(&bytes);
        self.claims.clear();
        self.items = 0;
        Ok(())
    }
}

#[derive(Default, Serialize)]
struct Counts {
    records: usize,
    withdrawn: usize,
    non_malicious: usize,
    confirmed: usize,
    affected: usize,
    unknown_ecosystem: usize,
    git_only: usize,
    mixed_go_records: usize,
    indicator_records: usize,
    artifact_hashes: usize,
    ips: usize,
    domains: usize,
    urls: usize,
    direct_non_go: usize,
    direct_non_go_whole: usize,
    non_go_versions: usize,
    non_go_intervals: usize,
    registry_claims: usize,
    registry_intervals: usize,
}

impl Counts {
    fn accepted(&self, go: &GoCounts) -> usize {
        self.direct_non_go + self.registry_claims + go.claims
    }

    fn reconcile(&self, totals: &Totals, go: &GoCounts) -> Trial<()> {
        if totals.files != totals.active_files + totals.excluded_files
            || totals.active_files != self.records
            || self.records != self.withdrawn + self.non_malicious + self.confirmed
            || self.affected != self.git_only + self.unknown_ecosystem + self.accepted(go)
            || go.intervals != go.open_tails + go.fixed + go.last_affected + go.limit
            || self.accepted(go) == 0
        {
            return Err("source_coverage_loss");
        }
        Ok(())
    }
}

// Length framing preserves arbitrary indicator and reference strings without
// placing the upstream text in a report. All digests are in source path order
// except registry results, which are grouped in canonical registry-key order.
fn field(hash: &mut Sha256, text: &str) {
    hash.update((text.len() as u64).to_le_bytes());
    hash.update(text.as_bytes());
}

fn package_digest(
    hash: &mut Sha256,
    id: &str,
    key: &RegistryPackageKey,
    whole: bool,
    versions: &[String],
) {
    field(hash, id);
    hash.update([key.ecosystem as u8, u8::from(whole)]);
    field(hash, &key.name);
    hash.update((versions.len() as u64).to_le_bytes());
    for version in versions {
        field(hash, version);
    }
}

#[derive(Default)]
struct Projection {
    counts: Counts,
    indicators: Sha256,
    siblings: Sha256,
    pending: BTreeMap<RegistryPackageKey, Vec<(String, PendingOssfClaim)>>,
    pending_items: usize,
}

impl Projection {
    fn record(&mut self, name: &str, bytes: &[u8], go: &mut Batches<'_>) -> Trial<()> {
        let entry = parse_record(name, bytes).map_err(|_| "malformed_mal_record")?;
        let id = &entry.id;
        if id.len() > 32
            || !id
                .strip_prefix("MAL-")
                .and_then(|tail| tail.split_once('-'))
                .is_some_and(|(year, number)| {
                    year.len() == 4
                        && year.bytes().all(|b| b.is_ascii_digit())
                        && !number.is_empty()
                        && number.bytes().all(|b| b.is_ascii_digit())
                })
        {
            return Err("invalid_mal_id");
        }
        self.counts.records += 1;
        if let Some(when) = entry.withdrawn.0 {
            crate::utc::parse_rfc3339(&when).map_err(|_| "invalid_withdrawal")?;
            self.counts.withdrawn += 1;
            return Ok(());
        }
        let metadata = entry.database_specific.fields;
        let kind = metadata.entry_type.0.as_deref();
        if entry.affected.is_empty()
            || !matches!(kind, None | Some("MALWARE" | "POTENTIALLY_UNWANTED"))
        {
            return Err("invalid_record_scope");
        }
        if ossf_confidence(id, kind) != Confidence::Confirmed {
            self.counts.non_malicious += 1;
            return Ok(());
        }
        self.counts.confirmed += 1;
        let indicators = OssfIndicators::from_database_specific(Some(&OsvDatabaseSpecific {
            entry_type: metadata.entry_type.0,
            iocs: metadata.iocs,
            malicious_packages_origins: metadata.malicious_packages_origins,
        }));
        if !indicators.is_empty() {
            self.counts.indicator_records += 1;
            self.counts.artifact_hashes += indicators.artifact_sha256.len();
            self.counts.ips += indicators.ips.len();
            self.counts.domains += indicators.domains.len();
            self.counts.urls += indicators.urls.len();
            field(&mut self.indicators, id);
            for group in [
                indicators.artifact_sha256,
                indicators.ips,
                indicators.domains,
                indicators.urls,
            ] {
                self.indicators.update((group.len() as u64).to_le_bytes());
                for value in group {
                    field(&mut self.indicators, &value);
                }
            }
        }
        let before = go.input.claims;
        let affected = entry.affected.len();
        self.counts.affected += affected;
        if self.counts.affected > MAX_CLAIMS {
            return Err("claim_cap");
        }
        // Bind the record-level reference once, not once for every affected
        // item (a large reference multiplied by many siblings is unbounded work).
        if let Some(reference) = entry.references.first() {
            field(&mut self.siblings, id);
            field(&mut self.siblings, &reference.url);
        }
        for item in entry.affected {
            let Some(package) = item.fields.package.as_ref() else {
                if !item.fields.ranges.is_empty()
                    && item.fields.ranges.iter().all(|r| r.range_type == "GIT")
                {
                    self.counts.git_only += 1;
                    continue;
                }
                return Err("missing_package");
            };
            let package = &package.fields;
            if package.ecosystem.trim().is_empty() || package.name.trim().is_empty() {
                return Err("empty_package");
            }
            let Some(ecosystem) = Ecosystem::from_name(&package.ecosystem) else {
                self.counts.unknown_ecosystem += 1;
                continue;
            };
            if ecosystem == Ecosystem::Go {
                go.push(go_claim(id, item).map_err(|_| "invalid_go_scope_or_interval")?)?;
            } else {
                self.sibling(id, ecosystem, item)?;
            }
        }
        let added = go.input.claims - before;
        self.counts.mixed_go_records += usize::from(added > 0 && added < affected);
        Ok(())
    }

    fn sibling(&mut self, id: &str, ecosystem: Ecosystem, item: ReviewAffected) -> Trial<()> {
        let affected = item.fields;
        let package = affected.package.ok_or("missing_package")?.fields;
        let key = RegistryPackageKey {
            ecosystem,
            name: canonical_package_name(ecosystem, &package.name),
        };
        if key.name.is_empty()
            || key.name.len() > MAX_PATH
            || key.name.chars().any(char::is_control)
        {
            return Err("invalid_package_name");
        }
        let mut versions = affected.versions;
        for version in &versions {
            validate_osv_value(version, "version").map_err(|_| "invalid_exact_version")?;
        }
        versions.sort_unstable();
        versions.dedup();
        let (whole, intervals) = parse_osv_intervals(&affected.ranges, ecosystem)
            .map_err(|_| "unsupported_non_go_interval")?;
        // Same package-wide convention as collect_ossf for versionless MAL
        // records. Never use it as a fallback for a failed interval parse.
        let whole = whole || (affected.ranges.is_empty() && versions.is_empty());
        self.counts.non_go_versions += versions.len();
        self.counts.non_go_intervals += intervals.len();
        package_digest(&mut self.siblings, id, &key, whole, &versions);
        field(
            &mut self.siblings,
            package.purl.0.as_deref().unwrap_or_default(),
        );
        self.siblings.update((intervals.len() as u64).to_le_bytes());
        for interval in &intervals {
            field(&mut self.siblings, &interval.introduced);
            if let Some((kind, end)) = &interval.end {
                self.siblings.update([*kind as u8]);
                field(&mut self.siblings, end);
            } else {
                self.siblings.update([0]);
            }
        }
        if whole || intervals.is_empty() {
            self.counts.direct_non_go += 1;
            self.counts.direct_non_go_whole += usize::from(whole);
            return Ok(());
        }
        if !matches!(ecosystem, Ecosystem::Npm | Ecosystem::PyPI) {
            return Err("unsupported_registry_key");
        }
        self.counts.registry_claims += 1;
        self.counts.registry_intervals += intervals.len();
        self.pending_items += intervals.len() + versions.len();
        if self.counts.registry_claims > MAX_PENDING || self.pending_items > MAX_PENDING_ITEMS {
            return Err("pending_claim_cap");
        }
        // References have already entered the source digest once per claim.
        // Do not duplicate a potentially large per-record field for every key.
        self.pending.entry(key.clone()).or_default().push((
            id.to_owned(),
            PendingOssfClaim {
                key,
                explicit_versions: versions,
                intervals,
                confidence: Confidence::Confirmed,
                reference: None,
            },
        ));
        if self.pending.len() > MAX_BOUNDED_PACKAGE_REQUESTS {
            return Err("registry_key_cap");
        }
        Ok(())
    }

    fn consume(&mut self, mut store: RegistrySnapshotStore, clock: &Clock) -> Trial<Value> {
        let mut digest = Sha256::new();
        let mut stats = OssfStats::default();
        let mut projected = 0;
        let mut intervals = 0;
        let mut remaining_work = 25_000_000usize;
        for (key, claims) in std::mem::take(&mut self.pending) {
            let universe = store
                .versions_for(&key)
                .map_err(|_| "registry_key_missing")?;
            let size = match &universe {
                RegistryVersionSet::Versions(v) => v.len(),
                _ => 0,
            };
            for (id, claim) in claims {
                clock.check()?;
                // Materialization can multiply versions by overlapping intervals.
                // Bound both the largest intermediate and the aggregate work.
                let work = size.saturating_mul(claim.intervals.len());
                if work > 250_000 || work > remaining_work {
                    return Err("registry_projection_cap");
                }
                remaining_work -= work;
                intervals += claim.intervals.len();
                let package = materialize_ossf_claim(claim, &universe, &mut stats)
                    .map_err(|_| "registry_projection_failed")?;
                package_digest(
                    &mut digest,
                    &id,
                    &key,
                    package.all_versions_malicious,
                    &package.affected_versions,
                );
                projected += 1;
            }
        }
        store
            .ensure_fully_consumed()
            .map_err(|_| "registry_key_unused")?;
        if projected != self.counts.registry_claims || intervals != self.counts.registry_intervals {
            return Err("registry_coverage_loss");
        }
        Ok(json!({
            "claims": projected, "intervals": intervals, "open_tails": stats.open_ended_intervals,
            "versions": stats.exact_versions_emitted, "absent_whole": stats.registry_absent_whole_claims,
            "not_found_exact": stats.registry_not_found_exact_claims,
            "unpublished_exact": stats.registry_unpublished_exact_claims,
            "empty_intervals": stats.empty_registry_intervals_projected,
            "matched_intervals": stats.bounded_intervals_materialized,
            "projection_sha256": format!("{:x}", digest.finalize()),
        }))
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Rolling {
    sha256: String,
    bytes: usize,
    retrieved_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    packages: Option<usize>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct FeedCounts {
    accepted: u64,
    rejected: u64,
}

#[derive(Deserialize)]
struct TestDatabase {
    format: u32,
    sequence: u64,
    bytes: u64,
    sha256: String,
    signer_sha256: String,
    packages: u64,
    hostnames: u64,
    ips: u64,
    typosquats: u64,
    popular: u64,
}

#[derive(Deserialize)]
struct Proof {
    schema_version: u32,
    trial: String,
    status: String,
    phase: String,
    pins_sha256: String,
    compiler_version: String,
    compiler_metadata_sha256: String,
    source_transaction_sha256: String,
    test_database: TestDatabase,
    retrieved_at: String,
    parsed_at: String,
    immutable: BTreeMap<String, Identity>,
    rolling: BTreeMap<String, Rolling>,
    counts: BTreeMap<String, FeedCounts>,
    parser_details: BTreeMap<String, BTreeMap<String, u64>>,
}

impl Proof {
    fn validate(&self, label: &str) -> Trial<()> {
        if self.schema_version != 1
            || self.trial != label
            || self.status != "passed"
            || self.phase != "complete"
            || self.compiler_version != env!("CARGO_PKG_VERSION")
            || self.immutable.len() != 3
            || self.rolling.len() != 3
            || self.counts.len() != 6
        {
            return Err("incomplete_trial_proof");
        }
        sha(&self.pins_sha256)?;
        sha(&self.compiler_metadata_sha256)?;
        sha(&self.source_transaction_sha256)?;
        let transaction = validate_utc_timestamp(&self.retrieved_at, "transaction")
            .map_err(|_| "invalid_trial_time")?;
        let parsed =
            validate_utc_timestamp(&self.parsed_at, "compile").map_err(|_| "invalid_trial_time")?;
        if parsed < transaction {
            return Err("invalid_trial_time");
        }
        for source in [OSSF, DD, TYPOS] {
            let identity = self.immutable.get(source).ok_or("missing_source_proof")?;
            identity.validate(source)?;
            if identity.commit_timestamp.is_none() || !self.parser_details.contains_key(source) {
                return Err("missing_source_proof");
            }
        }
        for (source, cap) in [
            (REGISTRY, MAX_REGISTRY_AGGREGATE_BYTES),
            (FEODO, 16 << 20),
            (CISA, 64 << 20),
        ] {
            let rolling = self.rolling.get(source).ok_or("missing_rolling_proof")?;
            sha(&rolling.sha256)?;
            let at = validate_utc_timestamp(&rolling.retrieved_at, "rolling")
                .map_err(|_| "invalid_rolling_time")?;
            if rolling.bytes == 0
                || rolling.bytes > cap
                || at > transaction
                || (source == REGISTRY
                    && (transaction.duration_since(at) > jiff::SignedDuration::from_hours(1)
                        || rolling
                            .packages
                            .is_none_or(|n| n > MAX_BOUNDED_PACKAGE_REQUESTS)))
                || (source != REGISTRY && rolling.packages.is_some())
            {
                return Err("invalid_rolling_proof");
            }
        }
        for (source, minimum) in [
            (OSSF, MIN_OSSF_PACKAGES),
            (DD, MIN_DATADOG_PACKAGES),
            (TYPOS, MIN_TYPOSQUAT_RECORDS),
            (FEODO, 1),
            (CISA, 100),
            (POPULAR, 50),
        ] {
            let row = self.counts.get(source).ok_or("missing_counts")?;
            if row.accepted < minimum as u64
                || (!matches!(source, OSSF | TYPOS) && row.rejected != 0)
            {
                return Err("invalid_counts");
            }
        }
        let db = &self.test_database;
        sha(&db.sha256)?;
        sha(&db.signer_sha256)?;
        let sequence = if label == "baseline" { 1 } else { 2 };
        if db.format != 1
            || db.sequence != sequence
            || !(173..=(256 << 20)).contains(&db.bytes)
            || db.packages < self.counts[DD].accepted
            || db.packages
                > self.counts[DD]
                    .accepted
                    .saturating_add(self.counts[OSSF].accepted)
            || db.ips < self.counts[FEODO].accepted
            || db.typosquats != self.counts[TYPOS].accepted
            || db.popular != self.counts[POPULAR].accepted
        {
            return Err("invalid_database_proof");
        }
        let detail = |source: &str, key: &str| {
            self.parser_details[source]
                .get(key)
                .copied()
                .ok_or("missing_counts")
        };
        let records = detail(OSSF, "input_records")?;
        let excluded = detail(OSSF, "withdrawn")?
            .checked_add(detail(OSSF, "non_malicious")?)
            .and_then(|n| n.checked_add(*self.parser_details[OSSF].get("unknown_ecosystem")?));
        let rejected = detail(TYPOS, "unsupported_ecosystem")?
            .checked_add(detail(TYPOS, "pseudo_package")?)
            .and_then(|n| n.checked_add(*self.parser_details[TYPOS].get("withheld_by_review")?));
        let rows = self.counts[TYPOS]
            .accepted
            .checked_add(self.counts[TYPOS].rejected)
            .and_then(|n| n.checked_add(*self.parser_details[TYPOS].get("deduplicated")?));
        if records < MIN_OSSF_PACKAGES as u64
            || records > self.immutable[OSSF].files as u64
            || excluded != Some(self.counts[OSSF].rejected)
            || detail(DD, "files_read")? != 2
            || rejected != Some(self.counts[TYPOS].rejected)
            || rows != self.immutable[TYPOS].rows.map(|n| n as u64)
        {
            return Err("parser_coverage_loss");
        }
        Ok(())
    }
}

fn compare_proofs(
    proofs: &[Proof],
    identity: &Identity,
    rolling: &Rolling,
    counts: &Counts,
    go: &GoCounts,
) -> Trial<Value> {
    let [baseline, combined, dd, typos, ossf] = proofs else {
        return Err("missing_trial_proof");
    };
    for (source, single) in [(DD, dd), (TYPOS, typos), (OSSF, ossf)] {
        let candidate = &single.immutable[source];
        let original = &baseline.immutable[source];
        if candidate.commit == original.commit
            || candidate.license_sha256 != original.license_sha256
            || candidate != &combined.immutable[source]
            || single.counts[source] != combined.counts[source]
            || single.parser_details[source] != combined.parser_details[source]
        {
            return Err("recombination_or_license_drift");
        }
        for other in [OSSF, DD, TYPOS] {
            if other != source
                && (single.immutable[other] != baseline.immutable[other]
                    || single.counts[other] != baseline.counts[other]
                    || single.parser_details[other] != baseline.parser_details[other])
            {
                return Err("independent_input_drift");
            }
        }
    }
    let candidate = &ossf.immutable[OSSF];
    if candidate.commit != identity.commit
        || candidate.root_tree != identity.root_tree
        || candidate.license_sha256 != identity.license_sha256
        || candidate.files != identity.files
        || candidate.bytes != identity.bytes
        || candidate.content_sha256 != identity.content_sha256
        || (identity.readme_sha256.is_some() && candidate.readme_sha256 != identity.readme_sha256)
        || (identity.commit_timestamp.is_some()
            && (candidate.commit_timestamp != identity.commit_timestamp
                || candidate.pin_selected_at != identity.pin_selected_at))
    {
        return Err("candidate_identity_drift");
    }
    if &ossf.rolling[REGISTRY] != rolling && &combined.rolling[REGISTRY] != rolling {
        return Err("unbound_registry_proof");
    }
    for (index, trial) in proofs.iter().enumerate().skip(1) {
        for previous in &proofs[..index] {
            // The snapshot itself includes the OpenSSF commit. An identical
            // digest cannot attest two different commits, sizes or timestamps.
            if previous.source_transaction_sha256 == trial.source_transaction_sha256
                || previous.pins_sha256 == trial.pins_sha256
                || (previous.rolling[REGISTRY].sha256 == trial.rolling[REGISTRY].sha256
                    && (previous.immutable[OSSF].commit != trial.immutable[OSSF].commit
                        || previous.rolling[REGISTRY] != trial.rolling[REGISTRY]))
            {
                return Err("reused_or_inconsistent_proof");
            }
        }
        let base = &baseline.test_database;
        let db = &trial.test_database;
        if db.signer_sha256 != base.signer_sha256 {
            return Err("test_signer_drift");
        }
        for (previous, candidate) in [
            (base.packages, db.packages),
            (base.hostnames, db.hostnames),
            (base.ips, db.ips),
            (base.typosquats, db.typosquats),
            (base.popular, db.popular),
        ] {
            validate_drop("section", previous, candidate).map_err(|_| "baseline_section_loss")?;
        }
        for (source, row) in &baseline.counts {
            validate_drop(source, row.accepted, trial.counts[source].accepted)
                .map_err(|_| "baseline_source_loss")?;
        }
    }
    let accepted = counts.accepted(go) as u64;
    for trial in [ossf, combined] {
        let details = &trial.parser_details[OSSF];
        if trial.counts[OSSF].accepted != accepted
            || details["input_records"] != counts.records as u64
            || details["withdrawn"] != counts.withdrawn as u64
            || details["non_malicious"] != counts.non_malicious as u64
            || details["unknown_ecosystem"] != (counts.unknown_ecosystem + counts.git_only) as u64
        {
            return Err("candidate_coverage_loss");
        }
    }
    Ok(json!({
        "baseline_accepted": baseline.counts[OSSF].accepted, "candidate_accepted": accepted,
        "independent_sources": 3, "exact_recombination": true,
        "transactions": proofs.iter().map(|trial| json!({
            "trial": trial.trial, "transaction_sha256": trial.source_transaction_sha256,
            "retrieved_at": trial.retrieved_at, "rolling": trial.rolling,
        })).collect::<Vec<_>>(),
    }))
}

impl Projection {
    fn registry(
        &mut self,
        identity: &Identity,
        path: &Path,
        expected: &str,
        clock: &Clock,
        report: &mut Value,
    ) -> Trial<Rolling> {
        let bytes = pinned_file(path, MAX_REGISTRY_AGGREGATE_BYTES, expected)?;
        let document: RegistrySnapshotDocument =
            serde_json::from_slice(&bytes).map_err(|_| "invalid_snapshot_json")?;
        let size = bytes.len();
        drop(bytes);
        if document.ossf_commit != identity.commit {
            return Err("registry_commit_drift");
        }
        if document
            .packages
            .iter()
            .any(|p| !matches!(p.ecosystem.as_str(), "npm" | "pypi"))
        {
            return Err("unsupported_registry_key");
        }
        let rolling = Rolling {
            sha256: expected.to_owned(),
            bytes: size,
            retrieved_at: document.retrieved_at.clone(),
            packages: Some(document.packages.len()),
        };
        let (store, response_bytes) = RegistrySnapshotStore::from_document(
            document,
            &identity.commit,
            None,
            self.pending.len(),
            RegistryEndpoints::GoReview,
        )
        .map_err(|e| {
            if e == "registry responses exceed aggregate byte cap" {
                "registry_response_cap"
            } else {
                "invalid_snapshot_or_key_count"
            }
        })?;
        report["registry"]["snapshot"] = json!(rolling);
        report["registry"]["response_bytes"] = response_bytes.into();
        report["stage"] = "registry_projection".into();
        report["registry"]["materialized"] = self.consume(store, clock)?;
        report["registry"]["status"] = "consumed".into();
        Ok(rolling)
    }
}

impl Inventory {
    fn evidence(&self, clock: &Clock) -> Trial<Vec<Proof>> {
        let (Some(root), Some(expected)) = (&self.proofs, &self.proofs_sha256) else {
            return Err("missing_trial_proofs");
        };
        sha(expected)?;
        if !fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
            return Err("invalid_proof_directory");
        }
        let mut digest = Sha256::new();
        let mut proofs = Vec::new();
        for label in ["baseline", "combined", DD, TYPOS, OSSF] {
            clock.check()?;
            let name = format!("{label}.json");
            let bytes =
                read_text_no_follow_capped(&root.join(&name), MAX_SOURCE_PROVENANCE_BYTES as u64)
                    .map_err(|_| "missing_trial_proof")?;
            hash_source_file(&mut digest, &name, &bytes);
            let proof: Proof = serde_json::from_slice(&bytes).map_err(|_| "invalid_trial_proof")?;
            proof.validate(label)?;
            proofs.push(proof);
        }
        if format!("{:x}", digest.finalize()) != *expected {
            return Err("trial_proof_drift");
        }
        Ok(proofs)
    }
}

struct ReviewPlan {
    identity: Identity,
    tree: SourceTree,
    projection: Projection,
    go: GoCounts,
}

impl ReviewSource {
    fn project(
        &self,
        module: Option<&str>,
        version: Option<&str>,
        clock: &Clock,
        report: &mut Value,
    ) -> Trial<ReviewPlan> {
        let bytes = pinned_file(
            &self.identity,
            MAX_SOURCE_PROVENANCE_BYTES,
            &self.identity_sha256,
        )?;
        let identity: Identity = serde_json::from_slice(&bytes).map_err(|_| "invalid_identity")?;
        identity.validate(OSSF)?;
        if !fs::symlink_metadata(&self.ossf).is_ok_and(|m| m.is_dir()) {
            return Err("invalid_root");
        }
        let root = self.ossf.canonicalize().map_err(|_| "invalid_root")?;
        let binding = identity.check_checkout(&root)?;
        report["identity"] = json!({"binding": binding, "statement_sha256": self.identity_sha256, "expected": identity});
        report["stage"] = "inventory".into();
        // String ordering is bytewise. Path component ordering would put
        // `pkg/` before `pkg-x/`, unlike the provenance stream.
        let mut files = BTreeMap::new();
        let totals = walk(&root, clock, |name, stamp| {
            if files.insert(name.to_owned(), (stamp, false)).is_some() {
                return Err("duplicate_path");
            }
            Ok(())
        })?;
        report["inventory"] = json!(totals);
        if totals.files != identity.files || totals.bytes != identity.bytes {
            return Err("inventory_count_drift");
        }
        let mut digest = Sha256::new();
        let mut seen = HashSet::with_capacity(totals.active_files);
        let mut data = Vec::new();
        let mut projection = Projection::default();
        let intent = query_intent(version).map_err(|_| "invalid_query")?;
        let mut go = Batches::new(&self.identity_sha256, module, intent);
        let mut result = Ok(());
        for (relative, (stamp, _)) in &files {
            clock.check()?;
            stamp.read(&root.join(relative), &mut data)?;
            hash_source_file(&mut digest, relative, &data);
            if let Some(name) = active_name(relative) {
                if !seen.insert(name) {
                    result = Err("duplicate_mal_id");
                } else if result.is_ok() {
                    // Finish the immutable digest even after a projection error.
                    // A malformed prefix is never reported as a complete trial.
                    result = projection.record(name, &data, &mut go);
                }
            }
        }
        drop(seen);
        let actual = format!("{:x}", digest.finalize());
        report["inventory"]["content_sha256"] = json!(actual);
        if actual != identity.content_sha256 {
            return Err("content_drift");
        }
        let mut tree = SourceTree {
            root,
            binding,
            totals,
            files,
        };
        tree.check(&identity, clock)?;
        report["inventory"]["status"] = "verified".into();
        report["stage"] = "ossf_projection".into();
        result?;
        go.flush()?;
        projection.counts.reconcile(&tree.totals, &go.input)?;
        if go.input != go.reopened {
            return Err("go_coverage_loss");
        }
        report["projection"] = json!({
            "counts": projection.counts, "accepted": projection.counts.accepted(&go.input),
            "indicators_sha256": format!("{:x}", std::mem::take(&mut projection.indicators).finalize()),
            "non_go_claims_sha256": format!("{:x}", std::mem::take(&mut projection.siblings).finalize()),
        });
        report["go"] = json!({
            "input": go.input, "verified": go.reopened, "batches": go.batches, "wire_bytes": go.bytes,
            "wire_sha256": format!("{:x}", go.digest.finalize()), "loss": 0,
            "test_public_key_sha256": sha256_hex(go.key.verifying_key().as_bytes()),
            "v1_v2_unrepresentable_claims": go.input.interval_claims,
        });
        if go.input.claims == 0 {
            return Err("no_go_claims");
        }
        if module.is_some() {
            report["go"]["query_by_mal"] = json!(go.hits);
        }
        let mut keys = Sha256::new();
        for key in projection.pending.keys() {
            keys.update([key.ecosystem as u8]);
            field(&mut keys, &key.name);
        }
        report["source"] = REGISTRY.into();
        report["stage"] = "retained_snapshot".into();
        report["registry"] = json!({
            "status": "incomplete", "unique_keys": projection.pending.len(),
            "keys_sha256": format!("{:x}", keys.finalize()),
        });
        Ok(ReviewPlan {
            identity,
            tree,
            projection,
            go: go.input,
        })
    }
}

fn initial_report(scope: &str) -> Value {
    json!({
        "schema_version": 1, "scope": scope, "source": OSSF,
        "status": "incomplete", "stage": "identity", "release_eligible": false,
        "production_projection": "blocked", "dataset_attribution": "unresolved",
        "network": false, "registry": {"status": "not_evaluated"}, "proofs": null,
    })
}

impl Inventory {
    fn review(&self, clock: &Clock, report: &mut Value) -> Trial<()> {
        let ReviewPlan {
            identity,
            mut projection,
            go,
            ..
        } = self.source.project(
            self.module.as_deref(),
            self.version.as_deref(),
            clock,
            report,
        )?;
        let (Some(path), Some(expected)) = (&self.registry_snapshots, &self.registry_sha256) else {
            return Err("missing_registry_snapshot");
        };
        let rolling = projection.registry(&identity, path, expected, clock, report)?;
        report["source"] = "transaction".into();
        report["stage"] = "source_proofs".into();
        let proofs = self.evidence(clock)?;
        report["stage"] = "loss_comparison".into();
        report["proofs"] = compare_proofs(&proofs, &identity, &rolling, &projection.counts, &go)?;
        report["proofs"]["sha256"] = json!(self.proofs_sha256);
        clock.check()
    }

    pub(crate) fn run(&self) -> (Value, bool) {
        let clock = Clock(Instant::now(), DEADLINE);
        let mut report = initial_report("go_inventory_review_only");
        let result = self.review(&clock, &mut report);
        match result {
            Ok(()) => {
                report["status"] = "reviewed".into();
                report["stage"] = "complete".into();
                report["reason"] = "test_key_proposal_only".into();
            }
            Err(reason) => report["reason"] = reason.into(),
        }
        report["elapsed_ms"] = json!(clock.0.elapsed().as_millis());
        (report, result.is_ok())
    }
}

// The network boundary is narrower than the set of names a local record
// can describe. Check the entire request plan before starting any worker.
fn check_fetch_key(key: &RegistryPackageKey) -> Trial<()> {
    let name = key.name.as_str();
    let npm_part = |part: &str| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b))
    };
    let allowed = match key.ecosystem {
        Ecosystem::Npm => {
            name.len() <= 214
                && match name.strip_prefix('@') {
                    Some(scoped) => scoped
                        .split_once('/')
                        .is_some_and(|(scope, package)| npm_part(scope) && npm_part(package)),
                    None => npm_part(name),
                }
        }
        Ecosystem::PyPI => {
            !name.is_empty()
                && !name.starts_with('-')
                && !name.ends_with('-')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }
        _ => false,
    };
    allowed.then_some(()).ok_or("unsupported_registry_key")
}

// Enforce the serialized budget as bytes are written, independently of the
// aggregate response budget. Hash the stream before reopening the staged file
// through exactly the same pinned decoder and projection as offline inventory.
struct SnapshotWriter<'a> {
    file: &'a mut fs::File,
    remaining: usize,
    digest: Sha256,
}

impl Write for SnapshotWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.remaining {
            return Err(io::Error::other("snapshot exceeds serialized byte cap"));
        }
        let written = self.file.write(bytes)?;
        self.remaining -= written;
        self.digest.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn stage_snapshot(
    parent: &Path,
    document: &RegistrySnapshotDocument,
    cap: usize,
) -> Trial<(tempfile::NamedTempFile, String)> {
    let mut staged =
        tempfile::NamedTempFile::new_in(parent).map_err(|_| "snapshot_stage_failed")?;
    let mut writer = BufWriter::new(SnapshotWriter {
        file: staged.as_file_mut(),
        remaining: cap,
        digest: Sha256::new(),
    });
    serde_json::to_writer(&mut writer, document).map_err(|_| "snapshot_write_or_size_cap")?;
    let sink = writer
        .into_inner()
        .map_err(|_| "snapshot_write_or_size_cap")?;
    sink.file.sync_all().map_err(|_| "snapshot_sync_failed")?;
    let digest = format!("{:x}", sink.digest.finalize());
    Ok((staged, digest))
}

impl FetchRegistry {
    pub(crate) fn run(&self) -> FeedResult<Value> {
        let client = registry_client_builder()
            .no_proxy()
            .https_only(true)
            .build()
            .map_err(|_| "registry_client_failed")?;
        self.fetch_with(|url, accept, budget| {
            fetch_registry_document(&client, url, accept, "Go review", budget)
        })
        .map_err(String::from)
    }

    fn fetch_with(
        &self,
        fetch: impl Fn(&url::Url, &str, Duration) -> FeedResult<RegistryResponse> + Sync,
    ) -> Trial<Value> {
        let clock = Clock(Instant::now(), DEADLINE);
        let mut report = initial_report("go_review_registry_fetch_only");
        if self.output.extension().is_none_or(|ext| ext != "json") {
            return Err("invalid_snapshot_output");
        }
        match fs::symlink_metadata(&self.output) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => return Err("snapshot_output_unavailable"),
        }
        let parent = self
            .output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()
            .map_err(|_| "invalid_snapshot_output")?;
        // Use the same resolved directory for both staging and retention,
        // even if a symlink to the destination changes during the fetch.
        let destination = parent.join(self.output.file_name().ok_or("invalid_snapshot_output")?);
        let ReviewPlan {
            identity,
            mut tree,
            mut projection,
            ..
        } = self.source.project(None, None, &clock, &mut report)?;
        if parent.starts_with(tree.root.join("osv")) || parent.starts_with(tree.root.join(".git")) {
            return Err("invalid_snapshot_output");
        }
        for key in projection.pending.keys() {
            check_fetch_key(key)?;
        }
        report["network"] = (!projection.pending.is_empty()).into();
        let packages = fetch_all_bounded(
            projection.pending.keys().collect(),
            REGISTRY_FETCH_CONCURRENCY,
            |key| {
                fetch_registry_snapshot_package(key, RegistryEndpoints::GoReview, |url, accept| {
                    let remaining = clock.1.saturating_sub(clock.0.elapsed());
                    if remaining.is_zero() {
                        return Err("elapsed_cap".into());
                    }
                    fetch(url, accept, remaining.min(REGISTRY_REQUEST_BUDGET))
                })
            },
        );
        clock.check()?;
        let packages = packages.map_err(|error| match error.as_str() {
            "registry responses exceed aggregate byte cap" => "registry_response_cap",
            _ => "registry_fetch_failed",
        })?;
        let document = RegistrySnapshotDocument {
            schema_version: REGISTRY_SNAPSHOT_SCHEMA_VERSION,
            ossf_commit: identity.commit.clone(),
            retrieved_at: crate::utc::seconds(jiff::Timestamp::now()),
            packages,
        };
        let (staged, digest) = stage_snapshot(&parent, &document, MAX_REGISTRY_AGGREGATE_BYTES)?;
        drop(document);
        clock.check()?;
        projection.registry(&identity, staged.path(), &digest, &clock, &mut report)?;
        pinned_file(
            &self.source.identity,
            MAX_SOURCE_PROVENANCE_BYTES,
            &self.source.identity_sha256,
        )?;
        tree.check(&identity, &clock)?;
        publish_staged_immutable(staged, &destination).map_err(|_| "snapshot_retention_failed")?;
        report["status"] = "retained".into();
        report["stage"] = "retained_snapshot".into();
        report["elapsed_ms"] = json!(clock.0.elapsed().as_millis());
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{registry_metadata_url, SourceTransactionBinding, MAX_REGISTRY_RESPONSE_BYTES};
    use tempfile::TempDir;

    const FIRST: &str = "osv/malicious/pkg/MAL-2099-0001.json";
    const SECOND: &str = "osv/malicious/pkg-x/MAL-2099-0002.json";
    const ARCHIVE: &str = "osv/withdrawn/MAL-2099-0001.json";
    const MODULE: &str = "example.invalid/Module";
    const WHEN: &str = "2099-01-01T00:00:00Z";

    fn go(events: Value) -> Value {
        json!({
            "package": {"ecosystem":"Go", "name":MODULE, "purl":"pkg:golang/example.invalid/Module"},
            "ranges":[{"type":"SEMVER","events":events}]
        })
    }

    fn mixed() -> Value {
        json!({
            "id":"MAL-2099-0001",
            "database_specific":{
                "iocs":{"ips":["192.0.2.10"],"domains":["example.invalid"],"urls":["https://example.invalid/test"]},
                "malicious-packages-origins":[{"sha256":sha256_hex(b"indicator")}]
            },
            "affected":[
                go(json!([{"introduced":"0.2.0"}])),
                {"package":{"ecosystem":"npm","name":"example-lib","purl":"pkg:npm/example-lib"},
                 "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.0"}]}]},
                {"package":{"ecosystem":"npm","name":"example-lib"},
                 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0.0"}]}]},
                {"package":{"ecosystem":"PyPI","name":"Example_Lib"},
                 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"last_affected":"1.1"}]}]},
                {"package":{"ecosystem":"crates.io","name":"example-lib"},"versions":["0.1.0"]},
                {"package":{"ecosystem":"Unknown","name":"example-lib"},"versions":["0.1.0"]},
                {"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}
            ]
        })
    }

    // The expected stream deliberately uses the C-locale order `pkg-x/`
    // before `pkg/` rather than Path's component order.
    fn fixture_with(first: Value) -> (TempDir, Inventory) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("LICENSE"), b"fixture terms").unwrap();
        let second = json!({"id":"MAL-2099-0002","affected":[go(json!([{"introduced":"0"},{"fixed":"0.1.0"}]))]});
        let mut digest = Sha256::new();
        let mut total = 0;
        for (path, contents) in [
            (SECOND, second.to_string()),
            (FIRST, first.to_string()),
            (ARCHIVE, "not JSON".into()),
        ] {
            let full = root.join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, &contents).unwrap();
            total += contents.len();
            digest.update(path.as_bytes());
            digest.update([0]);
            digest.update(sha256_hex(contents.as_bytes()).as_bytes());
            digest.update([0]);
        }
        let statement = json!({
            "commit":"a".repeat(40), "root_tree":"b".repeat(40), "files":3, "bytes":total,
            "license_sha256":sha256_hex(b"fixture terms"), "content_sha256":format!("{:x}", digest.finalize()),
        }).to_string();
        let identity = root.join("identity.json");
        fs::write(&identity, &statement).unwrap();
        let command = Inventory {
            source: ReviewSource {
                ossf: root.to_owned(),
                identity,
                identity_sha256: sha256_hex(statement.as_bytes()),
            },
            registry_snapshots: None,
            registry_sha256: None,
            proofs: None,
            proofs_sha256: None,
            module: Some(MODULE.into()),
            version: Some("v0.0.0-20990101000000-abcdefabcdef".into()),
        };
        (dir, command)
    }

    fn fixture() -> (TempDir, Inventory) {
        fixture_with(mixed())
    }

    fn snapshot(eco: Ecosystem, name: &str, bytes: usize) -> Value {
        let key = RegistryPackageKey {
            ecosystem: eco,
            name: name.into(),
        };
        json!({
            "ecosystem":eco.to_string(), "name":name,
            "source_url":registry_metadata_url(&key, RegistryEndpoints::GoReview).unwrap().as_str(),
            "media_type":"application/json", "http_status":200, "resolution":"registry_versions",
            "response_sha256":sha256_hex(name.as_bytes()), "response_bytes":bytes,
            "versions":["1.0.0","1.1.0","1.2.0","2.0.1"]
        })
    }

    fn retain(command: &mut Inventory, commit: &str, packages: Vec<Value>) {
        let bytes = serde_json::to_vec(&json!({
            "schema_version":2, "ossf_commit":commit, "retrieved_at":WHEN, "packages":packages,
        }))
        .unwrap();
        let path = command.source.ossf.join("registry.json");
        fs::write(&path, &bytes).unwrap();
        command.registry_snapshots = Some(path);
        command.registry_sha256 = Some(sha256_hex(&bytes));
    }

    #[test]
    fn inventory_hashes_inactive_bytes_and_reviews_mixed_siblings_without_transport() {
        let (_dir, mut command) = fixture();
        let (report, complete) = command.run();
        assert!(!complete);
        assert_eq!(report["reason"], "missing_registry_snapshot");
        assert_eq!(report["inventory"]["files"], 3);
        assert_eq!(report["inventory"]["active_files"], 2);
        assert_eq!(report["projection"]["accepted"], 6);
        let counts = &report["projection"]["counts"];
        assert_eq!(counts["affected"], 8);
        assert_eq!(counts["unknown_ecosystem"], 1);
        assert_eq!(counts["git_only"], 1);
        assert_eq!(counts["mixed_go_records"], 1);
        assert_eq!(counts["direct_non_go"], 1);
        for kind in ["artifact_hashes", "ips", "domains", "urls"] {
            assert_eq!(counts[kind], 1);
        }
        assert_eq!(report["registry"]["unique_keys"], 2);
        let go = &report["go"];
        assert_eq!(go["verified"]["zero_start_closed"], 1);
        assert_eq!(go["verified"]["open_tails"], 1);
        assert_eq!(go["query_by_mal"], json!({"MAL-2099-0002":"exact_match"}));
        command.version = Some(">=0.2.0".into());
        let (selector, complete) = command.run();
        assert!(!complete);
        assert_eq!(selector["reason"], "missing_registry_snapshot");
        assert_eq!(
            selector["go"]["query_by_mal"],
            json!({"MAL-2099-0001":"unresolved", "MAL-2099-0002":"unresolved"})
        );
        command.version = Some("v0.2.0".into());
        let second = command.run().0;
        assert_eq!(second["go"]["wire_sha256"], go["wire_sha256"]);
        assert_eq!(
            second["go"]["query_by_mal"],
            json!({"MAL-2099-0001":"exact_match"})
        );
        command.module = Some("example.invalid/module".into());
        assert_eq!(command.run().0["go"]["query_by_mal"], json!({}));
        fs::write(command.source.ossf.join(ARCHIVE), b"not JSOn").unwrap();
        assert_eq!(command.run().0["reason"], "content_drift");
    }

    #[test]
    fn inventory_resolves_only_the_pinned_packed_branch_with_loose_precedence() {
        let (dir, command) = fixture();
        let git = dir.path().join(".git");
        fs::create_dir(&git).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/topic/main\n").unwrap();
        let packed = git.join("packed-refs");
        let pin = "a".repeat(40);
        let other = "d".repeat(40);
        let records = format!(
            "# pack-refs with: peeled fully-peeled sorted\n{pin} refs/heads/topic/main\n{other} refs/heads/topic/main-2\n{other} refs/tags/topic/main\n^{other}\n"
        );
        fs::write(&packed, &records).unwrap();
        let (report, complete) = command.run();
        assert!(!complete);
        assert_eq!(report["identity"]["binding"], "pinned_checkout_head");
        assert_eq!(report["reason"], "missing_registry_snapshot");
        let loose = git.join("refs/heads/topic/main");
        fs::create_dir_all(loose.parent().unwrap()).unwrap();
        fs::write(&loose, &other).unwrap();
        assert_eq!(command.run().0["reason"], "checkout_commit_drift");
        fs::write(&loose, &pin).unwrap();
        fs::write(&packed, format!("{other} refs/heads/topic/main\n")).unwrap();
        assert_eq!(command.run().0["reason"], "missing_registry_snapshot");
        fs::remove_file(&loose).unwrap();
        assert_eq!(command.run().0["reason"], "checkout_commit_drift");
        fs::write(&packed, format!("{records}{pin} refs/heads/topic/main\n")).unwrap();
        assert_eq!(command.run().0["reason"], "invalid_head");
        fs::write(&packed, format!("{pin} refs/heads/topic/main-2\n")).unwrap();
        assert_eq!(command.run().0["reason"], "invalid_head");
        fs::File::create(&packed)
            .unwrap()
            .set_len(MAX_SOURCE_PROVENANCE_BYTES as u64 + 1)
            .unwrap();
        assert_eq!(command.run().0["reason"], "invalid_head");
        #[cfg(unix)]
        {
            fs::write(&packed, records).unwrap();
            std::os::unix::fs::symlink(&packed, &loose).unwrap();
            assert_eq!(command.run().0["reason"], "invalid_head");
            fs::remove_file(loose).unwrap();
            let target = dir.path().join("refs.txt");
            fs::rename(&packed, &target).unwrap();
            std::os::unix::fs::symlink(target, packed).unwrap();
            assert_eq!(command.run().0["reason"], "invalid_head");
        }
    }

    fn registry_response(
        url: &url::Url,
        accept: &str,
        budget: Duration,
    ) -> FeedResult<RegistryResponse> {
        assert!(!budget.is_zero() && budget <= REGISTRY_REQUEST_BUDGET);
        let body: &[u8] = match url.as_str() {
            "https://registry.npmjs.org/@Scope%2Fexample-lib" => {
                assert_eq!(accept, crate::NPM_REGISTRY_MEDIA_TYPE);
                br#"{"name":"@Scope/example-lib","versions":{"1.0.0":{},"1.2.0":{},"2.0.1":{}}}"#
            }
            "https://pypi.org/pypi/example-lib/json" => {
                assert_eq!(accept, crate::PYPI_REGISTRY_MEDIA_TYPE);
                br#"{"info":{"name":"Example_Lib"},"releases":{"1.0":[],"1.1":[],"1.2":[]}}"#
            }
            _ => panic!("unexpected registry metadata endpoint"),
        };
        Ok((200, accept.to_owned(), body.to_vec()))
    }

    fn scoped_mixed() -> Value {
        let mut record = mixed();
        for i in [1, 2] {
            record["affected"][i]["package"]["name"] = "@Scope/example-lib".into();
        }
        record["affected"][1]["package"]["purl"] = "pkg:npm/%40Scope/example-lib".into();
        record
    }

    #[test]
    fn review_fetch_retains_exact_mixed_keys_for_offline_consumption_only() {
        let (dir, mut inventory) = fixture_with(scoped_mixed());
        let output = dir.path().join("review.json");
        let fetch = FetchRegistry {
            source: inventory.source,
            output,
        };
        let receipt = fetch.fetch_with(registry_response).unwrap();
        assert_eq!(receipt["release_eligible"], false);
        assert_eq!(receipt["registry"]["unique_keys"], 2);
        assert_eq!(receipt["registry"]["materialized"]["claims"], 3);
        assert_eq!(receipt["registry"]["materialized"]["matched_intervals"], 3);
        assert_eq!(receipt["registry"]["materialized"]["versions"], 5);
        assert_eq!(receipt["go"]["v1_v2_unrepresentable_claims"], 2);
        let bytes = fs::read(&fetch.output).unwrap();
        let digest = sha256_hex(&bytes);
        let saved: RegistrySnapshotDocument = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(saved.ossf_commit, "a".repeat(40));
        assert_eq!(saved.schema_version, 2);
        assert_eq!(saved.packages.len(), 2);
        assert_eq!(receipt["registry"]["snapshot"]["sha256"], digest);
        assert_eq!(receipt["registry"]["snapshot"]["bytes"], bytes.len());
        assert_eq!(
            fetch.fetch_with(|_, _, _| panic!("output exists")),
            Err("snapshot_output_unavailable")
        );
        assert_eq!(fs::read(&fetch.output).unwrap(), bytes);
        inventory.source = fetch.source;
        inventory.registry_snapshots = Some(fetch.output);
        inventory.registry_sha256 = Some(digest);
        let (offline, complete) = inventory.run();
        assert!(!complete);
        assert_eq!(offline["network"], false);
        assert_eq!(offline["reason"], "missing_trial_proofs");
        assert_eq!(receipt["registry"], offline["registry"]);
        assert_eq!(receipt["projection"], offline["projection"]);
        assert_eq!(receipt["go"]["wire_sha256"], offline["go"]["wire_sha256"]);
        let legacy = dir.path().join("legacy.json");
        let refusal =
            crate::fetch_registry_snapshots(dir.path(), &saved.ossf_commit, &legacy).unwrap_err();
        assert!(refusal.contains("not safely representable in signed ThreatDB v1/v2"));
        assert!(!legacy.exists());
    }

    #[test]
    fn review_fetch_rejects_drift_and_unsafe_or_unsupported_keys_before_transport() {
        let (dir, inventory) = fixture();
        let mut fetch = FetchRegistry {
            source: inventory.source,
            output: dir.path().join("review.json"),
        };
        let never = |_: &url::Url, _: &str, _: Duration| -> FeedResult<RegistryResponse> {
            panic!("unexpected transport")
        };
        let original = std::mem::replace(&mut fetch.source.identity_sha256, "f".repeat(64));
        assert_eq!(fetch.fetch_with(never), Err("digest_mismatch"));
        fetch.source.identity_sha256 = original;
        fs::write(dir.path().join(ARCHIVE), b"not JSOn").unwrap();
        assert_eq!(fetch.fetch_with(never), Err("content_drift"));
        assert!(!fetch.output.exists());
        for (ecosystem, name, reason) in [
            ("npm", "..", "unsupported_registry_key"),
            ("npm", "@scope/../extra", "unsupported_registry_key"),
            ("npm", "pkg%2fother", "unsupported_registry_key"),
            ("npm", "https://example.invalid", "unsupported_registry_key"),
            ("PyPI", "pkg?extra", "unsupported_registry_key"),
            ("crates.io", "example", "unsupported_non_go_interval"),
        ] {
            let mut input = mixed();
            input["affected"][3]["package"] = json!({"ecosystem":ecosystem, "name":name});
            input["affected"][3]["ranges"][0]["events"] =
                json!([{"introduced":"1.0.0"},{"last_affected":"1.1.0"}]);
            let (dir, inventory) = fixture_with(input);
            let fetch = FetchRegistry {
                source: inventory.source,
                output: dir.path().join("review.json"),
            };
            assert_eq!(fetch.fetch_with(never), Err(reason));
            assert!(!fetch.output.exists());
        }
    }

    #[test]
    fn review_fetch_never_retains_failed_materialization_or_inflight_drift() {
        let (dir, inventory) = fixture_with(scoped_mixed());
        let fetch = FetchRegistry {
            source: inventory.source,
            output: dir.path().join("review.json"),
        };
        for (body, reason) in [
            (
                r#"{"name":"other","versions":{"1.0.0":{}}}"#,
                "registry_fetch_failed",
            ),
            (
                r#"{"name":"@Scope/example-lib","versions":{"2.1.0":{}}}"#,
                "registry_projection_failed",
            ),
        ] {
            let result = fetch.fetch_with(|url, accept, budget| {
                if url.host_str() == Some("registry.npmjs.org") {
                    return Ok((200, accept.into(), body.as_bytes().to_vec()));
                }
                registry_response(url, accept, budget)
            });
            assert_eq!(result, Err(reason));
            assert!(!fetch.output.exists());
        }
        let result = fetch.fetch_with(|url, accept, budget| {
            if url.host_str() == Some("registry.npmjs.org") {
                fs::write(dir.path().join(ARCHIVE), b"drift").unwrap();
            }
            registry_response(url, accept, budget)
        });
        assert_eq!(result, Err("input_drift"));
        assert!(!fetch.output.exists());
    }

    #[test]
    fn review_fetch_cannot_clobber_an_output_created_during_requests() {
        let (dir, inventory) = fixture_with(scoped_mixed());
        let fetch = FetchRegistry {
            source: inventory.source,
            output: dir.path().join("review.json"),
        };
        let result = fetch.fetch_with(|url, accept, budget| {
            if url.host_str() == Some("registry.npmjs.org") {
                fs::write(&fetch.output, b"independent output").unwrap();
            }
            registry_response(url, accept, budget)
        });
        assert_eq!(result, Err("snapshot_retention_failed"));
        assert_eq!(fs::read(fetch.output).unwrap(), b"independent output");
    }

    #[test]
    fn review_snapshot_limits_the_serialized_stream_independently_of_response_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let document = RegistrySnapshotDocument {
            schema_version: REGISTRY_SNAPSHOT_SCHEMA_VERSION,
            ossf_commit: "a".repeat(40),
            retrieved_at: WHEN.into(),
            packages: vec![
                serde_json::from_value(snapshot(Ecosystem::PyPI, "example-lib", 64)).unwrap(),
            ],
        };
        let bytes = serde_json::to_vec(&document).unwrap();
        assert_eq!(
            stage_snapshot(dir.path(), &document, bytes.len() - 1).unwrap_err(),
            "snapshot_write_or_size_cap"
        );
        let (file, digest) = stage_snapshot(dir.path(), &document, bytes.len()).unwrap();
        assert_eq!(digest, sha256_hex(&bytes));
        assert_eq!(fs::read(file.path()).unwrap(), bytes);
    }

    #[test]
    fn inventory_rejects_evaluated_go_constraints() {
        let intersection = PackageThreatAssessment::ConstraintIntersectsAffected {
            summary: tirith_core::threatdb::ThreatMatchSummary {
                ecosystem: Ecosystem::Go.to_string(),
                name: MODULE.into(),
                source_id: "ossf_go_review".into(),
                source_label: "MAL-2099-0001".into(),
                confidence: Confidence::Confirmed,
                reference_url: None,
                all_versions_malicious: false,
            },
            affected_versions: vec!["v0.2.0".into()],
        };
        for assessment in [
            intersection,
            PackageThreatAssessment::ConstraintExcludesAffected,
        ] {
            assert_eq!(
                query_kind(&assessment),
                Err("unexpected_go_constraint_assessment")
            );
        }
    }

    #[test]
    fn inventory_rejects_drift_links_duplicate_ids_and_caps() {
        let (_dir, mut command) = fixture();
        let pin = command.source.identity_sha256.clone();
        command.source.identity_sha256 = "e".repeat(64);
        assert_eq!(command.run().0["reason"], "digest_mismatch");
        command.source.identity_sha256 = pin;
        fs::write(command.source.ossf.join("LICENSE"), b"different terms").unwrap();
        assert_eq!(command.run().0["reason"], "license_drift");
        fs::write(command.source.ossf.join("LICENSE"), b"fixture terms").unwrap();
        let git = command.source.ossf.join(".git");
        fs::create_dir(&git).unwrap();
        fs::write(git.join("HEAD"), "d".repeat(40)).unwrap();
        assert_eq!(command.run().0["reason"], "checkout_commit_drift");
        fs::write(git.join("HEAD"), "a".repeat(40)).unwrap();
        let mut identity: Value =
            serde_json::from_slice(&fs::read(&command.source.identity).unwrap()).unwrap();
        identity["files"] = (MAX_FILES + 1).into();
        let invalid: Identity = serde_json::from_value(identity.clone()).unwrap();
        assert_eq!(invalid.validate(OSSF), Err("file_cap"));
        identity["files"] = 3.into();
        identity["bytes"] = (MAX_BYTES + 1).into();
        let invalid: Identity = serde_json::from_value(identity).unwrap();
        assert_eq!(invalid.validate(OSSF), Err("byte_cap"));
        let expired = Clock(Instant::now(), Duration::ZERO);
        assert_eq!(
            walk(&command.source.ossf, &expired, |_, _| Ok(())).err(),
            Some("elapsed_cap")
        );
        let duplicate = "osv/malicious/pkg-x/MAL-2099-0001.json";
        fs::copy(
            command.source.ossf.join(FIRST),
            command.source.ossf.join(duplicate),
        )
        .unwrap();
        assert_eq!(command.run().0["reason"], "inventory_count_drift");
        let mut digest = Sha256::new();
        let mut total = 0;
        for path in [duplicate, SECOND, FIRST, ARCHIVE] {
            let bytes = fs::read(command.source.ossf.join(path)).unwrap();
            hash_source_file(&mut digest, path, &bytes);
            total += bytes.len();
        }
        let mut identity: Value =
            serde_json::from_slice(&fs::read(&command.source.identity).unwrap()).unwrap();
        identity["files"] = 4.into();
        identity["bytes"] = total.into();
        identity["content_sha256"] = format!("{:x}", digest.finalize()).into();
        let bytes = serde_json::to_vec(&identity).unwrap();
        fs::write(&command.source.identity, &bytes).unwrap();
        command.source.identity_sha256 = sha256_hex(&bytes);
        assert_eq!(command.run().0["reason"], "duplicate_mal_id");
        fs::File::create(command.source.ossf.join(ARCHIVE))
            .unwrap()
            .set_len(MAX_FILE as u64 + 1)
            .unwrap();
        assert_eq!(command.run().0["reason"], "per_file_cap");
        #[cfg(unix)]
        {
            let archive = command.source.ossf.join(ARCHIVE);
            fs::remove_file(&archive).unwrap();
            std::os::unix::fs::symlink(command.source.ossf.join(FIRST), &archive).unwrap();
            assert_eq!(command.run().0["reason"], "non_regular");
            fs::remove_file(&archive).unwrap();
            fs::hard_link(command.source.ossf.join(FIRST), &archive).unwrap();
            assert_eq!(command.run().0["reason"], "linked_input");
        }
    }

    #[test]
    fn inventory_malformed_sibling_is_not_hidden_by_other_scopes() {
        let source = sha256_hex(b"source");
        for invalid in [
            json!([{"introduced":"0","fixed":null}]),
            json!([{"introduced":"1.2.3"},{"limit":"1.2.3"}]),
            json!([{"introduced":"0"},{"last_affected":"v01.0.0"}]),
            json!([{"introduced":"0"},{"fixed":"1.2.3"},{"introduced":"1.1.0"}]),
        ] {
            let mut record = mixed();
            record["affected"][0]["versions"] = json!(["v1.0.0"]);
            record["affected"][0]["ranges"] = json!([
                {"type":"SEMVER","events":[{"introduced":"0"}]},
                {"type":"SEMVER","events":invalid}
            ]);
            let mut go = Batches::new(&source, None, VersionIntent::Unspecified);
            assert_eq!(
                Projection::default().record(
                    "MAL-2099-0001.json",
                    record.to_string().as_bytes(),
                    &mut go
                ),
                Err("invalid_go_scope_or_interval")
            );
        }
        let mut record = mixed();
        record["affected"][0]["package"]["purl"] = "pkg:golang/example.invalid/module".into();
        let mut go = Batches::new(&source, None, VersionIntent::Unspecified);
        assert_eq!(
            Projection::default().record(
                "MAL-2099-0001.json",
                record.to_string().as_bytes(),
                &mut go
            ),
            Err("invalid_go_scope_or_interval")
        );
    }

    #[test]
    fn deterministic_bounded_batches_preserve_disjoint_advisories() {
        let source = sha256_hex(b"batch fixture");
        let mut batches = Batches::new(
            &source,
            Some(MODULE),
            VersionIntent::from_go_version("v1.0.0"),
        );
        for n in 0..=BATCH_CLAIMS {
            batches
                .push(Claim {
                    module: MODULE.into(),
                    id: format!("MAL-2099-{n:04}"),
                    whole: false,
                    versions: vec![format!("v{}.0.0", n + 1)],
                    intervals: Vec::new(),
                })
                .unwrap();
        }
        batches.flush().unwrap();
        assert_eq!(batches.batches, 2);
        assert_eq!(batches.reopened.exact_versions, BATCH_CLAIMS + 1);
        assert_eq!(
            batches.hits,
            BTreeMap::from([("MAL-2099-0000".into(), "exact_match")])
        );
        assert_eq!(
            batches.push(Claim {
                module: MODULE.into(),
                id: "MAL-2099-9999".into(),
                whole: false,
                versions: vec!["v1.0.0".into(); BATCH_ITEMS + 1],
                intervals: Vec::new(),
            }),
            Err("go_claim_item_cap")
        );
    }

    #[test]
    fn retained_snapshot_requires_commit_digest_and_exact_key_consumption() {
        let (_dir, mut command) = fixture();
        let commit = "a".repeat(40);
        let npm = snapshot(Ecosystem::Npm, "example-lib", 256);
        let pypi = snapshot(Ecosystem::PyPI, "example-lib", 512);
        retain(
            &mut command,
            &"b".repeat(40),
            vec![npm.clone(), pypi.clone()],
        );
        assert_eq!(command.run().0["reason"], "registry_commit_drift");
        retain(&mut command, &commit, vec![npm.clone(), npm.clone()]);
        assert_eq!(command.run().0["reason"], "invalid_snapshot_or_key_count");
        retain(
            &mut command,
            &commit,
            vec![npm.clone(), snapshot(Ecosystem::Npm, "unrequested", 64)],
        );
        assert_eq!(command.run().0["reason"], "registry_key_missing");
        retain(&mut command, &commit, vec![npm, pypi]);
        let (report, complete) = command.run();
        assert!(!complete);
        assert_eq!(report["reason"], "missing_trial_proofs");
        assert_eq!(report["registry"]["status"], "consumed");
        assert_eq!(report["registry"]["response_bytes"], 768);
        assert_eq!(report["registry"]["materialized"]["claims"], 3);
        assert_eq!(report["registry"]["materialized"]["intervals"], 3);
        assert_eq!(report["registry"]["materialized"]["matched_intervals"], 3);
        command.registry_sha256 = Some("f".repeat(64));
        assert_eq!(command.run().0["reason"], "digest_mismatch");
    }

    #[test]
    fn tiny_registry_document_cannot_hide_nine_full_responses() {
        let (_dir, mut command) = fixture();
        let commit = "a".repeat(40);
        for count in [8, 9] {
            let packages = (0..count)
                .map(|i| {
                    snapshot(
                        Ecosystem::Npm,
                        &format!("example-{i}"),
                        MAX_REGISTRY_RESPONSE_BYTES,
                    )
                })
                .collect();
            retain(&mut command, &commit, packages);
            let path = command.registry_snapshots.as_ref().unwrap();
            let binding = SourceTransactionBinding {
                provenance_sha256: command.source.identity_sha256.clone(),
                registry_snapshot_sha256: command.registry_sha256.clone().unwrap(),
                ossf_commit: commit.clone(),
                registry_retrieved_at: WHEN.into(),
                registry_packages: count,
            };
            assert!(fs::metadata(path).unwrap().len() < 8192);
            let result = RegistrySnapshotStore::load(path, &binding);
            if count == 8 {
                assert_eq!(result.unwrap().packages.len(), 8);
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    "registry responses exceed aggregate byte cap"
                );
            }
        }
    }

    fn candidate_proof(label: &str) -> Value {
        let mut immutable = json!({});
        for source in [OSSF, DD, TYPOS] {
            let changed = source == label || label == "combined";
            immutable[source] = json!({
                "commit":if changed { "b".repeat(40) } else { "a".repeat(40) },
                "root_tree":if changed { "d".repeat(40) } else { "c".repeat(40) },
                "bytes":8192, "files":if source == OSSF { 120 } else if source == DD { 2 } else { 1 },
                "license_sha256":sha256_hex(b"fixture terms"), "content_sha256":sha256_hex(source.as_bytes()),
                "commit_timestamp":WHEN, "pin_selected_at":WHEN,
            });
            if source == TYPOS {
                immutable[source]["rows"] = 110.into();
            }
        }
        let mut rolling = json!({});
        for key in [REGISTRY, FEODO, CISA] {
            rolling[key] =
                json!({"bytes":128,"sha256":sha256_hex(key.as_bytes()),"retrieved_at":WHEN});
        }
        rolling[REGISTRY]["packages"] = 2.into();
        rolling[REGISTRY]["sha256"] =
            sha256_hex(immutable[OSSF]["commit"].as_str().unwrap().as_bytes()).into();
        let mut counts = json!({});
        for key in [OSSF, DD, TYPOS, FEODO, CISA, POPULAR] {
            counts[key] = json!({"accepted":110,"rejected":0});
        }
        json!({
            "schema_version":1, "trial":label, "status":"passed", "phase":"complete",
            "pins_sha256":sha256_hex(label.as_bytes()), "compiler_version":env!("CARGO_PKG_VERSION"),
            "compiler_metadata_sha256":sha256_hex(b"compile"), "source_transaction_sha256":sha256_hex(&serde_json::to_vec(&immutable).unwrap()),
            "test_database":{
                "format":1, "sequence":if label == "baseline" {1} else {2}, "bytes":8192,
                "signer_sha256":sha256_hex(b"fixture key"), "sha256":sha256_hex(b"test data"),
                "packages":200,"hostnames":20,"ips":110,"typosquats":110,"popular":110
            },
            "retrieved_at":WHEN, "parsed_at":WHEN, "immutable":immutable, "rolling":rolling, "counts":counts,
            "parser_details":{
                (OSSF):{"input_records":110,"withdrawn":0,"non_malicious":0,"unknown_ecosystem":0},
                (DD):{"files_read":2},
                (TYPOS):{"unsupported_ecosystem":0,"pseudo_package":0,"withheld_by_review":0,"deduplicated":0}
            }
        })
    }

    #[test]
    fn trial_proofs_require_exact_recombination_rolling_times_and_loss_controls() {
        let mut proofs = ["baseline", "combined", DD, TYPOS, OSSF].map(|label| {
            let proof: Proof = serde_json::from_value(candidate_proof(label)).unwrap();
            proof.validate(label).unwrap();
            proof
        });
        let candidate = candidate_proof(OSSF);
        let identity = serde_json::from_value(candidate["immutable"][OSSF].clone()).unwrap();
        let rolling = serde_json::from_value(candidate["rolling"][REGISTRY].clone()).unwrap();
        let counts = Counts {
            records: 110,
            direct_non_go: 108,
            ..Counts::default()
        };
        let go = GoCounts {
            claims: 2,
            ..GoCounts::default()
        };
        let compare = |proofs: &[Proof]| compare_proofs(proofs, &identity, &rolling, &counts, &go);
        assert_eq!(compare(&proofs).unwrap()["candidate_accepted"], 110);
        assert_eq!(compare(&proofs[..4]), Err("missing_trial_proof"));
        proofs[1].immutable.get_mut(DD).unwrap().commit = "f".repeat(40);
        assert_eq!(compare(&proofs), Err("recombination_or_license_drift"));
        proofs[1].immutable.get_mut(DD).unwrap().commit = "b".repeat(40);
        proofs[0].counts.get_mut(CISA).unwrap().accepted = 221;
        assert_eq!(compare(&proofs), Err("baseline_source_loss"));
        proofs[0].counts.get_mut(CISA).unwrap().accepted = 110;
        let digest = proofs[4].rolling[REGISTRY].sha256.clone();
        proofs[0].rolling.get_mut(REGISTRY).unwrap().sha256 = digest;
        assert_eq!(compare(&proofs), Err("reused_or_inconsistent_proof"));
        proofs[0].rolling.get_mut(REGISTRY).unwrap().sha256 = sha256_hex(b"other commit");
        proofs[1].test_database.hostnames = 9;
        assert_eq!(compare(&proofs), Err("baseline_section_loss"));
        proofs[1].rolling.get_mut(FEODO).unwrap().retrieved_at = "2099-01-01T00:00:01Z".into();
        assert_eq!(proofs[1].validate("combined"), Err("invalid_rolling_proof"));
    }
}
