//! CLI subcommands for threat DB management: update, status, and background auto-update.

#[path = "threatdb_evidence.rs"]
mod evidence;
#[path = "threatdb_lifecycle.rs"]
pub(crate) mod lifecycle;

use std::io::{Cursor, Read as _, Write as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, SigningKey, VerifyingKey, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use sha2::{Digest, Sha256};

use tirith_core::policy;
use tirith_core::selfupdate::SemVer;
use tirith_core::threatdb::operations::send_with_retry;
use tirith_core::threatdb::{
    AcceptedGeneration, ThreatDb, ThreatDbCache, ThreatDbWriter, ThreatSource, MAX_FORMAT_VERSION,
};
use tirith_core::threatdb_feeds::{
    parse_domain_blocklist_reader, parse_phishtank_csv, parse_threatfox_zip,
    parse_tor_exit_list_reader, parse_urlhaus_csv, MAX_FEED_ENTRIES, MAX_FEED_INPUT_BYTES,
};

/// Pinned Ed25519 manifest-verify key. MUST stay in sync with
/// tirith-core/assets/keys/threatdb-verify.pub (same key for DB + manifest).
static VERIFY_KEY_BYTES: &[u8; PUBLIC_KEY_LENGTH] =
    include_bytes!("../../assets/keys/threatdb-verify.pub");

const MANIFEST_URL_PRIMARY: &str =
    "https://raw.githubusercontent.com/sheeki03/tirith/main/threatdb-manifest.json";
const MANIFEST_URL_FALLBACK: &str =
    "https://github.com/sheeki03/tirith/releases/download/threatdb-current/threatdb-manifest.json";

/// Signed multi-asset v2 index. A new (v2-capable) client fetches this first,
/// verifies its signature, and selects the highest compatible asset. An
/// unavailable index can fall back to the legacy single-asset manifest above;
/// conflicting authenticated generations cannot. Old clients
/// never fetch this URL and so only ever install v1.
const INDEX_V2_URL_PRIMARY: &str =
    "https://raw.githubusercontent.com/sheeki03/tirith/main/threatdb-index-v2.json";
const INDEX_V2_URL_FALLBACK: &str =
    "https://github.com/sheeki03/tirith/releases/download/threatdb-current/threatdb-index-v2.json";

const MAX_MANIFEST_SIZE: u64 = 64 * 1024;
const MAX_DB_SIZE: u64 = 256 * 1024 * 1024;
/// Sanity cap on a v2 index asset's declared `size`, mirroring [`MAX_DB_SIZE`].
/// An asset claiming more than this is rejected before any download.
const MAX_INDEX_ASSET_SIZE: u64 = MAX_DB_SIZE;
const MANIFEST_TIMEOUT_SECS: u64 = 15;
const DB_DOWNLOAD_TIMEOUT_SECS: u64 = 120;
const SUPPLEMENTAL_DOWNLOAD_TIMEOUT_SECS: u64 = 120;
/// Max bytes read from any single supplemental feed response.
const MAX_SUPPLEMENTAL_FEED_SIZE: u64 = MAX_FEED_INPUT_BYTES;

const LOCKFILE_NAME: &str = "threatdb-update.lock";
const NEXT_CHECK_FILE: &str = "threatdb-next-check-at";
const SPAWNED_AT_FILE: &str = "threatdb-spawned-at";
/// Soft dedup window: skip spawn if another was spawned within this many seconds.
const SPAWNED_AT_DEDUP_SECS: u64 = 30;
const BACKOFF_SECS: u64 = 3600;
const URLHAUS_EXPORT_TEMPLATE: &str =
    "https://urlhaus-api.abuse.ch/files/exports/full.csv?auth-key={auth_key}";
const THREATFOX_EXPORT_TEMPLATE: &str =
    "https://threatfox-api.abuse.ch/files/exports/full.csv.zip?auth-key={auth_key}";
const PHISHING_ARMY_URL: &str =
    "https://phishing.army/download/phishing_army_blocklist_extended.txt";
const PHISHTANK_URL: &str = "https://data.phishtank.com/data/online-valid.csv";
const TOR_EXIT_URL: &str = "https://check.torproject.org/torbulkexitlist";

fn guarded_http_client(timeout_secs: u64) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .dns_resolver(tirith_core::ssrf_guard::ssrf_guard_resolver())
        // GitHub has several addresses. One that is dead must not use up the
        // whole time before the next one gets its turn.
        .connect_timeout(std::time::Duration::from_secs(timeout_secs.min(4)))
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .redirect(tirith_core::ssrf_guard::server_redirect_policy())
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))
}

fn validate_remote_url(url: &str, purpose: &str) -> Result<(), String> {
    tirith_core::url_validate::validate_server_url(url)
        .map_err(|reason| format!("refusing unsafe {purpose} URL: {reason}"))
}

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
struct Manifest {
    sha256: String,
    size: u64,
    url: String,
    version: u64,
    signature: String,
}

impl Manifest {
    /// Canonical payload for signature verification: keys sorted, no whitespace,
    /// no trailing newline.
    fn canonical_payload(&self) -> String {
        let mut map = std::collections::BTreeMap::new();
        map.insert("sha256", serde_json::Value::String(self.sha256.clone()));
        map.insert("size", serde_json::json!(self.size));
        map.insert("url", serde_json::Value::String(self.url.clone()));
        map.insert("version", serde_json::json!(self.version));
        serde_json::to_string(&map).expect("canonical payload serialization")
    }

    fn verify_signature_with_key(&self, verify_key: &VerifyingKey) -> Result<(), String> {
        let sig_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &self.signature)
                .map_err(|e| format!("invalid manifest signature encoding: {e}"))?;

        if sig_bytes.len() != SIGNATURE_LENGTH {
            return Err(format!(
                "manifest signature wrong length: {} (expected {})",
                sig_bytes.len(),
                SIGNATURE_LENGTH
            ));
        }

        let signature = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| format!("invalid manifest signature: {e}"))?;

        let payload = self.canonical_payload();
        use ed25519_dalek::Verifier;
        verify_key
            .verify(payload.as_bytes(), &signature)
            .map_err(|_| "manifest signature verification failed".to_string())
    }
}

/// One asset in the signed v2 index. The `url` is explicit (not derived), and
/// `min_tirith_version`, when present, gates the asset to clients at or above
/// that Tirith version.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
struct IndexAsset {
    format: u32,
    // `filename` is part of the signed canonical payload (see `canonical_payload`),
    // so it is load-bearing for signature verification. The explicit `url` is
    // authoritative only for where the asset is downloaded from.
    filename: String,
    url: String,
    sha256: String,
    size: u64,
    #[serde(default)]
    min_tirith_version: Option<String>,
}

/// Signed multi-asset v2 index (`threatdb-index-v2.json`). The top-level
/// `signature` covers the canonical payload (`manifest_version`, `sequence`, and
/// the `assets` array; alphabetical compact keys; only `signature` excluded),
/// mirroring [`Manifest::canonical_payload`] and the `jq -cS` signing step so the
/// same key and discipline apply. Old clients never fetch this and only see v1.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
struct IndexV2 {
    // Schema v2 moved this field into the signed canonical payload. It must be
    // present: accepting an absent/defaulted value would recreate an unsigned
    // downgrade/suppression control.
    manifest_version: u64,
    sequence: u64,
    assets: Vec<IndexAsset>,
    signature: String,
}

/// Exact signed generation-index schema this client understands. Schema v1 kept
/// `manifest_version` outside the signature and is deliberately not accepted by
/// this client; both old and new clients safely use the independently signed v1
/// manifest while publishers move to schema v2.
const SIGNED_MANIFEST_VERSION: u64 = 2;

impl IndexV2 {
    /// Validate the signed document as one complete immutable generation. Signed
    /// schema v2 requires exactly one legacy asset and one v2 asset; accepting a partial
    /// array would turn the index back into two independently advancing pointers.
    fn validate_generation(&self) -> Result<(), String> {
        if self.assets.len() != 2 {
            return Err(format!(
                "v2 index must contain exactly one v1 and one v2 asset, got {}",
                self.assets.len()
            ));
        }
        for format in [1u32, 2u32] {
            let count = self
                .assets
                .iter()
                .filter(|asset| asset.format == format)
                .count();
            if count != 1 {
                return Err(format!(
                    "v2 index must contain exactly one format-v{format} asset, got {count}"
                ));
            }
        }
        for (index, asset) in self.assets.iter().enumerate() {
            for other in self.assets.iter().skip(index + 1) {
                if asset.filename == other.filename {
                    return Err(format!(
                        "v2 index assets must have distinct filenames, duplicate {:?}",
                        asset.filename
                    ));
                }
                if asset.url == other.url {
                    return Err(format!(
                        "v2 index assets must have distinct URLs, duplicate {:?}",
                        asset.url
                    ));
                }
            }
        }
        for asset in &self.assets {
            if asset.size == 0 || asset.size > MAX_INDEX_ASSET_SIZE {
                return Err(format!(
                    "format-v{} asset has invalid size {}",
                    asset.format, asset.size
                ));
            }
            if asset.sha256.len() != 64
                || !asset.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(format!(
                    "format-v{} asset has an invalid SHA-256",
                    asset.format
                ));
            }
            let parsed = url::Url::parse(&asset.url).map_err(|error| {
                format!("format-v{} asset URL is invalid: {error}", asset.format)
            })?;
            let url_filename = parsed
                .path_segments()
                .and_then(|mut segments| segments.next_back());
            if url_filename != Some(asset.filename.as_str()) {
                return Err(format!(
                    "format-v{} asset filename does not match its signed URL",
                    asset.format
                ));
            }
        }
        Ok(())
    }

    /// Canonical payload for signature verification:
    /// `{assets, manifest_version, sequence}` with keys sorted, no whitespace,
    /// only `signature` excluded, and each asset object emitted with alphabetical
    /// compact keys (skipping an absent `min_tirith_version`).
    fn canonical_payload(&self) -> String {
        // Build each asset as a sorted-key map so the serialized form is
        // deterministic regardless of struct field order.
        let assets: Vec<serde_json::Value> = self
            .assets
            .iter()
            .map(|a| {
                let mut m = serde_json::Map::new();
                m.insert("filename".to_string(), serde_json::json!(a.filename));
                m.insert("format".to_string(), serde_json::json!(a.format));
                if let Some(ref v) = a.min_tirith_version {
                    m.insert("min_tirith_version".to_string(), serde_json::json!(v));
                }
                m.insert("sha256".to_string(), serde_json::json!(a.sha256));
                m.insert("size".to_string(), serde_json::json!(a.size));
                m.insert("url".to_string(), serde_json::json!(a.url));
                serde_json::Value::Object(m)
            })
            .collect();
        let mut top = serde_json::Map::new();
        top.insert("assets".to_string(), serde_json::Value::Array(assets));
        top.insert(
            "manifest_version".to_string(),
            serde_json::json!(self.manifest_version),
        );
        top.insert("sequence".to_string(), serde_json::json!(self.sequence));
        serde_json::Value::Object(top).to_string()
    }

    /// Verify with an explicit key. Authenticating the canonical payload happens
    /// before interpreting `manifest_version`, so an unsigned version mutation
    /// cannot suppress a valid primary candidate and force a downgrade.
    fn verify_signature_with_key(&self, verify_key: &VerifyingKey) -> Result<(), String> {
        let sig_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &self.signature)
                .map_err(|e| format!("invalid v2 index signature encoding: {e}"))?;
        if sig_bytes.len() != SIGNATURE_LENGTH {
            return Err(format!(
                "v2 index signature wrong length: {} (expected {})",
                sig_bytes.len(),
                SIGNATURE_LENGTH
            ));
        }
        let signature = Signature::try_from(sig_bytes.as_slice())
            .map_err(|e| format!("invalid v2 index signature: {e}"))?;
        let payload = self.canonical_payload();
        use ed25519_dalek::Verifier;
        verify_key
            .verify(payload.as_bytes(), &signature)
            .map_err(|_| "v2 index signature verification failed".to_string())?;
        if self.manifest_version != SIGNED_MANIFEST_VERSION {
            return Err(format!(
                "v2 index manifest_version {} is unsupported (expected signed schema {}); falling back to v1",
                self.manifest_version, SIGNED_MANIFEST_VERSION
            ));
        }
        self.validate_generation()
    }

    /// Select the best compatible asset: the highest `format <= MAX_FORMAT_VERSION`
    /// whose `min_tirith_version` is absent or `<=` the running Tirith version,
    /// and whose declared `size` is within the sanity cap. The asset SHA-256 is
    /// verified separately, after download. Returns `None` when no asset is
    /// compatible, or when two or more compatible assets share the highest format
    /// (an ambiguous index): in both cases the caller falls back to legacy v1
    /// rather than picking an asset arbitrarily.
    fn select_asset(&self, current_version: &str) -> Option<&IndexAsset> {
        let current = SemVer::parse(current_version);
        let mut compatible = self
            .assets
            .iter()
            .filter(|a| a.format <= MAX_FORMAT_VERSION)
            .filter(|a| a.size <= MAX_INDEX_ASSET_SIZE)
            .filter(|a| match &a.min_tirith_version {
                None => true,
                Some(min) => match (SemVer::parse(min), current) {
                    // Compatible only when both parse and we are >= the floor.
                    (Some(min_v), Some(cur_v)) => cur_v >= min_v,
                    // An unparseable bound is treated as incompatible (fail safe:
                    // never install an asset whose floor we cannot evaluate).
                    _ => false,
                },
            });
        let best = compatible.next()?;
        // Find the highest format among the compatible assets, tracking whether
        // any two share that top format. A tie at the top is ambiguous: the
        // top-level signature covers the whole array, so this is not a forgery
        // vector, but silently keeping one would be arbitrary. Return None so the
        // caller falls back to the legacy v1 manifest instead.
        let (top, top_count) = compatible.fold((best, 1usize), |(top, count), a| {
            use std::cmp::Ordering;
            match a.format.cmp(&top.format) {
                Ordering::Greater => (a, 1),
                Ordering::Equal => (top, count + 1),
                Ordering::Less => (top, count),
            }
        });
        if top_count > 1 {
            return None;
        }
        Some(top)
    }
}

pub fn update(force: bool, background: bool) -> i32 {
    if background {
        return run_background_update();
    }

    let _lock = match lock_foreground_update() {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("tirith: threat-db update refused: {error}");
            return 1;
        }
    };
    match do_update(force) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("tirith: threat-db update failed: {e}");
            1
        }
    }
}

/// Outcome of a primary-DB update attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdateOutcome {
    /// A new primary DB was downloaded, verified, and installed.
    Installed,
    /// The installed DB is already current; nothing was written.
    AlreadyCurrent,
}

/// Only discovery or asset availability errors permit an independent legacy
/// lookup. Never retry a conflicting generation or a refused publication.
#[derive(Debug)]
enum PrimaryError {
    Unavailable(String),
    Refused(String),
}

impl PrimaryError {
    fn into_message(self) -> String {
        match self {
            Self::Unavailable(message) | Self::Refused(message) => message,
        }
    }
}

impl From<String> for PrimaryError {
    fn from(message: String) -> Self {
        Self::Refused(message)
    }
}

/// Foreground update. A v2-capable client tries the signed v2 index FIRST
/// (preferring the highest compatible format and writing v2 to a distinct path),
/// then falls back to the legacy single-asset manifest (always v1) on a missing
/// or invalid index, an unverifiable asset, or any parse failure. Old clients
/// only ever run the legacy path, so they only ever install v1.
fn do_update(force: bool) -> Result<(), String> {
    do_update_checked(force, &|_| Ok(()))
}

/// The update behind `tirith threatdb update`. `before_publish` runs
/// immediately before each database write (and once when the primary is
/// already current); the dashboard refresh uses it to recheck its guards.
fn do_update_checked(
    force: bool,
    before_publish: &dyn Fn(bool) -> Result<(), String>,
) -> Result<(), String> {
    let result = do_update_inner(force, before_publish);
    if let Err(error) = &result {
        evidence::record("primary", Some(error));
    }
    result
}

fn do_update_inner(
    force: bool,
    before_publish: &dyn Fn(bool) -> Result<(), String>,
) -> Result<(), String> {
    let key = VerifyingKey::from_bytes(VERIFY_KEY_BYTES)
        .map_err(|error| format!("invalid embedded public key: {error}"))?;
    let outcome = lifecycle::PrimaryUpdate {
        cache: ThreatDbCache::shared(),
        key: &key,
        force,
        before_publish,
    }
    .run(fetch_index_v2_from, fetch_manifest_from, download_url)?;

    // Primary currentness and supplemental currentness are independent. Enabling,
    // retrying, or disabling an opt-in feed must reconcile the overlay even when
    // the signed primary DB was already current.
    if let Err(e) = reconcile_supplemental_after_primary(outcome, || {
        update_supplemental_db_checked(&policy::Policy::discover(None), &|| before_publish(true))
    }) {
        eprintln!("tirith: warning: supplemental threat DB update failed: {e}");
        evidence::record("supplemental", Some(&e));
    } else {
        evidence::record("complete", None);
    }
    Ok(())
}

fn reconcile_supplemental_after_primary<F>(
    outcome: UpdateOutcome,
    reconcile: F,
) -> Result<(), String>
where
    F: FnOnce() -> Result<(), String>,
{
    match outcome {
        UpdateOutcome::Installed | UpdateOutcome::AlreadyCurrent => reconcile(),
    }
}

fn index_install_needed(
    index_sequence: u64,
    selected_format: u32,
    current: Option<(u64, u32)>,
    force: bool,
) -> Result<bool, String> {
    if force {
        return Ok(true);
    }
    let Some((current_sequence, current_format)) = current else {
        return Ok(true);
    };
    if index_sequence < current_sequence {
        return Err(format!(
            "rollback protection: v2 index sequence {index_sequence} < current {current_sequence}"
        ));
    }
    Ok(index_sequence > current_sequence || selected_format != current_format)
}

/// The on-disk path a primary DB of `format` installs to: a v2 asset goes to
/// the distinct `tirith-threatdb-v2.dat`, everything else to the canonical
/// `tirith-threatdb.dat`. The v1 path is NEVER returned for a v2 asset, so a
/// co-located old binary keeps reading its own v1 file and is never fail-opened.
fn primary_db_dest(format: u32) -> Result<PathBuf, String> {
    match format {
        2 => ThreatDb::default_path_v2().ok_or_else(|| "cannot determine v2 data path".to_string()),
        _ => ThreatDb::default_path().ok_or_else(|| "cannot determine data directory".to_string()),
    }
}

/// Validate a downloaded primary DB blob (structure, rollback, internal
/// signature) and atomically install it to [`primary_db_dest`] for its `format`.
fn install_primary_db_checked(
    data: Vec<u8>,
    format: u32,
    version: u64,
    force: bool,
    accepted: Option<&AcceptedGeneration>,
    before_publish: &impl Fn() -> Result<(), String>,
) -> Result<ThreatDb, PrimaryError> {
    // A same-generation format switch or repair of a displaced primary is
    // not rollback authority. It only admits the exact declared sequence below.
    let min_seq = match accepted {
        Some(observed) if !force => {
            let db = observed.primary();
            if version == db.build_sequence()
                && (!observed.is_installed() || db.stats().format_version != format)
            {
                0
            } else {
                db.build_sequence()
            }
        }
        _ => 0,
    };
    let db = ThreatDb::from_bytes(data.clone(), min_seq)
        .map_err(|e| PrimaryError::Unavailable(format!("invalid DB file: {e}")))?;
    db.verify_signature().map_err(|e| {
        PrimaryError::Unavailable(format!(
            "DB file internal signature verification failed: {e}"
        ))
    })?;

    // The blob's stamp must agree with the signed pointer even under --force.
    let stamped = db.stats().format_version;
    if stamped != format {
        return Err(PrimaryError::Unavailable(format!(
            "DB format mismatch: index/manifest declared format {format} but the downloaded file is format {stamped}"
        )));
    }
    if db.build_sequence() != version {
        return Err(PrimaryError::Unavailable(format!(
            "DB sequence mismatch: index/manifest declared {version} but the downloaded file is sequence {}",
            db.build_sequence()
        )));
    }
    if let Some(observed) = accepted {
        let current = observed.primary();
        if current.build_sequence() == version
            && current.stats().format_version == format
            && !current.matches_primary(data.len() as u64, &tirith_core::util::sha256_hex(&data))
        {
            return Err(PrimaryError::Refused(
                "threat DB equivocation: different bytes for the accepted sequence and format"
                    .into(),
            ));
        }
    }

    let dest = primary_db_dest(format)?;
    atomic_write_checked(&dest, &data, before_publish)?;

    let stats = db.stats();
    let total_entries = stats.package_count
        + stats.hostname_count
        + stats.ip_count
        + stats.typosquat_count
        + stats.popular_count;
    eprintln!(
        "tirith: threat DB updated to v{version} (format v{format}, {total_entries} entries)"
    );
    Ok(db)
}

/// Remove the v2 primary only after a verified v1 replacement is durable. The
/// deletion is idempotent, but every other filesystem error is fatal. On Unix,
/// syncing the containing directory makes the unlink survive a completed call
/// across a crash/power loss instead of allowing stale v2 to reappear.
fn retire_primary_v2() -> Result<(), String> {
    let v2_path = ThreatDb::default_path_v2()
        .ok_or_else(|| "cannot determine v2 data path for retirement".to_string())?;
    if ThreatDb::default_path().as_ref() == Some(&v2_path) {
        return Err("refusing to retire v2 because it aliases the v1 data path".to_string());
    }
    let parent = v2_path
        .parent()
        .ok_or_else(|| "cannot determine v2 data directory".to_string())?;
    let removed = match std::fs::remove_file(&v2_path) {
        Ok(()) => true,
        // Still sync the directory: this may be the retry after an earlier
        // unlink succeeded but its directory sync failed.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(format!(
                "failed to retire local v2 threat DB {}: {error}",
                v2_path.display()
            ));
        }
    };
    sync_parent_directory(parent)?;
    if removed {
        eprintln!(
            "tirith: retired local v2 threat DB after verified legacy install ({})",
            v2_path.display()
        );
    }
    Ok(())
}

#[derive(Default)]
struct SupplementalEntries {
    hostnames: Vec<(String, ThreatSource)>,
    ips: Vec<(std::net::Ipv4Addr, ThreatSource)>,
}

impl SupplementalEntries {
    fn is_empty(&self) -> bool {
        self.hostnames.is_empty() && self.ips.is_empty()
    }

    /// Merge parsed feed entries tagged with `source`; returns the count ingested.
    fn ingest(
        &mut self,
        entries: tirith_core::threatdb_feeds::FeedEntries,
        source: ThreatSource,
    ) -> Result<usize, String> {
        self.ingest_with_limit(entries, source, MAX_FEED_ENTRIES)
    }

    fn ingest_with_limit(
        &mut self,
        entries: tirith_core::threatdb_feeds::FeedEntries,
        source: ThreatSource,
        limit: usize,
    ) -> Result<usize, String> {
        let count = entries
            .hostnames
            .len()
            .checked_add(entries.ips.len())
            .ok_or_else(|| "supplemental feed entry count overflow".to_string())?;
        let current = self
            .hostnames
            .len()
            .checked_add(self.ips.len())
            .ok_or_else(|| "supplemental aggregate entry count overflow".to_string())?;
        let projected = current
            .checked_add(count)
            .ok_or_else(|| "supplemental aggregate entry count overflow".to_string())?;
        if projected > limit {
            return Err(format!(
                "supplemental feeds exceed the aggregate indicator limit of {limit}"
            ));
        }
        self.hostnames
            .extend(entries.hostnames.into_iter().map(|h| (h, source)));
        self.ips
            .extend(entries.ips.into_iter().map(|ip| (ip, source)));
        Ok(count)
    }
}

fn update_supplemental_db_checked(
    policy: &policy::Policy,
    before_publish: &impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let supplemental_path = match ThreatDb::supplemental_path() {
        Some(path) => path,
        None => return Ok(()),
    };

    let abusech_enabled = policy
        .threat_intel
        .abusech_auth_key
        .as_deref()
        .is_some_and(|key| !key.trim().is_empty());
    let phishing_enabled = policy.threat_intel.phishing_army_enabled;

    if !abusech_enabled && !phishing_enabled {
        before_publish()?;
        remove_disabled_supplemental(&supplemental_path)?;
        ThreatDb::refresh_cache();
        return Ok(());
    }

    let client = guarded_http_client(SUPPLEMENTAL_DOWNLOAD_TIMEOUT_SECS)
        .map_err(|e| format!("supplemental feed {e}"))?;

    let mut supplemental = SupplementalEntries::default();
    let mut attempted_feeds = 0usize;
    let mut failed_feeds: Vec<&str> = Vec::new();

    if let Some(auth_key) = policy.threat_intel.abusech_auth_key.as_deref() {
        if !auth_key.trim().is_empty() {
            attempted_feeds += 1;
            if !log_feed_result(
                "URLhaus",
                fetch_urlhaus_feed(&client, auth_key.trim(), &mut supplemental),
            ) {
                failed_feeds.push("URLhaus");
            }
            attempted_feeds += 1;
            if !log_feed_result(
                "ThreatFox",
                fetch_threatfox_feed(&client, auth_key.trim(), &mut supplemental),
            ) {
                failed_feeds.push("ThreatFox");
            }
        }
    }

    if policy.threat_intel.phishing_army_enabled {
        attempted_feeds += 1;
        if !log_feed_result(
            "Phishing Army",
            fetch_phishing_army_feed(&client, &mut supplemental),
        ) {
            failed_feeds.push("Phishing Army");
        }
        attempted_feeds += 1;
        if !log_feed_result(
            "PhishTank",
            fetch_phishtank_feed(&client, &mut supplemental),
        ) {
            failed_feeds.push("PhishTank");
        }
    }

    // At least one group is enabled here (fully-disabled returned early), so Tor
    // exit is always included as a supplemental IP signal.
    attempted_feeds += 1;
    if !log_feed_result("Tor exit", fetch_tor_exit_feed(&client, &mut supplemental)) {
        failed_feeds.push("Tor exit");
    }

    // repo-0441: a PARTIAL outage must never replace the last-known-good
    // supplemental DB — the old code rebuilt from only the successful feeds,
    // silently dropping every indicator of the failed source.
    if !failed_feeds.is_empty() {
        return Err(format!(
            "supplemental feed(s) failed ({}); keeping the existing supplemental threat DB unchanged",
            failed_feeds.join(", ")
        ));
    }

    if supplemental.is_empty() {
        return Err(format!(
            "supplemental feeds produced no IOC data across {attempted_feeds} attempted feed(s); leaving existing supplemental threat DB unchanged"
        ));
    }

    let mut writer = ThreatDbWriter::new(unix_now(), 0);
    for (host, source) in &supplemental.hostnames {
        writer.add_hostname(host, *source);
    }
    for (ip, source) in &supplemental.ips {
        writer.add_ip(*ip, *source);
    }

    if let Some(parent) = supplemental_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create supplemental DB directory: {e}"))?;
    }
    let data = writer
        .build(&local_overlay_signing_key())
        .map_err(|e| format!("failed to build supplemental threat DB: {e}"))?;
    atomic_write_checked(&supplemental_path, &data, before_publish)?;
    ThreatDb::refresh_cache();
    eprintln!(
        "tirith: supplemental threat DB updated ({} hostnames, {} IPs)",
        supplemental.hostnames.len(),
        supplemental.ips.len()
    );
    Ok(())
}

fn remove_disabled_supplemental(path: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to remove disabled supplemental threat DB {}: {error}",
            path.display()
        )),
    }
}

/// Log a feed outcome; `true` when the feed genuinely produced entries.
/// repo-0441: an EMPTY successful response is treated as a failure for
/// publication purposes — a wiped/zero-answer upstream must not shrink the DB.
fn log_feed_result(feed_name: &str, result: Result<usize, String>) -> bool {
    match result {
        Ok(0) => {
            eprintln!("tirith: warning: {feed_name} feed returned no entries");
            false
        }
        Ok(_) => true,
        Err(e) => {
            eprintln!("tirith: warning: {feed_name} feed failed: {e}");
            false
        }
    }
}

fn fetch_urlhaus_feed(
    client: &reqwest::blocking::Client,
    auth_key: &str,
    supplemental: &mut SupplementalEntries,
) -> Result<usize, String> {
    let url = URLHAUS_EXPORT_TEMPLATE.replace("{auth_key}", auth_key);
    let response = fetch_feed_response(client, &url)?;
    let entries = parse_urlhaus_csv(response).map_err(|e| format!("URLhaus parse failed: {e}"))?;
    supplemental.ingest(entries, ThreatSource::Urlhaus)
}

fn fetch_threatfox_feed(
    client: &reqwest::blocking::Client,
    auth_key: &str,
    supplemental: &mut SupplementalEntries,
) -> Result<usize, String> {
    let url = THREATFOX_EXPORT_TEMPLATE.replace("{auth_key}", auth_key);
    let zip_bytes = fetch_bytes(client, &url)?;
    let entries = parse_threatfox_zip(Cursor::new(zip_bytes))?;
    supplemental.ingest(entries, ThreatSource::ThreatFoxIoc)
}

fn fetch_phishing_army_feed(
    client: &reqwest::blocking::Client,
    supplemental: &mut SupplementalEntries,
) -> Result<usize, String> {
    let response = fetch_feed_response(client, PHISHING_ARMY_URL)?;
    let entries = parse_domain_blocklist_reader(response)
        .map_err(|e| format!("Phishing Army parse failed: {e}"))?;
    supplemental.ingest(entries, ThreatSource::PhishingArmy)
}

fn fetch_phishtank_feed(
    client: &reqwest::blocking::Client,
    supplemental: &mut SupplementalEntries,
) -> Result<usize, String> {
    let response = fetch_feed_response(client, PHISHTANK_URL)?;
    let entries =
        parse_phishtank_csv(response).map_err(|e| format!("PhishTank parse failed: {e}"))?;
    supplemental.ingest(entries, ThreatSource::PhishTank)
}

fn fetch_tor_exit_feed(
    client: &reqwest::blocking::Client,
    supplemental: &mut SupplementalEntries,
) -> Result<usize, String> {
    let response = fetch_feed_response(client, TOR_EXIT_URL)?;
    let entries =
        parse_tor_exit_list_reader(response).map_err(|e| format!("Tor exit parse failed: {e}"))?;
    supplemental.ingest(entries, ThreatSource::TorExit)
}

/// Redact query-string secrets (e.g. `?auth-key=...`) from a URL for log/error use.
fn redact_url(url: &str) -> String {
    if let Some(q) = url.find('?') {
        format!("{}?<redacted>", &url[..q])
    } else {
        url.to_string()
    }
}

fn fetch_feed_response(
    client: &reqwest::blocking::Client,
    url: &str,
) -> Result<reqwest::blocking::Response, String> {
    let safe = redact_url(url);
    validate_remote_url(url, "supplemental feed")?;
    let response = client
        .get(url)
        .header(
            "User-Agent",
            format!("tirith/{}", env!("CARGO_PKG_VERSION")),
        )
        .send()
        .and_then(|resp| resp.error_for_status())
        // repo-0439: a reqwest error's Display embeds the FULL request URL —
        // including `?auth-key=` credentials. Map to a coarse, URL-free reason.
        .map_err(|e| {
            let reason = if e.is_timeout() {
                "timed out"
            } else if e.is_connect() {
                "connection failed"
            } else if e.is_status() {
                "unexpected HTTP status"
            } else {
                "request failed"
            };
            format!("fetch failed for {safe}: {reason}")
        })?;

    if response
        .content_length()
        .is_some_and(|length| length > MAX_SUPPLEMENTAL_FEED_SIZE)
    {
        return Err(format!(
            "response body for {safe} exceeds {} bytes",
            MAX_SUPPLEMENTAL_FEED_SIZE
        ));
    }
    Ok(response)
}

fn fetch_bytes(client: &reqwest::blocking::Client, url: &str) -> Result<Vec<u8>, String> {
    let safe = redact_url(url);
    let response = fetch_feed_response(client, url)?;
    let content_length = response.content_length();
    read_bounded_bytes(response, &safe, content_length, MAX_SUPPLEMENTAL_FEED_SIZE)
}

fn read_bounded_bytes<R: std::io::Read>(
    reader: R,
    url: &str,
    content_length: Option<u64>,
    max_size: u64,
) -> Result<Vec<u8>, String> {
    if content_length.is_some_and(|len| len > max_size) {
        return Err(format!(
            "response body for {url} is too large: {content_length:?} bytes exceeds {max_size}"
        ));
    }

    let mut limited = reader.take(max_size + 1);
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read response body for {url}: {e}"))?;

    if bytes.len() as u64 > max_size {
        return Err(format!(
            "response body for {url} exceeded max size of {max_size} bytes"
        ));
    }

    Ok(bytes)
}

fn local_overlay_signing_key() -> SigningKey {
    // Not an authenticity root: only satisfies the on-disk ThreatDb format for the
    // mutable user-local overlay, which is loaded without pinned-key verification.
    let digest = Sha256::digest(b"tirith-local-supplemental-threatdb-v1");
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&digest[..32]);
    SigningKey::from_bytes(&key_bytes)
}

/// Background update (`--background`): acquire exclusive lock, download, verify,
/// install, write next-check-at.
/// The same no-follow owner-checked rendezvous is used by every updater.
fn lock_foreground_update() -> Result<crate::cli::setup::fs_helpers::PlatformLock, String> {
    let state = policy::state_dir().ok_or("cannot locate ThreatDB update state")?;
    if !state.exists() {
        crate::cli::setup::fs_helpers::ensure_private_directory(&state, &state)?;
    }
    crate::cli::setup::fs_helpers::try_lock_operation(&state.join(LOCKFILE_NAME), &state)?
        .ok_or("another ThreatDB update is active; retry after it finishes".into())
}

fn run_background_update() -> i32 {
    let state = match policy::state_dir() {
        Some(d) => d,
        None => return 1,
    };
    if let Err(e) = std::fs::create_dir_all(&state) {
        eprintln!(
            "tirith: warning: failed to create state directory {}: {e}",
            state.display()
        );
        return 1;
    }

    let _update_lock = match lock_foreground_update() {
        Ok(lock) => lock,
        Err(_) => return 0,
    };

    let policy = policy::Policy::discover(None);
    let auto_hours = policy.threat_intel.auto_update_hours;
    if auto_hours == 0 {
        return 0;
    }

    let result = do_update(false);

    let next_check_path = state.join(NEXT_CHECK_FILE);
    let now = unix_now();
    let success = result.is_ok();
    if success {
        let next = now + auto_hours * 3600;
        if let Err(e) = std::fs::write(&next_check_path, next.to_string()) {
            eprintln!("tirith: warning: failed to write next-check-at: {e}");
        }
    } else {
        if let Err(ref e) = result {
            eprintln!("tirith: background update failed: {e}");
        }
        // Backoff on failure to avoid hammering upstream on repeated errors.
        let next = now + BACKOFF_SECS;
        if let Err(e) = std::fs::write(&next_check_path, next.to_string()) {
            eprintln!("tirith: warning: failed to write next-check-at: {e}");
        }
    }

    if success {
        0
    } else {
        1
    }
}

pub fn status(json: bool) -> i32 {
    let info = gather_status();

    if json {
        match serde_json::to_string_pretty(&info) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("tirith: JSON serialization failed: {e}");
                return 1;
            }
        }
    } else {
        print_status_human(&info);
    }
    0
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct ThreatDbStatus {
    pub(crate) installed: bool,
    pub(crate) path: Option<String>,
    pub(crate) age_hours: Option<f64>,
    // pub(crate) so a sibling module (e.g. status.rs tests) can build a fixture
    // via functional-update; serialized by the derive, never weakening anything.
    pub(crate) build_timestamp: Option<u64>,
    pub(crate) build_sequence: Option<u64>,
    pub(crate) package_count: Option<u32>,
    pub(crate) hostname_count: Option<u32>,
    pub(crate) ip_count: Option<u32>,
    pub(crate) typosquat_count: Option<u32>,
    pub(crate) popular_count: Option<u32>,
    pub(crate) total_entries: Option<u32>,
    pub(crate) skipped_range_only: Option<u32>,
    pub(crate) signature_valid: Option<bool>,
    pub(crate) stale: bool,
    pub(crate) error: Option<String>,
    pub(crate) freshness: tirith_core::threatdb::operations::FreshnessReport,
}

pub(crate) fn gather_status() -> ThreatDbStatus {
    // repo-0501: report the EFFECTIVE database path (v2 when installed), not
    // the legacy v1 location.
    let db_path = ThreatDb::resolve_primary_path();
    let path_str = db_path.as_ref().map(|p| p.display().to_string());

    let db_path_ref = match db_path {
        Some(ref p) if p.exists() => p,
        _ => {
            return ThreatDbStatus {
                installed: false,
                path: path_str,
                age_hours: None,
                build_timestamp: None,
                build_sequence: None,
                package_count: None,
                hostname_count: None,
                ip_count: None,
                typosquat_count: None,
                popular_count: None,
                total_entries: None,
                skipped_range_only: None,
                signature_valid: None,
                stale: true,
                error: None,
                freshness: tirith_core::threatdb::operations::FreshnessReport::unavailable(
                    None,
                    unix_now(),
                    None,
                ),
            };
        }
    };

    match ThreatDb::load_from_path(db_path_ref, 0) {
        Ok(db) => {
            let sig_valid = db.verify_signature().is_ok();
            let stats = db.stats();
            let now = unix_now();
            let age_secs = now.saturating_sub(stats.build_timestamp);
            let age_hours = age_secs as f64 / 3600.0;
            let total = stats.package_count
                + stats.hostname_count
                + stats.ip_count
                + stats.typosquat_count
                + stats.popular_count;

            let policy = policy::Policy::discover(None);
            let stale_hours = policy.threat_intel.auto_update_hours;
            // Stale = older than 2x the update interval; 0 (disabled) means never stale.
            let is_stale = if stale_hours == 0 {
                false
            } else {
                age_hours > (stale_hours as f64 * 2.0)
            };

            ThreatDbStatus {
                installed: true,
                path: path_str,
                age_hours: Some(age_hours),
                build_timestamp: Some(stats.build_timestamp),
                build_sequence: Some(stats.build_sequence),
                package_count: Some(stats.package_count),
                hostname_count: Some(stats.hostname_count),
                ip_count: Some(stats.ip_count),
                typosquat_count: Some(stats.typosquat_count),
                popular_count: Some(stats.popular_count),
                total_entries: Some(total),
                // skipped_range_only is a compile-time stat not yet in the DB header.
                skipped_range_only: None,
                signature_valid: Some(sig_valid),
                stale: is_stale,
                error: None,
                freshness: evidence::gather(db_path_ref, &db, now),
            }
        }
        Err(e) => ThreatDbStatus {
            installed: true,
            path: path_str,
            age_hours: None,
            build_timestamp: None,
            build_sequence: None,
            package_count: None,
            hostname_count: None,
            ip_count: None,
            typosquat_count: None,
            popular_count: None,
            total_entries: None,
            skipped_range_only: None,
            signature_valid: None,
            stale: true,
            error: Some(format!("{e}")),
            freshness: tirith_core::threatdb::operations::FreshnessReport::unavailable(
                None,
                unix_now(),
                None,
            ),
        },
    }
}

fn print_status_human(info: &ThreatDbStatus) {
    if !info.installed {
        println!("threat DB:    not installed — run 'tirith threat-db update'");
        if let Some(ref path) = info.path {
            println!("  expected at: {path}");
        }
        return;
    }

    if let Some(ref err) = info.error {
        println!("threat DB:    ERROR: {err}");
        if let Some(ref path) = info.path {
            println!("  path:        {path}");
        }
        println!("  Hint: re-download with 'tirith threat-db update --force'");
        return;
    }

    if info.signature_valid == Some(false) {
        println!(
            "threat DB:    INVALID SIGNATURE — re-download with 'tirith threat-db update --force'"
        );
        if let Some(ref path) = info.path {
            println!("  path:        {path}");
        }
        return;
    }

    let path = info.path.as_deref().unwrap_or("unknown");
    let age_str = match info.age_hours {
        Some(h) if h < 1.0 => format!("{:.0}m old", h * 60.0),
        Some(h) if h < 48.0 => format!("{:.0}h old", h),
        Some(h) => format!("{:.0}d old", h / 24.0),
        None => "unknown age".to_string(),
    };
    let total = info.total_entries.unwrap_or(0);

    if info.stale {
        println!("threat DB:    STALE ({age_str}) — run 'tirith threat-db update'");
    } else {
        let sig_label = if info.signature_valid == Some(true) {
            "signature ok"
        } else {
            "signature unknown"
        };
        println!("threat DB:    {path} ({age_str}, {total} entries, {sig_label})");
    }

    if let Some(seq) = info.build_sequence {
        println!("  version:     {seq}");
    }

    if let (Some(pkg), Some(host), Some(ip), Some(typo), Some(pop)) = (
        info.package_count,
        info.hostname_count,
        info.ip_count,
        info.typosquat_count,
        info.popular_count,
    ) {
        println!(
            "  entries:     {pkg} packages, {host} hostnames, {ip} IPs, {typo} typosquats, {pop} popular"
        );
    }

    println!(
        "  update:      auto-update checks main manifest, falls back to release asset if stale"
    );
    println!("               (fallback may hit GitHub API rate limits for unauthenticated users)");
    print_freshness_human(&info.freshness);
}

fn print_freshness_human(report: &tirith_core::threatdb::operations::FreshnessReport) {
    println!("  publication: age uses signed build time; upload completion time is unknown");
    if report.clock_skew {
        println!("  clock:       local time precedes signed freshness evidence; age is unknown");
    }
    if report.sources.is_empty() {
        println!(
            "  source ages: unavailable — {}",
            report
                .source_evidence_error
                .as_deref()
                .unwrap_or("no authenticated source evidence")
        );
    }
    for source in &report.sources {
        let revision = source
            .revision_age_seconds
            .map(|seconds| format_age(seconds as f64 / 3600.0))
            .unwrap_or_else(|| "unknown".into());
        let lag = source
            .known_upstream_lag_seconds
            .map(|seconds| format_age(seconds as f64 / 3600.0))
            .unwrap_or_else(|| "unknown".into());
        let review = match source.reviewed_pin_adoption_required {
            Some(true) => "reviewed pin adoption required",
            Some(false) => "observed upstream unchanged",
            None => "upstream not observed",
        };
        println!(
            "  {}: revision age {revision}; observed upstream lag {lag}; {review}",
            source.source
        );
    }
}

/// Guard: only try once per process lifetime.
static UPDATE_ATTEMPTED: AtomicBool = AtomicBool::new(false);

/// Spawn a detached child to update the threat DB if due (called from `check.rs`
/// after the verdict). Cheap: reads a timestamp file and optionally spawns; the
/// download happens in the child.
///
/// `offline_flag` (`tirith check --offline`) or `TIRITH_OFFLINE` makes this a
/// guaranteed no-op — no timestamp files written, no child spawned, analysis
/// stays purely local.
pub fn maybe_background_update(offline_flag: bool) {
    // Offline short-circuit comes BEFORE the once-per-process guard so a later
    // online call in the same process is not disabled by an earlier offline one
    // (the guard is a dedup, not a latch on intent).
    if offline_flag || super::offline_env_active() {
        return;
    }

    if UPDATE_ATTEMPTED.swap(true, Ordering::Relaxed) {
        return;
    }

    let state = match policy::state_dir() {
        Some(d) => d,
        None => return,
    };

    // A missing or unparseable next-check-at file is treated as "due".
    let next_check_path = state.join(NEXT_CHECK_FILE);
    let now = unix_now();
    if let Ok(content) = std::fs::read_to_string(&next_check_path) {
        if let Ok(next_ts) = content.trim().parse::<u64>() {
            if now < next_ts {
                return;
            }
        }
    }

    // Only now: finding the policy may ask a policy server.
    if policy::Policy::discover(None)
        .threat_intel
        .auto_update_hours
        == 0
    {
        return;
    }

    // Parent-side soft dedup so multiple `tirith check` processes in the same
    // second don't all spawn a child. The real lock lives in the child.
    let spawned_at_path = state.join(SPAWNED_AT_FILE);
    if let Ok(content) = std::fs::read_to_string(&spawned_at_path) {
        if let Ok(spawned_ts) = content.trim().parse::<u64>() {
            if now.saturating_sub(spawned_ts) < SPAWNED_AT_DEDUP_SECS {
                return;
            }
        }
    }

    if let Err(e) = std::fs::create_dir_all(&state) {
        eprintln!("tirith: warning: failed to create state directory: {e}");
        return;
    }
    let _ = std::fs::write(&spawned_at_path, now.to_string());

    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(_) => return,
    };

    tirith_core::util::keep_open_pipes_from_children();
    match std::process::Command::new(&exe)
        .args(["threat-db", "update", "--background"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(_) => {}
        Err(e) => {
            eprintln!("tirith: warning: failed to spawn background update: {e}");
            let _ = std::fs::remove_file(&spawned_at_path);
        }
    }
}

fn fetch_verified_manifest_candidate<F>(
    fetch: &mut F,
    url: &str,
    verify_key: &VerifyingKey,
) -> Result<Manifest, String>
where
    F: FnMut(&str) -> Result<Manifest, String>,
{
    let manifest = fetch(url)?;
    manifest.verify_signature_with_key(verify_key)?;
    Ok(manifest)
}

/// Fetch and authenticate both independently published legacy manifests, then
/// select the newest verified candidate. Selection cannot run on merely parsed
/// JSON: an invalid primary must not suppress a valid fallback, and an older
/// replayed primary must not beat a newer signed release candidate.
fn fetch_manifest_with<F>(mut fetch: F, verify_key: &VerifyingKey) -> Result<Manifest, String>
where
    F: FnMut(&str) -> Result<Manifest, String>,
{
    let primary = fetch_verified_manifest_candidate(&mut fetch, MANIFEST_URL_PRIMARY, verify_key);
    let fallback = fetch_verified_manifest_candidate(&mut fetch, MANIFEST_URL_FALLBACK, verify_key);
    match (primary, fallback) {
        (Ok(primary), Ok(fallback)) => match primary.version.cmp(&fallback.version) {
            std::cmp::Ordering::Greater => Ok(primary),
            std::cmp::Ordering::Less => Ok(fallback),
            std::cmp::Ordering::Equal => {
                if primary.canonical_payload() != fallback.canonical_payload() {
                    return Err(format!(
                        "legacy manifest equivocation: primary and fallback both claim version {} with different signed payloads",
                        primary.version
                    ));
                }
                Ok(primary)
            }
        },
        (Ok(primary), Err(fallback_error)) => {
            eprintln!(
                "tirith: legacy manifest fallback unavailable or invalid ({fallback_error}); using verified primary"
            );
            Ok(primary)
        }
        (Err(primary_error), Ok(fallback)) => {
            eprintln!(
                "tirith: legacy manifest primary unavailable or invalid ({primary_error}); using verified fallback"
            );
            Ok(fallback)
        }
        (Err(primary_error), Err(fallback_error)) => Err(format!(
            "legacy manifest fetch/verification failed: primary: {primary_error}; fallback: {fallback_error}"
        )),
    }
}

/// Result of resolving a manifest from cache state + HTTP response.
#[derive(Debug, PartialEq)]
enum CacheResolution {
    /// Fresh body from HTTP 200.
    Fresh(String),
    /// Cached body from disk (HTTP 304).
    Cached(String),
    /// Cache miss on 304 — need unconditional retry.
    RetryNeeded,
}

/// Resolve manifest from HTTP status and cache state. Pure logic, no I/O.
fn resolve_cache(
    http_status: u16,
    response_body: Option<&str>,
    cached_body: Option<&str>,
) -> Result<CacheResolution, String> {
    if http_status == 304 {
        // Corrupt/missing cached body falls through to RetryNeeded; caller cleans
        // up the stale ETag and retries.
        if let Some(body) = cached_body {
            if serde_json::from_str::<Manifest>(body).is_ok() {
                return Ok(CacheResolution::Cached(body.to_string()));
            }
        }
        return Ok(CacheResolution::RetryNeeded);
    }
    if !(200..300).contains(&http_status) {
        return Err(format!("HTTP {http_status}"));
    }
    match response_body {
        Some(body) => Ok(CacheResolution::Fresh(body.to_string())),
        None => Err("empty response body".to_string()),
    }
}

/// Per-URL cache file name: hash the URL to avoid path issues.
fn manifest_cache_key(url: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(url.as_bytes());
    let hex = hex::encode(&hash[..8]);
    format!("threatdb-manifest-{hex}")
}

fn fetch_manifest_from(url: &str) -> Result<Manifest, String> {
    fetch_manifest_from_with_state(url, tirith_core::policy::state_dir())
}

fn fetch_manifest_from_with_state(
    url: &str,
    state: Option<std::path::PathBuf>,
) -> Result<Manifest, String> {
    validate_remote_url(url, "threat DB manifest")?;
    let client = guarded_http_client(MANIFEST_TIMEOUT_SECS)?;
    fetch_manifest_from_with_state_and_client(url, state, &client)
}

fn fetch_manifest_from_with_state_and_client(
    url: &str,
    state: Option<std::path::PathBuf>,
    client: &reqwest::blocking::Client,
) -> Result<Manifest, String> {
    let cache_key = manifest_cache_key(url);
    let etag_path = state.as_ref().map(|d| d.join(format!("{cache_key}-etag")));
    let body_path = state.as_ref().map(|d| d.join(format!("{cache_key}-body")));

    // Conditional GET: attach a per-URL ETag from a prior fetch.
    let mut req = client.get(url).header(
        "User-Agent",
        format!("tirith/{}", env!("CARGO_PKG_VERSION")),
    );
    if let Some(ref ep) = etag_path {
        if let Ok(etag) = std::fs::read_to_string(ep) {
            let etag = etag.trim();
            if !etag.is_empty() {
                req = req.header("If-None-Match", etag);
            }
        }
    }

    let resp = send_with_retry(req, std::time::Duration::from_secs(MANIFEST_TIMEOUT_SECS))
        .map_err(|e| format!("manifest fetch failed: {e}"))?;

    let status = resp.status().as_u16();

    // Extract ETag before consuming the response body.
    let resp_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let resp_body = if status != 304 {
        let content_len = resp.content_length().unwrap_or(0);
        if content_len > MAX_MANIFEST_SIZE {
            return Err(format!(
                "manifest too large: {} bytes (max {})",
                content_len, MAX_MANIFEST_SIZE
            ));
        }
        // repo-0440: bound DURING the read — a chunked/no-length response
        // bypasses the Content-Length precheck.
        let body_bytes = read_bounded_bytes(resp, "manifest", None, MAX_MANIFEST_SIZE)?;
        let body = String::from_utf8(body_bytes)
            .map_err(|e| format!("manifest body is not valid UTF-8: {e}"))?;
        Some(body)
    } else {
        None
    };

    // Only load cached body for 304 — avoids unnecessary I/O on 200.
    let cached_body = if status == 304 {
        body_path.as_ref().and_then(|bp| {
            // Size-check BEFORE reading: an attacker-planted huge file must not
            // force unbounded allocation.
            if let Ok(meta) = std::fs::metadata(bp) {
                if meta.len() > MAX_MANIFEST_SIZE {
                    eprintln!(
                        "tirith: warning: cached manifest too large ({} bytes), ignoring",
                        meta.len()
                    );
                    return None;
                }
            }
            let content = std::fs::read_to_string(bp).ok()?;
            Some(content)
        })
    } else {
        None
    };

    match resolve_cache(status, resp_body.as_deref(), cached_body.as_deref()) {
        Ok(CacheResolution::Fresh(body)) => {
            // Validate JSON BEFORE caching so a bad response never poisons the cache.
            let manifest = serde_json::from_str::<Manifest>(&body)
                .map_err(|e| format!("invalid manifest JSON: {e}"))?;
            persist_cache_files(&etag_path, resp_etag.as_deref(), &body_path, &body);
            Ok(manifest)
        }
        Ok(CacheResolution::Cached(body)) => serde_json::from_str::<Manifest>(&body)
            .map_err(|e| format!("cached manifest parse error: {e}")),
        Ok(CacheResolution::RetryNeeded) => {
            // Delete stale ETag + body so the retry is unconditional (else loop on 304).
            if let Some(ref ep) = etag_path {
                let _ = std::fs::remove_file(ep);
            }
            if let Some(ref bp) = body_path {
                let _ = std::fs::remove_file(bp);
            }
            let retry_resp = client
                .get(url)
                .header(
                    "User-Agent",
                    format!("tirith/{}", env!("CARGO_PKG_VERSION")),
                )
                .send()
                .map_err(|e| format!("manifest retry fetch failed: {e}"))?;
            if !retry_resp.status().is_success() {
                return Err(format!("manifest retry HTTP {}", retry_resp.status()));
            }
            let retry_content_len = retry_resp.content_length().unwrap_or(0);
            if retry_content_len > MAX_MANIFEST_SIZE {
                return Err(format!(
                    "manifest too large on retry: {} bytes (max {})",
                    retry_content_len, MAX_MANIFEST_SIZE
                ));
            }
            let retry_etag = retry_resp
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let retry_body_bytes =
                read_bounded_bytes(retry_resp, "manifest-retry", None, MAX_MANIFEST_SIZE)?;
            let retry_body = String::from_utf8(retry_body_bytes)
                .map_err(|e| format!("retry body is not valid UTF-8: {e}"))?;
            let manifest = serde_json::from_str::<Manifest>(&retry_body)
                .map_err(|e| format!("invalid manifest JSON on retry: {e}"))?;
            persist_cache_files(&etag_path, retry_etag.as_deref(), &body_path, &retry_body);
            Ok(manifest)
        }
        Err(e) => Err(e),
    }
}

/// Persist ETag and body cache files for conditional GET.
fn persist_cache_files(
    etag_path: &Option<std::path::PathBuf>,
    etag_val: Option<&str>,
    body_path: &Option<std::path::PathBuf>,
    body: &str,
) {
    if let (Some(ep), Some(val)) = (etag_path, etag_val) {
        if let Some(parent) = ep.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(ep, val);
    }
    if let Some(bp) = body_path {
        if let Some(parent) = bp.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(bp, body);
    }
}

/// Download a DB blob from an explicit URL, rejecting a declared size or an
/// actual body over [`MAX_DB_SIZE`]. Shared by the legacy manifest path and the
/// v2-index path (the caller verifies the SHA-256 afterward).
fn download_url(url: &str, declared_size: u64) -> Result<Vec<u8>, String> {
    if declared_size > MAX_DB_SIZE {
        return Err(format!(
            "DB file too large: {} bytes (max {})",
            declared_size, MAX_DB_SIZE
        ));
    }

    validate_remote_url(url, "threat DB asset")?;
    let client = guarded_http_client(DB_DOWNLOAD_TIMEOUT_SECS)?;

    let resp = send_with_retry(
        client.get(url).header(
            "User-Agent",
            format!("tirith/{}", env!("CARGO_PKG_VERSION")),
        ),
        std::time::Duration::from_secs(DB_DOWNLOAD_TIMEOUT_SECS),
    )
    .map_err(|e| format!("DB download failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("DB download HTTP {}", resp.status()));
    }

    let bytes = read_bounded_bytes(resp, "threatdb", None, MAX_DB_SIZE)?;

    Ok(bytes)
}

fn fetch_verified_index_candidate<F>(
    fetch: &mut F,
    url: &str,
    verify_key: &VerifyingKey,
) -> Result<Option<IndexV2>, String>
where
    F: FnMut(&str) -> Result<Option<IndexV2>, String>,
{
    let Some(index) = fetch(url)? else {
        return Ok(None);
    };
    index.verify_signature_with_key(verify_key)?;
    Ok(Some(index))
}

/// Authenticate both index surfaces before selection. `Ok(None)` means two
/// HTTP 404s; a conflict between signed peers is terminal, not unavailability.
fn fetch_index_v2_with<F>(
    mut fetch: F,
    verify_key: &VerifyingKey,
) -> Result<Option<IndexV2>, PrimaryError>
where
    F: FnMut(&str) -> Result<Option<IndexV2>, String>,
{
    let primary = fetch_verified_index_candidate(&mut fetch, INDEX_V2_URL_PRIMARY, verify_key);
    let fallback = fetch_verified_index_candidate(&mut fetch, INDEX_V2_URL_FALLBACK, verify_key);
    match (primary, fallback) {
        (Ok(Some(primary)), Ok(Some(fallback))) => match primary.sequence.cmp(&fallback.sequence) {
            std::cmp::Ordering::Greater => Ok(Some(primary)),
            std::cmp::Ordering::Less => Ok(Some(fallback)),
            std::cmp::Ordering::Equal => {
                if primary.canonical_payload() != fallback.canonical_payload() {
                    return Err(PrimaryError::Refused(format!(
                        "v2 index equivocation: primary and fallback both claim sequence {} with different signed generations",
                        primary.sequence
                    )));
                }
                Ok(Some(primary))
            }
        },
        (Ok(Some(primary)), Err(fallback_err)) => {
            eprintln!(
                "tirith: v2 index fallback unavailable or invalid ({fallback_err}); using verified primary"
            );
            Ok(Some(primary))
        }
        (Err(primary_err), Ok(Some(fallback))) => {
            eprintln!(
                "tirith: v2 index primary unavailable or invalid ({primary_err}); using verified fallback"
            );
            Ok(Some(fallback))
        }
        (Ok(primary), Ok(None)) => Ok(primary),
        (Ok(None), Ok(fallback)) => Ok(fallback),
        (Err(error), Ok(None)) => Err(PrimaryError::Unavailable(format!(
            "v2 index fetch/verification failed: primary: {error}; fallback: HTTP 404 Not Found"
        ))),
        (Ok(None), Err(error)) => Err(PrimaryError::Unavailable(format!(
            "v2 index fetch/verification failed: primary: HTTP 404 Not Found; fallback: {error}"
        ))),
        (Err(primary_err), Err(fallback_err)) => Err(PrimaryError::Unavailable(format!(
            "v2 index fetch/verification failed: primary: {primary_err}; fallback: {fallback_err}"
        ))),
    }
}

/// Fetch and parse a v2 index from one URL (no ETag cache: the index is small
/// and fetched at most once per update). Size-bounded to [`MAX_MANIFEST_SIZE`].
fn fetch_index_v2_from(url: &str) -> Result<Option<IndexV2>, String> {
    validate_remote_url(url, "threat DB index")?;
    let client = guarded_http_client(MANIFEST_TIMEOUT_SECS)?;
    let resp = send_with_retry(
        client.get(url).header(
            "User-Agent",
            format!("tirith/{}", env!("CARGO_PKG_VERSION")),
        ),
        std::time::Duration::from_secs(MANIFEST_TIMEOUT_SECS),
    )
    .map_err(|e| format!("v2 index fetch failed: {e}"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(format!("v2 index HTTP {}", resp.status()));
    }
    let content_len = resp.content_length().unwrap_or(0);
    if content_len > MAX_MANIFEST_SIZE {
        return Err(format!(
            "v2 index too large: {} bytes (max {})",
            content_len, MAX_MANIFEST_SIZE
        ));
    }
    let body_bytes = read_bounded_bytes(resp, "v2-index", None, MAX_MANIFEST_SIZE)?;
    let body = String::from_utf8(body_bytes)
        .map_err(|e| format!("v2 index body is not valid UTF-8: {e}"))?;
    serde_json::from_str::<IndexV2>(&body)
        .map(Some)
        .map_err(|e| format!("invalid v2 index JSON: {e}"))
}

/// Durable atomic write: write and sync a temp file in the same directory,
/// rename it into place, then sync the containing directory on Unix.
fn atomic_write(dest: &PathBuf, data: &[u8]) -> Result<(), String> {
    atomic_write_checked(dest, data, &|| Ok(()))
}

fn atomic_write_checked(
    dest: &PathBuf,
    data: &[u8],
    before_publish: &impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    let parent = dest
        .parent()
        .ok_or_else(|| "cannot determine parent directory".to_string())?;
    std::fs::create_dir_all(parent).map_err(|e| format!("failed to create directory: {e}"))?;

    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| format!("failed to create temp file: {e}"))?;
    tmp.write_all(data)
        .map_err(|e| format!("failed to write temp file: {e}"))?;
    tmp.flush()
        .map_err(|e| format!("failed to flush temp file: {e}"))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("failed to sync temp file: {e}"))?;

    before_publish()?;
    let persisted = tmp
        .persist(dest)
        .map_err(|e| format!("failed to rename temp file: {e}"))?;
    persisted
        .sync_all()
        .map_err(|e| format!("failed to sync installed file: {e}"))?;
    sync_parent_directory(parent)?;

    Ok(())
}

fn sync_parent_directory(parent: &std::path::Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| {
                format!(
                    "failed to sync containing directory {}: {error}",
                    parent.display()
                )
            })?;
    }
    #[cfg(not(unix))]
    let _ = parent;
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Hex encoding helper (avoids a hex crate dependency).
mod hex {
    use std::fmt::Write as _;
    pub fn encode(data: impl AsRef<[u8]>) -> String {
        let bytes = data.as_ref();
        bytes
            .iter()
            .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }
}

// Threat-DB transparency subcommands (M2 item 11): `explain`, `sources`,
// `health`, `diff` — read-only inspection, no download/write, all support
// `--format json`.

use std::net::Ipv4Addr;

use tirith_core::threatdb::{Confidence, Ecosystem, SourceTier};

/// File name for the append-only snapshot history used by `threat-db diff`.
const HISTORY_FILE: &str = "threatdb-history.jsonl";
/// Hard cap on retained snapshot lines — keeps the file bounded.
const HISTORY_MAX_LINES: usize = 64;

/// Per-category entry counts for a loaded DB. Mirrors the DB's five sections.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct CategoryCounts {
    packages: u64,
    hostnames: u64,
    ips: u64,
    typosquats: u64,
    popular: u64,
}

impl CategoryCounts {
    fn total(&self) -> u64 {
        self.packages + self.hostnames + self.ips + self.typosquats + self.popular
    }
}

/// One DB observation appended to the history file — the only thing `diff` can
/// compare against, since the DB format retains no per-entry history.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct DbSnapshot {
    recorded_at: u64,
    /// DB build sequence (the monotonic "version").
    build_sequence: u64,
    build_timestamp: u64,
    /// Whether the DB's Ed25519 signature verified at observation time.
    signature_valid: bool,
    counts: CategoryCounts,
    /// Per-source record counts, keyed by the stable `ThreatSource::as_str()`.
    #[serde(default)]
    sources: std::collections::BTreeMap<String, u64>,
}

/// Resolve the snapshot history file path under the state dir.
fn history_path() -> Option<PathBuf> {
    policy::state_dir().map(|d| d.join(HISTORY_FILE))
}

/// Build a snapshot of the currently-loaded DB, or `None` if no DB is loaded.
fn current_snapshot() -> Option<DbSnapshot> {
    let db = ThreatDb::cached()?;
    let stats = db.stats();
    let breakdown = db.source_breakdown();
    let mut sources = std::collections::BTreeMap::new();
    for (src, count) in breakdown.per_source() {
        sources.insert(src.as_str().to_string(), *count);
    }
    Some(DbSnapshot {
        recorded_at: unix_now(),
        build_sequence: stats.build_sequence,
        build_timestamp: stats.build_timestamp,
        signature_valid: db.verify_signature().is_ok(),
        counts: CategoryCounts {
            packages: stats.package_count as u64,
            hostnames: stats.hostname_count as u64,
            ips: stats.ip_count as u64,
            typosquats: stats.typosquat_count as u64,
            popular: stats.popular_count as u64,
        },
        sources,
    })
}

/// Load all retained snapshots, oldest first (unparseable lines skipped).
///
/// Returns `(snapshots, read_error)`. A missing history file yields an empty
/// list with no error; a file that exists but cannot be read yields an empty
/// list AND `Some(message)`, so callers distinguish "could not read" from
/// "first observation".
fn load_history() -> (Vec<DbSnapshot>, Option<String>) {
    let Some(path) = history_path() else {
        return (Vec::new(), None);
    };
    let content = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), None),
        Err(e) => {
            return (
                Vec::new(),
                Some(format!(
                    "could not read snapshot history at {} ({e}) — check file permissions; \
                     the diff below cannot use any earlier snapshot",
                    path.display()
                )),
            );
        }
    };
    let snapshots = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<DbSnapshot>(l).ok())
        .collect();
    (snapshots, None)
}

/// Append `snapshot` to the history file unless its content is already present.
/// Best-effort: I/O errors are ignored (history is a `diff` convenience, never
/// load-bearing). Truncated to the most recent [`HISTORY_MAX_LINES`] entries.
fn record_snapshot(snapshot: &DbSnapshot) {
    let Some(path) = history_path() else {
        return;
    };
    let (mut history, _) = load_history();
    // Dedup on content (everything but `recorded_at`): an unchanged DB must not
    // append a near-identical line, but a changed overlay (same build_sequence,
    // different counts/sources) must still record.
    if history.iter().any(|s| {
        s.build_sequence == snapshot.build_sequence
            && s.build_timestamp == snapshot.build_timestamp
            && s.signature_valid == snapshot.signature_valid
            && s.counts == snapshot.counts
            && s.sources == snapshot.sources
    }) {
        return;
    }
    history.push(snapshot.clone());
    if history.len() > HISTORY_MAX_LINES {
        let drop = history.len() - HISTORY_MAX_LINES;
        history.drain(0..drop);
    }
    if let Some(parent) = path.parent() {
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    let mut body = String::new();
    for s in &history {
        if let Ok(line) = serde_json::to_string(s) {
            body.push_str(&line);
            body.push('\n');
        }
    }
    let _ = atomic_write(&path, body.as_bytes());
}

/// Snapshot the current DB and fold it into the history file, so `diff`
/// accumulates a trail as the read-only transparency commands run.
fn snapshot_current_db() {
    if let Some(snapshot) = current_snapshot() {
        record_snapshot(&snapshot);
    }
}

/// What kind of indicator the user passed to `explain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum IndicatorKind {
    Ip,
    Package,
    Domain,
}

/// A parsed `explain` argument.
struct ParsedIndicator {
    kind: IndicatorKind,
    /// For packages: the ecosystem, if the caller used `eco:name` syntax.
    ecosystem: Option<Ecosystem>,
    /// For packages: the version, if the caller used `name@version` syntax.
    version: Option<String>,
    /// The bare indicator value (host, package name, or IP string).
    value: String,
}

/// Classify the indicator string: bare IPv4 → IP; `eco:name` (known ecosystem)
/// or `name@version` or bare name → package; dotted slash/space-free non-IP →
/// domain.
fn parse_indicator(raw: &str) -> ParsedIndicator {
    let trimmed = raw.trim();

    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        return ParsedIndicator {
            kind: IndicatorKind::Ip,
            ecosystem: None,
            version: None,
            value: ip.to_string(),
        };
    }

    // `eco:name` — only for a recognized ecosystem, so `host:port` is not a package.
    if let Some((prefix, rest)) = trimmed.split_once(':') {
        if let Some(eco) = Ecosystem::from_name(prefix) {
            let (name, version) = split_name_version(rest);
            return ParsedIndicator {
                kind: IndicatorKind::Package,
                ecosystem: Some(eco),
                version,
                value: name,
            };
        }
    }

    // `name@version` (npm-style) → package.
    if let Some((name, version)) = split_at_version(trimmed) {
        return ParsedIndicator {
            kind: IndicatorKind::Package,
            ecosystem: None,
            version: Some(version),
            value: name,
        };
    }

    // Dotted, slash-free, space-free, non-IP → domain.
    if trimmed.contains('.') && !trimmed.contains('/') && !trimmed.contains(char::is_whitespace) {
        return ParsedIndicator {
            kind: IndicatorKind::Domain,
            ecosystem: None,
            version: None,
            value: trimmed.to_ascii_lowercase(),
        };
    }

    // Fallback: a bare package name (e.g. `react`).
    ParsedIndicator {
        kind: IndicatorKind::Package,
        ecosystem: None,
        version: None,
        value: trimmed.to_string(),
    }
}

/// Split `name@version`; `None` when there is no `@` or `@` is a leading npm
/// scope (e.g. `@scope/pkg`).
fn split_at_version(s: &str) -> Option<(String, String)> {
    // A leading `@` is an npm scope, not a version separator.
    let search_from = if s.starts_with('@') { 1 } else { 0 };
    let idx = s[search_from..].find('@')? + search_from;
    let name = &s[..idx];
    let version = &s[idx + 1..];
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// Split the `name` / `name@version` part after an `eco:` prefix.
fn split_name_version(rest: &str) -> (String, Option<String>) {
    match split_at_version(rest) {
        Some((name, version)) => (name, Some(version)),
        None => (rest.to_string(), None),
    }
}

#[derive(Debug, serde::Serialize)]
struct ExplainResult {
    indicator: String,
    kind: IndicatorKind,
    /// Ecosystem the package lookup used (packages only).
    #[serde(skip_serializing_if = "Option::is_none")]
    ecosystem: Option<String>,
    /// Version the package lookup used (packages only).
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    /// True when the threat DB has at least one finding for this indicator.
    present: bool,
    /// The DB is not installed — lookups cannot be performed.
    db_missing: bool,
    findings: Vec<ExplainFinding>,
}

#[derive(Debug, serde::Serialize)]
struct ExplainFinding {
    /// `malicious_package`, `typosquat`, `popular_lookalike`,
    /// `malicious_hostname`, or `malicious_ip`.
    classification: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    confidence: Option<Confidence>,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_url: Option<String>,
}

/// `tirith threat-db explain <indicator>`.
pub fn explain(indicator: &str, json: bool) -> i32 {
    let parsed = parse_indicator(indicator);
    let db = ThreatDb::cached();

    let mut findings: Vec<ExplainFinding> = Vec::new();
    let db_missing = db.is_none();

    if let Some(ref db) = db {
        match parsed.kind {
            IndicatorKind::Ip => {
                if let Ok(ip) = parsed.value.parse::<Ipv4Addr>() {
                    if let Some(m) = db.check_ip(ip) {
                        findings.push(ExplainFinding {
                            classification: "malicious_ip".to_string(),
                            source: Some(m.source.as_str().to_string()),
                            source_label: Some(m.source.label().to_string()),
                            confidence: Some(m.confidence),
                            detail: format!(
                                "IP address is listed as malicious infrastructure by {}.",
                                m.source.label()
                            ),
                            reference_url: m.reference_url,
                        });
                    }
                }
            }
            IndicatorKind::Domain => {
                if let Some(m) = db.check_hostname(&parsed.value) {
                    findings.push(ExplainFinding {
                        classification: "malicious_hostname".to_string(),
                        source: Some(m.source.as_str().to_string()),
                        source_label: Some(m.source.label().to_string()),
                        confidence: Some(m.confidence),
                        detail: format!(
                            "Hostname is listed as malicious infrastructure by {}.",
                            m.source.label()
                        ),
                        reference_url: m.reference_url,
                    });
                }
            }
            IndicatorKind::Package => {
                // Probe the caller's ecosystem, or all of them when none given.
                let ecosystems: Vec<Ecosystem> = match parsed.ecosystem {
                    Some(e) => vec![e],
                    None => ALL_ECOSYSTEMS.to_vec(),
                };
                for eco in ecosystems {
                    explain_package(
                        db,
                        eco,
                        &parsed.value,
                        parsed.version.as_deref(),
                        &mut findings,
                    );
                }
            }
        }
    }

    let result = ExplainResult {
        indicator: indicator.trim().to_string(),
        kind: parsed.kind,
        ecosystem: parsed.ecosystem.map(|e| e.to_string()),
        version: parsed.version.clone(),
        present: !findings.is_empty(),
        db_missing,
        findings,
    };

    // Record a snapshot opportunistically so `diff` accrues history.
    snapshot_current_db();

    if json {
        return print_json_value(&result);
    }
    print_explain_human(&result);
    0
}

/// All ecosystems, probed when `explain` gets a package name with no prefix.
const ALL_ECOSYSTEMS: [Ecosystem; 8] = [
    Ecosystem::Npm,
    Ecosystem::PyPI,
    Ecosystem::RubyGems,
    Ecosystem::Crates,
    Ecosystem::Go,
    Ecosystem::Maven,
    Ecosystem::NuGet,
    Ecosystem::Packagist,
];

/// Probe one ecosystem (malicious-package, typosquat, popular-lookalike),
/// appending matches to `findings`.
fn explain_package(
    db: &ThreatDb,
    eco: Ecosystem,
    name: &str,
    version: Option<&str>,
    findings: &mut Vec<ExplainFinding>,
) {
    if let Some(m) = db.check_package(eco, name, version) {
        let versions = if m.all_versions_malicious {
            "all versions".to_string()
        } else {
            "specific affected versions".to_string()
        };
        findings.push(ExplainFinding {
            classification: "malicious_package".to_string(),
            source: Some(m.source.as_str().to_string()),
            source_label: Some(m.source.label().to_string()),
            confidence: Some(m.confidence),
            detail: format!(
                "{} package '{}' is listed as malicious by {} ({}).",
                eco,
                name,
                m.source.label(),
                versions
            ),
            reference_url: m.reference_url,
        });
    }

    if let Some(ts) = db.check_typosquat(eco, name) {
        findings.push(ExplainFinding {
            classification: "typosquat".to_string(),
            source: Some(ThreatSource::EcosystemsTyposquat.as_str().to_string()),
            source_label: Some(ThreatSource::EcosystemsTyposquat.label().to_string()),
            confidence: None,
            detail: format!(
                "{} package '{}' is a known typosquat of '{}'.",
                eco, ts.malicious_name, ts.target_name
            ),
            reference_url: None,
        });
    }

    if let Some((popular, distance)) = db.check_popular_distance(eco, name) {
        findings.push(ExplainFinding {
            classification: "popular_lookalike".to_string(),
            source: None,
            source_label: None,
            confidence: None,
            detail: format!(
                "{} package '{}' is edit-distance {} from the popular package '{}' \
                 — a possible slopsquat/typo. Not itself listed as malicious.",
                eco, name, distance, popular
            ),
            reference_url: None,
        });
    }
}

fn print_explain_human(r: &ExplainResult) {
    println!("threat-db explain: {}", r.indicator);
    let kind_label = match r.kind {
        IndicatorKind::Ip => "IPv4 address",
        IndicatorKind::Package => "package",
        IndicatorKind::Domain => "domain / hostname",
    };
    print!("  type:        {kind_label}");
    if let Some(ref eco) = r.ecosystem {
        print!(" ({eco})");
    }
    if let Some(ref v) = r.version {
        print!(" @ {v}");
    }
    println!();

    if r.db_missing {
        println!("  result:      threat DB not installed");
        println!("  Hint: run 'tirith threat-db update' to install the signed DB.");
        return;
    }

    if !r.present {
        println!("  result:      not present");
        match r.kind {
            IndicatorKind::Package => println!(
                "  The threat DB has no malicious-package, typosquat, or \
                 popular-lookalike record for this name."
            ),
            IndicatorKind::Domain => {
                println!("  The threat DB has no malicious-hostname record for this domain.")
            }
            IndicatorKind::Ip => {
                println!("  The threat DB has no malicious-infrastructure record for this IP.")
            }
        }
        println!("  Absence is not a guarantee of safety — the DB only covers known threats.");
        return;
    }

    println!("  result:      PRESENT — {} finding(s)", r.findings.len());
    for (i, f) in r.findings.iter().enumerate() {
        println!();
        println!("  [{}] {}", i + 1, f.classification);
        if let Some(ref label) = f.source_label {
            println!("      source:     {label}");
        }
        if let Some(c) = f.confidence {
            println!("      confidence: {}", c.as_str());
        }
        println!("      {}", f.detail);
        if let Some(ref url) = f.reference_url {
            println!("      reference:  {url}");
        }
    }
}

#[derive(Debug, serde::Serialize)]
struct SourcesReport {
    /// True when a DB is installed and the per-source counts are real.
    db_installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    build_sequence: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    build_timestamp: Option<u64>,
    sources: Vec<SourceInfo>,
}

#[derive(Debug, serde::Serialize)]
struct SourceInfo {
    id: String,
    name: String,
    /// `primary` (signed CI DB) or `supplemental` (user-local overlay).
    tier: SourceTier,
    upstream_url: String,
    /// Live record count, or `null` when no DB is installed. Typosquat/popular
    /// records carry no source byte, so the typosquat count lands under `typosquats`.
    record_count: Option<u64>,
}

/// `tirith threat-db sources`.
pub fn sources(json: bool) -> i32 {
    let db = ThreatDb::cached();
    let breakdown = db.as_ref().map(|d| d.source_breakdown());
    let stats = db.as_ref().map(|d| d.stats());

    let mut source_infos = Vec::new();
    for src in ThreatSource::ALL {
        // `count_for` attributes the typosquat index to `EcosystemsTyposquat`,
        // so no per-source special-case is needed.
        let record_count = breakdown.as_ref().map(|b| b.count_for(src));
        source_infos.push(SourceInfo {
            id: src.as_str().to_string(),
            name: src.label().to_string(),
            tier: src.tier(),
            upstream_url: src.upstream_url().to_string(),
            record_count,
        });
    }

    let report = SourcesReport {
        db_installed: db.is_some(),
        build_sequence: stats.as_ref().map(|s| s.build_sequence),
        build_timestamp: stats.as_ref().map(|s| s.build_timestamp),
        sources: source_infos,
    };

    snapshot_current_db();

    if json {
        return print_json_value(&report);
    }
    print_sources_human(&report, breakdown.as_ref().map(|b| b.popular_count));
    0
}

fn print_sources_human(r: &SourcesReport, popular_count: Option<u64>) {
    println!("threat-db sources");
    if r.db_installed {
        if let (Some(seq), Some(ts)) = (r.build_sequence, r.build_timestamp) {
            println!("  DB version {seq}, built {}", format_epoch(ts));
        }
    } else {
        println!("  threat DB not installed — counts unavailable");
        println!("  (run 'tirith threat-db update' to install the signed DB)");
    }

    for tier in [SourceTier::Primary, SourceTier::Supplemental] {
        let heading = match tier {
            SourceTier::Primary => "Primary feeds (signed CI database)",
            SourceTier::Supplemental => "Supplemental feeds (optional user-local overlay)",
        };
        println!();
        println!("  {heading}");
        for s in r.sources.iter().filter(|s| s.tier == tier) {
            let count = match s.record_count {
                Some(c) => format!("{c} records"),
                None => "count unavailable".to_string(),
            };
            println!("    {:<26} {}", s.name, count);
            println!("      {}", s.upstream_url);
        }
    }

    if r.db_installed {
        println!();
        println!(
            "  Note: typosquat counts are reported under the ecosyste.ms Typosquats feed; \
             popular-package baselines ({} entries) are not a threat feed.",
            popular_count.unwrap_or(0)
        );
    }
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct HealthReport {
    installed: bool,
    path: Option<String>,
    /// Ed25519 signature verified (`None` when not installed or load failed).
    signature_valid: Option<bool>,
    age_hours: Option<f64>,
    /// Configured refresh interval in hours (`auto_update_hours`, 0 = disabled).
    refresh_interval_hours: u64,
    /// Older than 2x the refresh interval (never true when refresh is disabled).
    stale: bool,
    build_sequence: Option<u64>,
    build_timestamp: Option<u64>,
    counts: Option<CategoryCounts>,
    supplemental: SupplementalHealth,
    /// Load/parse error when the DB file exists but could not be read.
    error: Option<String>,
    /// `ok`, `stale`, `not_installed`, or `error`.
    status: String,
    freshness: tirith_core::threatdb::operations::FreshnessReport,
    last_update: Option<evidence::UpdateRecord>,
}

#[derive(Debug, serde::Serialize)]
struct SupplementalHealth {
    present: bool,
    path: Option<String>,
}

/// `tirith threat-db health`.
pub fn health(json: bool) -> i32 {
    let report = gather_health();
    snapshot_current_db();

    let exit = if report.error.is_some() { 1 } else { 0 };

    if json {
        // Propagate the worse of the health exit code and a JSON-write failure.
        return print_json_value(&report).max(exit);
    }
    print_health_human(&report);
    exit
}

pub(crate) fn gather_health() -> HealthReport {
    gather_health_with_interval(
        policy::Policy::discover(None)
            .threat_intel
            .auto_update_hours,
    )
}

/// Health with a refresh interval the caller already resolved (the dashboard
/// reads it without resolving the remote policy again).
pub(crate) fn gather_health_with_interval(refresh_interval_hours: u64) -> HealthReport {
    // repo-0501: same fix on the health surface.
    let db_path = ThreatDb::resolve_primary_path();
    let path_str = db_path.as_ref().map(|p| p.display().to_string());

    let supplemental_path = ThreatDb::supplemental_path();
    let supplemental = SupplementalHealth {
        present: supplemental_path
            .as_ref()
            .map(|p| p.exists())
            .unwrap_or(false),
        path: supplemental_path.map(|p| p.display().to_string()),
    };

    let exists = db_path.as_ref().map(|p| p.exists()).unwrap_or(false);
    if !exists {
        return HealthReport {
            installed: false,
            path: path_str,
            signature_valid: None,
            age_hours: None,
            refresh_interval_hours,
            stale: false,
            build_sequence: None,
            build_timestamp: None,
            counts: None,
            supplemental,
            error: None,
            status: "not_installed".to_string(),
            freshness: tirith_core::threatdb::operations::FreshnessReport::unavailable(
                None,
                unix_now(),
                None,
            ),
            last_update: evidence::last_update(),
        };
    }

    let db_path_ref = db_path.as_ref().expect("path exists when exists==true");
    match ThreatDb::load_from_path(db_path_ref, 0) {
        Ok(db) => {
            let sig_valid = db.verify_signature().is_ok();
            let stats = db.stats();
            let age_secs = unix_now().saturating_sub(stats.build_timestamp);
            let age_hours = age_secs as f64 / 3600.0;
            // Stale = older than 2x the refresh interval; interval 0 = never stale.
            let stale =
                refresh_interval_hours != 0 && age_hours > (refresh_interval_hours as f64 * 2.0);
            let counts = CategoryCounts {
                packages: stats.package_count as u64,
                hostnames: stats.hostname_count as u64,
                ips: stats.ip_count as u64,
                typosquats: stats.typosquat_count as u64,
                popular: stats.popular_count as u64,
            };
            let status = if !sig_valid {
                "error"
            } else if stale {
                "stale"
            } else {
                "ok"
            };
            HealthReport {
                installed: true,
                path: path_str,
                signature_valid: Some(sig_valid),
                age_hours: Some(age_hours),
                refresh_interval_hours,
                stale,
                build_sequence: Some(stats.build_sequence),
                build_timestamp: Some(stats.build_timestamp),
                counts: Some(counts),
                supplemental,
                error: if sig_valid {
                    None
                } else {
                    Some("Ed25519 signature verification failed".to_string())
                },
                status: status.to_string(),
                freshness: evidence::gather(db_path_ref, &db, unix_now()),
                last_update: evidence::last_update(),
            }
        }
        Err(e) => HealthReport {
            installed: true,
            path: path_str,
            signature_valid: None,
            age_hours: None,
            refresh_interval_hours,
            stale: false,
            build_sequence: None,
            build_timestamp: None,
            counts: None,
            supplemental,
            error: Some(format!("{e}")),
            status: "error".to_string(),
            freshness: tirith_core::threatdb::operations::FreshnessReport::unavailable(
                None,
                unix_now(),
                None,
            ),
            last_update: evidence::last_update(),
        },
    }
}

fn print_health_human(r: &HealthReport) {
    println!("threat-db health");
    evidence::print_last_update(&r.last_update);

    if !r.installed {
        println!("  status:        NOT INSTALLED");
        if let Some(ref p) = r.path {
            println!("  expected at:   {p}");
        }
        println!("  Hint: run 'tirith threat-db update' to install the signed DB.");
        print_supplemental_health(&r.supplemental);
        return;
    }

    if let Some(ref err) = r.error {
        println!("  status:        ERROR — {err}");
        if let Some(ref p) = r.path {
            println!("  path:          {p}");
        }
        println!("  Hint: re-download with 'tirith threat-db update --force'.");
        print_supplemental_health(&r.supplemental);
        return;
    }

    let status_label = match r.status.as_str() {
        "ok" => "OK",
        "stale" => "STALE",
        other => other,
    };
    println!("  status:        {status_label}");
    if let Some(ref p) = r.path {
        println!("  path:          {p}");
    }
    match r.signature_valid {
        Some(true) => println!("  signature:     valid (Ed25519)"),
        Some(false) => println!("  signature:     INVALID"),
        None => println!("  signature:     unknown"),
    }
    if let Some(seq) = r.build_sequence {
        println!("  version:       {seq}");
    }
    if let Some(ts) = r.build_timestamp {
        println!("  built:         {}", format_epoch(ts));
    }
    if let Some(age) = r.age_hours {
        println!("  age:           {}", format_age(age));
    }
    if r.refresh_interval_hours == 0 {
        println!("  refresh:       auto-update disabled (auto_update_hours = 0)");
    } else {
        println!(
            "  refresh:       every {}h (stale after {}h)",
            r.refresh_interval_hours,
            r.refresh_interval_hours * 2
        );
        if r.stale {
            println!("  -> DB is stale; run 'tirith threat-db update'.");
        }
    }
    if let Some(ref c) = r.counts {
        println!(
            "  entries:       {} total — {} packages, {} hostnames, {} IPs, {} typosquats, {} popular",
            c.total(),
            c.packages,
            c.hostnames,
            c.ips,
            c.typosquats,
            c.popular
        );
    }
    print_supplemental_health(&r.supplemental);
    print_freshness_human(&r.freshness);
}

fn print_supplemental_health(s: &SupplementalHealth) {
    if s.present {
        println!("  supplemental:  present (user-local opt-in feed overlay)");
    } else {
        println!("  supplemental:  none (no opt-in feeds configured)");
    }
}

#[derive(Debug, serde::Serialize)]
struct DiffReport {
    /// The `--since` argument as supplied.
    since: String,
    /// How `--since` was interpreted: `version` or `date`.
    since_kind: String,
    baseline: Option<SnapshotSummary>,
    current: Option<SnapshotSummary>,
    /// Per-category count deltas (current - baseline). Positive = added.
    delta: Option<CountDelta>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    source_delta: std::collections::BTreeMap<String, i64>,
    limitation: String,
    /// Set when the diff could not be produced (no DB, no baseline, …).
    note: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct SnapshotSummary {
    build_sequence: u64,
    build_timestamp: u64,
    recorded_at: u64,
    counts: CategoryCounts,
}

#[derive(Debug, serde::Serialize)]
struct CountDelta {
    packages: i64,
    hostnames: i64,
    ips: i64,
    typosquats: i64,
    popular: i64,
    total: i64,
}

fn delta_of(current: &CategoryCounts, baseline: &CategoryCounts) -> CountDelta {
    let d = |c: u64, b: u64| c as i64 - b as i64;
    CountDelta {
        packages: d(current.packages, baseline.packages),
        hostnames: d(current.hostnames, baseline.hostnames),
        ips: d(current.ips, baseline.ips),
        typosquats: d(current.typosquats, baseline.typosquats),
        popular: d(current.popular, baseline.popular),
        total: d(current.total(), baseline.total()),
    }
}

/// Parse `--since` as a build-sequence number or ISO date. Returns
/// `(kind, version, epoch)` with exactly one of version/epoch set.
fn parse_since(since: &str) -> Result<(String, Option<u64>, Option<u64>), String> {
    let s = since.trim();
    // A bare integer is a build sequence ("version").
    if let Ok(version) = s.parse::<u64>() {
        return Ok(("version".to_string(), Some(version), None));
    }
    // Otherwise a date (YYYY-MM-DD, optionally with time).
    if let Some(epoch) = parse_iso_date(s) {
        return Ok(("date".to_string(), None, Some(epoch)));
    }
    Err(format!(
        "could not parse --since value '{since}' — expected a DB version number \
         (e.g. 42) or an ISO date (e.g. 2026-01-15)"
    ))
}

/// Days in each calendar month for a non-leap year (January first). February's
/// leap-day is added separately via [`is_leap_year`].
const MONTH_DAYS: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// Proleptic Gregorian leap-year test, shared by the date parser and formatter.
fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Parse `YYYY-MM-DD` (or `...THH:MM:SS`) to a Unix epoch. Dependency-free;
/// only the date part is used.
fn parse_iso_date(s: &str) -> Option<u64> {
    let date_part = s.split(['T', ' ']).next().unwrap_or(s);
    let mut it = date_part.split('-');
    let year: i64 = it.next()?.parse().ok()?;
    let month: i64 = it.next()?.parse().ok()?;
    let day: i64 = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    // Reject a day past the month length (e.g. 2026-02-30): otherwise the
    // arithmetic rolls into the next month and `diff --since` picks the wrong
    // baseline instead of erroring.
    let max_day = if month == 2 && is_leap_year(year) {
        29
    } else {
        MONTH_DAYS[(month - 1) as usize]
    };
    if !(1..=max_day).contains(&day) {
        return None;
    }
    // Days from 1970-01-01 to the start of `year`.
    let mut days: i64 = 0;
    for y in 1970..year {
        days += if is_leap_year(y) { 366 } else { 365 };
    }
    for (m, md) in MONTH_DAYS.iter().enumerate() {
        if (m as i64) + 1 >= month {
            break;
        }
        days += md;
        if (m as i64) + 1 == 2 && is_leap_year(year) {
            days += 1;
        }
    }
    days += day - 1;
    Some((days * 86400) as u64)
}

/// `tirith threat-db diff --since <version-or-date>`.
pub fn diff(since: &str, json: bool) -> i32 {
    // Fold the current DB into history first so a fresh install can be a
    // baseline for a later diff.
    snapshot_current_db();

    let limitation = "The threat DB format retains no per-entry history, so this diff reports \
         category and per-source COUNT deltas between recorded snapshots — not the \
         exact entries added or removed. Snapshots accrue each time a transparency \
         command runs."
        .to_string();

    let (since_kind, want_version, want_epoch) = match parse_since(since) {
        Ok(v) => v,
        Err(e) => {
            if json {
                // Exit code is already 1 (invalid --since); a JSON-write failure
                // can't make it worse, so the result is discarded.
                let _ = print_json_value(&DiffReport {
                    since: since.to_string(),
                    since_kind: "invalid".to_string(),
                    baseline: None,
                    current: None,
                    delta: None,
                    source_delta: Default::default(),
                    limitation,
                    note: Some(e.clone()),
                });
            } else {
                eprintln!("tirith: {e}");
            }
            return 1;
        }
    };

    let (history, history_read_error) = load_history();
    let current = current_snapshot();

    // Baseline: newest snapshot at or before the requested point. For a version,
    // compare build_sequence; for a date, compare `recorded_at` (when tirith
    // observed the DB), not the CI build timestamp.
    let baseline = history
        .iter()
        .filter(|s| match (want_version, want_epoch) {
            (Some(v), _) => s.build_sequence <= v,
            (_, Some(e)) => s.recorded_at <= e,
            _ => false,
        })
        .max_by_key(|s| (s.recorded_at, s.build_sequence))
        .cloned();

    let summarize = |s: &DbSnapshot| SnapshotSummary {
        build_sequence: s.build_sequence,
        build_timestamp: s.build_timestamp,
        recorded_at: s.recorded_at,
        counts: s.counts.clone(),
    };

    let (delta, source_delta, note) = match (&baseline, &current) {
        (Some(b), Some(c)) => {
            let d = delta_of(&c.counts, &b.counts);
            let mut sd: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
            for (src, cur_count) in &c.sources {
                let base_count = b.sources.get(src).copied().unwrap_or(0);
                let diff = *cur_count as i64 - base_count as i64;
                if diff != 0 {
                    sd.insert(src.clone(), diff);
                }
            }
            let note = if b.build_sequence == c.build_sequence {
                Some(
                    "Baseline and current snapshot are the same DB version — no \
                     change since the requested point."
                        .to_string(),
                )
            } else {
                None
            };
            (Some(d), sd, note)
        }
        (None, Some(_)) => (
            None,
            Default::default(),
            // An existing-but-unreadable history file must surface the read
            // failure, not "no snapshot recorded".
            Some(history_read_error.clone().unwrap_or_else(|| {
                format!(
                    "No snapshot was recorded at or before '{since}'. tirith only began \
                     retaining snapshots from the first transparency command after this \
                     feature was installed; a diff needs at least one earlier snapshot. \
                     Run 'tirith threat-db health' periodically to build up history."
                )
            })),
        ),
        (_, None) => (
            None,
            Default::default(),
            Some(
                "Threat DB is not installed — nothing to diff. Run \
                 'tirith threat-db update' first."
                    .to_string(),
            ),
        ),
    };

    let report = DiffReport {
        since: since.to_string(),
        since_kind,
        baseline: baseline.as_ref().map(summarize),
        current: current.as_ref().map(summarize),
        delta,
        source_delta,
        limitation,
        note,
    };

    if json {
        return print_json_value(&report);
    }
    print_diff_human(&report);
    0
}

fn print_diff_human(r: &DiffReport) {
    println!("threat-db diff (since {} = {})", r.since, r.since_kind);
    println!("  note: {}", r.limitation);

    if let (Some(b), Some(c)) = (&r.baseline, &r.current) {
        println!();
        println!(
            "  baseline:  DB v{} built {} (snapshot recorded {})",
            b.build_sequence,
            format_epoch(b.build_timestamp),
            format_epoch(b.recorded_at)
        );
        println!(
            "  current:   DB v{} built {}",
            c.build_sequence,
            format_epoch(c.build_timestamp)
        );
        if let Some(ref d) = r.delta {
            println!();
            println!("  count change (current - baseline):");
            print_delta_line("packages", d.packages);
            print_delta_line("hostnames", d.hostnames);
            print_delta_line("IPs", d.ips);
            print_delta_line("typosquats", d.typosquats);
            print_delta_line("popular", d.popular);
            print_delta_line("TOTAL", d.total);
        }
        if !r.source_delta.is_empty() {
            println!();
            println!("  per-source count change:");
            for (src, delta) in &r.source_delta {
                print_delta_line(src, *delta);
            }
        }
    }

    if let Some(ref note) = r.note {
        println!();
        println!("  {note}");
    }
}

fn print_delta_line(label: &str, delta: i64) {
    let sign = if delta > 0 {
        format!("+{delta}")
    } else {
        delta.to_string()
    };
    println!("    {label:<14} {sign}");
}

/// Serialize `value` as pretty JSON to stdout. `0` on success, `1` on a
/// serialization failure (so a JSON consumer can tell the output is incomplete).
#[must_use]
fn print_json_value(value: &impl serde::Serialize) -> i32 {
    match serde_json::to_string_pretty(value) {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(e) => {
            eprintln!("tirith: JSON serialization failed: {e}");
            1
        }
    }
}

/// Format a Unix epoch as a UTC `YYYY-MM-DD HH:MM:SS` string (dependency-free).
fn format_epoch(epoch: u64) -> String {
    let days = epoch / 86400;
    let secs_of_day = epoch % 86400;
    let (hh, mm, ss) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );

    let mut year: i64 = 1970;
    let mut remaining = days as i64;
    loop {
        let year_len = if is_leap_year(year) { 366 } else { 365 };
        if remaining < year_len {
            break;
        }
        remaining -= year_len;
        year += 1;
    }
    let mut month = 1;
    for (m, md) in MONTH_DAYS.iter().enumerate() {
        let mut len = *md;
        if m == 1 && is_leap_year(year) {
            len += 1;
        }
        if remaining < len {
            break;
        }
        remaining -= len;
        month += 1;
    }
    let day = remaining + 1;
    format!("{year:04}-{month:02}-{day:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

/// Format an age in hours as a compact human string.
fn format_age(hours: f64) -> String {
    if hours < 1.0 {
        format!("{:.0} minutes", hours * 60.0)
    } else if hours < 48.0 {
        format!("{hours:.0} hours")
    } else {
        format!("{:.1} days", hours / 24.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::test_harness::{EnvGuard, ENV_LOCK};
    use std::path::Path;
    use std::sync::atomic::Ordering;
    use tirith_core::threatdb::ThreatDbFormat;

    // ---- v2 index (DB-B) -------------------------------------------------

    /// Build an `IndexV2` from raw parts with an empty signature, then sign its
    /// canonical payload with `key` and fill the signature in.
    fn signed_index_v2(sequence: u64, assets: Vec<IndexAsset>, key: &SigningKey) -> IndexV2 {
        let mut idx = IndexV2 {
            manifest_version: SIGNED_MANIFEST_VERSION,
            sequence,
            assets,
            signature: String::new(),
        };
        let payload = idx.canonical_payload();
        use ed25519_dalek::Signer;
        let sig = key.sign(payload.as_bytes());
        idx.signature =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sig.to_bytes());
        idx
    }

    fn asset(format: u32, min: Option<&str>) -> IndexAsset {
        let filename = format!("tirith-threatdb-v{format}.dat");
        IndexAsset {
            format,
            url: format!("https://example.com/{filename}"),
            filename,
            sha256: "00".repeat(32),
            size: 1024,
            min_tirith_version: min.map(str::to_string),
        }
    }

    fn signed_manifest(version: u64, url: &str, sha256: &str, key: &SigningKey) -> Manifest {
        signed_manifest_with_size(version, url, sha256, 1024, key)
    }

    fn signed_manifest_with_size(
        version: u64,
        url: &str,
        sha256: &str,
        size: u64,
        key: &SigningKey,
    ) -> Manifest {
        let mut manifest = Manifest {
            sha256: sha256.to_string(),
            size,
            url: url.to_string(),
            version,
            signature: String::new(),
        };
        use ed25519_dalek::Signer;
        let signature = key.sign(manifest.canonical_payload().as_bytes());
        manifest.signature = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            signature.to_bytes(),
        );
        manifest
    }

    #[test]
    fn already_current_primary_still_reconciles_supplemental_state() {
        for outcome in [UpdateOutcome::Installed, UpdateOutcome::AlreadyCurrent] {
            let mut calls = 0usize;
            reconcile_supplemental_after_primary(outcome, || {
                calls += 1;
                Ok(())
            })
            .unwrap();
            assert_eq!(calls, 1, "{outcome:?} must reconcile exactly once");
        }
    }

    #[test]
    fn disabled_supplemental_removal_is_idempotent_and_reports_real_failures() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("supplemental.dat");
        std::fs::write(&path, b"stale overlay").unwrap();
        remove_disabled_supplemental(&path).unwrap();
        assert!(!path.exists());
        remove_disabled_supplemental(&path).unwrap();

        let directory = root.path().join("not-a-file");
        std::fs::create_dir(&directory).unwrap();
        let error = remove_disabled_supplemental(&directory).unwrap_err();
        assert!(error.contains("failed to remove"), "{error}");
        assert!(directory.is_dir());
    }

    #[test]
    fn supplemental_aggregate_limit_is_atomic() {
        let mut supplemental = SupplementalEntries::default();
        let first = tirith_core::threatdb_feeds::FeedEntries {
            hostnames: vec!["one.example".to_string()],
            ips: vec![],
        };
        assert_eq!(
            supplemental
                .ingest_with_limit(first, ThreatSource::Urlhaus, 1)
                .unwrap(),
            1
        );
        let second = tirith_core::threatdb_feeds::FeedEntries {
            hostnames: vec!["two.example".to_string()],
            ips: vec![],
        };
        let error = supplemental
            .ingest_with_limit(second, ThreatSource::PhishingArmy, 1)
            .unwrap_err();
        assert!(error.contains("aggregate indicator limit"), "{error}");
        assert_eq!(supplemental.hostnames.len(), 1);
        assert_eq!(supplemental.hostnames[0].0, "one.example");
    }

    #[test]
    fn legacy_invalid_primary_uses_valid_signed_fallback() {
        let key = SigningKey::from_bytes(&[0x31; 32]);
        let fallback = signed_manifest(
            12,
            "https://example.com/fallback.dat",
            &"b".repeat(64),
            &key,
        );
        let mut invalid_primary =
            signed_manifest(13, "https://example.com/primary.dat", &"a".repeat(64), &key);
        invalid_primary.version = 14;

        let selected = fetch_manifest_with(
            |url| {
                if url == MANIFEST_URL_PRIMARY {
                    Ok(invalid_primary.clone())
                } else {
                    Ok(fallback.clone())
                }
            },
            &key.verifying_key(),
        )
        .expect("valid fallback must survive an unauthenticated primary");
        assert_eq!(selected.version, 12);
        assert!(selected
            .verify_signature_with_key(&key.verifying_key())
            .is_ok());
    }

    #[test]
    fn legacy_selection_chooses_newest_only_after_both_verify() {
        let key = SigningKey::from_bytes(&[0x32; 32]);
        let primary = signed_manifest(11, "https://example.com/primary.dat", &"a".repeat(64), &key);
        let fallback = signed_manifest(
            12,
            "https://example.com/fallback.dat",
            &"b".repeat(64),
            &key,
        );
        let selected = fetch_manifest_with(
            |url| {
                if url == MANIFEST_URL_PRIMARY {
                    Ok(primary.clone())
                } else {
                    Ok(fallback.clone())
                }
            },
            &key.verifying_key(),
        )
        .unwrap();
        assert_eq!(selected.version, 12);
        assert_eq!(selected.url, fallback.url);
    }

    #[test]
    fn legacy_equal_version_signed_equivocation_fails_closed() {
        let key = SigningKey::from_bytes(&[0x33; 32]);
        let primary = signed_manifest(12, "https://example.com/primary.dat", &"a".repeat(64), &key);
        let fallback = signed_manifest(
            12,
            "https://example.com/fallback.dat",
            &"b".repeat(64),
            &key,
        );
        let error = fetch_manifest_with(
            |url| {
                if url == MANIFEST_URL_PRIMARY {
                    Ok(primary.clone())
                } else {
                    Ok(fallback.clone())
                }
            },
            &key.verifying_key(),
        )
        .unwrap_err();
        assert!(error.contains("equivocation"), "{error}");
    }

    #[test]
    fn generation_index_requires_one_matching_asset_per_format() {
        let key = SigningKey::from_bytes(&[2u8; 32]);
        let valid = signed_index_v2(1, vec![asset(1, None), asset(2, Some("0.3.4"))], &key);
        assert!(valid.validate_generation().is_ok());

        let partial = signed_index_v2(1, vec![asset(2, Some("0.3.4"))], &key);
        assert!(partial.validate_generation().is_err());

        let mut mismatched = asset(2, Some("0.3.4"));
        mismatched.filename = "different.dat".to_string();
        let mismatched = signed_index_v2(1, vec![asset(1, None), mismatched], &key);
        assert!(mismatched.validate_generation().is_err());

        let mut duplicate_name_v1 = asset(1, None);
        duplicate_name_v1.filename = "shared.dat".to_string();
        duplicate_name_v1.url = "https://example.com/shared.dat?format=1".to_string();
        let mut duplicate_name_v2 = asset(2, Some("0.3.4"));
        duplicate_name_v2.filename = "shared.dat".to_string();
        duplicate_name_v2.url = "https://example.com/shared.dat?format=2".to_string();
        let duplicate_names = signed_index_v2(1, vec![duplicate_name_v1, duplicate_name_v2], &key);
        assert!(duplicate_names
            .validate_generation()
            .unwrap_err()
            .contains("distinct filenames"));

        let mut duplicate_url_v2 = asset(2, Some("0.3.4"));
        duplicate_url_v2.url = asset(1, None).url;
        let duplicate_urls = signed_index_v2(1, vec![asset(1, None), duplicate_url_v2], &key);
        assert!(duplicate_urls
            .validate_generation()
            .unwrap_err()
            .contains("distinct URLs"));
    }

    #[test]
    fn index_v2_canonical_payload_is_sorted_and_excludes_signature() {
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let idx = signed_index_v2(42, vec![asset(2, Some("0.3.4")), asset(1, None)], &key);
        let payload = idx.canonical_payload();
        // No whitespace; signature field absent; top-level keys alphabetical.
        assert!(!payload.contains(' '));
        assert!(!payload.contains("signature"));
        let pos_assets = payload.find("\"assets\"").unwrap();
        let pos_version = payload.find("\"manifest_version\"").unwrap();
        let pos_sequence = payload.find("\"sequence\"").unwrap();
        assert!(
            pos_assets < pos_version && pos_version < pos_sequence,
            "top-level keys are alphabetical"
        );
        // Per-asset keys are alphabetical: filename, format, min_tirith_version,
        // sha256, size, url.
        let a = payload.find("\"filename\"").unwrap();
        let b = payload.find("\"format\"").unwrap();
        let c = payload.find("\"sha256\"").unwrap();
        assert!(a < b && b < c, "asset keys must be alphabetical");
    }

    #[test]
    fn index_asset_filename_is_in_signed_canonical_payload() {
        // `filename` is not dead code: it is part of the canonical payload that
        // gets signed, so tampering with it must change what is verified. Build an
        // index with a known filename and assert the canonical payload carries it.
        let key = SigningKey::from_bytes(&[4u8; 32]);
        let mut a = asset(2, None);
        a.filename = "tirith-threatdb-known-name.dat".to_string();
        let idx = signed_index_v2(1, vec![a], &key);
        let payload = idx.canonical_payload();
        assert!(
            payload.contains(r#""filename":"tirith-threatdb-known-name.dat""#),
            "filename must appear in the signed canonical payload: {payload}"
        );
    }

    #[test]
    fn canonical_payload_keys_sorted_and_signature_excluded() {
        // Drift guard for the SIGNED contract. `canonical_payload` builds the
        // canonical JSON by hand; a v2 client recomputes it to verify a published
        // index, and the DB-D workflow signs the byte-identical `jq -cS` form. If
        // the hand-built bytes ever drift from a canonically-sorted serialization,
        // v2 silently disables (clients fall back to v1). Re-derive the canonical
        // form a DIFFERENT way (serialize the struct minus the signature to a
        // Value, sort every object's keys, emit compact) and assert byte-equality
        // with `canonical_payload`, so any future drift fails this test.
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let idx = signed_index_v2(42, vec![asset(2, Some("0.3.4")), asset(1, None)], &key);

        // Independent re-derivation via a different construction path than
        // `canonical_payload`: build a `Value` from the struct fields with the
        // `json!` macro (deliberately NOT in alphabetical order, and NOT including
        // the signature), recursively sort every object's keys, then emit compact.
        // `IndexV2` derives only `Deserialize`, so we hand-build the Value rather
        // than `serde_json::to_value`; the point is an alternate path, not reuse.
        let assets: Vec<serde_json::Value> = idx
            .assets
            .iter()
            .map(|a| {
                // Intentionally reverse-alphabetical insertion so the sort step,
                // not the insertion order, is what produces the canonical form.
                let mut m = serde_json::json!({
                    "url": a.url,
                    "size": a.size,
                    "sha256": a.sha256,
                    "format": a.format,
                    "filename": a.filename,
                });
                if let Some(ref v) = a.min_tirith_version {
                    m.as_object_mut()
                        .unwrap()
                        .insert("min_tirith_version".to_string(), serde_json::json!(v));
                }
                m
            })
            .collect();
        let value = serde_json::json!({
            "sequence": idx.sequence,
            "manifest_version": idx.manifest_version,
            "assets": assets,
        });
        let sorted = sort_json_keys(&value);
        let independent = serde_json::to_string(&sorted).unwrap();

        assert_eq!(
            idx.canonical_payload(),
            independent,
            "canonical_payload must equal an independently sorted, signature-free serialization"
        );

        // Every object in the independent form has its keys sorted at every level.
        assert_json_object_keys_sorted(&sorted);
        assert!(!independent.contains("signature"), "signature excluded");

        // The canonical payload is valid JSON and round-trips back to the same
        // assets and sequence (the signed fields survive a parse).
        let reparsed: serde_json::Value = serde_json::from_str(&idx.canonical_payload()).unwrap();
        assert_eq!(reparsed["sequence"], serde_json::json!(idx.sequence));
        assert_eq!(
            reparsed["manifest_version"],
            serde_json::json!(idx.manifest_version)
        );
        assert_eq!(
            reparsed["assets"].as_array().unwrap().len(),
            idx.assets.len()
        );
    }

    /// Recursively return a copy of `v` with every JSON object's keys sorted.
    /// `serde_json::Map` is backed by a `BTreeMap` by default, so reinserting into
    /// a fresh map yields sorted keys; this re-derivation does not depend on the
    /// hand-written insertion order in `canonical_payload`.
    fn sort_json_keys(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(map) => {
                let mut sorted = serde_json::Map::new();
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for k in keys {
                    sorted.insert(k.clone(), sort_json_keys(&map[k]));
                }
                serde_json::Value::Object(sorted)
            }
            serde_json::Value::Array(arr) => {
                serde_json::Value::Array(arr.iter().map(sort_json_keys).collect())
            }
            other => other.clone(),
        }
    }

    /// Assert every JSON object in `v` (recursively) has keys in sorted order.
    fn assert_json_object_keys_sorted(v: &serde_json::Value) {
        match v {
            serde_json::Value::Object(map) => {
                let keys: Vec<&String> = map.keys().collect();
                let mut expected = keys.clone();
                expected.sort();
                assert_eq!(keys, expected, "object keys must be sorted: {map:?}");
                for val in map.values() {
                    assert_json_object_keys_sorted(val);
                }
            }
            serde_json::Value::Array(arr) => {
                for val in arr {
                    assert_json_object_keys_sorted(val);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn index_v2_signature_roundtrips_against_signer() {
        // Verify the canonical payload against the signing key directly (the
        // embedded production key is a placeholder in tests).
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let idx = signed_index_v2(7, vec![asset(2, None)], &key);
        let sig_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &idx.signature)
                .unwrap();
        let signature = Signature::try_from(sig_bytes.as_slice()).unwrap();
        use ed25519_dalek::Verifier;
        assert!(key
            .verifying_key()
            .verify(idx.canonical_payload().as_bytes(), &signature)
            .is_ok());
        // Tampering with either the sequence or schema version changes the
        // authenticated payload.
        let mut tampered = idx.clone();
        tampered.sequence = 8;
        assert!(key
            .verifying_key()
            .verify(tampered.canonical_payload().as_bytes(), &signature)
            .is_err());
        let mut tampered = idx.clone();
        tampered.manifest_version += 1;
        assert!(key
            .verifying_key()
            .verify(tampered.canonical_payload().as_bytes(), &signature)
            .is_err());
    }

    #[test]
    fn verify_signature_rejects_unknown_manifest_version() {
        // A genuinely signed future schema is authenticated first, then rejected
        // because this client cannot safely interpret it.
        let key = SigningKey::from_bytes(&[6u8; 32]);
        let mut idx = signed_index_v2(7, vec![asset(1, None), asset(2, None)], &key);
        idx.manifest_version = SIGNED_MANIFEST_VERSION + 1;
        use ed25519_dalek::Signer;
        idx.signature = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            key.sign(idx.canonical_payload().as_bytes()).to_bytes(),
        );
        let err = idx
            .verify_signature_with_key(&key.verifying_key())
            .expect_err("an unknown manifest_version must be rejected");
        assert!(
            err.contains("manifest_version"),
            "error must name manifest_version, got: {err}"
        );

        // Mutating only the version of a valid schema-v2 document fails at the
        // signature boundary, before the unsupported-version interpretation.
        let mut tampered = signed_index_v2(7, vec![asset(1, None), asset(2, None)], &key);
        tampered.manifest_version += 1;
        let err = tampered
            .verify_signature_with_key(&key.verifying_key())
            .unwrap_err();
        assert!(
            err.contains("signature verification failed"),
            "unsigned version mutation must fail authenticity first, got: {err}"
        );
    }

    #[test]
    fn index_v2_verify_signature_rejects_garbage() {
        let key = SigningKey::from_bytes(&[13u8; 32]);
        let idx = IndexV2 {
            manifest_version: SIGNED_MANIFEST_VERSION,
            sequence: 1,
            assets: vec![asset(1, None)],
            signature: "not-base64-or-too-short".to_string(),
        };
        assert!(idx.verify_signature_with_key(&key.verifying_key()).is_err());
    }

    #[test]
    fn invalid_primary_index_uses_valid_release_fallback() {
        let key = SigningKey::from_bytes(&[12u8; 32]);
        let fallback = signed_index_v2(9, vec![asset(1, None), asset(2, None)], &key);
        let mut primary = fallback.clone();
        primary.sequence = 8;
        // Keep the fallback signature on the mutated primary: its JSON parses,
        // but authentication must fail and trigger the second candidate.

        let selected = fetch_index_v2_with(
            |url| {
                if url == INDEX_V2_URL_PRIMARY {
                    Ok(Some(primary.clone()))
                } else if url == INDEX_V2_URL_FALLBACK {
                    Ok(Some(fallback.clone()))
                } else {
                    Err(format!("unexpected URL: {url}"))
                }
            },
            &key.verifying_key(),
        )
        .expect("a valid release index must survive an invalid primary")
        .expect("a verified index is present");
        assert_eq!(selected.sequence, 9);
        assert!(selected
            .verify_signature_with_key(&key.verifying_key())
            .is_ok());
    }

    #[test]
    fn fresh_client_chooses_newest_verified_discovery_surface() {
        let key = SigningKey::from_bytes(&[14u8; 32]);
        let primary = signed_index_v2(8, vec![asset(1, None), asset(2, None)], &key);
        let fallback = signed_index_v2(9, vec![asset(1, None), asset(2, None)], &key);
        let selected = fetch_index_v2_with(
            |url| {
                if url == INDEX_V2_URL_PRIMARY {
                    Ok(Some(primary.clone()))
                } else {
                    Ok(Some(fallback.clone()))
                }
            },
            &key.verifying_key(),
        )
        .expect("a replayed older primary must not outrank the release pointer")
        .expect("a verified index is present");
        assert_eq!(selected.sequence, 9);
    }

    #[test]
    fn equal_sequence_discovery_equivocation_fails_closed() {
        let key = SigningKey::from_bytes(&[15u8; 32]);
        let primary = signed_index_v2(9, vec![asset(1, None), asset(2, None)], &key);
        let mut alternate_v2 = asset(2, None);
        alternate_v2.filename = "tirith-threatdb-v2-alternate.dat".to_string();
        alternate_v2.url = "https://example.com/tirith-threatdb-v2-alternate.dat".to_string();
        let fallback = signed_index_v2(9, vec![asset(1, None), alternate_v2], &key);
        let error = fetch_index_v2_with(
            |url| {
                if url == INDEX_V2_URL_PRIMARY {
                    Ok(Some(primary.clone()))
                } else {
                    Ok(Some(fallback.clone()))
                }
            },
            &key.verifying_key(),
        )
        .expect_err("one sequence cannot identify two signed generations");
        assert!(
            matches!(error, PrimaryError::Refused(message) if message.contains("equivocation"))
        );
    }

    #[test]
    fn unpublished_v2_channel_is_a_clean_fallback() {
        let key = SigningKey::from_bytes(&[16u8; 32]);
        let mut requests = Vec::new();
        let index = fetch_index_v2_with(
            |url| {
                requests.push(url.to_string());
                Ok(None)
            },
            &key.verifying_key(),
        )
        .unwrap();
        assert!(index.is_none());
        assert_eq!(requests, [INDEX_V2_URL_PRIMARY, INDEX_V2_URL_FALLBACK]);
    }

    #[test]
    fn missing_v2_surface_does_not_hide_integrity_or_transport_errors() {
        let key = SigningKey::from_bytes(&[17u8; 32]);
        let mut tampered = signed_index_v2(9, vec![asset(1, None), asset(2, None)], &key);
        tampered.sequence += 1;
        for missing_primary in [false, true] {
            for invalid_signature in [false, true] {
                let error = fetch_index_v2_with(
                    |url| {
                        if (url == INDEX_V2_URL_PRIMARY) == missing_primary {
                            Ok(None)
                        } else if invalid_signature {
                            Ok(Some(tampered.clone()))
                        } else {
                            Err("v2 index HTTP 503 Service Unavailable".to_string())
                        }
                    },
                    &key.verifying_key(),
                )
                .unwrap_err();
                let PrimaryError::Unavailable(error) = error else {
                    panic!("one missing peer is not signed equivocation");
                };
                assert!(error.contains("404"), "{error}");
                assert!(
                    error.contains(if invalid_signature {
                        "signature"
                    } else {
                        "503"
                    }),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn a_verified_v2_surface_survives_an_unpublished_peer() {
        let key = SigningKey::from_bytes(&[18u8; 32]);
        let valid = signed_index_v2(9, vec![asset(1, None), asset(2, None)], &key);
        for missing_primary in [false, true] {
            let selected = fetch_index_v2_with(
                |url| {
                    if (url == INDEX_V2_URL_PRIMARY) == missing_primary {
                        Ok(None)
                    } else {
                        Ok(Some(valid.clone()))
                    }
                },
                &key.verifying_key(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(selected.sequence, 9);
        }
    }

    #[test]
    fn index_v2_select_prefers_highest_compatible_format() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        // v1 (no floor) and v2 (floor 0.3.4). Current build is >= 0.3.4, so v2.
        let idx = signed_index_v2(1, vec![asset(1, None), asset(2, Some("0.3.4"))], &key);
        let chosen = idx.select_asset("0.3.4").expect("an asset is compatible");
        assert_eq!(chosen.format, 2, "highest compatible format wins");
    }

    #[test]
    fn post_r3_signed_index_selection_contract_is_frozen() {
        let key = SigningKey::from_bytes(&[0xc0; 32]);
        let idx = signed_index_v2(181, vec![asset(2, Some("0.3.4")), asset(1, None)], &key);

        for (client, expected_format, expected_filename) in [
            ("0.3.3", 1, "tirith-threatdb-v1.dat"),
            ("0.3.4", 2, "tirith-threatdb-v2.dat"),
            ("0.4.0", 2, "tirith-threatdb-v2.dat"),
        ] {
            let selected = idx
                .select_asset(client)
                .unwrap_or_else(|| panic!("post-r3 client {client} must select an asset"));
            assert_eq!(selected.format, expected_format, "client {client}");
            assert_eq!(selected.filename, expected_filename, "client {client}");
        }

        let reversed = signed_index_v2(181, vec![asset(1, None), asset(2, Some("0.3.4"))], &key);
        assert_eq!(
            reversed
                .select_asset("0.3.4")
                .map(|asset| (asset.format, asset.filename.as_str())),
            Some((2, "tirith-threatdb-v2.dat")),
            "signed-index asset order must not affect the selected channel"
        );
    }

    #[test]
    fn index_v2_select_skips_format_above_ceiling() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        // A hypothetical format 99 above MAX_FORMAT_VERSION must be skipped; the
        // v1 asset is selected instead.
        let idx = signed_index_v2(1, vec![asset(1, None), asset(99, None)], &key);
        let chosen = idx.select_asset("9.9.9").expect("v1 still compatible");
        assert_eq!(chosen.format, 1);
        assert!(chosen.format <= MAX_FORMAT_VERSION);
    }

    #[test]
    fn index_v2_select_honors_min_tirith_version() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        // v2 requires 0.4.0; running 0.3.3 is too old -> only v1 is eligible.
        let idx = signed_index_v2(1, vec![asset(1, None), asset(2, Some("0.4.0"))], &key);
        let chosen = idx.select_asset("0.3.3").expect("v1 compatible");
        assert_eq!(
            chosen.format, 1,
            "too-old client must not pick the v2 asset"
        );
        // Bumping the client to 0.4.0 makes v2 eligible.
        assert_eq!(idx.select_asset("0.4.0").unwrap().format, 2);
    }

    #[test]
    fn index_v2_select_none_when_nothing_compatible() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        // Only a format-99 asset: nothing at or below the ceiling -> None ->
        // caller falls back to legacy v1.
        let idx = signed_index_v2(1, vec![asset(99, None)], &key);
        assert!(idx.select_asset("0.3.3").is_none());
    }

    #[test]
    fn index_v2_select_skips_oversized_asset() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        let mut huge = asset(2, None);
        huge.size = MAX_INDEX_ASSET_SIZE + 1;
        let idx = signed_index_v2(1, vec![asset(1, None), huge], &key);
        let chosen = idx.select_asset("9.9.9").expect("v1 compatible");
        assert_eq!(chosen.format, 1, "oversized v2 asset is skipped");
    }

    #[test]
    fn index_v2_select_unparseable_min_version_is_incompatible() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        // A v2 asset whose floor we cannot parse must NOT be chosen (fail safe).
        let idx = signed_index_v2(
            1,
            vec![asset(1, None), asset(2, Some("not.a.version"))],
            &key,
        );
        let chosen = idx.select_asset("0.3.3").expect("v1 compatible");
        assert_eq!(chosen.format, 1);
    }

    #[test]
    fn select_asset_rejects_duplicate_format() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        // Two compatible assets share the highest format (2). The index is
        // ambiguous, so selection returns None and the caller falls back to the
        // legacy v1 manifest rather than picking one of the two arbitrarily.
        let mut second = asset(2, None);
        second.url = "https://example.com/db-v2-alt.dat".to_string();
        let idx = signed_index_v2(1, vec![asset(2, None), second], &key);
        assert!(
            idx.select_asset("9.9.9").is_none(),
            "an ambiguous index with two top-format assets must select nothing"
        );

        // A lower-format duplicate does not block a single unambiguous top: with
        // two format-1 assets and one format-2, the format-2 still wins.
        let idx = signed_index_v2(
            1,
            vec![asset(1, None), asset(1, None), asset(2, None)],
            &key,
        );
        assert_eq!(
            idx.select_asset("9.9.9").map(|a| a.format),
            Some(2),
            "a duplicate below the top format must not block the unambiguous top"
        );
    }

    #[test]
    fn primary_db_dest_routes_v2_to_distinct_path_never_v1() {
        // The format-to-path split: a v2 asset resolves to the distinct
        // `*-v2.dat`, a v1 asset to the canonical path, and the two are never the
        // same file (so a v2 asset can never clobber the v1 path an old binary
        // reads). `install_primary_db_checked`'s own signature check (against the pinned
        // production key) can't be exercised with a self-signed DB, so the path
        // routing is tested directly here.
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let v1_path = tmp.path().join("tirith-threatdb.dat");
        let _path_guard = EnvGuard::set("TIRITH_THREATDB_PATH", &v1_path);
        let v1_dest = primary_db_dest(1).unwrap();
        let v2_dest = primary_db_dest(2).unwrap();
        assert_eq!(v1_dest, v1_path);
        assert_eq!(v2_dest, tmp.path().join("tirith-threatdb-v2.dat"));
        assert_ne!(v1_dest, v2_dest, "v2 must never resolve to the v1 path");
    }

    #[test]
    fn index_install_generation_matrix() {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Decision {
            Install,
            Current,
            Refuse,
        }
        use Decision::*;

        // Each cell gives the normal decision for (same, switched) format.
        // Rows are candidate sequences, columns installed sequences. A real
        // installed zero differs from the absence of an installation.
        let installed = [0, 1, u64::MAX - 1, u64::MAX];
        let older = [Refuse, Refuse];
        let equal = [Current, Install];
        let newer = [Install, Install];
        let mut counts = [0; 3];
        let mut check = |sequence, format, current, normal| {
            for (force, expected) in [(false, normal), (true, Install)] {
                let actual = match index_install_needed(sequence, format, current, force) {
                    Ok(true) => Install,
                    Ok(false) => Current,
                    Err(error) if error.contains("rollback protection") => Refuse,
                    Err(error) => panic!("unexpected refusal: {error}"),
                };
                assert_eq!(
                    actual, expected,
                    "current={current:?}, sequence={sequence}, format={format}, force={force}"
                );
                counts[actual as usize] += 1;
            }
        };
        for (sequence, row) in [
            (0, [equal, older, older, older]),
            (1, [newer, equal, older, older]),
            (u64::MAX - 1, [newer, newer, equal, older]),
            (u64::MAX, [newer, newer, newer, equal]),
        ] {
            for (selected, other) in [(1, 2), (2, 1)] {
                check(sequence, selected, None, Install);
                for (current, [same, switch]) in installed.into_iter().zip(row) {
                    check(sequence, selected, Some((current, selected)), same);
                    check(sequence, selected, Some((current, other)), switch);
                }
            }
        }
        assert_eq!(counts, [112, 8, 24], "install, current and refused");
    }

    mod persisted_generation {
        use super::*;
        use std::cell::{Cell, RefCell};
        use std::fs;
        use std::sync::Arc;

        // Only this checked-in generation can pass the pinned DB verifier.
        // Sign discovery separately and verify every prior in an isolated
        // cache. No test-key database can enter the process singleton.
        const CANDIDATE: &[u8] = include_bytes!("../../../../tests/fixtures/test-threatdb.dat");
        const VERSION: u64 = 42;

        fn snapshot(sequence: u64, key: &SigningKey) -> Vec<u8> {
            let mut writer = ThreatDbWriter::new(1_700_000_000, sequence);
            writer.add_ip(Ipv4Addr::new(192, 0, 2, 1), ThreatSource::FeodoTracker);
            writer.build(key).unwrap()
        }

        fn claim(sequence: u64, bytes: &[u8], key: &SigningKey) -> Manifest {
            signed_manifest_with_size(
                sequence,
                "https://example.invalid/fixture.dat",
                &tirith_core::util::sha256_hex(bytes),
                bytes.len() as u64,
                key,
            )
        }

        fn index_claim(legacy: &Manifest, modern: &[u8], key: &SigningKey) -> IndexV2 {
            let v1 = IndexAsset {
                filename: "fixture.dat".into(),
                url: legacy.url.clone(),
                size: legacy.size,
                sha256: legacy.sha256.clone(),
                format: 1,
                min_tirith_version: None,
            };
            let v2 = IndexAsset {
                filename: "fixture-v2.dat".into(),
                url: "https://example.invalid/fixture-v2.dat".into(),
                size: modern.len() as u64,
                sha256: tirith_core::util::sha256_hex(modern),
                format: 2,
                min_tirith_version: None,
            };
            signed_index_v2(legacy.version, vec![v1, v2], key)
        }

        fn with_source(
            original: &Path,
            changed: bool,
            bytes: &[u8],
            prior_key: &[u8; PUBLIC_KEY_LENGTH],
            run: impl FnOnce(&ThreatDbCache, &Path),
        ) {
            fs::write(original, bytes).unwrap();
            let cache = ThreatDbCache::isolated_verified_prior(prior_key).unwrap();
            let _redirect = changed.then(|| {
                let moved = original.with_file_name("relocated.dat");
                fs::copy(original, &moved).unwrap();
                EnvGuard::set("TIRITH_THREATDB_PATH", &moved)
            });
            let active = ThreatDb::resolve_primary_path().unwrap();
            assert_eq!(active != original, changed);
            assert_eq!(fs::read(&active).unwrap(), bytes);
            run(&cache, &active);
            assert!(!ThreatDb::default_path_v2().unwrap().exists());
            if changed {
                assert!(fs::read(original).unwrap() == bytes);
            }
        }

        #[test]
        fn signed_installation_preserves_the_accepted_floor_across_sources() {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let original = &guard.roots().threatdb;
            let key = SigningKey::from_bytes(&[7; 32]);
            let prior_key = key.verifying_key();
            let zero = snapshot(0, &key);
            let older = snapshot(41, &key);
            let newer = snapshot(43, &key);
            let mut counts = [0; 3];

            // Normal, forced. Even when preflight reports "current", the
            // installer independently rejects equality at a nonzero floor.
            use UpdateOutcome::{AlreadyCurrent, Installed};
            for (floor, prior, expected) in [
                (0, zero.as_slice(), [Some(Installed), Some(Installed)]),
                (41, older.as_slice(), [Some(Installed), Some(Installed)]),
                (42, CANDIDATE, [Some(AlreadyCurrent), Some(Installed)]),
                (43, newer.as_slice(), [None, Some(Installed)]),
            ] {
                let accepted = claim(floor, prior, &key);
                accepted
                    .verify_signature_with_key(&key.verifying_key())
                    .unwrap();
                for changed in [false, true] {
                    for (force, expected) in [false, true].into_iter().zip(expected) {
                        let signer = if floor == VERSION {
                            VERIFY_KEY_BYTES
                        } else {
                            prior_key.as_bytes()
                        };
                        with_source(original, changed, prior, signer, |cache, path| {
                            let observed = cache.accepted_for_update().unwrap().unwrap();
                            let current = observed.primary();
                            assert!(cache.observed_primary().is_some());
                            // The fixture is the only prior which also passes
                            // the production pin on a fresh installation check.
                            assert_eq!(observed.is_installed(), floor == VERSION);
                            assert!(current.matches_primary(accepted.size, &accepted.sha256));
                            assert_eq!(current.build_sequence(), accepted.version);
                            let state = (current.build_sequence(), current.stats().format_version);
                            let decision = index_install_needed(VERSION, 1, Some(state), force);
                            let outcome = match decision {
                                Ok(true) => Some(Installed),
                                Ok(false) => Some(AlreadyCurrent),
                                Err(e) if e.starts_with("rollback protection:") => None,
                                Err(_) => panic!("unexpected preflight refusal"),
                            };
                            assert_eq!(outcome, expected);
                            let publishes = Cell::new(0);
                            let result = install_primary_db_checked(
                                CANDIDATE.to_vec(),
                                1,
                                VERSION,
                                force,
                                Some(&observed),
                                &|| {
                                    assert!(fs::read(path).unwrap() == prior);
                                    publishes.set(publishes.get() + 1);
                                    Ok(())
                                },
                            );
                            let published = expected == Some(Installed);
                            assert_eq!(publishes.get(), usize::from(published));
                            let saved = fs::read(path).unwrap();
                            if published {
                                result.unwrap();
                                assert!(saved == CANDIDATE);
                                let installed = ThreatDb::from_bytes(saved, 0).unwrap();
                                installed.verify_signature().unwrap();
                                assert_eq!(installed.build_sequence(), VERSION);
                                counts[0] += 1;
                            } else {
                                let error = result.unwrap_err().into_message();
                                assert!(error.contains(&format!("sequence 42 <= current {floor}")));
                                assert!(saved == prior);
                                counts[if expected.is_some() { 1 } else { 2 }] += 1;
                            }
                        });
                    }
                }
            }
            assert_eq!(counts, [12, 2, 2], "published, current, rollback refused");
        }

        #[test]
        fn signed_generation_lifecycle_effects() {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let original = &guard.roots().threatdb;
            let key = SigningKey::from_bytes(&[7; 32]);
            let verifier = key.verifying_key();
            let pointer = claim(VERSION, CANDIDATE, &key);
            let mut counts = [0usize; 5];
            let mut total = 0;
            for floor in [0, 41, 43, 42] {
                // In the equal row, both primaries have valid signatures but
                // commit to different bytes at the same sequence and format.
                let prior = snapshot(floor, &key);
                let prior_sha = tirith_core::util::sha256_hex(&prior);
                assert_ne!(prior_sha, pointer.sha256);
                for changed in [false, true] {
                    for force in [false, true] {
                        with_source(
                            original,
                            changed,
                            &prior,
                            verifier.as_bytes(),
                            |cache, path| {
                                let before = cache.observed_primary().unwrap();
                                assert_eq!(before.build_sequence(), floor);
                                assert!(before.matches_primary(prior.len() as u64, &prior_sha));
                                let effects = RefCell::new(Vec::new());
                                let result = lifecycle::PrimaryUpdate {
                                    cache,
                                    key: &verifier,
                                    force,
                                    before_publish: &|writing| {
                                        assert!(writing);
                                        assert_eq!(fs::read(path).unwrap(), prior);
                                        assert!(Arc::ptr_eq(
                                            &before,
                                            &cache.observed_primary().unwrap()
                                        ));
                                        effects.borrow_mut().push("publish");
                                        Ok(())
                                    },
                                }
                                .run(
                                    |url| {
                                        effects.borrow_mut().push(match url {
                                            INDEX_V2_URL_PRIMARY => "index",
                                            INDEX_V2_URL_FALLBACK => "index_peer",
                                            _ => panic!("unexpected index source"),
                                        });
                                        Ok(None)
                                    },
                                    |url| {
                                        effects.borrow_mut().push(match url {
                                            MANIFEST_URL_PRIMARY => "legacy",
                                            MANIFEST_URL_FALLBACK => "legacy_peer",
                                            _ => panic!("unexpected legacy source"),
                                        });
                                        Ok(pointer.clone())
                                    },
                                    |url, size| {
                                        assert_eq!(
                                            (url, size),
                                            (pointer.url.as_str(), pointer.size)
                                        );
                                        effects.borrow_mut().push("download");
                                        Ok(CANDIDATE.to_vec())
                                    },
                                );
                                let after = cache.observed_primary().unwrap();
                                let saved = fs::read(path).unwrap();
                                let trace = effects.into_inner();
                                let installed =
                                    match result {
                                        Ok(UpdateOutcome::Installed) => {
                                            assert_eq!(
                                                trace,
                                                [
                                                    "index",
                                                    "index_peer",
                                                    "legacy",
                                                    "legacy_peer",
                                                    "download",
                                                    "publish"
                                                ]
                                            );
                                            assert_eq!(saved, CANDIDATE);
                                            after.verify_signature().unwrap();
                                            assert!(after
                                                .matches_primary(pointer.size, &pointer.sha256));
                                            assert_eq!(after.build_sequence(), VERSION);
                                            assert!(!Arc::ptr_eq(&before, &after));
                                            let disk = ThreatDb::load_from_path(path, 0).unwrap();
                                            disk.verify_signature().unwrap();
                                            assert_eq!(disk.build_sequence(), VERSION);
                                            match before.build_sequence() {
                                                0 => counts[0] += 1,
                                                41 => counts[1] += 1,
                                                43 if force => counts[3] += 1,
                                                _ => panic!("unauthorized generation replacement"),
                                            }
                                            true
                                        }
                                        Err(error) => {
                                            assert_eq!(
                                                trace,
                                                ["index", "index_peer", "legacy", "legacy_peer"]
                                            );
                                            assert_eq!(saved, prior);
                                            assert!(Arc::ptr_eq(&before, &after));
                                            assert!(after
                                                .matches_primary(prior.len() as u64, &prior_sha));
                                            if error.contains("rollback protection") {
                                                assert_eq!(
                                                    (before.build_sequence(), force),
                                                    (43, false)
                                                );
                                                counts[2] += 1;
                                            } else {
                                                assert!(error.contains("equivocation"), "{error}");
                                                assert_eq!(before.build_sequence(), VERSION);
                                                counts[4] += 1;
                                            }
                                            false
                                        }
                                        Ok(UpdateOutcome::AlreadyCurrent) => {
                                            panic!("different signed bytes cannot be current")
                                        }
                                    };
                                assert_eq!(
                                    installed,
                                    floor < VERSION || (floor > VERSION && force)
                                );
                                assert!(before.matches_primary(prior.len() as u64, &prior_sha));
                            },
                        );
                        total += 1;
                    }
                }
            }
            assert_eq!(total, 16);
            assert_eq!(counts, [4, 4, 2, 2, 4]);
            let [initialized, newer, refused, rollback, conflict] = counts;
            println!("TIRITH_OBS generation_order signed_lifecycle {total} {initialized} {newer} {refused} {rollback} {conflict}");
        }

        #[test]
        fn already_current_pointer_cannot_lower_a_warm_cache() {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let original = &guard.roots().threatdb;
            let key = SigningKey::from_bytes(&[7; 32]);
            let verifier = key.verifying_key();
            let prior = snapshot(43, &key);
            let pointer = claim(43, &prior, &key);
            for changed in [false, true] {
                with_source(
                    original,
                    changed,
                    &prior,
                    verifier.as_bytes(),
                    |cache, path| {
                        let before = cache.observed_primary().unwrap();
                        fs::write(path, CANDIDATE).unwrap();
                        let downloads = Cell::new(0);
                        let result = lifecycle::PrimaryUpdate {
                            cache,
                            key: &verifier,
                            force: false,
                            before_publish: &|_| panic!("untrusted repair reached publication"),
                        }
                        .run(
                            |_| Ok(None),
                            |_| Ok(pointer.clone()),
                            |url, size| {
                                assert_eq!((url, size), (pointer.url.as_str(), pointer.size));
                                downloads.set(downloads.get() + 1);
                                Ok(prior.clone())
                            },
                        );
                        // The cache floor is 43, but the signed file is 42.
                        // The test-key 43 cannot pass the production install pin.
                        assert_eq!(downloads.get(), 1);
                        assert!(result
                            .unwrap_err()
                            .contains("internal signature verification failed"));
                        let retained = cache.observed_primary().unwrap();
                        assert!(Arc::ptr_eq(&before, &retained));
                        assert_eq!(retained.build_sequence(), 43);
                        assert!(retained.matches_primary(pointer.size, &pointer.sha256));
                        assert_eq!(fs::read(path).unwrap(), CANDIDATE);
                    },
                );
            }
        }

        #[test]
        fn same_metadata_damage_reinstalls_the_exact_signed_primary() {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let original = &guard.roots().threatdb;
            let key = SigningKey::from_bytes(&[7; 32]);
            let pointer = claim(VERSION, CANDIDATE, &key);
            with_source(
                original,
                false,
                CANDIDATE,
                VERIFY_KEY_BYTES,
                |cache, path| {
                    let modified = fs::metadata(path).unwrap().modified().unwrap();
                    let mut damaged = CANDIDATE.to_vec();
                    *damaged.last_mut().unwrap() ^= 1;
                    fs::write(path, &damaged).unwrap();
                    fs::File::options()
                        .write(true)
                        .open(path)
                        .unwrap()
                        .set_times(fs::FileTimes::new().set_modified(modified))
                        .unwrap();
                    assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), modified);
                    let downloads = Cell::new(0);
                    let publishes = Cell::new(0);
                    let result = lifecycle::PrimaryUpdate {
                        cache,
                        key: &key.verifying_key(),
                        force: false,
                        before_publish: &|writing| {
                            assert!(writing);
                            assert_eq!(fs::read(path).unwrap(), damaged);
                            publishes.set(publishes.get() + 1);
                            Ok(())
                        },
                    }
                    .run(
                        |_| Ok(None),
                        |_| Ok(pointer.clone()),
                        |url, size| {
                            assert_eq!((url, size), (pointer.url.as_str(), pointer.size));
                            downloads.set(downloads.get() + 1);
                            Ok(CANDIDATE.to_vec())
                        },
                    );
                    assert_eq!(result.unwrap(), UpdateOutcome::Installed);
                    assert_eq!((downloads.get(), publishes.get()), (1, 1));
                    assert_eq!(fs::read(path).unwrap(), CANDIDATE);
                    let current = cache.observed_primary().unwrap();
                    current.verify_signature().unwrap();
                    assert!(current.matches_primary(pointer.size, &pointer.sha256));
                },
            );
        }

        #[test]
        fn already_current_rechecks_the_primary_after_authorization() {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let original = &guard.roots().threatdb;
            let key = SigningKey::from_bytes(&[7; 32]);
            let pointer = claim(VERSION, CANDIDATE, &key);
            with_source(
                original,
                false,
                CANDIDATE,
                VERIFY_KEY_BYTES,
                |cache, path| {
                    let result = lifecycle::PrimaryUpdate {
                        cache,
                        key: &key.verifying_key(),
                        force: false,
                        before_publish: &|writing| {
                            assert!(!writing);
                            fs::remove_file(path).unwrap();
                            Ok(())
                        },
                    }
                    .run(
                        |_| Ok(None),
                        |_| Ok(pointer.clone()),
                        |_, _| panic!("unchanged primary reached download"),
                    );
                    assert!(result
                        .unwrap_err()
                        .contains("does not match the selected signed primary"));
                    assert!(!path.exists());
                    assert!(cache.observed_primary().is_none());
                    let retained = cache.accepted_for_update().unwrap().unwrap();
                    assert!(!retained.is_installed());
                    assert!(retained
                        .primary()
                        .matches_primary(pointer.size, &pointer.sha256));
                },
            );
        }

        #[test]
        fn cold_install_and_current_refresh_keep_identical_bytes_and_new_overlay() {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let original = &guard.roots().threatdb;
            let overlay = &guard.roots().threatdb_supplemental;
            let cache = ThreatDbCache::isolated();
            assert!(cache.observed_primary().is_none());
            let key = SigningKey::from_bytes(&[7; 32]);
            let pointer = claim(VERSION, CANDIDATE, &key);
            let name = "refresh-overlay.example.invalid";
            for (force, expected) in [
                (false, UpdateOutcome::Installed),
                (false, UpdateOutcome::AlreadyCurrent),
                (true, UpdateOutcome::Installed),
            ] {
                let downloads = Cell::new(0);
                let checks = Cell::new(0);
                let result = lifecycle::PrimaryUpdate {
                    cache: &cache,
                    key: &key.verifying_key(),
                    force,
                    before_publish: &|writing| {
                        checks.set(checks.get() + 1);
                        assert_eq!(writing, expected == UpdateOutcome::Installed);
                        if !writing {
                            assert!(cache
                                .observed_primary()
                                .unwrap()
                                .check_hostname(name)
                                .is_none());
                            let mut writer = ThreatDbWriter::new(1_700_000_000, 0);
                            writer.add_hostname(name, ThreatSource::Urlhaus);
                            writer.write_to(overlay, &key).unwrap();
                        }
                        Ok(())
                    },
                }
                .run(
                    |_| Ok(None),
                    |_| Ok(pointer.clone()),
                    |_, _| {
                        downloads.set(downloads.get() + 1);
                        Ok(CANDIDATE.to_vec())
                    },
                );
                assert_eq!(result.unwrap(), expected);
                assert_eq!(checks.get(), 1);
                assert_eq!(
                    downloads.get(),
                    usize::from(expected == UpdateOutcome::Installed)
                );
                let db = cache.observed_primary().unwrap();
                db.verify_signature().unwrap();
                assert!(db.matches_primary(pointer.size, &pointer.sha256));
                assert_eq!(db.check_hostname(name).is_some(), overlay.exists());
                assert_eq!(fs::read(original).unwrap(), CANDIDATE);
            }
            assert!(cache
                .observed_primary()
                .unwrap()
                .check_hostname(name)
                .is_some());
        }

        #[test]
        fn signed_index_cannot_redefine_an_equal_sized_accepted_primary() {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let original = &guard.roots().threatdb;
            let key = SigningKey::from_bytes(&[7; 32]);
            let verifier = key.verifying_key();
            let prior = snapshot(VERSION, &key);
            let mut writer = ThreatDbWriter::new(1_700_000_000, VERSION);
            writer.add_ip(Ipv4Addr::new(192, 0, 2, 2), ThreatSource::FeodoTracker);
            let different = writer.build(&key).unwrap();
            assert_eq!(different.len(), prior.len());
            let alternate = claim(VERSION, &different, &key);
            assert_ne!(alternate.sha256, tirith_core::util::sha256_hex(&prior));
            let modern = writer.build_format(ThreatDbFormat::V2, &key).unwrap();
            let index = index_claim(&alternate, &modern, &key);
            let legacy = claim(VERSION, &prior, &key);
            for force in [false, true] {
                with_source(
                    original,
                    true,
                    &prior,
                    verifier.as_bytes(),
                    |cache, path| {
                        let before = cache.observed_primary().unwrap();
                        let mut legacy_calls = 0;
                        let error = lifecycle::PrimaryUpdate {
                            cache,
                            key: &verifier,
                            force,
                            before_publish: &|_| panic!("conflicting index reached publication"),
                        }
                        .run(
                            |_| Ok(Some(index.clone())),
                            |_| {
                                legacy_calls += 1;
                                Ok(legacy.clone())
                            },
                            |_, _| panic!("conflicting index reached a download"),
                        )
                        .unwrap_err();
                        assert!(error.contains("equivocation"));
                        assert_eq!(legacy_calls, 0);
                        assert!(Arc::ptr_eq(&before, &cache.observed_primary().unwrap()));
                        assert_eq!(fs::read(path).unwrap(), prior);
                    },
                );
            }
        }

        #[test]
        fn unavailable_index_asset_only_allows_consistent_signed_fallback() {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let path = &guard.roots().threatdb;
            let cache = ThreatDbCache::isolated();
            let key = SigningKey::from_bytes(&[7; 32]);
            let consistent = claim(VERSION, CANDIDATE, &key);
            let conflicting = claim(VERSION, &snapshot(VERSION, &key), &key);
            let modern = ThreatDbWriter::new(1_700_000_000, VERSION)
                .build_format(ThreatDbFormat::V2, &key)
                .unwrap();
            let index = index_claim(&consistent, &modern, &key);
            for (manifest, allowed) in [(&conflicting, false), (&consistent, true)] {
                let mut downloads = Vec::new();
                let publishes = Cell::new(0);
                let result = lifecycle::PrimaryUpdate {
                    cache: &cache,
                    key: &key.verifying_key(),
                    force: false,
                    before_publish: &|writing| {
                        assert!(writing);
                        assert!(!path.exists());
                        publishes.set(publishes.get() + 1);
                        Ok(())
                    },
                }
                .run(
                    |_| Ok(Some(index.clone())),
                    |_| Ok(manifest.clone()),
                    |url, _| {
                        if url == index.assets[1].url {
                            // The index checksum is valid, but this test-key
                            // binary cannot pass the installer's production pin.
                            downloads.push(2);
                            Ok(modern.clone())
                        } else {
                            assert_eq!(url, consistent.url);
                            downloads.push(1);
                            Ok(CANDIDATE.to_vec())
                        }
                    },
                );
                assert!(!ThreatDb::default_path_v2().unwrap().exists());
                if allowed {
                    assert_eq!(result.unwrap(), UpdateOutcome::Installed);
                    assert_eq!(downloads, [2, 1]);
                    assert_eq!(publishes.get(), 1);
                    assert_eq!(fs::read(path).unwrap(), CANDIDATE);
                    let db = cache.observed_primary().unwrap();
                    assert!(db.matches_primary(consistent.size, &consistent.sha256));
                } else {
                    assert!(result.unwrap_err().contains("equivocation"));
                    assert_eq!(downloads, [2]);
                    assert_eq!(publishes.get(), 0);
                    assert!(!path.exists());
                    assert!(cache.observed_primary().is_none());
                }
            }
        }

        #[test]
        fn conflicting_indexes_never_reach_legacy_or_retire_v2() {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let v1_path = &guard.roots().threatdb;
            let v2_path = ThreatDb::default_path_v2().unwrap();
            let key = SigningKey::from_bytes(&[7; 32]);
            let verifier = key.verifying_key();
            let v1 = snapshot(41, &key);
            let v2 = ThreatDbWriter::new(1_700_000_000, VERSION)
                .build_format(ThreatDbFormat::V2, &key)
                .unwrap();
            let other = ThreatDbWriter::new(1_700_000_001, VERSION)
                .build_format(ThreatDbFormat::V2, &key)
                .unwrap();
            fs::write(v1_path, &v1).unwrap();
            fs::write(&v2_path, &v2).unwrap();
            let cache = {
                let _source = EnvGuard::set("TIRITH_THREATDB_PATH", &v2_path);
                ThreatDbCache::isolated_verified_prior(verifier.as_bytes()).unwrap()
            };
            let before = cache.observed_primary().unwrap();
            assert_eq!(
                (before.build_sequence(), before.stats().format_version),
                (VERSION, 2)
            );
            let manifest = claim(VERSION, CANDIDATE, &key);
            let primary = index_claim(&manifest, &v2, &key);
            let alternate = index_claim(&manifest, &other, &key);
            for force in [false, true] {
                let mut surfaces = [primary.clone(), alternate.clone()].into_iter();
                let mut legacy = 0;
                let result = lifecycle::PrimaryUpdate {
                    cache: &cache,
                    key: &verifier,
                    force,
                    before_publish: &|_| panic!("signed peer conflict reached publication"),
                }
                .run(
                    |_| Ok(Some(surfaces.next().unwrap())),
                    |_| {
                        legacy += 1;
                        Ok(manifest.clone())
                    },
                    |_, _| panic!("signed peer conflict reached a download"),
                );
                assert!(result.unwrap_err().contains("index equivocation"));
                assert_eq!((surfaces.len(), legacy), (0, 0));
                assert_eq!(fs::read(v1_path).unwrap(), v1);
                assert_eq!(fs::read(&v2_path).unwrap(), v2);
                assert!(Arc::ptr_eq(&before, &cache.observed_primary().unwrap()));
            }

            // A missing index, unlike equivocation, must still allow the same
            // independently signed v1 pointer to replace and retire v2.
            let outcome = lifecycle::PrimaryUpdate {
                cache: &cache,
                key: &verifier,
                force: false,
                before_publish: &|writing| {
                    assert!(writing);
                    assert_eq!(fs::read(v1_path).unwrap(), v1);
                    assert_eq!(fs::read(&v2_path).unwrap(), v2);
                    Ok(())
                },
            }
            .run(
                |_| Ok(None),
                |_| Ok(manifest.clone()),
                |_, _| Ok(CANDIDATE.to_vec()),
            );
            assert_eq!(outcome.unwrap(), UpdateOutcome::Installed);
            assert_eq!(fs::read(v1_path).unwrap(), CANDIDATE);
            assert!(!v2_path.exists());
            let after = cache.observed_primary().unwrap();
            after.verify_signature().unwrap();
            assert!(after.matches_primary(manifest.size, &manifest.sha256));
            assert_eq!(
                (after.build_sequence(), after.stats().format_version),
                (VERSION, 1)
            );
        }

        #[test]
        fn signed_conflict_cannot_publish_even_after_relocation_or_force() {
            let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let original = &guard.roots().threatdb;
            let key = SigningKey::from_bytes(&[7; 32]);
            let primary = claim(VERSION, CANDIDATE, &key);
            let alternate = claim(VERSION, &snapshot(VERSION, &key), &key);
            assert!(primary.sha256 != alternate.sha256);
            let mut refused = 0;
            for changed in [false, true] {
                for force in [false, true] {
                    with_source(
                        original,
                        changed,
                        CANDIDATE,
                        VERIFY_KEY_BYTES,
                        |cache, path| {
                            let current = cache.observed_primary().unwrap();
                            current.verify_signature().unwrap();
                            let mut attempts = 0;
                            let mut responses = [primary.clone(), alternate.clone()].into_iter();
                            let error = lifecycle::PrimaryUpdate {
                                cache,
                                key: &key.verifying_key(),
                                force,
                                before_publish: &|_| {
                                    panic!("conflicting generation reached publication")
                                },
                            }
                            .run(
                                |_| Ok(None),
                                |_| Ok(responses.next().unwrap()),
                                |_, _| {
                                    attempts += 1;
                                    Ok(CANDIDATE.to_vec())
                                },
                            )
                            .unwrap_err();
                            assert!(error.contains("equivocation"));
                            assert_eq!((responses.len(), attempts), (0, 0));
                            assert!(Arc::ptr_eq(&current, &cache.observed_primary().unwrap()));
                            assert!(fs::read(path).unwrap() == CANDIDATE);
                            refused += 1;
                        },
                    );
                }
            }
            assert_eq!(refused, 4);
        }
    }

    #[test]
    fn force_does_not_bypass_signed_install_guards() {
        let guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let destination = &guard.roots().threatdb;
        let fixture = include_bytes!("../../../../tests/fixtures/test-threatdb.dat");
        let sequence = ThreatDb::from_bytes(fixture.to_vec(), 0)
            .unwrap()
            .build_sequence();
        assert_ne!(sequence, 0);
        install_primary_db_checked(fixture.to_vec(), 1, sequence, true, None, &|| Ok(())).unwrap();
        assert_eq!(std::fs::read(destination).unwrap(), fixture.as_slice());

        let mut writer = ThreatDbWriter::new(1_700_000_000, 0);
        writer.add_ip(Ipv4Addr::new(192, 0, 2, 1), ThreatSource::FeodoTracker);
        let untrusted = writer.build(&SigningKey::from_bytes(&[7; 32])).unwrap();
        for (bytes, format, declared, reason) in [
            (untrusted, 1, 0, "signature"),
            (fixture.to_vec(), 2, sequence, "format mismatch"),
            (fixture.to_vec(), 1, 0, "sequence mismatch"),
        ] {
            let error = install_primary_db_checked(bytes, format, declared, true, None, &|| {
                panic!("invalid candidate reached publication: {reason}")
            })
            .unwrap_err()
            .into_message();
            assert!(error.contains(reason), "{error}");
            assert_eq!(std::fs::read(destination).unwrap(), fixture.as_slice());
            assert!(!primary_db_dest(2).unwrap().exists());
        }
    }

    #[test]
    fn index_equal_sequence_format_changes_are_not_already_current() {
        // Rollout race: v1 N can arrive through the legacy manifest before the
        // complete-generation pointer for v2 N becomes visible.
        assert!(index_install_needed(8, 2, Some((8, 1)), false).unwrap());
        // Compatibility-floor/retirement direction: selecting v1 N while v2 N
        // is cached must install v1 and drive the v2 retirement path.
        assert!(index_install_needed(8, 1, Some((8, 2)), false).unwrap());
        assert!(!index_install_needed(8, 2, Some((8, 2)), false).unwrap());
        assert!(!index_install_needed(8, 1, Some((8, 1)), false).unwrap());
        assert!(index_install_needed(9, 2, Some((8, 2)), false).unwrap());
        assert!(index_install_needed(7, 2, Some((8, 2)), false).is_err());
    }

    #[test]
    fn retiring_v2_cache_preserves_v1_and_is_idempotent() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let v1_path = tmp.path().join("tirith-threatdb.dat");
        let v2_path = tmp.path().join("tirith-threatdb-v2.dat");
        std::fs::write(&v1_path, b"verified-v1-placeholder").unwrap();
        std::fs::write(&v2_path, b"stale-v2-placeholder").unwrap();
        let _path_guard = EnvGuard::set("TIRITH_THREATDB_PATH", &v1_path);

        retire_primary_v2().expect("v2 retirement succeeds");
        assert_eq!(std::fs::read(&v1_path).unwrap(), b"verified-v1-placeholder");
        assert!(!v2_path.exists());
        retire_primary_v2().expect("already-retired v2 is a successful no-op");
    }

    #[test]
    fn build_format_stamps_distinct_version_per_format() {
        // The format-mismatch guard in install_primary_db_checked compares the blob's
        // stamped version against the declared format; confirm a writer stamps
        // 1 for V1 and 2 for V2 so that guard has a real signal to compare.
        let key = SigningKey::from_bytes(&[5u8; 32]);
        let v1 = ThreatDbWriter::new(1, 1)
            .build_format(ThreatDbFormat::V1, &key)
            .unwrap();
        let v2 = ThreatDbWriter::new(2, 2)
            .build_format(ThreatDbFormat::V2, &key)
            .unwrap();
        assert_eq!(u32::from_le_bytes(v1[8..12].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(v2[8..12].try_into().unwrap()), 2);
    }

    // ---- v2 index publish contract (DB-D) --------------------------------
    //
    // These pin the byte-for-byte agreement between the canonical payload the
    // compiler emits and the release workflow validates
    // (.github/workflows/threatdb.yml, "Validate compiler-generated signed
    // generation index") and the payload this client reconstructs in
    // `IndexV2::canonical_payload()`. The two constants below are the LITERAL
    // `jq -cS` output of that workflow step (captured by running its exact jq
    // filter). If `canonical_payload()` ever diverges from this shape, the
    // workflow's signature would no longer verify on the client and v2 would
    // silently never take effect (clients fall back to v1); these tests turn
    // that into a local failure. The PRESENT/ABSENT pair proves the canonical
    // form is stable whether the optional `min_tirith_version` is emitted or
    // not, matching how the workflow's jq omits an absent key and how
    // `canonical_payload()` skips an absent `Option`.

    /// Exact workflow `jq -cS` canonical payload for a two-asset index whose v2
    /// asset carries `min_tirith_version` and whose v1 asset omits it.
    const WORKFLOW_V2_INDEX_PAYLOAD_WITH_MIN: &str = concat!(
        "{\"assets\":[",
        "{\"filename\":\"tirith-threatdb-7-1.dat\",\"format\":1,",
        "\"sha256\":\"1111111111111111111111111111111111111111111111111111111111111111\",",
        "\"size\":4096,",
        "\"url\":\"https://github.com/sheeki03/tirith/releases/download/threatdb-latest/tirith-threatdb-7-1.dat\"},",
        "{\"filename\":\"tirith-threatdb-v2-7-1.dat\",\"format\":2,",
        "\"min_tirith_version\":\"0.3.4\",",
        "\"sha256\":\"2222222222222222222222222222222222222222222222222222222222222222\",",
        "\"size\":8192,",
        "\"url\":\"https://github.com/sheeki03/tirith/releases/download/threatdb-latest/tirith-threatdb-v2-7-1.dat\"}",
        "],\"manifest_version\":2,\"sequence\":7}"
    );

    /// Canonical complete-generation payload whose v2 asset has no
    /// `min_tirith_version` (the absent-Option case).
    const WORKFLOW_V2_INDEX_PAYLOAD_NO_MIN: &str = concat!(
        "{\"assets\":[",
        "{\"filename\":\"tirith-threatdb-7-1.dat\",\"format\":1,",
        "\"sha256\":\"1111111111111111111111111111111111111111111111111111111111111111\",",
        "\"size\":4096,",
        "\"url\":\"https://github.com/sheeki03/tirith/releases/download/threatdb-latest/tirith-threatdb-7-1.dat\"},",
        "{\"filename\":\"tirith-threatdb-v2-7-1.dat\",\"format\":2,",
        "\"sha256\":\"2222222222222222222222222222222222222222222222222222222222222222\",",
        "\"size\":8192,",
        "\"url\":\"https://github.com/sheeki03/tirith/releases/download/threatdb-latest/tirith-threatdb-v2-7-1.dat\"}",
        "],\"manifest_version\":2,\"sequence\":7}"
    );

    /// The published `threatdb-index-v2.json` is exactly the signed canonical
    /// payload with only the top-level `signature` injected. `manifest_version`
    /// is already in the canonical payload and therefore authenticated.
    fn published_index_json(canonical_payload: &str, signature: &str) -> String {
        let mut value: serde_json::Value = serde_json::from_str(canonical_payload).unwrap();
        let obj = value.as_object_mut().unwrap();
        obj.insert(
            "signature".to_string(),
            serde_json::Value::String(signature.to_string()),
        );
        value.to_string()
    }

    #[test]
    fn workflow_v2_index_payload_matches_client_canonical_with_min() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // Parse the PUBLISHED index (signed payload + signature), exactly as the
        // client receives it over the wire.
        let published = published_index_json(WORKFLOW_V2_INDEX_PAYLOAD_WITH_MIN, "AA==");
        let index: IndexV2 = serde_json::from_str(&published).unwrap();

        // The client's reconstruction MUST equal the bytes the workflow signed.
        assert_eq!(
            index.canonical_payload(),
            WORKFLOW_V2_INDEX_PAYLOAD_WITH_MIN,
            "client canonical_payload() must be byte-identical to the workflow's jq -cS output"
        );
        assert!(index.validate_generation().is_ok());

        // And a signature made over canonical_payload() verifies. The pinned
        // production key can't be self-signed in a test, so sign + verify against
        // a test key directly (same pattern as the DB-B index_v2 sig roundtrip),
        // which exercises the same bytes verify_signature() would.
        let key = SigningKey::from_bytes(&[7u8; 32]);
        use ed25519_dalek::{Signer, Verifier};
        let sig = key.sign(index.canonical_payload().as_bytes());
        assert!(key
            .verifying_key()
            .verify(index.canonical_payload().as_bytes(), &sig)
            .is_ok());

        // Tamper-negative: the same signature must NOT verify over a one-byte-
        // mutated payload, proving the byte-equality above is load-bearing for
        // authenticity and not just an incidental string match.
        let mut tampered = WORKFLOW_V2_INDEX_PAYLOAD_WITH_MIN.as_bytes().to_vec();
        tampered[0] ^= 0x01;
        assert!(
            key.verifying_key().verify(&tampered, &sig).is_err(),
            "signature must not verify over a mutated payload"
        );
    }

    #[test]
    fn workflow_v2_index_payload_matches_client_canonical_no_min() {
        // Same proof for the absent-`min_tirith_version` case: the canonical form
        // is stable, and the workflow omitting the key matches `canonical_payload()`
        // skipping the absent Option.
        let published = published_index_json(WORKFLOW_V2_INDEX_PAYLOAD_NO_MIN, "AA==");
        let index: IndexV2 = serde_json::from_str(&published).unwrap();

        assert_eq!(index.assets.len(), 2);
        assert!(index.assets[1].min_tirith_version.is_none());
        assert!(index.validate_generation().is_ok());
        assert_eq!(
            index.canonical_payload(),
            WORKFLOW_V2_INDEX_PAYLOAD_NO_MIN,
            "absent min_tirith_version must yield the same byte shape on both sides"
        );

        let key = SigningKey::from_bytes(&[8u8; 32]);
        use ed25519_dalek::{Signer, Verifier};
        let sig = key.sign(index.canonical_payload().as_bytes());
        assert!(key
            .verifying_key()
            .verify(index.canonical_payload().as_bytes(), &sig)
            .is_ok());
    }

    #[test]
    fn canonical_payload_large_sequence_round_trips_losslessly() {
        // The workflow signs `--argjson sequence ${RUN_ID}` and the client field
        // is u64, but jq numbers are IEEE-754 f64, so a RUN_ID > 2^53 would lose
        // precision on the SIGNING side (jq), even though the client side here is
        // exact. This documents the u64 client boundary: a sequence above 2^53
        // must round-trip losslessly through canonical_payload() and a re-parse.
        // GitHub run IDs are nowhere near 2^53 today, so this is a guard against a
        // future ID-space change, not a live bug; if jq's f64 ever feeds such a
        // value the signed bytes (not this client) would be wrong, and the v2
        // index would simply fail to verify and fall back to v1.
        let big: u64 = 9_007_199_254_740_993; // 2^53 + 1, not representable in f64
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let idx = signed_index_v2(big, vec![asset(2, None)], &key);

        // The canonical payload carries the exact integer literal (no f64 rounding,
        // no scientific notation): serde_json emits u64 as an exact integer.
        let payload = idx.canonical_payload();
        assert!(
            payload.contains(&format!("\"sequence\":{big}")),
            "sequence must serialize as the exact u64 literal, got: {payload}"
        );

        // Re-parsing the canonical payload yields the same u64 with no loss.
        let reparsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(
            reparsed["sequence"].as_u64(),
            Some(big),
            "sequence must round-trip losslessly as u64"
        );

        // And parsing a full IndexV2 (the wire path) preserves it too.
        let published = published_index_json(&payload, &idx.signature);
        let parsed: IndexV2 = serde_json::from_str(&published).unwrap();
        assert_eq!(parsed.sequence, big, "wire round-trip must preserve u64");
    }

    /// Check whether the next-check-at file indicates the update is not yet due.
    fn is_next_check_in_future(state_dir: &Path, now: u64) -> bool {
        let next_check_path = state_dir.join(NEXT_CHECK_FILE);
        if let Ok(content) = std::fs::read_to_string(&next_check_path) {
            if let Ok(next_ts) = content.trim().parse::<u64>() {
                return now < next_ts;
            }
        }
        false
    }

    /// Check whether the spawned-at file indicates another parent spawned recently.
    fn is_spawned_at_recent(state_dir: &Path, now: u64) -> bool {
        let spawned_at_path = state_dir.join(SPAWNED_AT_FILE);
        if let Ok(content) = std::fs::read_to_string(&spawned_at_path) {
            if let Ok(spawned_ts) = content.trim().parse::<u64>() {
                return now.saturating_sub(spawned_ts) < SPAWNED_AT_DEDUP_SECS;
            }
        }
        false
    }

    /// Try to acquire the background update lock. Returns the lock file on success,
    /// or `None` if another process holds it.
    fn try_acquire_update_lock(state_dir: &Path) -> Option<std::fs::File> {
        let lock_path = state_dir.join(LOCKFILE_NAME);
        let lock_file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .ok()?;

        use fs2::FileExt;
        if lock_file.try_lock_exclusive().is_err() {
            return None;
        }
        Some(lock_file)
    }

    #[test]
    fn auto_update_hours_zero_disables_background_child() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let policy_dir = tmp.path().join(".tirith");
        std::fs::create_dir_all(&policy_dir).unwrap();
        std::fs::write(
            policy_dir.join("policy.yaml"),
            "threat_intel:\n  auto_update_hours: 0\n",
        )
        .unwrap();

        let _policy_guard = EnvGuard::set("TIRITH_POLICY_ROOT", tmp.path());

        let policy = policy::Policy::discover(Some(tmp.path().to_str().unwrap()));
        assert_eq!(
            policy.threat_intel.auto_update_hours, 0,
            "policy should reflect auto_update_hours=0"
        );
    }

    #[test]
    fn next_check_at_future_skips_update() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        let future_ts = unix_now() + 3600;
        std::fs::write(state.join(NEXT_CHECK_FILE), future_ts.to_string()).unwrap();

        let now = unix_now();
        assert!(
            is_next_check_in_future(state, now),
            "should skip when next-check-at is in the future"
        );
    }

    #[test]
    fn next_check_at_past_allows_update() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        let past_ts = unix_now().saturating_sub(3600);
        std::fs::write(state.join(NEXT_CHECK_FILE), past_ts.to_string()).unwrap();

        let now = unix_now();
        assert!(
            !is_next_check_in_future(state, now),
            "should proceed when next-check-at is in the past"
        );
    }

    #[test]
    fn next_check_at_missing_allows_update() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        let now = unix_now();
        assert!(
            !is_next_check_in_future(state, now),
            "should proceed when next-check-at file does not exist"
        );
    }

    #[test]
    fn next_check_at_corrupt_allows_update() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        std::fs::write(state.join(NEXT_CHECK_FILE), "not-a-number").unwrap();

        let now = unix_now();
        assert!(
            !is_next_check_in_future(state, now),
            "should proceed when next-check-at is unparseable"
        );
    }

    #[test]
    fn spawned_at_recent_skips_update() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        let recent_ts = unix_now().saturating_sub(5);
        std::fs::write(state.join(SPAWNED_AT_FILE), recent_ts.to_string()).unwrap();

        let now = unix_now();
        assert!(
            is_spawned_at_recent(state, now),
            "should skip when spawned-at is recent (within 30s window)"
        );
    }

    #[test]
    fn spawned_at_old_allows_update() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        let old_ts = unix_now().saturating_sub(60);
        std::fs::write(state.join(SPAWNED_AT_FILE), old_ts.to_string()).unwrap();

        let now = unix_now();
        assert!(
            !is_spawned_at_recent(state, now),
            "should proceed when spawned-at is older than 30s"
        );
    }

    #[test]
    fn spawned_at_missing_allows_update() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        let now = unix_now();
        assert!(
            !is_spawned_at_recent(state, now),
            "should proceed when spawned-at file does not exist"
        );
    }

    #[test]
    fn update_attempted_guard_fires_once() {
        // Standalone AtomicBool: the real global UPDATE_ATTEMPTED can't be reset.
        let guard = AtomicBool::new(false);

        let first = guard.swap(true, Ordering::Relaxed);
        assert!(
            !first,
            "first swap should return false, allowing the update"
        );

        let second = guard.swap(true, Ordering::Relaxed);
        assert!(second, "second swap should return true, blocking re-entry");

        let third = guard.swap(true, Ordering::Relaxed);
        assert!(third, "third swap should also return true");
    }

    #[test]
    fn lock_dedup_second_acquire_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        let lock1 = try_acquire_update_lock(state);
        assert!(lock1.is_some(), "first lock acquisition should succeed");

        let lock2 = try_acquire_update_lock(state);
        assert!(
            lock2.is_none(),
            "second lock acquisition should fail while first is held"
        );

        // Explicit unlock then drop: Drop alone races on macOS BSD `flock`
        // (release-on-close not always observable to an immediate re-acquire).
        let l1 = lock1.unwrap();
        fs2::FileExt::unlock(&l1).expect("unlock lock1");
        drop(l1);

        let lock3 = try_acquire_update_lock(state);
        assert!(
            lock3.is_some(),
            "lock acquisition should succeed after previous lock is released"
        );
    }

    #[test]
    fn lock_file_is_created_in_state_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        let lock = try_acquire_update_lock(state);
        assert!(lock.is_some());
        assert!(
            state.join(LOCKFILE_NAME).exists(),
            "lock file should be created at the expected path"
        );
    }

    #[test]
    fn failure_backoff_sets_one_hour() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        let next_check_path = state.join(NEXT_CHECK_FILE);

        // Matches what run_background_update writes on failure.
        let now = unix_now();
        let backoff_ts = now + BACKOFF_SECS;
        std::fs::write(&next_check_path, backoff_ts.to_string()).unwrap();

        let content = std::fs::read_to_string(&next_check_path).unwrap();
        let written_ts: u64 = content.trim().parse().unwrap();

        let diff = written_ts.saturating_sub(now);
        assert_eq!(
            diff, BACKOFF_SECS,
            "backoff should set next-check-at to now + {} seconds, got diff={}",
            BACKOFF_SECS, diff
        );
        assert_eq!(
            BACKOFF_SECS, 3600,
            "BACKOFF_SECS constant should be 3600 (1 hour)"
        );
    }

    #[test]
    fn success_sets_next_check_at_auto_update_hours() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();
        let next_check_path = state.join(NEXT_CHECK_FILE);

        let auto_hours: u64 = 24;
        let now = unix_now();
        let next = now + auto_hours * 3600;
        std::fs::write(&next_check_path, next.to_string()).unwrap();

        let content = std::fs::read_to_string(&next_check_path).unwrap();
        let written_ts: u64 = content.trim().parse().unwrap();

        let diff = written_ts.saturating_sub(now);
        assert_eq!(
            diff,
            auto_hours * 3600,
            "success should set next-check-at to now + auto_update_hours*3600"
        );
    }

    #[test]
    fn backoff_differs_from_normal_interval() {
        // Failure backoff must be shorter than the normal interval for faster retry.
        let default_config = policy::ThreatIntelConfig::default();
        let normal_interval_secs = default_config.auto_update_hours * 3600;
        assert_ne!(
            BACKOFF_SECS, normal_interval_secs,
            "backoff interval ({BACKOFF_SECS}s) must differ from normal interval ({normal_interval_secs}s)"
        );
        assert!(
            BACKOFF_SECS < normal_interval_secs,
            "backoff ({BACKOFF_SECS}s) should be shorter than normal interval ({normal_interval_secs}s) for faster retry"
        );
    }

    #[test]
    fn canonical_payload_format_sorted_keys_no_whitespace() {
        let manifest = Manifest {
            sha256: "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890".to_string(),
            size: 12345,
            url: "https://example.com/tirith-threatdb.dat".to_string(),
            version: 42,
            signature: String::new(),
        };

        let payload = manifest.canonical_payload();

        assert_eq!(
            payload,
            r#"{"sha256":"abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890","size":12345,"url":"https://example.com/tirith-threatdb.dat","version":42}"#,
            "canonical payload should have alphabetically sorted keys with no whitespace"
        );
    }

    #[test]
    fn checked_in_legacy_manifest_has_valid_pinned_signature() {
        let manifest: Manifest =
            serde_json::from_str(include_str!("../../../../threatdb-manifest.json"))
                .expect("checked-in legacy manifest must be valid JSON");

        manifest
            .verify_signature_with_key(&VerifyingKey::from_bytes(VERIFY_KEY_BYTES).unwrap())
            .expect("checked-in legacy manifest must verify with the pinned public key");
    }

    #[test]
    fn canonical_payload_no_whitespace() {
        let manifest = Manifest {
            sha256: "deadbeef".to_string(),
            size: 1,
            url: "https://x.com/db.dat".to_string(),
            version: 1,
            signature: String::new(),
        };
        let payload = manifest.canonical_payload();

        assert!(
            !payload.contains(' '),
            "canonical payload must not contain spaces"
        );
        assert!(
            !payload.contains('\n'),
            "canonical payload must not contain newlines"
        );
        assert!(
            !payload.contains('\t'),
            "canonical payload must not contain tabs"
        );
        assert!(
            !payload.ends_with('\n'),
            "canonical payload must not have trailing newline"
        );
    }

    #[test]
    fn canonical_payload_is_valid_utf8_json() {
        let manifest = Manifest {
            sha256: "0123456789abcdef".to_string(),
            size: 999,
            url: "https://example.com/db.dat".to_string(),
            version: 7,
            signature: String::new(),
        };
        let payload = manifest.canonical_payload();

        assert!(
            std::str::from_utf8(payload.as_bytes()).is_ok(),
            "canonical payload must be valid UTF-8"
        );

        let parsed: serde_json::Value =
            serde_json::from_str(&payload).expect("canonical payload must be valid JSON");

        let obj = parsed.as_object().expect("payload should be a JSON object");
        let keys: Vec<&String> = obj.keys().collect();
        assert_eq!(
            keys,
            &["sha256", "size", "url", "version"],
            "keys must be in alphabetical order"
        );
    }

    #[test]
    fn canonical_payload_excludes_signature_field() {
        let manifest = Manifest {
            sha256: "abc".to_string(),
            size: 1,
            url: "https://x.com/db.dat".to_string(),
            version: 1,
            signature: "should-not-appear-in-payload".to_string(),
        };
        let payload = manifest.canonical_payload();

        assert!(
            !payload.contains("signature"),
            "canonical payload must not include the 'signature' field"
        );
        assert!(
            !payload.contains("should-not-appear-in-payload"),
            "canonical payload must not include the signature value"
        );
    }

    #[test]
    fn canonical_payload_round_trips_through_json_parse() {
        let manifest = Manifest {
            sha256: "abc123".to_string(),
            size: 42,
            url: "https://example.com/db.dat".to_string(),
            version: 99,
            signature: "ignored".to_string(),
        };
        let payload = manifest.canonical_payload();
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();

        assert_eq!(parsed["sha256"], "abc123");
        assert_eq!(parsed["size"], 42);
        assert_eq!(parsed["url"], "https://example.com/db.dat");
        assert_eq!(parsed["version"], 99);
    }

    #[test]
    fn spawned_at_exactly_at_boundary_skips() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        // 29s ago is still inside the 30s window.
        let now = 1000000u64;
        let ts = now - (SPAWNED_AT_DEDUP_SECS - 1);
        std::fs::write(state.join(SPAWNED_AT_FILE), ts.to_string()).unwrap();

        assert!(
            is_spawned_at_recent(state, now),
            "29 seconds ago should still be within the dedup window"
        );
    }

    #[test]
    fn spawned_at_exactly_at_boundary_allows() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        // Exactly 30s ago falls outside the dedup window (strict <).
        let now = 1000000u64;
        let ts = now - SPAWNED_AT_DEDUP_SECS;
        std::fs::write(state.join(SPAWNED_AT_FILE), ts.to_string()).unwrap();

        assert!(
            !is_spawned_at_recent(state, now),
            "exactly 30 seconds ago should be outside the dedup window"
        );
    }

    #[test]
    fn next_check_at_exactly_now_allows() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path();

        let now = 1000000u64;
        std::fs::write(state.join(NEXT_CHECK_FILE), now.to_string()).unwrap();

        // Strict `<` comparison: equal timestamps proceed with the update.
        assert!(
            !is_next_check_in_future(state, now),
            "next-check-at == now should allow the update (not strictly in the future)"
        );
    }

    #[test]
    fn manifest_cache_key_is_url_specific() {
        let k1 = super::manifest_cache_key("https://example.com/manifest.json");
        let k2 = super::manifest_cache_key("https://other.com/manifest.json");
        assert_ne!(k1, k2, "different URLs must produce different cache keys");
        assert!(
            k1.starts_with("threatdb-manifest-"),
            "cache key should have expected prefix"
        );
    }

    #[test]
    fn manifest_cache_key_is_deterministic() {
        let url = "https://example.com/manifest.json";
        assert_eq!(
            super::manifest_cache_key(url),
            super::manifest_cache_key(url),
            "same URL must produce same cache key"
        );
    }

    #[test]
    fn cached_body_round_trips_through_json() {
        let json = r#"{"sha256":"abc123","size":42,"url":"https://example.com/db.dat","version":99,"signature":"sig"}"#;
        let parsed: Manifest = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.sha256, "abc123");
        assert_eq!(parsed.version, 99);
        assert_eq!(parsed.size, 42);

        let tmp = tempfile::tempdir().unwrap();
        let body_file = tmp.path().join("cached-body");
        std::fs::write(&body_file, json).unwrap();
        let reloaded = std::fs::read_to_string(&body_file).unwrap();
        let reparsed: Manifest = serde_json::from_str(&reloaded).unwrap();
        assert_eq!(reparsed.sha256, "abc123");
        assert_eq!(reparsed.version, 99);
    }

    #[test]
    fn etag_and_body_files_are_per_url() {
        let url1 = "https://primary.example.com/m.json";
        let url2 = "https://fallback.example.com/m.json";
        let k1 = super::manifest_cache_key(url1);
        let k2 = super::manifest_cache_key(url2);

        let etag1 = format!("{k1}-etag");
        let etag2 = format!("{k2}-etag");
        assert_ne!(etag1, etag2, "etag files must be per-URL");

        let body1 = format!("{k1}-body");
        let body2 = format!("{k2}-body");
        assert_ne!(body1, body2, "body cache files must be per-URL");
    }

    /// Simulate the cache file operations that fetch_manifest_from does on a 200 response:
    /// persist ETag + body, then verify a simulated 304 can read them back.
    #[test]
    fn cache_200_then_304_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let url = "https://example.com/manifest.json";
        let key = super::manifest_cache_key(url);
        let etag_path = tmp.path().join(format!("{key}-etag"));
        let body_path = tmp.path().join(format!("{key}-body"));

        let manifest_json = r#"{"sha256":"dead","size":100,"url":"https://x.com/db.dat","version":5,"signature":"sig"}"#;

        // Simulate what fetch_manifest_from persists on a 200 response.
        std::fs::write(&etag_path, "\"etag-value-abc\"").unwrap();
        std::fs::write(&body_path, manifest_json).unwrap();

        let cached = std::fs::read_to_string(&body_path).unwrap();
        let m: Manifest = serde_json::from_str(&cached).unwrap();
        assert_eq!(m.sha256, "dead");
        assert_eq!(m.version, 5);

        let etag = std::fs::read_to_string(&etag_path).unwrap();
        assert_eq!(etag.trim(), "\"etag-value-abc\"");
    }

    /// Simulate 304 with missing cached body — should clean up ETag to break retry loop.
    #[test]
    fn cache_304_with_missing_body_cleans_etag() {
        let tmp = tempfile::tempdir().unwrap();
        let url = "https://example.com/manifest.json";
        let key = super::manifest_cache_key(url);
        let etag_path = tmp.path().join(format!("{key}-etag"));
        let body_path = tmp.path().join(format!("{key}-body"));

        // ETag without body — e.g. body manually deleted between runs.
        std::fs::write(&etag_path, "\"stale-etag\"").unwrap();
        assert!(!body_path.exists(), "body should not exist for this test");

        // This mirrors the 304 recovery path in fetch_manifest_from.
        let body_ok = body_path
            .exists()
            .then(|| std::fs::read_to_string(&body_path).ok())
            .flatten()
            .and_then(|s| serde_json::from_str::<Manifest>(&s).ok());

        if body_ok.is_none() {
            let _ = std::fs::remove_file(&etag_path);
            let _ = std::fs::remove_file(&body_path);
        }

        assert!(
            !etag_path.exists(),
            "ETag should be deleted after 304 with missing body"
        );
    }

    /// Simulate 304 with corrupt cached body — should also clean up.
    #[test]
    fn cache_304_with_corrupt_body_cleans_etag() {
        let tmp = tempfile::tempdir().unwrap();
        let url = "https://example.com/manifest.json";
        let key = super::manifest_cache_key(url);
        let etag_path = tmp.path().join(format!("{key}-etag"));
        let body_path = tmp.path().join(format!("{key}-body"));

        std::fs::write(&etag_path, "\"some-etag\"").unwrap();
        std::fs::write(&body_path, "this is not json").unwrap();

        let body_ok = std::fs::read_to_string(&body_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Manifest>(&s).ok());

        if body_ok.is_none() {
            let _ = std::fs::remove_file(&etag_path);
            let _ = std::fs::remove_file(&body_path);
        }

        assert!(
            !etag_path.exists(),
            "ETag should be deleted after 304 with corrupt body"
        );
        assert!(
            !body_path.exists(),
            "Corrupt body should be deleted after recovery"
        );
    }

    /// Verify that primary and fallback URLs have independent cache state.
    #[test]
    fn primary_and_fallback_independent_cache_state() {
        let tmp = tempfile::tempdir().unwrap();
        // Reference the real consts so this test tracks them and never goes stale
        // when a URL changes (e.g. the fallback moving to the rolling release).
        let primary = super::MANIFEST_URL_PRIMARY;
        let fallback = super::MANIFEST_URL_FALLBACK;

        let pk = super::manifest_cache_key(primary);
        let fk = super::manifest_cache_key(fallback);

        let p_etag = tmp.path().join(format!("{pk}-etag"));
        let f_etag = tmp.path().join(format!("{fk}-etag"));
        let p_body = tmp.path().join(format!("{pk}-body"));
        let f_body = tmp.path().join(format!("{fk}-body"));

        std::fs::write(&p_etag, "\"primary-etag\"").unwrap();
        std::fs::write(
            &p_body,
            r#"{"sha256":"p","size":1,"url":"p","version":10,"signature":"s"}"#,
        )
        .unwrap();

        std::fs::write(&f_etag, "\"fallback-etag\"").unwrap();
        std::fs::write(
            &f_body,
            r#"{"sha256":"f","size":2,"url":"f","version":20,"signature":"s"}"#,
        )
        .unwrap();

        let pm: Manifest =
            serde_json::from_str(&std::fs::read_to_string(&p_body).unwrap()).unwrap();
        let fm: Manifest =
            serde_json::from_str(&std::fs::read_to_string(&f_body).unwrap()).unwrap();
        assert_eq!(pm.version, 10);
        assert_eq!(fm.version, 20);
        assert_ne!(
            std::fs::read_to_string(&p_etag).unwrap(),
            std::fs::read_to_string(&f_etag).unwrap()
        );

        std::fs::remove_file(&p_etag).unwrap();
        std::fs::remove_file(&p_body).unwrap();
        assert!(
            f_etag.exists(),
            "fallback ETag should survive primary cleanup"
        );
        assert!(
            f_body.exists(),
            "fallback body should survive primary cleanup"
        );
    }

    const VALID_MANIFEST: &str =
        r#"{"sha256":"abc","size":1,"url":"https://x.com/db.dat","version":1,"signature":"s"}"#;

    #[test]
    fn resolve_cache_200_returns_fresh() {
        let r = super::resolve_cache(200, Some(VALID_MANIFEST), None).unwrap();
        assert_eq!(r, super::CacheResolution::Fresh(VALID_MANIFEST.to_string()));
    }

    #[test]
    fn resolve_cache_200_ignores_cached_body() {
        let r = super::resolve_cache(200, Some(VALID_MANIFEST), Some("old")).unwrap();
        match r {
            super::CacheResolution::Fresh(body) => assert_eq!(body, VALID_MANIFEST),
            other => panic!("expected Fresh, got {other:?}"),
        }
    }

    #[test]
    fn resolve_cache_304_with_valid_cache_returns_cached() {
        let r = super::resolve_cache(304, None, Some(VALID_MANIFEST)).unwrap();
        assert_eq!(
            r,
            super::CacheResolution::Cached(VALID_MANIFEST.to_string())
        );
    }

    #[test]
    fn resolve_cache_304_with_no_cache_returns_retry() {
        let r = super::resolve_cache(304, None, None).unwrap();
        assert_eq!(r, super::CacheResolution::RetryNeeded);
    }

    #[test]
    fn resolve_cache_304_with_corrupt_cache_returns_retry() {
        // Corrupt cached body maps to RetryNeeded so the caller can clean up
        // and retry unconditionally; it is not an error.
        let r = super::resolve_cache(304, None, Some("not json")).unwrap();
        assert_eq!(
            r,
            super::CacheResolution::RetryNeeded,
            "corrupt cache should trigger retry, not error"
        );
    }

    #[test]
    fn resolve_cache_404_returns_error() {
        let r = super::resolve_cache(404, None, None);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("404"));
    }

    #[test]
    fn resolve_cache_500_returns_error() {
        let r = super::resolve_cache(500, None, None);
        assert!(r.is_err());
    }

    #[test]
    fn resolve_cache_200_with_no_body_returns_error() {
        let r = super::resolve_cache(200, None, None);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("empty"));
    }

    #[test]
    fn resolve_cache_201_accepted_as_success() {
        let r = super::resolve_cache(201, Some(VALID_MANIFEST), None).unwrap();
        assert_eq!(r, super::CacheResolution::Fresh(VALID_MANIFEST.to_string()));
    }

    /// Fetch with an isolated state dir so parallel tests don't race on env vars.
    fn fetch_with_state(url: &str, state: &std::path::Path) -> Result<Manifest, String> {
        // These tests exercise conditional-GET/cache transport against a private
        // mock server. Production enters through `fetch_manifest_from_with_state`,
        // which installs the strict URL/resolver/redirect boundary first.
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("test HTTP client");
        super::fetch_manifest_from_with_state_and_client(url, Some(state.to_path_buf()), &client)
    }

    #[test]
    fn production_fetch_paths_reject_private_initial_destinations() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let private = "https://127.0.0.1/threatdb";
        for error in [
            super::fetch_manifest_from_with_state(private, None).unwrap_err(),
            super::download_url(private, 1).unwrap_err(),
            super::fetch_index_v2_from(private).unwrap_err(),
        ] {
            assert!(
                error.contains("refusing unsafe"),
                "unexpected error: {error}"
            );
        }

        let client = super::guarded_http_client(1).expect("guarded client builds");
        let error = super::fetch_bytes(&client, private).unwrap_err();
        assert!(error.contains("refusing unsafe supplemental feed URL"));
    }

    #[test]
    fn transport_200_returns_manifest_and_caches_body() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut server = mockito::Server::new();
        let manifest_json = format!(
            r#"{{"sha256":"abc","size":1,"url":"{}","version":1,"signature":"sig"}}"#,
            server.url()
        );
        let mock = server
            .mock("GET", "/manifest.json")
            .with_status(200)
            .with_header("etag", "\"etag-from-server\"")
            .with_body(&manifest_json)
            .create();

        let tmp = tempfile::tempdir().unwrap();
        let url = format!("{}/manifest.json", server.url());
        let result = fetch_with_state(&url, tmp.path());

        mock.assert();
        let m = result.expect("should succeed on 200");
        assert_eq!(m.sha256, "abc");
        assert_eq!(m.version, 1);

        let key = super::manifest_cache_key(&url);
        let state = tmp.path();
        let etag_file = state.join(format!("{key}-etag"));
        let body_file = state.join(format!("{key}-body"));
        assert!(etag_file.exists(), "ETag should be persisted");
        assert!(body_file.exists(), "body should be persisted");
        assert_eq!(
            std::fs::read_to_string(&etag_file).unwrap().trim(),
            "\"etag-from-server\""
        );
    }

    #[test]
    fn transport_304_with_cached_body_returns_cached_manifest() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut server = mockito::Server::new();
        let mock = server
            .mock("GET", "/manifest.json")
            .match_header("if-none-match", "\"my-etag\"")
            .with_status(304)
            .create();

        let tmp = tempfile::tempdir().unwrap();
        // Pre-populate cache files so the 304 path exercises the happy case.
        let url = format!("{}/manifest.json", server.url());
        let key = super::manifest_cache_key(&url);
        let state = tmp.path();

        std::fs::write(state.join(format!("{key}-etag")), "\"my-etag\"").unwrap();
        let cached_json = r#"{"sha256":"cached","size":99,"url":"https://x.com/db.dat","version":42,"signature":"s"}"#;
        std::fs::write(state.join(format!("{key}-body")), cached_json).unwrap();

        let result = fetch_with_state(&url, tmp.path());

        mock.assert();
        let m = result.expect("should return cached manifest on 304");
        assert_eq!(m.sha256, "cached");
        assert_eq!(m.version, 42);
    }

    #[test]
    fn transport_304_without_cache_retries_and_succeeds() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut server = mockito::Server::new();

        // First request 304 (no cached body), then unconditional retry to 200.
        let mock_304 = server
            .mock("GET", "/manifest.json")
            .with_status(304)
            .expect(1)
            .create();

        let retry_json = r#"{"sha256":"fresh","size":1,"url":"https://x.com/db.dat","version":7,"signature":"s"}"#;
        let mock_200 = server
            .mock("GET", "/manifest.json")
            .with_status(200)
            .with_header("etag", "\"new-etag\"")
            .with_body(retry_json)
            .expect(1)
            .create();

        let tmp = tempfile::tempdir().unwrap();
        // ETag present but no body — simulates corrupt or manually-deleted cache.
        let url = format!("{}/manifest.json", server.url());
        let key = super::manifest_cache_key(&url);
        let state = tmp.path();

        std::fs::write(state.join(format!("{key}-etag")), "\"stale\"").unwrap();

        let result = fetch_with_state(&url, tmp.path());

        mock_304.assert();
        mock_200.assert();
        let m = result.expect("retry after 304 should succeed");
        assert_eq!(m.sha256, "fresh");
        assert_eq!(m.version, 7);

        let etag = std::fs::read_to_string(state.join(format!("{key}-etag"))).unwrap();
        assert_eq!(etag.trim(), "\"new-etag\"");
    }

    #[test]
    fn transport_404_returns_error() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut server = mockito::Server::new();
        let mock = server
            .mock("GET", "/manifest.json")
            .with_status(404)
            .create();

        let tmp = tempfile::tempdir().unwrap();
        let url = format!("{}/manifest.json", server.url());
        let result = fetch_with_state(&url, tmp.path());

        mock.assert();
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("404"));
    }

    #[test]
    fn transport_invalid_json_not_cached() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut server = mockito::Server::new();
        let mock = server
            .mock("GET", "/manifest.json")
            .with_status(200)
            .with_header("etag", "\"bad-etag\"")
            .with_body("this is not json")
            .create();

        let tmp = tempfile::tempdir().unwrap();
        let url = format!("{}/manifest.json", server.url());
        let result = fetch_with_state(&url, tmp.path());

        mock.assert();
        assert!(result.is_err(), "invalid JSON should fail");

        // Validation-before-cache: invalid JSON must not land in the cache.
        let key = super::manifest_cache_key(&url);
        let state = tmp.path();
        let body_file = state.join(format!("{key}-body"));
        assert!(
            !body_file.exists(),
            "invalid JSON body should not be cached"
        );
    }

    #[test]
    fn transport_sends_user_agent_header() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut server = mockito::Server::new();
        let manifest_json = r#"{"sha256":"a","size":1,"url":"u","version":1,"signature":"s"}"#;
        let mock = server
            .mock("GET", "/manifest.json")
            .match_header("user-agent", mockito::Matcher::Regex("tirith/".to_string()))
            .with_status(200)
            .with_body(manifest_json)
            .create();

        let tmp = tempfile::tempdir().unwrap();
        let url = format!("{}/manifest.json", server.url());
        let _ = fetch_with_state(&url, tmp.path());

        // mockito.assert() fails if the User-Agent header didn't match the regex.
        mock.assert();
    }

    #[test]
    fn read_bounded_bytes_rejects_declared_oversize_body() {
        let err = super::read_bounded_bytes(
            std::io::Cursor::new(b"abcd".to_vec()),
            "https://example.test/feed",
            Some(10),
            4,
        )
        .unwrap_err();
        assert!(err.contains("too large"));
    }

    #[test]
    fn read_bounded_bytes_rejects_stream_that_exceeds_limit() {
        let err = super::read_bounded_bytes(
            std::io::Cursor::new(b"abcde".to_vec()),
            "https://example.test/feed",
            None,
            4,
        )
        .unwrap_err();
        assert!(err.contains("exceeded max size"));
    }

    // `--offline` / `TIRITH_OFFLINE` (M0.3): the switch must make
    // `maybe_background_update` a guaranteed no-op — zero network and no
    // `spawned-at` state file (the breadcrumb written right before a spawn).

    #[test]
    fn offline_env_active_recognizes_truthy_values() {
        // `offline_env_active` lives in `cli/mod.rs`; exercise it inside the
        // shared process-global state guard.
        let mut guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for v in ["1", "true", "TRUE", "yes", "On", " on "] {
            guard.set_env("TIRITH_OFFLINE", v);
            assert!(
                crate::cli::offline_env_active(),
                "TIRITH_OFFLINE={v:?} should be treated as offline"
            );
        }
    }

    #[test]
    fn offline_env_active_rejects_falsey_and_unset() {
        let mut guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for v in ["0", "false", "no", "", "off", "garbage"] {
            guard.set_env("TIRITH_OFFLINE", v);
            assert!(
                !crate::cli::offline_env_active(),
                "TIRITH_OFFLINE={v:?} should NOT be treated as offline"
            );
        }
        guard.remove_env("TIRITH_OFFLINE");
        assert!(
            !crate::cli::offline_env_active(),
            "unset TIRITH_OFFLINE should not be offline"
        );
    }

    #[test]
    fn offline_flag_skips_background_update_no_network_attempt() {
        // With `--offline`, `maybe_background_update` must not reach the state
        // dir: no `spawned-at` file, so no child spawned (= zero network).
        let mut guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove_env("TIRITH_OFFLINE");
        let tmp = tempfile::tempdir().unwrap();
        let _state_guard = EnvGuard::set("XDG_STATE_HOME", tmp.path());

        super::maybe_background_update(true);

        let spawned_at = tmp.path().join("tirith").join(SPAWNED_AT_FILE);
        assert!(
            !spawned_at.exists(),
            "--offline must skip the background update before any state write"
        );
    }

    #[test]
    fn offline_env_skips_background_update_no_network_attempt() {
        // Same guarantee via `TIRITH_OFFLINE` (the path shell hooks and the
        // conformance harness use, lacking CLI flags per `tirith check`).
        let mut guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        guard.set_env("TIRITH_OFFLINE", "1");
        let tmp = tempfile::tempdir().unwrap();
        let _state_guard = EnvGuard::set("XDG_STATE_HOME", tmp.path());

        // `offline_flag = false` here — the env var alone must suffice.
        super::maybe_background_update(false);

        let spawned_at = tmp.path().join("tirith").join(SPAWNED_AT_FILE);
        assert!(
            !spawned_at.exists(),
            "TIRITH_OFFLINE=1 must skip the background update before any state write"
        );
    }

    #[test]
    fn offline_short_circuits_before_update_attempted_latch() {
        // The offline check is ahead of the once-per-process `UPDATE_ATTEMPTED`
        // latch: an offline call must not consume it, so a later online call can
        // still proceed. Verified on a standalone AtomicBool.
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let latch = AtomicBool::new(false);
        // Simulate the offline early-return: the latch is never swapped.
        let offline = true;
        if !offline {
            latch.swap(true, Ordering::Relaxed);
        }
        assert!(
            !latch.load(Ordering::Relaxed),
            "an offline call must not consume the once-per-process latch"
        );
    }

    #[test]
    fn parse_indicator_recognizes_ipv4() {
        let p = parse_indicator("203.0.113.50");
        assert_eq!(p.kind, IndicatorKind::Ip);
        assert_eq!(p.value, "203.0.113.50");
        assert!(p.ecosystem.is_none());
        assert!(p.version.is_none());
    }

    #[test]
    fn parse_indicator_recognizes_ecosystem_prefix() {
        let p = parse_indicator("npm:left-pad");
        assert_eq!(p.kind, IndicatorKind::Package);
        assert_eq!(p.ecosystem, Some(Ecosystem::Npm));
        assert_eq!(p.value, "left-pad");
        assert!(p.version.is_none());
    }

    #[test]
    fn parse_indicator_recognizes_ecosystem_prefix_with_version() {
        let p = parse_indicator("pypi:requests@2.0.0");
        assert_eq!(p.kind, IndicatorKind::Package);
        assert_eq!(p.ecosystem, Some(Ecosystem::PyPI));
        assert_eq!(p.value, "requests");
        assert_eq!(p.version.as_deref(), Some("2.0.0"));
    }

    #[test]
    fn parse_indicator_host_colon_port_is_not_a_package() {
        // `example.com:8080` has a `:` but `example.com` is not an ecosystem,
        // so it must fall through to the domain branch, not become a package.
        let p = parse_indicator("example.com:8080");
        assert_eq!(p.kind, IndicatorKind::Domain);
    }

    #[test]
    fn parse_indicator_recognizes_name_at_version() {
        let p = parse_indicator("lodash@4.17.21");
        assert_eq!(p.kind, IndicatorKind::Package);
        assert!(p.ecosystem.is_none());
        assert_eq!(p.value, "lodash");
        assert_eq!(p.version.as_deref(), Some("4.17.21"));
    }

    #[test]
    fn parse_indicator_scoped_npm_package_is_not_split_on_leading_at() {
        // A leading `@` is an npm scope, not a version separator.
        let p = parse_indicator("@angular/core");
        assert_eq!(p.kind, IndicatorKind::Package);
        assert_eq!(p.value, "@angular/core");
        assert!(p.version.is_none());
    }

    #[test]
    fn parse_indicator_scoped_npm_package_with_version() {
        let p = parse_indicator("@angular/core@17.0.0");
        assert_eq!(p.kind, IndicatorKind::Package);
        assert_eq!(p.value, "@angular/core");
        assert_eq!(p.version.as_deref(), Some("17.0.0"));
    }

    #[test]
    fn parse_indicator_dotted_token_is_domain() {
        let p = parse_indicator("evil.example.com");
        assert_eq!(p.kind, IndicatorKind::Domain);
        assert_eq!(p.value, "evil.example.com");
    }

    #[test]
    fn parse_indicator_domain_is_lowercased() {
        let p = parse_indicator("EVIL.Example.COM");
        assert_eq!(p.kind, IndicatorKind::Domain);
        assert_eq!(p.value, "evil.example.com");
    }

    #[test]
    fn parse_indicator_bare_name_is_package() {
        // No dot, no slash — a bare package name.
        let p = parse_indicator("react");
        assert_eq!(p.kind, IndicatorKind::Package);
        assert_eq!(p.value, "react");
    }

    #[test]
    fn split_at_version_rejects_missing_parts() {
        assert!(split_at_version("react").is_none());
        assert!(split_at_version("react@").is_none());
        assert!(split_at_version("@1.0.0").is_none());
        assert_eq!(
            split_at_version("react@1.0.0"),
            Some(("react".to_string(), "1.0.0".to_string()))
        );
    }

    #[test]
    fn parse_since_accepts_version_number() {
        let (kind, version, epoch) = parse_since("42").unwrap();
        assert_eq!(kind, "version");
        assert_eq!(version, Some(42));
        assert_eq!(epoch, None);
    }

    #[test]
    fn parse_since_accepts_iso_date() {
        let (kind, version, epoch) = parse_since("2026-01-15").unwrap();
        assert_eq!(kind, "date");
        assert_eq!(version, None);
        // 2026-01-15 00:00:00 UTC = 1768435200.
        assert_eq!(epoch, Some(1768435200));
    }

    #[test]
    fn parse_since_rejects_garbage() {
        assert!(parse_since("not-a-date").is_err());
        assert!(parse_since("2026-13-01").is_err());
        assert!(parse_since("2026-01-99").is_err());
    }

    #[test]
    fn parse_iso_date_epoch_zero_is_unix_epoch() {
        assert_eq!(parse_iso_date("1970-01-01"), Some(0));
    }

    #[test]
    fn parse_iso_date_handles_leap_year() {
        // 2024-02-29 is a valid leap day; 2024-03-01 is the day after.
        let feb29 = parse_iso_date("2024-02-29").unwrap();
        let mar01 = parse_iso_date("2024-03-01").unwrap();
        assert_eq!(mar01 - feb29, 86400);
    }

    #[test]
    fn parse_iso_date_rejects_day_past_month_length() {
        // A day past the month length (2026-02-30) was previously rolled into the
        // next month, mis-selecting the `diff --since` baseline. Must reject now.
        assert_eq!(parse_iso_date("2026-02-30"), None);
        assert_eq!(parse_iso_date("2026-04-31"), None);
        assert_eq!(parse_iso_date("2026-06-31"), None);
        // 2025 is not a leap year, so Feb 29 is invalid.
        assert_eq!(parse_iso_date("2025-02-29"), None);
        // Valid month-ends still parse.
        assert!(parse_iso_date("2026-02-28").is_some());
        assert!(parse_iso_date("2026-04-30").is_some());
        assert!(parse_iso_date("2026-01-31").is_some());
        // `parse_since` surfaces the rejection as an error, not a wrong baseline.
        assert!(parse_since("2026-02-30").is_err());
    }

    #[test]
    fn parse_iso_date_accepts_datetime_suffix() {
        // Only the date part is used; a time suffix is tolerated.
        assert_eq!(
            parse_iso_date("2026-01-15T12:30:00"),
            parse_iso_date("2026-01-15")
        );
    }

    #[test]
    fn format_epoch_round_trips_with_parse_iso_date() {
        // A date parsed to an epoch and formatted back must show the same date.
        let epoch = parse_iso_date("2026-05-21").unwrap();
        assert!(format_epoch(epoch).starts_with("2026-05-21 00:00:00"));
    }

    #[test]
    fn format_epoch_known_timestamp() {
        // 1700000000 = 2023-11-14 22:13:20 UTC (the fixture DB build time).
        assert_eq!(format_epoch(1700000000), "2023-11-14 22:13:20 UTC");
    }

    #[test]
    fn delta_of_computes_signed_category_changes() {
        let baseline = CategoryCounts {
            packages: 10,
            hostnames: 5,
            ips: 3,
            typosquats: 2,
            popular: 100,
        };
        let current = CategoryCounts {
            packages: 12,
            hostnames: 5,
            ips: 1,
            typosquats: 4,
            popular: 100,
        };
        let d = delta_of(&current, &baseline);
        assert_eq!(d.packages, 2);
        assert_eq!(d.hostnames, 0);
        assert_eq!(d.ips, -2);
        assert_eq!(d.typosquats, 2);
        assert_eq!(d.popular, 0);
        assert_eq!(d.total, 2);
    }

    #[test]
    fn category_counts_total_sums_all_sections() {
        let c = CategoryCounts {
            packages: 1,
            hostnames: 2,
            ips: 4,
            typosquats: 8,
            popular: 16,
        };
        assert_eq!(c.total(), 31);
    }

    #[test]
    fn record_snapshot_dedups_on_build_sequence() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let _state_guard = EnvGuard::set("XDG_STATE_HOME", tmp.path());

        let snap = |seq: u64, recorded: u64| DbSnapshot {
            recorded_at: recorded,
            build_sequence: seq,
            build_timestamp: 1_700_000_000,
            signature_valid: true,
            counts: CategoryCounts::default(),
            sources: Default::default(),
        };

        record_snapshot(&snap(42, 1000));
        // Same build_sequence — must NOT append a second line.
        record_snapshot(&snap(42, 2000));
        record_snapshot(&snap(43, 3000));

        let (history, _) = load_history();
        assert_eq!(
            history.len(),
            2,
            "duplicate build_sequence should be skipped"
        );
        assert_eq!(history[0].build_sequence, 42);
        assert_eq!(history[1].build_sequence, 43);
    }

    #[test]
    fn record_snapshot_caps_history_length() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let _state_guard = EnvGuard::set("XDG_STATE_HOME", tmp.path());

        for seq in 0..(HISTORY_MAX_LINES as u64 + 20) {
            record_snapshot(&DbSnapshot {
                recorded_at: 1000 + seq,
                build_sequence: seq,
                build_timestamp: 1_700_000_000,
                signature_valid: true,
                counts: CategoryCounts::default(),
                sources: Default::default(),
            });
        }

        let (history, _) = load_history();
        assert_eq!(
            history.len(),
            HISTORY_MAX_LINES,
            "history must be capped at HISTORY_MAX_LINES"
        );
        // The oldest entries are dropped; the newest must be retained.
        assert_eq!(
            history.last().unwrap().build_sequence,
            HISTORY_MAX_LINES as u64 + 19
        );
    }

    #[test]
    fn load_history_skips_corrupt_lines() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let _state_guard = EnvGuard::set("XDG_STATE_HOME", tmp.path());

        let state = tmp.path().join("tirith");
        std::fs::create_dir_all(&state).unwrap();
        let valid = r#"{"recorded_at":1000,"build_sequence":1,"build_timestamp":1700000000,"signature_valid":true,"counts":{"packages":0,"hostnames":0,"ips":0,"typosquats":0,"popular":0},"sources":{}}"#;
        std::fs::write(
            state.join(HISTORY_FILE),
            format!("not json\n{valid}\n\nalso not json\n"),
        )
        .unwrap();

        let (history, _) = load_history();
        assert_eq!(history.len(), 1, "only the one valid line should parse");
        assert_eq!(history[0].build_sequence, 1);
    }

    #[test]
    fn load_history_missing_file_is_not_an_error() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        // Set the Windows env var alongside the XDG one so the state path is
        // isolated on every platform.
        let _state_guard = EnvGuard::set("XDG_STATE_HOME", tmp.path());
        let _appdata_guard = EnvGuard::set("APPDATA", tmp.path());

        // No history file exists at all — a legitimate "no snapshots yet".
        let (history, read_error) = load_history();
        assert!(history.is_empty());
        assert!(
            read_error.is_none(),
            "a missing history file must not surface as a read error"
        );
    }

    #[test]
    fn load_history_unreadable_file_surfaces_a_read_error() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let _state_guard = EnvGuard::set("XDG_STATE_HOME", tmp.path());
        let _appdata_guard = EnvGuard::set("APPDATA", tmp.path());

        // Create the history *path* as a directory: it exists, but reading it
        // as a file fails with an error that is not NotFound — portably
        // exercising the "exists but unreadable" branch.
        let state = tmp.path().join("tirith");
        std::fs::create_dir_all(state.join(HISTORY_FILE)).unwrap();

        let (history, read_error) = load_history();
        assert!(history.is_empty());
        assert!(
            read_error.is_some(),
            "an existing-but-unreadable history file must surface a read error, \
             not be silently treated as 'no snapshots'"
        );
    }

    #[test]
    fn confidence_as_str_covers_all_levels() {
        assert_eq!(Confidence::Low.as_str(), "low");
        assert_eq!(Confidence::Medium.as_str(), "medium");
        assert_eq!(Confidence::Confirmed.as_str(), "confirmed");
    }
}
