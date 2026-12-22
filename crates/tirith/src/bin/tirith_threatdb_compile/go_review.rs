//! Explicit review only. Build, query and inventory are offline. Only the
//! separate registry fetch may contact npm/PyPI. No release signer or DB writer.

use std::collections::BTreeMap;
use std::io::Write;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use clap::Args;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tirith_core::threatdb::go_review::{encode, Claim, Index, MAX_BYTES};
use tirith_core::threatdb::{Confidence, Ecosystem};
use tirith_core::util::{fsync_parent_dir_logged, read_text_no_follow_capped, sha256_hex};
use tirith_core::version_intent::VersionIntent;

use super::{
    hash_source_file, load_key_file, ossf_confidence, parse_osv_intervals, validate_lower_hex,
    validate_osv_value, FeedResult, OsvAffected, OsvDatabaseSpecific, OsvEntry,
};

#[path = "go_inventory.rs"]
mod go_inventory;
pub(super) use go_inventory::{FetchRegistry, Inventory};

const MAX_RECORDS: usize = 256;
const MAX_RECORD_BYTES: usize = 512 * 1024;
const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Args)]
pub(super) struct Build {
    /// Active OpenSSF MAL-*.json file; repeat for each record (max 256, 512 KiB each, 4 MiB total).
    #[arg(long, required = true, value_name = "PATH")]
    record: Vec<PathBuf>,
    /// Positive review sequence. Keep this and the reported source digest for queries.
    #[arg(long)]
    sequence: NonZeroU64,
    /// Base64-encoded 32-byte Ed25519 test seed. Never use a release signing key.
    #[arg(long)]
    review_key_file: PathBuf,
    /// New local file with the dedicated .go-review extension. Never overwritten.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Args)]
pub(super) struct Query {
    /// Local Go review artifact, not a production database.
    #[arg(long)]
    input: PathBuf,
    /// Expected lowercase SHA-256 from the build receipt.
    #[arg(long)]
    source_sha256: String,
    /// Expected positive review sequence.
    #[arg(long)]
    sequence: NonZeroU64,
    /// Independently supplied base64-encoded 32-byte Ed25519 review public key.
    #[arg(long)]
    public_key_file: PathBuf,
    /// Case-sensitive Go module path.
    #[arg(long)]
    module: String,
    /// Go version query. Only a concrete v-prefixed version pins a release.
    #[arg(long)]
    version: Option<String>,
}

// Unlike the legacy feed, an explicit null must not stand in for an absent
// withdrawal or confidence field. Deserialize a present field as a string only.
#[derive(Default, serde::Deserialize)]
#[serde(from = "String")]
struct OptionalString(Option<String>);

impl From<String> for OptionalString {
    fn from(value: String) -> Self {
        Self(Some(value))
    }
}

// Serde otherwise accepts positional arrays for named structs. Require JSON
// objects and retain unmodeled fields so a package qualifier cannot be lost.
// Descriptive record metadata remains extensible as in the regular compiler.
#[derive(Default, serde::Deserialize)]
struct Object<T> {
    #[serde(flatten)]
    fields: T,
    #[serde(flatten)]
    extra: BTreeMap<String, serde::de::IgnoredAny>,
}

#[derive(serde::Deserialize)]
struct ReviewPackage {
    ecosystem: String,
    name: String,
    #[serde(default)]
    purl: OptionalString,
}

type ReviewMetadata = Object<OsvDatabaseSpecific<OptionalString>>;
type ReviewAffected = Object<OsvAffected<Option<Object<ReviewPackage>>>>;
type ReviewEntry = OsvEntry<OptionalString, ReviewMetadata, ReviewAffected>;

fn parse_record(name: &str, bytes: &[u8]) -> FeedResult<ReviewEntry> {
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err("expected an OpenSSF JSON object".into());
    }
    let entry: ReviewEntry = serde_json::from_slice(bytes).map_err(|error| {
        format!(
            "invalid OpenSSF JSON at line {}, column {}",
            error.line(),
            error.column()
        )
    })?;
    if !entry.id.starts_with("MAL-") || name.strip_suffix(".json") != Some(entry.id.as_str()) {
        return Err("OpenSSF MAL record ID must match its .json filename".into());
    }
    Ok(entry)
}

fn go_claim(id: &str, item: ReviewAffected) -> FeedResult<Claim> {
    if !item.extra.is_empty() {
        return Err("unsupported fields in affected Go claim".into());
    }
    let affected = item.fields;
    let package = affected
        .package
        .filter(|package| {
            package.extra.is_empty() && package.fields.ecosystem.eq_ignore_ascii_case("Go")
        })
        .ok_or("every affected package must identify only a Go module")?
        .fields;
    // OpenSSF includes an unversioned package URL on some records. Do not
    // silently discard a qualifier, version, subpath or differently cased name.
    if package
        .purl
        .0
        .as_deref()
        .is_some_and(|url| url.strip_prefix("pkg:golang/") != Some(package.name.as_str()))
    {
        return Err("unsupported Go package URL or scope".into());
    }
    let (whole, intervals) = parse_osv_intervals(&affected.ranges, Ecosystem::Go)?;
    if !whole && intervals.is_empty() && affected.versions.is_empty() {
        return Err("each Go claim needs explicit versions or ranges".into());
    }
    Ok(Claim {
        id: id.to_owned(),
        module: package.name,
        whole,
        versions: affected.versions,
        intervals,
    })
}

fn append_record(name: &str, bytes: &[u8], claims: &mut Vec<Claim>) -> FeedResult<()> {
    let entry = parse_record(name, bytes)?;
    let kind = entry.database_specific.fields.entry_type.0.as_deref();
    if entry.withdrawn.0.is_some()
        || !matches!(kind, None | Some("MALWARE" | "POTENTIALLY_UNWANTED"))
        || ossf_confidence(&entry.id, kind) != Confidence::Confirmed
        || entry.affected.is_empty()
    {
        return Err("expected an active, confirmed OpenSSF record with affected packages".into());
    }
    for item in entry.affected {
        claims.push(go_claim(&entry.id, item)?);
    }
    Ok(())
}

fn read_records(paths: &[PathBuf]) -> FeedResult<(Vec<Claim>, String)> {
    if paths.len() > MAX_RECORDS {
        return Err(format!("at most {MAX_RECORDS} records allowed"));
    }
    // The identity is the basename, not the operator's checkout path. Reject
    // duplicates even across directories before reading any record.
    let mut records = BTreeMap::new();
    for path in paths {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("expected a UTF-8 MAL record filename")?;
        if records.insert(name, path).is_some() {
            return Err("duplicate OpenSSF record filename".into());
        }
    }
    let mut digest = Sha256::new();
    let mut remaining = MAX_SOURCE_BYTES;
    let mut claims = Vec::new();
    for (name, path) in records {
        let cap = remaining.min(MAX_RECORD_BYTES);
        let bytes = read_text_no_follow_capped(path, cap as u64)
            .map_err(|e| format!("cannot read local record (remaining file cap {cap}): {e:?}"))?;
        remaining -= bytes.len();
        append_record(name, &bytes, &mut claims)?;
        hash_source_file(&mut digest, name, &bytes);
    }
    Ok((claims, format!("{:x}", digest.finalize())))
}

fn review_key(path: &Path) -> FeedResult<[u8; 32]> {
    load_key_file(path, Some(1024))
        .map_err(|_| "expected a local base64-encoded 32-byte review key file".into())
}

fn receipt(source: &str, sequence: u64, artifact: &[u8], key: &VerifyingKey) -> Value {
    json!({
        "scope": "go_review_only",
        "coverage": "Explicit local test-key records only; no proof of package safety or feed coverage.",
        "source_sha256": source,
        "sequence": sequence,
        "artifact_sha256": sha256_hex(artifact),
        "public_key_sha256": sha256_hex(key.as_bytes()),
    })
}

impl Build {
    pub(super) fn run(self) -> FeedResult<Value> {
        if self.output.extension().is_none_or(|ext| ext != "go-review") {
            return Err("output must be a new .go-review file, not a database asset".into());
        }
        let (claims, source) = read_records(&self.record)?;
        let count = claims.len();
        let key = SigningKey::from_bytes(&review_key(&self.review_key_file)?);
        let sequence = self.sequence.get();
        let bytes = encode(claims, &source, sequence, &key)?;
        let parent = self
            .output
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut staged = tempfile::NamedTempFile::new_in(parent)
            .map_err(|e| format!("cannot stage local review: {e}"))?;
        staged
            .write_all(&bytes)
            .and_then(|_| staged.as_file().sync_all())
            .map_err(|e| format!("cannot write local review: {e}"))?;
        staged
            .persist_noclobber(&self.output)
            .map_err(|e| format!("cannot save new local review: {}", e.error))?;
        fsync_parent_dir_logged(&self.output, "Go review");
        let mut report = receipt(&source, sequence, &bytes, &key.verifying_key());
        report["claim_count"] = count.into();
        Ok(report)
    }
}

fn query_intent(version: Option<&str>) -> FeedResult<VersionIntent> {
    match version {
        Some(version) => {
            validate_osv_value(version, "Go version query")?;
            Ok(VersionIntent::from_go_version(version))
        }
        None => Ok(VersionIntent::Unspecified),
    }
}

impl Query {
    pub(super) fn run(self) -> FeedResult<Value> {
        validate_lower_hex(&self.source_sha256, 32, "expected source SHA-256")?;
        let key = VerifyingKey::from_bytes(&review_key(&self.public_key_file)?)
            .map_err(|_| "invalid review public key")?;
        let bytes = read_text_no_follow_capped(&self.input, MAX_BYTES as u64)
            .map_err(|e| format!("cannot read local review: {e:?}"))?;
        let sequence = self.sequence.get();
        let index = Index::open(&bytes, &self.source_sha256, sequence, &key)?;
        let intent = query_intent(self.version.as_deref())?;
        let assessment = index.assess(&self.module, &intent)?;
        let mut report = receipt(&self.source_sha256, sequence, &bytes, &key);
        report["version"] = self.version.into();
        report["assessment"] = json!(assessment);
        report["advisories"] = Value::Object(
            index
                .assess_by_id(&self.module, &intent)?
                .map(|(id, hit)| (id.to_owned(), json!(hit)))
                .collect(),
        );
        report["module"] = self.module.into();
        Ok(report)
    }
}
