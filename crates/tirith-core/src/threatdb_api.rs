use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::extract;
use crate::parse::UrlLike;
use crate::policy::{self, ThreatIntelConfig};
use crate::rules::threatintel;
use crate::threatdb::{Confidence, Ecosystem};
use crate::tokenize::ShellType;
use crate::utc;
use crate::verdict::{Evidence, Finding, RuleId, Severity};

const CACHE_TTL_SECS: u64 = 3600;
const KEV_CACHE_TTL_SECS: u64 = 24 * 3600;
const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/// Per-analysis caps on remote enrichment work (repo-0348): an attacker can
/// stuff arbitrary package/URL values into a command, but each analysis may
/// only spend this many unique lookups of paid/quota APIs and cache files.
const MAX_ENRICH_PACKAGES: usize = 32;
const MAX_ENRICH_URLS: usize = 64;
/// Response body caps (repo-0347): bodies are streamed through a bounded
/// reader BEFORE deserialization so a hostile or compromised upstream cannot
/// force unbounded allocation.
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
const KEV_MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;
/// Decoded-collection caps applied after parsing (repo-0347).
const MAX_DECODED_ITEMS: usize = 4096;
/// Persistent cache bounds (repo-0348): eviction is age-based AND size-based —
/// oldest entries are removed once either bound is exceeded.
const MAX_CACHE_ENTRIES: usize = 512;
const MAX_CACHE_BYTES: u64 = 32 * 1024 * 1024;
/// Safe Browsing batches this many URL entries per request (API limit 500).
const GSB_BATCH_SIZE: usize = 450;

// A synchronous serde poll cannot be preempted by tokio's timeout. Keep the
// slice fast path for small replies; larger ones yield to the clock every 8 KiB.
const DECODE_INTERVAL: usize = 8 * 1024;

struct DeadlineReader<'a> {
    bytes: &'a [u8],
    until_check: usize,
    expired: &'a dyn Fn() -> bool,
}

impl std::io::Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.until_check == 0 {
            if (self.expired)() {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            self.until_check = DECODE_INTERVAL;
        }
        let limit = self.until_check.min(buf.len());
        let read = std::io::Read::read(&mut self.bytes, &mut buf[..limit])?;
        self.until_check -= read;
        Ok(read)
    }
}

fn decode_provider_json<T: DeserializeOwned>(
    bytes: &[u8],
    expired: impl Fn() -> bool,
) -> Result<T, LookupFailure> {
    // All replies must be objects. Serde also accepts a positional sequence
    // for a struct, so `[]` could otherwise mean a complete negative.
    for chunk in bytes.chunks(DECODE_INTERVAL) {
        if expired() {
            return Err(LookupFailure::Deadline);
        }
        match chunk.trim_ascii_start().first() {
            None => continue,
            Some(b'{') => break,
            _ => return Err(LookupFailure::Response),
        }
    }
    let decoded = if bytes.len() <= DECODE_INTERVAL {
        serde_json::from_slice(bytes)
    } else {
        serde_json::from_reader(DeadlineReader {
            bytes,
            until_check: DECODE_INTERVAL,
            expired: &expired,
        })
    };
    // The final visitor (or the entire small reply) may have crossed the
    // deadline without another read. Never publish that answer to the cache.
    if expired() {
        return Err(LookupFailure::Deadline);
    }
    decoded.map_err(|_| LookupFailure::Response)
}

/// DNS, connect, headers, response chunks and decoding share one deadline.
async fn fetch_json_bounded<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
    max_bytes: u64,
    deadline: Instant,
) -> Result<T, LookupFailure> {
    let mut resp = request
        .send()
        .await
        .map_err(|error| classify_request_error(&error))?;
    if !resp.status().is_success() {
        return Err(LookupFailure::HttpStatus);
    }
    if resp.content_length().is_some_and(|len| len > max_bytes) {
        return Err(LookupFailure::Response);
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| LookupFailure::Response)? {
        if Instant::now() >= deadline {
            return Err(LookupFailure::Deadline);
        }
        // Check before copying, even with absent or dishonest Content-Length.
        if chunk.len() as u64 > max_bytes - buf.len() as u64 {
            return Err(LookupFailure::Response);
        }
        buf.extend_from_slice(&chunk);
    }
    decode_provider_json(&buf, || Instant::now() >= deadline)
}

#[derive(Debug, Clone, Copy)]
pub enum RuntimeThreatMode {
    Inline,
    Daemon,
}

impl RuntimeThreatMode {
    pub fn timeout(self) -> Duration {
        match self {
            RuntimeThreatMode::Inline => Duration::from_millis(500),
            RuntimeThreatMode::Daemon => Duration::from_secs(5),
        }
    }
}

/// Whether runtime threat intelligence may perform network I/O.
///
/// `CacheOnly` is an enforcement boundary, not a timeout hint: every live
/// backend reads its persistent cache first and reports an incomplete lookup
/// on a miss without constructing an HTTP client, resolving DNS, or sending a
/// request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeThreatNetwork {
    Online,
    CacheOnly,
}

impl RuntimeThreatNetwork {
    pub fn from_offline(offline: bool) -> Self {
        if offline {
            Self::CacheOnly
        } else {
            Self::Online
        }
    }

    fn allows_network(self) -> bool {
        self == Self::Online
    }
}

/// A remote lookup must distinguish a complete negative answer from work that
/// never completed. Collapsing both to `None` made a timed-out OSV request look
/// exactly like "no advisory" and let later packages inherit a false clean
/// result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LookupFailure {
    Offline,
    OfflineDeadline,
    Deadline,
    Client,
    Transport,
    HttpStatus,
    Response,
    PublicationHistory,
}

impl LookupFailure {
    fn label(self) -> &'static str {
        match self {
            Self::Offline => "was skipped by offline mode",
            Self::OfflineDeadline => {
                "was skipped by offline mode; local cache deadline had elapsed"
            }
            Self::Deadline => "deadline exhausted",
            Self::Client => "HTTP client setup failed",
            Self::Transport => "transport failed",
            Self::HttpStatus => "upstream returned an error status",
            Self::Response => "upstream response was invalid or exceeded its bound",
            Self::PublicationHistory => "could not establish the first publication date",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LookupOutcome<T> {
    Complete(T),
    Unsupported,
    Incomplete(LookupFailure),
}

/// One window starts before extraction. Slices never restart the clock, even
/// if client setup or an earlier request ran past its allotted time.
#[derive(Clone, Copy)]
struct EnrichmentBudget {
    deadline: Instant,
}

impl EnrichmentBudget {
    fn new(duration: Duration) -> Self {
        Self {
            deadline: Instant::now() + duration,
        }
    }

    fn first_half(self) -> Self {
        Self {
            deadline: service_deadline(self.deadline, 1),
        }
    }
}

/// Share the remaining slice with independent, still-pending providers. A
/// conditional KEV correlation is only admitted if OSV actually found evidence.
fn service_deadline(deadline: Instant, later: u32) -> Instant {
    if later == 0 {
        return deadline;
    }
    let now = Instant::now().min(deadline);
    now + (deadline - now) / (1 + later)
}

#[derive(Debug)]
struct DepsSummary {
    default_version: Option<String>,
    first_published_at_secs: Option<i64>,
    /// The oldest date that could be read. The package is at least that old,
    /// even if other releases have no date.
    published_before_secs: Option<i64>,
}

/// Request identity is narrower than version intent. Keep only the fields
/// needed by later intents, not a full advisory/registry response per package.
#[derive(Default)]
struct PackageObservations {
    resolves_default: bool,
    deps: Option<LookupOutcome<DepsSummary>>,
    metadata: Option<MetadataLookup>,
    osv: HashMap<String, OsvObservation>,
    reported_kev: HashSet<String>,
}

#[derive(Default)]
struct OsvObservation {
    gaps: Vec<String>,
    // A pin may precede the one resolution that proves an older cache key.
    pending_legacy: bool,
}

/// Only after a pin or a successful resolution has proved a release may
/// different intents share an OSV answer. Retain its spelling on the wire and
/// for reads of older cache entries; never fold local builds into their base.
#[derive(Clone, Copy)]
struct OsvRelease<'a> {
    wire: &'a str,
    key: &'a str,
    legacy: Option<&'a str>,
}

impl<'a> OsvRelease<'a> {
    fn new(
        ecosystem: Ecosystem,
        wire: &'a str,
        key: &'a str,
        deps: Option<&'a LookupOutcome<DepsSummary>>,
    ) -> Self {
        let legacy = if wire != key {
            Some(wire)
        } else if let Some(LookupOutcome::Complete(summary)) = deps {
            summary.default_version.as_deref().filter(|v| {
                *v != key && normalized_osv_version(ecosystem, v).as_deref() == Some(key)
            })
        } else {
            None
        };
        Self { wire, key, legacy }
    }
}

fn normalized_osv_version(ecosystem: Ecosystem, version: &str) -> Option<String> {
    use crate::version_intent::{
        canonical_composer_version, canonical_nuget_version, canonical_pep440_version,
        canonical_rubygems_version, VersionIntent,
    };

    match ecosystem {
        Ecosystem::PyPI => canonical_pep440_version(version).map(|v| v.full()),
        Ecosystem::RubyGems => canonical_rubygems_version(version),
        Ecosystem::NuGet => canonical_nuget_version(version),
        Ecosystem::Packagist => canonical_composer_version(version),
        // Strip npm's optional prefix only on a complete SemVer. Unlike
        // precedence comparisons, exact provider queries retain build metadata.
        Ecosystem::Npm if version.starts_with(['v', 'V']) => {
            match VersionIntent::from_npm_version(version) {
                VersionIntent::Exact(version) => Some(version),
                _ => None,
            }
        }
        // Go's v prefix, Cargo builds and Maven coordinates stay literal.
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct MetadataLookup {
    signal: Option<SuspiciousPackageSignal>,
    incomplete: Vec<(&'static str, LookupFailure)>,
}

trait PackageThreatBackend {
    fn cache(&self) -> Option<&CacheReadContext>;

    fn deps_package(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        deadline: Instant,
    ) -> LookupOutcome<DepsSummary>;

    fn query_osv(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        version: OsvRelease<'_>,
        deadline: Instant,
    ) -> LookupOutcome<OsvQueryResponse>;

    fn find_kev_alias(
        &self,
        advisories: &[OsvVuln],
        deadline: Instant,
    ) -> KevEvidence<Option<String>>;

    fn collect_package_metadata(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        deps: &LookupOutcome<DepsSummary>,
        deadline: Instant,
    ) -> MetadataLookup;
}

/// Synchronous callers (including the daemon's blocking request handler) drive
/// one runtime only while waiting for provider I/O. Dropping a timed-out send
/// cancels its resolver future; there is no libc DNS worker to wait for on drop.
struct ProviderClient {
    http: reqwest::Client,
    runtime: tokio::runtime::Runtime,
}

impl ProviderClient {
    fn new() -> Result<Self, LookupFailure> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(|_| LookupFailure::Client)?;
        let http = {
            let _entered = runtime.enter();
            #[cfg(not(test))]
            let resolver = crate::network::dns::AsyncSystemResolver::for_classification()
                .map_err(|_| LookupFailure::Client)?;
            #[cfg(test)]
            let resolver = provider_contracts::local_client();
            crate::ssrf_guard::provider_client_builder(resolver)
                .build()
                .map_err(|_| LookupFailure::Client)?
        };
        Ok(Self { http, runtime })
    }
}

/// Owned by this invocation only. Neither observations nor an HTTP client
/// cross a recapture, daemon request, or receipt preparation/consumption.
struct LivePackageThreatBackend {
    network: RuntimeThreatNetwork,
    cache: CacheReadContext,
    client: OnceCell<Result<ProviderClient, LookupFailure>>,
    kev: OnceCell<KevEvidence<HashSet<String>>>,
}

impl LivePackageThreatBackend {
    fn new(network: RuntimeThreatNetwork, cache: CacheReadContext) -> Self {
        Self {
            network,
            cache,
            client: OnceCell::new(),
            kev: OnceCell::new(),
        }
    }

    fn fetch<T: DeserializeOwned>(
        &self,
        endpoint: &str,
        deadline: Instant,
        max_bytes: u64,
        request: impl FnOnce(&reqwest::Client, &str) -> reqwest::RequestBuilder,
    ) -> Result<T, LookupFailure> {
        let deadline = deadline.min(self.cache.budget.deadline);
        let expired = Instant::now() >= deadline;
        if !self.network.allows_network() {
            // Expiry here does not establish why the earlier cache read missed.
            return Err(if expired {
                LookupFailure::OfflineDeadline
            } else {
                LookupFailure::Offline
            });
        }
        if expired {
            return Err(LookupFailure::Deadline);
        }
        let client = self
            .client
            .get_or_init(ProviderClient::new)
            .as_ref()
            .map_err(|failure| *failure)?;
        if Instant::now() >= deadline {
            return Err(LookupFailure::Deadline);
        }
        #[cfg(test)]
        let endpoint = &provider_contracts::endpoint(endpoint, deadline);
        let request = request(&client.http, endpoint);
        client.runtime.block_on(async {
            // A ready future can be polled even after timeout_at expires.
            // Charge synchronous setup and serialization before beginning I/O.
            if Instant::now() >= deadline {
                return Err(LookupFailure::Deadline);
            }
            tokio::time::timeout_at(
                deadline.into(),
                fetch_json_bounded(request, max_bytes, deadline),
            )
            .await
            .map_err(|_| LookupFailure::Deadline)?
        })
    }
}

impl PackageThreatBackend for LivePackageThreatBackend {
    fn cache(&self) -> Option<&CacheReadContext> {
        Some(&self.cache)
    }

    fn deps_package(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        deadline: Instant,
    ) -> LookupOutcome<DepsSummary> {
        deps_package(ecosystem, name, deadline, self)
    }

    fn query_osv(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        version: OsvRelease<'_>,
        deadline: Instant,
    ) -> LookupOutcome<OsvQueryResponse> {
        #[cfg(test)]
        provider_contracts::method("osv", deadline);
        query_osv(ecosystem, name, version, deadline, self)
    }

    fn find_kev_alias(
        &self,
        advisories: &[OsvVuln],
        deadline: Instant,
    ) -> KevEvidence<Option<String>> {
        #[cfg(test)]
        provider_contracts::method("kev", deadline);
        find_kev_alias(advisories, deadline, self)
    }

    fn collect_package_metadata(
        &self,
        ecosystem: Ecosystem,
        name: &str,
        deps: &LookupOutcome<DepsSummary>,
        deadline: Instant,
    ) -> MetadataLookup {
        collect_package_metadata(ecosystem, name, deps, deadline, self)
    }
}

fn version_intent_identity(intent: &crate::version_intent::VersionIntent) -> String {
    match intent {
        crate::version_intent::VersionIntent::Unspecified => "unspecified".to_string(),
        crate::version_intent::VersionIntent::Exact(version) => format!("exact:{version}"),
        crate::version_intent::VersionIntent::Resolved(version) => {
            format!("resolved:{version}")
        }
        crate::version_intent::VersionIntent::Constraint { raw, parsed } => {
            format!("constraint:{}:{raw}", parsed.is_some())
        }
    }
}

fn deduplicate_packages(packages: Vec<threatintel::PackageRef>) -> Vec<threatintel::PackageRef> {
    let mut seen: HashSet<(u8, String, String)> = HashSet::new();
    packages
        .into_iter()
        .filter(|package| {
            seen.insert((
                package.ecosystem as u8,
                crate::threatdb::canonical_package_name(package.ecosystem, &package.name),
                version_intent_identity(&package.version),
            ))
        })
        // One extra identity is enough to prove truncation across readings.
        .take(MAX_ENRICH_PACKAGES + 1)
        .collect()
}

fn package_incomplete_finding(
    package: &threatintel::PackageRef,
    mut reasons: Vec<String>,
) -> Option<Finding> {
    reasons.sort();
    reasons.dedup();
    if reasons.is_empty() {
        return None;
    }
    Some(Finding {
        rule_id: RuleId::PackageLookupIncomplete,
        severity: Severity::Medium,
        title: "Package threat intelligence could not be completed".to_string(),
        description: format!(
            "Tirith could not complete every configured runtime threat-intelligence check for package '{}' ({}). This is incomplete verification, not evidence that the package is malicious.",
            package.name,
            reasons.join("; ")
        ),
        evidence: vec![Evidence::ThreatIntel {
            source: "runtime-package-enrichment".to_string(),
            threat_type: "lookup_incomplete".to_string(),
            confidence: Confidence::Low,
            reference: None,
        }],
        human_view: None,
        agent_view: None,
        mitre_id: None,
        custom_rule_id: None,
    })
}

fn resolved_version<'a>(
    ecosystem: Ecosystem,
    intent: &crate::version_intent::VersionIntent,
    deps: &'a LookupOutcome<DepsSummary>,
) -> Result<&'a str, String> {
    use crate::version_intent::{ReleaseVersion, VersionIntent};
    // npm installs the release with this tag when no version is given, so the
    // registry default is the same release.
    let latest = ecosystem == Ecosystem::Npm && intent.constraint_raw() == Some("latest");
    let resolved = match deps {
        LookupOutcome::Complete(summary) => summary
            .default_version
            .as_deref()
            .filter(|version| !version.is_empty())
            .ok_or_else(|| "the registry returned no default version".to_string())?,
        LookupOutcome::Unsupported => {
            return Err("default-version resolution is unsupported for this ecosystem".into());
        }
        LookupOutcome::Incomplete(failure) => {
            return Err(format!("default-version resolution {}", failure.label()));
        }
    };
    if let (VersionIntent::Constraint { parsed, raw }, false) = (intent, latest) {
        let constraint = parsed
            .as_ref()
            .ok_or_else(|| format!("constraint '{raw}' is outside the supported proof grammar"))?;
        let version = ReleaseVersion::parse(resolved).ok_or_else(|| {
            "the registry default was not a supported concrete version".to_string()
        })?;
        if !constraint.matches(&version) {
            return Err(format!(
                "the registry default does not satisfy constraint '{raw}'"
            ));
        }
    }
    Ok(resolved)
}

fn report_osv_version(
    package: &threatintel::PackageRef,
    version: &str,
    outcome: LookupOutcome<OsvQueryResponse>,
    kev_deadline: Instant,
    backend: &dyn PackageThreatBackend,
    reported_kev: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
) -> Vec<String> {
    let ecosystem = package.ecosystem;
    let name = package.name.as_str();
    let response = match outcome {
        LookupOutcome::Complete(response) => response,
        LookupOutcome::Unsupported => {
            return vec!["OSV lookup is unsupported for this ecosystem".into()];
        }
        LookupOutcome::Incomplete(failure) => {
            return vec![format!("OSV lookup {}", failure.label())];
        }
    };
    let mut gaps = Vec::new();
    match response.has_more_pages {
        Some(true) => gaps.push("OSV lookup has more pages; continuation was not fetched".into()),
        None => gaps.push("cached OSV lookup has unknown pagination coverage".into()),
        Some(false) => {}
    }
    if response.truncated == Some(true) {
        gaps.push(format!("OSV lookup exceeded {MAX_DECODED_ITEMS} records"));
    } else if response.truncated.is_none() && response.vulns.len() == MAX_DECODED_ITEMS {
        gaps.push(format!(
            "cached OSV lookup may have been truncated at {MAX_DECODED_ITEMS} records"
        ));
    }
    if response.vulns.is_empty() {
        return gaps;
    }
    findings.push(build_osv_finding(ecosystem, name, version, &response.vulns));
    let kev = backend.find_kev_alias(&response.vulns, kev_deadline);
    if let Some(hit) = kev.known.filter(|hit| !reported_kev.contains(hit)) {
        findings.push(build_kev_finding(ecosystem, name, version, &hit));
        reported_kev.insert(hit);
    }
    if let Some(failure) = kev.gap {
        gaps.push(format!("CISA KEV correlation {}", failure.label()));
    }
    gaps
}

fn enrich_packages_with_backend(
    packages: Vec<threatintel::PackageRef>,
    config: &ThreatIntelConfig,
    budget: EnrichmentBudget,
    backend: &dyn PackageThreatBackend,
) -> (Vec<Finding>, bool) {
    let mut packages = deduplicate_packages(packages);
    let budget_truncated = packages.len() > MAX_ENRICH_PACKAGES;
    packages.truncate(MAX_ENRICH_PACKAGES);
    if packages.is_empty() {
        return (Vec::new(), budget_truncated);
    }

    // Extraction and admission have already spent part of this window.
    // Cap each package by its share, and apportion any overrun among the
    // remaining packages rather than charging it all to the next one.
    let per_package =
        budget.deadline.saturating_duration_since(Instant::now()) / packages.len() as u32;
    let mut findings = Vec::new();
    let mut observations: HashMap<_, PackageObservations> = HashMap::new();
    // Only an admitted default-resolution intent can add an OSV spelling.
    // An unrelated pin's age lookup must not change which keys are eligible.
    if config.osv_enabled && config.deps_dev_enabled && packages.len() > 1 {
        for package in &packages {
            if package.version.exact_version().is_none() {
                observations
                    .entry((package.ecosystem, package.name.as_str()))
                    .or_default()
                    .resolves_default = true;
            }
        }
    }
    for (index, package) in packages.iter().enumerate() {
        let later = (packages.len() - index - 1) as u32;
        let deadline = service_deadline(budget.deadline, later).min(Instant::now() + per_package);
        let mut incomplete = Vec::new();
        let ecosystem = package.ecosystem;
        let name = package.name.as_str();
        let observed = observations.entry((ecosystem, name)).or_default();
        let registry_pending = u32::from(
            config.deps_dev_enabled
                && observed.metadata.is_none()
                && ecosystems_registry_name(ecosystem).is_some(),
        );

        // Only OSV needs a concrete release. Metadata can establish age and
        // maintainer count even when the registry designates no default.
        let effective_version = if !config.osv_enabled {
            None
        } else {
            let exact_version = package.version.exact_version();
            if config.deps_dev_enabled
                && observed.deps.is_none()
                && (exact_version.is_none() || observed.resolves_default)
            {
                let deadline = service_deadline(deadline, registry_pending + 1);
                if exact_version.is_none() {
                    #[cfg(test)]
                    provider_contracts::method("resolve", deadline);
                    observed.deps = Some(backend.deps_package(ecosystem, name, deadline));
                } else {
                    // A later admitted resolution can prove a legacy spelling for
                    // the pin. Consult its cache now without reordering cold HTTP.
                    observed.deps = backend
                        .cache()
                        .and_then(|cache| {
                            let system = deps_system_name(ecosystem)?;
                            let encoded = utf8_percent_encode(name, NON_ALPHANUMERIC);
                            cache.deps_summary(&format!("{system}:{encoded}"), deadline)
                        })
                        .map(LookupOutcome::Complete);
                }
            }
            if let Some(version) = exact_version {
                Some(version)
            } else if let Some(deps) = observed.deps.as_ref() {
                match resolved_version(ecosystem, &package.version, deps) {
                    Ok(version) => Some(version),
                    Err(reason) => {
                        incomplete.push(reason);
                        None
                    }
                }
            } else {
                incomplete.push(
                    "no concrete version was available and deps.dev resolution is disabled".into(),
                );
                None
            }
        };

        if let Some(version) = effective_version {
            let deps = observed.deps.as_ref();
            let pending = registry_pending
                + u32::from(
                    config.deps_dev_enabled
                        && deps.is_none()
                        && deps_system_name(ecosystem).is_some(),
                );
            // One request per proven release, including failed requests. If
            // the registry was cold, a later intent can still contribute its
            // newly proven spelling from disk, never a second OSV request.
            use std::collections::hash_map::Entry;
            let key = normalized_osv_version(ecosystem, version).unwrap_or_else(|| version.into());
            let mut entry = observed.osv.entry(key);
            let outcome = match &mut entry {
                Entry::Vacant(slot) => {
                    let alias_deps = if observed.resolves_default {
                        deps
                    } else {
                        None
                    };
                    let release = OsvRelease::new(ecosystem, version, slot.key(), alias_deps);
                    Some(backend.query_osv(
                        ecosystem,
                        name,
                        release,
                        service_deadline(deadline, pending),
                    ))
                }
                Entry::Occupied(prior) if prior.get().pending_legacy && version != prior.key() => {
                    prior.get_mut().pending_legacy = false;
                    backend
                        .cache()
                        .and_then(|cache| {
                            let label = ecosystem_label(ecosystem)?;
                            let key = format!("{label}:{name}:{version}");
                            cache.osv_entry(&key, service_deadline(deadline, pending))
                        })
                        .map(|entry| LookupOutcome::Complete(entry.value))
                }
                _ => None,
            };
            let result = entry.or_default();
            if let Some(outcome) = outcome {
                result.pending_legacy = observed.resolves_default
                    && deps.is_none()
                    && !matches!(&outcome, LookupOutcome::Complete(r) if !r.vulns.is_empty());
                result.gaps = report_osv_version(
                    package,
                    version,
                    outcome,
                    service_deadline(deadline, pending),
                    backend,
                    &mut observed.reported_kev,
                    &mut findings,
                );
            }
            incomplete.extend(result.gaps.iter().cloned());
        }

        if config.deps_dev_enabled {
            let metadata = observed.metadata.get_or_insert_with(|| {
                #[cfg(test)]
                provider_contracts::method("metadata", deadline);
                let deps = observed.deps.get_or_insert_with(|| {
                    let deadline = service_deadline(deadline, registry_pending);
                    backend.deps_package(ecosystem, name, deadline)
                });
                let metadata = backend.collect_package_metadata(ecosystem, name, deps, deadline);
                if let Some(signal) = metadata.signal.as_ref().filter(|s| s.is_suspicious()) {
                    findings.push(build_suspicious_package_finding(ecosystem, name, signal));
                }
                metadata
            });
            for (source, failure) in &metadata.incomplete {
                incomplete.push(format!("{source} metadata lookup {}", failure.label()));
            }
        }

        if let Some(finding) = package_incomplete_finding(package, incomplete) {
            findings.push(finding);
        }
    }

    (findings, budget_truncated)
}

/// Inherit the current check's network mode, or the process default outside a check.
pub fn enrich_command(
    input: &str,
    shell: ShellType,
    config: &ThreatIntelConfig,
    mode: RuntimeThreatMode,
) -> Vec<Finding> {
    let offline = policy::scoped_check_offline().unwrap_or_else(crate::network::offline_env_active);
    let network = RuntimeThreatNetwork::from_offline(offline);
    enrich_command_with_network(input, shell, config, mode, network)
}

/// Runtime enrichment with an explicit network policy. CLI entry points must
/// use this form after resolving `--offline` and `TIRITH_OFFLINE`.
pub fn enrich_command_with_network(
    input: &str,
    shell: ShellType,
    config: &ThreatIntelConfig,
    mode: RuntimeThreatMode,
    network: RuntimeThreatNetwork,
) -> Vec<Finding> {
    enrich_command_readings_with_network(input, None, shell, config, mode, network)
}

/// [`enrich_command_with_network`] over every reading the engine analyzed:
/// the command as typed and, when the analysis also read it the way an
/// interactive shell without comment recognition runs it, that reading
/// ([`crate::engine::interactive_comments_reading`]). The packages and URLs
/// of both are looked up together, each once, so `echo hi #; npm install
/// <pkg>` looks up the package that shell installs. The typed reading is
/// always enriched; the other only adds to it.
pub fn enrich_command_readings_with_network(
    input: &str,
    interactive_comments_reading: Option<&str>,
    shell: ShellType,
    config: &ThreatIntelConfig,
    mode: RuntimeThreatMode,
    network: RuntimeThreatNetwork,
) -> Vec<Finding> {
    // Resolver construction must see the client's explicit mode, not the
    // daemon's environment. An enclosing offline check still wins.
    policy::with_check_offline(!network.allows_network(), || {
        enrich_command_with_cache(
            &readings(input, interactive_comments_reading),
            shell,
            config,
            RuntimeThreatNetwork::from_offline(policy::check_offline()),
            CacheReadContext::new(unix_now(), mode.timeout()),
        )
    })
}

/// Everything a command check looks up after the engine, for callers that hold
/// the resolved policy: packages and URLs
/// ([`enrich_command_readings_with_network`]), then the agent skills the
/// command would install ([`crate::skills::late_findings`]).
pub fn enrich_command_for_policy(
    input: &str,
    interactive_comments_reading: Option<&str>,
    shell: ShellType,
    policy: &policy::Policy,
    mode: RuntimeThreatMode,
    network: RuntimeThreatNetwork,
) -> Vec<Finding> {
    let packages = || {
        enrich_command_readings_with_network(
            input,
            interactive_comments_reading,
            shell,
            &policy.threat_intel,
            mode,
            network,
        )
    };
    let mut readings = std::iter::once(input).chain(interactive_comments_reading);
    if !readings.any(crate::skills::may_install) {
        return packages();
    }
    // Both ask the network, and whoever waits for the answer has one limit for
    // them together. The daemon's client gives up after five seconds.
    let budget = match mode {
        RuntimeThreatMode::Inline => crate::skills::INSTALL_BUDGET,
        RuntimeThreatMode::Daemon => Duration::from_secs(4),
    };
    std::thread::scope(|scope| {
        let skills = scope.spawn(|| {
            crate::skills::late_findings(
                input,
                interactive_comments_reading,
                shell,
                policy,
                network,
                budget,
            )
        });
        let mut findings = packages();
        findings.extend(
            skills
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
        );
        findings
    })
}

/// Time for all lookups that a check did not finish. Nobody waits for them, and
/// each ends with its answer; this only bounds a service that never answers.
const LATE_BUDGET: Duration = Duration::from_secs(30);

/// Package lookups that a check had no time for. Another process finishes them
/// and saves the answers, so the next check of the same packages has them.
///
/// The inline limit is shorter than a normal answer of OSV or ecosyste.ms on
/// many connections. Without this, a check there never gets one (#289).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LateLookups {
    input: String,
    interactive_comments_reading: Option<String>,
    shell: ShellType,
    osv_enabled: bool,
    deps_dev_enabled: bool,
}

impl LateLookups {
    /// `None` unless an online lookup in `findings` ran out of time. Another
    /// failure, such as an error status, would only repeat itself. An offline
    /// check also runs out of time, while it reads its cache. The process that
    /// finishes lookups does not know about `--offline`, so it must not start.
    pub fn after(
        findings: &[Finding],
        input: &str,
        interactive_comments_reading: Option<&str>,
        shell: ShellType,
        config: &ThreatIntelConfig,
        network: RuntimeThreatNetwork,
    ) -> Option<Self> {
        let late = |finding: &Finding| {
            finding.rule_id == RuleId::PackageLookupIncomplete
                && finding
                    .description
                    .contains(LookupFailure::Deadline.label())
        };
        (network.allows_network() && findings.iter().any(late)).then(|| Self {
            input: input.to_owned(),
            interactive_comments_reading: interactive_comments_reading.map(str::to_owned),
            shell,
            osv_enabled: config.osv_enabled,
            deps_dev_enabled: config.deps_dev_enabled,
        })
    }

    /// Repeat the lookups without the inline limit. Only the saved answers
    /// matter: the check that needed them has already decided.
    pub fn finish(&self) {
        let config = ThreatIntelConfig {
            osv_enabled: self.osv_enabled,
            deps_dev_enabled: self.deps_dev_enabled,
            ..ThreatIntelConfig::default()
        };
        let offline =
            policy::scoped_check_offline().unwrap_or_else(crate::network::offline_env_active);
        policy::with_check_offline(offline, || {
            enrich_command_with_cache(
                &readings(&self.input, self.interactive_comments_reading.as_deref()),
                self.shell,
                &config,
                RuntimeThreatNetwork::from_offline(policy::check_offline()),
                CacheReadContext::new(unix_now(), LATE_BUDGET),
            )
        });
    }
}

/// The input as typed, then the interactive-comments reading when there is
/// one.
fn readings<'a>(input: &'a str, interactive_comments_reading: Option<&'a str>) -> Vec<&'a str> {
    std::iter::once(input)
        .chain(interactive_comments_reading)
        .collect()
}

/// One explicit read phase, with no network, cache publication or eviction.
/// Complete refers to configured enrichment, not arbitrary command safety.
pub(crate) fn capture_cached_enrichment(
    input: &str,
    interactive_comments_reading: Option<&str>,
    shell: ShellType,
    config: &ThreatIntelConfig,
    captured_at: Timestamp,
) -> (Vec<Finding>, bool) {
    let findings = enrich_command_with_cache(
        &readings(input, interactive_comments_reading),
        shell,
        config,
        RuntimeThreatNetwork::CacheOnly,
        CacheReadContext::new(
            utc::unix_seconds(captured_at).max(0) as u64,
            RuntimeThreatMode::Inline.timeout(),
        ),
    );
    let complete = !findings.iter().any(|finding| {
        matches!(
            finding.rule_id,
            RuleId::AnalysisIncomplete | RuleId::PackageLookupIncomplete
        )
    });
    (findings, complete)
}

/// A bare, alphabetic-initial word cannot name a public HTTP origin without
/// punctuation. Keep dots (schemeless destinations), numeric words (packed
/// IPs), every wrapper option, and all quoting/expansion syntax on the full
/// extraction path. In particular, encoded commands need no literal colon.
fn may_have_browsing_origin(input: &str) -> bool {
    let mut word_start = true;
    for byte in input.bytes() {
        match byte {
            b' ' | b'\t' => word_start = true,
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => word_start = false,
            b'0'..=b'9' | b'=' if !word_start => {}
            _ => return true,
        }
    }
    false
}

fn enrich_command_with_cache(
    inputs: &[&str],
    shell: ShellType,
    config: &ThreatIntelConfig,
    network: RuntimeThreatNetwork,
    cache: CacheReadContext,
) -> Vec<Finding> {
    let package_checks = config.osv_enabled || config.deps_dev_enabled;
    if !package_checks && config.google_safe_browsing_key.is_none() {
        return Vec::new();
    }

    let mut extraction_truncated = false;
    let mut packages = Vec::new();
    let mut urls = Vec::new();
    for input in inputs {
        // Issue #264: `N=npm; "$N" install pkg` is enriched exactly like the
        // literal `npm install pkg` it is proven to run.
        let literal_view = crate::extract::posix_variable_command_literal_view(input, shell);
        let input = literal_view.as_deref().unwrap_or(input);
        if package_checks {
            let segments = crate::tokenize::tokenize(input, shell);
            let extracted = threatintel::extract_packages_detail_for_shell(&segments, shell);
            extraction_truncated |= extracted.truncated;
            packages.extend(extracted.packages);
        }
        if config.google_safe_browsing_key.is_some() && may_have_browsing_origin(input) {
            #[cfg(test)]
            provider_contracts::url_extraction();
            urls.extend(extract::extract_urls(input, shell));
        }
    }

    // A private origin excluded locally is not a skipped network check.
    // Peek once without DNS, retaining the first eligible origin for the batch.
    let mut origins = urls
        .into_iter()
        .filter_map(|url| browsing_origin(&url.parsed, &url.raw))
        .peekable();
    let browsing_key = config
        .google_safe_browsing_key
        .as_deref()
        .filter(|_| origins.peek().is_some());
    if packages.is_empty() && !extraction_truncated && browsing_key.is_none() {
        return Vec::new();
    }
    let budget = cache.budget;
    let backend = LivePackageThreatBackend::new(network, cache);
    let reserve_browsing =
        network.allows_network() && !packages.is_empty() && browsing_key.is_some();
    let package_budget = if reserve_browsing {
        budget.first_half()
    } else {
        budget
    };
    let (mut findings, package_budget_truncated) =
        enrich_packages_with_backend(packages, config, package_budget, &backend);

    let mut coverage = BrowsingCoverage::default();
    if let Some(api_key) = browsing_key {
        let resolver = BrowsingDns::default();
        let resolver = network
            .allows_network()
            .then_some(&resolver as &dyn crate::network::DnsResolver);
        let mut dns_budget = crate::network::DnsRequestBudget::new(
            service_deadline(budget.deadline, 1),
            MAX_ENRICH_URLS,
            MAX_ENRICH_URLS,
        );
        let mut candidates = Vec::new();
        let mut seen = HashSet::new();
        for origin in origins {
            if seen.contains(origin.url.as_str()) {
                continue;
            }
            let Some(candidate) = origin.classify(resolver, &mut dns_budget) else {
                continue;
            };
            if candidates.len() == MAX_ENRICH_URLS {
                coverage.truncated = true;
                break;
            }
            seen.insert(candidate.origin().to_owned());
            if network.allows_network() && matches!(candidate, BrowsingCandidate::Unverified(_)) {
                coverage.dns_incomplete = true;
            }
            candidates.push(candidate);
        }
        coverage.offline = !network.allows_network() && !candidates.is_empty();
        let mut hits = Vec::new();
        for batch in candidates.chunks(GSB_BATCH_SIZE) {
            if let Err(failure) =
                query_safe_browsing_batch(batch, api_key, budget.deadline, &backend, &mut hits)
            {
                coverage.failure = Some(failure);
            }
        }
        for (url, match_type) in hits {
            findings.push(Finding {
                rule_id: RuleId::ThreatSafeBrowsing,
                severity: Severity::High,
                title: "Google Safe Browsing match".to_string(),
                description: format!(
                    "URL '{url}' matched Google Safe Browsing threat type '{match_type}'."
                ),
                evidence: vec![Evidence::ThreatIntel {
                    source: "Google Safe Browsing".to_string(),
                    threat_type: "safe_browsing".to_string(),
                    confidence: Confidence::Confirmed,
                    reference: Some(url),
                }],
                human_view: None,
                agent_view: None,
                mitre_id: None,
                custom_rule_id: None,
            });
        }
    }

    // Any cut above means this enrichment did not see the whole command. Say so
    // rather than returning a list that reads as a complete assessment: the
    // static rule path already discloses its own cap through
    // `RuleId::AnalysisIncomplete`, and the runtime path silently did not.
    //
    // Inserted at the FRONT for the same reason the MCP projections sort
    // completeness findings first: the presentation bound drops the tail, and
    // the caveat is the last thing that should be dropped.
    if let Some(finding) =
        incomplete_enrichment_finding(extraction_truncated, package_budget_truncated, coverage)
    {
        findings.insert(0, finding);
    }

    findings
}

// A capture owns the complete cache-read budget. Repeated references to a
// package or KEV catalog reuse the first observed bytes, including misses.
// No mutable global cache or thread-local input can change a frozen preview.
struct CacheReadContext {
    now: u64,
    budget: EnrichmentBudget,
    state: std::cell::RefCell<CacheReadState>,
}

#[derive(Default)]
struct CacheReadState {
    bytes: u64,
    files: usize,
    entries: std::collections::BTreeMap<PathBuf, Option<CacheEnvelope<serde_json::Value>>>,
}

const MAX_CAPTURE_CACHE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_CAPTURE_CACHE_FILES: usize = 128;
// Each admitted intent can prove at most two OSV spellings and consult two
// registries. Missing paths cost a probe, not one of the file reads.
const MAX_CAPTURE_CACHE_PROBES: usize = 4 * MAX_ENRICH_PACKAGES + 1 + MAX_ENRICH_URLS;
const MAX_CACHE_JSON_NODES: usize = 65_536;

impl CacheReadContext {
    fn new(now: u64, timeout: Duration) -> Self {
        Self {
            now,
            budget: EnrichmentBudget::new(timeout),
            state: Default::default(),
        }
    }

    fn load<T: DeserializeOwned>(
        &self,
        kind: &str,
        key: &str,
        ttl_secs: u64,
        deadline: Instant,
    ) -> Option<CacheEnvelope<T>> {
        use std::collections::btree_map::Entry;
        let deadline = deadline.min(self.budget.deadline);
        if Instant::now() >= deadline {
            return None;
        }
        let path = cache_path(kind, key)?;
        let mut state = self.state.borrow_mut();
        let CacheReadState {
            bytes,
            files,
            entries,
        } = &mut *state;
        let has_room = entries.len() < MAX_CAPTURE_CACHE_PROBES;
        let cached = match entries.entry(path) {
            Entry::Occupied(prior) => prior.into_mut(),
            Entry::Vacant(slot) => {
                if !has_room || *files >= MAX_CAPTURE_CACHE_FILES || Instant::now() >= deadline {
                    return None;
                }
                let observed = Self::read(kind, slot.key(), bytes, files, deadline);
                slot.insert(observed)
            }
        }
        .as_ref()?;
        // Future clocks are unknown, never fresh forever via saturating_sub.
        if cached.fetched_at > self.now
            || self.now - cached.fetched_at > ttl_secs
            || Instant::now() >= deadline
        {
            return None;
        }
        let value = T::deserialize(&cached.value).ok()?;
        (Instant::now() < deadline).then_some(CacheEnvelope {
            fetched_at: cached.fetched_at,
            value,
        })
    }

    fn read(
        kind: &str,
        path: &std::path::Path,
        bytes_read: &mut u64,
        files: &mut usize,
        deadline: Instant,
    ) -> Option<CacheEnvelope<serde_json::Value>> {
        use crate::util::dirfd::{file_generation, DirCapability};
        use std::io::Read as _;
        let cap = MAX_CAPTURE_CACHE_BYTES
            .saturating_sub(*bytes_read)
            .min(MAX_RESPONSE_BYTES);
        if cap == 0 {
            return None;
        }
        let parent = DirCapability::open_root(path.parent()?).ok()?;
        let parent_identity = parent.identity().ok()?;
        let name = path.file_name()?.to_str()?;
        if Instant::now() >= deadline {
            return None;
        }
        let mut file = parent.open_child_file(name, cap).ok()?;
        *files += 1;
        let generation = file_generation(&file).ok()?;
        let mut bytes = Vec::new();
        let result = (&mut file)
            .take(cap.saturating_add(1))
            .read_to_end(&mut bytes);
        *bytes_read = bytes_read.saturating_add(bytes.len() as u64);
        if result.is_err()
            || bytes.len() as u64 > cap
            || Instant::now() >= deadline
            || file_generation(&file).ok()? != generation
            || file_generation(&parent.open_child_file(name, cap).ok()?).ok()? != generation
            || DirCapability::open_root(path.parent()?)
                .ok()?
                .identity()
                .ok()?
                != parent_identity
            || Instant::now() >= deadline
        {
            return None;
        }
        let text = std::str::from_utf8(&bytes).ok()?;
        if Instant::now() >= deadline {
            return None;
        }
        let mut value = crate::mcp_lock::parse_json_no_duplicates(text).ok()?;
        // Serde also accepts positional arrays for structs. Neither an array
        // nor absent fields constitute a cache writer's coverage assertion.
        let envelope = value.as_object()?;
        // Only the OSV record list has a defined positive-prefix projection.
        // Charge its entire input to the node bound, including discarded items.
        let records = if kind == "osv" {
            Some(envelope.get("value")?.as_object()?.get("vulns")?)
        } else {
            None
        };
        let mut pending = vec![&value];
        let mut nodes = 0;
        while let Some(item) = pending.pop() {
            if nodes % 1024 == 0 && Instant::now() >= deadline {
                return None;
            }
            nodes += 1;
            let remaining = MAX_CACHE_JSON_NODES - nodes - pending.len();
            match item {
                serde_json::Value::Array(values) => {
                    if values.len() > remaining
                        || (values.len() > MAX_DECODED_ITEMS
                            && !records.is_some_and(|list| std::ptr::eq(item, list)))
                    {
                        return None;
                    }
                    pending.extend(values.iter());
                }
                serde_json::Value::Object(values) => {
                    if values.len() > remaining.min(MAX_DECODED_ITEMS) {
                        return None;
                    }
                    pending.extend(values.values());
                }
                _ => (),
            }
        }
        if records
            .and_then(serde_json::Value::as_array)
            .is_some_and(|list| list.len() > MAX_DECODED_ITEMS)
        {
            let response = value.get_mut("value")?.as_object_mut()?;
            if response.get("truncated").is_some_and(|v| !v.is_boolean()) {
                return None;
            }
            response
                .get_mut("vulns")?
                .as_array_mut()?
                .truncate(MAX_DECODED_ITEMS);
            response.insert("truncated".into(), true.into());
        }
        if Instant::now() >= deadline {
            return None;
        }
        // Keep serde's timestamp and unknown-field checks without rebuilding
        // every collection in the already validated payload.
        let payload = value.get_mut("value")?.take();
        let mut entry: CacheEnvelope<serde_json::Value> = serde_json::from_value(value).ok()?;
        entry.value = payload;
        Some(entry)
    }

    fn deps_summary(&self, key: &str, deadline: Instant) -> Option<DepsSummary> {
        self.load::<DepsPackageResponse>("deps-package", key, CACHE_TTL_SECS, deadline)
            .map(|entry| entry.value.summary())
    }

    fn osv_entry(&self, key: &str, deadline: Instant) -> Option<CacheEnvelope<OsvQueryResponse>> {
        self.load::<OsvQueryResponse>("osv", key, CACHE_TTL_SECS, deadline)
            .filter(|entry| entry.value.cacheable())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheEnvelope<T> {
    fetched_at: u64,
    value: T,
}

fn cache_path(kind: &str, key: &str) -> Option<PathBuf> {
    let state = policy::state_dir()?;
    let digest = sha2::Sha256::digest(format!("{kind}:{key}").as_bytes());
    let hex: String = hex::encode(&digest[..16]);
    Some(
        state
            .join("threatdb-api-cache")
            .join(format!("{kind}-{hex}.json")),
    )
}

/// One saved entry, read outside a capture with the same validation.
pub(crate) fn load_cache<T: DeserializeOwned>(kind: &str, key: &str, ttl_secs: u64) -> Option<T> {
    let cache = CacheReadContext::new(unix_now(), Duration::from_secs(5));
    cache
        .load(kind, key, ttl_secs, cache.budget.deadline)
        .map(|entry| entry.value)
}

pub(crate) fn store_cache<T: Serialize>(kind: &str, key: &str, value: &T) {
    store_cache_at(kind, key, value, unix_now());
}

fn store_cache_at<T: Serialize>(kind: &str, key: &str, value: &T, fetched_at: u64) {
    let Some(path) = cache_path(kind, key) else {
        return;
    };
    let Some(parent) = path.parent() else {
        return;
    };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let envelope = CacheEnvelope { fetched_at, value };
    let parent_owned = parent.to_path_buf();
    if let Ok(serialized) = serde_json::to_vec(&envelope) {
        let _ = std::fs::write(path, serialized);
    }
    // Opportunistic eviction (once per process) to bound cache growth.
    evict_stale_cache_once(&parent_owned);
}

/// Max age for cache files before eviction (7 days).
const CACHE_EVICT_MAX_AGE_SECS: u64 = 7 * 24 * 3600;

static EVICTION_RAN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn evict_stale_cache_once(cache_dir: &std::path::Path) {
    if EVICTION_RAN.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let now = unix_now();
    let entries = match std::fs::read_dir(cache_dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    let mut live: Vec<(std::path::PathBuf, std::time::SystemTime, u64)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let (modified, len) = match path
            .metadata()
            .and_then(|m| m.modified().map(|t| (t, m.len())))
        {
            Ok(v) => v,
            Err(_) => continue,
        };
        let age = modified
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| now.saturating_sub(d.as_secs()))
            .unwrap_or(0);
        if age > CACHE_EVICT_MAX_AGE_SECS {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        live.push((path, modified, len));
    }

    // Bounded-size LRU: age-only eviction lets an attacker stuffing fresh
    // cache keys grow the directory without limit, so also enforce entry-count
    // and total-byte bounds, evicting oldest-first.
    live.sort_by_key(|(_, modified, _)| *modified);
    let mut total_bytes: u64 = live.iter().map(|(_, _, len)| *len).sum();
    let mut count = live.len();
    for (path, _, len) in &live {
        if count <= MAX_CACHE_ENTRIES && total_bytes <= MAX_CACHE_BYTES {
            break;
        }
        if std::fs::remove_file(path).is_ok() {
            count -= 1;
            total_bytes = total_bytes.saturating_sub(*len);
        }
    }
}

fn classify_request_error(error: &reqwest::Error) -> LookupFailure {
    if error.is_timeout() {
        LookupFailure::Deadline
    } else {
        LookupFailure::Transport
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// Inline checks and package-risk scoring retain different advisory fields,
// but share one wire contract. Never persist or display the opaque cursor.
// {} is a valid negative. A status-200 error object is not an empty page.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OsvPage<V> {
    #[serde(default = "Vec::new")]
    pub(crate) vulns: Vec<V>,
    #[serde(default, alias = "nextPageToken")]
    next_page_token: String,
}

impl<V> OsvPage<V> {
    pub(crate) fn has_more_pages(&self) -> bool {
        !self.next_page_token.is_empty()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct OsvQueryResponse {
    vulns: Vec<OsvVuln>,
    // Older caches kept a prefix without saying whether it was complete.
    #[serde(
        default,
        deserialize_with = "osv_truncation",
        skip_serializing_if = "Option::is_none"
    )]
    truncated: Option<bool>,
    // Older writers discarded the cursor even when the local list fit.
    #[serde(
        default,
        deserialize_with = "osv_truncation",
        skip_serializing_if = "Option::is_none"
    )]
    has_more_pages: Option<bool>,
}

impl OsvQueryResponse {
    fn complete(&self) -> bool {
        // A legacy prefix shorter than the local cap cannot have been cut
        // there, but its pagination still has to be known.
        self.has_more_pages == Some(false)
            && !self
                .truncated
                .unwrap_or(self.vulns.len() == MAX_DECODED_ITEMS)
    }

    fn cacheable(&self) -> bool {
        // Preserve partial positives, but never let an unproven empty page
        // suppress a new request, including under another release spelling.
        !self.vulns.is_empty() || self.complete()
    }
}

impl CacheEnvelope<OsvQueryResponse> {
    fn preferred_osv(self, other: Self) -> Self {
        // A fresh negative cannot disprove a positive under another spelling.
        let priority = |entry: &Self| (!entry.value.vulns.is_empty(), entry.fetched_at);
        match priority(&self).cmp(&priority(&other)) {
            std::cmp::Ordering::Greater => return self,
            std::cmp::Ordering::Less => return other,
            std::cmp::Ordering::Equal => {}
        }

        let (complete, partial) = match (self.value.complete(), other.value.complete()) {
            (true, false) => (self, other),
            (false, true) => (other, self),
            // With equal coverage retain explicit markers over legacy unknowns.
            _ => {
                return std::cmp::max_by_key(self, other, |entry| {
                    (entry.value.truncated, entry.value.has_more_pages)
                })
            }
        };
        // A same-second answer closes the gap only for the same evidence.
        // Do not discard a different partial hit or its KEV aliases.
        if complete.value.vulns == partial.value.vulns {
            complete
        } else {
            partial
        }
    }
}

fn osv_truncation<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(value).map(Some)
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
struct OsvVuln {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    references: Vec<OsvReference>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
struct OsvReference {
    url: String,
}

fn query_osv(
    ecosystem: Ecosystem,
    name: &str,
    version: OsvRelease<'_>,
    deadline: Instant,
    backend: &LivePackageThreatBackend,
) -> LookupOutcome<OsvQueryResponse> {
    let Some(label) = ecosystem_label(ecosystem) else {
        return LookupOutcome::Unsupported;
    };
    let Some(ecosystem_name) = osv_ecosystem_name(ecosystem) else {
        return LookupOutcome::Unsupported;
    };
    let cache_key = format!("{label}:{name}:{}", version.key);
    let current = backend.cache.osv_entry(&cache_key, deadline);
    let legacy = version.legacy.and_then(|wire| {
        backend
            .cache
            .osv_entry(&format!("{label}:{name}:{wire}"), deadline)
    });
    if let Some(entry) = current
        .into_iter()
        .chain(legacy)
        .reduce(CacheEnvelope::preferred_osv)
    {
        return LookupOutcome::Complete(entry.value);
    }
    let page: OsvPage<OsvVuln> = match backend.fetch(
        "https://api.osv.dev/v1/query",
        deadline,
        MAX_RESPONSE_BYTES,
        |client, endpoint| {
            client.post(endpoint).json(&serde_json::json!({
                "package": { "name": name, "ecosystem": ecosystem_name },
                "version": version.wire,
            }))
        },
    ) {
        Ok(response) => response,
        Err(error) => return LookupOutcome::Incomplete(error),
    };
    let mut response = OsvQueryResponse {
        truncated: Some(page.vulns.len() > MAX_DECODED_ITEMS),
        has_more_pages: Some(page.has_more_pages()),
        vulns: page.vulns,
    };
    response.vulns.truncate(MAX_DECODED_ITEMS);
    if response.cacheable() {
        store_cache("osv", &cache_key, &response);
    }
    LookupOutcome::Complete(response)
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct DepsPackageResponse {
    #[serde(default)]
    versions: Vec<DepsPackageVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_version: Option<String>,
    // An older reader's complete minimum may include dates this reader cannot
    // represent. Version only that projection, not the default or raw prefix.
    #[serde(
        default,
        rename = "utc_v1_complete_first_published_at_secs",
        skip_serializing_if = "Option::is_none"
    )]
    complete_first_published_at_secs: Option<i64>,
}

impl DepsPackageResponse {
    fn first_publication(&self) -> Option<i64> {
        let mut earliest: Option<i64> = None;
        for version in &self.versions {
            let published = parse_rfc3339_secs(version.published_at.as_deref()?)?;
            earliest = Some(earliest.map_or(published, |first| first.min(published)));
        }
        earliest
    }

    fn summary(self) -> DepsSummary {
        // A full prefix cannot prove that no discarded date was unreadable.
        let first_published_at_secs = if self.versions.len() == MAX_DECODED_ITEMS {
            self.complete_first_published_at_secs
        } else {
            self.first_publication()
        };
        let published_before_secs = self
            .versions
            .iter()
            .filter_map(|version| parse_rfc3339_secs(version.published_at.as_deref()?))
            .min();
        let default_version = self
            .versions
            .into_iter()
            .find(|version| version.is_default)
            .map(|version| version.version_key.version)
            .or(self.default_version);
        DepsSummary {
            default_version,
            first_published_at_secs,
            published_before_secs,
        }
    }

    fn bound_versions(&mut self) {
        self.default_version = None;
        // At exactly the cap the cache shape is indistinguishable from a
        // truncated response, so record the complete-history result there too.
        self.complete_first_published_at_secs = if self.versions.len() >= MAX_DECODED_ITEMS {
            self.first_publication()
        } else {
            None
        };
        if self.versions.len() > MAX_DECODED_ITEMS {
            // Moving a late default avoids copying; the original prefix stays
            // readable by older cache readers without losing its oldest entry.
            if let Some(index) = self.versions.iter().position(|version| version.is_default) {
                if index >= MAX_DECODED_ITEMS {
                    self.default_version = Some(std::mem::take(
                        &mut self.versions[index].version_key.version,
                    ));
                }
            }
            self.versions.truncate(MAX_DECODED_ITEMS);
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct DepsPackageVersion {
    #[serde(rename = "versionKey")]
    version_key: DepsVersionKey,
    #[serde(default, rename = "publishedAt")]
    published_at: Option<String>,
    #[serde(default, rename = "isDefault")]
    is_default: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct DepsVersionKey {
    version: String,
}

fn deps_package(
    ecosystem: Ecosystem,
    name: &str,
    deadline: Instant,
    backend: &LivePackageThreatBackend,
) -> LookupOutcome<DepsSummary> {
    let Some(system) = deps_system_name(ecosystem) else {
        return LookupOutcome::Unsupported;
    };
    let encoded = utf8_percent_encode(name, NON_ALPHANUMERIC).to_string();
    let cache_key = format!("{system}:{encoded}");
    if let Some(summary) = backend.cache.deps_summary(&cache_key, deadline) {
        return LookupOutcome::Complete(summary);
    }
    let endpoint = format!("https://api.deps.dev/v3/systems/{system}/packages/{encoded}");
    let mut response: DepsPackageResponse =
        match backend.fetch(&endpoint, deadline, MAX_RESPONSE_BYTES, |client, url| {
            client.get(url)
        }) {
            Ok(response) => response,
            Err(error) => return LookupOutcome::Incomplete(error),
        };
    if response.versions.is_empty() {
        return LookupOutcome::Incomplete(LookupFailure::Response);
    }
    response.bound_versions();
    store_cache("deps-package", &cache_key, &response);
    LookupOutcome::Complete(response.summary())
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct EcosystemsPackageResponse {
    maintainers: Vec<EcosystemsMaintainer>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct EcosystemsMaintainer {
    login: String,
}

fn ecosystems_package(
    ecosystem: Ecosystem,
    name: &str,
    deadline: Instant,
    backend: &LivePackageThreatBackend,
) -> LookupOutcome<EcosystemsPackageResponse> {
    let Some(registry) = ecosystems_registry_name(ecosystem) else {
        return LookupOutcome::Unsupported;
    };
    let encoded = utf8_percent_encode(name, NON_ALPHANUMERIC).to_string();
    let cache_key = format!("{registry}:{encoded}");
    if let Some(response) =
        backend
            .cache
            .load("ecosystems-package", &cache_key, CACHE_TTL_SECS, deadline)
    {
        return LookupOutcome::Complete(response.value);
    }
    let endpoint =
        format!("https://packages.ecosyste.ms/api/v1/registries/{registry}/packages/{encoded}");
    let mut response: EcosystemsPackageResponse =
        match backend.fetch(&endpoint, deadline, MAX_RESPONSE_BYTES, |client, url| {
            client.get(url)
        }) {
            Ok(response) => response,
            Err(error) => return LookupOutcome::Incomplete(error),
        };
    response.maintainers.truncate(MAX_DECODED_ITEMS);
    store_cache("ecosystems-package", &cache_key, &response);
    LookupOutcome::Complete(response)
}

/// A package whose first release is at most this old counts as new.
const NEW_PACKAGE_DAYS: i64 = 30;

#[derive(Debug, Clone)]
struct SuspiciousPackageSignal {
    first_release_days: Option<i64>,
    maintainers: Option<usize>,
}

impl SuspiciousPackageSignal {
    fn is_suspicious(&self) -> bool {
        self.first_release_days
            .is_some_and(|days| days <= NEW_PACKAGE_DAYS)
            || self.maintainers.is_some_and(|count| count <= 1)
    }
}

fn collect_package_metadata(
    ecosystem: Ecosystem,
    name: &str,
    deps: &LookupOutcome<DepsSummary>,
    deadline: Instant,
    backend: &LivePackageThreatBackend,
) -> MetadataLookup {
    let mut incomplete = Vec::new();
    let first_release_days = match deps {
        LookupOutcome::Complete(response) => {
            let now = backend.cache.now as i64;
            let days_since = |then: i64| now.saturating_sub(then).max(0) / 86_400;
            let first = response.first_published_at_secs.map(days_since);
            // Without every date the first release is unknown. That matters
            // only while all known ones are recent.
            let old = response
                .published_before_secs
                .is_some_and(|then| days_since(then) > NEW_PACKAGE_DAYS);
            if first.is_none() && !old {
                incomplete.push(("deps.dev", LookupFailure::PublicationHistory));
            }
            first
        }
        LookupOutcome::Unsupported => None,
        LookupOutcome::Incomplete(error) => {
            incomplete.push(("deps.dev", *error));
            None
        }
    };

    let maintainers = match ecosystems_package(ecosystem, name, deadline, backend) {
        LookupOutcome::Complete(package) => Some(package.maintainers.len()),
        LookupOutcome::Unsupported => None,
        LookupOutcome::Incomplete(error) => {
            incomplete.push(("ecosyste.ms", error));
            None
        }
    };
    let signal = (first_release_days.is_some() || maintainers.is_some()).then_some(
        SuspiciousPackageSignal {
            first_release_days,
            maintainers,
        },
    );

    MetadataLookup { signal, incomplete }
}

#[derive(Deserialize)]
struct KevCatalog {
    vulnerabilities: Vec<KevEntry>,
    count: Option<usize>,
    error: Option<serde::de::IgnoredAny>,
}

// Decode records independently: a missing or wrongly typed identifier does
// not disprove a different record. The wire uses objects, the cache strings.
#[derive(Deserialize)]
#[serde(untagged)]
enum KevEntry {
    Record {
        #[serde(rename = "cveID", alias = "cve_id")]
        id: String,
    },
    Alias(String),
    Invalid(serde::de::IgnoredAny),
}

// Complete catalogs retain the original array format. An older reader must
// miss a partial catalog rather than treat its unlisted aliases as clean.
#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum CachedKev<T> {
    Complete(T),
    Partial { partial_aliases: T },
}

#[derive(Default)]
struct KevEvidence<T> {
    known: T,
    gap: Option<LookupFailure>,
}

fn valid_kev_id(id: &str) -> bool {
    let Some((year, sequence)) = id.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
        return false;
    };
    year.len() == 4
        && sequence.len() >= 4
        && year
            .bytes()
            .chain(sequence.bytes())
            .all(|b| b.is_ascii_digit())
}

fn collect_kev(
    ids: impl Iterator<Item = Option<String>>,
    incomplete: bool,
    deadline: Instant,
) -> KevEvidence<HashSet<String>> {
    let mut result = KevEvidence {
        known: HashSet::new(),
        gap: incomplete.then_some(LookupFailure::Response),
    };
    for (index, id) in ids.enumerate() {
        if index % 256 == 0 && Instant::now() >= deadline {
            result.gap = Some(LookupFailure::Deadline);
            break;
        }
        if let Some(id) = id.filter(|id| valid_kev_id(id)) {
            result.known.insert(id);
        } else {
            result.gap = Some(LookupFailure::Response);
        }
    }
    if Instant::now() >= deadline {
        result.gap = Some(LookupFailure::Deadline);
    }
    result
}

fn kev_aliases(
    deadline: Instant,
    backend: &LivePackageThreatBackend,
) -> KevEvidence<HashSet<String>> {
    let mut prior = KevEvidence::default();
    let mut prior_time = None;
    if let Some(cached) = backend.cache.load::<CachedKev<Vec<KevEntry>>>(
        "kev",
        "active",
        KEV_CACHE_TTL_SECS,
        deadline,
    ) {
        let (entries, partial) = match cached.value {
            CachedKev::Complete(entries) => (entries, false),
            CachedKev::Partial { partial_aliases } => (partial_aliases, true),
        };
        prior = collect_kev(
            entries.into_iter().map(|entry| match entry {
                KevEntry::Alias(id) => Some(id),
                _ => None,
            }),
            partial,
            deadline,
        );
        if prior.gap.is_none() || !backend.network.allows_network() {
            return prior;
        }
        if !prior.known.is_empty() {
            prior_time = Some(cached.fetched_at);
        }
    }

    // A partial catalog is positive evidence only. Try once per capture to
    // replace it; a failed refresh cannot erase a still-fresh confirmed hit.
    let response: KevCatalog =
        match backend.fetch(KEV_URL, deadline, KEV_MAX_RESPONSE_BYTES, |client, url| {
            client.get(url)
        }) {
            Ok(response) => response,
            Err(error) => {
                prior.gap = Some(error);
                return prior;
            }
        };
    let incomplete = response.error.is_some()
        || response
            .count
            .is_some_and(|count| count != response.vulnerabilities.len());
    let mut current = collect_kev(
        response
            .vulnerabilities
            .into_iter()
            .map(|entry| match entry {
                KevEntry::Record { id } => Some(id),
                _ => None,
            }),
        incomplete,
        deadline,
    );
    if current.gap.is_none() {
        store_cache("kev", "active", &CachedKev::Complete(&current.known));
    } else {
        let has_new_evidence = !current.known.is_empty();
        current.known.extend(prior.known);
        // A second partial reply cannot disprove a still-fresh hit. Keep
        // both on replay, without extending the older observation's TTL.
        if has_new_evidence && Instant::now() < deadline {
            store_cache_at(
                "kev",
                "active",
                &CachedKev::Partial {
                    partial_aliases: &current.known,
                },
                prior_time.unwrap_or_else(unix_now),
            );
        }
    }
    current
}

fn find_kev_alias(
    advisories: &[OsvVuln],
    deadline: Instant,
    backend: &LivePackageThreatBackend,
) -> KevEvidence<Option<String>> {
    let kev = backend.kev.get_or_init(|| kev_aliases(deadline, backend));
    KevEvidence {
        known: advisories
            .iter()
            .flat_map(|advisory| advisory.aliases.iter().chain(std::iter::once(&advisory.id)))
            .find(|alias| kev.known.contains(*alias))
            .cloned(),
        gap: kev.gap,
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
struct SafeBrowsingResponse {
    #[serde(default)]
    matches: Vec<SafeBrowsingMatch>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct SafeBrowsingMatch {
    #[serde(default, rename = "threatType")]
    threat_type: String,
    #[serde(default, rename = "threatEntry", alias = "threat")]
    threat_entry: SafeBrowsingThreatEntry,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
struct SafeBrowsingThreatEntry {
    #[serde(default)]
    url: String,
}

/// Cache observations are independent of the missing origins' request. A
/// failed batch must not discard an earlier positive or imply a negative.
fn query_safe_browsing_batch(
    urls: &[BrowsingCandidate],
    api_key: &str,
    deadline: Instant,
    backend: &LivePackageThreatBackend,
    hits: &mut Vec<(String, String)>,
) -> Result<(), LookupFailure> {
    #[cfg(test)]
    if backend.network.allows_network() {
        provider_contracts::method("browsing", deadline);
    }
    let mut missing = Vec::new();
    for candidate in urls {
        let url = candidate.origin();
        if let Some(response) = backend.cache.load::<SafeBrowsingResponse>(
            "safe-browsing",
            url,
            CACHE_TTL_SECS,
            deadline,
        ) {
            let Some(matched) = response.value.matches.into_iter().next() else {
                continue;
            };
            if matched.threat_entry.url == url && !matched.threat_type.trim().is_empty() {
                hits.push((matched.threat_entry.url, matched.threat_type));
                continue;
            }
        }
        if backend.network.allows_network() && matches!(candidate, BrowsingCandidate::Public(_)) {
            missing.push(url);
        }
    }
    if missing.is_empty() {
        return Ok(());
    }

    let parsed = backend.fetch(
        "https://safebrowsing.googleapis.com/v4/threatMatches:find",
        deadline,
        MAX_RESPONSE_BYTES,
        |client, endpoint| {
            let entries: Vec<_> = missing
                .iter()
                .map(|url| serde_json::json!({ "url": url }))
                .collect();
            let body = serde_json::json!({
                "client": {
                    "clientId": "tirith",
                    "clientVersion": env!("CARGO_PKG_VERSION"),
                },
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": entries,
                },
            });
            client
                .post(endpoint)
                .header("x-goog-api-key", api_key)
                .json(&body)
        },
    )?;
    cache_successful_safe_browsing_batch(&missing, parsed, hits)
}

/// Persist every outcome from one successfully parsed Safe Browsing response.
/// The API omits clean entries, so each requested URL not present in a complete,
/// fully mappable `matches` response receives an authenticated empty cache
/// envelope. Transport, status, parse, truncation, or response-mapping failures
/// are never cached as clean.
fn cache_successful_safe_browsing_batch(
    requested: &[&str],
    mut parsed: SafeBrowsingResponse,
    hits: &mut Vec<(String, String)>,
) -> Result<(), LookupFailure> {
    // If the decoded match list exceeds our cap, omitted entries are unknown,
    // not confirmed clean. Positive entries within the cap remain actionable,
    // but no negative cache entry may be synthesized from an incomplete view.
    let response_complete = parsed.matches.len() <= MAX_DECODED_ITEMS;
    parsed.matches.truncate(MAX_DECODED_ITEMS);
    let requested_set: HashSet<&str> = requested.iter().copied().collect();
    let mut by_url: std::collections::HashMap<String, Vec<SafeBrowsingMatch>> =
        std::collections::HashMap::new();
    let mut response_mappable = true;
    for matched in parsed.matches {
        let url = matched.threat_entry.url.clone();
        // A compromised/malformed response cannot plant cache entries for URLs
        // that were absent from this authenticated request batch.
        if requested_set.contains(url.as_str()) && !matched.threat_type.trim().is_empty() {
            by_url.entry(url).or_default().push(matched);
        } else {
            response_mappable = false;
        }
    }

    for &url in requested {
        let single = SafeBrowsingResponse {
            matches: by_url.remove(url).unwrap_or_default(),
        };
        if let Some(matched) = single.matches.first() {
            hits.push((url.to_string(), matched.threat_type.clone()));
            store_cache("safe-browsing", url, &single);
        } else if response_complete && response_mappable {
            store_cache("safe-browsing", url, &single);
        }
    }
    if response_complete && response_mappable {
        Ok(())
    } else {
        Err(LookupFailure::Response)
    }
}

fn build_osv_finding(
    ecosystem: Ecosystem,
    name: &str,
    version: &str,
    advisories: &[OsvVuln],
) -> Finding {
    let ids: Vec<String> = advisories
        .iter()
        .take(3)
        .map(|advisory| advisory.id.clone())
        .collect();
    let reference = advisories
        .iter()
        .flat_map(|advisory| advisory.references.iter())
        .map(|reference| reference.url.clone())
        .next()
        .or_else(|| {
            advisories
                .first()
                .map(|advisory| format!("https://osv.dev/vulnerability/{}", advisory.id))
        });
    Finding {
        rule_id: RuleId::ThreatOsvVulnerable,
        severity: Severity::High,
        title: format!("Package has live OSV advisory data: {name}@{version}"),
        description: format!(
            "Package '{}' in {} version '{}' matched {} OSV advisory record(s): {}.",
            name,
            ecosystem,
            version,
            advisories.len(),
            ids.join(", ")
        ),
        evidence: vec![Evidence::ThreatIntel {
            source: "OSV.dev".to_string(),
            threat_type: "vulnerable_package".to_string(),
            confidence: Confidence::Confirmed,
            reference,
        }],
        human_view: None,
        agent_view: None,
        mitre_id: None,
        custom_rule_id: None,
    }
}

#[derive(Default)]
struct BrowsingCoverage {
    truncated: bool,
    offline: bool,
    dns_incomplete: bool,
    failure: Option<LookupFailure>,
}

/// Preserve independent admission cuts and operational failures together.
fn incomplete_enrichment_finding(
    extraction_truncated: bool,
    package_budget_truncated: bool,
    browsing: BrowsingCoverage,
) -> Option<Finding> {
    let mut reasons: Vec<String> = Vec::new();
    if extraction_truncated {
        reasons.push(format!(
            "the command names more than {} distinct packages in one invocation, or its options \
             can be read in too many ways, so package extraction stopped early",
            crate::npm_command::MAX_PACKAGES_PER_INVOCATION
        ));
    }
    if package_budget_truncated {
        reasons.push(format!(
            "more than {MAX_ENRICH_PACKAGES} distinct package/version requests were named, so \
             only the first {MAX_ENRICH_PACKAGES} were admitted for package lookups"
        ));
    }
    if browsing.truncated {
        reasons.push(format!(
            "more than {MAX_ENRICH_URLS} distinct URL origins were identified, so only the first \
             {MAX_ENRICH_URLS} were admitted for Safe Browsing"
        ));
    }
    if browsing.offline {
        reasons.push(
            "Safe Browsing URL checks were skipped because offline mode forbids DNS and HTTP; \
             only cached matches could be reported"
                .to_string(),
        );
    }
    if browsing.dns_incomplete {
        reasons.push(
            "Safe Browsing DNS classification failed; unverified origins were not sent".into(),
        );
    }
    if let Some(failure) = browsing.failure {
        reasons.push(format!("Safe Browsing URL lookup {}", failure.label()));
    }
    if reasons.is_empty() {
        return None;
    }
    let mut evidence = Vec::new();
    let capped = extraction_truncated || package_budget_truncated || browsing.truncated;
    if capped {
        evidence.push(Evidence::CommandPattern {
            pattern: "bounded threat-intelligence enrichment budget exhausted".to_string(),
            matched: "candidates omitted after the enrichment cap".to_string(),
        });
    }
    if browsing.offline || browsing.dns_incomplete || browsing.failure.is_some() {
        evidence.push(Evidence::ThreatIntel {
            source: "Google Safe Browsing".into(),
            threat_type: "lookup_incomplete".into(),
            confidence: Confidence::Low,
            reference: None,
        });
    }
    let guidance = if capped {
        " Split the command into smaller invocations to have everything assessed."
    } else {
        ""
    };
    Some(Finding {
        rule_id: RuleId::AnalysisIncomplete,
        severity: Severity::High,
        title: "Threat-intelligence enrichment did not cover the whole command".to_string(),
        description: format!(
            "Tirith could not assess every candidate this command names: {}. This result is \
             reported as incompletely analyzed rather than clean.{guidance}",
            reasons.join("; ")
        ),
        evidence,
        human_view: None,
        agent_view: None,
        mitre_id: None,
        custom_rule_id: None,
    })
}

fn build_kev_finding(ecosystem: Ecosystem, name: &str, version: &str, cve_id: &str) -> Finding {
    Finding {
        rule_id: RuleId::ThreatCisaKev,
        severity: Severity::High,
        title: format!("Package advisory is in CISA KEV: {name}@{version}"),
        description: format!(
            "Package '{}' in {} version '{}' is associated with actively exploited CVE '{}'.",
            name, ecosystem, version, cve_id
        ),
        evidence: vec![Evidence::ThreatIntel {
            source: "CISA KEV via OSV.dev".to_string(),
            threat_type: "actively_exploited_vulnerability".to_string(),
            confidence: Confidence::Confirmed,
            reference: Some(format!("https://www.cve.org/CVERecord?id={cve_id}")),
        }],
        human_view: None,
        agent_view: None,
        mitre_id: None,
        custom_rule_id: None,
    }
}

fn build_suspicious_package_finding(
    ecosystem: Ecosystem,
    name: &str,
    signal: &SuspiciousPackageSignal,
) -> Finding {
    let mut parts = Vec::new();
    if let Some(days) = signal.first_release_days {
        parts.push(format!("first release {} day(s) ago", days));
    }
    if let Some(maintainers) = signal.maintainers {
        parts.push(format!("{} maintainer(s)", maintainers));
    }

    Finding {
        rule_id: RuleId::ThreatSuspiciousPackage,
        severity: Severity::Low,
        title: format!("Package has weak ecosystem health signals: {name}"),
        description: format!(
            "Package '{}' in {} has suspicious ecosystem health signals ({}).",
            name,
            ecosystem,
            parts.join(", ")
        ),
        evidence: vec![Evidence::ThreatIntel {
            source: "deps.dev + ecosyste.ms".to_string(),
            threat_type: "suspicious_package".to_string(),
            confidence: Confidence::Low,
            reference: None,
        }],
        human_view: None,
        agent_view: None,
        mitre_id: None,
        custom_rule_id: None,
    }
}

fn parse_rfc3339_secs(raw: &str) -> Option<i64> {
    utc::parse_rfc3339(raw).ok().map(utc::unix_seconds)
}

#[derive(Default)]
struct BrowsingDns(OnceCell<Option<crate::network::SystemDnsResolver>>);

impl crate::network::DnsResolver for BrowsingDns {
    fn lookup_ips(&self, name: &str, deadline: Instant) -> Option<Vec<std::net::IpAddr>> {
        #[cfg(test)]
        if provider_contracts::unresolved_dns(deadline) {
            return None;
        }
        let resolver = self
            .0
            .get_or_init(|| crate::network::SystemDnsResolver::for_classification().ok())
            .as_ref()?;
        crate::network::DnsResolver::lookup_ips(resolver, name, deadline)
    }
}

/// A failed DNS classification permits a read of an existing local positive,
/// never publication or transmission of the unverified origin.
#[derive(Debug, PartialEq, Eq)]
enum BrowsingCandidate {
    Public(String),
    Unverified(String),
}

impl BrowsingCandidate {
    fn origin(&self) -> &str {
        match self {
            Self::Public(origin) | Self::Unverified(origin) => origin,
        }
    }
}

/// Locally eligible, not yet cleared for disclosure. A retained client DNS
/// authority cannot be recovered by reparsing the serialized origin.
struct BrowsingOrigin {
    url: String,
    dns_name: Option<String>,
}

impl BrowsingOrigin {
    fn classify(
        self,
        resolver: Option<&dyn crate::network::DnsResolver>,
        dns_budget: &mut crate::network::DnsRequestBudget,
    ) -> Option<BrowsingCandidate> {
        if let Some(name) = self.dns_name {
            match resolver.and_then(|dns| dns_budget.resolve_subject(dns, &name)) {
                Some(addresses) if !addresses.is_empty() => {
                    if addresses.iter().any(|address| {
                        !crate::url_validate::is_public_addr(&std::net::SocketAddr::new(
                            *address, 0,
                        ))
                    }) {
                        return None;
                    }
                }
                _ => return Some(BrowsingCandidate::Unverified(self.url)),
            }
        }
        Some(BrowsingCandidate::Public(self.url))
    }
}

fn browsing_origin(parsed: &UrlLike, raw: &str) -> Option<BrowsingOrigin> {
    let metadata;
    let parsed = match parsed {
        UrlLike::Standard { parsed, .. } => parsed,
        UrlLike::Unparsed {
            raw_host: Some(host),
            ..
        } if matches!(parsed.scheme(), Some("http" | "https")) => {
            metadata = url::Url::parse(raw).ok()?;
            if let Some(domain) = crate::parse::curl_empty_hex_dns_url_host(raw) {
                if domain != *host {
                    return None;
                }
                // Re-parsing the host would silently change the subject to
                // an IP. DNS-classify the retained client authority, then
                // build the scrubbed origin directly without its secrets.
                return privacy_scrub_authority(
                    metadata.scheme(),
                    url::Host::Domain(domain.as_str()),
                    metadata.port(),
                );
            }
            &metadata
        }
        UrlLike::Unparsed { .. } if raw.starts_with("http://") || raw.starts_with("https://") => {
            metadata = url::Url::parse(raw).ok()?;
            &metadata
        }
        _ => return None,
    };
    privacy_scrub_authority(parsed.scheme(), parsed.host()?, parsed.port())
}

/// Host kind has already been selected by the originating parser. Never
/// reinterpret a retained client DNS name as a WHATWG numeric address here.
fn privacy_scrub_authority(
    scheme: &str,
    host: url::Host<&str>,
    port: Option<u16>,
) -> Option<BrowsingOrigin> {
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let dns_name = match host {
        url::Host::Ipv4(v4) => {
            if !crate::url_validate::is_public_addr(&std::net::SocketAddr::new(
                std::net::IpAddr::V4(v4),
                0,
            )) {
                return None;
            }
            None
        }
        url::Host::Ipv6(v6) => {
            if !crate::url_validate::is_public_addr(&std::net::SocketAddr::new(
                std::net::IpAddr::V6(v6),
                0,
            )) {
                return None;
            }
            None
        }
        url::Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            let intranet = !lower.contains('.')
                || lower == "localhost"
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower.ends_with(".lan")
                || lower.ends_with(".corp");
            if intranet {
                return None;
            }
            Some(lower)
        }
    };
    // Keep only the origin. Secrets embedded in path segments are as sensitive
    // as query tokens, and Safe Browsing does not justify disclosing them.
    let url = match port {
        Some(port) => format!("{scheme}://{host}:{port}/"),
        None => format!("{scheme}://{host}/"),
    };
    Some(BrowsingOrigin { url, dns_name })
}

fn ecosystem_label(ecosystem: Ecosystem) -> Option<&'static str> {
    match ecosystem {
        Ecosystem::Npm => Some("npm"),
        Ecosystem::PyPI => Some("pypi"),
        Ecosystem::RubyGems => Some("rubygems"),
        Ecosystem::Crates => Some("cargo"),
        Ecosystem::Go => Some("go"),
        Ecosystem::Maven => Some("maven"),
        Ecosystem::NuGet => Some("nuget"),
        Ecosystem::Packagist => Some("packagist"),
        // M6 ch1 — distro/docker backends have no upstream threat-feed label, so
        // they map to `None` and the adapters that consult these tables skip them.
        Ecosystem::Apt
        | Ecosystem::Brew
        | Ecosystem::Dnf
        | Ecosystem::Yum
        | Ecosystem::Pacman
        | Ecosystem::Scoop
        | Ecosystem::Docker => None,
    }
}

fn osv_ecosystem_name(ecosystem: Ecosystem) -> Option<&'static str> {
    match ecosystem {
        Ecosystem::Npm => Some("npm"),
        Ecosystem::PyPI => Some("PyPI"),
        Ecosystem::RubyGems => Some("RubyGems"),
        Ecosystem::Crates => Some("crates.io"),
        Ecosystem::Go => Some("Go"),
        Ecosystem::Maven => Some("Maven"),
        Ecosystem::NuGet => Some("NuGet"),
        Ecosystem::Packagist => Some("Packagist"),
        Ecosystem::Apt
        | Ecosystem::Brew
        | Ecosystem::Dnf
        | Ecosystem::Yum
        | Ecosystem::Pacman
        | Ecosystem::Scoop
        | Ecosystem::Docker => None,
    }
}

fn deps_system_name(ecosystem: Ecosystem) -> Option<&'static str> {
    match ecosystem {
        Ecosystem::Npm => Some("npm"),
        Ecosystem::PyPI => Some("pypi"),
        Ecosystem::RubyGems => Some("rubygems"),
        Ecosystem::Crates => Some("cargo"),
        Ecosystem::Go => Some("go"),
        Ecosystem::Maven => Some("maven"),
        Ecosystem::NuGet => Some("nuget"),
        Ecosystem::Packagist => None,
        Ecosystem::Apt
        | Ecosystem::Brew
        | Ecosystem::Dnf
        | Ecosystem::Yum
        | Ecosystem::Pacman
        | Ecosystem::Scoop
        | Ecosystem::Docker => None,
    }
}

fn ecosystems_registry_name(ecosystem: Ecosystem) -> Option<&'static str> {
    match ecosystem {
        Ecosystem::Npm => Some("npmjs.org"),
        Ecosystem::PyPI => Some("pypi.org"),
        Ecosystem::RubyGems => Some("rubygems.org"),
        Ecosystem::Crates => Some("crates.io"),
        Ecosystem::Go => None,
        Ecosystem::Maven => None,
        Ecosystem::NuGet => Some("nuget.org"),
        Ecosystem::Packagist => Some("packagist.org"),
        Ecosystem::Apt
        | Ecosystem::Brew
        | Ecosystem::Dnf
        | Ecosystem::Yum
        | Ecosystem::Pacman
        | Ecosystem::Scoop
        | Ecosystem::Docker => None,
    }
}

#[cfg(test)]
mod provider_contracts;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;
    use std::sync::Mutex;
    use url::Url;

    fn write_cache_fixture(kind: &str, key: &str, value: &str) -> PathBuf {
        let path = cache_path(kind, key).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, value).unwrap();
        path
    }

    #[test]
    fn bounded_package_cache_preserves_default_version_resolution() {
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        for (name, defaults, expected) in [
            ("late-default", vec![MAX_DECODED_ITEMS + 16], Some("1.64.0")),
            (
                "boundary-default",
                vec![MAX_DECODED_ITEMS - 1],
                Some("1.64.0"),
            ),
            (
                "first-default",
                vec![0, MAX_DECODED_ITEMS + 16],
                Some("1.64.0"),
            ),
            ("no-default", vec![], None),
        ] {
            let mut response = DepsPackageResponse {
                versions: (0..MAX_DECODED_ITEMS + 17)
                    .map(|index| DepsPackageVersion {
                        version_key: DepsVersionKey {
                            version: if defaults.contains(&index) {
                                "1.64.0".into()
                            } else {
                                format!("0.{index}.0")
                            },
                        },
                        published_at: None,
                        is_default: defaults.contains(&index),
                    })
                    .collect(),
                default_version: None,
                complete_first_published_at_secs: None,
            };
            // Preserve the first default's meaning even if malformed upstream
            // metadata designates a different later version as default too.
            if name == "first-default" {
                response.versions[MAX_DECODED_ITEMS + 16]
                    .version_key
                    .version = "2.0.0".into();
            }
            response.bound_versions();
            store_cache(
                "deps-package",
                &format!("npm:{}", utf8_percent_encode(name, NON_ALPHANUMERIC)),
                &response,
            );
            let backend = LivePackageThreatBackend::new(
                RuntimeThreatNetwork::CacheOnly,
                CacheReadContext::new(unix_now(), Duration::from_secs(5)),
            );
            let result = backend.deps_package(Ecosystem::Npm, name, backend.cache.budget.deadline);
            match result {
                LookupOutcome::Complete(summary) => {
                    assert_eq!(summary.default_version.as_deref(), expected, "{name}");
                }
                other => panic!("bounded cache must remain usable for {name}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_old_release_proves_the_age_despite_undated_ones() {
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let now = parse_rfc3339_secs("2026-01-15T00:00:00Z").unwrap() as u64;
        for (known, gap) in [
            ("2025-12-15T00:00:00Z", false),
            ("2025-12-16T00:00:00Z", true),
        ] {
            let versions = serde_json::json!([
                {"versionKey": {"version": "1.0.0"}},
                {"versionKey": {"version": "1.1.0"}, "publishedAt": known, "isDefault": true},
            ]);
            let entry = serde_json::json!({"fetched_at": now, "value": {"versions": versions}});
            write_cache_fixture("deps-package", "npm:probe", &entry.to_string());
            let backend = LivePackageThreatBackend::new(
                RuntimeThreatNetwork::CacheOnly,
                CacheReadContext::new(now, Duration::from_secs(5)),
            );
            let deadline = backend.cache.budget.deadline;
            let deps = backend.deps_package(Ecosystem::Npm, "probe", deadline);
            let metadata =
                backend.collect_package_metadata(Ecosystem::Npm, "probe", &deps, deadline);
            let missing = ("deps.dev", LookupFailure::PublicationHistory);
            assert_eq!(metadata.incomplete.contains(&missing), gap, "{known}");
            // The exact age stays unknown. Nothing may claim one.
            assert!(metadata.signal.is_none(), "{known}");
        }
    }

    #[test]
    fn bounded_package_cache_preserves_package_age_with_a_late_default() {
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let now = parse_rfc3339_secs("2026-01-15T00:00:00Z").unwrap() as u64;
        let cap = MAX_DECODED_ITEMS;
        let old = Some("2000-01-01T00:00:00Z");
        let recent = Some("2026-01-01T00:00:00Z");
        let leap = Some("2016-12-31T23:59:60Z");
        let unsupported = Some("9999-12-31T23:59:59Z");
        for (name, count, index, date, first) in [
            ("oldest-boundary", cap + 17, cap - 1, old, old),
            ("oldest-beyond-prefix", cap + 17, cap + 8, old, old),
            ("exact-cap", cap, 0, recent, recent),
            ("unreadable-short", 2, 0, leap, None),
            ("unreadable-boundary", cap + 17, cap - 1, leap, None),
            ("unreadable-beyond", cap + 17, cap + 8, leap, None),
            ("supported-tail", cap + 1, cap, unsupported, None),
            ("missing-beyond", cap + 17, cap + 8, None, None),
        ] {
            let mut response = DepsPackageResponse {
                versions: (0..count)
                    .map(|i| DepsPackageVersion {
                        version_key: DepsVersionKey {
                            version: format!("1.{i}.0"),
                        },
                        published_at: if i == index { date } else { recent }.map(str::to_owned),
                        is_default: i == count - 1,
                    })
                    .collect(),
                default_version: None,
                complete_first_published_at_secs: None,
            };
            response.bound_versions();
            let key = format!("npm:{}", utf8_percent_encode(name, NON_ALPHANUMERIC));
            let mut envelope = serde_json::json!({"fetched_at": now, "value": response});
            if date == unsupported {
                // The supported writer accepted the discarded default's date,
                // so recorded the prefix's January 1 minimum as complete.
                envelope["value"]["complete_first_published_at_secs"] = 1_767_225_600.into();
            }
            write_cache_fixture("deps-package", &key, &envelope.to_string());
            let live = response.summary();
            let expected = first.map(|date| parse_rfc3339_secs(date).unwrap());
            assert_eq!(live.first_published_at_secs, expected, "{name}");

            let backend = LivePackageThreatBackend::new(
                RuntimeThreatNetwork::CacheOnly,
                CacheReadContext::new(now, Duration::from_secs(5)),
            );
            let deadline = backend.cache.budget.deadline;
            let deps = backend.deps_package(Ecosystem::Npm, name, deadline);
            let LookupOutcome::Complete(cached) = &deps else {
                panic!("missing cached version resolution for {name}");
            };
            assert_eq!(cached.default_version, Some(format!("1.{}.0", count - 1)));
            assert_eq!(cached.first_published_at_secs, expected, "{name}");
            let metadata = backend.collect_package_metadata(Ecosystem::Npm, name, &deps, deadline);
            assert_eq!(
                metadata
                    .incomplete
                    .contains(&("deps.dev", LookupFailure::PublicationHistory)),
                first.is_none(),
                "{name}"
            );
            assert_eq!(
                metadata.signal.as_ref().and_then(|s| s.first_release_days),
                expected.map(|t| (now as i64 - t) / 86_400),
                "{name}",
            );
            assert_eq!(
                metadata.signal.is_some_and(|s| s.is_suspicious()),
                first == recent,
                "{name}",
            );
        }
    }

    #[test]
    fn legacy_bounded_cache_does_not_assert_a_partial_minimum() {
        // A previous writer discarded the unreadable release beyond this
        // prefix and stored the minimum of the remaining readable dates.
        let mut response: DepsPackageResponse = serde_json::from_str(
            r#"{
                "versions": [{
                    "versionKey": {"version":"1.0"},
                    "publishedAt": "2026-01-01T00:00:00Z"
                }],
                "default_version": "2.0",
                "first_published_at_secs": 1767225600
            }"#,
        )
        .unwrap();
        response
            .versions
            .resize(MAX_DECODED_ITEMS, response.versions[0].clone());
        let summary = response.summary();
        assert_eq!(summary.first_published_at_secs, None);
        assert_eq!(summary.default_version.as_deref(), Some("2.0"));
    }

    #[test]
    fn bounded_cache_capture_reuses_first_hit_and_miss_without_writes() {
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let path = write_cache_fixture(
            "fixture",
            "known",
            r#"{"fetched_at":100,"value":["first"]}"#,
        );
        let cache = CacheReadContext::new(100, Duration::from_secs(5));
        let load = |cache: &CacheReadContext, key| {
            cache
                .load::<Vec<String>>("fixture", key, 60, cache.budget.deadline)
                .map(|entry| entry.value)
        };
        assert_eq!(load(&cache, "known").unwrap(), ["first"]);
        let bytes = cache.state.borrow().bytes;
        std::fs::write(&path, r#"{"fetched_at":100,"value":["changed"]}"#).unwrap();
        assert_eq!(load(&cache, "known").unwrap(), ["first"]);
        assert_eq!(cache.state.borrow().bytes, bytes);
        assert!(load(&cache, "missing").is_none());
        write_cache_fixture("fixture", "missing", r#"{"fetched_at":100,"value":[]}"#);
        assert!(load(&cache, "missing").is_none());
        let fresh = CacheReadContext::new(100, Duration::from_secs(5));
        assert_eq!(load(&fresh, "known").unwrap(), ["changed"]);
    }

    #[test]
    fn frozen_capture_uses_the_full_first_and_last_cache_seconds() {
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        write_cache_fixture(
            "osv",
            "pypi:probe:1",
            r#"{"fetched_at":100,"value":{"vulns":[],"has_more_pages":false}}"#,
        );
        let config = package_config(true, false);
        let last = 100 + CACHE_TTL_SECS as i64;
        for (at, fresh) in [
            (Timestamp::constant(99, 999_999_999), false),
            (Timestamp::constant(100, 0), true),
            (Timestamp::constant(last, 999_999_999), true),
            (Timestamp::constant(last + 1, 0), false),
        ] {
            let (findings, complete) = capture_cached_enrichment(
                "pip install probe==1",
                None,
                ShellType::Posix,
                &config,
                at,
            );
            assert_eq!(complete, fresh, "{at}: {findings:?}");
            if fresh {
                assert!(findings.is_empty(), "{at}: {findings:?}");
            } else {
                assert!(findings
                    .iter()
                    .any(|f| f.rule_id == RuleId::PackageLookupIncomplete));
            }
        }
    }

    #[test]
    fn bounded_cache_rejects_future_expired_duplicate_and_excessive_values() {
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        for (key, text) in [
            ("future", r#"{"fetched_at":101,"value":[]}"#.to_string()),
            ("expired", r#"{"fetched_at":1,"value":[]}"#.to_string()),
            ("fraction", r#"{"fetched_at":100.0,"value":[]}"#.to_string()),
            ("negative", r#"{"fetched_at":-1,"value":[]}"#.to_string()),
            (
                "extra",
                r#"{"fetched_at":100,"value":[],"old":1}"#.to_string(),
            ),
            ("positional", r#"[100,[]]"#.to_string()),
            (
                "duplicate",
                r#"{"fetched_at":100,"fetched_at":100,"value":[]}"#.to_string(),
            ),
            (
                "collection",
                serde_json::json!({"fetched_at":100,"value":vec!["x";MAX_DECODED_ITEMS+1]})
                    .to_string(),
            ),
        ] {
            write_cache_fixture("fixture", key, &text);
            let cache = CacheReadContext::new(100, Duration::from_secs(5));
            assert!(
                cache
                    .load::<Vec<String>>("fixture", key, 60, cache.budget.deadline)
                    .is_none(),
                "{key}"
            );
        }
        for (key, text, expected) in [
            ("absent", r#"{"fetched_at":100}"#, None),
            (
                "null",
                r#"{"fetched_at":100,"value":null}"#,
                Some(serde_json::Value::Null),
            ),
        ] {
            write_cache_fixture("fixture", key, text);
            let cache = CacheReadContext::new(100, Duration::from_secs(5));
            assert_eq!(
                cache
                    .load::<serde_json::Value>("fixture", key, 60, cache.budget.deadline)
                    .map(|entry| entry.value),
                expected
            );
        }
        let large = write_cache_fixture("fixture", "large", "");
        std::fs::OpenOptions::new()
            .write(true)
            .open(large)
            .unwrap()
            .set_len(MAX_RESPONSE_BYTES + 1)
            .unwrap();
        let cache = CacheReadContext::new(100, Duration::from_secs(5));
        assert!(cache
            .load::<Vec<String>>("fixture", "large", 60, cache.budget.deadline)
            .is_none());
        assert_eq!(
            cache.state.borrow().bytes,
            0,
            "oversize refused before read"
        );

        write_cache_fixture("fixture", "small", r#"{"fetched_at":100,"value":[]}"#);
        let cache = CacheReadContext::new(100, Duration::from_secs(5));
        cache.state.borrow_mut().bytes = MAX_CAPTURE_CACHE_BYTES - 1;
        assert!(cache
            .load::<Vec<String>>("fixture", "small", 60, cache.budget.deadline)
            .is_none());
        let cache = CacheReadContext::new(100, Duration::ZERO);
        assert!(cache
            .load::<Vec<String>>("fixture", "small", 60, cache.budget.deadline)
            .is_none());
        assert!(cache.state.borrow().entries.is_empty());
    }

    #[test]
    fn opened_invalid_files_spend_the_read_budget_but_absent_aliases_do_not() {
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let valid = r#"{"fetched_at":100,"value":{"vulns":[{"id":"OSV-HIT"}]}}"#;
        write_cache_fixture("osv", "pypi:probe:1.0.0", valid);
        write_cache_fixture("osv", "pypi:other:1", valid);
        let cache = CacheReadContext::new(100, Duration::from_secs(5));
        cache.state.borrow_mut().files = MAX_CAPTURE_CACHE_FILES - 1;
        let deadline = cache.budget.deadline;
        assert!(cache.osv_entry("pypi:probe:1", deadline).is_none());
        let hit = cache.osv_entry("pypi:probe:1.0.0", deadline).unwrap();
        assert_eq!(hit.value.vulns[0].id, "OSV-HIT");
        assert!(cache.osv_entry("pypi:other:1", deadline).is_none());

        // The OSV record bound is not a waiver for oversized nested arrays.
        let oversized = serde_json::json!({
            "fetched_at": 100,
            "value": {"vulns":[{"id":"OSV-HIT","aliases":vec!["alias"; MAX_DECODED_ITEMS + 1]}]}
        });
        write_cache_fixture("osv", "pypi:probe:1", &oversized.to_string());
        let cache = CacheReadContext::new(100, Duration::from_secs(5));
        cache.state.borrow_mut().files = MAX_CAPTURE_CACHE_FILES - 1;
        let deadline = cache.budget.deadline;
        assert!(cache.osv_entry("pypi:probe:1", deadline).is_none());
        assert!(cache.osv_entry("pypi:probe:1.0.0", deadline).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn bounded_cache_refuses_symlink_fifo_and_replaced_directory() {
        use std::os::unix::fs::symlink;
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let source = write_cache_fixture("fixture", "source", r#"{"fetched_at":100,"value":[]}"#);
        let linked = cache_path("fixture", "link").unwrap();
        symlink(&source, &linked).unwrap();
        let fifo = cache_path("fixture", "fifo").unwrap();
        let cpath = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        let cache = CacheReadContext::new(100, Duration::from_secs(5));
        let load = |key| cache.load::<Vec<String>>("fixture", key, 60, cache.budget.deadline);
        assert!(load("link").is_none());
        assert!(load("fifo").is_none());
        let directory = source.parent().unwrap();
        let moved = directory.with_extension("moved");
        std::fs::rename(directory, &moved).unwrap();
        symlink(&moved, directory).unwrap();
        assert!(load("source").is_none());
    }

    #[test]
    fn disabled_cached_enrichment_has_no_gap_and_creates_no_cache_directory() {
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let config = ThreatIntelConfig {
            osv_enabled: false,
            deps_dev_enabled: false,
            google_safe_browsing_key: None,
            ..ThreatIntelConfig::default()
        };
        let directory = policy::state_dir().unwrap().join("threatdb-api-cache");
        assert!(!directory.exists());
        let (findings, complete) = capture_cached_enrichment(
            "pip install missing-package==1.0.0",
            None,
            ShellType::Posix,
            &config,
            Timestamp::now(),
        );
        assert!(findings.is_empty() && complete);
        assert!(!directory.exists());
    }

    #[test]
    fn offline_provider_gaps_follow_enabled_providers_and_candidates() {
        use crate::verdict::{action_from_findings, Action};
        use RuleId::{AnalysisIncomplete, PackageLookupIncomplete};

        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let directory = policy::state_dir().unwrap().join("threatdb-api-cache");
        let mut cases = 0;
        // All eight provider configurations, crossed with neither, either or
        // both candidate types. An exact version needs no registry resolution.
        for (osv, metadata) in [(false, false), (true, false), (false, true), (true, true)] {
            for browsing in [false, true] {
                let mut config = package_config(osv, metadata);
                config.google_safe_browsing_key = browsing.then(|| "offline-only".into());
                for (input, package, url) in [
                    ("echo hello", false, false),
                    ("pip install probe==1", true, false),
                    ("curl https://probe.example/", false, true),
                    (
                        "pip install probe==1; curl https://probe.example/",
                        true,
                        true,
                    ),
                ] {
                    let (findings, complete) = capture_cached_enrichment(
                        input,
                        None,
                        ShellType::Posix,
                        &config,
                        Timestamp::constant(100, 0),
                    );
                    let package_gap = package && (osv || metadata);
                    let url_gap = url && browsing;
                    let (rules, action): (&[RuleId], Action) = match (package_gap, url_gap) {
                        (false, false) => (&[], Action::Allow),
                        (true, false) => (&[PackageLookupIncomplete], Action::Warn),
                        (false, true) => (&[AnalysisIncomplete], Action::Block),
                        (true, true) => (
                            &[AnalysisIncomplete, PackageLookupIncomplete],
                            Action::Block,
                        ),
                    };
                    assert!(
                        findings.iter().map(|f| f.rule_id).eq(rules.iter().copied()),
                        "{input} osv={osv} metadata={metadata} browsing={browsing}: {findings:?}"
                    );
                    assert_eq!(complete, rules.is_empty(), "{input}");
                    assert_eq!(action_from_findings(&findings), action, "{input}");
                    for (reason, expected) in [
                        ("OSV lookup", package && osv),
                        ("deps.dev metadata lookup", package && metadata),
                        ("ecosyste.ms metadata lookup", package && metadata),
                        ("offline mode forbids DNS and HTTP", url_gap),
                    ] {
                        assert_eq!(
                            findings.iter().any(|f| f.description.contains(reason)),
                            expected,
                            "{input}: {reason}: {findings:?}"
                        );
                    }
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 32);
        assert!(
            !directory.exists(),
            "offline misses must not publish a cache"
        );
    }

    #[test]
    fn package_capture_reuses_provider_hits_and_misses_until_recapture() {
        use crate::verdict::{action_from_findings, Action};

        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let initial = [
            (
                "deps-package",
                "pypi:probe",
                r#"{"fetched_at":100,"value":{"default_version":"1"}}"#,
            ),
            (
                "osv",
                "pypi:probe:1",
                r#"{"fetched_at":100,"value":{"vulns":[{"id":"CVE-2099-1001"}],"has_more_pages":false}}"#,
            ),
            (
                "kev",
                "active",
                r#"{"fetched_at":100,"value":["CVE-2099-1001"]}"#,
            ),
        ];
        let mut bytes = 0;
        for (kind, key, text) in initial {
            write_cache_fixture(kind, key, text);
            bytes += text.len() as u64;
        }
        let config = package_config(true, true);
        let backend = LivePackageThreatBackend::new(
            RuntimeThreatNetwork::CacheOnly,
            CacheReadContext::new(100, Duration::from_secs(5)),
        );
        let input = "pip install probe";
        let check_capture = || {
            let (findings, truncated) = enrich_packages_with_backend(
                extracted_packages(input),
                &config,
                backend.cache.budget,
                &backend,
            );
            assert!(!truncated);
            let [osv, kev, gap] = findings.as_slice() else {
                panic!("expected two proven hits and a metadata gap: {findings:?}");
            };
            assert_eq!(osv.rule_id, RuleId::ThreatOsvVulnerable);
            assert!(osv.title.contains("probe@1"));
            assert_eq!(kev.rule_id, RuleId::ThreatCisaKev);
            assert!(kev.description.contains("CVE-2099-1001"));
            assert_eq!(gap.rule_id, RuleId::PackageLookupIncomplete);
            assert!(gap.description.contains("ecosyste.ms metadata lookup"));
            assert_eq!(action_from_findings(&findings), Action::Block);
            // Resolution and metadata both consult deps.dev. The capture
            // pays for its bytes once, including across repeated evaluations.
            assert_eq!(backend.cache.state.borrow().bytes, bytes);
        };
        check_capture();

        for (kind, key, _) in initial {
            std::fs::remove_file(cache_path(kind, key).unwrap()).unwrap();
        }
        write_cache_fixture(
            "deps-package",
            "pypi:probe",
            r#"{"fetched_at":100,"value":{"versions":[{"versionKey":{"version":"2"},"isDefault":true,"publishedAt":"1969-01-01T00:00:00Z"}]}}"#,
        );
        write_cache_fixture(
            "osv",
            "pypi:probe:2",
            r#"{"fetched_at":100,"value":{"vulns":[],"has_more_pages":false}}"#,
        );
        write_cache_fixture(
            "ecosystems-package",
            "pypi.org:probe",
            r#"{"fetched_at":100,"value":{"maintainers":[{"login":"one"},{"login":"two"}]}}"#,
        );
        check_capture();

        let (fresh, complete) = capture_cached_enrichment(
            input,
            None,
            ShellType::Posix,
            &config,
            Timestamp::constant(100, 0),
        );
        assert!(complete && fresh.is_empty(), "{fresh:?}");
        assert_eq!(action_from_findings(&fresh), Action::Allow);
    }

    #[test]
    fn expired_capture_discloses_each_skipped_lookup_in_both_runtime_modes() {
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        for key in ["pypi:first:1", "pypi:second:1"] {
            write_cache_fixture(
                "osv",
                key,
                r#"{"fetched_at":100,"value":{"vulns":[],"has_more_pages":false}}"#,
            );
        }
        let config = package_config(true, false);
        for mode in [RuntimeThreatMode::Inline, RuntimeThreatMode::Daemon] {
            let enrich = |timeout| {
                enrich_command_with_cache(
                    &["pip install first==1 second==1"],
                    ShellType::Posix,
                    &config,
                    RuntimeThreatNetwork::CacheOnly,
                    CacheReadContext::new(100, timeout),
                )
            };
            assert!(enrich(mode.timeout()).is_empty());
            let expired = enrich(Duration::ZERO);
            assert_eq!(expired.len(), 2, "{mode:?}: {expired:?}");
            for name in ["first", "second"] {
                assert!(expired.iter().any(|f| {
                    f.rule_id == RuleId::PackageLookupIncomplete
                        && f.description.contains(name)
                        && f.description
                            .contains("OSV lookup was skipped by offline mode")
                        && f.description.contains("local cache deadline had elapsed")
                }));
            }
            assert_eq!(
                crate::verdict::action_from_findings(&expired),
                crate::verdict::Action::Warn
            );
        }
    }

    #[test]
    fn alternate_reading_shares_the_package_limit_and_discloses_url_gaps() {
        use std::fmt::Write as _;

        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let mut config = package_config(true, false);
        config.google_safe_browsing_key = Some("offline-only".into());
        write_cache_fixture(
            "osv",
            "pypi:edgehit:1",
            r#"{"fetched_at":100,"value":{"vulns":[{"id":"OSV-EDGE"}],"has_more_pages":false}}"#,
        );
        write_cache_fixture("kev", "active", r#"{"fetched_at":100,"value":[]}"#);

        // The second reading repeats the entire prefix. Only its final
        // package is new, putting the union just below, at and above the cap.
        for (prefix, omitted) in [
            (MAX_ENRICH_PACKAGES - 2, false),
            (MAX_ENRICH_PACKAGES - 1, false),
            (MAX_ENRICH_PACKAGES, true),
        ] {
            let mut typed = String::from("pip install");
            for i in 0..prefix {
                write!(typed, " probe{i}==1").unwrap();
            }
            typed.push_str("; echo hi #; pip install edgehit==1; curl https://probe.example/");
            let reading = crate::engine::interactive_comments_reading(
                &typed,
                ShellType::Posix,
                crate::extract::ScanContext::Exec,
                true,
                false,
            )
            .unwrap();
            let capture = |alternate| {
                capture_cached_enrichment(
                    &typed,
                    alternate,
                    ShellType::Posix,
                    &config,
                    Timestamp::constant(100, 0),
                )
            };
            let (original, complete) = capture(None);
            assert!(!complete);
            assert_eq!(original.len(), prefix);
            assert!(original
                .iter()
                .all(|f| f.rule_id == RuleId::PackageLookupIncomplete));

            let (both, complete) = capture(Some(&reading));
            assert!(!complete);
            let summary = &both[0];
            assert_eq!(summary.rule_id, RuleId::AnalysisIncomplete);
            assert!(summary
                .description
                .contains("offline mode forbids DNS and HTTP"));
            assert_eq!(
                summary.description.contains("distinct package/version"),
                omitted
            );
            assert_eq!(
                serde_json::to_value(&both[1..=prefix]).unwrap(),
                serde_json::to_value(original).unwrap()
            );
            if omitted {
                assert_eq!(both.len(), prefix + 1);
            } else {
                let [hit] = &both[prefix + 1..] else {
                    panic!("expected one alternate-only advisory: {both:?}");
                };
                assert_eq!(hit.rule_id, RuleId::ThreatOsvVulnerable);
                assert!(hit.description.contains("OSV-EDGE"));
            }
        }
    }

    #[test]
    fn frozen_cached_threat_uses_candidate_policy_and_never_rereads_changed_cache() {
        let guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let name = "tirith-frozen-cache-regression";
        // The existing PEP440 contract canonicalizes ==1.0.0 to exact version
        // "1" before choosing a registry/cache identity.
        let key = format!("pypi:{name}:1");
        store_cache(
            "osv",
            &key,
            &OsvQueryResponse {
                truncated: Some(false),
                has_more_pages: Some(false),
                vulns: vec![OsvVuln {
                    id: "OSV-FROZEN-FIXTURE".into(),
                    aliases: Vec::new(),
                    summary: None,
                    references: Vec::new(),
                }],
            },
        );
        store_cache("kev", "active", &Vec::<String>::new());
        let policy = crate::policy::Policy {
            threat_intel: ThreatIntelConfig {
                osv_enabled: true,
                deps_dev_enabled: false,
                google_safe_browsing_key: None,
                ..ThreatIntelConfig::default()
            },
            ..crate::policy::Policy::default()
        };
        let context = crate::engine::AnalysisContext {
            input: format!("pip install {name}==1.0.0"),
            shell: ShellType::Posix,
            scan_context: crate::extract::ScanContext::Exec,
            raw_bytes: None,
            interactive: true,
            cwd: Some(guard.roots().cwd.display().to_string()),
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: crate::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        let frozen = crate::evaluation::FrozenEvaluation::capture_with_policy(
            context,
            &policy,
            crate::escalation::CallerContext::Cli,
            None,
            crate::evaluation::SessionEvidence::Captured(Box::new(
                crate::session_warnings::SessionWarnings::new("frozen-cache"),
            )),
        );
        let before = frozen.evaluate_current();
        assert!(
            !before
                .explanation
                .gaps
                .contains(&crate::evaluation::EvidenceGap::RuntimeThreatEnrichmentNotCaptured),
            "{:?}",
            before.verdict.findings
        );
        assert!(before
            .verdict
            .findings
            .iter()
            .any(|finding| finding.rule_id == RuleId::ThreatOsvVulnerable));
        std::fs::remove_dir_all(policy::state_dir().unwrap().join("threatdb-api-cache")).unwrap();
        let repeated = frozen.evaluate_current();
        assert_eq!(
            serde_json::to_value(&before.verdict).unwrap(),
            serde_json::to_value(&repeated.verdict).unwrap()
        );
        assert!(!policy::state_dir()
            .unwrap()
            .join("threatdb-api-cache")
            .exists());
        let mut candidate = policy;
        candidate.paranoia = 4;
        candidate
            .severity_overrides
            .insert(RuleId::ThreatOsvVulnerable.to_string(), Severity::Info);
        let changed = frozen.evaluate(&candidate);
        assert!(changed
            .verdict
            .findings
            .iter()
            .any(|finding| finding.rule_id == RuleId::ThreatOsvVulnerable
                && finding.severity == Severity::Info));
        assert!(!changed
            .explanation
            .gaps
            .contains(&crate::evaluation::EvidenceGap::DetectorPolicyChanged));
    }

    /// `echo hi #; pip install <pkg>` in an interactive shell without comment
    /// recognition installs the package, so enrichment of that reading looks
    /// it up; the typed reading alone holds only a comment. Both runtime
    /// paths read it: inline enrichment and a frozen capture.
    #[test]
    fn enrichment_also_reads_the_interactive_comments_reading() {
        let _guard = tirith_test_support::GlobalStateGuard::new().unwrap();
        let name = "tirith-hidden-behind-hash";
        store_cache(
            "osv",
            &format!("pypi:{name}:1"),
            &OsvQueryResponse {
                truncated: Some(false),
                has_more_pages: Some(false),
                vulns: vec![OsvVuln {
                    id: "OSV-HIDDEN-FIXTURE".into(),
                    aliases: Vec::new(),
                    summary: None,
                    references: Vec::new(),
                }],
            },
        );
        store_cache("kev", "active", &Vec::<String>::new());
        let config = ThreatIntelConfig {
            osv_enabled: true,
            deps_dev_enabled: false,
            google_safe_browsing_key: None,
            ..ThreatIntelConfig::default()
        };
        let typed = format!("echo hi #; pip install {name}==1.0.0");
        let reading = |interactive_comments| {
            crate::engine::interactive_comments_reading(
                &typed,
                ShellType::Posix,
                crate::extract::ScanContext::Exec,
                true,
                interactive_comments,
            )
        };
        assert_eq!(
            reading(true),
            None,
            "comments recognised: no second reading"
        );
        let reading = reading(false).expect("the reading without comments");
        let osv = |findings: &[Finding]| {
            findings
                .iter()
                .any(|finding| finding.rule_id == RuleId::ThreatOsvVulnerable)
        };
        let enrich = |reading: Option<&str>| {
            enrich_command_readings_with_network(
                &typed,
                reading,
                ShellType::Posix,
                &config,
                RuntimeThreatMode::Inline,
                RuntimeThreatNetwork::CacheOnly,
            )
        };
        assert!(!osv(&enrich(None)));
        let both = enrich(Some(&reading));
        assert!(osv(&both), "{both:?}");
        let plain = format!("pip install {name}==1.0.0");
        assert_eq!(
            enrich_command_readings_with_network(
                &plain,
                Some(&plain),
                ShellType::Posix,
                &config,
                RuntimeThreatMode::Inline,
                RuntimeThreatNetwork::CacheOnly,
            )
            .iter()
            .filter(|finding| finding.rule_id == RuleId::ThreatOsvVulnerable)
            .count(),
            1,
            "a package both readings hold is looked up once"
        );
        let (captured, _) = capture_cached_enrichment(
            &typed,
            Some(&reading),
            ShellType::Posix,
            &config,
            Timestamp::now(),
        );
        assert!(osv(&captured), "{captured:?}");
    }

    #[derive(Default)]
    struct FakeDns {
        answers: HashMap<String, Option<Vec<IpAddr>>>,
        calls: Mutex<Vec<String>>,
    }

    impl FakeDns {
        fn public_for(names: &[&str]) -> Self {
            let answers = names
                .iter()
                .map(|name| {
                    (
                        (*name).to_string(),
                        Some(vec!["93.184.216.34".parse().expect("public IP")]),
                    )
                })
                .collect();
            Self {
                answers,
                calls: Mutex::new(Vec::new()),
            }
        }

        fn with_answer(mut self, name: &str, addresses: Option<Vec<IpAddr>>) -> Self {
            self.answers.insert(name.to_string(), addresses);
            self
        }
    }

    impl crate::network::DnsResolver for FakeDns {
        fn lookup_ips(&self, name: &str, _deadline: Instant) -> Option<Vec<IpAddr>> {
            self.calls
                .lock()
                .expect("DNS calls lock")
                .push(name.to_string());
            self.answers.get(name).cloned().flatten()
        }
    }

    #[derive(Default)]
    struct FakePackageBackend {
        calls: Mutex<Vec<String>>,
        slow_osv: HashSet<String>,
        failed_osv: HashSet<String>,
        vulnerable: HashSet<(String, String)>,
        resolutions: HashMap<String, LookupOutcome<Option<String>>>,
    }

    impl FakePackageBackend {
        fn slow(mut self, name: &str) -> Self {
            self.slow_osv.insert(name.to_string());
            self
        }

        fn fail_osv(mut self, name: &str) -> Self {
            self.failed_osv.insert(name.to_string());
            self
        }

        fn vulnerable(mut self, name: &str, version: &str) -> Self {
            self.vulnerable
                .insert((name.to_string(), version.to_string()));
            self
        }

        fn resolution(mut self, name: &str, outcome: LookupOutcome<Option<String>>) -> Self {
            self.resolutions.insert(name.to_string(), outcome);
            self
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().expect("calls lock").clone()
        }
    }

    impl PackageThreatBackend for FakePackageBackend {
        fn cache(&self) -> Option<&CacheReadContext> {
            None
        }

        fn deps_package(
            &self,
            _ecosystem: Ecosystem,
            name: &str,
            _deadline: Instant,
        ) -> LookupOutcome<DepsSummary> {
            self.calls
                .lock()
                .expect("calls lock")
                .push(format!("resolve:{name}"));
            let default_version = match self.resolutions.get(name) {
                Some(LookupOutcome::Unsupported) => return LookupOutcome::Unsupported,
                Some(LookupOutcome::Incomplete(failure)) => {
                    return LookupOutcome::Incomplete(*failure);
                }
                Some(LookupOutcome::Complete(version)) => version.clone(),
                None => Some("1.0.0".into()),
            };
            LookupOutcome::Complete(DepsSummary {
                default_version,
                first_published_at_secs: None,
                published_before_secs: None,
            })
        }

        fn query_osv(
            &self,
            _ecosystem: Ecosystem,
            name: &str,
            version: OsvRelease<'_>,
            deadline: Instant,
        ) -> LookupOutcome<OsvQueryResponse> {
            let version = version.wire;
            self.calls
                .lock()
                .expect("calls lock")
                .push(format!("osv:{name}:{version}"));
            if self.slow_osv.contains(name) {
                let wait = deadline.saturating_duration_since(Instant::now());
                if !wait.is_zero() {
                    std::thread::sleep(wait + Duration::from_millis(1));
                }
                return LookupOutcome::Incomplete(LookupFailure::Deadline);
            }
            if self.failed_osv.contains(name) {
                return LookupOutcome::Incomplete(LookupFailure::Transport);
            }
            let vulns = if self
                .vulnerable
                .contains(&(name.to_string(), version.to_string()))
            {
                vec![OsvVuln {
                    id: "OSV-TEST-1".to_string(),
                    aliases: Vec::new(),
                    summary: Some("fixture advisory".to_string()),
                    references: Vec::new(),
                }]
            } else {
                Vec::new()
            };
            LookupOutcome::Complete(OsvQueryResponse {
                vulns,
                truncated: Some(false),
                has_more_pages: Some(false),
            })
        }

        fn find_kev_alias(
            &self,
            _advisories: &[OsvVuln],
            _deadline: Instant,
        ) -> KevEvidence<Option<String>> {
            KevEvidence::default()
        }

        fn collect_package_metadata(
            &self,
            _ecosystem: Ecosystem,
            _name: &str,
            _deps: &LookupOutcome<DepsSummary>,
            _deadline: Instant,
        ) -> MetadataLookup {
            MetadataLookup {
                signal: None,
                incomplete: Vec::new(),
            }
        }
    }

    pub(super) fn package_config(osv_enabled: bool, deps_dev_enabled: bool) -> ThreatIntelConfig {
        ThreatIntelConfig {
            osv_enabled,
            deps_dev_enabled,
            google_safe_browsing_key: None,
            ..ThreatIntelConfig::default()
        }
    }

    fn extracted_packages(command: &str) -> Vec<threatintel::PackageRef> {
        let shell = crate::tokenize::ShellType::Posix;
        let segments = crate::tokenize::tokenize(command, shell);
        threatintel::extract_packages_detail_for_shell(&segments, shell).packages
    }

    fn dns_budget() -> crate::network::DnsRequestBudget {
        crate::network::DnsRequestBudget::new(Instant::now() + Duration::from_secs(1), 64, 64)
    }

    fn safe_browsing_candidate_url(
        parsed: &UrlLike,
        raw: &str,
        resolver: Option<&dyn crate::network::DnsResolver>,
        budget: &mut crate::network::DnsRequestBudget,
    ) -> Option<BrowsingCandidate> {
        browsing_origin(parsed, raw)?.classify(resolver, budget)
    }

    fn privacy_scrub_url(
        raw: &str,
        resolver: Option<&dyn crate::network::DnsResolver>,
        budget: &mut crate::network::DnsRequestBudget,
    ) -> Option<BrowsingCandidate> {
        let parsed = Url::parse(raw).ok()?;
        privacy_scrub_authority(parsed.scheme(), parsed.host()?, parsed.port())?
            .classify(resolver, budget)
    }

    #[test]
    fn safe_browsing_filter_only_accepts_http_urls() {
        let resolver = FakeDns::public_for(&["example.com", "phish.example"]);
        let mut budget = dns_budget();
        let parsed = UrlLike::Standard {
            parsed: Url::parse("https://example.com/login").expect("url"),
            raw_host: "example.com".to_string(),
        };
        assert_eq!(
            safe_browsing_candidate_url(
                &parsed,
                "https://example.com/login",
                Some(&resolver),
                &mut budget,
            ),
            Some(BrowsingCandidate::Public("https://example.com/".into()))
        );

        let unparsed = UrlLike::Unparsed {
            raw: "http://phish.example".to_string(),
            raw_host: Some("phish.example".to_string()),
            raw_path: None,
        };
        assert_eq!(
            safe_browsing_candidate_url(
                &unparsed,
                "http://phish.example",
                Some(&resolver),
                &mut budget,
            ),
            // The scrubber parses and re-serializes; an empty path normalizes
            // to `/`.
            Some(BrowsingCandidate::Public("http://phish.example/".into()))
        );

        let docker = UrlLike::DockerRef {
            registry: Some("ghcr.io".to_string()),
            image: "owner/image".to_string(),
            tag: Some("latest".to_string()),
            digest: None,
        };
        assert_eq!(
            safe_browsing_candidate_url(
                &docker,
                "ghcr.io/owner/image",
                Some(&resolver),
                &mut budget,
            ),
            None
        );

        let scp = UrlLike::Scp {
            user: Some("git".to_string()),
            host: "github.com".to_string(),
            path: "owner/repo.git".to_string(),
        };
        assert_eq!(
            safe_browsing_candidate_url(
                &scp,
                "git@github.com:owner/repo.git",
                Some(&resolver),
                &mut budget,
            ),
            None
        );
    }

    #[test]
    fn privacy_scrub_strips_secrets_and_rejects_internal_urls() {
        let resolver =
            FakeDns::public_for(&["example.com", "storage.example", "downloads.example.com"]);
        let mut budget = dns_budget();
        // Userinfo, path, query, and fragment are removed before transmission.
        assert_eq!(
            privacy_scrub_url(
                "https://user:pass@example.com/reset/secret123?token=secret123#frag",
                Some(&resolver),
                &mut budget,
            ),
            Some(BrowsingCandidate::Public("https://example.com/".into()))
        );
        assert_eq!(
            privacy_scrub_url(
                "https://storage.example/x.tar.gz?X-Amz-Signature=abc&X-Amz-Expires=60",
                Some(&resolver),
                &mut budget,
            ),
            Some(BrowsingCandidate::Public("https://storage.example/".into()))
        );
        // Private / loopback / link-local literals and intranet names never leave.
        for raw in [
            "http://192.168.1.1/admin",
            "http://127.0.0.1:8080/debug",
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.4/internal",
            "http://localhost:9000/x",
            "http://printer.local/status",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://intranet/hr",
        ] {
            assert_eq!(
                privacy_scrub_url(raw, Some(&resolver), &mut budget),
                None,
                "must not transmit: {raw}"
            );
        }
        // Public destinations survive as origins only.
        assert_eq!(
            privacy_scrub_url(
                "https://downloads.example.com/pkg.tar.gz",
                Some(&resolver),
                &mut budget,
            ),
            Some(BrowsingCandidate::Public(
                "https://downloads.example.com/".into()
            ))
        );
    }

    #[test]
    fn privacy_scrub_rejects_private_mixed_and_unresolved_dotted_names() {
        let resolver = FakeDns::default()
            .with_answer(
                "private.example.com",
                Some(vec!["10.0.0.7".parse().unwrap()]),
            )
            .with_answer(
                "mixed.example.com",
                Some(vec![
                    "93.184.216.34".parse().unwrap(),
                    "192.168.1.9".parse().unwrap(),
                ]),
            )
            .with_answer("missing.example.com", None)
            .with_answer(
                "public.example.com",
                Some(vec!["93.184.216.34".parse().unwrap()]),
            );
        let mut budget = dns_budget();

        assert_eq!(
            privacy_scrub_url(
                "https://unclassified.example.com/private/path",
                None,
                &mut budget,
            ),
            Some(BrowsingCandidate::Unverified(
                "https://unclassified.example.com/".into()
            )),
            "a dotted hostname must not be disclosed when DNS classification is unavailable"
        );

        for host in ["private.example.com", "mixed.example.com"] {
            let raw = format!("https://{host}/internal/reset-token");
            assert_eq!(
                privacy_scrub_url(&raw, Some(&resolver), &mut budget),
                None,
                "must not disclose {host}"
            );
        }
        assert_eq!(
            privacy_scrub_url(
                "https://public.example.com/private/path",
                Some(&resolver),
                &mut budget,
            ),
            Some(BrowsingCandidate::Public(
                "https://public.example.com/".into()
            ))
        );
        let missing = privacy_scrub_url(
            "https://missing.example.com/reset?secret=hidden",
            Some(&resolver),
            &mut budget,
        )
        .unwrap();
        assert_eq!(
            missing,
            BrowsingCandidate::Unverified("https://missing.example.com/".into())
        );
        assert_eq!(
            privacy_scrub_url("https://93.184.216.34/private/path", None, &mut budget),
            Some(BrowsingCandidate::Public("https://93.184.216.34/".into()))
        );
    }

    #[test]
    fn successful_safe_browsing_batch_caches_clean_and_matched_results() {
        let _guard = tirith_test_support::GlobalStateGuard::new().expect("isolated state");
        let clean = "https://clean.example/";
        let matched = "https://matched.example/";
        let extraneous = "https://not-requested.example/";
        let parsed = SafeBrowsingResponse {
            matches: vec![SafeBrowsingMatch {
                threat_type: "MALWARE".to_string(),
                threat_entry: SafeBrowsingThreatEntry {
                    url: matched.to_string(),
                },
            }],
        };

        let mut out = Vec::new();
        cache_successful_safe_browsing_batch(&[clean, matched], parsed, &mut out).unwrap();
        assert_eq!(out, vec![(matched.to_string(), "MALWARE".to_string())]);

        let clean_cache: SafeBrowsingResponse =
            load_cache("safe-browsing", clean, CACHE_TTL_SECS).expect("clean cache entry");
        assert!(clean_cache.matches.is_empty());
        let matched_cache: SafeBrowsingResponse =
            load_cache("safe-browsing", matched, CACHE_TTL_SECS).expect("matched cache entry");
        assert_eq!(matched_cache.matches.len(), 1);

        let ambiguous_clean = "https://ambiguous-clean.example/";
        let malformed = SafeBrowsingResponse {
            matches: vec![SafeBrowsingMatch {
                threat_type: "SOCIAL_ENGINEERING".to_string(),
                threat_entry: SafeBrowsingThreatEntry {
                    url: extraneous.to_string(),
                },
            }],
        };
        out.clear();
        assert_eq!(
            cache_successful_safe_browsing_batch(&[ambiguous_clean], malformed, &mut out),
            Err(LookupFailure::Response)
        );
        assert!(out.is_empty());
        assert!(load_cache::<SafeBrowsingResponse>(
            "safe-browsing",
            ambiguous_clean,
            CACHE_TTL_SECS
        )
        .is_none());
        assert!(
            load_cache::<SafeBrowsingResponse>("safe-browsing", extraneous, CACHE_TTL_SECS)
                .is_none()
        );
    }

    #[test]
    fn enrich_command_returns_empty_when_all_apis_disabled() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let config = ThreatIntelConfig {
            osv_enabled: false,
            deps_dev_enabled: false,
            google_safe_browsing_key: None,
            ..ThreatIntelConfig::default()
        };
        let findings = enrich_command(
            "pip install requests==2.31.0",
            crate::tokenize::ShellType::Posix,
            &config,
            RuntimeThreatMode::Inline,
        );
        assert!(
            findings.is_empty(),
            "should return empty when all APIs are disabled"
        );
    }

    #[test]
    fn distinct_versions_of_one_package_are_both_queried_in_both_orders() {
        for command in [
            "pip install demo-pkg==1.0.0 && pip install demo_pkg==2.0.0",
            "pip install demo_pkg==2.0.0 && pip install demo-pkg==1.0.0",
        ] {
            let backend = FakePackageBackend::default().vulnerable("demo-pkg", "2");
            let (findings, truncated) = enrich_packages_with_backend(
                extracted_packages(command),
                &package_config(true, false),
                EnrichmentBudget::new(Duration::from_millis(50)),
                &backend,
            );
            assert!(!truncated);
            let calls = backend.calls();
            assert!(calls.contains(&"osv:demo-pkg:1".to_string()), "{calls:?}");
            assert!(calls.contains(&"osv:demo-pkg:2".to_string()), "{calls:?}");
            assert!(findings.iter().any(|finding| {
                finding.rule_id == RuleId::ThreatOsvVulnerable
                    && finding.title.contains("demo-pkg@2")
            }));
        }
    }

    #[test]
    fn identical_package_version_duplicates_share_one_lookup() {
        let backend = FakePackageBackend::default();
        let (findings, truncated) = enrich_packages_with_backend(
            extracted_packages("pip install demo_pkg==1.0.0 && pip install demo-pkg==1.0.0"),
            &package_config(true, false),
            EnrichmentBudget::new(Duration::from_millis(50)),
            &backend,
        );
        assert!(!truncated);
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(
            backend
                .calls()
                .iter()
                .filter(|call| call.as_str() == "osv:demo-pkg:1")
                .count(),
            1
        );
    }

    #[test]
    fn a_slow_package_cannot_starve_a_later_package_in_either_order() {
        for command in [
            "pip install slow-pkg==1.0.0 && pip install danger-pkg==2.0.0",
            "pip install danger-pkg==2.0.0 && pip install slow-pkg==1.0.0",
        ] {
            let backend = FakePackageBackend::default()
                .slow("slow-pkg")
                .vulnerable("danger-pkg", "2");
            let (findings, _) = enrich_packages_with_backend(
                extracted_packages(command),
                &package_config(true, false),
                EnrichmentBudget::new(Duration::from_millis(30)),
                &backend,
            );
            assert!(
                findings.iter().any(|finding| {
                    finding.rule_id == RuleId::ThreatOsvVulnerable
                        && finding.title.contains("danger-pkg@2")
                }),
                "later package was starved for {command}: {findings:?}"
            );
            assert!(findings.iter().any(|finding| {
                finding.rule_id == RuleId::PackageLookupIncomplete
                    && finding.description.contains("slow-pkg")
                    && finding
                        .description
                        .contains("OSV lookup deadline exhausted")
            }));
        }
    }

    #[test]
    fn lookup_failures_and_unsatisfied_constraints_are_incomplete_not_threats() {
        let failed = FakePackageBackend::default().fail_osv("demo-pkg");
        let (findings, _) = enrich_packages_with_backend(
            extracted_packages("pip install demo-pkg==1.0.0"),
            &package_config(true, false),
            EnrichmentBudget::new(Duration::from_millis(50)),
            &failed,
        );
        assert!(findings.iter().any(|finding| {
            finding.rule_id == RuleId::PackageLookupIncomplete
                && finding.description.contains("OSV lookup transport failed")
                && finding.description.contains("not evidence")
        }));
        assert!(!findings
            .iter()
            .any(|finding| finding.rule_id == RuleId::ThreatUnresolvedMaliciousPackage));

        let unsatisfied = FakePackageBackend::default().resolution(
            "demo-pkg",
            LookupOutcome::Complete(Some("1.0.0".to_string())),
        );
        let (findings, _) = enrich_packages_with_backend(
            extracted_packages("pip install 'demo-pkg>=2.0.0'"),
            &package_config(true, true),
            EnrichmentBudget::new(Duration::from_millis(50)),
            &unsatisfied,
        );
        assert!(findings.iter().any(|finding| {
            finding.rule_id == RuleId::PackageLookupIncomplete
                && finding
                    .description
                    .contains("registry default does not satisfy constraint")
        }));
        assert!(!findings
            .iter()
            .any(|finding| finding.rule_id == RuleId::ThreatUnresolvedMaliciousPackage));
    }

    #[test]
    fn resolver_timeout_is_disclosed_without_an_osv_false_negative() {
        let backend = FakePackageBackend::default().resolution(
            "demo-pkg",
            LookupOutcome::Incomplete(LookupFailure::Deadline),
        );
        let (findings, _) = enrich_packages_with_backend(
            extracted_packages("pip install 'demo-pkg>=2.0.0'"),
            &package_config(true, true),
            EnrichmentBudget::new(Duration::from_millis(50)),
            &backend,
        );
        assert!(findings.iter().any(|finding| {
            finding.rule_id == RuleId::PackageLookupIncomplete
                && finding
                    .description
                    .contains("default-version resolution deadline exhausted")
        }));
        assert!(!backend.calls().iter().any(|call| call.starts_with("osv:")));
    }

    #[test]
    fn cache_only_backend_reads_hits_and_never_falls_through_to_http() {
        let _guard = tirith_test_support::GlobalStateGuard::new().expect("isolated state");
        let cached_name = "tirith-offline-cached-fixture";
        let cached_key = format!("pypi:{cached_name}:1.0.0");
        store_cache(
            "osv",
            &cached_key,
            &OsvQueryResponse {
                truncated: Some(false),
                has_more_pages: Some(false),
                vulns: vec![OsvVuln {
                    id: "OSV-OFFLINE-CACHED".to_string(),
                    aliases: Vec::new(),
                    summary: None,
                    references: Vec::new(),
                }],
            },
        );

        let backend = LivePackageThreatBackend::new(
            RuntimeThreatNetwork::CacheOnly,
            CacheReadContext::new(unix_now(), Duration::from_secs(5)),
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        let cached = backend.query_osv(
            Ecosystem::PyPI,
            cached_name,
            OsvRelease::new(Ecosystem::PyPI, "1.0.0", "1", None),
            deadline,
        );
        assert!(matches!(cached, LookupOutcome::Complete(response) if response.vulns.len() == 1));

        // An expired provider slice cannot reuse a hit even if the outer
        // capture still has time for other packages.
        let expired = backend.query_osv(
            Ecosystem::PyPI,
            cached_name,
            OsvRelease::new(Ecosystem::PyPI, "1.0.0", "1", None),
            Instant::now(),
        );
        assert!(matches!(
            expired,
            LookupOutcome::Incomplete(LookupFailure::OfflineDeadline)
        ));

        let missing = backend.query_osv(
            Ecosystem::PyPI,
            "tirith-offline-never-cached-fixture",
            OsvRelease::new(Ecosystem::PyPI, "9.9.9", "9.9.9", None),
            deadline,
        );
        assert!(backend.client.get().is_none());
        assert!(
            matches!(missing, LookupOutcome::Incomplete(LookupFailure::Offline)),
            "a cache miss must stop before HTTP client construction"
        );
    }

    #[test]
    fn cache_only_enrichment_discloses_skipped_package_and_url_checks() {
        let _guard = tirith_test_support::GlobalStateGuard::new().expect("isolated state");
        let config = ThreatIntelConfig {
            osv_enabled: true,
            deps_dev_enabled: false,
            google_safe_browsing_key: Some("unused-offline-key".to_string()),
            ..ThreatIntelConfig::default()
        };
        let findings = enrich_command_with_network(
            "pip install tirith-offline-command-fixture==9.9.9; curl https://public.example/test",
            crate::tokenize::ShellType::Posix,
            &config,
            RuntimeThreatMode::Inline,
            RuntimeThreatNetwork::CacheOnly,
        );

        assert!(findings.iter().any(|finding| {
            finding.rule_id == RuleId::PackageLookupIncomplete
                && finding
                    .description
                    .contains("OSV lookup was skipped by offline mode")
        }));
        assert!(findings.iter().any(|finding| {
            finding.rule_id == RuleId::AnalysisIncomplete
                && finding
                    .description
                    .contains("offline mode forbids DNS and HTTP")
        }));
    }

    /// A package lookup that could not be completed (here: offline with no
    /// cached answer) is its own Medium rule, a warning rather than a block,
    /// and never the High `analysis_incomplete` that unanalyzable command
    /// structure produces. It still marks the enrichment as incomplete.
    #[test]
    fn package_lookup_gaps_have_their_own_rule_id_and_stay_medium() {
        let _guard = tirith_test_support::GlobalStateGuard::new().expect("isolated state");
        let config = ThreatIntelConfig {
            osv_enabled: true,
            deps_dev_enabled: true,
            ..ThreatIntelConfig::default()
        };
        for input in [
            "pip install tirith-offline-command-fixture",
            "npm install tirith-offline-npm-fixture@9.9.9",
        ] {
            let findings = enrich_command_with_network(
                input,
                crate::tokenize::ShellType::Posix,
                &config,
                RuntimeThreatMode::Inline,
                RuntimeThreatNetwork::CacheOnly,
            );
            assert!(
                findings.iter().any(|finding| {
                    finding.rule_id == RuleId::PackageLookupIncomplete
                        && finding.severity == Severity::Medium
                }),
                "{input}: {findings:?}"
            );
            assert!(
                findings
                    .iter()
                    .all(|finding| finding.rule_id != RuleId::AnalysisIncomplete),
                "{input}: {findings:?}"
            );
            assert_eq!(
                crate::verdict::action_from_findings(&findings),
                crate::verdict::Action::Warn,
                "{input}"
            );
            let (_, complete) = capture_cached_enrichment(
                input,
                None,
                crate::tokenize::ShellType::Posix,
                &config,
                Timestamp::now(),
            );
            assert!(!complete, "{input}");
        }
    }

    /// Issue #264: a package manager named through a proven literal variable is
    /// enriched exactly like the literal command, so indirection cannot skip
    /// runtime package intelligence.
    #[test]
    fn variable_named_package_manager_is_enriched_like_the_literal() {
        let _guard = tirith_test_support::GlobalStateGuard::new().expect("isolated state");
        let config = ThreatIntelConfig {
            osv_enabled: true,
            deps_dev_enabled: false,
            ..ThreatIntelConfig::default()
        };
        let enrich = |input: &str| {
            enrich_command_with_network(
                input,
                crate::tokenize::ShellType::Posix,
                &config,
                RuntimeThreatMode::Inline,
                RuntimeThreatNetwork::CacheOnly,
            )
        };
        for (literal, indirect) in [
            (
                "P=pip; pip install tirith-offline-command-fixture==9.9.9",
                r#"P=pip; "$P" install tirith-offline-command-fixture==9.9.9"#,
            ),
            (
                "N=npm; npm install tirith-offline-npm-fixture@9.9.9",
                r#"N=npm; "${N}" install tirith-offline-npm-fixture@9.9.9"#,
            ),
        ] {
            let literal_findings = enrich(literal);
            assert!(
                literal_findings
                    .iter()
                    .any(|finding| finding.rule_id == RuleId::PackageLookupIncomplete),
                "{literal}: {literal_findings:?}"
            );
            let describe = |findings: &[Finding]| {
                findings
                    .iter()
                    .map(|finding| (finding.rule_id, finding.description.clone()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                describe(&enrich(indirect)),
                describe(&literal_findings),
                "{indirect}"
            );
        }
    }

    /// Runtime enrichment has three independent caps and every one of them used
    /// to be silent, so a verdict could report a clean assessment of a command
    /// it had only partly looked at. The static rule path already discloses its
    /// cap through `RuleId::AnalysisIncomplete`; this is the runtime twin.
    ///
    /// Independent cuts must also survive when combined with an offline gap.
    #[test]
    fn every_enrichment_cap_is_disclosed_and_a_complete_run_is_not() {
        assert!(
            incomplete_enrichment_finding(false, false, BrowsingCoverage::default()).is_none(),
            "nothing was cut, so nothing may be disclosed"
        );

        for (extraction, package, url, expected) in [
            (true, false, false, "package extraction stopped early"),
            (false, true, false, "were admitted for package lookups"),
            (false, false, true, "were admitted for Safe Browsing"),
        ] {
            let coverage = BrowsingCoverage {
                truncated: url,
                ..BrowsingCoverage::default()
            };
            let finding = incomplete_enrichment_finding(extraction, package, coverage)
                .expect("a cut must be disclosed");
            assert_eq!(finding.rule_id, RuleId::AnalysisIncomplete);
            assert_eq!(finding.severity, Severity::High);
            assert!(
                finding.description.contains(expected),
                "{extraction}/{package}/{url} must name its cause: {}",
                finding.description
            );
        }

        // Several at once are reported together, not collapsed to the first.
        let coverage = BrowsingCoverage {
            truncated: true,
            offline: true,
            ..BrowsingCoverage::default()
        };
        let all = incomplete_enrichment_finding(true, true, coverage).expect("disclosed");
        for expected in [
            "package extraction stopped early",
            "were admitted for package lookups",
            "were admitted for Safe Browsing",
            "offline mode forbids DNS and HTTP",
        ] {
            assert!(all.description.contains(expected), "{}", all.description);
        }
        assert!(
            all.description.contains("incompletely analyzed"),
            "the verdict wording must say it is not clean: {}",
            all.description
        );
    }
    #[test]
    fn curl_empty_hex_safe_browsing_preserves_dns_and_scrubs_origin() {
        let raw = "HTTP://trusted.example:password@0x7f.%30x:8080/private?secret=yes#token";
        let parsed = crate::extract::parse_curl_destination(raw);
        let resolver = FakeDns::public_for(&["0x7f.0x"]);
        assert_eq!(
            safe_browsing_candidate_url(&parsed, raw, Some(&resolver), &mut dns_budget()),
            Some(BrowsingCandidate::Public("http://0x7f.0x:8080/".into()))
        );
        assert_eq!(*resolver.calls.lock().unwrap(), vec!["0x7f.0x"]);
        let private = FakeDns::public_for(&[])
            .with_answer("0x7f.0x", Some(vec!["127.0.0.1".parse().unwrap()]));
        assert_eq!(
            safe_browsing_candidate_url(&parsed, raw, Some(&private), &mut dns_budget()),
            None
        );
        assert_eq!(*private.calls.lock().unwrap(), vec!["0x7f.0x"]);
        assert_eq!(
            safe_browsing_candidate_url(&parsed, raw, None, &mut dns_budget()),
            Some(BrowsingCandidate::Unverified("http://0x7f.0x:8080/".into()))
        );
    }
    #[test]
    fn curl_dns_origin_requires_consistent_authority_and_all_public_answers() {
        let raw = "http://0x7f.0x:8080/private?token=secret";
        let parsed = crate::extract::parse_curl_destination(raw);
        for answers in [
            None,
            Some(Vec::new()),
            Some(vec![
                "93.184.216.34".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            ]),
        ] {
            let unresolved = answers.as_ref().is_none_or(Vec::is_empty);
            let resolver = FakeDns::public_for(&[]).with_answer("0x7f.0x", answers);
            assert_eq!(
                safe_browsing_candidate_url(&parsed, raw, Some(&resolver), &mut dns_budget()),
                unresolved.then(|| BrowsingCandidate::Unverified("http://0x7f.0x:8080/".into()))
            );
        }
        let contradictory = UrlLike::Unparsed {
            raw: raw.to_string(),
            raw_host: Some("example.com".to_string()),
            raw_path: None,
        };
        let resolver = FakeDns::public_for(&["0x7f.0x", "example.com"]);
        assert_eq!(
            safe_browsing_candidate_url(&contradictory, raw, Some(&resolver), &mut dns_budget()),
            None
        );
        assert!(resolver.calls.lock().unwrap().is_empty());
        assert_eq!(
            privacy_scrub_url(
                "https://user:secret@[2606:4700:4700::1111]:8080/path?token=secret",
                None,
                &mut dns_budget()
            ),
            Some(BrowsingCandidate::Public(
                "https://[2606:4700:4700::1111]:8080/".into()
            ))
        );
    }
}
