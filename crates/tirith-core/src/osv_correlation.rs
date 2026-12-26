//! OSV summaries for online package-risk scoring. The `osv2-` cache stores
//! score inputs, not the inline checker's `osv-` records. Only a complete
//! advisory list can establish a negative result.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::Digest as _;

use crate::package_risk::OsvAdvisorySummary;
use crate::policy;
use crate::threatdb::Ecosystem;

/// Outcome of an OSV lookup. Distinguishes "asked, got no advisories" from
/// "couldn't ask" — both produce an empty `Vec`, so the explainer needs the
/// state to render honestly (`(no advisories)` vs `(OSV check unavailable: …)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case", tag = "state", content = "reason")]
pub enum OsvLookupState {
    /// Not attempted (offline, unsupported ecosystem, or no version). Default.
    #[default]
    NotChecked,
    /// Completed; the (possibly empty) advisory set is verified.
    Verified,
    /// Full coverage is unavailable. Observed advisories still count.
    Unavailable(String),
    /// Left out on purpose: the policy, the ecosystem or the version rules the
    /// question out.
    NotApplicable(String),
}

/// An OSV lookup's advisory list paired with its [`OsvLookupState`], so a failed
/// lookup isn't treated as "clean".
#[derive(Debug, Clone)]
pub struct OsvLookupResult {
    pub advisories: Vec<OsvAdvisorySummary>,
    pub state: OsvLookupState,
}

impl OsvLookupResult {
    pub fn verified(advisories: Vec<OsvAdvisorySummary>) -> Self {
        Self {
            advisories,
            state: OsvLookupState::Verified,
        }
    }
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            advisories: Vec::new(),
            state: OsvLookupState::Unavailable(reason.into()),
        }
    }
    pub fn not_applicable(reason: impl Into<String>) -> Self {
        Self {
            advisories: Vec::new(),
            state: OsvLookupState::NotApplicable(reason.into()),
        }
    }
}

/// Reuse the `threatdb_api.rs` OSV TTL (1 hour) so the two paths stay consistent.
const CACHE_TTL_SECS: u64 = 3600;
/// Per-call timeout — the CLI path is interactive; a degraded score beats a hang.
const REQUEST_TIMEOUT_SECS: u64 = 10;
/// OSV has several addresses. One that is dead must not use up the time.
const CONNECT_TIMEOUT_SECS: u64 = 4;

/// repo-0305: hard caps on the OSV response and its cached form. The timeout
/// bounds time, not memory — a fast hostile upstream could otherwise allocate
/// unbounded vectors/strings before the deadline fires.
const MAX_OSV_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_OSV_CACHE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_OSV_VULNS: usize = 256;
const MAX_OSV_ALIASES: usize = 64;
const MAX_OSV_SEVERITIES: usize = 16;
const MAX_OSV_ID_LEN: usize = 256;
const MAX_OSV_SUMMARY_LEN: usize = 4096;
const MAX_OSV_URL_LEN: usize = 2048;

/// Whether `v` names one version (`1.2.3`, `v1.2.3`) and not a range or tag.
/// npm reads `4` and `4.17` as ranges.
pub(crate) fn is_exact_version(eco: Ecosystem, v: &str) -> bool {
    let v = v.trim();
    if v.chars()
        .any(|c| matches!(c, '^' | '~' | '>' | '<' | '=' | '*' | ',' | ' ' | '|'))
    {
        return false;
    }
    let number = v.strip_prefix('v').unwrap_or(v);
    let release = number.split(['-', '+']).next().unwrap_or_default();
    number.starts_with(|first: char| first.is_ascii_digit())
        && !release
            .split('.')
            .any(|part| part.eq_ignore_ascii_case("x"))
        && (eco != Ecosystem::Npm || release.split('.').count() == 3)
}

/// Resolve OSV advisories for `(eco, name, version)` with the lookup state — the
/// canonical entry point. Distinguishes Verified-empty from Unavailable-empty,
/// which the legacy [`for_package`] cannot.
pub fn for_package_with_state(eco: Ecosystem, name: &str, version: &str) -> OsvLookupResult {
    let Some(eco_name) = osv_ecosystem_name(eco) else {
        // No OSV mapping for distro/docker — a deterministic skip.
        return OsvLookupResult::not_applicable(format!(
            "{eco:?} has no OSV mapping; lookup deliberately skipped",
        ));
    };
    let cache_key = format!("{}:{name}:{version}", eco_label(eco));

    if let Some(cached) = load_cache(&cache_key) {
        return cached;
    }

    let Some(result) = query_osv_sync(eco_name, name, version) else {
        return OsvLookupResult::unavailable("osv.dev query failed (network/parse error)");
    };
    // Older readers assume every stored list is complete. Never publish
    // a prefix to them or let an empty first page suppress a retry.
    if result.state == OsvLookupState::Verified {
        store_cache(&cache_key, &result.advisories);
    }
    result
}

/// Legacy shape — the advisory list only (empty conflates several outcomes).
/// New code should prefer [`for_package_with_state`].
pub fn for_package(eco: Ecosystem, name: &str, version: &str) -> Vec<OsvAdvisorySummary> {
    for_package_with_state(eco, name, version).advisories
}

// --- cache ---

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheEnvelope<T> {
    fetched_at: u64,
    value: T,
    #[serde(default)]
    complete: bool,
}

/// Cache file path under `state_dir()/threatdb-api-cache/`, `osv2-`-prefixed so
/// it never collides with `threatdb_api.rs`'s `osv-` rows.
fn cache_path(key: &str) -> Option<std::path::PathBuf> {
    let state = policy::state_dir()?;
    let digest = sha2::Sha256::digest(format!("osv2:{key}").as_bytes());
    let hex: String = hex::encode(&digest[..16]);
    Some(
        state
            .join("threatdb-api-cache")
            .join(format!("osv2-{hex}.json")),
    )
}

fn load_cache(key: &str) -> Option<OsvLookupResult> {
    let path = cache_path(key)?;
    // repo-0305: the cached model is deserialized into memory, so the read
    // itself must be bounded — a corrupted or attacker-influenced cache file
    // must not allocate without limit on later runs.
    let file = std::fs::File::open(path).ok()?;
    let mut limited = std::io::Read::take(file, MAX_OSV_CACHE_BYTES + 1);
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut limited, &mut buf).ok()?;
    if buf.len() as u64 > MAX_OSV_CACHE_BYTES || !buf.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    let env: CacheEnvelope<Vec<OsvAdvisorySummary>> = serde_json::from_slice(&buf).ok()?;
    if unix_now().checked_sub(env.fetched_at)? > CACHE_TTL_SECS {
        return None;
    }
    if env.complete && env.value.len() <= MAX_OSV_VULNS {
        return Some(OsvLookupResult::verified(env.value));
    }
    // Legacy rows made no claim about pagination. Retain known positives,
    // but an unproven negative is a cache miss.
    let mut advisories = env.value;
    advisories.truncate(MAX_OSV_VULNS);
    (!advisories.is_empty()).then(|| OsvLookupResult {
        advisories,
        state: OsvLookupState::Unavailable("cached advisory coverage is unknown".into()),
    })
}

fn store_cache(key: &str, value: &[OsvAdvisorySummary]) {
    let Some(path) = cache_path(key) else { return };
    let Some(parent) = path.parent() else { return };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let env = CacheEnvelope {
        fetched_at: unix_now(),
        value,
        complete: true,
    };
    if let Ok(serialized) = serde_json::to_vec(&env) {
        let _ = std::fs::write(path, serialized);
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// --- network query ---

#[derive(Debug, Deserialize, Serialize, Clone)]
struct OsvVuln {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    #[serde(default)]
    references: Vec<OsvReference>,
    /// Free-form; GitHub's records name a severity and the weakness here.
    #[serde(default)]
    database_specific: serde_json::Value,
}

impl OsvVuln {
    /// Whether the record says that the release itself is an attack: a record
    /// of the malicious packages database, or CWE-506 (embedded malicious code).
    fn is_malware(&self) -> bool {
        let is_malware_id = |id: &String| id.starts_with("MAL-");
        is_malware_id(&self.id)
            || self.aliases.iter().any(is_malware_id)
            || self.database_specific["cwe_ids"]
                .as_array()
                .is_some_and(|ids| ids.iter().any(|id| id == "CWE-506"))
    }

    /// GitHub's word for the severity, for a record without a CVSS v3 score.
    fn severity_word(&self) -> Option<String> {
        let word = self.database_specific["severity"].as_str()?.to_uppercase();
        ["LOW", "MODERATE", "MEDIUM", "HIGH", "CRITICAL"]
            .contains(&word.as_str())
            .then_some(word)
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct OsvSeverity {
    #[serde(rename = "type", default)]
    sev_type: String,
    #[serde(default)]
    score: String,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct OsvReference {
    #[serde(default)]
    url: String,
}

fn query_osv_sync(ecosystem_name: &str, name: &str, version: &str) -> Option<OsvLookupResult> {
    #[cfg(not(test))]
    let endpoint = "https://api.osv.dev/v1/query";
    #[cfg(test)]
    let endpoint = tests::loopback_endpoint();
    let builder = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS));
    #[cfg(test)]
    let builder = builder.no_proxy();
    let client = builder.build().ok()?;
    let body = serde_json::json!({
        "package": { "name": name, "ecosystem": ecosystem_name },
        "version": version,
    });

    let resp = client
        .post(endpoint)
        .header("Content-Type", "application/json")
        .header(
            "User-Agent",
            format!("tirith/{} (osv-correlation)", env!("CARGO_PKG_VERSION")),
        )
        .json(&body)
        .send()
        .ok()?;
    let mut resp = resp.error_for_status().ok()?;
    // repo-0305: bound the body BEFORE deserialization. A declared length over
    // the cap fails fast; otherwise read at most cap+1 bytes so an unbounded
    // chunked body can never be fully materialized.
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_OSV_RESPONSE_BYTES)
    {
        return None;
    }
    let mut body_buf = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(&mut resp, MAX_OSV_RESPONSE_BYTES + 1),
        &mut body_buf,
    )
    .ok()?;
    if body_buf.len() as u64 > MAX_OSV_RESPONSE_BYTES {
        return None;
    }
    decode_page(&body_buf)
}

fn decode_page(bytes: &[u8]) -> Option<OsvLookupResult> {
    // Serde's positional struct representation would also accept `[]`.
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    let page: crate::threatdb_api::OsvPage<OsvVuln> = serde_json::from_slice(bytes).ok()?;
    let complete = !page.has_more_pages() && page.vulns.len() <= MAX_OSV_VULNS;
    let advisories = page
        .vulns
        .into_iter()
        .take(MAX_OSV_VULNS)
        .map(|v| {
            let severity = &v.severity[..v.severity.len().min(MAX_OSV_SEVERITIES)];
            OsvAdvisorySummary {
                cvss: parse_cvss3_base(severity),
                severity: v.severity_word(),
                malware: v.is_malware(),
                id: truncate_str(v.id, MAX_OSV_ID_LEN),
                aliases: v
                    .aliases
                    .into_iter()
                    .take(MAX_OSV_ALIASES)
                    .map(|a| truncate_str(a, MAX_OSV_ID_LEN))
                    .collect(),
                summary: v.summary.map(|s| truncate_str(s, MAX_OSV_SUMMARY_LEN)),
                reference: v
                    .references
                    .into_iter()
                    .next()
                    .map(|r| truncate_str(r.url, MAX_OSV_URL_LEN)),
            }
        })
        .collect();
    Some(OsvLookupResult {
        advisories,
        state: if complete {
            OsvLookupState::Verified
        } else {
            OsvLookupState::Unavailable("advisory results are incomplete".into())
        },
    })
}

/// Truncate on a char boundary (repo-0305 string-length caps).
fn truncate_str(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// Parse the CVSS v3 base score from an OSV `severity` array.
///
/// `severity[].score` is either a bare numeric (`"7.5"`) or a CVSS v3 vector
/// (the common case); the vector form is computed per the FIRST.org v3.1 base
/// equations. Returns `None` only when wholly unparseable (rule then fires at
/// default Medium).
fn parse_cvss3_base(severity: &[OsvSeverity]) -> Option<f32> {
    severity
        .iter()
        .find(|s| s.sev_type.starts_with("CVSS_V3"))
        .and_then(|s| {
            let trimmed = s.score.trim();
            if let Ok(v) = trimmed.parse::<f32>() {
                return Some(v);
            }
            compute_cvss3_base_from_vector(trimmed)
        })
}

/// Compute the CVSS v3 base score from a vector string per the v3.1 spec.
/// Reads only base metrics (AV/AC/PR/UI/S/C/I/A); returns `None` on any missing
/// or out-of-enum metric.
fn compute_cvss3_base_from_vector(vector: &str) -> Option<f32> {
    let body = vector
        .strip_prefix("CVSS:3.1/")
        .or_else(|| vector.strip_prefix("CVSS:3.0/"))?;

    let mut av: Option<&str> = None;
    let mut ac: Option<&str> = None;
    let mut pr: Option<&str> = None;
    let mut ui: Option<&str> = None;
    let mut scope: Option<&str> = None;
    let mut c: Option<&str> = None;
    let mut i: Option<&str> = None;
    let mut a: Option<&str> = None;

    for pair in body.split('/') {
        let (k, v) = pair.split_once(':')?;
        match k {
            "AV" => av = Some(v),
            "AC" => ac = Some(v),
            "PR" => pr = Some(v),
            "UI" => ui = Some(v),
            "S" => scope = Some(v),
            "C" => c = Some(v),
            "I" => i = Some(v),
            "A" => a = Some(v),
            _ => {}
        }
    }

    let av_w = match av? {
        "N" => 0.85_f32,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.20,
        _ => return None,
    };
    let ac_w = match ac? {
        "L" => 0.77_f32,
        "H" => 0.44,
        _ => return None,
    };
    let s_changed = match scope? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let pr_w = match (pr?, s_changed) {
        ("N", _) => 0.85_f32,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.50,
        _ => return None,
    };
    let ui_w = match ui? {
        "N" => 0.85_f32,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |s: &str| -> Option<f32> {
        Some(match s {
            "N" => 0.0,
            "L" => 0.22,
            "H" => 0.56,
            _ => return None,
        })
    };
    let c_w = cia(c?)?;
    let i_w = cia(i?)?;
    let a_w = cia(a?)?;

    // ISS = 1 - ((1 - C) * (1 - I) * (1 - A))
    let iss = 1.0 - ((1.0 - c_w) * (1.0 - i_w) * (1.0 - a_w));
    // Impact = 6.42 * ISS                 if S:U
    // Impact = 7.52 * (ISS - 0.029) - 3.25 * (ISS - 0.02)^15  if S:C
    let impact = if s_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    // Exploitability = 8.22 * AV * AC * PR * UI
    let exploitability = 8.22 * av_w * ac_w * pr_w * ui_w;
    // BaseScore =
    //   if S:U → roundup(min(Impact + Exploitability, 10))
    //   if S:C → roundup(min(1.08 * (Impact + Exploitability), 10))
    let raw = if s_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Some(cvss_roundup(raw))
}

/// CVSS v3.1 roundup (spec Section 7.1) — round up to the next 0.1.
fn cvss_roundup(input: f32) -> f32 {
    // Integer arithmetic to avoid float surprises: already-at-one-decimal
    // (mantissa multiple of 10,000) returns as-is, else round up to 0.1.
    let int_input = (input * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        int_input as f32 / 100_000.0
    } else {
        ((int_input / 10_000) + 1) as f32 / 10.0
    }
}

fn eco_label(eco: Ecosystem) -> &'static str {
    // Lowercase ASCII, matching `threatdb_api.rs`'s cache key.
    match eco {
        Ecosystem::Npm => "npm",
        Ecosystem::PyPI => "pypi",
        Ecosystem::RubyGems => "rubygems",
        Ecosystem::Crates => "cargo",
        Ecosystem::Go => "go",
        Ecosystem::Maven => "maven",
        Ecosystem::NuGet => "nuget",
        Ecosystem::Packagist => "packagist",
        Ecosystem::Apt
        | Ecosystem::Brew
        | Ecosystem::Dnf
        | Ecosystem::Yum
        | Ecosystem::Pacman
        | Ecosystem::Scoop
        | Ecosystem::Docker => "unsupported",
    }
}

fn osv_ecosystem_name(eco: Ecosystem) -> Option<&'static str> {
    // OSV canonical names — matches `threatdb_api.rs::osv_ecosystem_name`.
    match eco {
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

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        static DESTINATION: std::cell::Cell<Option<std::net::SocketAddr>> = const { std::cell::Cell::new(None) };
    }

    pub(super) fn loopback_endpoint() -> String {
        let address = DESTINATION
            .take()
            .expect("unscripted OSV correlation request");
        format!("http://{address}/v1/query")
    }

    fn lookup_with_reply(body: &[u8]) -> OsvLookupResult {
        use crate::ssrf_guard::test_support::{http_response, ScriptedHttpServer};
        let server = ScriptedHttpServer::start(vec![http_response("200 OK", &[], body)]);
        DESTINATION.set(Some(server.address()));
        let result = for_package_with_state(Ecosystem::Npm, "probe", "1.0.0");
        let requests = server.finish();
        let [request] = requests.as_slice() else {
            panic!("expected one OSV query");
        };
        assert!(request.starts_with(b"POST /v1/query HTTP/1.1\r\n"));
        let (_, payload) = std::str::from_utf8(request)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(payload).unwrap(),
            serde_json::json!({"package":{"ecosystem":"npm","name":"probe"},"version":"1.0.0"})
        );
        result
    }

    #[test]
    fn failed_and_partial_score_queries_do_not_replace_verified_evidence() {
        let _state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let key = "npm:probe:1.0.0";
        let path = cache_path(key).unwrap();
        for body in [
            br#"{"error":{"message":"not available"}}"#.as_slice(),
            br#"{"code":503,"message":"not available"}"#,
            br#"{"error":"not a page","vulns":[]}"#,
            b"[]",
            br#"{"nextPageToken":"more"}"#,
        ] {
            let result = lookup_with_reply(body);
            assert!(matches!(result.state, OsvLookupState::Unavailable(_)));
            assert!(result.advisories.is_empty());
            assert!(!path.exists());
        }
        let partial =
            lookup_with_reply(br#"{"vulns":[{"id":"OSV-FIXTURE"}],"next_page_token":"more"}"#);
        assert!(matches!(partial.state, OsvLookupState::Unavailable(_)));
        assert_eq!(partial.advisories[0].id, "OSV-FIXTURE");
        assert!(!path.exists());

        let since = unix_now();
        let assert_published = |value: serde_json::Value| {
            let row: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let fetched_at = row["fetched_at"].as_u64().unwrap();
            assert!((since..=unix_now()).contains(&fetched_at));
            assert_eq!(
                row,
                serde_json::json!({"fetched_at":fetched_at,"value":value,"complete":true})
            );
        };
        let negative = lookup_with_reply(b"{}");
        assert_eq!(negative.state, OsvLookupState::Verified);
        assert!(negative.advisories.is_empty());
        assert_published(serde_json::json!([]));
        let replay = for_package_with_state(Ecosystem::Npm, "probe", "1.0.0");
        assert_eq!(replay.state, OsvLookupState::Verified);
        assert!(replay.advisories.is_empty());

        for invalid in [
            serde_json::json!({"fetched_at":since,"value":[],"complete":true,"error":"unavailable"}),
            serde_json::json!({"fetched_at":since - CACHE_TTL_SECS - 1,"value":[],"complete":true}),
            serde_json::json!({"fetched_at":since + CACHE_TTL_SECS,"value":[],"complete":true}),
        ] {
            std::fs::write(&path, invalid.to_string()).unwrap();
            let positive = lookup_with_reply(br#"{"vulns":[{"id":"OSV-FIXTURE"}]}"#);
            assert_published(serde_json::json!([{
                "id":"OSV-FIXTURE","aliases":[],"summary":null,"cvss":null,"reference":null
            }]));
            let replay = for_package_with_state(Ecosystem::Npm, "probe", "1.0.0");
            for result in [positive, replay] {
                assert_eq!(result.state, OsvLookupState::Verified);
                assert_eq!(result.advisories[0].id, "OSV-FIXTURE");
            }
        }
    }

    #[test]
    fn unsupported_ecosystem_returns_empty() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let advs = for_package(Ecosystem::Apt, "nginx", "1.0");
        assert!(advs.is_empty(), "apt is not a supported OSV ecosystem");
    }

    #[test]
    fn cvss_numeric_score_parsed() {
        let sev = vec![OsvSeverity {
            sev_type: "CVSS_V3".to_string(),
            score: "7.5".to_string(),
        }];
        assert_eq!(parse_cvss3_base(&sev), Some(7.5));
    }

    #[test]
    fn cvss_vector_form_incomplete_returns_none() {
        // Missing base metrics — must decline, not fabricate a score.
        let sev = vec![OsvSeverity {
            sev_type: "CVSS_V3".to_string(),
            score: "CVSS:3.1/AV:N/AC:L".to_string(),
        }];
        assert_eq!(parse_cvss3_base(&sev), None);
    }

    #[test]
    fn cvss_vector_critical_full_impact_unchanged_scope() {
        // The canonical 10.0-critical vector — verifies the spec equations.
        let sev = vec![OsvSeverity {
            sev_type: "CVSS_V3".to_string(),
            score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_string(),
        }];
        let v = parse_cvss3_base(&sev).expect("vector should parse");
        assert!((9.7..=10.0).contains(&v), "expected ≈10.0, got {v}");
    }

    #[test]
    fn cvss_vector_high_partial_impact() {
        // A real-world high; CVSS calculator gives ≈4.7.
        let sev = vec![OsvSeverity {
            sev_type: "CVSS_V3".to_string(),
            score: "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:H/I:L/A:N".to_string(),
        }];
        let v = parse_cvss3_base(&sev).expect("vector should parse");
        assert!((4.0..=5.5).contains(&v), "expected ≈4.7, got {v}");
    }

    #[test]
    fn cvss_vector_changed_scope_uses_pr_changed_weights() {
        // S:C with PR:L → the changed-scope PR weight (0.68); calculator: 10.0.
        let sev = vec![OsvSeverity {
            sev_type: "CVSS_V3".to_string(),
            score: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H".to_string(),
        }];
        let v = parse_cvss3_base(&sev).expect("vector should parse");
        assert!(v >= 9.5, "expected ≈10.0, got {v}");
    }

    #[test]
    fn cvss_other_type_ignored() {
        let sev = vec![OsvSeverity {
            sev_type: "CVSS_V2".to_string(),
            score: "5.0".to_string(),
        }];
        assert_eq!(parse_cvss3_base(&sev), None);
    }

    #[test]
    fn continuation_and_local_limits_retain_hits_without_claiming_completeness() {
        assert_eq!(decode_page(b"{}").unwrap().state, OsvLookupState::Verified);
        for cursor in ["next_page_token", "nextPageToken"] {
            for rows in [vec![], vec![serde_json::json!({"id": "OSV-FIXTURE"})]] {
                let wire = serde_json::json!({"vulns": rows, (cursor): "private-cursor"});
                let result = decode_page(&serde_json::to_vec(&wire).unwrap()).unwrap();
                assert!(matches!(result.state, OsvLookupState::Unavailable(_)));
                assert_eq!(result.advisories.len(), rows.len());
                assert!(!format!("{result:?}").contains("private-cursor"));
            }
        }
        for count in [MAX_OSV_VULNS, MAX_OSV_VULNS + 1] {
            let wire =
                serde_json::json!({"vulns": vec![serde_json::json!({"id":"OSV-FIXTURE"}); count]});
            let result = decode_page(&serde_json::to_vec(&wire).unwrap()).unwrap();
            assert_eq!(result.advisories.len(), MAX_OSV_VULNS);
            assert_eq!(
                result.state == OsvLookupState::Verified,
                count == MAX_OSV_VULNS
            );
        }
    }

    #[test]
    fn only_complete_cache_rows_justify_a_negative() {
        let _state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let key = "npm:fixture:1";
        store_cache(key, &[]);
        let path = cache_path(key).unwrap();
        let cached = load_cache(key).unwrap();
        assert_eq!(cached.state, OsvLookupState::Verified);
        assert!(cached.advisories.is_empty());

        let mut old = serde_json::json!({"fetched_at": unix_now(), "value": []});
        std::fs::write(&path, old.to_string()).unwrap();
        assert!(load_cache(key).is_none());
        let hit = decode_page(br#"{"vulns":[{"id":"OSV-FIXTURE"}]}"#).unwrap();
        old["value"] = serde_json::to_value(&hit.advisories).unwrap();
        std::fs::write(path, old.to_string()).unwrap();
        let cached = load_cache(key).unwrap();
        assert!(matches!(cached.state, OsvLookupState::Unavailable(_)));
        assert_eq!(cached.advisories[0].id, "OSV-FIXTURE");
    }
}
