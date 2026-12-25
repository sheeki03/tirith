//! Explicit, offline review of confirmed OpenSSF Go records. This is neither a
//! ThreatDB section nor an installable database. Discard the review artifact to
//! roll back; the normal cache, trust anchors and generation are never consulted.
//!
//! Schema 1 signs `DOMAIN | version:u8 | sequence:u64 | source:64 lowercase hex
//! bytes | claims` and appends one Ed25519 signature. Integers are little-endian;
//! strings and lists have u16 byte/element counts. Each claim is module, MAL id,
//! whole:u8, exact count, interval count, exact strings, then intervals. Each
//! interval is introduced, close tag (0=open), and a close string iff nonzero.
//! Wire order is lexical, not version precedence. No optional trailing data.

use std::cmp::Ordering;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey, SIGNATURE_LENGTH};

use super::{Confidence, Ecosystem, PackageThreatAssessment, ThreatMatchSummary, UnresolvedReason};
use crate::version_intent::{compare_semver_public_versions, VersionIntent};

const DOMAIN: &[u8] = b"TIRITH-GO-REVIEW\0";
const VERSION: u8 = 1;
const HEADER_BYTES: usize = DOMAIN.len() + 1 + 8 + 64 + 2;
/// Maximum artifact size, including the signature.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_CLAIMS: usize = 4096;
const MAX_ITEMS_PER_CLAIM: usize = 4096;
const MAX_ITEMS: usize = 65_536;
const MAX_MODULE_BYTES: usize = 512;
const MAX_ID_BYTES: usize = 32;
const MAX_VERSION_BYTES: usize = 256;

/// A source claim, not a projection onto a set of listed releases. `whole`
/// represents an explicit package-wide claim; siblings remain independently valid.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Claim {
    // Module first: derived order keeps every spelling's claims contiguous.
    pub module: String,
    pub id: String,
    pub whole: bool,
    pub versions: Vec<String>,
    pub intervals: Vec<Interval>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Interval {
    pub introduced: String,
    pub end: Option<(EndKind, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum EndKind {
    Fixed = 1,
    LastAffected = 2,
    Limit = 3,
}

/// Compare bare OSV and lowercase-v Go versions without changing path spelling,
/// prerelease case or pseudo-version identifiers. `0` is not a concrete version.
pub fn compare_versions(left: &str, right: &str) -> Option<Ordering> {
    fn body(version: &str) -> Option<&str> {
        let body = version.strip_prefix('v').unwrap_or(version);
        // Core also accepts npm spellings. Exclude uppercase/doubled prefixes,
        // whitespace and noncanonical Go metadata; reserve space for `v`.
        if body.len() >= MAX_VERSION_BYTES
            || !body.as_bytes().first()?.is_ascii_digit()
            || body.trim_end() != body
            || body
                .split_once('+')
                .is_some_and(|(_, build)| build != "incompatible")
        {
            return None;
        }
        Some(body)
    }
    compare_semver_public_versions(body(left)?, body(right)?)
}

// Supported review subset, not a Go resolver. Require a dotted lowercase DNS
// authority and unescaped, case-sensitive ASCII path elements. Reject aliases,
// controls, traversal and version selectors rather than repairing the input.
fn valid_module(module: &str) -> bool {
    if module.len() > MAX_MODULE_BYTES {
        return false;
    }
    let mut parts = module.split('/');
    let host = parts.next().unwrap_or_default();
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && parts.all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-~".contains(&b))
        })
}

fn valid_id(id: &str) -> bool {
    id.len() <= MAX_ID_BYTES
        && id
            .strip_prefix("MAL-")
            .and_then(|tail| tail.split_once('-'))
            .is_some_and(|(year, number)| {
                year.len() == 4
                    && year.bytes().all(|b| b.is_ascii_digit())
                    && !number.is_empty()
                    && number.bytes().all(|b| b.is_ascii_digit())
            })
}

fn valid_version(value: &str) -> bool {
    compare_versions(value, value).is_some()
}

impl EndKind {
    fn admits(self, order: Ordering) -> bool {
        order.is_lt() || (self == Self::LastAffected && order.is_eq())
    }
}

impl Interval {
    fn valid(&self) -> bool {
        match &self.end {
            // An unbounded `0` belongs only in the explicit whole flag.
            None => valid_version(&self.introduced),
            Some((_, end)) if self.introduced == "0" => valid_version(end),
            Some((kind, end)) => {
                compare_versions(&self.introduced, end).is_some_and(|order| kind.admits(order))
            }
        }
    }

    fn contains(&self, version: &str) -> bool {
        (self.introduced == "0"
            || compare_versions(version, &self.introduced).is_some_and(|order| !order.is_lt()))
            && self.end.as_ref().is_none_or(|(kind, end)| {
                compare_versions(version, end).is_some_and(|order| kind.admits(order))
            })
    }
}

impl Claim {
    fn validate(&self) -> Result<(), String> {
        if !valid_id(&self.id) || !valid_module(&self.module) {
            return Err("invalid Go review MAL identifier or module path".into());
        }
        if !self.whole && self.versions.is_empty() && self.intervals.is_empty() {
            return Err("empty Go review claim".into());
        }
        if !self.versions.iter().all(|value| valid_version(value))
            || !self.intervals.iter().all(Interval::valid)
        {
            return Err("invalid Go review version or contradictory interval".into());
        }
        Ok(())
    }

    fn contains(&self, version: &str) -> bool {
        self.versions
            .iter()
            .any(|value| compare_versions(version, value) == Some(Ordering::Equal))
            || self.intervals.iter().any(|range| range.contains(version))
    }

    fn summary(&self) -> ThreatMatchSummary {
        ThreatMatchSummary {
            ecosystem: Ecosystem::Go.to_string(),
            name: self.module.clone(),
            source_id: "ossf_go_review".into(),
            source_label: format!("OpenSSF Go review only (test key, {})", self.id),
            confidence: Confidence::Confirmed,
            reference_url: None,
            all_versions_malicious: self.whole,
        }
    }
}

fn check_identity(source: &str, sequence: u64) -> Result<(), String> {
    if sequence == 0 || !crate::util::is_lower_hex(source, 64) {
        return Err("expected a positive Go review sequence and lowercase SHA-256".into());
    }
    Ok(())
}

fn check_claim_count(count: usize) -> Result<(), String> {
    if !(1..=MAX_CLAIMS).contains(&count) {
        return Err("invalid Go review claim count".into());
    }
    Ok(())
}

fn charge_items(remaining: &mut usize, versions: usize, intervals: usize) -> Result<(), String> {
    let count = versions.saturating_add(intervals);
    if count > MAX_ITEMS_PER_CLAIM || count > *remaining {
        return Err("Go review version/interval count exceeds limit".into());
    }
    *remaining -= count;
    Ok(())
}

/// Encode only explicitly supplied review claims. Input order has no effect on
/// the signed artifact; independent ranges and repeated module claims are unions.
pub fn encode(
    mut claims: Vec<Claim>,
    source_sha256: &str,
    sequence: u64,
    key: &SigningKey,
) -> Result<Vec<u8>, String> {
    check_identity(source_sha256, sequence)?;
    check_claim_count(claims.len())?;
    let mut remaining = MAX_ITEMS;
    let mut size = HEADER_BYTES + SIGNATURE_LENGTH;
    for claim in &mut claims {
        charge_items(&mut remaining, claim.versions.len(), claim.intervals.len())?;
        claim.validate()?;
        // Counts and text lengths are now bounded, including on 32-bit targets.
        size += 9 + claim.module.len() + claim.id.len();
        for value in &claim.versions {
            size += 2 + value.len();
        }
        for range in &claim.intervals {
            size += 3 + range.introduced.len();
            if let Some((_, end)) = &range.end {
                size += 2 + end.len();
            }
        }
        if size > MAX_BYTES {
            return Err("Go review artifact exceeds byte limit".into());
        }
        claim.versions.sort_unstable();
        claim.intervals.sort_unstable();
    }
    claims.sort_unstable();

    // All text lengths and counts above are bounded well below u16::MAX.
    fn text(out: &mut Vec<u8>, value: &str) {
        out.extend_from_slice(&(value.len() as u16).to_le_bytes());
        out.extend_from_slice(value.as_bytes());
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(DOMAIN);
    out.push(VERSION);
    out.extend_from_slice(&sequence.to_le_bytes());
    out.extend_from_slice(source_sha256.as_bytes());
    out.extend_from_slice(&(claims.len() as u16).to_le_bytes());
    for claim in claims {
        text(&mut out, &claim.module);
        text(&mut out, &claim.id);
        out.push(u8::from(claim.whole));
        out.extend_from_slice(&(claim.versions.len() as u16).to_le_bytes());
        out.extend_from_slice(&(claim.intervals.len() as u16).to_le_bytes());
        for version in claim.versions {
            text(&mut out, &version);
        }
        for range in claim.intervals {
            text(&mut out, &range.introduced);
            if let Some((kind, end)) = range.end {
                out.push(kind as u8);
                text(&mut out, &end);
            } else {
                out.push(0);
            }
        }
    }
    let signature = key.sign(&out);
    out.extend_from_slice(&signature.to_bytes());
    Ok(out)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let (field, tail) = self.0.split_at_checked(n).ok_or("truncated Go review")?;
        self.0 = tail;
        Ok(field)
    }

    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn count(&mut self) -> Result<usize, String> {
        let bytes = self.take(2)?;
        Ok(usize::from(u16::from_le_bytes([bytes[0], bytes[1]])))
    }

    fn text(&mut self, limit: usize) -> Result<String, String> {
        let len = self.count()?;
        if !(1..=limit).contains(&len) {
            return Err("invalid Go review field length".into());
        }
        Ok(std::str::from_utf8(self.take(len)?)
            .map_err(|_| "invalid Go review text")?
            .to_owned())
    }

    fn claim(&mut self, remaining: &mut usize) -> Result<Claim, String> {
        let module = self.text(MAX_MODULE_BYTES)?;
        let id = self.text(MAX_ID_BYTES)?;
        let whole = match self.byte()? {
            0 => false,
            1 => true,
            _ => return Err("invalid Go review whole flag".into()),
        };
        let exact_count = self.count()?;
        let range_count = self.count()?;
        charge_items(remaining, exact_count, range_count)?;
        let mut versions = Vec::with_capacity(exact_count);
        for _ in 0..exact_count {
            versions.push(self.text(MAX_VERSION_BYTES)?);
        }
        let mut intervals = Vec::with_capacity(range_count);
        for _ in 0..range_count {
            let introduced = self.text(MAX_VERSION_BYTES)?;
            let kind = match self.byte()? {
                0 => None,
                1 => Some(EndKind::Fixed),
                2 => Some(EndKind::LastAffected),
                3 => Some(EndKind::Limit),
                _ => return Err("unknown Go review close kind".into()),
            };
            let end = match kind {
                Some(kind) => Some((kind, self.text(MAX_VERSION_BYTES)?)),
                None => None,
            };
            intervals.push(Interval { introduced, end });
        }
        if !versions.is_sorted() || !intervals.is_sorted() {
            return Err("noncanonical Go review claim order".into());
        }
        let claim = Claim {
            module,
            id,
            whole,
            versions,
            intervals,
        };
        claim.validate()?;
        Ok(claim)
    }
}

/// A verified, explicitly pinned review artifact. No production loader uses it.
#[derive(Debug)]
pub struct Index {
    claims: Vec<Claim>,
}

impl Index {
    /// Authenticate the exact signed bytes before interpreting variable data.
    pub fn open(
        bytes: &[u8],
        expected_source_sha256: &str,
        expected_sequence: u64,
        key: &VerifyingKey,
    ) -> Result<Self, String> {
        check_identity(expected_source_sha256, expected_sequence)?;
        if !(HEADER_BYTES + SIGNATURE_LENGTH..=MAX_BYTES).contains(&bytes.len()) {
            return Err("invalid Go review artifact size".into());
        }
        let (payload, signature) = bytes.split_at(bytes.len() - SIGNATURE_LENGTH);
        let signature =
            Signature::try_from(signature).map_err(|_| "invalid Go review signature")?;
        key.verify_strict(payload, &signature)
            .map_err(|_| "Go review signature verification failed")?;
        let mut reader = Reader(payload);
        if reader.take(DOMAIN.len())? != DOMAIN || reader.byte()? != VERSION {
            return Err("unsupported Go review schema".into());
        }
        if reader.take(8)? != expected_sequence.to_le_bytes()
            || reader.take(64)? != expected_source_sha256.as_bytes()
        {
            return Err("Go review source or sequence mismatch".into());
        }
        let count = reader.count()?;
        check_claim_count(count)?;
        let mut remaining = MAX_ITEMS;
        let mut claims = Vec::with_capacity(count);
        for _ in 0..count {
            claims.push(reader.claim(&mut remaining)?);
        }
        if !reader.0.is_empty() || !claims.is_sorted() {
            return Err("trailing data or noncanonical Go review index order".into());
        }
        Ok(Self { claims })
    }

    /// Verified wire claims, in canonical order, for lossless inventory comparisons.
    pub fn claims(&self) -> &[Claim] {
        &self.claims
    }

    fn module_claims(&self, module: &str) -> Result<&[Claim], String> {
        if !valid_module(module) {
            return Err("unsupported Go review module path".into());
        }
        let start = self.claims.partition_point(|c| c.module.as_str() < module);
        let rest = &self.claims[start..];
        Ok(&rest[..rest.partition_point(|c| c.module == module)])
    }

    /// Report every applicable advisory, never crediting another advisory's
    /// versions to it. The signed order groups repeated (module, MAL) claims.
    pub fn assess_by_id<'a>(
        &'a self,
        module: &str,
        intent: &'a VersionIntent,
    ) -> Result<impl Iterator<Item = (&'a str, PackageThreatAssessment)> + 'a, String> {
        Ok(self
            .module_claims(module)?
            .chunk_by(|a, b| a.id == b.id)
            .filter_map(move |claims| Self::assessment(claims, intent)))
    }

    /// The strongest single matching advisory. `NoRecord` means only that these
    /// explicit claims did not match, never that an unreviewed module is safe.
    pub fn assess(
        &self,
        module: &str,
        intent: &VersionIntent,
    ) -> Result<PackageThreatAssessment, String> {
        Ok(Self::assessment(self.module_claims(module)?, intent)
            .map_or(PackageThreatAssessment::NoRecord, |(_, hit)| hit))
    }

    fn assessment<'a>(
        group: &'a [Claim],
        intent: &VersionIntent,
    ) -> Option<(&'a str, PackageThreatAssessment)> {
        use PackageThreatAssessment::{ExactMatch, Unresolved};

        let first = group.first()?;
        if let Some(whole) = group.iter().find(|claim| claim.whole) {
            return Some((&whole.id, ExactMatch(whole.summary())));
        }
        let reason = match intent {
            VersionIntent::Unspecified => UnresolvedReason::UnspecifiedVersion,
            VersionIntent::Constraint { .. } => UnresolvedReason::ConstraintUnsupported,
            VersionIntent::Exact(value) | VersionIntent::Resolved(value) => {
                if valid_version(value) {
                    let hit = group.iter().find(|claim| claim.contains(value))?;
                    return Some((&hit.id, ExactMatch(hit.summary())));
                }
                UnresolvedReason::ExactVersionUnsupported
            }
        };
        // Only list actual explicit versions from the named MAL. In particular
        // neither a sibling MAL nor an interval is a release list for this ID.
        let mut affected_versions: Vec<_> = group
            .iter()
            .take_while(|claim| claim.id == first.id)
            .flat_map(|claim| claim.versions.iter().cloned())
            .collect();
        affected_versions.sort_unstable();
        affected_versions.dedup();
        Some((
            &first.id,
            Unresolved {
                summary: first.summary(),
                reason,
                affected_versions,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threatdb::{test_signing_key, ThreatDb};
    use PackageThreatAssessment::{ExactMatch, NoRecord, Unresolved};

    const MODULE: &str = "example.invalid/Module";

    fn claim(id: &str, introduced: &str, end: Option<(EndKind, &str)>) -> Claim {
        Claim {
            module: MODULE.into(),
            id: id.into(),
            whole: false,
            versions: Vec::new(),
            intervals: vec![Interval {
                introduced: introduced.into(),
                end: end.map(|(kind, value)| (kind, value.into())),
            }],
        }
    }

    fn round_trip(claims: Vec<Claim>) -> Index {
        let key = test_signing_key();
        let source = crate::util::sha256_hex(b"synthetic review source");
        let bytes = encode(claims, &source, 7, &key).unwrap();
        Index::open(&bytes, &source, 7, &key.verifying_key()).unwrap()
    }

    #[test]
    fn signed_review_is_deterministic_and_not_a_legacy_database() {
        let key = test_signing_key();
        let source = crate::util::sha256_hex(b"synthetic review source");
        let mut first = claim("MAL-2026-21125", "0.2.0", None);
        first.versions = vec!["v0.1.0".into(), "0.0.3".into()];
        let second = claim("MAL-2026-21820", "0", Some((EndKind::Fixed, "0.1.0")));
        let bytes = encode(vec![first.clone(), second.clone()], &source, 7, &key).unwrap();
        first.versions.reverse();
        assert_eq!(
            bytes,
            encode(vec![second, first], &source, 7, &key).unwrap()
        );
        assert!(ThreatDb::from_bytes(bytes, 0).is_err());
    }

    #[test]
    fn review_binds_key_source_sequence_and_every_byte() {
        let key = test_signing_key();
        let public = key.verifying_key();
        let source = crate::util::sha256_hex(b"synthetic review source");
        let records = vec![claim("MAL-2026-21125", "0.2.0", None)];
        let bytes = encode(records, &source, 7, &key).unwrap();
        assert!(Index::open(&bytes, &source, 8, &public).is_err());
        let other = crate::util::sha256_hex(b"different");
        assert!(Index::open(&bytes, &other, 7, &public).is_err());
        assert!(Index::open(&bytes, &source, 7, &test_signing_key().verifying_key()).is_err());
        let payload = &bytes[..bytes.len() - SIGNATURE_LENGTH];
        for invalid in [&bytes[..0], payload, &bytes[..bytes.len() - 1]] {
            assert!(Index::open(invalid, &source, 7, &public).is_err());
        }
        for offset in [0, HEADER_BYTES, payload.len() - 2, bytes.len() - 1] {
            let mut corrupted = bytes.clone();
            corrupted[offset] ^= 1;
            assert!(Index::open(&corrupted, &source, 7, &public).is_err());
        }
        let mut appended = bytes;
        appended.push(0);
        assert!(Index::open(&appended, &source, 7, &public).is_err());
    }

    #[test]
    fn valid_signature_cannot_admit_malformed_or_unsupported_payloads() {
        let key = test_signing_key();
        let source = crate::util::sha256_hex(b"synthetic review source");
        let records = vec![claim("MAL-2026-21125", "0.2.0", None)];
        let mut payload = encode(records, &source, 7, &key).unwrap();
        payload.truncate(payload.len() - SIGNATURE_LENGTH);
        let reject = |mut bad: Vec<u8>| {
            let signature = key.sign(&bad);
            bad.extend_from_slice(&signature.to_bytes());
            assert!(Index::open(&bad, &source, 7, &key.verifying_key()).is_err());
        };
        for (offset, value) in [
            (0, 0),
            (DOMAIN.len(), VERSION + 1),
            (HEADER_BYTES - 1, 0xff),
            (HEADER_BYTES + 1, 0xff),
            (payload.len() - 2, b'x'),
            (payload.len() - 1, 4),
        ] {
            let mut bad = payload.clone();
            bad[offset] = value;
            reject(bad);
        }
        reject(payload[..payload.len() - 1].to_vec());
        payload.push(0);
        reject(payload);
    }

    #[test]
    fn review_bounds_and_invalid_siblings_fail_closed() {
        let key = test_signing_key();
        let source = crate::util::sha256_hex(b"synthetic review source");
        let base = claim("MAL-2026-21125", "0.2.0", None);
        let reject = |claims| assert!(encode(claims, &source, 7, &key).is_err());
        reject(Vec::new());
        reject(vec![base.clone(); MAX_CLAIMS + 1]);
        let mut excessive = base.clone();
        excessive.versions = vec!["v1.0.0".into(); MAX_ITEMS_PER_CLAIM];
        reject(vec![excessive]);
        let oversized = vec![0; MAX_BYTES + 1];
        assert!(Index::open(&oversized, &source, 7, &key.verifying_key()).is_err());
        assert!(encode(vec![base.clone()], &source, 0, &key).is_err());
        assert!(encode(vec![base.clone()], "xyz", 7, &key).is_err());
        let mut empty = base.clone();
        empty.intervals.clear();
        reject(vec![empty]);
        for value in ["0", "V1.2.3", "vv1.2.3", "1.2", "1.2.3+build", "1.2.3-01"] {
            let mut sibling = base.clone();
            sibling.whole = true;
            sibling.versions.push(value.into());
            reject(vec![base.clone(), sibling]);
        }
        for (start, end) in [
            ("0", None),
            ("0", Some((EndKind::Fixed, "0"))),
            ("1.0.0", Some((EndKind::Fixed, "v1.0.0"))),
            ("1.0.0", Some((EndKind::Limit, "1.0.0"))),
            ("1.0.0", Some((EndKind::LastAffected, "0.9.0"))),
        ] {
            let mut sibling = claim("MAL-2099-0020", start, end);
            sibling.whole = true;
            reject(vec![base.clone(), sibling]);
        }
    }

    #[test]
    fn go_open_and_sentinel_bounds_never_become_whole() {
        for (id, start, end, inside, outside) in [
            ("MAL-2026-21125", "0.2.0", None, "v0.2.0", "v0.2.0-rc.1"),
            ("MAL-2026-21955", "0.1.3", None, "v0.1.4", "v0.1.2"),
            (
                "MAL-2026-21820",
                "0",
                Some((EndKind::Fixed, "0.1.0")),
                "v0.0.0-20260102030405-abcdefabcdef",
                "v0.1.0",
            ),
        ] {
            let index = round_trip(vec![claim(id, start, end)]);
            let hit = index.assess(MODULE, &VersionIntent::from_go_version(inside));
            assert!(matches!(hit, Ok(ExactMatch(summary)) if !summary.all_versions_malicious));
            let miss = VersionIntent::Resolved(outside.into());
            assert_eq!(index.assess(MODULE, &miss).unwrap(), NoRecord);
            assert!(matches!(
                index.assess(MODULE, &VersionIntent::Unspecified),
                Ok(Unresolved {
                    reason: UnresolvedReason::UnspecifiedVersion,
                    ..
                })
            ));
        }
    }

    #[test]
    fn go_close_kinds_preserve_prerelease_and_pseudo_version_precedence() {
        for kind in [EndKind::Fixed, EndKind::Limit, EndKind::LastAffected] {
            let range = claim("MAL-2099-0001", "1.2.3-rc.2", Some((kind, "1.2.3")));
            let index = round_trip(vec![range]);
            for (value, expected) in [
                ("v1.2.3-RC.2", false),
                ("v1.2.3-rc.2", true),
                ("v1.2.3-rc.2.0.20260102030405-abcdefabcdef", true),
                ("v1.2.3-rc.10", true),
                ("v1.2.3", kind == EndKind::LastAffected),
                ("v1.2.4-0.20260102030405-abcdefabcdef", false),
            ] {
                let intent = VersionIntent::Resolved(value.into());
                let result = index.assess(MODULE, &intent).unwrap();
                if expected {
                    assert!(matches!(result, ExactMatch(_)), "{kind:?} {value}");
                } else {
                    assert_eq!(result, NoRecord, "{kind:?} {value}");
                }
            }
        }
    }

    #[test]
    fn disjoint_advisories_never_share_version_attribution() {
        let mut a = claim("MAL-2099-0001", "0", Some((EndKind::Fixed, "0.2.0")));
        a.versions.push("v1.0.0".into());
        let mut b = claim("MAL-2099-0002", "3.0.0", None);
        b.versions.push("v2.0.0".into());
        let index = round_trip(vec![b, a]);
        let intent = VersionIntent::Unspecified;
        assert!(matches!(
            index.assess(MODULE, &intent),
            Ok(Unresolved { summary, affected_versions, .. })
                if summary.source_label.contains("MAL-2099-0001") && affected_versions == ["v1.0.0"]
        ));
        let by_id: Vec<_> = index
            .assess_by_id(MODULE, &intent)
            .unwrap()
            .map(|(id, hit)| match hit {
                Unresolved {
                    affected_versions, ..
                } => (id, affected_versions),
                _ => panic!("expected an advisory-specific unresolved result"),
            })
            .collect();
        assert_eq!(
            by_id,
            [
                ("MAL-2099-0001", vec![String::from("v1.0.0")]),
                ("MAL-2099-0002", vec![String::from("v2.0.0")]),
            ]
        );
        for (value, expected) in [
            ("v0.1.0", "MAL-2099-0001"),
            ("v1.0.0", "MAL-2099-0001"),
            ("v2.0.0", "MAL-2099-0002"),
            ("v3.0.0", "MAL-2099-0002"),
        ] {
            let intent = VersionIntent::from_go_version(value);
            let hits = index
                .assess_by_id(MODULE, &intent)
                .unwrap()
                .collect::<Vec<_>>();
            assert!(matches!(hits.as_slice(), [(id, ExactMatch(s))]
                if *id == expected && s.source_label.contains(expected)));
        }
    }

    #[test]
    fn independent_claims_and_module_spelling_survive_review() {
        let mut mixed = claim("MAL-2099-0001", "1.2.3", Some((EndKind::Fixed, "1.3.0")));
        mixed.versions.push("2.0.0".into());
        let mut exact = mixed.clone();
        exact.intervals.clear();
        exact.versions = vec!["v0.3.0".into()];
        let mut whole = exact.clone();
        whole.module = "example.invalid/module".into();
        whole.versions.clear();
        whole.whole = true;
        let index = round_trip(vec![exact, whole, mixed]);
        for value in ["v0.3.0", "v1.2.3", "v2.0.0+incompatible"] {
            let intent = VersionIntent::Exact(value.into());
            assert!(matches!(
                index.assess(MODULE, &intent),
                Ok(ExactMatch(s)) if !s.all_versions_malicious
            ));
        }
        let intent = VersionIntent::from_go_version("latest");
        assert!(matches!(
            index.assess("example.invalid/module", &intent),
            Ok(ExactMatch(s)) if s.all_versions_malicious
        ));
        assert!(matches!(
            index.assess(MODULE, &intent),
            Ok(Unresolved { reason: UnresolvedReason::ConstraintUnsupported, affected_versions, .. })
                if affected_versions == ["2.0.0", "v0.3.0"]
        ));
        assert!(matches!(
            index.assess(MODULE, &VersionIntent::Resolved("v1.2".into())),
            Ok(Unresolved {
                reason: UnresolvedReason::ExactVersionUnsupported,
                ..
            })
        ));
        assert_eq!(
            index.assess("example.invalid/MODULE", &intent).unwrap(),
            NoRecord
        );
        for invalid in ["", "bad", "example.invalid/..", "example.invalid/M@v1.2.3"] {
            assert!(index.assess(invalid, &intent).is_err());
        }
    }
}
