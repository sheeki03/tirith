//! Native binary triage (PR B7).
//!
//! A4 hands B7 each native member (`.so`/`.dylib`/`.pyd`/`.node`) as a
//! [`crate::artifact::archive::NativeMemberHandoff`]: a [`Buffered`] variant with the
//! whole decompressed body when the member is within the native-parse cap (default
//! 64 MiB), or a [`Streaming`] view (whole-member SHA-256 + a bounded printable
//! string scan + a leading header window) when it is larger. This module turns that
//! handoff into deterministic, policy-independent observations and ONE correlated
//! finding.
//!
//! [`Buffered`]: crate::artifact::archive::NativeMemberHandoff::Buffered
//! [`Streaming`]: crate::artifact::archive::NativeMemberHandoff::Streaming
//!
//! # Why a vetted read-only object library, not hand-rolled parsing
//!
//! Parsing ELF + fat/universal Mach-O + PE/TLS by hand over attacker-controlled
//! bytes is a large malformed-input attack surface (section tables that point past
//! EOF, symbol tables with absurd counts, fat headers that overlap). We use
//! `gimli-rs/object` (pure Rust, READ-ONLY, widely fuzzed), with features minimized
//! to exactly the formats we triage and MSRV pinned under the workspace floor. The
//! ONLY hand-written parsing is a tiny magic/architecture FALLBACK classifier
//! ([`classify_magic`]) used when the principal parser declines a buffer or when we
//! only have a streaming member's header window.
//!
//! # Never panic; partial on malformed
//!
//! [`triage_native`] NEVER panics on any input. Every `object` call is fallible and
//! is matched, never `unwrap`/`expect`/`[]`-indexed past a checked bound; every
//! iteration is bounded by an explicit count cap; a malformed or truncated buffer
//! falls back to the magic classifier and is recorded [`NativeCoverage::Partial`].
//! A persistent fuzz target and a deterministic malformed corpus exercise this.
//!
//! # The buffer A4 hands off IS the principal parser's input
//!
//! For a [`Buffered`] member the WHOLE decompressed body is parsed, giving full
//! random access to section / symbol / import tables and TLS / init data that a
//! 2 MiB prefix would miss. The 2 MiB header window
//! ([`crate::artifact::archive::NATIVE_HEADER_WINDOW_BYTES`]) is consulted ONLY by
//! the fallback magic classifier, never by the principal parser.
//!
//! # Correlation that does not over-fit
//!
//! A native module is reported [`crate::verdict::RuleId::NativeImportExecutionChain`]
//! (Critical) ONLY when all three hold:
//!
//! ```text
//! execution_entry : PyInit_* OR ELF constructor OR Mach-O mod-init OR PE TLS/DllMain
//! AND danger_capability : process spawn OR runtime loader OR downloader/network OR dynamic code loading
//! AND corroboration : command OR spawn with argv OR loader with native path OR sensitive path OR independent indicator
//! ```
//!
//! Imports establish capabilities, not calls. A command string is stronger than
//! separate argument strings; neither proves execution. A loader can reference
//! a native payload without being able to start a separate process.
//!
//! # Out of single-artifact triage (deferred elsewhere)
//!
//! The prior-release delta (a baseline diff) and the cross-artifact reference
//! finding (where ownership across a wheel set is known) are NOT here. B7 is
//! single-binary triage plus the self-contained correlation; B8 owns the
//! artifact-set / installed cross-distribution correlation.

use std::collections::BTreeSet;

use crate::artifact::archive::NativeMemberHandoff;
use crate::artifact::{
    ArtifactSignal, ArtifactSignalKind, EdgeConfidence, ExecutionEdge, ExecutionTrigger,
};
use crate::location::SubjectLocation;
use crate::verdict::{Evidence, Finding, RuleId, Severity};

/// Caps on the deterministic extraction so a hostile (but structurally valid)
/// binary cannot turn triage into a memory / CPU DoS. Every collection that grows
/// from binary content is bounded by one of these.
mod caps {
    /// Maximum dynamic imports collected.
    pub const MAX_IMPORTS: usize = 4096;
    /// Maximum PE import descriptors traversed before any thunk/name work. This is
    /// separate from the import count because a hostile table can contain many
    /// descriptors whose thunk lists are empty.
    pub const MAX_IMPORT_DESCRIPTORS: usize = 4096;
    /// Maximum bytes accepted from one structured import name before lowercasing or
    /// retaining it. Oversized names make analysis partial instead of allocating.
    pub const MAX_IMPORT_NAME_LENGTH: usize = 4096;
    /// Maximum exported symbols scanned for `PyInit_*` / constructor names.
    pub const MAX_SYMBOLS: usize = 200_000;
    /// Maximum embedded strings examined from the string scan.
    pub const MAX_STRINGS_SCANNED: usize = 100_000;
    /// Maximum distinct embedded URLs retained.
    pub const MAX_URLS: usize = 256;
    /// Maximum characters retained from one embedded URL.
    pub const MAX_URL_LENGTH: usize = 2048;
    /// Maximum distinct sibling executable/script references retained.
    pub const MAX_SIBLING_REFS: usize = 256;
    /// Maximum bytes retained from one sibling reference.
    pub const MAX_SIBLING_REF_LENGTH: usize = 1024;
    /// Maximum attacker-controlled URL/PyInit/sibling token occurrences examined
    /// across all printable strings in one native member.
    pub const MAX_STRING_TOKEN_OCCURRENCES: usize = 100_000;
    /// Maximum characters retained from one `PyInit_*` name discovered in raw
    /// string data.
    pub const MAX_PYINIT_NAME_LENGTH: usize = 256;
    /// Maximum sections enumerated (for the constructor/init-section presence
    /// checks); an absurd section count is itself a malformed-binary tell but must
    /// not be unbounded work.
    pub const MAX_SECTIONS: usize = 65_536;
    /// Maximum bytes retained from one printable run before token analysis. The
    /// buffered member itself is already capped at 64 MiB by the archive reader;
    /// this lower cap prevents one giant run from causing a giant lowercase copy.
    pub const MAX_PRINTABLE_RUN_BYTES: usize = 8 * 1024 * 1024;
    /// Maximum architectures enumerated from a fat/universal Mach-O header.
    pub const MAX_FAT_ARCHES: usize = 64;
}

/// Remaining traversal work for one native member. A fat Mach-O shares this
/// budget across every slice, so per-object helper calls cannot multiply the
/// advertised caps by the architecture count.
struct ExtractionBudget {
    imports_remaining: usize,
    import_descriptors_remaining: usize,
    symbols_remaining: usize,
    dynamic_symbols_remaining: usize,
    sections_remaining: usize,
    strings_remaining: usize,
    string_token_occurrences_remaining: usize,
}

impl Default for ExtractionBudget {
    fn default() -> Self {
        Self {
            imports_remaining: caps::MAX_IMPORTS,
            import_descriptors_remaining: caps::MAX_IMPORT_DESCRIPTORS,
            symbols_remaining: caps::MAX_SYMBOLS,
            dynamic_symbols_remaining: caps::MAX_SYMBOLS,
            sections_remaining: caps::MAX_SECTIONS,
            strings_remaining: caps::MAX_STRINGS_SCANNED,
            string_token_occurrences_remaining: caps::MAX_STRING_TOKEN_OCCURRENCES,
        }
    }
}

impl ExtractionBudget {
    /// Whether every structured table budget has been exhausted. A fat Mach-O with
    /// another slice at this point cannot be proved covered without restarting
    /// attacker-controlled parser work, so slice traversal must stop as Partial.
    fn structured_exhausted(&self) -> bool {
        self.imports_remaining == 0
            && self.import_descriptors_remaining == 0
            && self.symbols_remaining == 0
            && self.dynamic_symbols_remaining == 0
            && self.sections_remaining == 0
    }
}

/// Consume one slot from a member-scoped traversal budget. Returning `false`
/// means the caller has observed a real item beyond the cap; merely reaching zero
/// after the last in-cap item remains complete.
fn take_budget_slot(remaining: &mut usize) -> bool {
    if *remaining == 0 {
        return false;
    }
    *remaining -= 1;
    true
}

/// How completely a native member was triaged. A [`Buffered`] member parses in
/// full; a [`Streaming`] (above-cap) member is magic/arch + string-scan only.
///
/// [`Buffered`]: NativeMemberHandoff::Buffered
/// [`Streaming`]: NativeMemberHandoff::Streaming
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NativeCoverage {
    /// The whole member was parsed (it was within the native-parse cap and the
    /// object parser accepted it). Set explicitly by every full-parse path; never
    /// the default, so a coverage value cannot silently claim full coverage.
    Full,
    /// Only a partial triage ran: either the member was streamed (above the
    /// native-parse cap, so magic/arch + printable strings only), or the principal
    /// parser declined a buffered member as malformed and we fell back to the magic
    /// classifier. Either way the deep extraction is incomplete. The DEFAULT: a
    /// coverage enum must fail closed (assume incomplete), so a freshly-defaulted
    /// facts value reports partial until a full parse overwrites it.
    #[default]
    Partial,
}

/// Exact reason a native analysis is partial. This is separate from
/// [`NativeCoverage`] so callers can fail closed while still explaining which
/// parser boundary or attacker-controlled cap prevented full coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NativePartialReason {
    /// The member was provided only as a bounded streaming view.
    StreamingView,
    /// The buffered object parser rejected the member.
    ObjectParseFailed,
    /// A fat Mach-O header could not be parsed.
    FatHeaderParseFailed,
    /// More imports existed than the import traversal cap permits.
    ImportTableLimit,
    /// More PE import descriptors existed than the descriptor traversal cap permits.
    ImportDescriptorLimit,
    /// A structured import name exceeded its pre-allocation length cap.
    ImportNameLengthLimit,
    /// The object import table itself could not be read.
    ImportTableUnreadable,
    /// PE initialization metadata could not be resolved to a file-backed entry.
    PeEntryUnreadable,
    /// An import name was not valid UTF-8 and could not be classified.
    InvalidImportName,
    /// More ordinary symbols existed than the symbol traversal cap permits.
    SymbolTableLimit,
    /// An ordinary symbol name could not be read.
    InvalidSymbolName,
    /// More dynamic symbols existed than the dynamic-symbol traversal cap permits.
    DynamicSymbolTableLimit,
    /// A dynamic symbol name could not be read.
    InvalidDynamicSymbolName,
    /// More sections existed than the section traversal cap permits.
    SectionTableLimit,
    /// A section name could not be read.
    InvalidSectionName,
    /// A fat Mach-O contained more architecture slices than may be traversed.
    FatArchitectureLimit,
    /// A fat Mach-O still had slices after every member-wide structured budget was
    /// exhausted.
    FatTraversalBudgetExhausted,
    /// A fat Mach-O architecture slice could not be read.
    FatSliceUnreadable,
    /// A fat Mach-O architecture slice could not be parsed as an object.
    FatSliceParseFailed,
    /// A printable run exceeded the bounded per-run byte cap.
    PrintableRunByteLimit,
    /// More printable strings existed than the string traversal cap permits.
    PrintableStringCountLimit,
    /// More distinct sibling payload references existed than may be retained.
    SiblingReferenceLimit,
    /// A sibling payload reference exceeded its per-reference length cap.
    SiblingReferenceLengthLimit,
    /// More printable token occurrences existed than may be examined safely.
    PrintableTokenOccurrenceLimit,
    /// More distinct embedded URLs existed than may be retained.
    EmbeddedUrlLimit,
    /// An embedded URL exceeded the bounded per-URL character cap.
    EmbeddedUrlLengthLimit,
    /// More distinct `PyInit_*` names existed than may be retained.
    PyInitExportLimit,
    /// A string-derived `PyInit_*` name exceeded its character cap.
    PyInitNameLengthLimit,
}

impl NativePartialReason {
    /// Stable human-readable evidence token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StreamingView => "streaming_view",
            Self::ObjectParseFailed => "object_parse_failed",
            Self::FatHeaderParseFailed => "fat_header_parse_failed",
            Self::ImportTableLimit => "import_table_limit",
            Self::ImportDescriptorLimit => "import_descriptor_limit",
            Self::ImportNameLengthLimit => "import_name_length_limit",
            Self::ImportTableUnreadable => "import_table_unreadable",
            Self::PeEntryUnreadable => "pe_entry_unreadable",
            Self::InvalidImportName => "invalid_import_name",
            Self::SymbolTableLimit => "symbol_table_limit",
            Self::InvalidSymbolName => "invalid_symbol_name",
            Self::DynamicSymbolTableLimit => "dynamic_symbol_table_limit",
            Self::InvalidDynamicSymbolName => "invalid_dynamic_symbol_name",
            Self::SectionTableLimit => "section_table_limit",
            Self::InvalidSectionName => "invalid_section_name",
            Self::FatArchitectureLimit => "fat_architecture_limit",
            Self::FatTraversalBudgetExhausted => "fat_traversal_budget_exhausted",
            Self::FatSliceUnreadable => "fat_slice_unreadable",
            Self::FatSliceParseFailed => "fat_slice_parse_failed",
            Self::PrintableRunByteLimit => "printable_run_byte_limit",
            Self::PrintableStringCountLimit => "printable_string_count_limit",
            Self::SiblingReferenceLimit => "sibling_reference_limit",
            Self::SiblingReferenceLengthLimit => "sibling_reference_length_limit",
            Self::PrintableTokenOccurrenceLimit => "printable_token_occurrence_limit",
            Self::EmbeddedUrlLimit => "embedded_url_limit",
            Self::EmbeddedUrlLengthLimit => "embedded_url_length_limit",
            Self::PyInitExportLimit => "py_init_export_limit",
            Self::PyInitNameLengthLimit => "py_init_name_length_limit",
        }
    }
}

/// The recognized object-file format. `Unknown` covers anything the magic
/// classifier does not recognize (a non-native member, or a truncated/garbled
/// header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeFormat {
    /// An ELF object (Linux / BSD `.so`).
    Elf,
    /// A single-architecture Mach-O object (macOS `.dylib`/`.so`).
    MachO,
    /// A fat / universal Mach-O (multiple architecture slices).
    MachOFat,
    /// A PE / COFF object (Windows `.pyd`/`.dll`).
    Pe,
    /// Unrecognized or unparseable.
    Unknown,
}

impl NativeFormat {
    /// A short wire/evidence label.
    fn label(self) -> &'static str {
        match self {
            NativeFormat::Elf => "ELF",
            NativeFormat::MachO => "Mach-O",
            NativeFormat::MachOFat => "Mach-O (fat/universal)",
            NativeFormat::Pe => "PE/COFF",
            NativeFormat::Unknown => "unknown",
        }
    }
}

/// The deterministic facts extracted from one native member. Policy-independent
/// raw observations; correlation ([`correlate_native`]) decides what becomes a
/// finding. Sets are deduplicated and bounded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeFacts {
    /// The detected object format.
    pub format: Option<NativeFormat>,
    /// A short architecture/ABI label (e.g. `x86-64`, `aarch64`), best-effort.
    pub arch: Option<String>,
    /// How completely the member was triaged.
    pub coverage: NativeCoverage,
    /// Precise reasons [`Self::coverage`] is [`NativeCoverage::Partial`]. Empty for
    /// fully covered extraction and for a freshly defaulted, not-yet-analyzed value.
    pub partial_reasons: BTreeSet<NativePartialReason>,
    /// Dynamic imports (capped, deduplicated, lowercased).
    pub imports: BTreeSet<String>,
    /// Defined `PyInit_*` names, or inferred init markers when no definition was
    /// recovered. The entry signal distinguishes the two sources.
    pub py_init_exports: BTreeSet<String>,
    /// An ELF `.init_array`/`.init`/`.ctors` (or `DT_INIT`) constructor is present.
    pub has_elf_constructor: bool,
    /// A Mach-O `__mod_init_func` (or `__init_func`) module-init section is present.
    pub has_macho_mod_init: bool,
    /// A PE TLS callback or DLL entry RVA maps to a file-backed executable section.
    pub has_pe_tls_or_dllmain: bool,
    /// Embedded URLs (capped, deduplicated). Includes benign homepage/license URLs,
    /// so this set ALONE is not a danger capability; only a SUSPICIOUS-shaped URL
    /// ([`is_suspicious_url`]) counts toward the danger leg.
    pub embedded_urls: BTreeSet<String>,
    /// At least one embedded URL has a suspicious shape (an IP-literal host, a
    /// non-standard port, or a raw-content host), the only URL form that counts as a
    /// danger capability. A plain `https://docs.example/` does not set this.
    pub has_suspicious_url: bool,
    /// External-runtime names in argument position, including path basenames.
    /// A bare name is not a launch; see [`Self::has_runtime_launch`].
    pub runtime_names: BTreeSet<String>,
    /// Sensitive filesystem paths referenced (`~/.aws`, `.ssh`, keychain, ...).
    pub sensitive_paths: BTreeSet<String>,
    /// Process-spawn API tokens found as IMPORTED/UNDEFINED symbols (`execve`,
    /// `posix_spawn`, `system`, `fork`, `CreateProcess`, ...). An import is a
    /// structured reference to an API, not evidence that it was called.
    pub spawn_imports: BTreeSet<String>,
    /// Dynamic-code-loading API tokens found as IMPORTED symbols (`dlopen`, `dlsym`,
    /// `LoadLibrary`, `GetProcAddress`, ...). Strong, like [`Self::spawn_imports`].
    pub dlopen_imports: BTreeSet<String>,
    /// A single embedded invocation contains BOTH a spawn/exec verb AND an external
    /// runtime argument (e.g. `posix_spawn ... bun` or `system("node ...")`).
    /// This is static command evidence, not an observed process start.
    pub has_runtime_launch: bool,
    /// A single embedded invocation contains BOTH a spawn/exec verb AND a sibling
    /// script/executable argument (`system("./loader/x.js")`).
    pub has_spawn_with_sibling: bool,
    /// A runtime and a distinct payload outside any API call. The display
    /// sets also include operands bound to calls, which are not loose argv.
    pub has_loose_argv: bool,
    /// A path- or loader-qualified native addon, independent of whether its
    /// basename fit in the bounded display set.
    pub has_native_payload_path: bool,
    /// Sibling executable/script references (`_index.js`, `*.node`, `*.sh`,
    /// `*.py`), capped. GENERIC: any sibling script/executable, not a known name.
    /// A bare `.py` reference ALONE does not corroborate; it must co-occur with a
    /// spawn/runtime ([`Self::has_spawn_with_sibling`]).
    pub sibling_refs: BTreeSet<String>,
}

impl NativeFacts {
    /// Downgrade coverage and retain the precise reason without duplicate noise.
    fn mark_partial(&mut self, reason: NativePartialReason) {
        self.coverage = NativeCoverage::Partial;
        self.partial_reasons.insert(reason);
    }

    /// Whether the member exposes a direct EXECUTION ENTRY: a `PyInit_*` export, an
    /// ELF constructor, a Mach-O module-init, or a PE TLS callback / `DllMain`.
    /// A Python extension can act directly from `PyInit_*` (no separate constructor
    /// needed), so any one of these qualifies.
    pub fn has_execution_entry(&self) -> bool {
        !self.py_init_exports.is_empty()
            || self.has_elf_constructor
            || self.has_macho_mod_init
            || self.has_pe_tls_or_dllmain
    }

    /// Whether the member exhibits a DANGER CAPABILITY. Deliberately STRICT to keep
    /// ordinary CPython extensions (which embed libc symbol strings and homepage
    /// URLs and ship `.py` files beside the `.so`) from tripping a Critical: a bare
    /// `socket`/`dlopen` STRING or a benign homepage URL does NOT qualify. A danger
    /// capability is one of:
    /// * a process-spawn / dynamic-loader API used as an actual IMPORTED symbol
    ///   (`spawn_imports`/`dlopen_imports` non-empty), OR
    /// * a spawn verb with a runtime or payload in the same string, OR
    /// * a SUSPICIOUS-shaped embedded URL (IP literal / odd port / raw host).
    ///
    /// A bare network API import (`connect`/`socket`/`getaddrinfo`) is deliberately
    /// NOT a danger leg, because a great many benign extensions legitimately link the
    /// socket API; a network capability contributes only when it shows up as a
    /// runtime launch or a suspicious URL (both of which already qualify above), so
    /// network imports are not collected as their own signal.
    pub fn has_danger_capability(&self) -> bool {
        self.has_spawn_or_loader_import()
            || self.has_runtime_launch
            || self.has_spawn_with_sibling
            || self.has_suspicious_url
    }

    /// Whether a structured import references a spawn or loader API.
    pub fn has_spawn_or_loader_import(&self) -> bool {
        !self.spawn_imports.is_empty() || !self.dlopen_imports.is_empty()
    }

    /// A process API can take a runtime and a separate payload argument. The
    /// scanner classifies an argument as one or the other, never both.
    fn has_spawn_argv(&self) -> bool {
        !self.spawn_imports.is_empty() && self.has_loose_argv
    }

    /// A dynamic loader can reference a native addon, not an arbitrary script.
    fn has_loader_payload(&self) -> bool {
        !self.dlopen_imports.is_empty() && self.has_native_payload_path
    }

    /// Local corroboration, independent of any hash or ownership evidence
    /// supplied by the caller. Neither import class suffices on its own.
    pub fn has_corroboration(&self) -> bool {
        self.has_runtime_launch
            || self.has_spawn_with_sibling
            || !self.sensitive_paths.is_empty()
            || self.has_spawn_argv()
            || self.has_loader_payload()
    }
}

/// The full result of triaging one native member: the extracted facts, the
/// granular signals, the execution edges, and AT MOST ONE correlated finding.
#[derive(Debug, Clone, Default)]
pub struct NativeTriage {
    /// The deterministic extracted facts.
    pub facts: NativeFacts,
    /// Granular [`ArtifactSignal`]s (a native module is present; an execution
    /// entry; a danger capability; corroboration). Evidence for correlation.
    pub signals: Vec<ArtifactSignal>,
    /// Execution edges discovered (the native module's init triggers a sibling
    /// payload / launches a runtime).
    pub edges: Vec<ExecutionEdge>,
    /// The correlated finding, present ONLY when the full conjunction holds (a
    /// Critical [`RuleId::NativeImportExecutionChain`]).
    pub finding: Option<Finding>,
}

/// Triage one native member handed off by the A4 archive reader. NEVER panics:
/// every parse path is fallible and malformed input yields
/// [`NativeCoverage::Partial`] facts, not a panic.
///
/// `known_malicious_indicator` is `true` when the CALLER has independently matched the
/// member's SHA-256 against a known-malicious set; pass `false` when no such lookup is
/// wired (the lookups are DB-gated in B8/DB-D). `unowned` is `true` when the module's path
/// is in NO installed RECORD - a DISTINCT corroborator with its own evidence text (it is
/// not a hash match, and must not be reported as one).
pub fn triage_native(
    handoff: &NativeMemberHandoff,
    known_malicious_indicator: bool,
    unowned: bool,
) -> NativeTriage {
    let (facts, context) = extract_facts(handoff);
    correlate_native(
        facts,
        &context,
        handoff.location(),
        known_malicious_indicator,
        unowned,
    )
}

/// Retain the source of the inference until signals and edges are built. The
/// public fact sets are unordered with respect to the input: their first item
/// need not be the argument of a command we actually saw. Paths borrow bounded
/// slices of the handoff, not a second copy of the member's strings.
#[derive(Default)]
struct NativeContext<'a> {
    defined_py_init: bool,
    command: Option<(&'a str, Arguments<'a>)>,
    argv: Arguments<'a>,
    native_path: Option<&'a str>,
}

#[derive(Default, Clone, Copy)]
struct Arguments<'a> {
    runtime: Option<&'static str>,
    payload: Option<Payload<'a>>,
}

/// An oversized operand still occupies its argument slot. Its basename may
/// fit in the display set, but is not the literal target of this invocation.
#[derive(Clone, Copy)]
enum Payload<'a> {
    Literal(&'a str),
    OverLimit,
}

impl<'a> Payload<'a> {
    fn path(self) -> Option<&'a str> {
        match self {
            Self::Literal(path) => Some(path),
            Self::OverLimit => None,
        }
    }
}

/// Extract the deterministic facts from a handoff. A buffered member is parsed in
/// full (falling back to the magic classifier on any parse failure); a streaming
/// member is magic/arch + printable-string scan only.
fn extract_facts(handoff: &NativeMemberHandoff) -> (NativeFacts, NativeContext<'_>) {
    match handoff {
        NativeMemberHandoff::Buffered { bytes, .. } => extract_from_buffer(bytes),
        NativeMemberHandoff::Streaming {
            header_window,
            printable_strings,
            ..
        } => extract_from_streaming(header_window, printable_strings),
    }
}

/// Full extraction from a buffered member. Parses with `object`; on ANY parse
/// failure falls back to the magic classifier and records [`NativeCoverage::Partial`].
fn extract_from_buffer(bytes: &[u8]) -> (NativeFacts, NativeContext<'_>) {
    let mut facts = NativeFacts {
        coverage: NativeCoverage::Full,
        ..NativeFacts::default()
    };
    let mut budget = ExtractionBudget::default();

    // A fat/universal Mach-O is parsed slice by slice (it has no single object
    // view). Detect it first via the magic classifier; if it is fat, parse arches.
    let magic = classify_magic(bytes);
    if magic == NativeFormat::MachOFat {
        facts.format = Some(NativeFormat::MachOFat);
        // Parse each architecture slice as its own object, accumulating facts. If
        // the fat header itself is malformed we degrade to Partial.
        if !parse_fat_macho(bytes, &mut facts, &mut budget) {
            facts.mark_partial(NativePartialReason::FatHeaderParseFailed);
        }
        // The string scan over the WHOLE buffer still runs below regardless of slice
        // parse success (strings live in the slices but a whole-buffer scan is a safe
        // superset for the bounded capability/URL/path detection).
        let context = scan_bytes_strings(bytes, &mut facts, &mut budget);
        return (facts, context);
    }

    // Single-object parse (ELF / Mach-O / PE).
    use object::read::Object;
    match object::read::File::parse(bytes) {
        Ok(obj) => {
            facts.format = Some(object_format(&obj));
            facts.arch = architecture_label(obj.architecture());
            extract_from_object(&obj, &mut facts, &mut budget);
        }
        Err(_) => {
            // The principal parser declined: fall back to magic/arch only, Partial.
            facts.format = Some(magic);
            facts.mark_partial(NativePartialReason::ObjectParseFailed);
        }
    }

    // Bounded string scan over the whole buffer for capability / URL / path /
    // runtime / sibling evidence (a superset of symbol/import names; cheap and
    // format-independent). Runs whether or not the structured parse succeeded.
    let context = scan_bytes_strings(bytes, &mut facts, &mut budget);
    (facts, context)
}

/// Partial extraction for an above-cap streaming member: magic/arch from the
/// header window, plus the capability/URL/path/runtime/sibling scan over the
/// PRINTABLE STRINGS A4 already collected while streaming (we never buffered the
/// whole body). Always [`NativeCoverage::Partial`].
fn extract_from_streaming<'a>(
    header_window: &[u8],
    printable_strings: &'a [String],
) -> (NativeFacts, NativeContext<'a>) {
    let mut facts = NativeFacts {
        coverage: NativeCoverage::Partial,
        format: Some(classify_magic(header_window)),
        ..NativeFacts::default()
    };
    facts.mark_partial(NativePartialReason::StreamingView);
    let mut budget = ExtractionBudget::default();
    // Arch from the header window only, best-effort (parse just the prefix; a real
    // header is far under 2 MiB, so a prefix parse usually yields the architecture).
    use object::read::Object;
    if let Ok(obj) = object::read::File::parse(header_window) {
        facts.arch = architecture_label(obj.architecture());
    }
    // The streaming view never gives us symbol/import/section tables, so an
    // execution-entry can only be inferred from a `PyInit_*` STRING in the
    // printable scan (a weaker signal than an actual export, but correlation treats
    // it as Partial anyway). The capability scan runs over the collected strings.
    let context = scan_strings(
        printable_strings.iter().map(|s| s.as_str()),
        &mut facts,
        &mut budget,
    );
    (facts, context)
}

/// Map an `object` parsed file to our coarse [`NativeFormat`].
fn object_format(obj: &object::read::File) -> NativeFormat {
    match obj.format() {
        object::BinaryFormat::Elf => NativeFormat::Elf,
        object::BinaryFormat::MachO => NativeFormat::MachO,
        object::BinaryFormat::Pe | object::BinaryFormat::Coff => NativeFormat::Pe,
        _ => NativeFormat::Unknown,
    }
}

/// Retain and classify one structured import name only after its byte length has
/// passed the allocation cap.
fn record_structured_import_name(name: &str, facts: &mut NativeFacts) {
    if name.len() > caps::MAX_IMPORT_NAME_LENGTH {
        facts.mark_partial(NativePartialReason::ImportNameLengthLimit);
        return;
    }
    let lower = name.to_ascii_lowercase();
    classify_capability_import(&lower, facts);
    facts.imports.insert(lower);
}

/// Decode one structured import name without allocating attacker-sized storage.
fn record_structured_import_bytes(name: &[u8], facts: &mut NativeFacts) {
    if name.len() > caps::MAX_IMPORT_NAME_LENGTH {
        facts.mark_partial(NativePartialReason::ImportNameLengthLimit);
        return;
    }
    match std::str::from_utf8(name) {
        Ok(name) => record_structured_import_name(name, facts),
        Err(_) => facts.mark_partial(NativePartialReason::InvalidImportName),
    }
}

/// Walk a PE import table lazily. The generic [`object::read::Object::imports`]
/// API first constructs a complete `Vec<Import>` and therefore applies Tirith's
/// cap only after attacker-controlled allocation. This mirrors the same public
/// low-level parser while consuming descriptor/thunk budgets before reading or
/// allocating each name.
fn extract_pe_imports<Pe>(
    file: &object::read::pe::PeFile<'_, Pe>,
    facts: &mut NativeFacts,
    budget: &mut ExtractionBudget,
) where
    Pe: object::read::pe::ImageNtHeaders,
{
    use object::endian::LittleEndian as LE;
    use object::read::pe::ImageThunkData as _;

    let table = match file.import_table() {
        Ok(Some(table)) => table,
        Ok(None) => return,
        Err(_) => {
            facts.mark_partial(NativePartialReason::ImportTableUnreadable);
            return;
        }
    };
    let mut descriptors = match table.descriptors() {
        Ok(descriptors) => descriptors,
        Err(_) => {
            facts.mark_partial(NativePartialReason::ImportTableUnreadable);
            return;
        }
    };

    loop {
        let descriptor = match descriptors.next() {
            Ok(Some(descriptor)) => descriptor,
            Ok(None) => return,
            Err(_) => {
                facts.mark_partial(NativePartialReason::ImportTableUnreadable);
                return;
            }
        };
        if !take_budget_slot(&mut budget.import_descriptors_remaining) {
            facts.mark_partial(NativePartialReason::ImportDescriptorLimit);
            return;
        }

        let mut first_thunk = descriptor.original_first_thunk.get(LE);
        if first_thunk == 0 {
            first_thunk = descriptor.first_thunk.get(LE);
        }
        let mut thunks = match table.thunks(first_thunk) {
            Ok(thunks) => thunks,
            Err(_) => {
                facts.mark_partial(NativePartialReason::ImportTableUnreadable);
                return;
            }
        };
        loop {
            let thunk = match thunks.next::<Pe>() {
                Ok(Some(thunk)) => thunk,
                Ok(None) => break,
                Err(_) => {
                    facts.mark_partial(NativePartialReason::ImportTableUnreadable);
                    return;
                }
            };
            // Count ordinal imports too: they are attacker-controlled traversal
            // work even though they have no name to classify.
            if !take_budget_slot(&mut budget.imports_remaining) {
                facts.mark_partial(NativePartialReason::ImportTableLimit);
                return;
            }
            if thunk.is_ordinal() {
                continue;
            }
            match table.hint_name(thunk.address()) {
                Ok((_hint, name)) => record_structured_import_bytes(name, facts),
                Err(_) => facts.mark_partial(NativePartialReason::ImportTableUnreadable),
            }
        }
    }
}

/// Check the DLL entry RVA and the first TLS callback independently. A `.tls`
/// section can contain just thread-local data, and a COFF symbol named `DllMain`
/// does not establish that the loader invokes it. TLS pointers are VAs, unlike
/// the optional header's entry RVA. A null first slot terminates the array.
fn extract_pe_entries<Pe>(file: &object::read::pe::PeFile<'_, Pe>, facts: &mut NativeFacts)
where
    Pe: object::read::pe::ImageNtHeaders,
{
    use object::endian::{LittleEndian as LE, U32, U64};
    use object::pe;
    use object::pod::from_bytes;
    use object::read::pe::ImageOptionalHeader as _;

    let headers = file.nt_headers();
    let optional = headers.optional_header();
    let sections = file.section_table();
    let executable = |rva: u32| {
        rva != 0
            && rva < optional.size_of_image()
            && sections.section_containing(rva).is_some_and(|section| {
                section.characteristics.get(LE) & pe::IMAGE_SCN_MEM_EXECUTE != 0
                    && section.pe_data_at(file.data(), rva).is_some()
            })
    };
    let entry = optional.address_of_entry_point();
    if headers.file_header().characteristics.get(LE) & pe::IMAGE_FILE_DLL != 0 && entry != 0 {
        if executable(entry) {
            facts.has_pe_tls_or_dllmain = true;
        } else {
            facts.mark_partial(NativePartialReason::PeEntryUnreadable);
        }
    }

    let Some(directory) = file
        .data_directories()
        .iter()
        .nth(pe::IMAGE_DIRECTORY_ENTRY_TLS)
    else {
        return;
    };
    let (rva, size) = directory.address_range();
    if (rva, size) == (0, 0) {
        return;
    }
    if rva == 0
        || rva
            .checked_add(size)
            .is_none_or(|end| end > optional.size_of_image())
    {
        facts.mark_partial(NativePartialReason::PeEntryUnreadable);
        return;
    }
    let to_rva = |va: u64| {
        u32::try_from(va.checked_sub(optional.image_base())?)
            .ok()
            .filter(|&rva| rva < optional.size_of_image())
    };
    // Only presence is needed. Read one typed directory and at most one pointer;
    // never traverse or materialize an attacker-sized callback table.
    let first_callback = || -> Option<u64> {
        let data = directory.data(file.data(), &sections).ok()?;
        let table = if headers.is_type_64() {
            let (tls, _) = from_bytes::<pe::ImageTlsDirectory64>(data).ok()?;
            tls.address_of_call_backs.get(LE)
        } else {
            let (tls, _) = from_bytes::<pe::ImageTlsDirectory32>(data).ok()?;
            u64::from(tls.address_of_call_backs.get(LE))
        };
        if table == 0 {
            return Some(0);
        }
        let pointers = sections.pe_data_at(file.data(), to_rva(table)?)?;
        if headers.is_type_64() {
            Some(from_bytes::<U64<LE>>(pointers).ok()?.0.get(LE))
        } else {
            Some(u64::from(from_bytes::<U32<LE>>(pointers).ok()?.0.get(LE)))
        }
    };
    match first_callback() {
        Some(0) => {}
        Some(va) if to_rva(va).is_some_and(executable) => facts.has_pe_tls_or_dllmain = true,
        _ => facts.mark_partial(NativePartialReason::PeEntryUnreadable),
    }
}

/// Extract format-specific facts from a parsed single-object file: imports,
/// `PyInit_*` exports, constructor/init-section presence, and TLS/DllMain. Every
/// iteration is bounded before attacker-derived allocation.
fn extract_from_object(
    obj: &object::read::File,
    facts: &mut NativeFacts,
    budget: &mut ExtractionBudget,
) {
    use object::read::{Object, ObjectSection, ObjectSymbol};

    // Derive the format from THIS parsed object, not from `facts.format`. For a
    // fat/universal Mach-O, `facts.format` is `MachOFat` while each slice parsed
    // here is a thin Mach-O; keying the section-presence match on the slice's own
    // format is what lets a fat Mach-O whose only constructor is `__mod_init_func`
    // set `has_macho_mod_init` (otherwise the Mach-O arm never matches a fat slice).
    let format = object_format(obj);

    // PE imports live in a separate descriptor/thunk table, so walk it through the
    // bounded lazy helper. ELF and Mach-O imports are undefined symbols and are
    // folded into their already-bounded symbol loops below. Avoid Object::imports()
    // entirely: it eagerly materializes an unbounded Vec before the caller sees it.
    match obj {
        object::read::File::Pe32(file) => {
            extract_pe_entries(file, facts);
            extract_pe_imports(file, facts, budget);
        }
        object::read::File::Pe64(file) => {
            extract_pe_entries(file, facts);
            extract_pe_imports(file, facts, budget);
        }
        // A COFF object has no PE optional header to verify an initializer.
        _ if format == NativeFormat::Pe => {
            facts.mark_partial(NativePartialReason::PeEntryUnreadable)
        }
        _ => {}
    }

    // Exported symbols: collect `PyInit_*`. Bounded by MAX_SYMBOLS.
    for sym in obj.symbols() {
        if !take_budget_slot(&mut budget.symbols_remaining) {
            facts.mark_partial(NativePartialReason::SymbolTableLimit);
            break;
        }
        let Ok(name) = sym.name() else {
            facts.mark_partial(NativePartialReason::InvalidSymbolName);
            continue;
        };
        let is_import = format == NativeFormat::MachO && sym.is_undefined() && !name.is_empty();
        if is_import && !take_budget_slot(&mut budget.imports_remaining) {
            facts.mark_partial(NativePartialReason::ImportTableLimit);
            break;
        }
        if !sym.is_undefined() && (name.starts_with("PyInit_") || name.starts_with("_PyInit_")) {
            if name.len() > caps::MAX_PYINIT_NAME_LENGTH {
                facts.mark_partial(NativePartialReason::PyInitNameLengthLimit);
            } else {
                record_py_init_export(facts, name.to_string(), caps::MAX_SYMBOLS);
            }
        }
        if is_import {
            record_structured_import_name(name, facts);
        }
    }
    // Also scan dynamic symbols (ELF puts exported `PyInit_*` in `.dynsym`, and its
    // UNDEFINED dynamic symbols are the imports an ELF references). Handling them
    // in this bounded loop avoids the eager allocation performed by `obj.imports()`.
    for sym in obj.dynamic_symbols() {
        if !take_budget_slot(&mut budget.dynamic_symbols_remaining) {
            facts.mark_partial(NativePartialReason::DynamicSymbolTableLimit);
            break;
        }
        let Ok(name) = sym.name() else {
            facts.mark_partial(NativePartialReason::InvalidDynamicSymbolName);
            continue;
        };
        let is_import = format == NativeFormat::Elf && sym.is_undefined() && !name.is_empty();
        if is_import && !take_budget_slot(&mut budget.imports_remaining) {
            facts.mark_partial(NativePartialReason::ImportTableLimit);
            break;
        }
        if !sym.is_undefined() && (name.starts_with("PyInit_") || name.starts_with("_PyInit_")) {
            if name.len() > caps::MAX_PYINIT_NAME_LENGTH {
                facts.mark_partial(NativePartialReason::PyInitNameLengthLimit);
            } else {
                record_py_init_export(facts, name.to_string(), caps::MAX_SYMBOLS);
            }
        }
        // An undefined dynamic symbol references an API provided elsewhere.
        if is_import {
            record_structured_import_name(name, facts);
        }
    }

    // Section-presence checks for constructors / module-init, format-aware.
    for sec in obj.sections() {
        if !take_budget_slot(&mut budget.sections_remaining) {
            facts.mark_partial(NativePartialReason::SectionTableLimit);
            break;
        }
        let name = match sec.name() {
            Ok(name) => name,
            Err(_) => {
                facts.mark_partial(NativePartialReason::InvalidSectionName);
                continue;
            }
        };
        // A constructor/init section can only run code when it is non-empty: an
        // empty `.init_array` (which honest toolchains do emit) holds zero function
        // pointers and triggers nothing, so an empty section is not an execution
        // entry. `.init` (code, not a pointer array) is treated the same: an empty
        // section is inert. Mach-O module-init sections live in `__DATA`/
        // `__DATA_CONST` as `__mod_init_func` (and the legacy `__init_func`);
        // `object` reports the section name without the segment.
        if sec.size() == 0 {
            continue;
        }
        match format {
            NativeFormat::Elf
                if matches!(name, ".init_array" | ".ctors" | ".init" | ".preinit_array") =>
            {
                facts.has_elf_constructor = true;
            }
            NativeFormat::MachO if matches!(name, "__mod_init_func" | "__init_func") => {
                facts.has_macho_mod_init = true;
            }
            _ => {}
        }
    }

    // ELF dynamic-section `DT_INIT`/`DT_INIT_ARRAY` is also a constructor; the
    // `.init_array` section check above is the common case, so we do not additionally
    // walk the dynamic table here (kept simple; section presence is sufficient and
    // cheaper, and a stripped binary that hides `.init_array` is rare and still
    // caught by the string scan's capability evidence).

    // Raw strings are scanned once over the complete bounded member buffer by
    // `extract_from_buffer`. Re-scanning each section here duplicated attacker work
    // and reset the string-count cap per section/slice; one whole-buffer pass is a
    // strict superset and gives the cap honest per-member semantics.
}

/// Parse a fat/universal Mach-O header and each architecture slice. Returns `true`
/// if the fat header parsed (slices are best-effort); `false` if the fat header
/// itself was malformed. Bounded by [`caps::MAX_FAT_ARCHES`].
fn parse_fat_macho(bytes: &[u8], facts: &mut NativeFacts, budget: &mut ExtractionBudget) -> bool {
    use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};

    // Try 64-bit fat first, then 32-bit. (`FileKind` distinguishes them, but trying
    // both is simplest and each parse is bounded.)
    if let Ok(fat) = MachOFatFile64::parse(bytes) {
        let arches = fat.arches();
        if arches.len() > caps::MAX_FAT_ARCHES {
            facts.mark_partial(NativePartialReason::FatArchitectureLimit);
        }
        for (i, arch) in arches.iter().enumerate() {
            if i >= caps::MAX_FAT_ARCHES {
                break;
            }
            if budget.structured_exhausted() {
                facts.mark_partial(NativePartialReason::FatTraversalBudgetExhausted);
                break;
            }
            if facts.arch.is_none() {
                facts.arch = architecture_label(arch.architecture());
            }
            match arch.data(bytes) {
                Ok(slice) => match object::read::File::parse(slice) {
                    Ok(obj) => extract_from_object(&obj, facts, budget),
                    Err(_) => facts.mark_partial(NativePartialReason::FatSliceParseFailed),
                },
                Err(_) => facts.mark_partial(NativePartialReason::FatSliceUnreadable),
            }
        }
        return true;
    }
    if let Ok(fat) = MachOFatFile32::parse(bytes) {
        let arches = fat.arches();
        if arches.len() > caps::MAX_FAT_ARCHES {
            facts.mark_partial(NativePartialReason::FatArchitectureLimit);
        }
        for (i, arch) in arches.iter().enumerate() {
            if i >= caps::MAX_FAT_ARCHES {
                break;
            }
            if budget.structured_exhausted() {
                facts.mark_partial(NativePartialReason::FatTraversalBudgetExhausted);
                break;
            }
            if facts.arch.is_none() {
                facts.arch = architecture_label(arch.architecture());
            }
            match arch.data(bytes) {
                Ok(slice) => match object::read::File::parse(slice) {
                    Ok(obj) => extract_from_object(&obj, facts, budget),
                    Err(_) => facts.mark_partial(NativePartialReason::FatSliceParseFailed),
                },
                Err(_) => facts.mark_partial(NativePartialReason::FatSliceUnreadable),
            }
        }
        return true;
    }
    false
}

/// A short architecture/ABI label from `object`'s [`object::Architecture`].
fn architecture_label(arch: object::Architecture) -> Option<String> {
    use object::Architecture as A;
    let s = match arch {
        A::X86_64 | A::X86_64_X32 => "x86-64",
        A::I386 => "x86",
        A::Aarch64 | A::Aarch64_Ilp32 => "aarch64",
        A::Arm => "arm",
        A::Riscv64 => "riscv64",
        A::Riscv32 => "riscv32",
        A::PowerPc64 => "ppc64",
        A::PowerPc => "ppc",
        A::Mips64 => "mips64",
        A::Mips => "mips",
        A::S390x => "s390x",
        A::LoongArch64 => "loongarch64",
        A::Wasm32 | A::Wasm64 => "wasm",
        A::Unknown => return None,
        _ => "other",
    };
    Some(s.to_string())
}

/// The tiny hand-written magic/architecture FALLBACK classifier: recognize the
/// object format from the leading bytes ONLY. Used when the principal parser
/// declines a buffer or when only a streaming header window is available. Never
/// reads past the bytes it is given.
fn classify_magic(bytes: &[u8]) -> NativeFormat {
    match crate::content_kind::classify_native_prefix(bytes) {
        crate::content_kind::NativeMagic::Elf => NativeFormat::Elf,
        crate::content_kind::NativeMagic::MachO => NativeFormat::MachO,
        crate::content_kind::NativeMagic::MachOFat => NativeFormat::MachOFat,
        crate::content_kind::NativeMagic::Pe => NativeFormat::Pe,
        crate::content_kind::NativeMagic::Unknown => NativeFormat::Unknown,
    }
}

// ----------------------------------------------------------------------------
// String / capability scanning
// ----------------------------------------------------------------------------

/// Process-spawn API names, matched as imported symbols. Cross-platform: POSIX
/// `exec*`/`system`/`fork`/`posix_spawn` and Windows `CreateProcess`/`ShellExecute`/
/// `WinExec`. Also used as the spawn-VERB set when detecting a spawn co-located with
/// a runtime/sibling in a single string (the campaign's launch pattern).
const SPAWN_TOKENS: &[&str] = &[
    "execve",
    "execl",
    "execlp",
    "execvp",
    "execvpe",
    "posix_spawn",
    "posix_spawnp",
    "system",
    "popen",
    "fork",
    "vfork",
    "createprocessa",
    "createprocessw",
    "createprocess",
    "shellexecutea",
    "shellexecutew",
    "shellexecute",
    "winexec",
];

/// Dynamic-code-loading API names, matched as IMPORTED symbols. `dlopen`/`dlsym` on
/// POSIX, `LoadLibrary`/`GetProcAddress` on Windows. (`mprotect`/`VirtualProtect`
/// are deliberately EXCLUDED: many benign extensions legitimately use them, so they
/// are too noisy for a Critical-conjunction leg.)
const DLOPEN_TOKENS: &[&str] = &[
    "dlopen",
    "dlsym",
    "loadlibrarya",
    "loadlibraryw",
    "loadlibraryexa",
    "loadlibraryexw",
    "loadlibrary",
    "getprocaddress",
];

/// External runtime basenames. Two-character `sh` requires an explicit shell
/// path; the basename alone is too ambiguous.
const RUNTIME_TOKENS: &[&str] = &[
    "bun",
    "node",
    "nodejs",
    "deno",
    "npx",
    "bash",
    "zsh",
    "cmd.exe",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
];

/// Sensitive filesystem paths or whole path components, not symbol substrings.
const SENSITIVE_PATH_NEEDLES: &[&str] = &[
    ".aws/credentials",
    ".aws/config",
    "/.aws",
    "/.ssh",
    "id_rsa",
    "id_ed25519",
    ".ssh/authorized_keys",
    "login.keychain",
    "login.keychain-db",
    "/library/keychains",
    ".config/gcloud",
    ".docker/config.json",
    ".npmrc",
    ".netrc",
    ".gnupg",
    "/etc/shadow",
    ".kube/config",
];

/// Sibling-script/executable extensions (a reference to a file with one of these
/// extensions, GENERIC: any sibling script/payload, not a known filename).
const SIBLING_EXTENSIONS: &[&str] = &[
    ".js", ".mjs", ".cjs", ".node", ".py", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".rb", ".pl",
];

/// Scan printable runs in place. Include short runtime arguments such as `bun`
/// without charging unrelated three-byte noise against the string budget.
fn scan_bytes_strings<'a>(
    bytes: &'a [u8],
    facts: &mut NativeFacts,
    budget: &mut ExtractionBudget,
) -> NativeContext<'a> {
    let strings = bytes
        .split(|b| !(0x20..0x7f).contains(b))
        .filter(|run| {
            run.len() >= 4
                || (run.len() == 3
                    && RUNTIME_TOKENS
                        .iter()
                        .any(|name| run.eq_ignore_ascii_case(name.as_bytes())))
        })
        .filter_map(|run| std::str::from_utf8(run).ok());
    scan_strings(strings, facts, budget)
}

/// The same bounded scan handles borrowed object bytes and the streaming view.
fn scan_strings<'a, I: Iterator<Item = &'a str>>(
    strings: I,
    facts: &mut NativeFacts,
    budget: &mut ExtractionBudget,
) -> NativeContext<'a> {
    let mut context = NativeContext {
        defined_py_init: !facts.py_init_exports.is_empty(),
        ..NativeContext::default()
    };
    for s in strings {
        if !take_budget_slot(&mut budget.strings_remaining) {
            facts.mark_partial(NativePartialReason::PrintableStringCountLimit);
            break;
        }
        let s = if s.len() > caps::MAX_PRINTABLE_RUN_BYTES {
            facts.mark_partial(NativePartialReason::PrintableRunByteLimit);
            let mut end = caps::MAX_PRINTABLE_RUN_BYTES;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            &s[..end]
        } else {
            s
        };
        scan_one_string(s, facts, budget, &mut context);
    }
    facts.has_loose_argv |= context.argv.runtime.is_some() && context.argv.payload.is_some();
    context
}

/// Insert one attacker-derived string into a bounded fact set. An at-cap duplicate
/// is harmless; only a distinct (cap + 1)th value reports exhaustion.
fn insert_bounded(set: &mut BTreeSet<String>, value: String, limit: usize) -> bool {
    if set.contains(&value) {
        return true;
    }
    if set.len() >= limit {
        return false;
    }
    set.insert(value);
    true
}

fn record_sibling_reference(facts: &mut NativeFacts, reference: String, limit: usize) {
    if !insert_bounded(&mut facts.sibling_refs, reference, limit) {
        facts.mark_partial(NativePartialReason::SiblingReferenceLimit);
    }
}

fn record_embedded_url(facts: &mut NativeFacts, url: String, limit: usize) {
    if !insert_bounded(&mut facts.embedded_urls, url, limit) {
        facts.mark_partial(NativePartialReason::EmbeddedUrlLimit);
    }
}

fn record_py_init_export(facts: &mut NativeFacts, name: String, limit: usize) {
    if !insert_bounded(&mut facts.py_init_exports, name, limit) {
        facts.mark_partial(NativePartialReason::PyInitExportLimit);
    }
}

/// Collect at most `limit` characters and report whether one more character was
/// present. The single-item peek makes exact-at-cap input complete.
fn collect_chars_capped<I: Iterator<Item = char>>(mut chars: I, limit: usize) -> (String, bool) {
    let value = chars.by_ref().take(limit).collect();
    let exceeded = chars.next().is_some();
    (value, exceeded)
}

/// Classify an IMPORTED symbol name (already lowercase) into the strong capability
/// sets. An import is a strong signal because the module actually references the API
/// (unlike a `.rodata` string mention, which is libc-ubiquitous). Bounded by the
/// tiny token lists.
fn classify_capability_import(name: &str, facts: &mut NativeFacts) {
    // Accept platform decoration (`_execve`, `execve@GLIBC_2.2.5`) but not
    // another symbol that happens to contain one of the API names.
    let symbol = name
        .split('@')
        .next()
        .unwrap_or(name)
        .trim_start_matches('_');
    if SPAWN_TOKENS.contains(&symbol) {
        facts.spawn_imports.insert(symbol.to_string());
    }
    if DLOPEN_TOKENS.contains(&symbol) {
        facts.dlopen_imports.insert(symbol.to_string());
    }
}

fn scan_one_string<'a>(
    s: &'a str,
    facts: &mut NativeFacts,
    budget: &mut ExtractionBudget,
    context: &mut NativeContext<'a>,
) {
    let mut lower = s.to_ascii_lowercase();
    scan_arguments(s, &lower, facts, budget, context);

    // Embedded URL. A benign homepage/license URL does NOT count as danger; only a
    // SUSPICIOUS shape (IP literal host / non-standard port / raw-content host) sets
    // `has_suspicious_url`. The full URL is still recorded for evidence.
    // Scan ALL scheme occurrences, not just the first: a benign leading URL must not
    // mask a suspicious one later in the same string.
    // The scan runs UNCONDITIONALLY (mirroring the sibling/runtime caps) so
    // `has_suspicious_url` is still set after the storage cap is hit; only the STORAGE is
    // capped. Otherwise a crafted binary could pad 256 benign URLs early to disable the
    // suspicious-URL danger leg for every later string.
    'schemes: for scheme in ["http://", "https://", "ftp://"] {
        for (pos, _) in lower.match_indices(scheme) {
            if !take_budget_slot(&mut budget.string_token_occurrences_remaining) {
                facts.mark_partial(NativePartialReason::PrintableTokenOccurrenceLimit);
                break 'schemes;
            }
            let tail = &s[pos.min(s.len())..];
            let (url, url_truncated) = collect_chars_capped(
                tail.chars()
                    .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'' && *c != '`'),
                caps::MAX_URL_LENGTH,
            );
            if url_truncated {
                facts.mark_partial(NativePartialReason::EmbeddedUrlLengthLimit);
            }
            if url.len() >= scheme.len() {
                if is_suspicious_url(&url) {
                    facts.has_suspicious_url = true;
                }
                record_embedded_url(facts, url, caps::MAX_URLS);
            }
        }
    }

    // A printable marker can support a weaker inference, never upgrade itself
    // or an unrelated defined symbol to a proven export.
    for (pos, _) in s.match_indices("PyInit_") {
        if !take_budget_slot(&mut budget.string_token_occurrences_remaining) {
            facts.mark_partial(NativePartialReason::PrintableTokenOccurrenceLimit);
            break;
        }
        let (name, name_truncated) = collect_chars_capped(
            s[pos..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_'),
            caps::MAX_PYINIT_NAME_LENGTH,
        );
        if name_truncated {
            facts.mark_partial(NativePartialReason::PyInitNameLengthLimit);
        }
        if !context.defined_py_init
            && name.len() > "PyInit_".len()
            && !facts.imports.contains(&lower[pos..pos + name.len()])
            && !facts.imports.contains(lower.as_str())
        {
            record_py_init_export(facts, name, caps::MAX_SYMBOLS);
        }
    }

    // Match whole components on both platforms. In particular, the tail of an
    // algorithm identifier is not a filename, even if it ends in `id_ed25519`.
    if lower.contains('\\') {
        lower = lower.replace('\\', "/");
    }
    for &needle in SENSITIVE_PATH_NEEDLES {
        if lower.match_indices(needle).any(|(pos, _)| {
            let boundary = |c| c == '/' || argument_separator(c);
            (needle.starts_with('/') || lower[..pos].chars().next_back().is_none_or(boundary))
                && lower[pos + needle.len()..]
                    .chars()
                    .next()
                    .is_none_or(boundary)
        }) {
            facts.sensitive_paths.insert(needle.to_string());
        }
    }
}

/// Whether an embedded URL has a SUSPICIOUS shape: an IP-literal host, an explicit
/// non-standard port, or a raw-content host. A plain `https://docs.example/path` is
/// NOT suspicious (benign homepage/docs URLs are common in extensions). Best-effort
/// host parsing on the already-extracted URL string.
fn is_suspicious_url(url: &str) -> bool {
    // Strip the scheme and isolate the authority (host[:port]) up to the first `/`.
    let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    // Drop any userinfo.
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    // Split host and port (IPv6 in brackets is treated as a host literal -> suspicious).
    if host_port.starts_with('[') {
        return true; // IPv6 literal host
    }
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    // Non-standard explicit port (anything other than 80/443/21 for the schemes).
    if let Some(p) = port {
        if !p.is_empty() && !matches!(p, "80" | "443" | "21") {
            return true;
        }
    }
    // IPv4-literal host (all dot-separated components numeric).
    let is_ipv4 = !host.is_empty()
        && host.split('.').count() == 4
        && host
            .split('.')
            .all(|o| !o.is_empty() && o.bytes().all(|b| b.is_ascii_digit()));
    if is_ipv4 {
        return true;
    }
    // Raw-content / paste hosts often used for second-stage payloads.
    const RAW_HOSTS: &[&str] = &[
        "raw.githubusercontent.com",
        "pastebin.com",
        "paste.ee",
        "transfer.sh",
        "0x0.st",
        "ngrok.io",
        "ngrok-free.app",
    ];
    let host_l = host.to_ascii_lowercase();
    RAW_HOSTS
        .iter()
        .any(|h| host_l == *h || host_l.ends_with(&format!(".{h}")))
}

/// Keep dots and path separators inside an argument. Splitting on punctuation
/// indiscriminately turns attributes, suffixes and even a directory called
/// `node` into an independent runtime token.
fn argument_separator(c: char) -> bool {
    c.is_ascii_whitespace()
        || matches!(
            c,
            '"' | '\'' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '=' | '|' | '&'
        )
}

fn runtime_argument(arg: &str) -> Option<&'static str> {
    if arg.ends_with("/bin/sh") {
        return Some("/bin/sh");
    }
    if arg.ends_with("/system32/cmd") || arg.ends_with("\\system32\\cmd") {
        return Some("cmd.exe");
    }
    let name = arg.rsplit(['/', '\\']).next()?;
    let stem = name.strip_suffix(".exe").unwrap_or(name);
    RUNTIME_TOKENS
        .iter()
        .copied()
        .find(|&runtime| name == runtime || stem == runtime)
}

fn is_native_addon(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("node"))
}

/// Count even rejected prefix matches (`.json` for `.js`) against the existing
/// member-wide token budget. Only a complete filename suffix is evidence.
fn sibling_argument(arg: &str, facts: &mut NativeFacts, budget: &mut ExtractionBudget) -> bool {
    for (offset, _) in arg.match_indices('.') {
        let suffix = &arg[offset..];
        let Some(&ext) = SIBLING_EXTENSIONS
            .iter()
            .find(|&&ext| suffix.starts_with(ext))
        else {
            continue;
        };
        if !take_budget_slot(&mut budget.string_token_occurrences_remaining) {
            facts.mark_partial(NativePartialReason::PrintableTokenOccurrenceLimit);
            return false;
        }
        if suffix == ext {
            return true;
        }
    }
    false
}

/// Without a calling convention, preserve a multiword filename only with
/// quotes or a path-qualified first component. Do not join a program to a
/// second path, or swallow the delimiters of a call or another statement.
fn single_operand(text: &str, quoted: bool) -> bool {
    let Some((first, rest)) = text.split_once(argument_separator) else {
        return true;
    };
    if !quoted
        && (!first.contains(['/', '\\']) || text.contains(|c| c != ' ' && argument_separator(c)))
    {
        return false;
    }
    let filename = |word: &str| SIBLING_EXTENSIONS.iter().any(|&ext| word.ends_with(ext));
    (filename(text) || runtime_argument(text).is_some())
        && !filename(first)
        && runtime_argument(first).is_none()
        && !SPAWN_TOKENS.contains(&first)
        && !rest.split_ascii_whitespace().any(|word| {
            word.trim_start_matches('.').starts_with(['/', '\\'])
                || word.as_bytes().get(1) == Some(&b':')
        })
}

/// Finish the current invocation before another verb or statement can lend
/// it arguments. Only loose arguments may contribute to the split-argv inference.
#[derive(Default)]
struct Invocation<'a> {
    verb: Option<&'a str>,
    args: Arguments<'a>,
    loader_call: bool,
    /// Parenthesis depth immediately before this API call.
    enclosing_depth: usize,
    /// Number of top-level commas before a command-string operand, if any.
    command_in: Option<usize>,
}

impl<'a> Invocation<'a> {
    fn finish(
        &mut self,
        facts: &mut NativeFacts,
        context: &mut NativeContext<'a>,
        standalone: bool,
    ) {
        let verb = self.verb;
        let args = std::mem::take(&mut self.args);
        if args.payload.is_none() && (args.runtime.is_none() || (verb.is_none() && !standalone)) {
            // A sentence beginning with a runtime name is not an argv element.
            return;
        }
        if let Some(runtime) = args.runtime {
            if !facts.runtime_names.contains(runtime) {
                facts.runtime_names.insert(runtime.to_string());
            }
        }
        if let Some(verb) = verb {
            facts.has_runtime_launch |= args.runtime.is_some();
            facts.has_spawn_with_sibling |= args.payload.is_some();
            if context.command.is_none() || (args.runtime.is_some() && args.payload.is_some()) {
                context.command = Some((verb, args));
            }
        } else if args.runtime.is_some() && args.payload.is_some() {
            context.argv = args;
        } else {
            context.argv.runtime = context.argv.runtime.or(args.runtime);
            context.argv.payload = context.argv.payload.or(args.payload);
        }
    }
}

/// Classify complete arguments, preserving a command's own runtime and target
/// together. Separate strings can support an argv inference only via an actual
/// spawn import. A loader with a native path is a different relationship.
fn scan_arguments<'a>(
    s: &'a str,
    lower: &str,
    facts: &mut NativeFacts,
    budget: &mut ExtractionBudget,
    context: &mut NativeContext<'a>,
) {
    let mut invocation = Invocation::default();
    // Depth belongs to the whole string, not the most recently seen API.
    // Closing a nested loader must return to its caller, not to loose argv.
    let mut depth = 0usize;
    let mut first = true;
    let single = lower.trim_matches(argument_separator);
    let multiword = single.contains(argument_separator);
    let raw_path = multiword && single_operand(lower, false);
    let standalone = !multiword || raw_path;
    let mut cursor = 0;
    let mut command_quote_end = None;
    while cursor < lower.len() {
        let c = char::from(lower.as_bytes()[cursor]);
        let (start, end, quoted) = if raw_path {
            cursor = lower.len();
            (0, cursor, true)
        } else if matches!(c, '\'' | '"' | '`') {
            cursor += 1;
            if command_quote_end == Some(cursor - 1) {
                command_quote_end = None;
                continue;
            }
            let limit = command_quote_end.unwrap_or(lower.len());
            let Some(len) = lower[cursor..limit].find(c) else {
                invocation.loader_call = false;
                continue;
            };
            let mut end = cursor + len;
            // Only the API's command string is a line to tokenize. Its inner
            // quotes, exec argv and loader operands all delimit literal words.
            if command_quote_end.is_none()
                && ((invocation.command_in == Some(0) && depth == invocation.enclosing_depth + 1)
                    || (invocation.verb.is_none()
                        && depth == 0
                        && !single_operand(&lower[cursor..end], true)))
            {
                while lower[..end].ends_with('\\') {
                    let Some(next) = lower[end + 1..].find(c) else {
                        break;
                    };
                    end += next + 1;
                }
                command_quote_end = Some(end);
                continue;
            }
            let start = cursor;
            cursor = end + 1;
            if command_quote_end.is_some()
                && lower[..start - 1].ends_with('\\')
                && lower[start..end].ends_with('\\')
            {
                end -= 1;
            }
            (start, end, true)
        } else if argument_separator(c) {
            let in_command = command_quote_end.is_some();
            if matches!(c, ';' | '|' | '&') && (in_command || depth == 0) {
                invocation.finish(facts, context, standalone);
                if !in_command {
                    invocation = Invocation::default();
                }
            } else if !in_command {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth = depth.saturating_sub(1);
                        if depth <= invocation.enclosing_depth {
                            invocation.finish(facts, context, standalone);
                            invocation = Invocation::default();
                        }
                    }
                    ',' if depth == invocation.enclosing_depth + 1 => {
                        invocation.command_in =
                            invocation.command_in.and_then(|n| n.checked_sub(1));
                        invocation.loader_call = false;
                    }
                    _ if !c.is_ascii_whitespace() => invocation.loader_call = false,
                    _ => {}
                }
            }
            cursor += 1;
            continue;
        } else {
            let start = cursor;
            cursor += lower[cursor..]
                .find(argument_separator)
                .unwrap_or(lower.len() - cursor);
            (start, cursor, false)
        };
        let arg = &lower[start..end];
        let original = &s[start..end];
        let loader_argument = std::mem::take(&mut invocation.loader_call) && quoted;
        let is_first = first;
        first = false;
        let call = !quoted && lower[end..].trim_ascii_start().starts_with('(');
        // Plain English "system" and "fork" require call syntax, not prose.
        let spawn = !quoted
            && SPAWN_TOKENS.contains(&arg)
            && (call || (depth == 0 && !matches!(arg, "system" | "fork")));
        let loader = call && DLOPEN_TOKENS.contains(&arg);
        if spawn || loader {
            if invocation.verb.is_none() || depth == 0 {
                invocation.finish(facts, context, standalone);
                invocation = Invocation {
                    enclosing_depth: depth,
                    verb: spawn.then_some(original),
                    command_in: match arg {
                        "system" | "popen" | "winexec" => Some(0),
                        "createprocess" | "createprocessa" | "createprocessw" => Some(1),
                        "shellexecute" | "shellexecutea" | "shellexecutew" => Some(3),
                        _ => None,
                    },
                    ..Invocation::default()
                };
            }
            invocation.loader_call = loader;
            continue;
        }
        if arg.contains("://") {
            continue;
        }
        // Only direct arguments belong to the spawn. Loader and nested call
        // operands remain visible as file references, never as loose argv.
        let spawn = invocation.verb.is_some() && depth <= invocation.enclosing_depth + 1;
        let loose = invocation.verb.is_none() && depth == 0;
        let args = &mut invocation.args;
        if spawn || (loose && is_first) {
            if let Some(runtime) = runtime_argument(arg) {
                args.runtime.get_or_insert(runtime);
                continue;
            }
        }
        if !sibling_argument(arg, facts, budget) {
            continue;
        }
        let name = original.rsplit(['/', '\\']).next().unwrap_or(original);
        let path = name.len() != original.len();
        let native = is_native_addon(name);
        // A bare dotted property is not a native module path. A separator
        // or a quoted loader argument supplies the missing filename context.
        if (name.starts_with('.') && !name[1..].contains('.'))
            || (native && !path && !loader_argument)
            || (!path && !spawn && !loader_argument && args.runtime.is_none() && arg != single)
        {
            continue;
        }
        facts.has_native_payload_path |= native;
        if name.len() <= caps::MAX_SIBLING_REF_LENGTH {
            record_sibling_reference(facts, name.to_string(), caps::MAX_SIBLING_REFS);
        }
        let target = if original.len() <= caps::MAX_SIBLING_REF_LENGTH {
            if native {
                context.native_path.get_or_insert(original);
            }
            Payload::Literal(original)
        } else {
            facts.mark_partial(NativePartialReason::SiblingReferenceLengthLimit);
            Payload::OverLimit
        };
        if spawn || loose {
            args.payload.get_or_insert(target);
        }
    }

    invocation.finish(facts, context, standalone);
}

// ----------------------------------------------------------------------------
// Correlation
// ----------------------------------------------------------------------------

/// Correlate native facts into signals, edges, and AT MOST ONE finding.
///
/// A native module's mere presence yields at most an informational
/// [`ArtifactSignalKind::NativeExecutionEntry`]/etc signal; the Critical
/// [`RuleId::NativeImportExecutionChain`] fires ONLY on the full conjunction:
/// execution_entry AND danger_capability AND corroboration. `known_malicious`
/// satisfies the corroboration leg directly (the fourth corroborator).
fn correlate_native(
    facts: NativeFacts,
    context: &NativeContext<'_>,
    location: &SubjectLocation,
    known_malicious: bool,
    unowned: bool,
) -> NativeTriage {
    let mut signals: Vec<ArtifactSignal> = Vec::new();
    let mut edges: Vec<ExecutionEdge> = Vec::new();

    let has_entry = facts.has_execution_entry();
    let has_capability = facts.has_danger_capability();
    let has_corroboration = facts.has_corroboration() || known_malicious || unowned;
    let structured_entry = context.defined_py_init
        || facts.has_elf_constructor
        || facts.has_macho_mod_init
        || facts.has_pe_tls_or_dllmain;

    // Execution-entry signal (PyInit_* / constructor / mod-init / TLS-DllMain).
    // A string alone is weaker than an entry recovered from an object table.
    if has_entry {
        signals.push(ArtifactSignal {
            kind: ArtifactSignalKind::NativeExecutionEntry,
            location: location.clone(),
            evidence: execution_entry_evidence(&facts, context.defined_py_init),
            confidence: if structured_entry {
                EdgeConfidence::High
            } else {
                EdgeConfidence::Medium
            },
        });
    } else {
        let fmt_label = facts.format.map(|f| f.label()).unwrap_or("unknown");
        let coverage_suffix = if facts.coverage == NativeCoverage::Partial {
            format!(", partial triage: {}", partial_reason_summary(&facts))
        } else {
            String::new()
        };
        signals.push(ArtifactSignal {
            kind: ArtifactSignalKind::NativeExecutionEntry,
            location: location.clone(),
            evidence: format!(
                "native module present, no execution entry identified ({}{}{})",
                fmt_label,
                facts
                    .arch
                    .as_deref()
                    .map(|a| format!(", {a}"))
                    .unwrap_or_default(),
                coverage_suffix,
            ),
            // Presence alone is Low: it becomes meaningful only in the conjunction.
            confidence: EdgeConfidence::Low,
        });
    }

    // Danger-capability signal.
    if has_capability {
        signals.push(ArtifactSignal {
            kind: ArtifactSignalKind::NativeDangerCapability,
            location: location.clone(),
            evidence: danger_capability_evidence(&facts),
            confidence: EdgeConfidence::Medium,
        });
    }

    let mut finding = None;
    if has_corroboration {
        let evidence = corroboration_evidence(&facts, context, known_malicious, unowned);
        if has_entry && has_capability {
            // Hash, ownership and sensitive-path evidence cannot identify a
            // payload. Only point outside the member for a supported target.
            let target = if let Some((_, command)) = context.command {
                command.payload.and_then(Payload::path)
            } else if facts.has_spawn_argv() {
                context.argv.payload.and_then(Payload::path)
            } else if facts.has_loader_payload() {
                context.native_path
            } else {
                None
            };
            edges.push(ExecutionEdge {
                from: location.clone(),
                trigger: ExecutionTrigger::NativeModuleInit,
                to: target
                    .map(|path| SubjectLocation::from_path(path.to_owned()))
                    .unwrap_or_else(|| location.clone()),
                mechanism: format!("possible native initialization chain (static): {evidence}"),
                confidence: if structured_entry
                    && facts.coverage == NativeCoverage::Full
                    && context.command.is_some()
                {
                    EdgeConfidence::High
                } else {
                    EdgeConfidence::Medium
                },
            });
        }
        signals.push(ArtifactSignal {
            kind: ArtifactSignalKind::NativeCorroboration,
            location: location.clone(),
            evidence,
            confidence: EdgeConfidence::Medium,
        });
        if has_entry && has_capability {
            finding = Some(build_finding(location, &signals));
        }
    }

    NativeTriage {
        facts,
        signals,
        edges,
        finding,
    }
}

/// Evidence text for the execution-entry signal.
fn execution_entry_evidence(facts: &NativeFacts, defined_py_init: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !facts.py_init_exports.is_empty() {
        let source = if defined_py_init {
            "defined Python init symbol(s)"
        } else {
            "possible Python init (printable string only)"
        };
        parts.push(format!("{source}: {}", joined(&facts.py_init_exports, 4)));
    }
    if facts.has_elf_constructor {
        parts.push("ELF constructor (.init_array/.ctors)".to_string());
    }
    if facts.has_macho_mod_init {
        parts.push("Mach-O __mod_init_func".to_string());
    }
    if facts.has_pe_tls_or_dllmain {
        parts.push("PE TLS callback or DLL entry point".to_string());
    }
    if facts.coverage == NativeCoverage::Partial {
        parts.push(format!(
            "triage was PARTIAL ({})",
            partial_reason_summary(facts)
        ));
    }
    format!("native execution entry evidence: {}", parts.join("; "))
}

/// Evidence text for the danger-capability signal.
fn danger_capability_evidence(facts: &NativeFacts) -> String {
    let mut parts: Vec<String> = Vec::new();
    if facts.has_runtime_launch || facts.has_spawn_with_sibling {
        parts.push("embedded command with a spawn verb".to_string());
    }
    if !facts.spawn_imports.is_empty() {
        parts.push(format!(
            "process-spawn import(s) ({})",
            joined(&facts.spawn_imports, 4)
        ));
    }
    if !facts.dlopen_imports.is_empty() {
        parts.push(format!(
            "dynamic-loader import(s) ({})",
            joined(&facts.dlopen_imports, 4)
        ));
    }
    if facts.has_suspicious_url {
        parts.push(format!(
            "suspicious embedded URL ({})",
            joined(&facts.embedded_urls, 2)
        ));
    }
    format!("native danger capability: {}", parts.join("; "))
}

/// Report the static relationship, not an observed execution. In particular,
/// a loader path, a spawn command and split arguments have distinct provenance.
fn corroboration_evidence(
    facts: &NativeFacts,
    context: &NativeContext<'_>,
    known_malicious: bool,
    unowned: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if known_malicious {
        parts.push("known malicious indicator (hash match)".to_string());
    }
    // The unowned-module corroborator is NOT a hash match: its evidence must say so, or a
    // responder would search for a threat-DB hash lookup that never happened.
    if unowned {
        parts.push("native module not listed in any installed RECORD".to_string());
    }
    if let Some((verb, command)) = context.command {
        if let Some(runtime) = command.runtime {
            parts.push(format!("'{verb}' with runtime argument '{runtime}'"));
        }
        if let Some(payload) = command.payload {
            parts.push(match payload {
                Payload::Literal(path) => format!("'{verb}' with payload argument '{path}'"),
                Payload::OverLimit => format!("'{verb}' with an over-limit payload argument"),
            });
        }
    } else if facts.has_spawn_argv() {
        if let (Some(runtime), Some(payload)) = (context.argv.runtime, context.argv.payload) {
            parts.push(match payload {
                Payload::Literal(path) => format!(
                    "spawn import with possible argv: runtime '{runtime}', payload '{path}'"
                ),
                Payload::OverLimit => format!(
                    "spawn import with possible argv: runtime '{runtime}', over-limit payload"
                ),
            });
        }
    }
    if facts.has_loader_payload() {
        if let Some(path) = context.native_path {
            parts.push(format!("loader import with native payload path '{path}'"));
        } else {
            parts.push("loader import with an over-limit native payload path".to_string());
        }
    }
    if !facts.sensitive_paths.is_empty() {
        parts.push(format!(
            "sensitive path ({})",
            joined(&facts.sensitive_paths, 4)
        ));
    }
    format!("native chain corroboration: {}", parts.join("; "))
}

/// Reuse the per-member signals so the finding cannot make stronger claims
/// than the observations exposed to inspection consumers.
fn build_finding(location: &SubjectLocation, signals: &[ArtifactSignal]) -> Finding {
    let mut evidence = Vec::with_capacity(signals.len() + 1);
    evidence.push(Evidence::Text {
        detail: format!("native member: {location}"),
    });
    evidence.extend(signals.iter().map(|signal| Evidence::Text {
        detail: signal.evidence.clone(),
    }));

    Finding {
        rule_id: RuleId::NativeImportExecutionChain,
        severity: Severity::Critical,
        title: "Possible native module import-execution chain".to_string(),
        description: "Static inspection found an initialization entry or marker, a dangerous \
             capability and corroborating evidence in the same native module. This suggests \
             a risk when the module is loaded, not proof of execution. Review the evidence \
             and verify the module's origin before installing or importing it."
            .to_string(),
        evidence,
        human_view: None,
        agent_view: None,
        mitre_id: Some("T1129".to_string()),
        custom_rule_id: None,
    }
}

/// Render every retained partial-coverage reason for responder-facing evidence.
/// Manually constructed/default facts may have no reason; keep that state explicit
/// instead of inventing a parser failure.
fn partial_reason_summary(facts: &NativeFacts) -> String {
    if facts.partial_reasons.is_empty() {
        return "unspecified_incomplete_analysis".to_string();
    }
    facts
        .partial_reasons
        .iter()
        .map(|reason| reason.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Join up to `n` items of a set with `, `, appending `…` if truncated.
fn joined(set: &BTreeSet<String>, n: usize) -> String {
    let mut out: Vec<&str> = set.iter().take(n).map(|s| s.as_str()).collect();
    if set.len() > n {
        out.push("…");
    }
    out.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::archive::NativeMemberHandoff;

    /// Build a buffered handoff over `bytes` at a synthetic member location.
    fn buffered(bytes: Vec<u8>) -> NativeMemberHandoff {
        let sha256 = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&bytes))
        };
        NativeMemberHandoff::Buffered {
            location: SubjectLocation::member(
                "demo-1.0-cp311-cp311-linux_x86_64.whl",
                "demo/_core.so",
            ),
            bytes,
            sha256,
        }
    }

    /// Scan one standalone test string under a fresh member budget. Tests that
    /// exercise cross-string exhaustion use `scan_strings` directly with a shared
    /// budget instead.
    fn scan_test_string(s: &str, facts: &mut NativeFacts) {
        scan_strings(std::iter::once(s), facts, &mut ExtractionBudget::default());
    }

    // ------------------------------------------------------------------
    // Minimal ELF64 builder (hand-rolled so the tests pull NO write-side
    // dependency; `object`'s read parser accepts these and our extraction sees the
    // PyInit_* dynamic symbol, the .init_array constructor section, and the planted
    // .rodata capability strings).
    // ------------------------------------------------------------------

    /// A minimal ELF64 little-endian shared object (`ET_DYN`, `EM_X86_64`) with:
    /// a `.dynstr`/`.dynsym` exporting each name in `exports`; an `.init_array`
    /// section IFF `with_init_array`; and a `.rodata` holding `rodata` verbatim
    /// (where the capability strings live). Section-header driven (no program
    /// headers needed for `object`'s section/symbol reads).
    fn build_elf(exports: &[&str], with_init_array: bool, rodata: &[u8]) -> Vec<u8> {
        let symbols = exports.iter().map(|name| (*name, true)).collect::<Vec<_>>();
        build_elf_symbols(&symbols, with_init_array, rodata)
    }

    /// Variant of [`build_elf`] whose symbols can be defined exports (`true`) or
    /// undefined imports (`false`).
    fn build_elf_symbols(
        symbols: &[(&str, bool)],
        with_init_array: bool,
        rodata: &[u8],
    ) -> Vec<u8> {
        // ---- .dynstr: a NUL byte, then each symbol name NUL-terminated ----
        let mut dynstr: Vec<u8> = vec![0];
        let mut name_offsets: Vec<u32> = Vec::new();
        for (name, _) in symbols {
            name_offsets.push(dynstr.len() as u32);
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
        }

        // ---- .dynsym: a null symbol, then one GLOBAL FUNC per symbol ----
        // Elf64_Sym = { st_name u32, st_info u8, st_other u8, st_shndx u16,
        //               st_value u64, st_size u64 } = 24 bytes.
        let mut dynsym: Vec<u8> = vec![0u8; 24]; // index 0: null symbol
        for ((_, defined), off) in symbols.iter().zip(&name_offsets) {
            let mut sym = Vec::new();
            sym.extend_from_slice(&off.to_le_bytes()); // st_name
            sym.push(0x12); // st_info: STB_GLOBAL<<4 | STT_FUNC (1) = 0x12
            sym.push(0); // st_other
            let section = if *defined { 1u16 } else { 0u16 };
            sym.extend_from_slice(&section.to_le_bytes()); // SHN_UNDEF or a defined section
            let value = if *defined { 0x1000u64 } else { 0u64 };
            sym.extend_from_slice(&value.to_le_bytes()); // st_value
            sym.extend_from_slice(&0u64.to_le_bytes()); // st_size
            dynsym.extend_from_slice(&sym);
        }

        // ---- .init_array (8 bytes of a single relative pointer slot) ----
        let init_array: Vec<u8> = if with_init_array {
            0x1234u64.to_le_bytes().to_vec()
        } else {
            Vec::new()
        };

        // ---- .shstrtab: section-name string table ----
        // Order of sections (and their name offsets) is fixed below.
        let mut shstrtab: Vec<u8> = vec![0];
        let sh_name = |s: &str, tab: &mut Vec<u8>| -> u32 {
            let off = tab.len() as u32;
            tab.extend_from_slice(s.as_bytes());
            tab.push(0);
            off
        };
        let n_dynsym = sh_name(".dynsym", &mut shstrtab);
        let n_dynstr = sh_name(".dynstr", &mut shstrtab);
        let n_init = sh_name(".init_array", &mut shstrtab);
        let n_rodata = sh_name(".rodata", &mut shstrtab);
        let n_shstrtab = sh_name(".shstrtab", &mut shstrtab);

        // ---- Lay out section DATA after the 64-byte ELF header ----
        // Sections: [0]=NULL, [1]=.dynsym, [2]=.dynstr, [3]=.init_array (opt),
        //           [4]=.rodata, [5]=.shstrtab. We always emit .rodata + .shstrtab;
        //           .init_array is conditional but we keep a fixed index scheme by
        //           always reserving it (empty when absent) for simpler offsets.
        let ehsize = 64u64;
        let mut cursor = ehsize;
        let off_dynsym = cursor;
        cursor += dynsym.len() as u64;
        let off_dynstr = cursor;
        cursor += dynstr.len() as u64;
        let off_init = cursor;
        cursor += init_array.len() as u64;
        let off_rodata = cursor;
        cursor += rodata.len() as u64;
        let off_shstrtab = cursor;
        cursor += shstrtab.len() as u64;
        // Section header table starts here (align to 8).
        let shoff = (cursor + 7) & !7;

        // Number of sections: NULL + dynsym + dynstr + rodata + shstrtab (+ init).
        let mut sections: Vec<[u64; 8]> = Vec::new();
        // Each entry: [name, type, flags, addr, offset, size, link, entsize-or-info].
        // We pack into a helper-friendly tuple and serialize precisely below.
        // SHT_NULL
        sections.push([0, 0, 0, 0, 0, 0, 0, 0]);
        // .dynsym (SHT_DYNSYM = 11). link = index of .dynstr; info = first non-local
        // symbol index (1). entsize = 24.
        let dynstr_index_placeholder = 2u64;
        sections.push([
            n_dynsym as u64,
            11,
            0,
            0,
            off_dynsym,
            dynsym.len() as u64,
            dynstr_index_placeholder,
            24,
        ]);
        // .dynstr (SHT_STRTAB = 3).
        sections.push([
            n_dynstr as u64,
            3,
            0,
            0,
            off_dynstr,
            dynstr.len() as u64,
            0,
            0,
        ]);
        // .init_array (SHT_INIT_ARRAY = 14). Always present as a section; size 0
        // when the constructor is absent.
        sections.push([
            n_init as u64,
            14,
            0,
            0,
            off_init,
            init_array.len() as u64,
            0,
            8,
        ]);
        // .rodata (SHT_PROGBITS = 1).
        sections.push([
            n_rodata as u64,
            1,
            0,
            0,
            off_rodata,
            rodata.len() as u64,
            0,
            0,
        ]);
        // .shstrtab (SHT_STRTAB = 3).
        sections.push([
            n_shstrtab as u64,
            3,
            0,
            0,
            off_shstrtab,
            shstrtab.len() as u64,
            0,
            0,
        ]);
        let shstrndx = (sections.len() - 1) as u16;
        let shnum = sections.len() as u16;

        // ---- Assemble the file ----
        let mut buf: Vec<u8> = Vec::new();
        // e_ident
        buf.extend_from_slice(b"\x7fELF");
        buf.push(2); // EI_CLASS = ELFCLASS64
        buf.push(1); // EI_DATA = ELFDATA2LSB
        buf.push(1); // EI_VERSION
        buf.push(0); // EI_OSABI
        buf.extend_from_slice(&[0u8; 8]); // EI_ABIVERSION + padding
        buf.extend_from_slice(&3u16.to_le_bytes()); // e_type = ET_DYN
        buf.extend_from_slice(&0x3eu16.to_le_bytes()); // e_machine = EM_X86_64
        buf.extend_from_slice(&1u32.to_le_bytes()); // e_version
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        buf.extend_from_slice(&0u64.to_le_bytes()); // e_phoff (none)
        buf.extend_from_slice(&shoff.to_le_bytes()); // e_shoff
        buf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        buf.extend_from_slice(&(ehsize as u16).to_le_bytes()); // e_ehsize
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_phentsize
        buf.extend_from_slice(&0u16.to_le_bytes()); // e_phnum
        buf.extend_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf.extend_from_slice(&shnum.to_le_bytes()); // e_shnum
        buf.extend_from_slice(&shstrndx.to_le_bytes()); // e_shstrndx

        // Section data (in the order their offsets were assigned).
        debug_assert_eq!(buf.len() as u64, ehsize);
        buf.extend_from_slice(&dynsym);
        buf.extend_from_slice(&dynstr);
        buf.extend_from_slice(&init_array);
        buf.extend_from_slice(rodata);
        buf.extend_from_slice(&shstrtab);
        // Pad to shoff.
        while (buf.len() as u64) < shoff {
            buf.push(0);
        }
        // Section header table.
        for s in &sections {
            buf.extend_from_slice(&(s[0] as u32).to_le_bytes()); // sh_name
            buf.extend_from_slice(&(s[1] as u32).to_le_bytes()); // sh_type
            buf.extend_from_slice(&s[2].to_le_bytes()); // sh_flags
            buf.extend_from_slice(&s[3].to_le_bytes()); // sh_addr
            buf.extend_from_slice(&s[4].to_le_bytes()); // sh_offset
            buf.extend_from_slice(&s[5].to_le_bytes()); // sh_size
            buf.extend_from_slice(&(s[6] as u32).to_le_bytes()); // sh_link
            buf.extend_from_slice(&(s[7] as u32).to_le_bytes()); // sh_info (we reuse)
            buf.extend_from_slice(&8u64.to_le_bytes()); // sh_addralign
            buf.extend_from_slice(&s[7].to_le_bytes()); // sh_entsize
        }
        buf
    }

    // ------------------------------------------------------------------
    // Minimal thin Mach-O 64 + fat/universal wrapper builders (hand-rolled,
    // no write-side dependency). `object`'s read parser accepts these and our
    // extraction sees the `__DATA,__mod_init_func` module-init section.
    // ------------------------------------------------------------------

    /// Data-only `MH_DYLIB` with an optional init slot and, independently,
    /// an optional undefined symbol. No `PyInit_*` or executable section.
    fn build_macho_mod_init(with_init: bool, import: Option<&str>) -> Vec<u8> {
        const MH_MAGIC_64: u32 = 0xFEED_FACF;
        const CPU_TYPE_X86_64: u32 = 0x0100_0007;
        const CPU_SUBTYPE_X86_64_ALL: u32 = 0x0000_0003;
        const MH_DYLIB: u32 = 0x6; // filetype
        const LC_SEGMENT_64: u32 = 0x19;

        let slot = 0x1234u64.to_le_bytes();
        let initdata = if with_init { slot.as_slice() } else { &[] };
        let header_size = 32u32;
        let seg_cmd_size = 72u32; // segment_command_64 sans sections
        let sect_size = 80u32; // one section_64
        let segment = seg_cmd_size + sect_size;
        let sizeofcmds = segment + if import.is_some() { 24 } else { 0 };
        // The section data lives immediately after the load commands.
        let data_off = header_size + sizeofcmds;

        let mut buf: Vec<u8> = Vec::new();
        // ---- mach_header_64 ----
        buf.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf.extend_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
        buf.extend_from_slice(&CPU_SUBTYPE_X86_64_ALL.to_le_bytes());
        buf.extend_from_slice(&MH_DYLIB.to_le_bytes());
        buf.extend_from_slice(&(1 + u32::from(import.is_some())).to_le_bytes()); // ncmds
        buf.extend_from_slice(&sizeofcmds.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // flags
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

        // ---- LC_SEGMENT_64 ("__DATA") ----
        buf.extend_from_slice(&LC_SEGMENT_64.to_le_bytes()); // cmd
        buf.extend_from_slice(&segment.to_le_bytes()); // cmdsize (seg + its sections)
        let mut segname = [0u8; 16];
        segname[.."__DATA".len()].copy_from_slice(b"__DATA");
        buf.extend_from_slice(&segname);
        buf.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
        buf.extend_from_slice(&(initdata.len() as u64).to_le_bytes()); // vmsize
        buf.extend_from_slice(&(data_off as u64).to_le_bytes()); // fileoff
        buf.extend_from_slice(&(initdata.len() as u64).to_le_bytes()); // filesize
        buf.extend_from_slice(&7u32.to_le_bytes()); // maxprot (rwx)
        buf.extend_from_slice(&3u32.to_le_bytes()); // initprot (rw)
        buf.extend_from_slice(&1u32.to_le_bytes()); // nsects
        buf.extend_from_slice(&0u32.to_le_bytes()); // flags

        // ---- section_64 ("__mod_init_func" in "__DATA") ----
        let mut sectname = [0u8; 16];
        sectname[.."__mod_init_func".len()].copy_from_slice(b"__mod_init_func");
        buf.extend_from_slice(&sectname);
        buf.extend_from_slice(&segname); // segname (same 16-byte field)
        buf.extend_from_slice(&0u64.to_le_bytes()); // addr
        buf.extend_from_slice(&(initdata.len() as u64).to_le_bytes()); // size
        buf.extend_from_slice(&data_off.to_le_bytes()); // offset (file)
        buf.extend_from_slice(&3u32.to_le_bytes()); // align (2^3)
        buf.extend_from_slice(&0u32.to_le_bytes()); // reloff
        buf.extend_from_slice(&0u32.to_le_bytes()); // nreloc
                                                    // S_MOD_INIT_FUNC_POINTERS = 0x9 (section type/attributes flags).
        buf.extend_from_slice(&0x9u32.to_le_bytes()); // flags
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved3

        if let Some(name) = import {
            let symoff = data_off + initdata.len() as u32;
            // LC_SYMTAB: one nlist_64, then a NUL-prefixed string table.
            for field in [2, 24, symoff, 1, symoff + 16, name.len() as u32 + 2] {
                buf.extend_from_slice(&field.to_le_bytes());
            }
        }
        debug_assert_eq!(buf.len() as u32, data_off);
        buf.extend_from_slice(initdata);
        if let Some(name) = import {
            buf.extend_from_slice(&1u32.to_le_bytes()); // n_strx
            buf.push(1); // N_EXT | N_UNDF
            buf.extend_from_slice(&[0; 12]); // remaining fields + initial NUL
            buf.extend_from_slice(name.as_bytes());
            buf.push(0);
        }
        buf
    }

    /// Wrap `slices` into a big-endian fat/universal Mach-O (`FAT_MAGIC`,
    /// `0xCAFEBABE`). The 8-byte fat header is followed by one `fat_arch` (20 bytes
    /// each) per slice, then each slice's bytes at its declared offset (page-aligned).
    fn build_fat_macho(slices: &[Vec<u8>]) -> Vec<u8> {
        const FAT_MAGIC: u32 = 0xCAFE_BABE;
        const CPU_TYPE_X86_64: u32 = 0x0100_0007;
        const CPU_TYPE_ARM64: u32 = 0x0100_000C;
        const CPU_SUBTYPE_ALL: u32 = 0x0000_0003;
        let align: u32 = 0x4000; // 16 KiB, 2^14

        let header_len = 8u32 + 20u32 * slices.len() as u32;
        // Lay out each slice at a page-aligned offset after the header.
        let mut offsets: Vec<u32> = Vec::new();
        let mut cursor = (header_len + align - 1) & !(align - 1);
        for s in slices {
            offsets.push(cursor);
            cursor = (cursor + s.len() as u32 + align - 1) & !(align - 1);
        }
        let total = cursor as usize;

        let mut buf: Vec<u8> = Vec::with_capacity(total);
        // ---- fat_header (BIG-ENDIAN) ----
        buf.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        buf.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        // ---- fat_arch[] (BIG-ENDIAN) ----
        let cputypes = [CPU_TYPE_X86_64, CPU_TYPE_ARM64];
        for (i, s) in slices.iter().enumerate() {
            buf.extend_from_slice(&cputypes[i % cputypes.len()].to_be_bytes()); // cputype
            buf.extend_from_slice(&CPU_SUBTYPE_ALL.to_be_bytes()); // cpusubtype
            buf.extend_from_slice(&offsets[i].to_be_bytes()); // offset
            buf.extend_from_slice(&(s.len() as u32).to_be_bytes()); // size
            buf.extend_from_slice(&14u32.to_be_bytes()); // align (2^14)
        }
        // ---- slice payloads at their offsets ----
        buf.resize(total, 0);
        for (i, s) in slices.iter().enumerate() {
            let off = offsets[i] as usize;
            buf[off..off + s.len()].copy_from_slice(s);
        }
        buf
    }

    // ------------------------------------------------------------------
    // Extraction tests
    // ------------------------------------------------------------------

    #[test]
    fn elf_parses_and_extracts_pyinit_and_constructor() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let elf = build_elf(&["PyInit__core"], true, b"just some benign rodata\0");
        let (facts, _) = extract_from_buffer(&elf);
        assert_eq!(
            facts.format,
            Some(NativeFormat::Elf),
            "ELF magic recognized"
        );
        assert_eq!(
            facts.coverage,
            NativeCoverage::Full,
            "in-cap ELF parses fully"
        );
        assert_eq!(facts.arch.as_deref(), Some("x86-64"));
        assert!(
            facts.py_init_exports.iter().any(|s| s == "PyInit__core"),
            "PyInit_ export extracted from .dynsym, got {:?}",
            facts.py_init_exports
        );
        assert!(
            facts.has_elf_constructor,
            ".init_array constructor detected"
        );
        assert!(facts.has_execution_entry());
    }

    #[test]
    fn elf_import_cap_is_applied_before_name_allocation() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let names = (0..=caps::MAX_IMPORTS)
            .map(|index| format!("import_{index}"))
            .collect::<Vec<_>>();
        let symbols = names
            .iter()
            .map(|name| (name.as_str(), false))
            .collect::<Vec<_>>();
        let elf = build_elf_symbols(&symbols, false, b"benign\0");
        let (facts, _) = extract_from_buffer(&elf);

        assert_eq!(facts.imports.len(), caps::MAX_IMPORTS);
        assert_eq!(facts.coverage, NativeCoverage::Partial);
        assert!(facts
            .partial_reasons
            .contains(&NativePartialReason::ImportTableLimit));
    }

    #[test]
    fn structured_import_and_pyinit_names_are_bounded_before_copy() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let oversized_import = "i".repeat(caps::MAX_IMPORT_NAME_LENGTH + 1);
        let oversized_pyinit = format!(
            "PyInit_{}",
            "p".repeat(caps::MAX_PYINIT_NAME_LENGTH + 1 - "PyInit_".len())
        );
        let symbols = [
            (oversized_import.as_str(), false),
            (oversized_pyinit.as_str(), true),
        ];
        let elf = build_elf_symbols(&symbols, false, b"benign\0");
        let (facts, _) = extract_from_buffer(&elf);

        assert!(facts.imports.is_empty());
        assert!(facts
            .py_init_exports
            .iter()
            .all(|name| name.len() <= caps::MAX_PYINIT_NAME_LENGTH));
        assert!(!facts.py_init_exports.contains(&oversized_pyinit));
        assert_eq!(facts.coverage, NativeCoverage::Partial);
        assert!(facts
            .partial_reasons
            .contains(&NativePartialReason::ImportNameLengthLimit));
        assert!(facts
            .partial_reasons
            .contains(&NativePartialReason::PyInitNameLengthLimit));
    }

    #[test]
    fn elf_without_init_array_has_no_constructor() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let elf = build_elf(&["PyInit__core"], false, b"\0");
        let (facts, _) = extract_from_buffer(&elf);
        // .init_array section present but EMPTY -> not a constructor.
        assert!(
            !facts.has_elf_constructor,
            "an empty .init_array must not count as a constructor"
        );
        // PyInit alone is still an execution entry.
        assert!(facts.has_execution_entry());
    }

    #[test]
    fn elf_rodata_capability_strings_are_extracted() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // The campaign pattern as it appears on disk: a SINGLE argv/command string
        // co-locating the spawn verb, the runtime, and the sibling payload
        // (`system("bun run ./payload/_index.js")`), plus a separate credential path
        // and a suspicious (IP-literal) URL. The co-occurrence is what makes the
        // danger/corroboration legs fire; bare separate tokens would not.
        let rodata = b"system(\"bun run ./payload/_index.js\")\0http://203.0.113.5:8080/c2\0/root/.aws/credentials\0";
        let elf = build_elf(&["PyInit_mod"], true, rodata);
        let (facts, _) = extract_from_buffer(&elf);
        assert!(
            facts.runtime_names.contains("bun"),
            "runtime token extracted"
        );
        assert!(
            facts.has_runtime_launch,
            "a spawn verb co-located with a runtime is a runtime launch"
        );
        assert!(
            facts.has_spawn_with_sibling,
            "a spawn verb co-located with a sibling script"
        );
        assert!(
            facts.has_suspicious_url,
            "an IP-literal host with a non-standard port is a suspicious URL"
        );
        assert!(
            facts.sensitive_paths.iter().any(|p| p.contains(".aws")),
            "sensitive path, got {:?}",
            facts.sensitive_paths
        );
        assert!(
            facts.sibling_refs.iter().any(|r| r.ends_with("_index.js")),
            "sibling script ref, got {:?}",
            facts.sibling_refs
        );
    }

    #[test]
    fn benign_libc_strings_and_homepage_url_are_not_danger() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // The false-positive case the review caught: an ordinary extension whose
        // rodata contains libc symbol STRINGS (socket/connect/dlopen) and a benign
        // homepage URL and a `.py` sibling, but with NO co-located spawn+runtime.
        // It must NOT register a danger capability or corroboration.
        let rodata =
            b"socket\0connect\0dlopen\0https://numpy.org/doc\0from . import _core  # _core.py\0";
        let elf = build_elf(&["PyInit__core"], true, rodata);
        let (facts, _) = extract_from_buffer(&elf);
        assert!(
            !facts.has_danger_capability(),
            "bare libc strings + a homepage URL are not a danger capability; got {facts:?}"
        );
        assert!(
            !facts.has_corroboration(),
            "a bare .py reference is not corroboration"
        );
        // And the full triage produces no Critical finding.
        let triage = triage_native(&buffered(elf), false, false);
        assert!(triage.finding.is_none());
    }

    #[test]
    fn spawn_and_dlopen_imports_are_danger() {
        // When the spawn/loader APIs are real IMPORTS (undefined symbols), that IS a
        // danger capability, distinct from a string mention.
        let mut facts = NativeFacts::default();
        classify_capability_import("posix_spawn", &mut facts);
        classify_capability_import("dlopen", &mut facts);
        classify_capability_import("execve@glibc_2.2.5", &mut facts);
        assert!(facts.spawn_imports.contains("posix_spawn"));
        assert!(
            facts.spawn_imports.contains("execve"),
            "decorated import matches"
        );
        assert!(facts.dlopen_imports.contains("dlopen"));
        assert!(facts.has_danger_capability());
    }

    #[test]
    fn spawn_import_with_separate_argv_strings_corroborates() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // EVASION CLOSURE: a malicious .so that IMPORTS posix_spawn (so the spawn
        // verb is NOT a rodata string) and carries the runtime name and payload path
        // as SEPARATE argv strings (`"bun"`, `"run"`, `"./_x.js"`) must still
        // correlate as a possible command, not proof of runtime execution.
        let mut facts = NativeFacts {
            format: Some(NativeFormat::Elf),
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        facts.py_init_exports.insert("PyInit_evil".to_string());
        classify_capability_import("posix_spawn", &mut facts); // a real import
        let context = scan_strings(
            ["bun", "run", "_x.js"].into_iter(),
            &mut facts,
            &mut ExtractionBudget::default(),
        );
        assert!(facts.runtime_names.contains("bun"));
        assert!(facts.sibling_refs.contains("_x.js"));
        assert!(!facts.has_runtime_launch);
        assert!(!facts.has_spawn_with_sibling);
        assert!(facts.has_spawn_or_loader_import());
        assert!(
            facts.has_corroboration(),
            "a real spawn import + a bare runtime/sibling is corroboration"
        );
        // The corroboration evidence must NOT be empty for this 4th-path-only scenario
        // (regression: it produced "native chain corroboration: " with nothing after).
        let evidence = corroboration_evidence(&facts, &context, false, false);
        assert!(
            evidence.len() > "native chain corroboration: ".len(),
            "the spawn-import + separate-string path must produce non-empty evidence, got {evidence:?}"
        );
        let triage = correlate_native(
            facts,
            &context,
            &SubjectLocation::member("a.whl", "m.so"),
            false,
            false,
        );
        assert!(
            triage.finding.is_some(),
            "the import-based chain must trip Critical"
        );
    }

    // INV-15: run the object reader, not just the conjunction over hand-set facts.
    // The ELF has no program headers. Nothing here loads the object or runs a payload.
    mod inv15 {
        use super::*;

        fn extension(import: &str, strings: &[u8]) -> NativeMemberHandoff {
            buffered(build_elf_symbols(
                &[("PyInit__core", true), (import, false)],
                false,
                strings,
            ))
        }

        fn inspect(import: &str, strings: &[u8]) -> NativeTriage {
            let t = triage_native(&extension(import, strings), false, false);
            assert_eq!(t.facts.coverage, NativeCoverage::Full);
            assert!(t.facts.py_init_exports.contains("PyInit__core"));
            assert!(t.facts.imports.contains(import));
            let capability = t
                .signals
                .iter()
                .find(|s| s.kind == ArtifactSignalKind::NativeDangerCapability)
                .expect("a structured import remains visible");
            assert_eq!(capability.confidence, EdgeConfidence::Medium);
            assert!(capability.evidence.contains(import));
            assert!(capability.evidence.contains("import"));
            t
        }

        fn capability_only(t: &NativeTriage) {
            assert!(!t.facts.has_runtime_launch);
            assert!(!t.facts.has_spawn_with_sibling);
            assert!(!t.facts.has_corroboration(), "{:?}", t.facts);
            assert!(!t.signals.iter().any(|s| {
                s.kind == ArtifactSignalKind::NativeCorroboration
                    || s.evidence.contains("launches")
                    || s.evidence.contains("spawns")
            }));
            assert!(t.edges.is_empty());
            assert!(t.finding.is_none());
        }

        fn critical(t: &NativeTriage) -> &Finding {
            let finding = t.finding.as_ref().expect("corroborated native risk");
            assert_eq!(finding.rule_id, RuleId::NativeImportExecutionChain);
            assert_eq!(finding.severity, Severity::Critical);
            finding
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Sample {
            NoEntry,
            Loader,
            Ambiguous,
            Path,
            QuotedPath,
            RawPath,
            Split,
            Known,
            // Positive control for the string-only view: unlike split argv,
            // the whole relationship survives without an import table.
            Command,
            CommandLine,
            MultipleCalls,
        }

        fn sample_bytes(format: NativeFormat, sample: Sample) -> Vec<u8> {
            use Sample::*;
            let entry = sample != NoEntry;
            let spawn = sample == Split;
            let mut bytes = match format {
                NativeFormat::Elf => {
                    let api = if spawn { "posix_spawn" } else { "dlopen" };
                    build_elf_symbols(&[(api, false)], entry, &[])
                }
                NativeFormat::Pe => {
                    let api = if spawn {
                        "CreateProcessW"
                    } else {
                        "LoadLibraryW"
                    };
                    pe_fixture(entry, Some(api))
                }
                NativeFormat::MachO | NativeFormat::MachOFat => {
                    let api = if spawn { "_posix_spawn" } else { "_dlopen" };
                    let thin = build_macho_mod_init(entry, Some(api));
                    if format == NativeFormat::MachOFat {
                        build_fat_macho(&[thin])
                    } else {
                        thin
                    }
                }
                NativeFormat::Unknown => unreachable!(),
            };
            // Inert printable runs, independent of the object tables.
            bytes.extend_from_slice(match sample {
                NoEntry | Path => b"\0./plugins/self.node\0",
                QuotedPath if format == NativeFormat::Pe => {
                    b"\0LoadLibraryW(\"./plugins/my addon.node\")\0"
                }
                QuotedPath => b"\0dlopen('./plugins/my addon.node')\0",
                RawPath => b"\0./plugins/my addon.node\0",
                Ambiguous => b"\0self.node\0OID_RSA_ENCRYPTION\0",
                Split => b"\0node\0./tasks/rotate.mjs\0",
                Loader | Known => b"\0extension metadata\0",
                Command => b"\0PyInit_x\0execve node ./tasks/run.js\0",
                CommandLine => b"\0PyInit_x\0system(\"/usr/bin/env node ./tasks/run.js\")\0",
                MultipleCalls => {
                    b"\0PyInit_x\0system(\"bash\"); execve(\"node\", \"./tasks/my report.mjs\")\0"
                }
            });
            bytes
        }

        // The expected words are independent of the production renderers.
        // Neither the stream's complete header nor printable API names confer
        // structured evidence. A hash hit is supplied separately by the caller.
        fn check_sample(
            t: &NativeTriage,
            location: &SubjectLocation,
            sample: Sample,
            stream: bool,
        ) {
            use ArtifactSignalKind::*;
            use EdgeConfidence::*;
            use NativeFormat::*;
            use Sample::*;

            let (label, entry, loader, spawn) = match t.facts.format.unwrap() {
                Elf => (
                    "ELF",
                    "ELF constructor (.init_array/.ctors)",
                    "dlopen",
                    "posix_spawn",
                ),
                MachO => ("Mach-O", "Mach-O __mod_init_func", "dlopen", "posix_spawn"),
                MachOFat => (
                    "Mach-O (fat/universal)",
                    "Mach-O __mod_init_func",
                    "dlopen",
                    "posix_spawn",
                ),
                Pe => (
                    "PE/COFF",
                    "PE TLS callback or DLL entry point",
                    "loadlibraryw",
                    "createprocessw",
                ),
                Unknown => unreachable!(),
            };
            let mut signals = t.signals.iter();
            let mut signal = |kind, confidence, evidence: &str| {
                let s = signals.next().expect("missing native signal");
                assert_eq!(&s.location, location);
                assert_eq!((s.kind, s.confidence), (kind, confidence));
                assert_eq!(s.evidence, evidence);
            };
            let marker = "possible Python init (printable string only): PyInit_x";
            let command = matches!(sample, Command | CommandLine | MultipleCalls);
            if stream {
                assert_eq!(t.facts.coverage, NativeCoverage::Partial);
                assert_eq!(
                    t.facts.partial_reasons,
                    BTreeSet::from([NativePartialReason::StreamingView])
                );
                assert!(t.facts.imports.is_empty());
                if command {
                    signal(
                        NativeExecutionEntry,
                        Medium,
                        &format!(
                            "native execution entry evidence: {marker}; \
                             triage was PARTIAL (streaming_view)"
                        ),
                    );
                } else {
                    let arch = if t.facts.format == Some(MachOFat) {
                        ""
                    } else {
                        ", x86-64"
                    };
                    signal(
                        NativeExecutionEntry,
                        Low,
                        &format!(
                            "native module present, no execution entry identified \
                             ({label}{arch}, partial triage: streaming_view)"
                        ),
                    );
                }
            } else {
                assert_eq!(t.facts.coverage, NativeCoverage::Full);
                assert!(t.facts.partial_reasons.is_empty());
                assert_eq!(t.facts.imports.len(), 1);
                if sample == NoEntry {
                    signal(
                        NativeExecutionEntry,
                        Low,
                        &format!(
                            "native module present, no execution entry identified ({label}, x86-64)"
                        ),
                    );
                } else {
                    let prefix = if command {
                        format!("{marker}; ")
                    } else {
                        String::new()
                    };
                    signal(
                        NativeExecutionEntry,
                        High,
                        &format!("native execution entry evidence: {prefix}{entry}"),
                    );
                }
            }

            const VERB: &str = "native danger capability: embedded command with a spawn verb";
            let capability = match (sample, stream) {
                (_, true) if command => Some(VERB.to_string()),
                (_, true) => None,
                (_, false) if command => {
                    Some(format!("{VERB}; dynamic-loader import(s) ({loader})"))
                }
                (Split, false) => Some(format!(
                    "native danger capability: process-spawn import(s) ({spawn})"
                )),
                _ => Some(format!(
                    "native danger capability: dynamic-loader import(s) ({loader})"
                )),
            };
            if let Some(text) = capability {
                signal(NativeDangerCapability, Medium, &text);
            }
            let corroboration = match (sample, stream) {
                (Known, _) => Some("known malicious indicator (hash match)"),
                (NoEntry | Path, false) => {
                    Some("loader import with native payload path './plugins/self.node'")
                }
                (QuotedPath | RawPath, false) => {
                    Some("loader import with native payload path './plugins/my addon.node'")
                }
                (Split, false) => Some(
                    "spawn import with possible argv: runtime 'node', payload './tasks/rotate.mjs'",
                ),
                (Command, _) => Some(
                    "'execve' with runtime argument 'node'; \
                     'execve' with payload argument './tasks/run.js'",
                ),
                (CommandLine, _) => Some(
                    "'system' with runtime argument 'node'; \
                     'system' with payload argument './tasks/run.js'",
                ),
                (MultipleCalls, _) => Some(
                    "'execve' with runtime argument 'node'; \
                     'execve' with payload argument './tasks/my report.mjs'",
                ),
                _ => None,
            };
            if let Some(text) = corroboration {
                signal(
                    NativeCorroboration,
                    Medium,
                    &format!("native chain corroboration: {text}"),
                );
            }
            assert!(signals.next().is_none());
            assert_eq!(
                t.facts.has_execution_entry(),
                command || (!stream && sample != NoEntry)
            );
            assert_eq!(t.facts.has_spawn_or_loader_import(), !stream);
            assert_eq!(t.facts.has_danger_capability(), !stream || command);
            assert_eq!(t.facts.has_runtime_launch, command);
            assert_eq!(t.facts.has_spawn_with_sibling, command);
            assert_eq!(t.facts.has_loose_argv, sample == Split);
            assert_eq!(t.facts.has_spawn_argv(), sample == Split && !stream);
            // An independently supplied hash hint does not change local facts.
            assert_eq!(
                t.facts.has_corroboration(),
                command
                    || (!stream && matches!(sample, NoEntry | Path | QuotedPath | RawPath | Split))
            );
            assert_eq!(
                t.facts.has_native_payload_path,
                matches!(sample, Path | NoEntry | QuotedPath | RawPath)
            );
            let sibling = match sample {
                Path | NoEntry => Some("self.node"),
                QuotedPath | RawPath => Some("my addon.node"),
                Split => Some("rotate.mjs"),
                Command | CommandLine => Some("run.js"),
                MultipleCalls => Some("my report.mjs"),
                _ => None,
            };
            assert!(t.facts.sibling_refs.iter().map(String::as_str).eq(sibling));
            let runtimes: &[&str] = match sample {
                Split | Command | CommandLine => &["node"],
                MultipleCalls => &["bash", "node"],
                _ => &[],
            };
            assert!(t
                .facts
                .runtime_names
                .iter()
                .map(String::as_str)
                .eq(runtimes.iter().copied()));
            assert!(t.facts.sensitive_paths.is_empty());

            let target = match (sample, stream) {
                (Path, false) => SubjectLocation::from_path("./plugins/self.node"),
                (QuotedPath | RawPath, false) => {
                    SubjectLocation::from_path("./plugins/my addon.node")
                }
                (MultipleCalls, _) => SubjectLocation::from_path("./tasks/my report.mjs"),
                (Split, false) => SubjectLocation::from_path("./tasks/rotate.mjs"),
                (Known, false) => location.clone(),
                (Command | CommandLine, _) => SubjectLocation::from_path("./tasks/run.js"),
                _ => {
                    assert!(t.edges.is_empty() && t.finding.is_none());
                    return;
                }
            };
            let [edge] = t.edges.as_slice() else {
                panic!("expected exactly one static inference");
            };
            assert_eq!(&edge.from, location);
            assert_eq!(edge.trigger, ExecutionTrigger::NativeModuleInit);
            assert_eq!(edge.to, target);
            let confidence = if command && !stream { High } else { Medium };
            assert_eq!(edge.confidence, confidence);
            assert_eq!(
                edge.mechanism,
                format!(
                    "possible native initialization chain (static): native chain corroboration: {}",
                    corroboration.unwrap()
                )
            );
            let finding = critical(t);
            assert_eq!(
                finding.title,
                "Possible native module import-execution chain"
            );
            assert!(finding.description.contains("not proof of execution"));
            let [Evidence::Text { detail }, rest @ ..] = finding.evidence.as_slice() else {
                panic!("missing native member identity");
            };
            assert_eq!(detail, &format!("native member: {location}"));
            assert_eq!(rest.len(), t.signals.len());
            for (item, s) in rest.iter().zip(&t.signals) {
                assert!(matches!(item, Evidence::Text { detail } if detail == &s.evidence));
            }
        }

        #[test]
        fn native_formats_preserve_evidence_across_the_buffer_limit() {
            use crate::artifact::archive::{
                read_wheel, ArchiveLimits, ArchiveOutcome, CollectingVisitor,
            };
            use crate::artifact::evaluate_inspected_artifact;
            use crate::policy::Policy;
            use crate::scan::CoverageGapKind;
            use crate::verdict::Action;
            use sha2::{Digest, Sha256};
            use std::io::Cursor;
            use Sample::*;

            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let policy = Policy::default();
            let mut counts = [0; 3]; // allow, incomplete-only warn, chain block
            let formats = [
                (NativeFormat::Elf, "evil/_ext.so", "elf"),
                (NativeFormat::MachO, "evil/_ext.dylib", "macho"),
                (NativeFormat::MachOFat, "evil/_ext.dylib", "fat_macho"),
                (NativeFormat::Pe, "evil/_ext.pyd", "pe"),
            ];
            let mut observations = [[[0usize; 5]; 2]; 4];
            for ((format, member, _), modes) in formats.into_iter().zip(&mut observations) {
                let outer = "evil-1.0-py3-none-any.whl";
                let location = SubjectLocation::member(outer, member);
                for sample in [
                    NoEntry,
                    Loader,
                    Ambiguous,
                    Path,
                    QuotedPath,
                    RawPath,
                    Split,
                    Known,
                    Command,
                    CommandLine,
                    MultipleCalls,
                ] {
                    let bytes = sample_bytes(format, sample);
                    let wheel = native_wheel(member, &bytes);
                    let digest = hex::encode(Sha256::digest(&bytes));
                    let wheel_digest = hex::encode(Sha256::digest(&wheel));
                    for stream in [false, true] {
                        let limits = ArchiveLimits {
                            max_member_uncompressed: bytes.len() as u64 - u64::from(stream),
                            ..ArchiveLimits::default()
                        };
                        let mut visitor = CollectingVisitor::default();
                        let ArchiveOutcome::Accepted(mut inspection) = read_wheel(
                            Cursor::new(&wheel),
                            outer,
                            &wheel_digest,
                            &limits,
                            &mut visitor,
                        ) else {
                            panic!("unexpected archive rejection: {format:?} {sample:?}");
                        };
                        let [handoff] = visitor.native.as_slice() else {
                            panic!("expected exactly one native handoff");
                        };
                        assert_eq!(handoff.location(), &location);
                        match handoff {
                            NativeMemberHandoff::Buffered { sha256, .. } => {
                                assert!(!stream);
                                assert_eq!(sha256, &digest);
                                assert!(inspection.coverage.is_complete());
                            }
                            NativeMemberHandoff::Streaming { sha256, size, .. } => {
                                assert!(stream);
                                assert_eq!(sha256, &digest);
                                assert_eq!(*size, bytes.len() as u64);
                                assert_eq!(inspection.coverage.members_inspected, 1);
                                let gaps = &inspection.coverage.gaps;
                                assert_eq!(gaps.len(), 2);
                                for kind in [
                                    CoverageGapKind::NativeTruncated,
                                    CoverageGapKind::MemberTooLarge,
                                ] {
                                    assert!(gaps
                                        .iter()
                                        .any(|g| g.location == location && g.kind == kind));
                                }
                            }
                        }
                        assert_eq!(inspection.coverage.members_total, 2);
                        assert_eq!(inspection.coverage.members_enumerated, 2);
                        assert_eq!(inspection.files.len(), 2);
                        let file = inspection
                            .files
                            .iter()
                            .find(|f| f.location == location)
                            .unwrap();
                        assert_eq!(file.kind, crate::artifact::ArtifactFileKind::NativeModule);
                        assert_eq!(file.sha256, digest);
                        assert_eq!(file.size, bytes.len() as u64);
                        let t = triage_native(handoff, sample == Known, false);
                        assert_eq!(t.facts.format, Some(format));
                        check_sample(&t, &location, sample, stream);

                        // Keep the six INV-15 samples separate from additional
                        // quoting and explicit-command controls in this test.
                        if matches!(sample, NoEntry | Loader | Ambiguous | Path | Split | Known) {
                            let [total, capability, ambiguous, context, known] =
                                &mut modes[usize::from(stream)];
                            *total += 1;
                            if sample == Loader
                                && t.facts.has_danger_capability()
                                && t.edges.is_empty()
                            {
                                *capability += 1;
                            }
                            if sample == Ambiguous
                                && !t.facts.has_runtime_launch
                                && t.edges.is_empty()
                            {
                                *ambiguous += 1;
                            }
                            if matches!(sample, Path | Split)
                                && t.facts.has_corroboration()
                                && t.finding.is_some()
                            {
                                *context += 1;
                            }
                            if sample == Known
                                && t.signals
                                    .iter()
                                    .any(|s| s.kind == ArtifactSignalKind::NativeCorroboration)
                            {
                                *known += 1;
                            }
                        }
                        inspection.signals = t.signals;
                        inspection.execution_edges = t.edges;
                        let verdict = evaluate_inspected_artifact(
                            &inspection,
                            t.finding.as_slice(),
                            &policy,
                            None,
                        );
                        let (action, chains) = match (sample, stream) {
                            (Command | CommandLine | MultipleCalls, _)
                            | (Path | QuotedPath | RawPath | Split | Known, false) => {
                                (Action::Block, 1)
                            }
                            (_, true) => (Action::Warn, 0),
                            _ => (Action::Allow, 0),
                        };
                        assert_eq!(
                            verdict.action, action,
                            "{format:?} {sample:?} stream={stream}"
                        );
                        let gaps = if stream { 2 } else { 0 };
                        assert_eq!(verdict.findings.len(), chains + gaps);
                        assert_eq!(
                            verdict
                                .findings
                                .iter()
                                .filter(|f| f.rule_id == RuleId::NativeImportExecutionChain
                                    && f.severity == Severity::Critical)
                                .count(),
                            chains
                        );
                        if stream {
                            for reason in ["native_truncated", "member_too_large"] {
                                let expected = format!("{location} ({reason})");
                                assert!(verdict.findings.iter().any(|f| {
                                    f.rule_id == RuleId::AnalysisIncomplete
                                        && f.severity == Severity::Medium
                                        && matches!(f.evidence.as_slice(),
                                            [Evidence::Text { detail }] if detail == &expected)
                                }));
                            }
                        }
                        counts[match verdict.action {
                            Action::Allow => 0,
                            Action::Warn => 1,
                            Action::Block => 2,
                            Action::WarnAck => unreachable!(),
                        }] += 1;
                    }
                }
            }
            assert_eq!(counts, [12, 32, 44]);
            for modes in observations {
                assert_eq!(modes, [[6, 1, 1, 2, 1], [6, 0, 1, 0, 1]]);
            }
            for ((_, _, format), modes) in formats.into_iter().zip(observations) {
                for (mode, [total, capability, ambiguous, context, known]) in
                    ["buffered", "streaming"].into_iter().zip(modes)
                {
                    println!(
                        "TIRITH_OBS native_corroboration {format}_{mode} {total} {capability} {ambiguous} {context} {known}"
                    );
                }
            }
        }

        #[test]
        fn imports_alone_are_capabilities() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            for import in ["dlopen", "dlsym", "posix_spawn", "execve"] {
                capability_only(&inspect(import, b"extension metadata\0"));
            }
        }

        #[test]
        fn contextual_paths_keep_their_own_corroboration() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            // No parent directory that could satisfy a second path needle.
            for (path, key) in [
                ("/vault/id_rsa\0", "id_rsa"),
                ("C:\\vault\\id_ed25519\0", "id_ed25519"),
                ("login.keychain-db\0", "login.keychain-db"),
            ] {
                let t = inspect("dlopen", path.as_bytes());
                assert!(t.facts.sensitive_paths.contains(key));
                assert!(!t.facts.has_runtime_launch);
                critical(&t);
            }
            capability_only(&inspect(
                "dlopen",
                b"prelogin.keychain-db\0login.keychain-db-backup\0",
            ));

            let t = inspect("dlopen", b"./plugins/self.node\0");
            assert!(t.facts.sibling_refs.contains("self.node"));
            assert!(!t.facts.has_runtime_launch);
            critical(&t);
        }

        #[test]
        fn spawn_with_split_argv_and_explicit_launch_both_survive() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let split = inspect("posix_spawn", b"/opt/tools/node\0./tasks/rotate.mjs\0");
            assert!(split.facts.spawn_imports.contains("posix_spawn"));
            assert!(split.facts.runtime_names.contains("node"));
            assert!(split.facts.sibling_refs.contains("rotate.mjs"));
            assert!(!split.facts.has_runtime_launch);
            assert!(!split.facts.has_spawn_with_sibling);
            critical(&split);

            let explicit = triage_native(
                &buffered(build_elf(
                    &["PyInit__core"],
                    false,
                    b"execve /opt/tools/node ./tasks/rotate.mjs\0",
                )),
                false,
                false,
            );
            assert!(explicit.facts.has_runtime_launch);
            assert!(explicit.facts.has_spawn_with_sibling);
            critical(&explicit);
            let [edge] = explicit.edges.as_slice() else {
                panic!("expected a single explicit launch edge");
            };
            assert_eq!(edge.confidence, EdgeConfidence::High);
            assert!(edge.mechanism.contains("node"));
        }

        #[test]
        fn hash_and_ownership_are_distinct_independent_corroborators() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let member = extension("dlopen", b"extension metadata\0");
            capability_only(&triage_native(&member, false, false));
            for (known, unowned) in [(true, false), (false, true), (true, true)] {
                let t = triage_native(&member, known, unowned);
                let finding = critical(&t);
                let has_detail = |needle: &str| {
                    finding
                        .evidence
                        .iter()
                        .any(|e| matches!(e, Evidence::Text { detail } if detail.contains(needle)))
                };
                assert_eq!(has_detail("hash match"), known);
                assert_eq!(has_detail("RECORD"), unowned);
                assert!(!has_detail("launches"));
                assert!(!has_detail("spawns"));
            }
        }

        #[test]
        fn split_argv_requires_distinct_arguments() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            for arg in [
                "node",
                "node.js",
                "./node/run.js",
                "node information",
                "init.py",
            ] {
                capability_only(&inspect("posix_spawn", arg.as_bytes()));
            }

            let t = inspect("posix_spawn", b"bun\0run\0./tasks/rebuild.js\0");
            critical(&t);
            let [edge] = t.edges.as_slice() else {
                panic!("expected a split argv inference");
            };
            assert_eq!(edge.confidence, EdgeConfidence::Medium);
            assert!(edge.mechanism.contains("bun"));
            assert!(edge.to.to_string().ends_with("tasks/rebuild.js"));
        }

        #[test]
        fn loader_operands_are_not_spawn_argv_in_either_order() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            for text in [
                "node\0dlopen(\"addon.node\")",
                "LoadLibraryW('./plugins/my addon.node')\0node",
                "node\0log(dlopen(\"addon.node\"), \"./notes.js\")",
                "log(wrap(LoadLibraryW('addon.node')), './notes.js')\0node",
                "node\0log(dlopen('addon.node', lazy | local), './notes.js')",
            ] {
                let t = inspect("posix_spawn", text.as_bytes());
                assert!(t.facts.has_native_payload_path);
                assert!(t.facts.runtime_names.contains("node"));
                capability_only(&t);

                for with_script in [
                    format!("{text}\0./tasks/my task.js"),
                    format!("./tasks/my task.js\0{text}"),
                ] {
                    let t = inspect("posix_spawn", with_script.as_bytes());
                    critical(&t);
                    let [edge] = t.edges.as_slice() else {
                        panic!("expected a single inferred spawn target");
                    };
                    assert_eq!(edge.confidence, EdgeConfidence::Medium);
                    assert_eq!(edge.to, SubjectLocation::from_path("./tasks/my task.js"));
                    assert_eq!(
                        edge.mechanism,
                        "possible native initialization chain (static): native chain corroboration: \
                         spawn import with possible argv: runtime 'node', payload './tasks/my task.js'"
                    );
                }
            }
        }

        #[test]
        fn command_lines_and_literal_arguments_keep_distinct_boundaries() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            for (text, target, runtime) in [
                (r#"system("echo ./tasks/run.js")"#, "./tasks/run.js", false),
                (r#"system ("node ./tasks/run.js")"#, "./tasks/run.js", true),
                (
                    r#"log(system("node ./tasks/run.js"), "./notes.js")"#,
                    "./tasks/run.js",
                    true,
                ),
                (
                    r#"log(execl(dlopen("addon.node"), "node", "./tasks/run.js"), "./notes.js")"#,
                    "./tasks/run.js",
                    true,
                ),
                (r#"fork  ("./tasks/worker.js")"#, "./tasks/worker.js", false),
                (
                    r#"popen('echo "./tasks/my report.js"', 'r')"#,
                    "./tasks/my report.js",
                    false,
                ),
                (
                    r#"system("node './tasks/my report.js'")"#,
                    "./tasks/my report.js",
                    true,
                ),
                (
                    r#"system("node \"./tasks/my report.js\"")"#,
                    "./tasks/my report.js",
                    true,
                ),
                (
                    r#"CreateProcessW(NULL, "echo ./tasks/run.js")"#,
                    "./tasks/run.js",
                    false,
                ),
                (r#"execve("node report.js")"#, "node report.js", false),
                (
                    r#"execve("first.js second.js")"#,
                    "first.js second.js",
                    false,
                ),
                (
                    r#"execl(get_path(), "node", "./tasks/run.js", NULL); log("./other.js")"#,
                    "./tasks/run.js",
                    true,
                ),
            ] {
                let t = inspect("posix_spawn", text.as_bytes());
                critical(&t);
                let [edge] = t.edges.as_slice() else {
                    panic!("expected one command edge for {text}");
                };
                assert_eq!(edge.to, SubjectLocation::from_path(target), "{text}");
                assert_eq!(edge.confidence, EdgeConfidence::High, "{text}");
                assert_eq!(t.facts.has_runtime_launch, runtime, "{text}");
                assert!(!t.facts.has_loose_argv);
            }
            capability_only(&inspect(
                "posix_spawn",
                br#"execl(get_path()); log("./other.js")"#,
            ));
        }

        #[test]
        fn explicit_command_uses_its_own_target_not_the_first_sorted_name() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let t = inspect(
                "dlopen",
                b"bash\0./assets/a.py\0execve /tools/node ./tasks/z.mjs\0",
            );
            critical(&t);
            let [edge] = t.edges.as_slice() else {
                panic!("expected one native command edge");
            };
            assert_eq!(edge.confidence, EdgeConfidence::High);
            assert!(edge.to.to_string().ends_with("tasks/z.mjs"));
            assert!(edge.mechanism.contains("execve"));
            assert!(edge.mechanism.contains("node"));
            assert!(!edge.mechanism.contains("bash"));
            assert!(!edge.mechanism.contains("a.py"));

            for text in [
                r#"system("bash") execve("node", "./tasks/z.mjs")"#,
                r#"system("bash"); execve /tools/node ./tasks/z.mjs"#,
                r#"system("bash") execve("node", "./tasks/z.mjs"); system("deno")"#,
                "system('bash') | execve node ./tasks/z.mjs",
                "execve bash execve node ./tasks/z.mjs",
            ] {
                let t = inspect("dlopen", text.as_bytes());
                critical(&t);
                let [edge] = t.edges.as_slice() else {
                    panic!("expected one command edge for {text}");
                };
                assert_eq!(edge.confidence, EdgeConfidence::High);
                assert_eq!(edge.to, SubjectLocation::from_path("./tasks/z.mjs"));
                assert_eq!(
                    edge.mechanism,
                    "possible native initialization chain (static): native chain corroboration: \
                     'execve' with runtime argument 'node'; 'execve' with payload argument './tasks/z.mjs'"
                );
            }
            for text in [
                r#"system("message"); log("./tasks/unrelated.js")"#,
                "execve(); ./tasks/unrelated.js",
                "execve | ./tasks/unrelated.js",
            ] {
                capability_only(&inspect("dlopen", text.as_bytes()));
            }
        }

        #[test]
        fn a_loader_argument_needs_filename_context() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            for text in [
                "dlopen(graph.node)",
                "dlopen (graph.node)",
                "self.dlopen (\"addon.node\")",
            ] {
                capability_only(&inspect("dlopen", text.as_bytes()));
            }
            for (arg, target) in [
                ("dlopen(\"addon.node\")", "addon.node"),
                ("dlopen  (\"addon.node\")", "addon.node"),
                ("LoadLibraryW ('addon.node')", "addon.node"),
                ("C:\\plugins\\addon.node", "C:\\plugins\\addon.node"),
                (
                    r"C:\Program Files\My Addon.NODE",
                    r"C:\Program Files\My Addon.NODE",
                ),
                ("./plugins/my addon.node", "./plugins/my addon.node"),
                (
                    "dlopen('./plugins/my addon.node')",
                    "./plugins/my addon.node",
                ),
                ("dlopen(\"my addon.node\")", "my addon.node"),
            ] {
                let t = inspect("dlopen", arg.as_bytes());
                critical(&t);
                let [edge] = t.edges.as_slice() else {
                    panic!("expected one inferred native payload");
                };
                assert_eq!(edge.confidence, EdgeConfidence::Medium);
                assert_eq!(edge.to, SubjectLocation::from_path(target));
                assert!(edge
                    .mechanism
                    .contains(&format!("native payload path '{target}'")));
                assert!(!edge.mechanism.contains("runtime"));
            }
        }

        #[test]
        fn operand_limit_preserves_provenance_without_substituting_a_basename() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            for (import, prefix, name, suffix, command, split) in [
                ("dlopen", "dlopen(\"", "addon.node", "\")", false, false),
                ("posix_spawn", "node\0", "rotate.mjs", "\0", false, true),
                (
                    "posix_spawn",
                    "execve(\"node\", \"",
                    "run.js",
                    "\", \"./other.js\")",
                    true,
                    false,
                ),
            ] {
                for len in [1024, 1025] {
                    let path = format!("./{}/{name}", "x".repeat(len - name.len() - 3));
                    let text = format!("{prefix}{path}{suffix}");
                    let member = extension(import, text.as_bytes());
                    let t = triage_native(&member, false, false);
                    let finding = critical(&t);
                    assert!(finding.description.contains("not proof of execution"));
                    assert!(t.facts.sibling_refs.contains(name));
                    assert_eq!(t.facts.has_runtime_launch, command);
                    assert_eq!(t.facts.has_spawn_with_sibling, command);
                    assert_eq!(t.facts.has_spawn_argv(), split);
                    assert_eq!(t.facts.has_loader_payload(), import == "dlopen");
                    let [edge] = t.edges.as_slice() else {
                        panic!("expected one static relationship");
                    };
                    assert_eq!(&edge.from, member.location());
                    assert_eq!(edge.trigger, ExecutionTrigger::NativeModuleInit);
                    let [entry, capability, context] = t.signals.as_slice() else {
                        panic!("missing native evidence");
                    };
                    assert_eq!(entry.confidence, EdgeConfidence::High);
                    assert_eq!(capability.confidence, EdgeConfidence::Medium);
                    assert_eq!(context.confidence, EdgeConfidence::Medium);
                    assert!(edge.mechanism.ends_with(&context.evidence));
                    if len == 1024 {
                        assert_eq!(t.facts.coverage, NativeCoverage::Full);
                        assert!(t.facts.partial_reasons.is_empty());
                        assert_eq!(edge.to, SubjectLocation::from_path(path.as_str()));
                        assert!(context.evidence.contains(&path));
                        assert_eq!(
                            edge.confidence,
                            if command {
                                EdgeConfidence::High
                            } else {
                                EdgeConfidence::Medium
                            }
                        );
                    } else {
                        assert_eq!(t.facts.coverage, NativeCoverage::Partial);
                        assert_eq!(
                            t.facts.partial_reasons,
                            BTreeSet::from([NativePartialReason::SiblingReferenceLengthLimit])
                        );
                        assert!(entry.evidence.contains("sibling_reference_length_limit"));
                        assert_eq!(edge.confidence, EdgeConfidence::Medium);
                        assert_eq!(&edge.to, member.location());
                        assert!(context.evidence.contains("over-limit"));
                        assert!(!context.evidence.contains(name));
                        assert!(!context.evidence.contains("other.js"));
                        assert_eq!(context.evidence.contains("'execve'"), command);
                        assert_eq!(context.evidence.contains("possible argv"), split);
                        assert_eq!(context.evidence.contains("'node'"), command || split);
                    }
                }
            }
        }

        #[test]
        fn regression_oid_identifiers_are_not_credential_paths() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            for ident in ["OID_RSA_ENCRYPTION", "OID_ED25519", "NID_rsaEncryption"] {
                let t = inspect("dlopen", ident.as_bytes());
                assert!(t.facts.sensitive_paths.is_empty(), "{ident}: {:?}", t.facts);
                capability_only(&t);
            }
        }

        #[test]
        fn regression_attribute_access_is_neither_runtime_nor_payload() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            for import in ["dlopen", "posix_spawn"] {
                for ident in ["self.node", "graph.node", "return cursor.node.value"] {
                    let t = inspect(import, ident.as_bytes());
                    assert!(!t.facts.runtime_names.contains("node"), "{ident}");
                    capability_only(&t);
                }
            }
        }

        #[test]
        fn regression_loader_cannot_substitute_for_spawn_with_split_argv() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            capability_only(&inspect("dlopen", b"node\0./tasks/rotate.mjs\0"));
        }

        #[test]
        fn regression_independent_block_does_not_invent_a_payload_target() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let member = extension("dlopen", b"self.node\0OID_RSA_ENCRYPTION\0");
            for (known, unowned) in [(true, false), (false, true)] {
                let t = triage_native(&member, known, unowned);
                let finding = critical(&t);
                assert!(!finding.evidence.iter().any(|e| {
                    matches!(e, Evidence::Text { detail }
                        if detail.contains("self.node") || detail.contains("id_rsa"))
                }));
                for edge in &t.edges {
                    assert_eq!(&edge.to, member.location());
                    assert!(edge.confidence < EdgeConfidence::High);
                    assert!(!edge.mechanism.contains("launches runtime"));
                    assert!(!edge.mechanism.contains("executes capability"));
                }
            }
        }

        #[test]
        fn regression_partial_strings_do_not_prove_an_export_or_execution() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let member = buffered(b"\x7fELF\0PyInit__core\0execve node ./tasks/run.js\0".to_vec());
            let t = triage_native(&member, false, false);
            assert_eq!(t.facts.coverage, NativeCoverage::Partial);
            assert!(t
                .facts
                .partial_reasons
                .contains(&NativePartialReason::ObjectParseFailed));
            assert!(critical(&t).evidence.iter().any(|e| {
                matches!(e, Evidence::Text { detail } if detail.contains("object_parse_failed"))
            }));
            let entry = t
                .signals
                .iter()
                .find(|s| s.kind == ArtifactSignalKind::NativeExecutionEntry)
                .expect("partial init string");
            assert!(entry.evidence.contains("PyInit__core"));
            assert!(entry.confidence < EdgeConfidence::High);
            assert!(!entry.evidence.contains("init export(s)"));
            let [edge] = t.edges.as_slice() else {
                panic!("the partial launch evidence must remain visible");
            };
            assert!(edge.confidence < EdgeConfidence::High);
        }
    }

    #[test]
    fn benign_extension_with_py_siblings_and_no_spawn_import_is_clean() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // The contrast: the SAME bare runtime/sibling strings but WITHOUT a spawn or
        // loader import (an ordinary extension) must NOT corroborate.
        let mut facts = NativeFacts {
            format: Some(NativeFormat::Elf),
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        facts.py_init_exports.insert("PyInit__core".to_string());
        facts.sibling_refs.insert("helper.py".to_string());
        facts.runtime_names.insert("node".to_string()); // e.g. a comment mentioning node
        assert!(!facts.has_spawn_or_loader_import());
        assert!(
            !facts.has_corroboration(),
            "bare runtime/sibling without a spawn import is not corroboration"
        );
        assert!(!facts.has_danger_capability());
        let triage = correlate_native(
            facts,
            &NativeContext::default(),
            &SubjectLocation::member("a.whl", "m.so"),
            false,
            false,
        );
        assert!(triage.finding.is_none());
    }

    /// The English word "system" co-located with a `.py` sibling in one benign error
    /// string must NOT fire the spawn-with-sibling leg ("system" is only a spawn
    /// signal as an IMPORTED symbol, not as a string word).
    #[test]
    fn benign_extension_system_error_string_with_py_sibling_is_clean() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut facts = NativeFacts::default();
        scan_test_string("system error: cannot find helper.py", &mut facts);
        assert!(
            !facts.has_spawn_with_sibling,
            "the English word 'system' must not count as a string spawn verb"
        );
    }

    /// A benign leading URL must not mask a suspicious URL later in the SAME string:
    /// every scheme occurrence is scanned, not just the first.
    #[test]
    fn second_suspicious_url_in_one_string_sets_flag() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut facts = NativeFacts::default();
        scan_test_string(
            "http://docs.example.org/ https://198.51.100.1:4444/stage2",
            &mut facts,
        );
        assert!(
            facts.has_suspicious_url,
            "the suspicious second URL must be detected"
        );
    }

    #[test]
    fn suspicious_url_shapes() {
        assert!(
            is_suspicious_url("http://203.0.113.5/x"),
            "IPv4 literal host"
        );
        assert!(is_suspicious_url("https://evil.example:8443/x"), "odd port");
        assert!(
            is_suspicious_url("https://raw.githubusercontent.com/a/b/c"),
            "raw-content host"
        );
        assert!(
            is_suspicious_url("http://[2001:db8::1]/x"),
            "IPv6 literal host"
        );
        // Benign shapes are NOT suspicious.
        assert!(!is_suspicious_url("https://numpy.org/doc"));
        assert!(
            !is_suspicious_url("https://example.com:443/x"),
            "standard port"
        );
        assert!(!is_suspicious_url("http://docs.python.org/3/"));
    }

    // Keep the magic-only fixture for the fallback classifier. The extended
    // version always has nonempty TLS data. Only the optional DLL entry RVA
    // points at a zero-filled slot with executable section metadata. No code.
    const PE_BASE: u64 = 0x0001_8000_0000;
    fn pe_fixture(with_entry: bool, import: Option<&str>) -> Vec<u8> {
        let mut pe = vec![0u8; 0x58];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&(0x40u32).to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        let Some(name) = import else {
            return pe;
        };
        pe.resize(0x2c0, 0);
        pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        pe[0x46] = 3; // sections
        pe[0x54] = 0xf0; // optional header size
        pe[0x56..0x58].copy_from_slice(&0x2002u16.to_le_bytes()); // DLL image
        let optional = &mut pe[0x58..0x148];
        optional[..2].copy_from_slice(&0x20bu16.to_le_bytes());
        if with_entry {
            optional[16..20].copy_from_slice(&0x3000u32.to_le_bytes());
        }
        optional[24..32].copy_from_slice(&PE_BASE.to_le_bytes());
        optional[56..60].copy_from_slice(&0x4000u32.to_le_bytes());
        optional[108] = 16; // data directories
        optional[120..124].copy_from_slice(&0x1000u32.to_le_bytes()); // import directory
        optional[124] = 40; // one descriptor and its null terminator

        for (i, section, rva, offset, size) in [
            (0, b".idata".as_slice(), 0x1000u32, 0x200u32, 0x80),
            (1, b".tls".as_slice(), 0x2000, 0x280, 0x38),
            (2, b".text".as_slice(), 0x3000, 0x2b8, 8),
        ] {
            let header = &mut pe[0x148 + i * 40..][..40];
            header[..section.len()].copy_from_slice(section);
            header[8] = size; // virtual size
            header[12..16].copy_from_slice(&rva.to_le_bytes());
            header[16] = size; // raw size
            header[20..24].copy_from_slice(&offset.to_le_bytes());
            if section == b".text" {
                header[36..40].copy_from_slice(&object::pe::IMAGE_SCN_MEM_EXECUTE.to_le_bytes());
            }
        }
        let imports = &mut pe[0x200..0x280];
        imports[..4].copy_from_slice(&0x1028u32.to_le_bytes()); // first lookup thunk
        imports[12..16].copy_from_slice(&0x1050u32.to_le_bytes()); // library name
        imports[16..20].copy_from_slice(&0x1028u32.to_le_bytes());
        imports[40..48].copy_from_slice(&0x1038u64.to_le_bytes()); // hint/name RVA
        imports[58..58 + name.len()].copy_from_slice(name.as_bytes());
        imports[80..91].copy_from_slice(b"fixture.dll");
        pe
    }

    #[test]
    fn pe_entry_requires_a_mapped_dll_entry_or_tls_callback() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let inspect = |mut bytes: Vec<u8>, entry: bool, coverage: NativeCoverage| {
            bytes.extend_from_slice(b"\0./plugins/self.node\0");
            let t = triage_native(&buffered(bytes), false, false);
            assert_eq!(t.facts.coverage, coverage);
            assert_eq!(t.facts.has_pe_tls_or_dllmain, entry);
            assert_eq!(t.finding.is_some(), entry);
            assert_eq!(t.edges.is_empty(), !entry);
            let signal = &t.signals[0];
            assert_eq!(signal.kind, ArtifactSignalKind::NativeExecutionEntry);
            if entry {
                assert_eq!(signal.confidence, EdgeConfidence::High);
                assert!(signal
                    .evidence
                    .contains("PE TLS callback or DLL entry point"));
            } else {
                assert_eq!(signal.confidence, EdgeConfidence::Low);
                assert!(signal.evidence.contains("no execution entry identified"));
            }
            assert_eq!(
                signal.evidence.contains("pe_entry_unreadable"),
                coverage == NativeCoverage::Partial
            );
        };
        let fixture = || pe_fixture(false, Some("LoadLibraryW"));
        inspect(fixture(), false, NativeCoverage::Full); // TLS data alone
        inspect(
            pe_fixture(true, Some("LoadLibraryW")),
            true,
            NativeCoverage::Full,
        );
        let mut data_entry = fixture();
        data_entry[0x68..0x6c].copy_from_slice(&0x2000u32.to_le_bytes());
        inspect(data_entry, false, NativeCoverage::Partial);

        let mut tls = fixture();
        tls[0x110..0x114].copy_from_slice(&0x2000u32.to_le_bytes()); // TLS directory
        tls[0x114] = 32;
        inspect(tls.clone(), false, NativeCoverage::Partial); // truncated directory
        tls[0x114] = 40;
        inspect(tls.clone(), false, NativeCoverage::Full); // no callback array
        tls[0x298..0x2a0].copy_from_slice(&(PE_BASE + 0x2028).to_le_bytes());
        inspect(tls.clone(), false, NativeCoverage::Full); // null first slot
        tls[0x2a8..0x2b0].copy_from_slice(&(PE_BASE + 0x3000).to_le_bytes());
        inspect(tls.clone(), true, NativeCoverage::Full);
        tls[0x2a8..0x2b0].copy_from_slice(&(PE_BASE + 0x2000).to_le_bytes());
        inspect(tls.clone(), false, NativeCoverage::Partial); // TLS data, not an entry
        tls[0x298..0x2a0].copy_from_slice(&0x2028u64.to_le_bytes());
        inspect(tls, false, NativeCoverage::Partial); // invalid VA, not an RVA
    }

    #[test]
    fn magic_classifier_recognizes_each_format() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let pe = pe_fixture(false, None);

        assert_eq!(classify_magic(b"\x7fELFrest"), NativeFormat::Elf);
        assert_eq!(
            classify_magic(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0]),
            NativeFormat::MachOFat
        );
        assert_eq!(
            classify_magic(&[0xCF, 0xFA, 0xED, 0xFE, 0, 0]),
            NativeFormat::MachO
        );
        assert_eq!(
            classify_magic(&[0xFE, 0xED, 0xFA, 0xCE, 0, 0]),
            NativeFormat::MachO
        );
        assert_eq!(classify_magic(&pe), NativeFormat::Pe);
        assert_eq!(classify_magic(b"MZ\x90\x00"), NativeFormat::Unknown);

        let mut malformed_signature = pe.clone();
        malformed_signature[0x40..0x44].copy_from_slice(b"PX\0\0");
        assert_eq!(classify_magic(&malformed_signature), NativeFormat::Unknown);

        let mut out_of_bounds = vec![0u8; 0x40];
        out_of_bounds[..2].copy_from_slice(b"MZ");
        out_of_bounds[0x3c..0x40].copy_from_slice(&(0x100u32).to_le_bytes());
        assert_eq!(classify_magic(&out_of_bounds), NativeFormat::Unknown);
        assert_eq!(classify_magic(b"not-an-object"), NativeFormat::Unknown);
        assert_eq!(classify_magic(b""), NativeFormat::Unknown);
        assert_eq!(classify_magic(b"M"), NativeFormat::Unknown);
    }

    // ------------------------------------------------------------------
    // Never-panic / malformed corpus
    // ------------------------------------------------------------------

    #[test]
    fn triage_never_panics_on_malformed_corpus() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // A deterministic corpus of adversarial inputs: truncated headers, claimed
        // ELF/Mach-O/PE magics over garbage, all-zero, and a truncation of a real
        // ELF at every length.
        let real = build_elf(&["PyInit_x"], true, b"execve\0bun\0https://x.example/\0");
        let mut corpus: Vec<Vec<u8>> = vec![
            Vec::new(),
            vec![0u8; 1],
            vec![0u8; 64],
            b"\x7fELF".to_vec(),
            b"\x7fELF\x02\x01\x01".to_vec(),
            [0xCA, 0xFE, 0xBA, 0xBE].to_vec(),
            [0xCA, 0xFE, 0xBA, 0xBF, 0xFF, 0xFF, 0xFF, 0xFF].to_vec(),
            b"MZ".to_vec(),
            b"MZ\x90\x00\x03\x00\x00\x00".to_vec(),
            vec![0xFFu8; 4096],
        ];
        // Truncate the real ELF at every length (header/section-table boundaries).
        for len in 0..real.len() {
            corpus.push(real[..len].to_vec());
        }
        // A pseudo-random byte sweep (deterministic LCG, no rng dependency).
        let mut state: u64 = 0x9E3779B97F4A7C15;
        for _ in 0..2000 {
            let n = (state % 8192) as usize;
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                v.push((state >> 33) as u8);
            }
            corpus.push(v);
        }

        for (i, bytes) in corpus.iter().enumerate() {
            // The whole pipeline (extract + correlate) must not panic. We also flip
            // the known-malicious corroborator to exercise both correlation branches.
            let h = buffered(bytes.clone());
            let _ = triage_native(&h, false, false);
            let _ = triage_native(&h, true, true);
            // Exercise the streaming path too (header window + arbitrary strings).
            let stream = NativeMemberHandoff::Streaming {
                location: SubjectLocation::member("a.whl", "m.so"),
                sha256: "0".repeat(64),
                size: bytes.len() as u64,
                header_window: bytes.clone(),
                printable_strings: vec!["bun".into(), "execve".into(), format!("blob{i}")],
            };
            let _ = triage_native(&stream, false, false);
        }
    }

    // ------------------------------------------------------------------
    // Correlation matrix
    // ------------------------------------------------------------------

    /// Helper: triage an ELF with the given exports / constructor / rodata and
    /// return whether a Critical chain finding fired.
    fn fires_chain(
        exports: &[&str],
        init_array: bool,
        rodata: &[u8],
        known_malicious: bool,
    ) -> bool {
        let elf = build_elf(exports, init_array, rodata);
        let triage = triage_native(&buffered(elf), known_malicious, false);
        triage
            .finding
            .as_ref()
            .map(|f| {
                f.rule_id == RuleId::NativeImportExecutionChain && f.severity == Severity::Critical
            })
            .unwrap_or(false)
    }

    #[test]
    fn full_conjunction_trips_critical() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // execution_entry (PyInit_) + a single string that LAUNCHES a runtime against
        // a sibling payload (danger AND corroboration in one co-located string).
        assert!(
            fires_chain(
                &["PyInit_mod"],
                true,
                b"system(\"bun run ./loader/_index.js\")\0",
                false
            ),
            "PyInit + a co-located runtime launch must trip Critical"
        );
    }

    #[test]
    fn near_miss_no_execution_entry_stays_informational() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // Danger + corroboration (a runtime launch) but NO execution entry.
        let elf = build_elf(&[], false, b"system(\"bun run ./loader/_index.js\")\0");
        let triage = triage_native(&buffered(elf), false, false);
        assert!(
            triage.finding.is_none(),
            "no execution entry -> no Critical (stays informational signals)"
        );
        // The presence signal is still recorded (informational, never a finding).
        assert!(triage
            .signals
            .iter()
            .any(|s| s.kind == ArtifactSignalKind::NativeExecutionEntry));
    }

    #[test]
    fn near_miss_no_danger_capability_stays_informational() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // PyInit + constructor but NO danger capability and NO corroboration: a
        // NumPy/SciPy-shaped extension. MUST NOT trip Critical.
        assert!(
            !fires_chain(
                &["PyInit__core"],
                true,
                b"numpy.core.multiarray\0_ARRAY_API\0",
                false
            ),
            "a NumPy-shaped .so (PyInit + constructor, no danger) must not trip Critical"
        );
    }

    #[test]
    fn near_miss_no_corroboration_stays_informational() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // PyInit + a danger capability (a SUSPICIOUS url, which is danger but NOT
        // corroboration) and nothing else. MUST NOT trip Critical.
        let rodata = b"https://203.0.113.9:9000/beacon\0";
        let elf = build_elf(&["PyInit_mod"], true, rodata);
        let (facts, _) = extract_from_buffer(&elf);
        assert!(facts.has_danger_capability(), "a suspicious URL is danger");
        assert!(!facts.has_corroboration(), "but it is not corroboration");
        let triage = triage_native(&buffered(elf), false, false);
        assert!(
            triage.finding.is_none(),
            "execution entry + danger but no corroboration must not trip Critical"
        );
    }

    #[test]
    fn known_malicious_indicator_satisfies_corroboration() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // PyInit + danger (suspicious URL) + NO string corroboration, but the caller
        // passes known_malicious=true (a hash match). That satisfies corroboration.
        let rodata = b"https://203.0.113.9:9000/beacon\0";
        assert!(
            fires_chain(&["PyInit_mod"], true, rodata, true),
            "a known-malicious hash satisfies the corroboration leg"
        );
        // And without it, the same binary does NOT fire (proving the leg is real).
        assert!(!fires_chain(&["PyInit_mod"], true, rodata, false));
    }

    #[test]
    fn numpy_shaped_so_is_clean() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // A more complete NumPy-shaped control: PyInit, constructor, BLAS-ish
        // imports/strings, but nothing dangerous.
        let rodata = b"PyInit__multiarray_umath\0cblas_dgemm\0numpy.linalg\0_ARRAY_API\0";
        let elf = build_elf(&["PyInit__multiarray_umath"], true, rodata);
        let triage = triage_native(&buffered(elf), false, false);
        assert!(
            triage.finding.is_none(),
            "NumPy-shaped .so must produce no Critical finding, signals only"
        );
        assert!(
            !triage.facts.has_danger_capability(),
            "no danger capability in a numerical extension"
        );
    }

    #[test]
    fn renaming_payload_does_not_evade() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // The relationship is generic: ANY runtime launched against ANY sibling
        // script qualifies, so renaming the payload (or swapping bun->node) does not
        // evade. The rule keys on the spawn+runtime co-occurrence, not the filename.
        assert!(
            fires_chain(
                &["PyInit_mod"],
                true,
                b"execvp(\"node\", \"./assets/totally-innocent-name.js\")\0",
                false
            ),
            "a renamed sibling script launched via a runtime must still trip"
        );
    }

    // ------------------------------------------------------------------
    // Above-cap streaming path
    // ------------------------------------------------------------------

    #[test]
    fn streaming_path_is_partial() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // The above-cap streaming handoff: header window (ELF magic) + collected
        // strings. Triage must be Partial and still extract capability strings.
        let header = build_elf(&["PyInit_x"], true, b"\0"); // a real ELF prefix
        let stream = NativeMemberHandoff::Streaming {
            location: SubjectLocation::member("big.whl", "huge/_ext.so"),
            sha256: "a".repeat(64),
            size: 200 * 1024 * 1024,
            header_window: header,
            printable_strings: vec![
                "PyInit_x".into(),
                // The campaign launch string as one collected run (spawn + runtime +
                // sibling co-located), so the chain reconstructs even on the
                // streaming path.
                "system(\"bun run ./loader/_index.js\")".into(),
            ],
        };
        let triage = triage_native(&stream, false, false);
        assert_eq!(triage.facts.coverage, NativeCoverage::Partial);
        assert!(triage
            .facts
            .partial_reasons
            .contains(&NativePartialReason::StreamingView));
        assert_eq!(
            triage.facts.format,
            Some(NativeFormat::Elf),
            "magic from header window"
        );
        // The PyInit string + the co-located runtime launch reconstruct the chain
        // even on the streaming path (a weaker but still-present inference).
        assert!(triage.facts.py_init_exports.iter().any(|s| s == "PyInit_x"));
        assert!(triage.facts.has_runtime_launch);
        assert!(triage.facts.runtime_names.contains("bun"));
        assert!(
            triage.finding.is_some(),
            "the streaming chain still correlates"
        );
    }

    #[test]
    fn presence_only_yields_no_finding() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // A bare module with no entry, no capability, no corroboration: only the
        // informational presence signal, never a finding.
        let elf = build_elf(&[], false, b"plain data section\0");
        let triage = triage_native(&buffered(elf), false, false);
        assert!(triage.finding.is_none());
        assert!(
            triage
                .signals
                .iter()
                .all(|s| s.confidence == EdgeConfidence::Low
                    || s.kind == ArtifactSignalKind::NativeExecutionEntry),
            "presence-only emits low-confidence informational signals"
        );
    }

    #[test]
    fn word_boundary_avoids_substring_false_positive() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // `node` must not fire inside `nodeenv`; `bun` must not fire inside `bunny`.
        let elf = build_elf(&["PyInit_x"], true, b"posix_spawn\0nodeenv\0bunny_data\0");
        let (facts, _) = extract_from_buffer(&elf);
        assert!(
            !facts.runtime_names.contains("node"),
            "'node' must not match inside 'nodeenv'"
        );
        assert!(
            !facts.runtime_names.contains("bun"),
            "'bun' must not match inside 'bunny_data'"
        );
    }

    #[test]
    fn sibling_extension_word_boundary() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // `.js` must not fire inside `.jsonp`; a real `.js` reference must.
        let mut facts = NativeFacts::default();
        scan_test_string("config.jsonp", &mut facts);
        assert!(
            facts.sibling_refs.is_empty(),
            "'.js' must not match in '.jsonp'"
        );
        let mut facts2 = NativeFacts::default();
        scan_test_string("./a/run.js", &mut facts2);
        assert!(facts2.sibling_refs.iter().any(|r| r.ends_with("run.js")));
        // `_` is a token continuation: `addon.node_v8` is a `.node_v8` name, NOT a `.node`
        // sibling reference, so it must not fire.
        let mut facts3 = NativeFacts::default();
        scan_test_string("dlopen(\"addon.node_v8\")", &mut facts3);
        assert!(
            facts3.sibling_refs.is_empty(),
            "'.node' must not match in '.node_v8': {:?}",
            facts3.sibling_refs
        );
    }

    #[test]
    fn sibling_reference_skips_prefix_extension_to_later_match() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // `.js` is a PREFIX of `.json`: a string with `.json` BEFORE a real `.js` must still
        // detect the later `.js` sibling. The old `find` stopped at the `.json` occurrence
        // (its boundary check failed) and silently dropped the real reference, leaving the
        // spawn+sibling chain undetected.
        let mut facts = NativeFacts::default();
        scan_test_string("system(\"./config.json ./payload.js\")", &mut facts);
        assert!(
            facts.sibling_refs.iter().any(|r| r.ends_with("payload.js")),
            "the real ./payload.js sibling must be found past the .json occurrence; got {:?}",
            facts.sibling_refs
        );
    }

    #[test]
    fn every_same_extension_sibling_in_one_string_is_retained() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        scan_test_string("system(\"first.js second.js\")", &mut facts);

        assert_eq!(
            facts.sibling_refs,
            BTreeSet::from(["first.js".to_string(), "second.js".to_string()]),
            "same-extension references must not be silently limited to the first match"
        );
        assert!(facts.has_spawn_with_sibling);
        assert_eq!(facts.coverage, NativeCoverage::Full);
    }

    // ------------------------------------------------------------------
    // A4 -> B7 wheel native-handoff contract
    // ------------------------------------------------------------------

    fn native_wheel(member: &str, bytes: &[u8]) -> Vec<u8> {
        use std::io::{Cursor, Write};
        use zip::write::SimpleFileOptions;
        use zip::ZipWriter;

        let mut zw = ZipWriter::new(Cursor::new(Vec::new()));
        // Fat Mach-O alignment padding must not hit the compression-ratio
        // guard before the deliberately selected member-size boundary.
        let stored =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file(member, stored).unwrap();
        zw.write_all(bytes).unwrap();
        zw.start_file("evil-1.0.dist-info/METADATA", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"Metadata-Version: 2.1\nName: evil\nVersion: 1.0\n\n")
            .unwrap();
        zw.finish().unwrap().into_inner()
    }

    #[test]
    fn wheel_native_handoff_triages_to_chain() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        use crate::artifact::archive::{read_wheel, ArchiveLimits, CollectingVisitor};
        use std::io::Cursor;

        let so = build_elf(
            &["PyInit_evil"],
            true,
            b"system(\"bun run ./loader/_index.js\")\0",
        );
        let wheel = native_wheel("evil/_ext.so", &so);

        // Read the wheel, collecting native handoffs.
        let sha: String = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&wheel))
        };
        let mut visitor = CollectingVisitor::default();
        let _ = read_wheel(
            Cursor::new(wheel),
            "evil-1.0-cp311-cp311-linux_x86_64.whl",
            &sha,
            &ArchiveLimits::default(),
            &mut visitor,
        );

        assert_eq!(visitor.native.len(), 1, "the .so member is handed off");
        let handoff = &visitor.native[0];
        // It is buffered (well under the native-parse cap) with full bytes.
        assert!(
            matches!(handoff, NativeMemberHandoff::Buffered { .. }),
            "an in-cap native member is buffered"
        );

        // Triage the handoff: the chain must fire.
        let triage = triage_native(handoff, false, false);
        assert_eq!(triage.facts.coverage, NativeCoverage::Full);
        assert!(
            triage
                .facts
                .py_init_exports
                .iter()
                .any(|s| s == "PyInit_evil"),
            "PyInit export survived the wheel round-trip"
        );
        let finding = triage
            .finding
            .as_ref()
            .expect("the wheel's malicious .so must trip the chain");
        assert_eq!(finding.rule_id, RuleId::NativeImportExecutionChain);
        assert_eq!(finding.severity, Severity::Critical);
        // The member location renders as `foo.whl!/member`.
        assert!(
            handoff.location().to_string().contains(".whl!/"),
            "the handoff carries the archive-member location: {}",
            handoff.location()
        );
    }

    // ------------------------------------------------------------------
    // Fat/universal Mach-O slice extraction (T2.5)
    // ------------------------------------------------------------------

    #[test]
    fn thin_macho_mod_init_func_sets_execution_entry() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // A single thin Mach-O whose only constructor is `__mod_init_func` (no
        // PyInit_*) sets has_macho_mod_init: the per-object format keys the section
        // match, so the Mach-O arm fires.
        let macho = build_macho_mod_init(true, None);
        let (facts, _) = extract_from_buffer(&macho);
        assert_eq!(
            facts.format,
            Some(NativeFormat::MachO),
            "thin Mach-O recognized"
        );
        assert!(
            facts.has_macho_mod_init,
            "__mod_init_func detected on a thin Mach-O, got {facts:?}"
        );
        assert!(facts.has_execution_entry());
    }

    #[test]
    fn fat_macho_mod_init_func_slice_sets_execution_entry() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // A 2-slice fat/universal Mach-O whose only constructor is `__mod_init_func`
        // (no PyInit_*). Before the fix the section-presence match keyed on
        // `facts.format` (which is MachOFat for the container), so the MachO arm
        // never matched a slice and has_execution_entry stayed false. Deriving the
        // format from each parsed SLICE fixes it.
        let slice = build_macho_mod_init(true, None);
        let fat = build_fat_macho(&[slice.clone(), slice]);
        assert_eq!(
            classify_magic(&fat),
            NativeFormat::MachOFat,
            "fat magic recognized"
        );
        let (facts, _) = extract_from_buffer(&fat);
        assert_eq!(
            facts.format,
            Some(NativeFormat::MachOFat),
            "the container is fat Mach-O"
        );
        assert!(
            facts.has_macho_mod_init,
            "__mod_init_func inside a fat slice must set the Mach-O module-init entry; got {facts:?}"
        );
        assert!(
            facts.has_execution_entry(),
            "a fat Mach-O whose only constructor is __mod_init_func has an execution entry"
        );
    }

    #[test]
    fn fat_macho_stops_when_member_wide_structured_budgets_are_exhausted() {
        let slice = build_macho_mod_init(true, None);
        let fat = build_fat_macho(&[slice.clone(), slice]);
        let mut facts = NativeFacts {
            coverage: NativeCoverage::Full,
            format: Some(NativeFormat::MachOFat),
            ..NativeFacts::default()
        };
        let mut budget = ExtractionBudget {
            imports_remaining: 0,
            import_descriptors_remaining: 0,
            symbols_remaining: 0,
            dynamic_symbols_remaining: 0,
            sections_remaining: 0,
            ..ExtractionBudget::default()
        };

        assert!(parse_fat_macho(&fat, &mut facts, &mut budget));
        assert_eq!(facts.coverage, NativeCoverage::Partial);
        assert!(facts
            .partial_reasons
            .contains(&NativePartialReason::FatTraversalBudgetExhausted));
    }

    // ------------------------------------------------------------------
    // Coverage fails closed (T3.19)
    // ------------------------------------------------------------------

    #[test]
    fn native_facts_default_is_partial_not_full() {
        // A coverage enum must fail closed: a freshly-defaulted facts value reports
        // PARTIAL coverage, never Full, so a value that skips the full-parse path
        // cannot silently claim it was completely triaged.
        assert_eq!(NativeCoverage::default(), NativeCoverage::Partial);
        assert_eq!(NativeFacts::default().coverage, NativeCoverage::Partial);
    }

    #[test]
    fn printable_run_cap_edge_marks_only_truncated_run_partial() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut at_cap = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        let mut at_cap_budget = ExtractionBudget::default();
        scan_bytes_strings(
            &vec![b'A'; caps::MAX_PRINTABLE_RUN_BYTES],
            &mut at_cap,
            &mut at_cap_budget,
        );
        assert_eq!(
            at_cap.coverage,
            NativeCoverage::Full,
            "a run exactly at the cap was fully inspected"
        );
        assert!(at_cap.partial_reasons.is_empty());

        let mut over_cap = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        let mut over_cap_budget = ExtractionBudget::default();
        scan_bytes_strings(
            &vec![b'A'; caps::MAX_PRINTABLE_RUN_BYTES + 1],
            &mut over_cap,
            &mut over_cap_budget,
        );
        assert_eq!(
            over_cap.coverage,
            NativeCoverage::Partial,
            "a single hidden byte beyond the retained run must downgrade coverage"
        );
        assert!(over_cap
            .partial_reasons
            .contains(&NativePartialReason::PrintableRunByteLimit));
    }

    #[test]
    fn printable_string_count_cap_edge_is_reported() {
        fn strings(count: usize) -> Vec<u8> {
            let mut bytes = Vec::with_capacity(count * 5);
            for _ in 0..count {
                bytes.extend_from_slice(b"ABCD\0");
            }
            bytes
        }

        let mut at_cap = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        let mut at_cap_budget = ExtractionBudget::default();
        scan_bytes_strings(
            &strings(caps::MAX_STRINGS_SCANNED),
            &mut at_cap,
            &mut at_cap_budget,
        );
        assert_eq!(at_cap.coverage, NativeCoverage::Full);
        assert!(at_cap.partial_reasons.is_empty());

        let mut over_cap = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        let mut over_cap_budget = ExtractionBudget::default();
        scan_bytes_strings(
            &strings(caps::MAX_STRINGS_SCANNED + 1),
            &mut over_cap,
            &mut over_cap_budget,
        );
        assert_eq!(over_cap.coverage, NativeCoverage::Partial);
        assert!(over_cap
            .partial_reasons
            .contains(&NativePartialReason::PrintableStringCountLimit));
    }

    #[test]
    fn extracted_string_cap_peeks_and_is_member_scoped() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut at_cap = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        let mut at_cap_budget = ExtractionBudget::default();
        scan_strings(
            std::iter::repeat_n("ABCD", caps::MAX_STRINGS_SCANNED),
            &mut at_cap,
            &mut at_cap_budget,
        );
        assert_eq!(at_cap.coverage, NativeCoverage::Full);
        assert!(at_cap.partial_reasons.is_empty());

        let mut over_cap = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        let mut over_cap_budget = ExtractionBudget::default();
        scan_strings(
            std::iter::repeat_n("ABCD", caps::MAX_STRINGS_SCANNED + 1),
            &mut over_cap,
            &mut over_cap_budget,
        );
        assert_eq!(over_cap.coverage, NativeCoverage::Partial);
        assert!(over_cap
            .partial_reasons
            .contains(&NativePartialReason::PrintableStringCountLimit));

        // Reusing the same extraction budget across calls models multiple fat
        // slices/helpers: exact aggregate exhaustion is complete, but one actual
        // item in a later call proves the member-wide cap was exceeded.
        let mut split = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        let mut split_budget = ExtractionBudget::default();
        let first = caps::MAX_STRINGS_SCANNED / 2;
        scan_strings(
            std::iter::repeat_n("ABCD", first),
            &mut split,
            &mut split_budget,
        );
        scan_strings(
            std::iter::repeat_n("EFGH", caps::MAX_STRINGS_SCANNED - first),
            &mut split,
            &mut split_budget,
        );
        assert_eq!(split.coverage, NativeCoverage::Full);
        scan_strings(std::iter::once("IJKL"), &mut split, &mut split_budget);
        assert_eq!(split.coverage, NativeCoverage::Partial);
        assert!(split
            .partial_reasons
            .contains(&NativePartialReason::PrintableStringCountLimit));
    }

    #[test]
    fn sibling_reference_cap_marks_only_distinct_cap_plus_one() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        for i in 0..caps::MAX_SIBLING_REFS {
            record_sibling_reference(&mut facts, format!("payload{i}.js"), caps::MAX_SIBLING_REFS);
        }
        assert_eq!(facts.sibling_refs.len(), caps::MAX_SIBLING_REFS);
        assert_eq!(facts.coverage, NativeCoverage::Full);

        // A duplicate at capacity does not mean any evidence was lost.
        record_sibling_reference(
            &mut facts,
            "payload0.js".to_string(),
            caps::MAX_SIBLING_REFS,
        );
        assert_eq!(facts.coverage, NativeCoverage::Full);

        // A distinct overflow is omitted, explained, and cannot suppress the
        // co-located spawn boolean for a late malicious reference.
        scan_test_string("execve(\"late-stage.js\")", &mut facts);
        assert_eq!(facts.coverage, NativeCoverage::Partial);
        assert!(facts
            .partial_reasons
            .contains(&NativePartialReason::SiblingReferenceLimit));
        assert!(facts.has_spawn_with_sibling);

        // The display set is full of scripts. A later loader path must still
        // survive as independent corroboration, not as a 257th retained name.
        let mut scripts = String::new();
        for i in 0..caps::MAX_SIBLING_REFS {
            use std::fmt::Write as _;
            write!(scripts, "script{i}.js\0").unwrap();
        }
        let path = "./plugins/self.node";
        for late in [false, true] {
            let strings = if late {
                format!("{scripts}{path}\0")
            } else {
                format!("{path}\0{scripts}")
            };
            let elf = build_elf_symbols(
                &[("PyInit__core", true), ("dlopen", false)],
                false,
                strings.as_bytes(),
            );
            let t = triage_native(&buffered(elf), false, false);
            assert_eq!(t.facts.coverage, NativeCoverage::Partial);
            assert_eq!(
                t.facts.partial_reasons,
                BTreeSet::from([NativePartialReason::SiblingReferenceLimit])
            );
            assert_eq!(t.facts.sibling_refs.len(), caps::MAX_SIBLING_REFS);
            assert_eq!(t.facts.sibling_refs.contains("self.node"), !late);
            assert!(t.facts.has_corroboration());
            let [edge] = t.edges.as_slice() else {
                panic!("expected one inferred native loader path");
            };
            assert_eq!(edge.to, SubjectLocation::from_path(path));
            assert_eq!(edge.confidence, EdgeConfidence::Medium);
            assert_eq!(
                t.finding.unwrap().rule_id,
                RuleId::NativeImportExecutionChain
            );
        }
    }

    #[test]
    fn embedded_url_cap_marks_only_distinct_cap_plus_one() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        for i in 0..caps::MAX_URLS {
            record_embedded_url(
                &mut facts,
                format!("https://example.com/{i}"),
                caps::MAX_URLS,
            );
        }
        assert_eq!(facts.embedded_urls.len(), caps::MAX_URLS);
        assert_eq!(facts.coverage, NativeCoverage::Full);

        record_embedded_url(
            &mut facts,
            "https://example.com/0".to_string(),
            caps::MAX_URLS,
        );
        assert_eq!(facts.coverage, NativeCoverage::Full);

        scan_test_string("https://198.51.100.1:4444/stage", &mut facts);
        assert_eq!(facts.coverage, NativeCoverage::Partial);
        assert!(facts
            .partial_reasons
            .contains(&NativePartialReason::EmbeddedUrlLimit));
        assert!(
            facts.has_suspicious_url,
            "a URL beyond the retention cap must still set derived danger facts"
        );
    }

    #[test]
    fn py_init_export_cap_marks_only_distinct_cap_plus_one() {
        let mut facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        for i in 0..caps::MAX_SYMBOLS {
            record_py_init_export(&mut facts, format!("PyInit_mod{i}"), caps::MAX_SYMBOLS);
        }
        assert_eq!(facts.py_init_exports.len(), caps::MAX_SYMBOLS);
        assert_eq!(facts.coverage, NativeCoverage::Full);

        record_py_init_export(&mut facts, "PyInit_mod0".to_string(), caps::MAX_SYMBOLS);
        assert_eq!(facts.coverage, NativeCoverage::Full);

        record_py_init_export(
            &mut facts,
            "PyInit_actual_overflow".to_string(),
            caps::MAX_SYMBOLS,
        );
        assert_eq!(facts.coverage, NativeCoverage::Partial);
        assert!(facts
            .partial_reasons
            .contains(&NativePartialReason::PyInitExportLimit));
    }

    #[test]
    fn url_and_py_init_length_caps_distinguish_exact_from_plus_one() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let exact_url = format!(
            "https://{}",
            "a".repeat(caps::MAX_URL_LENGTH - "https://".len())
        );
        let mut exact_url_facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        scan_test_string(&exact_url, &mut exact_url_facts);
        assert_eq!(exact_url.chars().count(), caps::MAX_URL_LENGTH);
        assert_eq!(exact_url_facts.coverage, NativeCoverage::Full);

        let overlong_url = format!("{exact_url}a");
        let mut overlong_url_facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        scan_test_string(&overlong_url, &mut overlong_url_facts);
        assert_eq!(overlong_url_facts.coverage, NativeCoverage::Partial);
        assert!(overlong_url_facts
            .partial_reasons
            .contains(&NativePartialReason::EmbeddedUrlLengthLimit));

        let exact_py_init = format!(
            "PyInit_{}",
            "x".repeat(caps::MAX_PYINIT_NAME_LENGTH - "PyInit_".len())
        );
        let mut exact_py_init_facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        scan_test_string(&exact_py_init, &mut exact_py_init_facts);
        assert_eq!(exact_py_init.chars().count(), caps::MAX_PYINIT_NAME_LENGTH);
        assert_eq!(exact_py_init_facts.coverage, NativeCoverage::Full);

        let overlong_py_init = format!("{exact_py_init}x");
        let mut overlong_py_init_facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        scan_test_string(&overlong_py_init, &mut overlong_py_init_facts);
        assert_eq!(overlong_py_init_facts.coverage, NativeCoverage::Partial);
        assert!(overlong_py_init_facts
            .partial_reasons
            .contains(&NativePartialReason::PyInitNameLengthLimit));
    }

    #[test]
    fn printable_token_occurrences_and_sibling_names_are_bounded() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let exact = ".js ".repeat(caps::MAX_STRING_TOKEN_OCCURRENCES);
        let mut exact_facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        scan_test_string(&exact, &mut exact_facts);
        assert_eq!(exact_facts.coverage, NativeCoverage::Full);

        let overflow = format!("{exact}.js ");
        let mut overflow_facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        scan_test_string(&overflow, &mut overflow_facts);
        assert_eq!(overflow_facts.coverage, NativeCoverage::Partial);
        assert!(overflow_facts
            .partial_reasons
            .contains(&NativePartialReason::PrintableTokenOccurrenceLimit));

        let oversized_sibling = format!("{}.js", "s".repeat(caps::MAX_SIBLING_REF_LENGTH + 1));
        let mut sibling_facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        scan_test_string(&oversized_sibling, &mut sibling_facts);
        assert!(sibling_facts.sibling_refs.is_empty());
        assert!(sibling_facts
            .partial_reasons
            .contains(&NativePartialReason::SiblingReferenceLengthLimit));
    }

    #[test]
    fn fixed_runtime_and_sensitive_path_universes_are_fully_retained() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        for token in RUNTIME_TOKENS {
            scan_test_string(token, &mut facts);
        }
        for needle in SENSITIVE_PATH_NEEDLES {
            scan_test_string(needle, &mut facts);
        }

        let expected_runtimes = RUNTIME_TOKENS
            .iter()
            .map(|value| (*value).to_string())
            .collect::<BTreeSet<_>>();
        let expected_paths = SENSITIVE_PATH_NEEDLES
            .iter()
            .map(|value| (*value).to_string())
            .collect::<BTreeSet<_>>();
        assert_eq!(facts.runtime_names, expected_runtimes);
        assert_eq!(facts.sensitive_paths, expected_paths);
        assert_eq!(facts.coverage, NativeCoverage::Full);
        assert!(facts.partial_reasons.is_empty());
    }

    #[test]
    fn traversal_budget_marks_only_an_observed_extra_item() {
        for cap in [
            caps::MAX_IMPORTS,
            caps::MAX_SYMBOLS,
            caps::MAX_SECTIONS,
            caps::MAX_STRINGS_SCANNED,
        ] {
            let mut remaining = cap;
            for _ in 0..cap {
                assert!(take_budget_slot(&mut remaining));
            }
            assert_eq!(remaining, 0, "exact exhaustion is not overflow");
            assert!(!take_budget_slot(&mut remaining), "cap + 1 is observable");
        }
    }

    #[test]
    fn partial_reason_and_truncated_pyinit_evidence_are_explicit() {
        let mut facts = NativeFacts {
            coverage: NativeCoverage::Full,
            ..NativeFacts::default()
        };
        for i in 0..5 {
            facts.py_init_exports.insert(format!("PyInit_mod{i}"));
        }
        facts.mark_partial(NativePartialReason::EmbeddedUrlLimit);
        facts.mark_partial(NativePartialReason::PrintableStringCountLimit);

        assert_eq!(
            partial_reason_summary(&facts),
            "printable_string_count_limit, embedded_url_limit"
        );
        assert!(
            execution_entry_evidence(&facts, true).contains('…'),
            "five exports must be distinguishable from four in evidence"
        );
    }

    #[test]
    fn whole_buffer_string_scan_retains_in_cap_section_evidence() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // Native section data is a subset of the bounded member buffer. The scanner
        // now makes one member-wide pass instead of resetting its string budget for
        // every section and fat slice; ordinary section evidence remains visible.
        let elf = build_elf(&["PyInit_x"], true, b"./loader/run.js\0");
        let (facts, _) = extract_from_buffer(&elf);
        assert!(
            facts.sibling_refs.iter().any(|r| r.ends_with("run.js")),
            "an in-cap .rodata sibling ref is still found via the whole-buffer scan"
        );
        assert_eq!(facts.coverage, NativeCoverage::Full);
    }

    // ------------------------------------------------------------------
    // network_imports removed, not dead (T3.21)
    // ------------------------------------------------------------------

    #[test]
    fn network_imports_either_wired_or_removed() {
        // The dead `network_imports` field was REMOVED (it was never read and was
        // redundant with the runtime-launch / suspicious-URL legs). A network API
        // imported on its own must NOT, by itself, register a danger capability,
        // exactly as the (now-trimmed) doc promises. This is the behavioral proof
        // that removing the field changed no detection.
        let mut facts = NativeFacts::default();
        classify_capability_import("getaddrinfo", &mut facts);
        classify_capability_import("curl_easy_perform", &mut facts);
        classify_capability_import("wsaconnect", &mut facts);
        assert!(
            facts.spawn_imports.is_empty() && facts.dlopen_imports.is_empty(),
            "network imports are not classified as spawn/loader imports"
        );
        assert!(
            !facts.has_danger_capability(),
            "a bare network import is not a danger capability on its own; got {facts:?}"
        );
    }
}
