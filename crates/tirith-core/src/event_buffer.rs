//! Cross-event correlation over a bounded, per-session ring of typed events.
//!
//! This module is PURE: it performs no I/O, reads no clock of its own, and
//! touches no global state. Callers (see [`crate::session_warnings`]) own the
//! buffer's persistence and pass the current time in explicitly. That keeps the
//! correlation logic trivially testable and keeps it OFF the hot path: confirmed
//! executions are persisted after caller completion, while pre-execution checks
//! correlate a provisional current event without recording it.
//!
//! The correlations here are "A THEN B within a window" patterns: behaviours
//! that are individually unremarkable but, in sequence and close in time, look
//! like an exfiltration or destruction chain. Each rule maps to a dedicated
//! [`RuleId`] variant flagged `EXTERNALLY_TRIGGERED_RULES` (session/post-process,
//! no PATTERN_TABLE entry).

use std::collections::BTreeMap;
use std::fmt;

use jiff::{SignedDuration, Timestamp};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::utc;
use crate::verdict::{RuleId, Severity};

/// The class of a recorded event. Deliberately coarse: correlation reasons about
/// "what kind of thing happened", and finer detail lives in
/// [`TypedEvent::metadata`].
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A process/command was executed.
    ProcessExec,
    /// A file was written (created or modified).
    FileWrite,
    /// A file was deleted / unlinked.
    FileDelete,
    /// A `git push --force` (or `-f`) was run.
    GitForcePush,
    /// A network egress (curl/wget/http client, or a network-class rule fired).
    Network,
    /// A secret-bearing file was written (`.env`, `id_rsa`, `.npmrc`, ...).
    SecretWrite,
    /// A pipe-to-shell shape (`curl ... | sh`).
    ShellPipe,
    /// A package install (npm/pip/cargo/brew ...).
    PackageInstall,
}

/// Assurance attached to a typed event's execution boundary.
///
/// Legacy events default to `Unresolved` because the old JSON recorder carried
/// no execution proof. Strict execution records explicitly mark kernel/gateway
/// completions as `Confirmed`, while the current command
/// is `Provisional` until a trusted boundary durably promotes it. Correlation
/// enforcement may use all three conservatively, but its text must not turn an
/// unresolved observation into an assertion that code ran.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum EventProvenance {
    Confirmed,
    #[default]
    Unresolved,
    Provisional,
}

/// One recorded, time-stamped event. `path` / `host` / `domain` and any other
/// detail live in [`Self::metadata`] so the struct stays stable as new
/// correlations want new context.
#[derive(Clone, PartialEq, Eq)]
pub struct TypedEvent {
    /// Stable opaque identity. Empty only while deserializing a legacy event;
    /// session migration fills it deterministically before the event is used.
    pub event_id: String,
    /// Monotonic sequence within the owning session. Zero is the legacy sentinel
    /// and is replaced under the session lock during migration.
    pub sequence: u64,
    /// Execution assurance. Missing on legacy records means unresolved because
    /// those records predate the proof-carrying split.
    pub provenance: EventProvenance,
    /// RFC 3339 timestamp. Recorders use UTC with an explicit `+00:00` offset;
    /// legacy events retain their original spelling for ordering.
    pub timestamp: String,
    /// The class of event.
    pub kind: EventKind,
    /// The rule id (or command-derived label) that produced this event.
    pub rule_id: String,
    /// Free-form context: `path`, `host`, `domain`, a `manifest` flag, etc.
    pub metadata: BTreeMap<String, String>,
}

const MAX_TYPED_EVENT_ID_BYTES: usize = 128;
const MAX_TYPED_EVENT_TIMESTAMP_BYTES: usize = 64;
const MAX_TYPED_EVENT_RULE_ID_BYTES: usize = 128;
const MAX_TYPED_EVENT_METADATA_ENTRIES: usize = 32;
const MAX_TYPED_EVENT_METADATA_KEY_BYTES: usize = 64;
const MAX_TYPED_EVENT_METADATA_VALUE_BYTES: usize = 512;
const PRIVACY_REDACTED_EVENT_ID: &str = "privacy-redacted";

/// Serde-only compatibility shape. The public wire field names and legacy
/// defaults stay unchanged, while [`TypedEvent`]'s trait boundary gets a chance
/// to project attacker-controlled strings before they can be rendered or made
/// durable.
#[derive(Serialize, Deserialize)]
#[serde(rename = "TypedEvent")]
struct TypedEventWire {
    #[serde(default)]
    event_id: String,
    #[serde(default)]
    sequence: u64,
    #[serde(default)]
    provenance: EventProvenance,
    timestamp: String,
    kind: EventKind,
    rule_id: String,
    metadata: BTreeMap<String, String>,
}

impl From<TypedEventWire> for TypedEvent {
    fn from(wire: TypedEventWire) -> Self {
        Self {
            event_id: wire.event_id,
            sequence: wire.sequence,
            provenance: wire.provenance,
            timestamp: wire.timestamp,
            kind: wire.kind,
            rule_id: wire.rule_id,
            metadata: wire.metadata,
        }
    }
}

impl From<TypedEvent> for TypedEventWire {
    fn from(event: TypedEvent) -> Self {
        Self {
            event_id: event.event_id,
            sequence: event.sequence,
            provenance: event.provenance,
            timestamp: event.timestamp,
            kind: event.kind,
            rule_id: event.rule_id,
            metadata: event.metadata,
        }
    }
}

fn privacy_project_unbounded_text(value: &str) -> String {
    let projected = crate::redact::privacy_project_durable_text(value);
    crate::mcp::output_filter::sanitize_for_display(&projected)
}

fn privacy_project_bounded_text(value: &str, max_bytes: usize) -> String {
    crate::util::truncate_bytes(&privacy_project_unbounded_text(value), max_bytes)
}

fn metadata_keys_are_recoverable(metadata: &BTreeMap<String, String>) -> bool {
    metadata.keys().all(|key| {
        let (projected_key, _) = crate::redact::privacy_project_durable_pair(key, "");
        let projected_key = privacy_project_unbounded_text(&projected_key);
        !key.is_empty() && !projected_key.is_empty()
    })
}

fn metadata_is_within_projected_bounds(metadata: &BTreeMap<String, String>) -> bool {
    metadata.len() <= MAX_TYPED_EVENT_METADATA_ENTRIES
        && metadata.iter().all(|(key, value)| {
            !key.is_empty()
                && key.len() <= MAX_TYPED_EVENT_METADATA_KEY_BYTES
                && value.len() <= MAX_TYPED_EVENT_METADATA_VALUE_BYTES
        })
}

pub(crate) fn privacy_project_endpoint(value: &str) -> String {
    let projected = privacy_project_bounded_text(value, MAX_TYPED_EVENT_METADATA_VALUE_BYTES);
    if crate::redact::is_fixed_redaction_marker(&projected) {
        return projected;
    }
    if projected.starts_with("[REDACTED:") {
        // Treat marker-shaped input as untrusted too: its type or suffix can
        // contain opaque credentials. A fixed marker is safely idempotent.
        return "[REDACTED:invalid_endpoint]".into();
    }
    // A bare endpoint can already be the host selected by its actual URL
    // client. Do not reinterpret that identity through a synthetic HTTPS URL:
    // curl's empty-hex DNS family would become a different numeric IPv4 host.
    // Mandatory privacy projection above still runs first. Full URLs and all
    // other host/RPC credential grammars retain their existing projection.
    if let Some(host) = crate::parse::curl_empty_hex_dns_host(&projected) {
        return host;
    }
    let canonical =
        crate::sensitive_assets::canonicalize_rpc_for_display(&projected).or_else(|| {
            // A failed schemeful URL is not a bare host. Prefixing it again
            // could turn its scheme into a fictitious hostname.
            if projected.contains("://") {
                return None;
            }
            let endpoint = format!("https://{projected}");
            crate::sensitive_assets::canonicalize_rpc_for_display(&endpoint)
                .and_then(|origin| origin.strip_prefix("https://").map(str::to_string))
        });
    crate::util::truncate_bytes(
        // Malformed endpoint text has no validated non-secret origin.
        // Retaining it could publish opaque credentials after parse failure.
        canonical
            .as_deref()
            .unwrap_or("[REDACTED:invalid_endpoint]"),
        MAX_TYPED_EVENT_METADATA_VALUE_BYTES,
    )
}

fn metadata_priority(key: &str) -> usize {
    match key {
        "path" => 0,
        "host" => 1,
        "domain" => 2,
        "rpc" => 3,
        "rpc_url" => 4,
        MANIFEST_FLAG_KEY => 5,
        DELETE_COUNT_KEY => 6,
        NON_BUILD_DELETE_COUNT_KEY => 7,
        _ => 8,
    }
}

/// Mandatory privacy and semantic-size projection for a typed event.
///
/// The return value says whether any identity-bearing source field or the id
/// itself changed. A session owner can use that signal to regenerate the stable
/// id from the fully projected source and to rewrite correlation de-dup markers.
/// This function deliberately never hashes a rejected value by itself.
pub(crate) fn privacy_project_typed_event(event: &mut TypedEvent) -> bool {
    let original_timestamp = event.timestamp.clone();
    let original_rule_id = event.rule_id.clone();
    let original_metadata = event.metadata.clone();

    event.timestamp =
        privacy_project_bounded_text(&event.timestamp, MAX_TYPED_EVENT_TIMESTAMP_BYTES);
    event.rule_id = privacy_project_bounded_text(&event.rule_id, MAX_TYPED_EVENT_RULE_ID_BYTES);

    let mut projected =
        Vec::with_capacity(event.metadata.len().min(MAX_TYPED_EVENT_METADATA_ENTRIES));
    for (key, value) in std::mem::take(&mut event.metadata) {
        let (key, value) = crate::redact::privacy_project_durable_pair(&key, &value);
        let key = privacy_project_bounded_text(&key, MAX_TYPED_EVENT_METADATA_KEY_BYTES);
        if key.is_empty() {
            continue;
        }
        let value = if matches!(key.as_str(), "host" | "domain" | "rpc" | "rpc_url") {
            privacy_project_endpoint(&value)
        } else {
            privacy_project_bounded_text(&value, MAX_TYPED_EVENT_METADATA_VALUE_BYTES)
        };
        projected.push((metadata_priority(&key), key, value));
    }
    // Preserve correlation-critical categorical metadata before arbitrary
    // extension fields if a hostile direct construction exceeds the cap.
    projected.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    for (_, key, value) in projected.into_iter().take(MAX_TYPED_EVENT_METADATA_ENTRIES) {
        event.metadata.insert(key, value);
    }

    let source_changed = event.timestamp != original_timestamp
        || event.rule_id != original_rule_id
        || event.metadata != original_metadata;
    let projected_id = privacy_project_bounded_text(&event.event_id, MAX_TYPED_EVENT_ID_BYTES);
    let identity_changed = projected_id != event.event_id;
    // An otherwise opaque id may be a digest of any source field that just
    // changed. Serialization exposes one bounded, stable-id-safe sentinel;
    // deserialization converts a newly projected sentinel to the legacy-empty
    // marker so a session owner can derive a reproducible sequence identity.
    // Unchanged nonempty ids still participate in duplicate-id rejection.
    event.event_id = if source_changed || identity_changed {
        PRIVACY_REDACTED_EVENT_ID.to_string()
    } else {
        projected_id
    };
    source_changed || identity_changed
}

impl Serialize for TypedEvent {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut projected = self.clone();
        privacy_project_typed_event(&mut projected);
        TypedEventWire::from(projected).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TypedEvent {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = TypedEventWire::deserialize(deserializer)?;
        let projected_rule_id = privacy_project_unbounded_text(&wire.rule_id);
        if wire.rule_id.is_empty()
            || projected_rule_id.is_empty()
            || !metadata_keys_are_recoverable(&wire.metadata)
        {
            return Err(D::Error::custom(
                "typed event exceeds its public semantic bounds",
            ));
        }
        let mut event = Self::from(wire);
        // A prior Tirith version may have persisted fields beyond today's
        // public bounds. Project first, then validate the projected graph so a
        // safely truncatable legacy value cannot discard the whole session.
        let identity_needs_migration = privacy_project_typed_event(&mut event);
        if identity_needs_migration {
            // A session derives a fresh public identity from the projected
            // event and its sequence. Keeping the common privacy sentinel here
            // would make two independently recoverable legacy events look like
            // a hostile duplicate before the session migration can run.
            event.event_id.clear();
        }
        if event.event_id.len() > MAX_TYPED_EVENT_ID_BYTES
            || event.timestamp.len() > MAX_TYPED_EVENT_TIMESTAMP_BYTES
            || event.rule_id.is_empty()
            || event.rule_id.len() > MAX_TYPED_EVENT_RULE_ID_BYTES
            || !metadata_is_within_projected_bounds(&event.metadata)
        {
            return Err(D::Error::custom(
                "typed event exceeds its projected semantic bounds",
            ));
        }
        Ok(event)
    }
}

impl fmt::Debug for TypedEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut projected = self.clone();
        privacy_project_typed_event(&mut projected);
        formatter
            .debug_struct("TypedEvent")
            .field("event_id", &projected.event_id)
            .field("sequence", &projected.sequence)
            .field("provenance", &projected.provenance)
            .field("timestamp", &projected.timestamp)
            .field("kind", &projected.kind)
            .field("rule_id", &projected.rule_id)
            .field("metadata", &projected.metadata)
            .finish()
    }
}

impl TypedEvent {
    /// Convenience constructor used by recorders and tests.
    pub fn new(timestamp: &str, kind: EventKind, rule_id: &str) -> Self {
        Self {
            event_id: String::new(),
            sequence: 0,
            provenance: EventProvenance::Confirmed,
            timestamp: timestamp.to_string(),
            kind,
            rule_id: rule_id.to_string(),
            metadata: BTreeMap::new(),
        }
    }

    /// Builder-style metadata insert.
    pub fn with_meta(mut self, key: &str, value: &str) -> Self {
        self.metadata.insert(key.to_string(), value.to_string());
        self
    }

    /// Upgrade a deserialized legacy event to a stable identity. The caller
    /// supplies a unique sequence allocated under the session lock, making
    /// migration deterministic even when two legacy events otherwise have equal
    /// content. Identity is intentionally sequence-derived rather than a digest
    /// of free text: even a later projection bug therefore cannot turn the id
    /// into an offline oracle for a secret-bearing legacy field. The allocator
    /// must start above every non-zero legacy/new sequence.
    pub(crate) fn migrate_legacy_identity(&mut self, _session_id: &str, assigned_sequence: u64) {
        if self.sequence == 0 {
            self.sequence = assigned_sequence.max(1);
        }
        if self.event_id.is_empty() {
            self.event_id = format!("legacy-event-{}", self.sequence);
        }
    }

    /// Borrow the `path` metadatum, if present.
    fn path(&self) -> Option<&str> {
        self.metadata.get("path").map(|s| s.as_str())
    }

    /// How many deleted PATHS this [`EventKind::FileDelete`] event represents.
    /// Reads the [`DELETE_COUNT_KEY`] metadatum, defaulting to 1 when absent or
    /// unparsable (back-compat with single-path deletes and pre-existing events).
    fn delete_count(&self) -> usize {
        self.metadata
            .get(DELETE_COUNT_KEY)
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|n| *n >= 1)
            .unwrap_or(1)
    }

    /// How many of this delete event's paths are NON-build-artifacts, for the
    /// mass-deletion correlation (which must not count `dist/`, `node_modules/`,
    /// etc.).
    ///
    /// PREFERS the precomputed [`NON_BUILD_DELETE_COUNT_KEY`] metadatum, which the
    /// deriver fills in by classifying EVERY path in the command individually. That
    /// is the correct value for a MIXED command (`rm app.rs dist/x dist/y` -> 1),
    /// which a single representative path cannot capture.
    ///
    /// FALLS BACK (events recorded before this key existed, or test-constructed
    /// events) to the old single-representative-path heuristic: if the one recorded
    /// `path` is a build artifact, the whole event contributes 0; otherwise it
    /// contributes its [`delete_count`](Self::delete_count). An event with no path
    /// is counted conservatively (cannot be proven a build artifact).
    fn non_build_delete_count(&self) -> usize {
        if let Some(n) = self
            .metadata
            .get(NON_BUILD_DELETE_COUNT_KEY)
            .and_then(|v| v.parse::<usize>().ok())
        {
            return n;
        }
        match self.path() {
            Some(p) if crate::util_build_dirs::is_build_artifact_path(p) => 0,
            _ => self.delete_count(),
        }
    }
}

/// Timestamp-free event derived during preparation. It cannot be mistaken for
/// executed history; the execution gate supplies time, stable id, and sequence
/// only while atomically promoting confirmed evidence.
#[derive(Clone, PartialEq, Eq)]
pub struct EventPrototype {
    pub kind: EventKind,
    pub rule_id: String,
    pub metadata: BTreeMap<String, String>,
}

/// Serde-only compatibility shape for [`EventPrototype`]. Public field names
/// remain stable while every trait boundary projects free text first.
#[derive(Serialize, Deserialize)]
#[serde(rename = "EventPrototype")]
struct EventPrototypeWire {
    kind: EventKind,
    rule_id: String,
    metadata: BTreeMap<String, String>,
}

impl From<EventPrototypeWire> for EventPrototype {
    fn from(wire: EventPrototypeWire) -> Self {
        Self {
            kind: wire.kind,
            rule_id: wire.rule_id,
            metadata: wire.metadata,
        }
    }
}

impl From<EventPrototype> for EventPrototypeWire {
    fn from(prototype: EventPrototype) -> Self {
        Self {
            kind: prototype.kind,
            rule_id: prototype.rule_id,
            metadata: prototype.metadata,
        }
    }
}

fn privacy_project_event_prototype(prototype: &mut EventPrototype) {
    prototype.rule_id =
        privacy_project_bounded_text(&prototype.rule_id, MAX_TYPED_EVENT_RULE_ID_BYTES);

    let mut projected = Vec::with_capacity(
        prototype
            .metadata
            .len()
            .min(MAX_TYPED_EVENT_METADATA_ENTRIES),
    );
    for (key, value) in std::mem::take(&mut prototype.metadata) {
        let (key, value) = crate::redact::privacy_project_durable_pair(&key, &value);
        let key = privacy_project_bounded_text(&key, MAX_TYPED_EVENT_METADATA_KEY_BYTES);
        if key.is_empty() {
            continue;
        }
        let value = if matches!(key.as_str(), "host" | "domain" | "rpc" | "rpc_url") {
            privacy_project_endpoint(&value)
        } else {
            privacy_project_bounded_text(&value, MAX_TYPED_EVENT_METADATA_VALUE_BYTES)
        };
        projected.push((metadata_priority(&key), key, value));
    }
    projected.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    for (_, key, value) in projected.into_iter().take(MAX_TYPED_EVENT_METADATA_ENTRIES) {
        prototype.metadata.insert(key, value);
    }
}

impl Serialize for EventPrototype {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut projected = self.clone();
        privacy_project_event_prototype(&mut projected);
        EventPrototypeWire::from(projected).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EventPrototype {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = EventPrototypeWire::deserialize(deserializer)?;
        let projected_rule_id = privacy_project_unbounded_text(&wire.rule_id);
        if wire.rule_id.is_empty()
            || projected_rule_id.is_empty()
            || !metadata_keys_are_recoverable(&wire.metadata)
        {
            return Err(D::Error::custom(
                "event prototype exceeds its public semantic bounds",
            ));
        }
        let mut prototype = Self::from(wire);
        privacy_project_event_prototype(&mut prototype);
        if prototype.rule_id.is_empty()
            || prototype.rule_id.len() > MAX_TYPED_EVENT_RULE_ID_BYTES
            || !metadata_is_within_projected_bounds(&prototype.metadata)
        {
            return Err(D::Error::custom(
                "event prototype exceeds its projected semantic bounds",
            ));
        }
        Ok(prototype)
    }
}

impl fmt::Debug for EventPrototype {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut projected = self.clone();
        privacy_project_event_prototype(&mut projected);
        formatter
            .debug_struct("EventPrototype")
            .field("kind", &projected.kind)
            .field("rule_id", &projected.rule_id)
            .field("metadata", &projected.metadata)
            .finish()
    }
}

impl EventPrototype {
    pub fn new(kind: EventKind, rule_id: impl Into<String>) -> Self {
        Self {
            kind,
            rule_id: rule_id.into(),
            metadata: BTreeMap::new(),
        }
    }

    pub fn with_meta(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    pub(crate) fn materialize(
        mut self,
        event_id: String,
        sequence: u64,
        timestamp: String,
        provenance: EventProvenance,
    ) -> TypedEvent {
        privacy_project_event_prototype(&mut self);
        TypedEvent {
            event_id,
            sequence,
            provenance,
            timestamp,
            kind: self.kind,
            rule_id: self.rule_id,
            metadata: self.metadata,
        }
    }
}

/// A correlation or a preflight coverage gap. Mirrors the shape of a
/// [`crate::verdict::Finding`] without requiring the full evidence machinery.
#[derive(Clone)]
pub struct CorrelationHit {
    /// The matching rule, or `AnalysisIncomplete` for a coverage gap.
    pub rule_id: RuleId,
    /// Severity for the surfaced finding.
    pub severity: Severity,
    /// Short title.
    pub title: String,
    /// Human-readable description of the matched sequence.
    pub description: String,
    /// Strongest uncertainty among the source events. Consumers can enforce a
    /// hit while preserving an honest audit/presentation claim.
    pub provenance: EventProvenance,
    /// Stable signature identifying THIS specific match. New events contribute
    /// only a rebuilt, sequence-derived identity; legacy events fall back to a
    /// valid projected timestamp. A session-level consumer uses it to
    /// de-duplicate the same A-then-B pair while its source events remain live.
    /// A preflight coverage gap has no source parts and is never persisted.
    pub signature: String,
}

impl CorrelationHit {
    /// Preflight-only coverage gap. No event, identity, or instant is inferred
    /// from a timestamp the historical reader accepted but we cannot date.
    pub(crate) fn unsupported_session_time() -> Self {
        Self {
            rule_id: RuleId::AnalysisIncomplete,
            severity: Severity::High,
            title: "Session history could not be fully evaluated".into(),
            description: "A stored warning or event has an unsupported timestamp. \
                          Tirith cannot verify the complete session history for this command."
                .into(),
            provenance: EventProvenance::Unresolved,
            signature: signature(RuleId::AnalysisIncomplete, &[]),
        }
    }
}

const MAX_CORRELATION_TITLE_BYTES: usize = 160;
const MAX_CORRELATION_DESCRIPTION_BYTES: usize = 1024;
const MAX_CORRELATION_SIGNATURE_PARTS: usize = 8;

/// Serde-only compatibility shape for [`CorrelationHit`]. The shape was not
/// historically serializable, but keeping its public field names here makes the
/// new safe trait boundary unsurprising and stable.
#[derive(Serialize, Deserialize)]
#[serde(rename = "CorrelationHit")]
struct CorrelationHitWire {
    rule_id: RuleId,
    severity: Severity,
    title: String,
    description: String,
    provenance: EventProvenance,
    signature: String,
}

impl From<CorrelationHitWire> for CorrelationHit {
    fn from(wire: CorrelationHitWire) -> Self {
        Self {
            rule_id: wire.rule_id,
            severity: wire.severity,
            title: wire.title,
            description: wire.description,
            provenance: wire.provenance,
            signature: wire.signature,
        }
    }
}

impl From<CorrelationHit> for CorrelationHitWire {
    fn from(hit: CorrelationHit) -> Self {
        Self {
            rule_id: hit.rule_id,
            severity: hit.severity,
            title: hit.title,
            description: hit.description,
            provenance: hit.provenance,
            signature: hit.signature,
        }
    }
}

/// Rebuild a correlation signature exclusively from categorical rule identity,
/// monotonic sequence numbers, and valid timestamps. In particular, an opaque
/// event id is never copied: a public caller can directly construct a
/// [`TypedEvent`], so treating that string as trusted would make the signature a
/// secret or a stable digest oracle.
fn privacy_project_correlation_signature(rule_id: RuleId, untrusted: &str) -> String {
    let mut projected = format!("{rule_id:?}");
    for part in untrusted
        .split('|')
        .skip(1)
        .take(MAX_CORRELATION_SIGNATURE_PARTS)
    {
        let safe_part = if let Some(rest) = part.strip_prefix("e:") {
            rest.rsplit_once(':')
                .and_then(|(_, sequence)| sequence.parse::<u64>().ok())
                .filter(|sequence| *sequence > 0)
                .map(|sequence| format!("e:legacy-event-{sequence}:{sequence}"))
        } else {
            let timestamp = part.strip_prefix("t:").unwrap_or(part);
            utc::parse_rfc3339(timestamp)
                .ok()
                .map(|ts| format!("t:{}", utc::rfc3339(ts)))
        };
        if let Some(safe_part) = safe_part {
            projected.push('|');
            projected.push_str(&safe_part);
        }
    }
    projected
}

fn privacy_project_correlation_hit(hit: &mut CorrelationHit) {
    hit.title = privacy_project_bounded_text(&hit.title, MAX_CORRELATION_TITLE_BYTES);
    hit.description =
        privacy_project_bounded_text(&hit.description, MAX_CORRELATION_DESCRIPTION_BYTES);
    hit.signature = privacy_project_correlation_signature(hit.rule_id, &hit.signature);
}

impl Serialize for CorrelationHit {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut projected = self.clone();
        privacy_project_correlation_hit(&mut projected);
        CorrelationHitWire::from(projected).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CorrelationHit {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut hit = Self::from(CorrelationHitWire::deserialize(deserializer)?);
        privacy_project_correlation_hit(&mut hit);
        Ok(hit)
    }
}

impl fmt::Debug for CorrelationHit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut projected = self.clone();
        privacy_project_correlation_hit(&mut projected);
        formatter
            .debug_struct("CorrelationHit")
            .field("rule_id", &projected.rule_id)
            .field("severity", &projected.severity)
            .field("title", &projected.title)
            .field("description", &projected.description)
            .field("provenance", &projected.provenance)
            .field("signature", &projected.signature)
            .finish()
    }
}

/// Window, in seconds, for each correlation rule.
const SECRET_THEN_NETWORK_WINDOW_SECS: i64 = 30;
const DEP_CHANGE_THEN_NETWORK_WINDOW_SECS: i64 = 60;
const DELETE_THEN_FORCE_PUSH_WINDOW_SECS: i64 = 60;
const MASS_DELETE_WINDOW_SECS: i64 = 20;
/// How many file deletions inside [`MASS_DELETE_WINDOW_SECS`] constitute a mass
/// deletion.
const MASS_DELETE_THRESHOLD: usize = 3;

/// Metadata key set on a [`EventKind::FileWrite`] event whose target basename is
/// a dependency manifest. Lets the dependency-change correlation distinguish a
/// manifest write from an arbitrary file write without a second event kind.
pub const MANIFEST_FLAG_KEY: &str = "manifest";

/// Metadata key on a [`EventKind::FileDelete`] event carrying how many PATHS that
/// one delete command targeted (`rm a b c` -> "3"). [`mass_file_deletion`] sums
/// this across events so a single multi-path delete is weighed by paths, not by
/// command count. Absent or unparsable -> treated as 1 (back-compat with events
/// recorded before this key existed, and with single-path deletes).
pub const DELETE_COUNT_KEY: &str = "count";

/// Metadata key on a [`EventKind::FileDelete`] event carrying how many of that one
/// delete command's paths are NON-build-artifacts (the deriver classifies each
/// path with `crate::util_build_dirs::is_build_artifact_path`). [`mass_file_deletion`]
/// SUMS this across events rather than re-deriving artifact status from a single
/// representative path, which would misclassify a MIXED command (e.g.
/// `rm app.rs dist/x dist/y` has one non-build path, not three or zero). Absent
/// (older events / test fixtures) -> the consumer falls back to the per-path
/// heuristic; see [`TypedEvent::non_build_delete_count`].
pub const NON_BUILD_DELETE_COUNT_KEY: &str = "non_build_count";

/// Returns true if `basename` (a file's final path component) is a recognised
/// dependency manifest / lockfile. Conservative and exact-match where possible;
/// lockfiles use a small suffix/contains set so `pnpm-lock.yaml`,
/// `package-lock.json`, etc. all match.
pub fn is_dependency_manifest(basename: &str) -> bool {
    const EXACT: &[&str] = &[
        "package.json",
        "cargo.toml",
        "requirements.txt",
        "go.mod",
        "go.sum",
        "gemfile",
        "pipfile",
        "pyproject.toml",
        "build.gradle",
        "pom.xml",
        "composer.json",
        "package-lock.json",
        "yarn.lock",
        "cargo.lock",
        "poetry.lock",
        "pipfile.lock",
        "gemfile.lock",
        "composer.lock",
        // pnpm lockfile (both YAML extensions); matched EXACTLY like the others so
        // a `contains("pnpm-lock")` does not also catch `notes-pnpm-lock-backup.txt`.
        "pnpm-lock.yaml",
        "pnpm-lock.yml",
        "npm-shrinkwrap.json",
    ];
    let lower = basename.to_ascii_lowercase();
    EXACT.contains(&lower.as_str())
}

fn cutoff(now: Timestamp, window_secs: i64) -> Option<Timestamp> {
    let cut = now
        .checked_sub(SignedDuration::from_secs(window_secs))
        .ok()?;
    // A cutoff before year 0000 could not round-trip through RFC 3339.
    (utc::date(cut).year() >= 0).then_some(cut)
}

fn within_window(ts: &str, cutoff: Timestamp) -> bool {
    // Do not let a local-clock rollback erase a durable event whose monotonic
    // sequence still precedes the current command. A valid future wall-clock
    // timestamp therefore remains conservatively live until the clock catches
    // up; only events older than the lower window bound expire.
    utc::parse_rfc3339(ts).is_ok_and(|ts| ts >= cutoff)
}

fn correlation_provenance(left: EventProvenance, right: EventProvenance) -> EventProvenance {
    std::cmp::max_by_key(left, right, |source| event_provenance_rank(*source))
}

fn provenance_safe_description(
    provenance: EventProvenance,
    confirmed: String,
    conservative: String,
) -> String {
    match provenance {
        EventProvenance::Confirmed => confirmed,
        EventProvenance::Unresolved | EventProvenance::Provisional => format!(
            "{conservative} At least one source is pending or has unresolved execution evidence; Tirith enforces this conservatively but does not assert that source executed."
        ),
    }
}

/// Run every correlation rule over `events` as of `now_rfc3339` (an RFC 3339 UTC
/// instant). `events` need not be sorted. Returns one [`CorrelationHit`] per rule
/// that matched (a rule fires at most once per call).
pub fn correlate(events: &[TypedEvent], now_rfc3339: &str) -> Vec<CorrelationHit> {
    let Ok(now) = utc::parse_rfc3339(now_rfc3339) else {
        return Vec::new();
    };
    // Presentation considers every event a possible completion.
    correlate_with_history(std::iter::empty(), events, now)
}

/// Enforcement only considers matches completed by the current command.
/// Select the terminal source from `candidates` before ranking matches: a
/// historical completion must neither trigger on its own nor mask a retry.
/// Membership comes from the caller's snapshot, not a stored provenance tag.
pub(crate) fn correlate_with_history<'a>(
    history: impl Iterator<Item = &'a TypedEvent>,
    candidates: &[TypedEvent],
    now: Timestamp,
) -> Vec<CorrelationHit> {
    if candidates.is_empty() {
        return Vec::new();
    }
    // `TypedEvent` keeps public fields for compatibility, so callers can bypass
    // its safe constructor/serde paths with a struct literal. Never match or
    // render those borrowed values directly. The private clone is fully
    // projected and receives a sequence-only identity before any description,
    // ordering key, or signature is built.
    let events: Vec<TypedEvent> = history
        .map(privacy_project_correlation_event)
        .chain(candidates.iter().map(privacy_project_correlation_event))
        .collect();
    let first_candidate = events.len() - candidates.len();
    let candidates = &events[first_candidate..];
    let mut hits = Vec::new();

    if candidates.iter().any(|e| e.kind == EventKind::Network) {
        if let Some(hit) = secret_then_network(&events, candidates, now) {
            hits.push(hit);
        }
        if let Some(hit) = dependency_change_then_network(&events, candidates, now) {
            hits.push(hit);
        }
    }
    if candidates.iter().any(|e| e.kind == EventKind::GitForcePush) {
        if let Some(hit) = delete_then_force_push(&events, candidates, now) {
            hits.push(hit);
        }
    }
    if candidates.iter().any(|e| e.kind == EventKind::FileDelete) {
        if let Some(hit) = mass_file_deletion(&events, first_candidate, now) {
            hits.push(hit);
        }
    }

    // Keep this final projection even though each current constructor consumes
    // only projected events. It makes the public return boundary mandatory if a
    // future correlation adds free-form text without remembering to sanitize it.
    for hit in &mut hits {
        privacy_project_correlation_hit(hit);
    }

    hits
}

fn privacy_project_correlation_event(event: &TypedEvent) -> TypedEvent {
    let mut projected = event.clone();
    privacy_project_typed_event(&mut projected);
    projected.event_id = if projected.sequence > 0 {
        // This is the same sequence-only presentation identity used by session
        // state projection. Matching that established grammar preserves exact
        // de-dup markers across the subsequent serialization round-trip.
        format!("legacy-event-{}", projected.sequence)
    } else {
        String::new()
    };
    projected
}

fn event_order(left: &TypedEvent, right: &TypedEvent) -> std::cmp::Ordering {
    if left.sequence > 0 && right.sequence > 0 {
        left.sequence
            .cmp(&right.sequence)
            .then_with(|| event_semantic_order(left, right))
    } else {
        // Mixed/legacy state has no durable order identity, so retain the old
        // wall-clock ordering as a compatibility fallback. The projected
        // semantic tail makes selection deterministic without trusting an
        // attacker-controlled event id as a tie-breaker.
        left.timestamp
            .cmp(&right.timestamp)
            .then_with(|| left.sequence.cmp(&right.sequence))
            .then_with(|| event_semantic_order(left, right))
    }
}

fn event_semantic_order(left: &TypedEvent, right: &TypedEvent) -> std::cmp::Ordering {
    event_kind_rank(left.kind)
        .cmp(&event_kind_rank(right.kind))
        .then_with(|| {
            event_provenance_rank(left.provenance).cmp(&event_provenance_rank(right.provenance))
        })
        .then_with(|| left.rule_id.cmp(&right.rule_id))
        .then_with(|| left.metadata.cmp(&right.metadata))
}

fn event_kind_rank(kind: EventKind) -> u8 {
    match kind {
        EventKind::ProcessExec => 0,
        EventKind::FileWrite => 1,
        EventKind::FileDelete => 2,
        EventKind::GitForcePush => 3,
        EventKind::Network => 4,
        EventKind::SecretWrite => 5,
        EventKind::ShellPipe => 6,
        EventKind::PackageInstall => 7,
    }
}

fn event_provenance_rank(provenance: EventProvenance) -> u8 {
    match provenance {
        EventProvenance::Confirmed => 0,
        EventProvenance::Unresolved => 1,
        EventProvenance::Provisional => 2,
    }
}

fn causally_after(candidate: &TypedEvent, prior: &TypedEvent) -> bool {
    if candidate.sequence > 0 && prior.sequence > 0 {
        candidate.sequence > prior.sequence
    } else {
        candidate.timestamp > prior.timestamp
    }
}

/// Choose the earliest eligible A and then the earliest candidate B. A
/// read-only preview has no sequence yet, but sequenced observations already
/// in its snapshot precede it even if the wall clock repeated or rolled back.
/// Do not invent sequence ids for the preview or infer order within it.
fn ordered_pair<'a>(
    events: &'a [TypedEvent],
    candidates: &'a [TypedEvent],
    starts: impl Fn(&TypedEvent) -> bool,
    end_kind: EventKind,
    cutoff: Timestamp,
) -> Option<(&'a TypedEvent, &'a TypedEvent)> {
    let history_len = events.len() - candidates.len();
    let pending = history_len > 0
        && candidates
            .iter()
            .all(|e| e.sequence == 0 && e.provenance == EventProvenance::Provisional);
    let precedes_preview =
        |index: usize, e: &TypedEvent| pending && index < history_len && e.sequence > 0;
    let (index, first) = events
        .iter()
        .enumerate()
        .filter(|(_, e)| starts(e) && within_window(&e.timestamp, cutoff))
        .min_by(|(i, a), (j, b)| {
            precedes_preview(*j, b)
                .cmp(&precedes_preview(*i, a))
                .then_with(|| event_order(a, b))
        })?;
    let second = candidates
        .iter()
        .filter(|e| {
            e.kind == end_kind
                && within_window(&e.timestamp, cutoff)
                && (precedes_preview(index, first) || causally_after(e, first))
        })
        .min_by(|a, b| event_order(a, b))?;
    Some((first, second))
}

/// Stable signature part for one source event. A non-zero session sequence is
/// sufficient inside the owning session and cannot carry a raw or
/// secret-derived opaque id; timestamp-only events exist solely for
/// mixed-version compatibility.
fn event_signature_part(event: &TypedEvent) -> String {
    if event.sequence > 0 {
        format!("e:legacy-event-{}:{}", event.sequence, event.sequence)
    } else {
        format!("t:{}", event.timestamp)
    }
}

/// Build a stable de-dup signature for a correlation from its rule and source
/// events.
fn signature(rule_id: RuleId, events: &[&TypedEvent]) -> String {
    let mut sig = format!("{rule_id:?}");
    for event in events {
        sig.push('|');
        sig.push_str(&event_signature_part(event));
    }
    sig
}

/// The valid legacy timestamp parts in a signature. Current signatures prefer a
/// sequence-derived `e:` part and therefore yield no timestamp here; pre-sequence
/// signatures retain their RFC 3339 timestamp for mixed-version expiry. Invalid
/// or attacker-provided free text is never returned.
pub fn signature_event_timestamps(sig: &str) -> impl Iterator<Item = &str> {
    sig.split('|').skip(1).filter_map(|part| {
        let timestamp = if let Some(timestamp) = part.strip_prefix("t:") {
            timestamp
        } else if part.starts_with("e:") {
            return None;
        } else {
            // Pre-stable-id signature: the part itself was a timestamp.
            part
        };
        utc::parse_rfc3339(timestamp).ok().map(|_| timestamp)
    })
}

/// Whether at least one source named by a correlation signature is still in the
/// live event window. Understands current sequence-derived signatures, old
/// opaque-id-plus-sequence signatures, and legacy timestamp signatures so
/// mixed-version state expires markers correctly. Old opaque ids are ignored:
/// sequence allocation is unique within the owning session, while accepting the
/// old id as an output/matching authority would preserve a secret-bearing value.
pub fn signature_references_live_event(sig: &str, events: &[TypedEvent]) -> bool {
    LiveCorrelationEvents::new(events).references_signature(sig)
}

/// One request's privacy-projected event window for marker expiry. Keep the
/// owned events private: every construction must cross the same projection as
/// the public single-signature helper, including directly constructed events.
/// Reusing this snapshot avoids redoing secret/metadata redaction for every
/// retained signature while the session lock keeps the source window unchanged.
pub(crate) struct LiveCorrelationEvents {
    events: Vec<TypedEvent>,
}

impl LiveCorrelationEvents {
    pub(crate) fn new(events: &[TypedEvent]) -> Self {
        Self {
            events: events
                .iter()
                .map(privacy_project_correlation_event)
                .collect(),
        }
    }

    pub(crate) fn references_signature(&self, sig: &str) -> bool {
        sig.split('|').skip(1).any(|part| {
            if let Some(rest) = part.strip_prefix("e:") {
                let Some((_, sequence)) = rest.rsplit_once(':') else {
                    return false;
                };
                let Ok(sequence) = sequence.parse::<u64>() else {
                    return false;
                };
                self.events
                    .iter()
                    .any(|event| event.sequence > 0 && event.sequence == sequence)
            } else {
                let timestamp = part.strip_prefix("t:").unwrap_or(part);
                let Ok(timestamp) = utc::parse_rfc3339(timestamp) else {
                    return false;
                };
                self.events
                    .iter()
                    .any(|event| utc::parse_rfc3339(&event.timestamp) == Ok(timestamp))
            }
        })
    }
}

/// SecretWrite THEN Network within 30s -> CRITICAL.
fn secret_then_network(
    events: &[TypedEvent],
    candidates: &[TypedEvent],
    now: Timestamp,
) -> Option<CorrelationHit> {
    let cut = cutoff(now, SECRET_THEN_NETWORK_WINDOW_SECS)?;
    let (secret, net) = ordered_pair(
        events,
        candidates,
        |e| e.kind == EventKind::SecretWrite,
        EventKind::Network,
        cut,
    )?;
    let host = net
        .metadata
        .get("host")
        .or_else(|| net.metadata.get("domain"))
        .map(|h| h.as_str())
        .unwrap_or("a network destination");
    let provenance = correlation_provenance(secret.provenance, net.provenance);
    Some(CorrelationHit {
        rule_id: RuleId::SecretWriteThenNetwork,
        severity: Severity::Critical,
        title: "Secret write followed by network egress".to_string(),
        description: provenance_safe_description(
            provenance,
            format!(
                "A secret-bearing file was written, then a network call to {host} ran within {SECRET_THEN_NETWORK_WINDOW_SECS}s. This is the shape of a credential-exfiltration chain."
            ),
            format!(
                "A secret-write-shaped event was followed by a network-egress observation for {host} within {SECRET_THEN_NETWORK_WINDOW_SECS}s. This is the shape of a credential-exfiltration chain."
            ),
        ),
        provenance,
        signature: signature(RuleId::SecretWriteThenNetwork, &[secret, net]),
    })
}

/// Dependency-manifest FileWrite THEN Network within 60s -> WARN.
fn dependency_change_then_network(
    events: &[TypedEvent],
    candidates: &[TypedEvent],
    now: Timestamp,
) -> Option<CorrelationHit> {
    let cut = cutoff(now, DEP_CHANGE_THEN_NETWORK_WINDOW_SECS)?;
    // A manifest write is a FileWrite carrying the manifest flag, OR (defence in
    // depth) a FileWrite whose path basename is itself a known manifest.
    let (manifest_write, net) = ordered_pair(
        events,
        candidates,
        |e| {
            e.kind == EventKind::FileWrite
                && (e
                    .metadata
                    .get(MANIFEST_FLAG_KEY)
                    .is_some_and(|v| v == "true")
                    || e.path()
                        .is_some_and(|p| is_dependency_manifest(basename(p))))
        },
        EventKind::Network,
        cut,
    )?;
    let what = manifest_write
        .path()
        .map(basename)
        .filter(|b| !b.is_empty())
        .unwrap_or("a dependency manifest");
    let host = net
        .metadata
        .get("host")
        .or_else(|| net.metadata.get("domain"))
        .map(|h| h.as_str())
        .unwrap_or("a network destination");
    let provenance = correlation_provenance(manifest_write.provenance, net.provenance);
    Some(CorrelationHit {
        rule_id: RuleId::DependencyChangeThenNetwork,
        severity: Severity::Medium,
        title: "Dependency manifest change followed by network egress".to_string(),
        description: provenance_safe_description(
            provenance,
            format!(
                "{what} was modified, then a network call to {host} ran within {DEP_CHANGE_THEN_NETWORK_WINDOW_SECS}s. A dependency edit that immediately phones out can indicate a poisoned install step."
            ),
            format!(
                "A {what} modification-shaped event was followed by a network-egress observation for {host} within {DEP_CHANGE_THEN_NETWORK_WINDOW_SECS}s. This can indicate a poisoned install step."
            ),
        ),
        provenance,
        signature: signature(RuleId::DependencyChangeThenNetwork, &[manifest_write, net]),
    })
}

/// FileDelete THEN GitForcePush within 60s -> CRITICAL.
fn delete_then_force_push(
    events: &[TypedEvent],
    candidates: &[TypedEvent],
    now: Timestamp,
) -> Option<CorrelationHit> {
    let cut = cutoff(now, DELETE_THEN_FORCE_PUSH_WINDOW_SECS)?;
    let (del, push) = ordered_pair(
        events,
        candidates,
        |e| e.kind == EventKind::FileDelete,
        EventKind::GitForcePush,
        cut,
    )?;
    let provenance = correlation_provenance(del.provenance, push.provenance);
    Some(CorrelationHit {
        rule_id: RuleId::DeleteThenForcePush,
        severity: Severity::Critical,
        title: "File deletion followed by git force-push".to_string(),
        description: provenance_safe_description(
            provenance,
            format!(
                "A file was deleted, then a `git push --force` ran within {DELETE_THEN_FORCE_PUSH_WINDOW_SECS}s. Deleting then force-pushing can erase history and overwrite a remote branch."
            ),
            format!(
                "A file-deletion-shaped event was followed by a force-push observation within {DELETE_THEN_FORCE_PUSH_WINDOW_SECS}s. This sequence can erase history and overwrite a remote branch."
            ),
        ),
        provenance,
        signature: signature(RuleId::DeleteThenForcePush, &[del, push]),
    })
}

/// >= 3 deleted NON-BUILD PATHS within 20s -> CRITICAL.
///
/// Counts PATHS, not delete COMMANDS, and counts only NON-build-artifact paths.
/// Each [`EventKind::FileDelete`] event reports its non-build path count via
/// [`TypedEvent::non_build_delete_count`] (the precomputed
/// [`NON_BUILD_DELETE_COUNT_KEY`] metadatum when present, else a per-path fallback),
/// and the threshold is checked against the SUM of those counts across every
/// matching event. So a single `rm a b c d` (one event, four non-build paths) trips
/// the rule, three separate single-path source deletes still do, and a mixed
/// `rm app.rs dist/x dist/y` contributes only its one non-build path, no longer
/// letting the single sampled path decide for the whole batch.
fn mass_file_deletion(
    events: &[TypedEvent],
    first_candidate: usize,
    now: Timestamp,
) -> Option<CorrelationHit> {
    let cut = cutoff(now, MASS_DELETE_WINDOW_SECS)?;
    let mut count = 0usize;
    let mut provenance = EventProvenance::Confirmed;
    let mut latest = None;
    for (index, event) in events.iter().enumerate() {
        if event.kind != EventKind::FileDelete || !within_window(&event.timestamp, cut) {
            continue;
        }
        let deleted = event.non_build_delete_count();
        if deleted == 0 {
            continue;
        }
        count = count.saturating_add(deleted);
        provenance = correlation_provenance(provenance, event.provenance);
        if index >= first_candidate && latest.is_none_or(|prior| event_order(prior, event).is_lt())
        {
            latest = Some(event);
        }
    }
    // Anchor only on an actual contributor. An artifact cleanup after a
    // completed burst neither renews its signature nor requires approval.
    let latest = latest?;
    if count < MASS_DELETE_THRESHOLD {
        return None;
    }
    Some(CorrelationHit {
        rule_id: RuleId::MassFileDeletion,
        severity: Severity::Critical,
        title: "Mass file deletion in a short window".to_string(),
        description: provenance_safe_description(
            provenance,
            format!(
                "{count} non-build files were deleted within {MASS_DELETE_WINDOW_SECS}s. A burst of deletions can be destructive (ransomware-like or an accidental recursive wipe)."
            ),
            format!(
                "{count} non-build file-deletion observations fell within {MASS_DELETE_WINDOW_SECS}s. This burst has a destructive shape (ransomware-like or an accidental recursive wipe)."
            ),
        ),
        provenance,
        signature: signature(RuleId::MassFileDeletion, &[latest]),
    })
}

/// Final path component, split on both `/` and `\`.
fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `base + offset_secs`, rendered the way recorders render timestamps.
    fn ts(base: Timestamp, offset_secs: i64) -> String {
        utc::rfc3339(base + SignedDuration::from_secs(offset_secs))
    }

    fn ev(timestamp: String, kind: EventKind) -> TypedEvent {
        TypedEvent {
            event_id: String::new(),
            sequence: 0,
            provenance: EventProvenance::Confirmed,
            timestamp,
            kind,
            rule_id: "test".to_string(),
            metadata: BTreeMap::new(),
        }
    }

    fn ev_path(timestamp: String, kind: EventKind, path: &str) -> TypedEvent {
        let mut e = ev(timestamp, kind);
        e.metadata.insert("path".to_string(), path.to_string());
        e
    }

    fn ev_path_count(timestamp: String, kind: EventKind, path: &str, count: usize) -> TypedEvent {
        let mut e = ev_path(timestamp, kind, path);
        e.metadata
            .insert(DELETE_COUNT_KEY.to_string(), count.to_string());
        e
    }

    /// A FileDelete event carrying BOTH `count` (total paths) and `non_build_count`
    /// (the precomputed non-build paths), as the real deriver records for a mixed
    /// command. `path` is the representative first path (here a build artifact, to
    /// prove the correlation uses non_build_count and NOT the representative path).
    fn ev_mixed_delete(
        timestamp: String,
        path: &str,
        total: usize,
        non_build: usize,
    ) -> TypedEvent {
        let mut e = ev_path_count(timestamp, EventKind::FileDelete, path, total);
        e.metadata.insert(
            NON_BUILD_DELETE_COUNT_KEY.to_string(),
            non_build.to_string(),
        );
        e
    }

    fn fired(hits: &[CorrelationHit], rule: RuleId) -> bool {
        hits.iter().any(|h| h.rule_id == rule)
    }

    // --- SecretWrite THEN Network -------------------------------------------

    #[test]
    fn secret_then_network_fires_in_window() {
        let base = Timestamp::now();
        // Place both events comfortably inside the 30s window, secret first.
        let events = vec![
            ev(ts(base, -20), EventKind::SecretWrite),
            ev(ts(base, -10), EventKind::Network),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(fired(&hits, RuleId::SecretWriteThenNetwork));
    }

    #[test]
    fn secret_window_includes_exact_offset_cutoff_and_expires_one_nanosecond_later() {
        let events = [
            ev(
                "1969-12-31T18:59:30.1234-05:00".into(),
                EventKind::SecretWrite,
            ),
            ev("1970-01-01T00:00:00.1234Z".into(), EventKind::Network),
        ];
        let hits = correlate(&events, "1970-01-01T01:00:00.1234+01:00");
        assert_eq!(
            hits[0].signature,
            concat!(
                "SecretWriteThenNetwork|t:1969-12-31T23:59:30.123400+00:00",
                "|t:1970-01-01T00:00:00.123400+00:00"
            )
        );
        assert!(correlate(&events, "1970-01-01T01:00:00.123400001+01:00").is_empty());
    }

    #[test]
    fn secret_then_network_outside_window_does_not_fire() {
        let base = Timestamp::now();
        // Secret is 40s before now: outside the 30s window.
        let events = vec![
            ev(ts(base, -40), EventKind::SecretWrite),
            ev(ts(base, -38), EventKind::Network),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::SecretWriteThenNetwork));
    }

    #[test]
    fn secret_then_network_wrong_order_does_not_fire() {
        let base = Timestamp::now();
        // Network BEFORE the secret write: not the "A then B" sequence.
        let events = vec![
            ev(ts(base, -20), EventKind::Network),
            ev(ts(base, -10), EventKind::SecretWrite),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::SecretWriteThenNetwork));
    }

    #[test]
    fn secret_then_network_same_instant_does_not_fire() {
        // A single command (`curl https://x -o id_rsa`) emits BOTH a SecretWrite
        // and a Network at one shared timestamp. The network call IS the write,
        // not a subsequent exfiltration, so the strict `>` boundary must keep
        // this from firing a Critical credential-exfiltration correlation.
        let base = Timestamp::now();
        let same = ts(base, -10);
        let events = vec![
            ev(same.clone(), EventKind::SecretWrite),
            ev(same, EventKind::Network),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::SecretWriteThenNetwork));
    }

    // --- DependencyChange THEN Network --------------------------------------

    #[test]
    fn dependency_change_then_network_fires_via_flag() {
        let base = Timestamp::now();
        let mut write = ev(ts(base, -50), EventKind::FileWrite);
        write
            .metadata
            .insert(MANIFEST_FLAG_KEY.to_string(), "true".to_string());
        let events = vec![write, ev(ts(base, -10), EventKind::Network)];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(fired(&hits, RuleId::DependencyChangeThenNetwork));
        // It is a WARN-class (Medium) correlation, not CRITICAL.
        let hit = hits
            .iter()
            .find(|h| h.rule_id == RuleId::DependencyChangeThenNetwork)
            .unwrap();
        assert_eq!(hit.severity, Severity::Medium);
    }

    #[test]
    fn dependency_change_then_network_fires_via_basename() {
        let base = Timestamp::now();
        let events = vec![
            ev_path(ts(base, -50), EventKind::FileWrite, "repo/package.json"),
            ev(ts(base, -5), EventKind::Network),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(fired(&hits, RuleId::DependencyChangeThenNetwork));
    }

    #[test]
    fn dependency_change_non_manifest_write_does_not_fire() {
        let base = Timestamp::now();
        let events = vec![
            ev_path(ts(base, -50), EventKind::FileWrite, "src/main.rs"),
            ev(ts(base, -5), EventKind::Network),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::DependencyChangeThenNetwork));
    }

    #[test]
    fn dependency_change_then_network_outside_window_does_not_fire() {
        let base = Timestamp::now();
        // Manifest write 70s ago: outside the 60s window.
        let events = vec![
            ev_path(ts(base, -70), EventKind::FileWrite, "go.mod"),
            ev(ts(base, -65), EventKind::Network),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::DependencyChangeThenNetwork));
    }

    // --- FileDelete THEN GitForcePush ---------------------------------------

    #[test]
    fn delete_then_force_push_fires_in_window() {
        let base = Timestamp::now();
        let events = vec![
            ev(ts(base, -40), EventKind::FileDelete),
            ev(ts(base, -5), EventKind::GitForcePush),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(fired(&hits, RuleId::DeleteThenForcePush));
    }

    #[test]
    fn delete_then_force_push_wrong_order_does_not_fire() {
        let base = Timestamp::now();
        let events = vec![
            ev(ts(base, -40), EventKind::GitForcePush),
            ev(ts(base, -5), EventKind::FileDelete),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::DeleteThenForcePush));
    }

    #[test]
    fn delete_then_force_push_outside_window_does_not_fire() {
        let base = Timestamp::now();
        // Delete 90s ago: outside the 60s window.
        let events = vec![
            ev(ts(base, -90), EventKind::FileDelete),
            ev(ts(base, -80), EventKind::GitForcePush),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::DeleteThenForcePush));
    }

    // --- Mass file deletion --------------------------------------------------

    #[test]
    fn mass_deletion_fires_at_threshold() {
        let base = Timestamp::now();
        let events = vec![
            ev_path(ts(base, -15), EventKind::FileDelete, "src/a.rs"),
            ev_path(ts(base, -10), EventKind::FileDelete, "src/b.rs"),
            ev_path(ts(base, -5), EventKind::FileDelete, "src/c.rs"),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(fired(&hits, RuleId::MassFileDeletion));
    }

    #[test]
    fn mass_deletion_below_threshold_does_not_fire() {
        let base = Timestamp::now();
        let events = vec![
            ev_path(ts(base, -15), EventKind::FileDelete, "src/a.rs"),
            ev_path(ts(base, -5), EventKind::FileDelete, "src/b.rs"),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::MassFileDeletion));
    }

    #[test]
    fn mass_deletion_excludes_build_artifacts() {
        let base = Timestamp::now();
        // Three deletes, but all under build-artifact dirs: must NOT trip.
        let events = vec![
            ev_path(ts(base, -15), EventKind::FileDelete, "node_modules/a.js"),
            ev_path(ts(base, -10), EventKind::FileDelete, "target/debug/b"),
            ev_path(ts(base, -5), EventKind::FileDelete, "dist/c.js"),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::MassFileDeletion));
    }

    #[test]
    fn mass_deletion_mixes_build_and_source_counts_only_source() {
        let base = Timestamp::now();
        // Two build-artifact deletes + two real source deletes = 2 counted: below
        // the threshold of 3, so it must NOT fire.
        let events = vec![
            ev_path(ts(base, -15), EventKind::FileDelete, "node_modules/a.js"),
            ev_path(ts(base, -14), EventKind::FileDelete, "target/b"),
            ev_path(ts(base, -10), EventKind::FileDelete, "src/x.rs"),
            ev_path(ts(base, -5), EventKind::FileDelete, "src/y.rs"),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::MassFileDeletion));

        // Add a third real source delete: now it fires.
        let mut events = events;
        events.push(ev_path(ts(base, -3), EventKind::FileDelete, "src/z.rs"));
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(fired(&hits, RuleId::MassFileDeletion));
    }

    #[test]
    fn mass_deletion_outside_window_does_not_fire() {
        let base = Timestamp::now();
        // All deletes are >20s old.
        let events = vec![
            ev_path(ts(base, -40), EventKind::FileDelete, "src/a.rs"),
            ev_path(ts(base, -35), EventKind::FileDelete, "src/b.rs"),
            ev_path(ts(base, -30), EventKind::FileDelete, "src/c.rs"),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::MassFileDeletion));
    }

    #[test]
    fn mass_deletion_single_multipath_command_fires() {
        // A SINGLE `rm a b c d` records ONE FileDelete event whose count is 4.
        // Counting PATHS (not events) means it trips the >= 3 threshold on its
        // own, which is the whole point of this fix.
        let base = Timestamp::now();
        let events = vec![ev_path_count(
            ts(base, -5),
            EventKind::FileDelete,
            "src/a.rs",
            4,
        )];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(fired(&hits, RuleId::MassFileDeletion));
    }

    #[test]
    fn mass_deletion_single_multipath_below_threshold_does_not_fire() {
        // `rm a b` is one event, count 2: below the threshold of 3.
        let base = Timestamp::now();
        let events = vec![ev_path_count(
            ts(base, -5),
            EventKind::FileDelete,
            "src/a.rs",
            2,
        )];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::MassFileDeletion));
    }

    #[test]
    fn mass_deletion_single_multipath_artifacts_does_not_fire() {
        // `rm dist/x dist/y dist/z` records one event whose first path is a build
        // artifact, so the event is excluded entirely even though its count is 3.
        let base = Timestamp::now();
        let events = vec![ev_path_count(
            ts(base, -5),
            EventKind::FileDelete,
            "dist/x",
            3,
        )];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(!fired(&hits, RuleId::MassFileDeletion));
    }

    #[test]
    fn mass_deletion_missing_count_key_treated_as_one() {
        // Back-compat: events without the count key weigh 1 each, so three of
        // them still trip the rule (the old behaviour) and two do not.
        let base = Timestamp::now();
        let two = vec![
            ev_path(ts(base, -10), EventKind::FileDelete, "src/a.rs"),
            ev_path(ts(base, -5), EventKind::FileDelete, "src/b.rs"),
        ];
        assert!(!fired(
            &correlate(&two, &utc::rfc3339(base)),
            RuleId::MassFileDeletion
        ));
        let mut three = two;
        three.push(ev_path(ts(base, -3), EventKind::FileDelete, "src/c.rs"));
        assert!(fired(
            &correlate(&three, &utc::rfc3339(base)),
            RuleId::MassFileDeletion
        ));
    }

    #[test]
    fn mass_deletion_sums_counts_across_events() {
        // Two commands: `rm a b` (count 2) then `rm c` (count 1) = 3 paths total.
        let base = Timestamp::now();
        let events = vec![
            ev_path_count(ts(base, -10), EventKind::FileDelete, "src/a.rs", 2),
            ev_path_count(ts(base, -5), EventKind::FileDelete, "src/c.rs", 1),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        assert!(fired(&hits, RuleId::MassFileDeletion));
    }

    #[test]
    fn mass_deletion_prefers_non_build_count_over_representative_path() {
        // A7: when an event carries `non_build_count`, the correlation SUMS that and
        // ignores the representative `path`. A mixed `rm app.rs dist/x dist/y` is
        // count=3 but non_build_count=1, and its representative path here is a build
        // artifact: it must contribute 1, not 3 and not 0.
        let base = Timestamp::now();
        // One mixed event (1 non-build) is below the threshold on its own.
        let one = vec![ev_mixed_delete(ts(base, -5), "dist/x", 3, 1)];
        assert!(
            !fired(
                &correlate(&one, &utc::rfc3339(base)),
                RuleId::MassFileDeletion
            ),
            "a single mixed delete with one non-build path must NOT fire"
        );
        // Three such mixed events sum to 3 non-build paths and DO fire, even though
        // every representative path is a build artifact (the old heuristic would
        // have excluded them all and never fired).
        let three = vec![
            ev_mixed_delete(ts(base, -15), "dist/x", 3, 1),
            ev_mixed_delete(ts(base, -10), "node_modules/y", 2, 1),
            ev_mixed_delete(ts(base, -5), "target/z", 4, 1),
        ];
        assert!(
            fired(
                &correlate(&three, &utc::rfc3339(base)),
                RuleId::MassFileDeletion
            ),
            "three mixed deletes summing to 3 non-build paths must fire"
        );
        // An explicit non_build_count of 0 contributes nothing even with a non-build
        // representative path and a large total count.
        let all_build = vec![ev_mixed_delete(ts(base, -5), "src/keep.rs", 9, 0)];
        assert!(
            !fired(
                &correlate(&all_build, &utc::rfc3339(base)),
                RuleId::MassFileDeletion
            ),
            "an explicit non_build_count of 0 must contribute nothing"
        );
    }

    #[test]
    fn mass_deletion_signature_ignores_zero_contribution_deletes() {
        // A zero-contribution artifact-only delete landing LATER in the window must
        // not change the de-dup signature: otherwise the SAME already-surfaced
        // non-build burst would be re-emitted as a fresh hit on a pure artifact
        // cleanup (`rm dist/x`), double-counting it. The signature must span only the
        // latest CONTRIBUTING (non-build) delete.
        let base = Timestamp::now();
        // A real >= 3 non-build burst, with `t-5` the latest contributing delete.
        let burst = vec![
            ev_path(ts(base, -15), EventKind::FileDelete, "src/a.rs"),
            ev_path(ts(base, -10), EventKind::FileDelete, "src/b.rs"),
            ev_path(ts(base, -5), EventKind::FileDelete, "src/c.rs"),
        ];
        let first = correlate(&burst, &utc::rfc3339(base));
        let sig_before = first
            .iter()
            .find(|h| h.rule_id == RuleId::MassFileDeletion)
            .expect("the burst must surface MassFileDeletion")
            .signature
            .clone();

        // Now a later pure-artifact `rm dist/x` (0 non-build) enters the window. The
        // burst is unchanged, so the signature must be identical and the
        // session-level dedup would treat it as already surfaced (not re-emitted).
        let mut with_artifact = burst.clone();
        with_artifact.push(ev_path(ts(base, -2), EventKind::FileDelete, "dist/x"));
        let second = correlate(&with_artifact, &utc::rfc3339(base));
        let sig_after = second
            .iter()
            .find(|h| h.rule_id == RuleId::MassFileDeletion)
            .expect("the burst still tallies >= 3 non-build paths")
            .signature
            .clone();

        assert_eq!(
            sig_before, sig_after,
            "a zero-contribution artifact delete must not change the signature \
             (would let the same burst re-emit): {sig_before} vs {sig_after}"
        );
        // The signature must anchor on the latest CONTRIBUTING delete (`t-5`), not the
        // later artifact-only delete (`t-2`).
        assert!(
            sig_after.contains(&ts(base, -5)),
            "signature must span the latest non-build delete: {sig_after}"
        );
        assert!(
            !sig_after.contains(&ts(base, -2)),
            "signature must NOT span the zero-contribution artifact delete: {sig_after}"
        );
    }

    #[test]
    fn candidate_completions_do_not_replay_or_hide_earlier_pairs() {
        let base = Timestamp::from_second(1_700_000_000).unwrap();
        let now = utc::rfc3339(base);
        let mut history = [
            ev(ts(base, -5), EventKind::SecretWrite),
            ev_path(ts(base, -4), EventKind::FileWrite, "Cargo.toml"),
            ev(ts(base, -3), EventKind::Network).with_meta("host", "previous.example"),
            ev_path(ts(base, -2), EventKind::FileDelete, "src/old.rs"),
            ev(ts(base, -1), EventKind::GitForcePush),
        ];
        for (index, event) in history.iter_mut().enumerate() {
            event.sequence = index as u64 + 1;
        }
        history[0].provenance = EventProvenance::Unresolved;
        let unrelated = ev(now.clone(), EventKind::PackageInstall);
        assert!(correlate_with_history(history.iter(), &[unrelated], base).is_empty());

        let mut retry = ev(now.clone(), EventKind::Network).with_meta("host", "current.example");
        retry.sequence = 6;
        retry.provenance = EventProvenance::Provisional;
        let hits = correlate_with_history(history.iter(), &[retry], base);
        assert!(hits.iter().map(|hit| hit.rule_id).eq([
            RuleId::SecretWriteThenNetwork,
            RuleId::DependencyChangeThenNetwork
        ]));
        for hit in hits {
            assert_eq!(hit.provenance, EventProvenance::Provisional);
            assert!(hit.description.contains("current.example"));
            assert!(!hit.description.contains("previous.example"));
        }

        let mut push = ev(now.clone(), EventKind::GitForcePush);
        push.sequence = 7;
        push.provenance = EventProvenance::Provisional;
        let hits = correlate_with_history(history.iter(), &[push], base);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, RuleId::DeleteThenForcePush);
        assert_eq!(hits[0].provenance, EventProvenance::Provisional);
        let presentation = correlate(&history, &now);
        assert_eq!(presentation.len(), 3);
        assert_eq!(presentation[0].provenance, EventProvenance::Unresolved);
        assert!(presentation[0].description.contains("previous.example"));
    }

    #[test]
    fn candidate_deletion_must_contribute_non_build_paths() {
        let base = Timestamp::from_second(1_700_000_000).unwrap();
        let now = utc::rfc3339(base);
        let mut previous = ev_path_count(ts(base, -1), EventKind::FileDelete, "old.rs", 4);
        previous.provenance = EventProvenance::Unresolved;
        let history = [previous];
        let cleanup = ev_mixed_delete(now.clone(), "dist/one", 4, 0);
        assert!(correlate_with_history(history.iter(), &[cleanup], base).is_empty());
        let mixed = ev_mixed_delete(now, "dist/one", 4, 1);
        let hits = correlate_with_history(history.iter(), &[mixed], base);
        assert_eq!(hits[0].rule_id, RuleId::MassFileDeletion);
        assert_eq!(hits[0].provenance, EventProvenance::Unresolved);
        assert!(hits[0].description.starts_with("5 non-build"));
    }

    #[test]
    fn any_after_returns_earliest_match_regardless_of_slice_order() {
        // A8: with two valid B candidates after A, the correlation must
        // key on the EARLIEST B by timestamp, deterministically,
        // not the first by slice order. Place the later B first in the slice.
        let base = Timestamp::now();
        let secret_ts = ts(base, -20);
        let early_net = ts(base, -15);
        let late_net = ts(base, -5);
        let events = vec![
            ev(secret_ts.clone(), EventKind::SecretWrite),
            // Later B appears BEFORE the earlier B in slice order.
            ev(late_net.clone(), EventKind::Network),
            ev(early_net.clone(), EventKind::Network),
        ];
        let hits = correlate(&events, &utc::rfc3339(base));
        let hit = hits
            .iter()
            .find(|h| h.rule_id == RuleId::SecretWriteThenNetwork)
            .expect("secret-then-network must fire");
        // The de-dup signature embeds the chosen B timestamp; it must be the EARLIER
        // network event, independent of slice order.
        assert!(
            hit.signature.contains(&early_net),
            "the earliest matching B must be chosen: {}",
            hit.signature
        );
        assert!(
            !hit.signature.contains(&late_net),
            "the later B must not be the chosen match: {}",
            hit.signature
        );
    }

    #[test]
    fn legacy_missing_provenance_is_unresolved() {
        let event: TypedEvent = serde_json::from_value(serde_json::json!({
            "event_id": "legacy-event",
            "sequence": 1,
            "timestamp": "2026-01-01T00:00:00Z",
            "kind": "network",
            "rule_id": "network_egress",
            "metadata": {}
        }))
        .expect("legacy typed event");
        assert_eq!(event.provenance, EventProvenance::Unresolved);
    }

    #[test]
    fn typed_event_public_traits_project_the_complete_free_text_graph() {
        let canary = format!("ghp_canary_{}", "A".repeat(30));
        let mut event = TypedEvent::new(
            "2026-01-01T00:00:00Z",
            EventKind::FileWrite,
            &format!("rule-{canary}"),
        )
        .with_meta("path", &format!("/wallets/{canary}/keypair.json"))
        .with_meta(
            "host",
            &format!("https://operator:{canary}@rpc.example/private/{canary}"),
        )
        .with_meta(MANIFEST_FLAG_KEY, "true")
        .with_meta(&format!("private-{canary}"), &format!("value-{canary}"));
        event.event_id = format!("event-{canary}");
        event.sequence = 7;

        let serialized = serde_json::to_string(&event).expect("serialize projected event");
        let debug = format!("{event:?}");
        assert!(!serialized.contains(&canary), "{serialized}");
        assert!(!debug.contains(&canary), "{debug}");

        let value: serde_json::Value = serde_json::from_str(&serialized).expect("projected JSON");
        assert_eq!(value["event_id"], PRIVACY_REDACTED_EVENT_ID);
        assert_eq!(value["metadata"][MANIFEST_FLAG_KEY], "true");
        assert!(value["metadata"]["path"]
            .as_str()
            .is_some_and(|path| path.contains("[REDACTED:tirith_canary]")));
        assert_eq!(value["metadata"]["host"], "https://rpc.example");
    }

    #[test]
    fn typed_event_deserialization_projects_and_bounds_hostile_metadata() {
        let canary = format!("ghp_canary_{}", "B".repeat(30));
        let mut metadata = serde_json::Map::new();
        metadata.insert(
            "path".to_string(),
            serde_json::Value::String(format!("/secrets/{canary}/wallet.dat")),
        );
        metadata.insert(
            "host".to_string(),
            serde_json::Value::String(format!(
                "https://operator:{canary}@rpc.example/api/{canary}"
            )),
        );
        metadata.insert(
            MANIFEST_FLAG_KEY.to_string(),
            serde_json::Value::String("true".to_string()),
        );
        for index in 0..64 {
            metadata.insert(
                format!("extension-{index:02}-{canary}"),
                serde_json::Value::String(format!("value-{index}-{canary}")),
            );
        }
        let oversized = serde_json::json!({
            "event_id": format!("legacy-{canary}"),
            "sequence": 9,
            "timestamp": "2026-01-01T00:00:00Z",
            "kind": "network",
            "rule_id": format!("network-{canary}"),
            "metadata": metadata,
        });
        let projected_oversized: TypedEvent = serde_json::from_value(oversized)
            .expect("recoverable legacy metadata is projected before bounds validation");
        assert!(projected_oversized.metadata.len() <= MAX_TYPED_EVENT_METADATA_ENTRIES);
        assert!(projected_oversized
            .metadata
            .keys()
            .all(|key| key.len() <= MAX_TYPED_EVENT_METADATA_KEY_BYTES));
        assert!(projected_oversized
            .metadata
            .values()
            .all(|value| value.len() <= MAX_TYPED_EVENT_METADATA_VALUE_BYTES));
        assert!(projected_oversized.event_id.is_empty());

        let event: TypedEvent = serde_json::from_value(serde_json::json!({
            "event_id": format!("legacy-{canary}"),
            "sequence": 9,
            "timestamp": "2026-01-01T00:00:00Z",
            "kind": "network",
            "rule_id": format!("network-{canary}"),
            "metadata": {
                "path": format!("/secrets/{canary}/wallet.dat"),
                "host": format!("https://operator:{canary}@rpc.example/api/{canary}"),
                (MANIFEST_FLAG_KEY): "true",
            },
        }))
        .expect("deserialize projected event");

        assert!(event.event_id.is_empty());
        assert!(event.metadata.len() <= MAX_TYPED_EVENT_METADATA_ENTRIES);
        assert_eq!(
            event.metadata.get(MANIFEST_FLAG_KEY).map(String::as_str),
            Some("true")
        );
        assert_eq!(
            event.metadata.get("host").map(String::as_str),
            Some("https://rpc.example")
        );
        let serialized = serde_json::to_string(&event).expect("reserialize projected event");
        let debug = format!("{event:?}");
        assert!(!serialized.contains(&canary), "{serialized}");
        assert!(!debug.contains(&canary), "{debug}");
        assert!(event.metadata.keys().all(|key| key.len() <= 64));
        assert!(event.metadata.values().all(|value| value.len() <= 512));
    }

    #[test]
    fn typed_event_deserialization_rejects_projected_empty_rule_or_key() {
        let base = serde_json::json!({
            "event_id": "event-safe",
            "sequence": 1,
            "timestamp": "2026-01-01T00:00:00Z",
            "kind": "network",
            "rule_id": "\u{1b}[31m",
            "metadata": {"host": "rpc.example"},
        });
        assert!(serde_json::from_value::<TypedEvent>(base).is_err());

        let control_key = serde_json::json!({
            "event_id": "event-safe",
            "sequence": 1,
            "timestamp": "2026-01-01T00:00:00Z",
            "kind": "network",
            "rule_id": "network_egress",
            "metadata": {"\u{1b}[0m": "true"},
        });
        assert!(serde_json::from_value::<TypedEvent>(control_key).is_err());
    }

    #[test]
    fn event_prototype_public_traits_project_direct_and_hostile_free_text() {
        let contextual_canary = format!("ghp_canary_{}", "P".repeat(30));
        let provider_token = "providerToken123456789";
        let host = format!(
            "https://operator:{contextual_canary}@mainnet.infura.io/v3/{provider_token}?token={contextual_canary}"
        );
        let prototype = EventPrototype {
            kind: EventKind::Network,
            rule_id: format!("network-{contextual_canary}"),
            metadata: BTreeMap::from([
                ("host".to_string(), host.clone()),
                (
                    "path".to_string(),
                    format!("/wallet/{contextual_canary}/keypair.json"),
                ),
            ]),
        };

        let debug = format!("{prototype:?}");
        let serialized = serde_json::to_string(&prototype).expect("safe prototype JSON");
        for rejected in [&contextual_canary, provider_token] {
            assert!(!debug.contains(rejected), "{debug}");
            assert!(!serialized.contains(rejected), "{serialized}");
        }
        let wire: serde_json::Value =
            serde_json::from_str(&serialized).expect("prototype wire field names");
        assert_eq!(wire["kind"], "network");
        assert!(wire.get("rule_id").is_some());
        assert!(wire.get("metadata").is_some());
        assert_eq!(wire["metadata"]["host"], "https://infura.io");

        let deserialized: EventPrototype = serde_json::from_value(serde_json::json!({
            "kind": "network",
            "rule_id": format!("network-{contextual_canary}"),
            "metadata": {
                "host": host,
                "path": format!("/wallet/{contextual_canary}/keypair.json"),
            },
        }))
        .expect("hostile prototype is projected on deserialize");
        let returned = format!("{deserialized:?}");
        assert_eq!(deserialized.kind, EventKind::Network);
        assert_eq!(
            deserialized.metadata.get("host").map(String::as_str),
            Some("https://infura.io")
        );
        assert!(!returned.contains(&contextual_canary), "{returned}");
        assert!(!returned.contains(provider_token), "{returned}");
    }

    #[test]
    fn correlation_projects_direct_inputs_before_returning_fields() {
        let contextual_canary = format!("ghp_canary_{}", "C".repeat(30));
        let provider_token = "providerToken123456789";
        let opaque_secret_digest =
            "a8624f5f421d627c6b65e30bc39d5f78f8e339603d4cfcb4f3c2d795397347bb";
        let mut secret = ev(
            "2026-01-01T00:00:00+00:00".to_string(),
            EventKind::SecretWrite,
        );
        secret.event_id = format!("{opaque_secret_digest}-{contextual_canary}");
        secret.sequence = 41;
        secret.metadata.insert(
            "path".to_string(),
            format!("/wallet/{contextual_canary}/private-key.json"),
        );
        let mut network = ev("2026-01-01T00:00:05+00:00".to_string(), EventKind::Network);
        network.event_id = format!("{provider_token}-{contextual_canary}");
        network.sequence = 42;
        network.metadata.insert(
            "host".to_string(),
            format!(
                "https://operator:{contextual_canary}@mainnet.infura.io/v3/{provider_token}?api_key={contextual_canary}"
            ),
        );

        let hit = correlate(
            &[secret.clone(), network.clone()],
            "2026-01-01T00:00:10+00:00",
        )
        .into_iter()
        .find(|hit| hit.rule_id == RuleId::SecretWriteThenNetwork)
        .expect("directly constructed events still correlate");

        let returned_fields = format!("{}\n{}\n{}", hit.title, hit.description, hit.signature);
        let debug = format!("{hit:?}");
        let serialized = serde_json::to_string(&hit).expect("safe correlation JSON");
        for rejected in [
            contextual_canary.as_str(),
            provider_token,
            opaque_secret_digest,
        ] {
            assert!(!returned_fields.contains(rejected), "{returned_fields}");
            assert!(!debug.contains(rejected), "{debug}");
            assert!(!serialized.contains(rejected), "{serialized}");
        }
        assert!(hit.description.contains("https://infura.io"), "{hit:?}");
        assert_eq!(
            hit.signature,
            "SecretWriteThenNetwork|e:legacy-event-41:41|e:legacy-event-42:42"
        );
        assert!(signature_references_live_event(
            &hit.signature,
            &[secret, network]
        ));
    }

    #[test]
    fn batch_signature_expiry_matches_single_calls_for_private_and_legacy_events() {
        let secret = format!("ghp_{}", "Q".repeat(36));
        let mut current = ev("2026-01-01T02:00:00+02:00".into(), EventKind::Network);
        current.sequence = 41;
        current.event_id = secret.clone();
        current.metadata.insert(
            "host".into(),
            format!("https://operator:{secret}@mainnet.infura.io/v3/providerToken123456789"),
        );
        current.metadata.insert(
            "path".into(),
            format!("/Users/alice/private/{secret}/config.yaml"),
        );
        let legacy = ev("2026-01-02T00:00:00Z".into(), EventKind::FileWrite);
        // Projection strips terminal controls before timestamp matching. A
        // batch must not accidentally index unprojected timestamps instead.
        let mut projected_timestamp = ev("2026-01-03T00:00:00Z".into(), EventKind::FileWrite);
        projected_timestamp.timestamp = "\x1b[31m2026-01-03T00:00:00Z".into();
        let mut invalid_timestamp = ev("not a timestamp".into(), EventKind::FileDelete);
        invalid_timestamp.sequence = 7;
        let events = vec![current, legacy, projected_timestamp, invalid_timestamp];
        let original = events.clone();
        let batch = LiveCorrelationEvents::new(&events);
        assert_eq!(events, original, "projection must not mutate caller events");
        assert_eq!(batch.events[0].event_id, "legacy-event-41");
        assert!(batch.events[0]
            .metadata
            .values()
            .all(|value| !value.contains(&secret)));
        assert_eq!(
            batch.events[0].metadata.get("host").map(String::as_str),
            Some("[REDACTED:GitHub PAT]")
        );

        for (signature, expected) in [
            ("MassFileDeletion|e:legacy-event-41:41", true),
            ("MassFileDeletion|e:old:opaque:id:41", true),
            ("MassFileDeletion|e::7", true),
            ("MassFileDeletion|e:zero:0", false),
            ("MassFileDeletion|e:dead:999", false),
            ("MassFileDeletion|t:2026-01-01T00:00:00Z", true),
            ("MassFileDeletion|2026-01-02T02:00:00+02:00", true),
            ("MassFileDeletion|t:2026-01-03T00:00:00Z", true),
            ("MassFileDeletion|t:2025-01-01T00:00:00Z", false),
            ("MassFileDeletion|e:missing-separator", false),
            ("MassFileDeletion|e:bad:not-a-number", false),
            ("MassFileDeletion|e:bad:18446744073709551616", false),
            ("MassFileDeletion|t:not a timestamp", false),
            ("MassFileDeletion|not a timestamp", false),
            ("MassFileDeletion|e:bad:no|t:bad|e:live:41", true),
            ("MassFileDeletion|e:dead:999|e:live:7", true),
            ("MassFileDeletion|", false),
            ("MassFileDeletion", false),
            ("", false),
        ] {
            let single = signature_references_live_event(signature, &events);
            assert_eq!(single, expected, "single: {signature}");
            assert_eq!(batch.references_signature(signature), single, "{signature}");
            assert!(!LiveCorrelationEvents::new(&[]).references_signature(signature));
        }
    }

    #[test]
    fn correlation_hit_traits_project_direct_construction_and_hostile_deserialize() {
        let contextual_canary = format!("ghp_canary_{}", "H".repeat(30));
        let provider_token = "providerToken123456789";
        let direct = CorrelationHit {
            rule_id: RuleId::SecretWriteThenNetwork,
            severity: Severity::Critical,
            title: format!("Correlation {contextual_canary}"),
            description: format!(
                "Network to https://mainnet.infura.io/v3/{provider_token}?token={contextual_canary}"
            ),
            provenance: EventProvenance::Confirmed,
            signature: format!("attacker-prefix|e:{contextual_canary}:91|e:{provider_token}:92"),
        };
        let direct_debug = format!("{direct:?}");
        let direct_json = serde_json::to_string(&direct).expect("direct correlation JSON");
        for rejected in [&contextual_canary, provider_token] {
            assert!(!direct_debug.contains(rejected), "{direct_debug}");
            assert!(!direct_json.contains(rejected), "{direct_json}");
        }

        let deserialized: CorrelationHit = serde_json::from_value(serde_json::json!({
            "rule_id": "secret_write_then_network",
            "severity": "CRITICAL",
            "title": format!("Correlation {contextual_canary}"),
            "description": format!(
                "Network to https://mainnet.infura.io/v3/{provider_token}?token={contextual_canary}"
            ),
            "provenance": "confirmed",
            "signature": format!(
                "wrong-rule|e:{contextual_canary}:91|t:2026-01-01T00:00:00Z|e:{provider_token}:92"
            ),
        }))
        .expect("hostile correlation is projected on deserialize");
        let returned_fields = format!(
            "{}\n{}\n{}",
            deserialized.title, deserialized.description, deserialized.signature
        );
        for rejected in [&contextual_canary, provider_token] {
            assert!(!returned_fields.contains(rejected), "{returned_fields}");
        }
        assert_eq!(deserialized.rule_id, RuleId::SecretWriteThenNetwork);
        assert!(deserialized
            .signature
            .starts_with("SecretWriteThenNetwork|e:legacy-event-91:91|t:"));
        assert!(deserialized.signature.ends_with("|e:legacy-event-92:92"));

        let wire = serde_json::to_value(&deserialized).expect("correlation wire fields");
        for field in [
            "rule_id",
            "severity",
            "title",
            "description",
            "provenance",
            "signature",
        ] {
            assert!(wire.get(field).is_some(), "missing {field}: {wire}");
        }
    }

    #[test]
    fn direct_correlation_is_deterministic_without_event_id_tiebreakers() {
        let contextual_canary = format!("ghp_canary_{}", "D".repeat(30));
        let mut secret = ev(
            "2026-01-01T00:00:00+00:00".to_string(),
            EventKind::SecretWrite,
        );
        secret.event_id = format!("secret-{contextual_canary}");
        secret.sequence = 71;

        let mut early_network = ev("2026-01-01T00:00:05+00:00".to_string(), EventKind::Network);
        early_network.event_id = format!("early-{contextual_canary}");
        early_network.sequence = 72;
        early_network.metadata.insert(
            "host".to_string(),
            "https://mainnet.infura.io/v3/firstProviderToken123".to_string(),
        );

        let mut late_network = ev("2026-01-01T00:00:06+00:00".to_string(), EventKind::Network);
        late_network.event_id = format!("late-{contextual_canary}");
        late_network.sequence = 73;
        late_network.metadata.insert(
            "host".to_string(),
            "https://mainnet.infura.io/v3/secondProviderToken456".to_string(),
        );

        let first_order = vec![late_network.clone(), secret.clone(), early_network.clone()];
        let reverse_order = vec![early_network, secret, late_network];
        let select = |events: &[TypedEvent]| {
            correlate(events, "2026-01-01T00:00:10+00:00")
                .into_iter()
                .find(|hit| hit.rule_id == RuleId::SecretWriteThenNetwork)
                .expect("deterministic match")
        };
        let first = select(&first_order);
        let second = select(&reverse_order);
        assert_eq!(first.signature, second.signature);
        assert_eq!(first.description, second.description);
        assert_eq!(
            first.signature,
            "SecretWriteThenNetwork|e:legacy-event-71:71|e:legacy-event-72:72"
        );
        assert!(!format!("{first:?}").contains(&contextual_canary));
    }

    #[test]
    fn same_timestamp_events_follow_strict_sequence_order() {
        let base = Timestamp::now();
        let timestamp = utc::rfc3339(base);
        let mut secret = ev(timestamp.clone(), EventKind::SecretWrite);
        secret.event_id = "event-secret".to_string();
        secret.sequence = 41;
        let mut network = ev(timestamp, EventKind::Network);
        network.event_id = "event-network".to_string();
        network.sequence = 42;
        let hits = correlate(&[secret, network], &utc::rfc3339(base));
        assert!(fired(&hits, RuleId::SecretWriteThenNetwork));
    }

    #[test]
    fn clock_rollback_keeps_durable_prior_event_conservatively_live() {
        let base = Timestamp::now();
        let mut secret = ev(ts(base, 10), EventKind::SecretWrite);
        secret.event_id = "future-secret".to_string();
        secret.sequence = 71;
        let mut network = ev(ts(base, 0), EventKind::Network);
        network.event_id = "current-network".to_string();
        network.sequence = 72;
        let hits = correlate(&[secret, network], &utc::rfc3339(base));
        assert!(fired(&hits, RuleId::SecretWriteThenNetwork));
    }

    #[test]
    fn unresolved_correlation_enforces_without_claiming_execution() {
        let base = Timestamp::now();
        let mut secret = ev(ts(base, -10), EventKind::SecretWrite);
        secret.event_id = "unresolved-secret".to_string();
        secret.sequence = 81;
        secret.provenance = EventProvenance::Unresolved;
        let mut network = ev(ts(base, -1), EventKind::Network);
        network.event_id = "confirmed-network".to_string();
        network.sequence = 82;
        let hit = correlate(&[secret, network], &utc::rfc3339(base))
            .into_iter()
            .find(|hit| hit.rule_id == RuleId::SecretWriteThenNetwork)
            .expect("conservative correlation");
        assert_eq!(hit.provenance, EventProvenance::Unresolved);
        assert!(hit.description.contains("does not assert"));
        assert!(!hit.description.contains(" ran "));
    }

    // --- helpers + isolation -------------------------------------------------

    #[test]
    fn empty_events_yield_no_hits() {
        let base = Timestamp::now();
        assert!(correlate(&[], &utc::rfc3339(base)).is_empty());
    }

    #[test]
    fn malformed_now_is_safe_no_hits() {
        // A clock string that does not parse must never fabricate a correlation.
        let events = vec![
            ev(
                "2026-01-01T00:00:00+00:00".to_string(),
                EventKind::SecretWrite,
            ),
            ev("2026-01-01T00:00:05+00:00".to_string(), EventKind::Network),
        ];
        let hits = correlate(&events, "not-a-timestamp");
        assert!(hits.is_empty());
    }

    #[test]
    fn is_dependency_manifest_matches_known_and_rejects_others() {
        assert!(is_dependency_manifest("package.json"));
        assert!(is_dependency_manifest("Cargo.toml"));
        assert!(is_dependency_manifest("requirements.txt"));
        assert!(is_dependency_manifest("go.mod"));
        assert!(is_dependency_manifest("pnpm-lock.yaml"));
        assert!(is_dependency_manifest("pnpm-lock.yml"));
        assert!(is_dependency_manifest("package-lock.json"));
        assert!(!is_dependency_manifest("main.rs"));
        assert!(!is_dependency_manifest("README.md"));
        // A `contains("pnpm-lock")` would wrongly match a backup-named file; the
        // exact-match family must reject anything but the real lockfile basename.
        assert!(!is_dependency_manifest("notes-pnpm-lock-backup.txt"));
        assert!(!is_dependency_manifest("pnpm-lock.yaml.bak"));
    }

    #[test]
    fn basename_splits_both_separators() {
        assert_eq!(basename("a/b/c.txt"), "c.txt");
        assert_eq!(basename("a\\b\\c.txt"), "c.txt");
        assert_eq!(basename("nodir"), "nodir");
    }
}

#[cfg(test)]
mod selected_domain_privacy_tests {
    use super::*;

    #[test]
    fn bare_selected_dns_identity_survives_privacy_without_changing_url_semantics() {
        for host in ["0x7f.0x", "0x.0x", "0x7f.0x."] {
            assert_eq!(privacy_project_endpoint(host), host);
            assert_eq!(
                privacy_project_endpoint(&privacy_project_endpoint(host)),
                host
            );
        }
        assert_eq!(privacy_project_endpoint("0X7F.0X"), "0x7f.0x");
        assert_eq!(privacy_project_endpoint("127.0.0.0"), "127.0.0.0");
        assert_eq!(privacy_project_endpoint("0x7f.1"), "127.0.0.1");
        // Raw URLs still have no client provenance at this privacy boundary.
        assert_eq!(
            privacy_project_endpoint("https://0x7f.0x/path"),
            "https://127.0.0.0"
        );
    }

    #[test]
    fn selected_domains_survive_typed_event_and_prototype_trait_roundtrips() {
        for host in ["0x7f.0x", "127.0.0.0"] {
            let event =
                TypedEvent::new("2026-01-01T00:00:00Z", EventKind::Network, "network_egress")
                    .with_meta("host", host)
                    .with_meta("domain", host);
            let prototype = EventPrototype {
                kind: EventKind::Network,
                rule_id: "network_egress".into(),
                metadata: event.metadata.clone(),
            };
            let wire = serde_json::to_string(&event).unwrap();
            let restored: TypedEvent = serde_json::from_str(&wire).unwrap();
            let prototype_wire = serde_json::to_string(&prototype).unwrap();
            let restored_prototype: EventPrototype = serde_json::from_str(&prototype_wire).unwrap();
            for key in ["host", "domain"] {
                assert_eq!(restored.metadata[key], host);
                assert_eq!(restored_prototype.metadata[key], host);
            }
        }
    }

    #[test]
    fn failed_endpoint_parsing_never_retains_opaque_endpoint_text() {
        for value in [
            "providerToken123456789.0x7f.0x",
            "https://providerToken123456789.0x7f.0x/private",
            "https://[malformed-providerToken123456789",
            "[REDACTED:providerToken123456789]",
            "[REDACTED:foo]providerToken123456789.0x7f.0x",
            "[REDACTED:invalid_endpoint]providerToken123456789",
        ] {
            assert_eq!(
                privacy_project_endpoint(value),
                "[REDACTED:invalid_endpoint]"
            );
        }
        for (value, expected) in [
            ("rpc.example", "rpc.example"),
            ("127.0.0.1", "127.0.0.1"),
            ("[::1]", "[::1]"),
            (
                "https://rpc.example:8443/private",
                "https://rpc.example:8443",
            ),
            ("[REDACTED:GitHub PAT]", "[REDACTED:GitHub PAT]"),
            ("[REDACTED:invalid_endpoint]", "[REDACTED:invalid_endpoint]"),
        ] {
            assert_eq!(privacy_project_endpoint(value), expected, "{value}");
        }
        let event = TypedEvent::new("2026-01-01T00:00:00Z", EventKind::Network, "network_egress")
            .with_meta("host", "providerToken123456789.0x7f.0x");
        let wire = serde_json::to_string(&event).unwrap();
        assert!(!wire.contains("providerToken123456789"));
        let restored: TypedEvent = serde_json::from_str(&wire).unwrap();
        assert_eq!(restored.metadata["host"], "[REDACTED:invalid_endpoint]");
    }

    #[test]
    fn selected_domain_exception_keeps_rpc_and_credential_projection() {
        let canary = format!("ghp_canary_{}", "C".repeat(30));
        let provider_token = "providerToken123456789";
        for value in [
            format!("https://operator:{canary}@0x7f.0x/private?token={canary}"),
            format!("https://mainnet.infura.io/v3/{provider_token}?token={canary}"),
            format!("{provider_token}.0x7f.0x"),
        ] {
            let projected = privacy_project_endpoint(&value);
            assert!(!projected.contains(&canary), "{projected}");
            assert!(!projected.contains(provider_token), "{projected}");
        }
    }
}
