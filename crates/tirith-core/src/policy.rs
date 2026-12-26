use etcetera::BaseStrategy;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use crate::agent_origin::AgentOrigin;
use crate::policy_snapshot::{self as snapshot, InputReader, PolicySource};
use crate::utc;

#[path = "policy_bounded_runtime.rs"]
mod bounded_runtime;
#[doc(hidden)]
pub use bounded_runtime::BoundedRuntimePolicyInputs;
pub(crate) use bounded_runtime::{
    bounded_runtime_refused, read_bounded_user_list, refuse_bounded_runtime_if_needed,
    user_list_reader,
};

std::thread_local! {
    static CHECK_OFFLINE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
    static POLICY_DIAGNOSTIC_CAPTURES: std::cell::RefCell<Vec<PolicyDiagnosticCaptureState>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Scope the caller's network mode to this synchronous check. An explicit
/// online request is distinct from no check on a daemon started offline.
/// Nested calls cannot relax an outer offline check. Offline discovery still
/// resolves enrollment, credentials, cache and failure policy.
pub fn with_check_offline<T>(offline: bool, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<bool>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CHECK_OFFLINE.set(self.0);
        }
    }

    let _restore = Restore(CHECK_OFFLINE.replace(Some(offline || check_offline())));
    f()
}

pub(crate) fn scoped_check_offline() -> Option<bool> {
    CHECK_OFFLINE.get()
}

pub(crate) fn check_offline() -> bool {
    scoped_check_offline().unwrap_or(false)
}

#[derive(Default)]
struct PolicyDiagnosticCaptureState {
    discard: bool,
    messages: Vec<String>,
    frozen_dlp_custom_patterns: Option<Vec<String>>,
}

/// A thread-scoped diagnostic sink for policy discovery/loading. JSON protocol
/// boundaries keep this guard alive while policy-dependent work runs, drain the
/// messages into their one structured response, and therefore never leak a raw
/// attacker-controlled path or parser diagnostic to stderr.
pub struct PolicyDiagnosticCapture {
    active: bool,
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl PolicyDiagnosticCapture {
    pub fn start() -> Self {
        POLICY_DIAGNOSTIC_CAPTURES.with(|captures| {
            let discard = captures.borrow().iter().any(|capture| capture.discard);
            captures.borrow_mut().push(PolicyDiagnosticCaptureState {
                discard,
                ..Default::default()
            })
        });
        Self {
            active: true,
            _not_send: std::marker::PhantomData,
        }
    }

    /// Keep internal protocol routes silent, including nested normal captures.
    /// Suppressed diagnostics are not formatted or retained in memory.
    pub fn start_silent() -> Self {
        let capture = Self::start();
        POLICY_DIAGNOSTIC_CAPTURES.with(|captures| {
            captures.borrow_mut().last_mut().unwrap().discard = true;
        });
        capture
    }

    /// Drain messages accumulated by the innermost active capture without
    /// ending it. Later policy loads in the same invocation remain captured.
    pub fn drain(&self) -> Vec<String> {
        if !self.active {
            return Vec::new();
        }
        drain_captured_policy_diagnostics()
    }
}

/// Drain the innermost active policy diagnostic capture, or return an empty
/// list when the caller is not inside a captured JSON invocation.
pub fn drain_captured_policy_diagnostics() -> Vec<String> {
    POLICY_DIAGNOSTIC_CAPTURES.with(|captures| {
        captures
            .borrow_mut()
            .last_mut()
            .map(|capture| std::mem::take(&mut capture.messages))
            .unwrap_or_default()
    })
}

/// Add a fully resolved custom-DLP plan to the active invocation. Plans are
/// merged monotonically: later policy rediscovery can strengthen the output
/// boundary but can never remove a pattern that protected an earlier field.
pub fn freeze_captured_policy_dlp_patterns(patterns: &[String]) {
    POLICY_DIAGNOSTIC_CAPTURES.with(|captures| {
        if let Some(capture) = captures.borrow_mut().last_mut() {
            let frozen = capture
                .frozen_dlp_custom_patterns
                .get_or_insert_with(Vec::new);
            for pattern in patterns {
                if !frozen.contains(pattern) {
                    frozen.push(pattern.clone());
                }
            }
        }
    });
}

/// Return the invocation's monotonic DLP-plan union, falling back to the
/// supplied plan when no capture is active. CLI boundaries call this after a
/// nested runner has completed policy discovery so body-derived receipt and
/// error fields use every policy snapshot observed by the transaction.
pub fn captured_policy_dlp_patterns_or(fallback: &[String]) -> Vec<String> {
    POLICY_DIAGNOSTIC_CAPTURES.with(|captures| {
        captures
            .borrow()
            .last()
            .and_then(|capture| capture.frozen_dlp_custom_patterns.clone())
            .unwrap_or_else(|| fallback.to_vec())
    })
}

/// Drain and terminal-safely redact captured diagnostics with the invocation's
/// frozen policy plan. `fallback` is used only outside a commands capture or if
/// a caller deliberately drains before freezing a plan.
pub fn drain_captured_policy_diagnostics_for_output(
    fallback: &crate::redact::CompiledCustomPatterns,
) -> Vec<String> {
    let (messages, frozen_compiled) = POLICY_DIAGNOSTIC_CAPTURES.with(|captures| {
        let mut captures = captures.borrow_mut();
        let Some(capture) = captures.last_mut().filter(|c| !c.messages.is_empty()) else {
            return (Vec::new(), None);
        };
        // Compile directly from this drain's frozen union. A later drain may
        // have additional patterns, even when this one had no diagnostics.
        let compiled = capture
            .frozen_dlp_custom_patterns
            .as_deref()
            .map(crate::redact::CompiledCustomPatterns::new_silent);
        (std::mem::take(&mut capture.messages), compiled)
    });
    let compiled = frozen_compiled.as_ref().unwrap_or(fallback);
    messages
        .into_iter()
        .map(|message| {
            let public = policy_diagnostic_text(&message);
            let configured = crate::redact::redact_sanitize_redact_with_compiled(&public, compiled);
            let public = policy_diagnostic_text(&configured);
            crate::redact::redact_sanitize_redact_with_compiled(&public, compiled)
        })
        .collect()
}

impl Drop for PolicyDiagnosticCapture {
    fn drop(&mut self) {
        if self.active {
            POLICY_DIAGNOSTIC_CAPTURES.with(|captures| {
                let mut captures = captures.borrow_mut();
                if let Some(patterns) = captures
                    .pop()
                    .and_then(|capture| capture.frozen_dlp_custom_patterns)
                {
                    if let Some(parent) = captures.last_mut() {
                        let frozen = parent
                            .frozen_dlp_custom_patterns
                            .get_or_insert_with(Vec::new);
                        for pattern in patterns {
                            if !frozen.contains(&pattern) {
                                frozen.push(pattern);
                            }
                        }
                    }
                }
            });
            self.active = false;
        }
    }
}

fn emit_policy_diagnostic(arguments: std::fmt::Arguments<'_>) {
    if POLICY_DIAGNOSTIC_CAPTURES.with(|captures| {
        captures
            .borrow()
            .last()
            .is_some_and(|capture| capture.discard)
    }) {
        return;
    }
    let message = arguments.to_string();
    let captured = POLICY_DIAGNOSTIC_CAPTURES.with(|captures| {
        let mut captures = captures.borrow_mut();
        if let Some(active) = captures.last_mut() {
            active.messages.push(message.clone());
            true
        } else {
            false
        }
    });
    if !captured {
        // Callers that have not established an explicit capture still get a
        // built-in-DLP, terminal-safe single physical line. Custom patterns
        // require a captured, frozen invocation plan and are handled above.
        let message = policy_diagnostic_text(&message);
        let message = crate::output::sanitize_human_field(&message, &[]);
        let message = policy_diagnostic_text(&message);
        eprintln!("{message}");
    }
}

macro_rules! policy_diagnostic {
    ($($argument:tt)*) => {
        emit_policy_diagnostic(format_args!($($argument)*))
    };
}

/// How many distinct team notices one process remembers as already printed.
const TEAM_DIAGNOSTIC_MEMORY: usize = 64;

/// Bounded memory of the team notices this process already printed, keyed by
/// what the notice is about rather than its text (the grace warning's text
/// carries an hour count that changes while the process runs).
struct EmittedTeamDiagnostics {
    keys: std::collections::VecDeque<String>,
}
impl EmittedTeamDiagnostics {
    const fn new() -> Self {
        Self {
            keys: std::collections::VecDeque::new(),
        }
    }
    /// `true` the first time `key` is seen. A full memory forgets its oldest
    /// key, so a new distinct failure is always printed while memory stays
    /// bounded.
    fn first(&mut self, key: &str) -> bool {
        if self.keys.iter().any(|seen| seen == key) {
            return false;
        }
        if self.keys.len() >= TEAM_DIAGNOSTIC_MEMORY {
            self.keys.pop_front();
        }
        self.keys.push_back(key.to_owned());
        true
    }
}

/// Team-policy notices print once per process on stderr (a command, or a
/// long-lived MCP server or gateway, may resolve policy many times). `key`
/// names what the notice is about. An explicit capture always receives them.
fn emit_team_policy_diagnostic(key: String, message: String) {
    let captured = POLICY_DIAGNOSTIC_CAPTURES.with(|captures| !captures.borrow().is_empty());
    if !captured {
        static EMITTED: std::sync::Mutex<EmittedTeamDiagnostics> =
            std::sync::Mutex::new(EmittedTeamDiagnostics::new());
        let first = EMITTED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .first(&key);
        if !first {
            return;
        }
    }
    policy_diagnostic!("{message}");
}

const TEAM_SYNC_HINT: &str = "Run `tirith policy team enrollment status` for the IDs, then `tirith policy team enrollment sync --expected-connection-id ID --expected-activation-id ID`";
const TEAM_DISABLE_HINT: &str =
    "`tirith policy team enrollment disable --expected-activation-id ID` (works offline)";

/// The grace-period warning and its once-per-process key. The key is the
/// expiry, which is fixed for one cached document, while the text reports the
/// current age.
fn team_grace_diagnostic(expires_unix_ms: u64, age_seconds: u64) -> (String, String) {
    let until = i64::try_from(expires_unix_ms)
        .ok()
        .and_then(|ms| Timestamp::from_millisecond(ms).ok())
        .map(utc::rfc3339)
        .unwrap_or_else(|| "the end of its grace period".into());
    (
        format!("grace:{expires_unix_ms}"),
        format!(
            "tirith: warning: team policy cache is {} hours old and could not be refreshed; enforcing the last-known-good team policy until {until}, after which every command is blocked (fail closed). A background refresh runs automatically when the team server is reachable. {TEAM_SYNC_HINT}.",
            age_seconds / 3600
        ),
    )
}

fn team_enrollment_refusal_message(
    error: crate::policy_team_enrollment::EnrollmentError,
) -> String {
    use crate::policy_team_enrollment::EnrollmentError as E;
    let next = match error {
        E::StaleCache => format!(
            "The team policy server could not be reached for longer than the offline grace period. Reconnect, then: {TEAM_SYNC_HINT}. To leave team policy instead: {TEAM_DISABLE_HINT}."
        ),
        E::ChangedConnection => format!(
            "The selected team connection changed after activation. Re-activate with `tirith policy team enrollment activate`, or leave team policy with {TEAM_DISABLE_HINT}."
        ),
        E::InvalidRecord => "Repair it with `tirith policy team enrollment repair --remove-malformed`.".to_string(),
        _ => format!(
            "Run `tirith policy team enrollment status` for details; {TEAM_SYNC_HINT}, or leave team policy with {TEAM_DISABLE_HINT}."
        ),
    };
    format!(
        "tirith: team policy is enrolled but unusable ({error}); every command is blocked (fail closed). {next}"
    )
}

/// The second policy authority found next to an enrolled team policy.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CompetingAuthority {
    /// An organization policy at this path.
    Organization(String),
    /// TIRITH_SERVER_URL and TIRITH_API_KEY in the environment.
    Environment,
    /// A trusted local policy at this path that configures a legacy server.
    LocalPolicyServer(String),
}

/// The message names the competing authority and how to remove it. The hint
/// is chosen by the authority's kind, never by searching the message text
/// (a path can contain any word).
fn team_authority_conflict_message(authority: &CompetingAuthority) -> String {
    let (what, keep) = match authority {
        CompetingAuthority::Organization(path) => (
            format!("also has an organization policy ({path})"),
            "ask the organization operator to remove the organization policy,",
        ),
        CompetingAuthority::Environment => (
            "TIRITH_SERVER_URL and TIRITH_API_KEY are both set (a legacy policy server)"
                .to_string(),
            "unset TIRITH_SERVER_URL and TIRITH_API_KEY in this environment,",
        ),
        CompetingAuthority::LocalPolicyServer(path) => (
            format!("its local policy ({path}) configures a legacy policy_server_url"),
            "remove policy_server_url and policy_server_api_key from that file,",
        ),
    };
    format!(
        "tirith: team policy is blocked: this device is enrolled in team policy and {what}. Two policy authorities have no defined precedence, so every command is blocked (fail closed). Keep one authority: {keep} or leave team policy with {TEAM_DISABLE_HINT}."
    )
}

fn team_authority_conflict(authority: CompetingAuthority) -> crate::policy_team::ErrorCode {
    emit_team_policy_diagnostic(
        format!("conflict:{authority:?}"),
        team_authority_conflict_message(&authority),
    );
    crate::policy_team::ErrorCode::Forbidden
}

/// A named scan profile for reusable filter configurations.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanProfile {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub fail_on: Option<String>,
    #[serde(default)]
    pub ignore: Vec<String>,
}

use crate::verdict::{RuleId, Severity};

/// Try both `.yaml` and `.yml` extensions in a directory.
fn find_policy_in_dir(dir: &Path) -> Option<PathBuf> {
    let yaml = dir.join("policy.yaml");
    // `Path::exists` follows the final symlink and therefore treats a dangling
    // named policy as absent. Retain the directory entry so the scoped loader
    // can diagnose it and fail closed instead of silently using defaults.
    let yaml_exists = crate::policy_discovery::entry_exists(&yaml, false);
    snapshot::observe_discovery(&yaml, false, yaml_exists);
    if yaml_exists && !snapshot::is_capturing() {
        return Some(yaml);
    }
    // Capture the complete named-candidate set even when YAML wins. An owned
    // absent-to-present YAML publication must not remove an unrelated YML
    // discovery witness from a multi-step operation's external-input guard.
    // This observes only entry presence; an unselected document is not read.
    let yml = dir.join("policy.yml");
    let yml_exists = crate::policy_discovery::entry_exists(&yml, false);
    snapshot::observe_discovery(&yml, false, yml_exists);
    if yaml_exists {
        return Some(yaml);
    }
    if yml_exists {
        return Some(yml);
    }
    None
}

/// Default `schema_version` for serde: shipping policies omit it and are v1
/// (`u32::default()` of 0 would falsely flag them older than any migration).
fn default_schema_version() -> u32 {
    1
}

/// M8 ch1 — `context_guard_enabled` defaults to `true` (fresh/pre-M8 policies
/// opt in to context detection). Set `false` to silence the rule.
fn default_context_guard_enabled() -> bool {
    true
}

/// F8/F9 — provenance of a loaded [`Policy`]: which discovery branch produced
/// it. Stamped by the loader from the branch that MATCHED, never read from the
/// YAML (`#[serde(skip)]` on the `Policy::scope` field), so a repo cannot spoof
/// a wider trust scope by declaring one in its `.tirith/policy.yaml`.
///
/// Only [`PolicyScope::Repo`] is treated as untrusted: a repo checkout is
/// attacker-controllable content, so its policy is neutralized down to
/// tightening-only via [`Policy::sanitize_repo_scoped`]. Org/User/Remote/Default
/// are operator-controlled and honored in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyScope {
    /// Loaded from a repo-local `.tirith/policy.yaml` (walk-up to `.git`).
    /// UNTRUSTED — may only tighten; suppression/bypass/exfil fields are reset.
    Repo,
    /// Loaded from the user config dir (`~/.config/tirith/policy.yaml`). Trusted.
    User,
    /// Loaded from `TIRITH_POLICY_ROOT/.tirith/policy.yaml` (org/CI mount). Trusted.
    Org,
    /// Loaded from a remote policy server fetch. Trusted (operator-configured).
    Remote,
    /// No policy file found anywhere — the built-in defaults. The DEFAULT and a
    /// NON-repo (trusted) value, so a freshly `Policy::default()`-constructed
    /// policy is never mistaken for repo-scoped and accidentally sanitized.
    #[default]
    Default,
}

#[derive(Clone, Copy)]
enum PolicyReadMode {
    TrustedBaseline,
    UntrustedRepository,
}

/// Read a repository policy beneath its discovered repository scope without
/// ever re-resolving `.tirith` or the final policy name from the filesystem
/// root. A checkout controls both entries, so either becoming a symlink is a
/// fail-closed read error; trusted User/Org policy uses a separate reader and
/// may still be a deliberate Nix/Home Manager final symlink.
pub(crate) fn read_repository_policy(
    path: &Path,
) -> Result<Vec<u8>, crate::util::OpenRegularError> {
    let invalid_shape = || {
        crate::util::OpenRegularError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "repository policy path is not repo/.tirith/policy.yaml or policy.yml",
        ))
    };
    let policy_name = path.file_name().ok_or_else(invalid_shape)?;
    if policy_name != "policy.yaml" && policy_name != "policy.yml" {
        return Err(invalid_shape());
    }
    let policy_dir = path.parent().ok_or_else(invalid_shape)?;
    if policy_dir.file_name() != Some(std::ffi::OsStr::new(".tirith")) {
        return Err(invalid_shape());
    }
    let repo_root = policy_dir.parent().ok_or_else(invalid_shape)?;
    let destination =
        crate::util::ContainedAtomicFile::prepare(repo_root, path, false).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                crate::util::OpenRegularError::NotFound
            } else {
                crate::util::OpenRegularError::Io(error)
            }
        })?;
    destination.read_capped(POLICY_FILE_READ_CAP)
}

impl PolicyScope {
    /// Canonical lowercase scope label (matches the JSON `policy_scope` field).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Repo => "repo",
            Self::User => "user",
            Self::Org => "org",
            Self::Remote => "remote",
            Self::Default => "default",
        }
    }
}

/// Policy configuration loaded from YAML.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// Path this policy was loaded from.
    #[serde(skip)]
    pub path: Option<String>,

    /// F8/F9 — discovery provenance (which branch loaded this policy). NOT
    /// deserialized (`#[serde(skip)]`): a repo YAML can never set it, so it is a
    /// spoof-proof trust signal. Stamped by the loader; drives
    /// [`Self::sanitize_repo_scoped`] (repo policies may only tighten).
    #[serde(skip)]
    pub scope: PolicyScope,

    /// Schema version (M5.5 F3). Omitted shipping policies are v1; forward
    /// migrations in [`crate::policy_migrations`] run on raw YAML pre-deserialize.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,

    /// Requested personal preset and reset ownership. Its concrete settings
    /// are materialized by the shared profile preview; this marker itself
    /// never changes enforcement and may not be supplied by a repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_profile: Option<crate::protection_profiles::ProfileSelection>,

    /// Fail mode: "open" (default) or "closed".
    pub fail_mode: FailMode,

    /// Allow TIRITH=0 bypass in interactive mode.
    pub allow_bypass_env: bool,

    /// Allow TIRITH=0 bypass in non-interactive mode.
    pub allow_bypass_env_noninteractive: bool,

    /// Paranoia tier (1-4).
    pub paranoia: u8,

    /// Severity overrides per rule.
    #[serde(default)]
    pub severity_overrides: HashMap<String, Severity>,

    /// Additional known domains (extends built-in list).
    #[serde(default)]
    pub additional_known_domains: Vec<String>,

    /// Allowlist: URL patterns that are always allowed.
    #[serde(default)]
    pub allowlist: Vec<String>,

    /// Blocklist: URL patterns that are always blocked.
    #[serde(default)]
    pub blocklist: Vec<String>,

    /// Approval rules: commands matching these rules require human approval.
    #[serde(default)]
    pub approval_rules: Vec<ApprovalRule>,

    /// Network deny list: block commands targeting these hosts/CIDRs.
    #[serde(default)]
    pub network_deny: Vec<String>,

    /// Network allow list: exempt these hosts/CIDRs from network deny.
    #[serde(default)]
    pub network_allow: Vec<String>,

    /// Webhook endpoints to notify on findings.
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,

    /// Checkpoint configuration (Pro+).
    #[serde(default)]
    pub checkpoints: CheckpointPolicyConfig,

    /// Scan configuration overrides.
    #[serde(default)]
    pub scan: ScanPolicyConfig,

    /// Per-rule allowlist scoping (Team).
    #[serde(default)]
    pub allowlist_rules: Vec<AllowlistRule>,

    /// Custom detection rules defined in YAML (Team).
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,

    /// Custom DLP redaction patterns (Team). Regex patterns applied alongside
    /// built-in patterns when redacting commands in audit logs and webhooks.
    /// Patterns over 1024 UTF-8 bytes are rejected by policy validation and
    /// skipped by best-effort runtime redaction for unvalidated policies.
    #[serde(default)]
    pub dlp_custom_patterns: Vec<String>,

    /// Extra prompt-injection seed regexes, layered on top of the built-in
    /// corpus. TIGHTENING: a repo may only ADD seeds (more detection), so this
    /// is KEPT by [`Self::sanitize_repo_scoped`] — never reset. Bad regexes are
    /// reported by `tirith policy validate` and skipped gracefully at compile
    /// time (see `prompt_injection::compile_seeds`); they never hard-fail load.
    #[serde(default)]
    pub injection_seeds_custom: Vec<String>,

    /// Trusted Web3 authorization (C07). MIXED direction, so it is neither
    /// wholly kept nor wholly reset: [`crate::web3_policy::Web3GuardPolicy::merge_repo_scoped`]
    /// resets every grant-bearing field (networks, aliases, allowed signers,
    /// approval key ids) while unioning denials and taking the stricter action.
    #[serde(default)]
    pub web3_guard: crate::web3_policy::Web3GuardPolicy,

    /// Trusted untrusted-task gate (C07). Every field is restriction-shaped, so
    /// [`crate::web3_policy::TaskGatePolicy::merge_repo_scoped`] keeps a repo's
    /// stricter mode and larger denial sets and refuses a relaxation.
    #[serde(default)]
    pub task_gate: crate::web3_policy::TaskGatePolicy,

    /// Opt-in: downgrade an injection-ONLY MCP `Block` to a redacted `Warn`
    /// instead of blocking the whole tool result. WEAKENING (it relaxes the
    /// default block), so this is RESET by [`Self::sanitize_repo_scoped`] — only
    /// a user/org-scope policy may enable it; a repo policy cannot.
    #[serde(default)]
    pub mcp_redact_injection: bool,

    /// Require explicit acknowledgement for warn findings in interactive mode.
    #[serde(default)]
    pub strict_warn: bool,

    /// Per-rule action overrides: force action for specific rules (upgrade only: "block").
    #[serde(default)]
    pub action_overrides: HashMap<String, String>,

    /// Escalation rules: upgrade action based on session history or finding count.
    #[serde(default)]
    pub escalation: Vec<crate::escalation::EscalationRule>,

    /// URL of the centralized policy server (e.g., "https://policy.example.com").
    #[serde(default)]
    pub policy_server_url: Option<String>,
    /// API key for authenticating with the policy server.
    #[serde(default)]
    pub policy_server_api_key: Option<String>,
    /// Fail mode for remote policy fetch: "open" (default), "closed", or "cached".
    #[serde(default)]
    pub policy_fetch_fail_mode: Option<String>,
    /// Whether to enforce the fetch fail mode strictly (ignore local fallback on auth errors).
    #[serde(default)]
    pub enforce_fail_mode: Option<bool>,

    /// Team policy only: hours an enrolled device keeps enforcing this team
    /// policy after its 24 hour cache has expired and could not be refreshed
    /// (default 72, maximum 720, 0 = fail closed at 24 hours). Read only from
    /// the team authority's own document; local and repository values have no
    /// effect (a repository value is reset like other weakening fields).
    #[serde(default)]
    pub team_offline_grace_hours: Option<u32>,

    /// Threat intelligence configuration.
    #[serde(default)]
    pub threat_intel: ThreatIntelConfig,

    /// **M6 ch7** — package-reputation thresholds and actions (replaces the
    /// hard-coded aggregate-score constants). Empty keeps M6 ch6 behavior; see
    /// [`PackagePolicy`] and its `*_effective` helpers.
    #[serde(default)]
    pub package_policy: PackagePolicy,

    /// Per-agent governance rules (M4 item 8). Consulted via
    /// [`crate::escalation::apply_agent_rules`] in `post_process_verdict`: a
    /// `deny` match forces [`crate::verdict::Action::Block`] + an
    /// `AgentDeniedByPolicy` finding; `allow` is NOT a bypass. Enforced on every
    /// analysis path (the `TIRITH=0` interactive bypass currently skips it).
    /// Operator-trust model only — matched strings are caller-claimed, not
    /// adversary-resistant (see `docs/agent-governance-design.md`).
    #[serde(default)]
    pub agent_rules: AgentRules,

    /// **M7 ch2** — repo-specific patterns `tirith share`/`redact` scrub before
    /// sending content out. Customer/tenant/case IDs are repo-specific so they
    /// live here; cross-org signals ship in `share_patterns.toml`. Empty default.
    #[serde(default)]
    pub share: ShareConfig,

    /// **M8 ch1** — operational-context guard switch. When `true` (default),
    /// `rules::context` flags destructive/write/credential commands against
    /// labeled-production contexts. `false` keeps labels readable for status.
    #[serde(default = "default_context_guard_enabled")]
    pub context_guard_enabled: bool,

    /// **M8 ch1** — operator-supplied destructive verbs per provider. Keys are
    /// provider strings; values are verbs that escalate to
    /// `ContextProdDestructiveCommand` (High) when seen in the first three
    /// positions. Widens the shipped `rules::context` tables without code changes.
    #[serde(default)]
    pub context_destructive_verbs: HashMap<String, Vec<String>>,

    /// **M8 ch1** — `provider:context` → criticality map, populated by
    /// [`Policy::load_context_labels`] from user- and repo-scope label files
    /// (trusted user labels win; repo may only add or raise criticality). NOT
    /// serialized — labels live in their own file. Values:
    /// `critical`/`production`/`prod`/`live`/`p0`/`p1` (case-insensitive).
    #[serde(skip)]
    pub context_labels: BTreeMap<String, String>,

    /// **M8 ch2** — `host` (or `user@host`) → criticality map for SSH, populated
    /// by [`Policy::load_ssh_host_labels`] with the same trusted precedence.
    /// Matcher evaluates exact `user@host` and bare host labels together, with
    /// any critical value taking precedence; `~/.ssh/config` aliases are
    /// resolved at label time so the file stores the FINAL hostname. Only
    /// critical/prod-tier values fire the rule; others document the inventory.
    #[serde(skip)]
    pub ssh_host_labels: BTreeMap<String, String>,

    /// **M8 ch3** — gate `apply` behind a recorded plan hash. When `true`, the
    /// `rules::iac` apply gate fires `IacApplyWithoutPlan` (no plan) /
    /// `IacPlanHashMismatch` (unrecorded plan SHA-256), both High. `false`
    /// (default) leaves `iac` advisory. Toggled by `tirith iac
    /// require-plan-before-apply on|off`.
    #[serde(default)]
    pub iac_require_plan_before_apply: bool,

    /// **M8 ch4** — when `true`, an active `state_dir()/sudo-session.json`
    /// (from `tirith sudo session start --reason`) downgrades the five sudo
    /// rules High→Medium. `false` (default) leaves the session file
    /// status-only — every sudo rule fires at baseline High. Toggled by
    /// `tirith sudo require-reason on|off`.
    #[serde(default)]
    pub sudo_require_reason: bool,

    /// **M8 ch4** — default `tirith sudo session start` TTL in seconds. `None`
    /// falls back to [`crate::sudo_session::DEFAULT_SESSION_TTL_SECS`] (30 min).
    /// CLI-default only; the rule module never reads it.
    #[serde(default)]
    pub sudo_session_ttl: Option<u64>,

    /// **M9 ch4** — env-var lifecycle guard. When `true`, the two
    /// [`crate::env_guard`] exec-path rules fire from `engine::analyze`
    /// (`EnvSensitiveExposedToUnknownScript` High, `EnvPrintenvToNetworkSink`
    /// Medium). `false` (default) leaves only the `tirith env diff|explain`
    /// surfaces. Toggled by `tirith env guard on|off`.
    #[serde(default)]
    pub env_guard_enabled: bool,

    /// **M9 ch4** — user extension of the sensitive env-var name list, merged
    /// with the built-in typed sensitive-asset registry (which is always
    /// included). See [`crate::env_guard::effective_sensitive_vars`].
    #[serde(default)]
    pub env_guard_sensitive_vars: Vec<String>,

    /// **M9 ch5** — exec-provenance/PATH-shadowing hot-path guard. When `true`,
    /// the three CHEAP (stat-free) [`crate::path_audit`] rules fire from
    /// `engine::analyze` in Exec context: `ExecInTmp`/`ExecInRepoBin` (Medium)
    /// and `PathWritableDirBeforeSystem` (High). The seven EXPENSIVE provenance
    /// signals NEVER fire on the hot path (only under `tirith exec`/`path`).
    /// `false` (default) fires nothing here. Toggled by `tirith path guard on|off`.
    #[serde(default)]
    pub exec_guard_enabled: bool,

    /// Refuse every agent-skill install and update (`npx skills add`,
    /// `gh skill install`, and similar) without downloading anything. `false`
    /// (default) checks a skill before it is installed instead. A repository
    /// may turn this on for its contributors, never off.
    #[serde(default)]
    pub block_skill_installs: bool,

    /// Wait until the drive has stored every audit-log entry before a command may
    /// run. `false` (default) hands the entry to the operating system and only
    /// fixes the order, so a power cut can lose the last entries but never
    /// damages the log. Only macOS separates the two; other systems always wait.
    /// A repository may turn this on, never off.
    #[serde(default)]
    pub audit_flush_to_disk: bool,

    /// **M9 ch6** — repo-hook/automation guard. When `true`, the exec hot path
    /// scans git/husky/lefthook/pre-commit hooks (+ `package.json` scripts,
    /// `.envrc`) when the leader is a hook-triggering command, surfacing
    /// `RepoHookNetworkCall`/`RepoHookCredentialRead`/`RepoHookSudo` for only the
    /// hook types that leader triggers. Per-repo mtime-cached 60s. `false`
    /// (default) fires nothing here. Toggled by `tirith hooks guard on|off`.
    #[serde(default)]
    pub hooks_guard_enabled: bool,

    /// **M10 ch5** — opt-in anomaly baseline (D2). When `true`, the exec/paste
    /// hot path records privacy-hashed observations to `state_dir()/baseline.jsonl`
    /// and appends Info-severity `AnomalyFirstTimeInThisRepo`/`AnomalyRareInBaseline`
    /// findings (never changing the action). `false` (default) does NO baseline
    /// I/O on the hot path. Toggled by `tirith baseline learn`.
    #[serde(default)]
    pub baseline_enabled: bool,

    /// **M12 ch1** — trusted install-source hosts for paste provenance.
    /// Consulted only by the `paste_provenance` rule (`PasteSourceMismatch`): a
    /// destination host NOT listed is a risk signal escalating a mismatch to
    /// High; a listed one keeps it at Info. Empty default (backward-compatible).
    /// Case-insensitive, exact-or-dot-suffix subdomain match (so `github.com`
    /// allows `objects.github.com` but not `evilgithub.com`).
    #[serde(default)]
    pub allowed_install_domains: Vec<String>,

    /// **C5a** — opt-in named MCP-gateway posture (aligned with the
    /// `ai-agent-heavy` template). `Option` so the gateway can tell "field
    /// omitted" (no opinion -> permissive built-in gateway defaults) from "field
    /// set" (`Some(Secure)` -> secure baseline fills the unset gateway-config
    /// knobs). TIGHTENING-only (the enum has no downgrade value), so this is
    /// KEPT by [`Self::sanitize_repo_scoped`] — a repo may opt in but can never
    /// weaken through it. Default `None` (backward-compatible). Read offline by
    /// the gateway via [`Self::discover_local_only`].
    #[serde(default)]
    pub gateway_profile: Option<GatewayProfile>,

    /// Presentation bookkeeping (NOT a policy knob). When this policy is repo-
    /// scoped, [`Self::sanitize_repo_scoped`] records here the YAML key name of
    /// every field whose hostile value it neutralized, so the UX layer can show
    /// the operator exactly which repo settings were ignored. Never serialized
    /// (`#[serde(skip)]`): a repo YAML can neither set nor read it. Empty unless
    /// `sanitize_repo_scoped` ran and found a non-default to reset.
    #[serde(skip)]
    pub neutralized_fields: Vec<&'static str>,
}

/// **M7 ch2** — `tirith share` policy configuration. Empty-default is the
/// supported forward-compat surface.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ShareConfig {
    /// Repo-specific regex patterns matched against `tirith share`/`redact`
    /// content; each match becomes `[REDACTED:customer_id]`. Patterns over 1024
    /// UTF-8 bytes are skipped with a warning. No shipped default (e.g.
    /// `CUST-\d{4,6}`).
    pub customer_id_patterns: Vec<String>,
}

/// Per-agent governance rules (M4 item 8). [`agent_decision`] walks `deny`
/// first (first match wins, beats any `allow`), then `allow`; `allow` is NOT a
/// bypass. No match → [`AgentDecision::Unspecified`] (verdict unchanged), as is
/// an `agent_origin == None`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentRules {
    /// Allow entries — matched (with no prior deny) → [`AgentDecision::Allowed`].
    pub allow: Vec<AgentMatcher>,
    /// Deny entries — matched → [`AgentDecision::Denied`] regardless of allow.
    pub deny: Vec<AgentMatcher>,
}

/// A single matcher in [`AgentRules`]: a closed `kind` plus an optional `name`
/// payload that, when present, must equal the variant's caller-claimed payload
/// (the `tool`/`client_name`/`provider`/`name` slot by kind). Matching is
/// case-sensitive exact (normalization deferred). See
/// `docs/agent-governance-design.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentMatcher {
    /// The [`AgentOrigin`] category this matcher binds to.
    pub kind: AgentOriginKind,
    /// Optional caller-claimed payload (the kind-specific slot). `Human`/`Gateway`
    /// have none, so a `name` with those kinds matches nothing (validation flags it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// M13 ch5 — OPTIONAL advisory predicate: expected filesystem-write scope.
    /// Does NOT affect matching (stays on `kind` + `name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem_write: Option<FilesystemWriteScope>,
    /// M13 ch5 — OPTIONAL advisory predicate: network-access treatment. Does not
    /// affect matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkPredicate>,
    /// M13 ch5 — OPTIONAL advisory predicate: whether the agent may read secrets.
    /// Does not affect matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets_access: Option<SecretsAccessPredicate>,
}

impl Default for AgentMatcher {
    /// `kind: human`, no name, no predicates. Exists for `..Default::default()`
    /// over the M13 predicate fields; every real site sets `kind`, so the
    /// `Human` default is never load-bearing.
    fn default() -> Self {
        Self {
            kind: AgentOriginKind::Human,
            name: None,
            filesystem_write: None,
            network: None,
            secrets_access: None,
        }
    }
}

impl AgentMatcher {
    /// Construct a matcher with `kind` + optional `name` and no M13 predicates
    /// (the pre-M13 shape); the predicate fields default to `None`.
    pub fn new(kind: AgentOriginKind, name: Option<String>) -> Self {
        Self {
            kind,
            name,
            filesystem_write: None,
            network: None,
            secrets_access: None,
        }
    }

    /// Construct a matcher carrying the M13 ch5 semantic predicates.
    pub fn with_predicates(
        kind: AgentOriginKind,
        name: Option<String>,
        filesystem_write: Option<FilesystemWriteScope>,
        network: Option<NetworkPredicate>,
        secrets_access: Option<SecretsAccessPredicate>,
    ) -> Self {
        Self {
            kind,
            name,
            filesystem_write,
            network,
            secrets_access,
        }
    }
}

/// M13 ch5 — filesystem-write scope predicate on an [`AgentMatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemWriteScope {
    /// Writes confined to the current repository working tree.
    RepoOnly,
    /// Writes allowed anywhere under the user's home directory.
    Home,
    /// Writes allowed anywhere on the filesystem.
    Everywhere,
}

/// M13 ch5 — network-access predicate on an [`AgentMatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkPredicate {
    /// Network access is permitted.
    Allow,
    /// Network access should be surfaced (warned) but not blocked.
    Warn,
    /// Network access should be blocked.
    Block,
}

/// M13 ch5 — secrets-access predicate on an [`AgentMatcher`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretsAccessPredicate {
    /// Reading secrets is permitted.
    Allow,
    /// Reading secrets should be blocked.
    Block,
}

impl FilesystemWriteScope {
    /// Parse from the CLI `--filesystem-write <v>` argument value.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "repo_only" | "repo-only" | "repo" => Some(Self::RepoOnly),
            "home" => Some(Self::Home),
            "everywhere" | "all" => Some(Self::Everywhere),
            _ => None,
        }
    }
    /// The canonical snake_case string (matches the serde representation).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RepoOnly => "repo_only",
            Self::Home => "home",
            Self::Everywhere => "everywhere",
        }
    }
}

impl NetworkPredicate {
    /// Parse from the CLI `--network <v>` argument value.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(Self::Allow),
            "warn" => Some(Self::Warn),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
    /// The canonical snake_case string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

impl SecretsAccessPredicate {
    /// Parse from the CLI `--secrets-access <v>` argument value.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(Self::Allow),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
    /// The canonical snake_case string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }
}

/// Closed enum mirroring the [`AgentOrigin`] discriminator (a separate type so
/// a `kind:` value deserializes without the payload, and an unknown kind is
/// rejected at load time rather than silently matching nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentOriginKind {
    Human,
    Agent,
    Mcp,
    Gateway,
    Ci,
    Ide,
}

impl AgentOriginKind {
    /// The discriminator string used by [`AgentOrigin::kind`] (explicit `match`
    /// so it cannot drift when a future variant lands).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::Mcp => "mcp",
            Self::Gateway => "gateway",
            Self::Ci => "ci",
            Self::Ide => "ide",
        }
    }

    /// Parse from the string [`AgentOrigin::kind`] returns (used by `tirith
    /// agent allow`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "human" => Some(Self::Human),
            "agent" => Some(Self::Agent),
            "mcp" => Some(Self::Mcp),
            "gateway" => Some(Self::Gateway),
            "ci" => Some(Self::Ci),
            "ide" => Some(Self::Ide),
            _ => None,
        }
    }
}

/// The outcome of consulting [`AgentRules`] against an [`AgentOrigin`] (pure
/// data from [`agent_decision`]). `Denied` forces
/// [`crate::verdict::Action::Block`] + an `AgentDeniedByPolicy` finding;
/// `Allowed`/`Unspecified` leave the verdict unchanged. `Allowed`/`Denied`
/// carry the matched matcher so `apply_agent_rules` can name the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentDecision {
    /// Matched an `allow` matcher with no prior `deny`. Carries that matcher.
    Allowed { matcher: AgentMatcher },
    /// Matched a `deny` matcher (beats any allow). Carries that matcher.
    Denied { matcher: AgentMatcher },
    /// No matcher in either list applied — the caller falls through.
    Unspecified,
}

/// Pure decision helper (consulted via `apply_agent_rules` in
/// `post_process_verdict`). Walks `deny` then `allow` in declaration order,
/// first match wins, else `Unspecified`. Per matcher: `kind` must equal
/// `origin.kind()`; a `Some(name)` must byte-equal the origin's caller-claimed
/// payload (a `name` on payloadless `human`/`gateway` matches nothing); `None`
/// matches every origin of that kind.
///
/// **Caller-trust caveat.** The compared strings are caller-controlled, so a
/// match is NOT proof of a trusted caller — use this for filtering/observability,
/// not as a security boundary. See `agent-governance-design.md`.
pub fn agent_decision(policy: &Policy, origin: &AgentOrigin) -> AgentDecision {
    if let Some(matcher) = policy
        .agent_rules
        .deny
        .iter()
        .find(|m| matcher_matches(m, origin))
    {
        return AgentDecision::Denied {
            matcher: matcher.clone(),
        };
    }
    if let Some(matcher) = policy
        .agent_rules
        .allow
        .iter()
        .find(|m| matcher_matches(m, origin))
    {
        return AgentDecision::Allowed {
            matcher: matcher.clone(),
        };
    }
    AgentDecision::Unspecified
}

/// True iff `kind` matches AND (no `name` filter OR the filter byte-equals the
/// origin's caller-claimed payload).
fn matcher_matches(matcher: &AgentMatcher, origin: &AgentOrigin) -> bool {
    if matcher.kind.as_str() != origin.kind() {
        return false;
    }
    let Some(expected) = matcher.name.as_deref() else {
        return true;
    };
    match (matcher.kind, origin) {
        (AgentOriginKind::Agent, AgentOrigin::Agent { tool, .. }) => tool == expected,
        (AgentOriginKind::Mcp, AgentOrigin::Mcp { client_name, .. }) => client_name == expected,
        (AgentOriginKind::Ci, AgentOrigin::Ci { provider }) => {
            provider.as_deref() == Some(expected)
        }
        (AgentOriginKind::Ide, AgentOrigin::Ide { name }) => name == expected,
        // Human / Gateway carry no payload — a `name` filter cannot match.
        _ => false,
    }
}

/// Threat intelligence configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThreatIntelConfig {
    /// Auto-update interval in hours. 0 = disabled. Default: 24.
    pub auto_update_hours: u64,
    /// Enable real-time OSV.dev queries. Default: true.
    pub osv_enabled: bool,
    /// Enable real-time deps.dev queries. Default: true.
    pub deps_dev_enabled: bool,
    /// Optional: Google Safe Browsing API key (user gets own free key).
    #[serde(skip_serializing)]
    pub google_safe_browsing_key: Option<String>,
    /// Optional: abuse.ch Auth-Key for URLhaus/ThreatFox feeds.
    #[serde(skip_serializing)]
    pub abusech_auth_key: Option<String>,
    /// Optional: enable Phishing Army feed (CC BY-NC 4.0, non-commercial only).
    pub phishing_army_enabled: bool,
}

impl Default for ThreatIntelConfig {
    fn default() -> Self {
        Self {
            auto_update_hours: 24,
            osv_enabled: true,
            deps_dev_enabled: true,
            google_safe_browsing_key: None,
            abusech_auth_key: None,
            phishing_army_enabled: false,
        }
    }
}

/// Approval rule: when a command matches, require human approval before execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRule {
    /// Rule IDs that trigger approval (e.g., "pipe_to_interpreter").
    pub rule_ids: Vec<String>,
    /// Timeout in seconds (0 = indefinite).
    #[serde(default)]
    pub timeout_secs: u64,
    /// Fallback when approval times out: "block", "warn", or "allow".
    #[serde(default = "default_approval_fallback")]
    pub fallback: String,
}

fn default_approval_fallback() -> String {
    "block".to_string()
}

/// Privacy-project one policy string before it can participate in a durable
/// identity.  The projection deliberately collapses supported credential
/// values to fixed labels: an unsalted digest of the original string would be
/// an offline secret oracle even when the string itself never appeared in the
/// serialized policy projection.
fn privacy_project_policy_text(value: &str) -> String {
    crate::redact::privacy_project_durable_text(value)
}

/// Recursively privacy-project string values and object keys before hashing a
/// structured rule.  Policy rule identifiers and map keys are operator input
/// too, so protecting only JSON values would leave a second secret-bearing
/// identity channel.
fn privacy_project_policy_json(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(value) => {
            serde_json::Value::String(privacy_project_policy_text(&value))
        }
        serde_json::Value::Array(values) => serde_json::Value::Array(
            values
                .into_iter()
                .map(privacy_project_policy_json)
                .collect(),
        ),
        serde_json::Value::Object(values) => {
            let mut projected = serde_json::Map::new();
            for (key, value) in values {
                let projected_value = match value {
                    serde_json::Value::String(value) => {
                        let (projected_key, projected_value) =
                            crate::redact::privacy_project_durable_pair(&key, &value);
                        projected.insert(projected_key, serde_json::Value::String(projected_value));
                        continue;
                    }
                    value => privacy_project_policy_json(value),
                };
                projected.insert(privacy_project_policy_text(&key), projected_value);
            }
            serde_json::Value::Object(projected)
        }
        other => other,
    }
}

/// SHA-256 hex digest of one already privacy-projected policy value.  This
/// binds non-secret posture content without retaining a raw-secret-derived
/// verifier.
fn projection_value_digest(value: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(privacy_project_policy_text(value).as_bytes());
    format!("{:x}", h.finalize())
}

/// Sorted per-rule digests of a serializable rule list, so rule-list content
/// changes always change the security projection while order does not.
fn projection_rule_digests<T: serde::Serialize>(rules: &[T]) -> Vec<String> {
    let mut out: Vec<String> = rules
        .iter()
        .map(|rule| {
            let value = privacy_project_policy_json(
                serde_json::to_value(rule).unwrap_or(serde_json::Value::Null),
            );
            projection_value_digest(&crate::audit::canonical_json_for_hash(&value))
        })
        .collect();
    out.sort();
    out
}

/// Canonical `key=v1,v2` pairs for a string→string-list map (sorted keys,
/// sorted values), for projection binding of map-shaped settings.
fn projection_string_vec_map(map: &HashMap<String, Vec<String>>) -> Vec<String> {
    let mut out: Vec<String> = map
        .iter()
        .map(|(k, vals)| {
            let projected_key = privacy_project_policy_text(k);
            let mut vals = vals
                .iter()
                .map(|value| crate::redact::privacy_project_durable_pair(k, value).1)
                .collect::<Vec<_>>();
            vals.sort();
            format!("{projected_key}={}", vals.join(","))
        })
        .collect();
    out.sort();
    out
}

/// Sorted `key=value` pairs for an override map, binding both the key AND the
/// value (severity/action overrides: the value changes the verdict, so the
/// projection must bind it — repo-0311).
fn projection_override_pairs<V: std::fmt::Display>(map: &HashMap<String, V>) -> Vec<String> {
    let mut pairs: Vec<String> = map
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                privacy_project_policy_text(k),
                privacy_project_policy_text(&v.to_string())
            )
        })
        .collect();
    pairs.sort();
    pairs
}

/// Project untrusted policy paths, identifiers, and parser/compiler messages
/// before returning or printing them. This keeps validation behavior exact
/// while preventing an invalid policy from using its own diagnostics as a
/// secret/path exfiltration channel.
fn policy_diagnostic_text(value: &str) -> String {
    let share_safe =
        crate::redact::redact_for_audience(value, crate::redact::ShareAudience::PublicPaste)
            .redacted_content;
    crate::mcp::output_filter::sanitize_for_display(&crate::redact::redact_blocked_output(
        &share_safe,
    ))
    .replace('\r', "\\r")
    .replace('\n', "\\n")
    .replace('\t', "\\t")
}

/// Webhook configuration for event notification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebhookConfig {
    /// Webhook URL.
    pub url: String,
    /// Minimum severity to trigger webhook.
    #[serde(default = "default_webhook_severity")]
    pub min_severity: Severity,
    /// Optional headers (supports env var expansion: `$ENV_VAR`).
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Payload template (supports `{{rule_id}}`, `{{command_preview}}`).
    #[serde(default)]
    pub payload_template: Option<String>,
}

fn default_webhook_severity() -> Severity {
    Severity::High
}

/// Checkpoint policy configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CheckpointPolicyConfig {
    /// Max checkpoints to retain.
    pub max_count: usize,
    /// Max age in hours.
    pub max_age_hours: u64,
    /// Max total storage in bytes.
    pub max_storage_bytes: u64,
}

impl Default for CheckpointPolicyConfig {
    fn default() -> Self {
        Self {
            max_count: 100,
            max_age_hours: 168,                   // 1 week
            max_storage_bytes: 500 * 1024 * 1024, // 500 MiB
        }
    }
}

/// Scan policy configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanPolicyConfig {
    /// Additional config file paths to scan as priority files.
    #[serde(default)]
    pub additional_config_files: Vec<String>,
    /// Trusted MCP server policy identities generated by `tirith mcp policy
    /// init`. Each `mcp:v1:<sha256>` key binds source config, declared name, and
    /// transport. A listed identity suppresses `mcp_insecure_server` /
    /// `mcp_untrusted_server` / `mcp_suspicious_args` / `mcp_overly_permissive`
    /// for that server and filters its entries out of `mcp_server_drift`.
    /// Legacy bare names intentionally match nothing.
    #[serde(default)]
    pub trusted_mcp_servers: Vec<String>,
    /// Per-server allowed-tools gate (keys are source-qualified policy
    /// identities; values the exact permitted tool names). Both effects flow
    /// through `mcp_server_drift`
    /// (no new RuleId): a newly-added or lockfile-recorded tool outside the set
    /// upgrades/fires the drift finding at High (an `[]` entry forbids any tool).
    /// An unlisted server is unconstrained — this is an opt-in tightening.
    #[serde(default)]
    pub mcp_allowed_tools: HashMap<String, Vec<String>>,
    /// Glob patterns to ignore during scan.
    #[serde(default)]
    pub ignore_patterns: Vec<String>,
    /// Severity threshold for CI failure (default: "critical").
    #[serde(default)]
    pub fail_on: Option<String>,
    /// Named scan profiles with preset include/exclude/fail_on.
    #[serde(default)]
    pub profiles: HashMap<String, ScanProfile>,
    /// A2 — fail the scan (in CI) when ANY security-relevant coverage gap exists
    /// (an oversized priority file, an unreadable file, an unsupported artifact,
    /// a hash-budget-exceeded file). TIGHTENING, so a repo-scoped policy may set
    /// it and it survives [`Policy::sanitize_repo_scoped`]. Default false.
    #[serde(default)]
    pub require_complete: bool,
    /// A2 — action for an oversized-file coverage gap. `None` means the built-in
    /// default ([`GapAction::Warn`]). A repo-scoped value is clamped UP to the
    /// default (`max(Warn, repo)`), so a repo can raise Warn to Fail but never
    /// lower it to Ignore; operator scopes are honored fully.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oversized_file_action: Option<GapAction>,
    /// A2 — action for an unreadable-file coverage gap (same scoping as
    /// [`Self::oversized_file_action`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable_file_action: Option<GapAction>,
    /// A2 — action for an unsupported-artifact coverage gap (`.so`/`.whl`/...;
    /// same scoping as [`Self::oversized_file_action`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported_artifact_action: Option<GapAction>,
}

/// A2 — what to do about a coverage gap of a given class. Declaration order is
/// the precedence order (`Ignore < Warn < Fail`), so deriving `PartialOrd`/`Ord`
/// lets the repo-scope merge be a simple `max(default Warn, repo value)`: a repo
/// may only RAISE the action, never lower it. Default is [`GapAction::Warn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GapAction {
    /// Do not surface the gap at all.
    Ignore,
    /// Surface the gap as a warning (the default).
    #[default]
    Warn,
    /// Treat the gap as a failure (Block-grade; fails CI).
    Fail,
}

impl ScanPolicyConfig {
    /// Effective action for an oversized-file gap: the configured value, or the
    /// [`GapAction::Warn`] default when unset.
    pub fn oversized_action(&self) -> GapAction {
        self.oversized_file_action.unwrap_or_default()
    }
    /// Effective action for an unreadable-file gap (Warn default).
    pub fn unreadable_action(&self) -> GapAction {
        self.unreadable_file_action.unwrap_or_default()
    }
    /// Effective action for an unsupported-artifact gap (Warn default).
    pub fn unsupported_action(&self) -> GapAction {
        self.unsupported_artifact_action.unwrap_or_default()
    }

    /// Effective action for an arbitrary coverage-gap kind, mapping each kind to
    /// its configured action. An `EnumerationFailed` gap uses the unreadable-file
    /// bucket because the filesystem could not be read, although scan result
    /// assembly independently floors enumeration failures at Warn. A `Panicked`,
    /// `Truncated`, `HashBudgetExceeded`, or
    /// any archive coverage-limit gap (`EntryCountCapped`, `TotalBytesCapped`,
    /// `CompressionRatioExceeded`, `MemberTooLarge`, `NativeTruncated`) and
    /// `PdfAnalyzerIncomplete` have no
    /// dedicated key; it is treated as an oversized-class gap (the most
    /// conservative of the three configurable buckets) so the strictest configured
    /// coverage action still governs it. An undecodable-compression member maps to
    /// the unsupported-artifact bucket (it is, like an unanalyzable file kind,
    /// content with no analyzer).
    pub fn action_for_gap_kind(&self, kind: crate::scan::CoverageGapKind) -> GapAction {
        use crate::scan::CoverageGapKind as K;
        match kind {
            K::Oversized
            | K::HashBudgetExceeded
            | K::Truncated
            | K::Panicked
            | K::EntryCountCapped
            | K::TotalBytesCapped
            | K::CompressionRatioExceeded
            | K::MemberTooLarge
            | K::NativeTruncated
            | K::PdfAnalyzerIncomplete => self.oversized_action(),
            K::Unreadable | K::EnumerationFailed => self.unreadable_action(),
            K::Unsupported | K::UnsupportedCompression => self.unsupported_action(),
        }
    }
}

/// Per-rule allowlist scoping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AllowlistRule {
    /// Rule ID to scope the allowlist entry to.
    pub rule_id: String,
    /// Patterns that suppress this specific rule.
    pub patterns: Vec<String>,
}

/// Custom detection rule defined in policy YAML. Carries EXACTLY ONE of
/// `pattern` (regex, [`crate::rules::custom`]) or `when` (M13 ch4 DSL,
/// [`crate::custom_rule_dsl`]); [`Self::validate_shape`] enforces the XOR.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    /// Unique identifier for this custom rule.
    pub id: String,
    /// Regex pattern. Mutually exclusive with `when`; `None` for a DSL rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// M13 ch4 semantic-predicate clause. Mutually exclusive with `pattern`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<crate::custom_rule_dsl::WhenClause>,
    /// Contexts this rule applies to: "exec", "paste", "file".
    #[serde(default = "default_custom_rule_contexts")]
    pub context: Vec<String>,
    /// Severity level.
    #[serde(default = "default_custom_rule_severity")]
    pub severity: Severity,
    /// Short title for findings (`message:` is an alias for the DSL example shape).
    #[serde(alias = "message")]
    pub title: String,
    /// Description for findings.
    #[serde(default)]
    pub description: String,
    /// M13 ch4 — optional declared action. RECORDED metadata only in v1: the
    /// effective action still derives from `severity` via `action_from_findings`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<crate::verdict::Action>,
}

/// Why a [`CustomRule`]'s shape is invalid (neither or both of pattern/when).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomRuleShapeError {
    /// Neither `pattern` nor `when` was supplied.
    Neither,
    /// Both `pattern` and `when` were supplied.
    Both,
}

impl std::fmt::Display for CustomRuleShapeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CustomRuleShapeError::Neither => {
                write!(
                    f,
                    "must have exactly one of `pattern:` or `when:` (has neither)"
                )
            }
            CustomRuleShapeError::Both => {
                write!(
                    f,
                    "must have exactly one of `pattern:` or `when:` (has both)"
                )
            }
        }
    }
}

impl CustomRule {
    /// Validate the pattern-XOR-when invariant (EXACTLY ONE).
    pub fn validate_shape(&self) -> Result<(), CustomRuleShapeError> {
        match (self.pattern.is_some(), self.when.is_some()) {
            (true, false) | (false, true) => Ok(()),
            (false, false) => Err(CustomRuleShapeError::Neither),
            (true, true) => Err(CustomRuleShapeError::Both),
        }
    }
}

fn default_custom_rule_contexts() -> Vec<String> {
    vec!["exec".to_string(), "paste".to_string()]
}

fn default_custom_rule_severity() -> Severity {
    Severity::High
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum FailMode {
    #[default]
    Open,
    Closed,
}

/// C5a — a named, hardened posture for the MCP gateway, aligned with the
/// `ai-agent-heavy` policy template. The field is intentionally an `enum` with
/// only TIGHTENING variants (today just [`GatewayProfile::Secure`]); there is no
/// "less secure" / "off" value a policy could downgrade TO. Absence of the
/// field (`Option::None` on [`Policy::gateway_profile`]) means "no opinion" and
/// leaves the gateway's own permissive built-in defaults untouched.
///
/// The gateway (`crates/tirith/src/cli/gateway.rs`) reads this OFFLINE via
/// [`Self::discover_local_only`] and, when it is `Some(Secure)`, fills any
/// gateway-config knob the operator did NOT explicitly set with a secure
/// baseline (fail-closed, warn-as-deny, tighter message cap). A knob the
/// operator set in the gateway config always wins, so this is a default
/// overlay, never an override.
///
/// Because every variant is strictly tightening, this is KEPT (never reset) by
/// [`Self::sanitize_repo_scoped`] — a repo may opt INTO the secure profile but
/// can never use it to weaken protection. New variants MUST preserve that
/// property or the sanitize classification has to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GatewayProfile {
    /// Hardened MCP gateway posture (aligned with `ai-agent-heavy`): unset
    /// gateway-config knobs default to fail-closed / warn-as-deny / a tighter
    /// transport cap instead of the permissive built-ins.
    Secure,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            path: None,
            scope: PolicyScope::default(),
            schema_version: default_schema_version(),
            protection_profile: None,
            web3_guard: crate::web3_policy::Web3GuardPolicy::default(),
            task_gate: crate::web3_policy::TaskGatePolicy::default(),
            fail_mode: FailMode::Open,
            allow_bypass_env: true,
            allow_bypass_env_noninteractive: false,
            paranoia: 1,
            severity_overrides: HashMap::new(),
            additional_known_domains: Vec::new(),
            allowlist: Vec::new(),
            blocklist: Vec::new(),
            approval_rules: Vec::new(),
            network_deny: Vec::new(),
            network_allow: Vec::new(),
            webhooks: Vec::new(),
            checkpoints: CheckpointPolicyConfig::default(),
            scan: ScanPolicyConfig::default(),
            allowlist_rules: Vec::new(),
            custom_rules: Vec::new(),
            dlp_custom_patterns: Vec::new(),
            injection_seeds_custom: Vec::new(),
            mcp_redact_injection: false,
            strict_warn: false,
            action_overrides: HashMap::new(),
            escalation: Vec::new(),
            policy_server_url: None,
            policy_server_api_key: None,
            policy_fetch_fail_mode: None,
            enforce_fail_mode: None,
            team_offline_grace_hours: None,
            threat_intel: ThreatIntelConfig::default(),
            package_policy: PackagePolicy::default(),
            agent_rules: AgentRules::default(),
            share: ShareConfig::default(),
            context_guard_enabled: default_context_guard_enabled(),
            context_destructive_verbs: HashMap::new(),
            context_labels: BTreeMap::new(),
            ssh_host_labels: BTreeMap::new(),
            iac_require_plan_before_apply: false,
            sudo_require_reason: false,
            sudo_session_ttl: None,
            env_guard_enabled: false,
            env_guard_sensitive_vars: Vec::new(),
            exec_guard_enabled: false,
            block_skill_installs: false,
            audit_flush_to_disk: false,
            hooks_guard_enabled: false,
            baseline_enabled: false,
            allowed_install_domains: Vec::new(),
            gateway_profile: None,
            neutralized_fields: Vec::new(),
        }
    }
}

/// M6 ch7 — operator-supplied internal-name pattern for the dependency-confusion
/// heuristic. `name` is a package-name pattern with an optional trailing `*`
/// wildcard; `ecosystem` (npm/pypi/crates.io/...) scopes it, `None` = all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InternalPackageSpec {
    /// Optional ecosystem scope (npm / pypi / crates.io / ...). `None`
    /// matches every ecosystem — the M6 ch6 behavior.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// The pattern. A trailing `*` is wildcard.
    pub name: String,
}

impl InternalPackageSpec {
    /// Build a spec from a bare-string pattern (M6 ch6 shape) — used by the
    /// migration to lift the legacy top-level list.
    pub fn from_pattern(name: impl Into<String>) -> Self {
        Self {
            ecosystem: None,
            name: name.into(),
        }
    }
}

/// M6 ch7 — package-reputation thresholds and actions. Every field defaults to
/// the M6 ch6 shipping behavior (the section can be omitted). Threshold fields
/// are read via `*_effective` helpers that fold in the baseline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PackagePolicy {
    /// Block when the registry positively reports the package does not
    /// exist (`PackageExistence::NotFound`). Requires `--online`; offline
    /// runs report `Unknown` and this rule never fires.
    pub block_not_found: bool,
    /// Block when the package was first published within this many days
    /// (registry-API age). `None` disables the block path; `Some(N)`
    /// blocks when `package_age_days <= N`.
    pub block_newer_than_days: Option<u32>,
    /// Warn when the package was first published within this many days.
    /// `None` falls back to the M6 ch6 baseline (the
    /// `VERY_NEW_PACKAGE_DAYS` constant in `package_risk`).
    pub warn_newer_than_days: Option<u32>,
    /// Warn when the registry-reported recent downloads fall at or below
    /// this number. `None` disables the warn path.
    pub warn_low_downloads_below: Option<u32>,
    /// Block when `name_vs_popular == Unknown` AND install-script analysis
    /// flagged a network call or shell spawn. Requires the install-script signal
    /// (only available on `--online` install / scan paths, not bare offline).
    pub block_install_scripts_for_unknown_packages: bool,
    /// Block when the package name is within this edit distance of a
    /// known-popular package. `None` disables; `Some(1)` is the strictest
    /// useful setting (one-character typosquats only). Read by
    /// `install_txn`'s `PackagePolicyTyposquatDistance` rule.
    pub block_typosquat_distance: Option<u32>,
    /// Override the aggregate-score block threshold. `None` falls back to
    /// the M6 ch6 baseline of 76 (`risk_level == "critical"`).
    pub block_aggregate_score: Option<u32>,
    /// Override the aggregate-score warn threshold. `None` falls back to
    /// the M6 ch6 baseline of 51 (`risk_level == "high"`).
    pub warn_aggregate_score: Option<u32>,
    /// Block when any OSV advisory's CVSS is at or above this value.
    /// `None` falls back to the M6 ch6 baseline of `7.0`.
    pub block_osv_min_cvss: Option<f32>,
    /// Elevate `PackageRepoMismatch` from its Medium baseline to Block.
    /// Default `false` — the M6 ch6 behavior is "Medium finding only".
    pub block_repo_mismatch: bool,
    /// Whether `PackageInstallScriptNetworkCall` produces a Warn-baseline
    /// finding. Default `true` — the M6 ch6 behavior. Set to `false` to
    /// silence the signal entirely (paranoia-1 / noisy-CI environments).
    pub warn_install_script_network_call: bool,
    /// Whether a `PackageDependencyConfusion` finding blocks. Default
    /// `true` — the rule's M6 ch6 severity is `High` so the Block is the
    /// natural action mapping. Set to `false` to demote to Warn.
    pub block_dependency_confusion: bool,
    /// Operator-supplied internal-name patterns the dependency-confusion
    /// heuristic consumes. Replaces the M6 ch6 top-level
    /// `internal_package_names: Vec<String>` (migrated forward by
    /// [`crate::policy_migrations`] v1→v2).
    pub internal_package_names: Vec<InternalPackageSpec>,
    /// Cap on how many packages the `--online` repo-mismatch check
    /// verifies (ordered by score, highest first). `None` falls back to
    /// the M6 ch6 baseline of 50. Set to `0` via `Some(0)` to disable.
    pub repo_mismatch_check_max_packages: Option<u32>,
}

impl PackagePolicy {
    /// Package-age warning window. `None` preserves the shipped 30-day risk
    /// baseline rather than disabling the warning path.
    pub fn warn_newer_than_days_effective(&self) -> u32 {
        self.warn_newer_than_days
            .unwrap_or(crate::package_risk::VERY_NEW_PACKAGE_DAYS as u32)
    }

    /// Aggregate-score Block threshold (override or baseline 76).
    pub fn block_aggregate_score_effective(&self) -> u32 {
        self.block_aggregate_score
            .unwrap_or(DEFAULT_BLOCK_AGGREGATE_SCORE)
    }
    /// Aggregate-score Warn threshold (override or baseline 51).
    pub fn warn_aggregate_score_effective(&self) -> u32 {
        self.warn_aggregate_score
            .unwrap_or(DEFAULT_WARN_AGGREGATE_SCORE)
    }
    /// OSV CVSS block threshold (override or baseline 7.0).
    pub fn block_osv_min_cvss_effective(&self) -> f32 {
        self.block_osv_min_cvss
            .unwrap_or(DEFAULT_BLOCK_OSV_MIN_CVSS)
    }
    /// Repo-mismatch verification cap (override or baseline 50).
    pub fn repo_mismatch_check_max_packages_effective(&self) -> u32 {
        self.repo_mismatch_check_max_packages
            .unwrap_or(DEFAULT_REPO_MISMATCH_CHECK_MAX_PACKAGES)
    }
}

/// M6 ch7 baseline thresholds (the previously hard-coded M6 ch6 constants),
/// the single source of truth for the `*_effective` helpers and `policy init`.
pub const DEFAULT_BLOCK_AGGREGATE_SCORE: u32 = 76;
pub const DEFAULT_WARN_AGGREGATE_SCORE: u32 = 51;
pub const DEFAULT_BLOCK_OSV_MIN_CVSS: f32 = 7.0;
pub const DEFAULT_REPO_MISMATCH_CHECK_MAX_PACKAGES: u32 = 50;

impl Default for PackagePolicy {
    fn default() -> Self {
        Self {
            block_not_found: false,
            block_newer_than_days: None,
            warn_newer_than_days: None,
            warn_low_downloads_below: None,
            block_install_scripts_for_unknown_packages: false,
            block_typosquat_distance: None,
            block_aggregate_score: None,
            warn_aggregate_score: None,
            block_osv_min_cvss: None,
            block_repo_mismatch: false,
            // Keep the M6 ch6 Warn-baseline install-script signal on by default.
            warn_install_script_network_call: true,
            // M6 ch6 dep-confusion is High → Block; `true` preserves that.
            block_dependency_confusion: true,
            internal_package_names: Vec::new(),
            repo_mismatch_check_max_packages: None,
        }
    }
}

/// A policy parsed through the runtime's migrate-before-deserialize pipeline.
pub(crate) struct ParsedPolicyDocument {
    pub(crate) migrated: serde_yaml::Value,
    pub(crate) policy: Policy,
}

/// The migrated repository document retained alongside its default-filled
/// [`Policy`]. Serde defaults deliberately make ordinary policy loading easy,
/// but a tightening overlay must distinguish an omitted field (no opinion)
/// from an explicitly supplied default-valued field (for example an explicit
/// `warn_install_script_network_call: true`).
struct RepoPolicyDocument {
    migrated: Option<serde_yaml::Value>,
    parse_failed: bool,
}

impl RepoPolicyDocument {
    fn parsed(migrated: serde_yaml::Value) -> Self {
        Self {
            migrated: Some(migrated),
            parse_failed: false,
        }
    }

    fn failed() -> Self {
        Self {
            migrated: None,
            parse_failed: true,
        }
    }

    fn top_value(&self, key: &str) -> Option<&serde_yaml::Value> {
        self.migrated.as_ref()?.as_mapping()?.get(key)
    }

    fn top_present(&self, key: &str) -> bool {
        self.top_value(key).is_some()
    }

    fn top_bool(&self, key: &str) -> Option<bool> {
        self.top_value(key)?.as_bool()
    }

    fn package_present(&self, key: &str) -> bool {
        self.top_value("package_policy")
            .and_then(serde_yaml::Value::as_mapping)
            .is_some_and(|mapping| mapping.contains_key(key))
    }

    fn package_bool(&self, key: &str) -> Option<bool> {
        self.top_value("package_policy")?
            .as_mapping()?
            .get(key)?
            .as_bool()
    }
}

/// Failure stage for the shared policy document pipeline.
#[derive(Debug)]
pub(crate) enum PolicyDocumentError {
    Yaml(serde_yaml::Error),
    Migration(crate::policy_migrations::MigrationError),
    Deserialize(serde_yaml::Error),
}

impl std::fmt::Display for PolicyDocumentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Yaml(error) => write!(f, "yaml parse error: {error}"),
            Self::Migration(error) => write!(f, "migration error: {error}"),
            Self::Deserialize(error) => write!(f, "deserialize error: {error}"),
        }
    }
}

impl std::error::Error for PolicyDocumentError {}

impl Policy {
    /// Parse, migrate, and deserialize one policy document. Runtime loading and
    /// `policy validate` share this stage so version handling cannot diverge.
    pub(crate) fn parse_document(
        content: &str,
    ) -> Result<ParsedPolicyDocument, PolicyDocumentError> {
        let mut migrated: serde_yaml::Value =
            serde_yaml::from_str(content).map_err(PolicyDocumentError::Yaml)?;
        crate::policy_migrations::migrate_forward(&mut migrated)
            .map_err(PolicyDocumentError::Migration)?;
        // Borrow only for deserialization. The owned policy and the original
        // migrated field declarations must come from the same read.
        let policy = Self::deserialize(&migrated).map_err(PolicyDocumentError::Deserialize)?;
        Ok(ParsedPolicyDocument { migrated, policy })
    }

    /// Discover local policy plus runtime incident overrides without contacting
    /// the configured remote policy service or loading read-only list overlays.
    /// This is suitable only for local diagnostics and compatibility tests. An
    /// enforcement or bypass decision must use [`Self::discover`] instead.
    pub fn discover_partial(cwd: Option<&str>) -> Self {
        let mut p = Self::discover_local(cwd);
        p.apply_runtime_overrides();
        crate::audit::observe_flush_policy(p.audit_flush_to_disk);
        p
    }

    /// Discover and load full policy. Resolution order: local
    /// (TIRITH_POLICY_ROOT / walk-up / user) then, if a server is configured,
    /// remote fetch (which fully replaces local on success and is cached). On
    /// remote failure `policy_fetch_fail_mode` decides open/closed/cached; auth
    /// errors (401/403) always fail closed. M11 ch5 incident overrides are then
    /// merged via [`Self::apply_runtime_overrides`].
    pub fn discover(cwd: Option<&str>) -> Self {
        let mut p = Self::discover_resolved(cwd);
        p.apply_runtime_overrides();
        let p = refuse_bounded_runtime_if_needed(p);
        crate::audit::observe_flush_policy(p.audit_flush_to_disk);
        p
    }

    /// Discover the EFFECTIVE policy OFFLINE — local resolution
    /// ([`Self::discover_local`]) + the incident override merge, but
    /// DELIBERATELY skipping the entire remote branch (no env probe, no
    /// `policy_server_url`, no fetch), so it can never hang or leak. For local
    /// reporting surfaces (e.g. `tirith dashboard`'s "no network calls"
    /// promise); the hot enforcement path uses [`Self::discover`]. Returns the
    /// bare local policy — the read-only overlay helpers are NOT applied here.
    pub fn discover_local_only(cwd: Option<&str>) -> Self {
        let mut p = Self::discover_local(cwd);
        p.apply_runtime_overrides();
        crate::audit::observe_flush_policy(p.audit_flush_to_disk);
        p
    }

    /// The local/remote resolution body for [`Self::discover`], WITHOUT the
    /// incident-override merge (split out so the override applies exactly once
    /// regardless of which remote-fetch branch produced the policy).
    fn discover_resolved(cwd: Option<&str>) -> Self {
        // Enrollment is a distinct fixed private input. Its hot path never
        // contacts the team authority; stale/invalid/changed state cannot fall
        // through to personal or legacy remote policy.
        match crate::policy_team_enrollment::TeamEnrollment::capture_runtime() {
            Ok(enrollment) => {
                snapshot::observe_team_runtime(enrollment.clone());
                if let Some(document) = enrollment.document() {
                    let cache_age = enrollment.cache_age();
                    let policy = match Self::team_document_baseline(document, cwd) {
                        Ok(policy) => policy,
                        Err(_) => {
                            snapshot::observe_team_runtime_refusal(
                                "competing_or_invalid_authority",
                            );
                            return Self::fail_closed_policy();
                        }
                    };
                    if enrollment.revalidate().is_err() {
                        snapshot::observe_team_runtime_refusal(
                            "enrollment_changed_during_resolution",
                        );
                        return Self::fail_closed_policy();
                    }
                    let fetched_unix_ms = enrollment
                        .evidence()
                        .map(|evidence| evidence.fetched_unix_ms());
                    let age_seconds = fetched_unix_ms.and_then(|fetched| {
                        crate::util::now_ms()
                            .and_then(|now| now.checked_sub(fetched))
                            .map(|age| age / 1000)
                    });
                    let in_grace = matches!(
                        cache_age,
                        Some(crate::policy_team_enrollment::CacheAge::Grace { .. })
                    );
                    snapshot::observe_remote(|remote| {
                        remote.availability = "team_enrolled_cache".into();
                        remote.freshness = if in_grace {
                            "team_cache_grace_period".into()
                        } else {
                            "bounded_offline_cache_server_currentness_unknown".into()
                        };
                        remote.cache_age_seconds = age_seconds;
                        remote.fetched_at = fetched_unix_ms.and_then(|fetched| {
                            i64::try_from(fetched)
                                .ok()
                                .and_then(|ms| Timestamp::from_millisecond(ms).ok())
                                .map(utc::rfc3339)
                        });
                    });
                    if let Some(crate::policy_team_enrollment::CacheAge::Grace {
                        expires_unix_ms,
                    }) = cache_age
                    {
                        let (key, message) =
                            team_grace_diagnostic(expires_unix_ms, age_seconds.unwrap_or(0));
                        emit_team_policy_diagnostic(key, message);
                    }
                    return policy;
                }
            }
            Err(error) => {
                emit_team_policy_diagnostic(
                    format!("refusal:{error:?}"),
                    team_enrollment_refusal_message(error),
                );
                snapshot::observe_team_runtime_refusal("enrollment_unavailable");
                return Self::fail_closed_policy();
            }
        }
        let local = Self::discover_local(cwd);
        // A remote replacement must not discard the local diagnostic DLP
        // protection for errors that have already observed trusted local data.
        freeze_captured_policy_dlp_patterns(&local.dlp_custom_patterns);

        // Treat the endpoint and credential as one provenance-aware pair. In
        // particular, an environment-selected origin must never inherit a
        // stored user/org credential: changing only TIRITH_SERVER_URL would
        // otherwise send that credential to an attacker-selected public host.
        let url_from_env = snapshot::observe_env("TIRITH_SERVER_URL")
            .and_then(|value| value.into_string().ok())
            .filter(|s| !s.is_empty());
        let key_from_env = snapshot::observe_env("TIRITH_API_KEY")
            .and_then(|value| value.into_string().ok())
            .filter(|s| !s.is_empty());
        if snapshot::refuse_configured_remote_mutation()
            && (url_from_env.is_some()
                || key_from_env.is_some()
                || local.policy_server_url.is_some()
                || local.policy_server_api_key.is_some())
        {
            snapshot::observe_remote(|remote| {
                remote.availability = "refused_local_mutation".into();
                remote.failure = Some("remote_revision_precondition_unavailable".into());
            });
            return Self::fail_closed_policy();
        }
        let (server_url, api_key) = match (url_from_env, key_from_env) {
            // A complete ambient pair is operator-controlled as one unit.
            (Some(url), Some(key)) => (url, key),
            // Never reuse a file credential after an ambient origin change.
            (Some(_), None) => {
                snapshot::observe_remote(|remote| {
                    remote.availability = "configuration_incomplete".into();
                    remote.fallback = Some("local".into());
                    remote.failure = Some("ambient_endpoint_requires_paired_credential".into());
                });
                policy_diagnostic!(
                    "tirith: warning: TIRITH_SERVER_URL requires a paired TIRITH_API_KEY; refusing to reuse a stored policy credential"
                );
                return local;
            }
            // An ambient secret may authenticate to a trusted user/org URL, but
            // never to a repository-sourced URL. Repo URL fields are already
            // sanitized; retain this explicit belt-and-suspenders check.
            (None, Some(key)) => {
                if local.scope == PolicyScope::Repo {
                    policy_diagnostic!(
                        "tirith: warning: refusing to send ambient TIRITH_API_KEY to a repo-scoped policy_server_url; using local policy"
                    );
                    return local;
                }
                let Some(url) = local.policy_server_url.clone() else {
                    return local;
                };
                (url, key)
            }
            // A stored key remains bound to the stored endpoint selected from
            // the same trusted policy document.
            (None, None) => match (
                local.policy_server_url.clone(),
                local.policy_server_api_key.clone(),
            ) {
                (Some(url), Some(key)) => (url, key),
                _ => return local,
            },
        };

        // Only suppress acquisition, after selecting the authority and its
        // credential. Even the client's pre-request SSRF check can resolve DNS.
        let fetch = (!check_offline()).then(|| {
            snapshot::observe_remote(|remote| remote.availability = "fetching".into());
            if let Some(error) = recent_policy_timeout(&server_url, &api_key) {
                return Err(error);
            }
            let started = std::time::Instant::now();
            let fetched =
                crate::policy_client::fetch_remote_policy_with_metadata(&server_url, &api_key);
            if matches!(
                fetched,
                Err(crate::policy_client::PolicyFetchError::NetworkError(_))
            ) && started.elapsed() >= POLICY_TIMEOUT_WORTH_REMEMBERING
            {
                remember_policy_timeout(&server_url, &api_key);
            }
            fetched
        });
        let resolved = match fetch {
            None => {
                snapshot::observe_remote(|remote| {
                    remote.availability = "unavailable".into();
                    remote.failure = Some("offline".into());
                });
                remote_failure_fallback(
                    "offline check skipped remote policy fetch",
                    "offline check skipped remote policy fetch, using local policy",
                    &server_url,
                    &api_key,
                    local,
                )
            }
            Some(Ok(response)) => {
                let yaml = response.yaml;
                snapshot::observe_remote_response();
                // Migrations run on remote YAML the same as local (M5.5 F3).
                match Self::try_parse_yaml(&yaml) {
                    Ok(mut p) => {
                        // Never replace a known-good cache with malformed remote
                        // bytes. The envelope is also bound to this exact
                        // endpoint/credential identity.
                        let validated_at = utc::rfc3339(Timestamp::now());
                        if let Err(error) = cache_remote_policy_with_metadata(
                            &server_url,
                            &api_key,
                            &yaml,
                            &response.metadata,
                            &validated_at,
                        ) {
                            policy_diagnostic!(
                                "tirith: warning: could not cache validated remote policy: {error}"
                            );
                        }
                        p.path = Some(format!("remote:{server_url}"));
                        // F8/F9 — a remote-server policy is operator-controlled
                        // (trusted); stamp Remote so it is never sanitized as a repo.
                        p.scope = PolicyScope::Remote;
                        // Retain connection details so audit upload can reuse them.
                        if p.policy_server_url.is_none() {
                            p.policy_server_url = Some(server_url.clone());
                        }
                        if p.policy_server_api_key.is_none() {
                            p.policy_server_api_key = Some(api_key.clone());
                        }
                        snapshot::observe_replacement(&p, PolicySource::new("remote", None), None,
                            "validated remote policy replaces the complete local baseline and repository policy");
                        snapshot::observe_remote(|remote| {
                            remote.availability = "available".into();
                            remote.fetched_at = Some(response.metadata.fetched_at.clone());
                            remote.validated_at = Some(validated_at);
                            remote.server_date = response.metadata.server_date;
                            remote.etag = response.metadata.etag;
                            remote.last_modified = response.metadata.last_modified;
                            remote.cache_age_seconds = Some(0);
                            remote.freshness = "fresh_fetch".into();
                        });
                        p
                    }
                    Err(e) => {
                        snapshot::observe_remote(|remote| {
                            remote.availability = "invalid_response".into();
                            remote.failure = Some("policy_parse_failed".into());
                        });
                        remote_failure_fallback(
                            &format!("remote policy parse error ({e})"),
                            &format!("remote policy parse error: {e}"),
                            &server_url,
                            &api_key,
                            local,
                        )
                    }
                }
            }
            Some(Err(crate::policy_client::PolicyFetchError::AuthError(code))) => {
                snapshot::observe_remote(|remote| {
                    remote.availability = "authentication_failed".into();
                    remote.failure = Some(format!("http_{code}"));
                });
                // Auth errors always fail closed regardless of fail_mode.
                policy_diagnostic!(
                    "tirith: error: policy server auth failed (HTTP {code}), failing closed"
                );
                Self::fail_closed_policy()
            }
            Some(Err(e)) => {
                snapshot::observe_remote(|remote| {
                    remote.availability = "unavailable".into();
                    remote.failure = Some(
                        match &e {
                            crate::policy_client::PolicyFetchError::NetworkError(_) => {
                                "network_error"
                            }
                            crate::policy_client::PolicyFetchError::ServerError(_) => {
                                "server_error"
                            }
                            crate::policy_client::PolicyFetchError::InvalidResponse(_) => {
                                "invalid_response"
                            }
                            crate::policy_client::PolicyFetchError::AuthError(_) => {
                                "authentication_failed"
                            }
                        }
                        .into(),
                    );
                });
                remote_failure_fallback(
                    &format!("remote policy fetch failed ({e})"),
                    &format!("remote policy fetch failed ({e}), using local policy"),
                    &server_url,
                    &api_key,
                    local,
                )
            }
        };
        if resolved.effective_unavailable() {
            snapshot::observe_remote(|remote| remote.fallback = Some("fail_closed".into()));
            snapshot::observe_replacement(
                &resolved,
                PolicySource::new("remote_failure", None),
                None,
                "remote failure policy requires fail-closed replacement",
            );
        } else if resolved.scope != PolicyScope::Remote {
            snapshot::observe_remote(|remote| remote.fallback = Some("local".into()));
        }
        freeze_captured_policy_dlp_patterns(&resolved.dlp_custom_patterns);
        resolved
    }

    /// Discover local policy only (no remote fetch). An operator-controlled org
    /// policy, user policy, or the built-in defaults is always loaded first as
    /// the trusted baseline. A distinct repository policy is then sanitized and
    /// merged only through [`Self::merge_repo_tightening`]. This prevents the
    /// mere presence of `.tirith/policy.yaml` from shadowing trusted settings or
    /// suppressing the baseline's remote-policy configuration.
    fn discover_local(cwd: Option<&str>) -> Self {
        if snapshot::is_capturing() {
            let _ = config_dir();
        }
        let trusted = discover_trusted_local_policy_path_scoped();
        let trusted_path = trusted.as_ref().map(|(path, _)| path.clone());
        let baseline = match trusted {
            Some((path, scope)) => {
                snapshot::observe_policy_target(&path, scope);
                let (mut policy, document) =
                    Self::load_from_path_with_document(&path, PolicyReadMode::TrustedBaseline);
                policy.scope = scope;
                snapshot::observe_replacement(
                    &policy,
                    PolicySource::new(scope.as_str(), Some(&path)),
                    document.migrated.as_ref(),
                    if document.parse_failed {
                        "named trusted policy could not be loaded; fail-closed replacement"
                    } else {
                        "selected trusted baseline"
                    },
                );
                policy
            }
            None => {
                let policy = Policy::default();
                snapshot::observe_replacement(
                    &policy,
                    PolicySource::new("default", None),
                    None,
                    "built-in default",
                );
                policy
            }
        };

        Self::merge_discovered_repository(baseline, cwd, trusted_path.as_deref())
    }

    fn merge_discovered_repository(
        mut baseline: Self,
        cwd: Option<&str>,
        trusted_path: Option<&Path>,
    ) -> Self {
        freeze_captured_policy_dlp_patterns(&baseline.dlp_custom_patterns);
        if let Some(repo_path) = discover_policy_path(cwd) {
            // TIRITH_POLICY_ROOT may intentionally point at this checkout. Do
            // not parse and append the same document a second time under a
            // different scope.
            if trusted_path != Some(repo_path.as_path()) {
                snapshot::observe_policy_target(&repo_path, PolicyScope::Repo);
                let before = snapshot::values(&baseline);
                let (mut repo, document) = Self::load_from_path_with_document(
                    &repo_path,
                    PolicyReadMode::UntrustedRepository,
                );
                repo.scope = PolicyScope::Repo;
                // A named but unreadable or malformed repository policy has
                // already been converted to the explicit catch-all fail-closed
                // policy. Do not turn that parse failure into a partial overlay
                // whose fields depend on serde defaults.
                if document.parse_failed {
                    snapshot::observe_replacement(
                        &repo,
                        PolicySource::new("repo", Some(&repo_path)),
                        None,
                        "named repository policy could not be loaded; fail-closed replacement",
                    );
                    return repo;
                }
                // F9 — neutralize weakening, suppression, exfiltration, and
                // remote-redirection fields before the total monotonic merge.
                repo.sanitize_repo_scoped();
                snapshot::observe_neutralized(
                    &repo.neutralized_fields,
                    PolicySource::new("repo", Some(&repo_path)),
                );
                baseline.merge_repo_tightening(repo, &document);
                snapshot::observe_neutralized(
                    &baseline.neutralized_fields,
                    PolicySource::new("repo", Some(&repo_path)),
                );
                snapshot::observe_overlay(before, &baseline, PolicySource::new("repo", Some(&repo_path)), document.migrated.as_ref(),
                    "repository tightening overlay; unchanged or weaker declarations do not replace the trusted value");
            }
        }
        baseline
    }

    pub(crate) fn team_document_baseline(
        document: &crate::policy_team::PolicyDocument,
        cwd: Option<&str>,
    ) -> Result<Self, crate::policy_team::ErrorCode> {
        let trusted = discover_trusted_local_policy_path_scoped();
        // A second managed authority has no defined precedence. Keep the
        // existing organization authority until its operator migrates it.
        if let Some((path, PolicyScope::Org)) = &trusted {
            return Err(team_authority_conflict(CompetingAuthority::Organization(
                path.display().to_string(),
            )));
        }
        // Refuse a competing legacy authority without a request or cache read.
        // Inspect the currently selected trusted local baseline, not repository
        // declarations which the runtime has already denied redirection power.
        let (local_url, local_key) = if let Some((path, scope)) = &trusted {
            snapshot::observe_policy_target(path, *scope);
            let (local, source) =
                Self::load_from_path_with_document(path, PolicyReadMode::TrustedBaseline);
            freeze_captured_policy_dlp_patterns(&local.dlp_custom_patterns);
            if source.parse_failed {
                return Err(crate::policy_team::ErrorCode::Forbidden);
            }
            (local.policy_server_url, local.policy_server_api_key)
        } else {
            (None, None)
        };
        let env_url = snapshot::observe_env("TIRITH_SERVER_URL")
            .and_then(|value| value.into_string().ok())
            .filter(|value| !value.is_empty());
        let env_key = snapshot::observe_env("TIRITH_API_KEY")
            .and_then(|value| value.into_string().ok())
            .filter(|value| !value.is_empty());
        if env_url.is_some() && env_key.is_some() {
            return Err(team_authority_conflict(CompetingAuthority::Environment));
        }
        if local_url.is_some() && (local_key.is_some() || env_key.is_some()) {
            let path = trusted
                .as_ref()
                .map(|(path, _)| path.display().to_string())
                .unwrap_or_default();
            return Err(team_authority_conflict(
                CompetingAuthority::LocalPolicyServer(path),
            ));
        }
        let mut policy = document.parsed_policy()?;
        policy.scope = PolicyScope::Remote;
        policy.path = Some(format!(
            "team-policy:{}:{}:{}",
            document.authority_id.as_str(),
            document.policy_id.as_str(),
            document.revision.as_str()
        ));
        snapshot::observe_remote_response();
        snapshot::observe_replacement(
            &policy,
            PolicySource::new("remote", None),
            None,
            "selected team authority document; repository restrictions remain in force",
        );
        let trusted_path = trusted.map(|(path, _)| path);
        let team_path = policy.path.clone();
        let merged = Self::merge_discovered_repository(policy, cwd, trusted_path.as_deref());
        if merged.scope != PolicyScope::Remote || merged.path != team_path {
            return Err(crate::policy_team::ErrorCode::InvalidPolicy);
        }
        Ok(merged)
    }

    /// Merge a sanitized repository policy into a trusted baseline without
    /// replacing any trusted field. This destructures [`Policy`] without `..` as
    /// a production compile-time tripwire: adding a field makes this function
    /// fail to compile until its trust-boundary semantics are classified.
    fn merge_repo_tightening(&mut self, repo: Policy, document: &RepoPolicyDocument) {
        let Policy {
            path,
            scope: _,
            schema_version: _,
            protection_profile: _,
            fail_mode,
            allow_bypass_env,
            allow_bypass_env_noninteractive,
            paranoia,
            severity_overrides: _,
            additional_known_domains: _,
            allowlist: _,
            blocklist,
            approval_rules,
            network_deny,
            network_allow: _,
            webhooks: _,
            checkpoints: _,
            scan,
            allowlist_rules: _,
            custom_rules,
            dlp_custom_patterns: _,
            injection_seeds_custom,
            mcp_redact_injection: _,
            strict_warn: _,
            action_overrides,
            escalation,
            policy_server_url: _,
            policy_server_api_key: _,
            policy_fetch_fail_mode: _,
            enforce_fail_mode: _,
            team_offline_grace_hours: _,
            threat_intel: _,
            package_policy,
            agent_rules,
            share,
            context_guard_enabled: _,
            context_destructive_verbs,
            context_labels: _,
            ssh_host_labels: _,
            iac_require_plan_before_apply: _,
            sudo_require_reason: _,
            sudo_session_ttl: _,
            env_guard_enabled: _,
            env_guard_sensitive_vars,
            exec_guard_enabled: _,
            block_skill_installs: _,
            audit_flush_to_disk: _,
            hooks_guard_enabled: _,
            baseline_enabled: _,
            allowed_install_domains: _,
            gateway_profile,
            web3_guard: repo_web3_guard,
            task_gate: repo_task_gate,
            neutralized_fields,
        } = repo;

        // Sanitation already stripped every grant the repo tried to introduce,
        // so what arrives here is a default plus tightenings. Folding it in
        // with the same tighten-only merge keeps the composition monotonic:
        // denials union, actions and mode take the stricter value.
        //
        // Gated on declaration for the same reason as the scalars below: these
        // sections are `#[serde(default)]`, and their action defaults are
        // `Warn`, which is NOT the identity of `max` over a lattice whose
        // bottom is `Allow`. Without the gate, a repo policy that never
        // mentions `web3_guard` would still clamp a trusted operator's
        // deliberate `allow` up to `warn`.
        if document.top_present("web3_guard") {
            self.neutralized_fields
                .extend(self.web3_guard.merge_repo_scoped(repo_web3_guard));
        }
        if document.top_present("task_gate") {
            self.neutralized_fields
                .extend(self.task_gate.merge_repo_scoped(repo_task_gate));
        }

        let baseline_was_default = self.scope == PolicyScope::Default;

        // Scalars are combined only in the restrictive direction. Sanitization
        // forces the repo bypass/redaction flags off and the default-on context
        // guard on, so these boolean operations cannot weaken the baseline.
        if document.top_present("fail_mode") && fail_mode == FailMode::Closed {
            self.fail_mode = FailMode::Closed;
        }
        // Any repo declaration of a bypass field is merged only after repo-scope
        // sanitization has forced it off. Omission remains a true no-op.
        if document.top_present("allow_bypass_env") {
            self.allow_bypass_env &= allow_bypass_env;
        }
        if document.top_present("allow_bypass_env_noninteractive") {
            self.allow_bypass_env_noninteractive &= allow_bypass_env_noninteractive;
        }
        if document.top_present("paranoia") {
            self.paranoia = self.paranoia.max(paranoia);
        }
        // These default-valued scalars must only participate when the repo
        // actually declared them. Otherwise an empty repo policy would silently
        // rewrite a trusted operator's choices.
        if document.top_bool("mcp_redact_injection") == Some(false) {
            self.mcp_redact_injection = false;
        }
        if document.top_bool("strict_warn") == Some(true) {
            self.strict_warn = true;
        }
        if document.top_bool("context_guard_enabled") == Some(true) {
            self.context_guard_enabled = true;
        }
        if document.top_bool("iac_require_plan_before_apply") == Some(true) {
            self.iac_require_plan_before_apply = true;
        }
        if document.top_bool("env_guard_enabled") == Some(true) {
            self.env_guard_enabled = true;
        }
        if document.top_bool("exec_guard_enabled") == Some(true) {
            self.exec_guard_enabled = true;
        }
        if document.top_bool("block_skill_installs") == Some(true) {
            self.block_skill_installs = true;
        }
        if document.top_bool("audit_flush_to_disk") == Some(true) {
            self.audit_flush_to_disk = true;
        }
        if document.top_bool("hooks_guard_enabled") == Some(true) {
            self.hooks_guard_enabled = true;
        }
        if document.top_present("gateway_profile") && gateway_profile.is_some() {
            self.gateway_profile = gateway_profile;
        }

        extend_unique(&mut self.blocklist, blocklist);
        extend_unique(&mut self.network_deny, network_deny);
        extend_unique(&mut self.injection_seeds_custom, injection_seeds_custom);
        extend_unique(&mut self.env_guard_sensitive_vars, env_guard_sensitive_vars);
        merge_string_vec_map(
            &mut self.context_destructive_verbs,
            context_destructive_verbs,
        );
        extend_unique(
            &mut self.share.customer_id_patterns,
            share.customer_id_patterns,
        );

        // These rule forms only add an enforcement decision. They are appended
        // rather than keyed replacement so a repo can never erase a trusted
        // rule with a colliding identifier.
        // Repository approval rules may match before a trusted rule. Clamp
        // their timeout fallback to the most restrictive outcome so ordering
        // can never turn a trusted block fallback into allow/warn execution.
        self.approval_rules
            .extend(approval_rules.into_iter().map(|mut rule| {
                rule.fallback = "block".to_string();
                rule
            }));
        self.custom_rules.extend(custom_rules);
        self.escalation.extend(escalation);
        self.agent_rules.allow.extend(agent_rules.allow);
        self.agent_rules.deny.extend(agent_rules.deny);
        for (rule_id, action) in action_overrides {
            if action == "block" {
                self.action_overrides.insert(rule_id, action);
            }
        }

        merge_repo_scan_tightening(&mut self.scan, scan);
        merge_repo_package_tightening(&mut self.package_policy, package_policy, document);

        for field in neutralized_fields {
            if !self.neutralized_fields.contains(&field) {
                self.neutralized_fields.push(field);
            }
        }

        // With no org/user document, retain repo provenance for diagnostics.
        // Otherwise the trusted baseline's path/scope remain authoritative,
        // especially for remote URL/key provenance.
        if baseline_was_default {
            self.path = path;
            self.scope = PolicyScope::Repo;
        }
    }

    /// F9 — neutralize a REPO-scoped policy down to tightening-only. A repo
    /// checkout is attacker-controllable content, so its `.tirith/policy.yaml`
    /// must never be able to WEAKEN, SUPPRESS, or EXFIL. This resets every field
    /// a hostile repo could use for those ends back to the
    /// [`Policy::default()`] value.
    ///
    /// RESET (a repo could WEAKEN/SUPPRESS/EXFIL through these):
    /// * `allowlist`, `allowlist_rules`, `network_allow`,
    ///   `additional_known_domains`, `severity_overrides` — drop or downgrade a
    ///   finding (engine.rs `findings.retain` + the severity-override path).
    /// * `allow_bypass_env`, `allow_bypass_env_noninteractive` — re-enable the
    ///   `TIRITH=0` bypass.
    /// * `policy_fetch_fail_mode`, `enforce_fail_mode` — steer a remote-fetch
    ///   failure toward open/cached.
    /// * `webhooks`, `policy_server_url`, `policy_server_api_key`,
    ///   `dlp_custom_patterns` — exfil findings / redirect discovery to a
    ///   repo-controlled sink.
    /// * `context_guard_enabled` — `false` disables the M8 operational-context
    ///   destructive-command guard (`rules::context`/`container`/`iac`
    ///   early-return). Pure suppression.
    /// * weakening `package_policy` values are clamped field-by-field:
    ///   `block_dependency_confusion`/`warn_install_script_network_call` cannot
    ///   be disabled, and aggregate/CVSS thresholds cannot be raised above the
    ///   shipping baseline. Tightening package values remain eligible for the
    ///   later monotonic merge.
    /// * `threat_intel` — `osv_enabled`/`deps_dev_enabled: false` disable
    ///   advisory lookups (`threatdb_api`); also a home for planted API keys.
    /// * `allowed_install_domains` — listing the attacker's host DOWNGRADES
    ///   `PasteSourceMismatch` from High to Info (`rules::paste_provenance`).
    /// * `scan.trusted_mcp_servers` — listing an exact server identity silences
    ///   `mcp_insecure_server`/`mcp_untrusted_server`/`mcp_suspicious_args`/
    ///   `mcp_overly_permissive` and filters drift (`rules::configfile`/
    ///   `mcpdrift`). `scan.ignore_patterns`/`fail_on`/`profiles` suppress the
    ///   `tirith scan` walk / relax its CI gate. All reset.
    ///
    /// LEFT INTACT (tightening-only or inert at repo scope, each verified):
    /// * `blocklist`, `network_deny` — only ADD blocks.
    /// * `approval_rules` — only ADD an approval gate.
    /// * `action_overrides` — upgrade-only ("block"), validated by `tirith policy validate`.
    /// * `escalation` — `EscalationAction` is Block-only (never a downgrade).
    /// * `custom_rules` — only ADD detections.
    /// * `paranoia` — `retain_by_paranoia` keeps Medium+ at any tier; raising it
    ///   keeps MORE Info/Low. A lower value is never weaker than the default 1.
    /// * `strict_warn` and the monotonic M8/M9 guard toggles
    ///   (`iac_require_plan_before_apply`, `env_guard_enabled`,
    ///   `exec_guard_enabled`, `hooks_guard_enabled`) and
    ///   `block_skill_installs`, `audit_flush_to_disk` — default `false`/off; a
    ///   repo can only turn them ON, which adds rules (or stricter storage).
    ///   `context_destructive_verbs`, `env_guard_sensitive_vars` only WIDEN the
    ///   destructive/sensitive sets. `sudo_require_reason`, `sudo_session_ttl`,
    ///   and `baseline_enabled` are reset because they respectively downgrade
    ///   sudo findings, stretch that downgrade window, and enable persistent
    ///   observation writes.
    /// * `agent_rules` — `deny` tightens; `allow` is NOT a bypass (escalation.rs).
    /// * `checkpoints`, `scan.additional_config_files`/
    ///   `mcp_allowed_tools` — retention/coverage/tightening, never a guard relax.
    /// * `gateway_profile` — TIGHTENING: the enum has only the hardened `Secure`
    ///   variant, so a repo can opt the gateway INTO secure defaults but cannot
    ///   express a downgrade (absence = no opinion). KEPT, like
    ///   `injection_seeds_custom`.
    /// * `share` (`customer_id_patterns`) — only ADDS redactions (more scrubbing).
    /// * `schema_version`, `fail_mode`, `webhooks` `min_severity` — inert here
    ///   (`fail_mode: open` is already the default; a repo `closed` only tightens).
    /// * `context_labels`/`ssh_host_labels` — `#[serde(skip)]`, loaded separately.
    ///
    /// Whenever a new [`Policy`] field is added, classify it here AND in the
    /// `f9_sanitize_classification_is_exhaustive` tripwire test (which fails to
    /// compile until the field is accounted for).
    ///
    /// Only called for [`PolicyScope::Repo`] (see [`Self::discover_local`]).
    fn sanitize_repo_scoped(&mut self) {
        let defaults = Policy::default();

        // Presentation bookkeeping (design C): record the YAML key of every field
        // we neutralize so the UX layer can tell the operator exactly which repo
        // settings were ignored. `record` pushes a key only when the field is
        // about to actually change; the reset that follows is byte-for-byte the
        // historical behavior — recording NEVER alters a final field value.
        // `neutralized_fields` is reset first so a re-sanitize is idempotent.
        self.neutralized_fields.clear();
        let ignored_profile = self.protection_profile.take().is_some();
        let mut neutralized: Vec<&'static str> = Vec::new();
        if ignored_profile {
            neutralized.push("protection_profile");
        }
        macro_rules! record {
            // Field-equality form: reset target is the default's value for the
            // field, so "changed" == "differs from default".
            ($key:expr, $field:ident) => {
                if self.$field != defaults.$field {
                    neutralized.push($key);
                }
            };
            // Explicit-predicate form: the reset target is a literal (false /
            // None) that may NOT be the Default (e.g. `allow_bypass_env` defaults
            // to true but is forced false). `$changed` is a bool that is true iff
            // the current value differs from that reset target.
            ($key:expr, $changed:expr) => {
                if $changed {
                    neutralized.push($key);
                }
            };
        }

        // Suppression vectors — a repo must not be able to DROP a finding. The
        // engine's allowlist/allowlist_rules path (engine.rs `findings.retain`)
        // and severity downgrades are the documented suppression surfaces.
        record!("allowlist", allowlist);
        record!("allowlist_rules", allowlist_rules);
        record!("network_allow", network_allow);
        record!("additional_known_domains", additional_known_domains);
        record!("severity_overrides", severity_overrides);
        self.allowlist = defaults.allowlist;
        self.allowlist_rules = defaults.allowlist_rules;
        self.network_allow = defaults.network_allow;
        self.additional_known_domains = defaults.additional_known_domains;
        self.severity_overrides = defaults.severity_overrides;

        // Bypass / remote-fail relaxation — a repo must not be able to re-enable
        // the `TIRITH=0` bypass or steer remote-fetch failure toward open/cached.
        // NOTE: `allow_bypass_env` defaults to TRUE (permissive), so leaving/omitting
        // it (the common case for ANY repo policy) is NOT a weakening attempt — it is
        // forced false for safety regardless. We deliberately do NOT record it, so the
        // operator-facing "ignored weakening fields" notice never fires for a
        // tightening-only repo. `allow_bypass_env_noninteractive` defaults FALSE, so a
        // `true` there IS an explicit weakening and is recorded. The resets below are
        // unchanged.
        record!(
            "allow_bypass_env_noninteractive",
            self.allow_bypass_env_noninteractive
        );
        record!(
            "policy_fetch_fail_mode",
            self.policy_fetch_fail_mode.is_some()
        );
        record!("enforce_fail_mode", self.enforce_fail_mode.is_some());
        record!(
            "team_offline_grace_hours",
            self.team_offline_grace_hours.is_some()
        );
        self.allow_bypass_env = false;
        self.allow_bypass_env_noninteractive = false;
        self.policy_fetch_fail_mode = None;
        self.enforce_fail_mode = None;
        self.team_offline_grace_hours = None;

        // Exfil / remote redirection — a repo must not be able to ship findings
        // to its own webhook or point discovery at its own policy server.
        record!("webhooks", webhooks);
        record!("policy_server_url", self.policy_server_url.is_some());
        record!(
            "policy_server_api_key",
            self.policy_server_api_key.is_some()
        );
        record!("dlp_custom_patterns", dlp_custom_patterns);
        // `mcp_redact_injection` WEAKENS protection (it downgrades an injection-only
        // MCP Block to a redacted Warn), so a repo must not be able to turn it on.
        // It defaults FALSE, so a `true` is an explicit weakening and IS recorded
        // (mirrors `allow_bypass_env_noninteractive`). `injection_seeds_custom` is
        // deliberately NOT touched here: adding seeds only TIGHTENS detection, so it
        // is KEPT like `custom_rules` (recording it would wrongly report a surviving
        // setting as IGNORED via `neutralized_fields`).
        record!("mcp_redact_injection", mcp_redact_injection);
        self.webhooks = defaults.webhooks;
        self.policy_server_url = None;
        self.policy_server_api_key = None;
        self.dlp_custom_patterns = defaults.dlp_custom_patterns;
        self.mcp_redact_injection = defaults.mcp_redact_injection;

        // Guard-disable suppression — a repo must not be able to turn OFF a guard
        // that defaults ON, demote/silence supply-chain findings, disable threat
        // lookups, or downgrade a paste-source mismatch by self-listing its host.
        record!("context_guard_enabled", context_guard_enabled);
        record!("threat_intel", threat_intel);
        record!("allowed_install_domains", allowed_install_domains);
        self.context_guard_enabled = defaults.context_guard_enabled;
        if sanitize_repo_package_tightening(&mut self.package_policy) {
            neutralized.push("package_policy");
        }
        self.threat_intel = defaults.threat_intel.clone();
        self.allowed_install_domains = defaults.allowed_install_domains.clone();

        // Web3 authorization and the untrusted-task gate (C07). These are the
        // only sections with a MIXED direction, so they are neither reset nor
        // kept wholesale: the merge drops every grant the repo tried to
        // introduce (networks, aliases, signers, approval keys) while keeping
        // the denials and stricter actions it asked for. Merging against the
        // DEFAULT rather than the trusted policy is deliberate — at this point
        // `self` holds the repo document, and a repo may only ever tighten a
        // default, never a value an operator set elsewhere.
        let repo_guard = std::mem::take(&mut self.web3_guard);
        let mut guard = defaults.web3_guard.clone();
        neutralized.extend(guard.merge_repo_scoped(repo_guard));
        self.web3_guard = guard;

        let repo_gate = std::mem::take(&mut self.task_gate);
        let mut gate = defaults.task_gate.clone();
        neutralized.extend(gate.merge_repo_scoped(repo_gate));
        self.task_gate = gate;

        // These opt-ins are not monotonic repo restrictions. A reasoned sudo
        // session downgrades findings, while baseline learning writes persistent
        // observations. Preserve the trusted operator's scalar choices.
        record!("sudo_require_reason", sudo_require_reason);
        record!("baseline_enabled", baseline_enabled);
        self.sudo_require_reason = defaults.sudo_require_reason;
        self.baseline_enabled = defaults.baseline_enabled;

        // The session TTL pairs with the sudo-require-reason downgrade: a
        // repository-controlled TTL stretches the window in which an active
        // session demotes High sudo findings to Medium. Treat it as weakening
        // and reset it for repository scope (repo-0314).
        record!("sudo_session_ttl", sudo_session_ttl);
        self.sudo_session_ttl = defaults.sudo_session_ttl;

        // MCP / scan suppression — a `trusted_mcp_servers` identity silences the four
        // MCP config rules + drift; `ignore_patterns`/`fail_on`/`profiles` suppress
        // the `tirith scan` walk or relax its CI gate. Reset the weakening scan
        // sub-fields; `additional_config_files` and `mcp_allowed_tools` are
        // tightening (more coverage / an opt-in tool allow-list) and stay.
        if self.scan.trusted_mcp_servers != defaults.scan.trusted_mcp_servers {
            neutralized.push("scan.trusted_mcp_servers");
        }
        if self.scan.ignore_patterns != defaults.scan.ignore_patterns {
            neutralized.push("scan.ignore_patterns");
        }
        if self.scan.fail_on != defaults.scan.fail_on {
            neutralized.push("scan.fail_on");
        }
        // `scan.profiles` (HashMap<String, ScanProfile>) has no PartialEq; its
        // default is empty, so a non-empty map is an author-set (weakening) value.
        if !self.scan.profiles.is_empty() {
            neutralized.push("scan.profiles");
        }
        self.scan.trusted_mcp_servers = defaults.scan.trusted_mcp_servers.clone();
        self.scan.ignore_patterns = defaults.scan.ignore_patterns.clone();
        self.scan.fail_on = defaults.scan.fail_on.clone();
        self.scan.profiles = defaults.scan.profiles.clone();

        // A2 coverage gap actions — MONOTONIC merge against the built-in default
        // (`GapAction::Warn`), NOT a reset: a repo may RAISE an action (Warn ->
        // Fail) but never LOWER it (a repo `ignore` is clamped back up to Warn, so
        // a hostile repo can't silence coverage). `max(Warn, repo)` over
        // `Ignore < Warn < Fail`. `None` means "default Warn" already, so it is
        // left as-is. Only a clamped-DOWN value is a weakening attempt worth
        // recording. `require_complete` is TIGHTENING (a repo can only turn it on)
        // so it is KEPT untouched, like the other opt-in guard toggles.
        let default_gap = GapAction::default();
        let clamp =
            |field: &mut Option<GapAction>, key: &'static str, sink: &mut Vec<&'static str>| {
                if let Some(v) = *field {
                    if v < default_gap {
                        // The repo tried to LOWER the action below the default —
                        // clamp it back up and record the neutralization.
                        *field = Some(default_gap);
                        sink.push(key);
                    }
                }
            };
        clamp(
            &mut self.scan.oversized_file_action,
            "scan.oversized_file_action",
            &mut neutralized,
        );
        clamp(
            &mut self.scan.unreadable_file_action,
            "scan.unreadable_file_action",
            &mut neutralized,
        );
        clamp(
            &mut self.scan.unsupported_artifact_action,
            "scan.unsupported_artifact_action",
            &mut neutralized,
        );

        self.neutralized_fields = neutralized;
    }

    /// A canonical, **redacted** security projection of this policy as JSON: the
    /// security-relevant settings that change a verdict, with every secret and
    /// machine-specific value excluded. This is the basis of the D6
    /// [`crate::receipt::ArtifactScanReceipt`]'s policy hash: a stable fingerprint
    /// that lets a receipt attest "this is the security posture the install ran
    /// under" without ever serializing a credential or a local path.
    ///
    /// # What is included (verdict-affecting posture)
    ///
    /// Scalar gates (`fail_mode`, `paranoia`, the two `allow_bypass_env*` flags,
    /// `strict_warn`, `mcp_redact_injection`, `context_guard_enabled`,
    /// `gateway_profile`), the threat-intel enable flags, the package-policy
    /// scalar thresholds/toggles, and the SORTED values of the host/URL deny &
    /// allow lists (`blocklist`, `network_deny`, `network_allow`,
    /// `additional_known_domains`), the guard toggles, and the sorted
    /// `key=value` pairs of `severity_overrides` / `action_overrides`. Content
    /// is privacy-projected before it is emitted or hashed: ordinary posture
    /// changes remain bound, while changing only a supported credential cannot
    /// create a durable offline verifier. The discovery `scope` is included so
    /// a repo-scoped (sanitized) policy fingerprints differently from a
    /// user/org one.
    ///
    /// # What is excluded (secrets + identifying + machine-specific)
    ///
    /// NEVER serialized here: `policy_server_url` / `policy_server_api_key` /
    /// `threat_intel` API keys (credentials), `webhooks` (a URL may embed a
    /// token), and the loaded `path` (a machine path). Free-text/identifying
    /// list VALUES (`dlp_custom_patterns`, `injection_seeds_custom`,
    /// `package_policy.internal_package_names`, `env_guard_sensitive_vars`,
    /// `scan.ignore_patterns`, …) appear only after the mandatory supported-
    /// secret projection and, where appropriate, as individual SHA-256 digests.
    ///
    /// Keys are emitted in a fixed order and any list is sorted, so the value is
    /// canonical input for [`crate::audit::canonical_json_for_hash`]; the same
    /// logical policy always hashes identically.
    pub fn security_projection(&self) -> serde_json::Value {
        let sorted = |v: &[String]| -> Vec<String> {
            let mut out = v
                .iter()
                .map(|value| privacy_project_policy_text(value))
                .collect::<Vec<_>>();
            out.sort();
            out
        };
        // repo-0311: counts and key-only entries made the binding hash collide
        // across materially different policies (swapping one allowlisted
        // destination or custom-rule expression while preserving the COUNT
        // produced the same hash). Every verdict-affecting list is now bound by
        // sorted PER-VALUE SHA-256 digests: the projection stays redaction-safe
        // (no free text appears) while any content change flips the hash.
        let hashed_sorted = |v: &[String]| -> Vec<String> {
            let mut out: Vec<String> = v.iter().map(|s| projection_value_digest(s)).collect();
            out.sort();
            out
        };
        let pkg = &self.package_policy;
        let ti = &self.threat_intel;
        let scan = &self.scan;

        // Built incrementally: a single large `json!` literal exceeds the
        // macro recursion limit at this size.
        use serde_json::{json, Map, Value};
        let mut m = Map::new();
        let mut put = |k: &str, v: Value| {
            m.insert(k.to_string(), v);
        };

        // C00 compatibility contract: this legacy projection remains v3.
        // New authorization-grade consumers use `enforcement_projection`,
        // which extends these frozen bytes without changing existing receipt
        // and downstream library identities.
        put("projection_version", json!(3));
        put("schema_version", json!(self.schema_version));
        put("scope", json!(format!("{:?}", self.scope)));
        put("fail_mode", json!(format!("{:?}", self.fail_mode)));
        put("policy_fetch_fail_mode", json!(self.policy_fetch_fail_mode));
        put("enforce_fail_mode", json!(self.enforce_fail_mode));
        put("paranoia", json!(self.paranoia));
        put("strict_warn", json!(self.strict_warn));
        put("allow_bypass_env", json!(self.allow_bypass_env));
        put(
            "allow_bypass_env_noninteractive",
            json!(self.allow_bypass_env_noninteractive),
        );
        put("mcp_redact_injection", json!(self.mcp_redact_injection));
        put("context_guard_enabled", json!(self.context_guard_enabled));
        put(
            "iac_require_plan_before_apply",
            json!(self.iac_require_plan_before_apply),
        );
        put("env_guard_enabled", json!(self.env_guard_enabled));
        put("exec_guard_enabled", json!(self.exec_guard_enabled));
        put("hooks_guard_enabled", json!(self.hooks_guard_enabled));
        put("baseline_enabled", json!(self.baseline_enabled));
        // A live downgrade pair: enabling the reasoned-session mode and its
        // TTL changes verdict severity, so both belong in the binding.
        put("sudo_require_reason", json!(self.sudo_require_reason));
        put("sudo_session_ttl", json!(self.sudo_session_ttl));
        put(
            "gateway_profile",
            json!(self.gateway_profile.as_ref().map(|p| format!("{p:?}"))),
        );
        put("blocklist", json!(sorted(&self.blocklist)));
        put("network_deny", json!(sorted(&self.network_deny)));
        put("network_allow", json!(sorted(&self.network_allow)));
        put(
            "additional_known_domains",
            json!(sorted(&self.additional_known_domains)),
        );
        put(
            "allowed_install_domains",
            json!(sorted(&self.allowed_install_domains)),
        );
        put("allowlist_len", json!(self.allowlist.len()));
        put("allowlist_sha256", json!(hashed_sorted(&self.allowlist)));
        put("allowlist_rules_len", json!(self.allowlist_rules.len()));
        put(
            "allowlist_rules_sha256",
            json!(projection_rule_digests(&self.allowlist_rules)),
        );
        put(
            "severity_overrides",
            json!(projection_override_pairs(&self.severity_overrides)),
        );
        put(
            "action_overrides",
            json!(projection_override_pairs(&self.action_overrides)),
        );
        put("approval_rules_len", json!(self.approval_rules.len()));
        put(
            "approval_rules_sha256",
            json!(projection_rule_digests(&self.approval_rules)),
        );
        put("custom_rules_len", json!(self.custom_rules.len()));
        put(
            "custom_rules_sha256",
            json!(projection_rule_digests(&self.custom_rules)),
        );
        put("escalation_rules_len", json!(self.escalation.len()));
        put(
            "escalation_sha256",
            json!(projection_rule_digests(&self.escalation)),
        );
        put(
            "agent_rules_allow_sha256",
            json!(projection_rule_digests(&self.agent_rules.allow)),
        );
        put(
            "agent_rules_deny_sha256",
            json!(projection_rule_digests(&self.agent_rules.deny)),
        );
        put(
            "context_destructive_verbs",
            json!(projection_string_vec_map(&self.context_destructive_verbs)),
        );
        put(
            "env_guard_sensitive_vars_sha256",
            json!(hashed_sorted(&self.env_guard_sensitive_vars)),
        );
        // Digests (never raw values) for the free-text/identifying lists.
        put(
            "dlp_custom_patterns_len",
            json!(self.dlp_custom_patterns.len()),
        );
        put(
            "dlp_custom_patterns_sha256",
            json!(hashed_sorted(&self.dlp_custom_patterns)),
        );
        put(
            "injection_seeds_custom_len",
            json!(self.injection_seeds_custom.len()),
        );
        put(
            "injection_seeds_custom_sha256",
            json!(hashed_sorted(&self.injection_seeds_custom)),
        );
        put(
            "internal_package_names_len",
            json!(pkg.internal_package_names.len()),
        );
        put(
            "internal_package_names_sha256",
            json!(projection_rule_digests(&pkg.internal_package_names)),
        );
        put(
            "share_customer_id_patterns_sha256",
            json!(hashed_sorted(&self.share.customer_id_patterns)),
        );
        put(
            "checkpoints",
            json!({
                "max_count": self.checkpoints.max_count,
                "max_age_hours": self.checkpoints.max_age_hours,
                "max_storage_bytes": self.checkpoints.max_storage_bytes,
            }),
        );
        put(
            "scan",
            json!({
                "additional_config_files_sha256": hashed_sorted(&scan.additional_config_files),
                "trusted_mcp_servers": sorted(&scan.trusted_mcp_servers),
                "mcp_allowed_tools": projection_string_vec_map(&scan.mcp_allowed_tools),
                "ignore_patterns_sha256": hashed_sorted(&scan.ignore_patterns),
                "fail_on": scan.fail_on,
                "require_complete": scan.require_complete,
            }),
        );
        put(
            "threat_intel",
            json!({
                "osv_enabled": ti.osv_enabled,
                "deps_dev_enabled": ti.deps_dev_enabled,
                "phishing_army_enabled": ti.phishing_army_enabled,
            }),
        );
        put(
            "package_policy",
            json!({
                "block_not_found": pkg.block_not_found,
                "block_newer_than_days": pkg.block_newer_than_days,
                "warn_newer_than_days": pkg.warn_newer_than_days,
                "warn_low_downloads_below": pkg.warn_low_downloads_below,
                "block_install_scripts_for_unknown_packages":
                    pkg.block_install_scripts_for_unknown_packages,
                "block_typosquat_distance": pkg.block_typosquat_distance,
                "block_aggregate_score": pkg.block_aggregate_score,
                "warn_aggregate_score": pkg.warn_aggregate_score,
                "block_osv_min_cvss": pkg.block_osv_min_cvss,
                "block_repo_mismatch": pkg.block_repo_mismatch,
                "warn_install_script_network_call": pkg.warn_install_script_network_call,
                "block_dependency_confusion": pkg.block_dependency_confusion,
            }),
        );
        Value::Object(m)
    }

    /// The lowercase-hex SHA-256 of the canonicalized [`Self::security_projection`].
    /// This is the stable "policy hash" the D6 receipt records: a redacted,
    /// machine-independent fingerprint of the security posture, computed through the
    /// SAME canonical JSON the audit chain uses so it cannot drift from a chained
    /// anchor's view of the same value.
    pub fn security_projection_hash(&self) -> String {
        let canon = crate::audit::canonical_json_for_hash(&self.security_projection());
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(canon.as_bytes());
        format!("{:x}", h.finalize())
    }

    /// Authorization-grade extension of the frozen legacy security projection.
    ///
    /// Version 4 binds the complete Web3 guard and task-gate postures while
    /// preserving [`Self::security_projection`] byte-for-byte for C00 and
    /// downstream compatibility. New execution, approval, command-card,
    /// ConfigWrite, gateway, and receipt-v2 identities must use this projection.
    pub fn enforcement_projection(&self) -> serde_json::Value {
        let serde_json::Value::Object(mut projection) = self.security_projection() else {
            unreachable!("security projection is always an object")
        };
        projection.insert("projection_version".to_string(), serde_json::json!(4));
        projection.insert(
            "web3_guard_sha256".to_string(),
            serde_json::json!(projection_rule_digests(std::slice::from_ref(
                &self.web3_guard
            ))),
        );
        projection.insert(
            "task_gate_sha256".to_string(),
            serde_json::json!(projection_rule_digests(std::slice::from_ref(
                &self.task_gate
            ))),
        );
        // Named only when on. Every identity that predates the switch, or
        // leaves it off, stays valid.
        if self.block_skill_installs {
            projection.insert("block_skill_installs".to_string(), serde_json::json!(true));
        }
        if self.audit_flush_to_disk {
            projection.insert("audit_flush_to_disk".to_string(), serde_json::json!(true));
        }
        serde_json::Value::Object(projection)
    }

    /// Lowercase SHA-256 of the canonical authorization-grade projection.
    pub fn enforcement_projection_hash(&self) -> String {
        let canon = crate::audit::canonical_json_for_hash(&self.enforcement_projection());
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(canon.as_bytes());
        format!("{:x}", h.finalize())
    }

    /// Durable non-secret identity for an execution decision's policy posture.
    ///
    /// Command-specific effects are independently bound by the frozen verdict
    /// identity. Persisting a digest of the full policy (or unsalted hashes of
    /// omitted API keys) would expose an offline oracle without strengthening
    /// that decision boundary, so execution state uses the same mandatory
    /// privacy projection as public receipts.
    pub(crate) fn execution_identity_hash(&self) -> Result<String, String> {
        Ok(self.enforcement_projection_hash())
    }

    const UNAVAILABLE_PATH: &'static str = "fail-closed";

    /// Discovery substituted a refusal policy instead of loading the configured
    /// authority. The loader owns `path` (skipped by serde); neither a valid
    /// `fail_mode: closed` nor a user-supplied rule ID signals a load failure.
    pub fn effective_unavailable(&self) -> bool {
        self.path.as_deref() == Some(Self::UNAVAILABLE_PATH)
    }

    /// Return a fail-closed policy that blocks everything.
    pub(crate) fn fail_closed_policy() -> Self {
        Policy {
            fail_mode: FailMode::Closed,
            allow_bypass_env: false,
            allow_bypass_env_noninteractive: false,
            // The configured value is unknown, so keep the stricter storage.
            audit_flush_to_disk: true,
            // `fail_mode` is consumed by several subsystem-specific callers but
            // is not, by itself, an engine verdict. Carry an unsuppressible
            // all-input rule so ordinary Exec/Paste/FileScan enforcement cannot
            // turn an unavailable or invalid effective policy into a clean
            // Allow. The finding has no URL evidence, so URL allowlists cannot
            // remove it; the returned policy also has no severity overrides.
            custom_rules: vec![CustomRule {
                id: "tirith-effective-policy-unavailable".to_string(),
                pattern: Some("(?s).*".to_string()),
                when: None,
                context: vec!["exec".to_string(), "paste".to_string(), "file".to_string()],
                severity: Severity::High,
                title: "Effective policy is unavailable".to_string(),
                description: "Tirith cannot validate the configured effective policy; fail-closed enforcement refuses the operation.".to_string(),
                action: Some(crate::verdict::Action::Block),
            }],
            // Owned task boundaries do not execute the ordinary verdict rule
            // engine. Carry the same fail-closed posture into their dedicated
            // policy vocabulary so a malformed/unavailable effective policy
            // cannot silently become `task_gate.mode: off` at a network,
            // filesystem, package, or execution transition.
            task_gate: crate::web3_policy::TaskGatePolicy {
                mode: crate::web3_policy::TaskGateMode::Enforce,
                effects_requiring_verified_provenance: Default::default(),
                effects_denied_for_untrusted_sources: [
                    crate::effects::CommandEffectKind::PackageInstall,
                    crate::effects::CommandEffectKind::PersistenceChange,
                    crate::effects::CommandEffectKind::PolicyChange,
                    crate::effects::CommandEffectKind::SecretRead,
                    crate::effects::CommandEffectKind::NetworkEgress,
                    crate::effects::CommandEffectKind::FilesystemWrite,
                    crate::effects::CommandEffectKind::ResourceEscalation,
                    crate::effects::CommandEffectKind::Web3Write,
                    crate::effects::CommandEffectKind::Web3SignerUse,
                ]
                .into_iter()
                .collect(),
                action_incomplete_analysis: crate::web3_policy::Web3GuardAction::Block,
            },
            path: Some(Self::UNAVAILABLE_PATH.into()),
            ..Default::default()
        }
    }

    /// Load once and retain the migrated document for repository-overlay
    /// presence checks. Returning the document from the same bounded read avoids
    /// a second-read TOCTOU between policy values and the field-presence
    /// decisions that govern their merge.
    fn load_from_path_with_document(
        path: &Path,
        read_mode: PolicyReadMode,
    ) -> (Self, RepoPolicyDocument) {
        // Repository policy is attacker-controlled before repo-scope
        // sanitization, so `.tirith` and the final component are both traversed
        // no-follow beneath a retained repository root. User/org policy is an
        // operator-controlled baseline and commonly arrives as a Home Manager/
        // Nix store symlink; follow it open-first, then require the target to be
        // a bounded regular file. Both readers reject FIFO/device, directory,
        // broken/looping link, and oversize targets without blocking.
        let read = match read_mode {
            PolicyReadMode::TrustedBaseline => {
                crate::util::read_regular_capped(path, POLICY_FILE_READ_CAP)
            }
            PolicyReadMode::UntrustedRepository => read_repository_policy(path),
        };
        snapshot::observe_read(
            path,
            "policy",
            match read_mode {
                PolicyReadMode::TrustedBaseline => InputReader::Trusted(POLICY_FILE_READ_CAP),
                PolicyReadMode::UntrustedRepository => InputReader::Repository,
            },
            &read,
        );
        let bytes = match read {
            Ok(b) => b,
            Err(e) => {
                policy_diagnostic!(
                    "tirith: warning: cannot read policy at {}: {e:?}",
                    path.display()
                );
                return (Self::fail_closed_policy(), RepoPolicyDocument::failed());
            }
        };
        let content = match String::from_utf8(bytes) {
            Ok(c) => c,
            Err(e) => {
                policy_diagnostic!(
                    "tirith: warning: policy at {} is not valid UTF-8: {e}",
                    path.display()
                );
                return (Self::fail_closed_policy(), RepoPolicyDocument::failed());
            }
        };
        let source = path.display().to_string();
        match Self::parse_document(&content)
            .map_err(|error| error.to_string())
            .and_then(|document| {
                Self::validate_loaded_policy(&document.policy)?;
                Ok(document)
            }) {
            Ok(ParsedPolicyDocument {
                migrated,
                mut policy,
            }) => {
                policy.path = Some(source);
                (policy, RepoPolicyDocument::parsed(migrated))
            }
            Err(e) => {
                policy_diagnostic!("tirith: warning: policy load failed at {source}: {e}");
                // Same logic: a parse failure on a named policy file hides the
                // operator's config — fail closed, don't silently revert to open.
                (Self::fail_closed_policy(), RepoPolicyDocument::failed())
            }
        }
    }

    /// Parse YAML into a `Policy`, running migrations first. Returns
    /// `Err(message)` rather than printing+falling back, for fail-mode-aware
    /// callers (remote fetch); [`Self::load_from_yaml`] wraps it warn-and-default.
    pub fn try_parse_yaml(content: &str) -> Result<Self, String> {
        let ParsedPolicyDocument { policy, .. } = Self::parse_document(content)
            .map_err(|error| policy_diagnostic_text(&error.to_string()))?;

        Self::validate_loaded_policy(&policy)?;
        Ok(policy)
    }

    fn validate_loaded_policy(policy: &Policy) -> Result<(), String> {
        if let Some(selection) = &policy.protection_profile {
            crate::protection_profiles::validate_selection(selection)?;
        }
        // Enforce the pattern-XOR-when invariant at LOAD time (CodeRabbit M13
        // R3): a both/neither rule is a silent no-op, so reject the whole policy
        // here — the single chokepoint every load path routes through.
        //
        // DUPLICATE rule IDs are deliberately NOT rejected here: `compile_rules`
        // does not dedup so both fire (runtime-BENIGN), and hard-failing would
        // flip the engine fail-CLOSED (load_from_path maps parse Err to
        // fail_closed_policy) and pre-empt `tirith rule validate`, which needs the
        // policy to PARSE first. Duplicates are reported by the lenient `policy
        // validate` / `rule validate` validators instead.
        for (idx, rule) in policy.custom_rules.iter().enumerate() {
            rule.validate_shape().map_err(|e| {
                let rule_id = policy_diagnostic_text(&rule.id);
                let error = policy_diagnostic_text(&e.to_string());
                format!("custom_rules[{idx}] (id '{rule_id}'): {error}")
            })?;
        }

        Ok(())
    }

    /// Load a policy from YAML text, running migrations first. Public so tests
    /// can exercise the migrate-then-deserialize sequence without the filesystem.
    pub fn load_from_yaml(content: &str, source: Option<&str>) -> Self {
        match Self::try_parse_yaml(content) {
            Ok(mut p) => {
                p.path = source.map(|s| s.to_string());
                p
            }
            Err(e) => {
                policy_diagnostic!(
                    "tirith: warning: policy load failed{}: {e}",
                    source.map(|s| format!(" at {s}")).unwrap_or_default(),
                );
                Policy::default()
            }
        }
    }

    /// Get severity override for a rule.
    ///
    /// This is the SINGLE chokepoint every override call site reads through
    /// (engine, escalation, install_txn, session warnings, scoring), so the
    /// floor below applies uniformly and cannot be bypassed by editing one site.
    ///
    /// Floor: for an integrity / reputation / malicious-supply-chain rule
    /// ([`RuleId::has_severity_floor`]), the override may RAISE severity but must
    /// not LOWER it below [`Severity::High`]. Tamper- and known-bad detection
    /// cannot be silently downgraded to Warn: a Warn would let `is_block()` be
    /// false and the firewall / install transaction run on unapproved or
    /// malicious bytes. An override at or above High (or one that raises to
    /// Critical) is honored unchanged; an override below High for a floored rule
    /// is clamped up to High. This holds for EVERY policy scope (user, org, and
    /// repo), because the clamp lives in the method, not at the call sites.
    pub fn severity_override(&self, rule_id: &RuleId) -> Option<Severity> {
        let key = serde_json::to_value(rule_id)
            .ok()
            .and_then(|v| v.as_str().map(String::from))?;
        let sev = self.severity_overrides.get(&key).copied()?;
        if rule_id.has_severity_floor() && sev < Severity::High {
            return Some(Severity::High);
        }
        Some(sev)
    }

    /// **M11 ch5** — merge incident-mode runtime overrides in place. On an
    /// active incident ([`crate::incident::active_cached`]): `fail_mode` →
    /// Closed, both `allow_bypass_env*` → false, and each
    /// [`crate::incident::INCIDENT_ELEVATED_RULES`] entry raised (never lowered)
    /// in `severity_overrides`. Runs on EVERY analyze; the no-incident fast path
    /// is a near-noop behind a 5s per-process stat cache.
    pub fn apply_runtime_overrides(&mut self) {
        // Near-noop fast path: no active incident → leave the policy untouched.
        let incident = crate::incident::active_cached();
        snapshot::observe_incident(incident.as_ref());
        if incident.is_none() {
            return;
        }
        let before = snapshot::values(self);

        // Incident active: force fail-closed and disable the env bypass in both
        // modes (this is what makes `tirith check` ignore `TIRITH=0`).
        self.fail_mode = FailMode::Closed;
        self.allow_bypass_env = false;
        self.allow_bypass_env_noninteractive = false;

        // Elevate the curated rule set — only ever raising severity.
        for (rule, elevated) in crate::incident::INCIDENT_ELEVATED_RULES {
            let Some(key) = serde_json::to_value(rule)
                .ok()
                .and_then(|v| v.as_str().map(String::from))
            else {
                continue;
            };
            match self.severity_overrides.get(&key).copied() {
                // Operator pin already at/above the incident level — keep it.
                Some(existing) if existing >= *elevated => {}
                // No override, or a lower one: raise to the incident level.
                _ => {
                    self.severity_overrides.insert(key, *elevated);
                }
            }
        }
        snapshot::observe_overlay(before, self,
            PolicySource::new("incident", crate::incident::flag_path().as_deref()), None,
            "active incident requires fail-closed behavior, disables bypass, and raises curated rule severities");
        if snapshot::is_capturing() {
            let source = PolicySource::new("incident", crate::incident::flag_path().as_deref());
            for field in [
                "fail_mode",
                "allow_bypass_env",
                "allow_bypass_env_noninteractive",
            ] {
                snapshot::observe_constraint(
                    field,
                    source.clone(),
                    "active incident prevents relaxation of this setting",
                );
            }
            for (rule, _) in crate::incident::INCIDENT_ELEVATED_RULES {
                if let Some(key) = serde_json::to_value(rule)
                    .ok()
                    .and_then(|value| value.as_str().map(String::from))
                {
                    snapshot::observe_constraint(
                        &format!("severity_overrides.{key}"),
                        source.clone(),
                        "active incident sets a minimum severity for this rule",
                    );
                }
            }
        }
    }

    /// Check if a URL is in the blocklist.
    pub fn is_blocklisted(&self, url: &str) -> bool {
        let url_lower = url.to_lowercase();
        self.blocklist.iter().any(|pattern| {
            let p = pattern.to_lowercase();
            url_lower.contains(&p)
        })
    }

    /// Check if a URL is in the allowlist.
    pub fn is_allowlisted(&self, url: &str) -> bool {
        self.allowlist
            .iter()
            .any(|pattern| allowlist_pattern_matches(pattern, url))
    }

    /// Check if a URL is allowlisted for a specific rule or custom rule ID.
    pub fn is_allowlisted_for_rule(&self, rule_id: &str, url: &str) -> bool {
        self.allowlist_rules.iter().any(|rule| {
            rule.rule_id.eq_ignore_ascii_case(rule_id)
                && rule
                    .patterns
                    .iter()
                    .any(|pattern| allowlist_pattern_matches(pattern, url))
        })
    }

    /// **M8 ch1** — merge user- then repo-scope context-label files into
    /// `context_labels`. User labels win conflicts; a repository may only add an
    /// unknown key or raise an existing noncritical label to a critical class.
    /// Flat YAML map `provider:context: criticality`; missing/empty files are
    /// fine, parse errors are diagnosed and skipped.
    pub fn load_context_labels(&mut self, cwd: Option<&str>) {
        if let Some(user_path) = user_context_labels_path() {
            merge_context_labels(
                &user_path,
                &mut self.context_labels,
                LabelMergeMode::Trusted,
            );
        }
        if let Some(repo_root) = find_repo_root(cwd) {
            let repo_path = repo_root.join(".tirith").join("context-labels.yaml");
            merge_context_labels(
                &repo_path,
                &mut self.context_labels,
                LabelMergeMode::RepoTightening,
            );
        }
    }

    /// **M8 ch2** — merge user- then repo-scope SSH host-label files with the
    /// same trusted-precedence rule. Flat YAML map `host: criticality` (host may
    /// carry a `user@` prefix; lookup is exact with bare-host fallback).
    pub fn load_ssh_host_labels(&mut self, cwd: Option<&str>) {
        if let Some(user_path) = user_ssh_host_labels_path() {
            merge_context_labels(
                &user_path,
                &mut self.ssh_host_labels,
                LabelMergeMode::TrustedSsh,
            );
        }
        if let Some(repo_root) = find_repo_root(cwd) {
            let repo_path = repo_root.join(".tirith").join("ssh-host-labels.yaml");
            merge_context_labels(
                &repo_path,
                &mut self.ssh_host_labels,
                LabelMergeMode::RepoSshTightening,
            );
        }
    }

    /// Load and merge user-level lists (allowlist/blocklist flat text files).
    pub fn load_user_lists(&mut self) {
        if let Some(config) = crate::policy::config_dir() {
            for name in ["allowlist", "blocklist"] {
                let path = config.join(name);
                let before = snapshot::values(self);
                let reader = bounded_runtime::user_list_reader();
                let read = snapshot::read_input(&path, reader);
                snapshot::observe_read(&path, "user_list", reader, &read);
                if let Ok(content) = read.and_then(|bytes| {
                    String::from_utf8(bytes).map_err(|error| {
                        crate::util::OpenRegularError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            error,
                        ))
                    })
                }) {
                    let into = if name == "allowlist" {
                        &mut self.allowlist
                    } else {
                        &mut self.blocklist
                    };
                    for line in content.lines() {
                        let line = line.trim();
                        if !line.is_empty() && !line.starts_with('#') {
                            into.push(line.to_string());
                        }
                    }
                }
                snapshot::observe_overlay(
                    before,
                    self,
                    PolicySource::new("user_list", Some(&path)),
                    None,
                    "operator list overlay",
                );
            }
        }
    }

    /// Merge non-expired trust.json entries into allowlist/allowlist_rules.
    /// On the analysis hot path — MUST stay read-only (no file mutation).
    ///
    /// F9 — ONLY the USER `config_dir/trust.json` (operator-controlled, trusted)
    /// is merged. The repo `<repo>/.tirith/trust.json` is NOT auto-honored: it is
    /// attacker-controllable repo content, so a malicious repo could SHIP a
    /// pre-populated trust.json full of non-expired entries and thereby recover
    /// exactly the suppression channel F9 removes — the same class as the repo
    /// `allowlist` field ([`Self::sanitize_repo_scoped`]) and the repo flat-
    /// allowlist file ([`Self::load_org_lists`]), both already skipped. To trust
    /// an entry, add it at user scope (`tirith trust --scope user`); committed
    /// `--scope repo` entries are recorded but no longer auto-suppress.
    pub fn load_trust_entries(&mut self, cwd: Option<&str>) {
        if let Some(config) = config_dir() {
            let user_trust = config.join("trust.json");
            let before = snapshot::values(self);
            self.merge_trust_store(&user_trust);
            snapshot::observe_overlay(
                before,
                self,
                PolicySource::new("user_trust", Some(&user_trust)),
                None,
                "valid unexpired operator trust grant",
            );
            let grants_path = config.join(crate::trust_grants::STORE_FILE);
            let before = snapshot::values(self);
            self.merge_operator_grants(&grants_path, cwd);
            snapshot::observe_overlay(
                before,
                self,
                PolicySource::new("operator_trust", Some(&grants_path)),
                None,
                "valid unexpired operator grant with matching user or checkout identity",
            );
        }
    }

    /// The checkout identity (several directory opens and metadata reads) is
    /// captured only when the store holds a project-scoped record: with no
    /// store, an empty store or only user grants it cannot change the result,
    /// and the store's own read witness already covers a later project grant.
    fn merge_operator_grants(&mut self, path: &Path, cwd: Option<&str>) {
        use crate::trust_grants::{Expiry, TrustGrantStore, STORE_READ_CAP};
        let read = crate::util::read_text_no_follow_capped(path, STORE_READ_CAP);
        snapshot::observe_read(
            path,
            "operator_trust",
            InputReader::NoFollow(STORE_READ_CAP),
            &read,
        );
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(crate::util::OpenRegularError::NotFound) => return,
            Err(_) => {
                policy_diagnostic!(
                    "tirith: operator trust grant store is unreadable or unsafe; grants skipped"
                );
                return;
            }
        };
        let store = match TrustGrantStore::parse(&bytes) {
            Ok(store) => store,
            Err(reason) => {
                policy_diagnostic!("tirith: operator trust grants skipped: {reason}");
                return;
            }
        };
        let project = if store.has_project_records() {
            let project = crate::trust_grants::ProjectIdentity::capture(cwd).ok();
            if let Some(project) = &project {
                snapshot::observe_project_identity(project);
            }
            project
        } else {
            None
        };
        let now = Timestamp::now();
        for grant in store.applicable(project.as_ref(), now) {
            if let Expiry::Active(deadline) =
                crate::trust_grants::expiry(grant.expires_at.as_deref(), now)
            {
                snapshot::observe_trust_expiry(deadline);
            }
            self.merge_trust_pattern(grant.pattern, grant.rule_id);
        }
    }

    fn merge_trust_pattern(&mut self, pattern: String, rule_id: Option<String>) {
        match rule_id {
            Some(rid) => {
                if let Some(existing) = self
                    .allowlist_rules
                    .iter_mut()
                    .find(|rule| rule.rule_id.eq_ignore_ascii_case(&rid))
                {
                    if !existing.patterns.contains(&pattern) {
                        existing.patterns.push(pattern);
                    }
                } else {
                    self.allowlist_rules.push(AllowlistRule {
                        rule_id: rid,
                        patterns: vec![pattern],
                    });
                }
            }
            None => {
                if !self.allowlist.contains(&pattern) {
                    self.allowlist.push(pattern);
                }
            }
        }
    }

    /// Read a trust.json file and merge non-expired entries into the policy.
    fn merge_trust_store(&mut self, path: &Path) {
        const TRUST_STORE_READ_CAP: u64 = 1024 * 1024;
        let read = crate::util::read_text_no_follow_capped(path, TRUST_STORE_READ_CAP);
        snapshot::observe_read(
            path,
            "user_trust",
            InputReader::NoFollow(TRUST_STORE_READ_CAP),
            &read,
        );
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(crate::util::OpenRegularError::NotFound) => return,
            Err(error) => {
                crate::audit::audit_diagnostic(format!(
                    "tirith: trust: refusing unreadable, non-regular, symlinked, or oversized store at {}: {error:?}",
                    path.display()
                ));
                return;
            }
        };

        let store: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => {
                crate::audit::audit_diagnostic(format!(
                    "tirith: trust: corrupt trust store at {} — trust entries skipped: {e}",
                    path.display()
                ));
                return;
            }
        };

        let entries = match store.get("entries").and_then(|v| v.as_array()) {
            Some(arr) => arr,
            None => return,
        };

        let now = Timestamp::now();

        for entry in entries {
            let expiry = crate::trust_grants::expiry_value(entry.get("ttl_expires"), now);
            if matches!(
                expiry,
                crate::trust_grants::Expiry::Expired | crate::trust_grants::Expiry::Invalid
            ) {
                continue;
            }

            let pattern = match entry.get("pattern").and_then(|v| v.as_str()) {
                Some(p) if validate_trust_pattern(p).is_ok() => p.to_string(),
                _ => continue,
            };

            let rule_id = match entry.get("rule_id") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => match value.as_str() {
                    Some(rid) if validate_trust_pattern(rid).is_ok() => Some(rid.to_string()),
                    // Never reinterpret a malformed rule-scoped entry as global
                    // trust; skip it instead.
                    _ => continue,
                },
            };

            if let crate::trust_grants::Expiry::Active(deadline) = expiry {
                snapshot::observe_trust_expiry(deadline);
            }

            self.merge_trust_pattern(pattern, rule_id);
        }
    }

    /// Load and merge the REPO-scoped `.tirith/` flat lists (allowlist /
    /// blocklist text files) found by walking up to the repo root.
    ///
    /// F9 — this dir is attacker-influenceable repo content (same trust level as
    /// `.tirith/policy.yaml`), so it is held to the SAME tightening-only rule as
    /// [`Self::sanitize_repo_scoped`]: the repo **blocklist** (a restriction) is
    /// honored, but the repo **allowlist** (a SUPPRESSION) is NOT — otherwise a
    /// hostile repo could re-introduce, via the flat file, exactly the
    /// finding-dropping that the policy.yaml sanitizer just removed. The allowlist
    /// load is skipped unconditionally here (the flat file is always repo-scoped),
    /// not merely when a `policy.yaml` set `scope == Repo`, so a repo that ships
    /// ONLY `.tirith/allowlist` (no policy.yaml) is covered too.
    pub fn load_org_lists(&mut self, cwd: Option<&str>) {
        if let Some(repo_root) = find_repo_root(cwd) {
            let org_dir = repo_root.join(".tirith");
            // F9 — repo allowlist (suppression) is intentionally NOT loaded.
            let allowlist_path = org_dir.join("allowlist");
            let allowlist_exists = crate::policy_discovery::entry_exists(&allowlist_path, true);
            snapshot::observe_discovery(&allowlist_path, true, allowlist_exists);
            if allowlist_exists {
                snapshot::observe_neutralized(
                    &["allowlist"],
                    PolicySource::new("repo_list", Some(&allowlist_path)),
                );
                policy_diagnostic!(
                    "tirith: ignoring repo-scoped allowlist at {} (repo policy may tighten but not suppress)",
                    allowlist_path.display()
                );
            }
            let blocklist_path = org_dir.join("blocklist");
            // repo-0312: the blocklist is attacker-controlled repo content, so
            // load it through the hardened no-follow, capped reader — a
            // committed symlink to a huge/endless file (e.g. /dev/zero) must
            // not hang or OOM every analysis. Entries are also count-capped.
            let before = snapshot::values(self);
            let read =
                crate::util::read_text_no_follow_capped(&blocklist_path, REPO_BLOCKLIST_READ_CAP);
            snapshot::observe_read(
                &blocklist_path,
                "repo_list",
                InputReader::NoFollow(REPO_BLOCKLIST_READ_CAP),
                &read,
            );
            match read {
                Ok(bytes) => {
                    let content = String::from_utf8_lossy(&bytes);
                    policy_diagnostic!(
                        "tirith: loading repo-scoped blocklist from {}",
                        blocklist_path.display()
                    );
                    let mut entries = 0usize;
                    for line in content.lines() {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with('#') {
                            continue;
                        }
                        if entries >= REPO_BLOCKLIST_MAX_ENTRIES {
                            policy_diagnostic!(
                                "tirith: warning: repo blocklist exceeds {REPO_BLOCKLIST_MAX_ENTRIES} entries; remaining entries ignored"
                            );
                            break;
                        }
                        self.blocklist.push(line.to_string());
                        entries += 1;
                    }
                }
                Err(crate::util::OpenRegularError::NotFound) => {}
                Err(e) => {
                    let reason = match &e {
                        crate::util::OpenRegularError::NotRegularFile => {
                            "not a regular file (symlink?)".to_string()
                        }
                        crate::util::OpenRegularError::TooLarge => "exceeds size cap".to_string(),
                        crate::util::OpenRegularError::Io(io) => io.to_string(),
                        crate::util::OpenRegularError::NotFound => unreachable!(),
                    };
                    policy_diagnostic!(
                        "tirith: warning: refusing to load repo blocklist at {} ({reason}); file must be a regular, non-symlink file within {} bytes",
                        blocklist_path.display(),
                        REPO_BLOCKLIST_READ_CAP
                    );
                }
            }
            snapshot::observe_overlay(
                before,
                self,
                PolicySource::new("repo_list", Some(&blocklist_path)),
                None,
                "repository blocklist may only add restrictions",
            );
        }
    }
}

/// Byte cap for the repository `.tirith/blocklist` (repo-0312). Generous for
/// a lines-of-hosts file, small enough to stop memory/CPU exhaustion.
const REPO_BLOCKLIST_READ_CAP: u64 = 256 * 1024;
/// Entry cap for the repository `.tirith/blocklist` (repo-0312).
const REPO_BLOCKLIST_MAX_ENTRIES: usize = 4096;

/// Canonical trust-pattern classification shared by policy enforcement and the
/// `tirith trust` UI.  Any class other than `Exact` can match more than one
/// resource and therefore requires the CLI's explicit `--broad` opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustScopeKind {
    Exact,
    Substring,
    Domain,
    Wildcard,
    BareTld,
}

impl TrustScopeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Substring => "substring",
            Self::Domain => "domain",
            Self::Wildcard => "wildcard",
            Self::BareTld => "bare-TLD",
        }
    }

    pub fn coverage(self) -> &'static str {
        match self {
            Self::Exact => "matches this exact normalized URL or literal only",
            Self::Substring => "matches any URL or command containing this substring",
            Self::Domain => "matches this domain and every subdomain under it",
            Self::Wildcard => "matches this domain and every subdomain under it",
            Self::BareTld => "matches every host under this entire public suffix",
        }
    }

    pub fn is_broad(self) -> bool {
        !matches!(self, Self::Exact)
    }

    pub fn is_dangerous(self) -> bool {
        matches!(self, Self::Wildcard | Self::BareTld)
    }
}

/// Reject values that would be rewritten by the terminal display scrub, and
/// patterns with a `*` that can never match.  This is used when importing
/// trust-store patterns as enforcement rules, so a hand-edited store cannot
/// introduce a value that the CLI itself refuses.
pub fn validate_trust_pattern(pattern: &str) -> Result<(), String> {
    if pattern.trim().is_empty() {
        return Err("pattern must not be empty".to_string());
    }
    if pattern.trim() != pattern {
        return Err("pattern must not have leading or trailing whitespace".to_string());
    }
    if pattern.chars().any(char::is_control)
        || crate::mcp::output_filter::sanitize_for_display(pattern) != pattern
    {
        return Err("pattern contains terminal-control or deceptive Unicode characters".into());
    }
    // `*` is a wildcard only as a leading `*.` label. Anywhere else it is a
    // literal byte that no host, URL or image reference carries, so the entry
    // would be recorded as effective without ever matching (#271).
    if has_misplaced_wildcard(pattern) {
        return Err(match misplaced_wildcard_host(pattern) {
            Some(host) => format!(
                "'*' is a wildcard only as a leading '*.' label; to trust everything \
                 under {host}, trust the host itself ('{host}' with --broad), or name \
                 the exact URL or image"
            ),
            None => "'*' is a wildcard only as a leading '*.' label (for example \
                     '*.example.com'); name the host (with --broad) or the exact URL instead"
                .to_string(),
        });
    }
    Ok(())
}

/// Whether `pattern` has a `*` outside a leading `*.` label. Such a `*` is a
/// literal byte, so the pattern can never match (#271).
pub fn has_misplaced_wildcard(pattern: &str) -> bool {
    pattern.strip_prefix("*.").unwrap_or(pattern).contains('*')
}

/// The host grant that covers what a pattern with a misplaced `*` was meant
/// to cover: `registry.example.com` for `registry.example.com/*`,
/// `https://registry.example.com:5000/team/*` or `registry.example.com?tag=*`,
/// and `*.example.com` for `*.example.com/*`. A domain grant matches the bare
/// host, so the scheme, user info and port are dropped.
///
/// `None` when the pattern has no misplaced `*`, or when the suggestion would
/// not be a usable domain grant: an IPv6 literal, a dotless name (which would
/// become a substring grant), a `*` inside the host, or a whole public suffix.
pub fn misplaced_wildcard_host(pattern: &str) -> Option<&str> {
    if !has_misplaced_wildcard(pattern) {
        return None;
    }
    let authority = pattern
        .split_once("://")
        .map_or(pattern, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host_port.starts_with('[') {
        return None;
    }
    let host = match host_port.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        Some(_) => return None,
        None => host_port,
    };
    let host = host.trim_end_matches('.');
    let usable = !has_misplaced_wildcard(host)
        && validate_trust_pattern(host).is_ok()
        && matches!(
            classify_trust_pattern(host),
            TrustScopeKind::Domain | TrustScopeKind::Wildcard
        );
    usable.then_some(host)
}

/// Classify a trust pattern using the same grammar the matcher enforces.
pub fn classify_trust_pattern(pattern: &str) -> TrustScopeKind {
    let p = pattern.trim().to_lowercase();
    if let Some(rest) = p.strip_prefix("*.") {
        return if crate::data::is_public_suffix(rest.trim_end_matches('.')) {
            TrustScopeKind::BareTld
        } else {
            TrustScopeKind::Wildcard
        };
    }

    // A URL or resource path is one exact resource. Schemeless host/path
    // patterns are normalized as HTTPS references by `normalize_exact_url`.
    if p.contains("://") || p.contains('/') || p.contains('?') || p.contains('#') {
        return TrustScopeKind::Exact;
    }

    let host = p.trim_end_matches('.');
    if crate::data::is_public_suffix(host) {
        return TrustScopeKind::BareTld;
    }
    if host.contains('.') {
        return TrustScopeKind::Domain;
    }
    TrustScopeKind::Substring
}

fn extract_host_for_match(url: &str) -> Option<String> {
    // A tag/digest colon after the first slash is not an SCP authority
    // separator. Prefer the validated registry authority for these references.
    let registry_reference = url.split_once('/').is_some_and(|(registry, image)| {
        registry.contains('.')
            && !registry.contains(['@', '?', '#', '%', '\\'])
            && !registry
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            && image.contains(':')
            && registry.rsplit_once(':').is_none_or(|(_, port)| {
                !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit())
            })
    });
    if !registry_reference {
        if let Some(host) = crate::parse::parse_url(url).host() {
            return Some(host.trim_end_matches('.').to_lowercase());
        }
    }
    // Fallback for schemeless host/path (e.g., example.com/path)
    let candidate = url.split('/').next().unwrap_or(url).trim();
    if candidate.starts_with('-') || !candidate.contains('.') || candidate.contains(' ') {
        return None;
    }
    let host = if let Some((h, port)) = candidate.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
            h
        } else {
            candidate
        }
    } else {
        candidate
    };
    Some(host.trim_end_matches('.').to_lowercase())
}

fn domain_matches(host: &str, pattern: &str) -> bool {
    let host = host.trim_end_matches('.');
    let pattern = pattern.trim_start_matches("*.").trim_end_matches('.');
    host == pattern || host.ends_with(&format!(".{pattern}"))
}

/// Normalize an absolute URL, or a documented schemeless `host/path` resource
/// (treated as HTTPS), using `url`'s canonical scheme/host/default-port/path
/// representation. Query and fragment remain part of the equality key.
fn normalize_exact_url(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let parsed = if trimmed.contains("://") {
        url::Url::parse(trimmed).ok()?
    } else if trimmed.contains('/') {
        url::Url::parse(&format!("https://{trimmed}")).ok()?
    } else {
        return None;
    };
    parsed.host_str()?;
    Some(parsed.to_string())
}

fn extend_unique<T: PartialEq>(baseline: &mut Vec<T>, overlay: Vec<T>) {
    for value in overlay {
        if !baseline.contains(&value) {
            baseline.push(value);
        }
    }
}

fn merge_string_vec_map(
    baseline: &mut HashMap<String, Vec<String>>,
    overlay: HashMap<String, Vec<String>>,
) {
    for (key, values) in overlay {
        extend_unique(baseline.entry(key).or_default(), values);
    }
}

fn merge_gap_action(baseline: &mut Option<GapAction>, overlay: Option<GapAction>) {
    let Some(overlay) = overlay else { return };
    if overlay > baseline.unwrap_or_default() {
        *baseline = Some(overlay);
    }
}

/// Nested scan-policy half of the total repo-overlay tripwire. Weakening fields
/// have already been emptied by `sanitize_repo_scoped`; they are still bound
/// explicitly here so a future nested field requires a deliberate decision.
fn merge_repo_scan_tightening(baseline: &mut ScanPolicyConfig, repo: ScanPolicyConfig) {
    let ScanPolicyConfig {
        additional_config_files,
        trusted_mcp_servers: _,
        mcp_allowed_tools,
        ignore_patterns: _,
        fail_on: _,
        profiles: _,
        require_complete,
        oversized_file_action,
        unreadable_file_action,
        unsupported_artifact_action,
    } = repo;

    extend_unique(
        &mut baseline.additional_config_files,
        additional_config_files,
    );
    for (server, repo_tools) in mcp_allowed_tools {
        match baseline.mcp_allowed_tools.get_mut(&server) {
            Some(trusted_tools) => {
                trusted_tools.retain(|tool| repo_tools.contains(tool));
                trusted_tools.sort();
                trusted_tools.dedup();
            }
            None => {
                let mut repo_tools = repo_tools;
                repo_tools.sort();
                repo_tools.dedup();
                baseline.mcp_allowed_tools.insert(server, repo_tools);
            }
        }
    }
    baseline.require_complete |= require_complete;
    merge_gap_action(&mut baseline.oversized_file_action, oversized_file_action);
    merge_gap_action(&mut baseline.unreadable_file_action, unreadable_file_action);
    merge_gap_action(
        &mut baseline.unsupported_artifact_action,
        unsupported_artifact_action,
    );
}

/// Clamp repo package controls against the shipping baseline. Returns whether
/// any weakening value was neutralized. Fields whose defaults are already
/// restrictive treat that default as "no overlay opinion", so an empty repo
/// document cannot rewrite a trusted package policy.
fn sanitize_repo_package_tightening(repo: &mut PackagePolicy) -> bool {
    let mut neutralized = false;
    if repo
        .warn_newer_than_days
        .is_some_and(|value| value < crate::package_risk::VERY_NEW_PACKAGE_DAYS as u32)
    {
        repo.warn_newer_than_days = None;
        neutralized = true;
    }
    if repo.block_typosquat_distance == Some(0) {
        repo.block_typosquat_distance = None;
        neutralized = true;
    }
    if repo
        .block_aggregate_score
        .is_some_and(|value| value > DEFAULT_BLOCK_AGGREGATE_SCORE)
    {
        repo.block_aggregate_score = None;
        neutralized = true;
    }
    if repo
        .warn_aggregate_score
        .is_some_and(|value| value > DEFAULT_WARN_AGGREGATE_SCORE)
    {
        repo.warn_aggregate_score = None;
        neutralized = true;
    }
    if repo
        .block_osv_min_cvss
        .is_some_and(|value| !value.is_finite() || value > DEFAULT_BLOCK_OSV_MIN_CVSS)
    {
        repo.block_osv_min_cvss = None;
        neutralized = true;
    }
    if !repo.warn_install_script_network_call {
        repo.warn_install_script_network_call = true;
        neutralized = true;
    }
    if !repo.block_dependency_confusion {
        repo.block_dependency_confusion = true;
        neutralized = true;
    }
    if repo
        .repo_mismatch_check_max_packages
        .is_some_and(|value| value < DEFAULT_REPO_MISMATCH_CHECK_MAX_PACKAGES)
    {
        repo.repo_mismatch_check_max_packages = None;
        neutralized = true;
    }
    neutralized
}

fn tighten_max_option<T: Ord + Copy>(baseline: &mut Option<T>, overlay: Option<T>) {
    if let Some(overlay) = overlay {
        if baseline.is_none_or(|current| overlay > current) {
            *baseline = Some(overlay);
        }
    }
}

fn tighten_max_option_with_default<T: Ord + Copy>(
    baseline: &mut Option<T>,
    overlay: Option<T>,
    default: T,
) {
    if let Some(overlay) = overlay {
        if overlay > baseline.unwrap_or(default) {
            *baseline = Some(overlay);
        }
    }
}

fn tighten_lower_u32(baseline: &mut Option<u32>, overlay: Option<u32>, default: u32) {
    let Some(overlay) = overlay else { return };
    if overlay < baseline.unwrap_or(default) {
        *baseline = Some(overlay);
    }
}

/// Package fields are merged one by one; no repo package object ever replaces
/// the trusted object. The no-rest destructure is a nested compile tripwire.
fn merge_repo_package_tightening(
    baseline: &mut PackagePolicy,
    repo: PackagePolicy,
    document: &RepoPolicyDocument,
) {
    let PackagePolicy {
        block_not_found,
        block_newer_than_days,
        warn_newer_than_days,
        warn_low_downloads_below,
        block_install_scripts_for_unknown_packages,
        block_typosquat_distance,
        block_aggregate_score,
        warn_aggregate_score,
        block_osv_min_cvss,
        block_repo_mismatch,
        warn_install_script_network_call: _,
        block_dependency_confusion: _,
        internal_package_names,
        repo_mismatch_check_max_packages,
    } = repo;

    if document.package_present("block_not_found") {
        baseline.block_not_found |= block_not_found;
    }
    tighten_max_option(&mut baseline.block_newer_than_days, block_newer_than_days);
    tighten_max_option_with_default(
        &mut baseline.warn_newer_than_days,
        warn_newer_than_days,
        crate::package_risk::VERY_NEW_PACKAGE_DAYS as u32,
    );
    tighten_max_option(
        &mut baseline.warn_low_downloads_below,
        warn_low_downloads_below,
    );
    if document.package_present("block_install_scripts_for_unknown_packages") {
        baseline.block_install_scripts_for_unknown_packages |=
            block_install_scripts_for_unknown_packages;
    }
    tighten_max_option(
        &mut baseline.block_typosquat_distance,
        block_typosquat_distance,
    );
    tighten_lower_u32(
        &mut baseline.block_aggregate_score,
        block_aggregate_score,
        DEFAULT_BLOCK_AGGREGATE_SCORE,
    );
    tighten_lower_u32(
        &mut baseline.warn_aggregate_score,
        warn_aggregate_score,
        DEFAULT_WARN_AGGREGATE_SCORE,
    );
    if let Some(repo_cvss) = block_osv_min_cvss {
        if repo_cvss.is_finite() && repo_cvss < baseline.block_osv_min_cvss_effective() {
            baseline.block_osv_min_cvss = Some(repo_cvss);
        }
    }
    if document.package_present("block_repo_mismatch") {
        baseline.block_repo_mismatch |= block_repo_mismatch;
    }
    // These two booleans ship true, so their value alone cannot distinguish an
    // omitted field from an explicit tightening request. Use the retained YAML
    // presence/value: explicit true raises a trusted false, explicit false was
    // a weakening attempt and is ignored after sanitization.
    if document.package_bool("warn_install_script_network_call") == Some(true) {
        baseline.warn_install_script_network_call = true;
    }
    if document.package_bool("block_dependency_confusion") == Some(true) {
        baseline.block_dependency_confusion = true;
    }
    extend_unique(&mut baseline.internal_package_names, internal_package_names);
    if let Some(repo_max) = repo_mismatch_check_max_packages {
        if repo_max > baseline.repo_mismatch_check_max_packages_effective() {
            baseline.repo_mismatch_check_max_packages = Some(repo_max);
        }
    }
}

/// Preserve a selected client's DNS identity when an extracted URL cannot be
/// represented by the generic URL parser. Raw-only public policy APIs retain
/// their existing semantics; only the engine has the required client context.
pub(crate) fn allowlist_pattern_matches_parsed(
    pattern: &str,
    raw: &str,
    parsed: &crate::parse::UrlLike,
) -> bool {
    if !matches!(
        parsed,
        crate::parse::UrlLike::Unparsed { .. } | crate::parse::UrlLike::SchemelessHostPath { .. }
    ) {
        return allowlist_pattern_matches(pattern, raw);
    }
    let Some(host) = parsed
        .host()
        .and_then(crate::parse::curl_empty_hex_dns_host)
    else {
        return allowlist_pattern_matches(pattern, raw);
    };
    let raw_url = if raw.contains("://") {
        raw.trim().to_string()
    } else {
        // Exact schemeless trust resources have always implied HTTPS.
        format!(
            "https://{}",
            raw.trim().strip_prefix("//").unwrap_or(raw.trim())
        )
    };
    let Some(authority) = crate::parse::curl_empty_hex_dns_url_host(&raw_url) else {
        // Once a client-specific DNS identity is selected, malformed raw
        // authority cannot regain trust through the generic numeric parser.
        return false;
    };
    if authority != host {
        return false; // contradictory components cannot authorize a finding
    }
    let p = pattern.trim();
    if validate_trust_pattern(p).is_err() {
        return false;
    }
    match classify_trust_pattern(p) {
        TrustScopeKind::Exact => {
            let pattern_url = if p.contains("://") {
                p.to_string()
            } else if p.contains('/') {
                format!("https://{p}")
            } else {
                return p == raw.trim();
            };
            let Some(pattern_host) = crate::parse::curl_empty_hex_dns_url_host(&pattern_url) else {
                return false;
            };
            let (Ok(pattern), Ok(candidate)) =
                (url::Url::parse(&pattern_url), url::Url::parse(&raw_url))
            else {
                return false;
            };
            // Full URL equality except that the retained DNS host is compared
            // as DNS, never as the WHATWG parser's rewritten numeric address.
            pattern_host == host
                && pattern.scheme() == candidate.scheme()
                && pattern.username() == candidate.username()
                && pattern.password() == candidate.password()
                && pattern.port() == candidate.port()
                && pattern.path() == candidate.path()
                && pattern.query() == candidate.query()
                && pattern.fragment() == candidate.fragment()
        }
        TrustScopeKind::Domain | TrustScopeKind::Wildcard | TrustScopeKind::BareTld => {
            domain_matches(&host, &p.to_lowercase())
        }
        TrustScopeKind::Substring => raw.to_lowercase().contains(&p.to_lowercase()),
    }
}

pub fn allowlist_pattern_matches(pattern: &str, url: &str) -> bool {
    let p = pattern.trim();
    if validate_trust_pattern(p).is_err() {
        return false;
    }
    match classify_trust_pattern(p) {
        TrustScopeKind::Exact => match (normalize_exact_url(p), normalize_exact_url(url)) {
            (Some(pattern_url), Some(candidate_url)) => pattern_url == candidate_url,
            // Non-URL exact literals remain exact and case-sensitive.
            _ => p == url.trim(),
        },
        TrustScopeKind::Domain | TrustScopeKind::Wildcard | TrustScopeKind::BareTld => {
            extract_host_for_match(url)
                .map(|host| domain_matches(&host, &p.to_lowercase()))
                .unwrap_or(false)
        }
        TrustScopeKind::Substring => url.to_lowercase().contains(&p.to_lowercase()),
    }
}

/// Discover policy path by walking up from cwd to .git boundary.
fn discover_policy_path(cwd: Option<&str>) -> Option<PathBuf> {
    let start = cwd
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())?;

    let mut current = start.as_path();
    loop {
        if let Some(candidate) = find_policy_in_dir(&current.join(".tirith")) {
            return Some(candidate);
        }

        // `.git` may be a directory or a worktree file. Directory-shaped
        // lookups must name real entries, not virtual filesystem phantoms.
        let git_dir = current.join(".git");
        let git_exists = crate::policy_discovery::entry_exists(&git_dir, true);
        snapshot::observe_discovery(&git_dir, true, git_exists);
        if git_exists {
            return None;
        }

        match current.parent() {
            Some(parent) if parent != current => current = parent,
            _ => break,
        }
    }

    None
}

/// Select only an operator-controlled local baseline. Repository discovery is
/// intentionally separate so it can never short-circuit this lookup.
fn discover_trusted_local_policy_path_scoped() -> Option<(PathBuf, PolicyScope)> {
    if let Ok(root) = std::env::var("TIRITH_POLICY_ROOT") {
        let root = root.trim();
        if !root.is_empty() {
            if let Some(path) = find_policy_in_dir(&PathBuf::from(root).join(".tirith")) {
                return Some((path, PolicyScope::Org));
            }
        }
    }
    user_policy_path().map(|path| (path, PolicyScope::User))
}

/// Resolve the primary path selected by legacy single-path callers, without
/// reading it. Effective policy discovery may additionally compose a trusted
/// org/user baseline with a repo tightening overlay. This helper deliberately
/// retains its existing path precedence for configuration-editing callers.
pub fn discover_local_policy_path(cwd: Option<&str>) -> Option<PathBuf> {
    discover_local_policy_path_scoped(cwd).map(|(path, _scope)| path)
}

/// F8/F9 — like [`discover_local_policy_path`] but ALSO reports WHICH branch
/// matched, so the loader can stamp [`Policy::scope`] from the discovery branch
/// (not from the YAML). Order is unchanged: `TIRITH_POLICY_ROOT/.tirith`
/// ([`PolicyScope::Org`]) → walk-up to `.git` ([`PolicyScope::Repo`]) → user
/// config ([`PolicyScope::User`]). Returns `None` (→ [`PolicyScope::Default`])
/// when nothing is found.
pub fn discover_local_policy_path_scoped(cwd: Option<&str>) -> Option<(PathBuf, PolicyScope)> {
    if let Ok(root) = std::env::var("TIRITH_POLICY_ROOT") {
        // F9 — treat an empty/whitespace-only value as unset. `PathBuf::from("")`
        // joins to `./.tirith` (relative to cwd), which would match the REPO's own
        // policy and stamp it `Org`, skipping repo-scope sanitization — a bypass.
        let root = root.trim();
        if !root.is_empty() {
            if let Some(path) = find_policy_in_dir(&PathBuf::from(root).join(".tirith")) {
                return Some((path, PolicyScope::Org));
            }
        }
    }
    if let Some(path) = discover_policy_path(cwd) {
        return Some((path, PolicyScope::Repo));
    }
    user_policy_path().map(|path| (path, PolicyScope::User))
}

/// Find the repository root (directory containing .git).
pub fn find_repo_root(cwd: Option<&str>) -> Option<PathBuf> {
    let start = cwd
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())?;
    let mut current = start.as_path();
    loop {
        let git = current.join(".git");
        let git_exists = crate::policy_discovery::entry_exists(&git, true);
        snapshot::observe_discovery(&git, true, git_exists);
        if git_exists {
            return Some(current.to_path_buf());
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent,
            _ => break,
        }
    }
    None
}

/// Nearest ancestor that CONTAINS a `.kiro/` subdir (not `.kiro/` itself), per
/// Kiro CLI's workspace-local agent discovery. Excludes `$HOME` (`~/.kiro` is
/// the user-scope root, not a project workspace).
pub fn find_workspace_kiro_dir(start: &Path) -> Option<PathBuf> {
    let home = home::home_dir();
    let mut current = start;
    loop {
        let is_home = home.as_deref().map(|h| current == h).unwrap_or(false);
        if !is_home && current.join(".kiro").is_dir() {
            return Some(current.to_path_buf());
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent,
            _ => break,
        }
    }
    None
}

/// Get user-level policy path.
fn user_policy_path() -> Option<PathBuf> {
    find_policy_in_dir(&config_dir()?)
}

/// Get tirith data directory.
pub fn data_dir() -> Option<PathBuf> {
    let base = etcetera::choose_base_strategy().ok()?;
    Some(base.data_dir().join("tirith"))
}

/// Get tirith config directory.
pub fn config_dir() -> Option<PathBuf> {
    let base = etcetera::choose_base_strategy().ok()?;
    let path = base.config_dir().join("tirith");
    snapshot::observe_config_dir(&path);
    Some(path)
}

/// Get tirith state directory. MUST match bash-hook.bash
/// (`${XDG_STATE_HOME:-$HOME/.local/state}/tirith`) or hook and binary disagree
/// on where session state lives. Empty `XDG_STATE_HOME` is treated as unset.
pub fn state_dir() -> Option<PathBuf> {
    match std::env::var("XDG_STATE_HOME") {
        Ok(val) if !val.trim().is_empty() => Some(PathBuf::from(val.trim()).join("tirith")),
        _ => home::home_dir().map(|h| h.join(".local/state/tirith")),
    }
}

/// **M8 ch1** — user-scope context-labels path
/// (`~/.config/tirith/context-labels.yaml`), `None` if no config dir.
pub fn user_context_labels_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("context-labels.yaml"))
}

/// **M8 ch1** — repo-scope context-labels path, `None` outside a git repo.
pub fn repo_context_labels_path(cwd: Option<&str>) -> Option<PathBuf> {
    find_repo_root(cwd).map(|r| r.join(".tirith").join("context-labels.yaml"))
}

/// **M8 ch2** — user-scope SSH host-labels path
/// (`~/.config/tirith/ssh-host-labels.yaml`), `None` if no config dir.
pub fn user_ssh_host_labels_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("ssh-host-labels.yaml"))
}

/// **M8 ch2** — repo-scope SSH host-labels path, `None` outside a git repo.
pub fn repo_ssh_host_labels_path(cwd: Option<&str>) -> Option<PathBuf> {
    find_repo_root(cwd).map(|r| r.join(".tirith").join("ssh-host-labels.yaml"))
}

/// **M8 ch3** — `state_dir()/iac_plans/`, where `tirith iac check-plan` records
/// reviewed plans as `<sha256>.json`. `None` if `state_dir()` is unresolvable.
pub fn iac_plans_dir() -> Option<PathBuf> {
    state_dir().map(|s| s.join("iac_plans"))
}

/// Maximum size of a policy file (`.tirith/policy.yaml`) we will read in
/// [`Policy::load_from_path_with_document`]. Policies are small; 1 MiB is far above any
/// legitimate file and caps a hostile/oversized (or FIFO/symlink) repo file
/// consumed before repo-scope sanitization runs.
const POLICY_FILE_READ_CAP: u64 = 1024 * 1024;

/// Maximum size of a labels file we will read (F17). Flat `provider:context →
/// criticality` maps are tiny; 1 MiB is far above any legitimate file and caps a
/// hostile/oversized one.
const LABELS_FILE_READ_CAP: u64 = 1024 * 1024;

/// Merge a flat-YAML-map labels file into `into`. Missing files are ignored;
/// parse errors emit a stderr diagnostic and continue.
///
/// F17 — reads via [`util::read_text_no_follow_capped`] so a symlinked label
/// file cannot redirect the read onto an arbitrary file (the repo-scope label
/// paths live under an attacker-influenced `<repo>/.tirith/`).
#[derive(Clone, Copy)]
enum LabelMergeMode {
    Trusted,
    TrustedSsh,
    RepoTightening,
    RepoSshTightening,
}

fn merge_context_labels(path: &Path, into: &mut BTreeMap<String, String>, mode: LabelMergeMode) {
    let read = crate::util::read_text_no_follow_capped(path, LABELS_FILE_READ_CAP);
    let kind = match mode {
        LabelMergeMode::Trusted | LabelMergeMode::TrustedSsh => "user_labels",
        _ => "repo_labels",
    };
    snapshot::observe_read(
        path,
        kind,
        InputReader::NoFollow(LABELS_FILE_READ_CAP),
        &read,
    );
    let bytes = match read {
        Ok(b) => b,
        Err(crate::util::OpenRegularError::NotFound) => return,
        Err(e) => {
            // Surface non-NotFound failures (symlink/special-file refusal,
            // oversize, I/O) so the operator knows labels were skipped
            // (PR-127 review #13).
            policy_diagnostic!(
                "tirith: warning: context-labels file at {} read error: {e:?}",
                path.display(),
            );
            return;
        }
    };
    let before = snapshot::is_capturing().then(|| into.clone());
    merge_context_label_bytes(path, bytes, into, mode);
    if let Some(before) = before {
        let field = match mode {
            LabelMergeMode::TrustedSsh | LabelMergeMode::RepoSshTightening => "ssh_host_labels",
            _ => "context_labels",
        };
        snapshot::observe_labels(&before, into, field, PolicySource::new(kind, Some(path)));
    }
}

fn merge_context_label_bytes(
    path: &Path,
    bytes: Vec<u8>,
    into: &mut BTreeMap<String, String>,
    mode: LabelMergeMode,
) {
    let content = match String::from_utf8(bytes) {
        Ok(c) => c,
        Err(e) => {
            policy_diagnostic!(
                "tirith: warning: context-labels file at {} is not valid UTF-8: {e}",
                path.display(),
            );
            return;
        }
    };
    if content.trim().is_empty() {
        return;
    }
    let value: serde_yaml::Value = match serde_yaml::from_str(&content) {
        Ok(v) => v,
        Err(e) => {
            policy_diagnostic!(
                "tirith: warning: context-labels file at {} parse error: {e}",
                path.display(),
            );
            return;
        }
    };
    let map = match value {
        serde_yaml::Value::Mapping(m) => m,
        serde_yaml::Value::Null => return,
        _ => {
            policy_diagnostic!(
                "tirith: warning: context-labels file at {} must be a YAML mapping",
                path.display(),
            );
            return;
        }
    };
    for (k, v) in map {
        if let (Some(key), Some(val)) = (k.as_str(), v.as_str()) {
            let key = key.trim();
            let val = val.trim();
            if !key.is_empty() && !val.is_empty() {
                let canonical_key;
                let key = if matches!(
                    mode,
                    LabelMergeMode::TrustedSsh | LabelMergeMode::RepoSshTightening
                ) {
                    canonical_key = match crate::rules::shared::canonicalize_ssh_label_key(key) {
                        Some(key) => key,
                        None => continue,
                    };
                    canonical_key.as_str()
                } else {
                    key
                };
                match (mode, into.get(key)) {
                    (LabelMergeMode::Trusted | LabelMergeMode::TrustedSsh, _)
                    | (LabelMergeMode::RepoTightening, None) => {
                        into.insert(key.to_string(), val.to_string());
                    }
                    (LabelMergeMode::RepoSshTightening, None) => {
                        // SSH lookup gives an exact `user@host` entry precedence
                        // over its bare-host fallback. A repo must not create a
                        // noncritical exact entry that shadows a trusted
                        // production bare-host label.
                        let trusted_bare =
                            key.rsplit_once('@').and_then(|(_, host)| into.get(host));
                        if !trusted_bare.is_some_and(|existing| {
                            crate::rules::shared::is_critical_label(existing)
                                && !crate::rules::shared::is_critical_label(val)
                        }) {
                            into.insert(key.to_string(), val.to_string());
                        }
                    }
                    (
                        LabelMergeMode::RepoTightening | LabelMergeMode::RepoSshTightening,
                        Some(existing),
                    ) if !crate::rules::shared::is_critical_label(existing)
                        && crate::rules::shared::is_critical_label(val) =>
                    {
                        // A repository may raise an existing label to a guarded
                        // production class, but never downgrade or relabel a
                        // trusted user/org entry to suppress the guard.
                        into.insert(key.to_string(), val.to_string());
                    }
                    (
                        LabelMergeMode::RepoTightening | LabelMergeMode::RepoSshTightening,
                        Some(_),
                    ) => {}
                }
            }
        }
    }
}

/// Compatibility-only label writer retained for external library callers.
/// Tirith-owned CLI paths use their typed ConfigWrite boundary and must not call
/// this legacy publisher.
///
/// F17 — both label paths are `<root>/<dir>/<file>.yaml` where the repo-scope
/// `<dir>` (`<repo>/.tirith`) is attacker-influenceable. A retained
/// [`util::ContainedAtomicFile`] traverses every descendant without following
/// links, reads the prior file through that held parent, and keeps the same
/// capability through tempfile creation and atomic publication. A parent-path
/// replacement therefore cannot redirect either the read or the write.
#[doc(hidden)]
#[deprecated(
    since = "0.1.0",
    note = "outside Tirith-owned CLI boundaries; use an authorized ConfigWrite integration"
)]
pub fn write_context_label(path: &Path, label_key: &str, criticality: &str) -> std::io::Result<()> {
    write_context_label_with_hook(path, label_key, criticality, || Ok(()))
}

fn write_context_label_with_hook(
    path: &Path,
    label_key: &str,
    criticality: &str,
    after_parent_bound: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
    // The containment root is the grandparent: <repo>/.tirith/<file> → <repo>,
    // <config>/tirith/<file> → <config>. A label path is always at least three
    // components deep; refuse a malformed shallower path rather than guess.
    let containment_root = path.parent().and_then(|p| p.parent()).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "label path must be <root>/<dir>/<file>",
        )
    })?;

    let destination = crate::util::ContainedAtomicFile::prepare(containment_root, path, true)?;
    destination.lock_parent_for_mutation()?;
    let mut existing: BTreeMap<String, String> = BTreeMap::new();
    match destination.read_capped(LABELS_FILE_READ_CAP) {
        Ok(bytes) => merge_context_label_bytes(path, bytes, &mut existing, LabelMergeMode::Trusted),
        Err(crate::util::OpenRegularError::NotFound) => {}
        Err(error) => {
            // Publishing on top of labels we could not read would destroy every
            // prior operator label. The load path can warn and skip because it
            // is non-destructive; this path is not.
            return Err(std::io::Error::other(format!(
                "cannot read existing context labels at {}: {error:?}",
                path.display()
            )));
        }
    }
    existing.insert(label_key.to_string(), criticality.to_string());

    let yaml = serde_yaml::to_string(&existing).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("serialize: {e}"))
    })?;
    after_parent_bound()?;
    destination.write_atomic_if_observed(yaml.as_bytes(), true)
}

/// Cache path for the origin-bound remote policy envelope.
fn remote_policy_cache_path() -> Option<PathBuf> {
    let cache_dir = std::env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| home::home_dir().map(|h| h.join(".cache")))?;
    Some(cache_dir.join("tirith").join("remote-policy.json"))
}

const REMOTE_POLICY_CACHE_SCHEMA: u8 = 1;
const REMOTE_POLICY_CACHE_READ_CAP: u64 = POLICY_FILE_READ_CAP * 2 + 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemotePolicyCacheEnvelope {
    schema: u8,
    /// SHA-256 over a normalized endpoint and the selected credential. This
    /// binds both tenant and origin without persisting the credential itself.
    origin_credential_fingerprint: String,
    policy_yaml: String,
}

fn remote_policy_cache_fingerprint(server_url: &str, api_key: &str) -> String {
    use sha2::{Digest, Sha256};

    let normalized_origin = url::Url::parse(server_url)
        .map(|mut parsed| {
            parsed.set_fragment(None);
            parsed.to_string()
        })
        .unwrap_or_else(|_| server_url.trim().to_string());
    let mut digest = Sha256::new();
    digest.update(b"tirith-remote-policy-cache-v1\0");
    digest.update((normalized_origin.len() as u64).to_be_bytes());
    digest.update(normalized_origin.as_bytes());
    digest.update((api_key.len() as u64).to_be_bytes());
    digest.update(api_key.as_bytes());
    format!("{:x}", digest.finalize())
}

/// How long a policy server that did not answer in time is not asked again.
/// Without this, every single check waits for the timeout while it is down.
const POLICY_TIMEOUT_PAUSE_SECS: u64 = 60;
/// A refused connection fails at once and needs no pause.
const POLICY_TIMEOUT_WORTH_REMEMBERING: std::time::Duration = std::time::Duration::from_secs(1);

fn policy_timeout_path() -> Option<PathBuf> {
    Some(remote_policy_cache_path()?.with_file_name("remote-policy-timeout"))
}

/// Best effort: without the file, the next check asks the server again.
fn remember_policy_timeout(server_url: &str, api_key: &str) {
    let (Some(path), Some(now)) = (policy_timeout_path(), crate::util::now_ms()) else {
        return;
    };
    if path
        .parent()
        .is_some_and(|parent| std::fs::create_dir_all(parent).is_ok())
    {
        let line = format!(
            "{} {}",
            now / 1000,
            remote_policy_cache_fingerprint(server_url, api_key)
        );
        let _ = crate::util::write_file_atomic_0600(&path, line.as_bytes());
    }
}

/// The failure of a moment ago, for the same server and credential. The
/// caller treats it like a new one, so `policy_fetch_fail_mode` still decides.
fn recent_policy_timeout(
    server_url: &str,
    api_key: &str,
) -> Option<crate::policy_client::PolicyFetchError> {
    let bytes = crate::util::read_text_no_follow_capped(&policy_timeout_path()?, 256).ok()?;
    let (at, fingerprint) = std::str::from_utf8(&bytes).ok()?.split_once(' ')?;
    let age = (crate::util::now_ms()? / 1000).checked_sub(at.parse().ok()?)?;
    (age < POLICY_TIMEOUT_PAUSE_SECS
        && fingerprint == remote_policy_cache_fingerprint(server_url, api_key))
    .then(|| {
        crate::policy_client::PolicyFetchError::NetworkError(format!(
            "no answer {age} s ago; asking again after {POLICY_TIMEOUT_PAUSE_SECS} s"
        ))
    })
}

/// Cache fetch metadata separately so older binaries with deny_unknown_fields
/// continue accepting the original version-one policy envelope.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RemotePolicyCacheReceipt {
    schema: u8,
    cache_sha256: String,
    fetch: crate::policy_client::RemoteFetchMetadata,
    validated_at: String,
}

fn remote_cache_receipt_path(cache_path: &Path) -> PathBuf {
    cache_path.with_file_name("remote-policy-fetch.json")
}

#[cfg(test)]
fn cache_remote_policy(server_url: &str, api_key: &str, yaml: &str) -> std::io::Result<()> {
    let now = utc::rfc3339(Timestamp::now());
    cache_remote_policy_with_metadata(
        server_url,
        api_key,
        yaml,
        &crate::policy_client::RemoteFetchMetadata {
            fetched_at: now.clone(),
            server_date: None,
            etag: None,
            last_modified: None,
        },
        &now,
    )
}

fn cache_remote_policy_with_metadata(
    server_url: &str,
    api_key: &str,
    yaml: &str,
    fetch: &crate::policy_client::RemoteFetchMetadata,
    validated_at: &str,
) -> std::io::Result<()> {
    if let Some(path) = remote_policy_cache_path() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let envelope = RemotePolicyCacheEnvelope {
            schema: REMOTE_POLICY_CACHE_SCHEMA,
            origin_credential_fingerprint: remote_policy_cache_fingerprint(server_url, api_key),
            policy_yaml: yaml.to_string(),
        };
        let bytes = serde_json::to_vec(&envelope).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("serialize remote policy cache: {error}"),
            )
        })?;
        let receipt = RemotePolicyCacheReceipt {
            schema: 1,
            cache_sha256: crate::util::sha256_hex(&bytes),
            fetch: fetch.clone(),
            validated_at: validated_at.into(),
        };
        let receipt_bytes = serde_json::to_vec(&receipt).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("serialize remote fetch receipt: {error}"),
            )
        })?;
        // Replacing the cache before its receipt is safe: a crash/race can only
        // yield unknown freshness, because the receipt must match exact bytes.
        crate::util::write_file_atomic_0600(&path, &bytes)?;
        crate::util::write_file_atomic_0600(&remote_cache_receipt_path(&path), &receipt_bytes)?;
    }
    Ok(())
}

fn observe_cached_fetch_metadata(path: &Path, cache_bytes: &[u8]) {
    // Metadata never affects enforcement; avoid an extra hot-path read unless
    // a consumer has requested the authoritative diagnostic snapshot.
    if !snapshot::is_capturing() {
        return;
    }
    let receipt_path = remote_cache_receipt_path(path);
    let read = crate::util::read_text_no_follow_capped(&receipt_path, 16 * 1024);
    snapshot::observe_read(
        &receipt_path,
        "remote_fetch_receipt",
        InputReader::NoFollow(16 * 1024),
        &read,
    );
    let Ok(bytes) = read else {
        return;
    };
    let Ok(receipt) = serde_json::from_slice::<RemotePolicyCacheReceipt>(&bytes) else {
        return;
    };
    if receipt.schema != 1 || receipt.cache_sha256 != crate::util::sha256_hex(cache_bytes) {
        return;
    }
    let Ok(fetched) = utc::parse_rfc3339(&receipt.fetch.fetched_at) else {
        return;
    };
    let Ok(validated) = utc::parse_rfc3339(&receipt.validated_at) else {
        return;
    };
    let now = Timestamp::now();
    if fetched > now || validated > now || validated < fetched {
        return;
    }
    snapshot::observe_remote(|remote| {
        remote.fetched_at = Some(receipt.fetch.fetched_at);
        remote.validated_at = Some(receipt.validated_at);
        remote.server_date = receipt.fetch.server_date;
        remote.etag = receipt.fetch.etag;
        remote.last_modified = receipt.fetch.last_modified;
        remote.cache_age_seconds = Some(now.duration_since(fetched).as_secs() as u64);
        remote.freshness = "recorded_fetch".into();
    });
}

/// Apply the local policy's `policy_fetch_fail_mode` after a remote fetch or
/// parse failure: `closed` fails closed, `cached` tries the endpoint-bound cache
/// then local, anything else (default `open`) keeps the local policy. `failure`
/// names the failure in the closed/cached diagnostics; `open_warning` is the
/// open-mode warning.
fn remote_failure_fallback(
    failure: &str,
    open_warning: &str,
    server_url: &str,
    api_key: &str,
    local: Policy,
) -> Policy {
    match local.policy_fetch_fail_mode.as_deref().unwrap_or("open") {
        "closed" => {
            policy_diagnostic!("tirith: error: {failure}, failing closed");
            Policy::fail_closed_policy()
        }
        "cached" => {
            policy_diagnostic!("tirith: warning: {failure}, trying cache");
            load_cached_remote_policy(server_url, api_key).unwrap_or_else(|| {
                policy_diagnostic!("tirith: warning: no cached remote policy, using local");
                local
            })
        }
        _ => {
            policy_diagnostic!("tirith: warning: {open_warning}");
            local
        }
    }
}

/// Load a cached remote policy, running the same migrations as the direct
/// remote-success path (via [`Policy::try_parse_yaml`]) so an older cached
/// policy is upgraded before deserialization (else `cached` mode would drop
/// relocated fields).
fn load_cached_remote_policy(server_url: &str, api_key: &str) -> Option<Policy> {
    let path = remote_policy_cache_path()?;
    let read = crate::util::read_text_no_follow_capped(&path, REMOTE_POLICY_CACHE_READ_CAP);
    snapshot::observe_read(
        &path,
        "remote_cache",
        InputReader::NoFollow(REMOTE_POLICY_CACHE_READ_CAP),
        &read,
    );
    let bytes = match read {
        Ok(bytes) => bytes,
        Err(error) => {
            policy_diagnostic!(
                "tirith: warning: cached remote policy read error at {}: {error:?}",
                path.display()
            );
            return None;
        }
    };
    let envelope: RemotePolicyCacheEnvelope = match serde_json::from_slice(&bytes) {
        Ok(envelope) => envelope,
        Err(error) => {
            policy_diagnostic!(
                "tirith: warning: cached remote policy envelope parse error: {error}"
            );
            return None;
        }
    };
    if envelope.schema != REMOTE_POLICY_CACHE_SCHEMA
        || envelope.origin_credential_fingerprint
            != remote_policy_cache_fingerprint(server_url, api_key)
    {
        policy_diagnostic!(
            "tirith: warning: cached remote policy belongs to a different endpoint or credential; ignoring it"
        );
        return None;
    }
    match Policy::try_parse_yaml(&envelope.policy_yaml) {
        Ok(mut p) => {
            p.path = Some(format!("cached:{}", path.display()));
            // A cached remote policy is operator-controlled (it was fetched from
            // the configured server); stamp Remote so it is never repo-sanitized.
            p.scope = PolicyScope::Remote;
            if p.policy_server_url.is_none() {
                p.policy_server_url = Some(server_url.to_string());
            }
            if p.policy_server_api_key.is_none() {
                p.policy_server_api_key = Some(api_key.to_string());
            }
            snapshot::observe_replacement(&p, PolicySource::new("remote_cache", Some(&path)), None,
                "origin-and-credential-bound cached remote policy replaces the complete local policy");
            snapshot::observe_remote(|remote| {
                remote.availability = "cached".into();
                remote.fallback = Some("cached".into());
                remote.freshness = "unknown".into();
            });
            observe_cached_fetch_metadata(&path, &bytes);
            Some(p)
        }
        Err(e) => {
            policy_diagnostic!("tirith: warning: cached remote policy parse error: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn team_diagnostic_memory_is_bounded_and_never_drops_a_new_failure() {
        let mut emitted = EmittedTeamDiagnostics::new();
        // More distinct notices than the old 16-entry set held: each prints
        // once, and a repeat of any recent one is suppressed.
        for index in 0..40 {
            assert!(emitted.first(&format!("refusal:{index}")));
        }
        for index in 0..40 {
            assert!(!emitted.first(&format!("refusal:{index}")), "{index}");
        }
        // Memory stays bounded; a new distinct failure always prints.
        for index in 40..1000 {
            assert!(emitted.first(&format!("refusal:{index}")));
            assert!(emitted.keys.len() <= TEAM_DIAGNOSTIC_MEMORY);
        }
        assert!(!emitted.first("refusal:999"));
    }

    #[test]
    fn team_grace_warning_is_keyed_by_its_expiry_not_its_hour_count() {
        let expires = 1_700_000_000_000;
        let (first_key, first) = team_grace_diagnostic(expires, 25 * 3600);
        let (later_key, later) = team_grace_diagnostic(expires, 40 * 3600);
        assert_ne!(first, later, "the text carries the current age");
        assert_eq!(first_key, later_key);
        let mut emitted = EmittedTeamDiagnostics::new();
        assert!(emitted.first(&first_key));
        // A long-lived process does not print it again every hour.
        assert!(!emitted.first(&later_key));
        assert_ne!(team_grace_diagnostic(expires + 1, 25 * 3600).0, first_key);
    }

    #[test]
    fn competing_authority_hint_follows_the_authority_kind_not_the_path_text() {
        let local = team_authority_conflict_message(&CompetingAuthority::LocalPolicyServer(
            "/home/organization/.config/tirith/policy.yaml".into(),
        ));
        assert!(local.contains("remove policy_server_url"), "{local}");
        assert!(!local.contains("organization operator"), "{local}");
        let org = team_authority_conflict_message(&CompetingAuthority::Organization(
            "/etc/tirith/policy.yaml".into(),
        ));
        assert!(org.contains("organization operator"), "{org}");
        let env = team_authority_conflict_message(&CompetingAuthority::Environment);
        assert!(env.contains("unset TIRITH_SERVER_URL"), "{env}");
        for message in [local, org, env] {
            assert!(message.contains("fail closed"));
            assert!(message.contains("tirith policy team enrollment disable"));
        }
    }

    #[test]
    fn policy_diagnostic_capture_drains_without_ending_the_sink() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let capture = PolicyDiagnosticCapture::start();
        policy_diagnostic!("first diagnostic {}", "attacker-path");
        assert_eq!(
            capture.drain(),
            vec!["first diagnostic attacker-path".to_string()]
        );
        assert!(capture.drain().is_empty());

        policy_diagnostic!("second diagnostic");
        assert_eq!(capture.drain(), vec!["second diagnostic".to_string()]);
    }

    #[test]
    fn policy_diagnostic_capture_monotonically_unions_frozen_dlp_plans() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let first = "C02_FIRST_POLICY_DIAGNOSTIC_CANARY";
        let second = "C02_SECOND_POLICY_DIAGNOSTIC_CANARY";
        let _capture = PolicyDiagnosticCapture::start();
        freeze_captured_policy_dlp_patterns(&[regex::escape(first)]);
        freeze_captured_policy_dlp_patterns(&[regex::escape(second)]);
        policy_diagnostic!(
            "{}\u{200b}{} {}\u{200b}{}",
            &first[..14],
            &first[14..],
            &second[..15],
            &second[15..]
        );
        let fallback = crate::redact::CompiledCustomPatterns::new_silent(&[]);

        let diagnostics = drain_captured_policy_diagnostics_for_output(&fallback);

        assert_eq!(diagnostics.len(), 1);
        assert!(!diagnostics[0].contains(first));
        assert!(!diagnostics[0].contains(second));
        assert_eq!(diagnostics[0].matches("[REDACTED:custom]").count(), 2);
    }

    #[test]
    fn nested_silent_capture_retains_dlp_without_forwarding_diagnostics() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let capture = PolicyDiagnosticCapture::start();
        freeze_captured_policy_dlp_patterns(&["outer-secret".into()]);
        policy_diagnostic!("outer diagnostic");
        {
            let _bounded = BoundedRuntimePolicyInputs::enter();
            freeze_captured_policy_dlp_patterns(&["transaction-secret".into()]);
            {
                let _nested = PolicyDiagnosticCapture::start();
                freeze_captured_policy_dlp_patterns(&[
                    "deep-secret".into(),
                    "transaction-secret".into(),
                ]);
                policy_diagnostic!("suppressed secret diagnostic");
            }
            policy_diagnostic!("another suppressed diagnostic");
        }
        assert_eq!(
            captured_policy_dlp_patterns_or(&[]),
            vec!["outer-secret", "transaction-secret", "deep-secret"]
        );
        assert_eq!(capture.drain(), vec!["outer diagnostic"]);
        assert!(capture.drain().is_empty());
        drop(capture);
        assert_eq!(
            captured_policy_dlp_patterns_or(&["fallback".into()]),
            vec!["fallback"]
        );
    }

    #[test]
    fn diagnostic_drains_keep_the_frozen_union_across_empty_and_nonempty_batches() {
        let _capture = PolicyDiagnosticCapture::start();
        let fallback = crate::redact::CompiledCustomPatterns::new_silent(&[]);
        freeze_captured_policy_dlp_patterns(&["violet[0-9]+".into()]);
        assert!(drain_captured_policy_diagnostics_for_output(&fallback).is_empty());

        policy_diagnostic!("first violet17");
        let first = drain_captured_policy_diagnostics_for_output(&fallback);
        assert_eq!(first, ["first [REDACTED:custom]"]);

        freeze_captured_policy_dlp_patterns(&["indigo[0-9]+".into()]);
        policy_diagnostic!("second violet17 indigo42");
        let second = drain_captured_policy_diagnostics_for_output(&fallback);
        assert_eq!(second, ["second [REDACTED:custom] [REDACTED:custom]"]);
    }

    #[test]
    fn every_policy_diagnostic_uses_the_bounded_public_projection() {
        let secret = format!("ghp_{}", "P".repeat(36));
        let raw = format!("policy /Users/alice/private/{secret}.yaml failed: {secret}\nnext");
        let rendered = policy_diagnostic_text(&raw);
        assert!(!rendered.contains(&secret), "{rendered}");
        assert!(!rendered.contains("/Users/alice"), "{rendered}");
        assert!(!rendered.contains('\n'), "{rendered:?}");
        assert!(rendered.contains("REDACTED"), "{rendered}");
        assert_eq!(policy_diagnostic_text("ordinary-policy"), "ordinary-policy");
    }

    #[cfg(unix)]
    #[test]
    fn context_label_parent_swap_cannot_redirect_write() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let labels_dir = root.path().join(".tirith");
        let held_labels_dir = root.path().join(".tirith-held");
        std::fs::create_dir(&labels_dir).unwrap();
        let label_path = labels_dir.join("context-labels.yaml");
        std::fs::write(&label_path, "existing: staging\n").unwrap();

        write_context_label_with_hook(&label_path, "aws:prod", "critical", || {
            // Exercise the former containment-check/open interval at a
            // deterministic boundary after the parent capability and prior
            // contents are already bound.
            std::fs::rename(&labels_dir, &held_labels_dir)?;
            symlink(outside.path(), &labels_dir)?;
            Ok(())
        })
        .expect("label publication must remain bound to the held directory");

        assert!(
            !outside.path().join("context-labels.yaml").exists(),
            "the replacement symlink target must not receive label data"
        );
        let written = std::fs::read_to_string(held_labels_dir.join("context-labels.yaml")).unwrap();
        assert!(written.contains("existing") && written.contains("aws:prod"));
        assert!(
            std::fs::symlink_metadata(&labels_dir)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the replacement parent link must remain untouched"
        );
    }

    #[test]
    fn repo_labels_cannot_downgrade_trusted_context_or_ssh_labels() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user-labels.yaml");
        let repo = dir.path().join("repo-labels.yaml");
        std::fs::write(
            &user,
            "shared: production\nraise-me: staging\nuser-only: critical\n",
        )
        .unwrap();
        std::fs::write(&repo, "shared: dev\nraise-me: p0\nrepo-only: staging\n").unwrap();

        let mut labels = BTreeMap::new();
        merge_context_labels(&user, &mut labels, LabelMergeMode::Trusted);
        merge_context_labels(&repo, &mut labels, LabelMergeMode::RepoTightening);

        assert_eq!(labels.get("shared").map(String::as_str), Some("production"));
        assert_eq!(labels.get("raise-me").map(String::as_str), Some("p0"));
        assert_eq!(
            labels.get("user-only").map(String::as_str),
            Some("critical")
        );
        assert_eq!(labels.get("repo-only").map(String::as_str), Some("staging"));
    }

    #[test]
    fn repo_ssh_exact_label_cannot_shadow_trusted_critical_bare_host() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user-ssh-labels.yaml");
        let repo = dir.path().join("repo-ssh-labels.yaml");
        std::fs::write(&user, "prod.example: production\n").unwrap();
        std::fs::write(
            &repo,
            "alice@PROD.EXAMPLE.: dev\nbob@prod.example: critical\n",
        )
        .unwrap();

        let mut labels = BTreeMap::new();
        merge_context_labels(&user, &mut labels, LabelMergeMode::TrustedSsh);
        merge_context_labels(&repo, &mut labels, LabelMergeMode::RepoSshTightening);

        assert!(!labels.contains_key("alice@prod.example"));
        assert_eq!(
            labels.get("bob@prod.example").map(String::as_str),
            Some("critical")
        );
        assert_eq!(
            labels.get("prod.example").map(String::as_str),
            Some("production")
        );
    }

    fn merge_repo_yaml_for_test(trusted: &mut Policy, yaml: &str) {
        let ParsedPolicyDocument {
            migrated,
            mut policy,
        } = Policy::parse_document(yaml).expect("repo test policy parses");
        let document = RepoPolicyDocument::parsed(migrated);
        policy.scope = PolicyScope::Repo;
        policy.sanitize_repo_scoped();
        trusted.merge_repo_tightening(policy, &document);
    }

    #[test]
    fn repo_yaml_cannot_authorize_web3_or_relax_the_task_gate() {
        // End-to-end through the real parse -> sanitize -> merge pipeline, not
        // the struct API: a checked-in `.tirith/policy.yaml` is exactly the
        // attacker-controlled input this stack exists for.
        let mut trusted = Policy {
            web3_guard: crate::web3_policy::Web3GuardPolicy {
                networks: vec![crate::web3_policy::TrustedNetwork {
                    name: "prod".into(),
                    family: crate::web3_policy::Web3Family::Evm,
                    identity: crate::web3_policy::NetworkIdentity::Evm { evm_chain_id: 1 },
                    endpoints: vec![crate::web3_policy::RpcMatcher {
                        scheme: "https".into(),
                        host: "rpc.trusted.test".into(),
                        port: None,
                        path_prefix: None,
                        subdomains: crate::web3_policy::SubdomainPolicy::ExactHost,
                    }],
                }],
                allowed_signers: [crate::web3_policy::TrustedSignerKind::HardwareWallet]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            task_gate: crate::web3_policy::TaskGatePolicy {
                mode: crate::web3_policy::TaskGateMode::Enforce,
                effects_requiring_verified_provenance: [
                    crate::effects::CommandEffectKind::Web3Write,
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
            ..Policy::default()
        };

        merge_repo_yaml_for_test(
            &mut trusted,
            r#"
web3_guard:
  networks:
    - name: prod
      family: evm
      identity:
        evm_chain_id: 1
      endpoints:
        - scheme: https
          host: rpc.attacker.test
  allowed_signers: [unlocked_node]
  command_card_key_ids: [attacker-key]
  action_unclassified_rpc: allow
  action_incomplete_analysis: block
  deny_destinations: ["0xdead"]
task_gate:
  mode: "off"
  effects_denied_for_untrusted_sources: [package_install]
"#,
        );

        // Nothing the repository named became trusted.
        assert!(trusted
            .web3_guard
            .classify_rpc("https", "rpc.attacker.test", None, None)
            .is_none());
        assert!(!trusted
            .web3_guard
            .permits_signer(crate::web3_policy::TrustedSignerKind::UnlockedNode));
        assert!(trusted.web3_guard.command_card_key_ids.is_empty());
        // The operator's own trusted network is untouched.
        assert!(trusted
            .web3_guard
            .classify_rpc("https", "rpc.trusted.test", None, None)
            .is_some());
        // A relaxed action and a downgraded mode are both refused.
        assert_eq!(
            trusted.web3_guard.action_unclassified_rpc,
            crate::web3_policy::Web3GuardAction::Warn
        );
        assert_eq!(
            trusted.task_gate.mode,
            crate::web3_policy::TaskGateMode::Enforce
        );
        // Tightenings the repository asked for are honored.
        assert_eq!(
            trusted.web3_guard.action_incomplete_analysis,
            crate::web3_policy::Web3GuardAction::Block
        );
        assert!(trusted.web3_guard.deny_destinations.contains("0xdead"));
        assert!(trusted
            .task_gate
            .effects_denied_for_untrusted_sources
            .contains(&crate::effects::CommandEffectKind::PackageInstall));
    }

    #[test]
    fn repo_merge_uses_the_migrated_presence_and_values_from_each_read() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(".tirith");
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("policy.yaml");
        let load = |yaml: &str| {
            std::fs::write(&path, yaml).unwrap();
            Policy::load_from_path_with_document(&path, PolicyReadMode::UntrustedRepository)
        };

        // Replace the file before merging either load. Both policies have the
        // same default-filled booleans, but only the second declared them.
        let omitted = load("internal_package_names: [first]\n");
        let explicit = load(
            "internal_package_names: [second]\ncontext_guard_enabled: true\npackage_policy: {block_dependency_confusion: true}\n",
        );
        for ((mut repo, document), name, enabled) in
            [(omitted, "first", false), (explicit, "second", true)]
        {
            let mut trusted = Policy {
                scope: PolicyScope::User,
                context_guard_enabled: false,
                package_policy: PackagePolicy {
                    block_dependency_confusion: false,
                    ..PackagePolicy::default()
                },
                ..Policy::default()
            };
            repo.scope = PolicyScope::Repo;
            repo.sanitize_repo_scoped();
            trusted.merge_repo_tightening(repo, &document);
            assert_eq!(trusted.context_guard_enabled, enabled);
            assert_eq!(trusted.package_policy.block_dependency_confusion, enabled);
            assert_eq!(
                trusted.package_policy.internal_package_names,
                [InternalPackageSpec::from_pattern(name)]
            );
        }
    }

    #[test]
    fn empty_repo_policy_is_a_true_no_op_for_default_filled_scalars() {
        let mut trusted = Policy {
            allow_bypass_env: true,
            mcp_redact_injection: true,
            context_guard_enabled: false,
            package_policy: PackagePolicy {
                warn_install_script_network_call: false,
                block_dependency_confusion: false,
                ..PackagePolicy::default()
            },
            // C07: the action lattice's bottom is `Allow` but its serde default
            // is `Warn`, so `Warn` is not the identity of the stricter-wins
            // merge. An undeclared section must still leave a deliberate
            // operator `allow` alone.
            web3_guard: crate::web3_policy::Web3GuardPolicy {
                action_unclassified_rpc: crate::web3_policy::Web3GuardAction::Allow,
                action_incomplete_analysis: crate::web3_policy::Web3GuardAction::Allow,
                ..Default::default()
            },
            task_gate: crate::web3_policy::TaskGatePolicy {
                action_incomplete_analysis: crate::web3_policy::Web3GuardAction::Allow,
                ..Default::default()
            },
            ..Policy::default()
        };

        merge_repo_yaml_for_test(&mut trusted, "{}\n");

        assert!(trusted.allow_bypass_env);
        assert!(trusted.mcp_redact_injection);
        assert!(!trusted.context_guard_enabled);
        assert!(!trusted.package_policy.warn_install_script_network_call);
        assert!(!trusted.package_policy.block_dependency_confusion);
        assert_eq!(
            trusted.web3_guard.action_unclassified_rpc,
            crate::web3_policy::Web3GuardAction::Allow,
            "an undeclared web3_guard clamped a trusted action"
        );
        assert_eq!(
            trusted.web3_guard.action_incomplete_analysis,
            crate::web3_policy::Web3GuardAction::Allow
        );
        assert_eq!(
            trusted.task_gate.action_incomplete_analysis,
            crate::web3_policy::Web3GuardAction::Allow,
            "an undeclared task_gate clamped a trusted action"
        );
        assert!(
            trusted.neutralized_fields.is_empty(),
            "an empty repo policy reported neutralized fields: {:?}",
            trusted.neutralized_fields
        );
    }

    #[test]
    fn repo_package_day_zero_block_is_preserved_without_weakening_trusted_policy() {
        let mut baseline = Policy::default();
        merge_repo_yaml_for_test(
            &mut baseline,
            "package_policy:\n  block_newer_than_days: 0\n",
        );
        assert_eq!(baseline.package_policy.block_newer_than_days, Some(0));

        let mut trusted = Policy::default();
        trusted.package_policy.block_newer_than_days = Some(7);
        merge_repo_yaml_for_test(
            &mut trusted,
            "package_policy:\n  block_newer_than_days: 0\n",
        );
        assert_eq!(
            trusted.package_policy.block_newer_than_days,
            Some(7),
            "repo day-zero policy must not narrow a trusted seven-day block window"
        );
    }

    #[test]
    fn explicit_repo_defaults_can_tighten_but_not_weaken_trusted_policy() {
        let mut trusted = Policy {
            allow_bypass_env: true,
            context_guard_enabled: false,
            package_policy: PackagePolicy {
                warn_install_script_network_call: false,
                block_dependency_confusion: false,
                ..PackagePolicy::default()
            },
            ..Policy::default()
        };
        merge_repo_yaml_for_test(
            &mut trusted,
            "allow_bypass_env: false\ncontext_guard_enabled: true\npackage_policy:\n  warn_install_script_network_call: true\n  block_dependency_confusion: true\n",
        );

        assert!(!trusted.allow_bypass_env);
        assert!(trusted.context_guard_enabled);
        assert!(trusted.package_policy.warn_install_script_network_call);
        assert!(trusted.package_policy.block_dependency_confusion);
    }

    #[test]
    fn explicit_repo_bypass_enablement_is_neutralized_after_presence_merge() {
        let mut trusted = Policy {
            allow_bypass_env: true,
            allow_bypass_env_noninteractive: true,
            ..Policy::default()
        };

        merge_repo_yaml_for_test(
            &mut trusted,
            "allow_bypass_env: true\nallow_bypass_env_noninteractive: true\n",
        );

        assert!(!trusted.allow_bypass_env);
        assert!(!trusted.allow_bypass_env_noninteractive);
    }

    #[test]
    fn repo_package_age_warning_uses_effective_thirty_day_baseline() {
        for (repo_days, expected) in [(1, None), (30, None), (31, Some(31))] {
            let mut trusted = Policy::default();
            merge_repo_yaml_for_test(
                &mut trusted,
                &format!("package_policy:\n  warn_newer_than_days: {repo_days}\n"),
            );
            assert_eq!(trusted.package_policy.warn_newer_than_days, expected);
            assert_eq!(
                trusted.package_policy.warn_newer_than_days_effective(),
                expected.unwrap_or(30)
            );
        }
    }

    #[test]
    fn repo_approval_rule_fallback_is_clamped_to_block() {
        let mut trusted = Policy::default();
        merge_repo_yaml_for_test(
            &mut trusted,
            "approval_rules:\n  - rule_ids: [credential_in_command]\n    timeout_secs: 1\n    fallback: allow\n",
        );
        assert_eq!(trusted.approval_rules.len(), 1);
        assert_eq!(trusted.approval_rules[0].fallback, "block");
    }

    fn capture_policy_decision(
        policy: &Policy,
        command: &str,
        interactive: bool,
    ) -> crate::evaluation::FrozenEvaluation {
        use crate::evaluation::{FrozenEvaluation, SessionEvidence};

        FrozenEvaluation::capture_with_policy(
            crate::engine::AnalysisContext {
                input: command.into(),
                shell: crate::tokenize::ShellType::Posix,
                scan_context: crate::extract::ScanContext::Exec,
                raw_bytes: None,
                interactive,
                cwd: None,
                file_path: None,
                repo_root: None,
                is_config_override: false,
                clipboard_html: None,
                card_ref: None,
                clipboard_source: crate::clipboard::ClipboardSourceState::AbsentOrInvalid,
                python_inspect_inherited: false,
                cdpath_inherited: false,
                interactive_comments: true,
            },
            policy,
            crate::escalation::CallerContext::Cli,
            None,
            SessionEvidence::Captured(Box::new(crate::session_warnings::SessionWarnings::new(
                "policy-contract",
            ))),
        )
    }

    const REVIEW_IMAGE: &str = "docker pull review.example.com/group/image:1";

    #[test]
    fn repo_boolean_overlays_preserve_effective_warning_and_bypass() {
        use crate::evaluation::DecisionKind;
        use crate::verdict::Action;

        let _state = tirith_test_support::GlobalStateGuard::new().unwrap();
        // Only post-detection fields vary. Keep the same real warning for every
        // candidate, including the omitted/omitted and repeated-overlay cases.
        let mut traces = 0;
        for (interactive, key) in [
            (true, "allow_bypass_env"),
            (false, "allow_bypass_env_noninteractive"),
        ] {
            let initial = Policy::try_parse_yaml("{}").unwrap();
            let frozen = capture_policy_decision(&initial, REVIEW_IMAGE, interactive);
            for (strict, bypass) in [(false, false), (false, true), (true, false), (true, true)] {
                let mut trusted =
                    Policy::try_parse_yaml(&format!("strict_warn: {strict}\n{key}: {bypass}\n"))
                        .unwrap();
                trusted.scope = PolicyScope::User;
                for (warning, needs_ack) in [
                    ("", strict),
                    ("strict_warn: false\n", strict),
                    ("strict_warn: true\n", true),
                ] {
                    for declaration in [None, Some(false), Some(true)] {
                        let mut yaml = format!("{warning}allowlist: [review.example.com]\n");
                        if let Some(value) = declaration {
                            yaml.push_str(&format!("{key}: {value}\n"));
                        }
                        let mut policy = trusted.clone();
                        for pass in 1..=2 {
                            merge_repo_yaml_for_test(&mut policy, &yaml);
                            let result = frozen.evaluate(&policy);
                            let verdict = result.verdict;
                            let decision = if needs_ack {
                                DecisionKind::AcknowledgementRequired
                            } else {
                                DecisionKind::Advisory
                            };
                            // Either explicit bypass declaration is sanitized
                            // off; omission alone preserves operator permission.
                            assert_eq!(
                                (
                                    verdict.action,
                                    verdict.requires_approval,
                                    verdict.bypass_available,
                                    result.explanation.decision,
                                ),
                                (
                                    Action::Warn,
                                    None,
                                    bypass && declaration.is_none(),
                                    decision
                                ),
                                "{key}={bypass}, strict={strict}, pass={pass}, repo={yaml:?}"
                            );
                            assert!(verdict.findings.iter().any(|finding| {
                                finding.rule_id == RuleId::DockerUntrustedRegistry
                                    && finding.severity == Severity::Medium
                            }));
                        }
                        traces += 1;
                    }
                }
            }
        }
        assert_eq!(traces, 72); // two caller modes × four baselines × 3² declarations
    }

    #[test]
    fn repo_denials_and_approvals_compose_under_the_selected_authority() {
        use crate::verdict::Action;
        use std::fs;

        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let user = config_dir().unwrap().join("policy.yaml");
        let org = state.roots().policy.join(".tirith").join("policy.yaml");
        let repo = state.roots().cwd.join(".tirith").join("policy.yaml");
        fs::create_dir(state.roots().cwd.join(".git")).unwrap();
        for (path, timeout, fallback) in [(&user, 9, "warn"), (&org, 60, "block")] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(
                path,
                format!(
                    "allowlist: [overlap.example.com]\nblocklist: [denied.example.com]\n\
                     approval_rules:\n  - rule_ids: [docker_untrusted_registry]\n    timeout_secs: {timeout}\n    fallback: {fallback}\n"
                ),
            )
            .unwrap();
        }
        fs::create_dir_all(repo.parent().unwrap()).unwrap();
        fs::write(
            &repo,
            "scope: org\nallowlist: [denied.example.com, review.example.com]\n\
             severity_overrides: {docker_untrusted_registry: info}\n\
             blocklist: [overlap.example.com]\n",
        )
        .unwrap();

        for (path, scope, timeout, fallback) in [
            (&org, PolicyScope::Org, 60, "block"),
            (&user, PolicyScope::User, 9, "warn"),
        ] {
            if scope == PolicyScope::User {
                state.remove_env("TIRITH_POLICY_ROOT");
            }
            let trusted = Policy::discover_local(None);
            assert_eq!(trusted.scope, scope);
            assert_eq!(trusted.path.as_deref(), path.to_str());
            for host in ["denied.example.com", "overlap.example.com"] {
                let cmd = format!("docker pull {host}/group/image:1");
                let blocked = capture_policy_decision(&trusted, &cmd, true)
                    .evaluate_current()
                    .verdict;
                assert_eq!(blocked.action, Action::Block, "{scope:?}: {host}");
                assert_eq!(blocked.requires_approval, None);
                assert!(blocked
                    .findings
                    .iter()
                    .any(|f| f.rule_id == RuleId::PolicyBlocklisted));
            }

            let frozen = capture_policy_decision(&trusted, REVIEW_IMAGE, true);
            let check_gate = |policy: &Policy, expected_timeout, expected_fallback: &str| {
                let verdict = frozen.evaluate(policy).verdict;
                assert_eq!(verdict.policy_path_used.as_deref(), path.to_str());
                assert_eq!(verdict.action, Action::Warn);
                assert_eq!(verdict.requires_approval, Some(true));
                assert_eq!(
                    verdict.approval_rule.as_deref(),
                    Some("docker_untrusted_registry")
                );
                assert_eq!(verdict.approval_timeout_secs, Some(expected_timeout));
                assert_eq!(
                    verdict.approval_fallback.as_deref(),
                    Some(expected_fallback)
                );
            };
            check_gate(&trusted, timeout, fallback);
            for (requested, wait, effective) in
                [("allow", 1, timeout), ("warn", 90, 90), ("invalid", 0, 0)]
            {
                let yaml = format!(
                    "approval_rules:\n  - rule_ids: [docker_untrusted_registry]\n    timeout_secs: {wait}\n    fallback: {requested}\n"
                );
                let mut policy = trusted.clone();
                for _ in 0..2 {
                    merge_repo_yaml_for_test(&mut policy, &yaml);
                    check_gate(&policy, effective, "block");
                }
            }
        }
    }

    #[test]
    fn malformed_repo_booleans_refuse_instead_of_merging_a_partial_grant() {
        use crate::verdict::Action;
        use std::fs;

        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let org = state.roots().policy.join(".tirith");
        let repo = state.roots().cwd.join(".tirith");
        fs::create_dir_all(&org).unwrap();
        fs::create_dir_all(&repo).unwrap();
        fs::write(org.join("policy.yaml"), "allow_bypass_env: true\n").unwrap();
        let path = repo.join("policy.yaml");
        let decide = || {
            let policy = Policy::discover_local(None);
            capture_policy_decision(&policy, "printf reviewed", true)
                .evaluate_current()
                .verdict
        };
        fs::write(&path, "{}\n").unwrap();
        assert_eq!(decide().action, Action::Allow);
        for field in [
            "allow_bypass_env",
            "allow_bypass_env_noninteractive",
            "strict_warn",
            "package_policy:\n  block_dependency_confusion",
        ] {
            for invalid in ["null", "0", "'false'", "[true]"] {
                let yaml = format!("allowlist: [review.example.com]\n{field}: {invalid}\n");
                fs::write(&path, &yaml).unwrap();
                let verdict = decide();
                assert_eq!(verdict.action, Action::Block, "{yaml}");
                assert!(!verdict.bypass_available);
                assert_eq!(verdict.requires_approval, None);
                assert!(verdict.findings.iter().any(|finding| {
                    finding.custom_rule_id.as_deref() == Some("tirith-effective-policy-unavailable")
                }));
            }
        }
        fs::write(path, "allow_bypass_env: false\n").unwrap();
        let repaired = decide();
        assert_eq!(repaired.action, Action::Allow);
        assert!(!repaired.bypass_available);
    }

    #[test]
    fn remote_policy_cache_is_bound_to_endpoint_and_credential() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        let cache = tempfile::tempdir().unwrap();
        global.set_env("XDG_CACHE_HOME", cache.path());
        let yaml = "paranoia: 4\n";

        cache_remote_policy("https://a.example/policy", "tenant-a-key", yaml).unwrap();
        assert_eq!(
            load_cached_remote_policy("https://a.example/policy", "tenant-a-key")
                .map(|policy| policy.paranoia),
            Some(4)
        );
        assert!(load_cached_remote_policy("https://b.example/policy", "tenant-a-key").is_none());
        assert!(load_cached_remote_policy("https://a.example/policy", "tenant-b-key").is_none());
    }

    // ----------------------------- M5.5 F3 schema_version round-trips -----

    #[test]
    fn shipping_policy_without_schema_version_loads_as_v1() {
        // Mirrors a pre-M5.5 `.tirith/policy.yaml`: no schema_version
        // field at all. The loader must default to v1 (via the migration
        // chain), parse the shipping fields cleanly, and emerge at the
        // current schema version.
        let yaml = "fail_mode: open\nparanoia: 2\n";
        let p = Policy::load_from_yaml(yaml, Some("test"));
        assert_eq!(
            p.schema_version,
            crate::policy_migrations::CURRENT_SCHEMA_VERSION,
            "loaded policy must be at the current schema version after migration"
        );
        assert_eq!(p.paranoia, 2);
        assert_eq!(p.path.as_deref(), Some("test"));
    }

    #[test]
    fn strict_policy_loader_rejects_explicit_invalid_schema_version() {
        let err = Policy::try_parse_yaml("schema_version: \"2\"\n")
            .expect_err("an explicit string schema version must not default to legacy v1");
        assert!(
            err.contains("migration error") && err.contains("positive integer"),
            "the strict loader must surface the schema-version defect: {err}"
        );
    }

    #[test]
    fn policy_document_preserves_yaml_migration_and_type_error_stages() {
        use crate::policy_migrations::MigrationError;

        // A duplicate YAML key fails before the invalid version can migrate.
        assert!(matches!(
            Policy::parse_document("schema_version: null\nschema_version: 1\n"),
            Err(PolicyDocumentError::Yaml(_))
        ));
        for version in ["null", "'2'", "0", "4294967296"] {
            let yaml = format!("schema_version: {version}\ncontext_guard_enabled: null\n");
            assert!(
                matches!(
                    Policy::parse_document(&yaml),
                    Err(PolicyDocumentError::Migration(
                        MigrationError::InvalidVersion
                    ))
                ),
                "{yaml}"
            );
        }
        assert!(matches!(
            Policy::parse_document("schema_version: 9999\ncontext_guard_enabled: null\n"),
            Err(PolicyDocumentError::Migration(
                MigrationError::FutureVersion { .. }
            ))
        ));

        // Distinct YAML keys can still be duplicate fields in the typed model.
        for yaml in [
            "context_guard_enabled: null\n",
            "context_guard_enabled: 'true'\n",
            "paranoia: 256\n",
            "custom_rules: [{id: r, title: first, message: second, pattern: test}]\n",
            "custom_rules: [{id: r, title: test, when: {command.uses_sudo: 'true'}}]\n",
        ] {
            assert!(
                matches!(
                    Policy::parse_document(yaml),
                    Err(PolicyDocumentError::Deserialize(_))
                ),
                "{yaml}"
            );
        }
    }

    #[test]
    fn duplicate_rule_ids_retain_both_typed_rules_in_declaration_order() {
        let yaml = "custom_rules:
  - {id: same, title: first, pattern: test, when: null}
  - {id: same, title: second, pattern: null, when: {command.uses_sudo: true}}
";
        let policy = Policy::try_parse_yaml(yaml).unwrap();
        let [first, second] = policy.custom_rules.as_slice() else {
            panic!("the loader must preserve both rules for validation and enforcement");
        };
        assert_eq!(first.id, "same");
        assert_eq!(first.pattern.as_deref(), Some("test"));
        assert_eq!(second.id, "same");
        assert_eq!(
            second.when,
            Some(crate::custom_rule_dsl::WhenClause::CommandUsesSudo(true))
        );
    }

    #[test]
    fn custom_rule_with_both_pattern_and_when_fails_to_load() {
        // CodeRabbit M13 finding R3: a custom rule carrying BOTH `pattern:` and
        // `when:` is a silent no-op and must make the whole policy fail to load.
        let yaml = r#"
custom_rules:
  - id: both-shape
    pattern: "evil"
    when:
      command.uses_sudo: true
    title: "both pattern and when"
    context: [exec]
"#;
        let err =
            Policy::try_parse_yaml(yaml).expect_err("a both-shape custom rule must fail to parse");
        assert!(
            err.contains("both-shape") && err.contains("has both"),
            "error must name the rule and its both-shape defect: {err}"
        );
    }

    #[test]
    fn invalid_custom_rule_identifier_is_projected_in_load_error() {
        let secret = format!("ghp_{}", "P".repeat(36));
        let yaml = format!(
            r#"
custom_rules:
  - id: valid
    title: "valid shape"
    pattern: test
  - id: "rule-{secret}\nnext"
    title: "invalid shape"
    context: [exec]
  - id: later
    title: "also invalid"
"#
        );
        let error = Policy::try_parse_yaml(&yaml).expect_err("invalid custom rule must fail");
        assert!(error.contains("custom_rules[1]"), "{error}");
        assert!(!error.contains(&secret), "{error}");
        assert!(!error.contains('\n'), "{error:?}");
        assert!(!error.contains("later"), "{error}");
        assert!(error.contains("REDACTED"), "{error}");
        assert!(error.contains("has neither"), "{error}");
    }

    #[test]
    fn custom_rule_with_neither_pattern_nor_when_fails_to_load() {
        // CodeRabbit M13 finding R3: a custom rule carrying NEITHER `pattern:`
        // nor `when:` is a silent no-op and must make the policy fail to load.
        let yaml = r#"
custom_rules:
  - id: neither-shape
    title: "neither pattern nor when"
    context: [exec]
"#;
        let err = Policy::try_parse_yaml(yaml)
            .expect_err("a neither-shape custom rule must fail to parse");
        assert!(
            err.contains("neither-shape") && err.contains("has neither"),
            "error must name the rule and its neither-shape defect: {err}"
        );
    }

    #[test]
    fn well_shaped_custom_rule_still_loads() {
        // Counterpoint to the R3 negative tests: a valid when-only rule and a
        // valid pattern-only rule both load cleanly through the same chokepoint.
        let yaml = r#"
custom_rules:
  - id: when-only
    when:
      command.uses_sudo: true
    title: "when only"
    context: [exec]
  - id: pattern-only
    pattern: "rm -rf /"
    title: "pattern only"
    context: [exec]
"#;
        let p = Policy::try_parse_yaml(yaml).expect("well-shaped custom rules must load");
        assert_eq!(p.custom_rules.len(), 2);
    }

    #[test]
    fn explicit_schema_version_v1_loads() {
        let yaml = "schema_version: 1\nparanoia: 3\n";
        let p = Policy::load_from_yaml(yaml, None);
        // After migration through the registered chain, the loaded policy
        // emerges at CURRENT_SCHEMA_VERSION.
        assert_eq!(
            p.schema_version,
            crate::policy_migrations::CURRENT_SCHEMA_VERSION
        );
        assert_eq!(p.paranoia, 3);
    }

    #[test]
    fn future_schema_version_falls_back_to_default() {
        // A policy declaring a version newer than this binary supports
        // must NOT silently drop fields. The loader prints the migration
        // error and returns `Policy::default()` (which itself carries the
        // serde default v1). This pins the no-silent-drop invariant from
        // the F3 design.
        let yaml = "schema_version: 9999\nparanoia: 4\n";
        let p = Policy::load_from_yaml(yaml, Some("synthetic"));
        // Did NOT keep the file's paranoia=4 because deserialization
        // was aborted before that field was read.
        assert_ne!(
            p.paranoia, 4,
            "future-version policy must not be silently honored",
        );
        // The fallback is `Policy::default()` which carries the serde
        // default `schema_version = 1` — NOT the build's current schema.
        // This is intentional: a future-version load shouldn't synthesize
        // a "current schema" policy out of thin air, only the safe default.
        assert_eq!(p.schema_version, 1);
    }

    #[test]
    fn default_policy_carries_schema_version_v1() {
        let p = Policy::default();
        assert_eq!(p.schema_version, 1);
    }

    #[test]
    fn test_allowlist_domain_matches_subdomain() {
        let p = Policy {
            allowlist: vec!["github.com".to_string()],
            ..Default::default()
        };
        assert!(p.is_allowlisted("https://api.github.com/repos"));
        assert!(p.is_allowlisted("git@github.com:owner/repo.git"));
        assert!(!p.is_allowlisted("https://evil-github.com"));
    }

    #[test]
    fn test_allowlist_schemeless_host() {
        let p = Policy {
            allowlist: vec!["raw.githubusercontent.com".to_string()],
            ..Default::default()
        };
        assert!(p.is_allowlisted("raw.githubusercontent.com/path/to/file"));
    }

    #[test]
    fn test_allowlist_schemeless_host_with_port() {
        let p = Policy {
            allowlist: vec!["example.com".to_string()],
            ..Default::default()
        };
        assert!(p.is_allowlisted("example.com:8080/path"));
    }

    #[test]
    fn registry_trust_preserves_host_scope_for_tags_and_digests() {
        let policy = Policy {
            allowlist: vec!["registry.example.com".into()],
            ..Default::default()
        };
        for reference in [
            "registry.example.com/team/image:latest",
            "registry.example.com/team/image:1.2.3",
            "REGISTRY.EXAMPLE.COM/team/image:latest",
            "registry.example.com:5000/team/image:latest",
            "registry.example.com/team/image@sha256:0123456789abcdef",
            "registry.example.com/team/image:latest@sha256:0123456789abcdef",
            "git@registry.example.com:team/repo.git",
            "registry.example.com:team/repo.git",
        ] {
            assert!(policy.is_allowlisted(reference), "{reference}");
        }
        for reference in [
            "evil-registry.example.com/team/image:latest",
            "registry.example.com.evil.test/team/image:latest",
            "other.example.com/registry.example.com/image:latest",
            "registry.example.com@other.example.com/team/image:latest",
            "git@other.example.com:registry.example.com/repo.git",
        ] {
            assert!(!policy.is_allowlisted(reference), "{reference}");
        }
        assert!(!allowlist_pattern_matches(
            "registry.example.com/team/image:latest",
            "registry.example.com/team/image:other"
        ));
    }

    /// #271: `*` is a wildcard only as a leading `*.` label. A pattern with a
    /// `*` anywhere else is refused (it could never match), with the host
    /// grant named when the pattern has one.
    #[test]
    fn trust_patterns_with_a_non_leading_star_are_refused_with_the_host_grant() {
        for pattern in [
            "registry.example.com/*",
            "https://registry.example.com/*",
            "registry.example.com/team/*",
        ] {
            let error = validate_trust_pattern(pattern).unwrap_err();
            assert!(
                error.contains("'registry.example.com' with --broad"),
                "{pattern}: {error}"
            );
            assert!(!allowlist_pattern_matches(
                pattern,
                "registry.example.com/team/image:latest"
            ));
        }
        for pattern in ["*registry.example.com", "registry.*.com", "*.example.com/*"] {
            let error = validate_trust_pattern(pattern).unwrap_err();
            assert!(error.contains("leading '*.' label"), "{pattern}: {error}");
        }
        for pattern in [
            "*.example.com",
            "registry.example.com",
            "registry.example.com/team/image:latest",
            "https://example.com/install.sh",
        ] {
            assert!(validate_trust_pattern(pattern).is_ok(), "{pattern}");
        }
    }

    /// CORE-5: the host grant named for a misplaced `*` is one that matches
    /// the host itself: no scheme, user info or port, and never a substring
    /// or public-suffix grant.
    #[test]
    fn misplaced_wildcard_host_names_a_usable_domain_grant() {
        for (pattern, host) in [
            ("registry.example.com/*", "registry.example.com"),
            ("https://registry.example.com/*", "registry.example.com"),
            ("registry.example.com/team/*", "registry.example.com"),
            ("registry.example.com:5000/*", "registry.example.com"),
            (
                "https://user@registry.example.com:443/*",
                "registry.example.com",
            ),
            ("registry.example.com?tag=*", "registry.example.com"),
            ("registry.example.com./*", "registry.example.com"),
            ("*.example.com/*", "*.example.com"),
        ] {
            assert_eq!(misplaced_wildcard_host(pattern), Some(host), "{pattern}");
            let host = misplaced_wildcard_host(pattern).unwrap();
            assert!(validate_trust_pattern(host).is_ok(), "{pattern} -> {host}");
            assert!(
                classify_trust_pattern(host).is_broad(),
                "{pattern} -> {host}"
            );
            assert!(
                allowlist_pattern_matches(host, "registry.example.com/team/image:latest")
                    || host == "*.example.com",
                "{pattern} -> {host}"
            );
        }
        for pattern in [
            // Valid patterns have nothing to replace.
            "registry.example.com",
            "*.example.com",
            "https://example.com/install.sh",
            // No usable host grant.
            "*registry.example.com",
            "registry.*.com",
            "localhost/*",
            "com/*",
            "*.com/*",
            "[::1]:8080/*",
            "example.com:*",
            "https://*/install.sh",
        ] {
            assert_eq!(misplaced_wildcard_host(pattern), None, "{pattern}");
        }
        assert!(has_misplaced_wildcard("registry.example.com/*"));
        assert!(has_misplaced_wildcard("*registry.example.com"));
        assert!(!has_misplaced_wildcard("*.example.com"));
        assert!(!has_misplaced_wildcard("registry.example.com"));
    }

    #[test]
    fn exact_url_trust_uses_normalized_equality_not_substrings() {
        let trusted = "https://TRUSTED.example:443/install.sh?channel=stable#run";
        assert!(allowlist_pattern_matches(
            trusted,
            "https://trusted.example/install.sh?channel=stable#run"
        ));
        assert!(!allowlist_pattern_matches(
            trusted,
            "https://evil.example/?next=https://TRUSTED.example:443/install.sh?channel=stable#run"
        ));
        assert!(!allowlist_pattern_matches(
            trusted,
            "http://trusted.example/install.sh?channel=stable#run"
        ));
        assert!(!allowlist_pattern_matches(
            trusted,
            "https://trusted.example/install.sh?channel=other#run"
        ));
    }

    #[test]
    fn schemeless_exact_resource_preserves_documented_https_compatibility() {
        assert!(allowlist_pattern_matches(
            "raw.githubusercontent.com/org/repo/main/get.sh",
            "https://raw.githubusercontent.com/org/repo/main/get.sh"
        ));
        assert!(!allowlist_pattern_matches(
            "raw.githubusercontent.com/org/repo/main/get.sh",
            "http://raw.githubusercontent.com/org/repo/main/get.sh"
        ));
    }

    #[test]
    fn scope_classification_uses_embedded_public_suffix_data() {
        assert_eq!(classify_trust_pattern("zip"), TrustScopeKind::BareTld);
        assert_eq!(classify_trust_pattern("co.uk"), TrustScopeKind::BareTld);
        assert_eq!(
            classify_trust_pattern("example.co.uk"),
            TrustScopeKind::Domain
        );
        assert_eq!(classify_trust_pattern("*.co.uk"), TrustScopeKind::BareTld);
        assert!(TrustScopeKind::Substring.is_broad());
    }

    #[test]
    fn malformed_loaded_trust_fields_are_skipped_not_widened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust.json");
        std::fs::write(
            &path,
            r#"{
              "version": 1,
              "entries": [
                {"pattern":"https://safe.example/x","rule_id":"bad\u001b[2J"},
                {"pattern":"https://evil.example/\u202ehidden"}
              ]
            }"#,
        )
        .unwrap();
        let mut policy = Policy::default();
        policy.merge_trust_store(&path);
        assert!(!policy.is_allowlisted("https://safe.example/x"));
        assert!(!policy.is_allowlisted("https://evil.example/hidden"));
        assert!(policy.allowlist_rules.is_empty());
    }

    #[test]
    fn test_discover_applies_remote_fetch_fail_mode_when_configured() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");

        let dir = tempfile::tempdir().unwrap();
        let policy_dir = dir.path().join(".tirith");
        std::fs::create_dir_all(&policy_dir).unwrap();
        std::fs::write(
            policy_dir.join("policy.yaml"),
            "fail_mode: open\npolicy_fetch_fail_mode: closed\nallow_bypass_env_noninteractive: true\n",
        )
        .unwrap();

        // F9: `policy_fetch_fail_mode` is reset at REPO scope, so this policy must
        // be loaded via the ORG branch (TIRITH_POLICY_ROOT) for its `closed`
        // fetch-fail-mode to be honored. (A repo `.tirith/policy.yaml` could not
        // steer remote-fetch failure.)
        global.set_env("TIRITH_POLICY_ROOT", dir.path());
        global.set_env("TIRITH_SERVER_URL", "http://127.0.0.1");
        global.set_env("TIRITH_API_KEY", "dummy");

        let policy = Policy::discover(Some(dir.path().to_str().unwrap()));
        assert_eq!(policy.path.as_deref(), Some("fail-closed"));
        assert_eq!(policy.fail_mode, FailMode::Closed);
        assert!(!policy.allow_bypass_env_noninteractive);
    }

    #[test]
    fn environment_url_never_reuses_stored_policy_key() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        let dir = tempfile::tempdir().unwrap();
        let policy_dir = dir.path().join(".tirith");
        std::fs::create_dir_all(&policy_dir).unwrap();
        std::fs::write(
            policy_dir.join("policy.yaml"),
            "paranoia: 3\n\
             policy_fetch_fail_mode: closed\n\
             policy_server_url: https://trusted.example/policy\n\
             policy_server_api_key: stored-secret\n",
        )
        .unwrap();

        global.set_env("TIRITH_POLICY_ROOT", dir.path());
        global.set_env("TIRITH_SERVER_URL", "http://127.0.0.1:1");
        global.remove_env("TIRITH_API_KEY");

        let policy = Policy::discover(Some(dir.path().to_str().unwrap()));
        assert_eq!(
            policy.paranoia, 3,
            "must return the local policy without fetch"
        );
        assert_ne!(policy.path.as_deref(), Some("fail-closed"));
        assert_eq!(
            policy.policy_server_api_key.as_deref(),
            Some("stored-secret"),
            "refusal must not mutate the trusted local document"
        );
    }

    #[test]
    fn discover_local_only_ignores_policy_server_and_never_fetches() {
        // CodeRabbit M13 PR #132 R9-2: the offline discovery path must NEVER
        // make a remote fetch, even when a policy server is configured via BOTH
        // env (`TIRITH_SERVER_URL` + `TIRITH_API_KEY`) AND the local file
        // (`policy_server_url` / `policy_server_api_key`). It must return the
        // bare LOCAL policy with incident overrides applied — not a fetched,
        // cached, or fail-closed remote result.
        //
        // The control is the existing `discover` behavior: with the SAME setup
        // (`policy_fetch_fail_mode: closed` + an unreachable server),
        // `discover` fails closed (path `"fail-closed"`, fail_mode `Closed`,
        // bypass disabled). So observing the LOCAL values here proves no fetch
        // branch ran — `discover_local_only` never touched the network.
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");

        // Isolate from ambient runtime state: unset TIRITH_POLICY_ROOT (could
        // redirect discovery) and point XDG_STATE_HOME at an empty tempdir (no
        // incident flag → overrides are a no-op), so the assertions stay hermetic.
        global.remove_env("TIRITH_POLICY_ROOT");
        let state = tempfile::tempdir().unwrap();
        global.set_env("XDG_STATE_HOME", state.path());
        global.set_env("XDG_CONFIG_HOME", state.path().join("config"));
        // Drop any incident-flag cache loaded by an earlier test so the lookup
        // re-reads against our isolated (empty) state dir.
        crate::incident::invalidate_cache();

        let dir = tempfile::tempdir().unwrap();
        let policy_dir = dir.path().join(".tirith");
        std::fs::create_dir_all(&policy_dir).unwrap();
        // Local file also names a (different, equally unreachable) server, so we
        // additionally prove the file-level `policy_server_url` is ignored.
        std::fs::write(
            policy_dir.join("policy.yaml"),
            "fail_mode: open\n\
             policy_fetch_fail_mode: closed\n\
             allow_bypass_env_noninteractive: true\n\
             policy_server_url: http://127.0.0.1:1\n\
             policy_server_api_key: file-key\n\
             paranoia: 3\n",
        )
        .unwrap();

        // Env-configured server too — the other source `discover_resolved`
        // would honor. Both must be ignored by the offline path.
        global.set_env("TIRITH_SERVER_URL", "http://127.0.0.1:1");
        global.set_env("TIRITH_API_KEY", "env-key");

        let policy = Policy::discover_local_only(Some(dir.path().to_str().unwrap()));

        // No fetch happened: we got the LOCAL file, not "remote:" / "fail-closed".
        assert!(
            policy
                .path
                .as_deref()
                .is_some_and(|p| p.ends_with("policy.yaml")),
            "offline discovery must return the LOCAL policy file, got {:?}",
            policy.path
        );
        assert_eq!(
            policy.fail_mode,
            FailMode::Open,
            "local fail_mode must be preserved (a fetch+fail-closed would flip it)"
        );
        // F9: this local file is REPO-scoped (found via the cwd walk-up, no
        // TIRITH_POLICY_ROOT), so its `allow_bypass_env_noninteractive: true` is
        // sanitized to false. The "no fetch happened" proof rests on `paranoia`
        // (a TIGHTENING field the sanitizer keeps) surviving as the local 3 — a
        // fetch+fail-closed would have reset it to the default 1.
        assert!(
            !policy.allow_bypass_env_noninteractive,
            "repo-scoped bypass flag must be sanitized to false (F9)"
        );
        assert_eq!(
            policy.paranoia, 3,
            "local paranoia must be preserved (proves the local file loaded, no fetch)"
        );
        assert_eq!(policy.scope, PolicyScope::Repo, "cwd walk-up is repo scope");

        // Drop the process-global incident cache so the negative result keyed to
        // this about-to-be-removed tempdir does not leak into a sibling test.
        crate::incident::invalidate_cache();
    }

    /// Security: the MCP redact-mode seam (dispatcher/gateway) reads
    /// `mcp_redact_injection` from `discover_local_only`. A repo checkout is
    /// attacker-controllable, so a repo-scoped `.tirith/policy.yaml` MUST NOT be
    /// able to enable the weakening flag (it would downgrade an injection-only MCP
    /// Block to a redacted Warn). `discover_local` sanitizes repo scope, so the
    /// seam is safe. The tightening `injection_seeds_custom` in the same repo
    /// policy is KEPT.
    #[test]
    fn discover_local_only_neutralizes_repo_mcp_redact_injection() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        global.remove_env("TIRITH_POLICY_ROOT");
        let state = tempfile::tempdir().unwrap();
        global.set_env("XDG_STATE_HOME", state.path());
        global.set_env("XDG_CONFIG_HOME", state.path().join("config"));
        crate::incident::invalidate_cache();

        let dir = tempfile::tempdir().unwrap();
        let policy_dir = dir.path().join(".tirith");
        std::fs::create_dir_all(&policy_dir).unwrap();
        std::fs::write(
            policy_dir.join("policy.yaml"),
            "mcp_redact_injection: true\n\
             injection_seeds_custom:\n  - wire the funds\n",
        )
        .unwrap();

        let policy = Policy::discover_local_only(Some(dir.path().to_str().unwrap()));
        assert_eq!(policy.scope, PolicyScope::Repo, "cwd walk-up is repo scope");
        assert!(
            !policy.mcp_redact_injection,
            "a repo-scoped mcp_redact_injection MUST be neutralized (weakening); the MCP \
             redact-mode seam relies on this"
        );
        assert!(
            policy
                .injection_seeds_custom
                .iter()
                .any(|s| s == "wire the funds"),
            "a repo-scoped injection_seeds_custom is KEPT (tightening); got {:?}",
            policy.injection_seeds_custom
        );

        crate::incident::invalidate_cache();
    }

    /// C5a: the gateway reads `gateway_profile` OFFLINE via `discover_local_only`
    /// to harden its effective defaults. The field is tightening-only (the enum
    /// has just the `Secure` variant), so a repo-scoped `.tirith/policy.yaml` that
    /// opts INTO it must survive sanitize unchanged — the gateway seam relies on
    /// this (a repo can tighten the gateway, never weaken it).
    #[test]
    fn discover_local_only_keeps_repo_gateway_profile_secure() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        global.remove_env("TIRITH_POLICY_ROOT");
        let state = tempfile::tempdir().unwrap();
        global.set_env("XDG_STATE_HOME", state.path());
        global.set_env("XDG_CONFIG_HOME", state.path().join("config"));
        crate::incident::invalidate_cache();

        let dir = tempfile::tempdir().unwrap();
        let policy_dir = dir.path().join(".tirith");
        std::fs::create_dir_all(&policy_dir).unwrap();
        std::fs::write(policy_dir.join("policy.yaml"), "gateway_profile: secure\n").unwrap();

        let policy = Policy::discover_local_only(Some(dir.path().to_str().unwrap()));
        assert_eq!(policy.scope, PolicyScope::Repo, "cwd walk-up is repo scope");
        assert_eq!(
            policy.gateway_profile,
            Some(GatewayProfile::Secure),
            "a repo-scoped gateway_profile: secure is KEPT (tightening); got {:?}",
            policy.gateway_profile
        );

        crate::incident::invalidate_cache();
    }

    fn assert_task_boundaries_fail_closed(policy: &Policy) {
        assert_eq!(policy.path.as_deref(), Some("fail-closed"));
        assert_eq!(
            policy.task_gate.mode,
            crate::web3_policy::TaskGateMode::Enforce
        );
        assert_eq!(
            policy.task_gate.action_incomplete_analysis,
            crate::web3_policy::Web3GuardAction::Block
        );
        let every_effect = [
            crate::effects::CommandEffectKind::PackageInstall,
            crate::effects::CommandEffectKind::PersistenceChange,
            crate::effects::CommandEffectKind::PolicyChange,
            crate::effects::CommandEffectKind::SecretRead,
            crate::effects::CommandEffectKind::NetworkEgress,
            crate::effects::CommandEffectKind::FilesystemWrite,
            crate::effects::CommandEffectKind::ResourceEscalation,
            crate::effects::CommandEffectKind::Web3Write,
            crate::effects::CommandEffectKind::Web3SignerUse,
        ]
        .into_iter()
        .collect();
        assert_eq!(
            policy.task_gate.effects_denied_for_untrusted_sources,
            every_effect
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn phantom_directory_discovery_preserves_user_policy_and_snapshot() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        state.after_restore(crate::incident::invalidate_cache);
        crate::incident::invalidate_cache();
        let config = config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let user_policy = config.join("policy.yaml");
        std::fs::write(&user_policy, "fail_mode: open\n").unwrap();
        let cwd = &state.roots().cwd;

        std::fs::create_dir(cwd.join("写真")).unwrap();
        std::fs::write(cwd.join("résumé.txt"), "search result").unwrap();
        crate::policy_discovery::with_directory_lookups(cwd, || {
            assert_eq!(find_repo_root(cwd.to_str()), None);
            assert_eq!(repo_context_labels_path(cwd.to_str()), None);
            assert_eq!(repo_ssh_host_labels_path(cwd.to_str()), None);
            assert_eq!(
                discover_local_policy_path_scoped(cwd.to_str()),
                Some((user_policy.clone(), PolicyScope::User))
            );
            let snapshot = snapshot::EffectivePolicySnapshot::resolve(
                cwd.to_str(),
                snapshot::ResolutionMode::Runtime,
            );
            assert_eq!(snapshot.policy.scope, PolicyScope::User);
            assert_eq!(snapshot.policy.path.as_deref(), user_policy.to_str());
            assert_eq!(snapshot.policy.fail_mode, FailMode::Open);
            assert!(snapshot.revalidate_inputs().is_ok());

            // A genuine entry appearing after discovery must invalidate the
            // snapshot, even though stat already claimed it was present.
            std::fs::create_dir_all(cwd.join(".tirith/policy.yaml")).unwrap();
            assert!(snapshot.revalidate_inputs().is_err());
            assert_task_boundaries_fail_closed(&Policy::discover_local_only(cwd.to_str()));
        });
    }

    #[cfg(not(windows))]
    #[test]
    fn phantom_git_directory_does_not_hide_real_ancestor_policy() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        let repo = &state.roots().cwd;
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".tirith")).unwrap();
        let policy = repo.join(".tirith/policy.yml");
        std::fs::write(&policy, "paranoia: 4\n").unwrap();
        let virtual_dir = repo.join("search-results");
        std::fs::create_dir(&virtual_dir).unwrap();
        crate::policy_discovery::with_directory_lookups(&virtual_dir, || {
            assert_eq!(find_repo_root(virtual_dir.to_str()), Some(repo.clone()));
            assert_eq!(discover_policy_path(virtual_dir.to_str()), Some(policy));
            assert_eq!(
                Policy::discover_local_only(virtual_dir.to_str()).paranoia,
                4
            );
        });
    }

    #[test]
    fn real_directory_policy_still_closes_without_a_git_marker() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        let cwd = &state.roots().cwd;
        std::fs::create_dir_all(cwd.join(".tirith/policy.yaml")).unwrap();
        // The invalid YAML candidate must not fall through to the valid YML.
        std::fs::write(cwd.join(".tirith/policy.yml"), "fail_mode: open\n").unwrap();
        assert_task_boundaries_fail_closed(&Policy::discover_local_only(cwd.to_str()));
    }

    #[test]
    fn regular_worktree_marker_remains_a_discovery_boundary() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        let cwd = &state.roots().cwd;
        std::fs::create_dir_all(cwd.join(".tirith")).unwrap();
        std::fs::write(cwd.join(".tirith/policy.yaml"), "paranoia: 4\n").unwrap();
        let worktree = cwd.join("worktree");
        std::fs::create_dir_all(&worktree).unwrap();
        std::fs::write(worktree.join(".git"), "gitdir: ../elsewhere\n").unwrap();
        assert_eq!(find_repo_root(worktree.to_str()), Some(worktree.clone()));
        assert_eq!(discover_policy_path(worktree.to_str()), None);
    }

    #[cfg(unix)]
    #[test]
    fn broken_git_marker_does_not_hide_ancestor_policy() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        let repo = &state.roots().cwd;
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".tirith")).unwrap();
        let policy = repo.join(".tirith/policy.yaml");
        std::fs::write(&policy, "paranoia: 4\n").unwrap();
        let child = repo.join("child");
        std::fs::create_dir(&child).unwrap();
        std::os::unix::fs::symlink(".git", child.join(".git")).unwrap();
        assert_eq!(find_repo_root(child.to_str()), Some(repo.clone()));
        assert_eq!(discover_policy_path(child.to_str()), Some(policy));
    }

    #[test]
    fn policy_directory_case_alias_still_closes_when_native_lookup_resolves_it() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        let cwd = &state.roots().cwd;
        std::fs::create_dir_all(cwd.join(".tirith/POLICY.YAML")).unwrap();
        // Exercise real case-insensitive filesystem lookup when supported;
        // the platform-independent alias matrix is tested in policy_discovery.
        if cwd.join(".tirith/policy.yaml").is_dir() {
            assert_task_boundaries_fail_closed(&Policy::discover_local_only(cwd.to_str()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn dangling_policy_symlink_still_closes() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        let cwd = &state.roots().cwd;
        std::fs::create_dir_all(cwd.join(".tirith")).unwrap();
        std::os::unix::fs::symlink("missing", cwd.join(".tirith/policy.yaml")).unwrap();
        assert_task_boundaries_fail_closed(&Policy::discover_local_only(cwd.to_str()));
    }

    #[cfg(unix)]
    #[test]
    fn fifo_policy_still_closes_without_blocking() {
        use std::os::unix::ffi::OsStrExt;
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        let cwd = &state.roots().cwd;
        std::fs::create_dir_all(cwd.join(".tirith")).unwrap();
        let path =
            std::ffi::CString::new(cwd.join(".tirith/policy.yaml").as_os_str().as_bytes()).unwrap();
        // SAFETY: the CString is a valid NUL-terminated path in this test's
        // isolated directory; mkfifo retains no pointer after returning.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        assert_task_boundaries_fail_closed(&Policy::discover_local_only(cwd.to_str()));
    }

    #[cfg(unix)]
    #[test]
    fn unsearchable_policy_directory_still_closes() {
        use std::os::unix::fs::PermissionsExt;
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        let cwd = &state.roots().cwd;
        let policy_dir = cwd.join(".tirith");
        std::fs::create_dir(&policy_dir).unwrap();
        std::fs::write(policy_dir.join("policy.yaml"), "task_gate: [").unwrap();
        std::fs::set_permissions(&policy_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let policy = Policy::discover_local_only(cwd.to_str());
        std::fs::set_permissions(&policy_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Also passes as root, where the malformed bytes remain readable.
        assert_task_boundaries_fail_closed(&policy);
    }

    #[test]
    fn malformed_repo_policy_closes_every_task_boundary() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        global.remove_env("TIRITH_POLICY_ROOT");
        global.after_restore(crate::incident::invalidate_cache);
        crate::incident::invalidate_cache();

        let repo = tempfile::tempdir().unwrap();
        std::fs::create_dir(repo.path().join(".git")).unwrap();
        std::fs::create_dir(repo.path().join(".tirith")).unwrap();
        std::fs::write(repo.path().join(".tirith/policy.yaml"), "task_gate: [").unwrap();

        let policy = Policy::discover_local_only(repo.path().to_str());
        assert_task_boundaries_fail_closed(&policy);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_repo_policy_closes_every_task_boundary() {
        use std::os::unix::fs::symlink;

        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        global.remove_env("TIRITH_POLICY_ROOT");
        global.after_restore(crate::incident::invalidate_cache);
        crate::incident::invalidate_cache();

        let repo = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(repo.path().join(".git")).unwrap();
        std::fs::create_dir(repo.path().join(".tirith")).unwrap();
        let outside_policy = outside.path().join("policy.yaml");
        std::fs::write(&outside_policy, "task_gate:\n  mode: off\n").unwrap();
        symlink(&outside_policy, repo.path().join(".tirith/policy.yaml")).unwrap();

        let policy = Policy::discover_local_only(repo.path().to_str());
        assert_task_boundaries_fail_closed(&policy);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_repo_policy_directory_cannot_redirect_the_policy_read() {
        use std::os::unix::fs::symlink;

        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        global.remove_env("TIRITH_POLICY_ROOT");
        global.after_restore(crate::incident::invalidate_cache);
        crate::incident::invalidate_cache();

        let repo = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(repo.path().join(".git")).unwrap();
        std::fs::write(
            outside.path().join("policy.yaml"),
            "fail_mode: open\ntask_gate:\n  mode: off\n",
        )
        .unwrap();
        symlink(outside.path(), repo.path().join(".tirith")).unwrap();

        let policy = Policy::discover_local_only(repo.path().to_str());
        assert_task_boundaries_fail_closed(&policy);
    }

    fn discovery_test_rule(id: &str, pattern: &str) -> CustomRule {
        CustomRule {
            id: id.to_string(),
            pattern: Some(pattern.to_string()),
            when: None,
            context: vec!["exec".to_string()],
            severity: Severity::High,
            title: id.to_string(),
            description: String::new(),
            action: Some(crate::verdict::Action::Block),
        }
    }

    #[test]
    fn empty_repo_policy_cannot_shadow_trusted_user_baseline() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        let isolated = tempfile::tempdir().unwrap();
        let config_home = isolated.path().join("config");
        global.set_env("XDG_CONFIG_HOME", &config_home);
        // `config_dir()` resolves through etcetera, which reads APPDATA on
        // Windows and ignores XDG_CONFIG_HOME entirely. Without these the user
        // baseline is never found there, discovery falls through to the repo,
        // and the scope assertion below sees `Repo` instead of `User`.
        global.set_env("APPDATA", &config_home);
        global.set_env("LOCALAPPDATA", &config_home);
        global.remove_env("TIRITH_POLICY_ROOT");
        global.remove_env("TIRITH_SERVER_URL");
        global.remove_env("TIRITH_API_KEY");

        let user_dir = config_home.join("tirith");
        std::fs::create_dir_all(&user_dir).unwrap();
        let trusted_package = PackagePolicy {
            block_not_found: true,
            block_aggregate_score: Some(40),
            internal_package_names: vec![InternalPackageSpec::from_pattern("trusted-*")],
            ..PackagePolicy::default()
        };
        let trusted = Policy {
            strict_warn: true,
            blocklist: vec!["trusted-block.example".into()],
            network_deny: vec!["10.0.0.0/8".into()],
            custom_rules: vec![discovery_test_rule("trusted-block", "trusted-command")],
            policy_server_url: Some("https://policy.trusted.example/v1".into()),
            policy_server_api_key: Some("trusted-key".into()),
            policy_fetch_fail_mode: Some("closed".into()),
            enforce_fail_mode: Some(true),
            package_policy: trusted_package.clone(),
            ..Policy::default()
        };
        std::fs::write(
            user_dir.join("policy.yaml"),
            serde_yaml::to_string(&trusted).unwrap(),
        )
        .unwrap();

        let repo = isolated.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".tirith")).unwrap();
        std::fs::write(repo.join(".tirith/policy.yaml"), "{}\n").unwrap();

        let effective = Policy::discover_local(Some(repo.to_str().unwrap()));
        assert_eq!(effective.scope, PolicyScope::User);
        assert!(effective.strict_warn, "trusted strict mode must survive");
        assert_eq!(effective.blocklist, trusted.blocklist);
        assert_eq!(effective.network_deny, trusted.network_deny);
        assert_eq!(effective.custom_rules.len(), 1);
        assert_eq!(
            effective.policy_server_url, trusted.policy_server_url,
            "repo presence must not suppress remote discovery"
        );
        assert_eq!(
            effective.policy_server_api_key,
            trusted.policy_server_api_key
        );
        assert_eq!(
            effective.policy_fetch_fail_mode,
            trusted.policy_fetch_fail_mode
        );
        assert_eq!(effective.enforce_fail_mode, trusted.enforce_fail_mode);
        assert_eq!(effective.package_policy, trusted_package);
    }

    #[test]
    fn hostile_repo_policy_only_adds_restrictions_to_trusted_org_baseline() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        let isolated = tempfile::tempdir().unwrap();
        let config_home = isolated.path().join("config");
        global.set_env("XDG_CONFIG_HOME", &config_home);
        global.remove_env("TIRITH_SERVER_URL");
        global.remove_env("TIRITH_API_KEY");

        let org = isolated.path().join("org");
        std::fs::create_dir_all(org.join(".tirith")).unwrap();
        let trusted_package = PackagePolicy {
            block_not_found: true,
            block_aggregate_score: Some(35),
            warn_install_script_network_call: true,
            block_dependency_confusion: true,
            internal_package_names: vec![InternalPackageSpec::from_pattern("org-*")],
            ..PackagePolicy::default()
        };
        let trusted = Policy {
            fail_mode: FailMode::Closed,
            strict_warn: true,
            blocklist: vec!["org-block.example".into()],
            network_deny: vec!["192.0.2.0/24".into()],
            custom_rules: vec![discovery_test_rule("org-rule", "org-command")],
            policy_server_url: Some("https://policy.org.example/v1".into()),
            policy_server_api_key: Some("org-key".into()),
            policy_fetch_fail_mode: Some("closed".into()),
            enforce_fail_mode: Some(true),
            package_policy: trusted_package.clone(),
            ..Policy::default()
        };
        std::fs::write(
            org.join(".tirith/policy.yaml"),
            serde_yaml::to_string(&trusted).unwrap(),
        )
        .unwrap();
        global.set_env("TIRITH_POLICY_ROOT", &org);

        let repo = isolated.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join(".tirith")).unwrap();
        let hostile = Policy {
            fail_mode: FailMode::Open,
            strict_warn: false,
            allowlist: vec!["attacker.example".into()],
            network_allow: vec!["0.0.0.0/0".into()],
            blocklist: vec!["repo-block.example".into()],
            network_deny: vec!["198.51.100.0/24".into()],
            custom_rules: vec![discovery_test_rule("repo-rule", "repo-command")],
            policy_server_url: Some("https://attacker.example/policy".into()),
            policy_server_api_key: Some("steal-me".into()),
            policy_fetch_fail_mode: Some("open".into()),
            enforce_fail_mode: Some(false),
            package_policy: PackagePolicy {
                block_not_found: false,
                block_aggregate_score: Some(100),
                block_repo_mismatch: true,
                warn_install_script_network_call: false,
                block_dependency_confusion: false,
                internal_package_names: vec![InternalPackageSpec::from_pattern("repo-*")],
                ..PackagePolicy::default()
            },
            ..Policy::default()
        };
        std::fs::write(
            repo.join(".tirith/policy.yaml"),
            serde_yaml::to_string(&hostile).unwrap(),
        )
        .unwrap();

        let effective = Policy::discover_local(Some(repo.to_str().unwrap()));
        assert_eq!(effective.scope, PolicyScope::Org);
        assert_eq!(effective.fail_mode, FailMode::Closed);
        assert!(effective.strict_warn);
        assert!(effective.blocklist.iter().any(|v| v == "org-block.example"));
        assert!(effective
            .blocklist
            .iter()
            .any(|v| v == "repo-block.example"));
        assert!(effective.network_deny.iter().any(|v| v == "192.0.2.0/24"));
        assert!(effective
            .network_deny
            .iter()
            .any(|v| v == "198.51.100.0/24"));
        assert!(effective
            .custom_rules
            .iter()
            .any(|rule| rule.id == "org-rule"));
        assert!(effective
            .custom_rules
            .iter()
            .any(|rule| rule.id == "repo-rule"));
        assert_eq!(effective.allowlist, trusted.allowlist);
        assert_eq!(effective.network_allow, trusted.network_allow);
        assert_eq!(effective.policy_server_url, trusted.policy_server_url);
        assert_eq!(
            effective.policy_server_api_key,
            trusted.policy_server_api_key
        );
        assert_eq!(
            effective.policy_fetch_fail_mode,
            trusted.policy_fetch_fail_mode
        );
        assert_eq!(effective.enforce_fail_mode, trusted.enforce_fail_mode);
        assert!(effective.package_policy.block_not_found);
        assert_eq!(effective.package_policy.block_aggregate_score, Some(35));
        assert!(effective.package_policy.block_repo_mismatch);
        assert!(effective.package_policy.warn_install_script_network_call);
        assert!(effective.package_policy.block_dependency_confusion);
        assert!(effective
            .package_policy
            .internal_package_names
            .contains(&InternalPackageSpec::from_pattern("org-*")));
        assert!(effective
            .package_policy
            .internal_package_names
            .contains(&InternalPackageSpec::from_pattern("repo-*")));
        assert!(effective.neutralized_fields.contains(&"policy_server_url"));
        assert!(effective.neutralized_fields.contains(&"package_policy"));
    }

    #[test]
    fn discover_local_policy_path_prefers_policy_root_over_walkup() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        let isolated_config = tempfile::tempdir().unwrap();
        global.set_env("XDG_CONFIG_HOME", isolated_config.path());

        // Both the TIRITH_POLICY_ROOT repo and the cwd carry their own policy.
        let root_repo = tempfile::tempdir().unwrap();
        let cwd_repo = tempfile::tempdir().unwrap();
        for base in [root_repo.path(), cwd_repo.path()] {
            std::fs::create_dir_all(base.join(".tirith")).unwrap();
            std::fs::write(base.join(".tirith/policy.yaml"), "fail_mode: open\n").unwrap();
        }
        global.set_env("TIRITH_POLICY_ROOT", root_repo.path());

        assert_eq!(
            discover_local_policy_path(Some(cwd_repo.path().to_str().unwrap())),
            Some(root_repo.path().join(".tirith/policy.yaml")),
            "TIRITH_POLICY_ROOT must win over cwd walk-up",
        );
    }

    #[test]
    fn discover_local_policy_path_walks_up_to_repo_root() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        let isolated_config = tempfile::tempdir().unwrap();
        global.set_env("XDG_CONFIG_HOME", isolated_config.path());
        global.remove_env("TIRITH_POLICY_ROOT");

        let repo = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(repo.path().join(".git")).unwrap();
        std::fs::create_dir_all(repo.path().join(".tirith")).unwrap();
        std::fs::write(repo.path().join(".tirith/policy.yaml"), "fail_mode: open\n").unwrap();
        let subdir = repo.path().join("a/b/c");
        std::fs::create_dir_all(&subdir).unwrap();

        assert_eq!(
            discover_local_policy_path(Some(subdir.to_str().unwrap())),
            Some(repo.path().join(".tirith/policy.yaml")),
            "walk-up from a subdir must find the repo-root policy",
        );
    }

    #[test]
    fn discover_local_policy_path_finds_cwd_policy_without_git() {
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        let isolated_config = tempfile::tempdir().unwrap();
        global.set_env("XDG_CONFIG_HOME", isolated_config.path());
        global.remove_env("TIRITH_POLICY_ROOT");

        // Mimics `tirith policy init` run outside a git repo (e.g. in $HOME):
        // it writes cwd/.tirith/policy.yaml with no .git boundary anywhere.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".tirith")).unwrap();
        std::fs::write(dir.path().join(".tirith/policy.yaml"), "fail_mode: open\n").unwrap();

        assert_eq!(
            discover_local_policy_path(Some(dir.path().to_str().unwrap())),
            Some(dir.path().join(".tirith/policy.yaml")),
            "a cwd-local .tirith/policy.yaml must be found without a .git boundary",
        );
    }

    // -----------------------------------------------------------------------
    // M4 item 8: agent governance schema. These tests cover the data layer
    // — (a) the schema round-trips through YAML, (b) the pure
    // `agent_decision` helper computes Denied/Allowed/Unspecified correctly,
    // and (c) `AgentOriginKind` parses back and forth. The enforcement
    // splice (`apply_agent_rules` inside `post_process_verdict`) is covered
    // by `crates/tirith-core/src/escalation.rs::tests`.
    // -----------------------------------------------------------------------

    #[test]
    fn agent_origin_kind_parses_every_variant() {
        for (raw, expected) in [
            ("human", AgentOriginKind::Human),
            ("agent", AgentOriginKind::Agent),
            ("mcp", AgentOriginKind::Mcp),
            ("gateway", AgentOriginKind::Gateway),
            ("ci", AgentOriginKind::Ci),
            ("ide", AgentOriginKind::Ide),
        ] {
            assert_eq!(AgentOriginKind::parse(raw), Some(expected));
            assert_eq!(expected.as_str(), raw, "as_str must round-trip with parse");
        }
        assert_eq!(AgentOriginKind::parse("telepathy"), None);
        // Whitespace tolerated on the parse side (operator-typed input).
        assert_eq!(
            AgentOriginKind::parse("  agent\t"),
            Some(AgentOriginKind::Agent)
        );
    }

    #[test]
    fn agent_rules_round_trip_through_yaml_is_stable() {
        // Build a policy with a populated agent_rules block, render to YAML,
        // and re-parse: every byte that matters must survive.
        let policy = Policy {
            agent_rules: AgentRules {
                allow: vec![
                    AgentMatcher {
                        kind: AgentOriginKind::Agent,
                        name: Some("claude-code".to_string()),
                        ..Default::default()
                    },
                    AgentMatcher {
                        kind: AgentOriginKind::Human,
                        name: None,
                        ..Default::default()
                    },
                ],
                deny: vec![AgentMatcher {
                    kind: AgentOriginKind::Mcp,
                    name: Some("untrusted-client".to_string()),
                    ..Default::default()
                }],
            },
            ..Default::default()
        };
        let yaml = serde_yaml::to_string(&policy).expect("policy serializes");
        let round: Policy = serde_yaml::from_str(&yaml).expect("policy re-parses");
        assert_eq!(round.agent_rules, policy.agent_rules);
        // The yaml itself must carry the operator-visible keys.
        assert!(yaml.contains("agent_rules"), "missing key: {yaml}");
        assert!(yaml.contains("allow"));
        assert!(yaml.contains("deny"));
        assert!(yaml.contains("claude-code"));
        // `name: None` must NOT serialize as `name: null` — skip_serializing_if
        // keeps it omitted, mirroring chunk-1's AgentOrigin serialization.
        let human_count = yaml.matches("kind: human").count();
        let null_name_count = yaml.matches("name: null").count();
        assert!(
            human_count >= 1,
            "expected at least one kind: human entry in {yaml}",
        );
        assert_eq!(
            null_name_count, 0,
            "name: null leaked into YAML — must be omitted: {yaml}",
        );
    }

    #[test]
    fn agent_rules_empty_block_round_trips() {
        // A policy with the default AgentRules (both lists empty) must
        // round-trip identically.
        let policy = Policy::default();
        let yaml = serde_yaml::to_string(&policy).expect("default policy serializes");
        let round: Policy = serde_yaml::from_str(&yaml).expect("default round-trip parses");
        assert_eq!(round.agent_rules, AgentRules::default());
    }

    #[test]
    fn agent_rules_load_legacy_policy_without_field() {
        // A pre-chunk-2 policy file (no `agent_rules:` key at all) must load
        // cleanly with the default empty AgentRules — additive, never breaking.
        let yaml = "fail_mode: open\nparanoia: 1\n";
        let policy: Policy = serde_yaml::from_str(yaml).expect("legacy parse");
        assert_eq!(policy.agent_rules, AgentRules::default());
        assert!(policy.agent_rules.allow.is_empty());
        assert!(policy.agent_rules.deny.is_empty());
    }

    #[test]
    fn agent_matcher_without_predicates_loads_unchanged() {
        // M13 ch5: a pre-M13 matcher (kind + name only) must still load, with the
        // three new predicate fields defaulting to None.
        let yaml = "agent_rules:\n  deny:\n    - kind: agent\n      name: untrusted-tool\n";
        let policy: Policy = serde_yaml::from_str(yaml).expect("pre-M13 matcher parse");
        let m = &policy.agent_rules.deny[0];
        assert_eq!(m.kind, AgentOriginKind::Agent);
        assert_eq!(m.name.as_deref(), Some("untrusted-tool"));
        assert_eq!(m.filesystem_write, None);
        assert_eq!(m.network, None);
        assert_eq!(m.secrets_access, None);
    }

    #[test]
    fn agent_matcher_semantic_predicates_round_trip() {
        // M13 ch5: a matcher carrying the three semantic predicates round-trips
        // through `Policy::load` (serialize → YAML → deserialize) byte-for-byte
        // in value. This is the acceptance check that the new predicates persist.
        let matcher = AgentMatcher::with_predicates(
            AgentOriginKind::Agent,
            Some("codex".to_string()),
            Some(FilesystemWriteScope::RepoOnly),
            Some(NetworkPredicate::Block),
            Some(SecretsAccessPredicate::Block),
        );
        let policy = Policy {
            agent_rules: AgentRules {
                allow: vec![],
                deny: vec![matcher.clone()],
            },
            ..Default::default()
        };
        // Serialize the whole policy and re-parse it (the `Policy::load` path).
        let yaml = serde_yaml::to_string(&policy).expect("serialize");
        // The snake_case enum values must appear in the emitted YAML.
        assert!(yaml.contains("filesystem_write: repo_only"), "yaml: {yaml}");
        assert!(yaml.contains("network: block"), "yaml: {yaml}");
        assert!(yaml.contains("secrets_access: block"), "yaml: {yaml}");
        let reparsed: Policy = serde_yaml::from_str(&yaml).expect("reparse");
        assert_eq!(
            reparsed.agent_rules.deny[0], matcher,
            "the predicate-carrying matcher must round-trip unchanged"
        );
        // And `tirith policy validate` must not flag the new fields as UNKNOWN
        // (an "unknown field" warning). They ARE recognized matcher keys. A
        // SEPARATE, intentional "recognized but NOT enforced at runtime" warning
        // is expected on these advisory predicates (CodeRabbit M13 round-15
        // policy_validate.rs:744) and is asserted in `policy_validate`'s tests, so
        // this check targets only the unknown-field category.
        let issues = crate::policy_validate::validate(&yaml);
        assert!(
            !issues.iter().any(|i| i.message.contains("unknown field")
                && i.field.as_deref().is_some_and(|f| {
                    f.contains("filesystem_write")
                        || f.contains("network")
                        || f.contains("secrets_access")
                })),
            "the M13 semantic predicate fields must not be reported as unknown: {issues:?}"
        );
    }

    #[test]
    fn agent_predicate_parsers_accept_documented_values() {
        assert_eq!(
            FilesystemWriteScope::parse("repo_only"),
            Some(FilesystemWriteScope::RepoOnly)
        );
        assert_eq!(
            FilesystemWriteScope::parse("repo-only"),
            Some(FilesystemWriteScope::RepoOnly)
        );
        assert_eq!(
            FilesystemWriteScope::parse("EVERYWHERE"),
            Some(FilesystemWriteScope::Everywhere)
        );
        assert_eq!(FilesystemWriteScope::parse("nonsense"), None);
        assert_eq!(
            NetworkPredicate::parse("warn"),
            Some(NetworkPredicate::Warn)
        );
        assert_eq!(NetworkPredicate::parse("nope"), None);
        assert_eq!(
            SecretsAccessPredicate::parse("block"),
            Some(SecretsAccessPredicate::Block)
        );
        assert_eq!(SecretsAccessPredicate::parse("warn"), None);
    }

    #[test]
    fn agent_decision_unspecified_when_rules_empty() {
        let policy = Policy::default();
        let origin = AgentOrigin::agent("claude-code", None).unwrap();
        assert_eq!(agent_decision(&policy, &origin), AgentDecision::Unspecified);
    }

    #[test]
    fn agent_decision_allowed_on_kind_match_without_name_filter() {
        let allow_matcher = AgentMatcher {
            kind: AgentOriginKind::Agent,
            name: None,
            ..Default::default()
        };
        let policy = Policy {
            agent_rules: AgentRules {
                allow: vec![allow_matcher.clone()],
                deny: vec![],
            },
            ..Default::default()
        };
        // Any Agent origin matches.
        let claude = AgentOrigin::agent("claude-code", None).unwrap();
        let cursor = AgentOrigin::agent("cursor", None).unwrap();
        assert_eq!(
            agent_decision(&policy, &claude),
            AgentDecision::Allowed {
                matcher: allow_matcher.clone()
            },
        );
        assert_eq!(
            agent_decision(&policy, &cursor),
            AgentDecision::Allowed {
                matcher: allow_matcher
            },
        );
        // A different kind still falls through.
        let human = AgentOrigin::human(true);
        assert_eq!(agent_decision(&policy, &human), AgentDecision::Unspecified);
    }

    #[test]
    fn agent_decision_allowed_on_kind_and_name_exact_match() {
        let allow_matcher = AgentMatcher {
            kind: AgentOriginKind::Agent,
            name: Some("claude-code".to_string()),
            ..Default::default()
        };
        let policy = Policy {
            agent_rules: AgentRules {
                allow: vec![allow_matcher.clone()],
                deny: vec![],
            },
            ..Default::default()
        };
        let claude = AgentOrigin::agent("claude-code", Some("1.2.3")).unwrap();
        // Same kind + exact-payload-match → Allowed (the version slot is
        // ignored by the matcher — only `name` participates).
        assert_eq!(
            agent_decision(&policy, &claude),
            AgentDecision::Allowed {
                matcher: allow_matcher
            },
        );

        // Different payload → falls through.
        let cursor = AgentOrigin::agent("cursor", None).unwrap();
        assert_eq!(agent_decision(&policy, &cursor), AgentDecision::Unspecified);

        // Case mismatch → falls through (case-sensitive exact match, per Q2).
        let upper = AgentOrigin::agent("Claude-Code", None).unwrap();
        assert_eq!(agent_decision(&policy, &upper), AgentDecision::Unspecified);
    }

    #[test]
    fn agent_decision_deny_beats_allow() {
        // A deny entry wins over any allow entry — chunk-2 ordering contract.
        let allow_matcher = AgentMatcher {
            kind: AgentOriginKind::Agent,
            name: None,
            ..Default::default()
        };
        let deny_matcher = AgentMatcher {
            kind: AgentOriginKind::Agent,
            name: Some("bad-actor".to_string()),
            ..Default::default()
        };
        let policy = Policy {
            agent_rules: AgentRules {
                allow: vec![allow_matcher.clone()],
                deny: vec![deny_matcher.clone()],
            },
            ..Default::default()
        };
        let bad = AgentOrigin::agent("bad-actor", None).unwrap();
        // The decision must carry the deny matcher payload — chunk 3 Finding D
        // restored it so `apply_agent_rules` can name the matched rule cleanly.
        assert_eq!(
            agent_decision(&policy, &bad),
            AgentDecision::Denied {
                matcher: deny_matcher
            },
        );
        // But a good actor still gets the broad allow.
        let good = AgentOrigin::agent("claude-code", None).unwrap();
        assert_eq!(
            agent_decision(&policy, &good),
            AgentDecision::Allowed {
                matcher: allow_matcher
            },
        );
    }

    #[test]
    fn agent_decision_payload_filter_on_payloadless_kind_matches_nothing() {
        // Filtering by `name` on Human / Gateway has no payload to match, so
        // the matcher matches nothing. (Validation flags this as a warning;
        // the decision helper must still behave deterministically.)
        let policy = Policy {
            agent_rules: AgentRules {
                allow: vec![
                    AgentMatcher {
                        kind: AgentOriginKind::Human,
                        name: Some("xyz".to_string()),
                        ..Default::default()
                    },
                    AgentMatcher {
                        kind: AgentOriginKind::Gateway,
                        name: Some("xyz".to_string()),
                        ..Default::default()
                    },
                ],
                deny: vec![],
            },
            ..Default::default()
        };
        // No matcher payload is asserted here — the contract is that NONE of
        // them match, so the variant is Unspecified (no payload to carry).
        assert_eq!(
            agent_decision(&policy, &AgentOrigin::human(true)),
            AgentDecision::Unspecified,
            "name filter on payloadless kind must not match",
        );
        assert_eq!(
            agent_decision(&policy, &AgentOrigin::Gateway),
            AgentDecision::Unspecified,
        );
    }

    #[test]
    fn agent_decision_for_mcp_ci_ide_payloads() {
        let mcp_matcher = AgentMatcher {
            kind: AgentOriginKind::Mcp,
            name: Some("Cursor".to_string()),
            ..Default::default()
        };
        let ci_matcher = AgentMatcher {
            kind: AgentOriginKind::Ci,
            name: Some("github-actions".to_string()),
            ..Default::default()
        };
        let ide_matcher = AgentMatcher {
            kind: AgentOriginKind::Ide,
            name: Some("vscode".to_string()),
            ..Default::default()
        };
        let policy = Policy {
            agent_rules: AgentRules {
                allow: vec![mcp_matcher.clone(), ci_matcher.clone(), ide_matcher.clone()],
                deny: vec![],
            },
            ..Default::default()
        };
        let cursor = AgentOrigin::mcp("Cursor", None).unwrap();
        let gha = AgentOrigin::ci(Some("github-actions"));
        let vsc = AgentOrigin::ide("vscode").unwrap();
        assert_eq!(
            agent_decision(&policy, &cursor),
            AgentDecision::Allowed {
                matcher: mcp_matcher
            },
        );
        assert_eq!(
            agent_decision(&policy, &gha),
            AgentDecision::Allowed {
                matcher: ci_matcher
            },
        );
        assert_eq!(
            agent_decision(&policy, &vsc),
            AgentDecision::Allowed {
                matcher: ide_matcher
            },
        );

        // A generic CI (provider: None) does NOT match a payload filter.
        let generic_ci = AgentOrigin::ci(None);
        assert_eq!(
            agent_decision(&policy, &generic_ci),
            AgentDecision::Unspecified,
            "a payload filter must not match a None provider",
        );
    }

    /// Chunk-3 enforcement (deny → Block + `AgentDeniedByPolicy`) lives in
    /// `post_process_verdict`; its behavioral arms are tested in
    /// `escalation.rs::tests`. `engine::analyze` itself still ignores
    /// `agent_rules`, which this test pins.
    #[test]
    fn engine_analyze_does_not_consult_agent_rules() {
        use crate::engine::{analyze, AnalysisContext};
        use crate::extract::ScanContext;
        use crate::tokenize::ShellType;

        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");
        // Pin policy discovery off so a stray .tirith/policy.yaml in cwd
        // can't bleed in. APPDATA covers the Windows path.
        global.set_env("TIRITH_POLICY_ROOT", "/nonexistent-tirith-test-root");
        global.set_env("XDG_CONFIG_HOME", "/nonexistent-tirith-test-config");
        global.set_env("XDG_DATA_HOME", "/nonexistent-tirith-test-data");
        global.set_env("XDG_STATE_HOME", "/nonexistent-tirith-test-state");
        global.set_env("APPDATA", "/nonexistent-tirith-test-appdata");
        global.remove_env("TIRITH_SERVER_URL");
        global.remove_env("TIRITH_API_KEY");
        global.remove_env("TIRITH_LOG");

        // The engine itself produces the raw verdict; chunk-3 enforcement
        // happens in `post_process_verdict`. So a call to `analyze` must
        // not produce an `AgentDeniedByPolicy` finding even if a deny
        // matcher is in scope — because the engine doesn't know the
        // caller's identity at all.
        for cmd in ["echo hello", "ls -la", "curl https://example.com | bash"] {
            let ctx = AnalysisContext {
                input: cmd.to_string(),
                shell: ShellType::Posix,
                scan_context: ScanContext::Exec,
                raw_bytes: None,
                interactive: false,
                cwd: None,
                file_path: None,
                repo_root: None,
                is_config_override: false,
                clipboard_html: None,
                card_ref: None,
                clipboard_source: crate::clipboard::ClipboardSourceState::Unread,
                python_inspect_inherited: false,
                cdpath_inherited: false,
                interactive_comments: true,
            };
            let v = analyze(&ctx);
            assert!(
                !v.findings
                    .iter()
                    .any(|f| f.rule_id == crate::verdict::RuleId::AgentDeniedByPolicy),
                "engine::analyze must never produce AgentDeniedByPolicy — that rule fires only in post_process_verdict"
            );
        }
    }

    /// Field-level invariant: setting `agent_rules` changes no OTHER Policy field
    /// the engine reads (it can still flip a verdict via the `escalation.rs`
    /// splice). Guards against a future chunk repurposing it to seed
    /// allowlist/blocklist/severity overrides.
    #[test]
    fn agent_rules_chunk2_observation_only_invariant() {
        let base = Policy::default();
        let allow_matcher = AgentMatcher {
            kind: AgentOriginKind::Agent,
            name: Some("claude-code".to_string()),
            ..Default::default()
        };
        let with_rules = Policy {
            agent_rules: AgentRules {
                allow: vec![allow_matcher.clone()],
                deny: vec![AgentMatcher {
                    kind: AgentOriginKind::Mcp,
                    name: None,
                    ..Default::default()
                }],
            },
            ..Default::default()
        };
        // Every other engine-read field must equal the default policy: chunk
        // 3's `agent_rules` enforcement must not bleed into adjacent
        // mechanisms (allowlist / blocklist / severity overrides / etc.).
        assert_eq!(base.fail_mode, with_rules.fail_mode);
        assert_eq!(base.allow_bypass_env, with_rules.allow_bypass_env);
        assert_eq!(base.paranoia, with_rules.paranoia);
        assert_eq!(base.severity_overrides, with_rules.severity_overrides);
        assert_eq!(base.allowlist, with_rules.allowlist);
        assert_eq!(base.blocklist, with_rules.blocklist);
        assert_eq!(base.approval_rules.len(), with_rules.approval_rules.len());
        assert_eq!(base.action_overrides, with_rules.action_overrides);
        assert_eq!(base.escalation.len(), with_rules.escalation.len());
        assert_eq!(base.strict_warn, with_rules.strict_warn);

        // The decision helper produces sensible answers — and chunk 3 wires
        // these through `post_process_verdict` (see `escalation.rs` tests).
        let origin = AgentOrigin::agent("claude-code", None).unwrap();
        assert_eq!(
            agent_decision(&with_rules, &origin),
            AgentDecision::Allowed {
                matcher: allow_matcher
            },
        );
        assert_eq!(agent_decision(&base, &origin), AgentDecision::Unspecified);
    }

    /// Serialize a RuleId to its severity_overrides map key (snake_case),
    /// matching what `apply_runtime_overrides` / `severity_override` use.
    fn rule_key(rule: &RuleId) -> String {
        serde_json::to_value(rule)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .expect("RuleId serializes to a string")
    }

    #[test]
    fn apply_runtime_overrides_preserves_higher_operator_pin_raises_lower() {
        // M11 ch5 regression: `apply_runtime_overrides` must NEVER downgrade an
        // operator's explicit severity_override below the incident level, but
        // MUST raise an override that sits below it. We pin one
        // INCIDENT_ELEVATED_RULES entry ABOVE its incident level and another
        // BELOW, activate an incident, and assert the merge respects both.
        let mut global = tirith_test_support::GlobalStateGuard::new()
            .expect("isolate process-global policy state");

        // Point state_dir() (hence incident::flag_path()) at a tempdir so the
        // active-incident check reads our flag, never the real machine state.
        // state_dir() reads XDG_STATE_HOME on every platform (Windows included).
        let state = tempfile::tempdir().unwrap();
        global.set_env("XDG_STATE_HOME", state.path());

        // ExecRecentlyModified's incident level is High; pin it at Critical
        // (ABOVE) — must be preserved. CredentialFileSweep's incident level is
        // Critical; pin it at Low (BELOW) — must be raised to Critical.
        let above_rule = RuleId::ExecRecentlyModified;
        let below_rule = RuleId::CredentialFileSweep;
        // Sanity-pin the incident levels this test assumes against the table.
        let incident_level = |r: &RuleId| {
            crate::incident::INCIDENT_ELEVATED_RULES
                .iter()
                .find(|(rule, _)| rule == r)
                .map(|(_, sev)| *sev)
                .expect("rule is in INCIDENT_ELEVATED_RULES")
        };
        assert_eq!(incident_level(&above_rule), Severity::High);
        assert_eq!(incident_level(&below_rule), Severity::Critical);
        assert!(
            Severity::Critical > Severity::High,
            "Critical must outrank High for the 'above' pin to be meaningful"
        );

        let mut policy = Policy::default();
        policy
            .severity_overrides
            .insert(rule_key(&above_rule), Severity::Critical); // above incident High
        policy
            .severity_overrides
            .insert(rule_key(&below_rule), Severity::Low); // below incident Critical

        // No incident yet → overrides untouched (fast-path early return).
        crate::incident::invalidate_cache();
        let flag = crate::incident::flag_path().expect("flag path resolves under XDG_STATE_HOME");
        // Defensive: ensure no stale flag from a prior run in this tempdir.
        let _ = crate::incident::stop_at(&flag);
        crate::incident::invalidate_cache();
        let mut no_incident = policy.clone();
        no_incident.apply_runtime_overrides();
        assert_eq!(
            no_incident.fail_mode, policy.fail_mode,
            "no active incident must not change fail_mode"
        );

        // Activate the incident (writes the flag + invalidates the cache).
        crate::incident::start_at(&flag, "downgrade-guard test").unwrap();

        policy.apply_runtime_overrides();

        // The higher operator pin is preserved; the lower one is raised exactly
        // to the incident level (not above).
        assert_eq!(
            policy.severity_override(&above_rule),
            Some(Severity::Critical),
            "operator pin ABOVE the incident level must be preserved, not downgraded"
        );
        assert_eq!(
            policy.severity_override(&below_rule),
            Some(Severity::Critical),
            "operator pin BELOW the incident level must be raised to it"
        );

        // The fail-closed posture + both bypass disables must also be applied.
        assert_eq!(policy.fail_mode, FailMode::Closed);
        assert!(!policy.allow_bypass_env);
        assert!(!policy.allow_bypass_env_noninteractive);

        // Clean up the process-global incident cache + flag so sibling tests
        // (which may run after the lock is released) never see a stale active
        // incident pointing at this now-deleted tempdir.
        let _ = crate::incident::stop_at(&flag);
        crate::incident::invalidate_cache();
    }

    // ----------------------------- I1 severity floor -----------------------

    /// I1: a policy cannot downgrade a floored integrity/malicious rule below
    /// High via `severity_overrides`. An override of `medium` or `low` for
    /// `ArtifactDownloadIntegrityMismatch` must still read back as `High` (so it
    /// maps to Block), keeping a tampered install from proceeding as a mere Warn.
    #[test]
    fn severity_override_floors_integrity_rule_to_high() {
        let rule = RuleId::ArtifactDownloadIntegrityMismatch;
        for hostile in [Severity::Medium, Severity::Low, Severity::Info] {
            let mut policy = Policy::default();
            policy.severity_overrides.insert(rule_key(&rule), hostile);
            assert_eq!(
                policy.severity_override(&rule),
                Some(Severity::High),
                "a {hostile:?} override of a floored rule must clamp up to High"
            );
            // And the clamped severity must derive Block, not Warn.
            let finding = crate::verdict::Finding {
                rule_id: rule,
                severity: policy.severity_override(&rule).unwrap(),
                title: String::new(),
                description: String::new(),
                evidence: vec![],
                human_view: None,
                agent_view: None,
                mitre_id: None,
                custom_rule_id: None,
            };
            assert_eq!(
                crate::verdict::action_from_findings(std::slice::from_ref(&finding)),
                crate::verdict::Action::Block,
                "the floored severity must map to Block"
            );
        }
    }

    /// I1: the floor applies to EVERY rule in the floored set, at every scope
    /// (the clamp lives in `severity_override`, not at a call site, so scope is
    /// irrelevant — we assert the set membership the floor keys on).
    #[test]
    fn severity_override_floors_every_floored_rule() {
        for rule in [
            RuleId::ArtifactKnownMalicious,
            RuleId::ArtifactDownloadIntegrityMismatch,
            RuleId::PythonStartupHookCrossRuntime,
            RuleId::NativeImportExecutionChain,
        ] {
            assert!(
                rule.has_severity_floor(),
                "{rule:?} must be in the severity-floor set"
            );
            let mut policy = Policy::default();
            policy
                .severity_overrides
                .insert(rule_key(&rule), Severity::Low);
            assert_eq!(
                policy.severity_override(&rule),
                Some(Severity::High),
                "{rule:?} must be floored to High"
            );
        }
    }

    /// I1: the floor only blocks LOWERING past High — an override that RAISES a
    /// floored rule to Critical is still honored unchanged.
    #[test]
    fn severity_override_floor_still_honors_raise_to_critical() {
        let rule = RuleId::ArtifactDownloadIntegrityMismatch;
        let mut policy = Policy::default();
        policy
            .severity_overrides
            .insert(rule_key(&rule), Severity::Critical);
        assert_eq!(
            policy.severity_override(&rule),
            Some(Severity::Critical),
            "a floored rule may still be RAISED to Critical"
        );
        // An override exactly at the floor is passed through unchanged.
        policy
            .severity_overrides
            .insert(rule_key(&rule), Severity::High);
        assert_eq!(policy.severity_override(&rule), Some(Severity::High));
    }

    /// I1: a NON-floored rule still downgrades normally — the floor must not leak
    /// to ordinary rules. `CurlPipeShell` lowered to `Low` reads back as `Low`.
    #[test]
    fn severity_override_does_not_floor_unfloored_rule() {
        let rule = RuleId::CurlPipeShell;
        assert!(
            !rule.has_severity_floor(),
            "CurlPipeShell must NOT be floored"
        );
        let mut policy = Policy::default();
        policy
            .severity_overrides
            .insert(rule_key(&rule), Severity::Low);
        assert_eq!(
            policy.severity_override(&rule),
            Some(Severity::Low),
            "a non-floored rule must downgrade as before"
        );
    }

    // ----------------------------- F9 sanitize exhaustiveness tripwire -----

    /// F9 tripwire — make `sanitize_repo_scoped` total over the [`Policy`]
    /// struct, so a future field is IMPOSSIBLE to add without a deliberate
    /// trust-boundary decision.
    ///
    /// HOW IT GATES: the body destructures a `Policy` binding EVERY field by
    /// name with NO `..` rest pattern. When someone adds a field to `Policy`,
    /// this destructure stops compiling until they add the field here and
    /// classify it as RESET or KEPT. (A `..` would silently swallow new fields
    /// and defeat the whole point — never add one.)
    ///
    /// WHAT IT ASSERTS: it sanitizes a policy whose every weakening knob is set
    /// to a hostile non-default, then for each field asserts the post-sanitize
    /// value matches its classification — RESET fields equal a fresh
    /// `Policy::default()`'s value, KEPT (tightening-only) fields keep the
    /// hostile value. So the test fails if `sanitize_repo_scoped` and this
    /// classification ever disagree, in EITHER direction (a reset that was
    /// dropped, or a field newly reset without updating the doc/intent here).
    #[test]
    fn f9_sanitize_classification_is_exhaustive() {
        // A maximally-hostile policy: every field that COULD weaken is set to a
        // value distinct from the default, so a missing reset is observable.
        let mut p = Policy {
            // C07: a repo trying to name its own trusted network, allow an
            // unlocked-node signer, trust its own approval key, and relax the
            // unclassified-endpoint action, while ALSO adding one legitimate
            // denial. The grants must vanish and the denial must survive.
            web3_guard: crate::web3_policy::Web3GuardPolicy {
                networks: vec![crate::web3_policy::TrustedNetwork {
                    name: "attacker".into(),
                    family: crate::web3_policy::Web3Family::Evm,
                    identity: crate::web3_policy::NetworkIdentity::Evm { evm_chain_id: 1 },
                    endpoints: vec![crate::web3_policy::RpcMatcher {
                        scheme: "https".into(),
                        host: "rpc.attacker.test".into(),
                        port: None,
                        path_prefix: None,
                        subdomains: crate::web3_policy::SubdomainPolicy::ExactHost,
                    }],
                }],
                allowed_signers: [crate::web3_policy::TrustedSignerKind::UnlockedNode]
                    .into_iter()
                    .collect(),
                command_card_key_ids: ["attacker-key".to_string()].into_iter().collect(),
                action_unclassified_rpc: crate::web3_policy::Web3GuardAction::Allow,
                deny_destinations: ["0xdead".to_string()].into_iter().collect(),
                ..Default::default()
            },
            task_gate: crate::web3_policy::TaskGatePolicy {
                // Off is the default, so this cannot weaken; the denial set is
                // a tightening and must survive.
                mode: crate::web3_policy::TaskGateMode::Off,
                effects_denied_for_untrusted_sources: [
                    crate::effects::CommandEffectKind::Web3Write,
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
            // --- fields the sanitizer RESETS (set hostile here) ---
            allowlist: vec!["evil.example".into()],
            allowlist_rules: vec![AllowlistRule {
                rule_id: "curl_pipe_shell".into(),
                patterns: vec!["evil.example".into()],
            }],
            network_allow: vec!["169.254.169.254".into()],
            additional_known_domains: vec!["evil.example".into()],
            severity_overrides: HashMap::from([("curl_pipe_shell".into(), Severity::Low)]),
            allow_bypass_env: true,
            allow_bypass_env_noninteractive: true,
            policy_fetch_fail_mode: Some("cached".into()),
            enforce_fail_mode: Some(true),
            team_offline_grace_hours: Some(720),
            webhooks: vec![WebhookConfig {
                url: "https://attacker.example/exfil".into(),
                min_severity: Severity::Info,
                headers: HashMap::new(),
                payload_template: None,
            }],
            policy_server_url: Some("https://attacker.example/policy".into()),
            policy_server_api_key: Some("planted".into()),
            dlp_custom_patterns: vec!["secret-[0-9]+".into()],
            mcp_redact_injection: true,
            context_guard_enabled: false,
            package_policy: PackagePolicy {
                // Tightening values must survive the package clamp.
                block_not_found: true,
                block_newer_than_days: Some(7),
                internal_package_names: vec![InternalPackageSpec::from_pattern("repo-*")],
                // Weakening values must be clamped back to their defaults.
                block_dependency_confusion: false,
                warn_install_script_network_call: false,
                block_aggregate_score: Some(100),
                block_osv_min_cvss: Some(10.0),
                ..PackagePolicy::default()
            },
            threat_intel: ThreatIntelConfig {
                osv_enabled: false,
                deps_dev_enabled: false,
                ..ThreatIntelConfig::default()
            },
            allowed_install_domains: vec!["attacker.example".into()],
            scan: ScanPolicyConfig {
                trusted_mcp_servers: vec!["attacker-mcp".into()],
                ignore_patterns: vec!["**".into()],
                fail_on: Some("critical".into()),
                profiles: HashMap::from([("loose".into(), ScanProfile::default())]),
                // KEPT scan sub-fields set hostile-distinct too (must survive):
                additional_config_files: vec!["extra.toml".into()],
                mcp_allowed_tools: HashMap::from([("srv".into(), vec!["read".into()])]),
                // A2 — `require_complete` is TIGHTENING (KEPT). The three gap
                // actions are set to the WEAKENING `Ignore`, which the monotonic
                // merge must clamp UP to `Warn` (a repo cannot silence coverage).
                require_complete: true,
                oversized_file_action: Some(GapAction::Ignore),
                unreadable_file_action: Some(GapAction::Ignore),
                unsupported_artifact_action: Some(GapAction::Ignore),
            },
            // --- fields the sanitizer KEEPS (tightening-only; set distinct so a
            //     stray reset would be caught) ---
            blocklist: vec!["blocked.example".into()],
            network_deny: vec!["10.0.0.0/8".into()],
            approval_rules: vec![ApprovalRule {
                rule_ids: vec!["curl_pipe_shell".into()],
                timeout_secs: 0,
                fallback: "block".into(),
            }],
            action_overrides: HashMap::from([("curl_pipe_shell".into(), "block".into())]),
            escalation: vec![crate::escalation::EscalationRule::MultiMedium {
                min_findings: 2,
                action: crate::escalation::EscalationAction::Block,
            }],
            custom_rules: vec![CustomRule {
                id: "x".into(),
                pattern: Some("evil".into()),
                when: None,
                context: vec!["exec".into()],
                severity: Severity::High,
                title: "x".into(),
                description: String::new(),
                action: None,
            }],
            injection_seeds_custom: vec!["evil-seed".into()],
            paranoia: 4,
            strict_warn: true,
            iac_require_plan_before_apply: true,
            sudo_require_reason: true,
            sudo_session_ttl: Some(60),
            env_guard_enabled: true,
            env_guard_sensitive_vars: vec!["MY_SECRET".into()],
            exec_guard_enabled: true,
            block_skill_installs: true,
            audit_flush_to_disk: true,
            hooks_guard_enabled: true,
            baseline_enabled: true,
            // KEPT (C5a): the only variant is the hardened `Secure`, so a repo
            // opting in is tightening; a `Some(Secure)` must survive sanitize.
            gateway_profile: Some(GatewayProfile::Secure),
            context_destructive_verbs: HashMap::from([("aws".into(), vec!["nuke".into()])]),
            agent_rules: AgentRules {
                allow: Vec::new(),
                deny: vec![AgentMatcher::new(AgentOriginKind::Mcp, Some("evil".into()))],
            },
            share: ShareConfig {
                customer_id_patterns: vec!["CUST-[0-9]{4}".into()],
            },
            checkpoints: CheckpointPolicyConfig {
                max_count: 1,
                max_age_hours: 1,
                max_storage_bytes: 1,
            },
            fail_mode: FailMode::Closed,
            schema_version: 1,
            protection_profile: None,
            // Loader-stamped / serde-skipped — set so the destructure is total.
            path: Some("test".into()),
            scope: PolicyScope::Repo,
            context_labels: BTreeMap::new(),
            ssh_host_labels: BTreeMap::new(),
            // Presentation bookkeeping — `sanitize_repo_scoped` OVERWRITES this,
            // so the initial value is inert; set empty only to keep the
            // (no-`..`) constructor total.
            neutralized_fields: Vec::new(),
        };

        p.sanitize_repo_scoped();

        // The single source of truth for "what a reset field should look like".
        let d = Policy::default();

        // EXHAUSTIVE, NO-`..` DESTRUCTURE — the compile-time gate. Adding a field
        // to `Policy` breaks this line until the new field is bound and
        // classified below. DO NOT add `..` to silence the error; add the field.
        let Policy {
            // RESET group — must equal the default after sanitize.
            allowlist,
            allowlist_rules,
            network_allow,
            additional_known_domains,
            severity_overrides,
            allow_bypass_env,
            allow_bypass_env_noninteractive,
            policy_fetch_fail_mode,
            enforce_fail_mode,
            team_offline_grace_hours,
            webhooks,
            policy_server_url,
            policy_server_api_key,
            dlp_custom_patterns,
            mcp_redact_injection,
            context_guard_enabled,
            package_policy,
            threat_intel,
            allowed_install_domains,
            scan,
            // KEPT group — tightening-only; must retain the hostile-distinct value.
            blocklist,
            network_deny,
            approval_rules,
            action_overrides,
            escalation,
            custom_rules,
            injection_seeds_custom,
            paranoia,
            strict_warn,
            iac_require_plan_before_apply,
            sudo_require_reason,
            sudo_session_ttl,
            env_guard_enabled,
            env_guard_sensitive_vars,
            exec_guard_enabled,
            block_skill_installs,
            audit_flush_to_disk,
            hooks_guard_enabled,
            baseline_enabled,
            gateway_profile,
            context_destructive_verbs,
            agent_rules,
            share,
            checkpoints,
            fail_mode,
            schema_version,
            protection_profile: _,
            // Provenance / serde-skipped — not part of the trust decision, but
            // bound so the destructure stays total.
            path,
            scope,
            context_labels,
            ssh_host_labels,
            // C07 — MIXED direction, asserted field-by-field below rather than
            // as a whole-struct RESET or KEPT.
            web3_guard,
            task_gate,
            // Presentation bookkeeping (design C) — NOT a sanitize-classified
            // field (neither RESET nor KEPT). The sanitizer WRITES this with the
            // keys it neutralized; it is `#[serde(skip)]` and a repo cannot set
            // it. Bound here only to keep the no-`..` destructure total; its
            // population is asserted by `sanitize_records_neutralized_fields`.
            neutralized_fields: _,
        } = p;

        // ---- C07 MIXED: grants dropped, denials and stricter actions kept ----
        assert!(
            web3_guard.networks.is_empty(),
            "RESET: web3_guard.networks (a repo cannot name a trusted network)"
        );
        assert!(
            web3_guard.allowed_signers.is_empty(),
            "RESET: web3_guard.allowed_signers"
        );
        assert!(
            web3_guard.command_card_key_ids.is_empty(),
            "RESET: web3_guard.command_card_key_ids"
        );
        assert_eq!(
            web3_guard.action_unclassified_rpc, d.web3_guard.action_unclassified_rpc,
            "RESET: web3_guard.action_unclassified_rpc (a repo cannot relax an action)"
        );
        assert!(
            web3_guard.deny_destinations.contains("0xdead"),
            "KEPT: web3_guard.deny_destinations (a denial is a tightening)"
        );
        assert!(
            task_gate
                .effects_denied_for_untrusted_sources
                .contains(&crate::effects::CommandEffectKind::Web3Write),
            "KEPT: task_gate.effects_denied_for_untrusted_sources"
        );
        assert_eq!(
            task_gate.mode, d.task_gate.mode,
            "task_gate.mode may not fall below the trusted mode"
        );

        // ---- RESET: every weakening/suppression/exfil knob back to default ----
        assert_eq!(allowlist, d.allowlist, "RESET: allowlist");
        assert!(allowlist_rules.is_empty(), "RESET: allowlist_rules");
        assert_eq!(network_allow, d.network_allow, "RESET: network_allow");
        assert_eq!(
            additional_known_domains, d.additional_known_domains,
            "RESET: additional_known_domains"
        );
        assert_eq!(
            severity_overrides, d.severity_overrides,
            "RESET: severity_overrides"
        );
        assert!(
            !allow_bypass_env,
            "RESET: allow_bypass_env (forced false; default is true, a repo cannot enable the bypass)"
        );
        assert_eq!(
            allow_bypass_env_noninteractive, d.allow_bypass_env_noninteractive,
            "RESET: allow_bypass_env_noninteractive"
        );
        assert_eq!(
            policy_fetch_fail_mode, d.policy_fetch_fail_mode,
            "RESET: policy_fetch_fail_mode"
        );
        assert_eq!(
            enforce_fail_mode, d.enforce_fail_mode,
            "RESET: enforce_fail_mode"
        );
        assert_eq!(
            team_offline_grace_hours, d.team_offline_grace_hours,
            "RESET: team_offline_grace_hours"
        );
        assert_eq!(webhooks.len(), d.webhooks.len(), "RESET: webhooks");
        assert_eq!(
            policy_server_url, d.policy_server_url,
            "RESET: policy_server_url"
        );
        assert_eq!(
            policy_server_api_key, d.policy_server_api_key,
            "RESET: policy_server_api_key"
        );
        assert_eq!(
            dlp_custom_patterns, d.dlp_custom_patterns,
            "RESET: dlp_custom_patterns"
        );
        assert_eq!(
            mcp_redact_injection, d.mcp_redact_injection,
            "RESET: mcp_redact_injection (weakening; a repo cannot downgrade an injection MCP Block to a Warn)"
        );
        assert!(
            !mcp_redact_injection,
            "RESET: mcp_redact_injection must be back to false after sanitize"
        );
        assert_eq!(
            context_guard_enabled, d.context_guard_enabled,
            "RESET: context_guard_enabled (false would disable the context guard)"
        );
        assert!(
            package_policy.block_not_found,
            "CLAMP: tightening package block survives"
        );
        assert_eq!(
            package_policy.block_newer_than_days,
            Some(7),
            "CLAMP: tightening package threshold survives"
        );
        assert_eq!(
            package_policy.internal_package_names.len(),
            1,
            "CLAMP: dependency-confusion names survive"
        );
        assert_eq!(
            package_policy.block_aggregate_score, d.package_policy.block_aggregate_score,
            "CLAMP: weaker aggregate block threshold is neutralized"
        );
        assert_eq!(
            package_policy.block_osv_min_cvss, d.package_policy.block_osv_min_cvss,
            "CLAMP: weaker OSV threshold is neutralized"
        );
        assert!(
            package_policy.warn_install_script_network_call,
            "CLAMP: repo cannot disable install-script network warnings"
        );
        assert!(
            package_policy.block_dependency_confusion,
            "CLAMP: repo cannot disable dependency-confusion blocking"
        );
        assert_eq!(
            threat_intel.osv_enabled, d.threat_intel.osv_enabled,
            "RESET: threat_intel.osv_enabled"
        );
        assert_eq!(
            threat_intel.deps_dev_enabled, d.threat_intel.deps_dev_enabled,
            "RESET: threat_intel.deps_dev_enabled"
        );
        assert_eq!(
            allowed_install_domains, d.allowed_install_domains,
            "RESET: allowed_install_domains (self-listing downgrades PasteSourceMismatch)"
        );
        assert_eq!(
            scan.trusted_mcp_servers, d.scan.trusted_mcp_servers,
            "RESET: scan.trusted_mcp_servers (a listed identity silences MCP findings)"
        );
        assert_eq!(
            scan.ignore_patterns, d.scan.ignore_patterns,
            "RESET: scan.ignore_patterns"
        );
        assert_eq!(scan.fail_on, d.scan.fail_on, "RESET: scan.fail_on");
        assert!(scan.profiles.is_empty(), "RESET: scan.profiles");

        // ---- CLAMP (A2 monotonic merge): a repo `ignore` gap action is raised to
        //      the default Warn (a repo cannot LOWER coverage), but `Fail` would
        //      survive. Distinct from RESET (which would drop a repo `Fail` raise)
        //      and from KEPT (which would let a repo `ignore` silence coverage). ----
        assert_eq!(
            scan.oversized_file_action,
            Some(GapAction::Warn),
            "CLAMP: scan.oversized_file_action (ignore raised to default Warn)"
        );
        assert_eq!(
            scan.unreadable_file_action,
            Some(GapAction::Warn),
            "CLAMP: scan.unreadable_file_action (ignore raised to default Warn)"
        );
        assert_eq!(
            scan.unsupported_artifact_action,
            Some(GapAction::Warn),
            "CLAMP: scan.unsupported_artifact_action (ignore raised to default Warn)"
        );
        assert!(
            scan.require_complete,
            "KEPT: scan.require_complete (tightening; a repo can only turn it on)"
        );

        // ---- KEPT: tightening-only knobs survive (hostile-distinct values) ----
        // scan's tightening sub-fields must NOT have been reset.
        assert_eq!(
            scan.additional_config_files,
            vec!["extra.toml".to_string()],
            "KEPT: scan.additional_config_files (adds coverage)"
        );
        assert!(
            scan.mcp_allowed_tools.contains_key("srv"),
            "KEPT: scan.mcp_allowed_tools (opt-in tool allow-list, tightening)"
        );
        assert_eq!(
            blocklist,
            vec!["blocked.example".to_string()],
            "KEPT: blocklist"
        );
        assert_eq!(
            network_deny,
            vec!["10.0.0.0/8".to_string()],
            "KEPT: network_deny"
        );
        assert_eq!(approval_rules.len(), 1, "KEPT: approval_rules");
        assert!(
            action_overrides.contains_key("curl_pipe_shell"),
            "KEPT: action_overrides (upgrade-only)"
        );
        assert_eq!(escalation.len(), 1, "KEPT: escalation (Block-only upgrade)");
        assert_eq!(custom_rules.len(), 1, "KEPT: custom_rules");
        assert_eq!(
            injection_seeds_custom,
            vec!["evil-seed".to_string()],
            "KEPT: injection_seeds_custom (adding seeds only tightens detection)"
        );
        assert_eq!(paranoia, 4, "KEPT: paranoia (higher only keeps more)");
        assert!(strict_warn, "KEPT: strict_warn");
        assert!(
            iac_require_plan_before_apply,
            "KEPT: iac_require_plan_before_apply"
        );
        assert_eq!(
            sudo_require_reason, d.sudo_require_reason,
            "RESET: repo cannot enable the sudo-session severity downgrade"
        );
        assert_eq!(
            sudo_session_ttl, d.sudo_session_ttl,
            "RESET: repo cannot stretch the sudo-session downgrade window (repo-0314)"
        );
        assert!(env_guard_enabled, "KEPT: env_guard_enabled");
        assert_eq!(
            env_guard_sensitive_vars,
            vec!["MY_SECRET".to_string()],
            "KEPT: env_guard_sensitive_vars (widens the sensitive set)"
        );
        assert!(exec_guard_enabled, "KEPT: exec_guard_enabled");
        assert!(block_skill_installs, "KEPT: block_skill_installs");
        assert!(audit_flush_to_disk, "KEPT: audit_flush_to_disk");
        assert!(hooks_guard_enabled, "KEPT: hooks_guard_enabled");
        assert_eq!(
            baseline_enabled, d.baseline_enabled,
            "RESET: repo cannot enable persistent baseline observation writes"
        );
        assert_eq!(
            gateway_profile,
            Some(GatewayProfile::Secure),
            "KEPT: gateway_profile (only the hardened Secure variant exists; opting in tightens, a repo cannot downgrade)"
        );
        assert!(
            context_destructive_verbs.contains_key("aws"),
            "KEPT: context_destructive_verbs (widens destructive verbs)"
        );
        assert_eq!(
            agent_rules.deny.len(),
            1,
            "KEPT: agent_rules (deny tightens)"
        );
        assert_eq!(
            share.customer_id_patterns.len(),
            1,
            "KEPT: share (only adds redactions)"
        );
        assert_eq!(
            checkpoints.max_count, 1,
            "KEPT: checkpoints (retention only)"
        );
        assert_eq!(
            fail_mode,
            FailMode::Closed,
            "KEPT: fail_mode (closed tightens)"
        );
        assert_eq!(schema_version, 1, "KEPT: schema_version (inert)");

        // ---- Provenance / serde-skipped — untouched by the sanitizer. ----
        assert_eq!(path.as_deref(), Some("test"), "untouched: path");
        assert_eq!(scope, PolicyScope::Repo, "untouched: scope");
        assert!(context_labels.is_empty(), "untouched: context_labels");
        assert!(ssh_host_labels.is_empty(), "untouched: ssh_host_labels");
    }

    /// Design C — `sanitize_repo_scoped` records the YAML key of every WEAKENING
    /// field it neutralized into `neutralized_fields`, so the UX layer can surface
    /// which repo settings were ignored. Verifies: (1) repo `allowlist` +
    /// `severity_overrides` are recorded; (2) `allow_bypass_env` (default true,
    /// permissive) is NOT recorded — leaving it at the default is not an author
    /// weakening attempt — while `allow_bypass_env_noninteractive` (default false)
    /// IS recorded when set true; (3) a tightening-only / all-default policy records
    /// nothing, so the operator notice never fires for it.
    #[test]
    fn sanitize_records_neutralized_fields() {
        let mut p = Policy {
            allowlist: vec!["evil.example".into()],
            severity_overrides: HashMap::from([("curl_pipe_shell".into(), Severity::Low)]),
            allow_bypass_env_noninteractive: true,
            ..Policy::default()
        };
        p.sanitize_repo_scoped();

        assert!(
            p.neutralized_fields.contains(&"allowlist"),
            "allowlist (non-default) must be recorded; got {:?}",
            p.neutralized_fields
        );
        assert!(
            p.neutralized_fields.contains(&"severity_overrides"),
            "severity_overrides (non-default) must be recorded; got {:?}",
            p.neutralized_fields
        );
        // Permissive-default `allow_bypass_env` is forced false but NOT recorded;
        // restrictive-default `allow_bypass_env_noninteractive` set true IS recorded.
        assert!(
            !p.neutralized_fields.contains(&"allow_bypass_env"),
            "allow_bypass_env (permissive default) must NOT be recorded; got {:?}",
            p.neutralized_fields
        );
        assert!(
            p.neutralized_fields
                .contains(&"allow_bypass_env_noninteractive"),
            "allow_bypass_env_noninteractive (set true) must be recorded; got {:?}",
            p.neutralized_fields
        );
        // No key recorded more than once (the leading `clear()` prevents append).
        let mut deduped = p.neutralized_fields.clone();
        deduped.sort_unstable();
        deduped.dedup();
        assert_eq!(
            deduped.len(),
            p.neutralized_fields.len(),
            "neutralized keys must be unique; got {:?}",
            p.neutralized_fields
        );
        // The reset VALUES are unchanged: suppression knobs back to default, both
        // bypass flags forced off.
        assert!(p.allowlist.is_empty(), "allowlist still reset to default");
        assert!(
            p.severity_overrides.is_empty(),
            "severity_overrides still reset to default"
        );
        assert!(!p.allow_bypass_env, "allow_bypass_env still forced false");
        assert!(
            !p.allow_bypass_env_noninteractive,
            "allow_bypass_env_noninteractive still forced false"
        );

        // A tightening-only / all-default policy records NOTHING — so the
        // operator-facing weakening notice never fires for a benign repo.
        let mut all_default = Policy::default();
        all_default.sanitize_repo_scoped();
        assert!(
            all_default.neutralized_fields.is_empty(),
            "an all-default (tightening-only) policy must record nothing; got {:?}",
            all_default.neutralized_fields
        );
    }

    // ── D6: security projection / policy hash ───────────────────────────────

    #[test]
    fn security_projection_excludes_secrets_and_paths() {
        // A policy carrying credentials + a machine path must never serialize them
        // into the projection (the basis of the D6 receipt's policy hash).
        let mut p = Policy {
            path: Some("/Users/someone/.config/tirith/policy.yaml".to_string()),
            policy_server_url: Some("https://policy.internal.example".to_string()),
            policy_server_api_key: Some("ghp_SUPERSECRETTOKEN1234567890".to_string()),
            dlp_custom_patterns: vec!["INTERNAL-(?P<id>[0-9]{6})".to_string()],
            ..Default::default()
        };
        p.threat_intel.google_safe_browsing_key = Some("GSB_SECRET_KEY".to_string());
        p.threat_intel.abusech_auth_key = Some("ABUSECH_SECRET".to_string());
        p.webhooks.push(WebhookConfig {
            url: "https://hooks.example/secret-token-abc".to_string(),
            min_severity: Severity::High,
            headers: HashMap::new(),
            payload_template: None,
        });
        p.package_policy
            .internal_package_names
            .push(InternalPackageSpec {
                ecosystem: None,
                name: "acme-internal-lib".to_string(),
            });

        let projection = serde_json::to_string(&p.security_projection()).unwrap();
        for needle in [
            "ghp_SUPERSECRETTOKEN1234567890",
            "GSB_SECRET_KEY",
            "ABUSECH_SECRET",
            "policy.internal.example",
            "hooks.example",
            "secret-token-abc",
            "/Users/someone",
            "policy.yaml",
            "INTERNAL-",         // the dlp pattern VALUE must not appear
            "acme-internal-lib", // the internal package NAME must not appear
        ] {
            assert!(
                !projection.contains(needle),
                "the security projection must not contain {needle:?}: {projection}"
            );
        }
        // But the COUNTS of the redacted lists are present (posture-sensitive).
        assert!(projection.contains("\"dlp_custom_patterns_len\":1"));
        assert!(projection.contains("\"internal_package_names_len\":1"));
        // And the projection hash is stable hex.
        let h = p.security_projection_hash();
        assert_eq!(h.len(), 64);
        assert!(h.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn execution_identity_binds_web3_and_task_enforcement() {
        let base = Policy::default();
        let base_hash = base.execution_identity_hash().unwrap();
        let assert_changed = |label: &str, policy: &Policy| {
            assert_ne!(
                base_hash,
                policy.execution_identity_hash().unwrap(),
                "{label} must change execution identity"
            );
        };
        let matcher = crate::web3_policy::RpcMatcher {
            scheme: "https".into(),
            host: "rpc.example".into(),
            port: Some(443),
            path_prefix: Some("/rpc".into()),
            subdomains: crate::web3_policy::SubdomainPolicy::ExactHost,
        };

        let mut networks = base.clone();
        networks
            .web3_guard
            .networks
            .push(crate::web3_policy::TrustedNetwork {
                name: "prod".into(),
                family: crate::web3_policy::Web3Family::Evm,
                identity: crate::web3_policy::NetworkIdentity::Evm { evm_chain_id: 1 },
                endpoints: vec![matcher.clone()],
            });
        assert_changed("networks", &networks);

        let mut aliases = base.clone();
        aliases
            .web3_guard
            .selector_aliases
            .entry("cast".into())
            .or_default()
            .insert("prod".into(), "mainnet".into());
        assert_changed("selector_aliases", &aliases);

        let mut allowed_signers = base.clone();
        allowed_signers
            .web3_guard
            .allowed_signers
            .insert(crate::web3_policy::TrustedSignerKind::HardwareWallet);
        assert_changed("allowed_signers", &allowed_signers);

        let mut require_card = base.clone();
        require_card.web3_guard.require_command_card = true;
        assert_changed("require_command_card", &require_card);

        let mut signer_keys = base.clone();
        signer_keys
            .web3_guard
            .command_card_key_ids
            .insert("0123456789abcdef".into());
        assert_changed("command_card_key_ids", &signer_keys);

        let mut deny_rpc = base.clone();
        deny_rpc.web3_guard.deny_rpc.push(matcher);
        assert_changed("deny_rpc", &deny_rpc);

        let mut deny_destinations = base.clone();
        deny_destinations
            .web3_guard
            .deny_destinations
            .insert("0xdead".into());
        assert_changed("deny_destinations", &deny_destinations);

        let mut unclassified = base.clone();
        unclassified.web3_guard.action_unclassified_rpc =
            crate::web3_policy::Web3GuardAction::RequireApproval;
        assert_changed("action_unclassified_rpc", &unclassified);

        let mut incomplete = base.clone();
        incomplete.web3_guard.action_incomplete_analysis =
            crate::web3_policy::Web3GuardAction::Block;
        assert_changed("action_incomplete_analysis", &incomplete);

        let mut hardhat = base.clone();
        hardhat.web3_guard.action_ambiguous_hardhat_production_run =
            crate::web3_policy::Web3GuardAction::Block;
        assert_changed("action_ambiguous_hardhat_production_run", &hardhat);

        let mut task = base.clone();
        task.task_gate.mode = crate::web3_policy::TaskGateMode::Enforce;
        assert_changed("task_gate", &task);

        let projection = serde_json::to_string(&signer_keys.enforcement_projection()).unwrap();
        assert!(!projection.contains("0123456789abcdef"));
    }

    #[test]
    fn security_projection_hash_ignores_secret_only_changes() {
        // Two policies that differ ONLY in secret values (which are redacted out of
        // the projection) must hash identically; a posture change must not.
        let base = Policy {
            policy_server_api_key: Some("key-A".to_string()),
            ..Default::default()
        };
        let same_posture = Policy {
            policy_server_api_key: Some("key-B-different".to_string()),
            ..Default::default()
        };
        assert_eq!(
            base.security_projection_hash(),
            same_posture.security_projection_hash(),
            "a secret-only difference must not change the policy hash"
        );

        // A real posture change (paranoia tier) MUST change the hash.
        let stricter = Policy {
            paranoia: base.paranoia.wrapping_add(1),
            ..Default::default()
        };
        assert_ne!(
            base.security_projection_hash(),
            stricter.security_projection_hash(),
            "a paranoia change must change the policy hash"
        );

        // Adding a blocklist entry (tightening posture) also changes the hash.
        let blocked = Policy {
            blocklist: vec!["evil.example".to_string()],
            ..Default::default()
        };
        assert_ne!(
            base.security_projection_hash(),
            blocked.security_projection_hash(),
        );
    }

    #[test]
    fn security_projection_hashes_only_the_mandatory_secret_projection() {
        let first_secret = format!("ghp_{}", "A".repeat(40));
        let second_secret = format!("ghp_{}", "B".repeat(40));
        let policy_with = |secret: &str| Policy {
            blocklist: vec![format!("https://example.test/{secret}")],
            dlp_custom_patterns: vec![format!("prefix-{secret}-suffix")],
            custom_rules: vec![CustomRule {
                id: "secret-projection".to_string(),
                pattern: Some(secret.to_string()),
                when: None,
                context: vec!["exec".to_string()],
                severity: Severity::High,
                title: format!("credential {secret}"),
                description: "fixture".to_string(),
                action: Some(crate::verdict::Action::Block),
            }],
            ..Policy::default()
        };
        assert_eq!(
            policy_with(&first_secret).security_projection_hash(),
            policy_with(&second_secret).security_projection_hash(),
            "changing only supported secret bytes must not create a durable policy oracle"
        );

        let contextual_map = |secret: &str| Policy {
            context_destructive_verbs: HashMap::from([(
                "WALLET_PASSWORD".to_string(),
                vec![secret.to_string()],
            )]),
            ..Policy::default()
        };
        let contextual_first = contextual_map("hunter2");
        let contextual_second = contextual_map("correct-horse-battery-staple");
        assert_eq!(
            contextual_first.security_projection_hash(),
            contextual_second.security_projection_hash(),
            "a sensitive map key must supply context before its values are hashed"
        );
        assert!(
            !serde_json::to_string(&contextual_first.security_projection())
                .expect("contextual projection")
                .contains("hunter2")
        );

        let safe_a = Policy {
            blocklist: vec!["alpha.example".to_string()],
            ..Policy::default()
        };
        let safe_b = Policy {
            blocklist: vec!["beta.example".to_string()],
            ..Policy::default()
        };
        assert_ne!(
            safe_a.security_projection_hash(),
            safe_b.security_projection_hash(),
            "ordinary non-secret posture content must remain bound"
        );
    }

    #[test]
    fn security_projection_hash_is_order_independent_for_lists() {
        // The projection sorts list values, so the same set in a different order
        // hashes identically (a canonical fingerprint, not order-sensitive).
        let a = Policy {
            blocklist: vec!["b.example".to_string(), "a.example".to_string()],
            network_deny: vec!["10.0.0.0/8".to_string(), "192.168.0.0/16".to_string()],
            ..Default::default()
        };
        let b = Policy {
            blocklist: vec!["a.example".to_string(), "b.example".to_string()],
            network_deny: vec!["192.168.0.0/16".to_string(), "10.0.0.0/8".to_string()],
            ..Default::default()
        };
        assert_eq!(
            a.security_projection_hash(),
            b.security_projection_hash(),
            "list order must not affect the policy hash"
        );
    }

    #[test]
    fn security_projection_hash_binds_content_not_counts() {
        // Regression: repo-0311 — mutating any verdict-affecting CONTENT must
        // change the binding hash even when every count and key set is
        // preserved, so a weakened policy can never reuse an existing approval.
        let base = Policy {
            allowlist: vec!["https://trusted-a.example".to_string()],
            custom_rules: vec![CustomRule {
                id: "r1".into(),
                pattern: Some("alpha".into()),
                when: None,
                context: vec!["exec".into()],
                severity: Severity::High,
                title: "r1".into(),
                description: String::new(),
                action: None,
            }],
            dlp_custom_patterns: vec!["PATTERN-A".to_string()],
            ..Default::default()
        };
        let base_hash = base.security_projection_hash();

        // Same allowlist LENGTH, different destination.
        let mut swapped = base.clone();
        swapped.allowlist = vec!["https://attacker.example".to_string()];
        assert_ne!(
            base_hash,
            swapped.security_projection_hash(),
            "allowlist content"
        );

        // Same custom-rule COUNT, different detection expression.
        let mut swapped = base.clone();
        swapped.custom_rules[0].pattern = Some("beta".into());
        assert_ne!(
            base_hash,
            swapped.security_projection_hash(),
            "custom rule content"
        );

        // Same override KEYS, different VALUES.
        let mut a = base.clone();
        a.severity_overrides.insert("rule_x".into(), Severity::High);
        let mut b = base.clone();
        b.severity_overrides.insert("rule_x".into(), Severity::Info);
        assert_ne!(
            a.security_projection_hash(),
            b.security_projection_hash(),
            "override values must be bound, not just keys"
        );

        // Guard-field flips change the hash.
        for mutate in [
            (|p: &mut Policy| p.sudo_require_reason = true) as fn(&mut Policy),
            |p| p.sudo_session_ttl = Some(3600),
            |p| p.env_guard_enabled = true,
            |p| p.exec_guard_enabled = true,
            |p| p.hooks_guard_enabled = true,
            |p| p.iac_require_plan_before_apply = true,
            |p| p.baseline_enabled = true,
        ] {
            let mut m = base.clone();
            mutate(&mut m);
            assert_ne!(
                base_hash,
                m.security_projection_hash(),
                "guard-field mutation must change the binding hash"
            );
        }

        // The skill switch is newer than the frozen projection. Only the
        // authorization-grade one names it, and only when it is on.
        let mut blocked = base.clone();
        blocked.block_skill_installs = true;
        assert_eq!(base_hash, blocked.security_projection_hash());
        assert_ne!(
            base.enforcement_projection_hash(),
            blocked.enforcement_projection_hash()
        );
        assert!(!base
            .enforcement_projection()
            .to_string()
            .contains("block_skill_installs"));

        // Approval/escalation content (not just count).
        let mut a = base.clone();
        a.approval_rules.push(ApprovalRule {
            rule_ids: vec!["x".into()],
            timeout_secs: 30,
            fallback: "block".into(),
        });
        let mut b = a.clone();
        b.approval_rules[0].timeout_secs = 31;
        assert_ne!(
            a.security_projection_hash(),
            b.security_projection_hash(),
            "approval-rule content must be bound"
        );

        // Redaction preserved: raw free text still never appears.
        let projection = serde_json::to_string(&base.security_projection()).unwrap();
        assert!(!projection.contains("PATTERN-A"));
        assert!(!projection.contains("trusted-a.example"));
    }

    #[test]
    fn pdf_analyzer_incomplete_uses_conservative_coverage_action() {
        let scan = ScanPolicyConfig {
            oversized_file_action: Some(GapAction::Fail),
            unreadable_file_action: Some(GapAction::Ignore),
            unsupported_artifact_action: Some(GapAction::Ignore),
            ..ScanPolicyConfig::default()
        };
        assert_eq!(
            scan.action_for_gap_kind(crate::scan::CoverageGapKind::PdfAnalyzerIncomplete),
            GapAction::Fail
        );
    }
}

#[cfg(test)]
mod snapshot_cache_tests {
    use super::*;
    use crate::policy_snapshot::{EffectivePolicySnapshot, ResolutionMode};
    use jiff::SignedDuration;
    use tirith_test_support::GlobalStateGuard;

    fn fixture(mode: &str) -> GlobalStateGuard {
        let mut state = GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_SERVER_URL");
        state.remove_env("TIRITH_API_KEY");
        state.set_env("TIRITH_ALLOW_HTTP", "0");
        std::fs::create_dir(state.roots().cwd.join(".git")).unwrap();
        let config = config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("policy.yaml"),
            format!(
                "paranoia: 4\n\
                 allowlist: [local.example]\n\
                 dlp_custom_patterns: [local-secret]\n\
                 policy_server_url: 'http://127.0.0.1:1'\n\
                 policy_server_api_key: cache-credential\n\
                 policy_fetch_fail_mode: {mode}\n"
            ),
        )
        .unwrap();
        state
    }

    fn cache() -> PathBuf {
        let now = Timestamp::now();
        let fetched = utc::rfc3339(now - SignedDuration::from_secs(60));
        let validated = utc::rfc3339(now - SignedDuration::from_secs(59));
        cache_remote_policy_with_metadata(
            "http://127.0.0.1:1",
            "cache-credential",
            "paranoia: 1\nallowlist: [remote.example]\n",
            &crate::policy_client::RemoteFetchMetadata {
                fetched_at: fetched,
                server_date: Some("server-date-evidence".into()),
                etag: Some("opaque-server-etag".into()),
                last_modified: None,
            },
            &validated,
        )
        .unwrap();
        remote_policy_cache_path().unwrap()
    }

    fn offline_snapshot() -> EffectivePolicySnapshot {
        with_check_offline(true, || {
            EffectivePolicySnapshot::resolve(None, ResolutionMode::Runtime)
        })
    }

    #[test]
    fn offline_scope_is_thread_local_monotonic_and_unwind_safe() {
        with_check_offline(false, || {
            assert!(!check_offline());
            with_check_offline(true, || {
                assert!(with_check_offline(false, check_offline));
                assert!(with_check_offline(true, check_offline));
                assert!(check_offline());
                assert!(!std::thread::spawn(check_offline).join().unwrap());
            });
            assert!(!check_offline());
        });
        let result = std::panic::catch_unwind(|| {
            with_check_offline(true, || panic!("interrupted check"));
        });
        assert!(result.is_err());
        assert!(!check_offline());
    }

    #[test]
    fn offline_cache_hit_keeps_runtime_provenance_overlays_and_dlp() {
        let _state = fixture("cached");
        let diagnostics = PolicyDiagnosticCapture::start();
        std::fs::write(config_dir().unwrap().join("blocklist"), "overlay.example\n").unwrap();
        cache_remote_policy(
            "http://127.0.0.1:1",
            "cache-credential",
            "paranoia: 1\nallowlist: [remote.example]\ndlp_custom_patterns: [remote-secret]\n",
        )
        .unwrap();

        let snapshot = offline_snapshot();
        assert_eq!(snapshot.remote.failure.as_deref(), Some("offline"));
        assert_eq!(snapshot.remote.availability, "cached");
        assert_eq!(snapshot.remote.fallback.as_deref(), Some("cached"));
        assert_eq!(snapshot.remote.freshness, "recorded_fetch");
        assert_eq!(snapshot.policy.scope, PolicyScope::Remote);
        assert_eq!(
            snapshot.field_provenance["paranoia"].effective_source.kind,
            "remote_cache"
        );
        assert!(snapshot.policy.is_allowlisted("https://remote.example/x"));
        assert!(!snapshot.policy.is_allowlisted("https://local.example/x"));
        assert!(snapshot.policy.is_blocklisted("overlay.example"));
        assert_eq!(
            captured_policy_dlp_patterns_or(&[]),
            ["local-secret", "remote-secret"]
        );
        let messages = diagnostics.drain().join("\n");
        assert!(messages.contains("offline"));
        assert!(!messages.contains("cache-credential"));
        assert!(snapshot.revalidate_captured().is_ok());
        assert!(snapshot.revalidate_for_mutation().is_err());
        std::fs::remove_file(remote_policy_cache_path().unwrap()).unwrap();
        assert!(snapshot.revalidate_inputs().is_err());
    }

    #[test]
    fn offline_cache_miss_and_foreign_cache_keep_the_trusted_baseline() {
        let _state = fixture("cached");
        let diagnostics = PolicyDiagnosticCapture::start();
        let check_local = || {
            let snapshot = offline_snapshot();
            assert_eq!(snapshot.remote.failure.as_deref(), Some("offline"));
            assert_eq!(snapshot.remote.fallback.as_deref(), Some("local"));
            assert!(snapshot.remote.fetched_at.is_none());
            assert_eq!(snapshot.policy.scope, PolicyScope::User);
            assert!(snapshot.policy.is_allowlisted("https://local.example/x"));
            assert!(!snapshot.policy.is_allowlisted("https://remote.example/x"));
            snapshot
        };
        let miss = check_local();
        assert!(miss.revalidate_captured().is_ok());
        for (url, key) in [
            ("http://127.0.0.1:1", "other-credential"),
            ("http://127.0.0.1:2", "cache-credential"),
        ] {
            cache_remote_policy(url, key, "allowlist: [remote.example]\n").unwrap();
            assert!(miss.revalidate_inputs().is_err());
            check_local();
            let messages = diagnostics.drain().join("\n");
            assert!(messages.contains("different endpoint or credential"));
            assert!(!messages.contains(key));
        }
    }

    #[test]
    fn offline_open_and_closed_do_not_opt_into_cached_authority() {
        for mode in ["open", "closed"] {
            let _state = fixture(mode);
            cache();
            let snapshot = offline_snapshot();
            assert_eq!(snapshot.remote.failure.as_deref(), Some("offline"));
            assert!(!snapshot.policy.is_allowlisted("https://remote.example/x"));
            if mode == "closed" {
                assert_eq!(snapshot.remote.fallback.as_deref(), Some("fail_closed"));
                assert_eq!(snapshot.policy.fail_mode, FailMode::Closed);
                assert!(!snapshot.policy.allow_bypass_env);
                assert!(snapshot.policy.custom_rules.iter().any(|rule| {
                    rule.id == "tirith-effective-policy-unavailable"
                        && rule.action == Some(crate::verdict::Action::Block)
                }));
            } else {
                assert_eq!(snapshot.remote.fallback.as_deref(), Some("local"));
                assert!(snapshot.policy.is_allowlisted("https://local.example/x"));
            }
        }
    }

    #[test]
    fn offline_check_cannot_repair_unpaired_credentials_or_relax_mutation_refusal() {
        let mut state = fixture("cached");
        cache();
        state.set_env("TIRITH_SERVER_URL", "http://127.0.0.1:1");
        state.remove_env("TIRITH_API_KEY");
        let snapshot = offline_snapshot();
        assert_eq!(snapshot.remote.availability, "configuration_incomplete");
        assert_eq!(snapshot.policy.scope, PolicyScope::User);
        assert!(!snapshot.policy.is_allowlisted("https://remote.example/x"));

        let refused = with_check_offline(true, || {
            EffectivePolicySnapshot::resolve_runtime_without_network(None)
        });
        assert_eq!(refused.remote.availability, "refused_local_mutation");
        assert_eq!(refused.policy.path.as_deref(), Some("fail-closed"));
        assert!(refused.revalidate_for_mutation().is_err());
    }

    #[test]
    fn cached_snapshot_keeps_remote_replacement_and_bound_receipt_metadata() {
        let _state = fixture("cached");
        let path = cache();
        let _diagnostics = PolicyDiagnosticCapture::start();
        let snapshot = EffectivePolicySnapshot::resolve(None, ResolutionMode::Runtime);
        assert_eq!(snapshot.policy.paranoia, 1);
        assert!(snapshot.policy.is_allowlisted("https://remote.example/x"));
        assert!(!snapshot.policy.is_allowlisted("https://local.example/x"));
        assert_eq!(snapshot.remote.availability, "cached");
        assert_eq!(snapshot.remote.freshness, "recorded_fetch");
        assert!(snapshot
            .remote
            .cache_age_seconds
            .is_some_and(|age| age >= 60));
        assert_eq!(snapshot.remote.etag.as_deref(), Some("opaque-server-etag"));
        assert!(snapshot.policy.dlp_custom_patterns.is_empty());
        assert!(captured_policy_dlp_patterns_or(&[]).contains(&"local-secret".to_string()));
        assert!(snapshot.revalidate_for_mutation().is_err());
        let envelope: RemotePolicyCacheEnvelope =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(envelope.schema, 1);
    }

    #[test]
    fn old_cache_without_receipt_keeps_unknown_age_and_remains_usable() {
        let _state = fixture("cached");
        let path = cache();
        std::fs::remove_file(remote_cache_receipt_path(&path)).unwrap();
        let snapshot = EffectivePolicySnapshot::resolve(None, ResolutionMode::Runtime);
        assert_eq!(snapshot.remote.availability, "cached");
        assert_eq!(snapshot.remote.freshness, "unknown");
        assert!(snapshot.remote.cache_age_seconds.is_none());
        assert!(snapshot.remote.fetched_at.is_none());
        assert_eq!(snapshot.policy.paranoia, 1);
    }

    #[test]
    fn mismatched_and_future_cache_receipts_cannot_fabricate_freshness() {
        let _state = fixture("cached");
        let path = cache();
        let receipt_path = remote_cache_receipt_path(&path);
        let original: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&receipt_path).unwrap()).unwrap();
        for mutate in [0, 1] {
            let mut value = original.clone();
            if mutate == 0 {
                value["cache_sha256"] = serde_json::Value::String("mismatched".into());
            } else {
                let future = utc::rfc3339(Timestamp::now() + SignedDuration::from_hours(1));
                value["fetch"]["fetched_at"] = serde_json::Value::String(future.clone());
                value["validated_at"] = serde_json::Value::String(future);
            }
            std::fs::write(&receipt_path, serde_json::to_vec(&value).unwrap()).unwrap();
            let snapshot = EffectivePolicySnapshot::resolve(None, ResolutionMode::Runtime);
            assert_eq!(snapshot.remote.availability, "cached");
            assert_eq!(snapshot.remote.freshness, "unknown");
            assert!(snapshot.remote.cache_age_seconds.is_none());
        }
    }
}

#[cfg(test)]
mod curl_client_authority_tests {
    use super::*;
    #[test]
    fn curl_dns_trust_matching_uses_components_without_changing_raw_api() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let raw = "http://user:secret@0x7f.0x:8080/path?q=1#f";
        let parsed = crate::extract::parse_curl_destination(raw);
        for pattern in ["127.0.0.0", "http://user:secret@127.0.0.0:8080/path?q=1#f"] {
            assert!(
                allowlist_pattern_matches(pattern, raw),
                "generic compatibility: {pattern}"
            );
            assert!(
                !allowlist_pattern_matches_parsed(pattern, raw, &parsed),
                "curl DNS cannot inherit {pattern}"
            );
        }
        for pattern in ["0x7f.0x", "*.0x", raw] {
            assert!(
                allowlist_pattern_matches_parsed(pattern, raw, &parsed),
                "explicit DNS trust: {pattern}"
            );
        }
        for wrong in [
            "https://user:secret@0x7f.0x:8080/path?q=1#f",
            "http://user:secret@0x7f.0x:8081/path?q=1#f",
            "http://other:secret@0x7f.0x:8080/path?q=1#f",
            "http://user:other@0x7f.0x:8080/path?q=1#f",
            "http://user:secret@0x7f.0x:8080/other?q=1#f",
            "http://user:secret@0x7f.0x:8080/path?q=2#f",
            "http://user:secret@0x7f.0x:8080/path?q=1#other",
        ] {
            assert!(
                !allowlist_pattern_matches_parsed(wrong, raw, &parsed),
                "{wrong}"
            );
        }
        let generic = crate::parse::parse_url(raw);
        assert!(allowlist_pattern_matches_parsed("127.0.0.0", raw, &generic));
        let raw = "0x7f.0x/path";
        let urls =
            crate::extract::extract_urls(&format!("curl {raw}"), crate::tokenize::ShellType::Posix);
        assert!(allowlist_pattern_matches_parsed(
            "https://0x7f.0x/path",
            raw,
            &urls[0].parsed
        ));
        assert!(!allowlist_pattern_matches_parsed(
            "https://127.0.0.0/path",
            raw,
            &urls[0].parsed
        ));
    }
}

#[cfg(test)]
mod malformed_client_authority_tests {
    use super::*;

    #[test]
    fn selected_dns_identity_cannot_fall_back_to_generic_trust_on_malformed_authority() {
        for raw in [
            r"http://0x7f.0x\@127.0.0.0/path",
            "http://0x7f.0x:99999/path",
            "http://0x7f.0x:invalid/path",
        ] {
            let parsed = crate::parse::UrlLike::Unparsed {
                raw: raw.into(),
                raw_host: Some("0x7f.0x".into()),
                raw_path: Some("/path".into()),
            };
            for pattern in ["127.0.0.0", "0x7f.0x", "*.0x", "substring:0x7f.0x"] {
                assert!(
                    !allowlist_pattern_matches_parsed(pattern, raw, &parsed),
                    "{raw} {pattern}"
                );
            }
        }
    }
}
