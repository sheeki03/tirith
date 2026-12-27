use super::*;

#[cfg(all(test, unix))]
use test_io::unix_time_ms;

use std::fs::File;
#[cfg(unix)]
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use serde::{Deserialize, Serialize};

#[path = "hook_presence.rs"]
mod hook_presence;
#[cfg(unix)]
use hook_presence::{hook_presence_key, presence_key, registered_presence};
pub use hook_presence::{register_hook_presence, HookPresenceFamily};

#[path = "shell_verification.rs"]
mod shell_verification;
pub use shell_verification::{
    execute_shell_verification_probe, finish_shell_verification,
    finish_shell_verification_authenticated, observe_shell_verification_hook,
    start_shell_verification, ShellVerificationChallenge, ShellVerificationHookDecision,
    ShellVerificationObservation, ShellVerificationProbe, ShellVerificationProof,
    ShellVerificationStatus,
};

// Keep the original online wire format and seals. Readers of schemas 3/4
// reject the offline field, including on records eligible for cleanup.
const RECEIPT_SCHEMA_VERSION: u32 = 3;
const ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION: u32 = 4;
const OFFLINE_RECEIPT_SCHEMA_VERSION: u32 = 5;
const OFFLINE_ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION: u32 = 6;
pub const SHELL_RECEIPT_READ_VERSIONS: &[u32] = &[
    RECEIPT_SCHEMA_VERSION,
    ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION,
    OFFLINE_RECEIPT_SCHEMA_VERSION,
    OFFLINE_ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION,
];
const LEGACY_RAW_COMMAND_RECEIPT_SCHEMA_VERSION: u32 = 1;
const LEGACY_RAW_CWD_RECEIPT_SCHEMA_VERSION: u32 = 2;
const HOOK_CAPABILITY_SCHEMA_VERSION: u32 = 3;
const HOOK_CAPABILITY_ANCHOR_SCHEMA_VERSION: u32 = 1;
const RECEIPT_FILE_CAP: u64 = 64 * 1024;
const HOOK_CAPABILITY_FILE_CAP: u64 = 16 * 1024;
const HOOK_CAPABILITY_ANCHOR_FILE_CAP: u64 = 8 * 1024;
const RECEIPT_LOCK_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RECEIPT_TTL: Duration = Duration::from_secs(60 * 60);
const TERMINAL_RETENTION: Duration = Duration::from_secs(10 * 60);
const CONSUMING_RETRY_WINDOW: Duration = Duration::from_secs(30);
const MAX_RECEIPTS: usize = 256;
const MAX_HOOK_CAPABILITIES: usize = 256;

/// The hook boundary that created a receipt. POSIX tokenization is shared by
/// zsh and bash, so the concrete hook is frozen separately to prevent a token
/// from being replayed through a different delivery mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellReceiptChannel {
    Zsh,
    Fish,
    BashEnter,
    BashPreexec,
    PowerShell,
}

/// Shell implementation that owns a registered receipt capability. This is
/// intentionally narrower than [`ShellType`]: PowerShell history and mutable
/// globals are not a trusted execution boundary, and the two Bash observation
/// channels share one long-lived shell capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellHookFamily {
    Zsh,
    Fish,
    Bash,
}

impl ShellHookFamily {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            "bash" => Ok(Self::Bash),
            _ => Err("shell receipt hook family is unsupported".to_string()),
        }
    }
}

impl ShellReceiptChannel {
    fn expected_shell(self) -> ShellType {
        match self {
            Self::Zsh | Self::BashEnter | Self::BashPreexec => ShellType::Posix,
            Self::Fish => ShellType::Fish,
            Self::PowerShell => ShellType::PowerShell,
        }
    }

    fn observation_tag(self) -> &'static str {
        match self {
            Self::Zsh => "zsh_accept_line",
            Self::Fish => "fish_accept_line",
            Self::BashEnter => "bash_enter_preexec",
            Self::BashPreexec => "bash_line_start",
            Self::PowerShell => "powershell_history",
        }
    }

    fn hook_family(self) -> Result<ShellHookFamily, String> {
        match self {
            Self::Zsh => Ok(ShellHookFamily::Zsh),
            Self::Fish => Ok(ShellHookFamily::Fish),
            Self::BashEnter | Self::BashPreexec => Ok(ShellHookFamily::Bash),
            Self::PowerShell => Err(
                "strict PowerShell execution receipts are unsupported because mutable history cannot prove execution"
                    .to_string(),
            ),
        }
    }
}

/// Resolution reported by a trusted hook after presenting the frozen approval
/// interaction. Proof hashes are generated inside core; callers never supply
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellApprovalOutcome {
    Granted,
    Rejected,
    TimedOut,
}

#[derive(Debug, Clone)]
pub struct ShellReceiptContext {
    session_id: String,
    shell: ShellType,
    channel: ShellReceiptChannel,
    interactive: bool,
    interactive_comments: bool,
    offline: bool,
    strict_warn_override: bool,
}

impl ShellReceiptContext {
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn shell(&self) -> ShellType {
        self.shell
    }

    pub fn channel(&self) -> ShellReceiptChannel {
        self.channel
    }

    pub fn interactive(&self) -> bool {
        self.interactive
    }

    /// Whether the check that issued the receipt read the command with
    /// comment recognition (`AnalysisContext::interactive_comments`).
    /// Consumption re-analyzes with the same reading.
    pub fn interactive_comments(&self) -> bool {
        self.interactive_comments
    }

    /// Whether the issuing check required offline operation. Consumption
    /// may impose this restriction independently, but must never drop it.
    pub fn offline(&self) -> bool {
        self.offline
    }

    pub fn strict_warn_override(&self) -> bool {
        self.strict_warn_override
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredApprovalResolution {
    Granted { proof_sha256: String },
    FallbackAllow { proof_sha256: String },
    FallbackWarn { proof_sha256: String },
}

impl StoredApprovalResolution {
    fn proof_sha256(&self) -> &str {
        match self {
            Self::Granted { proof_sha256 }
            | Self::FallbackAllow { proof_sha256 }
            | Self::FallbackWarn { proof_sha256 } => proof_sha256,
        }
    }

    fn to_verified(&self) -> VerifiedApprovalResolution {
        match self {
            Self::Granted { proof_sha256 } => {
                VerifiedApprovalResolution::Granted(proof_sha256.clone())
            }
            Self::FallbackAllow { proof_sha256 } => {
                VerifiedApprovalResolution::FallbackAllow(proof_sha256.clone())
            }
            Self::FallbackWarn { proof_sha256 } => {
                VerifiedApprovalResolution::FallbackWarn(proof_sha256.clone())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ReceiptState {
    Prepared,
    Armed {
        approval: Option<StoredApprovalResolution>,
        warn_ack_proof_sha256: Option<String>,
        armed_unix_ms: u64,
    },
    Consuming {
        approval: Option<StoredApprovalResolution>,
        warn_ack_proof_sha256: Option<String>,
        observation: String,
        evidence_id: String,
        draft_identity_sha256: String,
        committed_policy_basis_sha256: String,
        committed_verdict_basis_sha256: String,
        consuming_unix_ms: u64,
    },
    Committed {
        observation: String,
        evidence_id: String,
        generation: u64,
        finished_unix_ms: u64,
    },
    Conflict {
        observation: String,
        evidence_id: String,
        generation: Option<u64>,
        finished_unix_ms: u64,
    },
    Discarded {
        finished_unix_ms: u64,
    },
    Acknowledged {
        outcome: AcknowledgedReceiptOutcome,
    },
}

fn receipt_schema_version(offline: bool, state: &ReceiptState) -> u32 {
    match (offline, state) {
        (false, ReceiptState::Acknowledged { .. }) => ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION,
        (true, ReceiptState::Acknowledged { .. }) => OFFLINE_ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION,
        (false, _) => RECEIPT_SCHEMA_VERSION,
        (true, _) => OFFLINE_RECEIPT_SCHEMA_VERSION,
    }
}

/// Retain the exact terminal answer until garbage collection. Acknowledging an
/// answer never authorizes execution, reconciliation of a conflict, or replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum AcknowledgedReceiptOutcome {
    Committed {
        observation: String,
        evidence_id: String,
        generation: u64,
        finished_unix_ms: u64,
    },
    Discarded {
        finished_unix_ms: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShellReceipt {
    schema_version: u32,
    token_sha256: String,
    immutable_seal_sha256: String,
    state_seal_sha256: String,
    execution_id: String,
    session_id: String,
    shell: ShellType,
    channel: ShellReceiptChannel,
    /// Schema-v1/v2 raw working-directory digest. Parsed only so an
    /// authenticated legacy receipt can be retired; current schemas forbid it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cwd_sha256: Option<String>,
    /// Token-keyed exact working-directory binding. The bearer token is never
    /// persisted, so this verifies context without leaving a stable raw-path
    /// oracle. Required by current schemas and absent from legacy receipts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cwd_binding_sha256: Option<String>,
    hook_instance_sha256: String,
    /// Compatibility field name: schema-v2 and later store the mandatory
    /// privacy-projected command digest.
    command_sha256: String,
    /// Token-keyed binding of the exact raw command. The token is never
    /// persisted, so this closes same-projection substitution without creating a
    /// durable offline oracle. Optional only so schema-v1 receipts can be parsed
    /// and retired; schema-v2 and later require it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    command_binding_sha256: Option<String>,
    command_redacted_preview: String,
    decision_binding_sha256: String,
    policy_basis_sha256: String,
    semantic_verdict_basis_sha256: String,
    action: Action,
    bypass_honored: bool,
    requires_approval: bool,
    requires_warn_ack: bool,
    approval_fallback: Option<String>,
    interactive: bool,
    /// `false` when the issuing check read the command for a shell that
    /// does not treat a word-start `#` as a comment
    /// (`--no-interactive-comments`); consumption re-analyzes it the same
    /// way. Omitted while `true`, so a receipt it does not apply to (and one
    /// written before it existed) keeps its exact stored form and seal.
    #[serde(
        default = "receipt_interactive_comments_default",
        skip_serializing_if = "receipt_interactive_comments_is_default"
    )]
    interactive_comments: bool,
    /// Required and true in schemas 5/6, absent in every earlier schema.
    #[serde(
        default,
        deserialize_with = "deserialize_receipt_offline",
        skip_serializing_if = "receipt_offline_is_default"
    )]
    offline: bool,
    strict_warn_override: bool,
    created_unix_ms: u64,
    expires_unix_ms: u64,
    state: ReceiptState,
}

fn receipt_interactive_comments_default() -> bool {
    true
}

fn receipt_interactive_comments_is_default(interactive_comments: &bool) -> bool {
    *interactive_comments
}

fn receipt_offline_is_default(offline: &bool) -> bool {
    !offline
}

// An explicit false is not the absence older readers require and would
// otherwise disappear when reconstructing the immutable seal.
fn deserialize_receipt_offline<'de, D: serde::Deserializer<'de>>(de: D) -> Result<bool, D::Error> {
    if bool::deserialize(de)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom(
            "shell receipt offline must be true",
        ))
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShellProcessIdentity {
    effective_uid: u32,
    start_fingerprint: String,
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TirithExecutableIdentity {
    device: u64,
    inode: u64,
    size: u64,
    owner_uid: u32,
    mode: u32,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[cfg(unix)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShellHookCapability {
    schema_version: u32,
    effective_uid: u32,
    shell_pid: u32,
    shell_start_fingerprint: String,
    family: ShellHookFamily,
    session_id: String,
    tirith_executable: TirithExecutableIdentity,
    secret_sha256: String,
    capability_seal_sha256: String,
    created_unix_ms: u64,
    /// The program that received the bearer, see [`shell_image_fingerprint`].
    /// Absent where the kernel does not say, for Bash (see
    /// [`recorded_shell_image`]), and in records of 0.5.4 or older.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shell_image_fingerprint: Option<String>,
}

/// A live shell process together with the program it runs right now.
#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct ShellProgram {
    process: ShellProcessIdentity,
    image: Option<String>,
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum ShellHookCapabilityAnchorState {
    Prepared {
        created_unix_ms: u64,
    },
    Issued {
        capability_binding_sha256: String,
        capability_device: u64,
        capability_inode: u64,
        issued_unix_ms: u64,
    },
}

#[cfg(unix)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShellHookCapabilityAnchor {
    schema_version: u32,
    effective_uid: u32,
    shell_pid: u32,
    shell_start_fingerprint: String,
    state: ShellHookCapabilityAnchorState,
}

/// Owns the advisory lock independently of duplicated descriptor lifetime.
/// Construct immediately after acquisition so validation errors also release.
struct ReceiptLock(File);

impl std::ops::Deref for ReceiptLock {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for ReceiptLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.0);
    }
}

struct LockedReceipt {
    lock_file: ReceiptLock,
    retry_closed: bool,
    token: String,
    receipt_path: PathBuf,
    receipt_identity: FileIdentity,
    receipt: ShellReceipt,
}

#[cfg(not(unix))]
fn path_identity(_path: &Path, _label: &str) -> Result<FileIdentity, String> {
    Err("strict shell execution receipts are unsupported on this platform".to_string())
}

#[cfg(not(unix))]
fn secure_regular_identity_and_length(
    _file: &File,
    _label: &str,
) -> Result<(FileIdentity, u64), String> {
    Err("strict shell execution receipts are unsupported on this platform".to_string())
}

impl LockedReceipt {
    fn publish(&mut self) -> Result<(), String> {
        refresh_receipt_seals(&mut self.receipt, &self.token)?;
        validate_receipt(&self.receipt, &self.token)?;
        publish_receipt(
            &self.receipt_path,
            Some(self.receipt_identity),
            &self.receipt,
        )?;
        self.receipt_identity = path_identity(&self.receipt_path, "shell receipt")?;
        Ok(())
    }

    // Never destroy an uncertain Consuming journal to record a timeout.
    // A nonempty token lock is a one-way veto, not evidence of an outcome.
    // It is created empty, survives receipt renames, and is removed last.
    fn close_retry(&mut self) -> Result<(), String> {
        if !self.retry_closed {
            self.lock_file
                .set_len(1)
                .and_then(|()| Flush::Order.file(&self.lock_file))
                .map_err(|error| format!("persist shell receipt retry closure: {error}"))?;
            let (identity, length) =
                secure_regular_identity_and_length(&self.lock_file, "shell receipt lock")?;
            if length == 0
                || path_identity(
                    &self.receipt_path.with_extension("lock"),
                    "shell receipt lock",
                )? != identity
            {
                return Err("shell receipt lock changed while closing retry".to_string());
            }
            self.retry_closed = true;
        }
        Ok(())
    }

    fn sync_terminal(&self) -> Result<(), String> {
        // The previous process could have died between rename and the
        // directory sync. A repeated terminal reply must also be durable.
        Flush::Order
            .parent(&self.receipt_path)
            .map_err(|error| format!("sync recovered shell receipt: {error}"))
    }

    // A known commit or conflict already forbids replay. A second failure
    // while recording that answer must not hide why the operation was refused.
    fn publish_refusal(
        &mut self,
        reason: String,
        since: u64,
        terminal: impl FnOnce(u64) -> ReceiptState,
    ) -> String {
        let publication = terminal_time(&self.receipt).and_then(|now| {
            self.receipt.state = terminal(now.max(since));
            self.publish()
        });
        with_secondary_failure(reason, publication)
    }

    fn discard_absent(&mut self, now: u64) -> Result<(), String> {
        self.receipt.state = ReceiptState::Discarded {
            finished_unix_ms: now,
        };
        if let Err(error) = self.publish() {
            return Err(with_secondary_failure(error, self.close_retry()));
        }
        Ok(())
    }

    fn ensure_live(&mut self, expected_channel: ShellReceiptChannel) -> Result<u64, String> {
        ensure_receipt_context(&self.receipt, &self.token, expected_channel)?;
        let now = time_not_before(active_since(&self.receipt))?;
        if now >= self.receipt.expires_unix_ms {
            let reason = receipt_deadline_error(&self.receipt, now);
            let cleanup = match self.receipt.state {
                ReceiptState::Prepared | ReceiptState::Armed { .. } => self.discard_absent(now),
                ReceiptState::Consuming { .. } => self.close_retry(),
                _ => Ok(()),
            };
            return Err(with_secondary_failure(reason, cleanup));
        }
        if self.retry_closed
            && matches!(
                self.receipt.state,
                ReceiptState::Prepared
                    | ReceiptState::Armed { .. }
                    | ReceiptState::Consuming { .. }
            )
        {
            return Err("shell receipt retry closed after observed expiry".to_string());
        }
        Ok(now)
    }

    // A later clock correction must not make an expired, known-absent
    // transition eligible for retry. Only discard on exact Missing recovery
    // or a still-held gate that proves there is no prior observation.
    fn promotion_time(
        &mut self,
        since: u64,
        deadline: u64,
        gate: Option<&ExecutionGate>,
    ) -> Result<u64, String> {
        let now = if since >= deadline {
            since
        } else {
            time_not_before(since)?
        };
        if now < deadline {
            return Ok(now);
        }
        let reason = receipt_deadline_error(&self.receipt, now);
        let cleanup = if gate.is_some_and(|gate| {
            gate.ledger
                .confirmed
                .iter()
                .chain(&gate.ledger.unresolved)
                .any(|record| record.execution_id == self.receipt.execution_id)
        }) {
            self.close_retry()
        } else {
            self.discard_absent(now)
        };
        Err(with_secondary_failure(reason, cleanup))
    }
}

fn with_secondary_failure(primary: String, secondary: Result<(), String>) -> String {
    match secondary {
        Ok(()) => primary,
        Err(error) => format!("{primary}; {error}"),
    }
}

fn validate_token(token: &str) -> Result<(), String> {
    if !digest_is_valid(token) {
        return Err("shell execution receipt token must be 256-bit lowercase hex".to_string());
    }
    Ok(())
}

fn token_sha256(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

#[cfg(unix)]
use crate::util::hex as hex_lower;

fn current_hook_instance(
    expected_channel: ShellReceiptChannel,
    expected_session_id: &str,
) -> Result<String, String> {
    let instance = std::env::var("_TIRITH_RECEIPT_INSTANCE")
        .map_err(|_| "shell receipt invocation lacks its hook instance".to_string())?;
    validate_token(&instance)
        .map_err(|_| "shell receipt hook instance must be 256-bit lowercase hex".to_string())?;
    let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
        .map_err(|_| "shell receipt invocation lacks its registered shell PID".to_string())?
        .parse::<u32>()
        .map_err(|_| "shell receipt shell PID is invalid".to_string())?;
    let family =
        ShellHookFamily::parse(&std::env::var("_TIRITH_RECEIPT_FAMILY").map_err(|_| {
            "shell receipt invocation lacks its registered shell family".to_string()
        })?)?;
    if family != expected_channel.hook_family()? {
        return Err("shell receipt hook family does not match its channel".to_string());
    }
    validate_shell_hook_instance(&instance, shell_pid, family, expected_session_id)?;
    Ok(instance)
}

/// A shell can outlive its directory, and then no path leads there. Refusing
/// would refuse every command, `cd` included (#303). The system still knows the
/// directory itself, and its number stays taken while the shell is in it.
/// `$PWD` is no substitute: another directory may have that name by now.
#[cfg(unix)]
fn current_cwd_binding_sha256(token: &str) -> Result<String, String> {
    use std::os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _};

    let failed = |error| format!("resolve shell receipt working directory: {error}");
    let identity = match std::env::current_dir() {
        Ok(cwd) => serde_json::Value::String(hex::encode(cwd.as_os_str().as_bytes())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let directory = std::fs::metadata(".").map_err(failed)?;
            serde_json::json!({ "removed": [directory.dev(), directory.ino()] })
        }
        Err(error) => return Err(failed(error)),
    };
    Ok(secret_seal(token, "tirith-shell-cwd-binding-v1", &identity))
}

/// The real path of the directory that `$PWD` names, even if nothing is there.
/// The shell may have reached it through a link that now leads nowhere, and only
/// the real path has the project around it as a parent.
#[cfg(unix)]
pub fn directory_named_by_shell() -> Option<std::path::PathBuf> {
    let name = std::path::PathBuf::from(std::env::var_os("PWD")?);
    name.is_absolute().then(|| real_path_of_lost(name))
}

/// Windows cannot delete the directory that a process is in.
#[cfg(not(unix))]
pub fn directory_named_by_shell() -> Option<std::path::PathBuf> {
    let name = std::path::PathBuf::from(std::env::var_os("PWD")?);
    name.is_absolute().then_some(name)
}

#[cfg(unix)]
fn real_path_of_lost(mut path: std::path::PathBuf) -> std::path::PathBuf {
    // As many links as Linux follows in one path.
    for _ in 0..40 {
        let Some((real, rest)) = path.ancestors().find_map(|parent| {
            let rest = path.strip_prefix(parent).ok()?;
            Some((parent.canonicalize().ok()?, rest))
        }) else {
            break;
        };
        let mut rest = rest.components();
        let Some(first) = rest.next() else {
            return real;
        };
        let first = real.join(first);
        let link = std::fs::read_link(&first);
        let found = link.is_ok();
        // A relative target starts at the folder of the link.
        let mut next = link.map_or(first, |target| real.join(target));
        next.extend(rest);
        path = next;
        if !found {
            break;
        }
    }
    path
}

/// The binding of the directory that `$PWD` names, even if nothing is there.
#[cfg(unix)]
fn named_cwd_binding_sha256(token: &str) -> Option<String> {
    use std::os::unix::ffi::OsStrExt as _;

    let path = directory_named_by_shell()?;
    let identity = serde_json::Value::String(hex::encode(path.as_os_str().as_bytes()));
    Some(secret_seal(token, "tirith-shell-cwd-binding-v1", &identity))
}

#[cfg(not(unix))]
fn current_cwd_binding_sha256(token: &str) -> Result<String, String> {
    let cwd = std::env::current_dir()
        .map_err(|error| format!("resolve shell receipt working directory: {error}"))?;
    Ok(secret_seal(
        token,
        "tirith-shell-cwd-binding-v1",
        &serde_json::Value::String(cwd.to_string_lossy().into_owned()),
    ))
}

fn immutable_receipt_identity(receipt: &ShellReceipt) -> serde_json::Value {
    let mut identity = serde_json::json!({
        "schema_version": receipt.schema_version,
        "token_sha256": receipt.token_sha256,
        "execution_id": receipt.execution_id,
        "session_id": receipt.session_id,
        "shell": receipt.shell,
        "channel": receipt.channel,
        "hook_instance_sha256": receipt.hook_instance_sha256,
        "command_sha256": receipt.command_sha256,
        "command_redacted_preview": receipt.command_redacted_preview,
        "decision_binding_sha256": receipt.decision_binding_sha256,
        "policy_basis_sha256": receipt.policy_basis_sha256,
        "semantic_verdict_basis_sha256": receipt.semantic_verdict_basis_sha256,
        "action": receipt.action,
        "bypass_honored": receipt.bypass_honored,
        "requires_approval": receipt.requires_approval,
        "requires_warn_ack": receipt.requires_warn_ack,
        "approval_fallback": receipt.approval_fallback,
        "interactive": receipt.interactive,
        "strict_warn_override": receipt.strict_warn_override,
        "created_unix_ms": receipt.created_unix_ms,
        "expires_unix_ms": receipt.expires_unix_ms,
    });
    let identity_object = identity
        .as_object_mut()
        .expect("static receipt identity is an object");
    if !receipt.interactive_comments {
        identity_object.insert(
            "interactive_comments".to_string(),
            serde_json::Value::Bool(false),
        );
    }
    if receipt.offline {
        identity_object.insert("offline".to_string(), serde_json::Value::Bool(true));
    }
    if let Some(digest) = &receipt.cwd_sha256 {
        identity_object.insert(
            "cwd_sha256".to_string(),
            serde_json::Value::String(digest.clone()),
        );
    }
    if let Some(binding) = &receipt.cwd_binding_sha256 {
        identity_object.insert(
            "cwd_binding_sha256".to_string(),
            serde_json::Value::String(binding.clone()),
        );
    }
    if let Some(binding) = &receipt.command_binding_sha256 {
        identity_object.insert(
            "command_binding_sha256".to_string(),
            serde_json::Value::String(binding.clone()),
        );
    }
    identity
}

fn secret_seal(token: &str, domain: &str, value: &serde_json::Value) -> String {
    let canonical = crate::audit::canonical_json_for_hash(value);
    sha256_hex(format!("{domain}\0{token}\0{canonical}").as_bytes())
}

#[cfg(unix)]
#[derive(Debug)]
enum ShellProcessLookupError {
    // Only the Linux, Android and macOS identity readers can report a vanished shell;
    // other Unix targets (the BSDs) refuse registration outright.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android", target_os = "macos")),
        allow(dead_code)
    )]
    Missing,
    Rejected(String),
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn validate_shell_pid(shell_pid: u32) -> Result<libc::pid_t, String> {
    if shell_pid <= 1 || shell_pid > libc::pid_t::MAX as u32 {
        return Err("shell receipt registration has an invalid shell PID".to_string());
    }
    Ok(shell_pid as libc::pid_t)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_linux_process_file(path: &Path, cap: u64) -> Result<String, ShellProcessLookupError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ShellProcessLookupError::Missing
            } else {
                ShellProcessLookupError::Rejected(format!(
                    "inspect registered shell process: {error}"
                ))
            }
        })?;
    let mut bytes = Vec::new();
    file.take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            ShellProcessLookupError::Rejected(format!("read registered shell process: {error}"))
        })?;
    if bytes.is_empty() || bytes.len() as u64 > cap {
        return Err(ShellProcessLookupError::Rejected(
            "registered shell process identity is empty or oversized".to_string(),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        ShellProcessLookupError::Rejected(
            "registered shell process identity is not UTF-8".to_string(),
        )
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn linux_process_start(path: &Path) -> Result<(char, String), ShellProcessLookupError> {
    let stat = read_linux_process_file(path, 8 * 1024)?;
    let command_end = stat.rfind(')').ok_or_else(|| {
        ShellProcessLookupError::Rejected(
            "registered shell process stat record is malformed".to_string(),
        )
    })?;
    let fields: Vec<&str> = stat[command_end + 1..].split_whitespace().collect();
    if fields.len() <= 19 {
        return Err(ShellProcessLookupError::Rejected(
            "registered shell process stat record is truncated".to_string(),
        ));
    }
    let state = fields[0].chars().next().ok_or_else(|| {
        ShellProcessLookupError::Rejected("registered shell process state is missing".to_string())
    })?;
    let start_ticks = fields[19];
    if start_ticks.is_empty() || !start_ticks.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ShellProcessLookupError::Rejected(
            "registered shell process start identity is malformed".to_string(),
        ));
    }
    Ok((state, start_ticks.to_string()))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn shell_process_identity(shell_pid: u32) -> Result<ShellProcessIdentity, ShellProcessLookupError> {
    validate_shell_pid(shell_pid).map_err(ShellProcessLookupError::Rejected)?;
    let process_root = PathBuf::from(format!("/proc/{shell_pid}"));
    let stat_path = process_root.join("stat");
    let (first_state, first_start) = linux_process_start(&stat_path)?;
    if first_state == 'Z' || first_state == 'X' {
        return Err(ShellProcessLookupError::Missing);
    }

    let status = read_linux_process_file(&process_root.join("status"), 64 * 1024)?;
    let effective_uid = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1))
        .and_then(|uid| uid.parse::<u32>().ok())
        .ok_or_else(|| {
            ShellProcessLookupError::Rejected(
                "registered shell process effective UID is malformed".to_string(),
            )
        })?;

    // Missing boot metadata says nothing about whether this PID exited.
    let boot_id = read_linux_process_file(Path::new("/proc/sys/kernel/random/boot_id"), 256)
        .map_err(|error| match error {
            ShellProcessLookupError::Missing => {
                ShellProcessLookupError::Rejected("Linux boot identity is unavailable".to_string())
            }
            other => other,
        })?;
    let boot_id = boot_id.trim();
    if boot_id.is_empty()
        || boot_id.len() > 64
        || !boot_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    {
        return Err(ShellProcessLookupError::Rejected(
            "Linux boot identity is malformed".to_string(),
        ));
    }

    let (second_state, second_start) = linux_process_start(&stat_path)?;
    if second_state == 'Z' || second_state == 'X' || second_start != first_start {
        return Err(ShellProcessLookupError::Missing);
    }
    Ok(ShellProcessIdentity {
        effective_uid,
        start_fingerprint: format!("linux:{boot_id}:{first_start}"),
    })
}

#[cfg(target_os = "macos")]
fn shell_process_identity(shell_pid: u32) -> Result<ShellProcessIdentity, ShellProcessLookupError> {
    let pid = validate_shell_pid(shell_pid).map_err(ShellProcessLookupError::Rejected)?;
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let expected = std::mem::size_of::<libc::proc_bsdinfo>();
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            expected as libc::c_int,
        )
    };
    if read == 0 {
        let error = std::io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ESRCH)
            || error.kind() == std::io::ErrorKind::NotFound
        {
            Err(ShellProcessLookupError::Missing)
        } else {
            Err(ShellProcessLookupError::Rejected(format!(
                "inspect registered shell process: {error}"
            )))
        };
    }
    if read != expected as libc::c_int {
        return Err(ShellProcessLookupError::Rejected(
            "registered shell process identity is truncated".to_string(),
        ));
    }
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != shell_pid || info.pbi_status == libc::SZOMB {
        return Err(ShellProcessLookupError::Missing);
    }
    Ok(ShellProcessIdentity {
        effective_uid: info.pbi_uid,
        start_fingerprint: format!("macos:{}:{}", info.pbi_start_tvsec, info.pbi_start_tvusec),
    })
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
fn shell_process_identity(
    _shell_pid: u32,
) -> Result<ShellProcessIdentity, ShellProcessLookupError> {
    Err(ShellProcessLookupError::Rejected(
        "protocol-v3 shell receipt registration is unsupported on this Unix platform".to_string(),
    ))
}

/// Kernel evidence of which program a live process runs. `exec` keeps the
/// process ID and the start time, so these alone cannot tell a shell from the
/// program that replaced it. This value stays the same until the process runs
/// `exec`, and nothing else a process does changes it.
///
/// `None` means that the kernel gave no answer. It never counts as a change.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn shell_image_fingerprint(shell_pid: u32) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    // The kernel writes the auxiliary vector once per `exec`. Its addresses
    // are randomized for every program start, separately for the stack, the
    // program, its loader and the vDSO. Without randomization the vector can
    // repeat; the replacement then looks unchanged and stays refused.
    const CAP: u64 = 4 * 1024;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("/proc/{shell_pid}/auxv"))
        .ok()?;
    let mut vector = Vec::new();
    file.take(CAP + 1).read_to_end(&mut vector).ok()?;
    let entry = 2 * std::mem::size_of::<libc::c_ulong>();
    if vector.is_empty() || vector.len() as u64 > CAP || vector.len() % entry != 0 {
        return None;
    }
    // Only the digest is stored: the addresses are private to the process.
    Some(format!("linux-auxv:{}", sha256_hex(&vector)))
}

#[cfg(target_os = "macos")]
fn shell_image_fingerprint(shell_pid: u32) -> Option<String> {
    // `struct proc_uniqidentifierinfo` in XNU's `proc_info_private.h`, where a
    // static assertion keeps its size.
    #[repr(C)]
    struct UniqueIdentifierInfo {
        executable_uuid: [u8; 16],
        unique_id: u64,
        parent_unique_id: u64,
        pid_version: i32,
        original_parent_pid_version: i32,
        reserved: [u64; 2],
    }
    const PROC_PIDUNIQIDENTIFIERINFO: libc::c_int = 17;

    let pid = validate_shell_pid(shell_pid).ok()?;
    let mut info = std::mem::MaybeUninit::<UniqueIdentifierInfo>::zeroed();
    let expected = std::mem::size_of::<UniqueIdentifierInfo>() as libc::c_int;
    // SAFETY: the buffer is `expected` bytes long and writable.
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDUNIQIDENTIFIERINFO,
            0,
            info.as_mut_ptr().cast(),
            expected,
        )
    };
    if read != expected {
        return None;
    }
    // SAFETY: zeroed, then filled by the kernel; every bit pattern is valid.
    let info = unsafe { info.assume_init() };
    // The kernel counts this version up at every `fork` and `exec`. Releases
    // that did not report it yet leave a reserved zero here.
    (info.pid_version != 0).then(|| format!("macos-pidversion:{}", info.pid_version))
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "macos"))
))]
fn shell_image_fingerprint(_shell_pid: u32) -> Option<String> {
    None
}

#[cfg(unix)]
fn shell_program(shell_pid: u32) -> Result<ShellProgram, ShellProcessLookupError> {
    let process = shell_process_identity(shell_pid)?;
    let image = shell_image_fingerprint(shell_pid);
    Ok(ShellProgram { process, image })
}

/// Whether both values are known, come from the same kind of evidence and
/// differ. Anything else is no proof of an `exec`.
#[cfg(unix)]
fn shell_image_was_replaced(recorded: Option<&str>, current: Option<&str>) -> bool {
    match (
        recorded.and_then(|image| image.split_once(':')),
        current.and_then(|image| image.split_once(':')),
    ) {
        (Some((kind, old)), Some((same_kind, new))) => kind == same_kind && old != new,
        _ => false,
    }
}

#[cfg(unix)]
fn current_tirith_executable_identity() -> Result<TirithExecutableIdentity, String> {
    let path = std::env::current_exe()
        .map_err(|error| format!("resolve current Tirith executable: {error}"))?;
    identity_for_launch_path(&path)
}

/// On macOS `current_exe` returns the launch path unresolved, so a symlinked
/// launch path (Homebrew's `/opt/homebrew/bin/tirith`, npm wrappers) would fail
/// the O_NOFOLLOW open below with ELOOP. Canonicalize first; a symlink swapped
/// in after canonicalization still fails closed on O_NOFOLLOW.
#[cfg(unix)]
fn identity_for_launch_path(path: &Path) -> Result<TirithExecutableIdentity, String> {
    let path = fs::canonicalize(path)
        .map_err(|error| format!("resolve current Tirith executable: {error}"))?;
    executable_identity_at(&path)
}

#[cfg(unix)]
fn executable_identity_at(path: &Path) -> Result<TirithExecutableIdentity, String> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("open current Tirith executable: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("inspect current Tirith executable: {error}"))?;
    if !metadata.is_file() {
        return Err("current Tirith executable is not a regular file".to_string());
    }
    let euid = unsafe { libc::geteuid() };
    if metadata.uid() != euid && metadata.uid() != 0 {
        return Err("current Tirith executable has an untrusted owner".to_string());
    }
    if metadata.mode() & 0o022 != 0 || metadata.mode() & 0o111 == 0 {
        return Err(
            "current Tirith executable is writable by group/other or is not executable".to_string(),
        );
    }
    let path_metadata = fs::symlink_metadata(path)
        .map_err(|error| format!("inspect current Tirith executable path: {error}"))?;
    if path_metadata.file_type().is_symlink()
        || !path_metadata.is_file()
        || path_metadata.dev() != metadata.dev()
        || path_metadata.ino() != metadata.ino()
    {
        return Err("current Tirith executable path changed while inspected".to_string());
    }
    Ok(TirithExecutableIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        size: metadata.size(),
        owner_uid: metadata.uid(),
        mode: metadata.mode(),
        modified_seconds: metadata.mtime(),
        modified_nanoseconds: metadata.mtime_nsec(),
        changed_seconds: metadata.ctime(),
        changed_nanoseconds: metadata.ctime_nsec(),
    })
}

#[cfg(unix)]
fn capability_identity(capability: &ShellHookCapability) -> serde_json::Value {
    let mut identity = serde_json::json!({
        "schema_version": capability.schema_version,
        "effective_uid": capability.effective_uid,
        "shell_pid": capability.shell_pid,
        "shell_start_fingerprint": capability.shell_start_fingerprint,
        "family": capability.family,
        "session_id": capability.session_id,
        "tirith_executable": capability.tirith_executable,
        "secret_sha256": capability.secret_sha256,
        "created_unix_ms": capability.created_unix_ms,
    });
    // Records without the value keep the identity that their seal was made of.
    if let Some(image) = &capability.shell_image_fingerprint {
        identity["shell_image_fingerprint"] = image.as_str().into();
    }
    identity
}

#[cfg(unix)]
fn refresh_capability_seal(capability: &mut ShellHookCapability, secret: &str) {
    capability.capability_seal_sha256 = secret_seal(
        secret,
        "tirith-shell-hook-capability-v3",
        &capability_identity(capability),
    );
}

#[cfg(unix)]
fn capability_record_binding_sha256(capability: &ShellHookCapability) -> String {
    let canonical = crate::audit::canonical_json_for_hash(&serde_json::json!({
        "identity": capability_identity(capability),
        "capability_seal_sha256": capability.capability_seal_sha256,
    }));
    sha256_hex(canonical.as_bytes())
}

#[cfg(unix)]
fn prepared_capability_anchor(
    effective_uid: u32,
    shell_pid: u32,
    shell_start_fingerprint: &str,
) -> Result<ShellHookCapabilityAnchor, String> {
    Ok(ShellHookCapabilityAnchor {
        schema_version: HOOK_CAPABILITY_ANCHOR_SCHEMA_VERSION,
        effective_uid,
        shell_pid,
        shell_start_fingerprint: shell_start_fingerprint.to_string(),
        state: ShellHookCapabilityAnchorState::Prepared {
            created_unix_ms: unix_time_ms()?,
        },
    })
}

#[cfg(unix)]
fn validate_capability_anchor_process(
    anchor: &ShellHookCapabilityAnchor,
    effective_uid: u32,
    shell_pid: u32,
    shell_start_fingerprint: &str,
) -> Result<(), String> {
    if anchor.schema_version != HOOK_CAPABILITY_ANCHOR_SCHEMA_VERSION {
        return Err("shell hook capability anchor schema is unsupported".to_string());
    }
    if anchor.effective_uid != effective_uid
        || anchor.shell_pid != shell_pid
        || anchor.shell_start_fingerprint != shell_start_fingerprint
    {
        return Err("shell hook capability anchor process identity changed".to_string());
    }
    Ok(())
}

#[cfg(unix)]
fn issued_capability_anchor(
    prepared: &ShellHookCapabilityAnchor,
    capability: &ShellHookCapability,
    capability_file_identity: FileIdentity,
) -> Result<ShellHookCapabilityAnchor, String> {
    validate_capability_anchor_process(
        prepared,
        capability.effective_uid,
        capability.shell_pid,
        &capability.shell_start_fingerprint,
    )?;
    if !matches!(
        &prepared.state,
        ShellHookCapabilityAnchorState::Prepared { .. }
    ) {
        return Err("shell hook capability anchor was already issued".to_string());
    }
    Ok(ShellHookCapabilityAnchor {
        schema_version: HOOK_CAPABILITY_ANCHOR_SCHEMA_VERSION,
        effective_uid: prepared.effective_uid,
        shell_pid: prepared.shell_pid,
        shell_start_fingerprint: prepared.shell_start_fingerprint.clone(),
        state: ShellHookCapabilityAnchorState::Issued {
            capability_binding_sha256: capability_record_binding_sha256(capability),
            capability_device: capability_file_identity.device,
            capability_inode: capability_file_identity.inode,
            issued_unix_ms: unix_time_ms()?,
        },
    })
}

#[cfg(unix)]
fn validate_issued_capability_anchor(
    anchor: &ShellHookCapabilityAnchor,
    capability: &ShellHookCapability,
    capability_file_identity: FileIdentity,
) -> Result<(), String> {
    validate_capability_anchor_process(
        anchor,
        capability.effective_uid,
        capability.shell_pid,
        &capability.shell_start_fingerprint,
    )?;
    let ShellHookCapabilityAnchorState::Issued {
        capability_binding_sha256,
        capability_device,
        capability_inode,
        ..
    } = &anchor.state
    else {
        return Err("shell hook capability anchor was not durably issued".to_string());
    };
    if !digest_is_valid(capability_binding_sha256)
        || capability_binding_sha256 != &capability_record_binding_sha256(capability)
        || *capability_device != capability_file_identity.device
        || *capability_inode != capability_file_identity.inode
    {
        return Err("shell hook capability anchor does not match its issued record".to_string());
    }
    Ok(())
}

#[cfg(unix)]
fn capability_key(effective_uid: u32, shell_pid: u32, shell_start_fingerprint: &str) -> String {
    sha256_hex(
        format!(
            "tirith-shell-hook-process-v3\0{effective_uid}\0{shell_pid}\0{shell_start_fingerprint}"
        )
        .as_bytes(),
    )
}

#[cfg(unix)]
fn capability_paths_for_key(directory: &Path, key: &str) -> (PathBuf, PathBuf) {
    (
        directory.join(format!(".hook-{key}.capability")),
        directory.join(format!(".hook-{key}.capability.lock")),
    )
}

#[cfg(unix)]
fn capability_paths(
    effective_uid: u32,
    shell_pid: u32,
    shell_start_fingerprint: &str,
) -> Result<(PathBuf, PathBuf), String> {
    let directory = receipt_directory()?;
    // The anchor is intentionally process-scoped, rather than session-scoped.
    // New hooks give nested interactive shells fresh session IDs. Even an
    // older hook sharing an inherited ID has a different PID/start identity and
    // receives an independent one-time bearer. Family, session, and executable
    // remain sealed inside the single record for this process. Changing any
    // of them cannot mint a second bearer for the same live shell. An in-place
    // `exec` retains that identity and so this path, but not the program that
    // held the bearer. Registration retires the old pair first, and only when
    // the kernel proves the replacement (`shell_image_fingerprint`).
    let key = capability_key(effective_uid, shell_pid, shell_start_fingerprint);
    Ok(capability_paths_for_key(&directory, &key))
}

/// Capability use only inspects existing private directories. Provisioning and
/// permission migration belong to explicit registration, never revalidation.
#[cfg(unix)]
fn existing_capability_paths(
    effective_uid: u32,
    shell_pid: u32,
    shell_start_fingerprint: &str,
) -> Result<(PathBuf, PathBuf), String> {
    let receipts = existing_receipt_directory(effective_uid)?
        .ok_or_else(|| "existing shell capability directory is unavailable".to_string())?;
    let key = capability_key(effective_uid, shell_pid, shell_start_fingerprint);
    Ok(capability_paths_for_key(&receipts, &key))
}

/// The private receipt directory, or `None` when it (or its parent) was never
/// provisioned. Never creates or repairs anything.
#[cfg(unix)]
fn existing_receipt_directory(effective_uid: u32) -> Result<Option<PathBuf>, String> {
    use std::os::unix::fs::MetadataExt as _;

    let root = crate::policy::state_dir()
        .ok_or_else(|| "cannot resolve existing shell capability state".to_string())?;
    let sessions = root.join("sessions");
    let receipts = sessions.join("execution-receipts");
    for (directory, receipt_directory) in [(&sessions, false), (&receipts, true)] {
        let metadata = match fs::symlink_metadata(directory) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("existing shell capability directory is unavailable".to_string()),
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != effective_uid
            || metadata.mode() & 0o077 != 0
            || (receipt_directory && metadata.mode() & 0o777 != 0o700)
        {
            return Err("existing shell capability directory is not private".to_string());
        }
    }
    Ok(Some(receipts))
}

#[cfg(unix)]
fn lock_capability_file_for(file: &File, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| "shell hook capability lock deadline overflowed".to_string())?;
    loop {
        match file.try_lock_exclusive() {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("timed out acquiring shell hook capability lock".to_string());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("lock shell hook capability: {error}")),
        }
    }
}

#[cfg(unix)]
fn lock_capability_file(file: &File) -> Result<(), String> {
    lock_capability_file_for(file, RECEIPT_LOCK_TIMEOUT)
}

#[cfg(unix)]
fn read_capability_anchor(
    file: &File,
    length: u64,
) -> Result<(ShellHookCapabilityAnchor, u64), String> {
    if length == 0 || length > HOOK_CAPABILITY_ANCHOR_FILE_CAP {
        return Err("shell hook capability anchor is empty or oversized".to_string());
    }
    let mut reader = file;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|error| format!("seek shell hook capability anchor: {error}"))?;
    let mut bytes = Vec::with_capacity(length as usize);
    reader
        .take(HOOK_CAPABILITY_ANCHOR_FILE_CAP + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read shell hook capability anchor: {error}"))?;
    if bytes.len() as u64 > HOOK_CAPABILITY_ANCHOR_FILE_CAP {
        return Err("shell hook capability anchor grew beyond its size limit".to_string());
    }
    let anchor = serde_json::from_slice(&bytes)
        .map_err(|error| private_json_error("shell hook capability anchor", error))?;
    Ok((anchor, bytes.len() as u64))
}

/// Requires the anchor lock. No cooperating writer can change the length
/// between the observation and this read. The unlocked status query must not
/// use this check: a registration can legitimately finish while it reads.
#[cfg(unix)]
fn read_locked_capability_anchor(
    file: &ReceiptLock,
    length: u64,
) -> Result<ShellHookCapabilityAnchor, String> {
    let (anchor, read) = read_capability_anchor(file, length)?;
    if read != length {
        return Err("shell hook capability anchor changed length during read".to_string());
    }
    Ok(anchor)
}

#[cfg(unix)]
fn publish_capability_anchor(
    path: &Path,
    file: &File,
    expected_identity: FileIdentity,
    anchor: &ShellHookCapabilityAnchor,
) -> Result<(), String> {
    let bytes = serde_json::to_vec(anchor)
        .map_err(|error| format!("serialize shell hook capability anchor: {error}"))?;
    if bytes.is_empty() || bytes.len() as u64 > HOOK_CAPABILITY_ANCHOR_FILE_CAP {
        return Err("serialized shell hook capability anchor exceeds its size limit".to_string());
    }
    if path_identity(path, "shell hook capability anchor")? != expected_identity
        || secure_regular_identity(file, "shell hook capability anchor")? != expected_identity
    {
        return Err("shell hook capability anchor changed before publication".to_string());
    }
    file.set_len(0)
        .map_err(|error| format!("truncate shell hook capability anchor: {error}"))?;
    let mut writer = file;
    writer
        .seek(SeekFrom::Start(0))
        .map_err(|error| format!("seek shell hook capability anchor: {error}"))?;
    writer
        .write_all(&bytes)
        .map_err(|error| format!("write shell hook capability anchor: {error}"))?;
    Flush::Order
        .file(file)
        .map_err(|error| format!("sync shell hook capability anchor: {error}"))?;
    if path_identity(path, "shell hook capability anchor")? != expected_identity
        || secure_regular_identity(file, "shell hook capability anchor")? != expected_identity
    {
        return Err("shell hook capability anchor changed during publication".to_string());
    }
    Ok(())
}

#[cfg(unix)]
fn create_capability_anchor(
    path: &Path,
    prepared: &ShellHookCapabilityAnchor,
) -> Result<ReceiptLock, String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                "shell hook process already has a protocol-v3 registration".to_string()
            } else {
                format!("create shell hook capability anchor: {error}")
            }
        })?;
    let identity = secure_regular_identity(&file, "shell hook capability anchor")?;
    lock_capability_file(&file)?;
    let file = ReceiptLock(file);
    if path_identity(path, "shell hook capability anchor")? != identity {
        return Err("shell hook capability anchor changed while locked".to_string());
    }
    publish_capability_anchor(path, &file, identity, prepared)?;
    Flush::Order
        .parent(path)
        .map_err(|error| format!("sync shell hook capability anchor directory: {error}"))?;
    Ok(file)
}

#[cfg(unix)]
struct LockedCapabilityAnchor {
    file: ReceiptLock,
    identity: FileIdentity,
    length: u64,
}

#[cfg(unix)]
impl LockedCapabilityAnchor {
    // The post-lock length is for this first read only. Registration extracts
    // the file and takes a fresh observation after publishing the Issued state.
    fn read(&self) -> Result<ShellHookCapabilityAnchor, String> {
        read_locked_capability_anchor(&self.file, self.length)
    }
}

#[cfg(unix)]
fn open_capability_anchor(path: &Path) -> Result<LockedCapabilityAnchor, String> {
    open_capability_anchor_for(path, RECEIPT_LOCK_TIMEOUT)
}

#[cfg(unix)]
fn open_capability_anchor_for(
    path: &Path,
    timeout: Duration,
) -> Result<LockedCapabilityAnchor, String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| format!("open shell hook capability anchor: {error}"))?;
    secure_regular_identity(&file, "shell hook capability anchor")?;
    #[cfg(test)]
    test_io::boundary("capability-anchor-opened");
    lock_capability_file_for(&file, timeout)?;
    let file = ReceiptLock(file);
    let named = path_identity(path, "shell hook capability anchor")?;
    let (identity, length) =
        secure_regular_identity_and_length(&file, "shell hook capability anchor")?;
    if named != identity {
        return Err("shell hook capability anchor changed while locked".to_string());
    }
    Ok(LockedCapabilityAnchor {
        file,
        identity,
        length,
    })
}

#[cfg(unix)]
fn open_or_create_capability_anchor(
    path: &Path,
    prepared: &ShellHookCapabilityAnchor,
) -> Result<(ReceiptLock, ShellHookCapabilityAnchor), String> {
    match create_capability_anchor(path, prepared) {
        Ok(file) => Ok((file, prepared.clone())),
        Err(error) if error.contains("already has a protocol-v3 registration") => {
            // Registry locking prevents a concurrent creator from reaching this
            // branch. A surviving Prepared marker is therefore a registration
            // that failed before returning a bearer and can be resumed under
            // the same inode lock. Issued and malformed markers stay terminal.
            let locked = open_capability_anchor(path)?;
            let anchor = locked.read()?;
            validate_capability_anchor_process(
                &anchor,
                prepared.effective_uid,
                prepared.shell_pid,
                &prepared.shell_start_fingerprint,
            )?;
            Ok((locked.file, anchor))
        }
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn open_capability_registry_lock(directory: &Path) -> Result<ReceiptLock, String> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    // The receipt directory is already a durable, owner-only identity shared
    // by every capability operation. Lock that inode directly instead of
    // creating a persistent registry-lock pathname before any bearer has been
    // delivered. Invalid bearer lookups can therefore remain entirely
    // non-mutating while registration keeps the same cross-process exclusion.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory)
        .map_err(|error| format!("open shell hook capability registry directory: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("inspect shell hook capability registry directory: {error}"))?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(
            "shell hook capability registry directory is not owner-only mode 0700".to_string(),
        );
    }
    let identity = FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    lock_capability_file(&file)?;
    let file = ReceiptLock(file);
    let path_metadata = fs::symlink_metadata(directory).map_err(|error| {
        format!("inspect shell hook capability registry directory path: {error}")
    })?;
    if path_metadata.file_type().is_symlink()
        || !path_metadata.is_dir()
        || path_metadata.uid() != unsafe { libc::geteuid() }
        || path_metadata.mode() & 0o777 != 0o700
        || path_metadata.dev() != identity.device
        || path_metadata.ino() != identity.inode
    {
        return Err("shell hook capability registry directory changed while locked".to_string());
    }
    Ok(file)
}

#[cfg(unix)]
fn read_capability(path: &Path) -> Result<(ShellHookCapability, FileIdentity), String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("open shell hook capability: {error}"))?;
    let (identity, length) = secure_regular_identity_and_length(&file, "shell hook capability")?;
    if length == 0 || length > HOOK_CAPABILITY_FILE_CAP {
        return Err("shell hook capability is empty or oversized".to_string());
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(HOOK_CAPABILITY_FILE_CAP + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("read shell hook capability: {error}"))?;
    if bytes.len() as u64 > HOOK_CAPABILITY_FILE_CAP {
        return Err("shell hook capability grew beyond its size limit".to_string());
    }
    let capability = serde_json::from_slice(&bytes)
        .map_err(|error| private_json_error("shell hook capability", error))?;
    #[cfg(test)]
    test_io::reader(test_io::Reader::Capability);
    Ok((capability, identity))
}

#[cfg(unix)]
fn publish_capability(path: &Path, capability: &ShellHookCapability) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    match fs::symlink_metadata(path) {
        Ok(_) => return Err("shell hook capability path already exists".to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("inspect shell hook capability path: {error}")),
    }
    let bytes = serde_json::to_vec(capability)
        .map_err(|error| format!("serialize shell hook capability: {error}"))?;
    if bytes.is_empty() || bytes.len() as u64 > HOOK_CAPABILITY_FILE_CAP {
        return Err("serialized shell hook capability exceeds its size limit".to_string());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "shell hook capability path has no parent".to_string())?;
    let temporary = parent.join(format!(
        ".hook-capability-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(|error| format!("create shell hook capability temp file: {error}"))?;
    let result = (|| {
        let identity = secure_regular_identity(&file, "shell hook capability temp file")?;
        file.write_all(&bytes)
            .map_err(|error| format!("write shell hook capability temp file: {error}"))?;
        Flush::Order
            .file(&file)
            .map_err(|error| format!("sync shell hook capability temp file: {error}"))?;
        fs::rename(&temporary, path)
            .map_err(|error| format!("publish shell hook capability: {error}"))?;
        if path_identity(path, "shell hook capability")? != identity {
            return Err(
                "published shell hook capability does not identify its temp file".to_string(),
            );
        }
        Flush::Order
            .parent(path)
            .map_err(|error| format!("sync shell hook capability directory: {error}"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(unix)]
fn validate_capability_session(session_id: &str) -> Result<(), String> {
    if crate::session_warnings::session_state_path(session_id).is_none() {
        return Err("shell hook capability has an invalid session id".to_string());
    }
    if crate::session::resolve_session_id() != session_id {
        return Err("shell hook capability belongs to a different session".to_string());
    }
    Ok(())
}

#[cfg(unix)]
fn validate_capability_record(
    capability: &ShellHookCapability,
    secret: &str,
    shell_pid: u32,
    family: ShellHookFamily,
    session_id: &str,
    shell: &ShellProgram,
    executable_identity: &TirithExecutableIdentity,
) -> Result<(), String> {
    if capability.schema_version != HOOK_CAPABILITY_SCHEMA_VERSION {
        return Err("shell hook capability schema is unsupported".to_string());
    }
    if capability.effective_uid != unsafe { libc::geteuid() }
        || capability.effective_uid != shell.process.effective_uid
        || capability.shell_pid != shell_pid
        || capability.shell_start_fingerprint != shell.process.start_fingerprint
    {
        return Err("shell hook capability process identity changed".to_string());
    }
    if shell_image_was_replaced(
        capability.shell_image_fingerprint.as_deref(),
        shell.image.as_deref(),
    ) {
        return Err("shell hook capability belongs to a program that exec replaced".to_string());
    }
    if capability.family != family {
        return Err("shell hook capability belongs to a different shell family".to_string());
    }
    if capability.session_id != session_id {
        return Err("shell hook capability belongs to a different session".to_string());
    }
    if &capability.tirith_executable != executable_identity {
        return Err(
            "shell hook capability belongs to a different Tirith executable. Tirith was \
             updated or replaced while this terminal was open; open a new terminal"
                .to_string(),
        );
    }
    if !digest_is_valid(&capability.secret_sha256)
        || !digest_is_valid(&capability.capability_seal_sha256)
        || capability.secret_sha256 != sha256_hex(secret.as_bytes())
    {
        return Err("shell hook capability secret is invalid".to_string());
    }
    let expected_seal = secret_seal(
        secret,
        "tirith-shell-hook-capability-v3",
        &capability_identity(capability),
    );
    if capability.capability_seal_sha256 != expected_seal {
        return Err("shell hook capability seal is invalid".to_string());
    }
    Ok(())
}

#[cfg(unix)]
fn hook_capability_key(name: &str) -> Option<&str> {
    let key = name.strip_prefix(".hook-")?.strip_suffix(".capability")?;
    digest_is_valid(key).then_some(key)
}

#[cfg(unix)]
fn hook_capability_lock_key(name: &str) -> Option<&str> {
    let key = name
        .strip_prefix(".hook-")?
        .strip_suffix(".capability.lock")?;
    digest_is_valid(key).then_some(key)
}

#[cfg(unix)]
fn capability_process_is_stale(capability: &ShellHookCapability) -> bool {
    capability_process_binding_is_stale(
        capability.effective_uid,
        capability.shell_pid,
        &capability.shell_start_fingerprint,
    ) || capability_program_was_replaced(capability)
}

/// The program evidence that a registration keeps. Bash keeps none: its reviewed
/// contract (INV-19, `shell_registration`) refuses to replace the registration of
/// a live process, also after `exec`. Without evidence that rule stays in force.
#[cfg(unix)]
fn recorded_shell_image(family: ShellHookFamily, shell: &ShellProgram) -> Option<String> {
    match family {
        ShellHookFamily::Bash => None,
        ShellHookFamily::Zsh | ShellHookFamily::Fish => shell.image.clone(),
    }
}

/// The process still runs, but `exec` replaced the program that registered.
/// The bearer existed only in the memory of that program, so its registration
/// is as finished as after an exit. A child of the same live shell cannot
/// cause this: only the shell itself can run `exec` in its own process.
#[cfg(unix)]
fn capability_program_was_replaced(capability: &ShellHookCapability) -> bool {
    shell_image_was_replaced(
        capability.shell_image_fingerprint.as_deref(),
        shell_image_fingerprint(capability.shell_pid).as_deref(),
    )
}

#[cfg(unix)]
fn capability_anchor_process_is_stale(anchor: &ShellHookCapabilityAnchor) -> bool {
    capability_process_binding_is_stale(
        anchor.effective_uid,
        anchor.shell_pid,
        &anchor.shell_start_fingerprint,
    )
}

#[cfg(unix)]
fn capability_process_binding_is_stale(
    effective_uid: u32,
    shell_pid: u32,
    shell_start_fingerprint: &str,
) -> bool {
    match shell_process_identity(shell_pid) {
        Err(ShellProcessLookupError::Missing) => true,
        Err(ShellProcessLookupError::Rejected(_)) => false,
        Ok(identity) => {
            identity.effective_uid != effective_uid
                || identity.start_fingerprint != shell_start_fingerprint
        }
    }
}

#[cfg(unix)]
fn capability_key_matches_record(key: &str, capability: &ShellHookCapability) -> bool {
    capability.schema_version == HOOK_CAPABILITY_SCHEMA_VERSION
        && key
            == capability_key(
                capability.effective_uid,
                capability.shell_pid,
                &capability.shell_start_fingerprint,
            )
}

#[cfg(unix)]
fn capability_key_matches_anchor(key: &str, anchor: &ShellHookCapabilityAnchor) -> bool {
    anchor.schema_version == HOOK_CAPABILITY_ANCHOR_SCHEMA_VERSION
        && key
            == capability_key(
                anchor.effective_uid,
                anchor.shell_pid,
                &anchor.shell_start_fingerprint,
            )
}

#[cfg(unix)]
fn remove_capability_pair_locked(
    capability_path: &Path,
    capability_identity: FileIdentity,
    anchor_path: &Path,
    anchor: &File,
    state: &ShellHookCapabilityAnchorState,
) -> Result<(), String> {
    if path_identity(capability_path, "stale shell hook capability")? != capability_identity {
        return Err("stale shell hook capability changed while locked".to_string());
    }
    let anchor_identity = secure_regular_identity(anchor, "stale shell hook capability anchor")?;
    if path_identity(anchor_path, "stale shell hook capability anchor")? != anchor_identity {
        return Err("stale shell hook capability anchor changed while locked".to_string());
    }
    // An interruption can leave the second file behind. Keep the one that the
    // next registration can still clear. A Prepared anchor can be resumed. An
    // Issued one does not say which program it belonged to, so it would lock
    // out a process that lives on after `exec`.
    let order = match state {
        ShellHookCapabilityAnchorState::Prepared { .. } => [capability_path, anchor_path],
        ShellHookCapabilityAnchorState::Issued { .. } => [anchor_path, capability_path],
    };
    for path in order {
        fs::remove_file(path)
            .map_err(|error| format!("remove stale shell hook capability pair: {error}"))?;
    }
    Flush::Order
        .parent(anchor_path)
        .map_err(|error| format!("sync stale shell hook capability removal: {error}"))
}

#[cfg(unix)]
fn remove_orphan_capability_anchor(anchor_path: &Path, anchor: &File) -> Result<(), String> {
    let anchor_identity = secure_regular_identity(anchor, "orphan shell hook capability anchor")?;
    if path_identity(anchor_path, "orphan shell hook capability anchor")? != anchor_identity {
        return Err("orphan shell hook capability anchor changed while locked".to_string());
    }
    fs::remove_file(anchor_path)
        .map_err(|error| format!("remove orphan shell hook capability anchor: {error}"))?;
    Flush::Order
        .parent(anchor_path)
        .map_err(|error| format!("sync orphan shell hook capability anchor removal: {error}"))
}

#[cfg(unix)]
fn cleanup_hook_capabilities_locked(directory: &Path) -> Result<(), String> {
    // Callers hold the registry lock before this function takes any process
    // anchor. This fixed registry -> process-anchor order is also used by
    // registration, so cleanup cannot deadlock a concurrent publisher.
    // Unreadable or malformed state is retained fail-closed.
    let mut outstanding_acks = None;
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("scan shell hook capabilities: {error}"))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("read shell hook capability entry: {error}"))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(key) = hook_capability_key(name) else {
            continue;
        };
        let anchor_path = directory.join(format!(".hook-{key}.capability.lock"));
        let Ok((capability, capability_identity)) = read_capability(&path) else {
            continue;
        };
        if path_identity(&path, "shell hook capability cleanup")? != capability_identity
            || !capability_key_matches_record(key, &capability)
        {
            continue;
        }
        let anchor_missing = match fs::symlink_metadata(&anchor_path) {
            Ok(_) => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => continue,
        };
        if anchor_missing {
            // A published capability without its anchor cannot be validated by
            // any caller. Remove it only when its self-consistent path identity
            // names a process that is now definitely stale.
            if !capability_process_is_stale(&capability) {
                continue;
            }
            if path_identity(&path, "orphan stale shell hook capability")? != capability_identity {
                continue;
            }
            fs::remove_file(&path)
                .map_err(|error| format!("remove orphan stale shell hook capability: {error}"))?;
            Flush::Order.parent(&path).map_err(|error| {
                format!("sync orphan stale shell hook capability removal: {error}")
            })?;
            continue;
        }
        let Ok(anchor) = open_capability_anchor_for(&anchor_path, Duration::from_millis(1)) else {
            continue;
        };
        let Ok(anchor_record) = anchor.read() else {
            continue;
        };
        if !capability_key_matches_anchor(key, &anchor_record) {
            continue;
        }
        let Ok((current, current_identity)) = read_capability(&path) else {
            continue;
        };
        if current_identity != capability_identity
            || path_identity(&path, "shell hook capability cleanup")? != current_identity
            || !capability_key_matches_record(key, &current)
        {
            continue;
        }
        let remove = match &anchor_record.state {
            ShellHookCapabilityAnchorState::Prepared { .. } => {
                // Publication may have completed, but a bearer is returned only
                // after this marker is durably advanced to Issued.
                validate_capability_anchor_process(
                    &anchor_record,
                    current.effective_uid,
                    current.shell_pid,
                    &current.shell_start_fingerprint,
                )
                .is_ok()
            }
            ShellHookCapabilityAnchorState::Issued { .. } => {
                if validate_issued_capability_anchor(&anchor_record, &current, current_identity)
                    .is_err()
                    || !capability_process_is_stale(&current)
                {
                    continue;
                }
                // The preceding receipt sweep may have found a locked ACK.
                // Preserve its sole stale-owner proof for the next sweep.
                let owners = match &outstanding_acks {
                    Some(owners) => owners,
                    None => outstanding_acks.insert(outstanding_ack_owners(directory)?),
                };
                !owners.contains(&current.secret_sha256)
            }
        };
        if remove {
            remove_capability_pair_locked(
                &path,
                current_identity,
                &anchor_path,
                &anchor.file,
                &anchor_record.state,
            )?;
        }
        drop(anchor);
    }

    // An orphan Prepared marker proves no bearer was returned, but remains while
    // its process is live so that registration can resume under the same inode.
    // Issued is the durable one-time tombstone. Either marker is retired only
    // once its exact process identity is definitely stale; missing/malformed
    // markers are retained fail-closed.
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("scan shell hook capability anchors: {error}"))?;
    for entry in entries {
        let entry =
            entry.map_err(|error| format!("read shell hook capability anchor entry: {error}"))?;
        let anchor_path = entry.path();
        let Some(name) = anchor_path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(key) = hook_capability_lock_key(name) else {
            continue;
        };
        let capability_path = directory.join(format!(".hook-{key}.capability"));
        if fs::symlink_metadata(&capability_path).is_ok() {
            continue;
        }
        let Ok(anchor) = open_capability_anchor_for(&anchor_path, Duration::from_millis(1)) else {
            continue;
        };
        if fs::symlink_metadata(&capability_path).is_ok() {
            continue;
        }
        let Ok(anchor_record) = anchor.read() else {
            continue;
        };
        if !capability_key_matches_anchor(key, &anchor_record) {
            continue;
        }
        let removable = capability_anchor_process_is_stale(&anchor_record);
        if removable {
            remove_orphan_capability_anchor(&anchor_path, &anchor.file)?;
        }
        drop(anchor);
    }

    // Atomic publication can strand a random temp file. It carries no bearer
    // and is never a valid lookup target, so the existing private-file and age
    // checks are sufficient to bound crash debris without touching live work.
    let now = unix_time_ms()?;
    let retention_ms = u64::try_from(TERMINAL_RETENTION.as_millis()).unwrap_or(u64::MAX);
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("scan shell hook capability temp files: {error}"))?;
    for entry in entries {
        let entry = entry
            .map_err(|error| format!("read shell hook capability temp-file entry: {error}"))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let temporary_key = name
            .strip_prefix(".hook-capability-")
            .and_then(|value| value.strip_suffix(".tmp"));
        if temporary_key.is_some_and(|key| crate::util::is_lower_hex(key, 32))
            && stale_private_regular_file(&path, now, retention_ms)
        {
            fs::remove_file(&path).map_err(|error| {
                format!("remove stale shell hook capability temp file: {error}")
            })?;
            Flush::Order.parent(&path).map_err(|error| {
                format!("sync stale shell hook capability temp-file removal: {error}")
            })?;
        }
    }

    let mut capabilities = 0usize;
    let mut anchors = 0usize;
    let mut temporary_files = 0usize;
    for entry in fs::read_dir(directory)
        .map_err(|error| format!("rescan shell hook capability artifacts: {error}"))?
    {
        let entry =
            entry.map_err(|error| format!("read shell hook capability artifact: {error}"))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if hook_capability_key(name).is_some() {
            capabilities = capabilities.saturating_add(1);
        } else if hook_capability_lock_key(name).is_some() {
            anchors = anchors.saturating_add(1);
        } else if name.starts_with(".hook-capability-") && name.ends_with(".tmp") {
            temporary_files = temporary_files.saturating_add(1);
        }
    }
    if capabilities >= MAX_HOOK_CAPABILITIES
        || anchors >= MAX_HOOK_CAPABILITIES
        || temporary_files >= MAX_HOOK_CAPABILITIES
    {
        return Err("live shell hook capability capacity is exhausted".to_string());
    }
    Ok(())
}

#[cfg(all(unix, test))]
fn cleanup_hook_capabilities(directory: &Path) -> Result<(), String> {
    let _registry = open_capability_registry_lock(directory)?;
    cleanup_hook_capabilities_locked(directory)
}

/// Register exactly one capability for a live shell process identity and
/// return its bearer only after the durable issued marker is complete.
pub fn register_shell_hook_instance(
    shell_pid: u32,
    family: ShellHookFamily,
    session_id: &str,
) -> Result<String, String> {
    register_shell_hook_instance_with_delivery(shell_pid, family, session_id, |secret| {
        Ok(secret.to_string())
    })
}

/// Register a capability and synchronously deliver its bearer before making
/// it usable. `deliver` runs while the registry and process-anchor locks are
/// held and must return `Ok` only after its output is durably handed off (for
/// example, after writing and flushing stdout). It must not re-enter shell
/// capability APIs. A delivery failure removes the still-Prepared capability
/// pair when possible; any retained Prepared state remains unusable and is
/// recovered by a later registration attempt.
pub fn register_shell_hook_instance_with_delivery<T, F>(
    shell_pid: u32,
    family: ShellHookFamily,
    session_id: &str,
    deliver: F,
) -> Result<T, String>
where
    F: FnOnce(&str) -> Result<T, String>,
{
    #[cfg(not(unix))]
    {
        let _ = (shell_pid, family, session_id, deliver);
        return Err("strict shell execution receipts are unsupported on this platform".to_string());
    }

    #[cfg(unix)]
    {
        validate_capability_session(session_id)?;
        let actual_parent_pid = unsafe { libc::getppid() };
        if actual_parent_pid <= 1 || shell_pid != actual_parent_pid as u32 {
            return Err(
                "shell hook registration target is not the Tirith process's actual parent"
                    .to_string(),
            );
        }
        let shell = shell_program(shell_pid).map_err(|error| match error {
            ShellProcessLookupError::Missing => {
                "shell hook registration target is not a live process".to_string()
            }
            ShellProcessLookupError::Rejected(detail) => detail,
        })?;
        let effective_uid = unsafe { libc::geteuid() };
        if shell.process.effective_uid != effective_uid {
            return Err("shell hook registration target has a different effective UID".to_string());
        }
        let executable_identity = current_tirith_executable_identity()?;
        let directory = receipt_directory()?;
        // A new shell registration is an early post-upgrade maintenance
        // boundary. Cleanup can remove expired current receipts, but legacy
        // receipts require bearer-token authentication and are retired only on
        // direct access. Never nest the independent registries.
        {
            let receipt_registry = open_receipt_registry_lock(&directory)?;
            cleanup_receipts_locked(&directory, None)?;
            drop(receipt_registry);
        }
        // Lock order is global registry -> process anchor. Holding the registry
        // through count, publication, and the issued-marker fsync turns the
        // capacity limit into a real bound across different shell processes.
        let _registry = open_capability_registry_lock(&directory)?;
        cleanup_hook_capabilities_locked(&directory)?;
        let (capability_path, anchor_path) =
            capability_paths(effective_uid, shell_pid, &shell.process.start_fingerprint)?;
        match fs::symlink_metadata(&capability_path) {
            Ok(_) => {
                return Err("shell hook process already has a protocol-v3 registration".to_string())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("inspect shell hook capability path: {error}"));
            }
        }
        let prepared_anchor =
            prepared_capability_anchor(effective_uid, shell_pid, &shell.process.start_fingerprint)?;
        let (_anchor, anchor_record) =
            open_or_create_capability_anchor(&anchor_path, &prepared_anchor)?;
        let anchor_identity = secure_regular_identity(&_anchor, "shell hook capability anchor")?;
        if matches!(
            &anchor_record.state,
            ShellHookCapabilityAnchorState::Issued { .. }
        ) {
            return Err("shell hook process already has a protocol-v3 registration".to_string());
        }
        match fs::symlink_metadata(&capability_path) {
            Ok(_) => {
                return Err("shell hook process already has a protocol-v3 registration".to_string())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!("inspect shell hook capability path: {error}"));
            }
        }

        let confirmed_identity = shell_program(shell_pid).map_err(|error| match error {
            ShellProcessLookupError::Missing => {
                "shell hook registration target exited during registration".to_string()
            }
            ShellProcessLookupError::Rejected(detail) => detail,
        })?;
        if confirmed_identity != shell {
            return Err("shell hook registration target changed identity".to_string());
        }

        let mut random = [0u8; 32];
        getrandom::fill(&mut random)
            .map_err(|error| format!("generate shell hook capability: {error}"))?;
        let secret = hex_lower(&random);
        let mut capability = ShellHookCapability {
            schema_version: HOOK_CAPABILITY_SCHEMA_VERSION,
            effective_uid,
            shell_pid,
            shell_start_fingerprint: shell.process.start_fingerprint.clone(),
            family,
            session_id: session_id.to_string(),
            tirith_executable: executable_identity.clone(),
            secret_sha256: sha256_hex(secret.as_bytes()),
            capability_seal_sha256: String::new(),
            created_unix_ms: unix_time_ms()?,
            shell_image_fingerprint: recorded_shell_image(family, &shell),
        };
        refresh_capability_seal(&mut capability, &secret);
        publish_capability(&capability_path, &capability)?;

        let (durable_capability, capability_file_identity) = read_capability(&capability_path)?;
        validate_capability_record(
            &durable_capability,
            &secret,
            shell_pid,
            family,
            session_id,
            &shell,
            &executable_identity,
        )?;

        let final_identity = shell_program(shell_pid).map_err(|error| match error {
            ShellProcessLookupError::Missing => {
                "shell hook registration target exited before registration completed".to_string()
            }
            ShellProcessLookupError::Rejected(detail) => detail,
        })?;
        if final_identity != shell {
            return Err("shell hook registration target changed before completion".to_string());
        }
        if path_identity(&anchor_path, "shell hook capability anchor")? != anchor_identity
            || path_identity(&capability_path, "shell hook capability")? != capability_file_identity
        {
            return Err("shell hook capability changed before registration completed".to_string());
        }
        let delivered = match deliver(&secret) {
            Ok(delivered) => delivered,
            Err(delivery_error) => {
                return match remove_capability_pair_locked(
                    &capability_path,
                    capability_file_identity,
                    &anchor_path,
                    &_anchor,
                    &anchor_record.state,
                ) {
                    Ok(()) => Err(format!(
                        "deliver shell hook capability bearer: {delivery_error}"
                    )),
                    Err(rollback_error) => Err(format!(
                        "deliver shell hook capability bearer: {delivery_error}; rollback of the Prepared capability failed: {rollback_error}"
                    )),
                };
            }
        };
        let issued_anchor = issued_capability_anchor(
            &anchor_record,
            &durable_capability,
            capability_file_identity,
        )?;
        publish_capability_anchor(&anchor_path, &_anchor, anchor_identity, &issued_anchor)?;
        let (_, length) =
            secure_regular_identity_and_length(&_anchor, "shell hook capability anchor")?;
        let durable_anchor = read_locked_capability_anchor(&_anchor, length)?;
        let (completed_capability, completed_capability_identity) =
            read_capability(&capability_path)?;
        if completed_capability_identity != capability_file_identity {
            return Err("shell hook capability changed after bearer delivery".to_string());
        }
        validate_capability_record(
            &completed_capability,
            &secret,
            shell_pid,
            family,
            session_id,
            &shell,
            &executable_identity,
        )?;
        validate_issued_capability_anchor(
            &durable_anchor,
            &completed_capability,
            completed_capability_identity,
        )?;

        let completed_identity = shell_program(shell_pid).map_err(|error| match error {
            ShellProcessLookupError::Missing => {
                "shell hook registration target exited after bearer delivery".to_string()
            }
            ShellProcessLookupError::Rejected(detail) => detail,
        })?;
        if completed_identity != shell
            || path_identity(&anchor_path, "shell hook capability anchor")? != anchor_identity
            || path_identity(&capability_path, "shell hook capability")? != capability_file_identity
        {
            return Err("shell hook capability changed after bearer delivery".to_string());
        }
        Ok(delivered)
    }
}

/// Whether a live shell runs a hook registered by this Tirith executable.
/// Loaded-hook evidence only: never interception or blocking proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HookFreshnessState {
    /// Registered by this exact executable.
    Current,
    /// Registered by a different or since-replaced executable.
    Stale,
    /// No completed protocol-v3 registration (Bash, Zsh, Fish) or hook load
    /// record (PowerShell, Nushell) for this shell.
    Unregistered,
    /// Not determinable (no shell identified, unsupported platform, or
    /// unreadable state).
    Unknown,
}

/// Which record a shell's hook writes when it loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookRegistration {
    /// Bash, Zsh and Fish: the protocol-v3 receipt capability.
    Capability,
    /// PowerShell and Nushell: a hook load record, which carries no bearer.
    Presence(HookPresenceFamily),
}

/// Read-only projection over the private hook capability and hook load
/// records. Secrets and seals are neither needed nor read; records of dead or
/// reused processes are ignored with the registry's own liveness test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HookFreshness {
    pub this_shell: HookFreshnessState,
    pub other_live_current: u32,
    pub other_live_stale: u32,
    pub scan_limited: bool,
}

impl HookFreshness {
    fn unknown() -> Self {
        Self {
            this_shell: HookFreshnessState::Unknown,
            other_live_current: 0,
            other_live_stale: 0,
            scan_limited: false,
        }
    }
}

/// `shell` is the caller's shell PID and the record its hook writes, when
/// known. A capability lookup never accepts a load record, and a load-record
/// lookup accepts only a record of the same family. Other live registered
/// shells of this user (either kind) are counted separately. Never creates,
/// repairs or locks state.
pub fn hook_freshness(shell: Option<(u32, HookRegistration)>) -> HookFreshness {
    #[cfg(not(unix))]
    {
        let _ = shell;
        HookFreshness::unknown()
    }
    #[cfg(unix)]
    {
        match current_tirith_executable_identity() {
            Ok(executable) => hook_freshness_for(shell, &executable),
            Err(_) => HookFreshness::unknown(),
        }
    }
}

#[cfg(unix)]
enum RegisteredHook {
    Absent,
    Invalid,
    Live { current: bool },
}

#[cfg(unix)]
fn registered_hook(
    directory: &Path,
    key: &str,
    effective_uid: u32,
    executable: &TirithExecutableIdentity,
) -> RegisteredHook {
    use std::os::unix::fs::OpenOptionsExt as _;

    let (capability_path, anchor_path) = capability_paths_for_key(directory, key);
    let capability = match fs::symlink_metadata(&capability_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return RegisteredHook::Absent
        }
        Err(_) => return RegisteredHook::Invalid,
        Ok(_) => match read_capability(&capability_path) {
            Ok((capability, _)) => capability,
            Err(_) => return RegisteredHook::Invalid,
        },
    };
    let live = matches!(
        shell_process_identity(capability.shell_pid),
        Ok(identity) if identity.effective_uid == capability.effective_uid
            && identity.start_fingerprint == capability.shell_start_fingerprint
    );
    if !capability_key_matches_record(key, &capability)
        || capability.effective_uid != effective_uid
        || !live
    {
        return RegisteredHook::Invalid;
    }
    // After `exec`, the program that runs now has not registered.
    if capability_program_was_replaced(&capability) {
        return RegisteredHook::Absent;
    }
    // A Prepared anchor is a registration that never delivered its bearer, so
    // the shell runs without a protocol-v3 hook instance.
    let anchor = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&anchor_path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return RegisteredHook::Absent
        }
        Err(_) => return RegisteredHook::Invalid,
    };
    let Ok((_, length)) =
        secure_regular_identity_and_length(&anchor, "shell hook capability anchor")
    else {
        return RegisteredHook::Invalid;
    };
    match read_capability_anchor(&anchor, length) {
        Ok((anchor, _))
            if matches!(anchor.state, ShellHookCapabilityAnchorState::Issued { .. })
                && validate_capability_anchor_process(
                    &anchor,
                    capability.effective_uid,
                    capability.shell_pid,
                    &capability.shell_start_fingerprint,
                )
                .is_ok() => {}
        Ok(_) => return RegisteredHook::Absent,
        Err(_) => return RegisteredHook::Invalid,
    }
    RegisteredHook::Live {
        current: capability.tirith_executable == *executable,
    }
}

#[cfg(unix)]
fn hook_freshness_for(
    shell: Option<(u32, HookRegistration)>,
    executable: &TirithExecutableIdentity,
) -> HookFreshness {
    let effective_uid = unsafe { libc::geteuid() };
    let mut result = HookFreshness::unknown();
    let this_key = shell.and_then(|(pid, registration)| match shell_process_identity(pid) {
        Ok(identity) if identity.effective_uid == effective_uid => Some((
            match registration {
                HookRegistration::Capability => {
                    capability_key(effective_uid, pid, &identity.start_fingerprint)
                }
                HookRegistration::Presence(_) => {
                    presence_key(effective_uid, pid, &identity.start_fingerprint)
                }
            },
            registration,
        )),
        _ => None,
    });
    // Never-provisioned receipt state means no hook ever registered here, even
    // when an unrelated session fallback created the parent directory.
    let directory = match existing_receipt_directory(effective_uid) {
        Ok(Some(directory)) => directory,
        outcome => {
            let never_provisioned = crate::policy::state_dir().is_some_and(|root| {
                fs::symlink_metadata(root.join("sessions").join("execution-receipts"))
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            });
            if this_key.is_some() && (outcome.is_ok() || never_provisioned) {
                result.this_shell = HookFreshnessState::Unregistered;
            }
            return result;
        }
    };
    if let Some((key, registration)) = &this_key {
        let registered = match registration {
            HookRegistration::Capability => {
                registered_hook(&directory, key, effective_uid, executable)
            }
            HookRegistration::Presence(family) => {
                registered_presence(&directory, key, effective_uid, executable, Some(*family))
            }
        };
        result.this_shell = match registered {
            RegisteredHook::Absent => HookFreshnessState::Unregistered,
            RegisteredHook::Invalid => HookFreshnessState::Unknown,
            RegisteredHook::Live { current: true } => HookFreshnessState::Current,
            RegisteredHook::Live { current: false } => HookFreshnessState::Stale,
        };
    }
    let Ok(entries) = fs::read_dir(&directory) else {
        return result;
    };
    // Each kind is bounded like its registry.
    let (mut capabilities, mut load_records) = (0usize, 0usize);
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let (key, presence) = if let Some(key) = hook_capability_key(name) {
            (key, false)
        } else if let Some(key) = hook_presence_key(name) {
            (key, true)
        } else {
            continue;
        };
        if this_key.as_ref().is_some_and(|(this, registration)| {
            this == key && matches!(registration, HookRegistration::Presence(_)) == presence
        }) {
            continue;
        }
        let examined = if presence {
            &mut load_records
        } else {
            &mut capabilities
        };
        *examined += 1;
        if *examined > MAX_HOOK_CAPABILITIES {
            result.scan_limited = true;
            break;
        }
        let registered = if presence {
            registered_presence(&directory, key, effective_uid, executable, None)
        } else {
            registered_hook(&directory, key, effective_uid, executable)
        };
        if let RegisteredHook::Live { current } = registered {
            if current {
                result.other_live_current = result.other_live_current.saturating_add(1);
            } else {
                result.other_live_stale = result.other_live_stale.saturating_add(1);
            }
        }
    }
    result
}

/// Validate a protocol-v3 bearer against its live shell and executable
/// identities. Receipt operations call this for every use; possession of an
/// unregistered 64-hex string is never sufficient.
pub fn validate_shell_hook_instance(
    secret: &str,
    shell_pid: u32,
    family: ShellHookFamily,
    session_id: &str,
) -> Result<(), String> {
    validate_shell_hook_instance_inner(secret, shell_pid, family, session_id, true)
}

// A retained context already authenticated its session at creation. Its
// revalidation must not invoke the session resolver's file-creating fallback.
fn validate_shell_hook_instance_inner(
    secret: &str,
    shell_pid: u32,
    family: ShellHookFamily,
    session_id: &str,
    resolve_current_session: bool,
) -> Result<(), String> {
    #[cfg(not(unix))]
    {
        let _ = (
            secret,
            shell_pid,
            family,
            session_id,
            resolve_current_session,
        );
        return Err("strict shell execution receipts are unsupported on this platform".to_string());
    }

    #[cfg(unix)]
    {
        validate_token(secret)
            .map_err(|_| "shell hook capability must be 256-bit lowercase hex".to_string())?;
        if resolve_current_session {
            validate_capability_session(session_id)?;
        } else if crate::session_warnings::session_state_path(session_id).is_none() {
            return Err("shell hook capability has an invalid session id".to_string());
        }
        let actual_parent_pid = unsafe { libc::getppid() };
        if actual_parent_pid <= 1 || shell_pid != actual_parent_pid as u32 {
            return Err(
                "shell hook capability is not being used by a direct child of its registered shell"
                    .to_string(),
            );
        }
        let shell = shell_program(shell_pid).map_err(|error| match error {
            ShellProcessLookupError::Missing => {
                "registered shell process is no longer live".to_string()
            }
            ShellProcessLookupError::Rejected(detail) => detail,
        })?;
        let effective_uid = unsafe { libc::geteuid() };
        if shell.process.effective_uid != effective_uid {
            return Err("registered shell process has a different effective UID".to_string());
        }
        let executable_identity = current_tirith_executable_identity()?;
        let (capability_path, anchor_path) =
            existing_capability_paths(effective_uid, shell_pid, &shell.process.start_fingerprint)?;
        let anchor = open_capability_anchor(&anchor_path)?;
        let anchor_record = anchor.read()?;
        let (capability, capability_file_identity) = read_capability(&capability_path)?;
        if path_identity(&capability_path, "shell hook capability")? != capability_file_identity {
            return Err("shell hook capability path changed while locked".to_string());
        }
        validate_capability_record(
            &capability,
            secret,
            shell_pid,
            family,
            session_id,
            &shell,
            &executable_identity,
        )?;
        validate_issued_capability_anchor(&anchor_record, &capability, capability_file_identity)?;
        let final_identity = shell_program(shell_pid).map_err(|error| match error {
            ShellProcessLookupError::Missing => {
                "registered shell process exited during capability validation".to_string()
            }
            ShellProcessLookupError::Rejected(detail) => detail,
        })?;
        if final_identity != shell {
            return Err(
                "registered shell process changed during capability validation".to_string(),
            );
        }
        #[cfg(test)]
        test_io::boundary("capability-final-check");
        if path_identity(&anchor_path, "shell hook capability anchor")? != anchor.identity
            || path_identity(&capability_path, "shell hook capability")? != capability_file_identity
        {
            return Err("shell hook capability changed during validation".to_string());
        }
        Ok(())
    }
}

fn refresh_receipt_seals(receipt: &mut ShellReceipt, token: &str) -> Result<(), String> {
    validate_token(token)?;
    receipt.immutable_seal_sha256 = secret_seal(
        token,
        "tirith-shell-receipt-immutable-v1",
        &immutable_receipt_identity(receipt),
    );
    let state = serde_json::to_value(&receipt.state)
        .map_err(|error| format!("serialize shell receipt state seal: {error}"))?;
    receipt.state_seal_sha256 = secret_seal(
        token,
        "tirith-shell-receipt-state-v1",
        &serde_json::json!({
            "immutable_seal_sha256": receipt.immutable_seal_sha256,
            "state": state,
        }),
    );
    Ok(())
}

fn validate_receipt_seals(receipt: &ShellReceipt, token: &str) -> Result<(), String> {
    let immutable = secret_seal(
        token,
        "tirith-shell-receipt-immutable-v1",
        &immutable_receipt_identity(receipt),
    );
    if receipt.immutable_seal_sha256 != immutable {
        return Err("shell receipt immutable seal is invalid".to_string());
    }
    let state = serde_json::to_value(&receipt.state)
        .map_err(|error| format!("serialize shell receipt state seal: {error}"))?;
    let expected_state = secret_seal(
        token,
        "tirith-shell-receipt-state-v1",
        &serde_json::json!({
            "immutable_seal_sha256": receipt.immutable_seal_sha256,
            "state": state,
        }),
    );
    if receipt.state_seal_sha256 != expected_state {
        return Err("shell receipt state seal is invalid".to_string());
    }
    Ok(())
}

fn receipt_paths(token: &str) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    validate_token(token)?;
    let directory = receipt_directory()?;
    let stem = token_sha256(token);
    Ok((
        directory.clone(),
        directory.join(format!("{stem}.json")),
        directory.join(format!("{stem}.lock")),
    ))
}

#[cfg(unix)]
fn receipt_directory() -> Result<PathBuf, String> {
    let root = crate::policy::state_dir()
        .ok_or_else(|| "cannot resolve Tirith state directory for shell receipts".to_string())?;
    let sessions = root.join("sessions");
    ensure_secure_session_directory(&sessions)?;
    let receipts = sessions.join("execution-receipts");
    ensure_secure_receipt_directory(&receipts)?;
    Ok(receipts)
}

#[cfg(unix)]
fn ensure_secure_receipt_directory(directory: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};

    match fs::symlink_metadata(directory) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(directory) {
                Ok(()) => Flush::Order
                    .parent(directory)
                    .map_err(|error| format!("durably create shell receipt directory: {error}"))?,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(format!("create shell receipt directory: {error}"));
                }
            }
        }
        Err(error) => return Err(format!("inspect shell receipt directory: {error}")),
    }
    let metadata = fs::symlink_metadata(directory)
        .map_err(|error| format!("inspect shell receipt directory: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("shell receipt directory is not a real directory".to_string());
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err("shell receipt directory has the wrong owner".to_string());
    }
    if metadata.mode() & 0o777 != 0o700 {
        return Err("shell receipt directory must already have mode 0700".to_string());
    }
    Ok(())
}

#[cfg(not(unix))]
fn receipt_directory() -> Result<PathBuf, String> {
    Err("strict shell execution receipts are unsupported on this platform".to_string())
}

#[cfg(unix)]
fn open_receipt_lock(path: &Path, timeout: Duration, create: bool) -> Result<ReceiptLock, String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create_new(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options
        .open(path)
        .map_err(|error| format!("open shell receipt lock: {error}"))?;
    secure_regular_identity(&file, "shell receipt lock")?;
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| "shell receipt lock deadline overflowed".to_string())?;
    loop {
        match file.try_lock_exclusive() {
            Ok(()) => return Ok(ReceiptLock(file)),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if timeout.is_zero() {
                    return Err("shell receipt lock is busy; retry later".to_string());
                }
                if Instant::now() >= deadline {
                    return Err("timed out acquiring shell receipt lock".to_string());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => return Err(format!("lock shell receipt: {error}")),
        }
    }
}

#[cfg(unix)]
fn receipt_registry_lock_path(directory: &Path) -> PathBuf {
    directory.join(".receipt-registry.lock")
}

#[cfg(unix)]
fn open_receipt_registry_lock(directory: &Path) -> Result<ReceiptLock, String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    #[cfg(test)]
    let _timer = test_io::timer(test_io::Lock);
    let path = receipt_registry_lock_path(directory);
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(file) => {
            Flush::Order
                .file(&file)
                .map_err(|error| format!("sync shell receipt registry lock: {error}"))?;
            Flush::Order
                .parent(&path)
                .map_err(|error| format!("sync shell receipt registry lock directory: {error}"))?;
            file
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|error| format!("open shell receipt registry lock: {error}"))?,
        Err(error) => return Err(format!("create shell receipt registry lock: {error}")),
    };
    let identity = secure_regular_identity(&file, "shell receipt registry lock")?;
    let deadline = Instant::now()
        .checked_add(RECEIPT_LOCK_TIMEOUT)
        .ok_or_else(|| "shell receipt registry lock deadline overflowed".to_string())?;
    loop {
        match file.try_lock_exclusive() {
            Ok(()) => break,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("timed out acquiring shell receipt registry lock".to_string());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(format!("lock shell receipt registry: {error}")),
        }
    }
    let file = ReceiptLock(file);
    if path_identity(&path, "shell receipt registry lock")? != identity {
        return Err("shell receipt registry lock changed while locked".to_string());
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_receipt_lock(
    _path: &Path,
    _timeout: Duration,
    _create: bool,
) -> Result<ReceiptLock, String> {
    Err("strict shell execution receipts are unsupported on this platform".to_string())
}

#[cfg(unix)]
fn read_receipt(path: &Path) -> Result<(ShellReceipt, FileIdentity), String> {
    read_receipt_fields(path, &mut Vec::new())
}

// Serde errors can echo arbitrary input, including a token or a private path.
#[cfg(unix)]
fn private_json_error(label: &str, error: serde_json::Error) -> String {
    format!(
        "parse {label}: invalid data at line {} column {}",
        error.line(),
        error.column()
    )
}

#[cfg(unix)]
fn read_receipt_bytes(path: &Path, bytes: &mut Vec<u8>) -> Result<FileIdentity, String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("open shell receipt: {error}"))?;
    let (identity, length) = secure_regular_identity_and_length(&file, "shell receipt")?;
    if length == 0 || length > RECEIPT_FILE_CAP {
        return Err("shell receipt is empty or oversized".to_string());
    }
    bytes.clear();
    bytes.reserve(length as usize + 1);
    file.take(RECEIPT_FILE_CAP + 1)
        .read_to_end(bytes)
        .map_err(|error| format!("read shell receipt: {error}"))?;
    if bytes.len() as u64 > RECEIPT_FILE_CAP {
        return Err("shell receipt grew beyond its size limit".to_string());
    }
    Ok(identity)
}

#[cfg(unix)]
fn parse_receipt_fields<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Result<T, String> {
    let receipt = serde_json::from_slice(bytes)
        .map_err(|error| private_json_error("shell receipt", error))?;
    #[cfg(test)]
    test_io::reader(test_io::Reader::Receipt);
    Ok(receipt)
}

#[cfg(unix)]
fn read_receipt_fields<'de, T: Deserialize<'de>>(
    path: &Path,
    bytes: &'de mut Vec<u8>,
) -> Result<(T, FileIdentity), String> {
    let identity = read_receipt_bytes(path, bytes)?;
    Ok((parse_receipt_fields(bytes)?, identity))
}

#[cfg(not(unix))]
fn read_receipt(_path: &Path) -> Result<(ShellReceipt, FileIdentity), String> {
    Err("strict shell execution receipts are unsupported on this platform".to_string())
}

fn validate_receipt(receipt: &ShellReceipt, token: &str) -> Result<(), String> {
    if receipt.schema_version != receipt_schema_version(receipt.offline, &receipt.state) {
        return Err("shell receipt schema/state combination is unsupported".to_string());
    }
    validate_receipt_common(receipt, token)
}

/// Authenticate a privacy-unsafe receipt before deleting it.  Schema alone is
/// attacker-mutable, so retirement is authorized only when the exact legacy
/// immutable/state seals validate under the caller-supplied bearer token and
/// the wire-shape matches the declared historical schema.
fn validate_legacy_receipt_for_retirement(
    receipt: &ShellReceipt,
    token: &str,
) -> Result<(), String> {
    if !matches!(
        receipt.schema_version,
        LEGACY_RAW_COMMAND_RECEIPT_SCHEMA_VERSION | LEGACY_RAW_CWD_RECEIPT_SCHEMA_VERSION
    ) || receipt.offline
        || matches!(receipt.state, ReceiptState::Acknowledged { .. })
    {
        return Err("shell receipt schema is not a supported legacy schema".to_string());
    }
    validate_receipt_common(receipt, token)
}

fn validate_receipt_common(receipt: &ShellReceipt, token: &str) -> Result<(), String> {
    if receipt.token_sha256 != token_sha256(token) {
        return Err("shell receipt token does not match its durable identity".to_string());
    }
    for (label, digest) in [
        ("immutable seal", receipt.immutable_seal_sha256.as_str()),
        ("state seal", receipt.state_seal_sha256.as_str()),
        ("hook instance", receipt.hook_instance_sha256.as_str()),
    ] {
        if !digest_is_valid(digest) {
            return Err(format!("shell receipt {label} digest is invalid"));
        }
    }
    match receipt.schema_version {
        schema if SHELL_RECEIPT_READ_VERSIONS.contains(&schema) => {
            if receipt.cwd_sha256.is_some() {
                return Err("current shell receipt retains a legacy raw-cwd digest".to_string());
            }
            let cwd_binding = receipt.cwd_binding_sha256.as_deref().ok_or_else(|| {
                "shell receipt lacks its exact working-directory binding".to_string()
            })?;
            if !digest_is_valid(cwd_binding) {
                return Err("shell receipt working-directory binding is invalid".to_string());
            }
        }
        LEGACY_RAW_COMMAND_RECEIPT_SCHEMA_VERSION | LEGACY_RAW_CWD_RECEIPT_SCHEMA_VERSION => {
            if receipt.cwd_binding_sha256.is_some() {
                return Err("legacy shell receipt contains a future cwd binding".to_string());
            }
            let cwd_digest = receipt
                .cwd_sha256
                .as_deref()
                .ok_or_else(|| "legacy shell receipt lacks its raw-cwd digest".to_string())?;
            if !digest_is_valid(cwd_digest) {
                return Err("legacy shell receipt working-directory digest is invalid".to_string());
            }
        }
        _ => return Err("shell receipt schema is unsupported".to_string()),
    }
    if receipt.schema_version == LEGACY_RAW_COMMAND_RECEIPT_SCHEMA_VERSION {
        if receipt.command_binding_sha256.is_some() {
            return Err("schema-v1 shell receipt contains a future command binding".to_string());
        }
    } else {
        let command_binding = receipt
            .command_binding_sha256
            .as_deref()
            .ok_or_else(|| "shell receipt lacks its exact command binding".to_string())?;
        if !digest_is_valid(command_binding) {
            return Err("shell receipt command binding digest is invalid".to_string());
        }
    }
    // This is the authentication boundary for legacy retirement. Keep it
    // before all semantic acceptance and, critically, before every unlink.
    validate_receipt_seals(receipt, token)?;
    validate_stable_id("shell receipt execution", &receipt.execution_id)?;
    if crate::session_warnings::session_state_path(&receipt.session_id).is_none() {
        return Err("shell receipt contains an invalid session id".to_string());
    }
    if receipt.shell != receipt.channel.expected_shell() {
        return Err("shell receipt channel does not match its tokenizer".to_string());
    }
    receipt.channel.hook_family()?;
    for (label, digest) in [
        ("command", receipt.command_sha256.as_str()),
        ("decision binding", receipt.decision_binding_sha256.as_str()),
        ("policy basis", receipt.policy_basis_sha256.as_str()),
        (
            "semantic verdict basis",
            receipt.semantic_verdict_basis_sha256.as_str(),
        ),
    ] {
        if !digest_is_valid(digest) {
            return Err(format!("shell receipt {label} digest is invalid"));
        }
    }
    if receipt.command_redacted_preview.len() > 120 {
        return Err("shell receipt preview exceeds its privacy bound".to_string());
    }
    if receipt.created_unix_ms >= receipt.expires_unix_ms
        || receipt
            .expires_unix_ms
            .saturating_sub(receipt.created_unix_ms)
            > u64::try_from(MAX_RECEIPT_TTL.as_millis()).unwrap_or(u64::MAX)
    {
        return Err("shell receipt expiry is invalid".to_string());
    }
    if !receipt.requires_approval && receipt.approval_fallback.is_some() {
        return Err("shell receipt has an approval fallback without approval".to_string());
    }
    if !receipt.interactive {
        return Err("shell receipt was not prepared in an interactive context".to_string());
    }
    if receipt.strict_warn_override && receipt.action == Action::Warn && !receipt.requires_warn_ack
    {
        return Err(
            "strict-warn shell receipt lacks its frozen warning acknowledgement".to_string(),
        );
    }
    if let Some(fallback) = receipt.approval_fallback.as_deref() {
        if !matches!(fallback, "allow" | "warn" | "block") {
            return Err("shell receipt approval fallback is invalid".to_string());
        }
    }
    validate_receipt_state(receipt, token)?;
    Ok(())
}

fn validate_receipt_state(receipt: &ShellReceipt, token: &str) -> Result<(), String> {
    let validate_interactions = |approval: &Option<StoredApprovalResolution>,
                                 warn_ack: &Option<String>|
     -> Result<(), String> {
        if receipt.requires_approval != approval.is_some() {
            return Err(
                "shell receipt approval proof does not match its frozen requirement".to_string(),
            );
        }
        if receipt.requires_warn_ack != warn_ack.is_some() {
            return Err(
                "shell receipt warning proof does not match its frozen requirement".to_string(),
            );
        }
        if let Some(approval) = approval {
            if !digest_is_valid(approval.proof_sha256()) {
                return Err("shell receipt approval proof digest is invalid".to_string());
            }
            match approval {
                StoredApprovalResolution::FallbackAllow { .. }
                    if receipt.approval_fallback.as_deref() != Some("allow") =>
                {
                    return Err("shell receipt allow fallback is not frozen in policy".to_string())
                }
                StoredApprovalResolution::FallbackWarn { .. }
                    if receipt.approval_fallback.as_deref() != Some("warn") =>
                {
                    return Err("shell receipt warn fallback is not frozen in policy".to_string())
                }
                _ => {}
            }
            let tag = match approval {
                StoredApprovalResolution::Granted { .. } => "approval_granted",
                StoredApprovalResolution::FallbackAllow { .. } => "fallback_allow",
                StoredApprovalResolution::FallbackWarn { .. } => "fallback_warn",
            };
            if approval.proof_sha256() != interaction_proof_sha256(token, receipt, tag) {
                return Err(
                    "shell receipt approval proof does not match its bearer token".to_string(),
                );
            }
        }
        if warn_ack
            .as_deref()
            .is_some_and(|proof| !digest_is_valid(proof))
        {
            return Err("shell receipt warning proof digest is invalid".to_string());
        }
        if let Some(proof) = warn_ack {
            if proof != &interaction_proof_sha256(token, receipt, "warn_acknowledged") {
                return Err(
                    "shell receipt warning proof does not match its bearer token".to_string(),
                );
            }
        }
        Ok(())
    };

    match &receipt.state {
        ReceiptState::Prepared
        | ReceiptState::Discarded { .. }
        | ReceiptState::Acknowledged {
            outcome: AcknowledgedReceiptOutcome::Discarded { .. },
        } => Ok(()),
        ReceiptState::Armed {
            approval,
            warn_ack_proof_sha256,
            ..
        } => validate_interactions(approval, warn_ack_proof_sha256),
        ReceiptState::Consuming {
            approval,
            warn_ack_proof_sha256,
            observation,
            evidence_id,
            draft_identity_sha256,
            committed_policy_basis_sha256,
            committed_verdict_basis_sha256,
            ..
        } => {
            validate_interactions(approval, warn_ack_proof_sha256)?;
            if observation != receipt.channel.observation_tag()
                || !digest_is_valid(draft_identity_sha256)
                || !digest_is_valid(committed_policy_basis_sha256)
                || !digest_is_valid(committed_verdict_basis_sha256)
            {
                return Err("shell receipt consuming identity is invalid".to_string());
            }
            validate_stable_id("shell receipt evidence", evidence_id)
        }
        ReceiptState::Committed {
            observation,
            evidence_id,
            ..
        }
        | ReceiptState::Conflict {
            observation,
            evidence_id,
            ..
        }
        | ReceiptState::Acknowledged {
            outcome:
                AcknowledgedReceiptOutcome::Committed {
                    observation,
                    evidence_id,
                    ..
                },
        } => {
            if observation != receipt.channel.observation_tag() {
                return Err("shell receipt committed observation changed".to_string());
            }
            validate_stable_id("shell receipt evidence", evidence_id)
        }
    }
}

fn legacy_receipt_retirement_error(state: &ReceiptState) -> String {
    if matches!(state, ReceiptState::Consuming { .. }) {
        "legacy shell receipt was retired for privacy with an indeterminate consumption outcome; never replay it automatically"
            .to_string()
    } else {
        "legacy shell receipt was retired for privacy; rerun the command through fresh analysis"
            .to_string()
    }
}

#[cfg(unix)]
fn remove_receipt_artifacts_locked(
    receipt_path: &Path,
    receipt_identity: FileIdentity,
    lock_path: &Path,
    lock_file: &File,
) -> Result<(), String> {
    if path_identity(receipt_path, "shell receipt cleanup")? != receipt_identity {
        return Err("shell receipt changed before cleanup".to_string());
    }
    let lock_identity = secure_regular_identity(lock_file, "shell receipt cleanup lock")?;
    if path_identity(lock_path, "shell receipt cleanup lock")? != lock_identity {
        return Err("shell receipt lock changed before cleanup".to_string());
    }
    // JSON first: a crash can leave only an inert lock, which the existing
    // orphan cleanup removes later. Removing the lock first could expose a live
    // privacy-unsafe receipt without serialization. After a power cut the pair or
    // the lock alone can be back; the next cleanup removes it again.
    fs::remove_file(receipt_path)
        .map_err(|error| format!("remove privacy-unsafe shell receipt: {error}"))?;
    if path_identity(lock_path, "shell receipt cleanup lock")? != lock_identity {
        return Err("shell receipt lock changed during cleanup".to_string());
    }
    fs::remove_file(lock_path)
        .map_err(|error| format!("remove privacy-unsafe shell receipt lock: {error}"))
}

#[cfg(not(unix))]
fn remove_receipt_artifacts_locked(
    _receipt_path: &Path,
    _receipt_identity: FileIdentity,
    _lock_path: &Path,
    _lock_file: &File,
) -> Result<(), String> {
    Err("strict shell execution receipts are unsupported on this platform".to_string())
}

fn lock_receipt(token: &str) -> Result<LockedReceipt, String> {
    let (_, receipt_path, lock_path) = receipt_paths(token)?;
    let lock_file = open_receipt_lock(&lock_path, RECEIPT_LOCK_TIMEOUT, false)?;
    let (receipt, receipt_identity) = read_receipt(&receipt_path)?;
    if matches!(
        receipt.schema_version,
        LEGACY_RAW_COMMAND_RECEIPT_SCHEMA_VERSION | LEGACY_RAW_CWD_RECEIPT_SCHEMA_VERSION
    ) {
        validate_legacy_receipt_for_retirement(&receipt, token).map_err(|error| {
            format!("legacy shell receipt failed authentication and was preserved: {error}")
        })?;
        let retirement_error = legacy_receipt_retirement_error(&receipt.state);
        remove_receipt_artifacts_locked(&receipt_path, receipt_identity, &lock_path, &lock_file)?;
        return Err(retirement_error);
    }
    validate_receipt(&receipt, token)?;
    let (lock_identity, length) =
        secure_regular_identity_and_length(&lock_file, "shell receipt lock")?;
    if path_identity(&lock_path, "shell receipt lock")? != lock_identity {
        return Err("shell receipt lock path changed while locked".to_string());
    }
    if path_identity(&receipt_path, "shell receipt")? != receipt_identity {
        return Err("shell receipt path changed while locked".to_string());
    }
    Ok(LockedReceipt {
        lock_file,
        retry_closed: length != 0,
        token: token.to_string(),
        receipt_path,
        receipt_identity,
        receipt,
    })
}

// Caller owns the token lock (also the registry lock for first publication).
// Requires same-directory atomic rename and working file and directory sync.
// Failure after rename is not evidence of rollback: reopen under the lock.
#[cfg(unix)]
fn publish_receipt(
    path: &Path,
    expected_identity: Option<FileIdentity>,
    receipt: &ShellReceipt,
) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;

    #[cfg(test)]
    let _timer = test_io::timer(test_io::Publication);
    let bytes =
        serde_json::to_vec(receipt).map_err(|error| format!("serialize shell receipt: {error}"))?;
    if bytes.is_empty() || bytes.len() as u64 > RECEIPT_FILE_CAP {
        return Err("serialized shell receipt exceeds its size limit".to_string());
    }
    match expected_identity {
        Some(expected) if path_identity(path, "shell receipt")? != expected => {
            return Err("shell receipt path changed before publication".to_string())
        }
        Some(_) => {}
        None => match fs::symlink_metadata(path) {
            Ok(_) => return Err("new shell receipt path already exists".to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("inspect new shell receipt path: {error}")),
        },
    }
    let parent = path
        .parent()
        .ok_or_else(|| "shell receipt path has no parent".to_string())?;
    let temporary = parent.join(format!(".receipt-{}.tmp", uuid::Uuid::new_v4().simple()));
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options
        .open(&temporary)
        .map_err(|error| format!("create shell receipt temp file: {error}"))?;
    let result = (|| {
        let temporary_identity = secure_regular_identity(&file, "shell receipt temp file")?;
        file.write_all(&bytes)
            .map_err(|error| format!("write shell receipt temp file: {error}"))?;
        Flush::Order
            .file(&file)
            .map_err(|error| format!("sync shell receipt temp file: {error}"))?;
        if let Some(expected) = expected_identity {
            if path_identity(path, "shell receipt")? != expected {
                return Err("shell receipt path changed during publication".to_string());
            }
        }
        #[cfg(test)]
        test_io::publication(&receipt.state, Some(&temporary));
        fs::rename(&temporary, path).map_err(|error| format!("publish shell receipt: {error}"))?;
        #[cfg(test)]
        match receipt.state {
            ReceiptState::Consuming { .. } => test_io::boundary("consuming-renamed"),
            ReceiptState::Committed { .. } => test_io::boundary("committed-renamed"),
            ReceiptState::Acknowledged { .. } => test_io::boundary("ack-renamed"),
            _ => {}
        }
        if path_identity(path, "shell receipt")? != temporary_identity {
            return Err("published shell receipt path does not identify its temp file".to_string());
        }
        // No directory flush. Another process sees the rename at once, and a
        // receipt cannot outlive a restart: it names the running shell process.
        #[cfg(test)]
        test_io::publication(&receipt.state, None);
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(not(unix))]
fn publish_receipt(
    _path: &Path,
    _expected_identity: Option<FileIdentity>,
    _receipt: &ShellReceipt,
) -> Result<(), String> {
    Err("strict shell execution receipts are unsupported on this platform".to_string())
}

fn receipt_binding_sha256(
    draft: &ExecutionDraft,
    command_sha256: &str,
    channel: ShellReceiptChannel,
    strict_warn_override: bool,
    offline: bool,
    cwd_binding_sha256: &str,
    hook_instance_sha256: &str,
) -> Result<String, String> {
    let caller = match draft.caller {
        CallerContext::Cli => "cli",
        CallerContext::Gateway => "gateway",
        CallerContext::McpServer => "mcp_server",
        CallerContext::Daemon => "daemon",
    };
    let raw_verdict_sha256 = semantic_verdict_sha256(&draft.raw_verdict)?;
    let effective_verdict_sha256 = semantic_verdict_sha256(&draft.effective_verdict)?;
    let mut identity = serde_json::json!({
        "schema": receipt_schema_version(offline, &ReceiptState::Prepared),
        "session_id": draft.session_id,
        "command_sha256": command_sha256,
        "command_redacted_preview": draft.command_redacted_preview,
        "caller": caller,
        "shell": draft.shell,
        "channel": channel,
        "cwd_binding_sha256": cwd_binding_sha256,
        "hook_instance_sha256": hook_instance_sha256,
        "strict_warn_override": strict_warn_override,
        "retention_duration_ms": draft
            .retention_until_unix_ms
            .saturating_sub(draft.created_unix_ms),
        "origin": draft.origin,
        "bypass": {
            "requested": draft.bypass.requested,
            "available": draft.bypass.available,
            "honored": draft.bypass.honored,
        },
        "action": draft.decision.action,
        "requires_approval": draft.decision.requires_approval,
        "requires_warn_ack": draft.decision.requires_warn_ack,
        "policy_basis_sha256": draft.decision.policy_basis_sha256,
        "semantic_effective_verdict_sha256": effective_verdict_sha256,
        "semantic_raw_verdict_sha256": raw_verdict_sha256,
        "provisional_events": draft.provisional_events,
        "warning_prototypes": draft.warning_prototypes,
        "escalation_hits": draft.escalation_hits,
    });
    if offline {
        identity["offline"] = serde_json::Value::Bool(true);
    }
    Ok(sha256_hex(
        crate::audit::canonical_json_for_hash(&identity).as_bytes(),
    ))
}

/// Runtime timings are intentionally excluded: a receipt consumption performs
/// a fresh local analysis, and timing measurements are nondeterministic while
/// every security-relevant verdict field must remain byte-for-byte semantic.
fn semantic_verdict_sha256(verdict: &Verdict) -> Result<String, String> {
    super::privacy_projected_verdict_sha256(verdict, false)
}

fn interaction_proof_sha256(token: &str, receipt: &ShellReceipt, tag: &str) -> String {
    let identity = format!(
        "tirith-shell-interaction-v1\0{}\0{}\0{}\0{}\0{}",
        token, receipt.execution_id, receipt.decision_binding_sha256, receipt.command_sha256, tag
    );
    sha256_hex(identity.as_bytes())
}

fn evidence_id(receipt: &ShellReceipt) -> String {
    format!(
        "shell-{}-{}",
        receipt.channel.observation_tag(),
        &sha256_hex(
            format!(
                "tirith-shell-evidence-v1\0{}\0{}",
                receipt.token_sha256, receipt.decision_binding_sha256
            )
            .as_bytes()
        )[..32]
    )
}

fn is_terminal_execution_replay_conflict(error: &str) -> bool {
    matches!(
        error,
        "execution id replay changed its identity or evidence"
            | "execution id replay changed its immutable identity"
            | "unresolved execution replay changed its evidence"
    )
}

fn current_session_matches(receipt: &ShellReceipt) -> bool {
    crate::session::resolve_session_id() == receipt.session_id
}

// These timestamps cross processes and use the host's Unix clock, not the
// monotonic deadlines used to bound lock waits.
fn active_since(receipt: &ShellReceipt) -> u64 {
    let started = match receipt.state {
        ReceiptState::Armed { armed_unix_ms, .. } => armed_unix_ms,
        ReceiptState::Consuming {
            consuming_unix_ms, ..
        } => consuming_unix_ms,
        _ => receipt.created_unix_ms,
    };
    receipt.created_unix_ms.max(started)
}

fn time_not_before(since: u64) -> Result<u64, String> {
    let now = unix_time_ms()?;
    if now < since {
        return Err("shell execution receipt clock moved backwards".to_string());
    }
    Ok(now)
}

fn retry_deadline(receipt: &ShellReceipt, consuming_unix_ms: u64) -> u64 {
    let window = u64::try_from(CONSUMING_RETRY_WINDOW.as_millis()).unwrap_or(u64::MAX);
    receipt
        .expires_unix_ms
        .min(consuming_unix_ms.saturating_add(window))
}

fn receipt_deadline_error(receipt: &ShellReceipt, now: u64) -> String {
    if now >= receipt.expires_unix_ms {
        "shell execution receipt expired".to_string()
    } else {
        "shell receipt consumption outcome is too old to retry safely".to_string()
    }
}

fn live_time(receipt: &ShellReceipt, since: u64, deadline: u64) -> Result<u64, String> {
    let now = time_not_before(since)?;
    if now >= deadline {
        return Err(receipt_deadline_error(receipt, now));
    }
    Ok(now)
}

// Cleanup and reconciliation grant no permission. A rollback must neither
// strand a known answer nor backdate its retention before the last transition.
fn terminal_time(receipt: &ShellReceipt) -> Result<u64, String> {
    Ok(unix_time_ms()?.max(active_since(receipt)))
}

fn ensure_receipt_context(
    receipt: &ShellReceipt,
    token: &str,
    expected_channel: ShellReceiptChannel,
) -> Result<(), String> {
    ensure_receipt_owner(receipt, expected_channel)?;
    let expected_cwd_binding = receipt
        .cwd_binding_sha256
        .as_deref()
        .ok_or_else(|| "shell receipt lacks its exact working-directory binding".to_string())?;
    if current_cwd_binding_sha256(token)? != expected_cwd_binding {
        return Err("shell execution receipt belongs to a different working directory".to_string());
    }
    Ok(())
}

/// Ending a receipt permits nothing, but still takes its directory. That one may
/// be gone by now, and a receipt that cannot be ended refuses every later
/// command. Then the name that the shell has for it must be the receipt's.
fn ensure_receipt_may_end(
    receipt: &ShellReceipt,
    token: &str,
    expected_channel: ShellReceiptChannel,
) -> Result<(), String> {
    let entered = ensure_receipt_context(receipt, token, expected_channel);
    #[cfg(unix)]
    if entered.is_err() {
        ensure_receipt_owner(receipt, expected_channel)?;
        let named = named_cwd_binding_sha256(token);
        if named.is_some() && named == receipt.cwd_binding_sha256 {
            return Ok(());
        }
    }
    entered
}

fn ensure_receipt_owner(
    receipt: &ShellReceipt,
    expected_channel: ShellReceiptChannel,
) -> Result<(), String> {
    expected_channel.hook_family()?;
    if !current_session_matches(receipt) {
        return Err("shell execution receipt belongs to a different shell session".to_string());
    }
    if receipt.channel != expected_channel {
        return Err("shell execution receipt belongs to a different hook channel".to_string());
    }
    let instance = current_hook_instance(expected_channel, &receipt.session_id)?;
    if sha256_hex(instance.as_bytes()) != receipt.hook_instance_sha256 {
        return Err("shell execution receipt belongs to a different hook instance".to_string());
    }
    Ok(())
}

// Only a hint to take the token lock. The locked read still requires the
// complete, strict wire shape before either artifact can be removed.
#[cfg(unix)]
#[derive(Deserialize)]
struct ReceiptCleanupHint<'a> {
    schema_version: u32,
    #[serde(borrow)]
    hook_instance_sha256: std::borrow::Cow<'a, str>,
    #[serde(borrow)]
    session_id: std::borrow::Cow<'a, str>,
    channel: ShellReceiptChannel,
    #[serde(default, deserialize_with = "deserialize_receipt_offline")]
    offline: bool,
    expires_unix_ms: u64,
    state: ReceiptState,
}

// The time and schema gate only. The locked sweep must also protect pending
// journals and ACKs without positive evidence of release by their owner.
fn receipt_is_cleanup_eligible(
    receipt: &ShellReceipt,
    now: u64,
    terminal_retention_ms: u64,
) -> bool {
    cleanup_due(
        receipt.schema_version,
        receipt.offline,
        receipt.expires_unix_ms,
        &receipt.state,
        now,
        terminal_retention_ms,
    )
}

fn cleanup_due(
    schema_version: u32,
    offline: bool,
    expires_unix_ms: u64,
    state: &ReceiptState,
    now: u64,
    terminal_retention_ms: u64,
) -> bool {
    // Background cleanup has only the token hash. Require a current wire
    // shape; legacy retirement requires authenticated bearer-token access.
    if schema_version != receipt_schema_version(offline, state) {
        return false;
    }
    match *state {
        ReceiptState::Prepared | ReceiptState::Armed { .. } => expires_unix_ms <= now,
        ReceiptState::Consuming { .. } => {
            expires_unix_ms.saturating_add(terminal_retention_ms) <= now
        }
        ReceiptState::Committed {
            finished_unix_ms, ..
        }
        | ReceiptState::Conflict {
            finished_unix_ms, ..
        }
        | ReceiptState::Discarded { finished_unix_ms } => {
            finished_unix_ms.saturating_add(terminal_retention_ms) <= now
        }
        ReceiptState::Acknowledged { .. } => true,
    }
}

#[cfg(unix)]
fn stale_private_regular_file(path: &Path, now: u64, minimum_age_ms: u64) -> bool {
    use std::os::unix::fs::OpenOptionsExt as _;

    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return false;
    }
    let Ok(modified) = metadata.modified() else {
        return false;
    };
    let Ok(since_epoch) = modified.duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    let modified_unix_ms = u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX);
    if modified_unix_ms.saturating_add(minimum_age_ms) > now {
        return false;
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    else {
        return false;
    };
    let Ok(identity) = secure_regular_identity(&file, "stale shell receipt artifact") else {
        return false;
    };
    path_identity(path, "stale shell receipt artifact").is_ok_and(|path_id| path_id == identity)
}

#[cfg(unix)]
fn enforce_receipt_capacity<I>(entries: I) -> Result<(), String>
where
    I: IntoIterator<Item = std::io::Result<std::ffi::OsString>>,
{
    let mut remaining = 0usize;
    for name in entries {
        let name = name.map_err(|error| format!("read shell receipt capacity entry: {error}"))?;
        if !name.as_encoded_bytes().ends_with(b".json") {
            continue;
        }
        remaining += 1;
        if remaining >= MAX_RECEIPTS {
            return Err("live shell receipt capacity is exhausted".to_string());
        }
    }
    Ok(())
}

// Read only to retain capability pairs, never to remove a receipt. Do not
// acquire the receipt registry or a token lock under the capability registry.
#[cfg(unix)]
fn outstanding_ack_owners(directory: &Path) -> Result<std::collections::HashSet<String>, String> {
    let mut owners = std::collections::HashSet::new();
    let mut bytes = Vec::new();
    let mut examined = 0;
    for entry in fs::read_dir(directory)
        .map_err(|error| format!("scan outstanding shell acknowledgements: {error}"))?
    {
        let entry = entry.map_err(|error| format!("read shell acknowledgement entry: {error}"))?;
        let name = entry.file_name();
        if !name
            .to_str()
            .and_then(|s| s.strip_suffix(".json"))
            .is_some_and(digest_is_valid)
        {
            continue;
        }
        examined += 1;
        if examined > MAX_RECEIPTS {
            return Err("shell acknowledgement inventory exceeds its cap".to_string());
        }
        if let Ok((hint, _)) = read_receipt_fields::<ReceiptCleanupHint>(&entry.path(), &mut bytes)
        {
            if matches!(hint.state, ReceiptState::Acknowledged { .. })
                && digest_is_valid(&hint.hook_instance_sha256)
            {
                owners.insert(hint.hook_instance_sha256.into_owned());
            }
        }
    }
    Ok(owners)
}

#[cfg(unix)]
enum AckOwner {
    Protected,
    Stale {
        session_id: String,
        family: ShellHookFamily,
    },
}

// An absent owner, even in an otherwise readable directory, is not evidence
// of process exit. Only a matching issued pair can establish a stale owner.
// A damaged or busy pair must not erase what we know about unrelated hooks.
#[cfg(unix)]
fn receipt_hook_owners(directory: &Path) -> std::collections::HashMap<String, AckOwner> {
    let mut owners = std::collections::HashMap::new();
    let Ok(entries) = fs::read_dir(directory) else {
        return owners;
    };
    let mut examined = 0;
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(key) = name.to_str().and_then(hook_capability_key) else {
            continue;
        };
        examined += 1;
        if examined > MAX_HOOK_CAPABILITIES {
            break;
        }
        let path = entry.path();
        let Ok((capability, identity)) = read_capability(&path) else {
            continue;
        };
        if !capability_key_matches_record(key, &capability)
            || capability.effective_uid != unsafe { libc::geteuid() }
            || !digest_is_valid(&capability.secret_sha256)
            || !digest_is_valid(&capability.capability_seal_sha256)
            || path_identity(&path, "shell hook capability cleanup").ok() != Some(identity)
        {
            continue;
        }
        let owner = if capability_process_is_stale(&capability) {
            let anchor_path = directory.join(format!(".hook-{key}.capability.lock"));
            let Ok(anchor) = open_capability_anchor_for(&anchor_path, Duration::ZERO) else {
                continue;
            };
            let Ok(marker) = anchor.read() else {
                continue;
            };
            if validate_issued_capability_anchor(&marker, &capability, identity).is_err()
                || path_identity(&path, "shell hook capability cleanup").ok() != Some(identity)
            {
                continue;
            }
            AckOwner::Stale {
                session_id: capability.session_id,
                family: capability.family,
            }
        } else {
            AckOwner::Protected
        };
        owners
            .entry(capability.secret_sha256)
            .and_modify(|prior| *prior = AckOwner::Protected)
            .or_insert(owner);
    }
    owners
}

// Called only under the stable session lock, before reclaiming expired
// observations. The registry lock freezes membership. Never wait for it in
// reverse lock order, or take a token lock here: a concurrent consumer can
// already hold one. It cannot begin promotion without this session lock.
// These unkeyed reads may only *retain* evidence, never authenticate a reply.
#[cfg(unix)]
pub(super) fn pending_execution_ids() -> Result<std::collections::HashSet<String>, String> {
    let mut pending = std::collections::HashSet::new();
    let directory = existing_receipt_directory(unsafe { libc::geteuid() })?
        .ok_or_else(|| "shell receipt directory is missing".to_string())?;
    let registry = receipt_registry_lock_path(&directory);
    let lock = open_receipt_lock(&registry, Duration::ZERO, false)
        .map_err(|error| format!("check pending shell receipt registry: {error}"))?;
    let identity = secure_regular_identity(&lock, "shell receipt registry lock")?;
    let entries = fs::read_dir(&directory)
        .map_err(|error| format!("scan pending shell observations: {error}"))?;
    let mut examined = 0;
    let mut bytes = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("read pending shell observation: {error}"))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.strip_suffix(".lock").is_some_and(digest_is_valid) {
            // A temporarily missing journal may be restored. Only the normal
            // locked orphan sweep can retire abandoned publication debris.
            fs::symlink_metadata(entry.path().with_extension("json")).map_err(|error| {
                format!("pending shell receipt is missing or unavailable: {error}")
            })?;
            continue;
        }
        let Some(stem) = name.strip_suffix(".json").filter(|s| digest_is_valid(s)) else {
            continue;
        };
        examined += 1;
        if examined > MAX_RECEIPTS {
            return Err("pending shell observation inventory exceeds its cap".to_string());
        }
        let path = entry.path();
        let opened = read_receipt_bytes(&path, &mut bytes)
            .map_err(|error| format!("pending shell receipt is unavailable: {error}"))?;
        if path_identity(&path, "pending shell receipt")? != opened {
            return Err("pending shell receipt changed during retention check; retry".to_string());
        }
        let receipt = match parse_receipt_fields::<ShellReceipt>(&bytes) {
            Ok(receipt) => receipt,
            // A stable private file rejected by the strict reader *and*
            // lacking a token lock is not a journal. Leave it on disk and
            // counted at admission. Never infer absence from an I/O failure.
            Err(_)
                if matches!(
                    fs::symlink_metadata(path.with_extension("lock")),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                ) =>
            {
                continue
            }
            Err(error) => return Err(format!("malformed pending shell receipt: {error}")),
        };
        if receipt.token_sha256 != stem {
            return Err("pending shell receipt has a mismatched identity".to_string());
        }
        if matches!(receipt.state, ReceiptState::Consuming { .. }) {
            pending.insert(receipt.execution_id);
        }
    }
    if path_identity(&registry, "shell receipt registry lock")? != identity {
        return Err("shell receipt registry changed during retention check".to_string());
    }
    // A terminal rename can be visible before its publisher syncs the
    // directory. Stabilize it before dropping the last matching ledger proof.
    Flush::Order
        .parent(&registry)
        .map_err(|error| format!("sync shell receipt retention inventory: {error}"))?;
    Ok(pending)
}

#[cfg(unix)]
fn cleanup_receipts_locked(directory: &Path, issuing_hook: Option<&str>) -> Result<(), String> {
    #[cfg(test)]
    let maintenance = test_io::timer(test_io::Maintenance);
    // Callers hold the registry lock before this function takes any per-receipt
    // lock. Creation uses the same registry -> receipt order and holds both
    // through publication, so distinct tokens cannot race the capacity count.
    let now = unix_time_ms()?;
    let terminal_retention_ms = u64::try_from(TERMINAL_RETENTION.as_millis()).unwrap_or(u64::MAX);
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("scan shell receipt directory: {error}"))?;
    // A lock with a JSON entry is not an orphan, regardless of enumeration
    // order or whether the receipt is readable. Bound the inventory; overflow
    // or any possible temporary file means running the ordinary orphan sweep.
    let mut has_json = std::collections::HashMap::<[u8; 64], bool>::new();
    let mut scan_orphans = false;
    let mut bytes = Vec::new();
    // The CLI can publish an ACK and then lose its reply. Only the same
    // registered instance issuing again, or proof of its exit, releases it.
    // One lazy scan for all foreign ACKs; none for the ordinary single hook.
    let owners = std::cell::LazyCell::new(|| receipt_hook_owners(directory));
    let mut unknown_owner = false;
    let mut pending_journal = false;
    let mut unavailable = false;
    let mut protected =
        |state: &ReceiptState, owner: &str, session: &str, channel: ShellReceiptChannel| {
            match state {
                // Age alone cannot resolve which side of the anchor write won.
                ReceiptState::Consuming { .. } => {
                    pending_journal = true;
                    true
                }
                ReceiptState::Acknowledged { .. } if issuing_hook != Some(owner) => match owners
                    .get(owner)
                {
                    Some(AckOwner::Protected) => true,
                    Some(AckOwner::Stale { session_id, family })
                        if session_id == session && channel.hook_family().ok() == Some(*family) =>
                    {
                        false
                    }
                    _ => {
                        unknown_owner = true;
                        true
                    }
                },
                _ => false,
            }
        };
    for entry in entries {
        let entry = entry.map_err(|error| format!("read shell receipt entry: {error}"))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let receipt_stem = name.strip_suffix(".json");
        if !scan_orphans {
            if let Some(stem) = receipt_stem.or_else(|| name.strip_suffix(".lock")) {
                if let Ok(key) = stem.as_bytes().try_into() {
                    *has_json.entry(key).or_default() |= receipt_stem.is_some();
                    scan_orphans = has_json.len() > MAX_RECEIPTS;
                }
            } else if name.starts_with(".receipt-") && name.ends_with(".tmp") {
                scan_orphans = true;
            }
        }
        let Some(stem) = receipt_stem else {
            continue;
        };
        if !digest_is_valid(stem) {
            unavailable = true;
            continue;
        }
        let Ok((hint, _)) = read_receipt_fields::<ReceiptCleanupHint>(&path, &mut bytes) else {
            unavailable = true;
            continue;
        };
        if protected(
            &hint.state,
            &hint.hook_instance_sha256,
            &hint.session_id,
            hint.channel,
        ) || !cleanup_due(
            hint.schema_version,
            hint.offline,
            hint.expires_unix_ms,
            &hint.state,
            now,
            terminal_retention_ms,
        ) {
            continue;
        }
        let lock_path = directory.join(format!("{stem}.lock"));
        let Ok(lock) = open_receipt_lock(&lock_path, Duration::from_millis(1), false) else {
            unavailable = true;
            continue;
        };
        // Publication uses rename while holding this lock. Re-read and recheck
        // the exact current inode under the lock so a receipt that was refreshed
        // between the directory scan and lock acquisition is never deleted.
        let Ok((current, current_identity)) =
            read_receipt_fields::<ShellReceipt>(&path, &mut bytes)
        else {
            unavailable = true;
            continue;
        };
        if current.token_sha256 != stem
            || path_identity(&path, "shell receipt cleanup")? != current_identity
        {
            unavailable = true;
            continue;
        }
        if protected(
            &current.state,
            &current.hook_instance_sha256,
            &current.session_id,
            current.channel,
        ) || !receipt_is_cleanup_eligible(&current, now, terminal_retention_ms)
        {
            continue;
        }
        remove_receipt_artifacts_locked(&path, current_identity, &lock_path, &lock)?;
        drop(lock);
    }

    if scan_orphans || has_json.values().any(|&paired| !paired) {
        cleanup_receipt_orphans_locked(directory, now, terminal_retention_ms)?;
    }
    // Maintenance can mutate the directory during enumeration. Count every
    // remaining JSON name independently, including unreadable and locked ones.
    #[cfg(test)]
    drop(maintenance);
    #[cfg(test)]
    let _timer = test_io::timer(test_io::Capacity);
    let entries = fs::read_dir(directory)
        .map_err(|error| format!("rescan shell receipt directory: {error}"))?;
    enforce_receipt_capacity(entries.map(|entry| entry.map(|entry| entry.file_name()))).map_err(
        |mut error| {
            if unknown_owner {
                error.push_str(
                    "; retained acknowledgements whose hook ownership could not be verified",
                );
            }
            if pending_journal {
                error.push_str("; pending shell consumptions require reconciliation");
            }
            if unavailable {
                error.push_str("; locked, unreadable or invalid receipt entries still count");
            }
            error
        },
    )
}

#[cfg(unix)]
fn cleanup_receipt_orphans_locked(
    directory: &Path,
    now: u64,
    terminal_retention_ms: u64,
) -> Result<(), String> {
    // A crash can leave an unpublished random temp file or a token-hash lock
    // whose JSON was never created. Delete only private regular files older
    // than the full terminal-retention window; live publications are younger
    // and lock removal is serialized on the lock itself.
    let entries =
        fs::read_dir(directory).map_err(|error| format!("scan shell receipt orphans: {error}"))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("read shell receipt orphan: {error}"))?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let temporary_stem = name
            .strip_prefix(".receipt-")
            .and_then(|value| value.strip_suffix(".tmp"));
        if temporary_stem.is_some_and(|stem| crate::util::is_lower_hex(stem, 32))
            && stale_private_regular_file(&path, now, terminal_retention_ms)
        {
            fs::remove_file(&path)
                .map_err(|error| format!("remove stale shell receipt temp file: {error}"))?;
            Flush::Order
                .parent(&path)
                .map_err(|error| format!("sync stale shell receipt temp removal: {error}"))?;
            continue;
        }

        let Some(lock_stem) = name.strip_suffix(".lock") else {
            continue;
        };
        if !digest_is_valid(lock_stem) {
            continue;
        }
        // A dangling symlink or failed inspection is not proof of absence.
        let receipt_path = path.with_extension("json");
        let missing = || {
            matches!(
                fs::symlink_metadata(&receipt_path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            )
        };
        if !missing() || !stale_private_regular_file(&path, now, terminal_retention_ms) {
            continue;
        }
        let Ok(lock) = open_receipt_lock(&path, Duration::from_millis(1), false) else {
            continue;
        };
        if !missing() {
            continue;
        }
        let lock_identity = secure_regular_identity(&lock, "orphan shell receipt lock")?;
        if path_identity(&path, "orphan shell receipt lock")? != lock_identity {
            continue;
        }
        fs::remove_file(&path)
            .map_err(|error| format!("remove orphan shell receipt lock: {error}"))?;
        Flush::Order
            .parent(&path)
            .map_err(|error| format!("sync orphan shell receipt lock removal: {error}"))?;
        drop(lock);
    }
    Ok(())
}

// Thread-local seams for receipt tests only. The strict ledger always uses its
// native clock and publication protocol. No test hook crosses a process boundary.
#[cfg(all(test, unix))]
pub(super) mod test_io {
    use super::{Duration, Instant, Path, ReceiptState};
    use std::cell::Cell;
    use std::thread::LocalKey;

    #[derive(Clone, Copy)]
    pub(super) enum Stage {
        Lock,
        Maintenance,
        Capacity,
        Publication,
    }
    pub(super) use Stage::*;

    type PublicationHook = fn(&ReceiptState, Option<&Path>);
    type BoundaryHook = fn(&'static str);
    type ClockSteps = (u64, &'static [u64]);
    type Samples = [Option<Duration>; 4];

    #[derive(Clone, Copy)]
    pub(super) enum Reader {
        Receipt,
        Capability,
    }

    #[derive(Clone, Copy, Default)]
    pub(super) struct Work {
        pub(super) stats: [usize; 2],
        pub(super) reads: [usize; 2],
        pub(super) anchor_stats: usize,
        pub(super) digests: usize,
        pub(super) retirements: usize,
        pub(super) first_clock: Option<u64>,
    }

    thread_local! {
        pub(super) static WORK: Cell<Option<Work>> = const { Cell::new(None) };
        pub(super) static BOUNDARY: Cell<Option<BoundaryHook>> = const { Cell::new(None) };
        pub(super) static ACK_WAIT_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
        pub(super) static CLOCK: Cell<Option<Result<u64, ()>>> = const { Cell::new(None) };
        pub(super) static CLOCK_STEPS: Cell<Option<ClockSteps>> = const { Cell::new(None) };
        pub(super) static HOOK: Cell<Option<PublicationHook>> = const { Cell::new(None) };
        pub(super) static PROFILE: Cell<Option<Samples>> = const { Cell::new(None) };
    }

    fn count(update: impl FnOnce(&mut Work)) {
        if let Some(mut work) = WORK.get() {
            update(&mut work);
            WORK.set(Some(work));
        }
    }

    pub(in crate::execution_state) fn descriptor_stat(label: &str) {
        let reader = match label {
            "shell receipt" => Reader::Receipt,
            "shell hook capability" => Reader::Capability,
            "shell hook capability anchor" => return count(|work| work.anchor_stats += 1),
            _ => return,
        };
        count(|work| work.stats[reader as usize] += 1);
    }

    pub(super) fn reader(reader: Reader) {
        count(|work| work.reads[reader as usize] += 1);
    }

    pub(in crate::execution_state) fn anchor_digest() {
        count(|work| work.digests += 1);
    }

    pub(super) fn retirement() {
        count(|work| work.retirements += 1);
    }

    pub(in crate::execution_state) fn boundary(name: &'static str) {
        if let Some(hook) = BOUNDARY.get() {
            hook(name);
        }
    }

    pub(super) fn scoped<T: Copy, R>(
        key: &'static LocalKey<Cell<Option<T>>>,
        value: T,
        run: impl FnOnce() -> R,
    ) -> R {
        struct Restore<T: Copy + 'static>(&'static LocalKey<Cell<Option<T>>>, Option<T>);
        impl<T: Copy> Drop for Restore<T> {
            fn drop(&mut self) {
                self.0.set(self.1);
            }
        }
        let _restore = Restore(key, key.replace(Some(value)));
        run()
    }

    pub(super) fn unix_time_ms() -> Result<u64, String> {
        if let Some((base, offsets)) = CLOCK_STEPS.get() {
            let (&offset, rest) = offsets.split_first().expect("extra receipt clock sample");
            CLOCK_STEPS.set(Some((base, rest)));
            return Ok(base + offset);
        }
        match CLOCK.get() {
            None => crate::execution_state::unix_time_ms(),
            Some(Ok(now)) => {
                count(|work| {
                    work.first_clock.get_or_insert(now);
                });
                Ok(now)
            }
            Some(Err(())) => Err("unavailable receipt clock".to_string()),
        }
    }

    pub(super) fn publication(state: &ReceiptState, temporary: Option<&Path>) {
        if let Some(hook) = HOOK.get() {
            hook(state, temporary);
        }
    }

    pub(super) struct Timer(Stage, Instant);

    pub(super) fn timer(stage: Stage) -> Option<Timer> {
        PROFILE.get().map(|_| Timer(stage, Instant::now()))
    }

    impl Drop for Timer {
        fn drop(&mut self) {
            let elapsed = self.1.elapsed();
            let mut sample = PROFILE.get().unwrap();
            assert!(sample[self.0 as usize].replace(elapsed).is_none());
            PROFILE.set(Some(sample));
        }
    }
}

#[cfg(all(test, unix))]
#[derive(Default)]
struct ReceiptCreationTestCheckpoint {
    state: std::sync::Mutex<(usize, usize)>,
    changed: std::sync::Condvar,
}

#[cfg(all(test, unix))]
impl ReceiptCreationTestCheckpoint {
    fn wait_while_capacity_is_reserved(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.0 = state.0.saturating_add(1);
        let ticket = state.0;
        self.changed.notify_all();
        while state.1 < ticket {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

#[cfg(all(test, unix))]
static RECEIPT_CREATION_TEST_CHECKPOINT: std::sync::Mutex<
    Option<std::sync::Arc<ReceiptCreationTestCheckpoint>>,
> = std::sync::Mutex::new(None);

#[cfg(all(test, unix))]
fn wait_at_receipt_creation_test_checkpoint() {
    let checkpoint = RECEIPT_CREATION_TEST_CHECKPOINT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(checkpoint) = checkpoint {
        checkpoint.wait_while_capacity_is_reserved();
    }
}

pub fn create_shell_execution_receipt(
    prepared: &PreparedExecution,
    channel: ShellReceiptChannel,
    interactive: bool,
    strict_warn_override: bool,
    ttl: Duration,
) -> Result<String, String> {
    create_shell_execution_receipt_with_comment_reading(
        prepared,
        channel,
        interactive,
        true,
        strict_warn_override,
        ttl,
    )
}

/// [`create_shell_execution_receipt`] for a decision whose analysis used
/// `interactive_comments` (`AnalysisContext::interactive_comments`): the
/// receipt records it, and consumption re-analyzes the command the same way
/// ([`ShellReceiptContext::interactive_comments`]).
pub fn create_shell_execution_receipt_with_comment_reading(
    prepared: &PreparedExecution,
    channel: ShellReceiptChannel,
    interactive: bool,
    interactive_comments: bool,
    strict_warn_override: bool,
    ttl: Duration,
) -> Result<String, String> {
    #[cfg(not(unix))]
    {
        let _ = (
            prepared,
            channel,
            interactive,
            interactive_comments,
            strict_warn_override,
            ttl,
        );
        return Err("strict shell execution receipts are unsupported on this platform".to_string());
    }

    #[cfg(unix)]
    {
        channel.hook_family()?;
        if prepared.draft.caller() != CallerContext::Cli {
            return Err("shell receipt requires a CLI execution decision".to_string());
        }
        if prepared.draft.shell() != channel.expected_shell() {
            return Err("shell receipt channel does not match the prepared tokenizer".to_string());
        }
        if !interactive {
            return Err("shell receipts require an interactive shell boundary".to_string());
        }
        if strict_warn_override
            && prepared.draft.decision.action == Action::Warn
            && !prepared.draft.decision.requires_warn_ack
        {
            return Err(
                "strict-warn shell decision lacks a warning acknowledgement requirement"
                    .to_string(),
            );
        }
        if ttl.is_zero() || ttl > MAX_RECEIPT_TTL {
            return Err("shell receipt TTL is outside the supported range".to_string());
        }
        let directory = receipt_directory()?;
        let registry_path = receipt_registry_lock_path(&directory);
        let registry_lock = open_receipt_registry_lock(&directory)?;
        let hook_instance = current_hook_instance(channel, &prepared.draft.session_id)?;
        let hook_instance_sha256 = sha256_hex(hook_instance.as_bytes());
        cleanup_receipts_locked(&directory, Some(&hook_instance_sha256))?;
        #[cfg(test)]
        wait_at_receipt_creation_test_checkpoint();
        let now = time_not_before(prepared.draft.created_unix_ms)?;
        if now >= prepared.draft.expires_unix_ms {
            return Err("execution decision expired before shell receipt creation".to_string());
        }
        let ttl_ms = u64::try_from(ttl.as_millis())
            .map_err(|_| "shell receipt TTL is outside the supported range".to_string())?;
        let expires_unix_ms = now
            .checked_add(ttl_ms)
            .ok_or_else(|| "shell receipt expiry overflowed".to_string())?;
        let mut random = [0u8; 32];
        getrandom::fill(&mut random)
            .map_err(|error| format!("generate shell receipt token: {error}"))?;
        let token = hex_lower(&random);
        let cwd_binding_sha256 = current_cwd_binding_sha256(&token)?;
        let command_binding_sha256 = secret_seal(
            &token,
            "tirith-shell-command-binding-v1",
            &serde_json::Value::String(prepared.draft.command.clone()),
        );
        let offline = crate::policy::check_offline() || prepared.draft.offline;
        let binding = receipt_binding_sha256(
            &prepared.draft,
            &prepared.draft.command_sha256,
            channel,
            strict_warn_override,
            offline,
            &cwd_binding_sha256,
            &hook_instance_sha256,
        )?;
        let (_, receipt_path, lock_path) = receipt_paths(&token)?;
        let lock_file = open_receipt_lock(&lock_path, RECEIPT_LOCK_TIMEOUT, true)?;
        let mut receipt = ShellReceipt {
            schema_version: receipt_schema_version(offline, &ReceiptState::Prepared),
            token_sha256: token_sha256(&token),
            immutable_seal_sha256: String::new(),
            state_seal_sha256: String::new(),
            execution_id: uuid::Uuid::new_v4().simple().to_string(),
            session_id: prepared.draft.session_id.clone(),
            shell: prepared.draft.shell,
            channel,
            cwd_sha256: None,
            cwd_binding_sha256: Some(cwd_binding_sha256),
            hook_instance_sha256,
            command_sha256: prepared.draft.command_sha256.clone(),
            command_binding_sha256: Some(command_binding_sha256),
            command_redacted_preview: prepared.draft.command_redacted_preview.clone(),
            decision_binding_sha256: binding,
            policy_basis_sha256: prepared.draft.decision.policy_basis_sha256.clone(),
            semantic_verdict_basis_sha256: semantic_verdict_sha256(
                &prepared.draft.effective_verdict,
            )?,
            action: prepared.draft.decision.action,
            bypass_honored: prepared.draft.bypass.honored,
            requires_approval: prepared.draft.decision.requires_approval,
            requires_warn_ack: prepared.draft.decision.requires_warn_ack,
            approval_fallback: prepared
                .draft
                .approval_timeout_fallback()
                .map(str::to_owned),
            interactive,
            interactive_comments,
            offline,
            strict_warn_override,
            created_unix_ms: now,
            expires_unix_ms,
            state: ReceiptState::Prepared,
        };
        refresh_receipt_seals(&mut receipt, &token)?;
        validate_receipt(&receipt, &token)?;
        publish_receipt(&receipt_path, None, &receipt)?;
        if path_identity(&lock_path, "shell receipt lock")?
            != secure_regular_identity(&lock_file, "shell receipt lock")?
        {
            return Err("shell receipt lock path changed during creation".to_string());
        }
        if path_identity(&registry_path, "shell receipt registry lock")?
            != secure_regular_identity(&registry_lock, "shell receipt registry lock")?
        {
            return Err("shell receipt registry lock changed during creation".to_string());
        }
        drop(lock_file);
        drop(registry_lock);
        Ok(token)
    }
}

pub fn shell_execution_receipt_context(
    token: &str,
    expected_channel: ShellReceiptChannel,
) -> Result<ShellReceiptContext, String> {
    let mut locked = lock_receipt(token)?;
    let now = locked.ensure_live(expected_channel)?;
    if let ReceiptState::Consuming {
        consuming_unix_ms, ..
    } = locked.receipt.state
    {
        if now >= retry_deadline(&locked.receipt, consuming_unix_ms) {
            let reason = receipt_deadline_error(&locked.receipt, now);
            return Err(with_secondary_failure(reason, locked.close_retry()));
        }
    }
    match locked.receipt.state {
        ReceiptState::Armed { .. } | ReceiptState::Consuming { .. } => Ok(ShellReceiptContext {
            session_id: locked.receipt.session_id.clone(),
            shell: locked.receipt.shell,
            channel: locked.receipt.channel,
            interactive: locked.receipt.interactive,
            interactive_comments: locked.receipt.interactive_comments,
            offline: locked.receipt.offline,
            strict_warn_override: locked.receipt.strict_warn_override,
        }),
        ReceiptState::Prepared => Err("shell execution receipt is not armed".to_string()),
        ReceiptState::Committed { .. } => {
            Err("shell execution receipt was already consumed".to_string())
        }
        ReceiptState::Conflict { .. } => {
            Err("shell execution receipt ended in a durable identity conflict".to_string())
        }
        ReceiptState::Discarded { .. } => Err("shell execution receipt was discarded".to_string()),
        ReceiptState::Acknowledged { .. } => Err(
            "shell execution receipt was acknowledged and cannot authorize execution".to_string(),
        ),
    }
}

pub fn arm_shell_execution_receipt(
    token: &str,
    expected_channel: ShellReceiptChannel,
    approval_outcome: Option<ShellApprovalOutcome>,
    warn_acknowledged: bool,
) -> Result<(), String> {
    let mut locked = lock_receipt(token)?;
    let armed_unix_ms = locked.ensure_live(expected_channel)?;
    if locked.receipt.action == Action::Block && !locked.receipt.bypass_honored {
        return Err("blocked shell decision cannot be armed for execution".to_string());
    }
    let approval = match (locked.receipt.requires_approval, approval_outcome) {
        (false, None) => None,
        (false, Some(_)) => {
            return Err(
                "approval outcome supplied for a receipt that does not require it".to_string(),
            )
        }
        (true, None) => return Err("shell receipt still requires approval".to_string()),
        (true, Some(ShellApprovalOutcome::Granted)) => Some(StoredApprovalResolution::Granted {
            proof_sha256: interaction_proof_sha256(token, &locked.receipt, "approval_granted"),
        }),
        (true, Some(ShellApprovalOutcome::Rejected)) => {
            return Err("shell receipt approval was rejected".to_string())
        }
        (true, Some(ShellApprovalOutcome::TimedOut)) => {
            match locked.receipt.approval_fallback.as_deref() {
                Some("allow") => Some(StoredApprovalResolution::FallbackAllow {
                    proof_sha256: interaction_proof_sha256(
                        token,
                        &locked.receipt,
                        "fallback_allow",
                    ),
                }),
                Some("warn") => Some(StoredApprovalResolution::FallbackWarn {
                    proof_sha256: interaction_proof_sha256(token, &locked.receipt, "fallback_warn"),
                }),
                _ => return Err("shell receipt approval fallback blocks execution".to_string()),
            }
        }
    };
    let warn_ack_proof_sha256 = match (locked.receipt.requires_warn_ack, warn_acknowledged) {
        (false, false) => None,
        (false, true) => {
            return Err(
                "warning acknowledgement supplied for a receipt that does not require it"
                    .to_string(),
            )
        }
        (true, false) => {
            return Err("shell receipt still requires warning acknowledgement".to_string())
        }
        (true, true) => Some(interaction_proof_sha256(
            token,
            &locked.receipt,
            "warn_acknowledged",
        )),
    };
    let next = ReceiptState::Armed {
        approval,
        warn_ack_proof_sha256,
        armed_unix_ms,
    };
    match &locked.receipt.state {
        ReceiptState::Prepared => {
            locked.receipt.state = next;
            locked.publish()
        }
        ReceiptState::Armed {
            approval: existing_approval,
            warn_ack_proof_sha256: existing_warn_ack,
            ..
        } if existing_approval
            == match &next {
                ReceiptState::Armed { approval, .. } => approval,
                _ => unreachable!(),
            }
            && existing_warn_ack
                == match &next {
                    ReceiptState::Armed {
                        warn_ack_proof_sha256,
                        ..
                    } => warn_ack_proof_sha256,
                    _ => unreachable!(),
                } =>
        {
            Ok(())
        }
        ReceiptState::Armed { .. } => {
            Err("shell receipt retry changed its interaction outcome".to_string())
        }
        ReceiptState::Consuming { .. }
        | ReceiptState::Committed { .. }
        | ReceiptState::Conflict { .. } => {
            Err("shell receipt cannot be armed after consumption began".to_string())
        }
        ReceiptState::Discarded { .. } => Err("shell receipt was discarded".to_string()),
        ReceiptState::Acknowledged { .. } => {
            Err("shell receipt was acknowledged and cannot be armed".to_string())
        }
    }
}

pub fn discard_shell_execution_receipt(
    token: &str,
    expected_channel: ShellReceiptChannel,
) -> Result<(), String> {
    let mut locked = lock_receipt(token)?;
    // Discard is non-authorizing cleanup. Permit a context-bound expired
    // Prepared/Armed receipt to become terminal instead of wedging its hook.
    ensure_receipt_may_end(&locked.receipt, token, expected_channel)?;
    match locked.receipt.state {
        ReceiptState::Prepared | ReceiptState::Armed { .. } => {
            let now = terminal_time(&locked.receipt)?;
            locked.discard_absent(now)
        }
        ReceiptState::Discarded { .. }
        | ReceiptState::Acknowledged {
            outcome: AcknowledgedReceiptOutcome::Discarded { .. },
        } => Ok(()),
        ReceiptState::Consuming { .. } => {
            Err("shell receipt cannot be discarded after consumption began".to_string())
        }
        ReceiptState::Committed { .. }
        | ReceiptState::Acknowledged {
            outcome: AcknowledgedReceiptOutcome::Committed { .. },
        } => Err("shell receipt was already durably consumed".to_string()),
        ReceiptState::Conflict { .. } => {
            Err("shell receipt ended in a durable identity conflict".to_string())
        }
    }
}

#[cfg(unix)]
fn acknowledged_clean_retention_end(
    previous: u64,
    committed: u64,
    finished: u64,
    acknowledged: u64,
) -> Result<u64, String> {
    if acknowledged < committed {
        return Err("shell acknowledgement clock precedes its durable commit".to_string());
    }
    // Only an explicit ACK can retire this clean observation. Use the
    // immutable terminal sample it acknowledges, not a new wall-clock
    // cutoff on every attempt. A failed terminal clock sample can precede
    // the ledger commit, which remains an absolute lower bound.
    Ok(previous.min(finished.max(committed)))
}

#[cfg(unix)]
fn wait_for_acknowledged_retention_end(
    retained_until: u64,
    deadline: Instant,
    mut clock: impl FnMut() -> Result<u64, String>,
) -> Result<(), String> {
    loop {
        if Instant::now() >= deadline {
            return Err(
                "shell acknowledgement retention boundary did not elapse before its deadline"
                    .to_string(),
            );
        }
        if clock()? > retained_until {
            return Ok(());
        }
        // Existing pressure GC expires records strictly before `now`. Wait for
        // real time to cross that boundary rather than subtracting a fictitious
        // millisecond or changing unacknowledged records' expiry semantics.
        std::thread::sleep(
            Duration::from_millis(1).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

/// End retention only for the exact clean shell-boundary record whose terminal
/// answer this caller acknowledges. Keep the observation until ordinary pressure
/// cleanup; never upgrade evidence or shorten any security-history window.
fn expire_acknowledged_clean_shell_transition(
    receipt: &ShellReceipt,
    outcome: &AcknowledgedReceiptOutcome,
) -> Result<(), String> {
    let AcknowledgedReceiptOutcome::Committed {
        evidence_id,
        generation,
        finished_unix_ms,
        ..
    } = outcome
    else {
        return Ok(());
    };
    #[cfg(not(unix))]
    {
        let _ = (receipt, evidence_id, generation, finished_unix_ms);
        Err("strict shell-receipt retirement is unsupported on this platform".to_string())
    }
    #[cfg(unix)]
    {
        // Same receipt -> session order as consume/reconcile. Lock acquisition,
        // durable mutation and any same-millisecond wait share one deadline.
        let deadline = Instant::now()
            .checked_add(RECEIPT_LOCK_TIMEOUT)
            .ok_or_else(|| "shell receipt retirement deadline overflowed".to_string())?;
        let state_path = crate::session_warnings::session_state_path(&receipt.session_id)
            .ok_or_else(|| "shell receipt has an invalid session id".to_string())?;
        let lock_path = crate::session_warnings::session_lock_path(&receipt.session_id)
            .ok_or_else(|| "shell receipt has no stable session lock".to_string())?;
        let parent = state_path
            .parent()
            .ok_or_else(|| "shell receipt session path has no parent".to_string())?;
        ensure_secure_session_directory(parent)?;
        let lock = ReceiptLock(
            open_and_lock_secure(&lock_path, deadline).map_err(|error| error.to_string())?,
        );
        let lock_identity = secure_regular_identity(&lock, "shell receipt retirement lock")?;
        let (mut file, mut ledger, active_slot, path, identity) =
            open_anchored_strict_state(parent, &receipt.session_id, &lock, &lock_path)?;
        let existing = ledger
            .confirmed
            .iter()
            .chain(ledger.unresolved.iter())
            .find(|record| record.execution_id == receipt.execution_id);
        let Some(record) = existing else {
            // An earlier explicit ACK may have ended retention, then lost its
            // receipt publication/result before ordinary pressure GC reclaimed
            // the clean observation. Its Committed receipt remains a known,
            // non-replayable answer; absence never creates execution evidence.
            return if ledger.generation > *generation {
                Ok(())
            } else {
                Err("acknowledged shell execution lost its durable identity".to_string())
            };
        };
        if record.evidence_grade != ExecutionEvidenceGrade::ShellBoundaryUnresolved
            || record.evidence_history.len() != 1
            || !record.warning_events.is_empty()
            || !record.escalation_events.is_empty()
            || !record.events.is_empty()
        {
            return Ok(());
        }
        if record.evidence_id != *evidence_id
            || record.generation != *generation
            || record.command_sha256 != receipt.command_sha256
            || record.policy_basis_sha256 != receipt.policy_basis_sha256
        {
            return Err("acknowledged shell execution has different durable evidence".to_string());
        }
        let acknowledged = unix_time_ms()?;
        let retained_until = acknowledged_clean_retention_end(
            record.retention_until_unix_ms,
            record.committed_unix_ms,
            *finished_unix_ms,
            acknowledged,
        )?;
        // Keep the actual acknowledgement boundary too. A stable stored
        // cutoff is not permission to skip the same-millisecond clock wait.
        let wait_until = record
            .retention_until_unix_ms
            .min(acknowledged.max(retained_until));
        if retained_until != record.retention_until_unix_ms {
            let record = ledger
                .unresolved
                .iter_mut()
                .find(|record| record.execution_id == receipt.execution_id)
                .ok_or_else(|| {
                    "clean shell execution is not in the unresolved ledger".to_string()
                })?;
            record.retention_until_unix_ms = retained_until;
            advance_ledger(&mut ledger)?;
            validate_execution_ledger(&ledger, &receipt.session_id)?;
            if path_identity(&lock_path, "shell receipt retirement lock")? != lock_identity {
                return Err("shell receipt retirement lock changed while held".to_string());
            }
            write_strict_state(
                &lock,
                &lock_path,
                &mut file,
                &path,
                identity,
                active_slot,
                &ledger,
                Flush::Order,
                PublishFailureInjection::default(),
            )
            .map_err(|error| error.to_string())?;
            #[cfg(test)]
            test_io::retirement();
        } else {
            // A previous attempt may have died just after anchor replacement.
            Flush::Order
                .parent(&path)
                .map_err(|error| format!("sync recovered shell retirement: {error}"))?;
        }
        drop(file);
        drop(lock); // No session lock is held during the bounded clock wait.
        #[cfg(test)]
        let deadline = test_io::ACK_WAIT_DEADLINE.get().unwrap_or(deadline);
        wait_for_acknowledged_retention_end(wait_until, deadline, unix_time_ms)
    }
}

/// A caller may acknowledge only a terminal answer it has already observed.
/// This is best-effort cleanup, never a prerequisite for executing a command.
/// Keep unacknowledged outcomes recoverable after a lost consume/discard reply.
/// The CLI may still lose its reply after this write. Cleanup for a different
/// hook instance retains the answer unless the owner's exit is established.
/// The owner's next issuance also permits reclamation. Missing tokens fail
/// closed and never authorize execution.
pub fn acknowledge_shell_execution_receipt(
    token: &str,
    expected_channel: ShellReceiptChannel,
) -> Result<(), String> {
    let mut locked = lock_receipt(token)?;
    ensure_receipt_may_end(&locked.receipt, token, expected_channel)?;
    let outcome = match &locked.receipt.state {
        ReceiptState::Committed {
            observation,
            evidence_id,
            generation,
            finished_unix_ms,
        } => AcknowledgedReceiptOutcome::Committed {
            observation: observation.clone(),
            evidence_id: evidence_id.clone(),
            generation: *generation,
            finished_unix_ms: *finished_unix_ms,
        },
        ReceiptState::Discarded { finished_unix_ms } => AcknowledgedReceiptOutcome::Discarded {
            finished_unix_ms: *finished_unix_ms,
        },
        ReceiptState::Acknowledged { .. } => return locked.sync_terminal(),
        ReceiptState::Prepared
        | ReceiptState::Armed { .. }
        | ReceiptState::Consuming { .. }
        | ReceiptState::Conflict { .. } => {
            return Err(
                "shell receipt has no successful terminal outcome to acknowledge".to_string(),
            )
        }
    };
    // Durably end only clean observation retention before publishing an ACK
    // eligible for receipt GC. A crash between these writes leaves Committed,
    // which still answers reconciliation and refuses replay. Repeated ACK does
    // not extend the shortened window or duplicate the ledger mutation.
    expire_acknowledged_clean_shell_transition(&locked.receipt, &outcome)?;
    locked.receipt.state = ReceiptState::Acknowledged { outcome };
    locked.receipt.schema_version =
        receipt_schema_version(locked.receipt.offline, &locked.receipt.state);
    // publish refreshes both seals, including the immutable schema identity.
    locked.publish()
}

/// Reconcile a prior consume attempt without authorizing or promoting any new
/// execution. `true` means the exact immutable transition was already durable;
/// `false` means no committed transition was found. An explicitly reconciled
/// Consuming receipt with no durable transition becomes Discarded: reconciliation
/// abandons that attempt rather than reserving another authorization retry. This
/// is deliberately separate from `consume`: a hook may clear old recovery state
/// after a lost acknowledgement, but can never authorize a replay.
pub fn reconcile_shell_execution_receipt(
    token: &str,
    expected_channel: ShellReceiptChannel,
    lock_timeout: Duration,
) -> Result<bool, String> {
    let mut locked = lock_receipt(token)?;
    // Reconciliation never authorizes a transition. It may inspect an expired
    // Consuming/Committed receipt through the bounded recovery-retention window
    // so a lost acknowledgement cannot wedge the shell forever.
    ensure_receipt_may_end(&locked.receipt, token, expected_channel)?;
    let (
        observation,
        evidence_id,
        draft_identity_sha256,
        committed_policy_basis_sha256,
        committed_verdict_basis_sha256,
    ) = match &locked.receipt.state {
        ReceiptState::Committed { .. }
        | ReceiptState::Acknowledged {
            outcome: AcknowledgedReceiptOutcome::Committed { .. },
        } => {
            locked.sync_terminal()?;
            return Ok(true);
        }
        ReceiptState::Conflict { .. } => {
            return Err(
                "shell receipt ended in a durable identity conflict; refusing reconciliation"
                    .to_string(),
            )
        }
        ReceiptState::Prepared | ReceiptState::Armed { .. } => return Ok(false),
        ReceiptState::Discarded { .. }
        | ReceiptState::Acknowledged {
            outcome: AcknowledgedReceiptOutcome::Discarded { .. },
        } => {
            locked.sync_terminal()?;
            return Ok(false);
        }
        ReceiptState::Consuming {
            observation,
            evidence_id,
            draft_identity_sha256,
            committed_policy_basis_sha256,
            committed_verdict_basis_sha256,
            ..
        } => (
            observation.clone(),
            evidence_id.clone(),
            draft_identity_sha256.clone(),
            committed_policy_basis_sha256.clone(),
            committed_verdict_basis_sha256.clone(),
        ),
    };
    match recover_shell_receipt_transition(
        &locked.receipt.session_id,
        &locked.receipt.execution_id,
        &draft_identity_sha256,
        &locked.receipt.command_sha256,
        &committed_policy_basis_sha256,
        &committed_verdict_basis_sha256,
        &evidence_id,
        lock_timeout,
    )? {
        ShellReceiptRecovery::Committed { generation } => {
            locked.receipt.state = ReceiptState::Committed {
                observation,
                evidence_id,
                generation,
                finished_unix_ms: terminal_time(&locked.receipt)?,
            };
            locked.publish()?;
            Ok(true)
        }
        ShellReceiptRecovery::Missing => {
            // Recovery checked the exact evidence under the strict ledger's
            // stable lock. We still hold this receipt's lock, so no competing
            // consumer can start or promote this receipt between that absence
            // check and its terminal publication. Abandon it now; leaving an
            // old pre-promotion failure Consuming would block every new line
            // until the unrelated consume-retry window elapsed.
            let now = terminal_time(&locked.receipt)?;
            locked.discard_absent(now)?;
            Ok(false)
        }
    }
}

// A successful return requires durable Consuming, an anchored ledger commit,
// then durable Committed, in that order. An error can follow any of those
// writes. The ledger records a shell boundary, never proof the command ran.
pub fn consume_shell_execution_receipt(
    token: &str,
    expected_channel: ShellReceiptChannel,
    command: &str,
    mut prepared: PreparedExecution,
    lock_timeout: Duration,
) -> Result<PromotionOutcome, String> {
    let mut locked = lock_receipt(token)?;
    let started = locked.ensure_live(expected_channel)?;
    let mut deadline = locked.receipt.expires_unix_ms;
    let (approval, warn_ack_proof_sha256, prior_consuming) = match &locked.receipt.state {
        ReceiptState::Armed {
            approval,
            warn_ack_proof_sha256,
            ..
        } => (approval.clone(), warn_ack_proof_sha256.clone(), None),
        ReceiptState::Consuming {
            approval,
            warn_ack_proof_sha256,
            observation,
            evidence_id,
            draft_identity_sha256,
            committed_policy_basis_sha256,
            committed_verdict_basis_sha256,
            consuming_unix_ms,
        } => (
            approval.clone(),
            warn_ack_proof_sha256.clone(),
            Some((
                observation.clone(),
                evidence_id.clone(),
                draft_identity_sha256.clone(),
                committed_policy_basis_sha256.clone(),
                committed_verdict_basis_sha256.clone(),
                *consuming_unix_ms,
            )),
        ),
        ReceiptState::Prepared => return Err("shell execution receipt is not armed".to_string()),
        ReceiptState::Committed { .. } => {
            return Err("shell execution receipt was already consumed".to_string())
        }
        ReceiptState::Conflict { .. } => {
            return Err("shell receipt ended in a durable identity conflict".to_string())
        }
        ReceiptState::Discarded { .. } => {
            return Err("shell execution receipt was discarded".to_string())
        }
        ReceiptState::Acknowledged { .. } => {
            return Err(
                "shell execution receipt was acknowledged and cannot authorize execution"
                    .to_string(),
            )
        }
    };

    let mut consuming_unix_ms = started;
    let recovered_at = if let Some((
        observation,
        prior_evidence_id,
        prior_identity,
        prior_policy_basis,
        prior_verdict_basis,
        prior_consuming_unix_ms,
    )) = prior_consuming
    {
        consuming_unix_ms = prior_consuming_unix_ms;
        if observation != locked.receipt.channel.observation_tag() {
            return Err("shell receipt retry changed its observation boundary".to_string());
        }
        deadline = retry_deadline(&locked.receipt, consuming_unix_ms);
        let recovery = recover_shell_receipt_transition(
            &locked.receipt.session_id,
            &locked.receipt.execution_id,
            &prior_identity,
            &locked.receipt.command_sha256,
            &prior_policy_basis,
            &prior_verdict_basis,
            &prior_evidence_id,
            lock_timeout,
        );
        let recovery = recovery.map_err(|error| {
            let observed = if started >= deadline {
                Ok(started)
            } else {
                unix_time_ms()
            };
            match observed {
                Ok(now) if now >= deadline => {
                    let reason = receipt_deadline_error(&locked.receipt, now);
                    with_secondary_failure(format!("{error}; {reason}"), locked.close_retry())
                }
                Ok(_) => error,
                Err(clock) => format!("{error}; check shell receipt retry deadline: {clock}"),
            }
        })?;
        match recovery {
            ShellReceiptRecovery::Committed { generation } => {
                return Err(locked.publish_refusal(
                    "shell receipt recovery found a prior durable consumption; refusing replay"
                        .to_string(),
                    started,
                    |finished_unix_ms| ReceiptState::Committed {
                        observation,
                        evidence_id: prior_evidence_id,
                        generation,
                        finished_unix_ms,
                    },
                ));
            }
            ShellReceiptRecovery::Missing => {}
        }
        Some(locked.promotion_time(started, deadline, None)?)
    } else {
        None
    };

    // Once a receipt reached Consuming, first reconcile its exact immutable
    // transition against the durable ledger. A policy change after a crash must
    // not prevent an already-committed receipt from becoming terminal.
    if started < prepared.draft.created_unix_ms {
        return Err("shell receipt clock precedes the fresh decision".to_string());
    }
    if prepared.draft.caller() != CallerContext::Cli
        || (locked.receipt.offline && !prepared.draft.offline)
        || prepared.draft.session_id() != locked.receipt.session_id
        || prepared.draft.shell() != locked.receipt.shell
        || prepared.draft.shell() != locked.receipt.channel.expected_shell()
    {
        return Err("fresh shell decision does not match the receipt context".to_string());
    }
    let expected_command_binding = locked
        .receipt
        .command_binding_sha256
        .as_ref()
        .ok_or_else(|| "shell receipt lacks its exact command binding".to_string())?;
    let command_matches = secret_seal(
        token,
        "tirith-shell-command-binding-v1",
        &serde_json::Value::String(command.to_string()),
    ) == *expected_command_binding
        && super::privacy_projected_command_sha256(command) == locked.receipt.command_sha256
        && prepared.draft.command_sha256() == locked.receipt.command_sha256;
    if !command_matches || prepared.draft.command() != command {
        return Err("shell command changed after receipt preparation".to_string());
    }
    if locked.receipt.strict_warn_override
        && prepared.draft.decision.action == Action::Warn
        && !prepared.draft.decision.requires_warn_ack
    {
        return Err(
            "fresh strict-warn decision lacks a warning acknowledgement requirement".to_string(),
        );
    }
    let binding = receipt_binding_sha256(
        &prepared.draft,
        &locked.receipt.command_sha256,
        locked.receipt.channel,
        locked.receipt.strict_warn_override,
        locked.receipt.offline,
        locked
            .receipt
            .cwd_binding_sha256
            .as_deref()
            .ok_or_else(|| "shell receipt lacks its exact working-directory binding".to_string())?,
        &locked.receipt.hook_instance_sha256,
    )?;
    if binding != locked.receipt.decision_binding_sha256
        || prepared.draft.decision.policy_basis_sha256 != locked.receipt.policy_basis_sha256
        || semantic_verdict_sha256(&prepared.draft.effective_verdict)?
            != locked.receipt.semantic_verdict_basis_sha256
    {
        return Err("fresh shell decision changed after receipt preparation".to_string());
    }
    prepared
        .draft
        .replace_execution_id(locked.receipt.execution_id.clone())?;
    prepared
        .draft
        .resolve_verified_interactions(VerifiedInteractions {
            approval: approval.as_ref().map(StoredApprovalResolution::to_verified),
            warn_ack_proof_sha256,
        })?;
    validate_draft(&prepared.draft)?;
    let evidence_id = evidence_id(&locked.receipt);
    let consuming = ReceiptState::Consuming {
        approval,
        warn_ack_proof_sha256: prepared
            .draft
            .interaction
            .warn_ack_proof_sha256()
            .map(str::to_string),
        observation: locked.receipt.channel.observation_tag().to_string(),
        evidence_id: evidence_id.clone(),
        draft_identity_sha256: prepared.draft.draft_identity_sha256.clone(),
        committed_policy_basis_sha256: prepared.draft.decision.policy_basis_sha256.clone(),
        committed_verdict_basis_sha256: prepared.draft.decision.verdict_basis_sha256.clone(),
        consuming_unix_ms,
    };
    // Acquisition checks the prepared generation and policy under the stable
    // ledger lock but never promotes this execution. A stale/contended first
    // attempt must therefore remain Armed and immediately discardable. A prior
    // Consuming attempt remains uncertain until exact recovery above succeeds.
    let gate = ExecutionGate::acquire(prepared.into_authorizable_draft()?, lock_timeout)?;
    locked.receipt.state = consuming;
    // Retain the gate across publication. Consuming must be durable BEFORE any
    // ledger effect; if publication fails, dropping the gate cannot promote.
    locked.publish()?;
    // Lock waits and durable publication must not carry an authorization
    // across a rollback or the original retry deadline.
    let promoting =
        locked.promotion_time(recovered_at.unwrap_or(started), deadline, Some(&gate))?;
    let outcome = match gate.promote_shell_unresolved(evidence_id.clone()) {
        Ok(outcome) => outcome,
        Err(error) if is_terminal_execution_replay_conflict(&error) => {
            // The strict ledger refused this execution ID before publication,
            // so committed history remains unchanged. Make the receipt itself
            // terminal: otherwise a freshly armed replay could remain in
            // Consuming and repeatedly probe the same conflicting identity.
            let observation = locked.receipt.channel.observation_tag();
            return Err(locked.publish_refusal(
                format!("shell receipt durable identity conflict; refusing replay: {error}"),
                promoting,
                |finished_unix_ms| ReceiptState::Conflict {
                    observation: observation.to_string(),
                    evidence_id,
                    generation: None,
                    finished_unix_ms,
                },
            ));
        }
        Err(error) => return Err(error),
    };
    let generation = match outcome {
        PromotionOutcome::Committed { generation } => generation,
        PromotionOutcome::Upgraded { generation } | PromotionOutcome::Idempotent { generation } => {
            let observation = locked.receipt.channel.observation_tag();
            return Err(locked.publish_refusal(
                "newly armed shell receipt matched a prior transition; refusing replay".to_string(),
                promoting,
                |finished_unix_ms| ReceiptState::Conflict {
                    observation: observation.to_string(),
                    evidence_id,
                    generation: Some(generation),
                    finished_unix_ms,
                },
            ));
        }
    };
    #[cfg(all(test, unix))]
    test_io::boundary("promoted");
    // Persist the known commit even if the clock failed or regressed, using the last
    // valid sample as a lower bound. Neither failure permits delivery.
    let finished = time_not_before(promoting);
    locked.receipt.state = ReceiptState::Committed {
        observation: locked.receipt.channel.observation_tag().to_string(),
        evidence_id,
        generation,
        finished_unix_ms: *finished.as_ref().unwrap_or(&promoting),
    };
    let publication = locked.publish();
    let finished_unix_ms = match finished {
        Err(error) => return Err(with_secondary_failure(error, publication)),
        Ok(at) if at >= deadline => {
            return Err(with_secondary_failure(
                receipt_deadline_error(&locked.receipt, at),
                publication,
            ));
        }
        Ok(at) => at,
    };
    publication?;
    live_time(&locked.receipt, finished_unix_ms, deadline)?;
    Ok(outcome)
}

#[cfg(all(test, windows))]
#[test]
fn windows_strict_receipt_store_is_unsupported() {
    let token = "a".repeat(64);
    let channel = ShellReceiptChannel::BashEnter;
    let error = prepare_execution(
        &Verdict::allow_fast(3, crate::verdict::Timings::default()),
        &Policy::default(),
        "printf unsupported",
        "unsupported-session",
        CallerContext::Cli,
        channel.expected_shell(),
        DEFAULT_DRAFT_TTL,
        Duration::ZERO,
    )
    .unwrap_err();
    assert_eq!(
        error,
        "strict execution-state preparation is not supported on this platform"
    );
    for error in [
        shell_execution_receipt_context(&token, channel).unwrap_err(),
        arm_shell_execution_receipt(&token, channel, None, false).unwrap_err(),
        reconcile_shell_execution_receipt(&token, channel, Duration::ZERO).unwrap_err(),
        discard_shell_execution_receipt(&token, channel).unwrap_err(),
        acknowledge_shell_execution_receipt(&token, channel).unwrap_err(),
    ] {
        assert_eq!(
            error,
            "strict shell execution receipts are unsupported on this platform"
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::verdict::{Evidence, Finding, RuleId, Severity, Timings, Verdict};
    use std::ffi::OsString;
    use std::os::unix::fs::{symlink, PermissionsExt as _};
    use tirith_test_support::GlobalStateGuard;

    const OTHER_HOOK_INSTANCE: &str =
        "2222222222222222222222222222222222222222222222222222222222222222";

    struct ReceiptCreationTestCheckpointGuard;

    impl Drop for ReceiptCreationTestCheckpointGuard {
        fn drop(&mut self) {
            *RECEIPT_CREATION_TEST_CHECKPOINT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        }
    }

    fn isolated_unregistered_state_with_guard(
        test: impl FnOnce(&tempfile::TempDir, &str, &mut GlobalStateGuard),
    ) {
        let mut environment = GlobalStateGuard::new().expect("isolate shell receipt state");
        let temporary = tempfile::tempdir().expect("isolated shell receipt state");
        environment.set_env("XDG_STATE_HOME", temporary.path());
        let session_id = crate::session::resolve_session_id();
        assert!(crate::session_warnings::session_state_path(&session_id).is_some());
        test(&temporary, &session_id, &mut environment);
    }

    fn isolated_unregistered_state(test: impl FnOnce(&tempfile::TempDir, &str)) {
        isolated_unregistered_state_with_guard(|temporary, session_id, _| {
            test(temporary, session_id);
        });
    }

    fn isolated_state_with_guard(
        test: impl FnOnce(&tempfile::TempDir, &str, &mut GlobalStateGuard),
    ) {
        isolated_unregistered_state_with_guard(|temporary, session_id, environment| {
            let shell_pid = unsafe { libc::getppid() } as u32;
            let hook_instance =
                register_shell_hook_instance(shell_pid, ShellHookFamily::Zsh, session_id)
                    .expect("register isolated shell hook capability");
            environment.set_env("_TIRITH_RECEIPT_INSTANCE", &hook_instance);
            environment.set_env("_TIRITH_RECEIPT_SHELL_PID", shell_pid.to_string());
            environment.set_env("_TIRITH_RECEIPT_FAMILY", "zsh");
            test(temporary, session_id, environment);
        });
    }

    fn isolated_state(test: impl FnOnce(&tempfile::TempDir, &str)) {
        isolated_state_with_guard(|temporary, session_id, _| {
            test(temporary, session_id);
        });
    }

    #[test]
    fn capability_validation_does_not_provision_missing_state() {
        isolated_unregistered_state(|temporary, session| {
            let root = crate::policy::state_dir().expect("isolated state path");
            // Initial session selection may provision its fallback separately;
            // already-bound capability validation must not recreate any of it.
            if root.exists() {
                fs::remove_dir_all(&root).unwrap();
            }
            assert!(!root.exists());
            assert!(validate_shell_hook_instance_inner(
                OTHER_HOOK_INSTANCE,
                unsafe { libc::getppid() } as u32,
                ShellHookFamily::Zsh,
                session,
                false,
            )
            .is_err());
            assert!(!root.join("sessions").exists());
            assert_eq!(fs::read_dir(temporary.path()).unwrap().count(), 0);
            // The explicit registration route still provisions and validates.
            let secret = register_shell_hook_instance(
                unsafe { libc::getppid() } as u32,
                ShellHookFamily::Zsh,
                session,
            )
            .unwrap();
            validate_shell_hook_instance(
                &secret,
                unsafe { libc::getppid() } as u32,
                ShellHookFamily::Zsh,
                session,
            )
            .unwrap();
        });
    }

    fn allow_verdict() -> Verdict {
        Verdict::allow_fast(3, Timings::default())
    }

    fn risk_finding(rule_id: RuleId, severity: Severity) -> Finding {
        Finding {
            rule_id,
            severity,
            title: "shell receipt fixture".to_string(),
            description: "shell receipt fixture".to_string(),
            evidence: vec![Evidence::Text {
                detail: "shell receipt fixture".to_string(),
            }],
            human_view: None,
            agent_view: None,
            mitre_id: None,
            custom_rule_id: None,
        }
    }

    fn warning_verdict(requires_approval: bool, fallback: Option<&str>) -> Verdict {
        let mut verdict = Verdict::from_findings(
            vec![risk_finding(RuleId::NonAsciiHostname, Severity::Medium)],
            3,
            Timings::default(),
        );
        verdict.requires_approval = requires_approval.then_some(true);
        verdict.approval_fallback = fallback.map(str::to_string);
        verdict
    }

    fn block_verdict_with_allow_fallback() -> Verdict {
        let mut verdict = Verdict::from_findings(
            vec![risk_finding(RuleId::CurlPipeShell, Severity::High)],
            3,
            Timings::default(),
        );
        verdict.requires_approval = Some(true);
        verdict.approval_fallback = Some("allow".to_string());
        verdict
    }

    fn prepare(
        verdict: &Verdict,
        policy: &Policy,
        command: &str,
        session_id: &str,
    ) -> PreparedExecution {
        prepare_execution(
            verdict,
            policy,
            command,
            session_id,
            CallerContext::Cli,
            ShellType::Posix,
            Duration::from_secs(2 * 60),
            Duration::from_secs(1),
        )
        .expect("prepare shell execution")
    }

    fn create(
        verdict: &Verdict,
        policy: &Policy,
        command: &str,
        session_id: &str,
        strict_warn_override: bool,
    ) -> String {
        let prepared = prepare(verdict, policy, command, session_id);
        assert_eq!(
            prepared.draft.decision.action, verdict.action,
            "receipt test fixture action changed during preparation"
        );
        assert_eq!(
            prepared.draft.decision.requires_approval,
            verdict.requires_approval == Some(true),
            "receipt test fixture approval requirement changed during preparation"
        );
        create_shell_execution_receipt(
            &prepared,
            ShellReceiptChannel::Zsh,
            true,
            strict_warn_override,
            Duration::from_secs(60),
        )
        .expect("create shell execution receipt")
    }

    fn arm_allow(token: &str) {
        arm_shell_execution_receipt(token, ShellReceiptChannel::Zsh, None, false)
            .expect("arm allow receipt");
    }

    fn receipt_path(token: &str) -> PathBuf {
        receipt_paths(token).expect("receipt paths").1
    }

    fn receipt_lock_path(token: &str) -> PathBuf {
        receipt_paths(token).expect("receipt paths").2
    }

    fn replace_receipt_bytes(token: &str, bytes: &[u8]) {
        let path = receipt_path(token);
        fs::write(&path, bytes).expect("replace shell receipt bytes");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("restore private receipt mode");
    }

    fn legacy_raw_cwd_sha256() -> String {
        use std::os::unix::ffi::OsStrExt as _;

        sha256_hex(
            std::env::current_dir()
                .expect("legacy cwd")
                .as_os_str()
                .as_bytes(),
        )
    }

    fn rewrite_as_legacy_v1(token: &str, raw_command_sha256: &str) {
        let mut receipt: ShellReceipt = serde_json::from_slice(
            &fs::read(receipt_path(token)).expect("read current receipt fixture"),
        )
        .expect("parse current receipt fixture");
        receipt.schema_version = LEGACY_RAW_COMMAND_RECEIPT_SCHEMA_VERSION;
        receipt.cwd_sha256 = Some(legacy_raw_cwd_sha256());
        receipt.cwd_binding_sha256 = None;
        receipt.command_sha256 = raw_command_sha256.to_string();
        receipt.command_binding_sha256 = None;
        refresh_receipt_seals(&mut receipt, token).expect("seal authenticated schema-v1 receipt");
        replace_receipt_bytes(
            token,
            &serde_json::to_vec(&receipt).expect("serialize legacy receipt fixture"),
        );
    }

    fn rewrite_as_legacy_v2(token: &str) {
        let mut receipt: ShellReceipt = serde_json::from_slice(
            &fs::read(receipt_path(token)).expect("read current receipt fixture"),
        )
        .expect("parse current receipt fixture");
        receipt.schema_version = LEGACY_RAW_CWD_RECEIPT_SCHEMA_VERSION;
        receipt.cwd_sha256 = Some(legacy_raw_cwd_sha256());
        receipt.cwd_binding_sha256 = None;
        refresh_receipt_seals(&mut receipt, token).expect("seal authenticated schema-v2 receipt");
        replace_receipt_bytes(
            token,
            &serde_json::to_vec(&receipt).expect("serialize schema-v2 receipt fixture"),
        );
    }

    fn strict_generation(session_id: &str) -> u64 {
        let state = crate::session_warnings::session_state_path(session_id).expect("state path");
        let (file, ledger, _, _, _) = open_or_initialize_strict_state(
            state.parent().expect("state parent"),
            session_id,
            None,
            None,
        )
        .expect("strict receipt-test ledger");
        drop(file);
        ledger.generation
    }

    fn active_capability_paths() -> (PathBuf, PathBuf) {
        let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
            .expect("registered test shell PID")
            .parse::<u32>()
            .expect("numeric test shell PID");
        let shell_identity =
            shell_process_identity(shell_pid).expect("live registered test shell identity");
        capability_paths(
            unsafe { libc::geteuid() },
            shell_pid,
            &shell_identity.start_fingerprint,
        )
        .expect("test capability paths")
    }

    fn active_capability_path() -> PathBuf {
        active_capability_paths().0
    }

    fn replace_capability(capability: &mut ShellHookCapability, secret: &str) {
        refresh_capability_seal(capability, secret);
        let path = active_capability_path();
        fs::write(
            &path,
            serde_json::to_vec(capability).expect("serialize test capability"),
        )
        .expect("replace test capability");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .expect("restore private capability mode");
    }

    /// Put an armed allow receipt into the exact durable state that exists
    /// after the receipt journal is published but before ledger promotion.
    fn force_consuming(token: &str, prepared: &mut PreparedExecution) -> String {
        let mut locked = lock_receipt(token).expect("lock armed receipt");
        let (approval, warn_ack_proof_sha256) = match &locked.receipt.state {
            ReceiptState::Armed {
                approval,
                warn_ack_proof_sha256,
                ..
            } => (approval.clone(), warn_ack_proof_sha256.clone()),
            state => panic!("expected armed receipt, got {state:?}"),
        };
        assert!(approval.is_none());
        assert!(warn_ack_proof_sha256.is_none());

        prepared
            .draft
            .replace_execution_id(locked.receipt.execution_id.clone())
            .expect("bind execution id");
        prepared
            .draft
            .resolve_verified_interactions(VerifiedInteractions {
                approval: None,
                warn_ack_proof_sha256: None,
            })
            .expect("resolve allow interactions");
        validate_draft(&prepared.draft).expect("validate consuming draft");

        let evidence_id = evidence_id(&locked.receipt);
        locked.receipt.state = ReceiptState::Consuming {
            approval,
            warn_ack_proof_sha256,
            observation: locked.receipt.channel.observation_tag().to_string(),
            evidence_id: evidence_id.clone(),
            draft_identity_sha256: prepared.draft.draft_identity_sha256.clone(),
            committed_policy_basis_sha256: prepared.draft.decision.policy_basis_sha256.clone(),
            committed_verdict_basis_sha256: prepared.draft.decision.verdict_basis_sha256.clone(),
            consuming_unix_ms: unix_time_ms().expect("current receipt time"),
        };
        locked.publish().expect("publish consuming receipt");
        evidence_id
    }

    fn commit_allow_receipt(token: &str, command: &str, session_id: &str) {
        arm_allow(token);
        assert!(matches!(
            consume_shell_execution_receipt(
                token,
                ShellReceiptChannel::Zsh,
                command,
                prepare(&allow_verdict(), &Policy::default(), command, session_id),
                Duration::from_secs(1),
            )
            .expect("commit allow receipt"),
            PromotionOutcome::Committed { .. }
        ));
    }

    /// A check that read the command without comment recognition
    /// (`--no-interactive-comments`) seals that reading into its receipt, so
    /// consumption re-analyzes the same way. A receipt that kept the default
    /// reading stores exactly the fields it stored before the reading existed.
    #[test]
    fn receipt_carries_the_comment_reading_to_consumption() {
        isolated_state(|_, session| {
            let command = "ls # list";
            let prepared = prepare(&allow_verdict(), &Policy::default(), command, session);
            let token = create_shell_execution_receipt_with_comment_reading(
                &prepared,
                ShellReceiptChannel::Zsh,
                true,
                false,
                false,
                Duration::from_secs(60),
            )
            .expect("create shell execution receipt");
            arm_allow(&token);
            let context = shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh)
                .expect("open receipt context");
            assert!(!context.interactive_comments());
            let stored = fs::read_to_string(receipt_path(&token)).expect("read receipt");
            assert!(
                stored.contains(r#""interactive_comments":false"#),
                "{stored}"
            );
            // The reading is sealed: a receipt rewritten to the default
            // reading no longer opens.
            replace_receipt_bytes(
                &token,
                stored
                    .replace(
                        r#""interactive_comments":false"#,
                        r#""interactive_comments":true"#,
                    )
                    .as_bytes(),
            );
            assert!(shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh).is_err());

            let default_token = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            arm_allow(&default_token);
            let context = shell_execution_receipt_context(&default_token, ShellReceiptChannel::Zsh)
                .expect("open default receipt context");
            assert!(context.interactive_comments());
            let stored = fs::read_to_string(receipt_path(&default_token)).expect("read receipt");
            assert!(!stored.contains("interactive_comments"), "{stored}");
        });
    }

    #[test]
    fn acknowledged_terminal_schema_preserves_outcome_but_never_authorizes_replay() {
        isolated_state(|_, session| {
            let command = "printf acknowledged";
            let token = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            commit_allow_receipt(&token, command, session);
            let original = lock_receipt(&token).unwrap().receipt;
            assert_eq!(original.schema_version, RECEIPT_SCHEMA_VERSION);
            acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            let acknowledged = lock_receipt(&token).unwrap().receipt;
            assert_eq!(
                acknowledged.schema_version,
                ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION
            );
            assert_ne!(
                acknowledged.immutable_seal_sha256,
                original.immutable_seal_sha256
            );
            let ReceiptState::Committed {
                observation,
                evidence_id,
                generation,
                finished_unix_ms,
            } = original.state
            else {
                panic!("not committed")
            };
            assert_eq!(
                acknowledged.state,
                ReceiptState::Acknowledged {
                    outcome: AcknowledgedReceiptOutcome::Committed {
                        observation,
                        evidence_id,
                        generation,
                        finished_unix_ms
                    },
                }
            );
            assert!(reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1)
            )
            .unwrap());
            assert!(shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh).is_err());
            assert!(
                arm_shell_execution_receipt(&token, ShellReceiptChannel::Zsh, None, false).is_err()
            );
            assert!(discard_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).is_err());
            assert!(consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                prepare(&allow_verdict(), &Policy::default(), command, session),
                Duration::from_secs(1)
            )
            .is_err());
            assert_eq!(strict_generation(session), 2);
            let _next = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            assert!(!receipt_path(&token).exists());
            assert!(!receipt_lock_path(&token).exists());
            assert!(acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).is_err());
            assert!(reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1)
            )
            .is_err());
            assert!(shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh).is_err());
            assert_eq!(strict_generation(session), 2);
        });
    }

    #[test]
    fn acknowledgement_rejects_wrong_context_token_and_unresolved_states() {
        isolated_state_with_guard(|_, session, environment| {
            let command = "printf ack-scoped";
            let token = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            assert!(acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).is_err());
            arm_allow(&token);
            assert!(acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).is_err());
            let mut prepared = prepare(&allow_verdict(), &Policy::default(), command, session);
            force_consuming(&token, &mut prepared);
            assert!(acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).is_err());
            {
                let mut locked = lock_receipt(&token).unwrap();
                locked.receipt.state = ReceiptState::Conflict {
                    observation: ShellReceiptChannel::Zsh.observation_tag().to_string(),
                    evidence_id: evidence_id(&locked.receipt),
                    generation: None,
                    finished_unix_ms: unix_time_ms().unwrap(),
                };
                locked.publish().unwrap();
            }
            assert!(acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).is_err());
            let discarded = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            discard_shell_execution_receipt(&discarded, ShellReceiptChannel::Zsh).unwrap();
            let bytes = fs::read(receipt_path(&discarded)).unwrap();
            assert!(
                acknowledge_shell_execution_receipt(&discarded, ShellReceiptChannel::Fish).is_err()
            );
            assert!(
                acknowledge_shell_execution_receipt(&"0".repeat(64), ShellReceiptChannel::Zsh)
                    .is_err()
            );
            assert!(
                acknowledge_shell_execution_receipt("invalid", ShellReceiptChannel::Zsh).is_err()
            );
            // The process resolver caches TIRITH_SESSION_ID. Bind an actual
            // authenticated fixture to another session rather than pretending
            // an environment mutation changes that already-resolved identity.
            assert_ne!(session, "ack-other-session");
            {
                let mut wrong_session = lock_receipt(&discarded).unwrap();
                wrong_session.receipt.session_id = "ack-other-session".into();
                wrong_session.publish().unwrap();
            }
            let wrong_session_bytes = fs::read(receipt_path(&discarded)).unwrap();
            assert!(
                acknowledge_shell_execution_receipt(&discarded, ShellReceiptChannel::Zsh)
                    .unwrap_err()
                    .contains("different shell session")
            );
            assert_eq!(
                fs::read(receipt_path(&discarded)).unwrap(),
                wrong_session_bytes
            );
            replace_receipt_bytes(&discarded, &bytes);
            let instance = std::env::var("_TIRITH_RECEIPT_INSTANCE").unwrap();
            environment.set_env("_TIRITH_RECEIPT_INSTANCE", OTHER_HOOK_INSTANCE);
            assert!(
                acknowledge_shell_execution_receipt(&discarded, ShellReceiptChannel::Zsh).is_err()
            );
            environment.set_env("_TIRITH_RECEIPT_INSTANCE", instance);
            assert_eq!(fs::read(receipt_path(&discarded)).unwrap(), bytes);
            {
                let mut wrong_cwd = lock_receipt(&discarded).unwrap();
                wrong_cwd.receipt.cwd_binding_sha256 = Some("0".repeat(64));
                wrong_cwd.publish().unwrap();
            }
            assert!(
                acknowledge_shell_execution_receipt(&discarded, ShellReceiptChannel::Zsh)
                    .unwrap_err()
                    .contains("different working directory")
            );
            replace_receipt_bytes(&discarded, &bytes);
            acknowledge_shell_execution_receipt(&discarded, ShellReceiptChannel::Zsh).unwrap();
            assert!(!reconcile_shell_execution_receipt(
                &discarded,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1)
            )
            .unwrap());
            discard_shell_execution_receipt(&discarded, ShellReceiptChannel::Zsh).unwrap();
            acknowledge_shell_execution_receipt(&discarded, ShellReceiptChannel::Zsh).unwrap();
        });
    }

    #[test]
    fn acknowledged_schema_requires_terminal_shape_private_bindings_and_both_seals() {
        isolated_state(|_, session| {
            let token = create(
                &allow_verdict(),
                &Policy::default(),
                "printf ack-schema",
                session,
                false,
            );
            let original = lock_receipt(&token).unwrap().receipt;
            let mut future_live = original.clone();
            future_live.schema_version = ACKNOWLEDGED_RECEIPT_SCHEMA_VERSION;
            refresh_receipt_seals(&mut future_live, &token).unwrap();
            assert!(validate_receipt(&future_live, &token).is_err());
            let mut unversioned_ack = original.clone();
            unversioned_ack.state = ReceiptState::Acknowledged {
                outcome: AcknowledgedReceiptOutcome::Discarded {
                    finished_unix_ms: unix_time_ms().unwrap(),
                },
            };
            refresh_receipt_seals(&mut unversioned_ack, &token).unwrap();
            assert!(validate_receipt(&unversioned_ack, &token).is_err());
            discard_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            let acknowledged = lock_receipt(&token).unwrap().receipt;
            let mut missing_binding = acknowledged.clone();
            missing_binding.cwd_binding_sha256 = None;
            refresh_receipt_seals(&mut missing_binding, &token).unwrap();
            assert!(validate_receipt(&missing_binding, &token).is_err());
            let mut missing_command = acknowledged.clone();
            missing_command.command_binding_sha256 = None;
            refresh_receipt_seals(&mut missing_command, &token).unwrap();
            assert!(validate_receipt(&missing_command, &token).is_err());
            let mut schema_tamper = acknowledged.clone();
            schema_tamper.schema_version = RECEIPT_SCHEMA_VERSION;
            assert!(validate_receipt(&schema_tamper, &token).is_err());
            let mut immutable_tamper = acknowledged.clone();
            immutable_tamper.immutable_seal_sha256 = original.immutable_seal_sha256;
            assert!(validate_receipt(&immutable_tamper, &token).is_err());
            let mut state_tamper = acknowledged;
            state_tamper.state = ReceiptState::Acknowledged {
                outcome: AcknowledgedReceiptOutcome::Discarded {
                    finished_unix_ms: 1,
                },
            };
            assert!(validate_receipt(&state_tamper, &token).is_err());
        });
    }

    fn mutate_test_receipt_ledger(session: &str, mutate: impl FnOnce(&mut ExecutionLedger)) {
        let state = crate::session_warnings::session_state_path(session).unwrap();
        let lock_path = crate::session_warnings::session_lock_path(session).unwrap();
        let lock = ReceiptLock(
            open_and_lock_secure(&lock_path, Instant::now() + Duration::from_secs(1)).unwrap(),
        );
        let (mut file, mut ledger, active_slot, path, identity) =
            open_or_initialize_strict_state(state.parent().unwrap(), session, None, None).unwrap();
        require_strict_anchor(&lock, &lock_path, &ledger).unwrap();
        mutate(&mut ledger);
        validate_execution_ledger(&ledger, session).unwrap();
        write_strict_state(
            &lock,
            &lock_path,
            &mut file,
            &path,
            identity,
            active_slot,
            &ledger,
            Flush::Order,
            PublishFailureInjection::default(),
        )
        .unwrap();
    }

    fn seed_test_receipt_ledger_pressure(session: &str) {
        mutate_test_receipt_ledger(session, |ledger| {
            let template = ledger.unresolved.front().unwrap().clone();
            while ledger.unresolved.len() < MAX_UNRESOLVED_EXECUTIONS {
                let mut record = template.clone();
                let (generation, sequence) = advance_ledger(ledger).unwrap();
                record.execution_id = format!("pressure-execution-{generation}");
                record.evidence_id = format!("pressure-evidence-{generation}");
                record.generation = generation;
                record.ledger_sequence = sequence;
                record.evidence_history = vec![EvidenceTransition {
                    evidence_id: record.evidence_id.clone(),
                    grade: record.evidence_grade,
                    observed_unix_ms: record.committed_unix_ms,
                    ledger_sequence: sequence,
                    generation,
                }];
                ledger.unresolved.push_back(record);
            }
        });
    }

    fn test_receipt_ledger(session: &str) -> ExecutionLedger {
        let state = crate::session_warnings::session_state_path(session).unwrap();
        let (file, ledger, _, _, _) =
            open_or_initialize_strict_state(state.parent().unwrap(), session, None, None).unwrap();
        drop(file);
        ledger
    }

    mod receipt_contracts {
        use super::*;

        const COMMAND: &str = "printf receipt-contract";
        const CHANNEL: ShellReceiptChannel = ShellReceiptChannel::Zsh;
        const TIMEOUT: Duration = Duration::from_secs(1);

        include!("shell_receipt_storage_tests.rs");

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Phase {
            Missing,
            Prepared,
            Armed,
            Pending,
            Durable,
            Conflict,
            Committed,
            Discarded,
            AckCommit,
            AckDiscard,
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Event {
            Prepare,
            Arm,
            Consume,
            Discard,
            Reconcile,
            Ack,
            // Fault prefixes only, not additional public operations.
            Interrupt,
            LoseReply,
            ReplayArmed,
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Reply {
            Accepted,
            Refused,
            Permit,
            Found,
            Absent,
        }

        use Event::*;
        use Phase::*;
        use Reply::*;

        // Specification for one clean, live Zsh receipt. Prepare always mints a
        // distinct token; track the original through sibling creation and GC.
        // Pending and Durable have the same journal but different ledger facts.
        fn expected(from: Phase, event: Event) -> (Reply, Phase) {
            match (from, event) {
                (Missing, Prepare) => (Accepted, Prepared),
                (AckCommit | AckDiscard, Prepare) => (Accepted, Missing),
                (_, Prepare) => (Accepted, from),
                (Prepared | Armed, Arm) => (Accepted, Armed),
                (Armed | Pending, Consume) => (Permit, Committed),
                (Durable, Consume) => (Refused, Committed),
                (Prepared | Armed | Discarded, Discard) => (Accepted, Discarded),
                (AckDiscard, Discard) => (Accepted, AckDiscard),
                (Prepared | Armed | Discarded | AckDiscard, Reconcile) => (Absent, from),
                (Pending, Reconcile) => (Absent, Discarded),
                (Durable, Reconcile) => (Found, Committed),
                (Committed | AckCommit, Reconcile) => (Found, from),
                (Committed | AckCommit, Ack) => (Accepted, AckCommit),
                (Discarded | AckDiscard, Ack) => (Accepted, AckDiscard),
                (Armed, Interrupt) => (Accepted, Pending),
                (Armed, LoseReply) => (Accepted, Durable),
                (Armed, ReplayArmed) => (Refused, Conflict),
                _ => (Refused, from),
            }
        }

        fn fresh(session: &str) -> PreparedExecution {
            prepare(&allow_verdict(), &Policy::default(), COMMAND, session)
        }

        // Stop at a real publication boundary, without returning permission
        // from consume. Process death itself is not simulated by the model.
        fn interrupt(token: &str, session: &str, durable: bool) {
            let mut draft = fresh(session);
            let proof = force_consuming(token, &mut draft);
            if durable {
                let gate =
                    ExecutionGate::acquire(draft.into_authorizable_draft().unwrap(), TIMEOUT)
                        .unwrap();
                assert_eq!(
                    gate.promote_shell_unresolved(proof).unwrap(),
                    PromotionOutcome::Committed { generation: 1 }
                );
            }
        }

        fn check_state(
            phase: Phase,
            token: &str,
            original: Option<&ShellReceipt>,
            ledger: &ExecutionLedger,
        ) -> Phase {
            let generation = match phase {
                Durable | Conflict | Committed => 1,
                AckCommit => 2, // clean retention changed, not the observation
                _ => 0,
            };
            check_state_at_generation(phase, token, original, ledger, generation)
        }

        fn check_state_at_generation(
            phase: Phase,
            token: &str,
            original: Option<&ShellReceipt>,
            ledger: &ExecutionLedger,
            generation: u64,
        ) -> Phase {
            assert!(
                ledger.confirmed.is_empty(),
                "shell observations are not proof"
            );
            if phase == Missing {
                assert!(!receipt_path(token).exists());
                assert!(!receipt_lock_path(token).exists());
                return Missing;
            }

            let original = original.unwrap();
            let receipt = lock_receipt(token).unwrap().receipt;
            assert_eq!(receipt.execution_id, original.execution_id);
            assert_eq!(receipt.session_id, ledger.session_id);
            assert_eq!(receipt.offline, original.offline);
            assert_eq!(receipt.interactive_comments, original.interactive_comments);
            assert_eq!(
                receipt.decision_binding_sha256,
                original.decision_binding_sha256
            );
            let proof = evidence_id(original);
            let actual = match receipt.state {
                ReceiptState::Prepared => Prepared,
                ReceiptState::Armed { .. } => Armed,
                ReceiptState::Consuming { evidence_id, .. } => {
                    assert_eq!(evidence_id, proof);
                    if ledger.unresolved.is_empty() {
                        Pending
                    } else {
                        Durable
                    }
                }
                ReceiptState::Conflict { evidence_id, .. } => {
                    assert_eq!(evidence_id, proof);
                    Conflict
                }
                ReceiptState::Committed {
                    evidence_id,
                    generation,
                    ..
                } => {
                    assert_eq!(evidence_id, proof);
                    assert_eq!(generation, 1);
                    Committed
                }
                ReceiptState::Discarded { .. } => Discarded,
                ReceiptState::Acknowledged { outcome } => match outcome {
                    AcknowledgedReceiptOutcome::Committed {
                        evidence_id,
                        generation,
                        ..
                    } => {
                        assert_eq!(evidence_id, proof);
                        assert_eq!(generation, 1);
                        AckCommit
                    }
                    AcknowledgedReceiptOutcome::Discarded { .. } => AckDiscard,
                },
            };
            assert_eq!(actual, phase);
            assert_eq!(ledger.generation, generation);
            assert_eq!(ledger.unresolved.len(), usize::from(generation != 0));
            if let Some(record) = ledger.unresolved.front() {
                assert_eq!(record.execution_id, original.execution_id);
                assert_eq!(record.evidence_id, proof);
                assert_eq!(record.command_sha256, original.command_sha256);
                assert_eq!(record.policy_basis_sha256, original.policy_basis_sha256);
                assert_eq!(record.generation, 1);
                assert_eq!(
                    record.evidence_grade,
                    ExecutionEvidenceGrade::ShellBoundaryUnresolved
                );
                assert_eq!(record.evidence_history.len(), 1);
                assert_eq!(record.evidence_history[0].evidence_id, proof);
                assert_eq!(record.evidence_history[0].grade, record.evidence_grade);
            }
            actual
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct NativeStep {
            reply: Reply,
            after: Phase,
            generation_delta: u64,
            observations_added: usize,
        }

        // Compose measured public transitions, not 9,330 filesystem runs.
        // This quotient assumes a live clock, one selected token, no faults
        // and no concurrent writers. Each Prepare issues a distinct identity;
        // siblings do not replace the selected token, even when sweeping it.
        fn check_live_receipt_words(steps: &[[Option<NativeStep>; 6]; 10]) {
            const EVENTS: [Event; 6] = [Prepare, Arm, Consume, Discard, Reconcile, Ack];
            let mut lengths = [0usize; 5];
            let mut replies = [0; 5];
            let mut replays = [0; 3];
            for (depth, count) in lengths.iter_mut().enumerate() {
                let mut buffer = [Prepare; 5];
                let word = &mut buffer[..=depth];
                for mut code in 0..EVENTS.len().pow(word.len() as u32) {
                    for event in word.iter_mut() {
                        *event = EVENTS[code % EVENTS.len()];
                        code /= EVENTS.len();
                    }
                    let mut phase = Missing;
                    let mut generation = 0;
                    let mut subject = None;
                    let mut granted_at = [None; 5];
                    for (at, &event) in word.iter().enumerate() {
                        let step = steps[phase as usize][event as usize].unwrap();
                        assert_eq!((step.reply, step.after), expected(phase, event), "{word:?}");

                        // Independent history oracle: an arm since issuance,
                        // no discard and no earlier grant for that issuance.
                        if event == Prepare && phase == Missing {
                            subject = Some(at);
                        }
                        let eligible = subject.is_some_and(|issued| {
                            let prior = &word[issued..at];
                            event == Consume
                                && prior.contains(&Arm)
                                && !prior.contains(&Discard)
                                && granted_at[issued].is_none()
                        });
                        assert_eq!(step.reply == Permit, eligible, "{word:?}");
                        assert_eq!(step.observations_added, usize::from(eligible), "{word:?}");
                        if eligible {
                            granted_at[subject.unwrap()] = Some(at);
                        }
                        // A first ACK can retire a clean observation once;
                        // neither later ACKs nor registry GC add evidence.
                        generation += step.generation_delta;
                        let expected_generation = granted_at
                            .iter()
                            .flatten()
                            .map(|&grant| 1 + u64::from(word[grant..=at].contains(&Ack)))
                            .sum::<u64>();
                        assert_eq!(generation, expected_generation, "{word:?}");
                        if at == depth {
                            replies[step.reply as usize] += 1;
                            if event == Consume && step.reply == Refused {
                                match phase {
                                    Committed => replays[0] += 1,
                                    AckCommit => replays[1] += 1,
                                    Discarded | AckDiscard => replays[2] += 1,
                                    _ => {}
                                }
                            }
                        }
                        phase = step.after;
                    }
                    *count += 1;
                }
            }
            assert_eq!(lengths, [6, 36, 216, 1_296, 7_776]);
            let words = lengths.iter().sum::<usize>();
            assert_eq!(words, 9_330);
            // Last event of each nonempty word, in Reply order.
            assert_eq!(replies, [3_081, 5_349, 127, 20, 753]);
            assert_eq!(replays, [19, 1, 186]);
            let [accepted, refused, permits, found, absent] = replies;
            let [committed, acknowledged, discarded] = replays;
            println!(
                "TIRITH_MATRIX live_receipt_words {words} {accepted} {refused} {permits} \
                 {found} {absent} {committed} {acknowledged} {discarded}"
            );
        }

        #[test]
        fn bounded_receipt_transition_cover() {
            // Exhaustive over 10 phases x 6 public events, NOT all words of
            // length 12. Eleven short replays share prefixes; five injected
            // checkpoints are excluded from the 60 public pair witnesses.
            // Interaction, expiry, contention and foreign contexts are separate.
            let traces: &[&[Event]] = &[
                &[Arm, Consume, Discard, Reconcile, Ack, Prepare],
                &[
                    Prepare, Prepare, Consume, Reconcile, Ack, Discard, Prepare, Arm, Consume,
                    Discard, Reconcile, Ack,
                ],
                &[
                    Prepare, Arm, Prepare, Arm, Reconcile, Ack, Discard, Ack, Consume,
                ],
                &[
                    Prepare, Discard, Ack, Arm, Consume, Discard, Reconcile, Ack, Prepare, Consume,
                ],
                &[
                    Prepare, Arm, Consume, Prepare, Arm, Consume, Discard, Reconcile, Ack, Consume,
                ],
                &[
                    Prepare, Arm, Consume, Ack, Arm, Consume, Discard, Reconcile, Ack, Prepare,
                    Consume,
                ],
                &[
                    Prepare, Arm, Interrupt, Prepare, Arm, Discard, Ack, Consume, Ack, Consume,
                ],
                &[Prepare, Arm, Interrupt, Reconcile, Ack, Consume],
                &[
                    Prepare, Arm, LoseReply, Prepare, Arm, Discard, Ack, Reconcile, Reconcile,
                    Consume, Ack, Consume,
                ],
                &[Prepare, Arm, LoseReply, Consume, Reconcile, Ack, Consume],
                &[
                    Prepare,
                    Arm,
                    ReplayArmed,
                    Prepare,
                    Arm,
                    Consume,
                    Discard,
                    Reconcile,
                    Ack,
                ],
            ];
            let mut seen = [[None; 6]; 10];
            let mut witnesses = [0; 5];
            let mut steps = 0;
            for trace in traces {
                assert!(trace.len() <= 12);
                isolated_state(|_, session| {
                    let preflight = fresh(session);
                    let mut ledger = test_receipt_ledger(session);
                    assert_eq!(ledger.generation, 0);
                    assert!(ledger.unresolved.is_empty() && ledger.confirmed.is_empty());
                    let mut token = OTHER_HOOK_INSTANCE.to_owned(); // valid shape, no receipt
                    let mut original = None;
                    let mut phase = Missing;
                    let mut permits = 0;
                    for &event in *trace {
                        let (reply, next) = expected(phase, event);
                        if event == Consume {
                            assert_eq!(
                                shell_execution_receipt_context(&token, CHANNEL).is_ok(),
                                matches!(phase, Armed | Pending | Durable)
                            );
                        }
                        let result = match event {
                            Prepare => {
                                let new = create_shell_execution_receipt(
                                    &preflight,
                                    CHANNEL,
                                    true,
                                    false,
                                    Duration::from_secs(60),
                                )
                                .unwrap();
                                let minted = lock_receipt(&new).unwrap().receipt;
                                assert_eq!(minted.state, ReceiptState::Prepared);
                                if phase == Missing {
                                    token = new;
                                    original = Some(minted);
                                } else {
                                    let first = original.as_ref().unwrap();
                                    assert!(new != token);
                                    assert_ne!(minted.execution_id, first.execution_id);
                                    assert_ne!(evidence_id(&minted), evidence_id(first));
                                }
                                Ok(Accepted)
                            }
                            Arm => arm_shell_execution_receipt(&token, CHANNEL, None, false)
                                .map(|()| Accepted),
                            Consume | ReplayArmed => {
                                if event == ReplayArmed {
                                    let armed = lock_receipt(&token).unwrap().receipt.state;
                                    interrupt(&token, session, true);
                                    let mut locked = lock_receipt(&token).unwrap();
                                    locked.receipt.state = armed;
                                    locked.publish().unwrap();
                                }
                                consume_shell_execution_receipt(
                                    &token,
                                    CHANNEL,
                                    COMMAND,
                                    fresh(session),
                                    TIMEOUT,
                                )
                                .map(|outcome| {
                                    assert_eq!(
                                        outcome,
                                        PromotionOutcome::Committed { generation: 1 }
                                    );
                                    Permit
                                })
                            }
                            Discard => {
                                discard_shell_execution_receipt(&token, CHANNEL).map(|()| Accepted)
                            }
                            Reconcile => {
                                reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT)
                                    .map(|found| if found { Found } else { Absent })
                            }
                            Ack => acknowledge_shell_execution_receipt(&token, CHANNEL)
                                .map(|()| Accepted),
                            Interrupt | LoseReply => {
                                interrupt(&token, session, event == LoseReply);
                                Ok(Accepted)
                            }
                        };
                        let actual = result.as_ref().copied().unwrap_or(Refused);
                        assert_eq!(
                            actual, reply,
                            "{trace:?}: {phase:?} + {event:?}: {result:?}"
                        );
                        permits += usize::from(actual == Permit);
                        assert!(permits <= 1, "{trace:?} authorized twice");
                        let after = test_receipt_ledger(session);
                        assert_eq!(after.instance_id, ledger.instance_id);
                        let generation_delta = after.generation - ledger.generation;
                        let observations_added = after.unresolved.len() - ledger.unresolved.len();
                        if (phase, event) == (Committed, Ack) {
                            let retained = after.unresolved[0].retention_until_unix_ms;
                            assert!(retained < ledger.unresolved[0].retention_until_unix_ms);
                            ledger.unresolved[0].retention_until_unix_ms = retained;
                            ledger.generation += 1;
                            ledger.next_sequence += 1;
                        }
                        if reply != Permit && !matches!(event, LoseReply | ReplayArmed) {
                            assert_eq!(after, ledger, "{phase:?} + {event:?} changed history");
                        }
                        let observed = check_state(next, &token, original.as_ref(), &after);
                        ledger = after;
                        if !matches!(event, Interrupt | LoseReply | ReplayArmed) {
                            let hit = &mut seen[phase as usize][event as usize];
                            let step = NativeStep {
                                reply: actual,
                                after: observed,
                                generation_delta,
                                observations_added,
                            };
                            if let Some(previous) = hit.replace(step) {
                                assert_eq!(previous, step, "{trace:?}: {phase:?} + {event:?}");
                            } else {
                                witnesses[actual as usize] += 1;
                            }
                        }
                        phase = observed;
                        steps += 1;
                    }
                });
            }
            assert_eq!((traces.len(), steps), (11, 102));
            assert!(seen.iter().flatten().all(Option::is_some));
            // Accepted / Refused / Permit / Found / Absent, unique pairs only.
            assert_eq!(witnesses, [20, 30, 2, 3, 5]);
            check_live_receipt_words(&seen);
        }

        #[test]
        fn missing_ledger_is_not_a_missing_transition() {
            for durable in [false, true] {
                isolated_state(|_, session| {
                    let token = create(
                        &allow_verdict(),
                        &Policy::default(),
                        COMMAND,
                        session,
                        false,
                    );
                    arm_allow(&token);
                    interrupt(&token, session, durable);
                    let prior = test_receipt_ledger(session);
                    let retry = fresh(session);
                    let journal = fs::read(receipt_path(&token)).unwrap();
                    let state = crate::session_warnings::session_state_path(session).unwrap();
                    let path = strict_state_path(state.parent().unwrap(), session);
                    let saved = path.with_extension("unavailable");
                    fs::rename(&path, &saved).unwrap();
                    assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).is_err());
                    assert!(consume_shell_execution_receipt(
                        &token, CHANNEL, COMMAND, retry, TIMEOUT
                    )
                    .is_err());
                    assert!(!path.exists());
                    assert_eq!(fs::read(receipt_path(&token)).unwrap(), journal);

                    fs::rename(saved, path).unwrap();
                    assert_eq!(
                        reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap(),
                        durable
                    );
                    assert_eq!(test_receipt_ledger(session), prior);
                    acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
                    assert!(consume_shell_execution_receipt(
                        &token,
                        CHANNEL,
                        COMMAND,
                        fresh(session),
                        TIMEOUT
                    )
                    .is_err());
                    assert_eq!(strict_generation(session), if durable { 2 } else { 0 });
                });
            }
        }

        #[test]
        fn consuming_recovery_rejects_a_different_durable_observation() {
            isolated_state(|_, session| {
                let token = create(
                    &allow_verdict(),
                    &Policy::default(),
                    COMMAND,
                    session,
                    false,
                );
                arm_allow(&token);
                let mut draft = fresh(session);
                force_consuming(&token, &mut draft);
                let gate =
                    ExecutionGate::acquire(draft.into_authorizable_draft().unwrap(), TIMEOUT)
                        .unwrap();
                // A real publication for the very same draft is not sufficient
                // when the observation differs from the authenticated journal.
                gate.promote_shell_unresolved("unrelated-observation")
                    .unwrap();
                let ledger = test_receipt_ledger(session);
                let journal = fs::read(receipt_path(&token)).unwrap();
                let retry = fresh(session);
                for error in [
                    reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap_err(),
                    consume_shell_execution_receipt(&token, CHANNEL, COMMAND, retry, TIMEOUT)
                        .unwrap_err(),
                ] {
                    assert!(error.contains("different durable evidence"), "{error}");
                }
                assert!(acknowledge_shell_execution_receipt(&token, CHANNEL).is_err());
                assert_eq!(fs::read(receipt_path(&token)).unwrap(), journal);
                assert_eq!(test_receipt_ledger(session), ledger);
            });
        }

        #[test]
        fn policy_drift_and_expiry_refuse_consumption_but_allow_cleanup() {
            isolated_state(|_, session| {
                let policy = Policy::default();
                let token = create(&allow_verdict(), &policy, COMMAND, session, false);
                arm_allow(&token);
                let mut changed = policy;
                changed.blocklist.push("receipt.example.invalid".into());
                let fresh_policy = prepare(&allow_verdict(), &changed, COMMAND, session);
                assert!(consume_shell_execution_receipt(
                    &token,
                    CHANNEL,
                    COMMAND,
                    fresh_policy,
                    TIMEOUT
                )
                .unwrap_err()
                .contains("decision changed"));
                let mut locked = lock_receipt(&token).unwrap();
                assert!(matches!(locked.receipt.state, ReceiptState::Armed { .. }));
                let expiry = unix_time_ms().unwrap();
                locked.receipt.created_unix_ms = expiry - 60_000;
                locked.receipt.expires_unix_ms = expiry;
                locked.publish().unwrap();
                for (now, eligible) in [(expiry - 1, false), (expiry, true), (expiry + 1, true)] {
                    assert_eq!(
                        receipt_is_cleanup_eligible(&locked.receipt, now, 0),
                        eligible
                    );
                }
                drop(locked);
                assert!(consume_shell_execution_receipt(
                    &token,
                    CHANNEL,
                    COMMAND,
                    fresh(session),
                    TIMEOUT
                )
                .unwrap_err()
                .contains("expired"));
                assert!(arm_shell_execution_receipt(&token, CHANNEL, None, false).is_err());
                discard_shell_execution_receipt(&token, CHANNEL).unwrap();
                acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
                assert!(!reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
                assert_eq!(strict_generation(session), 0);
            });
        }

        #[test]
        fn two_consumers_and_cleanup_preserve_one_live_observation() {
            isolated_state(|_, session| {
                let make = || {
                    create(
                        &allow_verdict(),
                        &Policy::default(),
                        COMMAND,
                        session,
                        false,
                    )
                };
                let old = make();
                let live = make();
                arm_allow(&live);
                discard_shell_execution_receipt(&old, CHANNEL).unwrap();
                acknowledge_shell_execution_receipt(&old, CHANNEL).unwrap();
                let original = lock_receipt(&live).unwrap().receipt;
                let start = std::sync::Barrier::new(3);
                let sibling = fresh(session);
                let (left, right, new) = std::thread::scope(|scope| {
                    let consume = |prepared| {
                        start.wait();
                        consume_shell_execution_receipt(&live, CHANNEL, COMMAND, prepared, TIMEOUT)
                    };
                    let a = fresh(session);
                    let b = fresh(session);
                    let left = scope.spawn(move || consume(a));
                    let right = scope.spawn(move || consume(b));
                    start.wait();
                    // Creation does the normal registry sweep under its real lock.
                    let new = create_shell_execution_receipt(
                        &sibling,
                        CHANNEL,
                        true,
                        false,
                        Duration::from_secs(60),
                    )
                    .unwrap();
                    (left.join().unwrap(), right.join().unwrap(), new)
                });
                assert!(matches!(
                    (left, right),
                    (Ok(PromotionOutcome::Committed { generation: 1 }), Err(error))
                        | (Err(error), Ok(PromotionOutcome::Committed { generation: 1 }))
                        if error.contains("already consumed")
                ));
                assert!(!receipt_path(&old).exists());
                assert_eq!(
                    lock_receipt(&new).unwrap().receipt.state,
                    ReceiptState::Prepared
                );
                check_state(
                    Committed,
                    &live,
                    Some(&original),
                    &test_receipt_ledger(session),
                );
                assert!(reconcile_shell_execution_receipt(&live, CHANNEL, TIMEOUT).unwrap());
                commit_allow_receipt(&new, COMMAND, session);
                let ledger = test_receipt_ledger(session);
                assert_eq!(ledger.generation, 2);
                assert!(ledger.confirmed.is_empty());
                assert_eq!(ledger.unresolved.len(), 2);
                assert_ne!(
                    ledger.unresolved[0].evidence_id,
                    ledger.unresolved[1].evidence_id
                );
                // Two independent grants need six events, outside the word
                // bound. Neither receipt regains permission from the other.
                for (index, token) in [&live, &new].into_iter().enumerate() {
                    let receipt = lock_receipt(token).unwrap().receipt;
                    let record = &ledger.unresolved[index];
                    assert_eq!(record.generation, index as u64 + 1);
                    assert!(record.execution_id == receipt.execution_id);
                    assert!(record.evidence_id == evidence_id(&receipt));
                    assert!(consume(token, session).is_err_and(|e| e.contains("already consumed")));
                    assert!(test_receipt_ledger(session) == ledger);
                }
            });
        }
    }

    #[test]
    fn acknowledged_clean_record_keeps_observation_until_pressure_but_ends_retention() {
        isolated_state(|_, session| {
            let command = "printf ack-recent-observation";
            let token = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            commit_allow_receipt(&token, command, session);
            let before = test_receipt_ledger(session);
            acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            let after = test_receipt_ledger(session);
            assert_eq!(after.unresolved.len(), 1);
            assert!(after.confirmed.is_empty());
            assert_eq!(after.generation, before.generation + 1);
            let original = &before.unresolved[0];
            let actual = &after.unresolved[0];
            assert!(actual.retention_until_unix_ms >= actual.committed_unix_ms);
            assert!(actual.retention_until_unix_ms < unix_time_ms().unwrap());
            assert!(actual.retention_until_unix_ms < original.retention_until_unix_ms);
            let mut expected = original.clone();
            expected.retention_until_unix_ms = actual.retention_until_unix_ms;
            assert_eq!(
                *actual, expected,
                "only the clean retention deadline changes"
            );
            acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            assert_eq!(test_receipt_ledger(session), after);
        });
    }

    #[test]
    fn acknowledged_retention_uses_real_clock_boundary_without_extending_or_fabricating_time() {
        assert_eq!(
            acknowledged_clean_retention_end(200, 100, 120, 120).unwrap(),
            120
        );
        assert_eq!(
            acknowledged_clean_retention_end(120, 100, 120, 150).unwrap(),
            120
        );
        assert_eq!(
            acknowledged_clean_retention_end(120, 100, 120, 110).unwrap(),
            120
        );
        assert!(acknowledged_clean_retention_end(200, 100, 120, 99).is_err());
        let mut times = [120, 121].into_iter();
        wait_for_acknowledged_retention_end(120, Instant::now() + Duration::from_secs(1), || {
            Ok(times.next().unwrap())
        })
        .unwrap();
        assert!(wait_for_acknowledged_retention_end(
            120,
            Instant::now() + Duration::from_millis(3),
            || Ok(120)
        )
        .is_err());
        assert!(wait_for_acknowledged_retention_end(
            120,
            Instant::now() + Duration::from_millis(3),
            || Ok(119)
        )
        .is_err());
    }

    #[test]
    fn acknowledged_retirement_crash_before_receipt_publish_preserves_known_answer() {
        isolated_state(|_, session| {
            let command = "printf ack-retirement-crash";
            let token = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            commit_allow_receipt(&token, command, session);
            seed_test_receipt_ledger_pressure(session);
            let pressure_generation = strict_generation(session);
            let mut duplicate = prepare(&allow_verdict(), &Policy::default(), command, session);
            let locked = lock_receipt(&token).unwrap();
            duplicate
                .draft
                .replace_execution_id(locked.receipt.execution_id.clone())
                .unwrap();
            let ReceiptState::Committed {
                observation,
                evidence_id,
                generation,
                finished_unix_ms,
            } = &locked.receipt.state
            else {
                panic!("not committed")
            };
            let outcome = AcknowledgedReceiptOutcome::Committed {
                observation: observation.clone(),
                evidence_id: evidence_id.clone(),
                generation: *generation,
                finished_unix_ms: *finished_unix_ms,
            };
            let bytes = fs::read(receipt_path(&token)).unwrap();
            expire_acknowledged_clean_shell_transition(&locked.receipt, &outcome).unwrap();
            drop(locked); // Simulate losing the process before receipt ACK publication.
            assert_eq!(fs::read(receipt_path(&token)).unwrap(), bytes);
            assert_eq!(strict_generation(session), pressure_generation + 1);
            let ledger = test_receipt_ledger(session);
            assert_eq!(ledger.unresolved.len(), MAX_UNRESOLVED_EXECUTIONS);
            let observed = ledger
                .unresolved
                .iter()
                .find(|record| record.execution_id == duplicate.draft.execution_id)
                .unwrap();
            assert!(observed.retention_until_unix_ms < unix_time_ms().unwrap());
            assert!(
                ExecutionGate::acquire(duplicate.draft, Duration::from_secs(1))
                    .unwrap_err()
                    .contains("stale")
            );
            assert!(reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1)
            )
            .unwrap());
            assert!(consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                prepare(&allow_verdict(), &Policy::default(), command, session),
                Duration::from_secs(1)
            )
            .is_err());
            acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            assert_eq!(
                strict_generation(session),
                pressure_generation + 1,
                "repeated cleanup does not fabricate another execution or mutation"
            );
            assert!(test_receipt_ledger(session).confirmed.is_empty());
        });
    }

    #[test]
    fn acknowledged_retirement_preserves_security_history_later_evidence_and_mismatches() {
        for case in [
            "warning",
            "escalation",
            "typed_event",
            "later_transition",
            "binding_mismatch",
        ] {
            isolated_state(|_, session| {
                let command = "printf ack-retained-history";
                let token = create(
                    &allow_verdict(),
                    &Policy::default(),
                    command,
                    session,
                    false,
                );
                commit_allow_receipt(&token, command, session);
                seed_test_receipt_ledger_pressure(session);
                mutate_test_receipt_ledger(session, |ledger| {
                    let mut record = ledger.unresolved.pop_front().unwrap();
                    let timestamp = crate::utc::rfc3339(jiff::Timestamp::now());
                    match case {
                        "warning" => {
                            record
                                .warning_events
                                .push(crate::session_warnings::WarningEvent {
                                    timestamp,
                                    rule_id: "non_ascii_hostname".into(),
                                    severity: "medium".into(),
                                    title: "retained warning".into(),
                                    command_redacted: "printf fixture".into(),
                                    domains: vec![],
                                })
                        }
                        "escalation" => record.escalation_events.push(
                            crate::session_warnings::EscalationEvent {
                                timestamp,
                                rule_id: "non_ascii_hostname".into(),
                                domain: None,
                            },
                        ),
                        "typed_event" => {
                            record.events.push(crate::event_buffer::TypedEvent {
                                event_id: "retained-event".into(),
                                sequence: ledger.next_event_sequence,
                                provenance: crate::event_buffer::EventProvenance::Unresolved,
                                timestamp,
                                kind: crate::event_buffer::EventKind::ProcessExec,
                                rule_id: "retained-rule".into(),
                                metadata: Default::default(),
                            });
                            ledger.next_event_sequence += 1;
                        }
                        "later_transition" => {
                            let (generation, sequence) = advance_ledger(ledger).unwrap();
                            record.evidence_id = "later-kernel-proof".into();
                            record.evidence_grade = ExecutionEvidenceGrade::KernelExecStop;
                            record.generation = generation;
                            record.ledger_sequence = sequence;
                            record.evidence_history.push(EvidenceTransition {
                                evidence_id: record.evidence_id.clone(),
                                grade: record.evidence_grade,
                                observed_unix_ms: unix_time_ms().unwrap(),
                                ledger_sequence: sequence,
                                generation,
                            });
                        }
                        "binding_mismatch" => record.command_sha256 = "0".repeat(64),
                        _ => unreachable!(),
                    }
                    if record.evidence_grade.is_confirmed() {
                        ledger.confirmed.push_back(record);
                    } else {
                        ledger.unresolved.push_front(record);
                    }
                });
                let before = test_receipt_ledger(session);
                let result = acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh);
                if case == "binding_mismatch" {
                    assert!(result.is_err());
                } else {
                    result.unwrap();
                }
                assert_eq!(
                    test_receipt_ledger(session),
                    before,
                    "{case} must not be retired or promoted"
                );
                assert!(reconcile_shell_execution_receipt(
                    &token,
                    ShellReceiptChannel::Zsh,
                    Duration::from_secs(1)
                )
                .unwrap());
                if case == "warning" {
                    let next = create(
                        &allow_verdict(),
                        &Policy::default(),
                        command,
                        session,
                        false,
                    );
                    arm_allow(&next);
                    let error = consume_shell_execution_receipt(
                        &next,
                        ShellReceiptChannel::Zsh,
                        command,
                        prepare(&allow_verdict(), &Policy::default(), command, session),
                        Duration::from_secs(1),
                    )
                    .unwrap_err();
                    assert!(error.contains("full of live security-bearing correlation evidence"));
                    assert_eq!(
                        test_receipt_ledger(session),
                        before,
                        "ACK cannot evict unrelated records to make room"
                    );
                }
            });
        }
    }

    #[test]
    fn acknowledged_all_allow_burst_exceeds_receipt_capacity_without_cap_growth() {
        isolated_state(|_, session| {
            let command = "printf allow-capacity";
            for _ in 0..(MAX_RECEIPTS + 8) {
                let token = create(
                    &allow_verdict(),
                    &Policy::default(),
                    command,
                    session,
                    false,
                );
                commit_allow_receipt(&token, command, session);
                acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            }
            let commits = MAX_RECEIPTS + 8;
            assert_eq!(
                strict_generation(session),
                2 * commits as u64,
                "one commit and one explicit clean-ACK retention mutation per command"
            );
            let (file, ledger, _, _, _) = open_or_initialize_strict_state(
                crate::session_warnings::session_state_path(session)
                    .unwrap()
                    .parent()
                    .unwrap(),
                session,
                None,
                None,
            )
            .unwrap();
            drop(file);
            assert!(ledger.confirmed.is_empty());
            assert_eq!(ledger.unresolved.len(), commits % MAX_UNRESOLVED_EXECUTIONS);
            assert!(ledger
                .unresolved
                .iter()
                .all(|record| record.evidence_grade
                    == ExecutionEvidenceGrade::ShellBoundaryUnresolved));
            let count = fs::read_dir(receipt_directory().unwrap())
                .unwrap()
                .filter(|entry| {
                    entry
                        .as_ref()
                        .unwrap()
                        .path()
                        .extension()
                        .is_some_and(|ext| ext == "json")
                })
                .count();
            assert_eq!(
                count, 1,
                "acknowledged tombstones must not consume the live capacity"
            );
        });
    }

    #[test]
    fn acknowledged_clean_history_cannot_strand_a_warning_at_capacity() {
        isolated_state(|_, session| {
            let policy = Policy::default();
            let command = "printf acknowledged-clean-before-warning";
            for _ in 0..(MAX_UNRESOLVED_EXECUTIONS - 1) {
                let token = create(&allow_verdict(), &policy, command, session, false);
                commit_allow_receipt(&token, command, session);
                acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            }
            assert_eq!(
                test_receipt_ledger(session).unresolved.len(),
                MAX_UNRESOLVED_EXECUTIONS - 1
            );
            let warning_command = "printf acknowledged-warning";
            let warning = warning_verdict(false, None);
            let prepared = prepare(&warning, &policy, warning_command, session);
            let warn_ack = prepared.requires_warn_ack();
            let token = create_shell_execution_receipt(
                &prepared,
                ShellReceiptChannel::Zsh,
                true,
                false,
                Duration::from_secs(60),
            )
            .unwrap();
            arm_shell_execution_receipt(&token, ShellReceiptChannel::Zsh, None, warn_ack).unwrap();
            consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                warning_command,
                prepare(&warning, &policy, warning_command, session),
                Duration::from_secs(1),
            )
            .unwrap();
            let execution_id = lock_receipt(&token).unwrap().receipt.execution_id;
            let full = test_receipt_ledger(session);
            assert_eq!(full.unresolved.len(), MAX_UNRESOLVED_EXECUTIONS);
            let retained_warning = full
                .unresolved
                .iter()
                .find(|record| record.execution_id == execution_id)
                .unwrap()
                .clone();
            assert!(!retained_warning.warning_events.is_empty());
            acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            assert_eq!(
                test_receipt_ledger(session),
                full,
                "ACK does not shorten security history"
            );
            let next = create(&allow_verdict(), &policy, command, session, false);
            commit_allow_receipt(&next, command, session);
            acknowledge_shell_execution_receipt(&next, ShellReceiptChannel::Zsh).unwrap();
            let after = test_receipt_ledger(session);
            assert_eq!(
                after.unresolved.len(),
                2,
                "ordinary pressure GC reclaims only previously acknowledged clean records"
            );
            assert!(after.confirmed.is_empty());
            assert_eq!(
                after
                    .unresolved
                    .iter()
                    .find(|record| record.execution_id == execution_id)
                    .unwrap(),
                &retained_warning
            );
        });
    }

    #[test]
    fn acknowledged_mixed_burst_preserves_unacknowledged_lost_responses() {
        isolated_state(|_, session| {
            let command = "printf mixed-capacity";
            let lost_commit = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            commit_allow_receipt(&lost_commit, command, session);
            let lost_discard = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            discard_shell_execution_receipt(&lost_discard, ShellReceiptChannel::Zsh).unwrap();
            let consuming = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            arm_allow(&consuming);
            let mut prepared = prepare(&allow_verdict(), &Policy::default(), command, session);
            force_consuming(&consuming, &mut prepared);
            let untouched_prepared = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            let untouched_armed = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            arm_allow(&untouched_armed);
            let preserved = [
                &lost_commit,
                &lost_discard,
                &consuming,
                &untouched_prepared,
                &untouched_armed,
            ];
            for token in preserved {
                let mut locked = lock_receipt(token).unwrap();
                locked.receipt.expires_unix_ms = locked.receipt.created_unix_ms
                    + u64::try_from(MAX_RECEIPT_TTL.as_millis()).unwrap();
                locked.publish().unwrap();
            }
            let before = preserved.map(|token| fs::read(receipt_path(token)).unwrap());
            for index in 0..(MAX_RECEIPTS + 8) {
                let token = create(
                    &allow_verdict(),
                    &Policy::default(),
                    command,
                    session,
                    false,
                );
                if index % 2 == 0 {
                    commit_allow_receipt(&token, command, session);
                } else {
                    discard_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
                }
                acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            }
            for (token, bytes) in preserved.into_iter().zip(before) {
                assert_eq!(fs::read(receipt_path(token)).unwrap(), bytes);
            }
            assert!(reconcile_shell_execution_receipt(
                &lost_commit,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1)
            )
            .unwrap());
            assert!(!reconcile_shell_execution_receipt(
                &lost_discard,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1)
            )
            .unwrap());
            discard_shell_execution_receipt(&lost_discard, ShellReceiptChannel::Zsh).unwrap();
            assert!(!reconcile_shell_execution_receipt(
                &consuming,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1)
            )
            .unwrap());
        });
    }

    #[test]
    fn receipt_lock_owner_releases_before_duplicate_descriptor_closes() {
        isolated_state(|_, session_id| {
            let token = create(
                &allow_verdict(),
                &Policy::default(),
                "echo fixture",
                session_id,
                false,
            );
            let path = receipt_lock_path(&token);
            let first = lock_receipt(&token).unwrap();
            let retained = first.lock_file.try_clone().unwrap();
            assert!(open_receipt_lock(&path, Duration::ZERO, false).is_err());
            drop(first);
            let next = open_receipt_lock(&path, Duration::ZERO, false)
                .expect("receipt lock release does not wait for duplicate descriptors");
            assert!(open_receipt_lock(&path, Duration::ZERO, false).is_err());
            drop(retained);
            assert!(open_receipt_lock(&path, Duration::ZERO, false).is_err());
            drop(next);
            assert!(lock_receipt(&token).is_ok());
            assert!(
                receipt_path(&token).is_file(),
                "lock release preserves receipt history"
            );
        });
    }

    #[test]
    fn receipt_registry_lock_owner_releases_before_duplicate_descriptor_closes() {
        isolated_unregistered_state(|_, _| {
            let directory = receipt_directory().unwrap();
            let first = open_receipt_registry_lock(&directory).unwrap();
            let retained = first.try_clone().unwrap();
            let path = receipt_registry_lock_path(&directory);
            assert!(open_receipt_lock(&path, Duration::ZERO, false).is_err());
            drop(first);
            let next = open_receipt_registry_lock(&directory)
                .expect("registry lock release does not wait for duplicate descriptors");
            assert!(open_receipt_lock(&path, Duration::ZERO, false).is_err());
            drop(retained);
            assert!(open_receipt_lock(&path, Duration::ZERO, false).is_err());
            drop(next);
            assert!(open_receipt_registry_lock(&directory).is_ok());
        });
    }

    #[test]
    fn allow_receipt_consumes_once_and_durable_json_excludes_bearer_and_raw_command() {
        isolated_state(|_, session_id| {
            let command = "curl -H 'Authorization: Bearer sk-proj-receipt-secret-never-persist' https://example.invalid/really-long-private-command";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let raw_command_sha256 = sha256_hex(command.as_bytes());
            let token = create(&verdict, &policy, command, session_id, false);
            let durable = fs::read_to_string(receipt_path(&token)).expect("read receipt JSON");
            assert!(
                !durable.contains(command),
                "raw command reached durable receipt"
            );
            assert!(
                !durable.contains(&token),
                "bearer token reached durable receipt"
            );
            assert!(
                !durable.contains("sk-proj-receipt"),
                "a stable secret prefix reached durable receipt: {durable}"
            );
            assert!(
                !durable.contains(&raw_command_sha256),
                "the raw-command digest remained an offline oracle: {durable}"
            );

            arm_allow(&token);
            let fresh = prepare(&verdict, &policy, command, session_id);
            let outcome = consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                fresh,
                Duration::from_secs(1),
            )
            .expect("consume allow receipt");
            assert!(matches!(outcome, PromotionOutcome::Committed { .. }));

            let replay = prepare(&verdict, &policy, command, session_id);
            let error = consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                replay,
                Duration::from_secs(1),
            )
            .expect_err("committed receipt must not replay");
            assert!(
                error.contains("already consumed"),
                "unexpected error: {error}"
            );
        });
    }

    #[test]
    fn protocol_v3_registration_is_one_time_per_process_and_bound_to_family_session_and_secret() {
        isolated_state(|_, session_id| {
            let secret =
                std::env::var("_TIRITH_RECEIPT_INSTANCE").expect("registered test capability");
            let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
                .expect("registered test shell PID")
                .parse::<u32>()
                .expect("numeric test shell PID");
            validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id)
                .expect("validate the registered capability");

            let durable = fs::read_to_string(active_capability_path())
                .expect("read durable shell capability");
            assert!(
                !durable.contains(&secret),
                "capability bearer reached durable storage"
            );
            let durable_anchor = fs::read_to_string(active_capability_paths().1)
                .expect("read durable shell capability anchor");
            assert!(
                !durable_anchor.contains(&secret),
                "capability bearer reached durable anchor storage"
            );
            let duplicate =
                register_shell_hook_instance(shell_pid, ShellHookFamily::Zsh, session_id)
                    .expect_err("a live shell identity must not register twice");
            assert!(
                duplicate.contains("already has"),
                "unexpected duplicate error: {duplicate}"
            );
            let second_family =
                register_shell_hook_instance(shell_pid, ShellHookFamily::Fish, session_id)
                    .expect_err("a live process must not register a second shell family");
            assert!(
                second_family.contains("already has"),
                "unexpected second-family error: {second_family}"
            );

            let wrong_secret = validate_shell_hook_instance(
                OTHER_HOOK_INSTANCE,
                shell_pid,
                ShellHookFamily::Zsh,
                session_id,
            )
            .expect_err("an unregistered bearer must fail");
            assert!(
                wrong_secret.contains("secret"),
                "unexpected bearer error: {wrong_secret}"
            );
            let wrong_family =
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Fish, session_id)
                    .expect_err("a registered bearer must not cross shell families");
            assert!(
                wrong_family.contains("shell family"),
                "unexpected family error: {wrong_family}"
            );
            let other_session = uuid::Uuid::new_v4().to_string();
            let wrong_session = validate_shell_hook_instance(
                &secret,
                shell_pid,
                ShellHookFamily::Zsh,
                &other_session,
            )
            .expect_err("a registered bearer must not cross sessions");
            assert!(
                wrong_session.contains("different session"),
                "unexpected session error: {wrong_session}"
            );
        });
    }

    #[test]
    fn failed_bearer_delivery_never_issues_and_allows_same_process_retry() {
        isolated_unregistered_state(|_, session_id| {
            let shell_pid = unsafe { libc::getppid() } as u32;
            let shell_identity =
                shell_process_identity(shell_pid).expect("live registration target");
            let (capability_path, anchor_path) = capability_paths(
                unsafe { libc::geteuid() },
                shell_pid,
                &shell_identity.start_fingerprint,
            )
            .expect("delivery-failure capability paths");
            let mut partially_delivered = None;

            let error = register_shell_hook_instance_with_delivery(
                shell_pid,
                ShellHookFamily::Zsh,
                session_id,
                |secret| {
                    partially_delivered = Some(secret.to_string());
                    assert!(
                        capability_path.exists(),
                        "the sealed capability must precede delivery"
                    );
                    let anchor: ShellHookCapabilityAnchor = serde_json::from_slice(
                        &fs::read(&anchor_path).expect("read anchor during failed delivery"),
                    )
                    .expect("parse anchor during failed delivery");
                    assert!(
                        matches!(
                            anchor.state,
                            ShellHookCapabilityAnchorState::Prepared { .. }
                        ),
                        "the bearer must remain unusable until delivery succeeds"
                    );
                    Err::<(), String>("simulated stdout delivery failure".to_string())
                },
            )
            .expect_err("failed delivery must fail registration");
            assert!(
                error.contains("simulated stdout delivery failure"),
                "unexpected delivery error: {error}"
            );

            let partially_delivered =
                partially_delivered.expect("delivery callback must receive a bearer");
            assert!(
                !capability_path.exists() && !anchor_path.exists(),
                "a failed delivery must roll back its Prepared capability pair"
            );
            assert!(
                validate_shell_hook_instance(
                    &partially_delivered,
                    shell_pid,
                    ShellHookFamily::Zsh,
                    session_id,
                )
                .is_err(),
                "a partially delivered bearer must never validate"
            );

            let retry = register_shell_hook_instance(shell_pid, ShellHookFamily::Zsh, session_id)
                .expect("same-process retry after failed delivery");
            assert_ne!(retry, partially_delivered);
            validate_shell_hook_instance(&retry, shell_pid, ShellHookFamily::Zsh, session_id)
                .expect("validate retry bearer");
        });
    }

    #[test]
    fn locked_capability_anchor_refuses_length_drift_even_for_valid_json() {
        isolated_state(|_, _| {
            let (_, path) = active_capability_paths();
            let locked = open_capability_anchor(&path).unwrap();
            let original = fs::read(&path).unwrap();
            let mut changed = original.clone();
            changed.push(b' ');
            fs::write(&path, &changed).unwrap();
            assert!(locked.read().unwrap_err().contains("changed length"));
            // The shared parser reports the new length instead of failing, so
            // an unlocked caller can tell a longer record from a damaged one.
            let stale = original.len() as u64;
            let (current, read) = read_capability_anchor(&locked.file, stale).unwrap();
            assert!(matches!(
                current.state,
                ShellHookCapabilityAnchorState::Issued { .. }
            ));
            assert_eq!(read, stale + 1);
            drop(locked);
            let longer = open_capability_anchor(&path).unwrap();
            let issued = longer.read().unwrap();
            fs::write(&path, original).unwrap();
            assert!(longer.read().unwrap_err().contains("changed length"));
            drop(longer);
            assert_eq!(
                open_capability_anchor(&path).unwrap().read().unwrap(),
                issued
            );
        });
    }

    // A new inode with the same bytes, as a competing writer would leave it.
    fn replace_anchor() {
        let (_, path) = active_capability_paths();
        let copy = path.with_extension("replacement");
        fs::copy(&path, &copy).unwrap();
        fs::rename(&copy, &path).unwrap();
    }

    #[test]
    fn capability_anchor_replaced_before_the_lock_is_refused() {
        isolated_state(|_, _| {
            let (_, path) = active_capability_paths();
            let opened = test_io::scoped(
                &test_io::BOUNDARY,
                |name| {
                    if name == "capability-anchor-opened" {
                        replace_anchor();
                    }
                },
                || open_capability_anchor(&path).map(|_| ()),
            );
            assert!(opened.unwrap_err().contains("changed while locked"));
            open_capability_anchor(&path).expect("the settled anchor opens");
        });
    }

    #[test]
    fn capability_anchor_length_is_taken_after_the_lock() {
        isolated_state(|_, _| {
            let (_, path) = active_capability_paths();
            let before = fs::metadata(&path).unwrap().len();
            let locked = test_io::scoped(
                &test_io::BOUNDARY,
                |name| {
                    if name == "capability-anchor-opened" {
                        // A registration that finishes while this opener waits.
                        let (_, path) = active_capability_paths();
                        let mut longer = fs::read(&path).unwrap();
                        longer.push(b' ');
                        fs::write(&path, longer).unwrap();
                    }
                },
                || open_capability_anchor(&path).unwrap(),
            );
            assert_eq!(locked.length, before + 1);
            locked.read().expect("the longer anchor is valid");
        });
    }

    #[test]
    fn capability_anchor_replaced_during_validation_is_refused() {
        isolated_state(|_, session_id| {
            let secret = std::env::var("_TIRITH_RECEIPT_INSTANCE").unwrap();
            let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
                .unwrap()
                .parse::<u32>()
                .unwrap();
            let validate = || {
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id)
            };
            validate().expect("the registered anchor validates");
            let refused = test_io::scoped(
                &test_io::BOUNDARY,
                |name| {
                    if name == "capability-final-check" {
                        replace_anchor();
                    }
                },
                validate,
            );
            assert!(refused.unwrap_err().contains("changed during validation"));
        });
    }

    #[test]
    fn capability_anchor_lock_release_covers_error_and_retained_descriptor() {
        isolated_unregistered_state(|_, _| {
            let shell_pid = unsafe { libc::getppid() } as u32;
            let shell_identity = shell_process_identity(shell_pid).unwrap();
            let (_, path) = capability_paths(
                unsafe { libc::geteuid() },
                shell_pid,
                &shell_identity.start_fingerprint,
            )
            .unwrap();
            let prepared = prepared_capability_anchor(
                unsafe { libc::geteuid() },
                shell_pid,
                &shell_identity.start_fingerprint,
            )
            .unwrap();
            let mut retained = None;
            let refused: Result<(), String> = (|| {
                let first = create_capability_anchor(&path, &prepared)?;
                retained = Some(first.try_clone().unwrap());
                assert!(open_capability_anchor_for(&path, Duration::ZERO).is_err());
                Err("refused validation after anchor acquisition".to_string())
            })();
            assert!(refused.is_err());
            let next = open_capability_anchor_for(&path, Duration::ZERO)
                .expect("failed validation releases before duplicate descriptors close");
            let retained_next = next.file.try_clone().unwrap();
            assert!(open_capability_anchor_for(&path, Duration::ZERO).is_err());
            drop(retained);
            assert!(open_capability_anchor_for(&path, Duration::ZERO).is_err());
            drop(next);
            let final_owner = open_capability_anchor_for(&path, Duration::ZERO)
                .expect("opened anchor owner also releases before its duplicate closes");
            drop(retained_next);
            assert!(open_capability_anchor_for(&path, Duration::ZERO).is_err());
            assert!(matches!(
                final_owner.read().unwrap().state,
                ShellHookCapabilityAnchorState::Prepared { .. }
            ));
            drop(final_owner);
            assert!(path.is_file(), "lock release preserves the process anchor");
        });
    }

    #[test]
    fn capability_registry_lock_releases_before_duplicate_descriptor_closes() {
        isolated_unregistered_state(|_, _| {
            let directory = receipt_directory().unwrap();
            let first = open_capability_registry_lock(&directory).unwrap();
            let retained = first.try_clone().unwrap();
            let competitor = File::open(&directory).unwrap();
            assert_eq!(
                competitor.try_lock_exclusive().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            drop(first);
            let next = open_capability_registry_lock(&directory)
                .expect("capability registry owner releases before duplicate descriptors close");
            assert_eq!(
                competitor.try_lock_exclusive().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            drop(retained);
            assert_eq!(
                competitor.try_lock_exclusive().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            drop(next);
            let final_owner = open_capability_registry_lock(&directory).unwrap();
            drop(final_owner);
            assert!(directory.is_dir());
        });
    }

    #[test]
    fn incomplete_process_anchor_is_recovered_without_issuing_two_bearers() {
        isolated_unregistered_state(|_, session_id| {
            let shell_pid = unsafe { libc::getppid() } as u32;
            let shell_identity =
                shell_process_identity(shell_pid).expect("live registration target");
            let (capability_path, anchor_path) = capability_paths(
                unsafe { libc::geteuid() },
                shell_pid,
                &shell_identity.start_fingerprint,
            )
            .expect("process-scoped capability paths");

            let prepared = prepared_capability_anchor(
                unsafe { libc::geteuid() },
                shell_pid,
                &shell_identity.start_fingerprint,
            )
            .expect("prepare interrupted registration marker");
            let incomplete = create_capability_anchor(&anchor_path, &prepared)
                .expect("create interrupted registration anchor");
            let incomplete_identity =
                secure_regular_identity(&incomplete, "interrupted registration anchor")
                    .expect("inspect interrupted registration anchor");
            drop(incomplete);
            assert!(!capability_path.exists());

            let secret = register_shell_hook_instance(shell_pid, ShellHookFamily::Zsh, session_id)
                .expect("recover incomplete registration");
            validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id)
                .expect("validate recovered registration");
            assert!(capability_path.exists());
            let recovered =
                open_capability_anchor(&anchor_path).expect("open recovered registration anchor");
            assert_eq!(
                secure_regular_identity(&recovered.file, "recovered registration anchor")
                    .expect("inspect recovered registration anchor"),
                incomplete_identity,
                "incomplete registration must resume under the same anchor inode"
            );
            drop(recovered);

            let duplicate =
                register_shell_hook_instance(shell_pid, ShellHookFamily::Zsh, session_id)
                    .expect_err("sealed recovery must remain one-time");
            assert!(
                duplicate.contains("already has"),
                "unexpected duplicate error: {duplicate}"
            );
        });
    }

    #[test]
    fn issued_anchor_survives_record_deletion_and_never_reissues_a_bearer() {
        isolated_unregistered_state(|_, session_id| {
            let shell_pid = unsafe { libc::getppid() } as u32;
            let secret = register_shell_hook_instance(shell_pid, ShellHookFamily::Zsh, session_id)
                .expect("register shell capability");
            let shell_identity =
                shell_process_identity(shell_pid).expect("live registered shell identity");
            let (capability_path, anchor_path) = capability_paths(
                unsafe { libc::geteuid() },
                shell_pid,
                &shell_identity.start_fingerprint,
            )
            .expect("issued capability paths");

            fs::remove_file(&capability_path).expect("delete issued capability record");
            crate::util::fsync_parent_dir(&capability_path)
                .expect("sync issued capability deletion");
            assert!(
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id,)
                    .is_err(),
                "a missing issued record must invalidate its old bearer"
            );

            let error = register_shell_hook_instance(shell_pid, ShellHookFamily::Zsh, session_id)
                .expect_err("record deletion must not reset one-time registration");
            assert!(
                error.contains("already has"),
                "unexpected deleted-record retry error: {error}"
            );
            assert!(!capability_path.exists());

            let anchor = open_capability_anchor(&anchor_path)
                .expect("issued tombstone must remain while its process is live");
            let marker = anchor.read().expect("read issued tombstone");
            assert!(matches!(
                marker.state,
                ShellHookCapabilityAnchorState::Issued { .. }
            ));
        });
    }

    const CAPABILITY_PROCESS_HELPER: &str =
        "execution_state::shell_receipt::tests::protocol_v3_capability_process_helper";

    fn capability_process_command() -> std::process::Command {
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("test executable path"));
        command.args([
            "--ignored",
            "--exact",
            CAPABILITY_PROCESS_HELPER,
            "--nocapture",
        ]);
        command
    }

    fn run_capability_process_helper(
        mode: &str,
        temporary: &tempfile::TempDir,
        session_id: &str,
    ) -> std::process::Output {
        capability_process_command()
            .env("TIRITH_CAPABILITY_PROCESS_HELPER", mode)
            .env("TIRITH_SESSION_ID", session_id)
            .env("XDG_STATE_HOME", temporary.path())
            .output()
            .expect("run capability process helper")
    }

    fn capability_artifact_count(directory: &Path, lock: bool) -> usize {
        fs::read_dir(directory)
            .expect("scan capability artifacts")
            .filter_map(Result::ok)
            .filter(|entry| {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    return false;
                };
                if lock {
                    hook_capability_lock_key(name).is_some()
                } else {
                    hook_capability_key(name).is_some()
                }
            })
            .count()
    }

    fn receipt_artifact_count(directory: &Path) -> usize {
        fs::read_dir(directory)
            .expect("scan receipt artifacts")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().as_encoded_bytes().ends_with(b".json"))
            .count()
    }

    #[test]
    fn receipt_preflight_requires_complete_locked_records_to_reclaim_expiry() {
        isolated_state(|_, session| {
            let prepared = prepare(
                &allow_verdict(),
                &Policy::default(),
                "printf sweep",
                session,
            );
            let issue = || {
                create_shell_execution_receipt(
                    &prepared,
                    ShellReceiptChannel::Zsh,
                    true,
                    false,
                    Duration::from_secs(60),
                )
                .unwrap()
            };
            let expired = issue();
            arm_allow(&expired);
            let unacknowledged = issue();
            discard_shell_execution_receipt(&unacknowledged, ShellReceiptChannel::Zsh).unwrap();
            let missing_lock = issue();
            let malformed = issue();
            let now = lock_receipt(&malformed).unwrap().receipt.expires_unix_ms;
            fs::remove_file(receipt_lock_path(&missing_lock)).unwrap();
            let mut value: serde_json::Value =
                serde_json::from_slice(&fs::read(receipt_path(&malformed)).unwrap()).unwrap();
            value["unexpected"] = true.into();
            let original = serde_json::to_vec(&value).unwrap();
            replace_receipt_bytes(&malformed, &original);

            test_io::scoped(&test_io::CLOCK, Ok(now), issue);
            assert!(!receipt_path(&expired).exists());
            assert!(!receipt_lock_path(&expired).exists());
            assert!(receipt_path(&missing_lock).is_file());
            assert!(!receipt_lock_path(&missing_lock).exists());
            assert_eq!(fs::read(receipt_path(&malformed)).unwrap(), original);
            assert!(receipt_lock_path(&malformed).is_file());
            assert!(matches!(
                lock_receipt(&unacknowledged).unwrap().receipt.state,
                ReceiptState::Discarded { .. }
            ));
        });
    }

    #[test]
    fn receipt_orphan_sweep_requires_absence_and_handles_lone_temps() {
        isolated_state(|_, session| {
            let issue = || {
                create(
                    &allow_verdict(),
                    &Policy::default(),
                    "printf orphan",
                    session,
                    false,
                )
            };
            let orphan = issue();
            let dangling = issue();
            fs::remove_file(receipt_path(&orphan)).unwrap();
            fs::remove_file(receipt_path(&dangling)).unwrap();
            symlink("missing-receipt", receipt_path(&dangling)).unwrap();
            let directory = receipt_directory().unwrap();
            let _registry = open_receipt_registry_lock(&directory).unwrap();
            let sweep = || {
                let later = unix_time_ms().unwrap() + MAX_RECEIPT_TTL.as_millis() as u64;
                test_io::scoped(&test_io::CLOCK, Ok(later), || {
                    cleanup_receipts_locked(&directory, None)
                })
                .unwrap();
            };
            sweep();
            assert!(!receipt_lock_path(&orphan).exists());
            assert!(receipt_lock_path(&dangling).is_file());
            let temp = directory.join(format!(".receipt-{}.tmp", uuid::Uuid::new_v4().simple()));
            fs::write(&temp, b"interrupted").unwrap();
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).unwrap();
            sweep();
            assert!(!temp.exists());
            assert!(receipt_lock_path(&dangling).is_file());
        });
    }

    #[test]
    fn receipt_pressure_counts_unknown_names_and_reclaims_only_unlocked_slots() {
        isolated_state(|_, session| {
            let directory = receipt_directory().unwrap();
            let prepared = prepare(
                &allow_verdict(),
                &Policy::default(),
                "printf pressure",
                session,
            );
            let issue = || {
                create_shell_execution_receipt(
                    &prepared,
                    ShellReceiptChannel::Zsh,
                    true,
                    false,
                    Duration::from_secs(60),
                )
            };
            let token = issue().unwrap();
            discard_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            acknowledge_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).unwrap();
            let locked = lock_receipt(&token).unwrap();
            let unknown = directory.join("unknown.json");
            symlink("missing-receipt", &unknown).unwrap();
            for index in 0..MAX_RECEIPTS - 2 {
                fs::write(directory.join(format!("{index}.json")), b"{}").unwrap();
            }
            assert!(issue().unwrap_err().contains("capacity is exhausted"));
            assert!(receipt_path(&token).is_file());
            assert!(receipt_lock_path(&token).is_file());

            let extra = directory.join("extra.json");
            fs::write(&extra, b"{}").unwrap();
            drop(locked);
            assert!(issue().unwrap_err().contains("capacity is exhausted"));
            assert!(!receipt_path(&token).exists());
            assert!(!receipt_lock_path(&token).exists());
            assert_eq!(receipt_artifact_count(&directory), MAX_RECEIPTS);

            fs::remove_file(extra).unwrap();
            let last = issue().unwrap();
            assert_eq!(
                lock_receipt(&last).unwrap().receipt.state,
                ReceiptState::Prepared
            );
            assert_eq!(receipt_artifact_count(&directory), MAX_RECEIPTS);
            assert!(unknown.is_symlink());
        });
    }

    #[test]
    fn receipt_capacity_counts_non_utf8_json_names() {
        use std::os::unix::ffi::OsStringExt as _;

        // Not every Unix filesystem accepts non-UTF-8 paths on disk.
        let entries = (0..MAX_RECEIPTS - 1)
            .map(|index| Ok(OsString::from(format!("{index}.json"))))
            .chain([Ok(OsString::from_vec(b"\xff.json".to_vec()))]);
        assert!(enforce_receipt_capacity(entries)
            .unwrap_err()
            .contains("capacity is exhausted"));
    }

    #[test]
    fn receipt_capacity_enumeration_fails_closed_on_entry_error() {
        let below_capacity = vec![
            Ok(OsString::from("one.json")),
            Ok(OsString::from("one.lock")),
        ];
        assert!(enforce_receipt_capacity(below_capacity).is_ok());

        let interrupted = vec![
            Ok(OsString::from("one.json")),
            Err(std::io::Error::other("simulated readdir failure")),
            Ok(OsString::from("two.json")),
        ];
        let error = enforce_receipt_capacity(interrupted)
            .expect_err("an unreadable directory entry must make capacity unknown");
        assert!(error.contains("read shell receipt capacity entry"));
        assert!(error.contains("simulated readdir failure"));
    }

    #[test]
    fn receipt_registry_serializes_capacity_check_through_publication() {
        isolated_state(|_, session_id| {
            let directory = receipt_directory().expect("receipt directory");
            for index in 0..MAX_RECEIPTS - 1 {
                let stem = sha256_hex(format!("receipt-capacity-fixture-{index}").as_bytes());
                let path = directory.join(format!("{stem}.json"));
                fs::write(&path, b"{}").expect("write retained receipt capacity fixture");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                    .expect("secure retained receipt capacity fixture");
            }

            let policy = Policy::default();
            let verdict = allow_verdict();
            let first_prepared = prepare(&verdict, &policy, "echo capacity-first", session_id);
            let second_prepared = prepare(&verdict, &policy, "echo capacity-second", session_id);
            let checkpoint = std::sync::Arc::new(ReceiptCreationTestCheckpoint::default());
            {
                let mut installed = RECEIPT_CREATION_TEST_CHECKPOINT
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                assert!(installed.is_none(), "receipt creation checkpoint leaked");
                *installed = Some(std::sync::Arc::clone(&checkpoint));
            }
            let _checkpoint_guard = ReceiptCreationTestCheckpointGuard;
            let start = std::sync::Arc::new(std::sync::Barrier::new(3));

            let first_start = std::sync::Arc::clone(&start);
            let first = std::thread::spawn(move || {
                first_start.wait();
                create_shell_execution_receipt(
                    &first_prepared,
                    ShellReceiptChannel::Zsh,
                    true,
                    false,
                    Duration::from_secs(60),
                )
            });
            let second_start = std::sync::Arc::clone(&start);
            let second = std::thread::spawn(move || {
                second_start.wait();
                create_shell_execution_receipt(
                    &second_prepared,
                    ShellReceiptChannel::Zsh,
                    true,
                    false,
                    Duration::from_secs(60),
                )
            });
            start.wait();

            let mut checkpoint_state = checkpoint
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while checkpoint_state.0 == 0 {
                checkpoint_state = checkpoint
                    .changed
                    .wait(checkpoint_state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            let (mut checkpoint_state, timeout) = checkpoint
                .changed
                .wait_timeout_while(checkpoint_state, Duration::from_millis(500), |state| {
                    state.0 < 2
                })
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let serialized = timeout.timed_out() && checkpoint_state.0 == 1;
            checkpoint_state.1 = usize::MAX;
            checkpoint.changed.notify_all();
            drop(checkpoint_state);

            let outcomes = [
                first.join().expect("join first receipt creator"),
                second.join().expect("join second receipt creator"),
            ];
            assert!(
                serialized,
                "two creators passed the capacity check before either publication"
            );
            assert_eq!(
                outcomes.iter().filter(|result| result.is_ok()).count(),
                1,
                "exactly one final receipt slot must be published"
            );
            let capacity_error = outcomes
                .iter()
                .find_map(|result| result.as_ref().err())
                .expect("one creator must be rejected at capacity");
            assert!(
                capacity_error.contains("capacity is exhausted"),
                "unexpected capacity error: {capacity_error}"
            );
            assert_eq!(receipt_artifact_count(&directory), MAX_RECEIPTS);
        });
    }

    #[test]
    fn capability_registry_enforces_the_capacity_threshold_before_publication() {
        isolated_unregistered_state(|_, session_id| {
            let directory = receipt_directory().expect("receipt directory");
            for index in 0..MAX_HOOK_CAPABILITIES - 1 {
                let key = sha256_hex(format!("capacity-fixture-{index}").as_bytes());
                let path = directory.join(format!(".hook-{key}.capability"));
                fs::write(&path, b"{}").expect("write retained capacity fixture");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                    .expect("secure retained capacity fixture");
            }

            let shell_pid = unsafe { libc::getppid() } as u32;
            let secret = register_shell_hook_instance(shell_pid, ShellHookFamily::Zsh, session_id)
                .expect("the final available capability slot must be usable");
            assert_eq!(
                capability_artifact_count(&directory, false),
                MAX_HOOK_CAPABILITIES
            );
            validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id)
                .expect("capacity-edge capability must validate");

            let error = register_shell_hook_instance(shell_pid, ShellHookFamily::Zsh, session_id)
                .expect_err("a full registry must reject publication");
            assert!(
                error.contains("capacity is exhausted"),
                "unexpected full-registry error: {error}"
            );
            assert_eq!(
                capability_artifact_count(&directory, false),
                MAX_HOOK_CAPABILITIES
            );
        });
    }

    #[test]
    fn nested_process_registration_does_not_collide_with_parent_session_slot() {
        isolated_state(|temporary, session_id| {
            let output = run_capability_process_helper("register", temporary, session_id);
            assert!(
                output.status.success(),
                "nested registration failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let directory = receipt_directory().expect("receipt directory");
            assert_eq!(capability_artifact_count(&directory, false), 2);
            assert_eq!(capability_artifact_count(&directory, true), 2);
        });
    }

    #[test]
    fn nested_process_cannot_inherit_receipt_authority_or_reconciliation() {
        isolated_state_with_guard(|temporary, session, environment| {
            let command = "printf nested-session";
            let token = create(
                &allow_verdict(),
                &Policy::default(),
                command,
                session,
                false,
            );
            environment.set_env("TIRITH_TEST_PARENT_RECEIPT", &token);
            let foreign = crate::session::new_session_id();
            assert_ne!(session, foreign);
            arm_allow(&token);
            for committed in [false, true] {
                if committed {
                    consume_shell_execution_receipt(
                        &token,
                        ShellReceiptChannel::Zsh,
                        command,
                        prepare(&allow_verdict(), &Policy::default(), command, session),
                        Duration::from_secs(1),
                    )
                    .unwrap();
                }
                let bytes = fs::read(receipt_path(&token)).unwrap();
                let ledger = test_receipt_ledger(session);
                for child_session in [foreign.as_str(), session] {
                    let output = run_capability_process_helper("inherit", temporary, child_session);
                    assert!(
                        output.status.success(),
                        "{}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    assert_eq!(fs::read(receipt_path(&token)).unwrap(), bytes);
                    assert_eq!(test_receipt_ledger(session), ledger);
                    assert_eq!(strict_generation(&foreign), 0);
                }
            }
        });
    }

    #[test]
    fn dead_nested_process_capability_and_anchor_are_cleaned_as_a_pair() {
        isolated_state(|temporary, session_id| {
            let output = run_capability_process_helper("coordinate", temporary, session_id);
            assert!(
                output.status.success(),
                "stale registration fixture failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let directory = receipt_directory().expect("receipt directory");
            assert_eq!(capability_artifact_count(&directory, false), 2);
            assert_eq!(capability_artifact_count(&directory, true), 2);

            cleanup_hook_capabilities(&directory).expect("clean stale capability pair");
            assert_eq!(capability_artifact_count(&directory, false), 1);
            assert_eq!(capability_artifact_count(&directory, true), 1);
        });
    }

    #[test]
    #[ignore = "subprocess helper for process-scoped capability tests"]
    fn protocol_v3_capability_process_helper() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        match std::env::var("TIRITH_CAPABILITY_PROCESS_HELPER").as_deref() {
            Ok(
                mode @ ("receipt-bind"
                | "receipt-stop"
                | "receipt-recover"
                | "receipt-overlap"
                | "receipt-issue"
                | "receipt-owner-exit"
                | "receipt-storage"
                | "receipt-race-arm"
                | "receipt-race-consume"),
            ) => {
                receipt_contracts::native_receipt_helper(mode);
            }
            Ok("inherit") => {
                let token = std::env::var("TIRITH_TEST_PARENT_RECEIPT").unwrap();
                let session = crate::session::resolve_session_id();
                let parent = lock_receipt(&token).unwrap().receipt;
                let expected = if parent.session_id == session {
                    "direct child"
                } else {
                    "different shell session"
                };
                let command = "printf nested-session";
                let channel = ShellReceiptChannel::Zsh;
                let timeout = Duration::from_secs(1);
                let draft = prepare(&allow_verdict(), &Policy::default(), command, &session);
                for error in [
                    shell_execution_receipt_context(&token, channel).unwrap_err(),
                    arm_shell_execution_receipt(&token, channel, None, false).unwrap_err(),
                    consume_shell_execution_receipt(&token, channel, command, draft, timeout)
                        .unwrap_err(),
                    discard_shell_execution_receipt(&token, channel).unwrap_err(),
                    reconcile_shell_execution_receipt(&token, channel, timeout).unwrap_err(),
                    acknowledge_shell_execution_receipt(&token, channel).unwrap_err(),
                ] {
                    assert!(error.contains(expected), "{error}");
                }
            }
            Ok("register") => {
                let session_id = crate::session::resolve_session_id();
                let shell_pid = unsafe { libc::getppid() } as u32;
                let secret =
                    register_shell_hook_instance(shell_pid, ShellHookFamily::Fish, &session_id)
                        .expect("register subprocess shell capability");
                validate_shell_hook_instance(
                    &secret,
                    shell_pid,
                    ShellHookFamily::Fish,
                    &session_id,
                )
                .expect("validate subprocess shell capability");
            }
            Ok("coordinate") => {
                let output = std::process::Command::new(
                    std::env::current_exe().expect("test executable path"),
                )
                .args([
                    "--ignored",
                    "--exact",
                    CAPABILITY_PROCESS_HELPER,
                    "--nocapture",
                ])
                .env("TIRITH_CAPABILITY_PROCESS_HELPER", "register")
                .output()
                .expect("run nested registration child");
                assert!(
                    output.status.success(),
                    "nested child failed: stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            mode => panic!("unexpected subprocess-helper mode: {mode:?}"),
        }
    }

    /// Store the active registration again with a changed record, sealed and
    /// issued like the original.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    fn reissue_active_capability(secret: &str, change: impl FnOnce(&mut ShellHookCapability)) {
        let (path, anchor_path) = active_capability_paths();
        let (mut capability, _) = read_capability(&path).unwrap();
        change(&mut capability);
        refresh_capability_seal(&mut capability, secret);
        fs::remove_file(&path).unwrap();
        publish_capability(&path, &capability).unwrap();
        let (capability, identity) = read_capability(&path).unwrap();
        let prepared = prepared_capability_anchor(
            capability.effective_uid,
            capability.shell_pid,
            &capability.shell_start_fingerprint,
        )
        .unwrap();
        let issued = issued_capability_anchor(&prepared, &capability, identity).unwrap();
        let anchor = open_capability_anchor(&anchor_path).unwrap();
        publish_capability_anchor(&anchor_path, &anchor.file, anchor.identity, &issued).unwrap();
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    fn only_exec_changes_the_program_evidence_of_a_live_process() {
        use std::process::Stdio;

        let mut child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "echo; read go; cd /; (exit 0); echo; read go; exec cat",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut input = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let mut answer = |expected: &str| {
            let mut read = vec![0u8; expected.len()];
            output.read_exact(&mut read).unwrap();
            assert_eq!(read, expected.as_bytes());
        };
        // `/bin/sh` can start another program first, so wait for its script.
        answer("\n");
        let shell = shell_program(pid).unwrap();
        assert!(shell.image.is_some(), "no program evidence on this system");
        input.write_all(b"\n").unwrap();
        answer("\n");
        assert_eq!(shell_program(pid).unwrap(), shell, "no exec has run yet");

        input.write_all(b"\necho\n").unwrap();
        answer("echo\n");
        let replacement = shell_program(pid).unwrap();
        assert_eq!(replacement.process, shell.process, "exec keeps both");
        assert!(shell_image_was_replaced(
            shell.image.as_deref(),
            replacement.image.as_deref()
        ));
        assert_eq!(shell_program(pid).unwrap(), replacement);
        drop(input);
        child.wait().unwrap();
        assert!(shell_program(pid).is_err());
    }

    #[test]
    fn missing_or_foreign_program_evidence_never_proves_an_exec() {
        let same = Some("linux-auxv:1");
        for (recorded, current, replaced) in [
            (same, same, false),
            (same, Some("linux-auxv:2"), true),
            (None, same, false),
            (same, None, false),
            (None, None, false),
            (same, Some("macos-pidversion:2"), false),
            (Some("unknown"), Some("other"), false),
        ] {
            assert_eq!(
                shell_image_was_replaced(recorded, current),
                replaced,
                "{recorded:?} {current:?}"
            );
        }
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    fn registration_is_retired_only_for_a_program_that_exec_replaced() {
        isolated_state(|_, session| {
            let secret = std::env::var("_TIRITH_RECEIPT_INSTANCE").unwrap();
            let pid = unsafe { libc::getppid() } as u32;
            let family = ShellHookFamily::Zsh;
            let directory = receipt_directory().unwrap();
            let shell = Some((pid, HookRegistration::Capability));
            let original = read_capability(&active_capability_path()).unwrap().0;
            let image = original.shell_image_fingerprint.clone().unwrap();
            let (kind, _) = image.split_once(':').unwrap();
            let refuse_second = |case: &str| {
                validate_shell_hook_instance(&secret, pid, family, session).unwrap();
                cleanup_hook_capabilities(&directory).unwrap();
                let before = fs::read(active_capability_path()).unwrap();
                let error = register_shell_hook_instance(pid, family, session).unwrap_err();
                assert!(error.contains("already has"), "{case}: {error}");
                assert_eq!(fs::read(active_capability_path()).unwrap(), before);
                assert_eq!(
                    hook_freshness(shell).this_shell,
                    HookFreshnessState::Current
                );
            };
            refuse_second("live program");

            // 0.5.4 and older recorded no program. Without proof the one-time
            // rule stays, and the record keeps its old form.
            reissue_active_capability(&secret, |record| record.shell_image_fingerprint = None);
            let stored = fs::read_to_string(active_capability_path()).unwrap();
            assert!(!stored.contains("shell_image_fingerprint"));
            refuse_second("record of 0.5.4");

            reissue_active_capability(&secret, |record| {
                record.shell_image_fingerprint = Some("another-kind:1".to_string());
            });
            refuse_second("evidence of another kind");

            // The same process now runs another program than the registered one.
            reissue_active_capability(&secret, |record| {
                record.shell_image_fingerprint = Some(format!("{kind}:0"));
            });
            let error = validate_shell_hook_instance(&secret, pid, family, session).unwrap_err();
            assert!(error.contains("exec replaced"), "{error}");
            assert_eq!(
                hook_freshness(shell).this_shell,
                HookFreshnessState::Unregistered
            );
            assert_eq!(hook_freshness(None).other_live_current, 0);

            // An interrupted clean-up leaves the capability without its anchor.
            // That must not lock out the process either.
            fs::remove_file(active_capability_paths().1).unwrap();
            let fresh = register_shell_hook_instance(pid, family, session).unwrap();
            assert_ne!(fresh, secret);
            validate_shell_hook_instance(&fresh, pid, family, session).unwrap();
            let error = validate_shell_hook_instance(&secret, pid, family, session).unwrap_err();
            assert!(error.contains("secret is invalid"), "{error}");
            assert_eq!(capability_artifact_count(&directory, false), 1);
            assert_eq!(capability_artifact_count(&directory, true), 1);
            let error = register_shell_hook_instance(pid, family, session).unwrap_err();
            assert!(error.contains("already has"), "{error}");
        });
    }

    #[test]
    fn hook_freshness_reports_current_stale_and_unregistered_hooks() {
        let shell_pid = unsafe { libc::getppid() } as u32;
        isolated_unregistered_state(|_, _| {
            let freshness = hook_freshness(Some((shell_pid, HookRegistration::Capability)));
            assert_eq!(freshness.this_shell, HookFreshnessState::Unregistered);
            assert_eq!(
                (freshness.other_live_current, freshness.other_live_stale),
                (0, 0)
            );
            assert_eq!(hook_freshness(None).this_shell, HookFreshnessState::Unknown);
        });
        isolated_state(|temporary, _| {
            // The hook registered by this executable is current.
            assert_eq!(
                hook_freshness(Some((shell_pid, HookRegistration::Capability))).this_shell,
                HookFreshnessState::Current
            );
            // Seen from another shell, it is one other live current terminal.
            let other = hook_freshness(None);
            assert_eq!((other.other_live_current, other.other_live_stale), (1, 0));
            // After the binary is replaced (a different executable identity),
            // the same record is a stale loaded hook, for this and other shells.
            let upgraded_path = temporary.path().join("tirith-upgraded");
            fs::write(&upgraded_path, b"#!/bin/sh\n").unwrap();
            fs::set_permissions(&upgraded_path, fs::Permissions::from_mode(0o755)).unwrap();
            let upgraded = executable_identity_at(&upgraded_path).unwrap();
            assert_eq!(
                hook_freshness_for(Some((shell_pid, HookRegistration::Capability)), &upgraded)
                    .this_shell,
                HookFreshnessState::Stale
            );
            let others = hook_freshness_for(None, &upgraded);
            assert_eq!((others.other_live_current, others.other_live_stale), (0, 1));
            // A record whose shell process has exited is never counted.
            let (mut capability, _) = read_capability(&active_capability_path()).unwrap();
            let mut child = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("exit 0")
                .spawn()
                .unwrap();
            let dead_pid = child.id();
            child.wait().unwrap();
            capability.shell_pid = dead_pid;
            let key = capability_key(
                capability.effective_uid,
                dead_pid,
                &capability.shell_start_fingerprint,
            );
            let directory = active_capability_path().parent().unwrap().to_path_buf();
            let dead_path = directory.join(format!(".hook-{key}.capability"));
            fs::write(&dead_path, serde_json::to_vec(&capability).unwrap()).unwrap();
            fs::set_permissions(&dead_path, fs::Permissions::from_mode(0o600)).unwrap();
            let counted = hook_freshness(None);
            assert_eq!(
                (counted.other_live_current, counted.other_live_stale),
                (1, 0)
            );
        });
    }

    fn hook_load_record_paths() -> Vec<PathBuf> {
        let directory = existing_receipt_directory(unsafe { libc::geteuid() })
            .expect("private receipt directory")
            .expect("provisioned receipt directory");
        let mut paths: Vec<PathBuf> = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .and_then(hook_presence_key)
                    .is_some()
            })
            .collect();
        paths.sort();
        paths
    }

    #[test]
    fn hook_load_records_report_freshness_without_acting_as_capabilities() {
        let shell_pid = unsafe { libc::getppid() } as u32;
        let nushell = HookRegistration::Presence(HookPresenceFamily::Nushell);
        let powershell = HookRegistration::Presence(HookPresenceFamily::PowerShell);
        isolated_unregistered_state(|temporary, _| {
            assert_eq!(
                hook_freshness(Some((shell_pid, nushell))).this_shell,
                HookFreshnessState::Unregistered
            );
            register_hook_presence(shell_pid, HookPresenceFamily::Nushell)
                .expect("record the Nushell hook load");
            assert_eq!(
                hook_freshness(Some((shell_pid, nushell))).this_shell,
                HookFreshnessState::Current
            );
            // Loading the hook again in the same live shell replaces its record.
            register_hook_presence(shell_pid, HookPresenceFamily::Nushell)
                .expect("record the Nushell hook load again");
            assert_eq!(hook_load_record_paths().len(), 1);
            assert_eq!(
                hook_freshness(Some((shell_pid, nushell))).this_shell,
                HookFreshnessState::Current
            );
            // A load record never stands in for a protocol-v3 capability, and
            // it names one shell family.
            assert_eq!(
                hook_freshness(Some((shell_pid, HookRegistration::Capability))).this_shell,
                HookFreshnessState::Unregistered
            );
            assert_eq!(
                hook_freshness(Some((shell_pid, powershell))).this_shell,
                HookFreshnessState::Unknown
            );
            assert!(validate_shell_hook_instance_inner(
                OTHER_HOOK_INSTANCE,
                shell_pid,
                ShellHookFamily::Zsh,
                &crate::session::resolve_session_id(),
                false,
            )
            .is_err());
            // Seen from another shell it is one other live current terminal.
            let other = hook_freshness(None);
            assert_eq!((other.other_live_current, other.other_live_stale), (1, 0));
            // A replaced executable makes the loaded hook stale.
            let upgraded_path = temporary.path().join("tirith-upgraded");
            fs::write(&upgraded_path, b"#!/bin/sh\n").unwrap();
            fs::set_permissions(&upgraded_path, fs::Permissions::from_mode(0o755)).unwrap();
            let upgraded = executable_identity_at(&upgraded_path).unwrap();
            assert_eq!(
                hook_freshness_for(Some((shell_pid, nushell)), &upgraded).this_shell,
                HookFreshnessState::Stale
            );
            let others = hook_freshness_for(None, &upgraded);
            assert_eq!((others.other_live_current, others.other_live_stale), (0, 1));

            // The record is private, is not a receipt (`*.json`) or capability
            // name, and holds no secret.
            let paths = hook_load_record_paths();
            let record_path = &paths[0];
            let name = record_path.file_name().unwrap().to_str().unwrap();
            assert!(!name.ends_with(".json") && hook_capability_key(name).is_none());
            assert_eq!(
                fs::metadata(record_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let mut record: serde_json::Value =
                serde_json::from_slice(&fs::read(record_path).unwrap()).unwrap();
            assert_eq!(record["family"], "nushell");
            assert!(record.get("secret_sha256").is_none());
            assert!(record.get("session_id").is_none());

            // A record whose shell exited is never counted and is removed by
            // the next registration; an exited shell cannot be registered.
            let mut child = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("exit 0")
                .spawn()
                .unwrap();
            let dead_pid = child.id();
            child.wait().unwrap();
            record["shell_pid"] = serde_json::json!(dead_pid);
            let key = presence_key(
                unsafe { libc::geteuid() },
                dead_pid,
                record["shell_start_fingerprint"].as_str().unwrap(),
            );
            let directory = record_path.parent().unwrap();
            let dead_path = hook_presence::presence_path(directory, &key);
            fs::write(&dead_path, serde_json::to_vec(&record).unwrap()).unwrap();
            fs::set_permissions(&dead_path, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(hook_load_record_paths().len(), 2);
            let counted = hook_freshness(None);
            assert_eq!(
                (counted.other_live_current, counted.other_live_stale),
                (1, 0)
            );
            let error = register_hook_presence(dead_pid, HookPresenceFamily::PowerShell)
                .expect_err("an exited shell cannot record a hook load");
            assert!(error.contains("not a live process"), "{error}");
            register_hook_presence(shell_pid, HookPresenceFamily::Nushell).unwrap();
            assert_eq!(hook_load_record_paths(), vec![record_path.clone()]);
        });
    }

    #[test]
    fn capability_validation_rejects_reused_process_or_changed_executable_identity() {
        isolated_state(|_, session_id| {
            let secret =
                std::env::var("_TIRITH_RECEIPT_INSTANCE").expect("registered test capability");
            let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
                .expect("registered test shell PID")
                .parse::<u32>()
                .expect("numeric test shell PID");
            let (mut capability, _) =
                read_capability(&active_capability_path()).expect("read test capability");
            capability.shell_start_fingerprint.push_str(":reused");
            replace_capability(&mut capability, &secret);
            let error =
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id)
                    .expect_err("a reused shell identity must fail closed");
            assert!(
                error.contains("process identity"),
                "unexpected process identity error: {error}"
            );
        });

        isolated_state(|_, session_id| {
            let secret =
                std::env::var("_TIRITH_RECEIPT_INSTANCE").expect("registered test capability");
            let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
                .expect("registered test shell PID")
                .parse::<u32>()
                .expect("numeric test shell PID");
            let (mut capability, _) =
                read_capability(&active_capability_path()).expect("read test capability");
            capability.tirith_executable.inode ^= 1;
            replace_capability(&mut capability, &secret);
            let error =
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id)
                    .expect_err("an executable identity change must fail closed");
            assert!(
                error.contains("different Tirith executable"),
                "unexpected executable identity error: {error}"
            );
        });
    }

    #[test]
    fn capability_anchor_and_record_fail_closed_on_link_mode_and_size_attacks() {
        isolated_state(|temporary, session_id| {
            let secret =
                std::env::var("_TIRITH_RECEIPT_INSTANCE").expect("registered test capability");
            let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
                .expect("registered test shell PID")
                .parse::<u32>()
                .expect("numeric test shell PID");
            let (_, anchor_path) = active_capability_paths();
            let linked_target = temporary.path().join("linked-capability-anchor");
            fs::write(&linked_target, b"{}").expect("write anchor symlink target");
            fs::set_permissions(&linked_target, fs::Permissions::from_mode(0o600))
                .expect("secure anchor symlink target");
            fs::remove_file(&anchor_path).expect("remove capability anchor");
            symlink(&linked_target, &anchor_path).expect("replace capability anchor with symlink");
            assert!(
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id,)
                    .is_err(),
                "a symlinked capability anchor must fail closed"
            );
        });

        isolated_state(|_, session_id| {
            let secret =
                std::env::var("_TIRITH_RECEIPT_INSTANCE").expect("registered test capability");
            let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
                .expect("registered test shell PID")
                .parse::<u32>()
                .expect("numeric test shell PID");
            let (_, anchor_path) = active_capability_paths();
            fs::set_permissions(&anchor_path, fs::Permissions::from_mode(0o644))
                .expect("make capability anchor insecure");
            assert!(
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id,)
                    .is_err(),
                "an insecure capability anchor mode must fail closed"
            );
        });

        isolated_state(|_, session_id| {
            let secret =
                std::env::var("_TIRITH_RECEIPT_INSTANCE").expect("registered test capability");
            let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
                .expect("registered test shell PID")
                .parse::<u32>()
                .expect("numeric test shell PID");
            let (_, anchor_path) = active_capability_paths();
            fs::write(
                &anchor_path,
                vec![b'x'; HOOK_CAPABILITY_ANCHOR_FILE_CAP as usize + 1],
            )
            .expect("oversize capability anchor");
            fs::set_permissions(&anchor_path, fs::Permissions::from_mode(0o600))
                .expect("restore private anchor mode");
            assert!(
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id,)
                    .is_err(),
                "an oversized capability anchor must fail closed"
            );
        });

        isolated_state(|temporary, session_id| {
            let secret =
                std::env::var("_TIRITH_RECEIPT_INSTANCE").expect("registered test capability");
            let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
                .expect("registered test shell PID")
                .parse::<u32>()
                .expect("numeric test shell PID");
            let capability_path = active_capability_path();
            let linked_target = temporary.path().join("linked-capability-record");
            fs::write(&linked_target, b"{}").expect("write capability symlink target");
            fs::set_permissions(&linked_target, fs::Permissions::from_mode(0o600))
                .expect("secure capability symlink target");
            fs::remove_file(&capability_path).expect("remove capability record");
            symlink(&linked_target, &capability_path)
                .expect("replace capability record with symlink");
            assert!(
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id,)
                    .is_err(),
                "a symlinked capability record must fail closed"
            );
        });

        isolated_state(|_, session_id| {
            let secret =
                std::env::var("_TIRITH_RECEIPT_INSTANCE").expect("registered test capability");
            let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
                .expect("registered test shell PID")
                .parse::<u32>()
                .expect("numeric test shell PID");
            let capability_path = active_capability_path();
            fs::set_permissions(&capability_path, fs::Permissions::from_mode(0o644))
                .expect("make capability record insecure");
            assert!(
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id,)
                    .is_err(),
                "an insecure capability record mode must fail closed"
            );
        });

        isolated_state(|_, session_id| {
            let secret =
                std::env::var("_TIRITH_RECEIPT_INSTANCE").expect("registered test capability");
            let shell_pid = std::env::var("_TIRITH_RECEIPT_SHELL_PID")
                .expect("registered test shell PID")
                .parse::<u32>()
                .expect("numeric test shell PID");
            let capability_path = active_capability_path();
            fs::write(
                &capability_path,
                vec![b'x'; HOOK_CAPABILITY_FILE_CAP as usize + 1],
            )
            .expect("oversize capability record");
            fs::set_permissions(&capability_path, fs::Permissions::from_mode(0o600))
                .expect("restore private capability mode");
            assert!(
                validate_shell_hook_instance(&secret, shell_pid, ShellHookFamily::Zsh, session_id,)
                    .is_err(),
                "an oversized capability record must fail closed"
            );
        });
    }

    #[test]
    fn registration_rejects_a_non_parent_process() {
        isolated_state(|_, session_id| {
            let mut child = std::process::Command::new("/bin/sleep")
                .arg("60")
                .spawn()
                .expect("spawn non-parent identity fixture");
            let error = register_shell_hook_instance(child.id(), ShellHookFamily::Bash, session_id)
                .expect_err("a non-parent process must not be registered as the shell");
            assert!(
                error.contains("actual parent"),
                "unexpected non-parent error: {error}"
            );
            child.kill().expect("terminate child identity fixture");
            child.wait().expect("reap child identity fixture");
        });
    }

    #[test]
    fn powershell_is_not_a_strict_receipt_boundary() {
        isolated_state(|_, session_id| {
            let command = "Write-Output receipt-boundary";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let prepared = prepare_execution(
                &verdict,
                &policy,
                command,
                session_id,
                CallerContext::Cli,
                ShellType::PowerShell,
                Duration::from_secs(2 * 60),
                Duration::from_secs(1),
            )
            .expect("prepare PowerShell decision");
            let error = create_shell_execution_receipt(
                &prepared,
                ShellReceiptChannel::PowerShell,
                true,
                false,
                Duration::from_secs(60),
            )
            .expect_err("PowerShell must not create strict execution receipts");
            assert!(
                error.contains("strict PowerShell execution receipts are unsupported"),
                "unexpected PowerShell boundary error: {error}"
            );
            assert!(ShellReceiptChannel::PowerShell.hook_family().is_err());
        });
    }

    #[test]
    fn invalid_bearer_token_creates_no_lock_file() {
        isolated_state(|_, _| {
            let directory = receipt_directory().expect("receipt directory");
            let durable_names = || {
                fs::read_dir(&directory)
                    .expect("read receipt directory")
                    .filter_map(Result::ok)
                    .map(|entry| entry.file_name())
                    .collect::<std::collections::BTreeSet<_>>()
            };
            assert_eq!(
                fs::read_dir(&directory)
                    .expect("empty receipt directory")
                    .filter_map(Result::ok)
                    .filter(|entry| entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.ends_with(".json")))
                    .count(),
                0
            );
            // Shell registration intentionally creates persistent global
            // registry/capability lock inodes before this test reaches the
            // invalid receipt bearer. Snapshot that authorized baseline: the
            // invariant is that the invalid token creates NOTHING new, not that
            // the shared receipt directory contains no protocol locks at all.
            let before = durable_names();
            let error = shell_execution_receipt_context(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                ShellReceiptChannel::Zsh,
            )
            .expect_err("uppercase bearer must be rejected");
            assert!(error.contains("lowercase hex"), "unexpected error: {error}");
            assert_eq!(
                durable_names(),
                before,
                "invalid bearer changed the durable receipt directory"
            );
        });
    }

    #[test]
    fn receipt_is_bound_to_channel_hook_instance_and_exact_command() {
        isolated_state_with_guard(|_, session_id, environment| {
            let command = "printf receipt-boundary";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            let hook_instance = std::env::var_os("_TIRITH_RECEIPT_INSTANCE")
                .expect("active hook instance was installed");

            assert!(
                shell_execution_receipt_context(&token, ShellReceiptChannel::BashPreexec,).is_err()
            );
            environment.set_env("_TIRITH_RECEIPT_INSTANCE", OTHER_HOOK_INSTANCE);
            assert!(shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh).is_err());
            environment.set_env("_TIRITH_RECEIPT_INSTANCE", hook_instance);

            arm_allow(&token);
            let changed_command = "printf receipt-boundary-changed";
            let fresh = prepare(&verdict, &policy, changed_command, session_id);
            let error = consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                changed_command,
                fresh,
                Duration::from_secs(1),
            )
            .expect_err("changed command must not consume receipt");
            assert!(
                error.contains("command changed"),
                "unexpected error: {error}"
            );
        });
    }

    #[test]
    fn token_keyed_binding_rejects_same_projection_different_secret() {
        isolated_state(|_, session_id| {
            let first_secret = format!("0x{}", "11".repeat(32));
            let second_secret = format!("0x{}", "22".repeat(32));
            let original = format!("PRIVATE_KEY={first_secret} cast block-number");
            let changed = format!("PRIVATE_KEY={second_secret} cast block-number");
            assert_eq!(
                crate::execution_state::privacy_projected_command_sha256(&original),
                crate::execution_state::privacy_projected_command_sha256(&changed),
                "fixture must differ only inside the privacy projection"
            );
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, &original, session_id, false);
            arm_allow(&token);
            let fresh = prepare(&verdict, &policy, &changed, session_id);
            let error = consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                &changed,
                fresh,
                Duration::from_secs(1),
            )
            .expect_err("a different raw secret must not consume the receipt");
            assert!(error.contains("command changed"), "{error}");
            let durable = fs::read_to_string(receipt_path(&token)).expect("durable receipt");
            assert!(!durable.contains(&first_secret), "{durable}");
            assert!(
                !durable.contains(&sha256_hex(original.as_bytes())),
                "{durable}"
            );
        });
    }

    #[test]
    fn legacy_v1_armed_receipt_is_deleted_without_promotion() {
        isolated_state(|_, session_id| {
            let secret = format!("0x{}", "11".repeat(32));
            let command = format!("PRIVATE_KEY={secret} cast block-number");
            let raw_digest = sha256_hex(command.as_bytes());
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, &command, session_id, false);
            arm_allow(&token);
            rewrite_as_legacy_v1(&token, &raw_digest);
            let durable = fs::read_to_string(receipt_path(&token)).expect("legacy armed receipt");
            assert!(
                durable.contains(&raw_digest),
                "legacy fixture lacks raw digest"
            );
            let generation = strict_generation(session_id);
            let fresh = prepare(&verdict, &policy, &command, session_id);
            let error = consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                &command,
                fresh,
                Duration::from_secs(1),
            )
            .expect_err("legacy armed receipt must retire, not execute");
            assert!(
                error.contains("rerun the command through fresh analysis"),
                "{error}"
            );
            assert!(
                !receipt_path(&token).exists(),
                "legacy receipt JSON survived"
            );
            assert!(
                !receipt_lock_path(&token).exists(),
                "legacy receipt lock survived"
            );
            assert_eq!(
                strict_generation(session_id),
                generation,
                "legacy receipt promoted"
            );
        });
    }

    #[test]
    fn legacy_v1_consuming_receipt_is_deleted_as_indeterminate_without_promotion() {
        isolated_state(|_, session_id| {
            let secret = format!("0x{}", "22".repeat(32));
            let command = format!("PRIVATE_KEY={secret} cast block-number");
            let raw_digest = sha256_hex(command.as_bytes());
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, &command, session_id, false);
            arm_allow(&token);
            let mut prepared = prepare(&verdict, &policy, &command, session_id);
            force_consuming(&token, &mut prepared);
            rewrite_as_legacy_v1(&token, &raw_digest);
            let durable =
                fs::read_to_string(receipt_path(&token)).expect("legacy consuming receipt");
            assert!(
                durable.contains(&raw_digest),
                "legacy fixture lacks raw digest"
            );
            let generation = strict_generation(session_id);
            let error = reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1),
            )
            .expect_err("legacy consuming outcome must be terminally indeterminate");
            assert!(
                error.contains("indeterminate consumption outcome"),
                "{error}"
            );
            assert!(error.contains("never replay"), "{error}");
            assert!(
                !receipt_path(&token).exists(),
                "legacy receipt JSON survived"
            );
            assert!(
                !receipt_lock_path(&token).exists(),
                "legacy receipt lock survived"
            );
            assert_eq!(
                strict_generation(session_id),
                generation,
                "legacy receipt promoted"
            );
        });
    }

    #[test]
    fn authenticated_schema_v2_raw_cwd_receipt_is_retired() {
        isolated_state(|_, session_id| {
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, "printf legacy-v2", session_id, false);
            arm_allow(&token);
            let raw_cwd_digest = legacy_raw_cwd_sha256();
            rewrite_as_legacy_v2(&token);
            let durable = fs::read_to_string(receipt_path(&token)).expect("schema-v2 receipt");
            assert!(
                durable.contains(&raw_cwd_digest),
                "legacy fixture lacks cwd oracle"
            );

            let error = shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh)
                .expect_err("authenticated schema-v2 receipt must retire");
            assert!(error.contains("retired for privacy"), "{error}");
            assert!(!receipt_path(&token).exists());
            assert!(!receipt_lock_path(&token).exists());
        });
    }

    #[test]
    fn downgraded_current_receipt_failing_legacy_seal_is_preserved() {
        isolated_state(|_, session_id| {
            let command = "printf downgrade-attack";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            let mut receipt: ShellReceipt = serde_json::from_slice(
                &fs::read(receipt_path(&token)).expect("read current receipt"),
            )
            .expect("parse current receipt");
            receipt.schema_version = LEGACY_RAW_COMMAND_RECEIPT_SCHEMA_VERSION;
            receipt.cwd_sha256 = Some(legacy_raw_cwd_sha256());
            receipt.cwd_binding_sha256 = None;
            receipt.command_sha256 = sha256_hex(command.as_bytes());
            receipt.command_binding_sha256 = None;
            // Deliberately do not refresh either token-keyed seal: changing a
            // mutable discriminator and making the JSON look historical must
            // never authorize deletion.
            replace_receipt_bytes(
                &token,
                &serde_json::to_vec(&receipt).expect("serialize downgraded receipt"),
            );

            let error = shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh)
                .expect_err("downgraded current receipt must fail authentication");
            assert!(error.contains("failed authentication"), "{error}");
            assert!(
                receipt_path(&token).exists(),
                "tampered receipt was deleted"
            );
            assert!(
                receipt_lock_path(&token).exists(),
                "tampered receipt lock was deleted"
            );
        });
    }

    #[test]
    fn a_removed_directory_is_bound_by_itself_and_not_by_its_old_name() {
        let mut environment = GlobalStateGuard::new().unwrap();
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("work");
        let binding = || current_cwd_binding_sha256("token").unwrap();
        fs::create_dir(&path).unwrap();
        environment.set_cwd(&path).unwrap();
        let named = binding();
        fs::remove_dir(&path).unwrap();
        assert!(std::env::current_dir().is_err());
        let removed = binding();
        assert_ne!(removed, named);

        // The name now leads to a new directory, but the shell isn't in it.
        fs::create_dir(&path).unwrap();
        assert_eq!(binding(), removed);
        environment.set_cwd(&path).unwrap();
        assert_ne!(binding(), removed);
        assert_ne!(current_cwd_binding_sha256("other").unwrap(), binding());
    }

    #[cfg(unix)]
    #[test]
    fn a_lost_path_is_resolved_through_every_link_that_is_left() {
        use std::os::unix::fs::symlink;
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("project/kept")).unwrap();
        fs::create_dir(root.join("home")).unwrap();
        symlink(root.join("project"), root.join("home/project")).unwrap();
        symlink("../project/gone", root.join("home/relative")).unwrap();
        symlink(root.join("home/relative"), root.join("home/twice")).unwrap();
        symlink("circle", root.join("home/circle")).unwrap();
        for (name, real) in [
            ("home/project/gone/deep", "project/gone/deep"),
            ("home/relative", "project/gone"),
            ("home/relative/deep", "project/gone/deep"),
            ("home/twice/deep", "project/gone/deep"),
            ("home/project/kept", "project/kept"),
            ("project/gone", "project/gone"),
            ("home/circle/deep", "home/circle/deep"),
        ] {
            assert_eq!(
                real_path_of_lost(root.join(name)),
                root.join(real),
                "{name}"
            );
        }
    }

    /// The directory may be gone when a hook ends a receipt it could not use.
    #[cfg(unix)]
    #[test]
    fn a_receipt_of_a_lost_directory_can_be_ended_by_its_name_but_not_used() {
        isolated_state_with_guard(|temporary, session_id, environment| {
            let command = "printf elsewhere";
            let real = temporary.path().canonicalize().unwrap();
            std::os::unix::fs::symlink(&real, real.join("alias")).unwrap();
            std::os::unix::fs::symlink("gone/work", real.join("to-work")).unwrap();
            let refusal = "shell execution receipt belongs to a different working directory";
            for end in ["discard", "reconcile"] {
                let policy = Policy::default();
                let token = create(&allow_verdict(), &policy, command, session_id, false);
                arm_allow(&token);
                if end == "reconcile" {
                    let mut prepared = prepare(&allow_verdict(), &policy, command, session_id);
                    force_consuming(&token, &mut prepared);
                }
                environment.set_env("PWD", real.join("gone/work"));
                {
                    let mut lost = lock_receipt(&token).unwrap();
                    lost.receipt.cwd_binding_sha256 = named_cwd_binding_sha256(&token);
                    lost.publish().unwrap();
                }
                let end_it = || {
                    if end == "discard" {
                        return discard_shell_execution_receipt(&token, ShellReceiptChannel::Zsh);
                    }
                    let committed = reconcile_shell_execution_receipt(
                        &token,
                        ShellReceiptChannel::Zsh,
                        DEFAULT_GATE_LOCK_TIMEOUT,
                    )?;
                    assert!(!committed);
                    Ok(())
                };
                for other in [real.as_path(), &real.join("gone"), Path::new("gone/work")] {
                    environment.set_env("PWD", other);
                    assert_eq!(end_it().unwrap_err(), refusal);
                }
                // The shell may know the directory by a link in its path, or by
                // one to the directory itself.
                let link = if end == "discard" {
                    "alias/gone/work"
                } else {
                    "to-work"
                };
                environment.set_env("PWD", real.join(link));
                let used = shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh);
                assert_eq!(used.map(|_| ()).unwrap_err(), refusal);
                end_it().unwrap();
                assert!(matches!(
                    lock_receipt(&token).unwrap().receipt.state,
                    ReceiptState::Discarded { .. }
                ));
            }
        });
    }

    #[test]
    fn current_receipts_use_token_keyed_non_oracle_cwd_bindings() {
        isolated_state(|_, session_id| {
            let policy = Policy::default();
            let verdict = allow_verdict();
            let first = create(&verdict, &policy, "printf cwd-one", session_id, false);
            let second = create(&verdict, &policy, "printf cwd-two", session_id, false);
            let read = |token: &str| -> ShellReceipt {
                serde_json::from_slice(&fs::read(receipt_path(token)).expect("read receipt"))
                    .expect("parse receipt")
            };
            let first_receipt = read(&first);
            let second_receipt = read(&second);
            assert!(first_receipt.cwd_sha256.is_none());
            assert!(second_receipt.cwd_sha256.is_none());
            assert_ne!(
                first_receipt.cwd_binding_sha256, second_receipt.cwd_binding_sha256,
                "the same cwd must not have a stable durable verifier"
            );
            let raw_cwd_digest = legacy_raw_cwd_sha256();
            for token in [&first, &second] {
                let durable = fs::read_to_string(receipt_path(token)).expect("durable receipt");
                assert!(!durable.contains(&raw_cwd_digest), "{durable}");
                assert!(!durable.contains("\"cwd_sha256\""), "{durable}");
                assert!(durable.contains("\"cwd_binding_sha256\""), "{durable}");
            }
        });
    }

    #[test]
    fn schema_v3_receipt_without_exact_binding_fails_closed_without_retirement() {
        isolated_state(|_, session_id| {
            let command = "printf missing-binding";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            let mut receipt: ShellReceipt = serde_json::from_slice(
                &fs::read(receipt_path(&token)).expect("read current receipt"),
            )
            .expect("parse current receipt");
            receipt.command_binding_sha256 = None;
            replace_receipt_bytes(
                &token,
                &serde_json::to_vec(&receipt).expect("serialize missing-binding receipt"),
            );
            let error = shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh)
                .expect_err("schema-v3 receipt without binding must fail closed");
            assert!(error.contains("lacks its exact command binding"), "{error}");
            assert!(
                receipt_path(&token).exists(),
                "current corrupt receipt was downgraded"
            );
            assert!(
                receipt_lock_path(&token).exists(),
                "current corrupt lock was deleted"
            );
        });
    }

    #[test]
    fn approval_and_strict_warning_acknowledgement_are_independent_requirements() {
        isolated_state(|_, session_id| {
            let command = "printf approval-and-warning";
            let policy = Policy {
                strict_warn: true,
                ..Policy::default()
            };
            let verdict = warning_verdict(true, Some("block"));
            let token = create(&verdict, &policy, command, session_id, true);

            let error = arm_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Some(ShellApprovalOutcome::Granted),
                false,
            )
            .expect_err("approval must not satisfy warning acknowledgement");
            assert!(error.contains("warning acknowledgement"));

            arm_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Some(ShellApprovalOutcome::Granted),
                true,
            )
            .expect("arm with both independent proofs");
            let fresh = prepare(&verdict, &policy, command, session_id);
            assert!(consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                fresh,
                Duration::from_secs(1),
            )
            .is_ok());
        });
    }

    #[test]
    fn strict_override_cannot_create_warn_receipt_without_frozen_ack_requirement() {
        isolated_state(|_, session_id| {
            let command = "printf strict-override";
            let policy = Policy::default();
            let verdict = warning_verdict(false, None);
            let prepared = prepare(&verdict, &policy, command, session_id);
            let error = create_shell_execution_receipt(
                &prepared,
                ShellReceiptChannel::Zsh,
                true,
                true,
                Duration::from_secs(60),
            )
            .expect_err("strict override must require a frozen warning acknowledgement");
            assert!(error.contains("acknowledgement requirement"));
        });
    }

    #[test]
    fn block_receipt_is_never_armable_by_approval_or_allow_fallback() {
        isolated_state(|_, session_id| {
            let command = "printf blocked";
            let policy = Policy::default();
            let verdict = block_verdict_with_allow_fallback();
            let prepared = prepare(&verdict, &policy, command, session_id);
            assert_eq!(prepared.draft.decision.action, Action::Block);
            assert!(
                !prepared.draft.decision.requires_approval,
                "final approval normalization must make Block terminal"
            );
            assert!(prepared.draft.effective_verdict.approval_fallback.is_none());
            let token = create_shell_execution_receipt(
                &prepared,
                ShellReceiptChannel::Zsh,
                true,
                false,
                Duration::from_secs(60),
            )
            .expect("create normalized block receipt");

            for outcome in [
                ShellApprovalOutcome::Granted,
                ShellApprovalOutcome::TimedOut,
            ] {
                let error = arm_shell_execution_receipt(
                    &token,
                    ShellReceiptChannel::Zsh,
                    Some(outcome),
                    false,
                )
                .expect_err("unbypassed block must remain terminal");
                assert!(error.contains("blocked shell decision"));
            }
        });
    }

    #[test]
    fn fresh_analysis_allows_only_timing_drift() {
        isolated_state(|_, session_id| {
            let command = "printf timing-drift";
            let policy = Policy::default();
            let original = allow_verdict();
            let token = create(&original, &policy, command, session_id, false);
            arm_allow(&token);

            let mut timing_only = original.clone();
            timing_only.timings_ms = Timings {
                tier0_ms: 1.25,
                tier1_ms: 2.5,
                tier2_ms: Some(3.75),
                tier3_ms: Some(4.0),
                total_ms: 11.5,
            };
            let fresh = prepare(&timing_only, &policy, command, session_id);
            assert!(consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                fresh,
                Duration::from_secs(1),
            )
            .is_ok());

            let changed_token = create(&original, &policy, command, session_id, false);
            arm_allow(&changed_token);
            let mut semantic_change = original;
            semantic_change.tier_reached = 2;
            let fresh = prepare(&semantic_change, &policy, command, session_id);
            let error = consume_shell_execution_receipt(
                &changed_token,
                ShellReceiptChannel::Zsh,
                command,
                fresh,
                Duration::from_secs(1),
            )
            .expect_err("security-relevant verdict drift must fail closed");
            assert!(
                error.contains("decision changed"),
                "unexpected error: {error}"
            );
        });
    }

    #[test]
    fn receipt_files_fail_closed_on_seal_json_shape_mode_link_and_size_attacks() {
        isolated_state(|_, session_id| {
            let command = "printf tamper-fixture";
            let policy = Policy::default();
            let verdict = allow_verdict();

            let immutable_tamper = create(&verdict, &policy, command, session_id, false);
            let mut value: serde_json::Value = serde_json::from_slice(
                &fs::read(receipt_path(&immutable_tamper)).expect("read tamper receipt"),
            )
            .expect("parse tamper receipt");
            value["command_redacted_preview"] = serde_json::Value::String("changed".to_string());
            replace_receipt_bytes(
                &immutable_tamper,
                &serde_json::to_vec(&value).expect("serialize tampered receipt"),
            );
            assert!(
                shell_execution_receipt_context(&immutable_tamper, ShellReceiptChannel::Zsh,)
                    .is_err()
            );

            let state_tamper = create(&verdict, &policy, command, session_id, false);
            let mut value: serde_json::Value = serde_json::from_slice(
                &fs::read(receipt_path(&state_tamper)).expect("read state receipt"),
            )
            .expect("parse state receipt");
            value["state"] = serde_json::json!({
                "status": "discarded",
                "finished_unix_ms": 1,
            });
            replace_receipt_bytes(
                &state_tamper,
                &serde_json::to_vec(&value).expect("serialize state-tampered receipt"),
            );
            assert!(
                shell_execution_receipt_context(&state_tamper, ShellReceiptChannel::Zsh).is_err()
            );

            let duplicate = create(&verdict, &policy, command, session_id, false);
            let json =
                fs::read_to_string(receipt_path(&duplicate)).expect("read duplicate receipt");
            replace_receipt_bytes(
                &duplicate,
                format!("{{\"schema_version\":1,{}", &json[1..]).as_bytes(),
            );
            assert!(shell_execution_receipt_context(&duplicate, ShellReceiptChannel::Zsh).is_err());

            let unknown = create(&verdict, &policy, command, session_id, false);
            let json = fs::read_to_string(receipt_path(&unknown)).expect("read unknown receipt");
            replace_receipt_bytes(
                &unknown,
                format!("{{\"unexpected_member\":true,{}", &json[1..]).as_bytes(),
            );
            assert!(shell_execution_receipt_context(&unknown, ShellReceiptChannel::Zsh).is_err());

            let bounded = create(&verdict, &policy, command, session_id, false);
            arm_allow(&bounded);
            let channel = ShellReceiptChannel::Zsh;
            assert_eq!(
                shell_execution_receipt_context(&bounded, channel)
                    .unwrap()
                    .channel(),
                channel
            );
            let path = receipt_path(&bounded);
            let mut bytes = fs::read(&path).unwrap();
            let ledger = test_receipt_ledger(session_id);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                shell_execution_receipt_context(&bounded, channel).unwrap_err(),
                "shell receipt is accessible by group/other"
            );
            assert_eq!(test_receipt_ledger(session_id), ledger);

            let linked = create(&verdict, &policy, command, session_id, false);
            let linked_path = receipt_path(&linked);
            let linked_target = linked_path.with_extension("target");
            fs::write(&linked_target, b"{}").expect("write symlink target");
            fs::set_permissions(&linked_target, fs::Permissions::from_mode(0o600))
                .expect("secure symlink target");
            fs::remove_file(&linked_path).expect("remove receipt before symlink replacement");
            symlink(&linked_target, &linked_path).expect("replace receipt with symlink");
            assert!(shell_execution_receipt_context(&linked, ShellReceiptChannel::Zsh).is_err());

            // Whitespace leaves the armed, sealed JSON otherwise identical.
            bytes.resize(RECEIPT_FILE_CAP as usize + 1, b' ');
            replace_receipt_bytes(&bounded, &bytes);
            assert_eq!(
                shell_execution_receipt_context(&bounded, channel).unwrap_err(),
                "shell receipt is empty or oversized"
            );
            assert_eq!(test_receipt_ledger(session_id), ledger);
            bytes.pop();
            replace_receipt_bytes(&bounded, &bytes);
            assert_eq!(
                shell_execution_receipt_context(&bounded, channel)
                    .unwrap()
                    .channel(),
                channel
            );
            let consume = || {
                consume_shell_execution_receipt(
                    &bounded,
                    channel,
                    command,
                    prepare(&verdict, &policy, command, session_id),
                    Duration::from_secs(1),
                )
            };
            assert_eq!(
                consume().unwrap(),
                PromotionOutcome::Committed { generation: 1 }
            );
            acknowledge_shell_execution_receipt(&bounded, channel).unwrap();
            let retired = test_receipt_ledger(session_id);
            assert_eq!(retired.generation, 2);
            assert_eq!(retired.unresolved.len(), 1);
            assert!(retired.confirmed.is_empty());
            acknowledge_shell_execution_receipt(&bounded, channel).unwrap();
            assert!(consume().unwrap_err().contains("acknowledged"));
            assert_eq!(test_receipt_ledger(session_id), retired);
        });
    }

    #[test]
    fn stale_pre_promotion_receipt_is_immediately_discardable_and_fresh_check_commits() {
        isolated_state(|_, session_id| {
            let command = "printf competing-shell-generation";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let winner = create(&verdict, &policy, command, session_id, false);
            let loser = create(&verdict, &policy, command, session_id, false);
            arm_allow(&winner);
            arm_allow(&loser);
            let stale = prepare(&verdict, &policy, command, session_id);
            let winner_prepared = prepare(&verdict, &policy, command, session_id);
            consume_shell_execution_receipt(
                &winner,
                ShellReceiptChannel::Zsh,
                command,
                winner_prepared,
                Duration::from_secs(1),
            )
            .expect("first contender commits");
            let committed_generation = strict_generation(session_id);

            let error = consume_shell_execution_receipt(
                &loser,
                ShellReceiptChannel::Zsh,
                command,
                stale,
                Duration::from_secs(1),
            )
            .expect_err("the other contender's prepared generation is stale");
            assert!(error.contains("execution decision is stale"), "{error}");
            assert!(matches!(
                lock_receipt(&loser)
                    .expect("read losing receipt")
                    .receipt
                    .state,
                ReceiptState::Armed { .. }
            ));
            assert_eq!(strict_generation(session_id), committed_generation);
            discard_shell_execution_receipt(&loser, ShellReceiptChannel::Zsh)
                .expect("no ledger promotion started: discard without a retry delay");
            assert!(consume_shell_execution_receipt(
                &loser,
                ShellReceiptChannel::Zsh,
                command,
                prepare(&verdict, &policy, command, session_id),
                Duration::from_secs(1),
            )
            .expect_err("discarded token cannot be reused")
            .contains("discarded"));

            let retry = create(&verdict, &policy, command, session_id, false);
            arm_allow(&retry);
            assert!(matches!(
                consume_shell_execution_receipt(
                    &retry,
                    ShellReceiptChannel::Zsh,
                    command,
                    prepare(&verdict, &policy, command, session_id),
                    Duration::from_secs(1),
                )
                .expect("an actual fresh check can commit immediately"),
                PromotionOutcome::Committed { .. }
            ));
            assert_eq!(strict_generation(session_id), committed_generation + 1);
        });
    }

    #[test]
    fn first_consume_lock_timeout_does_not_mark_receipt_consuming() {
        isolated_state(|_, session_id| {
            let command = "printf contended-shell-lock";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            arm_allow(&token);
            let prepared = prepare(&verdict, &policy, command, session_id);
            let path = crate::session_warnings::session_lock_path(session_id)
                .expect("strict session lock path");
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .expect("open strict session lock");
            fs2::FileExt::lock_exclusive(&file).expect("hold competing owner");
            let error = consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                prepared,
                Duration::from_millis(20),
            )
            .expect_err("bounded lock acquisition refuses contention");
            fs2::FileExt::unlock(&file).expect("release competing owner");
            assert!(error.contains("timed out"), "{error}");
            assert!(matches!(
                lock_receipt(&token)
                    .expect("read contended receipt")
                    .receipt
                    .state,
                ReceiptState::Armed { .. }
            ));
            discard_shell_execution_receipt(&token, ShellReceiptChannel::Zsh)
                .expect("discard a known pre-promotion failure immediately");
            assert_eq!(strict_generation(session_id), 0);
        });
    }

    #[test]
    fn reconcile_abandons_missing_consuming_transition_without_waiting_for_retry_window() {
        isolated_state(|_, session_id| {
            let command = "printf abandoned-old-consuming-receipt";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            arm_allow(&token);
            let mut prepared = prepare(&verdict, &policy, command, session_id);
            force_consuming(&token, &mut prepared);
            // This is also the state persisted by older clients before a
            // stale-generation acquisition failed. An unrelated commit must
            // not prevent safe non-authorizing abandonment of this attempt.
            let other = create(&verdict, &policy, command, session_id, false);
            arm_allow(&other);
            consume_shell_execution_receipt(
                &other,
                ShellReceiptChannel::Zsh,
                command,
                prepare(&verdict, &policy, command, session_id),
                Duration::from_secs(1),
            )
            .expect("other shell advances the shared ledger");
            let generation = strict_generation(session_id);
            assert!(!reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1),
            )
            .expect("exact transition is absent, not committed"));
            assert!(matches!(
                lock_receipt(&token)
                    .expect("read abandoned receipt")
                    .receipt
                    .state,
                ReceiptState::Discarded { .. }
            ));
            discard_shell_execution_receipt(&token, ShellReceiptChannel::Zsh)
                .expect("the hook's reconcile-or-discard sequence clears recovery state");
            assert!(consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                prepare(&verdict, &policy, command, session_id),
                Duration::from_secs(1),
            )
            .expect_err("abandonment can never authorize a retry")
            .contains("discarded"));
            assert_eq!(strict_generation(session_id), generation);
        });
    }

    #[test]
    fn reconcile_missing_transition_requires_ledger_lock_before_abandoning() {
        isolated_state(|_, session_id| {
            let command = "printf uncertain-locked-consuming-receipt";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            arm_allow(&token);
            let mut prepared = prepare(&verdict, &policy, command, session_id);
            force_consuming(&token, &mut prepared);
            let original = fs::read(receipt_path(&token)).expect("original consuming bytes");
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(crate::session_warnings::session_lock_path(session_id).unwrap())
                .expect("open strict session lock");
            fs2::FileExt::lock_exclusive(&file).expect("hold unknown ledger owner");
            let error = reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_millis(20),
            )
            .expect_err("an unavailable ledger cannot prove absence");
            fs2::FileExt::unlock(&file).expect("release unknown ledger owner");
            assert!(error.contains("timed out"), "{error}");
            assert_eq!(fs::read(receipt_path(&token)).unwrap(), original);
            assert!(discard_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).is_err());
        });
    }

    #[test]
    fn reconcile_missing_transition_requires_authenticated_channel_and_state() {
        isolated_state(|_, session_id| {
            let command = "printf authenticated-consuming-cleanup";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            arm_allow(&token);
            let mut prepared = prepare(&verdict, &policy, command, session_id);
            force_consuming(&token, &mut prepared);
            let original = fs::read(receipt_path(&token)).expect("original sealed receipt");
            assert!(reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Fish,
                Duration::from_secs(1),
            )
            .is_err());
            assert_eq!(fs::read(receipt_path(&token)).unwrap(), original);
            let mut value: serde_json::Value = serde_json::from_slice(&original).unwrap();
            value["state"]["evidence_id"] = serde_json::Value::String("changed-evidence".into());
            let altered = serde_json::to_vec(&value).unwrap();
            replace_receipt_bytes(&token, &altered);
            assert!(reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1),
            )
            .is_err());
            assert_eq!(fs::read(receipt_path(&token)).unwrap(), altered);
            assert_eq!(strict_generation(session_id), 0);
        });
    }

    #[test]
    fn missing_consuming_transition_can_retry_before_explicit_abandonment() {
        isolated_state(|_, session_id| {
            let command = "printf retry-unacknowledged-pre-promotion";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            arm_allow(&token);
            let mut prepared = prepare(&verdict, &policy, command, session_id);
            force_consuming(&token, &mut prepared);
            assert!(matches!(
                consume_shell_execution_receipt(
                    &token,
                    ShellReceiptChannel::Zsh,
                    command,
                    prepare(&verdict, &policy, command, session_id),
                    Duration::from_secs(1),
                )
                .expect("unacknowledged pre-promotion retry remains supported"),
                PromotionOutcome::Committed { .. }
            ));
            assert!(reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1),
            )
            .expect("committed transition remains committed"));
            assert!(discard_shell_execution_receipt(&token, ShellReceiptChannel::Zsh).is_err());
            assert_eq!(strict_generation(session_id), 1);
        });
    }

    #[test]
    fn consuming_crash_reconciles_durable_commit_without_authorizing_replay() {
        isolated_state(|_, session_id| {
            let command = "printf durable-consuming-crash";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            arm_allow(&token);
            let mut prepared = prepare(&verdict, &policy, command, session_id);
            let evidence_id = force_consuming(&token, &mut prepared);

            let gate = ExecutionGate::acquire(
                prepared
                    .into_authorizable_draft()
                    .expect("authorizable crash draft"),
                Duration::from_secs(1),
            )
            .expect("acquire crash-simulation gate");
            assert!(matches!(
                gate.promote_shell_unresolved(evidence_id)
                    .expect("durably promote before simulated crash"),
                PromotionOutcome::Committed { .. }
            ));

            assert!(reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1),
            )
            .expect("reconcile committed receipt"));
            assert!(reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1),
            )
            .expect("idempotently reconcile terminal receipt"));
            assert!(shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh).is_err());
        });
    }

    #[test]
    fn missing_consuming_transition_retries_only_inside_bounded_window() {
        isolated_state(|_, session_id| {
            let command = "printf missing-consuming-transition";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            arm_allow(&token);
            let mut prepared = prepare(&verdict, &policy, command, session_id);
            force_consuming(&token, &mut prepared);

            let mut locked = lock_receipt(&token).expect("lock consuming receipt for aging");
            match &mut locked.receipt.state {
                ReceiptState::Consuming {
                    consuming_unix_ms, ..
                } => {
                    let retry_window_ms =
                        u64::try_from(CONSUMING_RETRY_WINDOW.as_millis()).unwrap_or(u64::MAX);
                    *consuming_unix_ms = unix_time_ms()
                        .expect("current time")
                        .saturating_sub(retry_window_ms.saturating_add(1));
                }
                state => panic!("expected consuming receipt, got {state:?}"),
            }
            locked.publish().expect("publish aged consuming receipt");
            drop(locked);

            let fresh = prepare(&verdict, &policy, command, session_id);
            let error = consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                fresh,
                Duration::from_secs(1),
            )
            .expect_err("stale missing transition must not reauthorize execution");
            assert!(
                error.contains("too old to retry safely"),
                "unexpected error: {error}"
            );
            let error = shell_execution_receipt_context(&token, ShellReceiptChannel::Zsh)
                .expect_err("stale consuming receipt must become terminal");
            assert!(error.contains("discarded"), "unexpected error: {error}");
        });
    }

    #[test]
    fn in_window_retry_does_not_refresh_consuming_deadline() {
        isolated_state(|_, session_id| {
            let command = "printf bounded-consuming-retry";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            arm_allow(&token);
            let mut prepared = prepare(&verdict, &policy, command, session_id);
            force_consuming(&token, &mut prepared);
            let original_started = match lock_receipt(&token)
                .expect("read original consuming receipt")
                .receipt
                .state
            {
                ReceiptState::Consuming {
                    consuming_unix_ms, ..
                } => consuming_unix_ms,
                state => panic!("expected consuming receipt, got {state:?}"),
            };

            let state_lock_path = crate::session_warnings::session_lock_path(session_id)
                .expect("strict session lock path");
            let state_lock = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&state_lock_path)
                .expect("open strict session lock");
            // Preparation now snapshots strict state under this same stable
            // lock. Prepare first, then hold the lock only across the consume
            // retry whose deadline this test exercises.
            let fresh = prepare(&verdict, &policy, command, session_id);
            fs2::FileExt::lock_exclusive(&state_lock).expect("hold strict session lock");
            let error = consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                fresh,
                Duration::from_millis(20),
            )
            .expect_err("held session lock must interrupt retry promotion");
            assert!(error.contains("timed out"), "unexpected error: {error}");
            fs2::FileExt::unlock(&state_lock).expect("release strict session lock");

            let retry_started = match lock_receipt(&token)
                .expect("read retried consuming receipt")
                .receipt
                .state
            {
                ReceiptState::Consuming {
                    consuming_unix_ms, ..
                } => consuming_unix_ms,
                state => panic!("expected consuming receipt, got {state:?}"),
            };
            assert_eq!(
                retry_started, original_started,
                "a failed retry extended its one-shot recovery window"
            );
        });
    }

    #[test]
    fn durable_replay_conflict_cannot_reconcile_as_success() {
        isolated_state(|_, session_id| {
            let command = "printf durable-replay-conflict";
            let policy = Policy::default();
            let verdict = allow_verdict();
            let token = create(&verdict, &policy, command, session_id, false);
            arm_allow(&token);
            let (execution_id, evidence_id) = {
                let locked = lock_receipt(&token).expect("read armed conflict receipt");
                (
                    locked.receipt.execution_id.clone(),
                    evidence_id(&locked.receipt),
                )
            };

            // Simulate a transition that became durable while the receipt's
            // journal acknowledgement was lost before it entered Consuming.
            let mut prior = prepare(&verdict, &policy, command, session_id);
            prior
                .draft
                .replace_execution_id(execution_id)
                .expect("bind prior transition to receipt");
            let gate = ExecutionGate::acquire(
                prior
                    .into_authorizable_draft()
                    .expect("authorizable prior transition"),
                Duration::from_secs(1),
            )
            .expect("acquire prior transition gate");
            assert!(matches!(
                gate.promote_shell_unresolved(evidence_id)
                    .expect("publish prior transition"),
                PromotionOutcome::Committed { .. }
            ));

            let fresh = prepare(&verdict, &policy, command, session_id);
            let error = consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                fresh,
                Duration::from_secs(1),
            )
            .expect_err("idempotent durable transition must refuse a newly armed replay");
            assert!(
                error.contains("refusing replay"),
                "unexpected error: {error}"
            );
            assert!(matches!(
                lock_receipt(&token)
                    .expect("read terminal conflict")
                    .receipt
                    .state,
                ReceiptState::Conflict { .. }
            ));
            let retry = prepare(&verdict, &policy, command, session_id);
            let retry_error = consume_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                command,
                retry,
                Duration::from_secs(1),
            )
            .expect_err("terminal conflict must refuse every later retry");
            assert!(
                retry_error.contains("identity conflict"),
                "unexpected terminal retry error: {retry_error}"
            );
            let reconcile_error = reconcile_shell_execution_receipt(
                &token,
                ShellReceiptChannel::Zsh,
                Duration::from_secs(1),
            )
            .expect_err("terminal conflict must never become committed success");
            assert!(
                reconcile_error.contains("identity conflict"),
                "unexpected error: {reconcile_error}"
            );
        });
    }

    fn fake_executable(dir: &Path) -> PathBuf {
        let target = dir.join("tirith-real");
        fs::write(&target, b"#!/bin/sh\n").expect("write fake executable");
        let mut permissions = fs::metadata(&target)
            .expect("inspect fake executable")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&target, permissions).expect("mark fake executable executable");
        target
    }

    #[test]
    fn identity_for_launch_path_resolves_symlinked_launch_paths() {
        let temporary = tempfile::tempdir().expect("temp dir");
        let target = fake_executable(temporary.path());
        let link = temporary.path().join("tirith-link");
        symlink(&target, &link).expect("create launch-path symlink");

        let via_link = identity_for_launch_path(&link).expect("symlinked launch path must resolve");
        let direct = identity_for_launch_path(&target).expect("direct launch path must resolve");
        assert_eq!(via_link, direct);
    }

    #[test]
    fn executable_identity_at_still_refuses_symlinks() {
        let temporary = tempfile::tempdir().expect("temp dir");
        let target = fake_executable(temporary.path());
        let link = temporary.path().join("tirith-link");
        symlink(&target, &link).expect("create launch-path symlink");

        let error = executable_identity_at(&link)
            .expect_err("O_NOFOLLOW open must reject an unresolved symlink");
        assert!(
            error.contains("open current Tirith executable"),
            "unexpected error: {error}"
        );
    }
}
