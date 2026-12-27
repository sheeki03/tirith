//! `tirith verify-self`, `tirith update`, and `tirith version --provenance`.
//!
//! Verify tirith's OWN integrity and update tirith itself. Network access only
//! on explicit invocation. Honesty is load-bearing: a `verify-self` that cannot
//! fully verify says so and never falsely reports "verified", and `update` never
//! self-modifies a package-manager-managed install.

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{collections::BTreeSet, marker::PhantomData};

use tirith_core::selfupdate::{self, InstallMethod, Provenance, SemVer, VerificationStatus};

#[path = "lifecycle.rs"]
mod lifecycle;
#[path = "release_compatibility.rs"]
mod release_compatibility;

pub(crate) fn gather_lifecycle_facts() -> lifecycle::LifecycleFacts {
    lifecycle::gather(&gather_cli_provenance(), None)
}

pub(crate) fn inherited_integration_version() -> Option<String> {
    lifecycle::inherited_integration_version()
}

/// GitHub repository slug for tirith releases.
const REPO: &str = "sheeki03/tirith";
/// HTTP timeout for the small GitHub API metadata request.
const API_TIMEOUT_SECS: u64 = 20;
/// HTTP timeout for downloading a release archive / checksum file.
const DOWNLOAD_TIMEOUT_SECS: u64 = 120;
/// Hard cap on a downloaded release archive (binary + completions + man).
const MAX_ARCHIVE_SIZE: u64 = 64 * 1024 * 1024;
/// Hard cap on `checksums.txt` / signature / certificate files.
const MAX_METADATA_SIZE: u64 = 256 * 1024;
/// Exact keyless signer workflow. The requested release tag is appended at
/// verification time so a signature made by another workflow or for another
/// tag cannot authorize these bytes.
const COSIGN_WORKFLOW_IDENTITY: &str =
    "https://github.com/sheeki03/tirith/.github/workflows/release.yml@refs/tags/";
/// cosign OIDC issuer — the GitHub Actions OIDC provider.
const COSIGN_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Opaque, exact-operation authorization retained for every effect in one
/// self-integrity transaction. The task permit is consumed once, before the
/// first network/temp effect, and this lease rechecks the exact operation and
/// receipt deadline immediately before each later effect.
struct RetainedSelfAuthorization<B: tirith_core::task_boundary::BoundaryMarker> {
    envelope: tirith_core::task::TaskEnvelopeInput,
    effects: BTreeSet<tirith_core::effects::CommandEffectKind>,
    lease: tirith_core::task_boundary::TaskBoundaryEffectLease<B>,
    marker: PhantomData<fn() -> B>,
}

impl<B: tirith_core::task_boundary::BoundaryMarker> RetainedSelfAuthorization<B> {
    fn operation(&self) -> tirith_core::task_boundary::BoundaryOperation<'_> {
        tirith_core::task_boundary::BoundaryOperation {
            boundary: B::BOUNDARY,
            envelope: &self.envelope,
            adapter: tirith_core::task::IngressAdapter::OperatorIngest,
            boundary_effects: self.effects.clone(),
        }
    }

    fn authorize_effect(&self) -> Result<(), String> {
        self.lease
            .authorize_effect_at(&self.operation(), jiff::Timestamp::now())
            .map_err(|error| format!("task authorization is no longer valid: {error}"))
    }
}

trait SelfEffectAuthorization {
    fn authorize_effect(&self) -> Result<(), String>;
}

impl<B: tirith_core::task_boundary::BoundaryMarker> SelfEffectAuthorization
    for RetainedSelfAuthorization<B>
{
    fn authorize_effect(&self) -> Result<(), String> {
        RetainedSelfAuthorization::authorize_effect(self)
    }
}

fn self_boundary_envelope(
    kind: &str,
    projection: serde_json::Value,
    destination: Option<&Path>,
) -> Result<tirith_core::task::TaskEnvelopeInput, String> {
    let projection = serde_json::json!({
        "binding_version": 1,
        "kind": kind,
        "transaction": projection,
    });
    let digest = tirith_core::command_card::sha256_hex(
        tirith_core::audit::canonical_json_for_hash(&projection).as_bytes(),
    );
    let source = tirith_core::task::TaskSourceInput {
        claimed_source: tirith_core::task::SourceKind::Unknown,
        content: format!("tirith-{kind}-operation:v1:sha256:{digest}"),
        locator: None,
        receipt: None,
    };
    let action = match destination {
        Some(path) => tirith_core::task::ProposedAction::ConfigWrite {
            path: path
                .to_str()
                .ok_or_else(|| "self-update destination must be valid UTF-8".to_string())?
                .to_string(),
        },
        None => tirith_core::task::ProposedAction::Narrative {
            text: kind.to_string(),
        },
    };
    Ok(tirith_core::task::TaskEnvelopeInput {
        task_id: None,
        sources: vec![source],
        actions: vec![action],
        requested_effects: BTreeSet::new(),
    })
}

/// Only a read-only CLI dry run may suppress durable task-boundary recording.
/// The decision, permit consumption and retained effect checks are identical.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SelfAuthorizationAudit {
    Record,
    Preview,
}

fn prepare_self_authorization<B: tirith_core::task_boundary::BoundaryMarker>(
    envelope: tirith_core::task::TaskEnvelopeInput,
    effects: BTreeSet<tirith_core::effects::CommandEffectKind>,
) -> Result<RetainedSelfAuthorization<B>, String> {
    prepare_self_authorization_with_audit::<B>(envelope, effects, SelfAuthorizationAudit::Record)
}

fn prepare_self_authorization_with_audit<B: tirith_core::task_boundary::BoundaryMarker>(
    envelope: tirith_core::task::TaskEnvelopeInput,
    effects: BTreeSet<tirith_core::effects::CommandEffectKind>,
    audit: SelfAuthorizationAudit,
) -> Result<RetainedSelfAuthorization<B>, String> {
    let policy = tirith_core::policy::Policy::discover_local_only(None);
    prepare_self_authorization_with_policy_and_audit::<B>(
        envelope,
        effects,
        &policy.task_gate,
        audit,
    )
}

#[cfg(test)]
fn prepare_self_authorization_with_policy<B: tirith_core::task_boundary::BoundaryMarker>(
    envelope: tirith_core::task::TaskEnvelopeInput,
    effects: BTreeSet<tirith_core::effects::CommandEffectKind>,
    gate: &tirith_core::web3_policy::TaskGatePolicy,
) -> Result<RetainedSelfAuthorization<B>, String> {
    prepare_self_authorization_with_policy_and_audit::<B>(
        envelope,
        effects,
        gate,
        SelfAuthorizationAudit::Record,
    )
}

fn prepare_self_authorization_with_policy_and_audit<
    B: tirith_core::task_boundary::BoundaryMarker,
>(
    envelope: tirith_core::task::TaskEnvelopeInput,
    effects: BTreeSet<tirith_core::effects::CommandEffectKind>,
    gate: &tirith_core::web3_policy::TaskGatePolicy,
    audit: SelfAuthorizationAudit,
) -> Result<RetainedSelfAuthorization<B>, String> {
    let operation = tirith_core::task_boundary::BoundaryOperation {
        boundary: B::BOUNDARY,
        envelope: &envelope,
        adapter: tirith_core::task::IngressAdapter::OperatorIngest,
        boundary_effects: effects.clone(),
    };
    let pending = tirith_core::task_boundary::prepare_locally_derived_boundary_authorization::<B>(
        &operation,
        gate,
        &tirith_core::task_analysis::TaskAnalysisContext::default(),
    );
    let assessment = match &pending {
        Ok(pending) => Some(pending.assessment()),
        Err(error) => error.assessment(),
    };
    if let Some(assessment) = assessment.filter(|_| audit == SelfAuthorizationAudit::Record) {
        if let Err(error) = tirith_core::audit::log_task_boundary_assessment(assessment) {
            tirith_core::audit::audit_diagnostic(format!(
                "self-integrity task-boundary audit append failed: {error}"
            ));
        }
    }
    let permit = pending
        .map_err(|error| format!("task gate refused before any self-integrity effect: {error}"))?
        .consume_default_for_operation(&operation, jiff::Timestamp::now())
        .map_err(|error| format!("task authorization could not be consumed: {error}"))?;
    let lease = permit
        .into_effect_lease_at(&operation, jiff::Timestamp::now())
        .map_err(|error| format!("task authorization is no longer valid: {error}"))?;
    Ok(RetainedSelfAuthorization {
        envelope,
        effects,
        lease,
        marker: PhantomData,
    })
}

/// Task-gate authorization for the dashboard's ThreatDB refresh. The decision
/// is audited like every self-integrity operation, and its retained lease is
/// rechecked immediately before each database publication.
pub(crate) struct ThreatDbRefreshAuthorization(
    RetainedSelfAuthorization<tirith_core::task_boundary::SelfUpdateBoundary>,
);

impl ThreatDbRefreshAuthorization {
    pub(crate) fn revalidate(&self) -> Result<(), String> {
        self.0.authorize_effect()
    }
}

pub(crate) fn authorize_threatdb_refresh() -> Result<ThreatDbRefreshAuthorization, String> {
    prepare_self_authorization::<tirith_core::task_boundary::SelfUpdateBoundary>(
        self_boundary_envelope(
            "browser-threatdb-refresh",
            serde_json::json!({"force": false}),
            None,
        )?,
        update_effects(false, false),
    )
    .map(ThreatDbRefreshAuthorization)
}

/// System and package-manager roots must never gain self-replacement authority
/// merely because `HERMES_HOME` names them.
#[cfg(unix)]
fn hermes_root_is_denied(root: &Path) -> bool {
    let denied_exact = [
        "/",
        "/bin",
        "/sbin",
        "/usr",
        "/usr/bin",
        "/usr/sbin",
        "/usr/local",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/System",
        "/Library",
        "/Applications",
        "/opt/homebrew",
        "/home/linuxbrew/.linuxbrew",
        "/nix",
    ];
    denied_exact.iter().any(|denied| root == Path::new(denied))
        || root.starts_with("/nix/store")
        || root.starts_with("/nix/var/nix/profiles")
        || root.starts_with("/opt/homebrew/Cellar")
        || root.starts_with("/home/linuxbrew/.linuxbrew/Cellar")
}

/// Resolve the one Hermes data root whose private cached binary may be treated
/// as self-replaceable. An explicit `HERMES_HOME` wins; otherwise Hermes uses
/// `~/.hermes`. The root must already be an absolute, lexically-normal path and
/// must not be a system/package-manager root.
#[cfg(unix)]
fn configured_hermes_root(
    configured: Option<&std::ffi::OsStr>,
    home: Option<&Path>,
) -> Option<PathBuf> {
    use std::path::Component;

    let root = match configured {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        Some(_) => return None,
        None => home?.join(".hermes"),
    };
    if !root.is_absolute() {
        return None;
    }

    let mut normalized = PathBuf::new();
    for component in root.components() {
        match component {
            Component::RootDir | Component::Normal(_) => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    // Reject aliases such as `/safe/./root` instead of silently granting a
    // different spelling authority over the running executable.
    if normalized.as_os_str() != root.as_os_str() {
        return None;
    }

    if hermes_root_is_denied(&root) {
        return None;
    }
    Some(root)
}

#[cfg(unix)]
fn hermes_owned_directory(path: &Path, effective_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.file_type().is_dir()
            && metadata.uid() == effective_uid
            && metadata.mode() & 0o022 == 0
            && tirith_core::trusted_child::validate_unix_trusted_path_acl(path, true).is_ok()
    })
}

#[cfg(unix)]
fn hermes_owned_executable(path: &Path, effective_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    std::fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.file_type().is_file()
            && metadata.uid() == effective_uid
            && metadata.mode() & 0o022 == 0
            && metadata.mode() & 0o111 != 0
            && tirith_core::trusted_child::validate_unix_trusted_path_acl(path, false).is_ok()
    })
}

#[cfg(unix)]
fn cargo_install_metadata_exists(root: &Path) -> bool {
    [".crates.toml", ".crates2.json"]
        .iter()
        .any(|name| std::fs::symlink_metadata(root.join(name)).is_ok())
}

/// Prove that the running canonical executable is exactly a safely owned Hermes
/// release cache. Every traversed directory and the executable must be
/// same-UID, non-symlink, and free of mode-bit or ACL write grants to other
/// principals.
#[cfg(unix)]
fn hermes_install_path_is_proven(canonical_binary: &Path, root: Option<&Path>) -> bool {
    use std::path::Component;

    if !canonical_binary.is_absolute() {
        return false;
    }
    let Some(root) = root else {
        return false;
    };
    // SAFETY: geteuid has no preconditions and does not mutate memory.
    let effective_uid = unsafe { libc::geteuid() };
    if !hermes_owned_directory(root, effective_uid) {
        return false;
    }
    let Ok(canonical_root) = root.canonicalize() else {
        return false;
    };
    if hermes_root_is_denied(&canonical_root) {
        return false;
    }
    let Ok(relative) = canonical_binary.strip_prefix(&canonical_root) else {
        return false;
    };
    let components = relative.components().collect::<Vec<_>>();

    let (candidate, directories, cargo_root) = match components.as_slice() {
        [Component::Normal(bin), Component::Normal(binary)]
            if *bin == std::ffi::OsStr::new("bin") && *binary == std::ffi::OsStr::new("tirith") =>
        {
            (
                root.join("bin").join("tirith"),
                vec![root.join("bin")],
                root.to_path_buf(),
            )
        }
        [Component::Normal(profiles), Component::Normal(profile), Component::Normal(bin), Component::Normal(binary)]
            if *profiles == std::ffi::OsStr::new("profiles")
                && *bin == std::ffi::OsStr::new("bin")
                && *binary == std::ffi::OsStr::new("tirith") =>
        {
            let profiles = root.join("profiles");
            let profile = profiles.join(profile);
            (
                profile.join("bin").join("tirith"),
                vec![profiles, profile.clone(), profile.join("bin")],
                profile,
            )
        }
        _ => return false,
    };

    !cargo_install_metadata_exists(&cargo_root)
        && directories
            .iter()
            .all(|directory| hermes_owned_directory(directory, effective_uid))
        && hermes_owned_executable(&candidate, effective_uid)
        && candidate.canonicalize().ok().as_deref() == Some(canonical_binary)
}

fn proven_hermes_root_from_environment(canonical_binary: &Path) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let configured = std::env::var_os("HERMES_HOME");
        let root = configured_hermes_root(configured.as_deref(), home::home_dir().as_deref());
        if hermes_install_path_is_proven(canonical_binary, root.as_deref()) {
            root
        } else {
            None
        }
    }
    #[cfg(not(unix))]
    {
        let _ = canonical_binary;
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliInstallOrigin {
    Standard,
    Hermes { root: PathBuf },
}

/// CLI-private install context. Hermes deliberately remains outside the public
/// `tirith-core` enum for patch-release compatibility, while this stable origin
/// prevents a failed later re-proof from falling through to generic privileged
/// `SelfManaged` behavior.
#[derive(Debug, Clone)]
struct CliProvenance {
    core: Provenance,
    origin: CliInstallOrigin,
}

impl CliProvenance {
    fn is_hermes_managed(&self) -> bool {
        matches!(&self.origin, CliInstallOrigin::Hermes { .. })
    }

    fn hermes_install_still_proven(&self) -> bool {
        if self.core.path_resolution_failed {
            return false;
        }
        #[cfg(unix)]
        {
            match (&self.origin, self.core.binary_path.as_deref()) {
                (CliInstallOrigin::Hermes { root }, Some(binary)) => {
                    hermes_install_path_is_proven(binary, Some(root))
                }
                _ => false,
            }
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

impl std::ops::Deref for CliProvenance {
    type Target = Provenance;

    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

fn install_method_token(provenance: &CliProvenance) -> &'static str {
    if provenance.is_hermes_managed() {
        "hermes"
    } else {
        provenance.core.install_method.as_str()
    }
}

fn gather_cli_provenance() -> CliProvenance {
    let raw_exe = std::env::current_exe().ok();
    // Resolve through symlinks / npm wrapper / Scoop shim so the install-method
    // classifier sees the real on-disk binary.
    let resolved = raw_exe
        .as_deref()
        .and_then(crate::cli::resolve_effective_tirith_target);
    // Fall back to the unresolved `current_exe()` path when resolution failed;
    // record it so consumers lower confidence (an unresolved symlink/wrapper
    // could misdetect the install method, including toward `SelfManaged`).
    let path_resolution_failed = resolved.is_none() && raw_exe.is_some();
    let binary_path = resolved.or(raw_exe);

    let binary_sha256 = binary_path.as_deref().and_then(hash_file_opt);

    let (install_method, origin) = match &binary_path {
        Some(p) => {
            let m = selfupdate::classify_install_method(
                p,
                !path_resolution_failed,
                &read_os_release_ids(),
            );
            let hermes_root = (!path_resolution_failed && m == InstallMethod::Unknown)
                .then(|| proven_hermes_root_from_environment(p))
                .flatten();
            if let Some(root) = hermes_root {
                (
                    InstallMethod::SelfManaged,
                    CliInstallOrigin::Hermes { root },
                )
            } else {
                (m, CliInstallOrigin::Standard)
            }
        }
        None => (InstallMethod::Unknown, CliInstallOrigin::Standard),
    };

    let dev_build =
        selfupdate::looks_like_dev_build(binary_path.as_deref(), cfg!(debug_assertions));

    CliProvenance {
        core: Provenance {
            version: env!("CARGO_PKG_VERSION").to_string(),
            binary_path,
            binary_sha256,
            target: selfupdate::release_target_triple().map(|s| s.to_string()),
            install_method,
            dev_build,
            path_resolution_failed,
        },
        origin,
    }
}

/// `tirith version --provenance`. Prints version, build info, install method,
/// and a verification status. With `provenance == false` it prints just the
/// version line (the plain `tirith version` behavior).
pub fn version(provenance: bool, json: bool) -> i32 {
    if !provenance {
        if json {
            let v = serde_json::json!({ "version": env!("CARGO_PKG_VERSION") });
            println!("{v}");
        } else {
            println!("tirith {}", env!("CARGO_PKG_VERSION"));
        }
        return 0;
    }

    let prov = gather_cli_provenance();
    // Offline: reports local facts and a local-only verdict. Full networked
    // verification is `verify-self`.
    let local_status = local_verification_status(&prov);

    if json {
        let v = serde_json::json!({
            "version": prov.version,
            "binary_path": prov.binary_path.as_ref().map(|p| p.display().to_string()),
            "binary_sha256": prov.binary_sha256,
            "target": prov.target,
            "install_method": install_method_token(&prov),
            "install_method_resolved": !prov.path_resolution_failed,
            "dev_build": prov.dev_build,
            "build_profile": if cfg!(debug_assertions) { "debug" } else { "release" },
            "verification_status": local_status.token(),
            "verification_detail": status_detail(&local_status),
            "lifecycle": lifecycle::gather(&prov, None),
        });
        match serde_json::to_string_pretty(&v) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("tirith: JSON serialization failed: {e}");
                return 1;
            }
        }
    } else {
        println!("tirith {}", prov.version);
        println!(
            "  build profile:   {}",
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
        );
        println!(
            "  target:          {}",
            prov.target.as_deref().unwrap_or("(unpublished platform)")
        );
        println!(
            "  binary:          {}",
            prov.binary_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "unknown".to_string())
        );
        if let Some(sha) = &prov.binary_sha256 {
            println!("  sha256:          {sha}");
        }
        println!("  install method:  {}", install_method_token(&prov));
        if prov.path_resolution_failed {
            println!(
                "  note:            the binary path could not be fully resolved; the install \
                 method above is a lower-confidence guess"
            );
        }
        println!("  verification:    {}", describe_status(&local_status));
        let lifecycle = lifecycle::gather(&prov, None);
        println!(
            "  loaded hook:     {} ({})",
            lifecycle
                .loaded_integration
                .version
                .as_deref()
                .unwrap_or("unknown"),
            lifecycle.loaded_integration.evidence
        );
        println!(
            "  reload:          {}",
            lifecycle.loaded_integration.reload_status
        );
        if lifecycle.multiple_binaries {
            println!("  PATH:            multiple resolved Tirith binaries; verify the target shell's selected installation");
        }
        if prov.dev_build {
            println!(
                "  note:            this is a local/dev build — run `tirith verify-self` \
                 against a release to verify provenance"
            );
        } else {
            println!("  note:            run `tirith verify-self` for full networked provenance verification");
        }
    }
    0
}

/// Read lowercased `ID`/`ID_LIKE` tokens from `/etc/os-release` for apt-vs-dnf
/// disambiguation. Empty vec on non-Linux or absent/unreadable file (caller then
/// leaves the method `Unknown`).
fn read_os_release_ids() -> Vec<String> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    let contents = match std::fs::read_to_string("/etc/os-release") {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let mut ids = Vec::new();
    for line in contents.lines() {
        let line = line.trim();
        let (key, value) = match line.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        if key != "ID" && key != "ID_LIKE" {
            continue;
        }
        // Values may be quoted; ID_LIKE is a space-separated list.
        let value = value.trim().trim_matches(['"', '\'']);
        for tok in value.split_whitespace() {
            let tok = tok.to_lowercase();
            if !tok.is_empty() && !ids.contains(&tok) {
                ids.push(tok);
            }
        }
    }
    ids
}

/// The verification verdict obtainable WITHOUT network access: structural facts
/// only. Full verification of an installed release requires `verify-self`.
fn local_verification_status(prov: &Provenance) -> VerificationStatus {
    if prov.dev_build {
        return VerificationStatus::Unverified {
            reason: "local/dev build — not an installed release, cannot verify against a \
                     release checksum"
                .to_string(),
        };
    }
    if prov.target.is_none() {
        return VerificationStatus::Unverified {
            reason: "this platform has no published tirith release artifact".to_string(),
        };
    }
    if SemVer::parse(&prov.version).is_none() {
        return VerificationStatus::Unverified {
            reason: format!(
                "version `{}` is not a parseable release version",
                prov.version
            ),
        };
    }
    VerificationStatus::Unverified {
        reason: "offline check — run `tirith verify-self` to verify against the signed release"
            .to_string(),
    }
}

// ===========================================================================
// verify-self
// ===========================================================================

/// Outcome of `run_verify_self`: verification status plus whether the run hit an
/// *operational* error (a local failure that prevented verification, e.g. tirith
/// could not read its own bytes). An operational error is distinct from an honest
/// [`VerificationStatus::Unverified`] (offline / dev build / unpublished
/// platform): the latter is a benign "cannot verify"; the former must exit
/// non-zero so a scripted `verify-self && deploy` does not proceed.
struct VerifySelfOutcome {
    status: VerificationStatus,
    operational_error: bool,
    /// Precise `verification_detail` to report instead of the generic
    /// [`status_detail`] — surfaces *why* the cosign signature was not checked
    /// (absent vs present-but-broken) on a checksum-only verification.
    detail_override: Option<String>,
}

impl VerifySelfOutcome {
    /// An honest verification verdict (no operational error).
    fn verdict(status: VerificationStatus) -> Self {
        VerifySelfOutcome {
            status,
            operational_error: false,
            detail_override: None,
        }
    }

    /// An operational error: surfaced as `Unverified` but flagged so
    /// `verify-self` exits non-zero.
    fn operational(reason: String) -> Self {
        VerifySelfOutcome {
            status: VerificationStatus::Unverified { reason },
            operational_error: true,
            detail_override: None,
        }
    }

    /// Attach a precise `verification_detail` override to this outcome.
    fn with_detail(mut self, detail: Option<String>) -> Self {
        self.detail_override = detail;
        self
    }
}

/// `tirith verify-self`. Verify the running binary against its release checksum
/// and signature where possible. Exit `0` on success OR an honest "unverified"
/// (dev build, offline, unpublished platform); `1` on a FAILED verification
/// (mismatch / bad signature), an operational error, or a JSON serialize failure.
pub fn verify_self(json: bool) -> i32 {
    let prov = gather_cli_provenance();
    let outcome = run_verify_self(&prov, prov.is_hermes_managed());
    let emit_rc = emit_verify_self(
        &prov,
        &outcome.status,
        outcome.detail_override.as_deref(),
        json,
    );
    let verdict_rc = match outcome.status {
        VerificationStatus::Failed { .. } => 1,
        // An operational error must fail the command (it is not a benign
        // "cannot verify") so `verify-self && deploy` does not proceed.
        _ if outcome.operational_error => 1,
        _ => 0,
    };
    verdict_rc.max(emit_rc)
}

/// For installs whose binary is legitimately NOT byte-identical to the generic
/// release artifact, the canonical-binary byte-compare in `verify-self` cannot
/// apply, so return an honest `Unverified` reason instead of a false `Failed`:
/// `cargo install` and the AUR compile from source. Returns `None` for installs
/// that DO ship the canonical release binary (`.deb`/apt, `.rpm`/dnf,
/// self-managed, Hermes, Homebrew, npm, Scoop) and must verify normally. Exhaustive (no
/// `_`) so a new install method forces a deliberate decision here. The release
/// workflow byte-compares both RPM executables against the canonical GNU
/// tarball before publishing, so DNF must never be carved out here again.
fn source_built_unverified_reason(method: &InstallMethod) -> Option<String> {
    match method {
        InstallMethod::Cargo => Some(
            "installed via `cargo install` (compiled from source) — there is no canonical \
             release binary to byte-compare against"
                .to_string(),
        ),
        InstallMethod::Aur => Some(
            "installed from the AUR (compiled from source by your AUR helper) — there is no \
             canonical release binary to byte-compare against"
                .to_string(),
        ),
        InstallMethod::Nix => Some(
            "installed from a Nix build; verify it through the owning flake/profile and Nix store integrity rather than comparing it with a prebuilt release".to_string(),
        ),
        InstallMethod::SelfManaged
        | InstallMethod::Homebrew
        | InstallMethod::Npm
        | InstallMethod::Scoop
        | InstallMethod::Chocolatey
        | InstallMethod::Mise
        | InstallMethod::Asdf
        | InstallMethod::Apt
        | InstallMethod::Dnf
        | InstallMethod::Unknown => None,
    }
}

fn mise_cargo_backend_is_recorded(binary: &Path) -> bool {
    let Some(bin) = binary
        .parent()
        .filter(|path| path.file_name().is_some_and(|name| name == "bin"))
    else {
        return false;
    };
    let Some(root) = bin.parent() else {
        return false;
    };
    let Ok(file) = std::fs::File::open(root.join(".crates2.json")) else {
        return false;
    };
    let mut bytes = Vec::new();
    if std::io::Read::take(file, 65537)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > 65536
    {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|document| {
            document
                .get("installs")
                .and_then(serde_json::Value::as_object)
                .cloned()
        })
        .is_some_and(|installs| {
            installs.iter().any(|(package, record)| {
                package.starts_with("tirith ")
                    && record["bins"]
                        .as_array()
                        .is_some_and(|bins| bins.iter().any(|bin| bin == "tirith"))
            })
        })
}

/// On a byte-compare MISMATCH (running binary differs from the verified release
/// artifact), decide whether it is expected-and-benign vs tampering. Only Homebrew
/// reaches here with a benign mismatch: homebrew-core builds tirith from source
/// (distributed as a bottle), so its binary is not the prebuilt release artifact,
/// while the `sheeki03/tap` formula pours the prebuilt binary and matches above
/// (VERIFIED). Every other method that reaches here ships the canonical prebuilt
/// binary (.deb/apt, .rpm/dnf, npm, Scoop, self-managed, Hermes), so for them a mismatch
/// IS tampering and stays `Failed`; the always-source-built methods (cargo/aur) are
/// pre-empted before the network fetch by `source_built_unverified_reason` and
/// never reach here. Exhaustive (no `_`) so a new method forces a decision.
fn benign_mismatch_reason(method: &InstallMethod) -> Option<String> {
    match method {
        InstallMethod::Homebrew => Some(
            "installed via Homebrew; the homebrew-core formula builds tirith from source \
             (distributed as a bottle), so the binary is not byte-identical to the prebuilt \
             release artifact. `brew install sheeki03/tap/tirith` pours the prebuilt, signed \
             binary that verifies."
                .to_string(),
        ),
        InstallMethod::SelfManaged
        | InstallMethod::Npm
        | InstallMethod::Scoop
        | InstallMethod::Chocolatey
        | InstallMethod::Nix
        | InstallMethod::Mise
        | InstallMethod::Asdf
        | InstallMethod::Apt
        | InstallMethod::Cargo
        | InstallMethod::Aur
        | InstallMethod::Dnf
        | InstallMethod::Unknown => None,
    }
}

/// Core of `verify-self`: the networked verification, kept separate so the
/// emit/exit logic is trivially correct.
fn run_verify_self(prov: &Provenance, hermes_managed: bool) -> VerifySelfOutcome {
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    let _ = hermes_managed;

    // 1. A dev build can never be matched against a release.
    if prov.dev_build {
        return VerifySelfOutcome::verdict(VerificationStatus::Unverified {
            reason: "this is a local/dev build (compiled from source, not installed from a \
                     release) — there is no release checksum to verify it against"
                .to_string(),
        });
    }

    // 1b. Source-built installs are not byte-identical to the generic release
    //     binary by design (cargo/AUR compile from source). Byte-comparing them
    //     to the generic tarball would falsely report "modified or replaced",
    //     so report an honest Unverified rather than a false Failed. Both
    //     `.deb`/apt and `.rpm`/dnf ship the canonical binary and therefore are
    //     NOT carved out here; they verify normally.
    if let Some(reason) = source_built_unverified_reason(&prov.install_method) {
        return VerifySelfOutcome::verdict(VerificationStatus::Unverified { reason });
    }
    if prov.install_method == InstallMethod::Mise
        && prov
            .binary_path
            .as_deref()
            .is_some_and(mise_cargo_backend_is_recorded)
    {
        return VerifySelfOutcome::verdict(VerificationStatus::Unverified {
            reason: "mise records this installation's Cargo backend; verify its source build through mise rather than comparing it with the prebuilt release".into(),
        });
    }

    // 2. Need a published target and parseable version — both honest "cannot
    //    verify" conditions, not operational errors.
    let target = match &prov.target {
        Some(t) => t.clone(),
        None => {
            return VerifySelfOutcome::verdict(VerificationStatus::Unverified {
                reason: "this platform has no published tirith release artifact to verify \
                         against"
                    .to_string(),
            })
        }
    };
    let version = match SemVer::parse(&prov.version) {
        Some(v) => v,
        None => {
            return VerifySelfOutcome::verdict(VerificationStatus::Unverified {
                reason: format!(
                    "running version `{}` is not a parseable release version",
                    prov.version
                ),
            })
        }
    };

    // 3. Need the running binary's own bytes. Failure here is an OPERATIONAL
    //    error (path known but unreadable/replaced), not a benign "cannot
    //    verify" — `verify-self` must exit non-zero.
    let (binary_path, binary_sha) = match (&prov.binary_path, &prov.binary_sha256) {
        (Some(p), Some(s)) => (p.clone(), s.clone()),
        (Some(p), None) => {
            return VerifySelfOutcome::operational(format!(
                "could not read the running binary's own bytes at {} (I/O or permission error, \
                 or the binary was replaced) — cannot verify",
                p.display()
            ))
        }
        (None, _) => {
            return VerifySelfOutcome::operational(
                "could not determine the running binary's own path — cannot verify".to_string(),
            )
        }
    };

    let binary_display = match binary_path.to_str() {
        Some(path) => path,
        None => {
            return VerifySelfOutcome::operational(
                "the running binary path is not valid UTF-8 and cannot be bound safely".to_string(),
            )
        }
    };
    let authorization =
        match prepare_self_authorization::<tirith_core::task_boundary::VerifySelfBoundary>(
            match self_boundary_envelope(
                "verify-self",
                serde_json::json!({
                    "version": version.to_string(),
                    "target": target.clone(),
                    "binary_path": binary_display,
                    "binary_sha256": binary_sha.clone(),
                    "release_origin": REPO,
                }),
                None,
            ) {
                Ok(envelope) => envelope,
                Err(error) => return VerifySelfOutcome::operational(error),
            },
            [
                tirith_core::effects::CommandEffectKind::NetworkEgress,
                tirith_core::effects::CommandEffectKind::FilesystemWrite,
            ]
            .into_iter()
            .collect(),
        ) {
            Ok(authorization) => authorization,
            Err(error) => return VerifySelfOutcome::operational(error),
        };

    // 4. Download the release archive + checksums for this exact version.
    let tag = format!("v{version}");
    let archive_name = selfupdate::release_archive_name(&target);
    if let Err(error) = authorization.authorize_effect() {
        return VerifySelfOutcome::operational(error);
    }
    let workdir = match tempfile::Builder::new().prefix("tirith-verify-").tempdir() {
        Ok(d) => d,
        Err(e) => {
            // Could not create a temp dir: operational error — verification
            // could not even start.
            return VerifySelfOutcome::operational(format!(
                "could not create a working directory: {e}"
            ));
        }
    };

    let release = match download_release_set(&tag, &archive_name, workdir.path(), &authorization) {
        Ok(r) => r,
        Err(DownloadError::Offline(msg)) => {
            return VerifySelfOutcome::verdict(VerificationStatus::Unverified {
                reason: format!("could not reach the release server ({msg}) — re-run online"),
            })
        }
        Err(DownloadError::NotFound(msg)) => {
            return VerifySelfOutcome::verdict(VerificationStatus::Unverified {
                reason: format!(
                    "no release artifact found for {tag} ({msg}) — this binary may predate \
                     the release-checksum scheme, or be a custom build"
                ),
            })
        }
        Err(DownloadError::Other(msg)) => {
            return VerifySelfOutcome::verdict(VerificationStatus::Failed {
                reason: format!("release download failed: {msg}"),
            })
        }
    };

    // 5. Verify the archive bytes against the (possibly signed) checksums.
    let verdict = verify_archive_against_checksums(&release, &archive_name);
    let (checksum_status, cosign_note) = match verdict {
        ArchiveVerdict::Ok {
            signed,
            cosign_note,
            ..
        } => (signed, cosign_note),
        ArchiveVerdict::Failed(reason) => {
            return VerifySelfOutcome::verdict(VerificationStatus::Failed { reason })
        }
        ArchiveVerdict::ChecksumMissing(reason) => {
            return VerifySelfOutcome::verdict(VerificationStatus::Unverified { reason })
        }
    };

    // 6. Extract the binary from the verified archive and compare it
    //    byte-for-byte to the running binary — ties the archive checksum to the
    //    actual file on disk.
    let extracted = match extract_tirith_binary(
        &release.archive_path,
        &target,
        workdir.path(),
        &authorization,
    ) {
        Ok(p) => p,
        Err(e) => {
            return VerifySelfOutcome::verdict(VerificationStatus::Failed {
                reason: format!(
                    "could not extract the tirith binary from the verified release archive: {e}"
                ),
            })
        }
    };
    let extracted_sha = match hash_file_opt(&extracted) {
        Some(s) => s,
        None => {
            return VerifySelfOutcome::verdict(VerificationStatus::Failed {
                reason: "could not hash the binary extracted from the release archive".to_string(),
            })
        }
    };

    if !selfupdate::digest_eq(&extracted_sha, &binary_sha) {
        // A mismatch is normally tampering. Homebrew is the exception: homebrew-core
        // builds from source (bottled) so it legitimately mismatches, while the
        // sheeki03/tap bottle is the prebuilt binary and matches above. Downgrade
        // only the Homebrew mismatch to an honest Unverified; for every other method
        // here the binary should be the canonical prebuilt one, so a mismatch stays
        // Failed.
        if let Some(reason) = benign_mismatch_reason(&prov.install_method) {
            return VerifySelfOutcome::verdict(VerificationStatus::Unverified { reason });
        }
        return VerifySelfOutcome::verdict(VerificationStatus::Failed {
            reason: format!(
                "the running binary at {} (sha256 {}) does NOT match the official {} release \
                 binary (sha256 {}) — it has been modified or replaced",
                binary_path.display(),
                short(&binary_sha),
                tag,
                short(&extracted_sha),
            ),
        });
    }
    if let Err(reason) = verify_exact_regular_preimage(&binary_path, Some(&binary_sha)) {
        return VerifySelfOutcome::verdict(VerificationStatus::Failed {
            reason: format!(
                "the running binary changed while verify-self was checking it: {reason}"
            ),
        });
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let mut helper_note = None;
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    let helper_note: Option<String> = None;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if let Err(reason) = verify_installed_package_approval_helper(workdir.path(), &target) {
        if install_method_requires_package_approval_helper(
            &prov.install_method,
            managed_helper_state_present(),
        ) && !hermes_managed
        {
            return VerifySelfOutcome::verdict(VerificationStatus::Failed { reason });
        }
        helper_note = Some(format!(
            "binary integrity verified; optional native package-approval capability unavailable: {reason}"
        ));
    }

    // Running binary == official release binary. Verdict strength is whatever
    // the archive-vs-checksums step achieved; for a checksum-only result, carry
    // the cosign note (absent vs broken) into the detail.
    let detail = [cosign_note, helper_note]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("; ");
    let outcome = match checksum_status {
        ChecksumStrength::Signed => VerifySelfOutcome::verdict(VerificationStatus::VerifiedSigned),
        ChecksumStrength::ChecksumOnly => {
            VerifySelfOutcome::verdict(VerificationStatus::VerifiedChecksumOnly)
        }
    };
    outcome.with_detail((!detail.is_empty()).then_some(detail))
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
fn install_method_requires_package_approval_helper(
    method: &InstallMethod,
    helper_present: bool,
) -> bool {
    matches!(method, InstallMethod::Apt | InstallMethod::Dnf)
        || (matches!(method, InstallMethod::SelfManaged) && helper_present)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn verify_installed_package_approval_helper(workdir: &Path, target: &str) -> Result<(), String> {
    let extracted_helper = extracted_package_approval_helper(workdir, target)?;
    let extracted_helper_sha = hash_file_opt(&extracted_helper)
        .ok_or_else(|| "could not hash the verified release package-approval helper".to_string())?;
    let installed_helper_path = installed_package_approval_helper_path().ok_or_else(|| {
        "the matching root-owned package-approval helper is not installed".to_string()
    })?;
    let installed_helper_sha = hash_file_opt(&installed_helper_path).ok_or_else(|| {
        "the matching root-owned package-approval helper is not installed".to_string()
    })?;
    if !selfupdate::digest_eq(&extracted_helper_sha, &installed_helper_sha) {
        return Err(
            "the installed package-approval helper does not match this release".to_string(),
        );
    }
    Ok(())
}

/// Print the `verify-self` result. Returns `1` only when JSON was requested but
/// could not be serialized (so a JSON consumer never gets empty stdout + exit 0);
/// `0` otherwise (the verdict-based exit code is the caller's). `detail_override`,
/// when `Some`, is a more precise `verification_detail` than [`status_detail`].
fn emit_verify_self(
    prov: &CliProvenance,
    status: &VerificationStatus,
    detail_override: Option<&str>,
    json: bool,
) -> i32 {
    let detail = detail_override.map_or_else(|| status_detail(status), |d| d.to_string());
    if json {
        let v = serde_json::json!({
            "version": prov.version,
            "binary_path": prov.binary_path.as_ref().map(|p| p.display().to_string()),
            "binary_sha256": prov.binary_sha256,
            "install_method": install_method_token(prov),
            "install_method_resolved": !prov.path_resolution_failed,
            "target": prov.target,
            "dev_build": prov.dev_build,
            "verification_status": status.token(),
            "verification_detail": detail,
            "integrity_ok": status.is_integrity_ok(),
        });
        match serde_json::to_string_pretty(&v) {
            Ok(s) => {
                println!("{s}");
                return 0;
            }
            Err(e) => {
                eprintln!("tirith: JSON serialization failed: {e}");
                return 1;
            }
        }
    }

    println!("tirith verify-self");
    println!("  version:        {}", prov.version);
    println!(
        "  binary:         {}",
        prov.binary_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "unknown".to_string())
    );
    println!("  install method: {}", install_method_token(prov));
    if prov.path_resolution_failed {
        println!(
            "  note:           the binary path could not be fully resolved; the install method \
             above is a lower-confidence guess"
        );
    }
    println!();
    match status {
        VerificationStatus::VerifiedSigned => {
            println!("  VERIFIED (signed)");
            println!(
                "  The running binary matches the official signed release: its SHA-256 is in \
                 the release checksums.txt and the cosign signature over checksums.txt verified."
            );
        }
        VerificationStatus::VerifiedChecksumOnly => {
            println!("  VERIFIED (checksum only)");
            println!(
                "  The running binary matches the SHA-256 published in the release \
                 checksums.txt."
            );
            // Report *why* the signature went unchecked, preferring the precise
            // detail when present.
            if detail_override.is_some() {
                println!("  The cosign signature was NOT checked: {detail}");
            } else {
                println!(
                    "  The cosign signature was NOT checked (cosign is not installed). Install \
                     cosign and re-run for full signature verification."
                );
            }
        }
        VerificationStatus::Unverified { reason } => {
            println!("  UNVERIFIED (could not verify — this is not a failure)");
            println!("  {reason}");
        }
        VerificationStatus::Failed { reason } => {
            println!("  FAILED — the running binary did NOT verify");
            println!("  {reason}");
            println!();
            println!(
                "  Do not trust this binary. Re-install tirith from a trusted source \
                 (https://github.com/{REPO})."
            );
        }
    }
    // Human output never fails to "serialize".
    0
}

/// `tirith update`. Update tirith to the latest release, package-manager-aware.
///
/// * `allow_unsigned` — permit a checksum-only update when the cosign signature
///   cannot be verified. By default the signature is MANDATORY and the update
///   aborts without it (a checksum mismatch always aborts, regardless).
/// * `rollback` — revert to the previously-installed version (self-replaceable
///   installs only).
/// * `dry_run` — show what would happen, change nothing.
///
/// Exit `0` on success or a clean no-op, `1` on any failure.
pub fn update(allow_unsigned: bool, rollback: bool, dry_run: bool, yes: bool, json: bool) -> i32 {
    let prov = gather_cli_provenance();

    if rollback {
        return run_rollback(&prov, dry_run, yes, json);
    }

    run_update(&prov, allow_unsigned, dry_run, yes, json)
}

fn update_effects(
    updates_privileged_helper: bool,
    dry_run: bool,
) -> BTreeSet<tirith_core::effects::CommandEffectKind> {
    let mut effects = [tirith_core::effects::CommandEffectKind::NetworkEgress]
        .into_iter()
        .collect::<BTreeSet<_>>();
    if !dry_run {
        effects.insert(tirith_core::effects::CommandEffectKind::FilesystemWrite);
        if updates_privileged_helper {
            effects.insert(tirith_core::effects::CommandEffectKind::ResourceEscalation);
        }
    }
    effects
}

fn rollback_effects(
    updates_privileged_helper: bool,
) -> BTreeSet<tirith_core::effects::CommandEffectKind> {
    let mut effects = [tirith_core::effects::CommandEffectKind::FilesystemWrite]
        .into_iter()
        .collect::<BTreeSet<_>>();
    if updates_privileged_helper {
        effects.insert(tirith_core::effects::CommandEffectKind::ResourceEscalation);
    }
    effects
}

fn install_method_updates_privileged_helper(
    method: &InstallMethod,
    hermes_managed: bool,
    helper_present: bool,
) -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        !hermes_managed && install_method_requires_package_approval_helper(method, helper_present)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (method, hermes_managed, helper_present);
        false
    }
}

#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
fn helper_state_present_at(paths: &[&Path]) -> bool {
    paths
        .iter()
        .any(|path| match std::fs::symlink_metadata(path) {
            Ok(_) => true,
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        })
}

fn managed_helper_state_present() -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        helper_state_present_at(&[
            Path::new(PACKAGE_APPROVAL_HELPER_PATH),
            Path::new(PACKAGE_APPROVAL_HELPER_BACKUP),
            Path::new(PACKAGE_APPROVAL_HELPER_PREVIOUSLY_ABSENT),
        ])
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        false
    }
}

fn ensure_helper_state_unchanged(expected: bool) -> Result<(), String> {
    if managed_helper_state_present() != expected {
        return Err("package-approval helper state changed during the update; retry before replacing either binary".to_string());
    }
    Ok(())
}

fn ensure_hermes_install_still_proven(provenance: &CliProvenance) -> Result<(), String> {
    if !provenance.is_hermes_managed() || provenance.hermes_install_still_proven() {
        return Ok(());
    }
    Err(
        "the Hermes install boundary changed after it was classified; refusing to modify the \
         binary. Restore the original ownership, permissions, and path, then retry"
            .to_string(),
    )
}

fn run_update(
    prov: &CliProvenance,
    allow_unsigned: bool,
    dry_run: bool,
    yes: bool,
    json: bool,
) -> i32 {
    // Package-manager (and unknown) installs: never self-modify. Advise.
    if !prov.install_method.is_self_replaceable() {
        return advise_package_manager(prov, json);
    }
    if let Err(error) = ensure_hermes_install_still_proven(prov) {
        emit_update_error(json, &error);
        return 1;
    }

    // A proven self-replaceable install: tirith owns the binary and may replace it.
    let current = match SemVer::parse(&prov.version) {
        Some(v) => v,
        None => {
            emit_update_error(
                json,
                &format!(
                    "running version `{}` is not a parseable release version; cannot \
                     determine whether an update is needed",
                    prov.version
                ),
            );
            return 1;
        }
    };
    let target = match &prov.target {
        Some(t) => t.clone(),
        None => {
            emit_update_error(
                json,
                "this platform has no published tirith release artifact to update from",
            );
            return 1;
        }
    };
    let binary_path = match &prov.binary_path {
        Some(p) => p.clone(),
        None => {
            emit_update_error(json, "could not resolve the running binary's path");
            return 1;
        }
    };

    let expected_binary_sha = match prov.binary_sha256.as_deref() {
        Some(sha) => sha.to_string(),
        None => {
            emit_update_error(json, "could not bind the running binary's exact preimage");
            return 1;
        }
    };
    let expected_rollback_sha = hash_file_opt(&previous_backup_path(&binary_path));
    let hermes_managed = prov.is_hermes_managed();
    let helper_present = managed_helper_state_present();
    let updates_privileged_helper = install_method_updates_privileged_helper(
        &prov.install_method,
        hermes_managed,
        helper_present,
    );
    let effects = update_effects(updates_privileged_helper, dry_run);
    let authorization = match prepare_self_authorization_with_audit::<
        tirith_core::task_boundary::SelfUpdateBoundary,
    >(
        match self_boundary_envelope(
            "self-update",
            serde_json::json!({
                "mode": "update",
                "release_selector": "latest",
                "current_version": current.to_string(),
                "target": target.clone(),
                "binary_path": binary_path.to_str(),
                "binary_preimage_sha256": expected_binary_sha.clone(),
                "rollback_preimage_sha256": expected_rollback_sha.clone(),
                "allow_unsigned": allow_unsigned,
                "updates_privileged_helper": updates_privileged_helper,
                "dry_run": dry_run,
                "release_origin": REPO,
            }),
            if dry_run { None } else { Some(&binary_path) },
        ) {
            Ok(envelope) => envelope,
            Err(error) => {
                emit_update_error(json, &error);
                return 1;
            }
        },
        effects,
        if dry_run {
            SelfAuthorizationAudit::Preview
        } else {
            SelfAuthorizationAudit::Record
        },
    ) {
        Ok(authorization) => authorization,
        Err(error) => {
            emit_update_error(json, &error);
            return 1;
        }
    };

    // 1. Find the latest release version via the GitHub API.
    let latest = match fetch_latest_version(&authorization) {
        Ok(v) => v,
        Err(DownloadError::Offline(msg)) => {
            emit_update_error(
                json,
                &format!("could not reach the release server ({msg}) — re-run online"),
            );
            return 1;
        }
        Err(e) => {
            emit_update_error(
                json,
                &format!("could not determine the latest release: {e}"),
            );
            return 1;
        }
    };

    if latest <= current {
        if json {
            let v = serde_json::json!({
                "action": "none",
                "current_version": current.to_string(),
                "latest_version": latest.to_string(),
                "message": "already up to date",
                "lifecycle": lifecycle::gather(prov, Some(&latest.to_string())),
            });
            println!("{v}");
        } else {
            println!("tirith is already up to date (v{current}; latest release is v{latest}).");
        }
        return 0;
    }

    let compatibility_workdir = match tempfile::Builder::new()
        .prefix("tirith-compatibility-")
        .tempdir()
    {
        Ok(directory) => directory,
        Err(error) => {
            emit_update_error(
                json,
                &format!("cannot stage compatibility verification: {error}"),
            );
            return 1;
        }
    };
    let candidate = match download_candidate_compatibility(
        &format!("v{latest}"),
        &target,
        compatibility_workdir.path(),
        allow_unsigned,
        &authorization,
    ) {
        Ok(candidate) => candidate,
        Err(error) => {
            emit_update_error(json, &error);
            return 1;
        }
    };
    let compatibility_preview = candidate.preview(prov);
    let mut update_lifecycle = lifecycle::gather(prov, Some(&latest.to_string()));
    update_lifecycle.compatibility.candidate_evidence = compatibility_preview.evidence;
    update_lifecycle.compatibility.candidate_next_action = if compatibility_preview.compatible {
        "candidate contract verified; replacement requires fresh preimage and format checks"
    } else {
        "resolve reported incompatibilities before replacement"
    };
    if dry_run {
        if json {
            let v = serde_json::json!({
                "action": if compatibility_preview.compatible { "would-update" } else { "update-incompatible" },
                "current_version": current.to_string(),
                "latest_version": latest.to_string(),
                "install_method": install_method_token(prov),
                "binary_path": binary_path.display().to_string(),
                "allow_unsigned": allow_unsigned,
                "compatibility": compatibility_preview,
                "lifecycle": update_lifecycle,
            });
            println!("{v}");
        } else {
            println!("tirith update (dry run)");
            println!("  current:  v{current}");
            println!("  latest:   v{latest}");
            println!("  binary:   {}", binary_path.display());
            println!(
                "  compatibility: {} ({})",
                if compatibility_preview.compatible {
                    "compatible"
                } else {
                    "unsupported"
                },
                compatibility_preview.evidence
            );
            for issue in &compatibility_preview.issues {
                println!("    {issue}");
            }
            if compatibility_preview.compatible {
                println!(
                    "  would download, {}, and atomically replace the binary in place.",
                    if allow_unsigned {
                        "verify the checksum (cosign signature optional)"
                    } else {
                        "verify the checksum and cosign signature"
                    }
                );
            }
        }
        return if compatibility_preview.compatible {
            0
        } else {
            1
        };
    }

    if let Err(error) = compatibility_preview.require_compatible() {
        emit_update_error(json, &error);
        return 1;
    }

    if !crate::cli::confirm(&format!("Update tirith from v{current} to v{latest}?"), yes) {
        // repo-0492: in --json mode a cancelled update must still emit exactly
        // one document (a machine consumer cannot distinguish empty stdout).
        if json {
            let _ = super::write_json_stdout(
                &serde_json::json!({"schema_version": 1, "kind": "update", "status": "cancelled"}),
                "tirith update: failed to write JSON output",
            );
        }
        eprintln!("tirith: update cancelled");
        return 0;
    }

    // 2. Download the latest release archive + checksums.
    let tag = format!("v{latest}");
    let archive_name = selfupdate::release_archive_name(&target);
    if let Err(error) = authorization.authorize_effect() {
        emit_update_error(json, &error);
        return 1;
    }
    let workdir = match tempfile::Builder::new().prefix("tirith-update-").tempdir() {
        Ok(d) => d,
        Err(e) => {
            emit_update_error(json, &format!("could not create a working directory: {e}"));
            return 1;
        }
    };

    // repo-0492: progress goes to stderr — in --json mode stdout must carry
    // exactly one JSON document.
    eprintln!("tirith: downloading {tag} for {target}...");
    let release = match download_release_set(&tag, &archive_name, workdir.path(), &authorization) {
        Ok(r) => r,
        Err(e) => {
            emit_update_error(json, &format!("download failed: {}", e.message()));
            return 1;
        }
    };

    // 3. Verify the downloaded release. The cosign signature is MANDATORY by
    //    default: a checksum-only result aborts unless `--allow-unsigned` was
    //    passed. A hard FAILED (checksum or signature mismatch) and a missing
    //    checksum entry always abort, regardless of `--allow-unsigned`.
    let archive_verdict = verify_archive_against_checksums(&release, &archive_name);
    match &archive_verdict {
        ArchiveVerdict::Failed(reason) => {
            emit_update_error(
                json,
                &format!("release verification FAILED — aborting update: {reason}"),
            );
            return 1;
        }
        ArchiveVerdict::ChecksumMissing(reason) => {
            // No checksum entry: refuse either way — installing an unverifiable
            // binary over a working one is unacceptable for a security tool.
            emit_update_error(
                json,
                &format!(
                    "release checksum could not be verified ({reason}) — aborting update; \
                     install manually from https://github.com/{REPO}/releases if intended"
                ),
            );
            return 1;
        }
        ArchiveVerdict::Ok {
            signed,
            cosign_note,
            ..
        } => {
            if !allow_unsigned && *signed == ChecksumStrength::ChecksumOnly {
                // Signature is mandatory by default. The checksum DID verify,
                // but the cosign signature did not — surface the precise reason
                // (cosign absent vs no signature published vs cosign broken).
                let why = cosign_note.as_deref().unwrap_or(
                    "the cosign signature could not be verified (cosign is not installed, or \
                     this release did not publish a signature)",
                );
                emit_update_error(
                    json,
                    &format!(
                        "release signature verification is required but could not be completed: \
                         {why}. The release checksum DID verify. Install cosign and re-run, or \
                         pass --allow-unsigned to update with checksum-only verification (NOT \
                         recommended)."
                    ),
                );
                return 1;
            }
        }
    }

    if !matches!(&archive_verdict, ArchiveVerdict::Ok { archive_sha256, .. } if selfupdate::digest_eq(archive_sha256, candidate.archive_sha256()))
    {
        emit_update_error(json, "downloaded archive differs from the candidate selected by the verified compatibility preview");
        return 1;
    }

    // 4. Extract the new binary from the verified archive.
    let new_binary = match extract_tirith_binary(
        &release.archive_path,
        &target,
        workdir.path(),
        &authorization,
    ) {
        Ok(p) => p,
        Err(e) => {
            emit_update_error(
                json,
                &format!("could not extract the tirith binary from the release archive: {e}"),
            );
            return 1;
        }
    };
    if let Err(error) = verify_exact_regular_preimage(&new_binary, Some(candidate.binary_sha256()))
    {
        emit_update_error(
            json,
            &format!(
                "candidate executable differs from the verified compatibility binding: {error}"
            ),
        );
        return 1;
    }
    if let Err(error) = candidate.preview(prov).require_compatible() {
        emit_update_error(json, &error);
        return 1;
    }
    // Hermes is a CLI-private subtype of `SelfManaged`. Its stable origin
    // always suppresses privileged-helper behavior, while a changed filesystem
    // proof aborts instead of downgrading into generic self-management.
    if let Err(error) = ensure_hermes_install_still_proven(prov) {
        emit_update_error(json, &error);
        return 1;
    }
    let control_guard = match crate::cli::control::quiesce_for_update() {
        Ok(guard) => guard,
        Err(error) => {
            emit_update_error(
                json,
                &format!("cannot reconcile the local control service before update: {error}"),
            );
            return 1;
        }
    };
    if let Err(error) = control_guard.revalidate() {
        emit_update_error(json, &error);
        return 1;
    }
    if let Err(error) = release_compatibility::preserve_current_for_rollback(prov, &authorization) {
        emit_update_error(json, &error);
        return 1;
    }
    if !hermes_managed {
        if let Err(error) = ensure_helper_state_unchanged(helper_present) {
            emit_update_error(json, &error);
            return 1;
        }
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let helper_install = if updates_privileged_helper {
        let archive_sha256 = match &archive_verdict {
            ArchiveVerdict::Ok { archive_sha256, .. } => archive_sha256,
            _ => unreachable!("failed archive verdict returned above"),
        };
        match install_package_approval_helper_for_update(
            &release.archive_path,
            archive_sha256,
            &authorization,
        ) {
            Ok(installed) => Some(installed),
            Err(error) => {
                emit_update_error(
                    json,
                    &format!("could not update the package-approval helper: {error}"),
                );
                return 1;
            }
        }
    } else {
        None
    };

    // 5. Atomic swap, keeping the previous binary for rollback.
    let swap = match control_guard.revalidate().and_then(|()| candidate.preview(prov).require_compatible()).and_then(|()| {
        atomic_self_replace(
            &binary_path,
            &new_binary,
            candidate.binary_sha256(),
            &expected_binary_sha,
            expected_rollback_sha.as_deref(),
            &authorization,
        ).and_then(|swap| {
            verify_exact_regular_preimage(&binary_path, Some(candidate.binary_sha256()))
                .map_err(|error| format!("binary was replaced but post-install verification failed; the previous binary is retained for recovery: {error}"))?;
            Ok(swap)
        })
    }) {
        Ok(s) => s,
        Err(e) => {
            #[allow(unused_mut)]
            let mut error = format!("could not install the new binary: {e}");
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            if let Some(helper_install) = helper_install {
                if let Err(rollback_error) =
                    rollback_package_approval_helper_update(helper_install, &authorization)
                {
                    error.push_str(&format!(
                        "; additionally failed to restore package-approval helper state: {rollback_error}"
                    ));
                }
            }
            emit_update_error(json, &error);
            return 1;
        }
    };
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if let Some(helper_install) = helper_install {
        if let Err(error) = commit_package_approval_helper_update(helper_install, &authorization) {
            eprintln!(
                "tirith: warning: update succeeded but privileged helper transaction cleanup failed: {error}"
            );
        }
    }

    if json {
        let v = serde_json::json!({
            "action": "updated",
            "previous_version": current.to_string(),
            "new_version": latest.to_string(),
            "binary_path": binary_path.display().to_string(),
            "previous_binary_kept_at": swap.previous_backup.display().to_string(),
            "compatibility": compatibility_preview,
            "installed_binary_sha256": candidate.binary_sha256(),
            "integration_reload": "required; open a fresh shell or reload the host, then verify behavior",
            "control_service": "previous operator service quiesced; next launch must use the new binary identity",
            "verification": match &archive_verdict {
                ArchiveVerdict::Ok { signed: ChecksumStrength::Signed, .. } => "verified-signed",
                ArchiveVerdict::Ok { signed: ChecksumStrength::ChecksumOnly, .. } => {
                    "verified-checksum-only"
                }
                _ => "unverified",
            },
        });
        println!("{v}");
    } else {
        println!();
        println!("tirith updated: v{current} -> v{latest}");
        println!("  binary:        {}", binary_path.display());
        println!(
            "  verification:  {}",
            match &archive_verdict {
                ArchiveVerdict::Ok {
                    signed: ChecksumStrength::Signed,
                    ..
                } => "signed release (checksum + cosign signature)",
                ArchiveVerdict::Ok {
                    signed: ChecksumStrength::ChecksumOnly,
                    ..
                } => "checksum-verified (cosign not installed — signature unchecked)",
                _ => "unverified",
            }
        );
        println!(
            "  previous:      kept at {} — run `tirith update --rollback` to revert",
            swap.previous_backup.display()
        );
        println!();
        print!("{AFTER_AN_UPDATE}");
    }
    0
}

/// What another version does not change by itself. The dashboard shows the same.
const AFTER_AN_UPDATE: &str = "\
After the change:
  1. Open a new terminal. Terminals that are open now keep the old hook.
  2. Run `tirith doctor`. It names each coding agent whose hook needs an update,
     with the command to run. Then restart that agent.
  3. If you use `tirith daemon`, run `tirith daemon stop` and start it again.
  4. PowerShell refuses to start the new program until you approve it:
     `tirith setup shell --shell pwsh --force`
     (or `--shell powershell` for Windows PowerShell 5.1).
";

/// Print the package-manager upgrade command for a PM-managed install and
/// explain tirith will not self-modify it. Exit `0` — the intended outcome.
fn advise_package_manager(prov: &Provenance, json: bool) -> i32 {
    let method = &prov.install_method;
    let cmd = method.upgrade_command();

    if json {
        let v = serde_json::json!({
            "action": "use-package-manager",
            "install_method": method.as_str(),
            "current_version": prov.version,
            "upgrade_command": cmd,
            "lifecycle": gather_lifecycle_facts(),
            "message": match method {
                InstallMethod::Unknown => "tirith could not determine how it was installed; \
                    it will not self-modify the binary. Update it the same way you installed it.",
                _ => "tirith was installed by a package manager; update it with the package \
                    manager so its database stays consistent.",
            },
        });
        match serde_json::to_string_pretty(&v) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("tirith: JSON serialization failed: {e}");
                return 1;
            }
        }
        return 0;
    }

    match method {
        InstallMethod::Unknown => {
            println!(
                "tirith could not determine how it was installed (binary: {}).",
                prov.binary_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            );
            println!(
                "It will NOT self-modify the binary. Update tirith the same way you installed \
                 it, or re-install from https://github.com/{REPO}."
            );
        }
        _ => {
            println!(
                "tirith was installed via {} — it will not self-modify a package-managed \
                 install.",
                method.as_str()
            );
            if let Some(c) = cmd {
                println!();
                println!("To update, run:");
                println!("  {c}");
                println!();
                print!("{AFTER_AN_UPDATE}");
            }
        }
    }
    0
}

/// `tirith update --rollback`. Restore the previous binary saved by the last
/// self-update. Only valid for a proven self-replaceable install.
fn run_rollback(prov: &CliProvenance, dry_run: bool, yes: bool, json: bool) -> i32 {
    if !prov.install_method.is_self_replaceable() {
        let msg = format!(
            "--rollback only applies to a self-replaceable (install.sh / standalone / \
             Hermes-managed) install; \
             this is a `{}` install. Use the package manager to install a previous version.",
            install_method_token(prov)
        );
        if json {
            let v = serde_json::json!({
                "action": "rollback-unavailable",
                "install_method": install_method_token(prov),
                "message": msg,
            });
            println!("{v}");
        } else {
            println!("tirith: {msg}");
        }
        return 1;
    }
    if let Err(error) = ensure_hermes_install_still_proven(prov) {
        emit_update_error(json, &error);
        return 1;
    }

    let binary_path = match &prov.binary_path {
        Some(p) => p.clone(),
        None => {
            emit_update_error(json, "could not resolve the running binary's path");
            return 1;
        }
    };
    let backup = previous_backup_path(&binary_path);
    if !backup.is_file() {
        let msg = format!(
            "no previous binary to roll back to (expected {}). A rollback point is only \
             created by `tirith update`.",
            backup.display()
        );
        if json {
            let v = serde_json::json!({
                "action": "rollback-unavailable",
                "message": msg,
            });
            println!("{v}");
        } else {
            println!("tirith: {msg}");
        }
        return 1;
    }
    let expected_rollback_sha = match hash_file_opt(&backup) {
        Some(sha) => sha,
        None => {
            emit_update_error(json, "could not bind the rollback binary's exact preimage");
            return 1;
        }
    };
    let rollback_compatibility =
        match release_compatibility::VerifiedRollback::load(&binary_path, &expected_rollback_sha) {
            Ok(proof) => proof,
            Err(error) => {
                emit_update_error(json, &error);
                return 1;
            }
        };
    let compatibility_preview = rollback_compatibility.preview(prov);
    if dry_run {
        if json {
            let v = serde_json::json!({
                "action": if compatibility_preview.compatible { "would-rollback" } else { "rollback-incompatible" },
                "binary_path": binary_path.display().to_string(),
                "rollback_from": backup.display().to_string(),
                "compatibility": compatibility_preview,
            });
            println!("{v}");
        } else {
            println!("tirith update --rollback (dry run)");
            println!(
                "  compatibility: {} ({})",
                if compatibility_preview.compatible {
                    "compatible"
                } else {
                    "unsupported"
                },
                compatibility_preview.evidence
            );
            for issue in &compatibility_preview.issues {
                println!("    {issue}");
            }
            if compatibility_preview.compatible {
                println!(
                    "  would restore {} from {}",
                    binary_path.display(),
                    backup.display()
                );
            }
        }
        return if compatibility_preview.compatible {
            0
        } else {
            1
        };
    }

    if let Err(error) = compatibility_preview.require_compatible() {
        emit_update_error(json, &error);
        return 1;
    }
    if !crate::cli::confirm("Roll tirith back to the previously-installed binary?", yes) {
        if json {
            let _ = super::write_json_stdout(
                &serde_json::json!({"schema_version": 1, "kind": "rollback", "status": "cancelled"}),
                "tirith rollback: failed to write JSON output",
            );
        }
        eprintln!("tirith: rollback cancelled");
        return 0;
    }

    let expected_binary_sha = match hash_file_opt(&binary_path) {
        Some(sha) => sha,
        None => {
            emit_update_error(json, "could not bind the running binary's exact preimage");
            return 1;
        }
    };
    let hermes_managed = prov.is_hermes_managed();
    let helper_present = managed_helper_state_present();
    let updates_privileged_helper = install_method_updates_privileged_helper(
        &prov.install_method,
        hermes_managed,
        helper_present,
    );
    let effects = rollback_effects(updates_privileged_helper);
    let authorization =
        match prepare_self_authorization::<tirith_core::task_boundary::SelfUpdateBoundary>(
            match self_boundary_envelope(
                "self-update",
                serde_json::json!({
                    "mode": "rollback",
                    "binary_path": binary_path.to_str(),
                    "binary_preimage_sha256": expected_binary_sha.clone(),
                    "rollback_path": backup.to_str(),
                    "rollback_preimage_sha256": expected_rollback_sha.clone(),
                    "rollback_compatibility_sha256": rollback_compatibility.receipt_sha256(),
                    "updates_privileged_helper": updates_privileged_helper,
                    "dry_run": false,
                }),
                Some(&binary_path),
            ) {
                Ok(envelope) => envelope,
                Err(error) => {
                    emit_update_error(json, &error);
                    return 1;
                }
            },
            effects,
        ) {
            Ok(authorization) => authorization,
            Err(error) => {
                emit_update_error(json, &error);
                return 1;
            }
        };

    if let Err(error) = ensure_hermes_install_still_proven(prov) {
        emit_update_error(json, &error);
        return 1;
    }

    if let Err(error) = rollback_compatibility
        .revalidate(&binary_path, &expected_rollback_sha)
        .and_then(|()| rollback_compatibility.preview(prov).require_compatible())
    {
        emit_update_error(json, &error);
        return 1;
    }
    let control_guard = match crate::cli::control::quiesce_for_update() {
        Ok(guard) => guard,
        Err(error) => {
            emit_update_error(
                json,
                &format!("cannot reconcile the local control service before rollback: {error}"),
            );
            return 1;
        }
    };
    if let Err(error) = control_guard.revalidate() {
        emit_update_error(json, &error);
        return 1;
    }
    if !hermes_managed {
        if let Err(error) = ensure_helper_state_unchanged(helper_present) {
            emit_update_error(json, &error);
            return 1;
        }
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let helper_restore = if updates_privileged_helper {
        use std::ffi::OsStr;
        let had_previous = Path::new(PACKAGE_APPROVAL_HELPER_BACKUP).is_file();
        let previously_absent = Path::new(PACKAGE_APPROVAL_HELPER_PREVIOUSLY_ABSENT).is_file();
        if had_previous == previously_absent {
            emit_update_error(
                json,
                "paired rollback is unavailable because the previous package-approval helper state is ambiguous",
            );
            return 1;
        }
        if let Err(error) = authorization.authorize_effect() {
            emit_update_error(json, &error);
            return 1;
        }
        // Stage inside a root-owned 0700 directory, not the system temp dir.
        // The preserved path is handed to `run_as_root("/usr/bin/install", ...)`
        // further down, so root re-opens it BY NAME. In a world-writable /tmp
        // that name is one an unprivileged process can race, and the file being
        // installed is the binary that authorises package installs, so the
        // failure mode is as bad as it gets. `install_package_approval_helper_for_update`
        // already solves this; this mirrors it rather than inventing a variant.
        let transaction_dir = match stage_helper_rollback_dir(&authorization) {
            Ok(dir) => dir,
            Err(error) => {
                emit_update_error(json, &format!("could not stage helper rollback: {error}"));
                return 1;
            }
        };
        // Only preserve a helper that is actually there. The guard above admits
        // this block when merely the backup or the previously-absent marker
        // exists, and copying an absent live helper made `fs::copy` return
        // NotFound and aborted the entire binary rollback with "could not
        // preserve the current helper" for a wholly unrelated reason.
        let preserved = if Path::new(PACKAGE_APPROVAL_HELPER_PATH).is_file() {
            let staged = transaction_dir.join("live-before");
            if let Err(error) = run_as_root(
                &authorization,
                "/usr/bin/install",
                &[
                    OsStr::new("-m"),
                    OsStr::new("700"),
                    OsStr::new(PACKAGE_APPROVAL_HELPER_PATH),
                    staged.as_os_str(),
                ],
            ) {
                let _ = remove_helper_rollback_dir(&authorization, &transaction_dir);
                emit_update_error(
                    json,
                    &format!("could not preserve the current helper: {error}"),
                );
                return 1;
            }
            Some(staged)
        } else {
            None
        };
        let helper_result = if had_previous {
            run_as_root(
                &authorization,
                "/usr/bin/install",
                &[
                    OsStr::new("-m"),
                    OsStr::new("755"),
                    OsStr::new(PACKAGE_APPROVAL_HELPER_BACKUP),
                    OsStr::new(PACKAGE_APPROVAL_HELPER_PATH),
                ],
            )
        } else {
            run_as_root(
                &authorization,
                "/bin/rm",
                &[OsStr::new("-f"), OsStr::new(PACKAGE_APPROVAL_HELPER_PATH)],
            )
        };
        if let Err(error) = helper_result {
            let _ = remove_helper_rollback_dir(&authorization, &transaction_dir);
            emit_update_error(json, &format!("helper rollback failed: {error}"));
            return 1;
        }
        Some(HelperRollbackPreserve {
            transaction_dir,
            preserved,
        })
    } else {
        None
    };

    // Restore via `atomic_restore_from`, NOT `atomic_self_replace`: the latter
    // would first copy the live binary onto `previous_backup_path(dest)` (the
    // same path as `backup`), clobbering the rollback source before the swap.
    // `atomic_restore_from` reads the source up front and never writes to it.
    match control_guard
        .revalidate()
        .and_then(|()| rollback_compatibility.revalidate(&binary_path, &expected_rollback_sha))
        .and_then(|()| rollback_compatibility.preview(prov).require_compatible())
        .and_then(|()| {
            atomic_restore_from(
                &binary_path,
                &backup,
                &expected_binary_sha,
                &expected_rollback_sha,
                &authorization,
            )
        }) {
        Ok(()) => {
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            {
                use std::ffi::OsStr;
                if helper_restore.is_some() {
                    // These two markers describe what the helper looked like
                    // BEFORE this rollback. Leaving one behind silently makes the
                    // next rollback reason from stale state -- a stray
                    // "previously absent" marker in particular tells it to delete
                    // a helper the user legitimately has. Cleanup is still
                    // best-effort (the rollback itself already succeeded, so this
                    // must not turn into a failure), but it no longer happens
                    // invisibly.
                    for (marker, description) in [
                        (PACKAGE_APPROVAL_HELPER_BACKUP, "helper backup"),
                        (
                            PACKAGE_APPROVAL_HELPER_PREVIOUSLY_ABSENT,
                            "helper previously-absent marker",
                        ),
                    ] {
                        if let Err(e) = run_as_root(
                            &authorization,
                            "/bin/rm",
                            &[OsStr::new("-f"), OsStr::new(marker)],
                        ) {
                            eprintln!(
                                "tirith: warning: rolled back successfully but could not remove \
                                 the stale {description} at {marker} ({e}); delete it manually -- \
                                 a future rollback would otherwise act on out-of-date state"
                            );
                        }
                    }
                }
                if let Some(helper_restore) = helper_restore.as_ref() {
                    if let Err(e) =
                        remove_helper_rollback_dir(&authorization, &helper_restore.transaction_dir)
                    {
                        eprintln!(
                            "tirith: warning: rolled back successfully but could not remove the \
                             root-owned helper rollback directory {} ({e}); remove it manually",
                            helper_restore.transaction_dir.display()
                        );
                    }
                }
            }
            // Remove the now-stale backup (no longer "the previous version").
            // A leftover `.tirith-previous` identical to the live binary would
            // make a later `--rollback` a confusing no-op — so warn if removal
            // fails.
            if let Err(error) = authorization.authorize_effect() {
                emit_update_error(json, &error);
                return 1;
            }
            if let Err(e) = std::fs::remove_file(&backup) {
                eprintln!(
                    "tirith: warning: rolled back successfully but could not remove the now-stale \
                     backup {} ({e}); delete it manually — a future `--rollback` would otherwise \
                     restore these same (no-longer-previous) bytes",
                    backup.display()
                );
            }
            if json {
                let v = serde_json::json!({
                    "action": "rolled-back",
                    "binary_path": binary_path.display().to_string(),
                    "restored_version": compatibility_preview.candidate_version,
                    "compatibility": compatibility_preview,
                    "integration_reload": "required; open a fresh shell or reload the host, then verify behavior",
                });
                println!("{v}");
            } else {
                println!("tirith: rolled back to the previously-installed binary.");
                println!("  binary: {}", binary_path.display());
                println!("  run `tirith version` to confirm the version.");
                println!();
                print!("{AFTER_AN_UPDATE}");
            }
            0
        }
        Err(e) => {
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            {
                use std::ffi::OsStr;
                if let Some(helper_restore) = helper_restore {
                    // Same class as the marker cleanup above, and worse: this is
                    // the compensating restore on the FAILED-rollback path. If it
                    // also fails the system is left with neither the new helper
                    // nor the old one, and the error we are about to report says
                    // nothing about that. Still best-effort -- the rollback error
                    // stays the primary result -- but it gets reported.
                    //
                    // Only reinstall what was actually captured. When the live
                    // helper was absent there is nothing to put back, and trying
                    // would install a path that was never written.
                    if let Some(preserved) = helper_restore.preserved.as_deref() {
                        if let Err(e) = run_as_root(
                            &authorization,
                            "/usr/bin/install",
                            &[
                                OsStr::new("-m"),
                                OsStr::new("755"),
                                preserved.as_os_str(),
                                OsStr::new(PACKAGE_APPROVAL_HELPER_PATH),
                            ],
                        ) {
                            eprintln!(
                                "tirith: warning: rollback failed AND the package-approval helper \
                                 could not be restored to {PACKAGE_APPROVAL_HELPER_PATH} ({e}); the \
                                 helper may now be missing -- reinstall before relying on it"
                            );
                        }
                    }
                    if let Err(e) =
                        remove_helper_rollback_dir(&authorization, &helper_restore.transaction_dir)
                    {
                        eprintln!(
                            "tirith: warning: could not remove the root-owned helper rollback \
                             directory {} ({e}); remove it manually",
                            helper_restore.transaction_dir.display()
                        );
                    }
                }
            }
            emit_update_error(json, &format!("rollback failed: {e}"));
            1
        }
    }
}

fn emit_update_error(json: bool, msg: &str) {
    if json {
        let v = serde_json::json!({ "action": "error", "error": msg });
        println!("{v}");
    } else {
        eprintln!("tirith: {msg}");
    }
}

/// A downloaded release artifact set, all in a working directory.
struct ReleaseSet {
    /// Exact release tag used to fetch every member of this set. Cosign
    /// verification binds the signer identity to this same tag.
    tag: String,
    archive_path: PathBuf,
    /// Raw `checksums.txt` content (the signed-over payload).
    checksums_txt: String,
    /// cosign signature over `checksums.txt`, if the release published one.
    sig_path: Option<PathBuf>,
    /// cosign certificate, if the release published one.
    cert_path: Option<PathBuf>,
    /// On-disk path of the saved `checksums.txt` (cosign needs the file).
    checksums_path: PathBuf,
}

/// Why a download could not be completed. `Offline`/`NotFound` are honest
/// non-failures for `verify-self`; `Other` is an operational error.
enum DownloadError {
    Offline(String),
    NotFound(String),
    Other(String),
}

impl DownloadError {
    fn message(&self) -> String {
        match self {
            DownloadError::Offline(m) => format!("offline: {m}"),
            DownloadError::NotFound(m) => format!("not found: {m}"),
            DownloadError::Other(m) => m.clone(),
        }
    }
}

impl std::fmt::Display for DownloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

/// Download the archive, `checksums.txt`, and (best-effort) the cosign
/// signature + certificate for a given release tag.
fn download_release_set(
    tag: &str,
    archive_name: &str,
    workdir: &Path,
    authorization: &impl SelfEffectAuthorization,
) -> Result<ReleaseSet, DownloadError> {
    let base = format!("https://github.com/{REPO}/releases/download/{tag}");

    let client = http_client(DOWNLOAD_TIMEOUT_SECS)
        .map_err(|e| DownloadError::Other(format!("HTTP client: {e}")))?;

    // The archive and checksums.txt are required; the cosign sig/cert are
    // optional (an older release may lack them — an honest "checksum-only").
    let archive_url = format!("{base}/{archive_name}");
    let archive_bytes = fetch_bytes(&client, &archive_url, MAX_ARCHIVE_SIZE, authorization)?;
    let archive_path = workdir.join(archive_name);
    write_file(&archive_path, &archive_bytes, authorization)
        .map_err(|e| DownloadError::Other(format!("write archive: {e}")))?;

    let checksums_url = format!("{base}/checksums.txt");
    let checksums_bytes = fetch_bytes(&client, &checksums_url, MAX_METADATA_SIZE, authorization)?;
    let checksums_txt = String::from_utf8(checksums_bytes.clone())
        .map_err(|_| DownloadError::Other("checksums.txt is not valid UTF-8".to_string()))?;
    let checksums_path = workdir.join("checksums.txt");
    write_file(&checksums_path, &checksums_bytes, authorization)
        .map_err(|e| DownloadError::Other(format!("write checksums.txt: {e}")))?;

    let sig_path = fetch_optional(
        &client,
        &format!("{base}/checksums.txt.sig"),
        workdir,
        "checksums.txt.sig",
        authorization,
    );
    let cert_path = fetch_optional(
        &client,
        &format!("{base}/checksums.txt.pem"),
        workdir,
        "checksums.txt.pem",
        authorization,
    );

    Ok(ReleaseSet {
        tag: tag.to_string(),
        archive_path,
        checksums_txt,
        sig_path,
        cert_path,
        checksums_path,
    })
}

fn download_candidate_compatibility(
    tag: &str,
    target: &str,
    workdir: &Path,
    allow_unsigned: bool,
    authorization: &impl SelfEffectAuthorization,
) -> Result<release_compatibility::VerifiedCandidate, String> {
    let base = format!("https://github.com/{REPO}/releases/download/{tag}");
    let client = http_client(API_TIMEOUT_SECS)
        .map_err(|_| "cannot initialize compatibility verification client")?;
    let checksums = fetch_bytes(
        &client,
        &format!("{base}/checksums.txt"),
        MAX_METADATA_SIZE,
        authorization,
    )
    .map_err(|error| error.message())?;
    let checksums_txt =
        String::from_utf8(checksums.clone()).map_err(|_| "release checksums are not UTF-8")?;
    if selfupdate::checksum_for(&checksums_txt, release_compatibility::ASSET)
        .map_err(|_| "release checksums are malformed")?
        .is_none()
    {
        return Err("release has no checksum-bound compatibility document; automatic update is unsupported, use the owning installation channel after reviewing policy, lock, trust, and service compatibility".into());
    }
    let checksums_path = workdir.join("checksums.txt");
    write_file(&checksums_path, &checksums, authorization)
        .map_err(|_| "cannot stage signed compatibility checksums")?;
    let release = ReleaseSet {
        tag: tag.into(),
        archive_path: workdir.join(selfupdate::release_archive_name(target)),
        checksums_txt,
        sig_path: fetch_optional(
            &client,
            &format!("{base}/checksums.txt.sig"),
            workdir,
            "checksums.txt.sig",
            authorization,
        ),
        cert_path: fetch_optional(
            &client,
            &format!("{base}/checksums.txt.pem"),
            workdir,
            "checksums.txt.pem",
            authorization,
        ),
        checksums_path,
    };
    let bytes = fetch_bytes(
        &client,
        &format!("{base}/{}", release_compatibility::ASSET),
        MAX_METADATA_SIZE,
        authorization,
    )
    .map_err(|error| error.message())?;
    release_compatibility::VerifiedCandidate::verify(&release, &bytes, target, allow_unsigned)
}

/// Resolve the latest published release version through the GitHub API.
fn fetch_latest_version(
    authorization: &impl SelfEffectAuthorization,
) -> Result<SemVer, DownloadError> {
    let client = http_client(API_TIMEOUT_SECS)
        .map_err(|e| DownloadError::Other(format!("HTTP client: {e}")))?;
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let body = fetch_bytes(&client, &url, MAX_METADATA_SIZE, authorization)?;
    let json: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| DownloadError::Other(format!("GitHub API response was not JSON: {e}")))?;
    let tag = json
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DownloadError::Other("GitHub API response had no tag_name".to_string()))?;
    SemVer::parse(tag).ok_or_else(|| {
        DownloadError::Other(format!(
            "latest release tag `{tag}` is not a parseable version"
        ))
    })
}

/// Build a blocking reqwest client with a timeout and a tirith User-Agent
/// (GitHub requires a User-Agent on API requests).
fn http_client(timeout_secs: u64) -> Result<reqwest::blocking::Client, reqwest::Error> {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .dns_resolver(tirith_core::ssrf_guard::ssrf_guard_resolver())
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(tirith_core::ssrf_guard::server_redirect_policy())
        .build()
}

/// GET `url` and return the body, capped at `max`. Maps connection errors to
/// `Offline`, 404 to `NotFound`, and everything else to `Other`.
fn fetch_bytes(
    client: &reqwest::blocking::Client,
    url: &str,
    max: u64,
    authorization: &impl SelfEffectAuthorization,
) -> Result<Vec<u8>, DownloadError> {
    validate_download_url(url)?;
    authorization
        .authorize_effect()
        .map_err(DownloadError::Other)?;
    let resp = client
        .get(url)
        .header(
            "User-Agent",
            format!("tirith/{} (self-update)", env!("CARGO_PKG_VERSION")),
        )
        .send()
        .map_err(|e| {
            // Connect/timeout → offline; anything else → operational.
            if e.is_connect() || e.is_timeout() {
                DownloadError::Offline(e.to_string())
            } else {
                DownloadError::Other(e.to_string())
            }
        })?;

    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(DownloadError::NotFound(format!("{url} returned 404")));
    }
    if !status.is_success() {
        return Err(DownloadError::Other(format!(
            "{url} returned HTTP {status}"
        )));
    }

    // Fast-reject via Content-Length before reading.
    if let Some(len) = resp.content_length() {
        if len > max {
            return Err(DownloadError::Other(format!(
                "{url} body is {len} bytes (max {max})"
            )));
        }
    }

    use std::io::Read as _;
    let mut buf = Vec::new();
    resp.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| DownloadError::Other(format!("reading {url}: {e}")))?;
    if buf.len() as u64 > max {
        return Err(DownloadError::Other(format!(
            "{url} body exceeds the {max}-byte limit"
        )));
    }
    Ok(buf)
}

fn validate_download_url(url: &str) -> Result<(), DownloadError> {
    tirith_core::url_validate::validate_server_url(url)
        .map_err(|reason| DownloadError::Other(format!("refusing unsafe download URL: {reason}")))
}

/// Best-effort fetch of an optional release asset (the cosign sig / cert).
/// Returns `None` on any error — the caller treats absence as "no signature".
fn fetch_optional(
    client: &reqwest::blocking::Client,
    url: &str,
    workdir: &Path,
    name: &str,
    authorization: &impl SelfEffectAuthorization,
) -> Option<PathBuf> {
    let bytes = fetch_bytes(client, url, MAX_METADATA_SIZE, authorization).ok()?;
    let path = workdir.join(name);
    write_file(&path, &bytes, authorization).ok()?;
    Some(path)
}

/// Strength of a successful archive verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChecksumStrength {
    /// Checksum matched AND the cosign signature verified.
    Signed,
    /// Checksum matched; signature not checked (cosign absent).
    ChecksumOnly,
}

/// Outcome of verifying a downloaded archive against its checksums file.
enum ArchiveVerdict {
    /// The archive's SHA-256 matched the entry in `checksums.txt`.
    Ok {
        signed: ChecksumStrength,
        /// Exact digest from the checksum entry. Privileged helper staging
        /// re-checks the root-owned archive copy against this value.
        #[cfg_attr(
            not(all(target_os = "linux", target_arch = "x86_64")),
            allow(dead_code)
        )]
        archive_sha256: String,
        /// Why the signature was NOT checked (`None` when fully signed). For
        /// `ChecksumOnly` this distinguishes "cosign not installed" from
        /// "cosign present but unrunnable" — lost by an `eprintln!` under JSON.
        cosign_note: Option<String>,
    },
    /// Verification was attempted and FAILED (mismatch / bad signature).
    Failed(String),
    /// `checksums.txt` had no entry for this archive — cannot verify.
    ChecksumMissing(String),
}

/// Verify a downloaded `ReleaseSet`'s archive against `checksums.txt`, then —
/// if `cosign` is available and the release shipped a signature — verify the
/// cosign signature over `checksums.txt`.
fn verify_archive_against_checksums(release: &ReleaseSet, archive_name: &str) -> ArchiveVerdict {
    let cosign = cosign_program();
    verify_archive_against_checksums_with_program(release, archive_name, cosign.as_deref())
}

/// Internal exact-executable seam for archive verification. Production reaches
/// this only through [`cosign_program`], which preserves the trusted fixed-path
/// policy on Linux. Tests pass a private fixture path directly so they can
/// exercise a non-zero verifier result without weakening that resolver.
fn verify_archive_against_checksums_with_program(
    release: &ReleaseSet,
    archive_name: &str,
    cosign: Option<&Path>,
) -> ArchiveVerdict {
    // 1. Archive bytes vs the digest in checksums.txt.
    let archive_bytes = match std::fs::read(&release.archive_path) {
        Ok(b) => b,
        Err(e) => {
            return ArchiveVerdict::Failed(format!("could not re-read the downloaded archive: {e}"))
        }
    };
    let archive_sha = hex_sha256(&archive_bytes);

    let expected = match selfupdate::checksum_for(&release.checksums_txt, archive_name) {
        Ok(Some(d)) => d,
        Ok(None) => {
            return ArchiveVerdict::ChecksumMissing(format!(
                "checksums.txt has no entry for {archive_name}"
            ))
        }
        Err(e) => return ArchiveVerdict::Failed(format!("checksums.txt is malformed: {e}")),
    };

    if !selfupdate::digest_eq(&archive_sha, &expected) {
        return ArchiveVerdict::Failed(format!(
            "archive SHA-256 mismatch: downloaded {} but checksums.txt expects {}",
            short(&archive_sha),
            short(&expected),
        ));
    }

    // 2. cosign signature over checksums.txt, if possible.
    match verify_cosign_signature_with_program(release, cosign) {
        CosignOutcomeInternal::Verified => ArchiveVerdict::Ok {
            signed: ChecksumStrength::Signed,
            archive_sha256: expected,
            cosign_note: None,
        },
        CosignOutcomeInternal::Unavailable(reason) => ArchiveVerdict::Ok {
            signed: ChecksumStrength::ChecksumOnly,
            archive_sha256: expected,
            cosign_note: Some(reason.detail()),
        },
        CosignOutcomeInternal::Failed(reason) => {
            ArchiveVerdict::Failed(format!("cosign signature verification FAILED: {reason}"))
        }
    }
}

/// Why a cosign signature check could not be performed. NOT a verification
/// failure (an honest "signature not checked"), but the cases differ
/// operationally and the distinction must reach JSON output.
enum CosignUnavailable {
    /// The release did not publish a `.sig`/`.pem` pair at all.
    NoSignaturePublished,
    /// No `cosign` binary is resolvable on `PATH`.
    NotInstalled,
    /// `cosign` is on `PATH` but could not be executed (string is the spawn
    /// error). Distinct from `NotInstalled` so we don't misadvise "install it".
    ExecFailed(String),
}

impl CosignUnavailable {
    /// One-line, JSON-safe explanation of why the signature was not checked.
    fn detail(&self) -> String {
        match self {
            CosignUnavailable::NoSignaturePublished => {
                "this release did not publish a cosign signature, so only the checksum was \
                 verified"
                    .to_string()
            }
            CosignUnavailable::NotInstalled => {
                "cosign is not installed, so the signature was not checked — install cosign and \
                 re-run for full signature verification"
                    .to_string()
            }
            CosignUnavailable::ExecFailed(err) => format!(
                "cosign is installed but could not be executed ({err}), so the signature was \
                 not checked — verify the cosign installation"
            ),
        }
    }
}

/// Outcome of attempting cosign verification.
enum CosignOutcomeInternal {
    /// The signature verified against the expected Sigstore identity.
    Verified,
    /// Verification could not be attempted (not a failure — see
    /// [`CosignUnavailable`]).
    Unavailable(CosignUnavailable),
    /// `cosign` ran and the signature did NOT verify.
    Failed(String),
}

/// Verify the cosign keyless signature over `checksums.txt`.
///
/// No in-process Sigstore (keyless needs Rekor/Fulcio), so this shells out to
/// `cosign` exactly as `scripts/install.sh` does, with the SAME pinned identity
/// and OIDC issuer. Missing cosign / no signature → `Unavailable` (honest, never
/// a false pass); the cases are reported distinctly so JSON consumers can tell
/// "cosign absent" from "cosign broken".
fn verify_cosign_signature_with_program(
    release: &ReleaseSet,
    cosign: Option<&Path>,
) -> CosignOutcomeInternal {
    let (sig, cert) = match (&release.sig_path, &release.cert_path) {
        (Some(s), Some(c)) => (s, c),
        _ => return CosignOutcomeInternal::Unavailable(CosignUnavailable::NoSignaturePublished),
    };

    let Some(cosign) = cosign else {
        return CosignOutcomeInternal::Unavailable(CosignUnavailable::NotInstalled);
    };

    use tirith_core::trusted_child::{ChildLimits, ChildOutcome, ChildSpec, TrustedExecutable};
    let executable = match TrustedExecutable::from_absolute(cosign, &[]) {
        Ok(executable) => executable,
        Err(_) => {
            return CosignOutcomeInternal::Unavailable(CosignUnavailable::ExecFailed(
                "signature verifier executable is untrusted".into(),
            ))
        }
    };
    let identity = format!("{COSIGN_WORKFLOW_IDENTITY}{}", release.tag);
    let args = vec![
        std::ffi::OsString::from("verify-blob"),
        "--signature".into(),
        sig.as_os_str().to_owned(),
        "--certificate".into(),
        cert.as_os_str().to_owned(),
        "--certificate-identity".into(),
        identity.into(),
        "--certificate-oidc-issuer".into(),
        COSIGN_OIDC_ISSUER.into(),
        release.checksums_path.as_os_str().to_owned(),
    ];
    let spec = ChildSpec::new(
        args,
        ChildLimits::new(Duration::from_secs(45), 64 * 1024, 64 * 1024),
    )
    .inherit_env(&[
        "HOME",
        "PATH",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "SYSTEMROOT",
        "SystemRoot",
        "TEMP",
        "TMP",
    ]);
    match tirith_core::trusted_child::run(&executable, &spec) {
        ChildOutcome::Completed { status, .. } if status.success() => {
            CosignOutcomeInternal::Verified
        }
        ChildOutcome::Completed { stderr, .. } => CosignOutcomeInternal::Failed(
            String::from_utf8_lossy(&stderr)
                .lines()
                .next()
                .unwrap_or("cosign verify-blob exited non-zero")
                .to_string(),
        ),
        ChildOutcome::SpawnError(error) => {
            CosignOutcomeInternal::Unavailable(CosignUnavailable::ExecFailed(error))
        }
        ChildOutcome::Timeout { .. } => CosignOutcomeInternal::Failed(
            "signature verifier exceeded its 45-second deadline".into(),
        ),
        ChildOutcome::OutputLimitExceeded { .. } => CosignOutcomeInternal::Failed(
            "signature verifier exceeded its bounded output limit".into(),
        ),
        ChildOutcome::WaitError(_) | ChildOutcome::CleanupError(_) => {
            CosignOutcomeInternal::Failed(
                "signature verifier completion could not be confirmed".into(),
            )
        }
    }
}

fn cosign_program() -> Option<PathBuf> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        // This verifier authorizes bytes that later cross a sudo boundary.
        // Never accept a caller-PATH executable for that decision.
        ["/usr/bin/cosign", "/usr/local/bin/cosign"]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| {
                super::package_approval_authority_native::validate_root_owned_executable(path)
                    .is_ok()
            })
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .map(|directory| {
                directory.join(if cfg!(windows) {
                    "cosign.exe"
                } else {
                    "cosign"
                })
            })
            .find(|candidate| candidate.is_file())
    }
}

/// Root-managed system binary directories searched for `tar`, mirroring
/// `TRUSTED_ZSH_SEARCH_DIRS`. Global root-owned locations only: no per-user
/// profile, because a same-UID writer must not be able to choose the archiver
/// that unpacks a release during self-update.
#[cfg(all(unix, not(target_os = "android")))]
const TRUSTED_TAR_SEARCH_DIRS: [&str; 4] = [
    "/bin",
    "/usr/bin",
    "/run/current-system/sw/bin",
    "/nix/var/nix/profiles/default/bin",
];

/// Android ships `tar` here. Termux has its own, but the app can replace that one.
#[cfg(target_os = "android")]
const TRUSTED_TAR_SEARCH_DIRS: [&str; 1] = ["/system/bin"];

/// Note the privileged installer below still calls `/usr/bin/tar` (alongside
/// `/usr/bin/install` and `/usr/bin/sha256sum`) through `run_as_root`. That is a
/// separate, fully hardcoded helper set executed as root, where provenance is
/// resolved under a different UID than this check runs as; it is deliberately
/// left alone rather than half-converted here.
#[cfg(unix)]
fn resolve_trusted_tar() -> Result<tirith_core::trusted_child::TrustedExecutable, String> {
    let search_path = std::env::join_paths(TRUSTED_TAR_SEARCH_DIRS)
        .map_err(|error| format!("could not construct trusted tar search path: {error}"))?;
    tirith_core::trusted_child::resolve_system_helper_on_path("tar", &search_path)
        .map_err(|error| format!("trusted system tar not found: {error}"))
}

/// Extract the `tirith` binary (`tirith.exe` on Windows) from a release archive
/// into `workdir` and return its path. Shells out to `tar` / PowerShell
/// `Expand-Archive` rather than pulling in an archive crate.
///
/// Path-traversal containment (defense-in-depth, done unconditionally even
/// though the archive is already checksum/cosign-verified): `tar` runs with
/// `--no-same-owner`, and the produced path is canonicalized and asserted to lie
/// INSIDE `extract_dir`, so an escaping symlink member is rejected here rather
/// than hashed/installed.
fn extract_tirith_binary(
    archive: &Path,
    target: &str,
    workdir: &Path,
    authorization: &impl SelfEffectAuthorization,
) -> Result<PathBuf, String> {
    let extract_dir = workdir.join("extracted");
    authorization.authorize_effect()?;
    std::fs::create_dir_all(&extract_dir).map_err(|e| format!("create extract dir: {e}"))?;

    let binary_name = if target.contains("windows") {
        "tirith.exe"
    } else {
        "tirith"
    };

    if target.contains("windows") {
        // `.zip` via PowerShell Expand-Archive.
        authorization.authorize_effect()?;
        let status = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(format!(
                "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                archive.display(),
                extract_dir.display(),
            ))
            .status()
            .map_err(|e| format!("could not run PowerShell Expand-Archive: {e}"))?;
        if !status.success() {
            return Err("Expand-Archive failed to extract the release zip".to_string());
        }
    } else {
        // `.tar.gz` via `tar`. `--no-same-owner` keeps extracted files owned by
        // the current user regardless of the archived uid/gid (matters as root).
        // Resolve `tar` from a FIXED list of root-managed system directories
        // instead of the single hardcoded `/usr/bin/tar`. Pinning one absolute
        // path kept ambient PATH out of the self-update flow, which is the
        // property worth keeping, but it also made self-update fail outright on
        // any layout that ships tar elsewhere (/bin/tar, NixOS) -- and the
        // update mechanism is the one thing you cannot fix remotely once it is
        // broken. Searching a fixed list still keeps PATH out of it, and
        // `resolve_system_helper_on_path` additionally applies the shared
        // system-helper provenance policy that a bare path string never did.
        #[cfg(unix)]
        let trusted_tar = resolve_trusted_tar()?;
        #[cfg(not(unix))]
        // Both branches must yield `&Path`: the unix arm binds
        // `trusted_tar.path()`.
        let tar = std::path::Path::new("tar");
        authorization.authorize_effect()?;
        #[cfg(unix)]
        {
            use tirith_core::trusted_child::{ChildLimits, ChildOutcome, ChildSpec};
            let spec = ChildSpec::new(
                [
                    std::ffi::OsString::from("--no-same-owner"),
                    // The `tar` of Android 10 follows `../` and links in the
                    // name of a member. Only `tirith` itself is unpacked: the
                    // name at the end also stands for everything below it.
                    #[cfg(target_os = "android")]
                    format!("--exclude={binary_name}/*").into(),
                    "-xzf".into(),
                    archive.as_os_str().to_owned(),
                    "-C".into(),
                    extract_dir.as_os_str().to_owned(),
                    #[cfg(target_os = "android")]
                    binary_name.into(),
                ],
                ChildLimits::new(Duration::from_secs(120), 64 * 1024, 64 * 1024),
            );
            match tirith_core::trusted_child::run(&trusted_tar, &spec) {
                ChildOutcome::Completed { status, .. } if status.success() => {}
                _ => {
                    return Err(
                        "trusted tar extraction failed or exceeded its time/output limit".into(),
                    )
                }
            }
        }
        #[cfg(not(unix))]
        {
            let status = std::process::Command::new(tar)
                .arg("--no-same-owner")
                .arg("-xzf")
                .arg(archive)
                .arg("-C")
                .arg(&extract_dir)
                .status()
                .map_err(|_| "cannot run archive extractor")?;
            if !status.success() {
                return Err("tar failed to extract the release archive".into());
            }
        }
    }

    let binary = extract_dir.join(binary_name);
    if !binary.is_file() {
        return Err(format!(
            "release archive did not contain a `{binary_name}` binary"
        ));
    }

    // Containment check: the extracted binary must canonicalize to a path
    // INSIDE `extract_dir`, catching a symlink or `..` member that escapes.
    let canonical_extract_dir = extract_dir
        .canonicalize()
        .map_err(|e| format!("could not canonicalize the extraction directory: {e}"))?;
    let canonical_binary = binary
        .canonicalize()
        .map_err(|e| format!("could not canonicalize the extracted `{binary_name}` path: {e}"))?;
    if !canonical_binary.starts_with(&canonical_extract_dir) {
        return Err(format!(
            "the extracted `{binary_name}` resolves to {} which is OUTSIDE the extraction \
             directory {} — refusing to use it (the release archive may contain a \
             path-traversal payload)",
            canonical_binary.display(),
            canonical_extract_dir.display(),
        ));
    }

    Ok(canonical_binary)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const PACKAGE_APPROVAL_HELPER_PATH: &str = "/usr/local/libexec/tirith-package-approval-authority";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const PACKAGE_APPROVAL_HELPER_BACKUP: &str =
    "/usr/local/libexec/tirith-package-approval-authority.tirith-previous";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const PACKAGE_APPROVAL_HELPER_PREVIOUSLY_ABSENT: &str =
    "/usr/local/libexec/tirith-package-approval-authority.tirith-previous.absent";

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn installed_package_approval_helper_path() -> Option<PathBuf> {
    [
        "/usr/libexec/tirith-package-approval-authority",
        PACKAGE_APPROVAL_HELPER_PATH,
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn extracted_package_approval_helper(workdir: &Path, target: &str) -> Result<PathBuf, String> {
    if target != "x86_64-unknown-linux-gnu" && target != "x86_64-unknown-linux-musl" {
        return Err("x86_64 Linux update selected an incompatible release target".to_string());
    }
    let extract_dir = workdir.join("extracted").canonicalize().map_err(|error| {
        format!("could not canonicalize the verified extraction directory: {error}")
    })?;
    let helper = extract_dir.join("tirith-package-approval-authority");
    let canonical = helper.canonicalize().map_err(|error| {
        format!("verified release is missing the package-approval helper: {error}")
    })?;
    if !canonical.starts_with(&extract_dir) || !canonical.is_file() {
        return Err(
            "release package-approval helper escaped the verified archive root".to_string(),
        );
    }
    Ok(canonical)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct HelperInstallRollback {
    transaction_dir: PathBuf,
    had_live_helper: bool,
    had_prior_backup: bool,
    had_prior_absent_marker: bool,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_as_root(
    authorization: &impl SelfEffectAuthorization,
    program: &str,
    args: &[&std::ffi::OsStr],
) -> Result<(), String> {
    authorization.authorize_effect()?;
    let mut command = if unsafe { libc::geteuid() } == 0 {
        std::process::Command::new(program)
    } else {
        let sudo = Path::new("/usr/bin/sudo");
        super::package_approval_authority_native::validate_root_owned_executable(sudo)
            .map_err(|error| error.to_string())?;
        let mut command = std::process::Command::new(sudo);
        command.arg("--").arg(program);
        command
    };
    let status = command
        .args(args)
        .status()
        .map_err(|error| format!("could not run privileged installer: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("privileged package-approval helper installer failed".to_string())
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_as_root_output(
    authorization: &impl SelfEffectAuthorization,
    program: &str,
    args: &[&std::ffi::OsStr],
) -> Result<std::process::Output, String> {
    authorization.authorize_effect()?;
    let mut command = if unsafe { libc::geteuid() } == 0 {
        std::process::Command::new(program)
    } else {
        let sudo = Path::new("/usr/bin/sudo");
        super::package_approval_authority_native::validate_root_owned_executable(sudo)
            .map_err(|error| error.to_string())?;
        let mut command = std::process::Command::new(sudo);
        command.arg("--").arg(program);
        command
    };
    let output = command
        .args(args)
        .output()
        .map_err(|error| format!("could not run privileged installer: {error}"))?;
    if output.status.success() {
        Ok(output)
    } else {
        Err("privileged package-approval helper installer failed".to_string())
    }
}

/// What the paired helper rollback preserved, and where.
///
/// The preserved copy lives in a root-owned `0700` directory rather than the
/// system temp dir, because the path is later handed to a privileged
/// `/usr/bin/install` that re-opens it by name.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct HelperRollbackPreserve {
    transaction_dir: PathBuf,
    /// `None` when there was no live helper to preserve. The caller enters the
    /// preserve block when merely the backup or the previously-absent marker
    /// exists, so "nothing captured" is a normal outcome, not a failure.
    preserved: Option<PathBuf>,
}

/// Create the root-owned `0700` staging directory for a paired helper rollback.
/// Same discipline as [`install_package_approval_helper_for_update`]: validate
/// the admin hierarchy first, so root never creates anything beneath a path an
/// unprivileged writer controls.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn stage_helper_rollback_dir(
    authorization: &impl SelfEffectAuthorization,
) -> Result<PathBuf, String> {
    use std::ffi::OsStr;

    super::package_approval_authority_native::validate_admin_hierarchy(Path::new("/usr/local"), 0)
        .map_err(|error| error.to_string())?;
    run_as_root(
        authorization,
        "/usr/bin/install",
        &[
            OsStr::new("-d"),
            OsStr::new("-m"),
            OsStr::new("755"),
            OsStr::new("/usr/local/libexec"),
        ],
    )?;
    super::package_approval_authority_native::validate_admin_hierarchy(
        Path::new("/usr/local/libexec"),
        0,
    )
    .map_err(|error| error.to_string())?;
    let directory = PathBuf::from(format!(
        "/usr/local/libexec/.tirith-helper-rollback-{}",
        uuid::Uuid::new_v4().simple()
    ));
    run_as_root(
        authorization,
        "/usr/bin/install",
        &[
            OsStr::new("-d"),
            OsStr::new("-m"),
            OsStr::new("700"),
            directory.as_os_str(),
        ],
    )?;
    Ok(directory)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn remove_helper_rollback_dir(
    authorization: &impl SelfEffectAuthorization,
    directory: &Path,
) -> Result<(), String> {
    use std::ffi::OsStr;

    run_as_root(
        authorization,
        "/bin/rm",
        &[OsStr::new("-rf"), directory.as_os_str()],
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn install_package_approval_helper_for_update(
    archive: &Path,
    archive_sha256: &str,
    authorization: &impl SelfEffectAuthorization,
) -> Result<HelperInstallRollback, String> {
    use std::ffi::OsStr;

    let destination = Path::new(PACKAGE_APPROVAL_HELPER_PATH);
    let backup = Path::new(PACKAGE_APPROVAL_HELPER_BACKUP);
    super::package_approval_authority_native::validate_admin_hierarchy(Path::new("/usr/local"), 0)
        .map_err(|error| error.to_string())?;
    run_as_root(
        authorization,
        "/usr/bin/install",
        &[
            OsStr::new("-d"),
            OsStr::new("-m"),
            OsStr::new("755"),
            OsStr::new("/usr/local/libexec"),
        ],
    )?;
    super::package_approval_authority_native::validate_admin_hierarchy(
        Path::new("/usr/local/libexec"),
        0,
    )
    .map_err(|error| error.to_string())?;
    if archive_sha256.len() != 64
        || !archive_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err("verified release archive has an invalid SHA-256".to_string());
    }
    let transaction_dir = PathBuf::from(format!(
        "/usr/local/libexec/.tirith-helper-update-{}",
        uuid::Uuid::new_v4().simple()
    ));
    run_as_root(
        authorization,
        "/usr/bin/install",
        &[
            OsStr::new("-d"),
            OsStr::new("-m"),
            OsStr::new("700"),
            transaction_dir.as_os_str(),
        ],
    )?;
    let had_live_helper = destination.exists();
    let had_prior_backup = backup.exists();
    let prior_absent = Path::new(PACKAGE_APPROVAL_HELPER_PREVIOUSLY_ABSENT);
    let had_prior_absent_marker = prior_absent.exists();
    let transaction = HelperInstallRollback {
        transaction_dir: transaction_dir.clone(),
        had_live_helper,
        had_prior_backup,
        had_prior_absent_marker,
    };
    let preserve = |source: &Path, name: &str, mode: &str| {
        run_as_root(
            authorization,
            "/usr/bin/install",
            &[
                OsStr::new("-m"),
                OsStr::new(mode),
                source.as_os_str(),
                transaction_dir.join(name).as_os_str(),
            ],
        )
    };
    let preserve_result = (|| {
        if had_live_helper {
            preserve(destination, "live-before", "755")?;
        }
        if had_prior_backup {
            preserve(backup, "rollback-before", "755")?;
        }
        if had_prior_absent_marker {
            preserve(prior_absent, "absent-before", "600")?;
        }
        Ok::<(), String>(())
    })();
    if let Err(error) = preserve_result {
        // Best-effort: `error` is the result the caller acts on. But this is a
        // root-owned directory, so say something rather than leaving it to be
        // discovered later.
        if let Err(cleanup) = run_as_root(
            authorization,
            "/bin/rm",
            &[OsStr::new("-rf"), transaction_dir.as_os_str()],
        ) {
            eprintln!(
                "tirith: warning: could not remove the root-owned transaction directory {} \
                 ({cleanup}); remove it manually",
                transaction_dir.display()
            );
        }
        return Err(error);
    }

    let result = (|| {
        if had_live_helper {
            run_as_root(
                authorization,
                "/bin/rm",
                &[
                    OsStr::new("-f"),
                    OsStr::new(PACKAGE_APPROVAL_HELPER_PREVIOUSLY_ABSENT),
                ],
            )?;
            run_as_root(
                authorization,
                "/usr/bin/install",
                &[
                    OsStr::new("-m"),
                    OsStr::new("755"),
                    destination.as_os_str(),
                    backup.as_os_str(),
                ],
            )?;
        } else {
            run_as_root(
                authorization,
                "/bin/rm",
                &[OsStr::new("-f"), OsStr::new(PACKAGE_APPROVAL_HELPER_BACKUP)],
            )?;
            run_as_root(
                authorization,
                "/usr/bin/touch",
                &[OsStr::new(PACKAGE_APPROVAL_HELPER_PREVIOUSLY_ABSENT)],
            )?;
            run_as_root(
                authorization,
                "/bin/chmod",
                &[
                    OsStr::new("600"),
                    OsStr::new(PACKAGE_APPROVAL_HELPER_PREVIOUSLY_ABSENT),
                ],
            )?;
        }
        let staged_archive = transaction_dir.join("release.tar.gz");
        run_as_root(
            authorization,
            "/usr/bin/install",
            &[
                OsStr::new("-m"),
                OsStr::new("600"),
                archive.as_os_str(),
                staged_archive.as_os_str(),
            ],
        )?;
        let output = run_as_root_output(
            authorization,
            "/usr/bin/sha256sum",
            &[staged_archive.as_os_str()],
        )?;
        let observed = String::from_utf8(output.stdout)
            .map_err(|_| "privileged archive digest output was invalid".to_string())?;
        if observed.split_whitespace().next() != Some(archive_sha256) {
            return Err("root-owned staged archive failed its signed digest check".to_string());
        }
        run_as_root(
            authorization,
            "/usr/bin/tar",
            &[
                OsStr::new("--no-same-owner"),
                OsStr::new("-xzf"),
                staged_archive.as_os_str(),
                OsStr::new("-C"),
                transaction_dir.as_os_str(),
                OsStr::new("tirith-package-approval-authority"),
            ],
        )?;
        run_as_root(
            authorization,
            "/usr/bin/install",
            &[
                OsStr::new("-m"),
                OsStr::new("755"),
                transaction_dir
                    .join("tirith-package-approval-authority")
                    .as_os_str(),
                destination.as_os_str(),
            ],
        )
    })();
    match result {
        Ok(()) => Ok(transaction),
        Err(error) => match rollback_package_approval_helper_update(transaction, authorization) {
            Ok(()) => Err(error),
            Err(rollback_error) => Err(format!(
                "{error}; additionally failed to restore package-approval helper state: {rollback_error}"
            )),
        },
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn rollback_package_approval_helper_update(
    rollback: HelperInstallRollback,
    authorization: &impl SelfEffectAuthorization,
) -> Result<(), String> {
    use std::ffi::OsStr;

    let destination = Path::new(PACKAGE_APPROVAL_HELPER_PATH);
    if rollback.had_live_helper {
        run_as_root(
            authorization,
            "/usr/bin/install",
            &[
                OsStr::new("-m"),
                OsStr::new("755"),
                rollback.transaction_dir.join("live-before").as_os_str(),
                destination.as_os_str(),
            ],
        )?;
    } else {
        run_as_root(
            authorization,
            "/bin/rm",
            &[OsStr::new("-f"), destination.as_os_str()],
        )?;
    }
    if rollback.had_prior_backup {
        run_as_root(
            authorization,
            "/usr/bin/install",
            &[
                OsStr::new("-m"),
                OsStr::new("755"),
                rollback.transaction_dir.join("rollback-before").as_os_str(),
                OsStr::new(PACKAGE_APPROVAL_HELPER_BACKUP),
            ],
        )?;
    } else {
        run_as_root(
            authorization,
            "/bin/rm",
            &[OsStr::new("-f"), OsStr::new(PACKAGE_APPROVAL_HELPER_BACKUP)],
        )?;
    }
    if rollback.had_prior_absent_marker {
        run_as_root(
            authorization,
            "/usr/bin/install",
            &[
                OsStr::new("-m"),
                OsStr::new("600"),
                rollback.transaction_dir.join("absent-before").as_os_str(),
                OsStr::new(PACKAGE_APPROVAL_HELPER_PREVIOUSLY_ABSENT),
            ],
        )?;
    } else {
        run_as_root(
            authorization,
            "/bin/rm",
            &[
                OsStr::new("-f"),
                OsStr::new(PACKAGE_APPROVAL_HELPER_PREVIOUSLY_ABSENT),
            ],
        )?;
    }
    run_as_root(
        authorization,
        "/bin/rm",
        &[OsStr::new("-rf"), rollback.transaction_dir.as_os_str()],
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn commit_package_approval_helper_update(
    rollback: HelperInstallRollback,
    authorization: &impl SelfEffectAuthorization,
) -> Result<(), String> {
    use std::ffi::OsStr;
    run_as_root(
        authorization,
        "/bin/rm",
        &[OsStr::new("-rf"), rollback.transaction_dir.as_os_str()],
    )
}

/// Result of an atomic self-replace.
#[derive(Debug)]
struct SwapResult {
    /// Where the previous binary was saved (for `--rollback`).
    previous_backup: PathBuf,
}

/// The path the previous binary is saved to next to `binary_path`.
fn previous_backup_path(binary_path: &Path) -> PathBuf {
    let mut p = binary_path.to_path_buf();
    let name = binary_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tirith".to_string());
    p.set_file_name(format!("{name}.tirith-previous"));
    p
}

/// Atomically replace the binary at `dest` with `new_binary`, keeping the
/// current `dest` as a `.tirith-previous` backup for rollback.
///
/// Safety: the new binary is staged in `dest`'s own directory (so the swap is a
/// same-filesystem, atomic rename) with the exec bit set before the rename; the
/// current `dest` is backed up first; the swap is a single `rename(temp, dest)`
/// so a reader always sees either the old or the new binary, never a partial.
fn atomic_self_replace(
    dest: &Path,
    new_binary: &Path,
    expected_new_sha256: &str,
    expected_dest_sha256: &str,
    expected_backup_sha256: Option<&str>,
    authorization: &impl SelfEffectAuthorization,
) -> Result<SwapResult, String> {
    let dir = dest
        .parent()
        .ok_or_else(|| "cannot determine the binary's directory".to_string())?;

    // Refuse early on a non-writable directory: a clean error beats a raw
    // rename failure, and no temp file is created.
    verify_exact_regular_preimage(dest, Some(expected_dest_sha256))?;
    verify_exact_regular_preimage(new_binary, Some(expected_new_sha256))?;
    let backup = previous_backup_path(dest);
    verify_exact_regular_preimage(&backup, expected_backup_sha256)?;
    authorization.authorize_effect()?;
    if !dir_is_writable(dir) {
        return Err(format!(
            "the directory {} is not writable — tirith cannot replace its own binary there \
             (is this a system path that needs sudo, or a package-managed install?)",
            dir.display()
        ));
    }

    // Preserve an older rollback point until the entire replacement commits.
    // A failed second update must not destroy the only known-good backup.
    let prior_backup = if backup.exists() {
        authorization.authorize_effect()?;
        let preserved = tempfile::Builder::new()
            .prefix(".tirith-prior-backup-")
            .tempfile_in(dir)
            .map_err(|e| format!("could not preserve the prior rollback backup: {e}"))?;
        std::fs::copy(&backup, preserved.path())
            .and_then(|_| preserved.as_file().sync_all())
            .map_err(|e| format!("could not preserve the prior rollback backup: {e}"))?;
        Some(preserved)
    } else {
        None
    };

    let replacement = (|| {
        // 1. Save the current binary as the rollback backup.
        verify_exact_regular_preimage(dest, Some(expected_dest_sha256))?;
        verify_exact_regular_preimage(&backup, expected_backup_sha256)?;
        authorization.authorize_effect()?;
        std::fs::copy(dest, &backup).map_err(|e| {
            format!(
                "could not save the current binary to {}: {e}",
                backup.display()
            )
        })?;
        // Durability: fsync the backup's CONTENTS so a crash after the swap
        // cannot leave the live binary replaced with a truncated rollback.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&backup)
            .and_then(|f| f.sync_all())
            .map_err(|e| {
                format!(
                    "could not sync the rollback backup {}: {e}",
                    backup.display()
                )
            })?;

        // 2. Copy the new binary into a temp file in the destination directory.
        authorization.authorize_effect()?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".tirith-new-")
            .tempfile_in(dir)
            .map_err(|e| format!("could not create a temp file in {}: {e}", dir.display()))?;
        let new_bytes =
            std::fs::read(new_binary).map_err(|e| format!("could not read the new binary: {e}"))?;
        if !selfupdate::digest_eq(&hex_sha256(&new_bytes), expected_new_sha256) {
            return Err("candidate executable changed after compatibility verification".into());
        }
        tmp.write_all(&new_bytes)
            .map_err(|e| format!("could not write the new binary: {e}"))?;
        tmp.flush()
            .map_err(|e| format!("could not flush the new binary: {e}"))?;

        // 3. Set the exec bit BEFORE the swap so `tirith` is never
        // live-but-unrunnable.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("could not set executable permissions: {e}"))?;
        }
        tmp.as_file()
            .sync_all()
            .map_err(|e| format!("could not sync the new binary: {e}"))?;

        // 4. Atomic rename over the live binary.
        verify_exact_regular_preimage(dest, Some(expected_dest_sha256))?;
        authorization.authorize_effect()?;
        tmp.persist(dest).map_err(|e| {
            format!(
                "could not atomically replace {}: {} (the old binary is intact)",
                dest.display(),
                e.error
            )
        })?;
        fsync_parent_dir(dest);

        Ok(SwapResult {
            previous_backup: backup.clone(),
        })
    })();

    match replacement {
        Ok(swapped) => Ok(swapped),
        Err(error) => {
            authorization.authorize_effect()?;
            let restore_result = match prior_backup {
                Some(preserved) => preserved
                    .persist(&backup)
                    .map(|_| fsync_parent_dir(&backup))
                    .map_err(|e| e.error.to_string()),
                None => match std::fs::remove_file(&backup) {
                    Ok(()) => {
                        fsync_parent_dir(&backup);
                        Ok(())
                    }
                    Err(remove_error) if remove_error.kind() == std::io::ErrorKind::NotFound => {
                        Ok(())
                    }
                    Err(remove_error) => Err(remove_error.to_string()),
                },
            };
            match restore_result {
                Ok(()) => Err(error),
                Err(restore_error) => Err(format!(
                    "{error}; additionally could not restore the prior rollback backup: {restore_error}"
                )),
            }
        }
    }
}

/// Atomically install `source`'s bytes onto `dest`, used by `--rollback`.
///
/// Unlike [`atomic_self_replace`] this takes NO backup: rollback's `source` IS
/// the backup, which `atomic_self_replace` would clobber as its first step. This
/// reads `source` fully into memory up front, so the restored bytes are correct
/// even when `source == previous_backup_path(dest)`.
fn atomic_restore_from(
    dest: &Path,
    source: &Path,
    expected_dest_sha256: &str,
    expected_source_sha256: &str,
    authorization: &impl SelfEffectAuthorization,
) -> Result<(), String> {
    let dir = dest
        .parent()
        .ok_or_else(|| "cannot determine the binary's directory".to_string())?;
    verify_exact_regular_preimage(dest, Some(expected_dest_sha256))?;
    verify_exact_regular_preimage(source, Some(expected_source_sha256))?;
    authorization.authorize_effect()?;
    if !dir_is_writable(dir) {
        return Err(format!(
            "the directory {} is not writable — tirith cannot restore its binary there",
            dir.display()
        ));
    }

    // Read source bytes up front: `source` may then be freely overwritten.
    let bytes = std::fs::read(source).map_err(|e| {
        format!(
            "could not read the rollback binary {}: {e}",
            source.display()
        )
    })?;
    if !selfupdate::digest_eq(&hex_sha256(&bytes), expected_source_sha256) {
        return Err("rollback executable changed after compatibility verification".into());
    }

    authorization.authorize_effect()?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".tirith-rollback-")
        .tempfile_in(dir)
        .map_err(|e| format!("could not create a temp file in {}: {e}", dir.display()))?;
    tmp.write_all(&bytes)
        .map_err(|e| format!("could not write the rollback binary: {e}"))?;
    tmp.flush()
        .map_err(|e| format!("could not flush the rollback binary: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("could not set executable permissions: {e}"))?;
    }
    // Durability: fsync AFTER `set_permissions`, before the rename (syncing
    // first could leave the restored binary durable without the exec bit).
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("could not sync the rollback binary: {e}"))?;
    verify_exact_regular_preimage(dest, Some(expected_dest_sha256))?;
    verify_exact_regular_preimage(source, Some(expected_source_sha256))?;
    authorization.authorize_effect()?;
    tmp.persist(dest).map_err(|e| {
        format!(
            "could not atomically restore {}: {} (the current binary is intact)",
            dest.display(),
            e.error
        )
    })?;
    // Rename durability (see `atomic_self_replace`): fsync the parent dir.
    fsync_parent_dir(dest);
    verify_exact_regular_preimage(dest, Some(expected_source_sha256))
        .map_err(|error| format!("rollback file was replaced but verification failed; saved backup remains available: {error}"))?;
    Ok(())
}

fn verify_exact_regular_preimage(path: &Path, expected_sha256: Option<&str>) -> Result<(), String> {
    match (std::fs::symlink_metadata(path), expected_sha256) {
        (Err(error), None) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        (Err(error), _) => Err(format!(
            "could not revalidate the exact preimage at {}: {error}",
            path.display()
        )),
        (Ok(_), None) => Err(format!(
            "the previously absent self-update path {} appeared during the transaction",
            path.display()
        )),
        (Ok(metadata), Some(_)) if !metadata.file_type().is_file() => Err(format!(
            "self-update path {} is no longer a regular file",
            path.display()
        )),
        (Ok(_), Some(expected)) => match hash_file_opt(path) {
            Some(observed) if selfupdate::digest_eq(&observed, expected) => Ok(()),
            _ => Err(format!(
                "self-update path {} changed during the transaction",
                path.display()
            )),
        },
    }
}

/// fsync `path`'s parent directory after a rename so the new name→inode entry is
/// durable. Routes through the shared `fsync_parent_dir_logged`: the swap already
/// succeeded, so a dir-fsync failure is LOGGED, never fatal. No-op on non-Unix.
fn fsync_parent_dir(path: &Path) {
    tirith_core::util::fsync_parent_dir_logged(path, "binary swap");
}

/// Best-effort writability probe: try to create a temp file in `dir`.
fn dir_is_writable(dir: &Path) -> bool {
    tempfile::Builder::new()
        .prefix(".tirith-wtest-")
        .tempfile_in(dir)
        .is_ok()
}

use tirith_core::util::sha256_hex as hex_sha256;

/// SHA-256 of a file's contents, lowercase hex; `None` if it cannot be read.
pub(crate) fn hash_file_opt(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(hex_sha256(&bytes))
}

/// Write `bytes` to `path` (plain, non-atomic — only for files in a private temp dir).
fn write_file(
    path: &Path,
    bytes: &[u8],
    authorization: &impl SelfEffectAuthorization,
) -> std::io::Result<()> {
    authorization
        .authorize_effect()
        .map_err(std::io::Error::other)?;
    let mut f = std::fs::File::create(path)?;
    f.write_all(bytes)?;
    f.flush()
}

/// First 12 hex chars of a digest, for human messages.
fn short(digest: &str) -> String {
    digest.chars().take(12).collect()
}

/// One-line detail string for a verification status, for JSON `*_detail`.
fn status_detail(status: &VerificationStatus) -> String {
    match status {
        VerificationStatus::VerifiedSigned => {
            "binary matches the signed release (checksum + cosign signature verified)".to_string()
        }
        VerificationStatus::VerifiedChecksumOnly => {
            "binary matches the release checksum; cosign signature not checked".to_string()
        }
        VerificationStatus::Unverified { reason } | VerificationStatus::Failed { reason } => {
            reason.clone()
        }
    }
}

/// Short human label for a verification status (used in `version --provenance`).
fn describe_status(status: &VerificationStatus) -> String {
    match status {
        VerificationStatus::VerifiedSigned => "verified (signed release)".to_string(),
        VerificationStatus::VerifiedChecksumOnly => "verified (checksum only)".to_string(),
        VerificationStatus::Unverified { reason } => format!("unverified — {reason}"),
        VerificationStatus::Failed { reason } => format!("FAILED — {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The archiver used by self-update must never be selectable by a same-UID
    /// writer, so the search list stays fixed to global root-managed directories
    /// and deliberately excludes per-user profiles. This mirrors the equivalent
    /// guard on the trusted-zsh search path.
    #[cfg(unix)]
    #[test]
    fn trusted_tar_search_is_fixed_to_global_root_managed_directories() {
        #[cfg(not(target_os = "android"))]
        assert_eq!(
            TRUSTED_TAR_SEARCH_DIRS,
            [
                "/bin",
                "/usr/bin",
                "/run/current-system/sw/bin",
                "/nix/var/nix/profiles/default/bin",
            ]
        );
        // Not Termux's folder: the app can change the programs in it.
        #[cfg(target_os = "android")]
        assert_eq!(TRUSTED_TAR_SEARCH_DIRS, ["/system/bin"]);
        assert!(TRUSTED_TAR_SEARCH_DIRS.iter().all(|path| {
            path.starts_with('/')
                && !path.contains("per-user")
                && !path.contains(".nix-profile")
                && !path.contains("$HOME")
        }));
    }

    struct TestEffectAuthorization;

    impl SelfEffectAuthorization for TestEffectAuthorization {
        fn authorize_effect(&self) -> Result<(), String> {
            Ok(())
        }
    }

    #[cfg(unix)]
    fn write_owned_test_executable(path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::write(path, b"test-tirith").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    fn create_owned_test_dir_all(root: &Path, leaf: &Path) {
        use std::os::unix::fs::PermissionsExt as _;

        assert!(leaf.starts_with(root));
        std::fs::create_dir_all(leaf).unwrap();
        let mut current = leaf;
        loop {
            std::fs::set_permissions(current, std::fs::Permissions::from_mode(0o755)).unwrap();
            if current == root {
                break;
            }
            current = current
                .parent()
                .expect("Hermes fixture leaf stays under root");
        }
    }

    #[cfg(target_os = "linux")]
    fn linux_acl_blob(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut blob = 2_u32.to_le_bytes().to_vec();
        for (tag, permissions, id) in entries {
            blob.extend_from_slice(&tag.to_le_bytes());
            blob.extend_from_slice(&permissions.to_le_bytes());
            blob.extend_from_slice(&id.to_le_bytes());
        }
        blob
    }

    #[cfg(target_os = "linux")]
    fn set_linux_acl(path: &Path, name: &str, blob: &[u8]) {
        use std::os::unix::ffi::OsStrExt as _;

        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let name = std::ffi::CString::new(name).unwrap();
        // SAFETY: both strings are NUL-terminated and blob is readable for its
        // complete declared length.
        let status = unsafe {
            libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                blob.as_ptr().cast(),
                blob.len(),
                0,
            )
        };
        assert_eq!(status, 0, "setxattr: {}", std::io::Error::last_os_error());
    }

    #[cfg(unix)]
    #[test]
    fn hermes_root_must_be_absolute_normalized_and_outside_system_roots() {
        assert_eq!(
            configured_hermes_root(None, Some(Path::new("/home/alice"))),
            Some(PathBuf::from("/home/alice/.hermes"))
        );
        assert_eq!(
            configured_hermes_root(Some(std::ffi::OsStr::new("/opt/data")), None),
            Some(PathBuf::from("/opt/data"))
        );
        for rejected in [
            "",
            "relative/hermes",
            "/tmp/../usr/local",
            "/usr/local",
            "/nix/store/immutable-hermes",
            "/opt/homebrew/Cellar/tirith",
        ] {
            assert_eq!(
                configured_hermes_root(Some(std::ffi::OsStr::new(rejected)), None),
                None,
                "unsafe Hermes root must be refused: {rejected}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn hermes_install_proof_accepts_only_exact_owned_layouts() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("hermes");
        let bin = root.join("bin");
        create_owned_test_dir_all(&root, &bin);
        let direct = bin.join("tirith");
        write_owned_test_executable(&direct);
        let canonical_direct = direct.canonicalize().unwrap();

        assert!(hermes_install_path_is_proven(
            &canonical_direct,
            Some(root.as_path())
        ));

        let profile_bin = root.join("profiles").join("default").join("bin");
        create_owned_test_dir_all(&root, &profile_bin);
        let profile = profile_bin.join("tirith");
        write_owned_test_executable(&profile);
        assert!(hermes_install_path_is_proven(
            &profile.canonicalize().unwrap(),
            Some(root.as_path())
        ));

        let outside = directory.path().join("tirith");
        write_owned_test_executable(&outside);
        assert!(!hermes_install_path_is_proven(
            &outside.canonicalize().unwrap(),
            Some(root.as_path())
        ));
    }

    #[cfg(unix)]
    #[test]
    fn hermes_install_proof_rejects_writable_or_symlinked_boundaries() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let directory = tempfile::tempdir().unwrap();
        let writable_root = directory.path().join("writable-hermes");
        let writable_bin = writable_root.join("bin");
        create_owned_test_dir_all(&writable_root, &writable_bin);
        let writable_binary = writable_bin.join("tirith");
        write_owned_test_executable(&writable_binary);
        std::fs::set_permissions(&writable_bin, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(!hermes_install_path_is_proven(
            &writable_binary.canonicalize().unwrap(),
            Some(writable_root.as_path())
        ));

        let symlink_root = directory.path().join("symlink-hermes");
        let real_bin = directory.path().join("real-bin");
        create_owned_test_dir_all(&symlink_root, &symlink_root);
        create_owned_test_dir_all(&real_bin, &real_bin);
        let real_binary = real_bin.join("tirith");
        write_owned_test_executable(&real_binary);
        symlink(&real_bin, symlink_root.join("bin")).unwrap();
        assert!(!hermes_install_path_is_proven(
            &real_binary.canonicalize().unwrap(),
            Some(symlink_root.as_path())
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hermes_install_proof_rejects_foreign_write_acl_entries() {
        use std::os::unix::fs::PermissionsExt as _;

        const ACL_USER_OBJ: u16 = 0x01;
        const ACL_USER: u16 = 0x02;
        const ACL_GROUP_OBJ: u16 = 0x04;
        const ACL_MASK: u16 = 0x10;
        const ACL_OTHER: u16 = 0x20;
        const UNDEFINED_ID: u32 = u32::MAX;

        // SAFETY: geteuid has no preconditions.
        let effective_uid = unsafe { libc::geteuid() };
        let foreign_uid = if effective_uid == 1 { 2 } else { 1 };
        assert_ne!(foreign_uid, 0);
        assert_ne!(foreign_uid, effective_uid);
        let access_acl = linux_acl_blob(&[
            (ACL_USER_OBJ, 7, UNDEFINED_ID),
            (ACL_USER, 7, foreign_uid),
            (ACL_GROUP_OBJ, 5, UNDEFINED_ID),
            // Keep the named write entry masked off so the ordinary mode stays
            // 0755; the trusted-path ACL policy must still see and reject it.
            (ACL_MASK, 5, UNDEFINED_ID),
            (ACL_OTHER, 5, UNDEFINED_ID),
        ]);

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("access-acl-hermes");
        let bin = root.join("bin");
        create_owned_test_dir_all(&root, &bin);
        let binary = bin.join("tirith");
        write_owned_test_executable(&binary);
        set_linux_acl(&binary, "system.posix_acl_access", &access_acl);
        assert_eq!(
            std::fs::metadata(&binary).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!hermes_install_path_is_proven(
            &binary.canonicalize().unwrap(),
            Some(root.as_path())
        ));

        let default_acl = linux_acl_blob(&[
            (ACL_USER_OBJ, 7, UNDEFINED_ID),
            (ACL_USER, 7, foreign_uid),
            (ACL_GROUP_OBJ, 5, UNDEFINED_ID),
            (ACL_MASK, 7, UNDEFINED_ID),
            (ACL_OTHER, 5, UNDEFINED_ID),
        ]);
        let default_root = directory.path().join("default-acl-hermes");
        let default_bin = default_root.join("bin");
        create_owned_test_dir_all(&default_root, &default_bin);
        let default_binary = default_bin.join("tirith");
        write_owned_test_executable(&default_binary);
        set_linux_acl(&default_bin, "system.posix_acl_default", &default_acl);
        assert_eq!(
            std::fs::metadata(&default_bin)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(!hermes_install_path_is_proven(
            &default_binary.canonicalize().unwrap(),
            Some(default_root.as_path())
        ));

        // A default ACL that names only the current owner is benign and keeps
        // inherited GitHub-runner-style self grants compatible with Hermes.
        let self_acl = linux_acl_blob(&[
            (ACL_USER_OBJ, 7, UNDEFINED_ID),
            (ACL_USER, 7, effective_uid),
            (ACL_GROUP_OBJ, 5, UNDEFINED_ID),
            (ACL_MASK, 7, UNDEFINED_ID),
            (ACL_OTHER, 5, UNDEFINED_ID),
        ]);
        set_linux_acl(&default_bin, "system.posix_acl_default", &self_acl);
        assert!(hermes_install_path_is_proven(
            &default_binary.canonicalize().unwrap(),
            Some(default_root.as_path())
        ));
    }

    #[cfg(unix)]
    #[test]
    fn hermes_install_proof_rejects_direct_and_profile_cargo_roots() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("hermes");
        let bin = root.join("bin");
        create_owned_test_dir_all(&root, &bin);
        let direct = bin.join("tirith");
        write_owned_test_executable(&direct);
        std::fs::write(root.join(".crates.toml"), b"[v1]").unwrap();
        assert!(!hermes_install_path_is_proven(
            &direct.canonicalize().unwrap(),
            Some(root.as_path())
        ));
        std::fs::remove_file(root.join(".crates.toml")).unwrap();

        let profile_root = root.join("profiles").join("default");
        let profile_bin = profile_root.join("bin");
        create_owned_test_dir_all(&root, &profile_bin);
        let profile = profile_bin.join("tirith");
        write_owned_test_executable(&profile);
        std::fs::write(profile_root.join(".crates2.json"), b"{}").unwrap();
        assert!(!hermes_install_path_is_proven(
            &profile.canonicalize().unwrap(),
            Some(root.as_path())
        ));
    }

    #[test]
    fn hermes_updates_never_request_privileged_helper_effects() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        use tirith_core::effects::CommandEffectKind;

        let manages_helper =
            install_method_updates_privileged_helper(&InstallMethod::SelfManaged, true, true);
        let update = update_effects(manages_helper, false);
        assert!(update.contains(&CommandEffectKind::NetworkEgress));
        assert!(update.contains(&CommandEffectKind::FilesystemWrite));
        assert!(!update.contains(&CommandEffectKind::ResourceEscalation));
        let rollback = rollback_effects(manages_helper);
        assert!(rollback.contains(&CommandEffectKind::FilesystemWrite));
        assert!(!rollback.contains(&CommandEffectKind::ResourceEscalation));

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let manages_helper =
                install_method_updates_privileged_helper(&InstallMethod::SelfManaged, false, true);
            let standalone_update = update_effects(manages_helper, false);
            let standalone_rollback = rollback_effects(manages_helper);
            assert!(standalone_update.contains(&CommandEffectKind::ResourceEscalation));
            assert!(standalone_rollback.contains(&CommandEffectKind::ResourceEscalation));
        }
    }

    #[cfg(unix)]
    #[test]
    fn lost_hermes_reproof_aborts_without_changing_the_stable_origin() {
        use std::os::unix::fs::PermissionsExt as _;
        use tirith_core::effects::CommandEffectKind;

        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("hermes");
        let bin = root.join("bin");
        create_owned_test_dir_all(&root, &bin);
        let binary = bin.join("tirith");
        write_owned_test_executable(&binary);
        let binary = binary.canonicalize().unwrap();
        let provenance = CliProvenance {
            core: Provenance {
                version: "0.4.1".to_string(),
                binary_path: Some(binary),
                binary_sha256: None,
                install_method: InstallMethod::SelfManaged,
                target: None,
                dev_build: false,
                path_resolution_failed: false,
            },
            origin: CliInstallOrigin::Hermes { root: root.clone() },
        };
        assert!(provenance.hermes_install_still_proven());

        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(ensure_hermes_install_still_proven(&provenance).is_err());
        assert!(provenance.is_hermes_managed());
        let manages_helper = install_method_updates_privileged_helper(
            &provenance.install_method,
            provenance.is_hermes_managed(),
            true,
        );
        let effects = update_effects(manages_helper, false);
        assert!(!effects.contains(&CommandEffectKind::ResourceEscalation));
    }

    fn atomic_self_replace_for_test(dest: &Path, new_binary: &Path) -> Result<SwapResult, String> {
        let live_sha = hash_file_opt(dest).expect("test live binary");
        let new_sha = hash_file_opt(new_binary).unwrap_or_default();
        let backup_sha = hash_file_opt(&previous_backup_path(dest));
        atomic_self_replace(
            dest,
            new_binary,
            &new_sha,
            &live_sha,
            backup_sha.as_deref(),
            &TestEffectAuthorization,
        )
    }

    fn atomic_restore_from_for_test(dest: &Path, source: &Path) -> Result<(), String> {
        let live_sha = hash_file_opt(dest).expect("test live binary");
        let source_sha = hash_file_opt(source).expect("test rollback binary");
        atomic_restore_from(
            dest,
            source,
            &live_sha,
            &source_sha,
            &TestEffectAuthorization,
        )
    }

    fn extract_tirith_binary_for_test(
        archive: &Path,
        target: &str,
        workdir: &Path,
    ) -> Result<PathBuf, String> {
        extract_tirith_binary(archive, target, workdir, &TestEffectAuthorization)
    }

    #[cfg(unix)]
    fn write_test_targz(path: &Path, members: &[(&str, &[u8])]) {
        write_test_targz_with_link(path, None, members);
    }

    /// `link` is the name and the target of a symbolic link before `members`.
    #[cfg(unix)]
    fn write_test_targz_with_link(
        path: &Path,
        link: Option<(&str, &str)>,
        members: &[(&str, &[u8])],
    ) {
        fn write_octal(field: &mut [u8], value: usize) {
            field.fill(b'0');
            let encoded = format!("{value:o}");
            assert!(encoded.len() < field.len(), "tar field overflow");
            let start = field.len() - encoded.len() - 1;
            field[start..start + encoded.len()].copy_from_slice(encoded.as_bytes());
            field[field.len() - 1] = 0;
        }

        fn crc32(bytes: &[u8]) -> u32 {
            let mut crc = u32::MAX;
            for &byte in bytes {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
                }
            }
            !crc
        }

        let mut tar = Vec::new();
        let link = link.map(|(name, target)| (name, &b""[..], Some(target)));
        let files = members
            .iter()
            .map(|&(name, contents)| (name, contents, None));
        for (name, contents, target) in link.into_iter().chain(files) {
            let name = name.as_bytes();
            assert!(name.len() <= 100, "test tar member name is too long");
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name);
            write_octal(&mut header[100..108], 0o755);
            write_octal(&mut header[108..116], 0);
            write_octal(&mut header[116..124], 0);
            write_octal(&mut header[124..136], contents.len());
            write_octal(&mut header[136..148], 0);
            header[148..156].fill(b' ');
            header[156] = b'0';
            if let Some(target) = target {
                header[156] = b'2';
                header[157..157 + target.len()].copy_from_slice(target.as_bytes());
            }
            header[257..263].copy_from_slice(b"ustar\0");
            header[263..265].copy_from_slice(b"00");
            let checksum: usize = header.iter().map(|byte| usize::from(*byte)).sum();
            let encoded = format!("{checksum:06o}\0 ");
            header[148..156].copy_from_slice(encoded.as_bytes());
            tar.extend_from_slice(&header);
            tar.extend_from_slice(contents);
            tar.resize(tar.len().next_multiple_of(512), 0);
        }
        tar.resize(tar.len() + 1024, 0);

        // A gzip stream containing DEFLATE stored blocks. Keeping this tiny
        // fixture encoder in-process avoids depending on GNU or BSD tar syntax
        // merely to build bytes that production then extracts with the host tar.
        let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
        let mut remaining = tar.as_slice();
        while !remaining.is_empty() {
            let take = remaining.len().min(u16::MAX as usize);
            let final_block = take == remaining.len();
            gzip.push(u8::from(final_block));
            let length = take as u16;
            gzip.extend_from_slice(&length.to_le_bytes());
            gzip.extend_from_slice(&(!length).to_le_bytes());
            gzip.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];
        }
        gzip.extend_from_slice(&crc32(&tar).to_le_bytes());
        gzip.extend_from_slice(&(tar.len() as u32).to_le_bytes());
        std::fs::write(path, gzip).expect("write hermetic tar.gz fixture");
    }

    #[test]
    fn selfupdate_rejects_unsafe_initial_destinations() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        for url in [
            "ftp://127.0.0.1/release",
            "https://127.0.0.1/release",
            "https://169.254.169.254/latest/meta-data/",
            "not a URL",
        ] {
            let err = validate_download_url(url)
                .expect_err("an unsafe self-update destination must be refused");
            assert!(
                matches!(err, DownloadError::Other(_)),
                "validation failures are security/operational errors, not offline: {url}"
            );
            assert!(err.message().contains("refusing unsafe download URL"));
        }
    }

    #[test]
    fn selfupdate_guarded_http_client_builds() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        http_client(1).expect("the connect-time resolver and redirect policy must install");
    }

    #[test]
    fn selfupdate_policy_deny_precedes_any_temp_or_destination_write() {
        // Runtime authorization records audit/session state through process-global roots.
        let _environment = tirith_test_support::GlobalStateGuard::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("tirith");
        let envelope = self_boundary_envelope(
            "self-update",
            serde_json::json!({"mode": "update", "test": "deny-before-effect"}),
            Some(&destination),
        )
        .unwrap();
        let gate = tirith_core::web3_policy::TaskGatePolicy {
            mode: tirith_core::web3_policy::TaskGateMode::Enforce,
            effects_denied_for_untrusted_sources: [
                tirith_core::effects::CommandEffectKind::FilesystemWrite,
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let result = prepare_self_authorization_with_policy::<
            tirith_core::task_boundary::SelfUpdateBoundary,
        >(
            envelope,
            [tirith_core::effects::CommandEffectKind::FilesystemWrite]
                .into_iter()
                .collect(),
            &gate,
        );
        assert!(result.is_err());
        assert!(!destination.exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn preview_authorization_preserves_files_and_runtime_decisions_for_allow_and_deny() {
        fn snapshot(root: &Path) -> std::collections::BTreeMap<PathBuf, Option<Vec<u8>>> {
            fn visit(
                root: &Path,
                path: &Path,
                result: &mut std::collections::BTreeMap<PathBuf, Option<Vec<u8>>>,
            ) {
                for entry in std::fs::read_dir(path).unwrap() {
                    let entry = entry.unwrap();
                    let path = entry.path();
                    let kind = entry.file_type().unwrap();
                    let relative = path.strip_prefix(root).unwrap().to_path_buf();
                    if kind.is_dir() {
                        result.insert(relative, None);
                        visit(root, &path, result);
                    } else {
                        assert!(kind.is_file(), "isolated fixture has a nonregular entry");
                        result.insert(relative, Some(std::fs::read(&path).unwrap()));
                    }
                }
            }
            let mut result = std::collections::BTreeMap::new();
            visit(root, root, &mut result);
            result
        }
        for denied in [false, true] {
            let mut environment = tirith_test_support::GlobalStateGuard::new().unwrap();
            environment.set_env("TIRITH_LOG", "1");
            environment.remove_env("TIRITH_SESSION_ID");
            let gate = tirith_core::web3_policy::TaskGatePolicy {
                mode: tirith_core::web3_policy::TaskGateMode::Enforce,
                effects_denied_for_untrusted_sources: if denied {
                    [tirith_core::effects::CommandEffectKind::NetworkEgress]
                        .into_iter()
                        .collect()
                } else {
                    BTreeSet::new()
                },
                ..Default::default()
            };
            let envelope = self_boundary_envelope(
                "self-update",
                serde_json::json!({"mode":"update","dry_run":true}),
                None,
            )
            .unwrap();
            let effects = [tirith_core::effects::CommandEffectKind::NetworkEgress]
                .into_iter()
                .collect::<BTreeSet<_>>();
            let before = snapshot(&environment.roots().root);
            let preview = prepare_self_authorization_with_policy_and_audit::<
                tirith_core::task_boundary::SelfUpdateBoundary,
            >(
                envelope.clone(),
                effects.clone(),
                &gate,
                SelfAuthorizationAudit::Preview,
            );
            assert_eq!(preview.is_err(), denied);
            assert_eq!(
                snapshot(&environment.roots().root),
                before,
                "preview must not create logs, sessions, source files or temporary state"
            );
            let preview_error = preview.as_ref().err().cloned();
            if let Ok(mut authorization) = preview {
                authorization.authorize_effect().unwrap();
                authorization.envelope.sources[0]
                    .content
                    .push_str("changed");
                assert!(
                    authorization.authorize_effect().is_err(),
                    "preview still consumes a permit bound to the exact effect"
                );
            }
            let runtime = prepare_self_authorization_with_policy::<
                tirith_core::task_boundary::SelfUpdateBoundary,
            >(envelope, effects, &gate);
            assert_eq!(runtime.is_err(), denied);
            assert_eq!(runtime.as_ref().err().cloned(), preview_error);
            if let Ok(authorization) = runtime {
                authorization.authorize_effect().unwrap();
            }
            assert!(
                tirith_core::audit::audit_log_path().unwrap().is_file(),
                "ordinary runtime authorization must retain durable boundary recording"
            );
        }
    }

    #[test]
    fn retained_selfupdate_authorization_rejects_operation_swap() {
        // Runtime authorization records audit/session state through process-global roots.
        let _environment = tirith_test_support::GlobalStateGuard::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("tirith");
        let envelope = self_boundary_envelope(
            "self-update",
            serde_json::json!({"mode": "update", "target": "first"}),
            Some(&destination),
        )
        .unwrap();
        let mut authorization = prepare_self_authorization_with_policy::<
            tirith_core::task_boundary::SelfUpdateBoundary,
        >(
            envelope,
            [tirith_core::effects::CommandEffectKind::FilesystemWrite]
                .into_iter()
                .collect(),
            &tirith_core::web3_policy::TaskGatePolicy::default(),
        )
        .unwrap();
        authorization.envelope.sources[0]
            .content
            .push_str("-swapped");
        assert!(authorization.authorize_effect().is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn selfupdate_refuses_stale_binary_preimage_without_writing_backup() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("tirith");
        let new = dir.path().join("new-tirith");
        std::fs::write(&live, b"ORIGINAL").unwrap();
        std::fs::write(&new, b"NEW").unwrap();
        let expected = hash_file_opt(&live).unwrap();
        std::fs::write(&live, b"RACED").unwrap();

        let result = atomic_self_replace(
            &live,
            &new,
            &hash_file_opt(&new).unwrap(),
            &expected,
            None,
            &TestEffectAuthorization,
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read(&live).unwrap(), b"RACED");
        assert!(!previous_backup_path(&live).exists());
    }

    #[test]
    fn selfupdate_refuses_candidate_changed_after_compatibility_verification() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("tirith");
        let new = dir.path().join("new-tirith");
        let backup = previous_backup_path(&live);
        std::fs::write(&live, b"LIVE").unwrap();
        std::fs::write(&backup, b"PREVIOUS").unwrap();
        std::fs::write(&new, b"VERIFIED").unwrap();
        let candidate_sha = hash_file_opt(&new).unwrap();
        std::fs::write(&new, b"SUBSTITUTED").unwrap();
        assert!(atomic_self_replace(
            &live,
            &new,
            &candidate_sha,
            &hash_file_opt(&live).unwrap(),
            hash_file_opt(&backup).as_deref(),
            &TestEffectAuthorization,
        )
        .is_err());
        assert_eq!(std::fs::read(&live).unwrap(), b"LIVE");
        assert_eq!(std::fs::read(&backup).unwrap(), b"PREVIOUS");
    }

    #[test]
    fn atomic_self_replace_swaps_and_keeps_backup() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("tirith");
        let new = dir.path().join("new-tirith");
        std::fs::write(&live, b"OLD-BINARY").unwrap();
        std::fs::write(&new, b"NEW-BINARY").unwrap();

        let swap = atomic_self_replace_for_test(&live, &new).expect("swap should succeed");

        // Live binary is now the new bytes.
        assert_eq!(std::fs::read(&live).unwrap(), b"NEW-BINARY");
        // Backup holds the old bytes and is where the result says it is.
        assert!(swap.previous_backup.is_file());
        assert_eq!(std::fs::read(&swap.previous_backup).unwrap(), b"OLD-BINARY");
        assert_eq!(swap.previous_backup, previous_backup_path(&live));
    }

    #[test]
    fn failed_second_self_replace_preserves_the_existing_rollback_point() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("tirith");
        let missing_new = dir.path().join("missing-new-tirith");
        let backup = previous_backup_path(&live);
        std::fs::write(&live, b"CURRENT-BINARY").unwrap();
        std::fs::write(&backup, b"KNOWN-GOOD-BINARY").unwrap();

        atomic_self_replace_for_test(&live, &missing_new).expect_err("missing update must fail");

        assert_eq!(std::fs::read(&live).unwrap(), b"CURRENT-BINARY");
        assert_eq!(std::fs::read(&backup).unwrap(), b"KNOWN-GOOD-BINARY");
    }

    #[test]
    fn source_built_carveout_includes_nix_and_keeps_prebuilt_channels_strict() {
        // Compiled-from-source installs get an honest Unverified.
        assert!(source_built_unverified_reason(&InstallMethod::Cargo).is_some());
        assert!(source_built_unverified_reason(&InstallMethod::Aur).is_some());
        assert!(source_built_unverified_reason(&InstallMethod::Nix).is_some());
        // These ship the canonical binary and MUST verify normally (no carve-out).
        for m in [
            InstallMethod::Apt,
            InstallMethod::Dnf,
            InstallMethod::SelfManaged,
            InstallMethod::Homebrew,
            InstallMethod::Npm,
            InstallMethod::Scoop,
            InstallMethod::Chocolatey,
            InstallMethod::Mise,
            InstallMethod::Asdf,
            InstallMethod::Unknown,
        ] {
            assert!(
                source_built_unverified_reason(&m).is_none(),
                "{m:?} must not be carved out"
            );
        }
    }

    #[test]
    fn mise_cargo_provenance_requires_its_own_valid_install_record() {
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let binary = bin.join("tirith");
        assert!(!mise_cargo_backend_is_recorded(&binary));
        let metadata = root.path().join(".crates2.json");
        std::fs::write(
            &metadata,
            r#"{"installs":{"other 1.0.0":{"bins":["tirith"]}}}"#,
        )
        .unwrap();
        assert!(!mise_cargo_backend_is_recorded(&binary));
        std::fs::write(
            &metadata,
            r#"{"installs":{"tirith 0.4.2 (registry+https://example.com/)":{"bins":["tirith"]}}}"#,
        )
        .unwrap();
        assert!(mise_cargo_backend_is_recorded(&binary));
        std::fs::write(&metadata, "not metadata").unwrap();
        assert!(!mise_cargo_backend_is_recorded(&binary));
    }

    #[test]
    fn native_helper_is_required_only_for_install_methods_that_ship_it() {
        assert!(install_method_requires_package_approval_helper(
            &InstallMethod::SelfManaged,
            true,
        ));
        assert!(!install_method_requires_package_approval_helper(
            &InstallMethod::SelfManaged,
            false,
        ));
        assert!(install_method_requires_package_approval_helper(
            &InstallMethod::Apt,
            false,
        ));
        assert!(install_method_requires_package_approval_helper(
            &InstallMethod::Dnf,
            false,
        ));
        for method in [
            InstallMethod::Npm,
            InstallMethod::Homebrew,
            InstallMethod::Cargo,
            InstallMethod::Aur,
            InstallMethod::Unknown,
        ] {
            assert!(!install_method_requires_package_approval_helper(
                &method, true
            ));
        }
    }

    #[test]
    fn manual_install_without_helper_never_requests_elevation() {
        use tirith_core::effects::CommandEffectKind;

        let manages_helper =
            install_method_updates_privileged_helper(&InstallMethod::SelfManaged, false, false);
        assert!(!manages_helper);
        let update = update_effects(manages_helper, false);
        let rollback = rollback_effects(manages_helper);
        assert!(update.contains(&CommandEffectKind::FilesystemWrite));
        assert!(rollback.contains(&CommandEffectKind::FilesystemWrite));
        assert!(!update.contains(&CommandEffectKind::ResourceEscalation));
        assert!(!rollback.contains(&CommandEffectKind::ResourceEscalation));
    }

    #[test]
    fn helper_backups_and_invalid_entries_keep_the_paired_update_boundary() {
        let directory = tempfile::tempdir().unwrap();
        let live = directory.path().join("helper");
        let backup = directory.path().join("helper.previous");
        let absent = directory.path().join("helper.previously-absent");
        let paths = [live.as_path(), backup.as_path(), absent.as_path()];
        assert!(!helper_state_present_at(&paths));
        std::fs::write(&backup, b"previous-helper").unwrap();
        assert!(helper_state_present_at(&paths));
        std::fs::remove_file(&backup).unwrap();
        std::fs::write(&absent, b"").unwrap();
        assert!(helper_state_present_at(&paths));
        std::fs::remove_file(&absent).unwrap();
        std::fs::create_dir(&live).unwrap();
        assert!(helper_state_present_at(&paths));
        #[cfg(unix)]
        {
            std::fs::remove_dir(&live).unwrap();
            std::os::unix::fs::symlink(directory.path().join("missing"), &live).unwrap();
            assert!(helper_state_present_at(&paths));
        }
    }

    #[test]
    fn verify_self_carves_out_cargo_before_any_network() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // A cargo (source-built) install must short-circuit to Unverified BEFORE
        // the release download, so this runs with no network and is a benign
        // "cannot verify" (exit 0), not an operational error or a Failed.
        let prov = Provenance {
            version: "0.3.2".to_string(),
            binary_path: Some(PathBuf::from("/home/u/.cargo/bin/tirith")),
            binary_sha256: Some("ab".repeat(32)),
            install_method: InstallMethod::Cargo,
            target: Some("x86_64-unknown-linux-gnu".to_string()),
            dev_build: false,
            path_resolution_failed: false,
        };
        let outcome = run_verify_self(&prov, false);
        assert!(
            matches!(outcome.status, VerificationStatus::Unverified { .. }),
            "cargo install must be Unverified, got {:?}",
            outcome.status
        );
        assert!(
            !outcome.operational_error,
            "source-built Unverified is benign and must not exit non-zero"
        );
    }

    #[test]
    fn benign_mismatch_reason_is_homebrew_only() {
        // Homebrew is the only ship-or-build-ambiguous method: a byte-compare
        // mismatch there is the source-built homebrew-core formula (bottled), not
        // tampering, so it downgrades to Unverified with a reason naming the tap.
        let hb = benign_mismatch_reason(&InstallMethod::Homebrew);
        assert!(hb.is_some());
        assert!(hb.unwrap().contains("sheeki03/tap/tirith"));
        // Every other method ships the canonical prebuilt binary (or is pre-empted
        // earlier), so a mismatch is tampering and MUST stay Failed.
        for m in [
            InstallMethod::SelfManaged,
            InstallMethod::Npm,
            InstallMethod::Scoop,
            InstallMethod::Apt,
            InstallMethod::Cargo,
            InstallMethod::Aur,
            InstallMethod::Dnf,
            InstallMethod::Unknown,
        ] {
            assert!(
                benign_mismatch_reason(&m).is_none(),
                "{m:?} mismatch must stay Failed (tampering), not downgrade"
            );
        }
    }

    /// `--rollback` property: restoring from the backup recovers the original.
    #[test]
    fn rollback_from_backup_restores_original() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("tirith");
        let new = dir.path().join("new-tirith");
        std::fs::write(&live, b"V1").unwrap();
        std::fs::write(&new, b"V2").unwrap();

        let swap = atomic_self_replace_for_test(&live, &new).unwrap();
        assert_eq!(std::fs::read(&live).unwrap(), b"V2");

        // Roll back: restore the backup over the live binary.
        atomic_restore_from_for_test(&live, &swap.previous_backup).unwrap();
        assert_eq!(std::fs::read(&live).unwrap(), b"V1");
    }

    /// REGRESSION: `atomic_restore_from` must restore the SOURCE bytes even when
    /// `source == previous_backup_path(dest)` (the rollback case).
    #[test]
    fn atomic_restore_from_does_not_clobber_source_at_backup_path() {
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("tirith");
        std::fs::write(&live, b"CURRENT-BYTES").unwrap();
        let backup = previous_backup_path(&live);
        std::fs::write(&backup, b"PREVIOUS-BYTES").unwrap();

        atomic_restore_from_for_test(&live, &backup).unwrap();

        assert_eq!(std::fs::read(&live).unwrap(), b"PREVIOUS-BYTES");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_restore_from_sets_executable_bit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("tirith");
        let src = dir.path().join("backup");
        std::fs::write(&live, b"live").unwrap();
        std::fs::write(&src, b"restored").unwrap();
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o600)).unwrap();

        atomic_restore_from_for_test(&live, &src).unwrap();

        let mode = std::fs::metadata(&live).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "restored binary must be executable");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_self_replace_sets_executable_bit() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let live = dir.path().join("tirith");
        let new = dir.path().join("new-tirith");
        std::fs::write(&live, b"old").unwrap();
        std::fs::write(&new, b"new").unwrap();
        // Deliberately NOT executable before the swap.
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o644)).unwrap();

        atomic_self_replace_for_test(&live, &new).unwrap();

        let mode = std::fs::metadata(&live).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "swapped-in binary must be executable");
    }

    #[test]
    fn previous_backup_path_is_next_to_binary() {
        let p = Path::new("/Users/alice/.local/bin/tirith");
        let b = previous_backup_path(p);
        assert_eq!(
            b,
            PathBuf::from("/Users/alice/.local/bin/tirith.tirith-previous")
        );
    }

    #[test]
    fn dir_is_writable_true_for_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        assert!(dir_is_writable(dir.path()));
    }

    #[test]
    fn dir_is_writable_false_for_nonexistent_dir() {
        assert!(!dir_is_writable(Path::new("/nonexistent/tirith/xyz")));
    }

    #[test]
    fn hex_sha256_known_value() {
        assert_eq!(
            hex_sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn hash_file_opt_reads_and_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("data");
        std::fs::write(&f, b"").unwrap();
        assert_eq!(
            hash_file_opt(&f).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(hash_file_opt(Path::new("/nonexistent/x")), None);
    }

    #[test]
    fn short_truncates_to_twelve() {
        assert_eq!(short(&"a".repeat(64)), "aaaaaaaaaaaa");
        assert_eq!(short("abc"), "abc");
    }

    /// `Failed` when the archive bytes don't match checksums.txt (tampered download).
    #[test]
    fn archive_verify_fails_on_checksum_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("tirith-x86_64-unknown-linux-gnu.tar.gz");
        std::fs::write(&archive, b"TAMPERED ARCHIVE BYTES").unwrap();
        let checksums = dir.path().join("checksums.txt");
        // checksums.txt claims a digest that is NOT the archive's real digest.
        let txt = format!(
            "{}  tirith-x86_64-unknown-linux-gnu.tar.gz\n",
            "0".repeat(64)
        );
        std::fs::write(&checksums, &txt).unwrap();

        let release = ReleaseSet {
            tag: "v0.3.3".to_string(),
            archive_path: archive,
            checksums_txt: txt,
            sig_path: None,
            cert_path: None,
            checksums_path: checksums,
        };
        let verdict =
            verify_archive_against_checksums(&release, "tirith-x86_64-unknown-linux-gnu.tar.gz");
        assert!(matches!(verdict, ArchiveVerdict::Failed(_)));
    }

    /// Archive matches checksums.txt with no signature → `Ok(ChecksumOnly)`.
    #[test]
    fn archive_verify_ok_checksum_only_without_signature() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("tirith-x86_64-unknown-linux-gnu.tar.gz");
        let body = b"REAL ARCHIVE BYTES";
        std::fs::write(&archive, body).unwrap();
        let real_digest = hex_sha256(body);
        let txt = format!("{real_digest}  tirith-x86_64-unknown-linux-gnu.tar.gz\n");
        let checksums = dir.path().join("checksums.txt");
        std::fs::write(&checksums, &txt).unwrap();

        let release = ReleaseSet {
            tag: "v0.3.3".to_string(),
            archive_path: archive,
            checksums_txt: txt,
            sig_path: None, // release shipped no cosign signature
            cert_path: None,
            checksums_path: checksums,
        };
        let verdict =
            verify_archive_against_checksums(&release, "tirith-x86_64-unknown-linux-gnu.tar.gz");
        match verdict {
            ArchiveVerdict::Ok {
                signed,
                cosign_note,
                ..
            } => {
                assert_eq!(signed, ChecksumStrength::ChecksumOnly);
                // No `.sig`/`.pem` published — the note must say so, not advise
                // "install cosign".
                let note = cosign_note.expect("checksum-only must carry a cosign note");
                assert!(
                    note.contains("did not publish"),
                    "note should explain no signature was published, got: {note}"
                );
            }
            _ => panic!("expected Ok(ChecksumOnly), got a different verdict"),
        }
    }

    /// No entry for the archive → `ChecksumMissing`, never a false pass.
    #[test]
    fn archive_verify_checksum_missing_when_no_entry() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("tirith-x86_64-unknown-linux-gnu.tar.gz");
        std::fs::write(&archive, b"bytes").unwrap();
        let txt = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef  some-other-file.tar.gz\n";
        let checksums = dir.path().join("checksums.txt");
        std::fs::write(&checksums, txt).unwrap();

        let release = ReleaseSet {
            tag: "v0.3.3".to_string(),
            archive_path: archive,
            checksums_txt: txt.to_string(),
            sig_path: None,
            cert_path: None,
            checksums_path: checksums,
        };
        let verdict =
            verify_archive_against_checksums(&release, "tirith-x86_64-unknown-linux-gnu.tar.gz");
        assert!(matches!(verdict, ArchiveVerdict::ChecksumMissing(_)));
    }

    /// A dev build is always Unverified, never a confident pass.
    #[test]
    fn local_status_dev_build_is_unverified() {
        let prov = Provenance {
            version: "0.3.1".to_string(),
            binary_path: Some(PathBuf::from("/src/tirith/target/release/tirith")),
            binary_sha256: Some("a".repeat(64)),
            install_method: InstallMethod::Unknown,
            target: Some("x86_64-unknown-linux-gnu".to_string()),
            dev_build: true,
            path_resolution_failed: false,
        };
        let status = local_verification_status(&prov);
        assert_eq!(status.token(), "unverified");
        assert!(matches!(status, VerificationStatus::Unverified { .. }));
    }

    /// A dev build short-circuits to Unverified WITHOUT network — an honest
    /// unverified (not operational): exit 0 must be kept.
    #[test]
    fn verify_self_dev_build_short_circuits_offline() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let prov = Provenance {
            version: "0.3.1".to_string(),
            binary_path: Some(PathBuf::from("/home/dev/tirith/target/release/tirith")),
            binary_sha256: Some("b".repeat(64)),
            install_method: InstallMethod::SelfManaged,
            target: Some("x86_64-unknown-linux-gnu".to_string()),
            dev_build: true,
            path_resolution_failed: false,
        };
        let outcome = run_verify_self(&prov, false);
        assert!(matches!(
            outcome.status,
            VerificationStatus::Unverified { .. }
        ));
        assert_eq!(outcome.status.token(), "unverified");
        assert!(
            !outcome.operational_error,
            "a dev build is an honest unverified, not an operational error"
        );
    }

    /// An unpublished platform short-circuits to Unverified, not operational.
    #[test]
    fn verify_self_unpublished_platform_short_circuits() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let prov = Provenance {
            version: "0.3.1".to_string(),
            binary_path: Some(PathBuf::from("/usr/bin/tirith")),
            binary_sha256: Some("c".repeat(64)),
            install_method: InstallMethod::Unknown,
            target: None, // unpublished platform
            dev_build: false,
            path_resolution_failed: false,
        };
        let outcome = run_verify_self(&prov, false);
        assert!(matches!(
            outcome.status,
            VerificationStatus::Unverified { .. }
        ));
        assert!(
            !outcome.operational_error,
            "an unpublished platform is an honest unverified, not an operational error"
        );
    }

    /// F2: a known PATH but unreadable own bytes (`binary_sha256 == None`) is an
    /// OPERATIONAL error — surfaced as `Unverified` but exits non-zero.
    #[test]
    fn verify_self_unreadable_own_binary_is_operational_error() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let prov = Provenance {
            version: "0.3.1".to_string(),
            binary_path: Some(PathBuf::from("/usr/local/bin/tirith")),
            binary_sha256: None, // could not read / hash the running binary
            install_method: InstallMethod::SelfManaged,
            target: Some("x86_64-unknown-linux-gnu".to_string()),
            dev_build: false,
            path_resolution_failed: false,
        };
        let outcome = run_verify_self(&prov, false);
        assert!(
            outcome.operational_error,
            "an unreadable own-binary is an operational error, not a benign unverified"
        );
        // Surfaced as `Unverified`, never a false `Failed`.
        assert!(matches!(
            outcome.status,
            VerificationStatus::Unverified { .. }
        ));
    }

    /// F2: an unknown own-binary path (`binary_path == None`) is operational too.
    #[test]
    fn verify_self_unknown_own_path_is_operational_error() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let prov = Provenance {
            version: "0.3.1".to_string(),
            binary_path: None,
            binary_sha256: None,
            install_method: InstallMethod::SelfManaged,
            target: Some("x86_64-unknown-linux-gnu".to_string()),
            dev_build: false,
            path_resolution_failed: false,
        };
        let outcome = run_verify_self(&prov, false);
        assert!(
            outcome.operational_error,
            "an unknown own-binary path is an operational error"
        );
        assert!(matches!(
            outcome.status,
            VerificationStatus::Unverified { .. }
        ));
    }

    /// `extract_tirith_binary` round-trips a real tar.gz, finding the `tirith`
    /// member and returning a path whose bytes match.
    #[cfg(unix)]
    #[test]
    fn extract_tirith_binary_finds_member_in_targz() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        // tar.gz with a `tirith` file plus a decoy, built without relying on
        // host-specific tar fixture-creation flags.
        let archive = dir.path().join("tirith-x86_64-unknown-linux-gnu.tar.gz");
        write_test_targz(
            &archive,
            &[("tirith", b"BINARY-CONTENT"), ("README", b"decoy")],
        );

        let extracted =
            extract_tirith_binary_for_test(&archive, "x86_64-unknown-linux-gnu", dir.path())
                .unwrap();
        assert_eq!(std::fs::read(&extracted).unwrap(), b"BINARY-CONTENT");
    }

    /// Errors when the archive has no `tirith` member.
    #[cfg(unix)]
    #[test]
    fn extract_tirith_binary_errors_when_no_binary() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("NOT-tirith"), b"x").unwrap();
        let archive = dir.path().join("tirith-x86_64-unknown-linux-gnu.tar.gz");
        std::process::Command::new("tar")
            .arg("czf")
            .arg(&archive)
            .arg("-C")
            .arg(&stage)
            .arg("NOT-tirith")
            .status()
            .unwrap();

        let r = extract_tirith_binary_for_test(&archive, "x86_64-unknown-linux-gnu", dir.path());
        assert!(r.is_err());
    }

    /// F21 / F1: extraction containment. A `tirith` member that is a SYMLINK
    /// escaping the extraction dir must be REJECTED (canonicalized path refused),
    /// never hashed or installed.
    #[cfg(unix)]
    #[test]
    fn extract_tirith_binary_rejects_symlink_escaping_extract_dir() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();

        // A sensitive file OUTSIDE the extraction dir the payload targets.
        let outside_secret = dir.path().join("outside-secret");
        std::fs::write(&outside_secret, b"SENSITIVE-BYTES-OUTSIDE").unwrap();

        // `tirith` member is a `../../`-escaping symlink. Extraction lands in
        // `dir/work/extracted`, so `../../outside-secret` reaches `dir`.
        let stage = dir.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        std::os::unix::fs::symlink("../../outside-secret", stage.join("tirith")).unwrap();
        let archive = dir.path().join("tirith-x86_64-unknown-linux-gnu.tar.gz");
        let ok = std::process::Command::new("tar")
            // Without -h, tar archives the symlink AS a symlink (the attack).
            .arg("czf")
            .arg(&archive)
            .arg("-C")
            .arg(&stage)
            .arg("tirith")
            .status()
            .expect("tar should run")
            .success();
        assert!(ok, "tar czf should succeed");

        let workdir = dir.path().join("work");
        std::fs::create_dir_all(&workdir).unwrap();
        let r = extract_tirith_binary_for_test(&archive, "x86_64-unknown-linux-gnu", &workdir);
        assert!(
            r.is_err(),
            "an escaping-symlink `tirith` member must be rejected, got: {r:?}"
        );
        let err = r.unwrap_err();
        assert!(
            err.contains("OUTSIDE") || err.contains("path-traversal"),
            "rejection should name the containment violation, got: {err}"
        );
        // The outside file is untouched — never written through the link.
        assert_eq!(
            std::fs::read(&outside_secret).unwrap(),
            b"SENSITIVE-BYTES-OUTSIDE"
        );
    }

    /// F21 / F1: an archive MEMBER must not write outside the extraction dir,
    /// neither with `../` in its name nor through a link that the archive has
    /// brought along. The names below `tirith` are the ones that a `tar` still
    /// unpacks when it was asked for `tirith` only.
    #[cfg(unix)]
    #[test]
    fn extract_tirith_binary_dotdot_member_writes_nothing_outside() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        for (link, member) in [
            (None, "../escaped-tirith"),
            (None, "tirith/../../escaped-tirith"),
            (None, "./tirith/../../escaped-tirith"),
            (Some(("tirith", "..")), "tirith/escaped-tirith"),
            (Some(("tirith", "../escaped-tirith")), "tirith"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let archive = dir.path().join("tirith-x86_64-unknown-linux-gnu.tar.gz");
            write_test_targz_with_link(&archive, link, &[(member, b"PAYLOAD")]);

            let workdir = dir.path().join("work");
            std::fs::create_dir_all(&workdir).unwrap();
            let _ = extract_tirith_binary_for_test(&archive, "x86_64-unknown-linux-gnu", &workdir);

            let written: Vec<_> = std::fs::read_dir(&workdir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(written, ["extracted"], "{link:?} {member}");
        }
    }

    /// F21 / F1: the containment check rejects ESCAPES, not in-bounds files — a
    /// pre-existing `extracted/tirith` inside `extract_dir` must be allowed.
    #[cfg(unix)]
    #[test]
    fn extract_tirith_binary_preexisting_in_bounds_file_is_allowed() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        std::fs::create_dir_all(&stage).unwrap();
        std::fs::write(stage.join("tirith"), b"ARCHIVE-BINARY").unwrap();
        let archive = dir.path().join("tirith-x86_64-unknown-linux-gnu.tar.gz");
        std::process::Command::new("tar")
            .arg("czf")
            .arg(&archive)
            .arg("-C")
            .arg(&stage)
            .arg("tirith")
            .status()
            .unwrap();

        let workdir = dir.path().join("work");
        // Pre-create `work/extracted/tirith` before extraction.
        let pre = workdir.join("extracted");
        std::fs::create_dir_all(&pre).unwrap();
        std::fs::write(pre.join("tirith"), b"PRE-EXISTING").unwrap();

        let extracted =
            extract_tirith_binary_for_test(&archive, "x86_64-unknown-linux-gnu", &workdir).unwrap();
        assert!(extracted.starts_with(pre.canonicalize().unwrap()));
    }

    /// F19: an exact `cosign` executable that EXITS NON-ZERO must yield
    /// `ArchiveVerdict::Failed` — never folded into a checksum-only pass. The
    /// test injects the executable through the internal seam rather than PATH;
    /// Linux production continues to accept only its trusted fixed paths.
    #[cfg(unix)]
    #[test]
    fn cosign_failure_makes_archive_verdict_failed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();

        // A fake `cosign` that always exits 1. It is passed as the exact program
        // under test; production resolution is not involved.
        let fake_bin_dir = dir.path().join("fakebin");
        std::fs::create_dir_all(&fake_bin_dir).unwrap();
        let fake_cosign = fake_bin_dir.join("cosign");
        std::fs::write(
            &fake_cosign,
            "#!/bin/sh\necho 'fake cosign: signature did not verify' 1>&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_cosign, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Archive bytes match checksums.txt so verification reaches the cosign
        // step; the release ships a dummy .sig and .pem.
        let archive = dir.path().join("tirith-x86_64-unknown-linux-gnu.tar.gz");
        let body = b"REAL ARCHIVE BYTES FOR COSIGN TEST";
        std::fs::write(&archive, body).unwrap();
        let real_digest = hex_sha256(body);
        let txt = format!("{real_digest}  tirith-x86_64-unknown-linux-gnu.tar.gz\n");
        let checksums = dir.path().join("checksums.txt");
        std::fs::write(&checksums, &txt).unwrap();
        let sig = dir.path().join("checksums.txt.sig");
        std::fs::write(&sig, b"dummy-signature").unwrap();
        let cert = dir.path().join("checksums.txt.pem");
        std::fs::write(&cert, b"dummy-certificate").unwrap();

        let release = ReleaseSet {
            tag: "v0.3.3".to_string(),
            archive_path: archive,
            checksums_txt: txt,
            sig_path: Some(sig),
            cert_path: Some(cert),
            checksums_path: checksums,
        };

        let verdict = verify_archive_against_checksums_with_program(
            &release,
            "tirith-x86_64-unknown-linux-gnu.tar.gz",
            Some(&fake_cosign),
        );

        match verdict {
            ArchiveVerdict::Failed(reason) => {
                assert!(
                    reason.contains("cosign"),
                    "the failure reason should mention cosign, got: {reason}"
                );
            }
            other => panic!(
                "a non-zero cosign exit must yield ArchiveVerdict::Failed, got a different verdict ({})",
                match other {
                    ArchiveVerdict::Ok { .. } => "Ok",
                    ArchiveVerdict::ChecksumMissing(_) => "ChecksumMissing",
                    ArchiveVerdict::Failed(_) => unreachable!(),
                }
            ),
        }
    }

    #[cfg(unix)]
    #[test]
    fn cosign_identity_is_bound_to_the_exact_release_workflow_and_tag() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let fake_cosign = dir.path().join("cosign");
        std::fs::write(
            &fake_cosign,
            "#!/bin/sh\nexpected='https://github.com/sheeki03/tirith/.github/workflows/release.yml@refs/tags/v9.8.7'\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = '--certificate-identity' ]; then\n    shift\n    [ \"${1-}\" = \"$expected\" ] || exit 41\n    found=1\n  fi\n  shift\ndone\n[ \"${found-}\" = 1 ]\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake_cosign, std::fs::Permissions::from_mode(0o755)).unwrap();

        let archive = dir.path().join("tirith-x86_64-unknown-linux-gnu.tar.gz");
        let body = b"TAG-BOUND RELEASE";
        std::fs::write(&archive, body).unwrap();
        let digest = hex_sha256(body);
        let checksums_txt = format!("{digest}  tirith-x86_64-unknown-linux-gnu.tar.gz\n");
        let checksums_path = dir.path().join("checksums.txt");
        std::fs::write(&checksums_path, &checksums_txt).unwrap();
        let sig_path = dir.path().join("checksums.txt.sig");
        let cert_path = dir.path().join("checksums.txt.pem");
        std::fs::write(&sig_path, b"signature").unwrap();
        std::fs::write(&cert_path, b"certificate").unwrap();
        let release = ReleaseSet {
            tag: "v9.8.7".to_string(),
            archive_path: archive,
            checksums_txt,
            sig_path: Some(sig_path),
            cert_path: Some(cert_path),
            checksums_path,
        };

        let verdict = verify_archive_against_checksums_with_program(
            &release,
            "tirith-x86_64-unknown-linux-gnu.tar.gz",
            Some(&fake_cosign),
        );
        assert!(matches!(
            verdict,
            ArchiveVerdict::Ok {
                signed: ChecksumStrength::Signed,
                ..
            }
        ));
    }

    #[test]
    fn status_detail_carries_reason() {
        let s = VerificationStatus::Unverified {
            reason: "offline".to_string(),
        };
        assert_eq!(status_detail(&s), "offline");
        let f = VerificationStatus::Failed {
            reason: "mismatch".to_string(),
        };
        assert_eq!(status_detail(&f), "mismatch");
    }
}
