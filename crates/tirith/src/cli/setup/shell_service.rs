//! Typed shell preparation shared by the CLI and local controls. The caller
//! chooses a shell and action; this module derives every path and payload.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tirith_core::policy_snapshot::{EffectivePolicySnapshot, ResolutionMode};
use tirith_core::trusted_child::TrustedExecutable;

use super::change_plan::{
    Edit, MutationService, OperationKind, OperationStatus, PlanRequest, RequestedChange,
};
use super::shell_profile::{
    has_executable_tirith_init, hook_blocks, powershell_activation, shell_quote, without_blocks,
    PowerShellActivation, BEGIN_MARKER as BEGIN, END_MARKER as END,
};
use crate::cli::control::identity::BinaryIdentity;
use crate::cli::init::powershell_path_literal;
use crate::cli::shell_target::{self, ProfileTarget, ShellTarget};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ShellKind {
    Bash,
    Zsh,
    Fish,
    Nushell,
    Powershell,
    Pwsh,
}

impl ShellKind {
    fn is_powershell(self) -> bool {
        matches!(self, Self::Powershell | Self::Pwsh)
    }

    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "bash" => Ok(Self::Bash),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            "nu" | "nushell" => Ok(Self::Nushell),
            "powershell" => Ok(Self::Powershell),
            "pwsh" => Ok(Self::Pwsh),
            _ => Err("shell must be bash, zsh, fish, nushell, powershell, or pwsh".into()),
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Nushell => "nushell",
            Self::Powershell => "powershell",
            Self::Pwsh => "pwsh",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) enum ShellChange {
    Install {
        shell: ShellKind,
        #[serde(default)]
        force: bool,
    },
    Remove {
        shell: ShellKind,
    },
}

impl ShellChange {
    fn shell(&self) -> ShellKind {
        match self {
            Self::Install { shell, .. } | Self::Remove { shell } => *shell,
        }
    }

    fn kind(&self) -> OperationKind {
        match self {
            Self::Install { .. } => OperationKind::SetupShell,
            Self::Remove { .. } => OperationKind::RemoveIntegration,
        }
    }
}

#[derive(Serialize)]
struct ShellIntent {
    scope: &'static str,
    cwd: Option<String>,
    change: ShellChange,
}

fn intent(change: ShellChange, cwd: Option<&str>) -> Result<ShellIntent, String> {
    let cwd = cwd.map(str::to_owned).or_else(|| {
        std::env::current_dir()
            .ok()
            .and_then(|path| path.to_str().map(str::to_owned))
    });
    if cwd
        .as_deref()
        .is_some_and(|value| !Path::new(value).is_absolute())
    {
        return Err("shell operation policy scope must be absolute".into());
    }
    Ok(ShellIntent {
        scope: "user",
        cwd,
        change,
    })
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ExpectedProfile {
    path: PathBuf,
    scope: PathBuf,
    startup: String,
}

impl ExpectedProfile {
    fn matches(&self, target: &ProfileTarget) -> bool {
        self.path == target.path && self.scope == target.scope && self.startup == target.startup
    }
}

/// Private replay input, never included in browser projections. Exact digest
/// binding prevents a same-version binary or external hook update from turning
/// an already reviewed startup plan into a different activation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PinnedFile {
    invocation: PathBuf,
    canonical: PathBuf,
    digest: String,
    executable: bool,
}

/// A live identity is tied to an open native handle, never a metadata-only
/// digest cache. Reacquisition hashes the current bytes against the journal.
struct HeldShellInput {
    expected: PinnedFile,
    executable: Option<TrustedExecutable>,
    identity: BinaryIdentity,
}

impl HeldShellInput {
    fn capture(path: &Path, executable: bool) -> Result<Self, String> {
        if !path.is_absolute() {
            return Err("shell activation input must have an absolute path".into());
        }
        let canonical = path
            .canonicalize()
            .map_err(|_| "shell activation input is unavailable")?;
        let executable = executable
            .then(|| TrustedExecutable::from_absolute(path, &[]))
            .transpose()
            .map_err(|_| "shell activation executable is untrusted")?;
        let identity = if executable.is_some() {
            BinaryIdentity::capture(&canonical)?
        } else {
            // A previously accepted empty external hook remains a valid input.
            // It still retains a native handle and exact empty-content digest.
            BinaryIdentity::capture_input(&canonical)?
        };
        let expected = PinnedFile {
            invocation: path.into(),
            canonical,
            digest: identity.sha256().into(),
            executable: executable.is_some(),
        };
        let held = Self {
            expected,
            executable,
            identity,
        };
        held.revalidate()?;
        Ok(held)
    }

    fn revalidate(&self) -> Result<(), String> {
        self.identity
            .revalidate()
            .map_err(|_| "shell activation executable or hook changed; refresh the plan")?;
        if self.expected.invocation.canonicalize().ok().as_ref() != Some(&self.expected.canonical) {
            return Err("shell activation invocation changed; refresh the plan".into());
        }
        if let Some(executable) = &self.executable {
            executable
                .revalidate()
                .map_err(|_| "shell activation executable is no longer trusted")?;
        }
        Ok(())
    }
}

/// Retained by the operation journal and checked at each protected publication.
/// It captures selected startup destinations, not an environment claim that a
/// browser's parent shell is active or can block a command.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ShellPrecondition {
    shell: ShellKind,
    home: PathBuf,
    uid: Option<u32>,
    profiles: Vec<ExpectedProfile>,
    inputs: Vec<PinnedFile>,
}

impl ShellPrecondition {
    fn capture(target: &ShellTarget) -> Result<Self, String> {
        Ok(Self {
            shell: ShellKind::parse(&target.shell)?,
            home: target.operator_home.clone(),
            uid: target.operator_uid,
            profiles: target
                .profiles
                .iter()
                .map(|profile| ExpectedProfile {
                    path: profile.path.clone(),
                    scope: profile.scope.clone(),
                    startup: profile.startup.clone(),
                })
                .collect(),
            inputs: Vec::new(),
        })
    }

    #[cfg(unix)]
    pub(super) fn is_bash(&self) -> bool {
        matches!(self.shell, ShellKind::Bash)
    }

    pub(super) fn is_powershell_install_for(&self, selected: &Self) -> bool {
        self.shell.is_powershell()
            && self.shell == selected.shell
            && self.home == selected.home
            && self.uid == selected.uid
            && self.profiles == selected.profiles
            && matches!(self.inputs.as_slice(), [image] if image.executable)
    }

    fn validate_personal_profiles(
        &self,
        current: &ShellTarget,
        removal_authorized: impl FnOnce(&ProfileTarget) -> Result<bool, String>,
    ) -> Result<(), String> {
        if !self.shell.is_powershell() {
            return Ok(());
        }
        const REFUSE: &str = "refusing to edit a PowerShell profile in a repository without proof of the original personal installation and exact removal";
        let [expected] = self.profiles.as_slice() else {
            return Err("cannot verify personal PowerShell profile scope".into());
        };
        let mut repository = false;
        for dir in expected.path.ancestors().skip(1) {
            match std::fs::symlink_metadata(dir.join(".git")) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err("cannot verify personal PowerShell profile scope".into()),
                Ok(meta) => {
                    // Never extend cleanup authority to a checkout enclosing
                    // HOME, a redirected arbitrary root or a linked .git.
                    if !(meta.is_dir() || meta.is_file())
                        || expected.scope != self.home
                        || !dir.starts_with(&self.home)
                    {
                        return Err(REFUSE.into());
                    }
                    repository = true;
                }
            }
        }
        if repository {
            let [profile] = current.profiles.as_slice() else {
                return Err(REFUSE.into());
            };
            // A checkout cannot supply its own proof by redirecting the
            // operation store into version-controlled content.
            let operations = tirith_core::policy::state_dir()
                .ok_or(REFUSE)?
                .join("operations")
                .canonicalize()
                .map_err(|_| REFUSE)?;
            for dir in operations.ancestors() {
                match std::fs::symlink_metadata(dir.join(".git")) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    _ => return Err(REFUSE.into()),
                }
            }
            if !expected.matches(profile) || !removal_authorized(profile)? {
                return Err(REFUSE.into());
            }
        }
        Ok(())
    }

    fn validate_selection(&self, enrollment: &OnceLock<String>) -> Result<(), String> {
        let current = shell_target::resolve_for_shell(self.shell.name())?;
        shell_target::require_personal_writer(&current)?;
        if current.operator_home != self.home
            || current.operator_uid != self.uid
            || current.profiles.len() != self.profiles.len()
            || !self
                .profiles
                .iter()
                .zip(&current.profiles)
                .all(|(expected, current)| expected.matches(current))
        {
            return Err("shell profile selection or operator changed; refresh the plan".into());
        }
        self.validate_personal_profiles(&current, |profile| {
            // Installing, repairing and even approving an already-present
            // activation always require a non-repository destination.
            if !self.inputs.is_empty() {
                return Ok(false);
            }
            let Some(text) =
                super::fs_helpers::read_to_string_scoped(&profile.path, &profile.scope)?
            else {
                return Ok(true); // nothing to remove
            };
            match hook_blocks(&text)?.as_slice() {
                [] => Ok(true),
                [_] => MutationService::current()?
                    .owns_powershell_install(self, profile, &text, enrollment),
                _ => Ok(false),
            }
        })
    }

    pub(crate) fn retain(&self) -> Result<RetainedShellInputs, String> {
        let enrollment = OnceLock::new();
        self.validate_selection(&enrollment)?;
        let mut inputs = Vec::with_capacity(self.inputs.len());
        for expected in &self.inputs {
            let held = HeldShellInput::capture(&expected.invocation, expected.executable)?;
            if &held.expected != expected {
                return Err(
                    "shell activation input bytes or selection changed; refresh the plan".into(),
                );
            }
            inputs.push(held);
        }
        let retained = RetainedShellInputs {
            expected: self.clone(),
            inputs,
            enrollment,
        };
        retained.revalidate()?;
        Ok(retained)
    }

    pub(super) fn validate_undo(
        &self,
        removal_authorized: impl FnOnce(&ProfileTarget) -> Result<bool, String>,
    ) -> Result<(), String> {
        let current = shell_target::resolve_for_shell(self.shell.name())?;
        shell_target::require_personal_writer(&current)?;
        if current.operator_home != self.home || current.operator_uid != self.uid {
            return Err("shell operation operator changed; refresh the undo decision".into());
        }
        // Compensation restores captured bytes in the original held scopes.
        // An executable upgrade or newly selected startup file does not grant
        // authority over other paths; each old owned postimage is still checked.
        self.validate_personal_profiles(&current, removal_authorized)?;
        if self.shell.is_powershell() && !self.inputs.is_empty() {
            // A rebased undo must not remove a block now quoted as user data.
            // Do not require the old executable to still exist for compensation.
            self.validate_powershell_profiles(None)?;
        }
        Ok(())
    }

    fn validate_powershell_profiles(&self, executable: Option<&str>) -> Result<(), String> {
        for profile in &self.profiles {
            let Some(text) =
                super::fs_helpers::read_to_string_scoped(&profile.path, &profile.scope)?
            else {
                continue;
            };
            let blocks = hook_blocks(&text)?;
            let activation = powershell_activation(&text, &blocks, executable)?;
            if executable.is_some() && activation != PowerShellActivation::Absent {
                return Err("manual PowerShell activation appeared; refresh the plan".into());
            }
        }
        Ok(())
    }
}

/// Retain exact activation input handles throughout one preparation or apply.
/// Deserializing a journal never restores this lease: retry must hash again.
pub(crate) struct RetainedShellInputs {
    expected: ShellPrecondition,
    inputs: Vec<HeldShellInput>,
    // Only the lookup key is cached. Every authorization reads the private
    // record again and checks scope, operator and exact installed bytes.
    enrollment: OnceLock<String>,
}

impl RetainedShellInputs {
    fn capture(target: &ShellTarget) -> Result<Self, String> {
        Ok(Self {
            expected: ShellPrecondition::capture(target)?,
            inputs: Vec::new(),
            enrollment: OnceLock::new(),
        })
    }

    fn capture_input(&mut self, path: &Path, executable: bool) -> Result<(), String> {
        let input = if executable && self.expected.shell.is_powershell() {
            powershell_image(path)?
        } else {
            HeldShellInput::capture(path, executable)?
        };
        self.expected.inputs.push(input.expected.clone());
        self.inputs.push(input);
        Ok(())
    }

    pub(crate) fn revalidate_for(&self, expected: &ShellPrecondition) -> Result<(), String> {
        if expected != &self.expected {
            return Err("retained shell inputs do not belong to this immutable operation".into());
        }
        self.revalidate()?;
        // A ShellHook edit can rebase over unrelated user edits. A newly
        // added manual source is *not* unrelated. Check again under the
        // publication authorization, including after journal replay. Removal
        // has no executable input and must leave manual commands alone.
        if expected.shell.is_powershell() && !expected.inputs.is_empty() {
            let executable = powershell_path_literal(&expected.inputs[0].invocation)?;
            expected.validate_powershell_profiles(Some(&executable))?;
        }
        Ok(())
    }

    fn revalidate(&self) -> Result<(), String> {
        self.expected.validate_selection(&self.enrollment)?;
        for input in &self.inputs {
            input.revalidate()?;
        }
        Ok(())
    }
}

enum PreparedEdit {
    Hook(Option<String>),
    Whole(String),
}

struct PreparedStep {
    target: PathBuf,
    scope: PathBuf,
    before: Option<String>,
    edit: PreparedEdit,
    activation: bool,
    description: &'static str,
}

impl PreparedStep {
    fn request(&self) -> RequestedChange {
        RequestedChange {
            target: self.target.clone(),
            scope_root: self.scope.clone(),
            edit: match &self.edit {
                PreparedEdit::Hook(block) => Edit::ShellHook {
                    block: block.clone(),
                },
                PreparedEdit::Whole(text) => Edit::WholeFile(text.clone()),
            },
            activation: self.activation,
            description: self.description.into(),
        }
    }
}

#[derive(Serialize)]
struct ProfilePreview {
    target: PathBuf,
    startup: String,
    action: &'static str,
    ownership: &'static str,
}

pub(crate) struct PreparedShell {
    pub snapshot: EffectivePolicySnapshot,
    pub compiled: tirith_core::redact::CompiledCustomPatterns,
    target: ShellTarget,
    intent: ShellIntent,
    retained: RetainedShellInputs,
    steps: Vec<PreparedStep>,
    profiles: Vec<ProfilePreview>,
    changed: bool,
}

pub(crate) type PreparedShellParts = (
    Vec<RequestedChange>,
    BTreeMap<PathBuf, Option<String>>,
    ShellPrecondition,
);

impl PreparedShell {
    pub(crate) fn capture(change: ShellChange, cwd: Option<&str>) -> Result<Self, String> {
        let binary = if matches!(&change, ShellChange::Install { .. }) {
            Some(super::run_impl::resolve_tirith_bin(false)?)
        } else {
            None
        };
        Self::capture_with_binary(change, cwd, binary.as_deref())
    }

    pub(super) fn capture_with_binary(
        change: ShellChange,
        cwd: Option<&str>,
        binary: Option<&str>,
    ) -> Result<Self, String> {
        let intent = intent(change, cwd)?;
        let target = shell_target::resolve_for_shell(intent.change.shell().name())?;
        shell_target::require_personal_writer(&target)?;
        if let Some(reason) = &target.unsupported_reason {
            return Err(reason.clone());
        }
        let snapshot =
            EffectivePolicySnapshot::resolve(intent.cwd.as_deref(), ResolutionMode::Runtime);
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(
            &tirith_core::policy::captured_policy_dlp_patterns_or(
                &snapshot.policy.dlp_custom_patterns,
            ),
        );
        let mut prepared = Self {
            retained: RetainedShellInputs::capture(&target)?,
            target,
            intent,
            snapshot,
            compiled,
            steps: Vec::new(),
            profiles: Vec::new(),
            changed: false,
        };
        let desired = match &prepared.intent.change {
            ShellChange::Install { shell, .. } => {
                let binary =
                    binary.ok_or("shell setup requires the validated running executable")?;
                prepared.retained.capture_input(Path::new(binary), true)?;
                let line = if shell.is_powershell() {
                    powershell_init_line(*shell, &prepared.retained.expected.inputs[0])?
                } else if *shell == ShellKind::Nushell {
                    prepared.prepare_nushell_source()?
                } else {
                    init_line(*shell, binary)
                };
                Some(format!("{BEGIN}\n{line}\n{END}\n"))
            }
            ShellChange::Remove { .. } => None,
        };
        let profiles = removal_candidates(
            &prepared.target,
            matches!(prepared.intent.change, ShellChange::Remove { .. }),
        );
        // Read and validate every target before planning any destination write.
        for profile in profiles {
            let before = super::fs_helpers::read_to_string_scoped(&profile.path, &profile.scope)?;
            prepared.prepare_profile(profile, before, desired.as_deref())?;
        }
        if prepared.manual_only() {
            prepared.steps.clear();
            prepared.changed = false;
        }
        prepared.retained.revalidate()?;
        Ok(prepared)
    }

    pub(super) fn manual_only(&self) -> bool {
        !self.profiles.is_empty()
            && self
                .profiles
                .iter()
                .all(|profile| profile.ownership == "manual")
    }

    fn prepare_profile(
        &mut self,
        profile: ProfileTarget,
        before: Option<String>,
        desired: Option<&str>,
    ) -> Result<(), String> {
        let original = before.as_deref().unwrap_or_default();
        let mut blocks = hook_blocks(original)?;
        let shell = self.intent.change.shell();
        let manual = if shell.is_powershell() {
            let executable = self
                .retained
                .expected
                .inputs
                .first()
                .map(|image| powershell_path_literal(&image.invocation))
                .transpose()?;
            let activation = powershell_activation(original, &blocks, executable.as_deref())?;
            let present = activation != PowerShellActivation::Absent;
            if let Some(executable) = executable.as_deref().filter(|_| present) {
                if !blocks.is_empty() || !activation.matches(executable, shell.name()) {
                    return Err("manual PowerShell activation is ambiguous, uses another executable or shell, or coexists with a managed block. No profile changes made. Review and remove old manual init commands before running setup again, even with --force".into());
                }
            }
            present && blocks.is_empty()
        } else {
            blocks.is_empty() && has_executable_tirith_init(original)
        };
        // A marker alone cannot distinguish our separator from the last LF
        // of a later personal edit. Bind it to the exact unterminated prefix
        // and never renew that claim over new personal bytes during repair.
        let new_pin;
        let lf_pin = if !shell.is_powershell() || manual {
            None
        } else if let Some(&(start, end)) = blocks.first() {
            original[start..end]
                .lines()
                .nth(1)
                .and_then(|line| line.strip_prefix(OWNED_LF))
                .filter(|pin| pin.len() == 64 && pin.bytes().all(|byte| byte.is_ascii_hexdigit()))
        } else if desired.is_some() && !original.is_empty() && !original.ends_with('\n') {
            new_pin = format!("{:x}", Sha256::digest(original.as_bytes()));
            Some(new_pin.as_str())
        } else {
            None
        };
        let marked;
        let desired = if let (Some(block), Some(pin)) = (desired, lf_pin) {
            marked = block.replacen('\n', &format!("\n{OWNED_LF}{pin}\n"), 1);
            Some(marked.as_str())
        } else {
            desired
        };
        let action;
        let edit;
        match &self.intent.change {
            ShellChange::Install { force, .. } => {
                let desired = desired.expect("install has a derived block");
                if manual {
                    action = "preserve-manual";
                    edit = None;
                } else if blocks.len() == 1 && &original[blocks[0].0..blocks[0].1] == desired {
                    action = "unchanged";
                    edit = Some(PreparedEdit::Hook(Some(desired.into())));
                } else {
                    if !blocks.is_empty() && !force {
                        return Err("shell hook has different content or duplicate blocks; review a force repair plan".into());
                    }
                    action = if blocks.is_empty() {
                        "install"
                    } else {
                        "repair"
                    };
                    self.changed = true;
                    edit = Some(
                        if blocks.len() <= 1
                            && lf_pin.is_none()
                            && blocks.iter().all(|&(start, end)| {
                                original[start..end].lines().next() == Some(BEGIN)
                            })
                        {
                            PreparedEdit::Hook(Some(desired.into()))
                        } else if shell.is_powershell() && !blocks.is_empty() {
                            let mut output = without_blocks(original, &blocks);
                            output.insert_str(blocks[0].0, desired);
                            PreparedEdit::Whole(output)
                        } else {
                            // Duplicate/future-version blocks have ambiguous relative
                            // placement. Bind the whole original for conservative
                            // repair/undo while preserving every unowned byte.
                            let mut output = without_blocks(original, &blocks);
                            if !output.is_empty() && !output.ends_with('\n') {
                                output.push('\n');
                            }
                            output.push_str(desired);
                            PreparedEdit::Whole(output)
                        },
                    );
                }
            }
            ShellChange::Remove { .. } => {
                if blocks.is_empty() {
                    action = if manual {
                        "preserve-manual"
                    } else {
                        "unchanged"
                    };
                    edit = None;
                } else {
                    action = "remove";
                    self.changed = true;
                    edit = Some(if shell.is_powershell() {
                        if let (Some(pin), [(start, end)]) = (lf_pin, blocks.as_mut_slice()) {
                            if *end == original.len()
                                && original[..*start].strip_suffix('\n').is_some_and(|prefix| {
                                    !prefix.is_empty()
                                        && !prefix.ends_with('\n')
                                        && format!("{:x}", Sha256::digest(prefix.as_bytes())) == pin
                                })
                            {
                                *start -= 1;
                            }
                        }
                        PreparedEdit::Whole(without_blocks(original, &blocks))
                    } else if blocks.len() == 1
                        && original[blocks[0].0..blocks[0].1].lines().next() == Some(BEGIN)
                    {
                        PreparedEdit::Hook(None)
                    } else {
                        PreparedEdit::Whole(without_blocks(original, &blocks))
                    });
                }
            }
        }
        self.profiles.push(ProfilePreview {
            target: profile.path.clone(),
            startup: profile.startup,
            action,
            ownership: if manual {
                "manual"
            } else if blocks.is_empty() {
                "absent"
            } else {
                "managed-marker"
            },
        });
        if let Some(edit) = edit {
            self.steps.push(PreparedStep {
                target: profile.path,
                scope: profile.scope,
                before,
                edit,
                activation: true,
                description: match self.intent.change {
                    ShellChange::Install { .. } => {
                        "Configure the selected personal shell startup file"
                    }
                    ShellChange::Remove { .. } => "Remove only the managed Tirith startup block",
                },
            });
        }
        Ok(())
    }

    fn prepare_nushell_source(&mut self) -> Result<String, String> {
        if let (_, Some(directory)) = crate::cli::init::find_hook_dir_readonly("nushell") {
            let directory = directory
                .canonicalize()
                .map_err(|_| "Nushell hook directory is unavailable")?;
            let hook = directory.join("lib/nushell-hook.nu");
            self.retained.capture_input(&hook, false)?;
            return Ok(format!(
                "{}\nsource {}\n{}",
                crate::cli::init::integration_stamp("nushell", &directory),
                shell_quote(path_text(&hook)?, "nushell"),
                crate::cli::init::integration_handoff_cleanup("nushell")
            ));
        }
        let data = tirith_core::policy::data_dir().ok_or("cannot locate personal hook storage")?;
        let directory = data.join("shell");
        let version = format!("{}\n", env!("CARGO_PKG_VERSION"));
        for (name, contents) in [
            ("lib/bash-hook.bash", crate::assets::BASH_HOOK),
            ("lib/zsh-hook.zsh", crate::assets::ZSH_HOOK),
            ("lib/fish-hook.fish", crate::assets::FISH_HOOK),
            ("lib/powershell-hook.ps1", crate::assets::POWERSHELL_HOOK),
            ("lib/nushell-hook.nu", crate::assets::NUSHELL_HOOK),
            (".hooks-version", version.as_str()),
        ] {
            let target = directory.join(name);
            let before = super::fs_helpers::read_to_string_scoped(&target, &data)?;
            self.changed |= before.as_deref() != Some(contents);
            // Retain already-current assets too, so activation cannot silently
            // source a different generation during a multi-file repair.
            self.steps.push(PreparedStep {
                target,
                scope: data.clone(),
                before,
                edit: PreparedEdit::Whole(contents.into()),
                activation: false,
                description: "Stage the embedded shell hook before startup activation",
            });
        }
        Ok(format!(
            "{}\nsource {}\n{}",
            crate::cli::init::integration_handoff("nushell", env!("CARGO_PKG_VERSION")),
            shell_quote(
                path_text(&directory.join("lib/nushell-hook.nu"))?,
                "nushell"
            ),
            crate::cli::init::integration_handoff_cleanup("nushell")
        ))
    }

    pub(crate) fn projection(&self) -> Value {
        let mut value = serde_json::json!({"schema_version":1,"kind":"shell_preview","applied":false,
            "shell":self.target,"profiles":self.profiles,"change":self.intent.change,
            "policy_identity":self.snapshot.identity,"step_count":self.steps.len(),
            "activation_required":matches!(self.intent.change, ShellChange::Install {..}),
            "verified_blocking":false,"verification_source":"startup-configuration-only"});
        redact_shell_projection(&mut value, &self.compiled);
        tirith_core::verdict::bound_json_value_for_output(value)
    }

    pub(crate) fn setup_parts(&self) -> Result<PreparedShellParts, String> {
        self.retained.revalidate()?;
        self.snapshot
            .revalidate_inputs()
            .map_err(|e| e.to_string())?;
        if !self.changed {
            return Ok((Vec::new(), BTreeMap::new(), self.retained.expected.clone()));
        }
        Ok((
            self.steps.iter().map(PreparedStep::request).collect(),
            self.steps
                .iter()
                .map(|step| (step.target.clone(), step.before.clone()))
                .collect(),
            self.retained.expected.clone(),
        ))
    }

    pub(crate) fn plan(&self, id: &str) -> Result<Option<OperationStatus>, String> {
        let service = MutationService::current()?;
        if let Some(status) =
            service.status_for_intent(id, self.intent.change.kind(), &self.intent)?
        {
            return Ok(Some(status));
        }
        let kind = self.intent.change.kind();
        let request = if !self.changed {
            PlanRequest::no_op(kind)
        } else {
            self.retained.revalidate()?;
            let expected: BTreeMap<_, _> = self
                .steps
                .iter()
                .map(|step| (step.target.clone(), step.before.clone()))
                .collect();
            PlanRequest::change(kind, self.steps.iter().map(PreparedStep::request).collect())
                .preimages(expected)
                .shell(self.retained.expected.clone())
        };
        service
            .submit(id, &self.snapshot, request.intent(&self.intent)?)
            .map(Some)
    }
}

fn path_text(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| "shell activation path is not valid UTF-8".into())
}

const OWNED_LF: &str = "# tirith-hook: added preceding LF; prefix-sha256=";

/// A Scoop shim is not the running image. Derive the stable junction from
/// the installation itself, never from a shim, an environment root or PATH.
/// A stale version may not take ownership after `current` moves or vanishes.
fn powershell_image(binary: &Path) -> Result<HeldShellInput, String> {
    fn scoop_root(path: &Path) -> Option<&Path> {
        let root = path.parent()?.parent()?;
        let file = path.file_name()?.to_str()?;
        let app = root.file_name()?.to_str()?;
        let apps = root.parent()?.file_name()?.to_str()?;
        (file.eq_ignore_ascii_case("tirith.exe")
            && app.eq_ignore_ascii_case("tirith")
            && apps.eq_ignore_ascii_case("apps"))
        .then_some(root)
    }

    let canonical = binary
        .canonicalize()
        .map_err(|_| "PowerShell activation executable is unavailable")?;
    let root = scoop_root(binary).or_else(|| scoop_root(&canonical));
    let current;
    let invocation: &Path = if let Some(root) = root {
        if canonical.parent().and_then(Path::parent) != root.canonicalize().ok().as_deref() {
            return Err("Scoop current points outside this Tirith installation".into());
        }
        current = root.join("current").join("tirith.exe");
        &current
    } else {
        binary
    };
    let image = HeldShellInput::capture(invocation, true)?;
    if image.expected.canonical != canonical {
        return Err("PowerShell activation selection changed; run setup from the verified current installation".into());
    }
    Ok(image)
}

/// Process.Start reopens a pathname, not the handle we hashed. Instead, pin
/// the complete bundled hook in the reviewed profile. The stable name is a
/// selection check only; the hook receives the physical executable. Base64
/// keeps UTF-8 hook data out of the profile's grammar and PS 5.1 code page.
fn powershell_init_line(shell: ShellKind, image: &PinnedFile) -> Result<String, String> {
    use base64::Engine as _;

    let invocation = powershell_path_literal(&image.invocation)?;
    let physical = powershell_path_literal(&image.canonical)?;
    let digest = &image.digest;
    let name = shell.name();
    let handoff = crate::cli::init::integration_handoff(name, env!("CARGO_PKG_VERSION"));
    let cleanup = crate::cli::init::integration_handoff_cleanup(name);
    let hook = crate::assets::POWERSHELL_HOOK.as_bytes();
    let hook_digest = Sha256::digest(hook);
    let payload = base64::engine::general_purpose::STANDARD.encode(hook);
    Ok(format!(
        r#"& {{
    $physical = {physical}
    $invocation = {invocation}
    $file = $hash = $null
    try {{
        # Resolve each link, including a junction in a parent directory.
        # Resolve-Path alone preserves junctions; PS 5.1 lacks ResolveLinkTarget.
        $resolve = {{
            param([string]$path, [int]$links)
            $sep = [IO.Path]::DirectorySeparatorChar
            for ($hop = 0; $hop -le $links; $hop++) {{
                $path = $path.Replace([IO.Path]::AltDirectorySeparatorChar, $sep)
                $dir = [IO.Path]::GetPathRoot($path)
                if (-not $dir -or ($sep -eq '\' -and $dir -notmatch '^[a-z]:\\$')) {{ throw 'Invalid root' }}
                $parts = $path.Substring($dir.Length).Split($sep)
                for ($i = 0; $i -lt $parts.Length; $i++) {{
                    $part = $parts[$i]
                    if (-not $part -or $part -ceq '.') {{ continue }}
                    if ($part -ceq '..') {{
                        $dir = [IO.Path]::GetDirectoryName($dir)
                        if (-not $dir) {{ throw 'Invalid parent' }}
                        continue
                    }}
                    $next = [IO.Path]::Combine($dir, $part)
                    if ([IO.File]::GetAttributes($next) -band [IO.FileAttributes]::ReparsePoint) {{
                        if ($hop -eq $links) {{ throw 'Unexpected link' }}
                        $target = @((Microsoft.PowerShell.Management\Get-Item -LiteralPath $next -Force -ErrorAction Stop).Target)
                        if ($target.Count -ne 1 -or [string]::IsNullOrWhiteSpace($target[0])) {{ throw 'Unknown link' }}
                        $tail = [string]::Join([string]$sep, $parts, $i + 1, $parts.Length - $i - 1)
                        $path = [IO.Path]::Combine($dir, $target[0], $tail)
                        break
                    }}
                    $dir = $next
                }}
                if ($i -eq $parts.Length) {{ return $dir }}
            }}
        }}
        if (-not [string]::Equals((& $resolve $physical 0), $physical, [StringComparison]::Ordinal)) {{
            throw 'Tirith executable moved'
        }}
        $before = [IO.FileInfo]::new($physical)
        if ($before.Length -gt 512MB) {{ throw 'Tirith executable too large' }}
        $file = [IO.File]::OpenRead($physical)
        $hash = [Security.Cryptography.SHA256]::Create()
        if ($file.Length -ne $before.Length -or [BitConverter]::ToString($hash.ComputeHash($file)).Replace('-', '') -ne '{digest}') {{
            throw 'Tirith executable changed'
        }}
        $bytes = [Convert]::FromBase64String('{payload}')
        if ([BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-', '') -ne '{hook_digest:x}') {{
            throw 'Tirith hook changed'
        }}
        $hook = [scriptblock]::Create([Text.UTF8Encoding]::new($false, $true).GetString($bytes))
        $selected = & $resolve $invocation 40
        $app = $ExecutionContext.InvokeCommand.GetCommand($physical, [System.Management.Automation.CommandTypes]::Application)
        $now = [IO.FileInfo]::new($physical)
        if (-not [string]::Equals($selected, $physical, [StringComparison]::Ordinal) -or
            $null -eq $app -or -not [string]::Equals($app.Path, $physical, [StringComparison]::Ordinal) -or
            $now.Length -ne $before.Length -or $now.LastWriteTimeUtc -ne $before.LastWriteTimeUtc -or
            $now.CreationTimeUtc -ne $before.CreationTimeUtc) {{
            throw 'Tirith selection changed'
        }}
        {handoff}
        try {{
            . $hook -TirithExecutable $physical
        }} finally {{ {cleanup} }}
    }} catch {{
        if (-not $ExecutionContext.SessionState.PSVariable.GetValue('global:_TIRITH_PS_LOADED')) {{
            $global:_TIRITH_PS_LOADED = $false
            $global:TIRITH_STATUS = 'off'
            $env:TIRITH_INTEGRATION_VERSION = $null
            $env:TIRITH_INTEGRATION_SHELL = $null
        }}
        [Console]::Error.WriteLine('tirith: activation refused. Verify the installation, then run setup shell --shell {name} --force using its absolute executable.')
    }} finally {{
        if ($hash) {{ $hash.Dispose() }}
        if ($file) {{ $file.Dispose() }}
    }}
}}"#
    ))
}

/// Whether the block of [`powershell_init_line`] in `profile` refuses to start
/// Tirith, because the program it was reviewed for moved or changed. Every
/// upgrade does that. Blocks of another form are not judged. Without `thorough`
/// the program is not hashed, and only a moved one is noticed.
pub(super) fn powershell_block_refuses(profile: &str, thorough: bool) -> bool {
    let quoted = |name: &str| {
        profile
            .lines()
            .find_map(|line| line.trim().strip_prefix(name)?.strip_prefix(" = "))
            .and_then(crate::cli::init::powershell_literal_text)
            .map(PathBuf::from)
    };
    let digest = profile
        .lines()
        .find(|line| line.contains("ComputeHash($file)"))
        .and_then(|line| line.split('\'').rev().find(|part| part.len() == 64));
    let (Some(physical), Some(invocation), Some(digest)) =
        (quoted("$physical"), quoted("$invocation"), digest)
    else {
        return false;
    };
    let target = |path: &Path| path.canonicalize().ok();
    target(&physical).is_none()
        || target(&physical) != target(&invocation)
        || (thorough
            && !crate::cli::selfupdate::hash_file_opt(&physical)
                .is_some_and(|now| now.eq_ignore_ascii_case(digest)))
}

fn init_line(shell: ShellKind, binary: &str) -> String {
    let name = shell.name();
    let executable = shell_quote(binary, name);
    match shell {
        ShellKind::Fish => format!("{executable} init --shell fish | source"),
        _ => format!("eval \"$({executable} init --shell {name})\""),
    }
}

fn removal_candidates(target: &ShellTarget, remove: bool) -> Vec<ProfileTarget> {
    let mut profiles = target.profiles.clone();
    if remove && target.shell == "bash" {
        for name in [".bash_profile", ".bash_login", ".profile"] {
            let path = target.operator_home.join(name);
            if !profiles.iter().any(|profile| profile.path == path) {
                profiles.push(ProfileTarget {
                    path,
                    scope: target.operator_home.clone(),
                    startup: "interactive-login".into(),
                });
            }
        }
    }
    profiles
}

/// Bash can block only after a self-test has shown that it does so here, and a
/// new terminal reads the saved answer (see `bash_capability`). Setup runs the
/// test, so that the next Bash terminal does not start in the mode that only
/// warns. An answer for the same Bash and the same Tirith stays valid.
#[cfg(unix)]
pub(crate) fn test_bash_blocking() {
    if crate::cli::bash_capability::saved_answer().is_none() {
        crate::cli::bash_capability::run_and_cache();
    }
}

/// [`test_bash_blocking`] for a person who waits for it, with the result.
#[cfg(unix)]
pub(crate) fn test_bash_blocking_and_tell() {
    if crate::cli::bash_capability::saved_answer().is_none() {
        eprintln!("tirith: Testing whether Tirith can block in this Bash (about 10 seconds) ...");
        test_bash_blocking();
    }
    let next = crate::cli::bash_capability::NextTerminal::expected();
    eprintln!("tirith: {}", next.text());
}

/// CLI adapter over the same derived plan used by browser controls.
pub(crate) fn run_cli(shell: Option<&str>, remove: bool, force: bool, dry_run: bool) -> i32 {
    let outcome = (|| {
        let shell = match shell {
            Some(shell) => ShellKind::parse(shell)?,
            None => {
                let target = shell_target::inspect_current()?;
                shell_target::require_personal_writer(&target)?;
                if let Some(reason) = target.unsupported_reason {
                    return Err(reason);
                }
                ShellKind::parse(&target.shell)?
            }
        };
        if remove {
            return super::shell_profile::remove_shell_hook(shell.name(), dry_run);
        }
        let prepared = PreparedShell::capture(ShellChange::Install { shell, force }, None)?;
        let manual = prepared.manual_only();
        super::shell_profile::apply_prepared_shell(prepared, dry_run)?;
        if !dry_run && !manual {
            eprintln!("tirith: open a new {} terminal to start Tirith there, then run `tirith status`. This terminal has not changed.", shell.name());
        }
        #[cfg(unix)]
        if !dry_run && matches!(shell, ShellKind::Bash) {
            test_bash_blocking_and_tell();
        }
        Ok(())
    })();
    match outcome {
        Ok(()) => 0,
        Err(error) => {
            eprintln!(
                "tirith setup: {}",
                tirith_core::output::sanitize_human_field(&error, &[])
            );
            1
        }
    }
}

fn redact_target(value: &mut Value, compiled: &tirith_core::redact::CompiledCustomPatterns) {
    // These fields may contain native paths, process output or display text.
    // Shell/startup/source names are protocol values generated by our resolver.
    for key in [
        "operator_home",
        "executable",
        "version",
        "unsupported_reason",
    ] {
        if let Some(field) = value.get_mut(key) {
            tirith_core::redact::redact_json_strings(field, compiled);
        }
    }
    if let Some(profiles) = value.get_mut("profiles").and_then(Value::as_array_mut) {
        for profile in profiles {
            for key in ["path", "scope"] {
                if let Some(field) = profile.get_mut(key) {
                    tirith_core::redact::redact_json_strings(field, compiled);
                }
            }
        }
    }
}

fn redact_shell_projection(
    value: &mut Value,
    compiled: &tirith_core::redact::CompiledCustomPatterns,
) {
    for key in ["shell", "target"] {
        if let Some(target) = value.get_mut(key).filter(|target| target.is_object()) {
            redact_target(target, compiled);
        }
    }
    if let Some(profiles) = value.get_mut("profiles").and_then(Value::as_array_mut) {
        for profile in profiles {
            for key in ["path", "target"] {
                if let Some(field) = profile.get_mut(key) {
                    tirith_core::redact::redact_json_strings(field, compiled);
                }
            }
        }
    }
}

/// A repeated request looks up the immutable high-level intent before target
/// resolution or asset preparation, so a lost response cannot create a new plan.
pub(crate) fn prepare(id: &str, change: ShellChange, cwd: Option<&str>) -> Result<Value, String> {
    uuid::Uuid::parse_str(id).map_err(|_| "operation ID must be a UUID")?;
    let intent = intent(change.clone(), cwd)?;
    let service = MutationService::current()?;
    if let Some(status) = service.status_for_intent(id, change.kind(), &intent)? {
        let snapshot =
            EffectivePolicySnapshot::resolve(intent.cwd.as_deref(), ResolutionMode::Runtime);
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(
            &tirith_core::policy::captured_policy_dlp_patterns_or(
                &snapshot.policy.dlp_custom_patterns,
            ),
        );
        return Ok(
            serde_json::json!({"schema_version":1,"kind":"shell_plan","reused":true,"unchanged":status.no_op,
            "operation":crate::cli::profile::status_projection(&status,&compiled)?}),
        );
    }
    let prepared = PreparedShell::capture(change, cwd)?;
    let operation = prepared
        .plan(id)?
        .as_ref()
        .map(|status| crate::cli::profile::status_projection(status, &prepared.compiled))
        .transpose()?;
    Ok(
        serde_json::json!({"schema_version":1,"kind":"shell_plan","applied":false,
        "preview":prepared.projection(),"unchanged":operation.as_ref().is_some_and(|status| status["no_op"] == true),"operation":operation}),
    )
}

/// Read startup configuration only. This never spawns a shell, asks a host to
/// run a command, or promotes inherited flags to current verified protection.
pub(crate) fn inspect(shell: ShellKind, cwd: Option<&str>) -> Result<Value, String> {
    let target = shell_target::resolve_for_shell(shell.name())?;
    let snapshot = EffectivePolicySnapshot::resolve(cwd, ResolutionMode::Runtime);
    let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(
        &tirith_core::policy::captured_policy_dlp_patterns_or(&snapshot.policy.dlp_custom_patterns),
    );
    let profiles: Vec<Value> = target
        .profiles
        .iter()
        .map(|profile| {
            let result = super::fs_helpers::read_to_string_scoped(&profile.path, &profile.scope);
            let state = match result {
                Ok(Some(text)) => match hook_blocks(&text) {
                    Err(_) => "malformed-managed-markers",
                    Ok(blocks) if shell.is_powershell() => {
                        match powershell_activation(&text, &blocks, None) {
                            Ok(PowerShellActivation::Absent) if blocks.is_empty() => "absent",
                            Ok(PowerShellActivation::Absent) if blocks.len() == 1 => {
                                "managed-block-present-unverified"
                            }
                            Ok(PowerShellActivation::Manual(_)) if blocks.is_empty() => {
                                "manual-activation-present-unverified"
                            }
                            _ => "ambiguous-activation",
                        }
                    }
                    Ok(blocks) if !blocks.is_empty() => "managed-block-present-unverified",
                    Ok(_) if has_executable_tirith_init(&text) => {
                        "manual-activation-present-unverified"
                    }
                    Ok(_) => "absent",
                },
                Ok(None) => "absent",
                Err(_) => "unreadable-or-unsafe",
            };
            serde_json::json!({"path":profile.path,"startup":profile.startup,"state":state})
        })
        .collect();
    let mut value = serde_json::json!({"schema_version":1,"kind":"shell_configuration","target":target,
        "profiles":profiles,"policy_identity":snapshot.identity,"verified_blocking":false,"fresh":false,
        "source":"startup-configuration-only","next_step":"Activate the configured shell and verify interception in that shell; configuration inspection does not execute a blocking probe."});
    redact_shell_projection(&mut value, &compiled);
    Ok(tirith_core::verdict::bound_json_value_for_output(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn shell_plan_is_read_only_until_apply_and_preserves_unrelated_profile_edits() {
        crate::cli::test_harness::with_fake_env(true, |home, _| {
            let prepared = PreparedShell::capture(
                ShellChange::Install {
                    shell: ShellKind::Bash,
                    force: false,
                },
                None,
            )
            .unwrap();
            assert!(!home.join(".bashrc").exists());
            assert!(!home.join(".bash_profile").exists());
            assert_eq!(prepared.projection()["verified_blocking"], false);
            let id = uuid::Uuid::new_v4().to_string();
            prepared.plan(&id).unwrap().unwrap();
            assert!(!home.join(".bashrc").exists());
            std::fs::write(home.join(".bashrc"), "# unrelated local edit\n").unwrap();
            let service = MutationService::current().unwrap();
            assert_eq!(
                service.apply(&id, &prepared.snapshot).unwrap().state,
                super::super::change_plan::JobState::Completed
            );
            let text = std::fs::read_to_string(home.join(".bashrc")).unwrap();
            assert!(text.starts_with("# unrelated local edit\n"));
            assert_eq!(text.matches(BEGIN).count(), 1);
            assert!(std::fs::read_to_string(home.join(".bash_profile"))
                .unwrap()
                .contains("init --shell bash"));
            assert_eq!(
                service
                    .undo(&id, &prepared.snapshot.refresh_runtime())
                    .unwrap()
                    .state,
                super::super::change_plan::JobState::Undone
            );
            assert_eq!(
                std::fs::read_to_string(home.join(".bashrc")).unwrap(),
                "# unrelated local edit\n"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn planned_shell_selection_drift_refuses_before_any_profile_write() {
        crate::cli::test_harness::with_fake_env(true, |home, _| {
            std::fs::write(home.join(".profile"), "# existing login profile\n").unwrap();
            let prepared = PreparedShell::capture(
                ShellChange::Install {
                    shell: ShellKind::Bash,
                    force: false,
                },
                None,
            )
            .unwrap();
            let id = uuid::Uuid::new_v4().to_string();
            prepared.plan(&id).unwrap().unwrap();
            std::fs::write(home.join(".bash_profile"), "# now selected\n").unwrap();
            let status = MutationService::current()
                .unwrap()
                .apply(&id, &prepared.snapshot)
                .unwrap();
            assert_eq!(
                status.state,
                super::super::change_plan::JobState::RefreshRequired
            );
            assert!(!home.join(".bashrc").exists());
            assert_eq!(
                std::fs::read_to_string(home.join(".profile")).unwrap(),
                "# existing login profile\n"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn manual_activation_is_preserved_without_a_mutation_plan() {
        crate::cli::test_harness::with_fake_env(true, |home, _| {
            let manual = "eval \"$(tirith init --shell zsh)\"\n# keep my settings";
            std::fs::write(home.join(".zshrc"), manual).unwrap();
            let prepared = PreparedShell::capture(
                ShellChange::Install {
                    shell: ShellKind::Zsh,
                    force: true,
                },
                None,
            )
            .unwrap();
            assert!(
                prepared
                    .plan(&uuid::Uuid::new_v4().to_string())
                    .unwrap()
                    .unwrap()
                    .no_op
            );
            assert_eq!(
                std::fs::read_to_string(home.join(".zshrc")).unwrap(),
                manual
            );
        });
    }

    // These are identity inputs, never launched. Identical bytes in two
    // version directories still represent different reviewed selections.
    fn fixture_executable(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn powershell_scoop_current_retarget_and_cleanup_invalidate_retained_activation() {
        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let app = state.roots().home.join("Scoop Root/apps/tirith");
        let current = app.join("current");
        let invocation = current.join("tirith.exe");
        let versions = ["0.4.2", "0.5.0"];
        for version in versions {
            fixture_executable(&app.join(version).join("tirith.exe"), b"inert image");
        }

        let mut previous: Option<HeldShellInput> = None;
        for version in [versions[0], versions[1], versions[0]] {
            #[cfg(unix)]
            std::os::unix::fs::symlink(app.join(version), &current).unwrap();
            #[cfg(windows)]
            tirith_test_support::create_junction(&current, &app.join(version)).unwrap();
            if let Some(held) = previous {
                assert!(held.revalidate().is_err(), "stale selection on {version}");
            }
            let selected = app.join(version).join("tirith.exe");
            let held = powershell_image(&selected).unwrap();
            assert_eq!(held.expected.invocation, invocation);
            assert_eq!(held.expected.canonical, selected.canonicalize().unwrap());
            let stale = versions.into_iter().find(|v| *v != version).unwrap();
            assert!(powershell_image(&app.join(stale).join("tirith.exe")).is_err());
            held.revalidate().unwrap();
            previous = Some(held);
            #[cfg(unix)]
            std::fs::remove_file(&current).unwrap();
            #[cfg(windows)]
            std::fs::remove_dir(&current).unwrap();
        }
        assert!(previous.unwrap().revalidate().is_err());
        assert!(HeldShellInput::capture(&invocation, true).is_err());
        assert!(powershell_image(&app.join(versions[0]).join("tirith.exe")).is_err());
    }

    // Windows resolves Documents through the Known Folder API, even with
    // HOME redirected. Only drive actual profile transactions under Unix XDG.
    /// The self-test takes some seconds. Bash is set up before it starts, so the
    /// person can take the setup back while it runs.
    #[cfg(unix)]
    #[test]
    fn a_bash_setup_can_be_undone_while_the_self_test_runs() {
        use super::super::change_plan::JobState;
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let home = state.roots().home.clone();
        // A Bash that gives no answer before it is told to, or its folder is gone.
        let bash = home.join("bash");
        let go = home.join("go");
        fixture_executable(
            &bash,
            b"#!/bin/sh\nwhile [ -e \"$0\" ] && [ ! -e \"${0%/*}/go\" ]; do sleep 0.05; done\nexit 1\n",
        );
        state.set_env("SHELL", &bash);

        let install = ShellChange::Install {
            shell: ShellKind::Bash,
            force: false,
        };
        let prepared = PreparedShell::capture(install, None).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        prepared.plan(&id).unwrap().unwrap();
        let service = MutationService::current().unwrap();
        let until = |what: &str, done: &dyn Fn() -> bool| {
            let started = std::time::Instant::now();
            while !done() {
                assert!(
                    started.elapsed() < std::time::Duration::from_secs(60),
                    "{what}"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        };
        service
            .apply_async(id.clone(), prepared.snapshot.clone())
            .unwrap();
        until("apply", &|| {
            service.status(&id).unwrap().state == JobState::Completed
        });
        // Finished, but the service must not end and the page has to say so.
        let status = service.status(&id).unwrap();
        assert!(status.testing_bash, "{status:?}");
        // The worker lets go of the operation just after it says "completed".
        until("undo is admitted", &|| {
            service
                .undo_async(id.clone(), prepared.snapshot.clone())
                .is_ok()
        });
        until("undo", &|| {
            service.status(&id).unwrap().state == JobState::Undone
        });
        assert!(!service.status(&id).unwrap().testing_bash);
        let bashrc = std::fs::read_to_string(home.join(".bashrc")).unwrap_or_default();
        assert_eq!(bashrc, "");
        let answer = crate::cli::bash_capability::cache_path().unwrap();
        // Only a stand-in can be held back, not a Bash that runs this test.
        if crate::cli::init::bash_a_person_types_in().is_none() {
            assert!(!answer.exists(), "the self-test ended before the undo");
            until("only the self-test is left", &|| {
                super::super::change_plan::active_job_count() == 1
            });
        }
        std::fs::write(&go, "").unwrap();
        until("self-test", &|| answer.exists());
        until("the end of the work", &|| {
            super::super::change_plan::active_job_count() == 0
        });
    }

    #[cfg(unix)]
    mod powershell {
        use super::super::super::change_plan::JobState;
        use super::*;
        use std::fs;
        use tirith_test_support::GlobalStateGuard;

        fn fixture() -> (GlobalStateGuard, PathBuf, PathBuf) {
            let mut state = GlobalStateGuard::new().unwrap();
            state.remove_env("SUDO_UID");
            state.remove_env("ZDOTDIR");
            state.set_env("TIRITH_OFFLINE", "1");
            let binary = state.roots().home.join("O'Brien $Tools/tirith.exe");
            fixture_executable(&binary, b"image A");
            let profile = state
                .roots()
                .xdg_config
                .join("powershell/Microsoft.PowerShell_profile.ps1");
            fs::create_dir_all(profile.parent().unwrap()).unwrap();
            (state, binary, profile)
        }

        fn capture(binary: &Path, force: bool) -> Result<PreparedShell, String> {
            PreparedShell::capture_with_binary(
                ShellChange::Install {
                    shell: ShellKind::Pwsh,
                    force,
                },
                None,
                binary.to_str(),
            )
        }

        fn plan(binary: &Path) -> (String, EffectivePolicySnapshot) {
            let prepared = capture(binary, false).unwrap();
            let id = uuid::Uuid::new_v4().to_string();
            assert!(!prepared.plan(&id).unwrap().unwrap().no_op);
            (id, prepared.snapshot)
        }

        #[test]
        fn exact_manual_activation_is_unverified_and_wrong_host_is_refused() {
            let (_state, binary, profile) = fixture();
            let executable = powershell_path_literal(&binary).unwrap();
            let manual = format!(
                "# personal\r\nInvoke-Expression (& {executable} init --shell pwsh | Out-String)\r\n"
            );
            fs::write(&profile, &manual).unwrap();
            let prepared = capture(&binary, true).unwrap();
            assert!(prepared.manual_only());
            assert!(!prepared.changed);
            assert_eq!(prepared.projection()["verified_blocking"], false);
            assert_eq!(fs::read_to_string(&profile).unwrap(), manual);
            let wrong = manual.replace("--shell pwsh", "--shell powershell");
            fs::write(&profile, &wrong).unwrap();
            assert!(capture(&binary, true).is_err());
            assert_eq!(fs::read_to_string(&profile).unwrap(), wrong);
        }

        #[test]
        fn manual_path_mismatch_and_multiple_sources_refuse_without_changes() {
            let (_state, binary, profile) = fixture();
            for manual in [
                "Invoke-Expression (& tirith init)",
                "iex (& '/opt/other/tirith' init --shell pwsh | Out-String)",
                "& $launcher init --shell pwsh | Out-String | iex",
                r#"$launcher = 'C:\Tools\tirith.exe'; iex "$(& $launcher init --shell pwsh | Out-String)""#,
                "iex (& tirith init); iex (& tirith init)",
                ". '/opt/old/powershell-hook.ps1'",
            ] {
                let text = format!("\u{feff}# keep\r\n{manual}\r\n# end");
                fs::write(&profile, &text).unwrap();
                for force in [false, true] {
                    let Err(error) = capture(&binary, force) else {
                        panic!("accepted manual command: {manual}");
                    };
                    assert!(error.contains("manual"), "{error}");
                    assert_eq!(fs::read_to_string(&profile).unwrap(), text);
                }
            }
        }

        #[test]
        fn quoted_or_nested_markers_refuse_repair_and_removal_without_changing_bytes() {
            let (_state, binary, profile) = fixture();
            let sample = format!("{BEGIN}\n# personal sample\n{END}\n");
            let real = format!("{BEGIN}\n& 'C:\\Old\\tirith.exe' init --shell pwsh\n{END}\n");
            for prefix in [
                format!("$sample = @'\nit's text\n{sample}it's text\n'@\n"),
                format!("$sample = @\"\n\"example\n{sample}\"example\n\"@\n"),
                format!("$sample = \"escaped `\" quote\n{sample}end\"\n"),
                format!("$sample = “personal example\n{sample}end”\n"),
                format!("<# outer <# inner #>\n{sample}#>\n"),
                format!("function Example {{\n{sample}}}\n"),
                format!("Write-Output `\n{sample}"),
                format!("{BEGIN}\n$sample = @'\n{END}\n'@\n"),
            ] {
                let text = format!("\u{feff}{prefix}{real}").replace('\n', "\r\n");
                fs::write(&profile, &text).unwrap();
                let report = inspect(ShellKind::Pwsh, None).unwrap();
                assert_eq!(report["profiles"][0]["state"], "ambiguous-activation");
                let repair = capture(&binary, true).and_then(|prepared| {
                    super::super::super::shell_profile::apply_prepared_shell(prepared, false)
                });
                assert!(repair.unwrap_err().contains("PowerShell"));
                assert_eq!(fs::read_to_string(&profile).unwrap(), text);
                assert!(
                    super::super::super::shell_profile::remove_shell_hook("pwsh", false)
                        .unwrap_err()
                        .contains("PowerShell")
                );
                assert_eq!(fs::read_to_string(&profile).unwrap(), text);
            }
        }

        #[test]
        fn undo_refuses_a_managed_block_moved_into_personal_example_text() {
            let (_state, binary, profile) = fixture();
            let (id, snapshot) = plan(&binary);
            let service = MutationService::current().unwrap();
            assert_eq!(
                service.apply(&id, &snapshot).unwrap().state,
                JobState::Completed
            );
            let block = fs::read_to_string(&profile).unwrap();
            let text = format!("$example = @'\nit's text\n{block}it's text\n'@\n");
            fs::write(&profile, &text).unwrap();
            let error = service.undo(&id, &snapshot.refresh_runtime()).unwrap_err();
            assert!(error.contains("PowerShell"), "{error}");
            assert_eq!(fs::read_to_string(&profile).unwrap(), text);
        }

        #[test]
        fn variable_dot_source_conflicts_at_capture_and_publication() {
            let (_state, binary, profile) = fixture();
            let (id, snapshot) = plan(&binary);
            let manual = "$hook = 'my scripts/load.ps1'\r\n. $hook -TirithExecutable $exe\r\n";
            fs::write(&profile, manual).unwrap();
            for force in [false, true] {
                assert!(capture(&binary, force).is_err());
            }
            let result = MutationService::current()
                .unwrap()
                .apply(&id, &snapshot)
                .unwrap();
            assert_eq!(result.state, JobState::RefreshRequired);
            assert_eq!(fs::read_to_string(&profile).unwrap(), manual);
        }

        #[test]
        fn computed_launchers_use_the_next_argument_not_the_rest_of_the_line() {
            let (_state, binary, profile) = fixture();
            for manual in [
                "& (Join-Path $HOME 'bin/tirith') 'init' --shell pwsh | Out-String | Invoke-Expression",
                "& (Join-Path (Get-Location) 'bin/tirith') `\r\n '--quiet' `\r\n \"init\" --shell pwsh | iex",
                "& (\n Join-Path $HOME 'bin/tirith'\n) <# argument #> init --shell pwsh | iex",
            ] {
                fs::write(&profile, manual).unwrap();
                let report = inspect(ShellKind::Pwsh, None).unwrap();
                assert_eq!(
                    report["profiles"][0]["state"],
                    "manual-activation-present-unverified"
                );
                assert!(capture(&binary, true).is_err());
                assert_eq!(fs::read_to_string(&profile).unwrap(), manual);
            }
            let theme = "& (Join-Path $HOME 'theme.ps1') # initialize theme\n";
            fs::write(&profile, theme).unwrap();
            let report = inspect(ShellKind::Pwsh, None).unwrap();
            assert_eq!(report["profiles"][0]["state"], "absent");
            let prepared = capture(&binary, false).unwrap();
            super::super::super::shell_profile::apply_prepared_shell(prepared, false).unwrap();
            let installed = fs::read_to_string(&profile).unwrap();
            assert!(installed.starts_with(theme));
            assert_eq!(hook_blocks(&installed).unwrap().len(), 1);
        }

        #[test]
        fn renamed_executable_is_recognized_at_capture_and_publication() {
            let (_state, binary, profile) = fixture();
            let renamed = binary.with_file_name("tirith-next");
            fs::rename(&binary, &renamed).unwrap();
            let (id, snapshot) = plan(&renamed);
            let executable = powershell_path_literal(&renamed).unwrap();
            let manual = format!(
                "\u{feff}Invoke-Expression (& {executable} init --shell pwsh | Out-String)"
            );
            fs::write(&profile, &manual).unwrap();
            let prepared = capture(&renamed, true).unwrap();
            assert!(prepared.manual_only());
            assert!(!prepared.changed);
            let result = MutationService::current()
                .unwrap()
                .apply(&id, &snapshot)
                .unwrap();
            assert_eq!(result.state, JobState::RefreshRequired);
            assert_eq!(fs::read_to_string(&profile).unwrap(), manual);

            let other = manual.replace("tirith-next", "other-tool");
            fs::write(&profile, &other).unwrap();
            assert!(capture(&renamed, false).unwrap().changed);
            assert_eq!(fs::read_to_string(&profile).unwrap(), other);
        }

        #[test]
        fn profile_scope_becoming_a_repository_refuses_before_publication() {
            let (state, binary, profile) = fixture();
            let (id, snapshot) = plan(&binary);
            fs::create_dir(state.roots().xdg_config.join(".git")).unwrap();
            let status = MutationService::current()
                .unwrap()
                .apply(&id, &snapshot)
                .unwrap();
            assert_eq!(status.state, JobState::RefreshRequired);
            assert!(!profile.exists());
        }

        #[test]
        fn repository_cleanup_requires_the_original_profile_and_private_install() {
            let (mut state, binary, profile) = fixture();
            let personal = "\u{feff}# personal\r\n";
            fs::write(&profile, personal).unwrap();
            let (id, snapshot) = plan(&binary);
            let service = MutationService::current().unwrap();
            assert_eq!(
                service.apply(&id, &snapshot).unwrap().state,
                JobState::Completed
            );
            let installed = fs::read_to_string(&profile).unwrap();
            let config = state.roots().xdg_config.clone();
            fs::create_dir(config.join(".git")).unwrap();
            let remove = || super::super::super::shell_profile::remove_shell_hook("pwsh", false);

            // Same path and owned block, but not the enrolled document.
            let substituted = installed.replace("# personal", "# substituted");
            fs::write(&profile, &substituted).unwrap();
            assert!(remove().is_err());
            assert!(service.undo(&id, &snapshot.refresh_runtime()).is_err());
            assert_eq!(fs::read_to_string(&profile).unwrap(), substituted);
            let saved = config.join("other.ps1");
            fs::write(&saved, &installed).unwrap();
            fs::remove_file(&profile).unwrap();
            std::os::unix::fs::symlink(&saved, &profile).unwrap();
            assert!(remove().is_err());
            assert!(service.undo(&id, &snapshot.refresh_runtime()).is_err());
            assert_eq!(fs::read_to_string(&saved).unwrap(), installed);
            fs::remove_file(&profile).unwrap();
            fs::rename(&saved, &profile).unwrap();

            let inherited = state.roots().home.join("inherited");
            let other = inherited.join("powershell/Microsoft.PowerShell_profile.ps1");
            fs::create_dir_all(other.parent().unwrap()).unwrap();
            fs::create_dir(inherited.join(".git")).unwrap();
            fs::write(&other, &installed).unwrap();
            state.set_env("XDG_CONFIG_HOME", &inherited);
            assert!(remove().is_err());
            assert!(service.undo(&id, &snapshot.refresh_runtime()).is_err());
            assert_eq!(fs::read_to_string(&other).unwrap(), installed);
            assert_eq!(fs::read_to_string(&profile).unwrap(), installed);
            state.set_env("XDG_CONFIG_HOME", &config);

            // The profile and state must not both come from the checkout.
            let private = state.roots().xdg_state.clone();
            let redirected = config.join("state");
            fs::rename(&private, &redirected).unwrap();
            state.set_env("XDG_STATE_HOME", &redirected);
            assert!(remove().is_err());
            assert_eq!(fs::read_to_string(&profile).unwrap(), installed);
            fs::rename(&redirected, &private).unwrap();
            state.set_env("XDG_STATE_HOME", &private);
            fs::remove_file(&binary).unwrap();
            assert_eq!(
                service
                    .undo(&id, &snapshot.refresh_runtime())
                    .unwrap()
                    .state,
                JobState::Undone
            );
            assert_eq!(fs::read_to_string(&profile).unwrap(), personal);

            // An undone enrollment cannot authorize even a byte-identical copy.
            fs::write(&profile, &installed).unwrap();
            assert!(remove().is_err());
            assert_eq!(fs::read_to_string(&profile).unwrap(), installed);
        }

        #[test]
        fn repository_cleanup_never_restores_a_replaced_activation() {
            let (state, binary, profile) = fixture();
            let old = format!("# user\n{BEGIN}\n& 'old/tirith' init\n{END}\n");
            fs::write(&profile, &old).unwrap();
            let repair = capture(&binary, true).unwrap();
            let id = uuid::Uuid::new_v4().to_string();
            repair.plan(&id).unwrap();
            let service = MutationService::current().unwrap();
            assert_eq!(
                service.apply(&id, &repair.snapshot).unwrap().state,
                JobState::Completed
            );
            let installed = fs::read_to_string(&profile).unwrap();
            fs::create_dir(state.roots().xdg_config.join(".git")).unwrap();
            assert!(service
                .undo(&id, &repair.snapshot.refresh_runtime())
                .is_err());
            assert_eq!(fs::read_to_string(&profile).unwrap(), installed);
            super::super::super::shell_profile::remove_shell_hook("pwsh", false).unwrap();
            assert_eq!(fs::read_to_string(&profile).unwrap(), "# user\n");
        }

        #[test]
        fn scoop_switch_requires_new_authorization_and_removal_survives_cleanup() {
            let (state, _, profile) = fixture();
            let app = state.roots().home.join("Scoop/apps/tirith");
            let current = app.join("current");
            let personal = "\u{feff}$theme = '青'\r\n# no final newline";
            fs::write(&profile, personal).unwrap();
            for version in ["0.4.2", "0.5.0"] {
                fixture_executable(&app.join(version).join("tirith.exe"), version.as_bytes());
            }
            let mut previous = None;
            for version in ["0.4.2", "0.5.0", "0.4.2"] {
                let binary = app.join(version).join("tirith.exe");
                std::os::unix::fs::symlink(app.join(version), &current).unwrap();
                if let Some(before) = previous {
                    assert!(capture(&binary, false).is_err());
                    assert_eq!(fs::read_to_string(&profile).unwrap(), before);
                }
                let prepared = capture(&binary, true).unwrap();
                super::super::super::shell_profile::apply_prepared_shell(prepared, false).unwrap();
                let installed = fs::read_to_string(&profile).unwrap();
                assert_eq!(hook_blocks(&installed).unwrap().len(), 1);
                assert!(!capture(&binary, false).unwrap().changed);
                previous = Some(installed);
                fs::remove_file(&current).unwrap();
            }
            super::super::super::shell_profile::remove_shell_hook("pwsh", false).unwrap();
            assert_eq!(fs::read_to_string(&profile).unwrap(), personal);
        }

        #[test]
        fn byte_identical_scoop_retarget_requires_explicit_repair() {
            let (state, _, profile) = fixture();
            let app = state.roots().home.join("Scoop/apps/tirith");
            let current = app.join("current");
            let first = app.join("first/tirith.exe");
            let second = app.join("second/tirith.exe");
            for image in [&first, &second] {
                fixture_executable(image, b"same image");
            }
            std::os::unix::fs::symlink("first", &current).unwrap();
            let install = capture(&first, false).unwrap();
            super::super::super::shell_profile::apply_prepared_shell(install, false).unwrap();
            let approved = fs::read(&profile).unwrap();
            fs::remove_file(&current).unwrap();
            std::os::unix::fs::symlink("second", &current).unwrap();
            assert!(capture(&first, true).is_err());
            assert!(capture(&second, false).is_err());
            assert_eq!(fs::read(&profile).unwrap(), approved);
            let repair = capture(&second, true).unwrap();
            super::super::super::shell_profile::apply_prepared_shell(repair, false).unwrap();
            assert!(!capture(&second, false).unwrap().changed);
            fs::remove_file(&current).unwrap();
            std::os::unix::fs::symlink("first", &current).unwrap();
            assert!(capture(&first, false).is_err());
        }

        #[test]
        fn remove_after_crlf_edit_preserves_personal_boundaries_even_after_repair() {
            let (_state, binary, profile) = fixture();
            let personal = "\u{feff}$theme = '青'\r\n# no final newline";
            fs::write(&profile, personal).unwrap();
            let (id, snapshot) = plan(&binary);
            let service = MutationService::current().unwrap();
            assert_eq!(
                service.apply(&id, &snapshot).unwrap().state,
                JobState::Completed
            );
            let installed = fs::read_to_string(&profile).unwrap();
            let [(start, _)] = hook_blocks(&installed).unwrap()[..] else {
                panic!("expected one managed block");
            };
            let block = &installed[start..];
            for (prefix, repair) in [
                (format!("{personal}\n# new personal line\r\n"), false),
                (format!("{personal}\n# new personal line\n"), false),
                (format!("{personal}\r\n"), true),
                (format!("{}\n", personal.replace('青', "白")), true),
            ] {
                fs::write(&profile, format!("{prefix}{block}")).unwrap();
                assert!(!capture(&binary, false).unwrap().changed);
                if repair {
                    fixture_executable(&binary, b"image B");
                    let updated = capture(&binary, true).unwrap();
                    super::super::super::shell_profile::apply_prepared_shell(updated, false)
                        .unwrap();
                    fixture_executable(&binary, b"image A");
                }
                super::super::super::shell_profile::remove_shell_hook("pwsh", false).unwrap();
                assert_eq!(fs::read_to_string(&profile).unwrap(), prefix);
            }
            fs::write(&profile, installed).unwrap();
            super::super::super::shell_profile::remove_shell_hook("pwsh", false).unwrap();
            assert_eq!(fs::read_to_string(&profile).unwrap(), personal);
        }

        #[test]
        fn an_upgraded_program_is_refused_until_setup_approves_it() {
            let (_state, binary, profile) = fixture();
            let approve = |force| {
                super::super::super::shell_profile::apply_prepared_shell(
                    capture(&binary, force).unwrap(),
                    false,
                )
                .unwrap();
            };
            let refuses = || powershell_block_refuses(&fs::read_to_string(&profile).unwrap(), true);
            approve(false);
            assert!(!refuses());
            fixture_executable(&binary, b"the next version");
            assert!(refuses());
            approve(true);
            assert!(!refuses());
            fs::remove_file(&binary).unwrap();
            assert!(refuses());
            assert!(!powershell_block_refuses("# another profile\n", true));
        }

        #[test]
        fn unbound_legacy_separator_marker_cannot_claim_a_personal_newline() {
            let (_state, _, profile) = fixture();
            let personal = "# personal\r\n# another line\r\n";
            let old = format!("{personal}{BEGIN}\n# tirith-hook: added preceding LF\n{END}\n");
            fs::write(&profile, old).unwrap();
            super::super::super::shell_profile::remove_shell_hook("pwsh", false).unwrap();
            assert_eq!(fs::read_to_string(&profile).unwrap(), personal);
        }

        #[test]
        #[ignore = "requires TIRITH_NATIVE_PROFILE_EXECUTABLE pointing to pwsh"]
        fn native_startup_rejects_failed_mixed_missing_and_replaced_images() {
            use base64::Engine as _;

            let (mut state, binary, profile) = fixture();
            let host = PathBuf::from(std::env::var_os("TIRITH_NATIVE_PROFILE_EXECUTABLE").unwrap());
            assert!(host.is_absolute());
            state.set_env("POWERSHELL_TELEMETRY_OPTOUT", "1");
            state.set_env("POWERSHELL_UPDATECHECK", "Off");
            state.set_env("PATH", binary.parent().unwrap());
            let shadow = b"#!/bin/sh\n: > untrusted-launch\nexit 1\n";
            fixture_executable(&binary.with_file_name("tirith"), shadow);
            let observe = |refused: bool| {
                let output = state
                    .apply_to_command(&mut std::process::Command::new(&host))
                    .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File"])
                    .arg(&profile)
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{output:?}");
                assert_eq!(output.stdout.as_slice(), b"off");
                let errors = String::from_utf8_lossy(&output.stderr);
                if refused {
                    assert!(errors.contains("activation refused"), "{errors}");
                } else {
                    assert!(errors.is_empty(), "{errors}");
                }
                assert!(!state.roots().cwd.join("untrusted-launch").exists());
            };
            // Even a clean, complete stdout stream from the selected name
            // is no longer executable input. Startup must not launch it.
            for tail in ["exit 1", "echo diagnostic >&2", "exit 0"] {
                let script = format!(
                    "#!/bin/sh\n: > untrusted-launch\nprintf '%s\\n' '$global:TIRITH_STATUS = \"loaded\"' '$global:TIRITH_STATUS += \"-both-lines\"'\n{tail}\n"
                );
                fixture_executable(&binary, script.as_bytes());
                let image = powershell_image(&binary).unwrap();
                let line = powershell_init_line(ShellKind::Pwsh, &image.expected).unwrap();
                fs::write(
                    &profile,
                    format!("{line}\n[Console]::Out.Write($global:TIRITH_STATUS)\n"),
                )
                .unwrap();
                observe(false);
            }
            let approved = fs::read_to_string(&profile).unwrap();
            let encoder = base64::engine::general_purpose::STANDARD;
            let original = encoder.encode(crate::assets::POWERSHELL_HOOK);
            let changed = encoder.encode("$global:TIRITH_STATUS = 'unexpected'");
            fs::write(&profile, approved.replace(&original, &changed)).unwrap();
            observe(true);
            fs::write(&profile, approved).unwrap();
            fs::remove_file(&binary).unwrap();
            observe(true);
            fixture_executable(&binary, shadow);
            observe(true);
        }

        #[test]
        fn moved_or_replaced_executable_refuses_replay_but_allows_undo() {
            let (_state, binary, profile) = fixture();
            let original = "\u{feff}# personal profile\r\n$theme = '青'\r\n";
            fs::write(&profile, original).unwrap();
            let service = MutationService::current().unwrap();
            let moved = binary.with_file_name("moved.exe");
            for replace in [false, true] {
                let (id, snapshot) = plan(&binary);
                fs::rename(&binary, &moved).unwrap();
                if replace {
                    fixture_executable(&binary, b"image B");
                }
                assert_eq!(
                    service.apply(&id, &snapshot).unwrap().state,
                    JobState::RefreshRequired
                );
                assert_eq!(fs::read_to_string(&profile).unwrap(), original);
                fs::rename(&moved, &binary).unwrap();
            }
            let (id, snapshot) = plan(&binary);
            assert_eq!(
                service.apply(&id, &snapshot).unwrap().state,
                JobState::Completed
            );
            let installed = fs::read_to_string(&profile).unwrap();
            assert_eq!(hook_blocks(&installed).unwrap().len(), 1);
            let extra = "# unrelated edit after setup";
            fs::write(&profile, format!("{installed}{extra}")).unwrap();
            fs::rename(&binary, &moved).unwrap();
            assert_eq!(
                service
                    .undo(&id, &snapshot.refresh_runtime())
                    .unwrap()
                    .state,
                JobState::Undone
            );
            assert_eq!(
                fs::read_to_string(&profile).unwrap(),
                format!("{original}{extra}")
            );
        }

        #[test]
        fn red_296_manual_activation_arriving_after_review_prevents_a_second_source() {
            let (_state, binary, profile) = fixture();
            let (id, snapshot) = plan(&binary);
            let manual = format!(
                "# user-owned\r\nInvoke-Expression (& '{}' init --shell pwsh | Out-String)\r\n",
                binary.to_str().unwrap().replace('\'', "''")
            );
            fs::write(&profile, &manual).unwrap();
            let result = MutationService::current()
                .unwrap()
                .apply(&id, &snapshot)
                .unwrap();
            assert_eq!(fs::read_to_string(&profile).unwrap(), manual);
            assert_eq!(result.state, JobState::RefreshRequired);
        }

        #[test]
        fn red_296_mixed_managed_and_path_sources_are_not_reported_current() {
            let (_state, binary, profile) = fixture();
            let (id, snapshot) = plan(&binary);
            assert_eq!(
                MutationService::current()
                    .unwrap()
                    .apply(&id, &snapshot)
                    .unwrap()
                    .state,
                JobState::Completed
            );
            let installed = fs::read_to_string(&profile).unwrap();
            let mixed = format!("{installed}Invoke-Expression (& tirith init)\r\n");
            fs::write(&profile, &mixed).unwrap();
            for force in [false, true] {
                let result = capture(&binary, force).and_then(|prepared| {
                    super::super::super::shell_profile::apply_prepared_shell(prepared, false)
                });
                assert!(result.is_err(), "accepted a second, PATH-selected source");
                assert_eq!(fs::read_to_string(&profile).unwrap(), mixed);
            }
        }

        #[test]
        fn red_296_undo_restores_a_profile_without_a_final_newline() {
            let (_state, binary, profile) = fixture();
            let original = "\u{feff}$theme = '青'\r\n# no final newline";
            fs::write(&profile, original).unwrap();
            let (id, snapshot) = plan(&binary);
            let service = MutationService::current().unwrap();
            assert_eq!(
                service.apply(&id, &snapshot).unwrap().state,
                JobState::Completed
            );
            assert_eq!(
                service
                    .undo(&id, &snapshot.refresh_runtime())
                    .unwrap()
                    .state,
                JobState::Undone
            );
            assert_eq!(fs::read_to_string(&profile).unwrap(), original);
        }

        #[test]
        fn duplicate_managed_sources_require_repair_and_undo_restores_the_preimage() {
            let (_state, binary, profile) = fixture();
            let block = format!(
                "{BEGIN}\r\nInvoke-Expression (& 'C:\\Old\\tirith.exe' init --shell pwsh)\r\n{END}\r\n"
            );
            let before = format!("# first\r\n{block}$theme = '青'\r\n{block}# last\r\n");
            fs::write(&profile, &before).unwrap();
            assert!(capture(&binary, false).is_err());
            assert_eq!(fs::read_to_string(&profile).unwrap(), before);
            let prepared = capture(&binary, true).unwrap();
            let id = uuid::Uuid::new_v4().to_string();
            prepared.plan(&id).unwrap().unwrap();
            let service = MutationService::current().unwrap();
            assert_eq!(
                service.apply(&id, &prepared.snapshot).unwrap().state,
                JobState::Completed
            );
            let repaired = fs::read_to_string(&profile).unwrap();
            let blocks = hook_blocks(&repaired).unwrap();
            assert_eq!(blocks.len(), 1);
            assert_eq!(
                without_blocks(&repaired, &blocks),
                "# first\r\n$theme = '青'\r\n# last\r\n"
            );
            assert!(!capture(&binary, false).unwrap().changed);
            assert_eq!(
                service
                    .undo(&id, &prepared.snapshot.refresh_runtime())
                    .unwrap()
                    .state,
                JobState::Undone
            );
            assert_eq!(fs::read_to_string(&profile).unwrap(), before);
        }
    }

    #[cfg(unix)]
    #[test]
    fn repair_of_future_blocks_preserves_bytes_and_refuses_a_stale_whole_document() {
        crate::cli::test_harness::with_fake_env(true, |home, _| {
            let path = home.join(".zshrc");
            let original = "# personal\r\n# BEGIN tirith-hook v27\nold\n# END tirith-hook\n# final without newline";
            std::fs::write(&path, original).unwrap();
            assert!(PreparedShell::capture(
                ShellChange::Install {
                    shell: ShellKind::Zsh,
                    force: false
                },
                None
            )
            .is_err());
            let prepared = PreparedShell::capture(
                ShellChange::Install {
                    shell: ShellKind::Zsh,
                    force: true,
                },
                None,
            )
            .unwrap();
            let id = uuid::Uuid::new_v4().to_string();
            prepared.plan(&id).unwrap().unwrap();
            let changed = format!("{original}\n# intervening edit");
            std::fs::write(&path, &changed).unwrap();
            let status = MutationService::current()
                .unwrap()
                .apply(&id, &prepared.snapshot)
                .unwrap();
            assert_eq!(
                status.state,
                super::super::change_plan::JobState::RefreshRequired
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), changed);
        });
    }

    #[test]
    fn broad_dlp_preserves_protocol_fields_and_redacts_only_display_values() {
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[".+".into()]);
        let mut value = serde_json::json!({"kind":"shell_preview", "policy_identity":"opaque-uuid",
            "change":{"action":"install","shell":"bash","force":false},
            "shell":{"shell":"bash","operator_home":"/private/home","executable":"/private/bash",
                "version":"private process output", "identity_source":"requested-shell-family",
                "profiles":[{"path":"/private/home/.bashrc","scope":"/private/home","startup":"interactive-nonlogin"}]},
            "profiles":[{"target":"/private/home/.bashrc","action":"install","ownership":"managed","state":"absent"}],
            "verification_source":"startup-configuration-only"});
        redact_shell_projection(&mut value, &compiled);
        assert_eq!(value["kind"], "shell_preview");
        assert_eq!(value["change"]["action"], "install");
        assert_eq!(value["change"]["shell"], "bash");
        assert_eq!(value["profiles"][0]["action"], "install");
        assert_eq!(value["profiles"][0]["state"], "absent");
        assert_eq!(value["policy_identity"], "opaque-uuid");
        assert!(!value.to_string().contains("/private"));
        assert!(!value.to_string().contains("private process output"));
    }

    #[test]
    fn typed_input_rejects_arbitrary_paths_commands_and_unknown_shells() {
        assert!(serde_json::from_value::<ShellChange>(
            serde_json::json!({"action":"install","shell":"bash","path":"/tmp/profile"})
        )
        .is_err());
        assert!(serde_json::from_value::<ShellChange>(
            serde_json::json!({"action":"install","shell":"bash","command":"echo unsafe"})
        )
        .is_err());
        assert!(serde_json::from_value::<ShellChange>(
            serde_json::json!({"action":"remove","shell":"cmd"})
        )
        .is_err());
    }

    #[test]
    fn removal_preserves_all_unowned_bytes_and_future_marker_versions() {
        let input = "before\r\n# BEGIN tirith-hook v27\r\nold hook\r\n# END tirith-hook\r\nbetween\n# BEGIN tirith-hook v1\ncurrent hook\n# END tirith-hook\nafter without final newline";
        assert_eq!(
            without_blocks(input, &hook_blocks(input).unwrap()),
            "before\r\nbetween\nafter without final newline"
        );
    }

    #[cfg(unix)]
    #[test]
    fn precondition_rejects_new_higher_priority_bash_login_target() {
        crate::cli::test_harness::with_fake_env(true, |home, _| {
            std::fs::write(home.join(".profile"), "personal\n").unwrap();
            let target = shell_target::resolve_for_shell("bash").unwrap();
            let guard = ShellPrecondition::capture(&target).unwrap();
            let held = guard.retain().unwrap();
            held.revalidate().unwrap();
            std::fs::write(home.join(".bash_profile"), "new higher priority\n").unwrap();
            assert!(held.revalidate().is_err());
            assert!(guard.retain().is_err());
        });
    }

    #[test]
    fn retained_empty_hook_preserves_empty_input_compatibility() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("empty-hook");
        std::fs::write(&path, b"").unwrap();
        let held = HeldShellInput::capture(&path, false).unwrap();
        held.revalidate().unwrap();
        assert_eq!(
            held.expected.digest,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(
            BinaryIdentity::capture(&path).is_err(),
            "empty executable admission stays unchanged"
        );
    }

    #[test]
    fn retained_hook_rejects_identical_replacement_while_original_handle_is_live() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("hook");
        let replacement = root.path().join("replacement");
        std::fs::write(&path, b"same hook bytes").unwrap();
        let held = HeldShellInput::capture(&path, false).unwrap();
        std::fs::write(&replacement, b"same hook bytes").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert!(held.revalidate().is_err());
    }

    #[test]
    fn retained_hook_detects_or_excludes_in_place_changes() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("hook");
        std::fs::write(&path, b"before").unwrap();
        let held = HeldShellInput::capture(&path, false).unwrap();
        tirith_test_support::wait_for_new_file_time();
        let write = std::fs::write(&path, b"after!");
        #[cfg(windows)]
        {
            assert!(
                write.is_err(),
                "the retained Windows handle excludes writers"
            );
            held.revalidate().unwrap();
        }
        #[cfg(not(windows))]
        {
            write.unwrap();
            assert!(held.revalidate().is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn retained_invocation_alias_and_executable_permission_changes_refuse() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let first = root.path().join("first");
        let second = root.path().join("second");
        let alias = root.path().join("alias");
        for path in [&first, &second] {
            std::fs::write(path, b"#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        symlink(&first, &alias).unwrap();
        let held = HeldShellInput::capture(&alias, true).unwrap();
        std::fs::remove_file(&alias).unwrap();
        symlink(&second, &alias).unwrap();
        assert!(
            held.revalidate().is_err(),
            "identical bytes through another alias are not the reviewed selection"
        );
        let held = HeldShellInput::capture(&first, true).unwrap();
        std::fs::set_permissions(&first, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            held.revalidate().is_err(),
            "retention does not bypass executable trust"
        );
    }

    #[cfg(unix)]
    #[test]
    fn journal_resume_reacquires_and_hashes_inputs_after_old_handles_close() {
        crate::cli::test_harness::with_fake_env(true, |home, _| {
            let target = shell_target::resolve_for_shell("bash").unwrap();
            let path = home.join("resume-hook");
            std::fs::write(&path, b"before").unwrap();
            let mut held = RetainedShellInputs::capture(&target).unwrap();
            held.capture_input(&path, false).unwrap();
            let saved = serde_json::to_string(&held.expected).unwrap();
            drop(held);
            let expected: ShellPrecondition = serde_json::from_str(&saved).unwrap();
            std::fs::write(&path, b"after!").unwrap();
            assert!(
                expected.retain().is_err(),
                "durable metadata cannot reuse a closed-handle digest"
            );
            std::fs::write(&path, b"before").unwrap();
            expected.retain().unwrap().revalidate().unwrap();
        });
    }

    #[cfg(unix)]
    #[test]
    fn retained_shell_lease_is_bound_to_the_exact_immutable_precondition() {
        crate::cli::test_harness::with_fake_env(true, |home, _| {
            let target = shell_target::resolve_for_shell("bash").unwrap();
            let path = home.join("bound-hook");
            std::fs::write(&path, b"original").unwrap();
            let mut held = RetainedShellInputs::capture(&target).unwrap();
            held.capture_input(&path, false).unwrap();
            held.revalidate_for(&held.expected).unwrap();
            let mut other = held.expected.clone();
            other.profiles[0].startup.push_str("-changed");
            assert!(held.revalidate_for(&other).is_err());
            let mut other = held.expected.clone();
            other.inputs[0].digest = "0".repeat(64);
            assert!(held.revalidate_for(&other).is_err());
            let mut other = held.expected.clone();
            other.inputs[0].executable = true;
            assert!(held.revalidate_for(&other).is_err());
        });
    }

    #[cfg(unix)]
    #[test]
    fn resumed_shell_apply_refuses_changed_input_but_undo_keeps_owned_compensation() {
        use super::super::change_plan::JobState;
        use std::os::unix::fs::PermissionsExt;
        for apply_before_change in [false, true] {
            crate::cli::test_harness::with_fake_env(true, |home, _| {
                let binary = home.join("retained-shell-executable");
                std::fs::write(&binary, "#!/bin/sh\nexit 0\n").unwrap();
                std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
                let prepared = PreparedShell::capture_with_binary(
                    ShellChange::Install {
                        shell: ShellKind::Bash,
                        force: false,
                    },
                    None,
                    binary.to_str(),
                )
                .unwrap();
                let id = uuid::Uuid::new_v4().to_string();
                prepared.plan(&id).unwrap().unwrap();
                let policy = prepared.snapshot.clone();
                if apply_before_change {
                    assert_eq!(
                        MutationService::current()
                            .unwrap()
                            .apply(&id, &policy)
                            .unwrap()
                            .state,
                        JobState::Completed
                    );
                }
                drop(prepared);
                // A later caller owns no earlier native input handle.
                std::fs::write(&binary, "#!/bin/sh\nexit 1\n").unwrap();
                let service = MutationService::current().unwrap();
                if apply_before_change {
                    assert_eq!(
                        service.undo(&id, &policy.refresh_runtime()).unwrap().state,
                        JobState::Undone
                    );
                    assert!(!std::fs::read_to_string(home.join(".bashrc"))
                        .unwrap()
                        .contains(BEGIN));
                } else {
                    assert_eq!(
                        service.apply(&id, &policy).unwrap().state,
                        JobState::RefreshRequired
                    );
                    assert!(!home.join(".bashrc").exists());
                    assert!(!home.join(".bash_profile").exists());
                }
            });
        }
    }
}
