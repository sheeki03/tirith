//! Shared profile preparation for CLI and local browser controls. Only the
//! versioned preset name is accepted; paths and owned-field edits are derived here.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tirith_core::policy_snapshot::{EffectivePolicySnapshot, ResolutionMode};
use tirith_core::protection_profiles::{self, ProfileChange, ProfilePreview, ProtectionProfile};

use super::managed_policy::ProfileScope;
use super::setup::change_plan::{
    Edit, MutationService, OperationKind, OperationStatus, PlanRequest, RequestedChange,
};

pub(crate) type PreparedProfileParts = (Vec<RequestedChange>, BTreeMap<PathBuf, Option<String>>);

#[derive(Serialize)]
struct ProfileIntent {
    profile: String,
    scope: &'static str,
    cwd: Option<String>,
}

pub(crate) struct PreparedProfile {
    pub snapshot: EffectivePolicySnapshot,
    pub preview: ProfilePreview,
    pub compiled: tirith_core::redact::CompiledCustomPatterns,
    path: PathBuf,
    config: PathBuf,
    original: serde_yaml::Value,
    original_text: Option<String>,
    intent: ProfileIntent,
    scope: ProfileScope,
}

fn intent(name: &str, cwd: Option<&str>) -> ProfileIntent {
    ProfileIntent {
        profile: name.into(),
        scope: "user",
        cwd: cwd.map(str::to_owned).or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|path| path.display().to_string())
        }),
    }
}

impl PreparedProfile {
    pub fn capture(name: &str, cwd: Option<&str>) -> Result<Self, String> {
        Self::capture_scoped(name, cwd, ProfileScope::User)
    }

    /// Capture a profile change and preflight its in-place edit, so every
    /// preview (CLI `--dry-run`, dashboard, recommended setup, rollout) refuses
    /// exactly what the real plan would refuse on the same unchanged file.
    pub(crate) fn capture_scoped(
        name: &str,
        cwd: Option<&str>,
        scope: ProfileScope,
    ) -> Result<Self, String> {
        let prepared = Self::capture_unchecked(name, cwd, scope)?;
        prepared.preflight(&prepared.owned_fields()?)?;
        Ok(prepared)
    }

    /// Run the plan's in-place edit of `fields` against the captured preimage.
    fn preflight(
        &self,
        fields: &BTreeMap<String, Option<serde_json::Value>>,
    ) -> Result<(), String> {
        super::setup::change_plan::preflight_yaml_fields(self.original_text.as_deref(), fields)
            .map_err(|error| {
                tirith_core::redact::redact_sanitize_redact_with_compiled(&error, &self.compiled)
            })
    }

    fn capture_unchecked(
        name: &str,
        cwd: Option<&str>,
        scope: ProfileScope,
    ) -> Result<Self, String> {
        if cwd.is_some_and(|value| !Path::new(value).is_absolute()) {
            return Err("profile project scope must be absolute".into());
        }
        let change = if name == "reset" {
            ProfileChange::Reset
        } else {
            ProfileChange::Apply(
                ProtectionProfile::parse(name)
                    .ok_or("profile must be comfortable, balanced, strict, or reset")?,
            )
        };
        let operator = super::shell_target::resolve_for_shell("unknown")?;
        super::shell_target::require_personal_writer(&operator)?;
        let mut intent = intent(name, cwd);
        intent.scope = scope.as_str();
        let snapshot =
            EffectivePolicySnapshot::resolve(intent.cwd.as_deref(), ResolutionMode::Runtime);
        let (config, path) = match scope {
            ProfileScope::User => {
                let config = tirith_core::policy::config_dir()
                    .ok_or("cannot locate the operator policy directory")?;
                let path = personal_policy_path(&config)?;
                (config, path)
            }
            ProfileScope::Org => super::managed_policy::selected_target(&snapshot)?,
        };
        let original_text = match tirith_core::util::read_text_no_follow_capped(&path, 1024 * 1024)
        {
            Ok(bytes) => Some(
                String::from_utf8(bytes).map_err(|_| "existing selected policy is not UTF-8")?,
            ),
            Err(tirith_core::util::OpenRegularError::NotFound) => None,
            Err(_) => {
                return Err("selected policy is unreadable, non-regular, or exceeds 1 MiB".into())
            }
        };
        let original = original_text
            .as_deref()
            .map(serde_yaml::from_str::<serde_yaml::Value>)
            .transpose()
            .map_err(|_| {
                "existing selected policy is invalid YAML; repair it before applying a profile"
            })?
            .unwrap_or_else(|| serde_yaml::Value::Mapping(Default::default()));
        let mut patterns = tirith_core::policy::captured_policy_dlp_patterns_or(
            &snapshot.policy.dlp_custom_patterns,
        );
        if let Some(values) = original
            .get("dlp_custom_patterns")
            .and_then(serde_yaml::Value::as_sequence)
        {
            patterns.extend(
                values
                    .iter()
                    .filter_map(serde_yaml::Value::as_str)
                    .map(str::to_owned),
            );
        }
        tirith_core::policy::freeze_captured_policy_dlp_patterns(&patterns);
        let preview = protection_profiles::prepare_change(&original, change)
            .map_err(|error| tirith_core::redact::redact_sanitize_redact(&error, &patterns))?;
        patterns.extend(
            preview
                .policy()
                .map_err(|error| tirith_core::redact::redact_sanitize_redact(&error, &patterns))?
                .dlp_custom_patterns,
        );
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&patterns);
        Ok(Self {
            snapshot,
            preview,
            compiled,
            path,
            config,
            original,
            original_text,
            intent,
            scope,
        })
    }

    pub fn projection(&self) -> serde_json::Value {
        let controls = super::policy::PersonalControlDisplay::new(&self.snapshot, &self.compiled);
        let changes: Vec<_> = self
            .preview
            .changes
            .iter()
            .map(|change| {
                let display = |document: &serde_yaml::Value| {
                    let value = change
                        .field
                        .split('.')
                        .try_fold(document, |value, field| value.get(field));
                    let mut value = value
                        .and_then(|value| serde_json::to_value(value).ok())
                        .unwrap_or(serde_json::Value::Null);
                    tirith_core::redact::redact_json_strings(&mut value, &self.compiled);
                    value
                };
                serde_json::json!({"field": change.field, "operation": change.operation,
                "before": display(&self.original), "after": display(self.preview.document()),
                "control":controls.field(&change.field)})
            })
            .collect();
        let definition = self.preview.selection.as_ref().and_then(|selection| {
            protection_profiles::definition(selection.name, selection.version).ok()
        });
        serde_json::json!({"schema_version": 1, "kind": "profile_preview", "applied": false,
            "target": tirith_core::redact::redact_with_compiled(&self.path.display().to_string(), &self.compiled),
            "previous": self.preview.previous, "selection": self.preview.selection,
            "changes": self.preview.changes, "custom_overrides": self.preview.custom_overrides,
            "field_changes": changes, "definition": definition,
            "policy_identity": self.snapshot.identity, "effective_settings_may_be_constrained": true})
    }

    pub fn plan(&self, id: &str) -> Result<Option<OperationStatus>, String> {
        self.plan_bound(id, &self.intent, None)
    }

    pub(crate) fn plan_with_rollout_review(
        &self,
        id: &str,
        intent: &impl Serialize,
        review: tirith_core::policy_rollout::ImpactReport,
    ) -> Result<OperationStatus, String> {
        self.plan_bound(id, intent, Some(review))?
            .ok_or_else(|| "rollout preparation did not produce a durable outcome".into())
    }

    fn plan_bound(
        &self,
        id: &str,
        intent: &impl Serialize,
        review: Option<tirith_core::policy_rollout::ImpactReport>,
    ) -> Result<Option<OperationStatus>, String> {
        let service = MutationService::current()?;
        if let Some(status) = service.status_for_intent(id, self.scope.operation_kind(), intent)? {
            return Ok(Some(status));
        }
        let (changes, expected) = self.setup_parts()?;
        let kind = self.scope.operation_kind();
        if changes.is_empty() {
            let request = PlanRequest::no_op(kind).intent(intent)?.review(review);
            return service.submit(id, &self.snapshot, request).map(Some);
        }
        let request = PlanRequest::change(kind, changes)
            .preimages(expected)
            .intent(intent)?
            .review(review);
        service
            .submit(id, &self.snapshot, request)
            .map(Some)
            .map_err(|error| {
                tirith_core::redact::redact_sanitize_redact_with_compiled(&error, &self.compiled)
            })
    }

    /// Reuse the exact prepared field materialization in a combined setup
    /// operation. The caller must bind this snapshot and these full preimages in
    /// the shared mutation journal; this method does not publish any state.
    pub(crate) fn setup_parts(&self) -> Result<PreparedProfileParts, String> {
        self.snapshot
            .revalidate_inputs()
            .map_err(|_| "policy changed while preparing profile; refresh the preview")?;
        let fields = self.owned_fields()?;
        if fields.is_empty() {
            return Ok((Vec::new(), BTreeMap::new()));
        }
        let expected = BTreeMap::from([(self.path.clone(), self.original_text.clone())]);
        let changes = vec![RequestedChange {
            target: self.path.clone(),
            scope_root: self.config.clone(),
            edit: Edit::YamlFields(fields),
            activation: true,
            description: format!(
                "Apply {} profile: {}",
                match self.scope {
                    ProfileScope::User => "personal",
                    ProfileScope::Org => "organization",
                },
                self.intent.profile
            ),
        }];
        Ok((changes, expected))
    }

    /// The owned fields this profile change rewrites, with their new values.
    fn owned_fields(&self) -> Result<BTreeMap<String, Option<serde_json::Value>>, String> {
        let before =
            serde_json::to_value(&self.original).map_err(|_| "cannot project existing policy")?;
        let after = serde_json::to_value(self.preview.document())
            .map_err(|_| "cannot project requested policy")?;
        let mut fields = BTreeMap::new();
        for field in self
            .preview
            .changes
            .iter()
            .map(|change| change.field.as_str())
            .chain(std::iter::once("protection_profile"))
        {
            let pointer = format!(
                "/{}",
                field
                    .split('.')
                    .map(|part| part.replace('~', "~0").replace('/', "~1"))
                    .collect::<Vec<_>>()
                    .join("/")
            );
            if before.pointer(&pointer) != after.pointer(&pointer) {
                fields.insert(pointer.clone(), after.pointer(&pointer).cloned());
            }
        }
        Ok(fields)
    }

    /// Apply only the preset-owned changes to the captured effective policy.
    /// Ambiguous managed/repository/incident composition is explicitly marked
    /// unavailable instead of replacing runtime restrictions with a local file.
    pub(crate) fn rollout_candidate(
        &self,
    ) -> Result<
        (
            tirith_core::policy::Policy,
            tirith_core::policy_rollout::CandidateCoverage,
        ),
        String,
    > {
        use tirith_core::policy_rollout::CandidateCoverage;
        let personal = self.preview.policy()?;
        let mut candidate = self.snapshot.policy.clone();
        let mut coverage = CandidateCoverage::EffectivePolicy;
        let target_effective = self
            .snapshot
            .operator_targets
            .iter()
            .find(|target| target.scope == self.scope.as_str())
            .is_some_and(|target| target.effective)
            && self.snapshot.remote.availability == "not_configured";
        for change in &self.preview.changes {
            let constrained = !target_effective
                || self
                    .snapshot
                    .field_provenance
                    .get(&change.field)
                    .is_some_and(|provenance| {
                        provenance.contributions.iter().any(|contribution| {
                            contribution.source.kind != "default"
                                && contribution.source.kind != self.scope.as_str()
                        })
                    });
            if constrained {
                coverage = CandidateCoverage::ManagedConstraintsUnresolved;
                continue;
            }
            match change.field.as_str() {
                "fail_mode" => candidate.fail_mode = personal.fail_mode,
                "allow_bypass_env" => candidate.allow_bypass_env = personal.allow_bypass_env,
                "allow_bypass_env_noninteractive" => {
                    candidate.allow_bypass_env_noninteractive =
                        personal.allow_bypass_env_noninteractive
                }
                "paranoia" => candidate.paranoia = personal.paranoia,
                "strict_warn" => candidate.strict_warn = personal.strict_warn,
                "scan.require_complete" => {
                    candidate.scan.require_complete = personal.scan.require_complete
                }
                "approval_rules" => candidate.approval_rules = personal.approval_rules.clone(),
                field if field.starts_with("severity_overrides.") => {
                    let key = field.trim_start_matches("severity_overrides.");
                    if let Some(value) = personal.severity_overrides.get(key) {
                        candidate.severity_overrides.insert(key.into(), *value);
                    } else {
                        candidate.severity_overrides.remove(key);
                    }
                }
                field if field.starts_with("action_overrides.") => {
                    let key = field.trim_start_matches("action_overrides.");
                    if let Some(value) = personal.action_overrides.get(key) {
                        candidate.action_overrides.insert(key.into(), value.clone());
                    } else {
                        candidate.action_overrides.remove(key);
                    }
                }
                _ => return Err("profile impact requires a newly supported setting model".into()),
            }
        }
        // Selection is descriptive; all runtime settings above retain their
        // captured overlay constraints. FrozenEvaluation ignores this metadata.
        candidate.protection_profile = self.preview.selection.clone();
        Ok((candidate, coverage))
    }
}

/// Follow the resolver's named-file precedence, retaining unreadable and
/// dangling entries for explicit refusal rather than creating a shadow policy.
fn personal_policy_path(config: &Path) -> Result<PathBuf, String> {
    for name in ["policy.yaml", "policy.yml"] {
        let path = config.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("cannot inspect existing personal policy".into()),
        }
    }
    Ok(config.join("policy.yaml"))
}

/// Store a plan without applying it. A lost-response retry finds the original
/// immutable intent before reading a new policy or regenerating derived values.
pub(crate) fn prepare(
    id: &str,
    name: &str,
    cwd: Option<&str>,
) -> Result<serde_json::Value, String> {
    uuid::Uuid::parse_str(id).map_err(|_| "operation ID must be a UUID")?;
    if name != "reset" && ProtectionProfile::parse(name).is_none() {
        return Err("unknown protection profile".into());
    }
    let service = MutationService::current()?;
    if let Some(status) =
        service.status_for_intent(id, OperationKind::SetProfile, &intent(name, cwd))?
    {
        let policy = EffectivePolicySnapshot::resolve(cwd, ResolutionMode::Runtime);
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(
            &tirith_core::policy::captured_policy_dlp_patterns_or(
                &policy.policy.dlp_custom_patterns,
            ),
        );
        return Ok(
            serde_json::json!({"schema_version": 1, "kind": "profile_plan", "applied": false, "reused": true,
            "operation": super::profile::status_projection(&status, &compiled)?}),
        );
    }
    let prepared = PreparedProfile::capture(name, cwd)?;
    let status = prepared.plan(id)?;
    Ok(
        serde_json::json!({"schema_version": 1, "kind": "profile_plan", "applied": false, "reused": false,
        "unchanged": status.as_ref().is_none_or(|status| status.no_op), "preview": prepared.projection(),
        "operation": status.as_ref().map(|status| super::profile::status_projection(status, &prepared.compiled)).transpose()?}),
    )
}

/// Each setting is a typed, personal-policy operation. Browser input cannot
/// choose a file, field pointer, shell command, or organization destination.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "setting", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum PersonalSettingChange {
    StrictWarn {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    AllowBypassEnv {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    AllowBypassEnvNoninteractive {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    ScanRequireComplete {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    EnvGuardEnabled {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    ContextGuardEnabled {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    ExecGuardEnabled {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    HooksGuardEnabled {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    BlockSkillInstalls {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    AuditFlushToDisk {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    IacRequirePlanBeforeApply {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    OsvEnabled {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    DepsDevEnabled {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    AutoUpdateHours {
        // Signed, so that a negative number gets the message about the range.
        #[serde(deserialize_with = "required_nullable")]
        value: Option<i64>,
    },
    BaselineEnabled {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    McpRedactInjection {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<bool>,
    },
    FailMode {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<tirith_core::policy::FailMode>,
    },
    Paranoia {
        #[serde(deserialize_with = "required_nullable")]
        value: Option<u8>,
    },
    RuleSeverity {
        rule: tirith_core::verdict::RuleId,
        #[serde(deserialize_with = "required_nullable")]
        value: Option<tirith_core::verdict::Severity>,
    },
}

/// 0 turns the refresh off; 720 hours are 30 days.
const AUTO_UPDATE_HOURS: std::ops::RangeInclusive<i64> = 0..=720;
const AUTO_UPDATE_HOURS_ERROR: &str =
    "auto_update_hours must be a whole number from 0 to 720 (0 turns the automatic refresh off)";

fn required_nullable<'de, T: serde::de::DeserializeOwned, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    serde_json::from_value(value).map_err(serde::de::Error::custom)
}

impl PersonalSettingChange {
    fn field_value(&self) -> Result<(String, Option<serde_json::Value>), String> {
        use PersonalSettingChange::*;
        let (field, value) = match self {
            StrictWarn { value } => ("strict_warn", serde_json::to_value(value)),
            AllowBypassEnv { value } => ("allow_bypass_env", serde_json::to_value(value)),
            AllowBypassEnvNoninteractive { value } => (
                "allow_bypass_env_noninteractive",
                serde_json::to_value(value),
            ),
            ScanRequireComplete { value } => ("scan.require_complete", serde_json::to_value(value)),
            EnvGuardEnabled { value } => ("env_guard_enabled", serde_json::to_value(value)),
            ContextGuardEnabled { value } => ("context_guard_enabled", serde_json::to_value(value)),
            ExecGuardEnabled { value } => ("exec_guard_enabled", serde_json::to_value(value)),
            HooksGuardEnabled { value } => ("hooks_guard_enabled", serde_json::to_value(value)),
            BlockSkillInstalls { value } => ("block_skill_installs", serde_json::to_value(value)),
            AuditFlushToDisk { value } => ("audit_flush_to_disk", serde_json::to_value(value)),
            IacRequirePlanBeforeApply { value } => {
                ("iac_require_plan_before_apply", serde_json::to_value(value))
            }
            OsvEnabled { value } => ("threat_intel.osv_enabled", serde_json::to_value(value)),
            DepsDevEnabled { value } => {
                ("threat_intel.deps_dev_enabled", serde_json::to_value(value))
            }
            AutoUpdateHours { value } => {
                if value.is_some_and(|value| !AUTO_UPDATE_HOURS.contains(&value)) {
                    return Err(AUTO_UPDATE_HOURS_ERROR.into());
                }
                (
                    "threat_intel.auto_update_hours",
                    serde_json::to_value(value),
                )
            }
            BaselineEnabled { value } => ("baseline_enabled", serde_json::to_value(value)),
            McpRedactInjection { value } => ("mcp_redact_injection", serde_json::to_value(value)),
            FailMode { value } => ("fail_mode", serde_json::to_value(value)),
            Paranoia { value } => {
                if value.is_some_and(|value| !(1..=4).contains(&value)) {
                    return Err("paranoia must be between 1 and 4".into());
                }
                ("paranoia", serde_json::to_value(value))
            }
            RuleSeverity { rule, value } => {
                let rule = serde_json::to_value(rule).map_err(|_| "cannot encode rule ID")?;
                let value = serde_json::to_value(value).map_err(|_| "cannot encode severity")?;
                return Ok((
                    format!(
                        "severity_overrides.{}",
                        rule.as_str().ok_or("invalid canonical rule ID")?
                    ),
                    (!value.is_null()).then_some(value),
                ));
            }
        };
        let value = value.map_err(|_| "cannot encode setting")?;
        Ok((field.into(), (!value.is_null()).then_some(value)))
    }
}

#[derive(Serialize)]
struct SettingIntent {
    scope: &'static str,
    cwd: Option<String>,
    change: PersonalSettingChange,
}

struct PreparedSetting {
    base: PreparedProfile,
    intent: SettingIntent,
    fields: BTreeMap<String, Option<serde_json::Value>>,
    field: String,
    before: serde_json::Value,
    after: serde_json::Value,
}

fn pointer(field: &str) -> String {
    format!(
        "/{}",
        field
            .split('.')
            .map(|part| part.replace('~', "~0").replace('/', "~1"))
            .collect::<Vec<_>>()
            .join("/")
    )
}

fn edit_field(
    document: &mut serde_json::Value,
    field: &str,
    value: Option<serde_json::Value>,
) -> Result<(), String> {
    let parts: Vec<_> = field.split('.').collect();
    let mut current = document;
    for part in &parts[..parts.len() - 1] {
        if value.is_none() && current.get(*part).is_none() {
            return Ok(());
        }
        let map = current
            .as_object_mut()
            .ok_or("setting parent must be a mapping")?;
        current = map.entry(*part).or_insert_with(|| serde_json::json!({}));
    }
    let map = current
        .as_object_mut()
        .ok_or("setting parent must be a mapping")?;
    let key = parts.last().expect("setting has a field");
    if let Some(value) = value {
        map.insert((*key).into(), value);
    } else {
        map.remove(*key);
    }
    Ok(())
}

impl PreparedSetting {
    fn capture(change: PersonalSettingChange, cwd: Option<&str>) -> Result<Self, String> {
        let (field, value) = change.field_value()?;
        // Capture the same operator, named-file precedence, private preimage,
        // effective policy, and DLP union used by profile preparation.
        // The reset profile's own fields are not edited here, so only this
        // setting's fields are preflighted below.
        let base = PreparedProfile::capture_unchecked("reset", cwd, ProfileScope::User)?;
        let mut before_document =
            serde_json::to_value(&base.original).map_err(|_| "cannot inspect personal policy")?;
        if before_document.is_null() {
            before_document = serde_json::json!({});
        }
        let mut document = before_document.clone();
        edit_field(&mut document, &field, value.clone())?;
        // An explicit override belongs to the user even if it equals the
        // preset today. Later profile reset must not remove that preference.
        if let Some(owned) = document
            .pointer_mut("/protection_profile/owned_fields")
            .and_then(serde_json::Value::as_array_mut)
        {
            owned.retain(|owned| owned.as_str() != Some(field.as_str()));
        }
        let yaml =
            serde_yaml::to_string(&document).map_err(|_| "cannot validate personal settings")?;
        let issues = tirith_core::policy_validate::validate(&yaml);
        if let Some(issue) = issues
            .iter()
            .find(|issue| issue.level == tirith_core::policy_validate::IssueLevel::Error)
        {
            return Err(tirith_core::redact::redact_sanitize_redact_with_compiled(
                &issue.message,
                &base.compiled,
            ));
        }
        let ptr = pointer(&field);
        let before = before_document.pointer(&ptr).cloned().unwrap_or_default();
        let after = document.pointer(&ptr).cloned().unwrap_or_default();
        let mut fields = BTreeMap::new();
        if before != after {
            fields.insert(ptr, value);
        }
        if before_document.get("protection_profile") != document.get("protection_profile") {
            fields.insert(
                "/protection_profile".into(),
                document.get("protection_profile").cloned(),
            );
        }
        // Preview and plan refuse the same in-place edits of this file.
        base.preflight(&fields)?;
        let intent = SettingIntent {
            scope: "user",
            cwd: base.intent.cwd.clone(),
            change,
        };
        Ok(Self {
            base,
            intent,
            fields,
            field,
            before,
            after,
        })
    }

    fn projection(&self) -> serde_json::Value {
        let mut before = self.before.clone();
        // Existing policy values can be malformed/custom; proposed values are
        // typed booleans, bounded numbers, or canonical enum values.
        tirith_core::redact::redact_json_strings(&mut before, &self.base.compiled);
        let effective = serde_json::to_value(&self.base.snapshot.policy).unwrap_or_default();
        let mut effective = effective
            .pointer(&pointer(&self.field))
            .cloned()
            .unwrap_or_default();
        tirith_core::redact::redact_json_strings(&mut effective, &self.base.compiled);
        serde_json::json!({"schema_version":1,"kind":"personal_setting_preview", "applied":false,
            "scope":"user", "field":self.field, "before":before, "after":self.after,
            "control":super::policy::PersonalControlDisplay::new(&self.base.snapshot,&self.base.compiled).field(&self.field),
            "effective_before":effective,"effective_after":"requires_apply_and_fresh_readback",
            "target":tirith_core::redact::redact_sanitize_redact_with_compiled(&self.base.path.display().to_string(),&self.base.compiled),
            "policy_identity":self.base.snapshot.identity, "profile_owns_this_setting_after":false,
            "constraints":"Organization, remote, project, and incident restrictions still apply; saved personal settings may be overridden."})
    }

    fn plan(&self, id: &str) -> Result<Option<OperationStatus>, String> {
        if self.fields.is_empty() {
            let request =
                PlanRequest::no_op(OperationKind::SetPersonalSetting).intent(&self.intent)?;
            return MutationService::current()?
                .submit(id, &self.base.snapshot, request)
                .map(Some);
        }
        self.base
            .snapshot
            .revalidate_inputs()
            .map_err(|_| "policy changed; refresh the personal settings plan")?;
        let request = PlanRequest::change(
            OperationKind::SetPersonalSetting,
            vec![RequestedChange {
                target: self.base.path.clone(),
                scope_root: self.base.config.clone(),
                edit: Edit::YamlFields(self.fields.clone()),
                activation: true,
                description: format!("Change personal setting: {}", self.field),
            }],
        )
        .preimages(BTreeMap::from([(
            self.base.path.clone(),
            self.base.original_text.clone(),
        )]))
        .intent(&self.intent)?;
        MutationService::current()?
            .submit(id, &self.base.snapshot, request)
            .map(Some)
    }
}

pub(crate) fn prepare_setting(
    id: &str,
    change: PersonalSettingChange,
    cwd: Option<&str>,
) -> Result<serde_json::Value, String> {
    uuid::Uuid::parse_str(id).map_err(|_| "operation ID must be a UUID")?;
    change.field_value()?;
    let expected = SettingIntent {
        scope: "user",
        cwd: intent("reset", cwd).cwd,
        change: change.clone(),
    };
    if let Some(status) = MutationService::current()?.status_for_intent(
        id,
        OperationKind::SetPersonalSetting,
        &expected,
    )? {
        let snapshot =
            EffectivePolicySnapshot::resolve(expected.cwd.as_deref(), ResolutionMode::Runtime);
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(
            &tirith_core::policy::captured_policy_dlp_patterns_or(
                &snapshot.policy.dlp_custom_patterns,
            ),
        );
        return Ok(
            serde_json::json!({"schema_version":1,"kind":"personal_setting_plan","applied":false,"reused":true,"operation":super::profile::status_projection(&status,&compiled)?}),
        );
    }
    let prepared = PreparedSetting::capture(change, cwd)?;
    let status = prepared.plan(id)?;
    Ok(
        serde_json::json!({"schema_version":1,"kind":"personal_setting_plan","applied":false,"unchanged":status.as_ref().is_none_or(|status| status.no_op),"preview":prepared.projection(),
        "operation":status.as_ref().map(|status|super::profile::status_projection(status,&prepared.base.compiled)).transpose()?}),
    )
}

pub(crate) fn preview_setting(
    change: PersonalSettingChange,
    cwd: Option<&str>,
) -> Result<serde_json::Value, String> {
    Ok(PreparedSetting::capture(change, cwd)?.projection())
}

pub(crate) fn setting_cli(
    name: &str,
    value: &str,
    rule: Option<&str>,
    dry_run: bool,
    json: bool,
) -> i32 {
    super::profile::run_operation_cli(
        "tirith policy setting",
        "tirith policy setting: failed to write result",
        json,
        || {
            let value = match value {
                "reset" => serde_json::Value::Null,
                "true" => true.into(),
                "false" => false.into(),
                value => value
                    .parse::<i64>()
                    .map(serde_json::Value::from)
                    .unwrap_or_else(|_| value.into()),
            };
            let mut request = serde_json::json!({"setting":name,"value":value});
            if let Some(rule) = rule {
                request["rule"] = rule.into();
            }
            let change: PersonalSettingChange =
                serde_json::from_value(request).map_err(|_| match name {
                    "auto_update_hours" if rule.is_none() => AUTO_UPDATE_HOURS_ERROR,
                    _ => "unknown setting or invalid typed value",
                })?;
            let prepared = PreparedSetting::capture(change, None)?;
            let output = if dry_run {
                prepared.projection()
            } else {
                let id = uuid::Uuid::new_v4().to_string();
                match prepared.plan(&id)? {
                    None => {
                        serde_json::json!({"kind":"personal_setting_change","state":"unchanged"})
                    }
                    Some(_) => {
                        let status =
                            MutationService::current()?.apply(&id, &prepared.base.snapshot)?;
                        super::profile::status_projection(&status, &prepared.base.compiled)?
                    }
                }
            };
            for message in tirith_core::policy::drain_captured_policy_diagnostics_for_output(
                &prepared.base.compiled,
            ) {
                eprintln!("{message}");
            }
            Ok(output)
        },
        |output| setting_human_text(name, dry_run, output),
    )
}

/// Human text for `tirith policy setting` without `--json`.
fn setting_human_text(name: &str, dry_run: bool, output: &serde_json::Value) -> String {
    use super::profile::human_value;
    let name = tirith_core::output::sanitize_human_field(name, &[]);
    if dry_run {
        let field = output["field"]
            .as_str()
            .map(|field| tirith_core::output::sanitize_human_field(field, &[]));
        return format!(
            "Setting preview (not applied): {}: {} -> {}\n  Effective now: {}\n  {}\n",
            field.as_deref().unwrap_or(&name),
            human_value(&output["before"]),
            human_value(&output["after"]),
            human_value(&output["effective_before"]),
            human_value(&output["constraints"]),
        );
    }
    if output["kind"] == "personal_setting_change" && output["state"] == "unchanged" {
        return format!("Setting {name} already has the requested value; nothing changed.\n");
    }
    super::profile::operation_human_text(output)
}

#[cfg(test)]
mod settings_input_tests {
    use super::*;
    #[test]
    fn personal_settings_require_an_explicit_value_or_null_and_deny_paths() {
        assert!(serde_json::from_value::<PersonalSettingChange>(
            serde_json::json!({"setting":"strict_warn"})
        )
        .is_err());
        assert!(serde_json::from_value::<PersonalSettingChange>(
            serde_json::json!({"setting":"strict_warn","value":null})
        )
        .is_ok());
        assert!(serde_json::from_value::<PersonalSettingChange>(
            serde_json::json!({"setting":"strict_warn","value":true,"path":"/tmp/fixture"})
        )
        .is_err());
        assert!(serde_json::from_value::<PersonalSettingChange>(
            serde_json::json!({"setting":"strict_warn","value":"false"})
        )
        .is_err());
        assert!(serde_json::from_value::<PersonalSettingChange>(
            serde_json::json!({"setting":"rule_severity","value":"HIGH","rule":"not_a_rule"})
        )
        .is_err());
    }

    fn field_value(
        setting: &str,
        value: serde_json::Value,
    ) -> Result<(String, Option<serde_json::Value>), String> {
        serde_json::from_value::<PersonalSettingChange>(
            serde_json::json!({"setting":setting,"value":value}),
        )
        .map_err(|error| error.to_string())?
        .field_value()
    }

    #[test]
    fn package_lookup_and_plan_switches_name_their_policy_field() {
        for (setting, field) in [
            ("osv_enabled", "threat_intel.osv_enabled"),
            ("deps_dev_enabled", "threat_intel.deps_dev_enabled"),
            (
                "iac_require_plan_before_apply",
                "iac_require_plan_before_apply",
            ),
        ] {
            let off = serde_json::json!(false);
            assert_eq!(
                field_value(setting, off.clone()).unwrap(),
                (field.to_string(), Some(off))
            );
            assert_eq!(
                field_value(setting, serde_json::Value::Null).unwrap(),
                (field.to_string(), None)
            );
            for wrong in [serde_json::json!("false"), serde_json::json!(0)] {
                assert!(field_value(setting, wrong).is_err(), "{setting}");
            }
        }
    }

    #[test]
    fn refresh_interval_accepts_only_whole_hours_from_0_to_720() {
        let hours = |value: serde_json::Value| field_value("auto_update_hours", value);
        for value in [0_i64, 1, 24, 255, 256, 720] {
            let value = serde_json::json!(value);
            assert_eq!(
                hours(value.clone()).unwrap(),
                ("threat_intel.auto_update_hours".to_string(), Some(value))
            );
        }
        assert!(hours(serde_json::Value::Null).unwrap().1.is_none());
        for value in [-1_i64, 721, 100_000] {
            let error = hours(serde_json::json!(value)).unwrap_err();
            assert_eq!(error, AUTO_UPDATE_HOURS_ERROR);
        }
        for value in [
            serde_json::json!(1.5),
            serde_json::json!("24"),
            serde_json::json!(true),
        ] {
            assert!(hours(value).is_err());
        }
    }

    /// The names that `tirith policy setting` accepts, read from the CLI itself.
    fn accepted_setting_names() -> Vec<String> {
        use clap::CommandFactory as _;
        // The debug command tree does not fit on a default test thread stack.
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let command = crate::Cli::command();
                let setting = command
                    .find_subcommand("policy")
                    .and_then(|policy| policy.find_subcommand("setting"))
                    .expect("tirith policy setting");
                let name = setting
                    .get_arguments()
                    .find(|argument| argument.get_id() == "name")
                    .expect("the setting name");
                name.get_possible_values()
                    .iter()
                    .map(|value| value.get_name().to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap()
            .join()
            .unwrap()
    }

    /// Every accepted name is a typed setting, and its field is in the list of
    /// controls that the dashboard and `tirith policy effective` read.
    #[test]
    fn every_accepted_setting_is_typed_and_has_a_control() {
        let mut fields = Vec::new();
        for name in accepted_setting_names() {
            if name == "rule_severity" {
                continue;
            }
            let (field, value) = field_value(&name, serde_json::Value::Null)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(value.is_none(), "{name}");
            fields.push(field);
        }
        fields.sort();
        let mut controls = super::super::policy::PERSONAL_CONTROL_FIELDS.to_vec();
        controls.sort_unstable();
        assert_eq!(fields, controls);
    }

    /// `docs/profiles-and-settings.md` has one table row for every accepted name
    /// and for nothing else.
    #[test]
    fn settings_table_lists_exactly_the_accepted_names() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/profiles-and-settings.md");
        if !path.exists() {
            // The published crate has no docs folder.
            return;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut documented: Vec<String> = text
            .lines()
            .skip_while(|line| !line.starts_with("| Setting | Values |"))
            .skip(2)
            .take_while(|line| line.starts_with('|'))
            .map(|line| {
                line.split('`')
                    .nth(1)
                    .unwrap_or_else(|| panic!("no name in {line}"))
                    .to_string()
            })
            .collect();
        documented.sort();
        let mut accepted = accepted_setting_names();
        accepted.sort();
        assert_eq!(documented, accepted);
    }
}
