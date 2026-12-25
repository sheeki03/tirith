//! Policy schema migration registry (M5.5 F3).
//!
//! Policies carry a `schema_version: u32`; absent = `v1` (pre-M5.5 files).
//! Migrations operate on the raw `yaml_serde::Value` (imported here under
//! the `serde_yaml` alias) before typed deserialization discards unknown fields.
//!
//! `v1 → v2` merges top-level `internal_package_names: [String]` into
//! `package_policy.internal_package_names: [{name}]`. [`migrate_forward`] rejects
//! blank legacy names and missing or blank nested names before mutation. Nested
//! names are checked even on v2 documents. A version above [`CURRENT_SCHEMA_VERSION`]
//! requires a newer reader.

use serde_yaml::{Mapping, Value};
use std::collections::HashSet;

/// The schema version this tirith build understands. Bump when a wave changes
/// the policy shape AND registers a migration in [`MIGRATIONS`].
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

/// A single forward migration `from → to`. Mutates the raw `Value` in place so
/// typed deser sees the new shape; MUST be idempotent.
#[derive(Clone, Copy)]
pub struct Migration {
    pub from: u32,
    pub to: u32,
    /// Apply the transformation to a validated document. Use [`migrate_forward`]
    /// for the version and field checks before applying the transformation.
    pub run: fn(&mut Value),
}

/// Registered forward migrations. Each entry's `to` MUST equal the next's
/// `from`, walking from 1 to [`CURRENT_SCHEMA_VERSION`] (checked by a unit test).
pub const MIGRATIONS: &[Migration] = &[Migration {
    from: 1,
    to: 2,
    run: migrate_v1_to_v2,
}];

const NAMES: &str = "internal_package_names";
const PACKAGE: &str = "package_policy";
const NESTED_NAMES: &str = "package_policy.internal_package_names";

fn nested_names(map: &Mapping) -> Result<&[Value], MigrationError> {
    let Some(package) = map.get(PACKAGE) else {
        return Ok(&[]);
    };
    let Value::Mapping(package) = package else {
        return Err(MigrationError::invalid_field(PACKAGE, "a mapping"));
    };
    match package.get(NAMES) {
        None => Ok(&[]),
        Some(Value::Sequence(names)) => Ok(names),
        Some(_) => Err(MigrationError::invalid_field(NESTED_NAMES, "a sequence")),
    }
}

/// Check both sides before removing a field or stamping a new version. In
/// particular, serde defaults would turn a missing nested name into `""`.
fn validate_package_names(value: &Value, version: u32) -> Result<(), MigrationError> {
    let Some(map) = value.as_mapping() else {
        return Ok(());
    };
    if version == 1 {
        if let Some(legacy) = map.get(NAMES) {
            let Value::Sequence(names) = legacy else {
                return Err(MigrationError::invalid_field(
                    NAMES,
                    "a sequence of strings",
                ));
            };
            for (i, name) in names.iter().enumerate() {
                if !matches!(name, Value::String(s) if !s.trim().is_empty()) {
                    return Err(MigrationError::invalid_field(
                        format!("{NAMES}[{i}]"),
                        "a non-empty string",
                    ));
                }
            }
        }
    }

    for (i, entry) in nested_names(map)?.iter().enumerate() {
        let Value::Mapping(spec) = entry else {
            return Err(MigrationError::invalid_field(
                format!("{NESTED_NAMES}[{i}]"),
                "a mapping with a name",
            ));
        };
        if !matches!(spec.get("name"), Some(Value::String(s)) if !s.trim().is_empty()) {
            return Err(MigrationError::invalid_field(
                format!("{NESTED_NAMES}[{i}].name"),
                "a non-empty string",
            ));
        }
        let scope = spec.get("ecosystem");
        if !matches!(scope, None | Some(Value::Null | Value::String(_))) {
            return Err(MigrationError::invalid_field(
                format!("{NESTED_NAMES}[{i}].ecosystem"),
                "a string or null",
            ));
        }
    }
    Ok(())
}

/// Lift v1 names without changing existing entries, their order or their scope.
fn migrate_v1_to_v2(value: &mut Value) {
    let Some(map) = value.as_mapping_mut() else {
        return;
    };
    let Some(Value::Sequence(legacy)) = map.get(NAMES) else {
        return;
    };
    if legacy.is_empty() {
        map.shift_remove(NAMES);
        return;
    }

    // A scoped declaration cannot subsume an all-ecosystem v1 name. Borrow
    // the names while choosing additions, then move the original strings.
    let Ok(existing) = nested_names(map) else {
        return;
    };
    let mut unscoped: HashSet<_> = existing
        .iter()
        .filter(|spec| {
            spec.get("ecosystem")
                .and_then(Value::as_str)
                .is_none_or(|scope| scope.trim().is_empty())
        })
        .filter_map(|spec| spec.get("name"))
        .collect();
    let add: Vec<_> = legacy.iter().map(|name| unscoped.insert(name)).collect();
    drop(unscoped);
    let Some(Value::Sequence(legacy)) = map.shift_remove(NAMES) else {
        unreachable!("the legacy sequence was just inspected");
    };
    let package = map
        .entry(PACKAGE.into())
        .or_insert_with(|| Value::Mapping(Mapping::new()))
        .as_mapping_mut()
        .expect("validated package_policy");
    let names = package
        .entry(NAMES.into())
        .or_insert_with(|| Value::Sequence(Vec::new()))
        .as_sequence_mut()
        .expect("validated package_policy.internal_package_names");
    for (name, include) in legacy.into_iter().zip(add) {
        if include {
            names.push(Value::Mapping(Mapping::from_iter([("name".into(), name)])));
        }
    }
}

/// Migrate a raw policy `Value` forward to [`CURRENT_SCHEMA_VERSION`]. Check
/// the version and package declarations before mutation. A current document
/// is checked without rewriting it or interpreting obsolete top-level fields.
pub fn migrate_forward(value: &mut Value) -> Result<(), MigrationError> {
    let mut current = detect_schema_version(value)?;

    if current > CURRENT_SCHEMA_VERSION {
        return Err(MigrationError::FutureVersion {
            policy_version: current,
            supported_version: CURRENT_SCHEMA_VERSION,
        });
    }

    validate_package_names(value, current)?;

    while current < CURRENT_SCHEMA_VERSION {
        let migration = MIGRATIONS
            .iter()
            .find(|m| m.from == current)
            .ok_or(MigrationError::MissingMigration { from: current })?;
        (migration.run)(value);
        current = migration.to;
        set_schema_version(value, current);
    }
    Ok(())
}

/// Read the policy's declared `schema_version`, defaulting to `1` only when the
/// field is absent (the pre-M5.5 convention). Explicit values must be positive
/// integers representable as `u32`; malformed values are never treated as v1.
pub fn detect_schema_version(value: &Value) -> Result<u32, MigrationError> {
    let Some(map) = value.as_mapping() else {
        return Ok(1);
    };
    let key = Value::String("schema_version".to_string());
    let Some(declared) = map.get(&key) else {
        return Ok(1);
    };
    let raw = declared.as_u64().ok_or(MigrationError::InvalidVersion)?;
    let version = u32::try_from(raw).map_err(|_| MigrationError::InvalidVersion)?;
    if version == 0 {
        return Err(MigrationError::InvalidVersion);
    }
    Ok(version)
}

fn set_schema_version(value: &mut Value, version: u32) {
    if let Some(map) = value.as_mapping_mut() {
        map.insert(
            Value::String("schema_version".to_string()),
            Value::Number(version.into()),
        );
    }
}

/// Errors returned by [`migrate_forward`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationError {
    /// An explicit schema version is not a positive integer representable as
    /// `u32`. Absence alone has the legacy-v1 meaning.
    InvalidVersion,
    /// A malformed declaration. The path contains schema keys and indices
    /// only; never include untrusted policy values in migration diagnostics.
    InvalidField {
        field: String,
        expected: &'static str,
    },
    /// The policy declares a version newer than this binary — upgrade tirith
    /// rather than silently drop unrecognised fields.
    FutureVersion {
        policy_version: u32,
        supported_version: u32,
    },
    /// No registered migration advances `from` — a build-time bug (the chain is
    /// enforced by a unit test).
    MissingMigration { from: u32 },
}

impl MigrationError {
    fn invalid_field(field: impl Into<String>, expected: &'static str) -> Self {
        Self::InvalidField {
            field: field.into(),
            expected,
        }
    }
}

impl std::fmt::Display for MigrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MigrationError::InvalidVersion => write!(
                f,
                "policy `schema_version` must be a positive integer representable as u32"
            ),
            MigrationError::InvalidField { field, expected } => {
                write!(f, "policy `{field}` must be {expected}")
            }
            MigrationError::FutureVersion {
                policy_version,
                supported_version,
            } => write!(
                f,
                "policy schema v{policy_version} requires a newer tirith binary; \
                 this build supports schema v{supported_version}. Upgrade tirith \
                 before loading this policy."
            ),
            MigrationError::MissingMigration { from } => write!(
                f,
                "internal error: no registered migration from policy schema v{from}; \
                 this is a tirith bug — please report it."
            ),
        }
    }
}

impl std::error::Error for MigrationError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_value(version: Option<u32>) -> Value {
        let mut map = serde_yaml::Mapping::new();
        if let Some(v) = version {
            map.insert(
                Value::String("schema_version".to_string()),
                Value::Number(v.into()),
            );
        }
        map.insert(
            Value::String("paranoia".to_string()),
            Value::Number(2.into()),
        );
        Value::Mapping(map)
    }

    #[test]
    fn migration_chain_is_continuous() {
        // Entry N's `to` must equal entry N+1's `from`, 1 → CURRENT_SCHEMA_VERSION.
        let mut expected = 1u32;
        for m in MIGRATIONS {
            assert_eq!(
                m.from, expected,
                "migration chain broken: expected from={expected}, got {}",
                m.from
            );
            assert!(
                m.to > m.from,
                "migration must move forward: from={} to={}",
                m.from,
                m.to
            );
            expected = m.to;
        }
        // Guard kept for forward-compat: today MIGRATIONS is a non-empty const
        // (so clippy's `const_is_empty` fires), but if it is ever emptied this
        // check must not force `expected == CURRENT_SCHEMA_VERSION`.
        #[allow(clippy::const_is_empty)]
        if !MIGRATIONS.is_empty() {
            assert_eq!(
                expected, CURRENT_SCHEMA_VERSION,
                "migration chain stops at v{expected} but CURRENT_SCHEMA_VERSION is v{CURRENT_SCHEMA_VERSION}"
            );
        }
    }

    #[test]
    fn missing_field_defaults_to_v1() {
        let v = make_value(None);
        assert_eq!(detect_schema_version(&v).unwrap(), 1);
    }

    #[test]
    fn explicit_v1_field_works() {
        let v = make_value(Some(1));
        assert_eq!(detect_schema_version(&v).unwrap(), 1);
    }

    #[test]
    fn invalid_explicit_schema_versions_are_rejected_instead_of_migrated_as_v1() {
        // repo-0204: every explicit malformed value used to collapse to the same
        // v1 default as an absent field, allowing migration to overwrite it.
        for yaml in [
            "schema_version: \"3\"\n",
            "schema_version: -1\n",
            "schema_version: 0\n",
            "schema_version: 4294967296\n",
            "schema_version: 1.5\n",
            "schema_version: true\n",
            "schema_version: null\n",
        ] {
            let before: Value = serde_yaml::from_str(yaml).expect("test YAML parses");
            let mut value = before.clone();
            assert_eq!(
                migrate_forward(&mut value),
                Err(MigrationError::InvalidVersion),
                "explicit invalid schema version must fail with InvalidVersion: {yaml:?}"
            );
            assert_eq!(value, before, "malformed schema was rewritten");
        }
    }

    #[test]
    fn absent_and_supported_schema_versions_remain_valid() {
        // Legitimate controls: absence keeps the documented legacy-v1 meaning,
        // while explicit supported integer versions still parse exactly.
        assert_eq!(detect_schema_version(&make_value(None)).unwrap(), 1);
        assert_eq!(detect_schema_version(&make_value(Some(1))).unwrap(), 1);
        assert_eq!(
            detect_schema_version(&make_value(Some(CURRENT_SCHEMA_VERSION))).unwrap(),
            CURRENT_SCHEMA_VERSION
        );
    }

    #[test]
    fn future_version_rejected_with_clear_error() {
        let before = make_value(Some(CURRENT_SCHEMA_VERSION + 10));
        let mut v = before.clone();
        let err = migrate_forward(&mut v).expect_err("should fail forward");
        assert_eq!(v, before, "future schema was rewritten");
        match err {
            MigrationError::FutureVersion {
                policy_version,
                supported_version,
            } => {
                assert_eq!(policy_version, CURRENT_SCHEMA_VERSION + 10);
                assert_eq!(supported_version, CURRENT_SCHEMA_VERSION);
            }
            other => panic!("expected FutureVersion, got {other:?}"),
        }
        let msg = format!("{err}");
        assert!(msg.contains("Upgrade tirith") || msg.contains("upgrade tirith"));
    }

    #[test]
    fn v1_policy_migrates_to_current() {
        // v1 must reach the current version cleanly even with no legacy field.
        let mut v = make_value(None);
        migrate_forward(&mut v).expect("v1 should migrate cleanly");
        if CURRENT_SCHEMA_VERSION > 1 {
            assert_eq!(detect_schema_version(&v).unwrap(), CURRENT_SCHEMA_VERSION);
        }
    }

    #[test]
    fn v1_to_v2_moves_top_level_internal_package_names() {
        // Top-level `internal_package_names` lifted under `package_policy` as
        // structured `{name}` entries.
        let mut map = serde_yaml::Mapping::new();
        map.insert(
            Value::String("paranoia".to_string()),
            Value::Number(1.into()),
        );
        map.insert(
            Value::String("internal_package_names".to_string()),
            Value::Sequence(vec![
                Value::String("@my-co/*".to_string()),
                Value::String("internal-tool".to_string()),
            ]),
        );
        let mut v = Value::Mapping(map);
        migrate_forward(&mut v).expect("migration must succeed");

        // Top-level field gone.
        let top = v.as_mapping().unwrap();
        assert!(!top.contains_key(Value::String("internal_package_names".to_string())));

        // Lifted under package_policy.internal_package_names with `name` keys.
        let pp = top
            .get(Value::String("package_policy".to_string()))
            .and_then(|v| v.as_mapping())
            .expect("package_policy must exist after migration");
        let ipn = pp
            .get(Value::String("internal_package_names".to_string()))
            .and_then(|v| v.as_sequence())
            .expect("internal_package_names lifted as sequence");
        let names: Vec<&str> = ipn
            .iter()
            .filter_map(|e| {
                e.as_mapping()
                    .and_then(|m| m.get(Value::String("name".to_string())))
                    .and_then(|v| v.as_str())
            })
            .collect();
        assert_eq!(names, vec!["@my-co/*", "internal-tool"]);
        assert_eq!(detect_schema_version(&v).unwrap(), CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn v1_to_v2_with_no_legacy_field_is_clean() {
        let mut v = make_value(None);
        migrate_forward(&mut v).expect("migration must succeed");
        // package_policy is not created when there's nothing to move.
        let top = v.as_mapping().unwrap();
        assert!(!top.contains_key(Value::String("internal_package_names".to_string())));
    }

    #[test]
    fn malformed_v1_package_settings_do_not_mutate_or_advance_the_document() {
        // Refusal is atomic, even when the first name was valid. The caller
        // still owns a v1 document, not a partial migration stamped current.
        for body in [
            "internal_package_names: legacy-tool",
            "internal_package_names: [legacy-tool, {name: second-tool}]",
            "internal_package_names: [legacy-tool]\npackage_policy: false",
            "internal_package_names: [legacy-tool]\npackage_policy: {internal_package_names: second-tool}",
            "internal_package_names: [legacy-tool, '   ']",
            "internal_package_names: []\npackage_policy: {internal_package_names: null}",
            "package_policy: {internal_package_names: [{name: first}, {}]}",
            "internal_package_names: [legacy-tool]\npackage_policy: {internal_package_names: [{name: second, ecosystem: [npm]}]}",
        ] {
            for version in ["", "schema_version: 1\n"] {
                let yaml = format!("{version}{body}");
                let before: Value = serde_yaml::from_str(&yaml).unwrap();
                let mut value = before.clone();
                let result = migrate_forward(&mut value);
                assert_eq!(value, before, "mutated invalid document: {yaml}");
                assert!(result.is_err(), "accepted invalid document: {yaml}");
            }
        }
    }

    #[test]
    fn v1_scoped_overlap_survives_a_second_forward_migration() {
        use crate::threatdb::Ecosystem;

        let legacy = "internal_package_names: [shared]";
        let scoped = "package_policy: {internal_package_names: [{name: shared, ecosystem: npm}]}";
        for (first, second) in [(legacy, scoped), (scoped, legacy)] {
            for version in ["", "schema_version: 1\n"] {
                let yaml = format!("{version}{first}\n{second}");
                let mut value: Value = serde_yaml::from_str(&yaml).unwrap();
                migrate_forward(&mut value).unwrap();
                assert_eq!(
                    detect_schema_version(&value).unwrap(),
                    CURRENT_SCHEMA_VERSION
                );
                let once = value.clone();
                migrate_forward(&mut value).unwrap();
                assert_eq!(value, once, "second migration changed {yaml}");

                let saved = serde_yaml::to_string(&value).unwrap();
                let policy = crate::policy::Policy::try_parse_yaml(&saved).unwrap();
                for (eco, name, risk) in [
                    (Ecosystem::Npm, "shared", true),
                    (Ecosystem::PyPI, "shared", true),
                    (Ecosystem::Npm, "public-tool", false),
                ] {
                    assert_eq!(
                        crate::dep_confusion::evaluate(eco, name, &policy).risk,
                        risk,
                        "{eco}/{name} after migrating {yaml}"
                    );
                }
            }
        }
    }

    #[test]
    fn trusted_policy_upgrade_and_rollback_preserve_decisions() {
        use crate::engine::{analyze_with_policy_without_bypass, AnalysisContext};
        use crate::escalation::{apply_stateless_policy_effects, CallerContext};
        use crate::policy::{Policy, PolicyScope};
        use crate::policy_validate::{validate, IssueLevel};
        use crate::threatdb::Ecosystem;
        use crate::verdict::{Action, RuleId};
        use std::fs;

        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let org = state.roots().policy.join(".tirith");
        fs::create_dir_all(&org).unwrap();
        fs::create_dir(state.roots().cwd.join(".git")).unwrap();
        let path = org.join("policy.yaml");
        let ctx = AnalysisContext {
            input: "docker pull review.example.com/group/image:1".into(),
            shell: crate::tokenize::ShellType::Posix,
            scan_context: crate::extract::ScanContext::Exec,
            raw_bytes: None,
            interactive: true,
            cwd: state.roots().cwd.to_str().map(str::to_owned),
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: crate::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        let load = |yaml: &str| {
            fs::write(&path, yaml).unwrap();
            let policy = Policy::discover_local_only(ctx.cwd.as_deref());
            assert_eq!(policy.scope, PolicyScope::Org);
            let raw = analyze_with_policy_without_bypass(&ctx, &policy);
            let verdict = apply_stateless_policy_effects(&raw, &policy, CallerContext::Cli);
            assert_eq!(fs::read_to_string(&path).unwrap(), yaml);
            (policy, verdict)
        };

        // Hand-authored counterpart, not the migrator's own output as oracle.
        // Both locations claim "shared"; the scoped modern rule and the
        // legacy wildcard must also remain effective in their own right.
        let legacy = "internal_package_names: [shared, 'legacy-*']\n\
                      package_policy:\n  internal_package_names: [{name: scoped, ecosystem: npm}, {name: shared}]\n";
        let current = "schema_version: 2\npackage_policy:\n  internal_package_names:\n    - {name: scoped, ecosystem: npm}\n    - {name: shared}\n    - {name: 'legacy-*'}\n";
        let gate = "future_grant: true\nallow_bypass_env: false\napproval_rules:\n  - rule_ids: [docker_untrusted_registry]\n";
        let timed = "    timeout_secs: 17\n    fallback: warn\n";
        for (strict, options, timeout, fallback) in [
            ("", "", 0, "block"),
            ("", timed, 17, "warn"),
            ("strict_warn: true\n", timed, 17, "warn"),
        ] {
            let original = format!("{strict}{legacy}{gate}{options}");
            let reference = format!("{current}{strict}{gate}{options}");
            let mut migrated: Value = serde_yaml::from_str(&original).unwrap();
            migrate_forward(&mut migrated).unwrap();
            let saved = serde_yaml::to_string(&migrated).unwrap();

            let assert_decision = |yaml: &str| {
                let (policy, verdict) = load(yaml);
                assert_eq!(policy.path.as_deref(), path.to_str());
                assert_eq!(verdict.action, Action::Warn);
                assert!(!verdict.bypass_available);
                assert_eq!(verdict.requires_approval, Some(true));
                assert_eq!(verdict.approval_timeout_secs, Some(timeout));
                assert_eq!(verdict.approval_fallback.as_deref(), Some(fallback));
                // The production decision basis is platform-independent. An
                // approval need not imply a separate strict warning prompt.
                let basis =
                    crate::execution_state::PreparedDecision::from_frozen_basis(&verdict, &policy)
                        .unwrap();
                assert!(basis.requires_approval());
                assert_eq!(basis.requires_warn_ack(), !strict.is_empty());
                assert!(verdict
                    .findings
                    .iter()
                    .any(|f| f.rule_id == RuleId::DockerUntrustedRegistry));
                for (eco, name, risk) in [
                    (Ecosystem::Npm, "scoped", true),
                    (Ecosystem::PyPI, "scoped", false),
                    (Ecosystem::PyPI, "legacy_tools", true),
                    (Ecosystem::Npm, "shared", true),
                    (Ecosystem::Npm, "public-tool", false),
                ] {
                    assert_eq!(
                        crate::dep_confusion::evaluate(eco, name, &policy).risk,
                        risk,
                        "{eco}/{name} after loading {yaml}"
                    );
                }
                let issues = validate(yaml);
                assert!(!issues.iter().any(|i| i.level == IssueLevel::Error));
                assert!(issues.iter().any(|i| {
                    i.level == IssueLevel::Warning && i.field.as_deref() == Some("future_grant")
                }));
            };
            assert_decision(&original);
            assert_decision(&format!("schema_version: 1\n{original}"));
            assert_decision(&saved);
            assert_decision(&reference);

            // A rejected update must not select permissive defaults or
            // silently keep the old approvable verdict. Roll back by restoring
            // the original bytes, not by lowering a newer document's version.
            for document in [&original, &reference] {
                for invalid in [
                    "allow_bypass_env: true\n",
                    "strict_warn: 'false'\n",
                    "    timeout_secs: -1\n",
                ] {
                    let yaml = format!("{document}{invalid}");
                    assert!(Policy::try_parse_yaml(&yaml).is_err(), "{yaml}");
                    assert!(validate(&yaml).iter().any(|i| i.level == IssueLevel::Error));
                    let (_, refused) = load(&yaml);
                    assert_eq!(refused.action, Action::Block);
                    assert_eq!(refused.requires_approval, None);
                    assert!(!refused.bypass_available);
                }
            }
            assert_decision(&original);
        }
    }

    #[test]
    fn v1_to_v2_idempotent_merge_preserves_existing() {
        // Legacy top-level list AND a v2-shape entry must merge without
        // duplicating by name.
        let mut existing_ipn = serde_yaml::Mapping::new();
        existing_ipn.insert(
            Value::String("name".to_string()),
            Value::String("@my-co/*".to_string()),
        );
        let mut pp = serde_yaml::Mapping::new();
        pp.insert(
            Value::String("internal_package_names".to_string()),
            Value::Sequence(vec![Value::Mapping(existing_ipn)]),
        );
        let mut map = serde_yaml::Mapping::new();
        map.insert(
            Value::String("paranoia".to_string()),
            Value::Number(1.into()),
        );
        map.insert(
            Value::String("package_policy".to_string()),
            Value::Mapping(pp),
        );
        map.insert(
            Value::String("internal_package_names".to_string()),
            Value::Sequence(vec![
                Value::String("@my-co/*".to_string()),
                Value::String("other".to_string()),
            ]),
        );
        let mut v = Value::Mapping(map);
        migrate_forward(&mut v).expect("migration must succeed");

        let names: Vec<&str> = v
            .as_mapping()
            .unwrap()
            .get(Value::String("package_policy".to_string()))
            .and_then(|v| v.as_mapping())
            .and_then(|m| m.get(Value::String("internal_package_names".to_string())))
            .and_then(|v| v.as_sequence())
            .unwrap()
            .iter()
            .filter_map(|e| {
                e.as_mapping()
                    .and_then(|m| m.get(Value::String("name".to_string())))
                    .and_then(|v| v.as_str())
            })
            .collect();
        // Both present; "@my-co/*" appears once.
        assert_eq!(names.iter().filter(|n| **n == "@my-co/*").count(), 1);
        assert!(names.contains(&"other"));
    }
}
