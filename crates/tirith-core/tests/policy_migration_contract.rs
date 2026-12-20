//! INV-20: run the same hand-authored decisions on both sides of a YAML migration.
//! A loader refusal, a validation issue and a successfully loaded policy that
//! blocks a command are different outcomes. Expected decisions are independent
//! of both the YAML backend and the migration's output.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use serde::Deserialize;
use serde_yaml::Value;
use tirith_core::clipboard::ClipboardSourceState;
use tirith_core::dep_confusion;
use tirith_core::engine::{self, AnalysisContext};
use tirith_core::escalation::CallerContext;
use tirith_core::extract::ScanContext;
use tirith_core::policy::{FailMode, Policy, PolicyDiagnosticCapture, PolicyScope};
use tirith_core::policy_migrations::{
    detect_schema_version, migrate_forward, MigrationError, CURRENT_SCHEMA_VERSION, MIGRATIONS,
};
use tirith_core::policy_snapshot::EffectivePolicySnapshot;
use tirith_core::policy_validate::{self, IssueLevel};
use tirith_core::threatdb::Ecosystem;
use tirith_core::tokenize::ShellType;
use tirith_core::verdict::{Action, RuleId, Severity, Verdict};
use tirith_test_support::GlobalStateGuard;

// Text only: a medium finding without any threat service, shell or subprocess.
const COMMAND: &str = "curl docs.example.invalid/guide";
const CLEAN: &str = "printf sample";
const DOCKER: &str = "docker pull review.example.com/group/image:1";
const PACKAGE_GATE: &str = "strict_warn: true
allow_bypass_env: false
approval_rules: [{rule_ids: [docker_untrusted_registry], timeout_secs: 17, fallback: warn}]
";
const V1_HEADERS: [&str; 2] = ["", "schema_version: 1\n"];

static CORPUS: LazyLock<Corpus> = LazyLock::new(|| {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/c00/policy-migration.toml");
    toml::from_str(&fs::read_to_string(path).unwrap()).unwrap()
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    accepted: Vec<Accepted>,
    refused: Vec<Refused>,
    packages: Packages,
    reader: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Packages {
    legacy_container: [String; 3],
    legacy_entry: [String; 5],
    nested_container: [String; 4],
    nested_list: [String; 4],
    nested_entry: [String; 3],
    nested_name: [String; 3],
    nested_ecosystem: [String; 2],
    legacy_only: PackageWitness,
    all_strings: PackageWitness,
    nested: PackageWitness,
    scoped_only: PackageWitness,
    scoped_overlap: PackageWitness,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageWitness {
    v1: Vec<String>,
    v2: String,
    risks: Vec<(String, bool, bool)>,
    #[serde(default)]
    block_repo_mismatch: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Accepted {
    id: String,
    yaml: String,
    strict_warn: bool,
    #[serde(default)]
    require_complete: bool,
    findings: Vec<(RuleId, Severity)>,
    action: Action,
    approval: Option<Approval>,
    ack: bool,
    #[serde(default)]
    warnings: Vec<String>,
    #[serde(default)]
    errors: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    timeout_secs: u64,
    fallback: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Refused {
    id: String,
    yaml: String,
    reason: String,
    field: Option<String>,
}

fn isolated() -> GlobalStateGuard {
    let mut state = GlobalStateGuard::new().unwrap();
    for key in [
        "TIRITH",
        "TIRITH_SERVER_URL",
        "TIRITH_API_KEY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        state.remove_env(key);
    }
    let cfg = state.roots().xdg_config.clone();
    state.set_env("APPDATA", &cfg);
    state.set_env("LOCALAPPDATA", &cfg);
    fs::create_dir(state.roots().cwd.join(".git")).unwrap();
    fs::create_dir(state.roots().policy.join(".tirith")).unwrap();
    state
}

fn org_path(state: &GlobalStateGuard) -> PathBuf {
    state.roots().policy.join(".tirith").join("policy.yaml")
}

fn context(cwd: &Path, input: &str) -> AnalysisContext {
    AnalysisContext {
        input: input.into(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(cwd.display().to_string()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    }
}

fn analyze(state: &GlobalStateGuard, input: &str) -> (Verdict, Policy, Vec<String>) {
    let capture = PolicyDiagnosticCapture::start();
    let (raw, policy) =
        engine::analyze_without_bypass_returning_policy(&context(&state.roots().cwd, input));
    (raw, policy, capture.drain())
}

fn selected(
    state: &GlobalStateGuard,
    id: &str,
    source: &Path,
    scope: PolicyScope,
    input: &str,
) -> (Verdict, Policy) {
    let (raw, policy, diagnostics) = analyze(state, input);
    assert!(diagnostics.is_empty(), "{id}: {diagnostics:?}");
    assert_eq!(policy.scope, scope, "{id}");
    assert_eq!(policy.path.as_deref(), source.to_str(), "{id}");
    assert_eq!(raw.policy_path_used, policy.path, "{id}");
    (raw, policy)
}

fn assert_decision(
    id: &str,
    input: &str,
    raw: &Verdict,
    policy: &Policy,
    action: Action,
    approval: Option<(&str, &str, u64)>,
    ack: bool,
) {
    // Observe both obligations at their actual execution boundary. Nothing is
    // authorized, armed or committed to the isolated session.
    #[cfg(unix)]
    let prepared = tirith_core::execution_state::prepare_execution(
        raw,
        policy,
        input,
        "policy-migration",
        CallerContext::Cli,
        ShellType::Posix,
        tirith_core::execution_state::DEFAULT_DRAFT_TTL,
        tirith_core::execution_state::DEFAULT_GATE_LOCK_TIMEOUT,
    )
    .unwrap_or_else(|error| panic!("{id}: {error}"));
    #[cfg(unix)]
    let verdict = prepared.verdict();
    #[cfg(unix)]
    assert_eq!(prepared.requires_warn_ack(), ack, "{id}: acknowledgement");

    // Strict execution preparation is Unix-only. Elsewhere the read-only CLI
    // decision exposes the warning and strictness separately, not a prompt.
    #[cfg(not(unix))]
    let verdict = &tirith_core::escalation::post_process_verdict_for_verification_for_shell(
        raw,
        policy,
        input,
        "policy-migration",
        CallerContext::Cli,
        ShellType::Posix,
    );
    #[cfg(not(unix))]
    {
        use tirith_core::evaluation::{DecisionKind, FrozenEvaluation, SessionEvidence};
        use tirith_core::session_warnings::{read_snapshot, SnapshotAvailability};

        // Observe the real preview contract rather than implementing the
        // decision in this test. A preview combines the two prompt channels;
        // check the independent strictness setting on warnings as well.
        let cwd = std::env::current_dir().unwrap();
        let snapshot = EffectivePolicySnapshot::resolve_runtime_without_network(cwd.to_str());
        assert_eq!(snapshot.policy.path, policy.path, "{id}");
        let session = read_snapshot("policy-migration");
        assert_eq!(session.availability, SnapshotAvailability::Absent);
        let preview = FrozenEvaluation::capture(
            context(&cwd, input),
            &snapshot,
            CallerContext::Cli,
            None,
            SessionEvidence::Captured(Box::new(session.session.unwrap())),
        )
        .evaluate_current();
        let expected = match action {
            Action::Block => DecisionKind::Blocked,
            Action::Allow => DecisionKind::Allowed,
            Action::WarnAck => DecisionKind::AcknowledgementRequired,
            Action::Warn if ack || approval.is_some() => DecisionKind::AcknowledgementRequired,
            Action::Warn => DecisionKind::Advisory,
        };
        assert_eq!(preview.explanation.decision, expected, "{id}");
        if action == Action::Warn {
            assert_eq!(policy.strict_warn, ack, "{id}: strict warning policy");
        }
    }

    assert_eq!(verdict.action, action, "{id}");
    assert_eq!(verdict.requires_approval, approval.map(|_| true), "{id}");
    assert_eq!(
        verdict.approval_description.is_some(),
        approval.is_some(),
        "{id}"
    );
    assert_eq!(
        verdict.approval_rule.as_deref(),
        approval.map(|(rule, _, _)| rule),
        "{id}"
    );
    assert_eq!(
        verdict.approval_fallback.as_deref(),
        approval.map(|(_, fallback, _)| fallback),
        "{id}"
    );
    assert_eq!(
        verdict.approval_timeout_secs,
        approval.map(|(_, _, timeout)| timeout),
        "{id}"
    );
}

fn assert_refusal(
    state: &GlobalStateGuard,
    id: &str,
    source: &Path,
    scope: PolicyScope,
    reason: &str,
) {
    // Even an otherwise clean input must be refused. A Block from an unrelated
    // detector or a default policy returned by a convenience loader won't do.
    let (raw, policy, diagnostics) = analyze(state, CLEAN);
    assert_eq!(
        raw.action,
        Action::Block,
        "{id}: malformed policy failed open"
    );
    assert!(
        matches!(diagnostics.as_slice(), [warning] if warning.contains("warning:")
            && warning.contains(source.to_str().unwrap()) && warning.contains(reason)),
        "{id}: {diagnostics:?}"
    );
    assert_eq!(policy.scope, scope, "{id}");
    assert_eq!(policy.fail_mode, FailMode::Closed, "{id}");
    assert!(!policy.allow_bypass_env && !raw.bypass_available, "{id}");
    assert_eq!(raw.policy_path_used.as_deref(), Some("fail-closed"), "{id}");
    assert_eq!(raw.requires_approval, None, "{id}");
    assert_eq!(raw.approval_rule, None, "{id}");
    assert_eq!(raw.approval_description, None, "{id}");
    assert_eq!(raw.approval_timeout_secs, None, "{id}");
    assert_eq!(raw.approval_fallback, None, "{id}");
    assert!(
        raw.findings.iter().any(|f| {
            f.rule_id == RuleId::CustomRuleMatch
                && f.custom_rule_id.as_deref() == Some("tirith-effective-policy-unavailable")
                && f.severity == Severity::High
        }),
        "{id}: {:?}",
        raw.findings
    );
}

#[test]
fn yaml_policy_decisions_and_diagnostics() {
    let state = isolated();
    let org = org_path(&state);
    // A failed .yaml must not silently hand authority to a valid .yml.
    fs::write(
        org.with_extension("yml"),
        "allowlist: [docs.example.invalid]",
    )
    .unwrap();
    for case in &CORPUS.accepted {
        let id = &case.id;
        let parsed = Policy::try_parse_yaml(&case.yaml).unwrap_or_else(|e| panic!("{id}: {e}"));
        let issues = policy_validate::validate(&case.yaml);
        for (level, expected) in [
            (IssueLevel::Warning, &case.warnings),
            (IssueLevel::Error, &case.errors),
        ] {
            let fields = issues
                .iter()
                .filter(|issue| issue.level == level)
                .map(|issue| issue.field.as_deref());
            assert!(
                fields.eq(expected.iter().map(|s| Some(s.as_str()))),
                "{id}: expected {level} fields {expected:?}, got {issues:?}"
            );
        }
        fs::write(&org, &case.yaml).unwrap();
        let (raw, policy) = selected(&state, id, &org, PolicyScope::Org, COMMAND);
        for document in [&parsed, &policy] {
            assert_eq!(document.schema_version, CURRENT_SCHEMA_VERSION, "{id}");
            assert_eq!(document.strict_warn, case.strict_warn, "{id}");
            assert_eq!(
                document.scan.require_complete, case.require_complete,
                "{id}"
            );
        }
        let findings = raw.findings.iter().map(|f| (f.rule_id, f.severity));
        assert!(
            findings.eq(case.findings.iter().copied()),
            "{id}: expected {:?}, got {:?}",
            case.findings,
            raw.findings
        );
        let approval = case
            .approval
            .as_ref()
            .map(|a| ("schemeless_to_sink", a.fallback.as_str(), a.timeout_secs));
        assert_decision(id, COMMAND, &raw, &policy, case.action, approval, case.ack);
        assert_eq!(fs::read(&org).unwrap(), case.yaml.as_bytes(), "{id}");
    }

    for case in &CORPUS.refused {
        let id = &case.id;
        let error = Policy::try_parse_yaml(&case.yaml).expect_err(id);
        assert!(error.contains(&case.reason), "{id}: {error}");
        let issues = policy_validate::validate(&case.yaml);
        assert!(
            matches!(issues.as_slice(), [issue] if issue.level == IssueLevel::Error
                && issue.field == case.field),
            "{id}: {issues:?}"
        );
        fs::write(&org, &case.yaml).unwrap();
        assert_refusal(&state, id, &org, PolicyScope::Org, &case.reason);
        assert_eq!(fs::read(&org).unwrap(), case.yaml.as_bytes(), "{id}");
    }
}

fn package_authorities() -> (GlobalStateGuard, PathBuf) {
    let state = isolated();
    let user = state.roots().xdg_config.join("tirith").join("policy.yml");
    fs::create_dir_all(user.parent().unwrap()).unwrap();
    fs::write(&user, "fail_mode: open\nallow_bypass_env: true\n").unwrap();
    // Prove that a fallback would actually allow the clean refusal probe.
    let (raw, policy, diagnostics) = analyze(&state, CLEAN);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(policy.scope, PolicyScope::User);
    assert_eq!(policy.path.as_deref(), user.to_str());
    assert_eq!(raw.action, Action::Allow);
    let org = org_path(&state);
    (state, org)
}

fn assert_package_document(
    state: &GlobalStateGuard,
    org: &Path,
    yaml: &str,
    expected: &PackageWitness,
) {
    fs::write(org, yaml).unwrap();
    let parsed = Policy::try_parse_yaml(yaml).unwrap_or_else(|e| panic!("{yaml}: {e}"));
    let issues = policy_validate::validate(yaml);
    assert!(issues.is_empty(), "{yaml}: {issues:?}");
    let (raw, policy) = selected(state, yaml, org, PolicyScope::Org, DOCKER);
    assert!(!raw.bypass_available, "{yaml}");
    assert!(
        raw.findings
            .iter()
            .any(|f| f.rule_id == RuleId::DockerUntrustedRegistry),
        "{yaml}: {:?}",
        raw.findings
    );
    assert_decision(
        yaml,
        DOCKER,
        &raw,
        &policy,
        Action::Warn,
        Some(("docker_untrusted_registry", "warn", 17)),
        true,
    );

    // These are offline risk signals, independent of the Docker decision.
    assert!(!expected.risks.is_empty(), "{yaml}: missing package probes");
    for document in [&parsed, &policy] {
        assert_eq!(document.schema_version, CURRENT_SCHEMA_VERSION, "{yaml}");
        assert!(document.strict_warn && !document.allow_bypass_env, "{yaml}");
        assert_eq!(
            document.package_policy.block_repo_mismatch, expected.block_repo_mismatch,
            "{yaml}"
        );
        for (name, npm, pypi) in &expected.risks {
            for (eco, risk) in [(Ecosystem::Npm, *npm), (Ecosystem::PyPI, *pypi)] {
                assert_eq!(
                    dep_confusion::evaluate(eco, name, document).risk,
                    risk,
                    "{eco}/{name}: {yaml}"
                );
            }
        }
        assert!(
            !dep_confusion::evaluate(Ecosystem::Npm, "public-tool", document).risk,
            "{yaml}: unrelated public package"
        );
    }
    assert_eq!(fs::read(org).unwrap(), yaml.as_bytes(), "rewrote {yaml}");
}

fn assert_package_refusals(bodies: &[String], field: &str) {
    let (state, org) = package_authorities();
    let good = &CORPUS.packages.legacy_only;
    for header in V1_HEADERS {
        let original = format!("{header}{}\n{PACKAGE_GATE}", good.v1[0]);
        assert_package_document(&state, &org, &original, good);
        for body in bodies {
            let yaml = format!("{header}{body}\n{PACKAGE_GATE}");
            fs::write(&org, &yaml).unwrap();
            let error = Policy::try_parse_yaml(&yaml).err();
            let issues = policy_validate::validate(&yaml);
            assert_refusal(&state, &yaml, &org, PolicyScope::Org, field);
            assert!(
                error
                    .as_deref()
                    .is_some_and(|message| message.contains(field)),
                "{yaml}: expected parse error at {field}, got {error:?}"
            );
            assert!(
                matches!(issues.as_slice(), [issue] if issue.level == IssueLevel::Error
                    && issue.field.as_deref() == Some(field)),
                "{yaml}: expected validation error at {field}, got {issues:?}"
            );
            assert_eq!(fs::read(&org).unwrap(), yaml.as_bytes(), "rewrote {yaml}");
            // Restore the exact known-good v1 bytes, not a downgraded v2 file.
            assert_package_document(&state, &org, &original, good);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Controls {
    Approval,
    BypassAvailable,
    UnknownField,
}

// The separately authored v2 package declaration and risk table are the
// oracle, not a round trip through the loader under test.
fn accepted_reader_document(
    state: &GlobalStateGuard,
    id: &str,
    yaml: &str,
    witness: &PackageWitness,
    controls: Controls,
) -> u32 {
    let mut tree: Value = serde_yaml::from_str(yaml).unwrap();
    let from = detect_schema_version(&tree).unwrap();
    let original = (from == 2).then(|| serde_yaml::to_string(&tree).unwrap());
    migrate_forward(&mut tree).unwrap();
    assert_eq!(detect_schema_version(&tree), Ok(2), "{id}");
    let reference: Value = serde_yaml::from_str(&witness.v2).unwrap();
    assert!(tree.get("internal_package_names").is_none(), "{id}");
    assert_eq!(tree["package_policy"], reference["package_policy"], "{id}");
    let once = serde_yaml::to_string(&tree).unwrap();
    if let Some(original) = original {
        assert_eq!(once, original, "{id}: rewrote a current policy");
    }
    migrate_forward(&mut tree).unwrap();
    assert_eq!(serde_yaml::to_string(&tree).unwrap(), once, "{id}: repeat");

    let issues = policy_validate::validate(yaml);
    if controls == Controls::UnknownField {
        assert_eq!(tree["future_grant"].as_bool(), Some(true), "{id}");
        assert!(
            matches!(issues.as_slice(), [issue] if issue.level == IssueLevel::Warning
            && issue.field.as_deref() == Some("future_grant")),
            "{id}: {issues:?}"
        );
    } else {
        assert!(issues.is_empty(), "{id}: {issues:?}");
    }

    let org = org_path(state);
    fs::write(&org, yaml).unwrap();
    let parsed = Policy::try_parse_yaml(yaml).unwrap();
    let saved = Policy::try_parse_yaml(&once).unwrap();
    let (raw, effective) = selected(state, id, &org, PolicyScope::Org, COMMAND);
    assert_eq!(fs::read(&org).unwrap(), yaml.as_bytes(), "{id}");
    let strict = controls == Controls::Approval;
    let bypass = controls == Controls::BypassAvailable;
    for document in [&parsed, &saved, &effective] {
        assert_eq!(document.schema_version, 2, "{id}");
        assert_eq!(document.strict_warn, strict, "{id}");
        assert_eq!(document.allow_bypass_env, bypass, "{id}");
        assert_eq!(document.package_policy, saved.package_policy, "{id}");
        for (name, npm, pypi) in &witness.risks {
            for (eco, expected) in [(Ecosystem::Npm, *npm), (Ecosystem::PyPI, *pypi)] {
                assert_eq!(
                    dep_confusion::evaluate(eco, name, document).risk,
                    expected,
                    "{id}: {name}/{eco}"
                );
                assert!(
                    !dep_confusion::evaluate(eco, "public-tool", document).risk,
                    "{id}"
                );
            }
        }
    }
    assert_eq!(raw.bypass_available, bypass, "{id}");
    assert!(
        matches!(raw.findings.as_slice(), [finding] if
        finding.rule_id == RuleId::SchemelessToSink && finding.severity == Severity::Medium),
        "{id}: wrong engine findings"
    );
    let action = if controls == Controls::UnknownField {
        Action::Block
    } else {
        Action::Warn
    };
    let approval = strict.then_some(("schemeless_to_sink", "warn", 17));
    assert_decision(id, COMMAND, &raw, &effective, action, approval, strict);

    // A legitimate Block for this command is not a refusal of the authority.
    let (clean, _) = selected(state, id, &org, PolicyScope::Org, CLEAN);
    assert_eq!(clean.action, Action::Allow, "{id}");
    assert_eq!(fs::read(&org).unwrap(), yaml.as_bytes(), "{id}");
    from
}

fn atomic_refusal(yaml: &str) -> MigrationError {
    let mut tree: Value = serde_yaml::from_str(yaml).unwrap();
    let original = serde_yaml::to_string(&tree).unwrap();
    let error = migrate_forward(&mut tree).expect_err("invalid policy migrated");
    assert_eq!(
        serde_yaml::to_string(&tree).unwrap(),
        original,
        "partial migration"
    );
    error
}

fn refused_reader_document(
    state: &GlobalStateGuard,
    id: &str,
    yaml: &str,
    reason: &str,
    field: Option<&str>,
) {
    let org = org_path(state);
    let error = Policy::try_parse_yaml(yaml).expect_err(id);
    assert!(error.contains(reason), "{id}: wrong refusal stage");
    let issues = policy_validate::validate(yaml);
    assert!(
        matches!(issues.as_slice(), [issue] if issue.level == IssueLevel::Error
        && issue.field.as_deref() == field),
        "{id}: {issues:?}"
    );
    fs::write(&org, yaml).unwrap();
    assert_refusal(state, id, &org, PolicyScope::Org, reason);
    assert_eq!(fs::read(&org).unwrap(), yaml.as_bytes(), "{id}");
}

#[test]
fn policy_reader_migration_classes() {
    // One no-op or one strictly forward step, never a downgrade or a chain.
    assert!(matches!(MIGRATIONS, [step] if step.from == 1 && step.to == 2));
    let (state, _) = package_authorities();
    let p = &CORPUS.packages;
    assert_eq!(CORPUS.reader.len(), 10);
    let mut total = 0;
    let mut equivalent = 0;
    let mut migrated = 0;
    let mut future = 0;
    let mut malformed = 0;
    let mut idempotent = 0;
    for (shape, version, first_key, witness, blank_field) in [
        (
            "legacy",
            1u32,
            "internal_package_names",
            &p.legacy_only,
            "internal_package_names[1]",
        ),
        (
            "nested",
            2u32,
            "package_policy",
            &p.scoped_only,
            "package_policy.internal_package_names[1].name",
        ),
    ] {
        for class in [
            "omitted",
            "valid",
            "malformed",
            "conflicting",
            "unknown_future",
        ] {
            let id = format!("{shape}_{class}");
            let cell = &CORPUS.reader[&id];
            let yaml = &cell["primary"];
            let raw: Value = serde_yaml::from_str(yaml).unwrap();
            let mut declarations = raw
                .as_mapping()
                .unwrap()
                .keys()
                .filter_map(Value::as_str)
                .filter(|key| matches!(*key, "internal_package_names" | "package_policy"));
            assert_eq!(declarations.next(), Some(first_key), "{id}");
            assert_eq!(
                declarations.count(),
                usize::from(class == "conflicting"),
                "{id}"
            );
            let declared = raw.get("schema_version");
            let accepted = match class {
                "omitted" => {
                    assert_eq!(cell.len(), 1, "{id}");
                    assert!(declared.is_none(), "{id}");
                    Some((1, witness, Controls::Approval))
                }
                "valid" => {
                    assert_eq!(cell.len(), 1, "{id}");
                    assert_eq!(declared.and_then(Value::as_u64), Some(u64::from(version)));
                    Some((version, &p.legacy_only, Controls::BypassAvailable))
                }
                "conflicting" => {
                    assert_eq!(cell.len(), 2, "{id}");
                    assert_eq!(declared.and_then(Value::as_u64), Some(1));
                    // Two different keys with overlapping authority merge;
                    // a repeated YAML key never gets that far.
                    refused_reader_document(
                        &state,
                        &id,
                        &cell["duplicate"],
                        "yaml parse error:",
                        None,
                    );
                    Some((1, &p.scoped_overlap, Controls::Approval))
                }
                "malformed" => {
                    assert_eq!(cell.len(), 2, "{id}");
                    assert_eq!(
                        declared.and_then(Value::as_str),
                        Some(version.to_string().as_str())
                    );
                    assert_eq!(atomic_refusal(yaml), MigrationError::InvalidVersion);
                    refused_reader_document(
                        &state,
                        &id,
                        yaml,
                        "positive integer",
                        Some("schema_version"),
                    );
                    // This is a second diagnostic in the same class. In contrast
                    // to a quoted version, the error must identify the bad name.
                    let blank = &cell["blank"];
                    assert!(
                        matches!(atomic_refusal(blank), MigrationError::InvalidField { field, .. }
                        if field == blank_field),
                        "{id}"
                    );
                    refused_reader_document(&state, &id, blank, blank_field, Some(blank_field));
                    malformed += 1;
                    None
                }
                "unknown_future" => {
                    assert_eq!(cell.len(), 2, "{id}");
                    assert_eq!(
                        atomic_refusal(yaml),
                        MigrationError::FutureVersion {
                            policy_version: 3,
                            supported_version: 2,
                        }
                    );
                    refused_reader_document(
                        &state,
                        &id,
                        yaml,
                        "requires a newer tirith",
                        Some("schema_version"),
                    );
                    // Same body at a supported version: retain the unknown
                    // field, warn, and enforce the known action override.
                    let unknown = &cell["unknown"];
                    assert_eq!(
                        unknown.split_once('\n').unwrap().1,
                        yaml.split_once('\n').unwrap().1
                    );
                    assert_eq!(
                        accepted_reader_document(
                            &state,
                            &id,
                            unknown,
                            witness,
                            Controls::UnknownField
                        ),
                        version
                    );
                    future += 1;
                    None
                }
                _ => unreachable!(),
            };
            if let Some((expected_version, names, controls)) = accepted {
                let from = accepted_reader_document(&state, &id, yaml, names, controls);
                assert_eq!(from, expected_version, "{id}");
                if from == 2 {
                    equivalent += 1;
                } else {
                    migrated += 1;
                }
                idempotent += 1;
            }
            total += 1;
        }
    }
    assert_eq!(
        (total, equivalent, migrated, future, malformed, idempotent),
        (10, 1, 5, 2, 2, 6)
    );
    println!("\nTIRITH_OBS policy_reader_migration candidate {total} {equivalent} {migrated} {future} {malformed} {idempotent}");
}

#[test]
fn malformed_legacy_container_fails_closed() {
    assert_package_refusals(&CORPUS.packages.legacy_container, "internal_package_names");
}

#[test]
fn malformed_legacy_entry_fails_closed() {
    assert_package_refusals(&CORPUS.packages.legacy_entry, "internal_package_names[1]");
}

#[test]
fn malformed_nested_container_fails_closed_with_or_without_legacy_names() {
    assert_package_refusals(&CORPUS.packages.nested_container, "package_policy");
}

#[test]
fn malformed_nested_list_fails_closed_with_or_without_legacy_names() {
    assert_package_refusals(
        &CORPUS.packages.nested_list,
        "package_policy.internal_package_names",
    );
}

#[test]
fn malformed_nested_entries_fail_closed_at_the_offending_field() {
    let packages = &CORPUS.packages;
    assert_package_refusals(
        &packages.nested_entry,
        "package_policy.internal_package_names[1]",
    );
    assert_package_refusals(
        &packages.nested_name,
        "package_policy.internal_package_names[1].name",
    );
    assert_package_refusals(
        &packages.nested_ecosystem,
        "package_policy.internal_package_names[1].ecosystem",
    );
}

fn compare_package_witness(state: &GlobalStateGuard, org: &Path, case: &PackageWitness) {
    let reference = format!("{}\n{PACKAGE_GATE}", case.v2);
    assert_package_document(state, org, &reference, case);
    assert!(!case.v1.is_empty(), "missing v1 counterpart to {reference}");
    for body in &case.v1 {
        for header in V1_HEADERS {
            let yaml = format!("{header}{body}\n{PACKAGE_GATE}");
            assert_package_document(state, org, &yaml, case);
        }
    }
}

#[test]
fn valid_package_migrations_retain_settings_and_approval() {
    let (state, org) = package_authorities();
    let p = &CORPUS.packages;
    for case in [&p.legacy_only, &p.all_strings, &p.nested, &p.scoped_only] {
        compare_package_witness(&state, &org, case);
    }
}

#[test]
fn scoped_overlap_protects_the_union_in_both_key_orders() {
    let (state, org) = package_authorities();
    let case = &CORPUS.packages.scoped_overlap;
    assert_eq!(case.v1.len(), 2, "both key orders must be exercised");
    compare_package_witness(&state, &org, case);
}

#[test]
fn legacy_package_names_preserve_nested_scope_and_real_matching() {
    let state = isolated();
    let org = org_path(&state);
    let legacy = "internal_package_names: [scoped-kit, legacy-kit, legacy-kit]\n";
    let nested = "package_policy:
  internal_package_names:
    - {name: scoped-kit, ecosystem: npm}
";
    let current = "    - {name: legacy-kit}\n";
    // Only the legacy documents also declare scoped-kit without a scope.
    for (id, yaml, protects_legacy, unscoped) in [
        ("omitted-v1", format!("{legacy}{nested}"), true, true),
        (
            "explicit-v1",
            format!("schema_version: 1\n{legacy}{nested}"),
            true,
            true,
        ),
        (
            "current-v2",
            format!("schema_version: 2\n{nested}{current}"),
            true,
            false,
        ),
        (
            "obsolete-at-v2",
            format!("schema_version: 2\n{legacy}{nested}"),
            false,
            false,
        ),
    ] {
        let issues = policy_validate::validate(&yaml);
        if protects_legacy {
            assert!(issues.is_empty(), "{id}: {issues:?}");
        } else {
            assert!(
                matches!(issues.as_slice(), [issue] if issue.level == IssueLevel::Warning
                    && issue.field.as_deref() == Some("internal_package_names")),
                "{id}: {issues:?}"
            );
        }
        fs::write(&org, &yaml).unwrap();
        let (raw, policy) = selected(&state, id, &org, PolicyScope::Org, COMMAND);
        assert_eq!(policy.schema_version, CURRENT_SCHEMA_VERSION, "{id}");
        let specs = &policy.package_policy.internal_package_names;
        let expected_specs = 1 + usize::from(protects_legacy) + usize::from(unscoped);
        assert_eq!(specs.len(), expected_specs, "{id}");
        assert_eq!(specs[0].ecosystem.as_deref(), Some("npm"), "{id}");
        let npm = dep_confusion::evaluate(Ecosystem::Npm, "scoped-kit", &policy);
        let pypi = dep_confusion::evaluate(Ecosystem::PyPI, "scoped-kit", &policy);
        assert!(npm.risk, "{id}: nested npm protection lost");
        assert_eq!(pypi.risk, unscoped, "{id}: wrong ecosystem coverage");
        assert_eq!(
            dep_confusion::evaluate(Ecosystem::PyPI, "legacy-kit", &policy).risk,
            protects_legacy,
            "{id}"
        );
        assert_decision(id, COMMAND, &raw, &policy, Action::Warn, None, false);
        assert_eq!(
            fs::read_to_string(&org).unwrap(),
            yaml,
            "{id}: policy rewritten"
        );
    }
}

#[test]
fn named_authority_and_repository_overlay_survive_migration() {
    let state = isolated();
    let cfg = &state.roots().xdg_config;
    let repo = state.roots().cwd.join(".tirith").join("policy.yaml");
    fs::create_dir(repo.parent().unwrap()).unwrap();
    fs::write(
        &repo,
        "scope: org\nstrict_warn: true\nallowlist: [docs.example.invalid]\n\
         approval_rules: [{rule_ids: [schemeless_to_sink], timeout_secs: 3, fallback: allow}]",
    )
    .unwrap();
    let (raw, policy) = selected(&state, "repo-only", &repo, PolicyScope::Repo, COMMAND);
    assert!(policy.allowlist.is_empty());
    assert!(policy.neutralized_fields.contains(&"allowlist"));
    assert_decision(
        "repo-only",
        COMMAND,
        &raw,
        &policy,
        Action::Warn,
        Some(("schemeless_to_sink", "block", 3)),
        true,
    );

    let user = cfg.join("tirith").join("policy.yml");
    fs::create_dir_all(user.parent().unwrap()).unwrap();
    fs::write(&user, "allowlist: [docs.example.invalid]").unwrap();
    let (raw, policy) = selected(&state, "user-plus-repo", &user, PolicyScope::User, COMMAND);
    assert_decision(
        "user-plus-repo",
        COMMAND,
        &raw,
        &policy,
        Action::Allow,
        None,
        false,
    );

    let org = org_path(&state);
    fs::write(
        &org,
        "strict_warn: false\nallow_bypass_env: false\n\
         approval_rules: [{rule_ids: [schemeless_to_sink], timeout_secs: 9, fallback: warn}]",
    )
    .unwrap();
    let (raw, policy) = selected(&state, "org-plus-repo", &org, PolicyScope::Org, COMMAND);
    assert!(!raw.bypass_available);
    assert_decision(
        "org-plus-repo",
        COMMAND,
        &raw,
        &policy,
        Action::Warn,
        Some(("schemeless_to_sink", "block", 9)),
        true,
    );
    let snapshot =
        EffectivePolicySnapshot::resolve_runtime_without_network(state.roots().cwd.to_str());
    assert_eq!(
        snapshot.field_provenance["strict_warn"]
            .effective_source
            .kind,
        "repo"
    );
    assert_eq!(
        snapshot.field_provenance["allow_bypass_env"]
            .effective_source
            .kind,
        "org"
    );
    assert!(snapshot.neutralized_settings.iter().any(|setting| {
        setting.field == "allowlist" && setting.source.path.as_deref() == repo.to_str()
    }));

    fs::write(&repo, "strict_warn: 'false'").unwrap();
    assert_refusal(
        &state,
        "invalid-repo",
        &repo,
        PolicyScope::Repo,
        "deserialize error:",
    );
}

#[test]
fn named_policy_byte_and_encoding_boundaries() {
    let state = isolated();
    let org = org_path(&state);
    const CAP: usize = 1024 * 1024;
    let mut bytes = b"strict_warn: true\n#".to_vec();
    bytes.resize(CAP + 1, b'x');
    for size in [CAP - 1, CAP] {
        fs::write(&org, &bytes[..size]).unwrap();
        let (raw, policy) = selected(&state, "within-cap", &org, PolicyScope::Org, COMMAND);
        assert_decision(
            "within-cap",
            COMMAND,
            &raw,
            &policy,
            Action::Warn,
            None,
            true,
        );
    }
    // One more comment byte is still valid YAML, but not an admissible file.
    fs::write(&org, &bytes).unwrap();
    assert_refusal(&state, "over-cap", &org, PolicyScope::Org, "TooLarge");
    fs::write(&org, b"strict_warn: true\n#\xff").unwrap();
    assert_refusal(
        &state,
        "bad-utf8",
        &org,
        PolicyScope::Org,
        "not valid UTF-8",
    );
}
