//! INV-20. Build this file unchanged as a tirith-core integration test in each
//! independent reader tree. The corpus is an external input, never included
//! from the tree under test. These are observations, not a compatibility vote.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{json, Value};
use tirith_core::clipboard::ClipboardSourceState;
use tirith_core::dep_confusion;
use tirith_core::engine::AnalysisContext;
use tirith_core::escalation::CallerContext;
use tirith_core::evaluation::{FrozenEvaluation, SessionEvidence};
use tirith_core::extract::ScanContext;
use tirith_core::policy::{Policy, PolicyDiagnosticCapture};
use tirith_core::policy_migrations::{detect_schema_version, migrate_forward};
use tirith_core::policy_snapshot::EffectivePolicySnapshot;
use tirith_core::policy_validate;
use tirith_core::session_warnings::{read_snapshot, SnapshotAvailability};
use tirith_core::threatdb::Ecosystem;
use tirith_core::tokenize::ShellType;
use tirith_core::util::read_text_no_follow_capped;
use tirith_test_support::GlobalStateGuard;

#[derive(Deserialize)]
struct Corpus {
    reader: BTreeMap<String, BTreeMap<String, String>>,
}

const CELLS: [(&str, &[&str]); 10] = [
    ("legacy_omitted", &["primary"]),
    ("legacy_valid", &["primary"]),
    ("legacy_malformed", &["primary", "blank"]),
    ("legacy_conflicting", &["primary", "duplicate"]),
    ("legacy_unknown_future", &["primary", "unknown"]),
    ("nested_omitted", &["primary"]),
    ("nested_valid", &["primary"]),
    ("nested_malformed", &["primary", "blank"]),
    ("nested_conflicting", &["primary", "duplicate"]),
    ("nested_unknown_future", &["primary", "unknown"]),
];

fn read(path: &Path) -> Vec<u8> {
    read_text_no_follow_capped(path, 1024 * 1024).expect("bounded reader input")
}

// Only the finite vocabulary of these public fixtures may leave the process.
// In particular, never serialize policies, issue messages, evidence, or paths.
fn label(value: &str) -> &str {
    match value {
        "schema_version"
        | "future_grant"
        | "internal_package_names[1]"
        | "package_policy.internal_package_names[1].name"
        | "schemeless_to_sink"
        | "tirith-effective-policy-unavailable"
        | "legacy-tool"
        | "shared"
        | "npm"
        | "warn"
        | "block"
        | "allow" => value,
        "   " => "blank",
        _ => panic!("unrecognized reader vocabulary"),
    }
}

fn source(path: Option<&str>, org: &Path) -> &'static str {
    match path {
        Some("fail-closed") => "fail_closed",
        Some(path) if Path::new(path) == org => "org_yaml",
        None => "absent",
        Some(_) => panic!("reader selected an unexpected authority"),
    }
}

// Null at the YAML boundary means no tree existed to migrate. Otherwise
// observe [detected version, first result, second result], with null for a
// rejected version or migration. Check atomicity including mapping order.
fn transition(yaml: &str) -> Value {
    let Ok(mut value) = serde_yaml::from_str::<serde_yaml::Value>(yaml) else {
        return Value::Null;
    };
    let before = serde_yaml::to_string(&value).unwrap();
    let from = detect_schema_version(&value).ok();
    if migrate_forward(&mut value).is_err() {
        assert!(
            serde_yaml::to_string(&value).unwrap() == before,
            "partial migration"
        );
        return json!([from, null, null]);
    }
    let first = detect_schema_version(&value).unwrap();
    let migrated = serde_yaml::to_string(&value).unwrap();
    migrate_forward(&mut value).expect("second migration");
    assert!(
        serde_yaml::to_string(&value).unwrap() == migrated,
        "unstable migration"
    );
    json!([from, first, detect_schema_version(&value).unwrap()])
}

fn rules(policy: &Policy) -> Value {
    let names: Vec<_> = policy
        .package_policy
        .internal_package_names
        .iter()
        .map(|spec| (label(&spec.name), spec.ecosystem.as_deref().map(label)))
        .collect();
    let approvals: Vec<_> = policy
        .approval_rules
        .iter()
        .map(|rule| {
            let ids: Vec<_> = rule.rule_ids.iter().map(|id| label(id)).collect();
            (ids, rule.timeout_secs, label(&rule.fallback))
        })
        .collect();
    let actions: BTreeMap<_, _> = policy
        .action_overrides
        .iter()
        .map(|(rule, action)| (label(rule), label(action)))
        .collect();
    json!({
        "schema_version": policy.schema_version,
        "fail_mode": policy.fail_mode,
        "strict_warn": policy.strict_warn,
        "allow_bypass_env": policy.allow_bypass_env,
        "allow_bypass_env_noninteractive": policy.allow_bypass_env_noninteractive,
        "approval_rules": approvals,
        "action_overrides": actions,
        "internal_package_names": names,
        "block_dependency_confusion": policy.package_policy.block_dependency_confusion,
    })
}

fn decision(snapshot: &EffectivePolicySnapshot, cwd: &Path, org: &Path, input: &str) -> Value {
    // Read the explicitly absent session, never a best-effort load that could
    // turn an unreadable or corrupt record into apparently empty history.
    let session = read_snapshot("policy-reader");
    assert_eq!(session.availability, SnapshotAvailability::Absent);
    let context = AnalysisContext {
        input: input.into(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(cwd.to_str().unwrap().into()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    };
    let result = FrozenEvaluation::capture(
        context,
        snapshot,
        CallerContext::Cli,
        None,
        SessionEvidence::Captured(Box::new(session.session.unwrap())),
    )
    .evaluate_current();
    let v = result.verdict;
    let findings: Vec<_> = v
        .findings
        .iter()
        .map(|f| {
            (
                f.rule_id,
                f.severity,
                f.custom_rule_id.as_deref().map(label),
            )
        })
        .collect();
    // The preview's typed decision covers acknowledgement, including an
    // approval prompt. It is not a strict execution draft or an authorization.
    json!({
        "source": source(v.policy_path_used.as_deref(), org),
        "findings": findings,
        "action": v.action,
        "decision": result.explanation.decision,
        "gaps": result.explanation.gaps,
        "bypass_available": v.bypass_available,
        "bypass_requested": v.bypass_requested,
        "bypass_honored": v.bypass_honored,
        "requires_approval": v.requires_approval,
        "approval_rule": v.approval_rule.as_deref().map(label),
        "approval_timeout_secs": v.approval_timeout_secs,
        "approval_fallback": v.approval_fallback.as_deref().map(label),
        "approval_description_present": v.approval_description.is_some(),
    })
}

fn observe(yaml: &str) -> Value {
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
    let cwd = &state.roots().cwd;
    fs::create_dir(cwd.join(".git")).unwrap();
    let folder = state.roots().policy.join(".tirith");
    fs::create_dir(&folder).unwrap();
    let org = folder.join("policy.yaml");
    fs::write(&org, yaml).unwrap();
    let intact = || {
        assert!(
            read(&org) == yaml.as_bytes(),
            "reader changed the org policy"
        )
    };
    let diagnostics = PolicyDiagnosticCapture::start();
    let versions = transition(yaml);
    let parsed = Policy::try_parse_yaml(yaml);
    let load = match &parsed {
        Ok(_) => "accepted",
        Err(error) if error.starts_with("yaml parse error:") => "yaml",
        Err(error) if error.starts_with("migration error:") => "migration",
        Err(error) if error.starts_with("deserialize error:") => "deserialize",
        Err(_) => "load_error",
    };
    let issues = policy_validate::validate(yaml);
    let validation: Vec<_> = issues
        .iter()
        .map(|issue| (issue.level, issue.field.as_deref().map(label)))
        .collect();
    let snapshot = EffectivePolicySnapshot::resolve_runtime_without_network(cwd.to_str());
    intact();
    let policy = &snapshot.policy;
    let provenance: BTreeMap<_, _> = [
        "strict_warn",
        "allow_bypass_env",
        "approval_rules",
        "action_overrides.schemeless_to_sink",
        "package_policy.internal_package_names",
    ]
    .into_iter()
    .map(|field| {
        let origin = snapshot.field_provenance.get(field).map(|entry| {
            let s = &entry.effective_source;
            (s.kind.as_str(), source(s.path.as_deref(), &org))
        });
        (field, origin)
    })
    .collect();
    let risks: BTreeMap<_, _> = ["legacy-tool", "shared", "public-tool"]
        .into_iter()
        .map(|name| {
            (
                name,
                json!({
                    "npm": dep_confusion::evaluate(Ecosystem::Npm, name, policy).risk,
                    "pypi": dep_confusion::evaluate(Ecosystem::PyPI, name, policy).risk,
                }),
            )
        })
        .collect();
    let clean = decision(&snapshot, cwd, &org, "printf sample");
    intact();
    let command = decision(&snapshot, cwd, &org, "curl docs.example.invalid/guide");
    intact();
    json!({
        "versions": versions,
        "load": load,
        "validation": validation,
        "parsed": parsed.as_ref().ok().map(rules),
        "scope": policy.scope.as_str(),
        "source": source(policy.path.as_deref(), &org),
        "provenance": provenance,
        "diagnostics": diagnostics.drain().len(),
        "effective": rules(policy),
        "risks": risks,
        "clean": clean,
        "command": command,
    })
}

#[test]
fn policy_reader_observations() {
    let path = PathBuf::from(std::env::var_os("TIRITH_READER_CORPUS").expect("explicit corpus"));
    assert!(path.is_absolute(), "absolute corpus path required");
    let bytes = read(&path);
    let corpus: Corpus = toml::from_str(std::str::from_utf8(&bytes).expect("UTF-8 corpus"))
        .unwrap_or_else(|_| panic!("invalid policy reader corpus"));
    assert_eq!(corpus.reader.len(), CELLS.len());
    let mut records = Vec::with_capacity(CELLS.len());
    for (id, names) in CELLS {
        let cell = &corpus.reader[id];
        assert_eq!(cell.len(), names.len(), "unexpected document set in {id}");
        let documents: BTreeMap<_, _> = names
            .iter()
            .map(|&name| (name, observe(&cell[name])))
            .collect();
        records.push(json!({"id": id, "documents": documents}));
    }
    assert!(read(&path) == bytes, "reader changed the input corpus");
    // Start on a fresh line even under libtest's single-threaded pretty output.
    println!();
    for record in records {
        println!("TIRITH_READER {record}");
    }
}
