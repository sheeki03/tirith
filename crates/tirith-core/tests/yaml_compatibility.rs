//! DEP-06: exercise the same workflow decisions with either workspace parser.
//! The policy loader and its authority checks live in policy_migration_contract.

use std::fs;
use std::path::Path;

use tirith_core::rules::cifile;
use tirith_core::rules::workflow_artifacts::{build_model, WorkflowTruncationReason};
use tirith_core::scan::{scan, CoverageGapKind, ScanConfig};
use tirith_core::verdict::{RuleId, Severity};
use tirith_test_support::GlobalStateGuard;

#[test]
fn workflow_permissions_resolve_aliases_but_do_not_apply_merge_keys() {
    let path = Path::new(".github/workflows/report.yml");
    for (permissions, broad) in [("*grant", true), ("{<<: *grant}", false)] {
        let workflow = format!(
            "grant: &grant {{contents: write}}\non: [workflow_run]\npermissions: read-all\n\
             jobs:\n  report:\n    permissions: {permissions}\n    steps: []\n"
        );
        let findings = cifile::check(&workflow, Some(path));
        // A parse failure must not be mistaken for a constrained grant.
        assert!(findings
            .iter()
            .any(|f| { f.rule_id == RuleId::WorkflowRunTrigger && f.severity == Severity::High }));
        assert_eq!(
            findings
                .iter()
                .any(|f| f.rule_id == RuleId::WorkflowExcessivePermissions),
            broad,
            "{permissions}"
        );
    }
}

// The explicit tag keeps the producer name a string, not a numeric ID.
const REPORT: &str = concat!(
    "name: Résumé\r\n",
    "on: {workflow_run: {workflows: [!!str 123]}}\r\n",
    "permissions: read-all\r\n",
    "jobs:\r\n",
    "  report:\r\n",
    "    runs-on: ubuntu-latest\r\n",
    "    steps:\r\n",
    "      - &show {run: echo ready}\r\n",
    "      - *show\r\n",
);

#[test]
fn workflow_budget_counts_source_bytes_and_expanded_steps() {
    let path = Path::new(".github/workflows/report.yaml");
    let complete = build_model(path, REPORT, 2);
    assert_eq!(complete.source_bytes(), REPORT.len());
    assert_eq!(complete.step_count(), 2);
    assert!(!complete.steps_truncated());

    let partial = build_model(path, REPORT, 1);
    assert_eq!(partial.step_count(), 1);
    assert!(partial
        .truncation_reasons()
        .eq([WorkflowTruncationReason::StepBudgetExhausted]));
}

#[test]
fn scanner_downgrades_only_when_every_workflow_is_readable_and_unambiguous() {
    let mut state = GlobalStateGuard::new().unwrap();
    state.remove_env("TIRITH_SERVER_URL");
    state.remove_env("TIRITH_API_KEY");
    let root = &state.roots().cwd;
    fs::create_dir(root.join(".git")).unwrap();
    let workflows = root.join(".github/workflows");
    fs::create_dir_all(&workflows).unwrap();
    let report = workflows.join("report.yaml");
    let sibling = workflows.join("ci.yml");
    fs::write(&report, REPORT).unwrap();
    let config = ScanConfig {
        path: root.clone(),
        recursive: true,
        fail_on: Severity::High,
        ignore_patterns: Vec::new(),
        include_patterns: Vec::new(),
        exclude_patterns: Vec::new(),
        max_files: None,
    };

    let prefix =
        b"name: '123'\non: push\njobs:\n  ci:\n    steps:\n      - uses: example/format@v1\n";
    let cases: &[(&[u8], Severity, bool)] = &[
        (b"# readable\n", Severity::Medium, false),
        (b"'on': [push]\n", Severity::High, false),
        (b"permissions: {a: read, a: write}\n", Severity::High, false),
        (b"permissions: *missing\n", Severity::High, false),
        (b"---\non: push\n", Severity::High, false),
        (b"# bad UTF-8: \xff\n", Severity::High, true),
        (b"# embedded NUL: \0\n", Severity::High, true),
    ];
    for &(suffix, trigger, binary) in cases {
        fs::write(&sibling, [prefix.as_slice(), suffix].concat()).unwrap();
        let result = scan(&config);
        let severity = |path: &Path, rule| {
            result
                .file_results
                .iter()
                .filter(|file| file.path == path)
                .flat_map(|file| &file.findings)
                .find(|finding| finding.rule_id == rule)
                .map(|finding| finding.severity)
        };
        assert_eq!(
            severity(&report, RuleId::WorkflowRunTrigger),
            Some(trigger),
            "{suffix:?}"
        );
        // Malformed text still receives line checks. Binary input must be
        // reported as a coverage gap instead of going through lossy decoding.
        assert_eq!(
            severity(&sibling, RuleId::WorkflowUnpinnedAction),
            (!binary).then_some(Severity::Medium),
            "{suffix:?}"
        );
        if binary {
            assert!(matches!(result.coverage_gaps.as_slice(), [gap]
                if gap.kind == CoverageGapKind::Unsupported
                    && gap.primary_path() == Some(sibling.as_path())));
        } else {
            assert!(result.coverage_gaps.is_empty(), "{suffix:?}");
        }
    }
}
