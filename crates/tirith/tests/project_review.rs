//! Product review never starts selected project tooling or follows project links.
use serde_json::Value;
use std::process::Command;
use tirith_test_support::GlobalStateGuard;

fn fixture() -> GlobalStateGuard {
    let mut state = GlobalStateGuard::new().unwrap();
    state.set_env("TIRITH_OFFLINE", "1");
    for key in ["SUDO_USER", "SUDO_UID", "TIRITH_POLICY_ROOT"] {
        state.remove_env(key);
    }
    std::fs::create_dir(state.roots().cwd.join(".git")).unwrap();
    state
}

fn review_command(state: &GlobalStateGuard, paths: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tirith"));
    state.apply_to_command(&mut command);
    command.arg("review");
    for path in paths {
        command.args(["--path", path]);
    }
    command
}

fn run(state: &GlobalStateGuard, paths: &[&str]) -> (i32, Value) {
    let output = review_command(state, paths).arg("--json").output().unwrap();
    let value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("expected review JSON: {e}; {output:?}"));
    (output.status.code().unwrap(), value)
}

#[test]
fn malformed_local_package_policy_refuses_without_scoring_or_running_tooling() {
    let state = fixture();
    let root = &state.roots().cwd;
    let config = tirith_core::policy::config_dir().unwrap();
    std::fs::create_dir_all(&config).unwrap();
    let policy = config.join("policy.yaml");
    let manifest = root.join("package.json");
    let body =
        r#"{"dependencies":{"review-tool":"1.0.0"},"scripts":{"install":"touch never-created"}}"#;
    std::fs::write(&manifest, body).unwrap();
    let invalid = "schema_version: 1\ninternal_package_names: [review-tool, false]\n";
    std::fs::write(&policy, invalid).unwrap();
    let paths = ["package.json"];
    let (code, refused) = run(&state, &paths);
    assert_eq!(code, 1, "{refused}");
    assert_eq!(refused["kind"], "project_review_error");
    assert_eq!(refused["status"], "refused");
    assert_eq!(refused["analysis_incomplete"], true);
    assert_eq!(refused["executed"], false);
    assert_eq!(refused["execution_permitted"], false);
    assert_eq!(refused["coverage"]["registry_network"], "not_requested");
    assert!(refused.get("report_id").is_none());
    assert!(refused.get("files").is_none());
    assert!(!refused.to_string().contains("review-tool"));
    let message = refused["message"].as_str().unwrap();
    assert!(message.contains("effective policy is unavailable"));
    let human = review_command(&state, &paths).output().unwrap();
    assert_eq!(human.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&human.stderr).contains(message));
    assert_eq!(std::fs::read_to_string(&policy).unwrap(), invalid);
    assert_eq!(std::fs::read_to_string(&manifest).unwrap(), body);
    assert!(!root.join("never-created").exists());
    assert!(!root.join("node_modules").exists());

    let valid = "schema_version: 1\nfail_mode: closed\ninternal_package_names: [review-tool]\n\
                 package_policy: {warn_aggregate_score: 0, block_aggregate_score: 0}\n";
    std::fs::write(&policy, valid).unwrap();
    let (code, report) = run(&state, &paths);
    assert_eq!(code, 2, "{report}");
    let file = &report["files"][0];
    assert_eq!(file["dependencies"][0]["name"], "review-tool");
    assert!(file["findings"].as_array().unwrap().iter().any(|finding| {
        finding["rule_id"] == "threat_suspicious_package" && finding["severity"] == "HIGH"
    }));
    assert_eq!(std::fs::read_to_string(&policy).unwrap(), valid);
    assert!(!root.join("never-created").exists());
}
#[test]
fn selected_project_review_is_offline_bounded_and_inert() {
    let state = fixture();
    let root = &state.roots().cwd;
    std::fs::write(root.join("package.json"),r#"{"name":"fixture","scripts":{"install":"touch never-created"},"dependencies":{"left-pad":"1.3.0"}}"#).unwrap();
    let (code, report) = run(&state, &["package.json"]);
    assert_eq!(code, 2, "{report}");
    assert_eq!(report["executed"], false);
    assert_eq!(report["files"].as_array().unwrap().len(), 1);
    assert_eq!(report["files"][0]["dependency_count"], 1);
    assert_eq!(report["coverage"]["registry_network"], "not_requested");
    assert!(!root.join("never-created").exists());
    assert!(!root.join("node_modules").exists());
    assert!(report.to_string().len() < 256 * 1024);
    assert_eq!(run(&state, &["../outside"]).0, 1);
}
#[test]
fn current_local_privacy_preserves_review_protocol() {
    let state = fixture();
    let config = tirith_core::policy::config_dir().unwrap();
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("policy.yaml"), "dlp_custom_patterns: ['.+']\n").unwrap();
    std::fs::write(
        state.roots().cwd.join(".mcp.json"),
        r#"{"mcpServers":{"private-server-name":{"command":"private-command-name"}}}"#,
    )
    .unwrap();
    let (_, report) = run(&state, &[".mcp.json"]);
    assert_eq!(report["kind"], "project_review");
    assert_eq!(report["files"][0]["status"], "inspected");
    assert_eq!(report["files"][0]["servers"][0]["transport"], "stdio");
    assert!(!report.to_string().contains("private-server-name"));
    assert!(!report.to_string().contains("private-command-name"));
    assert_eq!(report["redaction"]["effective_runtime_policy"], false);
}
