//! Profile changes use the same durable operation service as other controls.
use std::process::{Command, Output};

use serde_json::Value;
use tirith_test_support::GlobalStateGuard;

fn run(state: &GlobalStateGuard, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tirith"));
    state.apply_to_command(&mut command);
    command
        .current_dir(&state.roots().cwd)
        .args(args)
        .output()
        .unwrap()
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn state() -> GlobalStateGuard {
    let mut state = GlobalStateGuard::new().unwrap();
    state.remove_env("TIRITH_POLICY_ROOT");
    state.remove_env("SUDO_USER");
    state.remove_env("SUDO_UID");
    state
}

#[test]
fn preview_is_read_only_and_apply_targets_personal_policy() {
    let state = state();
    let config = tirith_core::policy::config_dir().unwrap();
    let policy = config.join("policy.yaml");
    let repo = state.roots().cwd.join(".tirith");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(state.roots().cwd.join(".git")).unwrap();
    let repo_policy = "paranoia: 3\nstrict_warn: true\n";
    std::fs::write(repo.join("policy.yaml"), repo_policy).unwrap();
    let preview = success(run(
        &state,
        &["policy", "profile", "balanced", "--dry-run", "--json"],
    ));
    assert_eq!(preview["applied"], false);
    assert!(!policy.exists());
    let applied = success(run(&state, &["policy", "profile", "balanced", "--json"]));
    assert_eq!(applied["state"], "completed");
    let document: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&policy).unwrap()).unwrap();
    assert_eq!(
        document["protection_profile"]["name"].as_str(),
        Some("balanced")
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("policy.yaml")).unwrap(),
        repo_policy
    );
    let effective = success(run(&state, &["policy", "effective", "--runtime", "--json"]));
    assert_eq!(effective["policy"]["paranoia"], 3);
    assert_eq!(effective["policy"]["strict_warn"], true);
    let id = applied["operation_id"].as_str().unwrap();
    assert!(uuid::Uuid::parse_str(id).is_ok());
    let retry = success(run(
        &state,
        &["policy", "operation", id, "--action", "apply", "--json"],
    ));
    assert_eq!(retry["operation_id"], id);
    assert_eq!(retry["state"], "completed");
}

#[test]
fn reset_preserves_custom_settings_and_undo_preserves_unrelated_edits() {
    let state = state();
    let config = tirith_core::policy::config_dir().unwrap();
    std::fs::create_dir_all(&config).unwrap();
    let path = config.join("policy.yaml");
    std::fs::write(
        &path,
        "severity_overrides:\n  non_standard_port: HIGH\ncustom_operator_note: keep-me\n",
    )
    .unwrap();
    let applied = success(run(&state, &["policy", "profile", "balanced", "--json"]));
    let mut current: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        current["severity_overrides"]["non_standard_port"].as_str(),
        Some("HIGH")
    );
    current["another_operator_note"] = "preserve-this-too".into();
    std::fs::write(&path, serde_yaml::to_string(&current).unwrap()).unwrap();
    let id = applied["operation_id"].as_str().unwrap();
    let undone = success(run(
        &state,
        &["policy", "operation", id, "--action", "undo", "--json"],
    ));
    assert_eq!(undone["state"], "undone");
    assert_eq!(undone["recovery"], cfg!(windows));
    let undone: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        undone["another_operator_note"].as_str(),
        Some("preserve-this-too")
    );
    assert_eq!(undone["custom_operator_note"].as_str(), Some("keep-me"));
    assert_eq!(
        undone["severity_overrides"]["non_standard_port"].as_str(),
        Some("HIGH")
    );
    assert!(undone.get("protection_profile").is_none());
    success(run(&state, &["policy", "profile", "balanced", "--json"]));
    success(run(&state, &["policy", "profile", "reset", "--json"]));
    let reset: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        reset["severity_overrides"]["non_standard_port"].as_str(),
        Some("HIGH")
    );
    assert_eq!(
        reset["another_operator_note"].as_str(),
        Some("preserve-this-too")
    );
    assert!(reset.get("protection_profile").is_none());
}

#[test]
fn profile_respects_yml_and_yaml_precedence_without_shadowing_settings() {
    let state = state();
    let config = tirith_core::policy::config_dir().unwrap();
    std::fs::create_dir_all(&config).unwrap();
    let yml = config.join("policy.yml");
    let yaml = config.join("policy.yaml");
    std::fs::write(&yml, "custom_operator_note: preserve-yml\n").unwrap();
    success(run(&state, &["policy", "profile", "balanced", "--json"]));
    assert!(!yaml.exists(), "must not shadow an existing yml policy");
    let content = std::fs::read_to_string(&yml).unwrap();
    assert!(content.contains("preserve-yml"));
    assert!(content.contains("protection_profile"));
    std::fs::write(&yaml, "custom_operator_note: preferred-yaml\n").unwrap();
    success(run(&state, &["policy", "profile", "strict", "--json"]));
    assert_eq!(std::fs::read_to_string(&yml).unwrap(), content);
    let content = std::fs::read_to_string(&yaml).unwrap();
    assert!(content.contains("preferred-yaml"));
    assert!(content.contains("strict"));
}

#[cfg(unix)]
#[test]
fn dangling_preferred_policy_is_refused_without_modifying_fallback() {
    let state = state();
    let config = tirith_core::policy::config_dir().unwrap();
    std::fs::create_dir_all(&config).unwrap();
    let yml = config.join("policy.yml");
    std::fs::write(&yml, "paranoia: 3\n").unwrap();
    std::os::unix::fs::symlink(config.join("missing"), config.join("policy.yaml")).unwrap();
    let result = run(&state, &["policy", "profile", "balanced", "--json"]);
    assert!(!result.status.success());
    assert_eq!(std::fs::read_to_string(yml).unwrap(), "paranoia: 3\n");
}

#[test]
fn unselected_user_dlp_protects_profile_validation_errors_before_preview_exists() {
    let mut state = state();
    let org_root = state.roots().policy.clone();
    state.set_env("TIRITH_POLICY_ROOT", &org_root);
    let org = org_root.join(".tirith");
    let config = tirith_core::policy::config_dir().unwrap();
    std::fs::create_dir_all(&org).unwrap();
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(org.join("policy.yaml"), "paranoia: 2\n").unwrap();
    let original = "dlp_custom_patterns: [PROFILE_PRIVATE]\nfail_mode: PROFILE_PRIVATE\n";
    let user = config.join("policy.yml");
    std::fs::write(&user, original).unwrap();
    let result = run(
        &state,
        &["policy", "profile", "balanced", "--dry-run", "--json"],
    );
    assert!(!result.status.success());
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!output.contains("PROFILE_PRIVATE"), "{output}");
    assert!(
        output.contains("REDACTED"),
        "validation error should be useful after redaction: {output}"
    );
    assert_eq!(std::fs::read_to_string(&user).unwrap(), original);
    assert!(!config.join("policy.yaml").exists());
}

#[test]
fn explicit_equal_profile_setting_survives_later_profile_reset() {
    let state = state();
    success(run(&state, &["policy", "profile", "strict", "--json"]));
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    let before = std::fs::read(&path).unwrap();
    let preview = success(run(
        &state,
        &[
            "policy",
            "setting",
            "strict_warn",
            "true",
            "--dry-run",
            "--json",
        ],
    ));
    assert_eq!(preview["kind"], "personal_setting_preview");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let changed = success(run(
        &state,
        &["policy", "setting", "strict_warn", "true", "--json"],
    ));
    assert_eq!(changed["state"], "completed");
    assert_eq!(changed["recovery"], cfg!(windows));
    let document: serde_yaml::Value =
        serde_yaml::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(!document["protection_profile"]["owned_fields"]
        .as_sequence()
        .unwrap()
        .iter()
        .any(|field| field.as_str() == Some("strict_warn")));
    success(run(&state, &["policy", "profile", "reset", "--json"]));
    let document: serde_yaml::Value =
        serde_yaml::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(document["strict_warn"], true);
    assert!(document.get("protection_profile").is_none());
}

#[test]
fn preview_controls_match_effective_snapshot_without_writing_policy() {
    let mut state = state();
    let org_root = state.roots().policy.clone();
    state.set_env("TIRITH_POLICY_ROOT", &org_root);
    let org = org_root.join(".tirith");
    std::fs::create_dir_all(&org).unwrap();
    std::fs::write(org.join("policy.yaml"), "paranoia: 2\n").unwrap();
    let personal = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    let effective = success(run(&state, &["policy", "effective", "--runtime", "--json"]));
    let setting = success(run(
        &state,
        &[
            "policy",
            "setting",
            "strict_warn",
            "true",
            "--dry-run",
            "--json",
        ],
    ));
    assert_eq!(
        setting["control"],
        effective["personal_controls"]["strict_warn"]
    );
    assert_eq!(setting["control"]["effective_source"]["kind"], "default");
    assert_eq!(
        setting["control"]["personal_authority"]["state"],
        "overridden"
    );
    assert_eq!(
        setting["effective_after"],
        "requires_apply_and_fresh_readback"
    );
    let profile = success(run(
        &state,
        &["policy", "profile", "strict", "--dry-run", "--json"],
    ));
    for change in profile["field_changes"].as_array().unwrap() {
        let field = change["field"].as_str().unwrap();
        assert_eq!(change["control"]["field"], field);
        assert_eq!(
            change["control"]["personal_authority"]["state"],
            "overridden"
        );
        let control = effective["personal_controls"]
            .get(field)
            .expect("each changed profile field needs effective readback");
        assert_eq!(&change["control"], control);
    }
    assert!(
        !personal.exists(),
        "display previews must not write personal policy"
    );
    let unset = success(run(
        &state,
        &[
            "policy",
            "setting",
            "rule_severity",
            "HIGH",
            "--rule",
            "curl_pipe_shell",
            "--dry-run",
            "--json",
        ],
    ));
    assert_eq!(
        unset["control"],
        effective["personal_controls"]["severity_overrides.curl_pipe_shell"]
    );
    assert!(unset["control"]["effective_value"].is_null());
    assert_eq!(unset["control"]["effective_source"]["kind"], "not_set");
}

#[test]
fn personal_setting_undo_preserves_unrelated_changes_and_typed_limits() {
    let state = state();
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "strict_warn: true\ncustom_operator_note: before\n").unwrap();
    let changed = success(run(
        &state,
        &["policy", "setting", "strict_warn", "false", "--json"],
    ));
    let mut document: serde_yaml::Value =
        serde_yaml::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    document["custom_operator_note"] = "after".into();
    std::fs::write(&path, serde_yaml::to_string(&document).unwrap()).unwrap();
    let undone = success(run(
        &state,
        &[
            "policy",
            "operation",
            changed["operation_id"].as_str().unwrap(),
            "--action",
            "undo",
            "--json",
        ],
    ));
    assert_eq!(undone["state"], "undone");
    assert_eq!(undone["recovery"], cfg!(windows));
    let document: serde_yaml::Value =
        serde_yaml::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(document["strict_warn"], true);
    assert_eq!(document["custom_operator_note"], "after");
    let before = std::fs::read(&path).unwrap();
    assert!(
        !run(&state, &["policy", "setting", "paranoia", "0", "--json"])
            .status
            .success()
    );
    assert!(!run(
        &state,
        &["policy", "setting", "strict_warn", "maybe", "--json"]
    )
    .status
    .success());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    success(run(
        &state,
        &["policy", "setting", "paranoia", "4", "--dry-run", "--json"],
    ));
}

#[test]
fn empty_personal_document_accepts_a_typed_setting_without_shadowing() {
    let state = state();
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "  \n").unwrap();
    let changed = success(run(
        &state,
        &["policy", "setting", "strict_warn", "true", "--json"],
    ));
    assert_eq!(changed["state"], "completed");
    assert_eq!(changed["recovery"], cfg!(windows));
    assert!(!path.with_file_name("policy.yaml").exists());
    let doc: serde_yaml::Value = serde_yaml::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(doc["strict_warn"], true);
}

#[test]
fn profile_and_setting_edits_keep_comments_and_undo_restores_exact_bytes() {
    let state = state();
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = "# My tirith policy -- keep these notes\n\n# Why: I review every pipe.\nstrict_warn: false   # set by hand\n\ncustom_operator_note: 'keep my quoting'\nseverity_overrides:\n  # chosen after an incident\n  non_standard_port: HIGH\n";
    std::fs::write(&path, original).unwrap();

    let profile = success(run(&state, &["policy", "profile", "balanced", "--json"]));
    let after_profile = std::fs::read_to_string(&path).unwrap();
    for kept in [
        "# My tirith policy -- keep these notes\n\n# Why: I review every pipe.\n",
        "custom_operator_note: 'keep my quoting'\nseverity_overrides:\n  # chosen after an incident\n  non_standard_port: HIGH\n",
    ] {
        assert!(after_profile.contains(kept), "{after_profile}");
    }
    let setting = success(run(
        &state,
        &["policy", "setting", "strict_warn", "true", "--json"],
    ));
    let after_setting = std::fs::read_to_string(&path).unwrap();
    assert!(
        after_setting.contains("\nstrict_warn: true   # set by hand\n"),
        "{after_setting}"
    );
    assert!(
        after_setting.contains("# My tirith policy -- keep these notes\n"),
        "{after_setting}"
    );

    let undo = |id: &Value| {
        success(run(
            &state,
            &[
                "policy",
                "operation",
                id.as_str().unwrap(),
                "--action",
                "undo",
                "--json",
            ],
        ))
    };
    undo(&setting["operation_id"]);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), after_profile);
    undo(&profile["operation_id"]);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

/// The package lookup and refresh settings live under `threat_intel`, next to
/// keys that only the user writes. A change touches its own line, and undo
/// restores every byte.
#[test]
fn threat_intel_settings_keep_the_rest_of_the_block_and_undo_restores_it() {
    let state = state();
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = "# my notes\nthreat_intel:\n  # why: we use this feed\n  phishing_army_enabled: true\n  osv_enabled: true   # set by hand\n\nparanoia: 2   # keep\n";
    std::fs::write(&path, original).unwrap();

    let set = |name: &str, value: &str| {
        let changed = success(run(&state, &["policy", "setting", name, value, "--json"]));
        assert_eq!(changed["state"], "completed", "{name}");
        changed["operation_id"].as_str().unwrap().to_string()
    };
    let osv = set("osv_enabled", "false");
    let after_osv = original.replace(
        "osv_enabled: true   # set by hand",
        "osv_enabled: false   # set by hand",
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), after_osv);
    let deps_dev = set("deps_dev_enabled", "false");
    let hours = set("auto_update_hours", "720");

    let changed = std::fs::read_to_string(&path).unwrap();
    for line in after_osv.lines() {
        assert!(changed.contains(line), "{line:?} is missing: {changed}");
    }
    let document: serde_yaml::Value = serde_yaml::from_str(&changed).unwrap();
    let block = &document["threat_intel"];
    assert_eq!(block["osv_enabled"], false);
    assert_eq!(block["deps_dev_enabled"], false);
    assert_eq!(block["auto_update_hours"], 720);
    assert_eq!(block["phishing_army_enabled"], true);
    assert_eq!(document["paranoia"], 2);

    let effective = success(run(&state, &["policy", "effective", "--runtime", "--json"]));
    let controls = &effective["personal_controls"];
    for (field, value) in [
        ("threat_intel.osv_enabled", serde_json::json!(false)),
        ("threat_intel.deps_dev_enabled", serde_json::json!(false)),
        ("threat_intel.auto_update_hours", serde_json::json!(720)),
    ] {
        assert_eq!(controls[field]["effective_value"], value, "{field}");
        assert_eq!(controls[field]["effective_source"]["kind"], "user");
    }

    for (name, value) in [
        ("auto_update_hours", "721"),
        ("auto_update_hours", "1.5"),
        ("auto_update_hours", "24h"),
        ("auto_update_hours", "true"),
    ] {
        let output = run(&state, &["policy", "setting", name, value]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{value}: {stderr}");
        assert!(
            stderr.contains("auto_update_hours must be a whole number from 0 to 720"),
            "{value}: {stderr}"
        );
    }
    for name in ["osv_enabled", "deps_dev_enabled"] {
        let output = run(&state, &["policy", "setting", name, "0"]);
        assert!(!output.status.success(), "{name}");
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), changed);

    for id in [hours, deps_dev, osv] {
        let undone = success(run(
            &state,
            &["policy", "operation", &id, "--action", "undo", "--json"],
        ));
        assert_eq!(undone["state"], "undone");
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

/// `osv_enabled false` ends the OSV lookups of `tirith check`: a saved OSV
/// answer is no longer read, and a missing one is no gap. With the setting on,
/// the same command is blocked, or warns about the missing answer.
#[test]
fn osv_setting_off_makes_no_osv_lookup() {
    use sha2::Digest as _;
    let state = state();
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    // Only OSV is under test here, so the other service stays off.
    std::fs::write(&path, "threat_intel:\n  deps_dev_enabled: false\n").unwrap();
    let digest = format!(
        "{:x}",
        sha2::Sha256::digest(b"osv:npm:tirith-setting-pkg:1.0.0")
    );
    let cache = tirith_core::policy::state_dir()
        .unwrap()
        .join("threatdb-api-cache");
    std::fs::create_dir_all(&cache).unwrap();
    let answer = cache.join(format!("osv-{}.json", &digest[..32]));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    std::fs::write(
        &answer,
        serde_json::json!({"fetched_at": now, "value": {"vulns": [
            {"id": "MAL-0000-00002", "aliases": [], "summary": "fixture", "references": []}
        ]}})
        .to_string(),
    )
    .unwrap();
    let check = || {
        let output = run(
            &state,
            &[
                "check",
                "--offline",
                "--no-daemon",
                "--non-interactive",
                "--format",
                "json",
                "--shell",
                "posix",
                "--",
                "npm install tirith-setting-pkg@1.0.0",
            ],
        );
        let verdict: Value = serde_json::from_slice(&output.stdout).unwrap();
        let has = |rule: &str| {
            verdict["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["rule_id"] == rule)
        };
        (
            verdict["action"] == "block",
            has("threat_osv_vulnerable"),
            has("package_lookup_incomplete"),
        )
    };
    let set = |value: &str| {
        success(run(
            &state,
            &["policy", "setting", "osv_enabled", value, "--json"],
        ))
    };

    let (blocked, vulnerable, _) = check();
    assert!(blocked && vulnerable);
    set("false");
    assert_eq!(check(), (false, false, false));

    // Without a saved answer, only a check that asks OSV has a gap to report.
    std::fs::remove_file(&answer).unwrap();
    assert_eq!(check(), (false, false, false));
    set("true");
    assert_eq!(check(), (false, false, true));
}

/// The first `threat_intel` setting creates the block, and undo removes it.
#[test]
fn threat_intel_setting_creates_a_missing_block_and_undo_removes_it() {
    let state = state();
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = "# my notes\nparanoia: 2\n";
    std::fs::write(&path, original).unwrap();
    let changed = success(run(
        &state,
        &["policy", "setting", "auto_update_hours", "0", "--json"],
    ));
    let after = std::fs::read_to_string(&path).unwrap();
    assert!(after.starts_with(original), "{after}");
    let document: serde_yaml::Value = serde_yaml::from_str(&after).unwrap();
    assert_eq!(document["threat_intel"]["auto_update_hours"], 0);
    success(run(
        &state,
        &[
            "policy",
            "operation",
            changed["operation_id"].as_str().unwrap(),
            "--action",
            "undo",
            "--json",
        ],
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

/// Inside a project with its own policy, the setting still changes the personal
/// policy. (`tirith iac require-plan-before-apply on` edits the project's file.)
#[test]
fn saved_plan_setting_changes_the_personal_policy_not_the_project() {
    let state = state();
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let original = "# my notes\nstrict_warn: false\n";
    std::fs::write(&path, original).unwrap();
    let cwd = &state.roots().cwd;
    std::fs::create_dir_all(cwd.join(".git")).unwrap();
    std::fs::create_dir_all(cwd.join(".tirith")).unwrap();
    let project = cwd.join(".tirith/policy.yaml");
    std::fs::write(&project, "paranoia: 2\n").unwrap();

    let changed = success(run(
        &state,
        &[
            "policy",
            "setting",
            "iac_require_plan_before_apply",
            "true",
            "--json",
        ],
    ));
    assert_eq!(changed["state"], "completed");
    let document: serde_yaml::Value =
        serde_yaml::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(document["iac_require_plan_before_apply"], true);
    assert_eq!(std::fs::read_to_string(&project).unwrap(), "paranoia: 2\n");
    let effective = success(run(&state, &["policy", "effective", "--runtime", "--json"]));
    let control = &effective["personal_controls"]["iac_require_plan_before_apply"];
    assert_eq!(control["effective_value"], true);
    assert_eq!(control["effective_source"]["kind"], "user");

    success(run(
        &state,
        &[
            "policy",
            "operation",
            changed["operation_id"].as_str().unwrap(),
            "--action",
            "undo",
            "--json",
        ],
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn setting_under_a_flow_style_parent_is_refused_with_a_diff_and_no_write() {
    let state = state();
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    // The credential sorts right before `scan` in the normalized document; the
    // refusal must show the owned field only, never neighbouring values.
    let original = "# compact on purpose\npolicy_server_api_key: sk-live-SECRET123abc\n\
                    scan: {require_complete: false}\n";
    std::fs::write(&path, original).unwrap();
    let output = run(
        &state,
        &["policy", "setting", "scan_require_complete", "true"],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("cannot change `scan.require_complete` in place"),
        "{stderr}"
    );
    assert!(stderr.contains("\n- "), "{stderr}");
    assert!(
        stderr.contains("\n+   require_complete: true\n"),
        "{stderr}"
    );
    assert!(!stderr.contains("SECRET123"), "{stderr}");
    assert!(!stderr.contains("policy_server"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
}

/// A preview must not promise a change the real run refuses: `--dry-run` runs
/// the same in-place preflight as the plan and reports the same refusal.
#[test]
fn dry_run_reports_the_in_place_refusal_the_real_run_would_hit() {
    let state = state();
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let cases: [(&str, &[&str], &str); 2] = [
        (
            "severity_overrides: {shortened_url: low}\n",
            &[
                "policy",
                "setting",
                "rule_severity",
                "high",
                "--rule",
                "plain_http_to_sink",
            ],
            "cannot change `severity_overrides.plain_http_to_sink` in place",
        ),
        (
            "action_overrides: {shortened_url: warn}\n",
            &["policy", "profile", "strict"],
            "cannot change `action_overrides.",
        ),
    ];
    for (original, args, refusal) in cases {
        std::fs::write(&path, original).unwrap();
        for extra in [
            &["--dry-run", "--json"][..],
            &["--dry-run"][..],
            &["--json"][..],
        ] {
            let mut command = args.to_vec();
            command.extend_from_slice(extra);
            let output = run(&state, &command);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success(), "{command:?}: {stderr}");
            assert!(stderr.contains(refusal), "{command:?}: {stderr}");
            assert!(output.stdout.is_empty(), "{command:?}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        }
    }
    // A block-style file still previews and applies normally.
    std::fs::write(&path, "severity_overrides:\n  shortened_url: low\n").unwrap();
    let preview = success(run(
        &state,
        &[
            "policy",
            "setting",
            "rule_severity",
            "high",
            "--rule",
            "plain_http_to_sink",
            "--dry-run",
            "--json",
        ],
    ));
    assert_eq!(preview["kind"], "personal_setting_preview");
    let preview = success(run(
        &state,
        &["policy", "profile", "strict", "--dry-run", "--json"],
    ));
    assert_eq!(preview["kind"], "profile_preview");
}

/// Without `--json`, `policy setting` prints human text, never the JSON object.
#[test]
fn setting_without_json_prints_human_text() {
    let state = state();
    let human = |args: &[&str]| {
        let output = run(&state, args);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            serde_json::from_str::<Value>(&stdout).is_err(),
            "human mode printed JSON: {stdout}"
        );
        stdout
    };
    let preview = human(&["policy", "setting", "strict_warn", "true", "--dry-run"]);
    assert!(
        preview.starts_with("Setting preview (not applied): strict_warn: (unset) -> true\n"),
        "{preview}"
    );
    let applied = human(&["policy", "setting", "strict_warn", "true"]);
    assert!(applied.starts_with("Operation "), "{applied}");
    assert!(applied.contains(": completed"), "{applied}");
    assert!(
        applied.contains("  Inspect: tirith policy operation "),
        "{applied}"
    );
    let unchanged = human(&["policy", "setting", "strict_warn", "true"]);
    assert!(unchanged.starts_with("Operation "), "{unchanged}");
    assert!(unchanged.contains("  No settings changed"), "{unchanged}");
    // `--json` keeps the machine-readable object.
    let json = success(run(
        &state,
        &["policy", "setting", "strict_warn", "true", "--json"],
    ));
    assert_eq!(json["no_op"], true);
}

/// A policy file saved with a UTF-8 byte-order mark (PowerShell 5.1
/// `Set-Content -Encoding UTF8`, older Notepad) is edited in place like any
/// other block-style file, and undo restores the exact bytes. The mark is kept
/// unless serde_yaml (and so the policy loader) could not read the edited
/// file with it: a mark right before several keys reads as several documents.
#[test]
fn byte_order_mark_policy_is_edited_in_place_and_undo_restores_exact_bytes() {
    let state = state();
    let path = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let undo = |id: &Value| {
        success(run(
            &state,
            &[
                "policy",
                "operation",
                id.as_str().unwrap(),
                "--action",
                "undo",
                "--json",
            ],
        ))
    };
    let loads = || {
        let output = run(&state, &["policy", "validate"]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };

    for original in ["\u{feff}# mine\nparanoia: 2\n", "\u{feff}paranoia: 2\n"] {
        std::fs::write(&path, original).unwrap();
        let setting = success(run(
            &state,
            &["policy", "setting", "paranoia", "3", "--json"],
        ));
        let after_setting = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            after_setting,
            original.replace("paranoia: 2", "paranoia: 3")
        );
        loads();

        let preview = success(run(
            &state,
            &["policy", "profile", "balanced", "--dry-run", "--json"],
        ));
        assert_eq!(preview["kind"], "profile_preview");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), after_setting);
        let profile = success(run(&state, &["policy", "profile", "balanced", "--json"]));
        let after_profile = std::fs::read_to_string(&path).unwrap();
        assert!(
            after_profile.matches('\u{feff}').count() <= 1,
            "{after_profile:?}"
        );
        assert_eq!(
            after_profile.matches("paranoia:").count(),
            1,
            "{after_profile:?}"
        );
        if original.contains("# mine") {
            assert!(
                after_profile.starts_with("\u{feff}# mine\n"),
                "{after_profile:?}"
            );
        }
        loads();

        undo(&profile["operation_id"]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), after_setting);
        undo(&setting["operation_id"]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        let reset = success(run(
            &state,
            &["policy", "setting", "paranoia", "reset", "--json"],
        ));
        let after_reset = std::fs::read_to_string(&path).unwrap();
        assert!(after_reset.starts_with('\u{feff}'), "{after_reset:?}");
        assert!(!after_reset.contains("paranoia"), "{after_reset:?}");
        loads();
        undo(&reset["operation_id"]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }
}
