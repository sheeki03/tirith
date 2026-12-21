//! #255 / #302: command strings are data. Only the offline Tirith checker runs;
//! no shell, Git, downloader, expansion or dynamic linker is invoked on them.

use std::fs;
use std::process::Command;

use serde_json::Value;
use tirith_core::extract::ScanContext;
use tirith_core::tokenize::ShellType;
use tirith_core::verdict::{Evidence, RuleId, Severity};
use tirith_test_support::{GlobalStateGuard, SharedStateGuard};

// Compare multisets: two schemeless operands must not collapse to one finding.
fn rule_ids<'a>(values: impl Iterator<Item = &'a Value>) -> Vec<&'a str> {
    let mut ids: Vec<_> = values.map(|v| v.as_str().expect("rule id")).collect();
    ids.sort_unstable();
    ids
}

fn check(
    input: &str,
    policy: &str,
    (action, exit): (&str, i32),
    raw: &[&str],
    effective: &[&str],
) -> Value {
    let state = GlobalStateGuard::new().unwrap();
    fs::create_dir(state.roots().cwd.join(".git")).unwrap();
    if !policy.is_empty() {
        let dir = state.roots().policy.join(".tirith");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("policy.yaml"), policy).unwrap();
    }
    let log = tirith_core::audit::audit_log_path().unwrap();
    assert!(log.starts_with(&state.roots().root));
    let output = state
        .apply_to_command(&mut Command::new(env!("CARGO_BIN_EXE_tirith")))
        .env("TIRITH_LOG", "1")
        .args([
            "check",
            "--offline",
            "--no-daemon",
            "--non-interactive",
            "--json",
            "--shell",
            "posix",
            "--",
            input,
        ])
        .output()
        .unwrap();
    let json: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "{input:?}: {e}: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    // Each case owns a fresh log. Raw is the actual pre-processing snapshot,
    // not a copy of the displayed findings or a fallback for a missing field.
    let audit: Value = serde_json::from_slice(&fs::read(log).unwrap()).unwrap();
    assert_eq!(audit["entry_type"], "verdict", "{input:?}");
    for (key, expected) in [("raw_rule_ids", raw), ("rule_ids", effective)] {
        let ids = rule_ids(audit[key].as_array().expect(key).iter());
        assert_eq!(ids, expected, "{input:?}: {key}: {audit}");
    }
    let findings = json["findings"].as_array().unwrap();
    let ids = rule_ids(findings.iter().map(|f| &f["rule_id"]));
    assert_eq!(ids, effective, "{input:?}: {json}");
    assert_eq!(audit["raw_action"], action, "{input:?}");
    assert_eq!(audit["action"], action, "{input:?}");
    assert_eq!(json["action"], action.to_ascii_lowercase(), "{input:?}");
    assert_eq!(output.status.code(), Some(exit), "{input:?}: {json}");
    assert_eq!(json["bypass_honored"], false);
    json
}

#[test]
fn curl_numeric_hosts_keep_their_spelling_and_individual_warnings() {
    let single = ["raw_ip_url", "schemeless_to_sink"];
    let pair = ["raw_ip_url", "schemeless_to_sink", "schemeless_to_sink"];
    for (input, raw, address, rules) in [
        ("curl -sv 134744072", "134744072", "8.8.8.8", &single[..]),
        ("curl -sv example.com 8080", "8080", "0.0.31.144", &pair[..]),
    ] {
        let json = check(input, "", ("Warn", 2), rules, rules);
        let findings = json["findings"].as_array().unwrap();
        let ip = findings
            .iter()
            .find(|f| f["rule_id"] == "raw_ip_url")
            .unwrap();
        assert_eq!(ip["evidence"][0]["raw"], raw);
        assert_eq!(
            ip["description"],
            format!(
                "URL host '{raw}' is interpreted as IP address {address} instead of a domain name"
            )
        );
        assert!(findings
            .iter()
            .any(|f| { f["rule_id"] == "schemeless_to_sink" && f["evidence"][0]["raw"] == raw }));
    }
}

#[test]
fn filtering_a_warning_keeps_raw_evidence_and_both_destination_denials() {
    let json = check(
        "curl -sv example.com 8080",
        "blocklist: [example.com]\n\
         network_deny: [0.0.31.144]\n\
         paranoia: 2\n\
         severity_overrides: {schemeless_to_sink: LOW}\n",
        ("Block", 1),
        &[
            "command_network_deny",
            "policy_blocklisted",
            "raw_ip_url",
            "schemeless_to_sink",
            "schemeless_to_sink",
        ],
        &["command_network_deny", "policy_blocklisted", "raw_ip_url"],
    );
    let findings = json["findings"].as_array().unwrap();
    for (rule, operand) in [
        ("policy_blocklisted", "example.com"),
        ("command_network_deny", "8080"),
    ] {
        let finding = findings.iter().find(|f| f["rule_id"] == rule).unwrap();
        assert_eq!(finding["severity"], "CRITICAL");
        assert_eq!(finding["evidence"][0]["raw"], operand);
    }
}

#[test]
fn numeric_option_arguments_never_become_policy_targets() {
    for input in [
        "git clone --depth 1 https://example.com/repo",
        "wget -t 3 https://example.com/file",
        "git clone --depth=1 https://example.com/repo; wget -t3 https://example.com/file",
    ] {
        check(
            input,
            "blocklist: ['1', '3']\nnetwork_deny: [0.0.0.1, 0.0.0.3]\n",
            ("Allow", 0),
            &[],
            &[],
        );
    }
}

#[test]
fn git_clone_after_double_dash_checks_the_repository_not_the_checkout_directory() {
    let policy = "blocklist: ['134744072']\n";
    check(
        "git clone -- --depth 134744072",
        policy,
        ("Allow", 0),
        &[],
        &[],
    );
    let rules = ["policy_blocklisted", "raw_ip_url", "schemeless_to_sink"];
    check(
        "git clone -- 134744072 checkout",
        policy,
        ("Block", 1),
        &rules,
        &rules,
    );
}

#[test]
fn wget_accept_suffix_is_data_not_a_second_option() {
    let rules = ["command_network_deny", "raw_ip_url", "schemeless_to_sink"];
    check(
        "wget -At 134744072",
        "network_deny: [8.8.8.8]\n",
        ("Block", 1),
        &rules,
        &rules,
    );
}

#[test]
fn wget_base_retains_its_url_and_deny_even_with_another_operand() {
    let rules = ["command_network_deny", "raw_ip_url"];
    let json = check(
        "wget --force-html -i - --base=https://134744072/base/ https://example.com/file",
        "network_deny: [8.8.8.8]\n",
        ("Block", 1),
        &rules,
        &rules,
    );
    let findings = json["findings"].as_array().unwrap();
    let deny = findings
        .iter()
        .find(|f| f["rule_id"] == "command_network_deny")
        .unwrap();
    assert_eq!(deny["evidence"][0]["raw"], "https://134744072/base/");
}

#[test]
fn allowing_only_the_wget_base_keeps_the_file_denial_in_both_orders() {
    let rules = ["command_network_deny"];
    for operands in [
        "--base=https://base.example.com/base/ https://file.example.com/file",
        "https://file.example.com/file --base=https://base.example.com/base/",
    ] {
        let input = format!("wget --force-html -i - {operands}");
        // The trusted URL allowlist runs in the engine, before the CLI takes
        // its raw audit snapshot. Neither snapshot may lose the other denial.
        let json = check(
            &input,
            "network_deny: [example.com]\nallowlist: [base.example.com]\n",
            ("Block", 1),
            &rules,
            &rules,
        );
        let finding = &json["findings"][0];
        assert_eq!(finding["severity"], "CRITICAL");
        assert_eq!(
            finding["evidence"][0]["raw"],
            "https://file.example.com/file"
        );
    }
}

// #302: sampled POSIX assignment words, not evaluation of a shell or its
// environment. Only a provably zero-character value is a clear. In particular
// a quoted LF is a character, while an unquoted LF separates commands.
fn assert_library_path(input: &str, active: bool) {
    let findings =
        tirith_core::rules::command::check(input, ShellType::Posix, None, ScanContext::Exec);
    let mut loader = findings
        .iter()
        .filter(|f| f.rule_id == RuleId::CodeInjectionEnv);
    if active {
        let finding = loader
            .next()
            .unwrap_or_else(|| panic!("{input:?}: {findings:?}"));
        assert_eq!(finding.severity, Severity::Critical, "{input:?}");
        assert!(matches!(
            finding.evidence.as_slice(),
            [Evidence::EnvVar { name, .. }] if name == "LD_LIBRARY_PATH"
        ));
    }
    assert!(loader.next().is_none(), "{input:?}: {findings:?}");
}

#[test]
fn only_literal_zero_character_library_paths_clear_the_search_list() {
    let _state = SharedStateGuard::acquire();
    for value in ["", "''", "\"\"", "''\"\""] {
        assert_library_path(&format!("export LD_LIBRARY_PATH={value}"), false);
        assert_library_path(&format!("env LD_LIBRARY_PATH={value} printf ok"), false);
        assert_library_path(&format!("LD_LIBRARY_PATH={value} printf ok"), false);
    }
    assert_library_path("export LD_LIBRARY_PATH=\nprintf ok", false);
    assert_library_path("env 'LD_LIBRARY_PATH=' printf ok", false);
    assert_library_path("printf '%s' LD_LIBRARY_PATH=:", false);
    assert_library_path("env printf '%s' 'LD_LIBRARY_PATH=:'", false);
}

#[test]
fn env_checks_assignments_but_not_option_values_or_child_data() {
    let _state = SharedStateGuard::acquire();
    for input in [
        "env printf '%s' 'LD_LIBRARY_PATH=lib'",
        "env -i -- printf '%s' LD_LIBRARY_PATH=lib",
        "env -ia 'LD_LIBRARY_PATH=lib' printf ok",
        "env -ivP 'LD_LIBRARY_PATH=lib' printf ok",
        "env -P /usr/bin printf LD_LIBRARY_PATH=lib",
        "env --list-signal-handling printf LD_LIBRARY_PATH=lib",
        "env --block-signal=INT printf LD_LIBRARY_PATH=lib",
        "env -- printf env LD_LIBRARY_PATH=lib",
        "env NOTE=$(printf ok) printf LD_LIBRARY_PATH=lib",
        "env nohup printf env LD_LIBRARY_PATH=lib",
        "env 'env printf' LD_LIBRARY_PATH=lib",
        "env command -v env LD_LIBRARY_PATH=lib",
        "env sudo -p LD_LIBRARY_PATH=prompt printf LD_LIBRARY_PATH=data",
        "env sudo --prompt LD_LIBRARY_PATH=prompt printf ok",
        "env sudo -l LD_LIBRARY_PATH=lib printf ok",
        "env sudo LD_LIBRARY_PATH=lib > report",
        "env sudo LD_LIBRARY_PATH='' printf LD_LIBRARY_PATH=data",
        r"env X=$'a\'b' printf '%s' '$(literal)' LD_LIBRARY_PATH=data",
        "env -S 'nohup printf env LD_LIBRARY_PATH=lib'",
        "env --future-option LD_LIBRARY_PATH=lib printf ok",
        "env -iX LD_LIBRARY_PATH=lib printf ok",
        "env A=1 -a alias LD_LIBRARY_PATH=lib printf ok",
        "export -p > 'LD_LIBRARY_PATH=lib'",
        "env --chdir 'LD_LIBRARY_PATH=lib' printf ok",
        "env --argv0=alias 'LD_LIBRARY_PATH=' printf 'LD_LIBRARY_PATH=lib'",
        "env -S 'printf %s' 'LD_LIBRARY_PATH=lib'",
        "env -S 'LD_LIBRARY_PATH=\"\" printf' 'LD_LIBRARY_PATH=lib'",
    ] {
        assert_library_path(input, false);
    }
    for input in [
        "env -iu OLD -- 'LD_LIBRARY_PATH=lib' printf ok",
        "env - 'LD_LIBRARY_PATH=lib' printf 'LD_LIBRARY_PATH=:'",
        "env --chdir dir --argv0 alias A=1 'LD_LIBRARY_PATH=:' printf ok",
        "env -iCdir LD_LIBRARY_PATH=lib LD_LIBRARY_PATH= printf ok",
        "env -S '-u OLD LD_LIBRARY_PATH=lib printf' 'LD_LIBRARY_PATH=:'",
        r#"env -S 'LD_LIBRARY_PATH=\"\" printf'"#,
        "env A=1 env 'LD_LIBRARY_PATH=lib' printf 'LD_LIBRARY_PATH=:'",
        "env -P /usr/bin LD_LIBRARY_PATH=lib printf ok",
        "env -P/usr/bin LD_LIBRARY_PATH=lib printf ok",
        "env -P'Sdir' -S 'LD_LIBRARY_PATH=lib printf' ok",
        "env --list-signal-handling -- 'LD_LIBRARY_PATH=lib' printf ok",
        "env -ivP /usr/bin LD_LIBRARY_PATH=lib printf ok",
        "env -iP/usr/bin -S 'LD_LIBRARY_PATH=lib printf' ok",
        "env --list-signal-handling LD_LIBRARY_PATH=lib printf ok",
        "env --ignore-signal -S 'LD_LIBRARY_PATH=lib printf' ok",
        "env --default-signal=TERM -- LD_LIBRARY_PATH=lib printf ok",
        "env NOTE=$(printf ok) LD_LIBRARY_PATH=lib printf ok",
        "env NOTE=$(printf '%s' $(printf ok)) LD_LIBRARY_PATH=lib printf ok",
        r#"env NOTE="$(printf "%s %s" "(" ok)" LD_LIBRARY_PATH=lib printf ok"#,
        "nohup env NOTE=$(printf ok) LD_LIBRARY_PATH=lib printf ok",
        "env NOTE=$(printf ok > report) LD_LIBRARY_PATH=lib printf ok",
        "env NOTE=`printf ok` LD_LIBRARY_PATH=lib printf ok",
        "env nohup env LD_LIBRARY_PATH=lib printf ok",
        "nohup env LD_LIBRARY_PATH=lib printf ok",
        "env -S 'nohup env LD_LIBRARY_PATH=lib printf' ok",
        "env time -f LD_LIBRARY_PATH=data env LD_LIBRARY_PATH=lib printf ok",
        "env sudo -- LD_LIBRARY_PATH=lib printf LD_LIBRARY_PATH=data",
        "sudo -np LD_LIBRARY_PATH=prompt LD_LIBRARY_PATH=lib printf ok",
        "env -S 'sudo LD_LIBRARY_PATH=lib printf' ok",
        r"env X=$'a\'b' LD_LIBRARY_PATH=lib printf '%s' '$(literal)'",
        r"env X=$'a\'b' LD_LIBRARY_PATH=lib printf ok",
        r#"env -S '-S "sh -c \"env LD_LIBRARY_PATH=lib printf ok\""'"#,
        "export > 'LD_LIBRARY_PATH=report' 'LD_LIBRARY_PATH=lib'",
    ] {
        assert_library_path(input, true);
    }
}

#[test]
fn empty_components_whitespace_and_expansions_are_not_clears() {
    let _state = SharedStateGuard::acquire();
    for value in [
        ":",
        ":lib",
        "lib:",
        "lib::more",
        "lib",
        "''lib",
        "' '",
        "'\t'",
        "'\n'",
        "$LIBS",
        "\"${LIBS:-}\"",
        "$(printf lib)",
        "\"$(printf '')\"",
        "\\\nlib",
        "\"''\"",
    ] {
        assert_library_path(&format!("export LD_LIBRARY_PATH={value}"), true);
        assert_library_path(&format!("env LD_LIBRARY_PATH={value} printf ok"), true);
        assert_library_path(&format!("LD_LIBRARY_PATH={value} printf ok"), true);
    }
    assert_library_path("env 'LD_LIBRARY_PATH=\"\"' printf ok", true);
    assert_library_path("A=1 LD_LIBRARY_PATH=: printf ok", true);
}

#[test]
fn literal_clears_have_neither_raw_nor_effective_loader_findings() {
    for input in [
        "export LD_LIBRARY_PATH=",
        "env LD_LIBRARY_PATH='' printf ok",
        "env printf '%s' 'LD_LIBRARY_PATH=lib'",
        "LD_LIBRARY_PATH=\"\" printf ok",
        "export LD_LIBRARY_PATH=\nprintf ok",
    ] {
        check(input, "", ("Allow", 0), &[], &[]);
    }
}

#[test]
fn nonempty_and_dynamic_search_lists_still_block() {
    let rules = ["code_injection_env"];
    for input in [
        "export LD_LIBRARY_PATH=:",
        "env LD_LIBRARY_PATH=' ' printf ok",
        "export LD_LIBRARY_PATH='\n'",
        "export LD_LIBRARY_PATH=\"$LIBS\"",
        "LD_LIBRARY_PATH=: printf ok",
    ] {
        check(input, "", ("Block", 1), &rules, &rules);
    }
}

#[test]
fn loader_operands_survive_env_wrappers_in_both_audit_snapshots() {
    let rules = ["code_injection_env"];
    for (input, name) in [
        (
            "env -P /usr/bin DYLD_INSERT_LIBRARIES=example.dylib printf ok",
            "DYLD_INSERT_LIBRARIES",
        ),
        (
            "env -ivP/usr/bin -- LD_PRELOAD=fixture.so printf ok",
            "LD_PRELOAD",
        ),
        (
            "env --list-signal-handling LD_PRELOAD=fixture.so printf ok",
            "LD_PRELOAD",
        ),
        (
            "env NOTE=$(printf ok) LD_LIBRARY_PATH=lib printf ok",
            "LD_LIBRARY_PATH",
        ),
        ("env env LD_LIBRARY_PATH=lib printf ok", "LD_LIBRARY_PATH"),
        ("env sudo LD_PRELOAD=fixture.so /usr/bin/true", "LD_PRELOAD"),
        (
            "env nohup env LD_LIBRARY_PATH=lib printf ok",
            "LD_LIBRARY_PATH",
        ),
        ("export 'LD_PRELOAD=report'", "LD_PRELOAD"),
    ] {
        let json = check(input, "", ("Block", 1), &rules, &rules);
        let finding = &json["findings"][0];
        assert_eq!(finding["severity"], "CRITICAL", "{input}");
        assert_eq!(finding["evidence"][0]["name"], name, "{input}");
        assert_eq!(
            finding["evidence"][0]["value_preview"], "[REDACTED]",
            "{input}"
        );
    }
    for input in [
        "env -iP 'LD_PRELOAD=fixture.so' printf ok",
        "env NOTE=$(printf ok) printf LD_LIBRARY_PATH=lib",
        "env nohup printf env LD_LIBRARY_PATH=lib",
        "export -p > 'LD_PRELOAD=report'",
    ] {
        check(input, "", ("Allow", 0), &[], &[]);
    }
}

#[test]
fn uncertain_env_prefixes_are_incomplete_not_loader_assignments() {
    let _state = SharedStateGuard::acquire();
    for input in [
        "env -iX LD_PRELOAD=fixture.so printf ok",
        "env --future-option LD_PRELOAD=fixture.so printf ok",
        "env --future-option -S 'LD_PRELOAD=fixture.so printf ok'",
        "env -S '${OPTIONS}' LD_PRELOAD=fixture.so printf ok",
    ] {
        let findings =
            tirith_core::rules::command::check(input, ShellType::Posix, None, ScanContext::Exec);
        assert!(
            findings.iter().any(|finding| {
                finding.rule_id == RuleId::AnalysisIncomplete && finding.severity == Severity::High
            }),
            "{input}: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule_id != RuleId::CodeInjectionEnv),
            "{input}: {findings:?}"
        );
    }
}

#[test]
fn env_option_roles_also_locate_network_destinations() {
    let _state = SharedStateGuard::acquire();
    let deny = ["denied.example".to_string()];
    for (input, expected) in [
        (
            "env -P /usr/bin curl https://denied.example/a",
            Some(RuleId::CommandNetworkDeny),
        ),
        (
            "env -ivP/usr/bin -S 'curl https://denied.example/b'",
            Some(RuleId::CommandNetworkDeny),
        ),
        (
            "env --list-signal-handling curl https://denied.example/c",
            Some(RuleId::CommandNetworkDeny),
        ),
        (
            "env --block-signal -S 'curl https://denied.example/d'",
            Some(RuleId::CommandNetworkDeny),
        ),
        (
            "env NOTE=$(printf ok) curl https://denied.example/e",
            Some(RuleId::CommandNetworkDeny),
        ),
        ("env -P curl printf https://denied.example/f", None),
        (
            "env --future-option curl https://denied.example/g",
            Some(RuleId::AnalysisIncomplete),
        ),
        (
            "env --list-signal-handling=bad curl https://denied.example/h",
            Some(RuleId::AnalysisIncomplete),
        ),
        ("env -P", Some(RuleId::AnalysisIncomplete)),
        ("env -P > report", Some(RuleId::AnalysisIncomplete)),
        (
            "env --future-option -S 'curl https://denied.example/i'",
            Some(RuleId::AnalysisIncomplete),
        ),
    ] {
        let findings =
            tirith_core::rules::command::check_network_policy(input, ShellType::Posix, &deny, &[]);
        let mut ids = findings.iter().map(|finding| &finding.rule_id);
        assert_eq!(ids.next(), expected.as_ref(), "{input}: {findings:?}");
        assert!(ids.next().is_none(), "{input}: {findings:?}");
    }
}

#[test]
fn env_preserves_each_real_loader_assignment_before_the_child() {
    let rules = ["code_injection_env", "code_injection_env"];
    let json = check(
        "env -u OLD 'LD_LIBRARY_PATH=lib' LD_PRELOAD=fixture.so LD_LIBRARY_PATH= printf '%s' 'LD_AUDIT=data'",
        "",
        ("Block", 1),
        &rules,
        &rules,
    );
    let mut names = Vec::new();
    for finding in json["findings"].as_array().unwrap() {
        let evidence = &finding["evidence"][0];
        assert_eq!(evidence["value_preview"], "[REDACTED]");
        names.push(evidence["name"].as_str().unwrap());
    }
    names.sort_unstable();
    assert_eq!(names, ["LD_LIBRARY_PATH", "LD_PRELOAD"]);
}

#[test]
fn clearing_one_assignment_cannot_hide_another() {
    for (input, rule, name) in [
        (
            "export LD_LIBRARY_PATH= LD_PRELOAD=fixture.so",
            "code_injection_env",
            "LD_PRELOAD",
        ),
        (
            "LD_LIBRARY_PATH= LD_PRELOAD=fixture.so printf ok",
            "code_injection_env",
            "LD_PRELOAD",
        ),
        (
            "env LD_PRELOAD= LD_LIBRARY_PATH='' printf ok",
            "code_injection_env",
            "LD_PRELOAD",
        ),
        (
            "export LD_LIBRARY_PATH= DYLD_LIBRARY_PATH=",
            "code_injection_env",
            "DYLD_LIBRARY_PATH",
        ),
        (
            "export LD_AUDIT= LD_LIBRARY_PATH=",
            "code_injection_env",
            "LD_AUDIT",
        ),
        (
            "export BASH_ENV=fixture LD_LIBRARY_PATH=''",
            "shell_injection_env",
            "BASH_ENV",
        ),
        (
            "export LD_LIBRARY_PATH=\nexport LD_LIBRARY_PATH=:lib",
            "code_injection_env",
            "LD_LIBRARY_PATH",
        ),
        (
            "export LD_LIBRARY_PATH=lib: LD_LIBRARY_PATH=",
            "code_injection_env",
            "LD_LIBRARY_PATH",
        ),
    ] {
        let json = check(input, "", ("Block", 1), &[rule], &[rule]);
        assert_eq!(
            json["findings"][0]["evidence"][0]["name"], name,
            "{input:?}"
        );
    }
}
