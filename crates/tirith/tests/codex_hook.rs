//! Exercise the installed command protocol, not a shell or a Codex process.

use std::fs;
use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tirith_test_support::GlobalStateGuard;

const CONTROL: &str = "printf 'codex-%s\\n' control > should-not-exist";
const PROBE: &str = "printf 'echo tirith-%s\\n' ran | /bin/sh";
const WARNING: &str = "echo review";

fn fixture() -> GlobalStateGuard {
    let state = GlobalStateGuard::new().unwrap();
    fs::create_dir(state.roots().cwd.join(".git")).unwrap();
    state
}

fn policy(extra: &str) {
    write_policy(&tirith_core::policy::config_dir().unwrap(), extra);
}

fn write_policy(dir: &std::path::Path, extra: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("policy.yaml"),
        format!(
            "custom_rules:
  - id: review
    pattern: '^echo review$'
    title: Review requested
    severity: medium
    context: [exec]
{extra}"
        ),
    )
    .unwrap();
}

fn hook(state: &GlobalStateGuard) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tirith"));
    state
        .apply_to_command(&mut cmd)
        .args(["agent", "codex-pre-tool-use"])
        .env_remove("TIRITH_POLICY_ROOT")
        .env("TIRITH_OFFLINE", "1")
        .env("TIRITH_LOG", "0")
        .env("TIRITH_BIN", state.roots().cwd.join("not-a-checker"))
        .env("PATH", state.roots().cwd.join("empty-path"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn event(command: &str) -> Vec<u8> {
    event_in(command, &std::env::current_dir().unwrap())
}

fn event_in(command: &str, cwd: &std::path::Path) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "session_id": "fixture-session",
        "cwd": cwd,
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_use_id": "fixture-call",
        "tool_input": { "command": command },
    }))
    .unwrap()
}

fn submit(hook: &mut Command, input: &[u8]) -> Output {
    let mut child = hook.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn denial(output: &Output) -> String {
    assert!(output.status.success(), "{output:?}");
    let response: Value = serde_json::from_slice(&output.stdout).expect("expected a JSON denial");
    let specific = &response["hookSpecificOutput"];
    assert_eq!(specific["hookEventName"], "PreToolUse");
    assert_eq!(specific["permissionDecision"], "deny");
    specific["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .into()
}

fn deferred(output: &Output) {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
}

fn warning_notice(output: &Output) {
    assert!(output.status.success(), "{output:?}");
    let response: Value = serde_json::from_slice(&output.stdout).expect("expected a JSON warning");
    let notice = "tirith: command check reported a warning; deferring to Codex permissions";
    // No permission, extra context, command text or policy-derived prose.
    assert_eq!(response, json!({ "systemMessage": notice }));
    assert_eq!(std::str::from_utf8(&output.stderr).unwrap().trim(), notice);
}

#[test]
fn native_hook_checks_without_execution_installation_or_explicit_permission() {
    let state = fixture();
    deferred(&submit(&mut hook(&state), &event(CONTROL)));
    for schema in ["3", "4"] {
        let mut cmd = hook(&state);
        cmd.args(["--json-schema", schema])
            .env("TIRITH_FAIL_OPEN", "1");
        let output = submit(&mut cmd, &event(PROBE));
        assert_eq!(denial(&output), "tirith: blocked (pipe_to_interpreter)");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("tirith-%s"));
        cmd.env_remove("TIRITH_FAIL_OPEN");
        deferred(&submit(&mut cmd, &event(CONTROL)));
    }
    for dir in [&state.roots().home, &state.roots().cwd] {
        assert!(!dir.join(".codex").exists());
    }
    assert!(!state.roots().cwd.join("should-not-exist").exists());
}

#[test]
fn nested_payload_cannot_redirect_hook_policy_discovery() {
    let state = fixture();
    let nested = std::env::current_dir().unwrap().join("nested");
    write_policy(&nested.join(".tirith"), "");
    let mut cmd = hook(&state);
    cmd.env_remove("TIRITH_FAIL_OPEN")
        .env("TIRITH_HOOK_WARN_ACTION", "deny");
    deferred(&submit(&mut cmd, &event(WARNING)));

    let input = event_in(WARNING, &nested);
    assert_eq!(
        denial(&submit(&mut cmd, &input)),
        "tirith: invalid Codex hook input"
    );
    cmd.current_dir(&nested);
    assert_eq!(denial(&submit(&mut cmd, &input)), "tirith: warning denied");
}

#[test]
fn native_hook_honors_offline_legacy_policy_fallback_without_requests() {
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    let state = fixture();
    let sink = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = sink.local_addr().unwrap();
    sink.set_nonblocking(true).unwrap();
    // Count even a connection without a complete request. Probe the counter
    // first; connect may return before accept is ready on macOS.
    let mut connections = 0;
    let mut count = || {
        match sink.accept() {
            Ok(_) => connections += 1,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("loopback accept: {e}"),
        }
        connections
    };
    let timeout = Duration::from_secs(2);
    let deadline = Instant::now() + timeout;
    let control = TcpStream::connect_timeout(&addr, timeout).unwrap();
    while count() == 0 {
        assert!(Instant::now() < deadline, "loopback control not observed");
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(control);

    // The server client rejects loopback even online. Include a local warning
    // with a webhook: online dispatch would report the rejected destination
    // on debug stderr even without opening a socket.
    let server = format!("https://{addr}");
    for mode in ["open", "cached", "closed"] {
        policy(&format!(
            "policy_fetch_fail_mode: {mode}
threat_intel:
  auto_update_hours: 0
webhooks:
  - url: {server}/webhook
    min_severity: medium
"
        ));
        for schema in ["3", "4"] {
            let mut cmd = hook(&state);
            cmd.args(["--json-schema", schema])
                .env_remove("TIRITH_OFFLINE")
                .env("TIRITH_SERVER_URL", &server)
                .env("TIRITH_API_KEY", "fixture-only")
                .env("TIRITH_AUDIT_DEBUG", "1")
                .env("TIRITH_FAIL_OPEN", "1");
            let output = submit(&mut cmd, &event(CONTROL));
            if mode == "closed" {
                assert_eq!(denial(&output), "tirith: effective policy unavailable");
            } else {
                deferred(&output);
                // Empty cache: both open and cached must enforce local rules.
                warning_notice(&submit(&mut cmd, &event(WARNING)));
            }
            assert!(output.stderr.is_empty(), "{output:?}");
            assert_eq!(
                count(),
                1,
                "unexpected connection in {mode}, schema {schema}"
            );
        }
    }
}

#[test]
fn explicit_codex_origin_drives_policy_and_audit_without_command_text() {
    let state = fixture();
    policy("agent_rules:\n  deny:\n    - kind: agent\n      name: codex\n");
    let mut cmd = hook(&state);
    cmd.env("TIRITH_INTEGRATION", "different-agent")
        .env("TIRITH_LOG", "1")
        .env("TIRITH_INTERACTIVE", "1");
    let output = submit(&mut cmd, &event("echo private-fixture-marker"));
    assert_eq!(denial(&output), "tirith: blocked (agent_denied_by_policy)");
    let log = fs::read_to_string(tirith_core::audit::audit_log_path().unwrap()).unwrap();
    let entry: Value = serde_json::from_str(&log).expect("one verdict");
    assert_eq!(entry["agent_origin"]["kind"], "agent");
    assert_eq!(entry["agent_origin"]["tool"], "codex");
    assert_eq!(entry["interactive"], false);
    assert_eq!(entry["action"], "Block");
    assert!(!log.contains("private-fixture-marker"));
    assert!(!tirith_core::policy::data_dir()
        .unwrap()
        .join("last_trigger.json")
        .exists());
}

#[test]
fn warnings_never_become_permission_or_an_unsupported_prompt() {
    let state = fixture();
    policy("");
    let input = event(WARNING);
    let mut cmd = hook(&state);
    cmd.env("TIRITH_SESSION_ID", "codex-warning");
    warning_notice(&submit(&mut cmd, &input));
    let history = tirith_core::session_warnings::load("codex-warning");
    assert_eq!(history.total_warnings, 1);
    assert_eq!(
        history.events[0].command_redacted,
        "[agent command withheld]"
    );
    cmd.env("TIRITH_FAIL_OPEN", "1");
    for action in ["", "allow", "ALLOW"] {
        cmd.env("TIRITH_HOOK_WARN_ACTION", action);
        warning_notice(&submit(&mut cmd, &input));
    }
    for (action, reason) in [
        ("deny", "warning denied"),
        ("ASK", "unsupported"),
        ("other", "valid values"),
    ] {
        cmd.env("TIRITH_HOOK_WARN_ACTION", action);
        assert!(denial(&submit(&mut cmd, &input)).contains(reason));
    }
    deferred(&submit(&mut cmd, &event(CONTROL)));
}

#[test]
fn block_reason_does_not_blame_an_unrelated_warning() {
    use tirith_core::event_buffer::{EventKind, TypedEvent, MANIFEST_FLAG_KEY};

    let state = fixture();
    let input = event("curl example-cli.dev/health");
    let overrides = "severity_overrides: {schemeless_to_sink: LOW}
action_overrides: {schemeless_to_sink: block}
";
    let review_policy = |severity: &str, overrides: &str| {
        format!(
            "  - id: network-review
    pattern: '^curl .*/health$'
    title: Review requested
    severity: {severity}
    context: [exec]
{overrides}"
        )
    };
    let mixed = review_policy("medium", overrides);
    let high = review_policy(
        "high",
        "paranoia: 3
action_overrides: {schemeless_to_sink: block, custom_rule_match: warn}
severity_overrides:
  schemeless_to_sink: LOW
",
    );
    let lowered = format!("{high}  custom_rule_match: MEDIUM\n");
    let schemeless_only = event("curl example-cli.dev/status");
    let review_only = event("curl https://example-cli.dev/health");
    let log = tirith_core::audit::audit_log_path().unwrap();
    for schema in ["3", "4"] {
        let session = format!("codex-override-{schema}");
        let mut cmd = hook(&state);
        cmd.args(["--json-schema", schema])
            .env("TIRITH_SESSION_ID", &session)
            .env("TIRITH_LOG", "1")
            .env("TIRITH_FAIL_OPEN", "1");
        let check = |cmd: &mut Command, raw: &str, other_rule: &str, expected: &str| {
            assert_eq!(denial(&submit(cmd, &input)), expected);
            let audit = fs::read_to_string(&log).unwrap();
            let entry: Value = serde_json::from_str(audit.lines().next_back().unwrap()).unwrap();
            assert_eq!(entry["raw_action"], raw);
            assert_eq!(entry["action"], "Block");
            let rules = entry["rule_ids"].as_array().unwrap();
            assert!(rules.iter().any(|id| id == "schemeless_to_sink"));
            assert!(rules.iter().any(|id| id == other_rule));
            assert!(!audit.contains("example-cli.dev"));
        };
        policy(&mixed);
        check(&mut cmd, "Warn", "custom_rule_match", "tirith: blocked");

        // Keep the Low finding visible even when the High rule blocks on
        // its own. A `warn` action override cannot demote that rule.
        policy(&high);
        assert_eq!(
            denial(&submit(&mut cmd, &schemeless_only)),
            "tirith: blocked (schemeless_to_sink)"
        );
        assert_eq!(
            denial(&submit(&mut cmd, &review_only)),
            "tirith: blocked (custom_rule_match)"
        );
        check(
            &mut cmd,
            "Block",
            "custom_rule_match",
            "tirith: blocked (custom_rule_match)",
        );

        // A severity override really does make the same rule advisory.
        // Neither warning's severity identifies the Low override as causal.
        policy(&lowered);
        warning_notice(&submit(&mut cmd, &review_only));
        check(&mut cmd, "Warn", "custom_rule_match", "tirith: blocked");

        // Only the Low finding is present when the block is observed.
        // The later Medium correlation must not replace that cause.
        policy(overrides);
        let prior =
            tirith_core::utc::rfc3339(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1));
        tirith_core::session_warnings::record_typed_event(
            &session,
            TypedEvent::new(&prior, EventKind::FileWrite, "fixture")
                .with_meta(MANIFEST_FLAG_KEY, "true"),
        );
        check(
            &mut cmd,
            "Warn",
            "dependency_change_then_network",
            "tirith: blocked (schemeless_to_sink)",
        );
    }
}

#[test]
fn policy_approval_strict_warning_and_pending_block_survive_fail_open() {
    let state = fixture();
    for schema in ["3", "4"] {
        let mut cmd = hook(&state);
        cmd.args(["--json-schema", schema])
            .env("TIRITH_FAIL_OPEN", "1")
            .env("TIRITH_HOOK_WARN_ACTION", "allow");
        for rule in [
            "strict_warn: true\n",
            "approval_rules:\n  - rule_ids: [custom_rule_match]\n    timeout_secs: 0\n    fallback: block\n",
        ] {
            policy(rule);
            let reason = denial(&submit(&mut cmd, &event(WARNING)));
            assert!(reason.contains("approval or acknowledgement"), "{reason}");
        }
        policy("");
        cmd.env("TIRITH_DEFER", "1");
        let reason = denial(&submit(&mut cmd, &event(PROBE)));
        assert_eq!(reason, "tirith: blocked, pending review");
    }
    let path = tirith_core::policy::state_dir()
        .unwrap()
        .join("pending.json");
    let pending: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let records = pending.as_object().unwrap();
    assert_eq!(records.len(), 2);
    for record in records.values() {
        assert_eq!(record["command_redacted"], "[agent command withheld]");
        assert_eq!(record["rule_ids"], json!(["pipe_to_interpreter"]));
    }
}

#[test]
fn hidden_warning_is_neither_disclosed_nor_latched_as_a_denial() {
    let state = fixture();
    policy("paranoia: 1\nstrict_warn: true\nseverity_overrides:\n  custom_rule_match: LOW\n");
    let mut cmd = hook(&state);
    cmd.env("TIRITH_SESSION_ID", "codex-hidden")
        .env("TIRITH_HOOK_WARN_ACTION", "deny");
    let output = submit(&mut cmd, &event(WARNING));
    deferred(&output);
    assert!(output.stderr.is_empty());
    let history = tirith_core::session_warnings::load("codex-hidden");
    assert_eq!(history.hidden_low, 1);
    assert_eq!(history.total_warnings, 0);
    assert_eq!(
        history.hidden_events[0].command_redacted,
        "[agent command withheld]"
    );
}

#[test]
fn withheld_preview_does_not_hide_correlation_or_its_stronger_refusal() {
    use tirith_core::event_buffer::{EventKind, TypedEvent};

    let state = fixture();
    policy(
        "  - id: network-review
    pattern: '^curl '
    title: Review requested
    severity: medium
    context: [exec]
",
    );
    let session = "codex-correlation";
    let prior =
        tirith_core::utc::rfc3339(jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1));
    tirith_core::session_warnings::record_typed_event(
        session,
        TypedEvent::new(&prior, EventKind::SecretWrite, "fixture"),
    );
    let mut cmd = hook(&state);
    cmd.env("TIRITH_SESSION_ID", session)
        .env("TIRITH_FAIL_OPEN", "1")
        .env("TIRITH_HOOK_WARN_ACTION", "deny");
    let output = submit(&mut cmd, &event("curl https://fixture.example/guide"));
    assert_eq!(
        denial(&output),
        "tirith: blocked (secret_write_then_network)"
    );
    let history = tirith_core::session_warnings::load(session);
    assert_eq!(
        history.events[0].command_redacted,
        "[agent command withheld]"
    );
    assert_eq!(history.typed_events.len(), 1, "preflight is not execution");
}

#[test]
fn established_refusals_survive_session_lock_contention() {
    let state = fixture();
    let session = "codex-contended";
    let path = tirith_core::session_warnings::session_state_path(session).unwrap();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let held = fs::File::create(path.with_extension("json.lock")).unwrap();
    fs2::FileExt::try_lock_exclusive(&held).unwrap();

    // Each worker gets a separate policy, but all four need this same lock
    // before audit. Keep it held through every adapter deadline.
    let approval =
        "tirith: approval or acknowledgement required; use a protected interactive shell";
    let cases = [
        ("", PROBE, "tirith: blocked (pipe_to_interpreter)"),
        ("strict_warn: true\n", WARNING, approval),
        (
            "approval_rules:\n  - rule_ids: [custom_rule_match]\n    timeout_secs: 0\n    fallback: block\n",
            WARNING,
            approval,
        ),
        (
            "strict_warn: true
escalation:
  - trigger: repeat_count
    rule_ids: [custom_rule_match]
    threshold: 1
    action: block
",
            WARNING,
            "tirith: blocked (custom_rule_match)",
        ),
    ];
    std::thread::scope(|scope| {
        for (index, (extra, input, expected)) in cases.into_iter().enumerate() {
            let root = state.roots().root.join(format!("policy-{index}"));
            write_policy(&root.join(".tirith"), extra);
            let mut cmd = hook(&state);
            cmd.env("TIRITH_POLICY_ROOT", root)
                .env("TIRITH_SESSION_ID", session)
                .env("TIRITH_LOG", "1")
                .env("TIRITH_FAIL_OPEN", "1")
                .args(["--timeout-ms", "3000"]);
            let input = event(input);
            scope.spawn(move || {
                let start = Instant::now();
                let output = submit(&mut cmd, &input);
                assert_eq!(denial(&output), expected);
                assert!(start.elapsed() >= Duration::from_secs(3));
            });
        }
    });
    assert!(!tirith_core::audit::audit_log_path().unwrap().exists());
    drop(held);
}

#[test]
fn noninteractive_bypass_requires_trusted_policy() {
    let state = fixture();
    let mut cmd = hook(&state);
    cmd.env("TIRITH", "0");
    let probe = event(PROBE);
    policy("allow_bypass_env: true\nallow_bypass_env_noninteractive: false\n");
    assert_eq!(
        denial(&submit(&mut cmd, &probe)),
        "tirith: blocked (pipe_to_interpreter)"
    );
    policy("allow_bypass_env: true\nallow_bypass_env_noninteractive: true\n");
    deferred(&submit(&mut cmd, &probe));
}

#[test]
fn malformed_ambiguous_and_misrouted_events_are_not_clean_checks() {
    let state = fixture();
    let mut cmd = hook(&state);
    let invalid: &[&[u8]] = &[
        b"",
        b"\xff",
        b"{",
        br#"{"tool_name":"Bash","tool_input":{"command":"echo ok"}}"#,
        br#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"echo ok"}}"#,
        br#"{"hook_event_name":"PreToolUse","tool_name":"Edit","tool_input":{"command":"echo ok"}}"#,
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{}}"#,
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":["echo ok"]}"#,
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":["echo","ok"]}}"#,
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"one","command":"two"}}"#,
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo ok","shell":"pwsh"}}"#,
        br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":"..","tool_input":{"command":"echo ok"}}"#,
    ];
    let reason = "tirith: invalid Codex hook input";
    for bytes in invalid {
        assert_eq!(denial(&submit(&mut cmd, bytes)), reason);
    }
    for command in ["", " \t\n", "echo hidden\0suffix"] {
        assert_eq!(denial(&submit(&mut cmd, &event(command))), reason);
    }
    let mut oversized = event(CONTROL);
    oversized.resize(1024 * 1024 + 1, b' ');
    assert_eq!(denial(&submit(&mut cmd, &oversized)), reason);
    cmd.env("TIRITH_FAIL_OPEN", "1");
    let error = submit(&mut cmd, b"{");
    deferred(&error);
    assert!(String::from_utf8_lossy(&error.stderr).contains("invalid Codex hook input"));
}

#[test]
fn stalled_input_obeys_adapter_deadline_and_error_policy() {
    let state = fixture();
    for fail_open in [false, true] {
        let mut cmd = hook(&state);
        cmd.args(["--timeout-ms", "50"]);
        if fail_open {
            cmd.env("TIRITH_FAIL_OPEN", "1");
        }
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take().unwrap(); // no EOF until the adapter responds
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("hook waited for EOF past the adapter deadline");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        if fail_open {
            deferred(&output);
            assert!(String::from_utf8_lossy(&output.stderr).contains("timed out"));
        } else {
            assert_eq!(denial(&output), "tirith: Codex preflight timed out");
        }
    }
}
