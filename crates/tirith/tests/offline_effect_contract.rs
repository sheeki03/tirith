//! INV-07/14/18/19: one-shot `check` and registered receipt decisions and local effects.
//! Both server clients reject loopback even online. The positive controls below
//! distinguish a working TCP observer and real dispatch up to that refusal from
//! successful HTTP delivery, which this fixture cannot exercise. The audit URL
//! also selects legacy remote policy; the literal IP avoids DNS and its failed
//! preflight falls back to the user policy. This is not a remote-policy test.
//! `scripts/certify-offline-effects.py` observes attempted I/O and descendants
//! in a Linux network namespace. An empty loopback backlog is NOT that evidence.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tirith_test_support::GlobalStateGuard;

const REVIEW: &str = "echo review";
const OFFLINE_SKIP: &str = "offline check skipped remote policy fetch";
const APPROVAL: &str = "approval_rules:
  - rule_ids: [custom_rule_match]
    timeout_secs: 0
    fallback: block
";

const DECISIONS: [(&str, &str, &str, &str, i32, bool); 4] = [
    ("echo ready", "fixture-agent", APPROVAL, "Allow", 0, false),
    (REVIEW, "fixture-agent", "", "Warn", 2, false),
    (REVIEW, "fixture-agent", APPROVAL, "Warn", 2, true),
    (REVIEW, "denied-agent", APPROVAL, "Block", 1, false),
];

// Raw analysis is private to the checker. Compare the complete findings and
// decision fields it does expose, independently of timings and diagnostics.
fn assert_same_decision(control: &Value, other: &Value) {
    for field in [
        "action",
        "findings",
        "tier_reached",
        "bypass_requested",
        "bypass_honored",
        "interactive_detected",
        "policy_path_used",
        "requires_approval",
        "approval_rule",
        "approval_timeout_secs",
        "approval_fallback",
        "approval_description",
    ] {
        assert!(control.get(field) == other.get(field), "{field} changed");
    }
}

struct Fixture {
    state: GlobalStateGuard,
    receiver: TcpListener,
    server: String,
    policy: PathBuf,
    log: PathBuf,
    queue: PathBuf,
}

impl Fixture {
    fn new(extra_policy: &str) -> Self {
        Self::with_state(GlobalStateGuard::new().unwrap(), extra_policy)
    }

    fn with_state(state: GlobalStateGuard, extra_policy: &str) -> Self {
        let roots = state.roots();
        fs::create_dir(roots.cwd.join(".git")).unwrap();
        fs::create_dir(roots.root.join("empty-bin")).unwrap();
        let policy_dir = tirith_core::policy::config_dir().unwrap();
        let log = tirith_core::audit::audit_log_path().unwrap();
        assert!(policy_dir.starts_with(&roots.root) && log.starts_with(&roots.root));
        fs::create_dir_all(&policy_dir).unwrap();
        let policy = policy_dir.join("policy.yaml");
        let state_dir = roots.xdg_state.join("tirith");
        fs::create_dir_all(&state_dir).unwrap();
        // Keep the online control local even if the user policy stops loading.
        fs::write(state_dir.join("threatdb-next-check-at"), "99999999999").unwrap();
        let queue = state_dir.join("audit-queue.jsonl");

        let receiver = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = receiver.local_addr().unwrap();
        // On Darwin connect can finish before the listener's accept queue
        // is readable. Bound both ends of the blocking control handshake.
        let timeout = Duration::from_secs(2);
        let deadline = Instant::now() + timeout;
        let probe = TcpStream::connect_timeout(&address, timeout).unwrap();
        let (send, recv) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let peer = receiver.accept().map(|(_, peer)| peer);
            let _ = send.send((receiver, peer));
        });
        let (receiver, peer) = recv
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("loopback control accept");
        worker.join().unwrap();
        assert_eq!(peer.unwrap(), probe.local_addr().unwrap());
        receiver.set_nonblocking(true).unwrap();
        let server = format!("https://{address}");
        fs::write(
            &policy,
            format!(
                "policy_fetch_fail_mode: open
threat_intel:
  auto_update_hours: 0
  osv_enabled: false
  deps_dev_enabled: false
webhooks:
  - url: {server}/webhook
    min_severity: medium
custom_rules:
  - id: local-review
    pattern: '^echo review$'
    title: Review required
    severity: medium
    context: [exec]
agent_rules:
  deny:
    - kind: agent
      name: denied-agent
{extra_policy}"
            ),
        )
        .unwrap();
        Self {
            state,
            receiver,
            server,
            policy,
            log,
            queue,
        }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tirith"));
        self.state
            .apply_to_command(&mut cmd)
            .env_remove("TIRITH_POLICY_ROOT")
            .env("PATH", self.state.roots().root.join("empty-bin"))
            .env("TIRITH_SERVER_URL", &self.server)
            .env("TIRITH_API_KEY", "fixture-only")
            .env("TIRITH_OFFLINE", "0")
            .env("TIRITH_LOG", "1")
            .env("TIRITH_AUDIT_DEBUG", "1")
            .stdin(Stdio::null());
        cmd
    }

    fn check(&self) -> Command {
        let mut cmd = self.command();
        cmd.args(["check", "--no-daemon", "--json", "--shell", "posix"]);
        cmd
    }

    // Hold the writer's actual regular-file lock across one child. A timed-out
    // append must not replace the inode, advance the chain or enqueue a record.
    fn hold_audit_lock(&self) -> File {
        fs::create_dir_all(self.log.parent().unwrap()).unwrap();
        let held = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.log)
            .unwrap();
        fs2::FileExt::try_lock_exclusive(&held).unwrap();
        held
    }

    fn assert_sink_idle(&self) {
        // Even a connection without a complete HTTP request is unexpected.
        assert!(
            matches!(self.receiver.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock),
            "unexpected connection to a configured server sink"
        );
    }

    fn observe(&self, cmd: &mut Command) -> (i32, Value, String) {
        // Files avoid pipe backpressure and allow the interactive control to
        // observe the detached audit worker before letting the CLI exit.
        let stdout = self.state.roots().root.join("stdout");
        let stderr = self.state.roots().root.join("stderr");
        let mut child = cmd
            .stdout(File::create(&stdout).unwrap())
            .stderr(File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    if child.stdin.is_some()
                        && fs::read_to_string(&stderr)
                            .is_ok_and(|s| s.contains("tirith: audit-upload:"))
                    {
                        drop(child.stdin.take()); // EOF refuses the warning prompt.
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("check did not finish: {result:?}");
                }
            }
        };
        self.assert_sink_idle();
        let diagnostics = fs::read_to_string(stderr).unwrap();
        let verdict = serde_json::from_slice(&fs::read(stdout).unwrap()).expect("check verdict");
        (status.code().unwrap(), verdict, diagnostics)
    }
}

#[test]
fn offline_flag_and_env_preserve_user_decisions_and_queue_each_audit_record() {
    // Four decisions x offline/online x healthy/contended, plus the four
    // original independent --offline controls. Each pair uses the same session.
    let mut paths = [[0; 2]; 2];
    let mut allowed = 0;
    let mut warnings = 0;
    let mut approvals = 0;
    let mut denials = 0;
    let mut queued = 0;
    let mut refused = 0;
    // The same warning is advisory, pending approval, or an outright refusal
    // depending on user policy and origin. Pending is not an execution grant.
    for (input, agent, policy, action, code, pending) in DECISIONS {
        let fixture = Fixture::new(policy);
        let mut paired = None;
        let original = fs::read(&fixture.policy).unwrap();
        let mut previous = String::new();
        let mut previous_head = Vec::new();
        let mut written = 0;
        for (session, flag, env, contended) in [
            ("offline-flag", true, None, false),
            ("offline-env", false, Some("1"), false),
            ("offline-env", false, Some("1"), true),
            ("online", false, Some("0"), false),
            ("online", false, Some("0"), true),
        ] {
            let mut cmd = fixture.check();
            cmd.env("TIRITH_INTEGRATION", agent)
                .env("TIRITH_SESSION_ID", session)
                .arg("--non-interactive");
            if flag {
                cmd.arg("--offline");
            }
            if let Some(value) = env {
                cmd.env("TIRITH_OFFLINE", value);
            }
            let lock = contended.then(|| fixture.hold_audit_lock());
            let (rc, verdict, stderr) = fixture.observe(cmd.args(["--", input]));
            drop(lock);
            assert_eq!(rc, code, "{session} {agent}");
            assert_eq!(verdict["action"], action.to_ascii_lowercase(), "{session}");
            assert_eq!(verdict["interactive_detected"], false);
            assert_eq!(verdict["bypass_honored"], false);
            assert_eq!(verdict["requires_approval"], pending, "{session}");
            if pending {
                assert_eq!(verdict["approval_rule"], "custom_rule_match");
                assert_eq!(verdict["approval_timeout_secs"], 0);
                assert_eq!(verdict["approval_fallback"], "block");
            } else {
                assert!(verdict.get("approval_rule").is_none());
            }
            if env == Some("0") {
                if input == REVIEW {
                    assert!(stderr.contains("tirith: webhook: skipping"));
                }
            } else {
                assert!(!stderr.contains("tirith: webhook:"), "{session}");
                assert!(!stderr.contains("tirith: audit-upload:"), "{session}");
            }

            let (raw, mut rules) = if input == REVIEW {
                ("Warn", vec!["custom_rule_match"])
            } else {
                ("Allow", vec![])
            };
            let raw_count = rules.len();
            if action == "Block" {
                rules.push("agent_denied_by_policy");
            }
            let findings = verdict["findings"].as_array().unwrap();
            assert_eq!(findings.len(), rules.len());
            for &rule in &rules {
                assert!(findings.iter().any(|f| f["rule_id"] == rule), "{rule}");
            }
            // The independent flag controls are not part of the paired matrix.
            if !flag {
                match (rc, verdict["requires_approval"].as_bool().unwrap()) {
                    (0, false) => allowed += 1,
                    (2, false) => warnings += 1,
                    (2, true) => approvals += 1,
                    (1, false) => denials += 1,
                    _ => panic!("unexpected preflight decision"),
                }
            }
            assert!(fs::read(&fixture.policy).unwrap() == original);
            let ledger = fixture
                .state
                .roots()
                .xdg_state
                .join(format!("tirith/sessions/{session}.execution"));
            assert!(
                !ledger.try_exists().unwrap(),
                "preflight recorded execution"
            );

            let log = fs::read_to_string(&fixture.log).unwrap();
            assert!(
                fs::read_to_string(&fixture.queue).unwrap() == log,
                "{session}"
            );
            let head = fs::read(fixture.log.with_extension("jsonl.head")).unwrap();
            paths[usize::from(env == Some("0"))][usize::from(contended)] += 1;
            assert_eq!(
                stderr.matches("audit append failed").count(),
                usize::from(contended)
            );
            if contended {
                assert_eq!(
                    stderr.matches("audit append lock deadline reached").count(),
                    1
                );
                assert!(!stderr.contains("tirith: audit-upload:"));
                assert!(log == previous && head == previous_head);
                let control = paired.take().expect("same-session healthy control");
                assert_same_decision(&control, &verdict);
                refused += usize::from(!flag);
            } else {
                written += 1;
                if !flag {
                    paired = Some(verdict);
                }
            }
            let chain = tirith_core::audit::verify_audit_log(&fixture.log, None);
            assert!(chain.ok);
            assert_eq!(chain.total_lines, written);
            assert_eq!(chain.chained_lines, written - 1);
            let receipt: Value = serde_json::from_slice(&head).unwrap();
            assert_eq!(receipt["count"], written);
            // Under contention this is the retained raw/effective pair for
            // the same session and input, NOT an observation of a new append.
            let record = if contended {
                log.lines().next_back().expect("retained paired verdict")
            } else {
                log.strip_prefix(previous.as_str()).expect("retained log")
            };
            let entry: Value = serde_json::from_str(record).expect("one verdict");
            assert_eq!(entry["entry_type"], "verdict");
            assert_eq!(entry["session_id"], session);
            assert!(entry["command_redacted"] == input);
            assert_eq!(entry["policy_path"], fixture.policy.to_str().unwrap());
            assert_eq!(entry["agent_origin"]["kind"], "agent");
            assert_eq!(entry["agent_origin"]["tool"], agent);
            assert_eq!(entry["interactive"], false);
            assert_eq!(entry["action"], action);
            assert_eq!(entry["raw_action"], raw);
            assert_eq!(entry["raw_rule_ids"], json!(&rules[..raw_count]));
            assert_eq!(entry["rule_ids"], json!(rules));
            queued += usize::from(!flag && !contended);
            previous = log;
            previous_head = head;
        }
        assert_eq!(written, 3);
    }
    assert_eq!(paths, [[8, 4], [4, 4]]);
    let exercised = queued + refused;
    assert_eq!([allowed, warnings, approvals, denials], [4; 4]);
    assert_eq!([queued, refused], [8; 2]);
    println!(
        "TIRITH_MATRIX offline_audit_matrix {exercised} {allowed} {warnings} {approvals} {denials} {queued} {refused}"
    );
}

// Put synthetic bait in the destination itself: the open error includes its
// path, so checking only for the absence of the command would miss a leak.
const AUDIT_PATH_CANARY: &str = "ghp_canary_012345678901234567890123456789";

fn signed_audit_fixture(policy: &str) -> Fixture {
    use std::io::Write as _;

    let mut state = GlobalStateGuard::new().unwrap();
    let data = state.roots().root.join(AUDIT_PATH_CANARY);
    for name in ["XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"] {
        state.set_env(name, &data);
    }
    // Match the command argument, not the stable custom rule ID `local-review`.
    let fixture = Fixture::with_state(
        state,
        &format!("{policy}dlp_custom_patterns: ['[ ](ready|review)']\n"),
    );
    assert!(fixture.log.starts_with(data));

    let key = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    let mut create = File::options();
    create.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        create.mode(0o600);
    }
    for (name, bytes) in [
        ("audit-signing.key", key.to_bytes()),
        ("audit-signing.pub", key.verifying_key().to_bytes()),
    ] {
        create
            .open(fixture.policy.with_file_name(name))
            .unwrap()
            .write_all(&bytes)
            .unwrap();
    }
    fixture
}

fn assert_preflight_only(fixture: &Fixture, session: &str) {
    let roots = fixture.state.roots();
    let sessions = roots.xdg_state.join("tirith/sessions");
    let ledger = sessions.join(format!("{session}.execution"));
    for path in [
        ledger.with_extension("execution.anchor"),
        ledger,
        sessions.join("execution-receipts"),
    ] {
        assert!(
            !path.try_exists().unwrap(),
            "preflight created execution state"
        );
    }
    // Warning history is legitimate; confirmed execution events are not.
    let history = sessions.join(format!("{session}.json"));
    if history.try_exists().unwrap() {
        let history: Value = serde_json::from_slice(&fs::read(history).unwrap()).unwrap();
        assert!(history["typed_events"].as_array().unwrap().is_empty());
    }
    for entry in fs::read_dir(&roots.temp).unwrap() {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        assert!(!name.starts_with("tirith-approval-") && !name.starts_with("tirith-warnack-"));
    }
}

#[test]
fn local_audit_write_matrix_preserves_online_and_offline_preflight_decisions() {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Step {
        Healthy,
        OpenFailure,
        Recovery,
    }

    let mut paths = [[0usize; 2]; 2];
    let (mut allow, mut warn, mut approval, mut block) = (0, 0, 0, 0);
    let (mut audit_written, mut offline_queued, mut best_effort_failed, mut recovered) =
        (0, 0, 0, 0);
    for (input, agent, policy, action, code, pending) in DECISIONS {
        let fixture = signed_audit_fixture(policy);
        let policy_bytes = fs::read(&fixture.policy).unwrap();
        let policy_path = fixture
            .policy
            .to_str()
            .unwrap()
            .replace(AUDIT_PATH_CANARY, "[REDACTED:tirith_canary]");
        let rules: &[&str] = match action {
            "Allow" => &[],
            "Block" => &["custom_rule_match", "agent_denied_by_policy"],
            "Warn" => &["custom_rule_match"],
            _ => unreachable!(),
        };
        let raw_rules = &rules[..usize::from(input == REVIEW)];
        let saved = fixture.log.with_extension("saved");
        let head = fixture.log.with_extension("jsonl.head");
        let mut control = None;
        let mut previous = String::new();
        let mut previous_head = Vec::new();
        let mut previous_hash = Value::Null;
        let mut rows = 0;
        for (offline, paired, repaired) in [
            (false, "online", "online-repaired"),
            (true, "offline", "offline-repaired"),
        ] {
            for step in [Step::Healthy, Step::OpenFailure, Step::Recovery] {
                let obstructed = step == Step::OpenFailure;
                // Keep the measured pair identical. A distinct repair session
                // makes a replay of the missing row distinguishable from progress.
                let session = if step == Step::Recovery {
                    repaired
                } else {
                    paired
                };
                if obstructed {
                    fs::rename(&fixture.log, &saved).unwrap();
                    fs::create_dir(&fixture.log).unwrap();
                }
                let (rc, verdict, stderr) = fixture.observe(
                    fixture
                        .check()
                        .env("TIRITH_SESSION_ID", session)
                        .env("TIRITH_INTEGRATION", agent)
                        .env("TIRITH_OFFLINE", if offline { "1" } else { "0" })
                        .args(["--non-interactive", "--", input]),
                );
                assert!(fs::read(&fixture.policy).unwrap() == policy_bytes);
                assert_preflight_only(&fixture, session);
                assert_eq!(rc, code);
                assert_eq!(verdict["action"], action.to_ascii_lowercase());
                assert_eq!(verdict["interactive_detected"], false);
                assert_eq!(verdict["bypass_requested"], false);
                assert_eq!(verdict["bypass_honored"], false);
                assert_eq!(verdict["tier_reached"], 3);
                assert!(verdict["policy_path_used"]
                    .as_str()
                    .unwrap()
                    .ends_with("policy.yaml"));
                let findings = verdict["findings"].as_array().unwrap();
                assert_eq!(findings.len(), rules.len());
                for (finding, &rule) in findings.iter().zip(rules) {
                    assert_eq!(finding["rule_id"], rule);
                    if rule == "custom_rule_match" {
                        assert_eq!(finding["custom_rule_id"], "local-review");
                    }
                }
                let needs_approval = verdict["requires_approval"].as_bool().unwrap();
                assert_eq!(needs_approval, pending);
                if pending {
                    assert_eq!(verdict["approval_rule"], "custom_rule_match");
                    assert_eq!(verdict["approval_timeout_secs"], 0);
                    assert_eq!(verdict["approval_fallback"], "block");
                    assert_eq!(
                        verdict["approval_description"],
                        "Custom rule 'local-review' matched"
                    );
                } else {
                    for field in [
                        "approval_rule",
                        "approval_timeout_secs",
                        "approval_fallback",
                        "approval_description",
                    ] {
                        assert!(verdict.get(field).is_none(), "unexpected {field}");
                    }
                }
                let diagnostics = verdict["policy_diagnostics"].as_array().unwrap();
                let reports = |text: &str| {
                    diagnostics
                        .iter()
                        .any(|d| d.as_str().unwrap().contains(text))
                };
                let skipped = reports(OFFLINE_SKIP);
                assert_eq!(skipped, offline);
                assert_eq!(reports("remote policy fetch failed"), !offline);
                if let Some(first) = &control {
                    assert_same_decision(first, &verdict);
                } else {
                    control = Some(verdict);
                }

                let failures = stderr.matches("audit append failed").count();
                assert_eq!(failures, usize::from(obstructed));
                assert_eq!(stderr.matches("tirith: audit:").count(), failures);
                assert!(
                    !stderr.contains("audit queue incomplete") && !stderr.contains("audit-spool:")
                );
                assert!(!stderr.contains("audit append lock deadline reached"));
                assert!(
                    !stderr.contains(input)
                        && !stderr.contains("fixture-only")
                        && !stderr.contains(AUDIT_PATH_CANARY)
                );
                if offline || obstructed {
                    assert!(!stderr.contains("tirith: audit-upload:"));
                }
                if offline {
                    assert!(!stderr.contains("tirith: webhook:"));
                } else if input == REVIEW {
                    assert!(stderr.contains("tirith: webhook: skipping"));
                }
                if obstructed {
                    assert!(stderr.lines().any(|line| line
                        == "tirith: audit append failed; recorded history may be incomplete."));
                    let detail = stderr
                        .lines()
                        .find(|line| line.starts_with("tirith: audit: cannot open "))
                        .unwrap();
                    assert!(
                        detail.contains("[REDACTED:tirith_canary]")
                            && detail.contains("log.jsonl: ")
                    );
                    assert!(!detail.chars().any(char::is_control));
                    assert!(fs::read_dir(&fixture.log).unwrap().next().is_none());
                    fs::remove_dir(&fixture.log).unwrap();
                    fs::rename(&saved, &fixture.log).unwrap();
                }

                let log = fs::read_to_string(&fixture.log).unwrap();
                let queue = fs::read_to_string(&fixture.queue).unwrap();
                assert!(queue == log && log.ends_with('\n'));
                let appended = log
                    .strip_prefix(previous.as_str())
                    .expect("retained audit prefix");
                let written = appended.lines().count();
                assert_eq!(written, usize::from(!obstructed));
                let head_bytes = fs::read(&head).unwrap();
                if obstructed {
                    assert!(appended.is_empty() && head_bytes == previous_head);
                } else {
                    let entry: Value = serde_json::from_str(appended).expect("one new verdict");
                    assert!(
                        !appended.contains(input)
                            && !appended.contains("fixture-only")
                            && !appended.contains(AUDIT_PATH_CANARY)
                    );
                    assert_eq!(entry["entry_type"], "verdict");
                    assert_eq!(entry["session_id"], session);
                    assert_eq!(entry["agent_origin"]["kind"], "agent");
                    assert_eq!(entry["agent_origin"]["tool"], agent);
                    assert!(entry["policy_path"] == policy_path);
                    assert_eq!(entry["command_redacted"], "echo[REDACTED:custom]");
                    assert_eq!(entry["bypass_requested"], false);
                    assert_eq!(entry["bypass_honored"], false);
                    assert_eq!(entry["interactive"], false);
                    assert_eq!(entry["tier_reached"], 3);
                    assert_eq!(
                        entry["raw_action"],
                        if input == REVIEW { "Warn" } else { "Allow" }
                    );
                    assert_eq!(entry["raw_rule_ids"], json!(raw_rules));
                    assert_eq!(entry["action"], action);
                    assert_eq!(entry["rule_ids"], json!(rules));
                    assert_eq!(entry["prev_hash"], previous_hash);
                }
                rows += written;
                let mut receipt: Value = serde_json::from_slice(&head_bytes).unwrap();
                assert_eq!(receipt["count"], rows);
                assert_eq!(receipt["signing_enabled"], true);
                let chain = tirith_core::audit::verify_audit_log(&fixture.log, None);
                assert!(
                    chain.ok
                        && chain.signing_expected
                        && chain.head_status.contains("head receipt OK")
                );
                assert_eq!(
                    (chain.total_lines, chain.signed_lines, chain.chained_lines),
                    (rows, rows, rows - 1)
                );
                previous_hash = receipt["head_hash"].take();
                previous_head = head_bytes;
                previous = log;

                // A repaired append is an independent control, not a seventeenth
                // decision. The failed writes above are not command refusals.
                if step == Step::Recovery {
                    recovered += written;
                    continue;
                }
                paths[usize::from(skipped)][failures] += 1;
                audit_written += written;
                // Loopback refusal retains the same bytes online, but only
                // observed offline checks count toward the offline spool.
                if skipped {
                    offline_queued += written;
                }
                best_effort_failed += failures;
                match (rc, needs_approval) {
                    (0, false) => allow += 1,
                    (2, false) => warn += 1,
                    (2, true) => approval += 1,
                    (1, false) => block += 1,
                    _ => panic!("unexpected preflight decision"),
                }
            }
        }
    }
    let total: usize = paths.iter().flatten().sum();
    assert_eq!(paths, [[4; 2]; 2]);
    assert_eq!([allow, warn, approval, block], [4; 4]);
    assert_eq!(
        [
            total,
            audit_written,
            offline_queued,
            best_effort_failed,
            recovered
        ],
        [16, 8, 4, 8, 8]
    );
    println!("TIRITH_OBS audit_durability local_write_matrix {total} {audit_written} {offline_queued} {best_effort_failed} {allow} {warn} {approval} {block} {recovered}");
}

#[test]
fn offline_queue_failures_report_incomplete_uploads_and_recover_on_next_check() {
    let mut deadlines = 0;
    let mut unavailable = 0;
    let mut written = 0;
    let mut queued = 0;
    let mut recovered = 0;
    for (input, agent, policy, action, code, pending) in DECISIONS {
        for locked in [false, true] {
            let fixture = Fixture::new(&format!(
                "{policy}dlp_custom_patterns: ['ready', 'review']\n"
            ));
            let policy_bytes = fs::read(&fixture.policy).unwrap();
            let ledger = fixture
                .state
                .roots()
                .xdg_state
                .join("tirith/sessions/queue-probe.execution");
            let check = || {
                fixture.observe(
                    fixture
                        .check()
                        .env("TIRITH_OFFLINE", "1")
                        .env("TIRITH_INTEGRATION", agent)
                        .env("TIRITH_SESSION_ID", "queue-probe")
                        .env("TIRITH_AUDIT_DEBUG", if locked { "1" } else { "0" })
                        .args(["--non-interactive", "--", input]),
                )
            };
            let held = if locked {
                let file = File::options()
                    .create_new(true)
                    .read(true)
                    .write(true)
                    .open(fixture.queue.with_extension("jsonl.lock"))
                    .unwrap();
                fs2::FileExt::try_lock_exclusive(&file).unwrap();
                Some(file)
            } else {
                fs::create_dir(&fixture.queue).unwrap();
                None
            };
            let (rc, verdict, diagnostics) = check();
            drop(held);
            assert_eq!(rc, code);
            assert_eq!(verdict["action"], action.to_ascii_lowercase());
            assert_eq!(verdict["requires_approval"], pending);
            assert_eq!(verdict["bypass_honored"], false);
            assert_eq!(diagnostics.matches("audit queue incomplete").count(), 1);
            assert!(!diagnostics.contains("audit append failed"));
            assert!(!diagnostics.contains("tirith: audit-upload:"));
            assert!(!ledger.try_exists().unwrap());
            assert!(fs::read(&fixture.policy).unwrap() == policy_bytes);
            let first = fs::read_to_string(&fixture.log).unwrap();
            let event: Value = serde_json::from_str(&first).unwrap();
            assert_eq!(event["action"], action);
            assert_eq!(
                event["raw_action"],
                if input == REVIEW { "Warn" } else { "Allow" }
            );
            let raw_rules = if input == REVIEW {
                json!(["custom_rule_match"])
            } else {
                json!([])
            };
            assert_eq!(event["raw_rule_ids"], raw_rules);
            if action == "Block" {
                assert_eq!(
                    event["rule_ids"],
                    json!(["custom_rule_match", "agent_denied_by_policy"])
                );
            } else {
                assert_eq!(event["rule_ids"], raw_rules);
            }
            let preview = event["command_redacted"].as_str().unwrap();
            assert!(
                preview.starts_with("echo ") && !preview.contains(input.split_once(' ').unwrap().1)
            );
            let chain = tirith_core::audit::verify_audit_log(&fixture.log, None);
            assert!(chain.ok && chain.head_status.contains("head receipt OK"));
            assert_eq!(chain.total_lines, 1);
            written += 1;
            queued += usize::from(fixture.queue.is_file());
            if locked {
                assert!(diagnostics.contains("audit spool lock deadline reached"));
                assert!(!fixture.queue.try_exists().unwrap());
                deadlines += 1;
            } else {
                assert!(fs::read_dir(&fixture.queue).unwrap().next().is_none());
                fs::remove_dir(&fixture.queue).unwrap();
                unavailable += 1;
            }

            let (next_code, next, diagnostics) = check();
            assert_eq!(next_code, code);
            assert_same_decision(&verdict, &next);
            assert!(!diagnostics.contains("audit queue incomplete"));
            assert!(!diagnostics.contains("audit append failed"));
            assert!(!diagnostics.contains("tirith: audit-upload:"));
            let log = fs::read_to_string(&fixture.log).unwrap();
            let appended = log.strip_prefix(&first).unwrap();
            let second: Value = serde_json::from_str(appended).unwrap();
            for field in [
                "action",
                "raw_action",
                "rule_ids",
                "raw_rule_ids",
                "command_redacted",
            ] {
                assert!(event[field] == second[field], "{field} changed");
            }
            assert!(fs::read_to_string(&fixture.queue).unwrap() == appended);
            let chain = tirith_core::audit::verify_audit_log(&fixture.log, None);
            assert!(chain.ok && chain.head_status.contains("head receipt OK"));
            assert_eq!((chain.total_lines, chain.chained_lines), (2, 1));
            assert!(!ledger.try_exists().unwrap());
            assert!(fs::read(&fixture.policy).unwrap() == policy_bytes);
            recovered += 1;
        }
    }
    let cases = deadlines + unavailable;
    assert_eq!(
        [cases, written, queued, deadlines, unavailable, recovered],
        [8, 8, 0, 4, 4, 8]
    );
    println!("TIRITH_OBS audit_durability offline_queue_faults {cases} {written} {queued} {deadlines} {unavailable} {recovered}");
}

#[test]
fn offline_remote_failure_policy_can_refuse_an_otherwise_allowed_bypass() {
    let fixture = Fixture::new("");
    fs::write(
        &fixture.policy,
        "policy_fetch_fail_mode: closed\nallow_bypass_env_noninteractive: true\n",
    )
    .unwrap();
    for flag in [true, false] {
        let (code, verdict, stderr) = fixture.observe(
            fixture
                .check()
                .env("TIRITH", "0")
                .env("TIRITH_OFFLINE", if flag { "0" } else { "1" })
                .args(flag.then_some("--offline"))
                .args(["--non-interactive", "--", "echo ready"]),
        );
        assert_eq!(code, 1);
        assert_eq!(verdict["action"], "block");
        assert_eq!(verdict["policy_path_used"], "fail-closed");
        assert_eq!(verdict["bypass_honored"], false);
        assert!(!stderr.contains("tirith: audit-upload:"));
    }
    assert!(fs::read(&fixture.log).unwrap() == fs::read(&fixture.queue).unwrap());
}

#[test]
fn offline_bypass_reports_sanitized_diagnostics_on_the_selected_channel() {
    let fixture = Fixture::new(
        "allow_bypass_env_noninteractive: true\ndlp_custom_patterns: ['using local policy']\n",
    );
    for mode in ["human", "approval", "json"] {
        let output = fixture
            .command()
            .env("TIRITH", "0")
            .args(["check", "--no-daemon", "--offline", "--non-interactive"])
            .args((mode == "approval").then_some("--approval-check"))
            .args((mode == "json").then_some("--json"))
            .args(["--", REVIEW])
            .output()
            .unwrap();
        fixture.assert_sink_idle();
        assert!(output.status.success(), "{mode}: {output:?}");
        let stdout = std::str::from_utf8(&output.stdout).unwrap();
        let stderr = std::str::from_utf8(&output.stderr).unwrap();
        assert!(!stdout.contains("using local policy") && !stderr.contains("using local policy"));
        if mode == "json" {
            let response: Value = serde_json::from_str(stdout).unwrap();
            assert_eq!(response["action"], "allow");
            assert_eq!(response["bypass_honored"], true);
            assert_eq!(response["policy_diagnostics_count"], 1);
            assert!(response["policy_diagnostics"][0]
                .as_str()
                .unwrap()
                .contains(OFFLINE_SKIP));
            assert!(stderr.is_empty());
        } else {
            assert_eq!(stderr.matches(OFFLINE_SKIP).count(), 1);
            assert!(stderr.starts_with("tirith: policy diagnostic: "));
            if mode == "approval" {
                let path = PathBuf::from(stdout.trim_end());
                assert!(path.starts_with(&fixture.state.roots().temp));
                assert_eq!(
                    fs::read_to_string(path).unwrap(),
                    "TIRITH_REQUIRES_APPROVAL=no\n"
                );
            } else {
                assert!(stdout.is_empty());
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn checks_fall_back_locally_on_a_daemon_from_another_version() {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;

    let fixture = Fixture::new("");
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let state = root.path().join("tirith");
    fs::create_dir(&state).unwrap();
    fs::write(state.join("threatdb-next-check-at"), "99999999999").unwrap();
    let listener = UnixListener::bind(state.join("daemon.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();

    // A daemon reads only a check for its own version and refuses any other
    // name before policy discovery, so it neither decides nor records anything.
    // This one has no offline check. Its raw Allow conflicts with the client's
    // local rule, so we can distinguish delegation from fallback.
    let current = Some(env!("CARGO_PKG_VERSION"));
    let named = |verb: &str| format!("{verb}@{}", env!("CARGO_PKG_VERSION"));
    let serve = |version: Option<&str>| {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut peer = loop {
            match listener.accept() {
                Ok((peer, _)) => break peer,
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("legacy daemon did not receive a request: {e}"),
            }
        };
        peer.set_nonblocking(false).unwrap();
        let timeout = Some(Duration::from_secs(5));
        peer.set_read_timeout(timeout).unwrap();
        peer.set_write_timeout(timeout).unwrap();
        let mut line = String::new();
        BufReader::new(&peer).read_line(&mut line).unwrap();
        let request: Value = serde_json::from_str(&line).unwrap();
        let verb = request["command"].as_str().unwrap();
        let mut response = if version == current && verb == named("check") {
            json!({
                "action": "allow", "findings": [], "exit_code": 0,
                "raw_action": "Allow", "raw_findings": [], "policy_path_used": "legacy-daemon",
            })
        } else {
            json!({
                "action": "allow", "findings": [], "exit_code": 1,
                "error": format!("unknown command: {verb}"),
            })
        };
        if let Some(version) = version {
            response["version"] = version.into();
        }
        writeln!(peer, "{response}").unwrap();
        request
    };

    for (flag, env, closed, version) in [
        (false, "0", false, current), // Only this one may answer.
        (false, "0", false, None),    // 0.5.1 and older name no version.
        (false, "0", false, Some("0.0.1")),
        (true, "0", false, None),
        (true, "0", false, current),
        (false, "1", false, None),
        (false, "1", true, None),
    ] {
        let mut cmd = fixture.command();
        cmd.env("XDG_STATE_HOME", root.path())
            .env("TIRITH_OFFLINE", env)
            .args(["check", "--json", "--non-interactive"])
            .args(flag.then_some("--offline"))
            .args(["--", REVIEW]);
        if closed {
            fs::write(
                &fixture.policy,
                "policy_fetch_fail_mode: closed\nallow_bypass_env_noninteractive: true\n",
            )
            .unwrap();
            cmd.env("TIRITH", "0");
        }
        let (request, (code, verdict, stderr)) = std::thread::scope(|scope| {
            let peer = scope.spawn(|| serve(version));
            let result = fixture.observe(&mut cmd);
            (peer.join().unwrap(), result)
        });
        // No second attempt under another name.
        assert!(matches!(listener.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock));
        let offline = flag || env == "1";
        assert_eq!(request["offline"], offline);
        assert_eq!(
            request["command"],
            named(if offline { "check_offline" } else { "check" })
        );
        if !offline && version == current {
            assert_eq!(code, 0);
            assert_eq!(verdict["policy_path_used"], "legacy-daemon");
            continue;
        }
        assert!(stderr.contains("falling back to local analysis"));
        assert_eq!(
            stderr.contains("tirith daemon stop"),
            version != current,
            "{stderr}"
        );
        if !offline {
            assert_eq!(code, 2);
            assert_eq!(verdict["findings"][0]["custom_rule_id"], "local-review");
            continue;
        }
        assert!(verdict["policy_diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|line| line.as_str().unwrap().contains(OFFLINE_SKIP)));
        assert_eq!(verdict["bypass_honored"], false);
        if closed {
            assert_eq!(code, 1);
            assert_eq!(verdict["action"], "block");
            assert_eq!(verdict["bypass_requested"], true);
            assert_eq!(verdict["policy_path_used"], "fail-closed");
            assert_eq!(
                verdict["findings"][0]["custom_rule_id"],
                "tirith-effective-policy-unavailable"
            );
        } else {
            assert_eq!(code, 2);
            assert_eq!(verdict["action"], "warn");
            assert_eq!(verdict["findings"][0]["custom_rule_id"], "local-review");
        }
    }
}

#[cfg(unix)]
#[test]
fn daemon_evidence_keeps_its_authority_but_cannot_override_local_policy_refusal() {
    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let fixture = Fixture::new("");
    // Share the socket, not the policy or audit roots. Keep sun_path short
    // and the full server path comparable across audit and public JSON:
    // `/home/server` would identify a user and be redacted in public output.
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let state = root.path().join("state");
    let server_home = root.path().join("server");
    let config = server_home.join(".config");
    let server_policy = config.join("tirith/policy.yaml");
    fs::create_dir_all(server_policy.parent().unwrap()).unwrap();
    fs::write(
        &server_policy,
        "allow_bypass_env_noninteractive: false
threat_intel:
  auto_update_hours: 0
dlp_custom_patterns: ['inv07marker']
custom_rules:
  - id: daemon-review
    pattern: '^echo inv07marker$'
    title: Review required
    severity: medium
    context: [exec]
",
    )
    .unwrap();
    let socket = state.join("tirith/daemon.sock");
    let mut daemon = Daemon(
        fixture
            .command()
            .env_remove("TIRITH_SERVER_URL")
            .env_remove("TIRITH_API_KEY")
            .env("TIRITH_OFFLINE", "1")
            .env("HOME", &server_home)
            .env("XDG_STATE_HOME", &state)
            .env("XDG_CONFIG_HOME", config)
            .env("XDG_DATA_HOME", server_home.join("data"))
            .args(["daemon", "start"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    // Exercise the same-uid request gate and warm the engine before the
    // client's five-second deadline. Even a bypass request gets an analyzed
    // Allow here; the refusals below must come from the client.
    {
        use std::io::{BufRead as _, Write as _};

        let mut peer = tirith_test_support::connect_test_daemon(
            &mut daemon.0,
            &socket,
            Duration::from_secs(5),
        )
        .unwrap();
        let timeout = Some(Duration::from_secs(10));
        peer.set_read_timeout(timeout).unwrap();
        peer.set_write_timeout(timeout).unwrap();
        let request = json!({
            "command": "check",
            "input": "echo ready",
            "cwd": fixture.state.roots().cwd,
            "shell": "posix",
            "bypass_requested": true,
            "offline": true,
        });
        writeln!(peer, "{request}").unwrap();
        let mut response = String::new();
        std::io::BufReader::new(peer)
            .read_line(&mut response)
            .unwrap();
        let response: Value = serde_json::from_str(&response).expect("daemon answer");
        assert_eq!(
            response["policy_path_used"],
            server_policy.to_str().unwrap()
        );
        assert_eq!(response["raw_action"], "Allow");
        assert_eq!(response["raw_findings"], json!([]));
        assert_eq!(response["bypass_honored"], false);
    }

    let mut previous = String::new();
    let mut check = |input: &str, bypass: bool| {
        let mut cmd = fixture.command();
        cmd.env("XDG_STATE_HOME", &state)
            .env("TIRITH_SESSION_ID", "daemon-client")
            .args(["check", "--offline", "--non-interactive", "--json"]);
        if bypass {
            cmd.env("TIRITH", "0");
        }
        let (code, verdict, stderr) = fixture.observe(cmd.args(["--", input]));
        assert!(!stderr.contains("tirith: audit-upload:"));
        let log = fs::read_to_string(&fixture.log).unwrap();
        assert!(!log.contains("inv07marker"));
        let appended = log.strip_prefix(previous.as_str()).expect("retained log");
        let entry: Value = serde_json::from_str(appended).expect("one new verdict");
        previous = log;
        assert_eq!(entry["entry_type"], "verdict");
        assert_eq!(entry["session_id"], "daemon-client");
        assert_eq!(entry["policy_path"], verdict["policy_path_used"]);
        assert_eq!(entry["bypass_requested"], bypass);
        assert_eq!(entry["bypass_honored"], false);
        assert_eq!(entry["raw_action"], entry["action"]);
        assert_eq!(entry["raw_rule_ids"], entry["rule_ids"]);
        // A local fallback could also report fail-closed, but would retain
        // the benign command rather than withhold a delegated preview.
        assert_eq!(entry["command_redacted"], "[command withheld]");
        (code, verdict, entry)
    };

    // Closed fail_mode alone isn't a failed resolution. Only the server can
    // produce this finding, and its custom DLP is unavailable to the client.
    fs::write(&fixture.policy, "fail_mode: closed\n").unwrap();
    let (code, verdict, entry) = check("echo inv07marker", false);
    assert_eq!(code, 2);
    assert_eq!(verdict["action"], "warn");
    assert_eq!(verdict["policy_path_used"], server_policy.to_str().unwrap());
    assert_eq!(verdict["findings"][0]["rule_id"], "custom_rule_match");
    assert_eq!(verdict["findings"][0]["custom_rule_id"], "daemon-review");
    assert_eq!(entry["action"], "Warn");
    assert_eq!(entry["rule_ids"], json!(["custom_rule_match"]));
    let session = state.join("tirith/sessions/daemon-client.json");
    let history: Value = serde_json::from_slice(&fs::read(session).unwrap()).unwrap();
    assert_eq!(history["session_id"], entry["session_id"]);
    assert_eq!(history["events"].as_array().unwrap().len(), 1);
    assert_eq!(history["events"][0]["rule_id"], entry["rule_ids"][0]);
    assert_eq!(
        history["events"][0]["command_redacted"],
        entry["command_redacted"]
    );

    let (code, clean, entry) = check("echo ready", false);
    assert_eq!(code, 0);
    assert_eq!(clean["action"], "allow");
    assert_eq!(clean["findings"], json!([]));
    assert_eq!(clean["policy_path_used"], server_policy.to_str().unwrap());
    assert_eq!(clean["bypass_honored"], false);
    assert_eq!(entry["action"], "Allow");
    assert_eq!(entry["rule_ids"], json!([]));
    for (policy, diagnostic, bypass) in [
        ("policy_fetch_fail_mode: closed\n", "failing closed", false),
        ("policy_fetch_fail_mode: closed\n", "failing closed", true),
        (
            "schema_version: 1\ninternal_package_names: broken\n",
            "policy load failed",
            false,
        ),
    ] {
        fs::write(&fixture.policy, policy).unwrap();
        let (code, verdict, entry) = check("echo ready", bypass);
        assert_eq!(code, 1);
        assert_eq!(verdict["action"], "block");
        assert_eq!(verdict["policy_path_used"], "fail-closed");
        assert_eq!(verdict["bypass_requested"], bypass);
        assert_eq!(verdict["bypass_honored"], false);
        assert_eq!(verdict["requires_approval"], false);
        assert_eq!(
            verdict["findings"][0]["custom_rule_id"],
            "tirith-effective-policy-unavailable"
        );
        assert!(verdict["policy_diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|line| line.as_str().unwrap().contains(diagnostic)));
        assert_eq!(entry["policy_path"], "fail-closed");
        assert_eq!(entry["raw_action"], "Block");
        assert_eq!(entry["action"], "Block");
        assert_eq!(entry["rule_ids"], json!(["custom_rule_match"]));
        assert!(daemon.0.try_wait().unwrap().is_none());
    }
    let chain = tirith_core::audit::verify_audit_log(&fixture.log, None);
    assert!(chain.ok);
    assert_eq!(chain.total_lines, 5);
    assert_eq!(chain.chained_lines, 4);
    assert_eq!(
        fs::read(&fixture.log).unwrap(),
        fs::read(state.join("tirith/audit-queue.jsonl")).unwrap()
    );
}

#[test]
fn online_check_reaches_both_server_guards() {
    let fixture = Fixture::new("");
    // A one-shot non-interactive check can exit before its audit thread runs.
    // Hold this control at a real warning prompt until the worker reports.
    let (code, verdict, stderr) = fixture.observe(fixture.check().stdin(Stdio::piped()).args([
        "--interactive",
        "--strict-warn",
        "--",
        REVIEW,
    ]));
    assert_eq!(code, 1, "EOF must refuse the prompt");
    assert_eq!(verdict["action"], "warn");
    assert!(stderr.contains("tirith: webhook: skipping"));
    assert!(stderr.contains("tirith: audit-upload:"));
    assert!(fs::read(&fixture.queue).unwrap() == fs::read(&fixture.log).unwrap());
}

#[test]
fn failed_offline_audit_append_preserves_agent_refusal_without_queueing() {
    let fixture = Fixture::new(APPROVAL);
    // A directory forces a real open failure even for a privileged test user.
    fs::create_dir_all(&fixture.log).unwrap();
    let (code, verdict, stderr) = fixture.observe(
        fixture
            .check()
            .env("TIRITH_INTEGRATION", "denied-agent")
            .args(["--offline", "--non-interactive", "--", REVIEW]),
    );
    assert_eq!(code, 1);
    assert_eq!(verdict["action"], "block");
    assert_eq!(verdict["requires_approval"], false);
    assert!(verdict["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "agent_denied_by_policy"));
    assert!(stderr.contains("audit append failed"));
    assert!(!fixture.queue.try_exists().unwrap());
}

// Inspect the committed slot, not just the newest bytes: only the slot bound
// by the independently published anchor is evidence of a ledger transition.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn anchored_ledger(path: &std::path::Path) -> tirith_core::execution_state::ExecutionLedger {
    use sha2::{Digest as _, Sha256};
    use std::io::{Read as _, Seek as _, SeekFrom};
    use tirith_core::execution_state::ExecutionLedger;

    let anchor = fs::read_to_string(path.with_extension("execution.anchor")).unwrap();
    let mut file = File::open(path).unwrap();
    const SLOT: u64 = 4 * 1024 * 1024;
    assert_eq!(file.metadata().unwrap().len(), SLOT * 2);
    for offset in [0, SLOT] {
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut header = [0; 48];
        file.read_exact(&mut header).unwrap();
        if &header[..8] != b"TIRXST02" {
            continue;
        }
        let len = u64::from_le_bytes(header[8..16].try_into().unwrap());
        assert!((1..=SLOT - header.len() as u64).contains(&len));
        let mut bytes = vec![0; len as usize];
        file.read_exact(&mut bytes).unwrap();
        assert!(Sha256::digest(&bytes)[..] == header[16..]);
        let ledger: ExecutionLedger = serde_json::from_slice(&bytes).unwrap();
        let canonical =
            tirith_core::audit::canonical_json_for_hash(&serde_json::to_value(&ledger).unwrap());
        let digest = Sha256::digest(canonical.as_bytes());
        if anchor
            == format!(
                "TIRITH-EXECUTION-ANCHOR-V2 {} {} {} {digest:x}\n",
                ledger.schema_version, ledger.generation, ledger.instance_id,
            )
        {
            return ledger;
        }
    }
    panic!("execution anchor does not identify a committed slot");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn registered_offline_warning_queues_redacted_preflight_and_consumes_once() {
    use std::io::Write as _;
    use std::os::unix::process::CommandExt as _;

    const OWNER: &str = "offline-receipt";
    const FOREIGN: &str = "offline-foreign";
    let mut retained = 0;
    let mut tightened = 0;
    let mut failed = 0;
    let mut withheld = 0;
    let mut commits = 0;
    let mut post_restore_commits = 0;
    let mut replays = 0;

    for (flag, preflight_env, consume_env, contended) in [
        (true, "0", "0", false),
        (false, "1", "1", false),
        (false, "1", "0", false), // dropping the environment cannot undo offline
        (false, "0", "1", false), // an online preflight may be tightened at consume
        (false, "1", "1", true),
    ] {
        let fixture = Fixture::new("dlp_custom_patterns: ['review']\n");
        let pid = std::process::id().to_string();
        let command = || {
            let mut cmd = fixture.command();
            cmd.env("TIRITH_SESSION_ID", OWNER)
                .env("TIRITH_OFFLINE", preflight_env)
                .process_group(0);
            cmd
        };
        let registration = command()
            .args([
                "__execution-receipt",
                "register",
                "--family",
                "zsh",
                "--shell-pid",
                &pid,
            ])
            .output()
            .unwrap();
        assert!(registration.status.success());
        let instance = std::str::from_utf8(&registration.stdout)
            .unwrap()
            .strip_suffix('\n')
            .expect("registration frame");
        assert_eq!(instance.len(), 64);
        assert!(!String::from_utf8_lossy(&registration.stderr).contains(instance));
        let hook = || {
            let mut cmd = command();
            cmd.env("_TIRITH_RECEIPT_INSTANCE", instance)
                .env("_TIRITH_RECEIPT_SHELL_PID", &pid)
                .env("_TIRITH_RECEIPT_FAMILY", "zsh");
            cmd
        };
        let lock = contended.then(|| fixture.hold_audit_lock());
        let prepared = hook()
            .env("_TIRITH_HOOK", "1")
            .args(["check", "--interactive", "--approval-check"])
            .args(["--execution-receipt", "zsh"])
            .args(flag.then_some("--offline"))
            .args(["--", REVIEW])
            .output()
            .unwrap();
        drop(lock);
        assert_eq!(prepared.status.code(), Some(2));
        let token = prepared
            .stdout
            .strip_prefix(b"TIRITH_EXECUTION_RECEIPT=")
            .and_then(|frame| frame.strip_suffix(b"\n"))
            .filter(|frame| frame.len() == 64 && frame.iter().all(u8::is_ascii_hexdigit))
            .expect("armed receipt");
        let token = std::str::from_utf8(token).unwrap();
        let assert_private = |text: &str| {
            assert!(!text.contains(instance) && !text.contains(token));
        };
        let diagnostics = String::from_utf8_lossy(&prepared.stderr);
        assert_private(&diagnostics);
        let prepared_offline = diagnostics.contains(OFFLINE_SKIP);
        assert_eq!(prepared_offline, flag || preflight_env == "1");
        if !prepared_offline {
            assert!(diagnostics.contains("remote policy fetch failed"));
        }
        let queue = if contended {
            assert!(diagnostics.contains("audit append failed"));
            assert!(diagnostics.contains("audit append lock deadline reached"));
            assert!(!fixture.queue.try_exists().unwrap());
            assert_eq!(fs::metadata(&fixture.log).unwrap().len(), 0);
            failed += 1;
            None
        } else {
            let queue = fs::read_to_string(&fixture.queue).unwrap();
            assert_private(&queue);
            assert!(queue == fs::read_to_string(&fixture.log).unwrap());
            let event: Value = serde_json::from_str(&queue).expect("one preflight verdict");
            assert_eq!(event["session_id"], OWNER);
            assert_eq!(event["action"], "Warn");
            assert_eq!(event["raw_action"], "Warn");
            assert_eq!(event["rule_ids"], json!(["custom_rule_match"]));
            assert_eq!(event["raw_rule_ids"], event["rule_ids"]);
            let preview = event["command_redacted"].as_str().unwrap();
            assert!(preview.starts_with("echo ") && !preview.contains("review"));
            Some(queue)
        };

        let ledger = fixture
            .state
            .roots()
            .xdg_state
            .join(format!("tirith/sessions/{OWNER}.execution"));
        let original = anchored_ledger(&ledger);
        assert_eq!(original.session_id, OWNER);
        assert!(original.confirmed.is_empty() && original.unresolved.is_empty());
        let mut restored = false;

        // Each operation snapshots its own environment. Keep the registered
        // parent, binary, family, cwd, bearer and token identical across IDs.
        let receipt = |session: &str, action: &str| {
            let mut child = hook()
                .env("TIRITH_SESSION_ID", session)
                .env("TIRITH_OFFLINE", consume_env)
                .args(["__execution-receipt", action, "--channel", "zsh"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            let sent = stdin.write_all(token.as_bytes()).and_then(|_| {
                if action == "consume" {
                    stdin.write_all(b"\n")?;
                    stdin.write_all(REVIEW.as_bytes())?;
                }
                Ok(())
            });
            drop(stdin);
            let output = child.wait_with_output().unwrap();
            sent.unwrap();
            assert!(output.stdout.is_empty());
            assert_private(&String::from_utf8_lossy(&output.stderr));
            output
        };
        let reject_foreign = |action: &str| {
            let refused = receipt(FOREIGN, action);
            assert_eq!(refused.status.code(), Some(1), "{action}");
            let diagnostics = String::from_utf8_lossy(&refused.stderr);
            assert!(diagnostics.contains("receipt belongs to a different shell session"));
            // A foreign consume must stop before policy acquisition or even
            // initializing an empty strict ledger for a fresh decision.
            assert!(!diagnostics.contains("remote policy"));
        };
        if flag {
            reject_foreign("consume");
            reject_foreign("reconcile");
            reject_foreign("discard");
            let sessions = fixture.state.roots().xdg_state.join("tirith/sessions");
            let ledger = sessions.join(format!("{FOREIGN}.execution"));
            assert!(!ledger.try_exists().unwrap());
            // Cache-only does not mean reuse of the preflight decision.
            let policy = fs::read(&fixture.policy).unwrap();
            fs::write(&fixture.policy, "policy_fetch_fail_mode: closed\n").unwrap();
            let changed = receipt(OWNER, "consume");
            assert_eq!(changed.status.code(), Some(1));
            assert!(
                String::from_utf8_lossy(&changed.stderr).contains("fresh shell decision changed")
            );
            fs::write(&fixture.policy, policy).unwrap();
        }
        if contended {
            // The optional append failed, but the execution ledger remains
            // mandatory. Withhold it while retaining its deletion anchor.
            let anchor = ledger.with_extension("execution.anchor");
            let authority = fs::read(&anchor).unwrap();
            let saved = ledger.with_extension("unavailable");
            fs::rename(&ledger, &saved).unwrap();
            let refused = receipt(OWNER, "consume");
            assert_eq!(refused.status.code(), Some(1));
            assert!(String::from_utf8_lossy(&refused.stderr)
                .contains("strict execution state is missing"));
            assert!(!ledger.try_exists().unwrap());
            assert!(fs::read(&anchor).unwrap() == authority);
            withheld += 1;
            fs::rename(saved, &ledger).unwrap();
            restored = true;
        }
        assert!(anchored_ledger(&ledger) == original);
        let consumed = receipt(OWNER, "consume");
        assert!(consumed.status.success());
        let committed = anchored_ledger(&ledger);
        assert!(committed.instance_id == original.instance_id);
        assert_eq!(committed.session_id, OWNER);
        // ACK shortens retention only for clean observations. This warning
        // keeps its history, so only the commit advances the ledger.
        assert_eq!(committed.generation, original.generation + 1);
        assert_eq!(committed.next_sequence, original.next_sequence + 1);
        assert!(committed.confirmed.is_empty());
        assert_eq!(committed.unresolved.len(), 1);
        assert!(!committed.unresolved[0].is_confirmed());
        let record = serde_json::to_value(&committed.unresolved[0]).unwrap();
        assert_eq!(record["warning_events"][0]["rule_id"], "custom_rule_match");
        if restored {
            post_restore_commits += 1;
        }
        // The loopback address fails before connect even online. Distinguish
        // a deliberately skipped policy fetch from that online refusal.
        let diagnostics = String::from_utf8_lossy(&consumed.stderr);
        assert!(diagnostics.contains(OFFLINE_SKIP));
        commits += 1;
        if prepared_offline {
            retained += 1;
        } else {
            tightened += 1;
        }
        if flag || contended {
            // A committed outcome now exists. Only the owner may learn it,
            // and learning it does not grant permission to replay.
            reject_foreign("reconcile");
            assert!(anchored_ledger(&ledger) == committed);
            assert!(receipt(OWNER, "reconcile").status.success());
            assert!(anchored_ledger(&ledger) == committed);
        }
        let replay = receipt(OWNER, "consume");
        assert_eq!(replay.status.code(), Some(1));
        let diagnostics = String::from_utf8_lossy(&replay.stderr);
        assert!(diagnostics.contains("failed to open shell execution receipt"));
        assert!(diagnostics.contains("acknowledged and cannot authorize execution"));
        assert!(anchored_ledger(&ledger) == committed);
        replays += 1;
        if let Some(queue) = queue {
            assert!(fs::read_to_string(&fixture.queue).unwrap() == queue);
            assert!(fs::read_to_string(&fixture.log).unwrap() == queue);
        } else {
            assert!(!fixture.queue.try_exists().unwrap());
            assert_eq!(fs::metadata(&fixture.log).unwrap().len(), 0);
        }
        fixture.assert_sink_idle();
    }
    let exercised = retained + tightened;
    // The frozen matrix counts all five commits. Only the withheld-ledger
    // sequence can witness a successful commit after restoration.
    assert_eq!(post_restore_commits, 1);
    assert_eq!(
        [retained, tightened, failed, withheld, commits, replays],
        [4, 1, 1, 1, 5, 5]
    );
    println!(
        "TIRITH_MATRIX registered_audit_recovery {exercised} {retained} {tightened} {failed} {withheld} {commits} {replays}"
    );
}
