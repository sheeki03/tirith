use serde_json::Value;
use std::process::{Command, Output};
use tirith_core::receipt::{ArtifactScanReceipt, CapsuleReceipt, VerdictSummary};
use tirith_test_support::GlobalStateGuard;

/// A schema-v2 `private_verified` artifact-scan receipt as the removed package
/// install wrote it: `fields` plus the stamped schema, engine build, timestamp
/// and content-addressed id. Artifact hashes are sorted like the old writer did.
fn artifact_receipt_fixture(mut fields: serde_json::Value) -> ArtifactScanReceipt {
    let object = fields.as_object_mut().expect("receipt fixture fields");
    object.insert("schema".into(), serde_json::json!(2));
    object.insert("receipt_id".into(), serde_json::json!(""));
    object.insert(
        "engine_build_sha".into(),
        serde_json::json!(tirith_core::receipt::engine_build_sha()),
    );
    object.insert(
        "publication_state".into(),
        serde_json::json!("private_verified"),
    );
    object.insert(
        "timestamp".into(),
        tirith_core::utc::rfc3339(jiff::Timestamp::now()).into(),
    );
    if let Some(serde_json::Value::Array(hashes)) = object.get_mut("artifact_sha256") {
        hashes.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        hashes.dedup();
    }
    let mut receipt: ArtifactScanReceipt =
        serde_json::from_value(fields).expect("receipt fixture deserializes");
    receipt.receipt_id = receipt.compute_content_hash();
    receipt
}

fn run(state: &GlobalStateGuard, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tirith"));
    state.apply_to_command(&mut command);
    command
        .current_dir(&state.roots().cwd)
        .args(args)
        .output()
        .unwrap()
}

fn policy(state: &GlobalStateGuard, pattern: &str) {
    let dir = state.roots().policy.join(".tirith");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.yaml"),
        format!("dlp_custom_patterns: ['{pattern}']\n"),
    )
    .unwrap();
}

fn save(value: &Value, id: &str) -> (std::path::PathBuf, Vec<u8>) {
    let directory = tirith_core::policy::data_dir().unwrap().join("receipts");
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join(format!("{id}.json"));
    let bytes = serde_json::to_vec_pretty(value).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    (path, bytes)
}

#[test]
fn saved_download_receipt_routes_use_current_privacy_without_changing_storage() {
    let state = GlobalStateGuard::new().unwrap();
    policy(&state, "receipt-private");
    let id = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let value = serde_json::json!({
        "url":"https://user:password@example.test/receipt-private?token=receipt-private#secret",
        "final_url":null,"redirects":[],"sha256":id,"size":3,
        "domains_referenced":["receipt-private.example.test"],"paths_referenced":["/receipt-private/key"],
        "analysis_method":"receipt-private","privilege":"user","timestamp":"2026-09-12T00:00:00Z",
        "cwd":"/receipt-private/private","git_repo":null,"git_branch":"receipt-private"
    });
    let (path, original) = save(&value, id);
    let cache = tirith_core::policy::data_dir().unwrap().join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join(id), b"abc").unwrap();
    for args in [
        vec!["receipt", "last", "--json"],
        vec!["receipt", "list", "--json"],
        vec!["receipt", "verify", id, "--json"],
        vec!["receipt", "last"],
        vec!["receipt", "list"],
    ] {
        let output = run(&state, &args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            for secret in ["receipt-private", "user:password", "token=", "#secret"] {
                assert!(!text.contains(secret), "{args:?}: leaked {secret}");
            }
        }
        if args.contains(&"--json") {
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            let result = if result.is_array() {
                &result[0]
            } else {
                &result
            };
            assert_eq!(result["sha256"], id);
            assert!(result.get("cwd").is_none());
            if args.contains(&"verify") {
                assert_eq!(result["valid"], true);
            }
        }
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
}

#[test]
fn canonical_artifact_json_is_unchanged_or_explicitly_refused_under_tighter_privacy() {
    let state = GlobalStateGuard::new().unwrap();
    let receipt = artifact_receipt_fixture(serde_json::json!({
        "tirith_version": "0.4.2",
        "policy_hash": "a".repeat(64),
        "threat_db_sequence": 5,
        "resolver_command": "uv receipt-private-index",
        "resolver_version": "0.8.22",
        "package_manager_version": "25.1",
        "capsule": CapsuleReceipt {
            backend_id: "noop".into(),
            coverage: tirith_core::capsule::CapsuleCoverage::NONE,
        },
        "artifact_sha256": vec!["b".repeat(64)],
        "post_install_record": null,
        "verdict": VerdictSummary {
            action: "Allow".into(),
            rule_ids: vec![],
            finding_count: 0,
        },
    }));
    let id = &receipt.receipt_id;
    let canonical = serde_json::to_value(&receipt).unwrap();
    let (path, original) = save(&canonical, id);
    let initial = run(&state, &["pkg", "receipt", "show", id, "--format", "json"]);
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&initial.stdout).unwrap(),
        canonical
    );
    let mut expected_bytes = serde_json::to_vec_pretty(&receipt).unwrap();
    expected_bytes.push(b'\n');
    assert_eq!(
        initial.stdout, expected_bytes,
        "canonical JSON field order changed"
    );
    policy(&state, ".+");
    for query in [vec!["show", id.as_str()], vec!["last"], vec!["list"]] {
        let mut args = vec!["pkg", "receipt"];
        args.extend(&query);
        args.extend(["--format", "json"]);
        let refused = run(&state, &args);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("display-json"));
        *args.last_mut().unwrap() = "display-json";
        let displayed = run(&state, &args);
        assert!(
            displayed.status.success(),
            "{}",
            String::from_utf8_lossy(&displayed.stderr)
        );
        let shown: Value = serde_json::from_slice(&displayed.stdout).unwrap();
        let shown = if shown.is_array() { &shown[0] } else { &shown };
        assert_eq!(shown["kind"], "artifact_receipt_display");
        assert_eq!(shown["canonical_receipt_id"], *id);
        assert_eq!(shown["stored_content_hash_matches"], true);
        assert_eq!(shown["signature_verification"], "not_performed");
        assert_eq!(shown["receipt"]["verdict"]["action"], "Allow");
        assert_eq!(shown["receipt"]["capsule"]["backend_id"], "noop");
        assert!(!shown.to_string().contains("receipt-private-index"));
        assert!(serde_json::from_value::<ArtifactScanReceipt>(shown.clone()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
}

#[test]
fn receipt_read_budget_refuses_without_raw_content() {
    let state = GlobalStateGuard::new().unwrap();
    let id = "c".repeat(64);
    let (path, _) = save(&serde_json::json!({"private":"never-print-this"}), &id);
    std::fs::File::create(&path)
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    for args in [
        vec!["receipt", "verify", &id, "--json"],
        vec!["pkg", "receipt", "show", &id, "--format", "display-json"],
    ] {
        let refused = run(&state, &args);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&refused.stderr).contains("never-print-this"));
    }
}

mod check_contracts {
    use super::*;
    use std::fs;

    const SESSION: &str = "check-contract";
    const FIRST: &str = "curl -sI https://release.zip/audit-canary";
    const OTHER: &str = "curl -sI https://notes.zip/audit-canary";

    fn isolated() -> GlobalStateGuard {
        let mut state = GlobalStateGuard::new().unwrap();
        state.set_env("TIRITH_SESSION_ID", SESSION);
        state.set_env("TIRITH_LOG", "1");
        fs::create_dir(state.roots().cwd.join(".git")).unwrap();
        state
    }

    fn preflight(state: &GlobalStateGuard, command: &str, flags: &[&str]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tirith"));
        state
            .apply_to_command(&mut child)
            .current_dir(&state.roots().cwd)
            .args(["check", "--offline", "--no-daemon", "--non-interactive"])
            .args(flags)
            .args(["--", command])
            .output()
            .unwrap()
    }

    fn require_approval(state: &GlobalStateGuard) {
        let dir = state.roots().policy.join(".tirith");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("policy.yaml"),
            r#"dlp_custom_patterns: ['audit-canary']
approval_rules:
  - rule_ids: [lookalike_tld]
    timeout_secs: 7
    fallback: allow
escalation:
  - trigger: repeat_count
    rule_ids: [lookalike_tld]
    threshold: 3
    domain_scoped: true
    action: block
"#,
        )
        .unwrap();
    }

    #[test]
    fn clean_and_invalid_policy_keep_hook_diagnostics_and_json_separate() {
        let mut state = isolated();
        let direct = preflight(&state, "printf ready", &[]);
        assert!(direct.status.success());
        assert!(direct.stdout.is_empty());
        assert_eq!(direct.stderr, b"tirith: no issues\n");

        state.set_env("_TIRITH_HOOK", "1");
        let hook = preflight(&state, "printf ready", &[]);
        assert!(hook.status.success());
        assert!(hook.stdout.is_empty() && hook.stderr.is_empty());

        let dir = state.roots().policy.join(".tirith");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("policy.yaml"), "strict_warn: [\n").unwrap();
        let refused = preflight(&state, "printf ready", &[]);
        let text = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(refused.status.code(), Some(1), "{text}");
        assert!(refused.stdout.is_empty());
        assert!(text.contains("tirith: policy diagnostic:"), "{text}");
        assert!(text.contains("policy load failed"), "{text}");
        assert!(text.contains("BLOCKED"), "{text}");
        assert!(!text.contains("no issues"));

        let json = preflight(&state, "printf ready", &["--json"]);
        assert_eq!(json.status.code(), Some(1));
        assert!(json.stderr.is_empty());
        let response: Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(response["action"], "block");
        let diagnostics = response["policy_diagnostics"].as_array().unwrap();
        assert_eq!(response["policy_diagnostics_count"], diagnostics.len());
        assert!(diagnostics
            .iter()
            .any(|line| line.as_str().unwrap().contains("policy load failed")));
    }

    #[test]
    fn human_cooldowns_never_filter_json_or_agent_enforcement() {
        let mut state = isolated();
        state.set_env("TIRITH_INTEGRATION", "display-fixture");
        policy(&state, "audit-canary");
        for hidden in [false, true] {
            let warning = preflight(&state, FIRST, &[]);
            let text = String::from_utf8_lossy(&warning.stderr);
            assert_eq!(warning.status.code(), Some(2), "{text}");
            assert!(warning.stdout.is_empty());
            assert_eq!(text.contains("lookalike_tld"), !hidden, "{text}");
            assert_eq!(text.contains("1 repeated warning(s) suppressed"), hidden);
            assert!(!text.contains("audit-canary"));
        }

        // Strict acknowledgement alone is an obligation, not an approval rule.
        let strict = preflight(&state, FIRST, &["--json", "--strict-warn"]);
        assert_eq!(strict.status.code(), Some(2));
        assert!(strict.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&strict.stdout).contains("audit-canary"));
        let response: Value = serde_json::from_slice(&strict.stdout).unwrap();
        assert_eq!(response["action"], "warn");
        assert_eq!(response["requires_approval"], true);
        assert!(response.get("approval_rule").is_none());
        assert_eq!(response["findings"][0]["rule_id"], "lookalike_tld");

        // JSON with a policy gate must not start a human cooldown either.
        require_approval(&state);
        let gated = preflight(&state, OTHER, &["--json", "--json-schema", "4"]);
        assert_eq!(gated.status.code(), Some(2));
        assert!(gated.stderr.is_empty());
        let response: Value = serde_json::from_slice(&gated.stdout).unwrap();
        assert_eq!(response["schema_version"], 4);
        assert_eq!(response["requires_approval"], true);
        assert_eq!(response["approval_rule"], "lookalike_tld");
        assert_eq!(response["approval_timeout_secs"], 7);
        assert_eq!(response["approval_fallback"], "allow");
        let visible = preflight(&state, OTHER, &[]);
        assert_eq!(visible.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&visible.stderr).contains("lookalike_tld"));

        fs::write(
            state.roots().policy.join(".tirith/policy.yaml"),
            "dlp_custom_patterns: ['audit-canary']\nagent_rules:\n  deny:\n    - kind: agent\n      name: display-fixture\n",
        )
        .unwrap();
        let denied = preflight(&state, FIRST, &[]);
        let text = String::from_utf8_lossy(&denied.stderr);
        assert_eq!(denied.status.code(), Some(1), "{text}");
        assert!(text.contains("BLOCKED") && text.contains("agent_denied_by_policy"));
        assert!(text.contains("lookalike_tld") && !text.contains("suppressed"));
        assert!(!text.contains("audit-canary"));

        let history = tirith_core::session_warnings::load(SESSION);
        assert_eq!(history.total_warnings, 5);
        assert!(history.typed_events.is_empty());
        let log = fs::read_to_string(tirith_core::audit::audit_log_path().unwrap()).unwrap();
        assert!(!log.contains("audit-canary"));
        let rows: Vec<Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 7);
        assert_eq!(rows[2]["event"], "finding_suppressed");
        assert_eq!(rows[6]["agent_origin"]["tool"], "display-fixture");
        assert_eq!(rows[6]["raw_action"], "Warn");
        assert_eq!(rows[6]["action"], "Block");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct RegisteredBash<'a> {
        state: &'a GlobalStateGuard,
        pid: String,
        instance: String,
        seen: std::collections::HashSet<std::path::PathBuf>,
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Reply {
        Yes,
        No,
        Eof,
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl<'a> RegisteredBash<'a> {
        fn new(state: &'a GlobalStateGuard) -> Self {
            let pid = std::process::id().to_string();
            let registration = run(
                state,
                &[
                    "__execution-receipt",
                    "register",
                    "--family",
                    "bash",
                    "--shell-pid",
                    &pid,
                ],
            );
            assert!(registration.status.success());
            let instance = std::str::from_utf8(&registration.stdout)
                .unwrap()
                .trim_end();
            assert!(instance.len() == 64 && instance.bytes().all(|b| b.is_ascii_hexdigit()));
            Self {
                state,
                pid,
                instance: instance.to_owned(),
                seen: Default::default(),
            }
        }

        fn request(&self, channel: &str) -> Command {
            let mut child = Command::new(env!("CARGO_BIN_EXE_tirith"));
            self.state
                .apply_to_command(&mut child)
                .env("_TIRITH_HOOK", "1")
                .env("_TIRITH_RECEIPT_FAMILY", "bash")
                .env("_TIRITH_RECEIPT_SHELL_PID", &self.pid)
                .env("_TIRITH_RECEIPT_INSTANCE", &self.instance)
                .args(["check", "--offline", "--interactive", "--approval-check"])
                .args(["--execution-receipt", channel]);
            child
        }

        fn check(&self, channel: &str, command: &str, strict: bool) -> Command {
            let mut child = self.request(channel);
            child
                .args(strict.then_some("--strict-warn"))
                .args(["--", command]);
            child
        }

        // Identify the one new record even when the child withheld its bearer.
        fn new_receipt(&self) -> (std::path::PathBuf, Value) {
            let store = tirith_core::policy::state_dir()
                .unwrap()
                .join("sessions/execution-receipts");
            let mut paths = fs::read_dir(store)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| {
                    path.extension().is_some_and(|ext| ext == "json") && !self.seen.contains(path)
                });
            let path = paths.next().expect("no new receipt");
            assert!(paths.next().is_none(), "multiple new receipts");
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(metadata.is_file() && metadata.len() <= 64 * 1024);
            let row: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(row["session_id"], SESSION);
            (path, row)
        }

        fn observe(&mut self, output: &Output, exit: i32, approval: bool, ack: bool) {
            use sha2::{Digest as _, Sha256};

            assert_eq!(
                output.status.code(),
                Some(exit),
                "registered receipt child: {}",
                output.status
            );
            let (path, row) = self.new_receipt();
            assert!(self.seen.insert(path));
            assert_eq!(row["requires_approval"], approval);
            assert_eq!(row["requires_warn_ack"], ack);
            if approval {
                assert_eq!(row["approval_fallback"], "allow");
            }
            let state = &row["state"];
            if exit == 1 {
                assert!(output.stdout.is_empty());
                assert_eq!(state["status"], "discarded");
                assert!(state.get("approval").is_none());
                assert!(state.get("warn_ack_proof_sha256").is_none());
                return;
            }

            let token = output
                .stdout
                .strip_prefix(b"TIRITH_EXECUTION_RECEIPT=")
                .and_then(|line| line.strip_suffix(b"\n"))
                .expect("missing armed receipt frame");
            assert!(token.len() == 64 && token.iter().all(u8::is_ascii_hexdigit));
            assert!(row["token_sha256"] == format!("{:x}", Sha256::digest(token)));
            assert_eq!(state["status"], "armed");
            let grant = state["approval"]["granted"]["proof_sha256"].as_str();
            let warning = state["warn_ack_proof_sha256"].as_str();
            assert_eq!(grant.is_some(), approval);
            assert_eq!(warning.is_some(), ack);
            for proof in [grant, warning].into_iter().flatten() {
                assert!(proof.len() == 64 && proof.bytes().all(|b| b.is_ascii_hexdigit()));
            }
            if approval && ack {
                assert!(grant != warning);
            }
        }

        // The CLI must remain the registered parent's direct child. Give it a
        // private controlling terminal, keeping both protocol streams separate.
        fn interact(&self, approval: Reply, ack: Option<Reply>) -> Output {
            use std::io::{ErrorKind, Read as _, Write as _};
            use std::os::fd::{AsRawFd as _, FromRawFd as _};
            use std::os::unix::process::CommandExt as _;
            use std::process::{Child, Stdio};
            use std::time::{Duration, Instant};

            struct Reap(Option<Child>);
            impl Drop for Reap {
                fn drop(&mut self) {
                    if let Some(child) = &mut self.0 {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                }
            }

            let (mut master, mut slave) = (-1, -1);
            // SAFETY: openpty initializes both owned descriptors on success.
            assert_eq!(
                unsafe {
                    libc::openpty(
                        &mut master,
                        &mut slave,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                },
                0
            );
            let mut master = unsafe { fs::File::from_raw_fd(master) };
            let slave = unsafe { fs::File::from_raw_fd(slave) };
            for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
                assert_eq!(
                    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
                    0
                );
            }
            let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
            assert!(flags >= 0);
            assert_eq!(
                unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
                0
            );
            let mut mode = std::mem::MaybeUninit::<libc::termios>::uninit();
            assert_eq!(
                unsafe { libc::tcgetattr(slave.as_raw_fd(), mode.as_mut_ptr()) },
                0
            );
            let eof = [unsafe { mode.assume_init() }.c_cc[libc::VEOF]];

            let mut command = self.check("bash-enter", OTHER, true);
            command
                .stdin(slave)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            // SAFETY: only session/terminal syscalls in the child before exec.
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() < 0
                        || libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) < 0
                        || libc::tcsetpgrp(libc::STDIN_FILENO, libc::getpgrp()) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut guard = Reap(Some(command.spawn().unwrap()));
            drop(command);
            let child = guard.0.as_mut().unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            const APPROVE: &str = "Approve? (7s timeout) [y/N] ";
            const ACK: &str = "tirith: proceed with 1 warning(s)? [y/N] ";
            let mut script = std::iter::once((APPROVE, approval))
                .chain(ack.map(|reply| (ACK, reply)))
                .peekable();
            let mut transcript = Vec::new();
            let mut chunk = [0; 1024];
            loop {
                assert!(
                    Instant::now() < deadline,
                    "owned prompt child exceeded deadline"
                );
                let exited = child.try_wait().unwrap().is_some();
                match master.read(&mut chunk) {
                    Ok(0) => {}
                    Ok(n) => {
                        transcript.extend_from_slice(&chunk[..n]);
                        assert!(transcript.len() <= 64 * 1024);
                        // Input is flushed before *each* prompt. Never prequeue
                        // the second answer or treat an elapsed delay as readiness.
                        if let Some(&(prompt, response)) = script.peek() {
                            if transcript.ends_with(prompt.as_bytes()) {
                                let (_, row) = self.new_receipt();
                                assert_eq!(row["state"]["status"], "prepared");
                                assert_eq!(row["requires_approval"], true);
                                assert_eq!(row["requires_warn_ack"], true);
                                let mut stdout = libc::pollfd {
                                    fd: child.stdout.as_ref().unwrap().as_raw_fd(),
                                    events: libc::POLLIN,
                                    revents: 0,
                                };
                                assert_eq!(unsafe { libc::poll(&mut stdout, 1, 0) }, 0);
                                master
                                    .write_all(match response {
                                        Reply::Yes => b"yes\n",
                                        Reply::No => b"no\n",
                                        Reply::Eof => &eof,
                                    })
                                    .unwrap();
                                script.next();
                            }
                        }
                        continue;
                    }
                    Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                    Err(error)
                        if error.kind() == ErrorKind::WouldBlock
                            || error.raw_os_error() == Some(libc::EIO) => {}
                    Err(error) => panic!("read test terminal: {error}"),
                }
                if exited {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(script.next().is_none(), "missing prompt");
            let text = std::str::from_utf8(&transcript).unwrap();
            assert_eq!(text.matches(APPROVE).count(), 1);
            assert_eq!(text.matches(ACK).count(), usize::from(ack.is_some()));
            assert_eq!(text.contains("approval rejected"), approval == Reply::No);
            assert_eq!(
                text.contains("warnings not acknowledged"),
                ack == Some(Reply::No)
            );
            assert!(!text.contains("fallback:") && !text.contains("audit-canary"));
            assert!(!text.contains("TIRITH_EXECUTION_RECEIPT="));
            guard.0.take().unwrap().wait_with_output().unwrap()
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn unpromptable_owned_checks_never_publish_pending_receipts() {
        use std::os::unix::process::CommandExt as _;
        use Reply::{Eof, No, Yes};

        let state = isolated();
        let mut bash = RegisteredBash::new(&state);
        let mut attempts = 0;
        let mut unsupported = 0;
        let mut unavailable = 0;

        // An advisory can publish. A mandatory ACK cannot be skipped even
        // when a prior advisory has already cooled the finding.
        let advisory = bash
            .check("bash-preexec", FIRST, false)
            .process_group(0)
            .output()
            .unwrap();
        bash.observe(&advisory, 2, false, false);
        for (channel, approval, strict) in [
            ("bash-preexec", false, true),
            ("bash-preexec", true, false),
            ("bash-enter", true, false),
            ("bash-preexec", true, true),
            ("bash-enter", true, true),
        ] {
            if approval && !strict && channel == "bash-preexec" {
                require_approval(&state);
            }
            let command = if approval { OTHER } else { FIRST };
            // Never let a test prompt on the runner's foreground terminal.
            let denied = bash
                .check(channel, command, strict)
                .process_group(0)
                .output()
                .unwrap();
            bash.observe(&denied, 1, approval, strict);
            let diagnostic = std::str::from_utf8(&denied.stderr).unwrap();
            if !approval {
                assert!(diagnostic.contains("repeated warning(s) suppressed"));
            }
            assert!(!diagnostic.contains("fallback:"));
            if diagnostic.contains("Bash preexec cannot") {
                assert_eq!(channel, "bash-preexec");
                unsupported += 1;
            } else {
                assert_eq!(channel, "bash-enter");
                assert!(diagnostic.contains("shell receipt interaction failed"));
                assert!(
                    diagnostic.contains("open controlling terminal")
                        || diagnostic.contains("foreground process group")
                );
                unavailable += 1;
            }
            attempts += 1;
        }

        let mut authorized = 0;
        let mut missing_ack = 0;
        let mut rejected = 0;
        let mut ack_rejected = 0;
        let mut approval_eof = 0;
        for (approval, ack) in [
            (Yes, Some(Yes)),
            (Yes, Some(No)),
            (Yes, Some(Eof)),
            (No, None),
            (Eof, None),
        ] {
            let output = bash.interact(approval, ack);
            let both = approval == Yes && ack == Some(Yes);
            bash.observe(&output, if both { 0 } else { 1 }, true, true);
            if output.status.success() {
                assert!(output.stderr.is_empty());
                authorized += 1;
            } else if output.stderr.is_empty() {
                assert!(approval == No || ack == Some(No));
                rejected += 1;
                ack_rejected += usize::from(ack == Some(No));
            } else {
                let diagnostic = std::str::from_utf8(&output.stderr).unwrap();
                assert!(diagnostic.contains("controlling terminal closed before a response"));
                assert!(!diagnostic.contains("fallback:"));
                if approval == Eof {
                    approval_eof += 1;
                } else {
                    assert_eq!(ack, Some(Eof));
                    missing_ack += 1;
                }
            }
            attempts += 1;
        }
        assert_eq!((attempts, authorized, missing_ack, rejected), (10, 1, 1, 2));
        assert_eq!(
            (ack_rejected, approval_eof, unavailable, unsupported),
            (1, 1, 2, 3)
        );
        // The last two columns split ACK rejection from all explicit denials,
        // and no usable terminal from all pre-approval I/O failures.
        let io_refused = approval_eof + unavailable;
        println!(
            "TIRITH_OBS independent_ack registered_child {attempts} {authorized} {missing_ack} {rejected} {io_refused} {unsupported} {ack_rejected} {unavailable}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn warn_only_completion_requires_a_rendered_preexec_refusal() {
        use std::os::unix::process::CommandExt as _;

        let state = isolated();
        let mut bash = RegisteredBash::new(&state);
        let sink = state.roots().cwd.join("read-only");
        fs::write(&sink, []).unwrap();
        for (channel, warn, signal, broken, exit) in [
            ("bash-preexec", true, "1", false, 5),
            ("bash-preexec", true, "0", false, 1),
            ("bash-preexec", false, "1", false, 1),
            ("bash-enter", true, "1", false, 1),
            ("bash-preexec", true, "1", true, 1),
        ] {
            let mut child = bash.request(channel);
            child
                .process_group(0)
                .env("_TIRITH_WARN_ONLY_RESULT", signal)
                .args(warn.then_some("--warn-only"))
                .args(["--", "printf 'echo example' | sh"]);
            if broken {
                child.stderr(fs::File::open(&sink).unwrap());
            }
            let output = child.output().unwrap();
            assert_eq!(
                output.status.code(),
                Some(exit),
                "{channel} warn={warn} signal={signal} broken={broken}"
            );
            assert!(output.stdout.is_empty());
            let (path, row) = bash.new_receipt();
            assert!(bash.seen.insert(path));
            assert_eq!(row["state"]["status"], "discarded");
            assert_eq!(output.stderr.is_empty(), broken);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn owned_display_failure_discards_before_diagnostics() {
        use std::os::fd::FromRawFd as _;
        use std::os::unix::process::CommandExt as _;

        let state = isolated();
        policy(&state, "audit-canary");
        let mut bash = RegisteredBash::new(&state);
        let path = state.roots().cwd.join("read-only-sink");
        fs::write(&path, []).unwrap();
        let mut discarded = 0;
        let mut read_only = 0;
        let mut broken_pipe = 0;
        // Fail both the original rendering and the repeated-warning notice.
        for (command, pipe) in [(FIRST, false), (OTHER, true)] {
            for _ in 0..2 {
                let sink = if pipe {
                    let mut fds = [-1; 2];
                    // SAFETY: a successful pipe gives us ownership of both
                    // descriptors. Close the reader before spawning the writer.
                    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
                    drop(unsafe { fs::File::from_raw_fd(fds[0]) });
                    unsafe { fs::File::from_raw_fd(fds[1]) }
                } else {
                    fs::File::open(&path).unwrap()
                };
                let output = bash
                    .check("bash-preexec", command, false)
                    .process_group(0)
                    .stderr(sink)
                    .output()
                    .unwrap();
                bash.observe(&output, 1, false, false);
                discarded += 1;
                if pipe {
                    broken_pipe += 1;
                } else {
                    read_only += 1;
                }
            }
        }
        assert_eq!(fs::metadata(path).unwrap().len(), 0);
        let history = tirith_core::session_warnings::load(SESSION);
        assert_eq!(history.cooldowns.len(), 2);
        assert!(history.typed_events.is_empty());
        let log = tirith_core::audit::audit_log_path().unwrap();
        assert!(tirith_core::audit::verify_audit_log(&log, None).ok);
        let audit = fs::read_to_string(log).unwrap();
        assert!(!audit.contains("audit-canary"));
        let mut rows = audit
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap());
        let mut retained = 0;
        let mut rollups = 0;
        for repeated in [false, true, false, true] {
            let row = rows.next().unwrap();
            assert_eq!(row["entry_type"], "verdict");
            assert_eq!(row["action"], "Warn");
            assert_eq!(row["raw_action"], "Warn");
            assert_eq!(row["rule_ids"], serde_json::json!(["lookalike_tld"]));
            assert_eq!(row["raw_rule_ids"], row["rule_ids"]);
            retained += 1;
            if repeated {
                let rollup = rows.next().unwrap();
                assert_eq!(rollup["event"], "finding_suppressed");
                assert_eq!(rollup["detail"], "rule_id=lookalike_tld");
                rollups += 1;
            }
        }
        assert!(rows.next().is_none());
        assert_eq!(
            (discarded, read_only, broken_pipe, retained, rollups),
            (4, 2, 2, 4, 2)
        );
        println!(
            "TIRITH_OBS suppression_is_display_only failed_output {discarded} {read_only} {broken_pipe} {retained} {rollups}"
        );
    }

    #[test]
    fn quiet_suppression_keeps_ack_independent_of_approval() {
        let state = isolated();
        policy(&state, "audit-canary");
        for (strict, exit, hidden) in [(false, 2, false), (true, 3, true), (false, 2, true)] {
            let mut child = Command::new(env!("CARGO_BIN_EXE_tirith"));
            let output = state
                .apply_to_command(&mut child)
                .args([
                    "check",
                    "--quiet",
                    "--offline",
                    "--non-interactive",
                    "--approval-check",
                ])
                .args(strict.then_some("--strict-warn"))
                .args(["--", FIRST])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(exit));
            let text = std::str::from_utf8(&output.stderr).unwrap();
            assert!(!text.contains("audit-canary"));
            assert_eq!(text.contains("lookalike_tld"), !hidden);
            assert_eq!(text.contains("1 repeated warning(s) suppressed"), hidden);
            let mut paths = std::str::from_utf8(&output.stdout).unwrap().lines();
            let approval = fs::read_to_string(paths.next().unwrap()).unwrap();
            assert_eq!(approval, "TIRITH_REQUIRES_APPROVAL=no\n");
            if strict {
                let ack = fs::read_to_string(paths.next().unwrap()).unwrap();
                assert!(ack.contains("TIRITH_WARN_ACK_REQUIRED=yes\n"));
                assert!(ack.contains("TIRITH_WARN_ACK_FINDINGS=1\n"));
                assert!(ack.contains("TIRITH_WARN_ACK_MAX_SEVERITY=MEDIUM\n"));
            }
            assert!(paths.next().is_none());
        }

        let history = tirith_core::session_warnings::load(SESSION);
        assert_eq!(history.total_warnings, 3);
        assert!(history.typed_events.is_empty());
        let path = tirith_core::audit::audit_log_path().unwrap();
        assert!(tirith_core::audit::verify_audit_log(&path, None).ok);
        let audit = fs::read_to_string(path).unwrap();
        assert!(!audit.contains("audit-canary"));
        let mut rows = audit
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap());
        for hidden in [false, true, true] {
            let row = rows.next().unwrap();
            assert_eq!(row["entry_type"], "verdict");
            assert_eq!(row["action"], "Warn");
            assert_eq!(row["raw_action"], "Warn");
            assert_eq!(row["rule_ids"], serde_json::json!(["lookalike_tld"]));
            assert_eq!(row["raw_rule_ids"], row["rule_ids"]);
            if hidden {
                assert_eq!(rows.next().unwrap()["event"], "finding_suppressed");
            }
        }
        assert!(rows.next().is_none());
    }

    #[test]
    fn suppression_preserves_approval_ack_escalation_and_offline_audit() {
        // command, strict, legacy hook exit, collapsed. The other domain
        // neither inherits the first cooldown nor contributes to its count.
        let cases = [
            ("printf ready", false, 0, false),
            (FIRST, true, 3, false),
            (FIRST, true, 3, true),
            (OTHER, false, 2, false),
            (FIRST, true, 1, false),
            (FIRST, true, 1, false),
        ];
        for failed_append in [false, true] {
            let mut state = isolated();
            require_approval(&state);
            // Enable the offline spool without a routable policy endpoint.
            state.set_env("TIRITH_SERVER_URL", "not-a-url");
            state.set_env("TIRITH_API_KEY", "inert-fixture");
            state.set_env("TIRITH_AUDIT_DEBUG", "1");
            let log = tirith_core::audit::audit_log_path().unwrap();
            let queue = tirith_core::policy::state_dir()
                .unwrap()
                .join("audit-queue.jsonl");
            if failed_append {
                // Real I/O failure even under a privileged test runner.
                fs::create_dir_all(&log).unwrap();
            }

            for (command, strict, exit, hidden) in cases {
                let mut child = Command::new(env!("CARGO_BIN_EXE_tirith"));
                let result = state
                    .apply_to_command(&mut child)
                    .args([
                        "check",
                        "--offline",
                        "--non-interactive",
                        "--approval-check",
                    ])
                    .args(strict.then_some("--strict-warn"))
                    .args(["--", command])
                    .output()
                    .unwrap();
                let text = String::from_utf8_lossy(&result.stderr);
                assert_eq!(result.status.code(), Some(exit), "{command}: {text}");
                assert_eq!(text.contains("tirith: audit: cannot open"), failed_append);
                assert!(!text.contains("audit-canary"));
                if exit == 0 && !failed_append {
                    assert!(text.lines().eq([concat!(
                        "tirith: policy diagnostic: tirith: warning: ",
                        "offline check skipped remote policy fetch, using local policy"
                    )]));
                }
                assert_eq!(text.contains("1 repeated warning(s) suppressed"), hidden);
                assert_eq!(
                    text.contains("lookalike_tld"),
                    exit != 0 && !hidden,
                    "{text}"
                );
                assert_eq!(text.contains("BLOCKED"), exit == 1, "{text}");

                let stdout = String::from_utf8(result.stdout).unwrap();
                let mut paths = stdout.lines();
                let approval = fs::read_to_string(paths.next().unwrap()).unwrap();
                if matches!(exit, 2 | 3) {
                    for field in [
                        "TIRITH_REQUIRES_APPROVAL=yes",
                        "TIRITH_APPROVAL_RULE=lookalike_tld",
                        "TIRITH_APPROVAL_TIMEOUT=7",
                        "TIRITH_APPROVAL_FALLBACK=allow",
                    ] {
                        assert!(approval.lines().any(|line| line == field), "{approval}");
                    }
                } else {
                    assert_eq!(approval, "TIRITH_REQUIRES_APPROVAL=no\n");
                }
                if exit == 3 {
                    let ack = fs::read_to_string(paths.next().unwrap()).unwrap();
                    assert!(ack.contains("TIRITH_WARN_ACK_REQUIRED=yes\n"));
                    assert!(ack.contains("TIRITH_WARN_ACK_FINDINGS=1\n"));
                    assert!(ack.contains("TIRITH_WARN_ACK_MAX_SEVERITY=MEDIUM\n"));
                }
                assert_eq!(paths.next(), None);
            }

            let history = tirith_core::session_warnings::load(SESSION);
            assert_eq!(history.total_warnings, 3);
            assert_eq!(history.escalation_events.len(), 2);
            assert!(
                history.typed_events.is_empty(),
                "preflight is not execution"
            );
            if failed_append {
                assert!(!queue.try_exists().unwrap());
                continue;
            }

            let report = tirith_core::audit::verify_audit_log(&log, None);
            assert!(report.ok, "{report:?}");
            let audit = fs::read_to_string(log).unwrap();
            let queued = fs::read_to_string(queue).unwrap();
            assert!(!audit.contains("audit-canary"));
            let mut entries = audit.lines();
            let mut uploads = queued.lines();
            for (_, _, exit, hidden) in cases {
                let line = entries.next().unwrap();
                assert_eq!(uploads.next(), Some(line));
                let row: Value = serde_json::from_str(line).unwrap();
                let rules = if exit == 0 {
                    serde_json::json!([])
                } else {
                    serde_json::json!(["lookalike_tld"])
                };
                assert_eq!(row["entry_type"], "verdict");
                assert_eq!(row["session_id"], SESSION);
                assert_eq!(row["raw_rule_ids"], rules);
                assert_eq!(row["rule_ids"], rules);
                assert_eq!(row["raw_action"], if exit == 0 { "Allow" } else { "Warn" });
                let action = match exit {
                    0 => "Allow",
                    1 => "Block",
                    _ => "Warn",
                };
                assert_eq!(row["action"], action);
                if hidden {
                    let rollup: Value = serde_json::from_str(entries.next().unwrap()).unwrap();
                    assert_eq!(rollup["event"], "finding_suppressed");
                    assert_eq!(rollup["detail"], "rule_id=lookalike_tld");
                }
            }
            assert_eq!(entries.next(), None);
            assert_eq!(uploads.next(), None);
        }
    }
}
