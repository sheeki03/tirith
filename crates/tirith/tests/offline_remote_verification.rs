//! Exercise the actual protocol-v3 caller and helper processes. The literal
//! HTTP endpoint fails online preflight before DNS or transport; a fetch failure
//! and an offline skip both fall back locally, so distinguish them explicitly.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::path::Path;

#[path = "pty_support/mod.rs"]
mod pty_support;
use pty_support::{embedded_hook, tirith_bin, IsolatedEnv, PtySession};

const PROMPT: &str = "VERIFY_READY> ";
const START: &str = "_tirith_verification_probe start";
const SKIPPED: &str = "offline check skipped remote policy fetch";
const FETCHED: &str = "remote policy fetch failed";

fn line(shell: &mut PtySession, command: &str) -> String {
    shell.clear_buffer();
    shell.send_line(command);
    shell.expect(PROMPT)
}

fn caller(env: &mut IsolatedEnv, offline: &str, fallback: &str) -> PtySession {
    let root = env.config_home.join("org");
    fs::create_dir_all(root.join(".tirith")).unwrap();
    fs::create_dir(env.workdir.join(".git")).unwrap();
    // An online transition must stay local even if the policy stops loading.
    let state = env.state_home.join("tirith");
    fs::create_dir_all(&state).unwrap();
    fs::write(state.join("threatdb-next-check-at"), "99999999999").unwrap();
    fs::write(
        root.join(".tirith/policy.yaml"),
        format!("policy_fetch_fail_mode: {fallback}\nthreat_intel:\n  auto_update_hours: 0\n"),
    )
    .unwrap();
    let hook = embedded_hook("bash-hook.bash");
    let hook_dir = hook.parent().unwrap().parent().unwrap();
    env.set("TIRITH_POLICY_ROOT", root.to_str().unwrap())
        .set("TIRITH_SERVER_URL", "http://127.0.0.1:1")
        .set("TIRITH_API_KEY", "fixture-only")
        .set("TIRITH_OFFLINE", offline)
        .set("TIRITH_BASH_MODE", "preexec")
        .set("TIRITH_BASH_PREEXEC_ENFORCE", "1")
        .set("TIRITH_SHELL_DIR", hook_dir.to_str().unwrap())
        .set("FIXTURE_HOOK", hook.to_str().unwrap())
        .set("FIXTURE_BIN", tirith_bin().to_str().unwrap())
        .set("PS1", PROMPT);
    let mut shell = PtySession::spawn(
        env,
        Path::new("/bin/bash"),
        &["--noprofile", "--norc", "-i"],
    );
    shell.expect(PROMPT);
    line(
        &mut shell,
        r#"source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN""#,
    );
    shell
}

fn offline_result(output: &str) -> serde_json::Value {
    assert!(output.contains(SKIPPED));
    assert!(!output.contains(FETCHED));
    let start = output.find('{').expect("authenticated helper response");
    serde_json::Deserializer::from_str(&output[start..])
        .into_iter()
        .next()
        .unwrap()
        .unwrap()
}

fn challenge(start: &str) -> &str {
    assert!(start.contains("Evidence expires"));
    start
        .lines()
        .find_map(|line| {
            let command = line.trim().strip_prefix("_tirith_verification_probe ")?;
            let id = command.strip_suffix(" allowed")?;
            uuid::Uuid::parse_str(id).ok()?;
            Some(id)
        })
        .expect("start must issue an authenticated challenge")
}

#[test]
fn offline_remote_verification_keeps_the_same_policy_through_status_projection() {
    let mut env = IsolatedEnv::new();
    let mut shell = caller(&mut env, "1", "open");
    let start = line(&mut shell, START);
    assert!(start.contains(SKIPPED));
    assert!(!start.contains(FETCHED));
    let id = challenge(&start);
    let probe = |shell: &mut PtySession, kind: &str| {
        line(shell, &format!("_tirith_verification_probe {id} {kind}"))
    };
    let allowed = offline_result(&probe(&mut shell, "allowed"));
    assert_eq!(allowed["observation"]["challenge_id"], id);
    assert_eq!(allowed["observation"]["status"], "pending");
    assert_eq!(allowed["protection"]["verified_blocking"], false);

    let blocked = probe(&mut shell, "blocked");
    assert!(blocked.contains("diagnostic command blocked"));
    assert!(!blocked.contains("\"observation\""));
    let result = offline_result(&probe(&mut shell, "status"));
    assert_eq!(result["observation"]["challenge_id"], id);
    assert_eq!(result["observation"]["status"], "observed_blocking");
    assert_eq!(result["status"]["protected"], true);
    assert_eq!(result["status_exit_code"], 0);
    shell.close();
    assert!(!env.data_home.join("tirith/shell").try_exists().unwrap());
}

#[test]
fn offline_remote_verification_honors_closed_fallback_before_start() {
    let mut env = IsolatedEnv::new();
    let mut shell = caller(&mut env, " YeS ", "closed");
    let denied = line(&mut shell, START);
    assert!(denied.contains("offline check skipped remote policy fetch, failing closed"));
    assert!(denied.contains("BLOCKED"));
    assert!(!denied.contains("Evidence expires"));
    // The closed policy would also block the harness's typed `exit`.
    fs::remove_file(env.config_home.join("org/.tirith/policy.yaml")).unwrap();
    shell.close();
}

#[test]
fn offline_remote_verification_does_not_force_offline_when_disabled() {
    let mut env = IsolatedEnv::new();
    let mut shell = caller(&mut env, "0", "open");
    let start = line(&mut shell, START);
    let online = challenge(&start);
    assert!(start.contains(FETCHED));
    assert!(!start.contains(SKIPPED));

    // Keep the registered caller and policy fixed. A new check and its
    // helper must both follow the current shell, not the registration env.
    line(&mut shell, "export TIRITH_OFFLINE=yes");
    let second = line(&mut shell, START);
    let offline = challenge(&second);
    assert!(online != offline);
    assert!(second.contains(SKIPPED));
    assert!(!second.contains(FETCHED));

    line(&mut shell, "export TIRITH_OFFLINE=0");
    let third = line(&mut shell, START);
    let restored = challenge(&third);
    assert!(restored != offline && restored != online);
    assert!(third.contains(FETCHED));
    assert!(!third.contains(SKIPPED));
    shell.close();
}
