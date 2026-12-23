//! The optional onboarding question, answered on a real terminal.
#![cfg(unix)]

mod pty_support;

use pty_support::{tirith_bin, IsolatedEnv, PtySession};

/// Decline the ordinary steps, then answer the question about skills.
fn onboard(env: &IsolatedEnv, answer: &str) {
    let mut session = PtySession::spawn(env, &tirith_bin(), &["onboard", "--apply"]);
    session.expect("shell-hook line to install?");
    session.send_line("n");
    session.expect("change plan?");
    session.send_line("n");
    session.expect("Block every agent skill install and update? [y/N]");
    session.send_line(answer);
    session.expect(if answer == "y" {
        "applied 1 action(s)"
    } else {
        "no actions applied"
    });
}

#[test]
fn blocking_every_skill_install_needs_an_explicit_yes() {
    let env = IsolatedEnv::new();
    let policy = env.config_home.join("tirith/policy.yaml");
    onboard(&env, "");
    assert!(!policy.exists(), "pressing Enter must change nothing");
    onboard(&env, "y");
    assert!(std::fs::read_to_string(policy)
        .unwrap()
        .contains("block_skill_installs: true"));
}
