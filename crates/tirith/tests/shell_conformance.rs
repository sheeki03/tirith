//! Rust-native PTY shell-hook CONFORMANCE tests.
//!
//! Tirith's shell hooks (bash/zsh/fish/PowerShell/nushell) intercept commands
//! before execution; delivering wrong is a safety bug (a swallow silently
//! disappears — #111, a duplicate runs twice, a botched degrade leaves the user
//! unprotected). This file asserts the hook conformance contract by driving a
//! disposable shell through a real PTY (full contract:
//! `docs/shell-hook-conformance.md`).
//!
//! A PTY is required because hooks bind keyboard events (Enter, paste) that only
//! run under a real terminal; the harness ([`pty_support`]) is a deterministic
//! Rust driver over `portable-pty` (no flaky external `expect`). Every test
//! SKIPS cleanly when its shell is missing or too old, so `cargo test` stays
//! green (put a modern bash first on `PATH` to exercise the bash tests).
//!
//! Issues #111, #224: a bare `bind -x` on Enter runs the function without
//! accepting the line, so the stashed command was never delivered. Enter mode
//! now binds Enter to a MACRO that runs the checker and then a guarded
//! accept-line, which delivers and blocks on stock bash (5.2, 5.3). A self-test
//! (`cli::bash_capability`) still proves the capability per build and the hook
//! falls back to preexec if it ever fails. These tests assert the gated SYSTEM
//! contract (allowed runs once, blocked does not) through whichever mode the
//! gate selected, with an anti-vacuous guard.

#![cfg(unix)]

use std::path::Path;
use std::time::Duration;

#[path = "pty_support/mod.rs"]
mod pty_support;

use pty_support::{
    bash_major_version, count_occurrences, embedded_hook, fish_bin, modern_bash, wait_for_marker,
    wait_for_marker_count, zsh_bin, IsolatedEnv, PtySession,
};

// Shared timings: generous for a loaded CI box yet bounded so a hung shell
// fails fast.

/// "Output has settled" gap — no new bytes for this long ⇒ the command finished.
const QUIET: Duration = Duration::from_millis(700);
/// Hard cap on waiting for one command to settle.
///
/// Raised from 12s on evidence, not theory. `wait_idle` returns as soon as
/// output goes quiet, so this looks like it should only bound a continuously
/// streaming command, and reverting it to 12s was tried: the flakes came
/// straight back (2, 0, then 1 failure over three runs, against 0, 0, 0 at
/// 60s). Under a 35-binary parallel suite the settle poll itself does not get
/// scheduled often enough to observe quiet inside 12s, so the cap fires while
/// the shell is merely descheduled.
const SETTLE_MAX: Duration = Duration::from_secs(60);
/// Maximum idle gap while a hook subprocess is producing a verdict marker.
/// This matches the PTY harness's ordinary idle deadline; ten seconds was too
/// short for concurrent debug-build hook tests on higher-core machines.
const VERDICT_IDLE: Duration = Duration::from_secs(60);
/// Hard cap on a side-effect-only command's marker file (no terminal output, so
/// [`PtySession::wait_idle`] can't time it — poll via [`wait_for_marker`]).
///
/// This bounds how long a real interactive shell may take to run a hook that
/// shells out to a DEBUG-build `tirith`, while the whole workspace suite runs
/// 35 test binaries at once. At its previous 15s it was measuring machine load
/// rather than shell behaviour: this file failed a varying handful of tests on
/// each parallel run and passed alone, and the tell was an EMPTY marker, so the
/// poll had given up before the side effect landed rather than the side effect
/// being wrong.
///
/// It is deliberately NOT split into a shorter "expect absence" variant. Some
/// callers wait this out precisely to conclude a marker never appears, and for
/// those a short timeout risks a wrong PASS, which is far worse than a slow
/// test. The passing path is unaffected either way: it returns the moment the
/// marker appears. `wait_for_marker` also cannot use the idle deadline that
/// `expect_within` now uses, because an empty file offers no progress signal to
/// reset against.
const MARKER_MAX: Duration = Duration::from_secs(90);

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn record(path: &Path) -> serde_json::Value {
    let metadata = std::fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_file() && metadata.len() <= 96 * 1024);
    serde_json::from_slice(&std::fs::read(path).unwrap()).expect("private record")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn receipt_records(directory: &Path) -> impl Iterator<Item = serde_json::Value> {
    std::fs::read_dir(directory)
        .expect("receipt directory")
        .map(|entry| entry.expect("receipt directory entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .map(|path| record(&path))
}

/// `status` of every shell execution receipt left in the isolated store.
/// Hooks no longer send a separate `acknowledge` call: a successful consume
/// retires its receipt in the same Tirith process, so no receipt may be left
/// in the `committed` state once its command has run.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn receipt_statuses(env: &IsolatedEnv) -> Vec<String> {
    let directory = env.state_home.join("tirith/sessions/execution-receipts");
    receipt_records(&directory)
        .map(|value| {
            value["state"]["status"]
                .as_str()
                .expect("receipt state status")
                .to_owned()
        })
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_consumed_receipts_are_retired(env: &IsolatedEnv, shell: &str) {
    let statuses = receipt_statuses(env);
    assert!(
        statuses.iter().any(|status| status == "acknowledged"),
        "{shell}: the executed line's receipt must be retired by consume itself: {statuses:?}"
    );
    assert!(
        !statuses.iter().any(|status| status == "committed"),
        "{shell}: no consumed receipt may be left unretired: {statuses:?}"
    );
}

/// Return `(confirmed, unresolved)` from the newest valid fixed-slot ledger.
/// This independently verifies that a PTY command crossed the durable receipt
/// boundary instead of merely exercising the hook's legacy fallback.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn strict_ledger_counts(env: &IsolatedEnv) -> (usize, usize) {
    let ledger = strict_ledger(&env.strict_execution_ledger_path());
    let confirmed = ledger["confirmed"]
        .as_array()
        .expect("strict ledger confirmed records")
        .len();
    let unresolved = ledger["unresolved"]
        .as_array()
        .expect("strict ledger unresolved records")
        .len();
    (confirmed, unresolved)
}

// A second PTY changes the environment's current shell. Keep the path for
// each owner and read just the two frames, not the 8 MiB of reserved space.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn strict_ledger(path: &Path) -> serde_json::Value {
    pty_support::ledger_frames(path, |_, _, payload| {
        serde_json::from_slice::<serde_json::Value>(payload).ok()
    })
    .into_iter()
    .flatten()
    .flatten()
    .max_by_key(|value| value["generation"].as_u64().unwrap_or(0))
    .expect("at least one strict execution slot must contain valid JSON")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn conformance_ignores_damaged_inactive_ledger_slot() {
    let fixture = pty_support::damaged_inactive_ledger();
    assert_eq!(strict_ledger(fixture.path())["generation"], 1);
}

// Inspect before another publication can legitimately reclaim the ACK.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn acknowledged_receipt(directory: &Path, row: &serde_json::Value) -> serde_json::Value {
    let mut receipts =
        receipt_records(directory).filter(|receipt| receipt["execution_id"] == row["execution_id"]);
    let receipt = receipts.next().expect("delivered command receipt");
    assert!(receipts.next().is_none());
    assert!(receipt["command_sha256"] == row["command_sha256"]);
    assert!(receipt["state"]["status"] == "acknowledged");
    let outcome = &receipt["state"]["outcome"];
    assert!(outcome["status"] == "committed");
    assert!(outcome["generation"] == row["generation"]);
    assert!(outcome["evidence_id"] == row["evidence_id"]);
    receipt
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_shell_observation(
    env: &IsolatedEnv,
    line: &str,
    action: &str,
    observations: usize,
) -> serde_json::Value {
    use sha2::{Digest as _, Sha256};

    let ledger = strict_ledger(&env.strict_execution_ledger_path());
    assert!(ledger["confirmed"].as_array().unwrap().is_empty());
    let rows = ledger["unresolved"].as_array().unwrap();
    assert_eq!(rows.len(), observations);
    let row = rows.last().expect("delivered line observation");
    assert!(row["evidence_grade"] == "shell_boundary_unresolved");
    assert!(row["command_sha256"] == format!("{:x}", Sha256::digest(line.as_bytes())));
    let directory = env.state_home.join("tirith/sessions/execution-receipts");
    let receipt = acknowledged_receipt(&directory, row);
    assert!(receipt["session_id"] == env.session_id() && receipt["action"] == action);
    ledger
}

// A verdict is printed *before* the editor discards the line. Consume
// responses in order, including when verdict and redraw share a PTY read.
// A queued prompt from the previous line cannot satisfy the second step.
fn ordered_output(shell: &mut PtySession, markers: &[&str]) {
    use std::time::Instant;

    let deadline = Instant::now() + VERDICT_IDLE;
    let mut cursor = 0;
    for &marker in markers {
        loop {
            if let Some(index) = shell.output()[cursor..].find(marker) {
                cursor += index + marker.len();
                break;
            }
            shell
                .read_event(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or_else(|| panic!("timeout or closed PTY awaiting {marker}"));
        }
    }
}

/// Number of typed events persisted in the session record.
///
/// This is the store `MassFileDeletion` and the other correlation rules read,
/// and it is NOT the strict execution ledger: a receipt and a typed event are
/// written by different paths. Asserting only on the ledger would let a change
/// that persists an observation without committing a receipt pass while the
/// original bug (#188, a tab completion counted as an executed deletion) came
/// straight back.
fn session_typed_event_count(env: &IsolatedEnv) -> usize {
    let path = env.session_record_path();
    let Ok(bytes) = std::fs::read(&path) else {
        // No session record yet is the strongest possible form of "nothing was
        // observed", so it counts as zero rather than failing the read.
        return 0;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        panic!("session record at {} must be valid JSON", path.display());
    };
    value["typed_events"]
        .as_array()
        .map(|events| events.len())
        .unwrap_or(0)
}

// === bash — PREEXEC mode (DEBUG-trap, warn-only unless
// TIRITH_BASH_PREEXEC_ENFORCE) ===
// Delivery goes through bash's own command loop, so it's reliable in a PTY.

/// Spawn a modern bash in preexec mode with a deterministic prompt and the hook
/// sourced; `None` when no modern bash is available.
fn bash_preexec_session(env: &mut IsolatedEnv) -> Option<PtySession> {
    let bash = modern_bash()?;
    env.set("TIRITH_BASH_MODE", "preexec");
    // A fixed prompt the harness can synchronise on.
    let mut sess = PtySession::spawn(env, &bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    let hook = embedded_hook("bash-hook.bash");
    sess.send_line(&format!("source '{}'", hook.display()));
    // Either the preexec banner or the next prompt — the hook is live.
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();
    Some(sess)
}

/// Issue #176 startup boundary: sourcing on one compound line remains
/// truthfully `off`, but the first real prompt must capture and chain DEBUG and
/// publish plain preexec as live `warn-only` before accepting another line.
/// Exercise both the system Bash (3.2 on macOS) and a distinct modern Bash when
/// they are available.
fn assert_bash_preexec_warn_only_after_prompt(bash: &Path) {
    let mut env = IsolatedEnv::new();
    env.set("TIRITH_BASH_MODE", "preexec");
    let mut sess = PtySession::spawn(&env, bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();

    let hook = embedded_hook("bash-hook.bash");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();

    sess.send_line(
        "printf 'LIVE_MODE=%s LIVE_PROT=%s LIVE_STATUS=%s\\n' \
         \"$TIRITH_BASH_EFFECTIVE_MODE\" \
         \"$TIRITH_BASH_EFFECTIVE_PROTECTION\" \"$TIRITH_STATUS\"",
    );
    let output = sess.expect("LIVE_MODE=preexec LIVE_PROT=warn-only LIVE_STATUS=warn-only");
    sess.close();
    assert!(
        output.contains("LIVE_MODE=preexec LIVE_PROT=warn-only LIVE_STATUS=warn-only"),
        "the first prompt must activate warn-only preexec for {}:\n{output}",
        bash.display()
    );
}

#[test]
fn bash_preexec_reports_warn_only_after_first_prompt() {
    let system_bash = Path::new("/bin/bash");
    if system_bash.is_file() {
        assert_bash_preexec_warn_only_after_prompt(system_bash);
    }

    if let Some(modern) = modern_bash() {
        let same_as_system =
            std::fs::canonicalize(&modern).ok() == std::fs::canonicalize(system_bash).ok();
        if !same_as_system {
            assert_bash_preexec_warn_only_after_prompt(&modern);
        }
    }
}

/// Contract (a)+(b): an allowed command in preexec mode executes EXACTLY ONCE.
/// The marker file is the ground truth (terminal echo is noisy).
#[test]
fn bash_preexec_allowed_command_executes_exactly_once() {
    let mut env = IsolatedEnv::new();
    let marker = env.workdir.join("preexec_once.txt");
    let mut sess = match bash_preexec_session(&mut env) {
        Some(s) => s,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };

    // No terminal output from `printf >> marker`; poll the marker file.
    sess.send_line(&format!("printf 'RAN\\n' >> '{}'", marker.display()));
    let body = wait_for_marker(&marker, "RAN", MARKER_MAX);
    sess.close();

    assert_eq!(
        count_occurrences(&body, "RAN"),
        1,
        "preexec: allowed command must execute exactly once, marker held: {body:?}"
    );
}

/// Contract (b): an allowed command's output reaches the terminal (the hook
/// must not eat it).
#[test]
fn bash_preexec_allowed_command_output_visible() {
    let mut env = IsolatedEnv::new();
    let mut sess = match bash_preexec_session(&mut env) {
        Some(s) => s,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };

    // A nonce no banner or hook message would print.
    sess.send_line("echo conformance_nonce_8821");
    let out = sess.expect("conformance_nonce_8821");
    sess.close();

    // At most twice (keystroke echo + output), never zero (swallowed).
    let n = count_occurrences(&out, "conformance_nonce_8821");
    assert!(
        (1..=2).contains(&n),
        "preexec: command output must be visible exactly once (echo + output ≤ 2), saw {n}"
    );
}

/// Contract (c): an executed command is recorded in history exactly once —
/// not zero (lost), not twice (double-entered).
#[test]
fn bash_preexec_no_history_duplication() {
    let mut env = IsolatedEnv::new();
    let marker = env.workdir.join("history_probe_done.txt");
    let mut sess = match bash_preexec_session(&mut env) {
        Some(s) => s,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };

    // The probe command whose history recording is under test.
    sess.send_line("echo history_probe_5566");
    // A side-effect-only completion barrier: bash runs one line at a time, so
    // once the marker exists the probe echo and its DEBUG-trap `tirith` call have
    // both completed (race-free, unlike `wait_idle` mid-subprocess).
    sess.send_line(&format!("printf 'DONE\\n' >> '{}'", marker.display()));
    wait_for_marker(&marker, "DONE", MARKER_MAX);
    sess.clear_buffer();

    // `expect` polls patiently (unlike `wait_idle`) so a slow `tirith` on the
    // history line can't make it return before the listing prints.
    sess.send_line("history");
    let out = sess.expect("echo history_probe_5566");
    sess.close();

    // `out` starts after the buffer clear, so the probe appears at most once (in
    // the listing). `expect` proved >= 1; `<= 2` allows an echo artefact and
    // catches a double-entry.
    let n = count_occurrences(&out, "echo history_probe_5566");
    assert!(
        n <= 2,
        "preexec: command must appear once in history (typed + listed ≤ 2), saw {n}:\n{out}"
    );
}

/// Contract (e): a *warned* command still executes in preexec mode (warn-only
/// never blocks) and runs exactly once.
#[test]
fn bash_preexec_warned_command_executes_once() {
    let mut env = IsolatedEnv::new();
    let marker = env.workdir.join("preexec_warned.txt");
    let mut sess = match bash_preexec_session(&mut env) {
        Some(s) => s,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };

    // Echoing a shortened URL trips the `shortened_url` warn rule (exit 2) yet
    // stays benign + side-effect-only; the `>> marker` redirect → no terminal
    // output, so poll the marker.
    sess.send_line(&format!(
        "echo https://bit.ly/warnprobe >> '{}'",
        marker.display()
    ));
    let body = wait_for_marker(&marker, "bit.ly/warnprobe", MARKER_MAX);
    sess.close();

    assert_eq!(
        count_occurrences(&body, "bit.ly/warnprobe"),
        1,
        "preexec: a warned command must still execute exactly once, marker held: {body:?}"
    );
}

/// Contract (d): with `TIRITH_BASH_PREEXEC_ENFORCE=1` a blocked command does
/// NOT execute (enforcement needs the trustworthy whole-line history a clean
/// PTY provides).
#[test]
fn bash_preexec_enforce_blocked_command_does_not_execute() {
    let mut env = IsolatedEnv::new();
    let marker = env.workdir.join("preexec_blocked.txt");
    let allowed = env.workdir.join("preexec_allowed.txt");
    let bash = match modern_bash() {
        Some(b) => b,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    env.set("TIRITH_BASH_MODE", "preexec");
    env.set("TIRITH_BASH_PREEXEC_ENFORCE", "1");

    let mut sess = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    let hook = embedded_hook("bash-hook.bash");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();

    sess.send_line(&format!("printf 'ALLOWED\\n' >> '{}'", allowed.display()));
    let body = wait_for_marker(&allowed, "ALLOWED", MARKER_MAX);
    assert_eq!(
        count_occurrences(&body, "ALLOWED"),
        1,
        "allowed control must execute exactly once"
    );
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();
    // A blocked pipe-to-shell whose `&&`-guarded marker write must never happen.
    sess.send_line(&format!(
        "printf 'true' | bash && touch '{}'",
        marker.display()
    ));
    sess.expect_any(
        &["BLOCKED", "tirith check --suggest", "tirith run"],
        VERDICT_IDLE,
    );
    sess.send_line(&format!("printf 'AFTER\\n' >> '{}'", allowed.display()));
    let body = wait_for_marker(&allowed, "AFTER", MARKER_MAX);
    assert_eq!(
        count_occurrences(&body, "AFTER"),
        1,
        "shell must remain usable after blocking"
    );
    sess.close();

    assert!(
        !marker.exists(),
        "preexec-enforce: a blocked command must not execute (marker file exists)"
    );
}

// Drive the installed Readline/DEBUG bindings and the native CLI. Interpose
// only at the handoff to create two real refusals: an already spent receipt
// (reconcile succeeds), and an unspent receipt for different bytes (it fails).
// Neither transport action evaluates the checked text. Record only outcomes.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn bash_consume_session(bash: &Path, mode: &str, enforce: bool) -> (IsolatedEnv, PtySession) {
    let mut env = pty_support::fixture_helpers::shell_env("bash-hook.bash");
    env.set("TIRITH_BASH_MODE", mode)
        .set(
            "TIRITH_BASH_PREEXEC_ENFORCE",
            if enforce { "1" } else { "0" },
        )
        .set("HISTFILE", "");
    if !enforce {
        env.unset("TIRITH_LOG");
    }
    std::fs::write(
        env.workdir.join("gate.bash"),
        r#"
turn=0
events=
if [[ $TIRITH_BASH_PREEXEC_ENFORCE == 1 ]]; then
    expected=blocks
    spent_turn=2
else
    expected=warn-only
    spent_turn=1
fi
gate_prompt() {
    [[ $TIRITH_BASH_EFFECTIVE_MODE == "$TIRITH_BASH_MODE" &&
       $TIRITH_BASH_EFFECTIVE_PROTECTION == "$expected" && $TIRITH_STATUS == "$expected" &&
       $_TIRITH_RECEIPT_PROTOCOL == 3 ]] || exit 10
    if [[ $TIRITH_BASH_MODE == enter ]]; then
        _tirith_startup_health_check || exit 11
        [[ -z ${_TIRITH_PENDING_EVAL+x}${_TIRITH_PENDING_RECEIPT+x}${_TIRITH_PENDING_COMMAND+x} ]] || exit 12
    else
        [[ $_TIRITH_PREEXEC_ENFORCE == "$TIRITH_BASH_PREEXEC_ENFORCE" ]] && ! shopt -q extdebug || exit 13
    fi
    builtin printf '\nTURN=%s%s:READY\n' "$turn" "$events"
    events=
    turn=$((turn + 1))
}
PROMPT_COMMAND=gate_prompt
source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN"
_tirith_receipt_call() {
    if [[ $1 == consume && $turn == "$spent_turn" ]]; then
        _tirith_receipt_call_untraced "$@" || exit 14
    elif [[ $1 == consume && $turn == 3 ]]; then
        set -- "$1" "$2" "$3" "echo changed"
    fi
    _tirith_receipt_call_untraced "$@"
    local result=$?
    events="$events $1:$result"
    return "$result"
}
"#,
    )
    .unwrap();
    let mut shell = PtySession::spawn(&env, bash, &["--noprofile", "--norc", "-i"]);
    shell.send_line("source ./gate.bash");
    let ready = shell.expect_any(&[":READY"], VERDICT_IDLE);
    assert!(ready.contains("TURN=0:READY"), "{mode}: gate not active");
    shell.clear_buffer();
    (env, shell)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_bash_consume_gate(bash: &Path, mode: &str) {
    let (env, mut shell) = bash_consume_session(bash, mode, true);
    // In enter mode the check of a plainly allowed command consumes its own
    // receipt. A warning keeps the second start, and with it these refusals.
    let plain = if mode == "enter" { "" } else { " consume:0" };
    let retry = "echo https://bit.ly/retry >> effects; echo tail >> effects";
    for (turn, line, calls, effects, observations) in [
        (1, "echo first >> effects", plain, "first\n", 1),
        (2, retry, " consume:1 reconcile:0", "first\n", 2),
        (3, retry, " consume:1 reconcile:1 discard:0", "first\n", 2),
        (
            4,
            retry,
            " consume:0",
            "first\nhttps://bit.ly/retry\ntail\n",
            3,
        ),
    ] {
        shell.clear_buffer();
        shell.send_line(line);
        let output = shell.expect_any(&[":READY"], VERDICT_IDLE);
        assert!(
            output.contains(&format!("TURN={turn}{calls}:READY")),
            "{mode} turn {turn}: unexpected receipt result or gate lost: {output:?}"
        );
        assert!(!output
            .as_bytes()
            .windows(64)
            .any(|word| word.iter().all(u8::is_ascii_hexdigit)));
        if turn == 2 || turn == 3 {
            assert!(output.contains("re-enter the command for a fresh check"));
        }
        assert_eq!(
            std::fs::read_to_string(env.workdir.join("effects")).unwrap(),
            effects,
            "{mode} turn {turn}: delivery differed"
        );
        assert_eq!(strict_ledger_counts(&env), (0, observations));
        assert_consumed_receipts_are_retired(&env, mode);
        assert!(!env.bash_safe_mode_flag().exists());
    }
    shell.close();
}

// A lost reply after a real consume is not a missing preflight. The visible
// warning, audit verdict, committed receipt and actual delivery must agree.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn bash_preexec_warn_only_recovers_spent_receipt_without_duplicate_check() {
    let Some(bash) = modern_bash() else {
        eprintln!("skipping: no modern bash (>= 5) found");
        return;
    };
    let (env, mut shell) = bash_consume_session(&bash, "preexec", false);
    let line = "echo https://bit.ly/warnprobe >> effects";
    shell.send_line(line);
    ordered_output(
        &mut shell,
        &["WARNING", "TURN=1 consume:1 reconcile:0:READY"],
    );
    let output = shell.output();
    assert_eq!(output.matches("WARNING").count(), 1);
    assert_eq!(output.matches("recovered execution evidence").count(), 1);
    assert!(!output.contains("re-enter the command"));
    assert!(!output.contains("repeated warning(s) suppressed"));
    assert!(!output.contains("execution evidence is degraded"));
    assert!(!output
        .as_bytes()
        .windows(64)
        .any(|word| word.iter().all(u8::is_ascii_hexdigit)));
    assert_shell_observation(&env, line, "warn", 1);
    assert_consumed_receipts_are_retired(&env, "warn-only");
    assert!(!env.bash_safe_mode_flag().exists());

    // Check before close submits its own `exit`. A second plain check can
    // suppress its display but still appends a second verdict.
    let log = std::fs::read_to_string(env.data_home.join("tirith/log.jsonl")).unwrap();
    assert!(log.ends_with('\n'));
    let mut verdicts = log
        .lines()
        .map(|entry| serde_json::from_str::<serde_json::Value>(entry).unwrap())
        .filter(|entry| entry["entry_type"] == "verdict");
    let verdict = verdicts.next().expect("audited preflight");
    assert!(verdicts.next().is_none(), "duplicate preflight");
    assert!(verdict["session_id"] == env.session_id() && verdict["action"] == "Warn");
    assert!(verdict["command_redacted"] == tirith_core::redact::redact_command_text(line, &[]));
    assert!(verdict["bypass_honored"] == false && verdict["interactive"] == true);
    assert!(verdict["rule_ids"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| id == "shortened_url"));
    shell.close();
    assert_eq!(
        std::fs::read_to_string(env.workdir.join("effects")).unwrap(),
        "https://bit.ly/warnprobe\n"
    );
}

/// Issue #176: modern Bash must bracket array-valued PROMPT_COMMAND entries,
/// decide each typed line once, and keep lazy extdebug out of allowed function
/// bodies and prompt functions. A blocked function/pipeline line must still be
/// skipped, then Tirith-owned extdebug must be released at the next prompt.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn bash_preexec_enforce_functions_prompt_array_and_receipt_cardinality() {
    let mut env = IsolatedEnv::new();
    let allowed = env.workdir.join("bash-function-allowed.txt");
    let pipeline = env.workdir.join("bash-pipeline-allowed.txt");
    let blocked = env.workdir.join("bash-function-blocked.txt");
    let bash = match modern_bash() {
        Some(b) => b,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    env.set("TIRITH_BASH_MODE", "preexec");
    env.set("TIRITH_BASH_PREEXEC_ENFORCE", "1");

    let mut sess = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();

    // Define both prompt and user functions before the hook exists. The array
    // form is Bash 5+ and must retain the user's first-to-last ordering.
    sess.send_line(&format!(
        "PROMPT_ORDER=; PROMPT_CHECK=0; \
         prompt_first() {{ local seen=$?; PROMPT_ORDER=\"${{PROMPT_ORDER}}1\"; \
           if [[ \"$PROMPT_CHECK\" == 1 ]]; then printf 'PROMPT_ARRAY_STATUS=%s\\n' \"$seen\"; fi; \
           return \"$seen\"; }}; \
         prompt_second() {{ PROMPT_ORDER=\"${{PROMPT_ORDER}}2\"; \
           if [[ \"$PROMPT_CHECK\" == 1 ]]; then \
             printf 'PROMPT_ARRAY_ORDER=%s\\n' \"$PROMPT_ORDER\"; \
             if shopt -q extdebug; then printf 'PROMPT_EXTDEBUG=on\\n'; \
             else printf 'PROMPT_EXTDEBUG=off\\n'; fi; fi; }}; \
         benign_fn() {{ printf 'RAN\\n' >> '{}'; }}; \
         PROMPT_COMMAND=(prompt_first prompt_second)",
        allowed.display()
    ));
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();

    let hook = embedded_hook("bash-hook.bash");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();

    // One composite typed line, one receipt. The first user prompt function
    // must still observe `false`'s status and the array order must remain 1,2.
    sess.send_line("PROMPT_ORDER=; PROMPT_CHECK=1; false");
    let mut prompt_output = sess.expect("PROMPT_ARRAY_ORDER=12");
    // `expect` returns through the matched token. Collect the remainder too:
    // the extdebug assertion is intentionally emitted after the order token.
    prompt_output.push_str(&sess.expect("TIRITH_PTY> "));
    sess.wait_idle(QUIET, SETTLE_MAX);
    assert!(
        prompt_output.contains("PROMPT_ARRAY_STATUS=1"),
        "the first user prompt command must see the typed line's status:\n{prompt_output}"
    );
    assert!(
        prompt_output.contains("PROMPT_EXTDEBUG=off"),
        "allowed lines must leave extdebug off before prompt functions:\n{prompt_output}"
    );
    assert_eq!(
        strict_ledger_counts(&env),
        (0, 1),
        "one composite typed line, not its prompt functions, must create one unresolved receipt"
    );
    sess.clear_buffer();

    // Calling a benign pre-existing function is one top-level decision and
    // one receipt; its body and both prompt functions produce no extras.
    sess.send_line("benign_fn");
    let allowed_body = wait_for_marker(&allowed, "RAN", MARKER_MAX);
    let function_output = sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    assert_eq!(count_occurrences(&allowed_body, "RAN"), 1);
    assert!(
        function_output.contains("PROMPT_EXTDEBUG=off"),
        "extdebug must remain off across an allowed function body:\n{function_output}"
    );
    assert_eq!(
        strict_ledger_counts(&env),
        (0, 2),
        "the benign function call must add exactly one top-level receipt"
    );
    sess.clear_buffer();

    // Pipeline segments can run in Bash subshells. They reuse the parent
    // whole-line decision and must not each mint a receipt.
    sess.send_line(&format!(
        "printf 'PIPELINE_RAN\\n' | tee '{}' >/dev/null",
        pipeline.display()
    ));
    let pipeline_body = wait_for_marker(&pipeline, "PIPELINE_RAN", MARKER_MAX);
    let pipeline_output = sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    assert_eq!(count_occurrences(&pipeline_body, "PIPELINE_RAN"), 1);
    assert_eq!(
        strict_ledger_counts(&env),
        (0, 3),
        "an allowed pipeline must add exactly one top-level receipt"
    );
    sess.clear_buffer();

    // The dangerous function definition and invocation are one typed line;
    // the complete line contains the pipe-to-interpreter and must be stopped
    // before the function body can create its sentinel.
    sess.send_line(&format!(
        "evil_fn() {{ printf 'touch {}\\n' | bash; }}; evil_fn",
        blocked.display()
    ));
    let blocked_output = sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    assert!(
        !blocked.exists(),
        "the blocked function/pipeline line must not execute"
    );
    assert!(
        blocked_output.contains("BLOCKED"),
        "the refusal must be visible, got:\n{blocked_output}"
    );
    assert!(
        blocked_output.contains("PROMPT_EXTDEBUG=off"),
        "Tirith-owned extdebug must be released before prompt functions:\n{blocked_output}"
    );
    assert_eq!(
        strict_ledger_counts(&env),
        (0, 3),
        "blocked and automatic prompt/nested commands must not add receipts"
    );

    let all_output = format!("{prompt_output}{function_output}{pipeline_output}{blocked_output}");
    assert!(
        !all_output.contains("tirith: no issues"),
        "clean hook checks must stay silent:\n{all_output}"
    );
    assert!(
        !all_output.contains("history no longer matches BASH_COMMAND")
            && !all_output.contains("protection downgraded"),
        "function or prompt execution must not degrade enforcement:\n{all_output}"
    );

    // Removing the guards is an explicit trust-boundary loss. The mutation
    // line itself was decided while the boundary was intact, then the first
    // automatic prompt function must trigger a visible downgrade without
    // being receipted. Subsequent warn-only function calls stay usable but no
    // longer claim durable typed-line evidence.
    sess.clear_buffer();
    sess.send_line("PROMPT_COMMAND=(prompt_first prompt_second)");
    let degrade_output = sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    assert!(
        degrade_output
            .contains("PROMPT_COMMAND no longer contains Tirith's prompt-boundary guards")
            && degrade_output.contains("protection downgraded"),
        "prompt-guard loss must be visible:\n{degrade_output}"
    );
    assert_eq!(
        strict_ledger_counts(&env),
        (0, 4),
        "only the user-typed guard mutation, not its automatic prompt functions, may add a receipt"
    );
    sess.clear_buffer();

    sess.send_line("benign_fn");
    let post_degrade_body = wait_for_marker_count(&allowed, "RAN", 2, MARKER_MAX);
    let post_degrade_output = sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    assert_eq!(
        count_occurrences(&post_degrade_body, "RAN"),
        2,
        "warn-only degradation must not break later shell functions"
    );
    assert_eq!(
        strict_ledger_counts(&env),
        (0, 4),
        "post-degrade warn-only and prompt/nested commands must not mint trusted receipts"
    );
    assert!(
        post_degrade_output.contains("PROMPT_EXTDEBUG=off")
            && !post_degrade_output.contains("tirith: no issues"),
        "post-degrade prompt state must remain clean and silent:\n{post_degrade_output}"
    );
    sess.close();
    assert_bash_consume_gate(&bash, "preexec");
}

/// Contract (g): sourcing the bash hook NON-interactively is a complete no-op
/// (no DEBUG trap, nothing leaking into scripts) — the preexec-trap facet
/// (`cli_integration.rs` covers the enter-mode facets).
#[test]
fn bash_noninteractive_source_installs_no_debug_trap() {
    let bash = match modern_bash() {
        Some(b) => b,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    let env = IsolatedEnv::new();
    let hook = embedded_hook("bash-hook.bash");
    // No `-i`: a scripted, non-interactive source.
    let script = format!(
        "unset TIRITH_BASH_MODE SSH_CONNECTION SSH_TTY SSH_CLIENT; \
         source '{}'; trap -p DEBUG",
        hook.display()
    );
    let mut cmd = std::process::Command::new(&bash);
    cmd.args(["--norc", "--noprofile", "-c", &script]);
    for (k, v) in [
        ("HOME", env.home.display().to_string()),
        ("XDG_STATE_HOME", env.state_home.display().to_string()),
    ] {
        cmd.env(k, v);
    }
    cmd.env_remove("_TIRITH_BASH_LOADED");
    let out = cmd.output().expect("run bash");
    assert!(out.status.success(), "non-interactive source must exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.trim().is_empty(),
        "non-interactive source must not install a DEBUG trap, got: {stdout:?}"
    );
}

// === bash — ENTER mode and the #111 capability gate ===
// Enter mode rebinds Enter via `bind -x`; #111: it runs the function without
// accepting the line, so `PROMPT_COMMAND` never fires and the command is eaten.
// The fix is capability-based: a self-test (`tirith setup`/`doctor`) proves
// delivery and caches it, and the hook uses enter only on a `works` verdict,
// else preexec. This PTY reproduces #111, so preexec is capability-correct; the
// tests assert the gated SYSTEM contract through whichever mode the gate chose
// (forcing enter here would pass vacuously — a swallowed allowed and a swallowed
// blocked command are indistinguishable).

/// Receipt registration redirects into files returned by `mktemp`, so they
/// must explicitly override a user's `noclobber` option. Otherwise an
/// interactive shell silently loses protocol-v3 evidence before any command is
/// checked.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn bash_noclobber_keeps_protocol_v3_registration() {
    let mut env = IsolatedEnv::new();
    let bash = match modern_bash() {
        Some(bash) => bash,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    env.set("TIRITH_BASH_MODE", "preexec");

    let mut sess = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '; set -o noclobber");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    let hook = embedded_hook("bash-hook.bash");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    sess.send_line("printf 'TIRITH_NOCLOBBER_PROTOCOL<%s>\\n' \"$_TIRITH_RECEIPT_PROTOCOL\"");
    let output = sess.expect("TIRITH_NOCLOBBER_PROTOCOL<3>");
    sess.close();

    assert!(
        output.contains("TIRITH_NOCLOBBER_PROTOCOL<3>"),
        "bash noclobber must not disable receipt registration, got:\n{output}"
    );
}

/// Contract (f): a hook that can't set up enter mode must degrade VISIBLY,
/// never silently — the safety floor. `TIRITH_BASH_MODE=enter` forces enter,
/// and `_TIRITH_TEST_FAIL_HEALTH=1` (a shell-local, since the hook clears any
/// EXPORTED test override) forces the startup health gate to fail, so the
/// degrade-to-preexec path must fire loudly and persist the safe-mode flag.
#[test]
fn bash_enter_degradation_is_visible_not_silent() {
    let mut env = IsolatedEnv::new();
    let bash = match modern_bash() {
        Some(b) => b,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    env.set("TIRITH_BASH_MODE", "enter");

    let mut sess = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    // Shell-local (not exported): the hook keeps a session-local test override
    // but strips an inherited/exported one, so this must be set in-shell.
    sess.send_line("_TIRITH_TEST_FAIL_HEALTH=1");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    let hook = embedded_hook("bash-hook.bash");
    // The degrade banner is printed while the hook is sourced.
    sess.send_line(&format!("source '{}'", hook.display()));
    let out = sess.expect_within("enter mode failed", Duration::from_secs(15));
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.close();

    assert!(
        out.contains("enter mode failed") || out.contains("protection downgraded to warn-only"),
        "a failed enter-mode setup must print a visible degrade message, got:\n{out}"
    );
    // A visible degrade must also be a *persisted* one, so the next shell
    // starts safe.
    assert!(
        env.bash_safe_mode_flag().exists(),
        "a visible degrade must persist the bash-safe-mode flag at {}",
        env.bash_safe_mode_flag().display()
    );
}

/// Contract (a)+(b) for the #111 fix: with no proven enter delivery (the
/// capability-correct state here), an allowed command executes EXACTLY ONCE.
/// The direct #111 regression: pre-fix the hook defaulted to enter, `bind -x`
/// failed, and the marker stayed empty; post-fix the gate falls back to preexec
/// and delivers exactly one line (never 0 = swallow, never 2 = double). No
/// `TIRITH_BASH_MODE` set — the real default-mode path a user hits.
#[test]
fn bash_enter_allowed_command_executes_exactly_once() {
    let env = IsolatedEnv::new();
    let marker = env.workdir.join("enter_once.txt");
    let bash = match modern_bash() {
        Some(b) => b,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    // Do NOT set TIRITH_BASH_MODE: with no capability cache the gate → preexec.

    let mut sess = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    let hook = embedded_hook("bash-hook.bash");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();

    // No terminal output from `printf >> marker`; poll the marker file.
    sess.send_line(&format!("printf 'RAN\\n' >> '{}'", marker.display()));
    let body = wait_for_marker(&marker, "RAN", MARKER_MAX);
    // Read the receipt store before close(): `exit` arms its own receipt,
    // and that locked operation may already clean up the retired one.
    assert_consumed_receipts_are_retired(&env, "bash");
    sess.close();

    assert_eq!(
        count_occurrences(&body, "RAN"),
        1,
        "the #111 fix must deliver an allowed command exactly once \
         (0 = swallowed, the #111 bug; 2 = double-delivered); marker held: {body:?}"
    );
}

/// Contract (d) for the #111 fix: a blocked command does NOT execute, proven
/// NON-vacuously — an allowed command is first shown to run (commands aren't
/// eaten) before asserting the blocked one left no marker.
/// `TIRITH_BASH_PREEXEC_ENFORCE=1` makes the preexec fallback enforce, so this
/// is the end-to-end block guarantee through the #111 fallback path.
#[test]
fn bash_enter_blocked_command_does_not_execute() {
    let mut env = IsolatedEnv::new();
    let allowed_marker = env.workdir.join("enter_block_allowed.txt");
    let blocked_marker = env.workdir.join("enter_block_blocked.txt");
    let bash = match modern_bash() {
        Some(b) => b,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    // No TIRITH_BASH_MODE: the gate falls back to preexec, and enforcement turns
    // that into a real blocker.
    env.set("TIRITH_BASH_PREEXEC_ENFORCE", "1");

    let mut sess = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    let hook = embedded_hook("bash-hook.bash");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();

    // Anti-vacuous guard: an allowed command must actually run, else the blocked
    // assertion below is meaningless. Side-effect-only + allow verdict → no
    // terminal output, so poll the marker file (not `wait_idle`).
    sess.send_line(&format!(
        "printf 'ALLOWED\\n' >> '{}'",
        allowed_marker.display()
    ));
    let allowed_body = wait_for_marker(&allowed_marker, "ALLOWED", MARKER_MAX);
    sess.clear_buffer();

    // A blocked pipe-to-interpreter whose `&&`-guarded marker write happens only
    // if the pipeline ran. Local `printf` (not `curl`) so an absent marker means
    // "blocked", never "network down". A block prints output, so `wait_idle`
    // settles correctly here.
    sess.send_line(&format!(
        "printf 'true' | bash && touch '{}'",
        blocked_marker.display()
    ));
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.close();

    assert_eq!(
        count_occurrences(&allowed_body, "ALLOWED"),
        1,
        "anti-vacuous guard failed: the allowed command was not delivered, so \
         the blocked-command result below would be meaningless; marker held: {allowed_body:?}"
    );
    assert!(
        !blocked_marker.exists(),
        "a blocked command must not execute — its marker file must be absent"
    );
}

/// The capability cache steers the hook's default mode, observable through the
/// exported `TIRITH_BASH_EFFECTIVE_MODE`: a `broken`/stale verdict → preexec, a
/// `works` verdict for the running bash → enter. (Since the macro-dispatch fix,
/// both modes deliver a command, so delivery alone no longer distinguishes
/// them; the exported effective mode does.)
#[test]
fn bash_capability_cache_steers_default_mode() {
    let bash = match modern_bash() {
        Some(b) => b,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    let bash_ver = match pty_support::bash_version_string(&bash) {
        Some(v) => v,
        None => {
            eprintln!("skipping: could not read $BASH_VERSION");
            return;
        }
    };
    let hook = embedded_hook("bash-hook.bash");

    // Returns the exported effective mode ("enter" or "preexec") the hook
    // selected for a seeded verdict. `seed_bash` is the cache's bash path: the
    // real spawn path makes the verdict apply, a bogus one reads stale.
    let effective_mode =
        |verdict: &str, seed_bash_ver: &str, seed_bash: &Path, _tag: &str| -> String {
            let env = IsolatedEnv::new();
            env.seed_bash_enter_capability(verdict, seed_bash_ver, seed_bash);
            let mut sess = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
            sess.send_line("export PS1='TIRITH_PTY> '");
            sess.expect("TIRITH_PTY> ");
            sess.clear_buffer();
            sess.send_line(&format!("source '{}'", hook.display()));
            sess.expect("TIRITH_PTY> ");
            sess.wait_idle(QUIET, SETTLE_MAX);
            sess.clear_buffer();
            // The `%s` stays literal in the command echo, so waiting for the
            // substituted value never matches the echoed command line.
            sess.send_line("printf 'TIRITHMODE<%s>\\n' \"$TIRITH_BASH_EFFECTIVE_MODE\"");
            let out = sess.expect_any(&["TIRITHMODE<enter>", "TIRITHMODE<preexec>"], VERDICT_IDLE);
            sess.close();
            if out.contains("TIRITHMODE<enter>") {
                "enter".to_string()
            } else if out.contains("TIRITHMODE<preexec>") {
                "preexec".to_string()
            } else {
                format!("unknown: {out}")
            }
        };

    // `broken` ⇒ preexec.
    assert_eq!(
        effective_mode("broken", &bash_ver, &bash, "broken"),
        "preexec",
        "a `broken` capability verdict must keep the hook in preexec"
    );

    // `works` for a different bash version is stale ⇒ preexec.
    assert_eq!(
        effective_mode("works", "1.0.0-not-this-bash", &bash, "stale_version"),
        "preexec",
        "a capability verdict for a different bash version must be ignored as stale"
    );

    // `works` for a different bash path is stale ⇒ preexec.
    assert_eq!(
        effective_mode(
            "works",
            &bash_ver,
            Path::new("/nonexistent/other/bash"),
            "stale_path"
        ),
        "preexec",
        "a capability verdict for a different bash path must be ignored as stale"
    );

    // `works` for this exact bash ⇒ enter.
    assert_eq!(
        effective_mode("works", &bash_ver, &bash, "works"),
        "enter",
        "a `works` capability verdict must make the hook select enter mode"
    );
}

/// The macro-dispatch enter mechanism (issues #111, #224): forcing enter mode
/// must DELIVER an allowed command exactly once and BLOCK a dangerous one,
/// with no preexec enforcement and no capability cache. This is the direct
/// proof that the fix makes bash enter mode functional on the running bash.
#[test]
fn bash_enter_mode_delivers_and_blocks() {
    let mut env = IsolatedEnv::new();
    let bash = match modern_bash() {
        Some(b) => b,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    // Force enter (bypasses the capability gate) and skip preexec enforcement,
    // so a blocked command is stopped ONLY if enter mode itself blocks.
    env.set("TIRITH_BASH_MODE", "enter");
    let allowed = env.workdir.join("enter_allowed.txt");
    let blocked = env.workdir.join("enter_blocked.txt");

    let mut sess = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    let hook = embedded_hook("bash-hook.bash");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();

    // Confirm the hook is actually in enter mode, not a degrade to preexec.
    // The `%s` stays literal in the command echo, so waiting for a substituted
    // value never matches the echoed command line.
    sess.send_line("printf 'TIRITHMODE<%s>\\n' \"$TIRITH_BASH_EFFECTIVE_MODE\"");
    let mode_out = sess.expect_any(&["TIRITHMODE<enter>", "TIRITHMODE<preexec>"], VERDICT_IDLE);
    assert!(
        mode_out.contains("TIRITHMODE<enter>"),
        "forced enter mode must not degrade at startup, got:\n{mode_out}"
    );
    sess.clear_buffer();

    // Allowed, side-effect-only command must be delivered exactly once.
    sess.send_line(&format!("printf 'RAN\\n' >> '{}'", allowed.display()));
    let allowed_body = wait_for_marker(&allowed, "RAN", MARKER_MAX);
    assert_eq!(
        count_occurrences(&allowed_body, "RAN"),
        1,
        "enter mode must deliver an allowed command exactly once, got: {allowed_body:?}"
    );

    // Blocked pipe-to-interpreter: the `&&`-guarded marker write runs only if
    // the pipeline executed. Enter mode must block it.
    sess.send_line(&format!(
        "printf 'true' | bash && touch '{}'",
        blocked.display()
    ));
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.close();
    assert!(
        !blocked.exists(),
        "enter mode must block a pipe-to-interpreter command"
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert_bash_consume_gate(&bash, "enter");
}

/// Bash delivers a command at the next prompt. A `PROMPT_COMMAND` entry before
/// the hook therefore runs between the check and the command, which then needs a
/// fresh decision: for the real directory and under the policy of that moment.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn bash_enter_decides_again_after_an_earlier_prompt_command() {
    let Some(bash) = modern_bash() else {
        eprintln!("skipping: no modern bash (>= 5) found");
        return;
    };
    for (change, refusal) in [
        (
            r#"ln -sfn v2 "$W/cur"; cd "$W/cur""#,
            "different working directory",
        ),
        (
            r#"mkdir -p "$XDG_CONFIG_HOME/tirith"; printf 'blocklist: ["echo"]\n' > "$XDG_CONFIG_HOME/tirith/policy.yaml""#,
            "decision changed",
        ),
    ] {
        let mut env = IsolatedEnv::new();
        env.set("TIRITH_BASH_MODE", "enter");
        for folder in ["v1", "v2"] {
            std::fs::create_dir(env.workdir.join(folder)).unwrap();
        }
        std::os::unix::fs::symlink("v1", env.workdir.join("cur")).unwrap();
        let startup = env.workdir.join("startup.bash");
        let script = format!(
            r#"W='{workdir}'
PS1='TIRITH_PTY> '
cd "$W/cur"
source '{hook}'
change() {{
    if [[ -e "$W/armed" ]]; then rm "$W/armed"; {change}; fi
}}
PROMPT_COMMAND="change;$PROMPT_COMMAND"
"#,
            workdir = env.workdir.display(),
            hook = embedded_hook("bash-hook.bash").display(),
        );
        std::fs::write(&startup, script).unwrap();
        let startup = startup.to_str().unwrap();
        let mut shell = PtySession::spawn(&env, &bash, &["--noprofile", "--rcfile", startup, "-i"]);
        shell.expect("TIRITH_PTY> ");
        shell.wait_idle(QUIET, SETTLE_MAX);
        shell.clear_buffer();

        let effects = env.workdir.join("effects");
        shell.send_line(r#"echo first >> "$W/effects""#);
        assert_eq!(wait_for_marker(&effects, "first", MARKER_MAX), "first\n");
        shell.wait_idle(QUIET, SETTLE_MAX);
        shell.clear_buffer();

        std::fs::write(env.workdir.join("armed"), "").unwrap();
        shell.send_line(r#"echo second >> "$W/effects""#);
        shell.expect(refusal);
        shell.wait_idle(QUIET, SETTLE_MAX);
        shell.close();
        assert!(!env.workdir.join("armed").exists(), "the change happened");
        assert_eq!(std::fs::read_to_string(&effects).unwrap(), "first\n");
    }
}

/// #303: a build or another window can rename, delete or replace the directory
/// a shell is in. Tirith must go on deciding there, also by the policy of the
/// project around it, and must not refuse the `cd` that leaves it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_usable_after_its_directory_changes(env: &IsolatedEnv, mut shell: PtySession) {
    std::fs::create_dir(env.workdir.join(".tirith")).unwrap();
    std::fs::write(
        env.workdir.join(".tirith/policy.yaml"),
        "blocklist: [refused.example]\n",
    )
    .unwrap();
    for change in ["renamed", "deleted", "swapped", "recreated", "linked"] {
        let at = |name: &str| env.workdir.join(format!("{change}-{name}"));
        let here = at("here");
        std::fs::create_dir(&here).unwrap();
        // Outside the project, a link is all that the shell knows of `here`.
        let mut entry = here.clone();
        if change == "linked" {
            entry = env.home.join("linked");
            std::os::unix::fs::symlink(&here, &entry).unwrap();
        }
        shell.send_line(&format!(
            "cd '{}' && printf entered >> '{}'",
            entry.display(),
            at("entered").display()
        ));
        wait_for_marker(&at("entered"), "entered", MARKER_MAX);
        if matches!(change, "renamed" | "swapped") {
            std::fs::rename(&here, at("elsewhere")).unwrap();
        } else {
            std::fs::remove_dir(&here).unwrap();
        }
        if matches!(change, "swapped" | "recreated") {
            std::fs::create_dir(&here).unwrap();
        }
        for (name, text) in [("allowed", "plain"), ("warned", "https://bit.ly/x")] {
            shell.wait_idle(QUIET, SETTLE_MAX);
            shell.clear_buffer();
            shell.send_line(&format!("echo {text} >> '{}'", at(name).display()));
            let written = wait_for_marker(&at(name), text, MARKER_MAX);
            assert_eq!(written, format!("{text}\n"), "{change}: {name}");
            if name == "warned" {
                // A repeated warning is only counted.
                let first = change == "renamed";
                shell.expect(if first { "shortened_url" } else { "suppressed" });
            }
        }
        for (name, command) in [
            ("blocked", "printf true | sh"),
            ("project", "echo https://refused.example/x"),
        ] {
            shell.wait_idle(QUIET, SETTLE_MAX);
            shell.clear_buffer();
            shell.send_line(&format!("{command} && touch '{}'", at(name).display()));
            shell.expect("BLOCKED");
            shell.wait_idle(QUIET, SETTLE_MAX);
            assert!(!at(name).exists(), "{change}: {name}: a block still holds");
        }
    }
    // The shell is still in the deleted directory behind the link. The project
    // can demand an answer there.
    std::fs::write(
        env.workdir.join(".tirith/policy.yaml"),
        "strict_warn: true\n",
    )
    .unwrap();
    let answered = env.workdir.join("answered");
    for answer in ["n", "y"] {
        shell.wait_idle(QUIET, SETTLE_MAX);
        shell.clear_buffer();
        shell.send_line(&format!(
            "echo https://bit.ly/x >> '{}'",
            answered.display()
        ));
        shell.expect("[y/N]");
        shell.wait_idle(QUIET, SETTLE_MAX);
        assert!(!answered.exists(), "{answer}: runs before the answer");
        shell.send_line(answer);
        if answer == "n" {
            shell.wait_idle(QUIET, SETTLE_MAX);
            assert!(!answered.exists(), "runs after a refusal");
        }
    }
    let written = wait_for_marker(&answered, "https://bit.ly/x", MARKER_MAX);
    assert_eq!(written, "https://bit.ly/x\n");
    shell.close();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn zsh_stays_usable_after_its_directory_changes() {
    let mut env = IsolatedEnv::new();
    let Some(shell) = zsh_session(&mut env) else {
        eprintln!("skipping: zsh not installed");
        return;
    };
    assert_usable_after_its_directory_changes(&env, shell);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn fish_stays_usable_after_its_directory_changes() {
    let mut env = IsolatedEnv::new();
    let Some(shell) = fish_session(&mut env) else {
        eprintln!("skipping: fish not installed");
        return;
    };
    assert_usable_after_its_directory_changes(&env, shell);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn bash_enter_stays_usable_after_its_directory_changes() {
    let Some(bash) = modern_bash() else {
        eprintln!("skipping: no modern bash (>= 5) found");
        return;
    };
    let mut env = IsolatedEnv::new();
    env.set("TIRITH_BASH_MODE", "enter");
    let mut shell = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
    shell.send_line("export PS1='TIRITH_PTY> '");
    shell.expect("TIRITH_PTY> ");
    shell.clear_buffer();
    let hook = embedded_hook("bash-hook.bash");
    shell.send_line(&format!("source '{}'", hook.display()));
    shell.expect("TIRITH_PTY> ");
    shell.wait_idle(QUIET, SETTLE_MAX);
    assert_usable_after_its_directory_changes(&env, shell);
}

/// Switching Readline from emacs to vi after hook installation must not expose
/// an unguarded Enter key in either vi insertion or command mode.
#[test]
fn bash_enter_mode_protects_vi_keymaps_after_runtime_switch() {
    let mut env = IsolatedEnv::new();
    let bash = match modern_bash() {
        Some(bash) => bash,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    env.set("TIRITH_BASH_MODE", "enter");
    let allowed = env.workdir.join("vi_insert_allowed.txt");
    let blocked = env.workdir.join("vi_command_blocked.txt");

    let mut sess = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    let hook = embedded_hook("bash-hook.bash");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();

    sess.send_line("set -o vi");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    sess.send_line(&format!("printf 'RAN\\n' >> '{}'", allowed.display()));
    let allowed_body = wait_for_marker(&allowed, "RAN", MARKER_MAX);
    assert_eq!(
        count_occurrences(&allowed_body, "RAN"),
        1,
        "vi-insert Enter must deliver an allowed command exactly once"
    );

    // Type in vi insertion mode, then press Escape followed by Enter so the
    // accept action is dispatched from the separate vi-command keymap.
    let dangerous = format!("printf 'true' | bash && touch '{}'", blocked.display());
    sess.send_raw(dangerous.as_bytes());
    sess.send_raw(b"\x1b\r");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.close();
    assert!(
        !blocked.exists(),
        "vi-command Enter must still pass through Tirith's guarded dispatcher"
    );
}

/// Enter-mode degradation is a session-local transition. It must restore the
/// exact Ctrl-O bindings the user had in each protected keymap, rather than a
/// hard-coded default.
#[test]
fn bash_enter_degradation_restores_custom_ctrl_o_bindings() {
    let mut env = IsolatedEnv::new();
    let bash = match modern_bash() {
        Some(bash) => bash,
        None => {
            eprintln!("skipping: no modern bash (>= 5) found");
            return;
        }
    };
    env.set("TIRITH_BASH_MODE", "enter");

    let mut sess = PtySession::spawn(&env, &bash, &["--norc", "--noprofile", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    sess.send_line(
        r#"bind -m emacs-standard -x '"\C-o":printf EMACS-C-O'; bind -m vi-insert '"\C-o": "VI-INSERT-C-O"'; bind -m vi-command '"\C-o": "VI-COMMAND-C-O"'"#,
    );
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    let hook = embedded_hook("bash-hook.bash");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    sess.send_line("printf 'TIRITH_CTRL_O_MODE<%s>\\n' \"$TIRITH_BASH_EFFECTIVE_MODE\"");
    let mode_output = sess.expect_any(
        &["TIRITH_CTRL_O_MODE<enter>", "TIRITH_CTRL_O_MODE<preexec>"],
        VERDICT_IDLE,
    );
    assert!(
        mode_output.contains("TIRITH_CTRL_O_MODE<enter>"),
        "enter mode must remove every captured Ctrl-O bypass before its health gate, got:\n{mode_output}"
    );
    sess.clear_buffer();
    sess.send_line(
        r#"if _tirith_bind_x_record_is_ctrl_o '"\C-o" "printf modern"' && _tirith_bind_x_record_is_ctrl_o '"\C-o": "printf legacy"'; then printf 'TIRITH_CTRL_O_RECORDS_%s\n' OK; else printf 'TIRITH_CTRL_O_RECORDS_%s\n' BAD; fi"#,
    );
    sess.expect("TIRITH_CTRL_O_RECORDS_OK");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    sess.send_line(
        r#"bind -m emacs-standard '"\C-o": operate-and-get-next'; if _tirith_startup_health_check; then printf 'TIRITH_CTRL_O_HEALTH_%s\n' BAD; else printf 'TIRITH_CTRL_O_HEALTH_%s\n' OK; fi"#,
    );
    sess.expect("TIRITH_CTRL_O_HEALTH_OK");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    sess.send_line("_tirith_degrade_to_preexec ctrl-o-test");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    sess.send_line("bind -m emacs-standard -X; bind -m vi-insert -s; bind -m vi-command -s");
    let output = sess.expect("VI-COMMAND-C-O");
    sess.close();

    for expected in ["EMACS-C-O", "VI-INSERT-C-O", "VI-COMMAND-C-O"] {
        assert!(
            output.contains(expected),
            "degradation did not restore {expected}; got:\n{output}"
        );
    }
}

// === fish ===

/// npm's Node launcher must only run `init`; subsequent receipt operations
/// must run the native binary directly under each interactive shell.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn npm_init_preserves_native_shell_receipts_and_allow_block_delivery() {
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    let node = match std::process::Command::new("node")
        .args(["-p", "process.platform + '-' + process.arch"])
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => {
            eprintln!("skipping npm shell integration: Node is not installed");
            return;
        }
    };
    let platform = String::from_utf8(node.stdout).unwrap();
    let mut shells = Vec::new();
    if let Some(shell) = modern_bash() {
        shells.push(("bash", shell, vec!["--noprofile", "--norc", "-i"]));
    }
    if let Some(shell) = zsh_bin() {
        shells.push(("zsh", shell, vec!["-f", "-i"]));
    }
    if let Some(shell) = fish_bin() {
        shells.push(("fish", shell, vec!["--no-config", "-i"]));
    }
    for (family, shell, arguments) in shells {
        let mut env = IsolatedEnv::new();
        let bin = env.workdir.join("npm bin");
        std::fs::create_dir(&bin).unwrap();
        let launcher = bin.join("tirith");
        std::fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../npm/tirith/bin/tirith"),
            &launcher,
        )
        .unwrap();
        std::fs::set_permissions(&launcher, std::fs::Permissions::from_mode(0o755)).unwrap();
        let package = bin
            .join("node_modules/@sheeki03")
            .join(format!("tirith-{}", platform.trim()));
        std::fs::create_dir_all(package.join("bin")).unwrap();
        std::fs::write(package.join("package.json"), "{}").unwrap();
        symlink(pty_support::tirith_bin(), package.join("bin/tirith")).unwrap();
        env.set(
            "PATH",
            &format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        if family == "bash" {
            env.set("TIRITH_BASH_MODE", "enter");
            env.seed_bash_enter_capability(
                "works",
                &pty_support::bash_version_string(&shell).unwrap(),
                &shell,
            );
        }
        let allowed = env.workdir.join("npm-allowed");
        let blocked = env.workdir.join("npm-blocked");
        let mut sess = PtySession::spawn(&env, &shell, &arguments);
        sess.send_line(match family {
            "fish" => "function fish_prompt; printf 'TIRITH_PTY> '; end",
            "zsh" => "PROMPT='TIRITH_PTY> '; RPROMPT=''",
            _ => "PS1='TIRITH_PTY> '",
        });
        sess.expect("TIRITH_PTY> ");
        sess.wait_idle(QUIET, SETTLE_MAX);
        sess.clear_buffer();
        sess.send_line(&if family == "fish" {
            "tirith init --shell fish | source".to_string()
        } else {
            format!("eval \"$(tirith init --shell {family})\"")
        });
        sess.expect("TIRITH_PTY> ");
        sess.wait_idle(QUIET, SETTLE_MAX);
        sess.clear_buffer();
        sess.send_line("printf 'NPM_PROTOCOL<%s>\\n' \"$_TIRITH_RECEIPT_PROTOCOL\"");
        sess.expect("NPM_PROTOCOL<3>");
        sess.wait_idle(QUIET, SETTLE_MAX);
        let before = strict_ledger_counts(&env);
        assert!(
            before.1 >= 1,
            "{family}: protocol probe must create a receipt"
        );
        sess.clear_buffer();
        sess.send_line(&format!("printf 'ALLOWED\\n' >> '{}'", allowed.display()));
        let body = wait_for_marker(&allowed, "ALLOWED", MARKER_MAX);
        assert_eq!(count_occurrences(&body, "ALLOWED"), 1, "{family}");
        let after_allowed = strict_ledger_counts(&env);
        assert_eq!(after_allowed, (0, before.1 + 1), "{family}");
        sess.clear_buffer();
        sess.send_line(&format!(
            "printf 'true' | bash && touch '{}'",
            blocked.display()
        ));
        sess.expect("BLOCKED");
        sess.wait_idle(QUIET, SETTLE_MAX);
        assert!(!blocked.exists(), "{family}: rejected command executed");
        assert_eq!(strict_ledger_counts(&env), after_allowed, "{family}");
        sess.close();
    }
}

// The fish hook binds Enter to `_tirith_check_command`, ending with
// `commandline -f execute` (fish's supported line-accept). Delivery is reliable;
// the harness answers fish 4.x's terminal probes so startup doesn't hang.

/// Spawn fish (config disabled) with a deterministic prompt and the hook
/// sourced; `None` when fish is not installed.
fn fish_session(env: &mut IsolatedEnv) -> Option<PtySession> {
    let fish = fish_bin()?;
    let mut sess = PtySession::spawn(env, &fish, &["--no-config", "-i"]);
    // A fixed prompt the harness can synchronise on.
    sess.send_line("function fish_prompt; printf 'TIRITH_PTY> '; end");
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();
    let hook = embedded_hook("fish-hook.fish");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        sess.send_line("printf 'TIRITH_PROTOCOL=%s\\n' \"$_TIRITH_RECEIPT_PROTOCOL\"");
        sess.expect("TIRITH_PROTOCOL=3");
        sess.wait_idle(QUIET, SETTLE_MAX);
        sess.clear_buffer();
        let (confirmed, unresolved) = strict_ledger_counts(env);
        assert_eq!(
            confirmed, 0,
            "a shell line must not be mislabeled as kernel-confirmed execution"
        );
        assert!(
            unresolved >= 1,
            "fish protocol-v3 probe must create durable shell-boundary evidence"
        );
    }
    Some(sess)
}

/// Contract (a) + (b): an allowed command in fish executes EXACTLY ONCE and is
/// not swallowed.
#[test]
fn fish_allowed_command_executes_exactly_once() {
    let mut env = IsolatedEnv::new();
    let marker = env.workdir.join("fish_once.txt");
    let mut sess = match fish_session(&mut env) {
        Some(s) => s,
        None => {
            eprintln!("skipping: fish not installed");
            return;
        }
    };

    // On Fish 3 a literal `bind enter` intercepts the middle of "centered".
    // Require the whole argument and the only effect, including through exit.
    sess.send_line("printf 'RAN:%s\\n' centered >> fish_once.txt");
    let body = wait_for_marker(&marker, "\n", MARKER_MAX);
    // Read the receipt store before close(): `exit` arms its own receipt,
    // and that locked operation may already clean up the retired one.
    assert_consumed_receipts_are_retired(&env, "fish");
    sess.close();

    assert_eq!(body, "RAN:centered\n");
    assert_eq!(std::fs::read_to_string(marker).unwrap(), body);
}

#[test]
fn fish_multiline_commands_and_loops_execute_once() {
    let mut env = IsolatedEnv::new();
    let lines = env.workdir.join("fish_multiline.txt");
    let loop_marker = env.workdir.join("fish_loop.txt");
    let Some(mut session) = fish_session(&mut env) else {
        eprintln!("skipping: fish not installed");
        return;
    };
    let commands = format!(
        "printf 'FIRST\\n' >> '{}'\nprintf 'SECOND\\n' >> '{}'",
        lines.display(),
        lines.display()
    );
    session.send_raw(format!("\x1b[200~{commands}\x1b[201~\r").as_bytes());
    let body = wait_for_marker(&lines, "SECOND", MARKER_MAX);
    assert_eq!(body, "FIRST\nSECOND\n");
    session.wait_idle(QUIET, SETTLE_MAX);
    session.clear_buffer();

    let loop_command = format!(
        "for item in one two\nprintf '%s\\n' $item >> '{}'\nend",
        loop_marker.display()
    );
    session.send_raw(format!("\x1b[200~{loop_command}\x1b[201~\r").as_bytes());
    let body = wait_for_marker(&loop_marker, "two", MARKER_MAX);
    assert_eq!(body, "one\ntwo\n");
    assert_consumed_receipts_are_retired(&env, "fish multiline");
    session.close();
}

#[test]
fn fish_multiline_block_checks_entire_buffer_before_execution() {
    let mut env = IsolatedEnv::new();
    let first = env.workdir.join("fish_multiline_first.txt");
    let blocked = env.workdir.join("fish_multiline_blocked.txt");
    let control = env.workdir.join("fish_multiline_control.txt");
    let Some(mut session) = fish_session(&mut env) else {
        eprintln!("skipping: fish not installed");
        return;
    };
    let command = format!(
        "printf 'FIRST\\n' >> '{}'\nprintf 'true' | bash; and touch '{}'",
        first.display(),
        blocked.display()
    );
    session.send_raw(format!("\x1b[200~{command}\x1b[201~\r").as_bytes());
    session.expect_any(
        &["BLOCKED", "tirith check --suggest", "tirith run"],
        VERDICT_IDLE,
    );
    session.send_line(&format!("printf 'AFTER\\n' >> '{}'", control.display()));
    assert_eq!(wait_for_marker(&control, "AFTER", MARKER_MAX), "AFTER\n");
    session.close();
    assert!(
        !first.exists(),
        "no prefix of a blocked multiline buffer may run"
    );
    assert!(!blocked.exists(), "blocked second line must not run");
}

/// Issue #188: Fish completion must remain an editor-only action. Completing an
/// `rm` operand may inspect several matching names, but it must not commit a
/// shell execution receipt (and therefore must not persist deletion events that
/// can accumulate into `MassFileDeletion`).
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn fish_rm_tab_completion_does_not_persist_execution() {
    let mut env = IsolatedEnv::new();
    for name in [
        "fish-delete-a.dmg",
        "fish-delete-b.zip",
        "fish-delete-c.zip",
    ] {
        std::fs::write(env.workdir.join(name), b"fixture").unwrap();
    }
    let mut sess = match fish_session(&mut env) {
        Some(session) => session,
        None => {
            eprintln!("skipping: fish not installed");
            return;
        }
    };

    let ledger_before = strict_ledger_counts(&env);
    let events_before = session_typed_event_count(&env);
    sess.send_raw(b"rm fish-delete-\t\t");
    sess.wait_idle(QUIET, SETTLE_MAX);
    let ledger_after = strict_ledger_counts(&env);
    let events_after = session_typed_event_count(&env);

    // Cancel the unexecuted editor buffer before closing the session.
    sess.send_raw(b"\x03");
    sess.close();

    assert_eq!(
        ledger_after, ledger_before,
        "Fish tab completion must not commit an execution receipt"
    );
    // The second half of the same invariant, and the one the original report
    // was actually about: the correlation ring must not gain a deletion
    // observation for a command the user never ran.
    assert_eq!(
        events_after, events_before,
        "Fish tab completion must not persist a typed deletion observation"
    );
}

/// Contract (b): an allowed command's output reaches the terminal in fish.
#[test]
fn fish_allowed_command_output_visible() {
    let mut env = IsolatedEnv::new();
    let mut sess = match fish_session(&mut env) {
        Some(s) => s,
        None => {
            eprintln!("skipping: fish not installed");
            return;
        }
    };

    // The complete sentinel is absent from the typed command, so editor echo
    // and autosuggestion redraws cannot satisfy the output assertion.
    let command = "builtin printf '\\n%s%s\\n' 'fish_nonce_' '3471'";
    let sentinel = "fish_nonce_3471";
    assert!(!command.contains(sentinel));
    sess.clear_buffer();
    sess.send_line(command);
    sess.expect(&format!("\r\n{sentinel}\r\n"));
    sess.close();
    let out = sess.output();

    assert_eq!(
        count_occurrences(out, &format!("\r\n{sentinel}\r\n")),
        1,
        "fish: expected one standalone execution-output sentinel, got {out:?}"
    );
}

/// Contract (d): a blocked command does NOT execute in fish.
#[test]
fn fish_blocked_command_does_not_execute() {
    let mut env = IsolatedEnv::new();
    let marker = env.workdir.join("fish_blocked.txt");
    let allowed = env.workdir.join("fish_allowed_control.txt");
    let mut sess = match fish_session(&mut env) {
        Some(s) => s,
        None => {
            eprintln!("skipping: fish not installed");
            return;
        }
    };

    sess.send_line(&format!("printf 'ALLOWED\\n' >> '{}'", allowed.display()));
    let body = wait_for_marker(&allowed, "ALLOWED", MARKER_MAX);
    assert_eq!(
        count_occurrences(&body, "ALLOWED"),
        1,
        "allowed control must execute exactly once"
    );
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();

    // Blocked pipe-to-shell; the `; and touch` (fish syntax) runs only if the
    // pipe ran. tirith must block first.
    sess.send_line(&format!(
        "printf 'true' | bash; and touch '{}'",
        marker.display()
    ));
    // `expect_any` polls for the block verdict/hint (the "hook finished" signal,
    // since the hook's `tirith check` subprocess emits nothing until it returns
    // — `wait_idle` would return mid-subprocess, the no-output race).
    let out = sess.expect_any(
        &["BLOCKED", "tirith check --suggest", "tirith run"],
        Duration::from_secs(15),
    );
    sess.send_line(&format!("printf 'AFTER\\n' >> '{}'", allowed.display()));
    let body = wait_for_marker(&allowed, "AFTER", MARKER_MAX);
    assert_eq!(
        count_occurrences(&body, "AFTER"),
        1,
        "shell must remain usable after blocking"
    );
    sess.close();

    assert!(
        out.contains("BLOCKED")
            || out.contains("tirith check --suggest")
            || out.contains("tirith run"),
        "fish: a blocked command must surface a tirith verdict, got:\n{out}"
    );
    // The verdict surfaced only after `tirith check` returned, so the hook has
    // run to completion — the marker check is no longer racing it.
    assert!(
        !marker.exists(),
        "fish: a blocked command must not execute (marker file exists)"
    );
}

/// Fish 4 runs the line on Ctrl-Enter, Ctrl-M and Ctrl-J too, when the terminal
/// reports them as keys of their own.
#[test]
fn fish_checks_every_key_that_runs_the_line() {
    let mut env = IsolatedEnv::new();
    let Some(mut shell) = fish_session(&mut env) else {
        eprintln!("skipping: fish not installed");
        return;
    };
    let mut keys = vec!["\r", "\n"];
    let version = std::process::Command::new(fish_bin().unwrap())
        .arg("--version")
        .output()
        .unwrap();
    let fish_4 = !String::from_utf8_lossy(&version.stdout).contains("version 3.");
    if fish_4 {
        keys.extend(["\x1b[13;5u", "\x1b[109;5u", "\x1b[106;5u"]);
    }
    for (index, key) in keys.into_iter().enumerate() {
        let ran = env.workdir.join(format!("ran-{index}"));
        for (command, runs) in [("printf true | sh", false), ("true", true)] {
            shell.wait_idle(QUIET, SETTLE_MAX);
            shell.clear_buffer();
            shell.send_raw(format!("{command} && echo ran >> '{}'", ran.display()).as_bytes());
            shell.wait_idle(QUIET, SETTLE_MAX);
            shell.send_raw(key.as_bytes());
            if runs {
                assert_eq!(wait_for_marker(&ran, "ran", MARKER_MAX), "ran\n", "{key:?}");
            } else {
                shell.expect("BLOCKED");
                shell.wait_idle(QUIET, SETTLE_MAX);
                assert!(!ran.exists(), "{key:?} runs the line without a check");
            }
        }
    }
    if fish_4 {
        // A key that the user bound to something else keeps doing that.
        for (binding, kept) in [
            ("commandline -i X", "yes"),
            ("commandline -f execute", "no"),
        ] {
            let marker = env.workdir.join(format!("kept-{kept}"));
            shell.wait_idle(QUIET, SETTLE_MAX);
            shell.send_line(&format!(
                "bind ctrl-enter '{binding}'; _tirith_bind_enter; \
                 string match -q '*{binding}*' -- (bind --user ctrl-enter); \
                 and echo yes > '{0}'; or echo no > '{0}'",
                marker.display()
            ));
            assert_eq!(wait_for_marker(&marker, kept, MARKER_MAX).trim(), kept);
        }
    }
    shell.close();
}

/// Ctrl-V puts the checked text into the command line, where Enter runs it. It
/// was only printed, so Enter ran an empty line.
#[test]
fn fish_ctrl_v_inserts_the_checked_text() {
    let mut env = IsolatedEnv::new();
    let clipboard = env.workdir.join("clipboard");
    let ran = env.workdir.join("ran");
    let Some(mut shell) = fish_session(&mut env) else {
        eprintln!("skipping: fish not installed");
        return;
    };
    // Fish asks `pbpaste` first on every system, so no real clipboard is read.
    shell.send_line(&format!(
        "function pbpaste; cat '{}'; end",
        clipboard.display()
    ));
    let mut expected = String::new();
    for (typed, pasted, shown, rest, output) in [
        ("", "echo allowed >> ran", "allowed", "", "allowed\n"),
        (
            "",
            "echo https://bit.ly/pasted >> ran",
            "WARNING",
            "",
            "https://bit.ly/pasted\n",
        ),
        (
            "",
            "echo first >> ran\necho second >> ran",
            "second",
            "",
            "first\nsecond\n",
        ),
        // Inside a quoted word, the text stays part of that word.
        ("echo '", "it's a\\b", "s a", "' >> ran", "it's a\\b\n"),
        // Blocked text left in front of the next command would stop it too.
        (
            "",
            "printf true | sh; echo no >> ran",
            "BLOCKED",
            "echo clean >> ran",
            "clean\n",
        ),
    ] {
        shell.wait_idle(QUIET, SETTLE_MAX);
        shell.clear_buffer();
        std::fs::write(&clipboard, pasted).unwrap();
        shell.send_raw(typed.as_bytes());
        shell.send_raw(b"\x16");
        shell.expect(shown);
        shell.wait_idle(QUIET, SETTLE_MAX);
        shell.send_line(rest);
        expected.push_str(output);
        let deadline = std::time::Instant::now() + MARKER_MAX;
        while std::fs::read_to_string(&ran).unwrap_or_default() != expected
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            std::fs::read_to_string(&ran).unwrap_or_default(),
            expected,
            "pasting {pasted:?} after {typed:?}, shown:\n{}",
            shell.output()
        );
    }
    // Redirected, the function prints the text, like fish's own.
    std::fs::write(&clipboard, "printed").unwrap();
    shell.wait_idle(QUIET, SETTLE_MAX);
    shell.send_line("fish_clipboard_paste >> ran; echo ' end' >> ran");
    expected.push_str("printed end\n");
    assert_eq!(wait_for_marker(&ran, " end", MARKER_MAX), expected);
    shell.close();
}

/// Contract (e): a *warned* command still executes in fish and runs once.
#[test]
fn fish_warned_command_executes_once() {
    let mut env = IsolatedEnv::new();
    let marker = env.workdir.join("fish_warned.txt");
    let mut sess = match fish_session(&mut env) {
        Some(s) => s,
        None => {
            eprintln!("skipping: fish not installed");
            return;
        }
    };

    // `>> marker` ⇒ no terminal output; poll the marker.
    sess.send_line(&format!(
        "echo https://bit.ly/fishwarn >> '{}'",
        marker.display()
    ));
    let body = wait_for_marker(&marker, "bit.ly/fishwarn", MARKER_MAX);
    sess.close();

    assert_eq!(
        count_occurrences(&body, "bit.ly/fishwarn"),
        1,
        "fish: a warned command must still execute exactly once, marker held: {body:?}"
    );
}

/// Contract (g): sourcing the fish hook in a NON-interactive fish (`fish -c`)
/// is a complete no-op — it must not error and must not block.
#[test]
fn fish_noninteractive_source_is_a_noop() {
    let fish = match fish_bin() {
        Some(f) => f,
        None => {
            eprintln!("skipping: fish not installed");
            return;
        }
    };
    let env = IsolatedEnv::new();
    let hook = embedded_hook("fish-hook.fish");
    // Source the hook then print a sentinel; a hang/error would drop it.
    let mut cmd = std::process::Command::new(&fish);
    cmd.args([
        "--no-config",
        "-c",
        &format!("source '{}'; echo NONINTERACTIVE_OK", hook.display()),
    ]);
    for (k, v) in [
        ("HOME", env.home.display().to_string()),
        ("XDG_STATE_HOME", env.state_home.display().to_string()),
        ("XDG_DATA_HOME", env.data_home.display().to_string()),
        ("XDG_CONFIG_HOME", env.config_home.display().to_string()),
    ] {
        cmd.env(k, v);
    }
    cmd.env_remove("_TIRITH_FISH_LOADED");
    let out = cmd.output().expect("run fish");
    assert!(
        out.status.success(),
        "non-interactive fish source must exit 0, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("NONINTERACTIVE_OK"),
        "non-interactive fish source must be a clean no-op (sentinel missing)"
    );
}

// === trusted controlling-terminal confirmation ===

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn commands_warn_session(env: &mut IsolatedEnv, marker_name: &str) -> Option<PtySession> {
    let bash = Path::new("/bin/bash");
    if !bash.is_file() {
        return None;
    }
    let manifest_dir = env.workdir.join(".tirith");
    std::fs::create_dir_all(&manifest_dir).expect("create commands manifest directory");
    std::fs::write(
        manifest_dir.join("commands.yaml"),
        format!(
            "allowed:\n  - name: greet\n    command: \"echo https://bit.ly/x > {marker_name}\"\n"
        ),
    )
    .expect("write commands manifest");
    let policy_root = env.workdir.display().to_string();
    env.set("TIRITH_POLICY_ROOT", &policy_root);
    env.set("TIRITH_OFFLINE", "1");

    let mut sess = PtySession::spawn(env, bash, &["--noprofile", "--norc", "-i"]);
    sess.send_line("export PS1='TIRITH_PTY> '");
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();
    Some(sess)
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn commands_warn_accepts_yes_only_from_foreground_controlling_terminal() {
    let mut env = IsolatedEnv::new();
    let marker = env.workdir.join("tty_yes.txt");
    let mut sess = commands_warn_session(&mut env, "tty_yes.txt")
        .expect("supported Unix test hosts provide /bin/bash");
    sess.send_line("tirith commands run greet");
    sess.expect("? [y/N] ");
    sess.send_line("yes");
    let body = wait_for_marker(&marker, "bit.ly/x", MARKER_MAX);
    let output = sess.expect("Running allowed command");
    sess.close();

    assert_eq!(
        count_occurrences(&body, "bit.ly/x"),
        1,
        "foreground controlling-terminal approval must execute exactly once"
    );
    assert!(
        output.contains("shortened_url") || output.contains("WARNING"),
        "confirmation must follow a visible warning verdict, got:\n{output}"
    );
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn commands_warn_foreground_no_refuses_without_execution() {
    let mut env = IsolatedEnv::new();
    let marker = env.workdir.join("tty_no.txt");
    let mut sess = commands_warn_session(&mut env, "tty_no.txt")
        .expect("supported Unix test hosts provide /bin/bash");
    sess.send_line("tirith commands run greet");
    sess.expect("? [y/N] ");
    sess.send_line("n");
    let output = sess.expect("aborted by user");
    sess.close();

    assert!(!marker.exists(), "a declined warning must not execute");
    assert!(
        output.contains("shortened_url") || output.contains("WARNING"),
        "decline must retain the warning context, got:\n{output}"
    );
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn commands_warn_background_process_group_cannot_prompt_or_execute() {
    let mut env = IsolatedEnv::new();
    let marker = env.workdir.join("tty_background.txt");
    let mut sess = commands_warn_session(&mut env, "tty_background.txt")
        .expect("supported Unix test hosts provide /bin/bash");
    sess.send_line("tirith commands run greet &");
    let output = sess.expect("not in the controlling terminal foreground process group");
    sess.close();

    assert!(
        output.contains("trusted controlling-terminal confirmation is unavailable"),
        "background refusal must explain the trusted-terminal boundary, got:\n{output}"
    );
    assert!(
        !marker.exists(),
        "a background process group must not gain confirmation or execute"
    );
}

// === zsh ===

/// Spawn zsh without user rc files, install a deterministic prompt, and source
/// the real embedded hook under a PTY.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn zsh_session(env: &mut IsolatedEnv) -> Option<PtySession> {
    let zsh = zsh_bin()?;
    let mut sess = PtySession::spawn(env, &zsh, &["-f", "-i"]);
    sess.send_line("PROMPT='TIRITH_PTY> '; RPROMPT=''");
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();
    let hook = embedded_hook("zsh-hook.zsh");
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();

    sess.send_line("print -r -- \"TIRITH_PROTOCOL=$_TIRITH_RECEIPT_PROTOCOL\"");
    ordered_output(&mut sess, &["TIRITH_PROTOCOL=3", "TIRITH_PTY> "]);
    sess.clear_buffer();
    let (confirmed, unresolved) = strict_ledger_counts(env);
    assert_eq!(
        confirmed, 0,
        "a shell line must not be mislabeled as kernel-confirmed execution"
    );
    assert!(
        unresolved >= 1,
        "zsh protocol-v3 probe must create durable shell-boundary evidence"
    );
    Some(sess)
}

/// Issue #221: protocol-v3 registration must succeed when the hook is sourced
/// from an rc file whose earlier content suppressed zsh's command-substitution
/// exec optimization (a prompt framework's WINCH trap is the common trigger).
/// With a `$(...)` registration the register call then runs behind an
/// intermediate forked subshell, the parent-pid binding is rejected, and the
/// shell silently degrades to legacy mode. The capture-file registration runs
/// tirith as a direct child of the main shell in both conditions. The WINCH
/// trap below is load-bearing: without it, a bare rc is exec-optimized and the
/// old registration path passes too.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn zsh_rc_file_registration_survives_suppressed_exec_optimization() {
    let mut env = IsolatedEnv::new();
    let zsh = match zsh_bin() {
        Some(zsh) => zsh,
        None => {
            eprintln!("skipping: zsh not installed");
            return;
        }
    };
    let hook = embedded_hook("zsh-hook.zsh");
    let zdotdir = env.workdir.join("zdot");
    std::fs::create_dir_all(&zdotdir).expect("create ZDOTDIR");
    std::fs::write(
        zdotdir.join(".zshrc"),
        format!(
            "TRAPWINCH() {{ :; }}\nPROMPT='TIRITH_PTY> '; RPROMPT=''\nsource '{}'\n",
            hook.display()
        ),
    )
    .expect("write .zshrc");
    env.set("ZDOTDIR", &zdotdir.display().to_string());
    // `-d` skips global rc files; ZDOTDIR/.zshrc still loads.
    let mut sess = PtySession::spawn(&env, &zsh, &["-d", "-i"]);
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    let startup = sess.output().to_string();
    assert!(
        !startup.contains("legacy mode"),
        "rc-file hook init must not degrade to legacy mode, got:\n{startup}"
    );
    sess.clear_buffer();
    sess.send_line("print -r -- \"TIRITH_RC_PROTOCOL=$_TIRITH_RECEIPT_PROTOCOL\"");
    sess.expect("TIRITH_RC_PROTOCOL=3");
    sess.close();
}

/// A pre-created private capture file is intentional. `NOCLOBBER` must not
/// reject the registration redirects and silently force a legacy session.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn zsh_noclobber_keeps_protocol_v3_registration() {
    let env = IsolatedEnv::new();
    let zsh = match zsh_bin() {
        Some(zsh) => zsh,
        None => {
            eprintln!("skipping: zsh not installed");
            return;
        }
    };
    let hook = embedded_hook("zsh-hook.zsh");
    let mut sess = PtySession::spawn(&env, &zsh, &["-f", "-i"]);
    sess.send_line("PROMPT='TIRITH_PTY> '; RPROMPT=''; setopt NOCLOBBER");
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    sess.send_line(&format!("source '{}'", hook.display()));
    sess.expect("TIRITH_PTY> ");
    sess.clear_buffer();
    sess.send_line("print -r -- \"TIRITH_NOCLOBBER_PROTOCOL<$_TIRITH_RECEIPT_PROTOCOL>\"");
    let output = sess.expect("TIRITH_NOCLOBBER_PROTOCOL<3>");
    sess.close();

    assert!(
        output.contains("TIRITH_NOCLOBBER_PROTOCOL<3>"),
        "zsh noclobber must not disable receipt registration, got:\n{output}"
    );
}

/// A registration rejection is an expected fail-closed downgrade, not a
/// reason to terminate a user's shell when their rc enables `ERR_EXIT`.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn zsh_err_exit_survives_registration_rejection() {
    let mut env = IsolatedEnv::new();
    let zsh = match zsh_bin() {
        Some(zsh) => zsh,
        None => {
            eprintln!("skipping: zsh not installed");
            return;
        }
    };
    let hook = embedded_hook("zsh-hook.zsh");
    env.set("FIXTURE_HOOK", hook.to_str().unwrap());
    let mut sess = PtySession::spawn(&env, &zsh, &["-f", "-i"]);
    sess.send_line(
        r#"source "$FIXTURE_HOOK"; printf 'INITIAL_PROTOCOL<%s>\n' "$_TIRITH_RECEIPT_PROTOCOL""#,
    );
    sess.expect("INITIAL_PROTOCOL<3>");
    sess.clear_buffer();

    // Clearing the guard requests another registration for the same process,
    // even though the hook now generates a different session ID. Require the
    // expanded report: a literal marker would also match the PTY input echo.
    sess.send_line(
        r#"unset _TIRITH_ZSH_LOADED; setopt ERR_EXIT; source "$FIXTURE_HOOK"; printf 'AFTER_REFUSAL<%s:%s:%s>\n' "$TIRITH_STATUS" "$_TIRITH_RECEIPT_PROTOCOL" "${#_TIRITH_RECEIPT_INSTANCE}""#,
    );
    let output = sess.expect("AFTER_REFUSAL<degraded:0:0>");
    sess.close();

    assert!(output.contains("execution receipts unavailable"));
    assert!(output.contains("already has a protocol-v3 registration"));
}

/// ZLE must deliver allow/warn commands exactly once, block dangerous input,
/// and record delivered lines as durable (but honestly shell-unresolved)
/// protocol-v3 evidence.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn zsh_protocol_v3_delivery_and_ledger_conformance() {
    let mut env = IsolatedEnv::new();
    let allowed = env.workdir.join("zsh_allowed.txt");
    let warned = env.workdir.join("zsh_warned.txt");
    let blocked = env.workdir.join("zsh_blocked.txt");
    let mut sess = match zsh_session(&mut env) {
        Some(session) => session,
        None => {
            eprintln!("skipping: zsh not installed");
            return;
        }
    };
    let (_, baseline) = strict_ledger_counts(&env);
    let allow = "print -r -- RAN >> zsh_allowed.txt";
    let warn = "print -r -- https://bit.ly/zshwarn >> zsh_warned.txt";
    sess.send_line(allow);
    ordered_output(&mut sess, &["TIRITH_PTY> "]);
    assert!(!sess.output().contains("WARNING"));
    assert_eq!(std::fs::read_to_string(&allowed).unwrap(), "RAN\n");
    assert_shell_observation(&env, allow, "allow", baseline + 1);

    sess.clear_buffer();
    sess.send_line(warn);
    ordered_output(&mut sess, &["WARNING", "TIRITH_PTY> "]);
    assert_eq!(sess.output().matches("WARNING").count(), 1);
    assert_eq!(
        std::fs::read_to_string(&warned).unwrap(),
        "https://bit.ly/zshwarn\n"
    );
    let admitted = assert_shell_observation(&env, warn, "warn", baseline + 2);
    assert_consumed_receipts_are_retired(&env, "zsh");

    sess.clear_buffer();
    sess.send_line("printf 'true' | sh; print -r -- RAN >> zsh_blocked.txt");
    ordered_output(&mut sess, &["BLOCKED", "TIRITH_PTY> "]);
    assert!(!blocked.try_exists().unwrap(), "blocked command ran");
    assert!(
        strict_ledger(&env.strict_execution_ledger_path()) == admitted,
        "refusal changed the admitted execution history"
    );

    // Teardown sends another input line. Detect any delayed or duplicate
    // delivery, even if the first sample at a prompt was correct.
    sess.close();
    assert_eq!(std::fs::read_to_string(allowed).unwrap(), "RAN\n");
    assert_eq!(
        std::fs::read_to_string(warned).unwrap(),
        "https://bit.ly/zshwarn\n"
    );
    assert!(!blocked.try_exists().unwrap(), "late blocked effect");
}

/// A shell and its own syntax for two lines: one sets the prompt, the other
/// prints the receipt protocol.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct NativeShell<'a> {
    binary: &'a Path,
    args: &'a [&'a str],
    hook: &'a str,
    prompt: &'a str,
    protocol: &'a str,
    legacy: &'a str,
    /// Typed before and after the new shell, to give it another first prompt.
    exec: (&'a str, &'a str),
    /// Bash keeps the registration of the live process, see INV-19.
    registers_after_exec: bool,
}

/// The registration of the shell in the terminal; no other one may exist.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn only_registration(env: &IsolatedEnv) -> serde_json::Value {
    let directory = env.state_home.join("tirith/sessions/execution-receipts");
    let mut records = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "capability"));
    let record = records.next().expect("registered shell");
    assert!(records.next().is_none(), "one terminal, one registration");
    serde_json::from_slice(&std::fs::read(record).unwrap()).unwrap()
}

/// People type `exec zsh` to reload their settings (#281). The process stays,
/// so its registration used to stay too, and the new shell got no receipts.
/// In Bash that is still so, but it says so and keeps blocking.
/// The approval of the `exec` line itself is still open at that moment.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_typed_exec_keeps_protection(env: &IsolatedEnv, shell: &NativeShell) {
    let load = |sess: &mut PtySession, registers: bool| {
        sess.send_line(shell.prompt);
        sess.expect("TIRITH_PTY> ");
        sess.wait_idle(QUIET, SETTLE_MAX);
        sess.clear_buffer();
        let hook = embedded_hook(shell.hook);
        sess.send_line(&format!("source '{}'", hook.display()));
        sess.expect("TIRITH_PTY> ");
        sess.wait_idle(QUIET, SETTLE_MAX);
        assert_eq!(
            sess.output().contains("receipts unavailable"),
            !registers,
            "{}",
            sess.output()
        );
        sess.clear_buffer();
        sess.send_line(shell.protocol);
        let protocol = if registers {
            "TIRITH_PROTOCOL=3"
        } else {
            "TIRITH_PROTOCOL=0"
        };
        ordered_output(sess, &[protocol, "TIRITH_PTY> "]);
        sess.wait_idle(QUIET, SETTLE_MAX);
        sess.clear_buffer();
    };
    let mut sess = PtySession::spawn(env, shell.binary, shell.args);
    load(&mut sess, true);
    let mut seen = vec![only_registration(env)];
    for round in 1..=2 {
        sess.send_line(&format!(
            "{}exec '{}' {}{}",
            shell.exec.0,
            shell.binary.display(),
            shell.args.join(" "),
            shell.exec.1
        ));
        // Only the new shell prints this in one piece.
        sess.expect("AFTER_EXEC> ");
        sess.wait_idle(QUIET, SETTLE_MAX);
        sess.clear_buffer();
        load(&mut sess, shell.registers_after_exec);
        let current = only_registration(env);
        for old in &seen {
            assert_eq!(current["shell_pid"], old["shell_pid"], "exec keeps the PID");
            if shell.registers_after_exec {
                assert_ne!(current["session_id"], old["session_id"]);
                assert_ne!(current["secret_sha256"], old["secret_sha256"]);
            } else {
                assert_eq!(&current, old, "the live registration was replaced");
            }
        }
        seen.push(current);

        let allowed = env.workdir.join(format!("allowed_{round}.txt"));
        let blocked = env.workdir.join(format!("blocked_{round}.txt"));
        sess.send_line(&format!("printf 'RAN\\n' >> '{}'", allowed.display()));
        wait_for_marker(&allowed, "RAN", MARKER_MAX);
        sess.wait_idle(QUIET, SETTLE_MAX);
        sess.clear_buffer();
        sess.send_line(&format!(
            "printf 'true' | sh; printf 'RAN' >> '{}'",
            blocked.display()
        ));
        ordered_output(&mut sess, &["BLOCKED", "TIRITH_PTY> "]);
        sess.wait_idle(QUIET, SETTLE_MAX);
        sess.clear_buffer();
        assert_eq!(std::fs::read_to_string(&allowed).unwrap(), "RAN\n");
        assert!(!blocked.exists(), "round {round}: a blocked line ran");
    }
    sess.close();
}

/// When a line runs although no program can check it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
enum LineRuns {
    Never,
    AtOnce,
    OnTheNextEnter,
}

/// A package manager removes the old version while terminals still use it. The
/// terminal must name the cause, and must not weaken the ones opened later.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn assert_removed_program_is_explained(
    env: &IsolatedEnv,
    shell: &NativeShell,
    legacy: bool,
    first: &str,
    runs: LineRuns,
) {
    // Beside the tested program: Tirith does not trust one in a temp folder.
    let tested = pty_support::tirith_bin();
    let folder = tempfile::tempdir_in(tested.parent().unwrap()).unwrap();
    let program = folder.path().join("tirith");
    // `cp` closes the file before the first start; a copy made here could still
    // be open in a child that another test is starting.
    let copied = std::process::Command::new("cp")
        .args([&tested, &program])
        .status()
        .unwrap();
    assert!(copied.success());

    let mut sess = PtySession::spawn(env, shell.binary, shell.args);
    sess.send_line(shell.prompt);
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();
    sess.send_line(&format!(
        "source '{}' --tirith-executable '{}'",
        embedded_hook(shell.hook).display(),
        program.display()
    ));
    sess.expect("TIRITH_PTY> ");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();
    sess.send_line(shell.protocol);
    ordered_output(&mut sess, &["TIRITH_PROTOCOL=3", "TIRITH_PTY> "]);
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();

    if legacy {
        // What a shell uses after a refused registration.
        sess.send_line(shell.legacy);
        sess.expect("TIRITH_PTY> ");
        sess.wait_idle(QUIET, SETTLE_MAX);
        sess.clear_buffer();
    }

    std::fs::remove_file(&program).unwrap();
    let effect = env.workdir.join("effect.txt");
    let ran = || std::fs::read_to_string(&effect).unwrap_or_default();
    sess.send_line(&format!("printf 'RAN\\n' >> '{}'", effect.display()));
    ordered_output(
        &mut sess,
        &[
            first,
            "updated or removed while this terminal was open",
            "Open a new terminal",
            "TIRITH_PTY> ",
        ],
    );
    sess.wait_idle(QUIET, SETTLE_MAX);
    let output = sess.output().to_string();
    assert!(!output.contains("No such file"), "{output}");
    assert!(!output.contains("unexpected exit code"), "{output}");
    match runs {
        LineRuns::Never => assert_eq!(ran(), "", "an unchecked line ran"),
        LineRuns::AtOnce => {
            assert_eq!(ran(), "RAN\n");
        }
        LineRuns::OnTheNextEnter => {
            // The line stays for the user, exactly as typed.
            assert_eq!(ran(), "", "an unchecked line ran");
            sess.clear_buffer();
            sess.send_raw(b"\r");
            wait_for_marker(&effect, "RAN", MARKER_MAX);
            sess.wait_idle(QUIET, SETTLE_MAX);
            assert_eq!(ran(), "RAN\n");
            let again = sess.output();
            assert!(!again.contains("No such file"), "{again}");
            assert!(
                !again.contains("Open a new terminal"),
                "said twice: {again}"
            );
        }
    }
    assert!(
        !env.bash_safe_mode_flag().exists(),
        "a missing program says nothing about enter mode"
    );
    sess.close();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn with_native_zsh(test: impl FnOnce(&IsolatedEnv, &NativeShell)) {
    let Some(binary) = zsh_bin() else {
        eprintln!("skipping: zsh not installed");
        return;
    };
    test(
        &IsolatedEnv::new(),
        &NativeShell {
            binary: &binary,
            args: &["-f", "-i"],
            hook: "zsh-hook.zsh",
            prompt: "PROMPT='TIRITH_PTY> '; RPROMPT=''",
            protocol: "print -r -- \"TIRITH_PROTOCOL=$_TIRITH_RECEIPT_PROTOCOL\"",
            legacy: "_TIRITH_RECEIPT_PROTOCOL=0",
            exec: ("PS1='AFTER''_EXEC> ' ", ""),
            registers_after_exec: true,
        },
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn with_native_fish(test: impl FnOnce(&IsolatedEnv, &NativeShell)) {
    let Some(binary) = fish_bin() else {
        eprintln!("skipping: fish not installed");
        return;
    };
    test(
        &IsolatedEnv::new(),
        &NativeShell {
            binary: &binary,
            args: &["--no-config", "-i"],
            hook: "fish-hook.fish",
            prompt: "function fish_prompt; printf 'TIRITH_PTY> '; end",
            protocol: "printf 'TIRITH_PROTOCOL=%s\\n' \"$_TIRITH_RECEIPT_PROTOCOL\"",
            legacy: "set -g _TIRITH_RECEIPT_PROTOCOL 0",
            exec: (
                "",
                " -C \"function fish_prompt; printf 'AFTER''_EXEC> '; end\"",
            ),
            registers_after_exec: true,
        },
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn with_native_bash(mode: &[(&str, &str)], test: impl FnOnce(&IsolatedEnv, &NativeShell)) {
    let Some(binary) = modern_bash() else {
        eprintln!("skipping: no modern bash (>= 5) found");
        return;
    };
    let mut env = IsolatedEnv::new();
    for (name, value) in mode {
        env.set(name, value);
    }
    test(
        &env,
        &NativeShell {
            binary: &binary,
            args: &["--norc", "--noprofile", "-i"],
            hook: "bash-hook.bash",
            prompt: "export PS1='TIRITH_PTY> '",
            protocol: "printf 'TIRITH_PROTOCOL=%s\\n' \"$_TIRITH_RECEIPT_PROTOCOL\"",
            legacy: "_TIRITH_RECEIPT_PROTOCOL=0",
            exec: ("PS1='AFTER''_EXEC> ' ", ""),
            registers_after_exec: false,
        },
    );
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn zsh_typed_exec_keeps_receipts_and_blocking() {
    with_native_zsh(assert_typed_exec_keeps_protection);
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fish_typed_exec_keeps_receipts_and_blocking() {
    with_native_fish(assert_typed_exec_keeps_protection);
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn bash_typed_exec_reports_missing_receipts_and_keeps_blocking() {
    with_native_bash(
        &[("TIRITH_BASH_MODE", "enter")],
        assert_typed_exec_keeps_protection,
    );
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn zsh_removed_program_is_explained() {
    with_native_zsh(|env, shell| {
        assert_removed_program_is_explained(env, shell, false, "", LineRuns::Never);
    });
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn zsh_removed_program_is_explained_without_receipts() {
    with_native_zsh(|env, shell| {
        assert_removed_program_is_explained(env, shell, true, "tirith: ", LineRuns::AtOnce);
    });
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fish_removed_program_is_explained() {
    with_native_fish(|env, shell| {
        assert_removed_program_is_explained(env, shell, false, "", LineRuns::Never);
    });
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn fish_removed_program_is_explained_without_receipts() {
    with_native_fish(|env, shell| {
        assert_removed_program_is_explained(env, shell, true, "tirith: ", LineRuns::AtOnce);
    });
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn bash_enter_removed_program_is_explained() {
    with_native_bash(&[("TIRITH_BASH_MODE", "enter")], |env, shell| {
        assert_removed_program_is_explained(
            env,
            shell,
            false,
            "protection is OFF",
            LineRuns::OnTheNextEnter,
        );
    });
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn bash_preexec_removed_program_is_explained() {
    with_native_bash(&[("TIRITH_BASH_MODE", "preexec")], |env, shell| {
        assert_removed_program_is_explained(
            env,
            shell,
            false,
            "protection is OFF",
            LineRuns::AtOnce,
        );
    });
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn bash_enforcing_removed_program_is_explained() {
    with_native_bash(
        &[
            ("TIRITH_BASH_MODE", "preexec"),
            ("TIRITH_BASH_PREEXEC_ENFORCE", "1"),
        ],
        |env, shell| {
            assert_removed_program_is_explained(env, shell, false, "tirith: ", LineRuns::Never);
        },
    );
}

/// zsh runs the text after a word-start `#` unless `interactivecomments` is
/// set, and `zsh -f -i` leaves it unset (zsh's default). The hook reports the
/// option at every check, so a pipe to `sh` hidden behind `#` is blocked and
/// nothing on the line runs; after `setopt interactivecomments` in the same
/// session the `#` starts a comment again and only the text before it runs.
#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn zsh_hook_reads_hash_text_by_the_live_interactivecomments_option() {
    let mut env = IsolatedEnv::new();
    let hidden = env.workdir.join("zsh_hash_hidden.txt");
    let visible = env.workdir.join("zsh_hash_visible.txt");
    let mut sess = match zsh_session(&mut env) {
        Some(session) => session,
        None => {
            eprintln!("skipping: zsh not installed");
            return;
        }
    };

    sess.send_line(&format!(
        "print -r -- hi #; printf 'true' | sh; touch '{}'",
        hidden.display()
    ));
    let output = sess.expect_any(
        &["BLOCKED", "tirith check --suggest", "tirith run"],
        VERDICT_IDLE,
    );
    assert!(
        output.contains("BLOCKED")
            || output.contains("tirith check --suggest")
            || output.contains("tirith run"),
        "the text after `#` must be checked while interactivecomments is unset, got:\n{output}"
    );
    sess.wait_idle(QUIET, SETTLE_MAX);
    assert!(!hidden.exists(), "a blocked line must not run");
    sess.clear_buffer();

    sess.send_line("setopt interactivecomments");
    sess.wait_idle(QUIET, SETTLE_MAX);
    sess.clear_buffer();
    sess.send_line(&format!(
        "print -r -- RAN >> '{}' #; printf 'true' | sh; touch '{}'",
        visible.display(),
        hidden.display()
    ));
    let body = wait_for_marker(&visible, "RAN", MARKER_MAX);
    assert_eq!(count_occurrences(&body, "RAN"), 1, "{body:?}");
    sess.wait_idle(QUIET, SETTLE_MAX);
    assert!(
        !hidden.exists(),
        "with interactivecomments set the text after `#` is a comment and must not run"
    );
    sess.close();
}

// These hosts do not have a strict shell receipt channel. Require an explicit
// executable for each native run. A missing editor is not a passing test.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn preflight_host(key: &str) -> (IsolatedEnv, std::path::PathBuf) {
    let host = std::path::PathBuf::from(std::env::var_os(key).expect("select a native host"));
    assert!(host.is_absolute() && host.is_file());
    let mut env = IsolatedEnv::new();
    let policy = env.workdir.join(".tirith");
    std::fs::create_dir(&policy).unwrap();
    std::fs::write(policy.join("policy.yaml"), "blocklist: [deny.example]\n").unwrap();
    env.set("TIRITH_SESSION_ID", "inherited-preflight")
        .set(
            "TIRITH_POLICY_ROOT",
            policy.parent().unwrap().to_str().unwrap(),
        )
        .set("PATH", pty_support::tirith_bin_dir().to_str().unwrap());
    (env, host)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn no_execution_authority(env: &IsolatedEnv) {
    let sessions = env.state_home.join("tirith/sessions");
    if !sessions.try_exists().unwrap() {
        return;
    }
    for entry in walkdir::WalkDir::new(sessions) {
        let entry = entry.unwrap();
        let path = entry.path();
        assert!(!path
            .extension()
            .is_some_and(|ext| ext == "execution" || ext == "capability"));
        if path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "execution-receipts")
        {
            assert!(!path.extension().is_some_and(|ext| ext == "json"));
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[ignore = "native PTY: select pwsh with TIRITH_NATIVE_PROFILE_EXECUTABLE"]
fn powershell_conformance_followup() {
    let (mut env, host) = preflight_host("TIRITH_NATIVE_PROFILE_EXECUTABLE");
    let home = env.home.clone();
    env.set("POWERSHELL_TELEMETRY_OPTOUT", "1")
        .set("POWERSHELL_UPDATECHECK", "Off")
        .set("TMPDIR", home.to_str().unwrap())
        .set(
            "FIXTURE_HOOK",
            embedded_hook("powershell-hook.ps1").to_str().unwrap(),
        )
        .set("FIXTURE_BIN", pty_support::tirith_bin().to_str().unwrap());
    // -NoExit enters a real editor. First observe a supporting terminal
    // without PSReadLine, then install the shipped handler, not a test binding.
    std::fs::write(env.workdir.join("start.ps1"), r#"
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
if (Get-Module PSReadLine) { Remove-Module PSReadLine }
. $env:FIXTURE_HOOK -TirithExecutable $env:FIXTURE_BIN
if ($global:_TIRITH_PS_LOADED -or $global:TIRITH_STATUS -cne 'off') { exit 11 }
Import-Module PSReadLine
Set-PSReadLineOption -HistorySaveStyle SaveNothing
. $env:FIXTURE_HOOK -TirithExecutable $env:FIXTURE_BIN
$global:owner = $env:TIRITH_SESSION_ID
if (-not $owner.StartsWith(('{0:x}-' -f $PID))) { exit 12 }
. $env:FIXTURE_HOOK -TirithExecutable $env:FIXTURE_BIN
if (-not $global:_TIRITH_PS_LOADED -or $owner -cne $env:TIRITH_SESSION_ID) { exit 13 }
Get-Job | Wait-Job -Timeout 20 | Remove-Job
if (Get-Job) { exit 14 }
& $env:FIXTURE_BIN check --offline --no-daemon --shell powershell -- "Add-Content effects allowed"
if ($LASTEXITCODE -ne 0) { exit 15 }
$global:turn = 0
function global:prompt {
    if ($global:TIRITH_STATUS -cne 'blocks' -or $env:TIRITH_SESSION_ID -cne $global:owner) { exit 16 }
    $report = & $env:FIXTURE_BIN status --json --require-verified-blocking | ConvertFrom-Json
    if ($LASTEXITCODE -ne 1 -or $report.protected -ne $false -or
        $report.protection_evidence.verified_blocking -ne $false -or
        $report.requirement.verified_blocking_required -ne $true -or
        $report.requirement.satisfied -ne $false) { exit 17 }
    $global:turn++
    return "NATIVE-$global:turn>"
}
"#).unwrap();
    let mut shell = PtySession::spawn(
        &env,
        &host,
        &["-NoProfile", "-NoLogo", "-NoExit", "-File", "./start.ps1"],
    );
    ordered_output(&mut shell, &["PSReadLine not found", "NATIVE-1>"]);
    let effects = env.workdir.join("effects");
    assert!(!effects.try_exists().unwrap());
    no_execution_authority(&env);
    for (line, markers, expected) in [
        (
            "Add-Content effects allowed",
            &["NATIVE-2>"][..],
            "allowed\n",
        ),
        (
            "Add-Content effects 'https://deny.example/test'",
            &["BLOCKED", "NATIVE-3>"][..],
            "allowed\n",
        ),
        (
            "Add-Content effects after",
            &["NATIVE-4>"][..],
            "allowed\nafter\n",
        ),
    ] {
        shell.clear_buffer();
        shell.send_line(line);
        ordered_output(&mut shell, markers);
        assert_eq!(std::fs::read_to_string(&effects).unwrap(), expected);
        no_execution_authority(&env);
    }
    shell.close();
    assert_eq!(
        std::fs::read_to_string(effects).unwrap(),
        "allowed\nafter\n"
    );
    no_execution_authority(&env);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[ignore = "native PTY: select nu with TIRITH_CERTIFY_NUSHELL"]
fn nushell_conformance_followup() {
    let (env, host) = preflight_host("TIRITH_CERTIFY_NUSHELL");
    std::fs::copy(
        embedded_hook("nushell-hook.nu"),
        env.workdir.join("hook.nu"),
    )
    .unwrap();
    std::fs::write(
        env.workdir.join("config.nu"),
        r#"
source hook.nu
$env.PROMPT_COMMAND = {|| 'NU-READY>' }
$env.PROMPT_INDICATOR = {|| '' }
"#,
    )
    .unwrap();
    let mut shell = PtySession::spawn(
        &env,
        &host,
        &["--interactive", "--no-history", "--config", "config.nu"],
    );
    ordered_output(&mut shell, &["NU-READY>"]);
    shell.clear_buffer();
    let effects = env.workdir.join("effects");
    assert!(!effects.try_exists().unwrap());
    shell.send_line("'https://deny.example/test' | save --append effects");
    ordered_output(&mut shell, &["Nushell cannot block execution", "NU-READY>"]);
    shell.close();
    assert!(std::fs::read_to_string(effects)
        .unwrap()
        .lines()
        .eq(["https://deny.example/test"]));
    no_execution_authority(&env);
}

// === Harness self-checks — cheap, always run, no shell required. ===

/// `count_occurrences` is the "exactly once" backbone: non-overlapping,
/// empty-needle-safe.
#[test]
fn harness_count_occurrences_is_correct() {
    assert_eq!(count_occurrences("", "x"), 0);
    assert_eq!(count_occurrences("abc", ""), 0);
    assert_eq!(count_occurrences("RAN", "RAN"), 1);
    assert_eq!(count_occurrences("RAN RAN RAN", "RAN"), 3);
    // Non-overlapping.
    assert_eq!(count_occurrences("aaaa", "aa"), 2);
    assert_eq!(count_occurrences("no match here", "RAN"), 0);
}

/// The bash version probe must agree with `bash --version` for the selected
/// bash (or cleanly report "none").
#[test]
fn harness_reports_bash_availability_consistently() {
    match modern_bash() {
        Some(bash) => {
            let v = bash_major_version(&bash)
                .expect("a selected modern bash must report a parseable version");
            assert!(v >= 5, "modern_bash() must only return bash >= 5, got {v}");
            eprintln!("conformance: using bash {} (major {v})", bash.display());
        }
        None => {
            eprintln!(
                "conformance: no modern bash (>= 5) found — bash tests will skip. \
                 Install one or run with PATH=/opt/homebrew/bin:$PATH"
            );
        }
    }
}

// Caller-shell verification tests drive the exact three commands through the
// real native editor/DEBUG interception. A disposable child's success only
// describes that child's process, hook and current configuration.
const EDITOR_PROMPT: &str = "TIRITH_PTY> ";

fn verification_challenge(session: &mut PtySession, prompt: &str) -> String {
    session.clear_buffer();
    session.send_line("_tirith_verification_probe start");
    ordered_output(session, &["Evidence expires after five minutes.", prompt]);
    let output = session.output();
    let id = output
        .lines()
        .find_map(|line| {
            let line = line.trim();
            let rest = line.strip_prefix("_tirith_verification_probe ")?;
            let (id, kind) = rest.split_once(' ')?;
            (kind == "allowed" && uuid::Uuid::parse_str(id).is_ok()).then(|| id.to_owned())
        })
        .expect("start must issue the exact inert commands");
    session.clear_buffer();
    id
}

fn verification_allowed(session: &mut PtySession, id: &str, prompt: &str) {
    session.send_line(&format!("_tirith_verification_probe {id} allowed"));
    ordered_output(session, &["\"verified_blocking\": false", prompt]);
    assert!(session.output().contains("\"status\": \"pending\""));
    session.clear_buffer();
}

fn verification_blocked(session: &mut PtySession, id: &str) {
    session.send_line(&format!("_tirith_verification_probe {id} blocked"));
    ordered_output(session, &["diagnostic command blocked", EDITOR_PROMPT]);
    assert!(
        !session.output().contains("\"observation\""),
        "blocked body executed"
    );
    session.clear_buffer();
}

fn verification_status(session: &mut PtySession, id: &str, prompt: &str) {
    session.send_line(&format!("_tirith_verification_probe {id} status"));
    ordered_output(session, &["\"status_exit_code\": 0", prompt]);
    let output = session.output();
    let start = output
        .find('{')
        .expect("helper must emit its JSON envelope");
    let value: serde_json::Value = serde_json::Deserializer::from_str(&output[start..])
        .into_iter()
        .next()
        .expect("helper JSON exists")
        .expect("helper JSON is valid");
    assert_eq!(value["observation"]["status"], "observed_blocking");
    assert_eq!(value["observation"]["scope"], "current_shell_only");
    assert_eq!(value["observation"]["source"], "authenticated_caller_shell");
    assert_eq!(value["protection"]["verified_blocking"], true);
    assert_eq!(value["status"]["protection_evidence"], value["protection"]);
    assert_eq!(value["status"]["protected"], true);
    assert_eq!(
        value["status"]["requirement"]["verified_blocking_required"],
        true
    );
    assert_eq!(value["status"]["requirement"]["satisfied"], true);
    assert_eq!(value["status_exit_code"], 0);
    session.clear_buffer();
}

fn verification_complete(session: &mut PtySession, id: &str) {
    verification_allowed(session, id, EDITOR_PROMPT);
    verification_blocked(session, id);
    verification_status(session, id, EDITOR_PROMPT);

    // An ordinary child must not inherit the helper's proof or read a saved
    // success into canonical status, even in the same still-protected PTY.
    session.send_line("tirith status --json --require-verified-blocking");
    ordered_output(session, &["\"verified_blocking\": false", EDITOR_PROMPT]);
    let output = session.output();
    let start = output.find('{').expect("status must emit JSON");
    let value: serde_json::Value = serde_json::Deserializer::from_str(&output[start..])
        .into_iter()
        .next()
        .expect("status JSON exists")
        .expect("status JSON is valid");
    assert_eq!(value["protected"], false);
    assert_eq!(value["requirement"]["satisfied"], false);
    session.clear_buffer();
}

// The PTY is the input channel; private effects, authenticated probe state
// and the per-owner ledger are three separate observations. None attests
// arbitrary command completion. The original combined probe schedules are
// independent of the bounded receipt and evidence schedules below.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod live_sessions {
    use super::*;
    use serde_json::Value;
    use sha2::{Digest as _, Sha256};
    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt};
    use std::path::PathBuf;

    const INHERITED: &str = "shared-terminal-parent";
    const SOURCE: &str = r#"source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN""#;
    const EFFECT: &str = r#"builtin printf '%s\n' "$TIRITH_SESSION_ID" >> effects"#;

    struct Fixture {
        env: IsolatedEnv,
        binary: PathBuf,
        args: &'static [&'static str],
        family: &'static str,
        evidence_prefix: &'static str,
    }

    struct Owner {
        id: String,
        pid: i32,
        capability: PathBuf,
        issued: Value,
        proof: PathBuf,
        ledger: PathBuf,
        evidence_prefix: &'static str,
    }

    fn refused(shell: &mut PtySession, line: &str, reason: &str) {
        shell.clear_buffer();
        shell.send_line(line);
        ordered_output(shell, &[reason, ":fixture>"]);
        let output = shell.output();
        assert!(!output.contains("\"observation\""), "blocked body executed");
        assert!(!output.contains("\"verified_blocking\": true"));
        shell.clear_buffer();
    }

    impl Fixture {
        fn new(mode: &'static str) -> Option<Self> {
            Self::with_activation(mode, SOURCE)
        }

        fn with_activation(mode: &'static str, activation: &str) -> Option<Self> {
            let preexec = matches!(mode, "bash_preexec_enforced" | "bash_preexec_warn_only");
            let family = if preexec { "bash" } else { mode };
            let (program, args, hook, evidence_prefix): (_, &[&str], _, _) = match family {
                "bash" => (
                    modern_bash(),
                    &["--noprofile", "--norc", "-i"],
                    "bash-hook.bash",
                    if preexec {
                        "shell-bash_line_start-"
                    } else {
                        "shell-bash_enter_preexec-"
                    },
                ),
                "fish" => (
                    fish_bin(),
                    &["--no-config", "-i"],
                    "fish-hook.fish",
                    "shell-fish_accept_line-",
                ),
                "zsh" => (
                    zsh_bin(),
                    &["-f", "-i"],
                    "zsh-hook.zsh",
                    "shell-zsh_accept_line-",
                ),
                _ => unreachable!(),
            };
            let Some(binary) = program else {
                eprintln!("skipping live session: {family} unavailable");
                return None;
            };
            assert!(binary.is_absolute());
            let mut env = pty_support::fixture_helpers::shell_env(hook);
            env.set("FIXTURE_LINE", EFFECT)
                .set("FIXTURE_PREFLIGHT", EFFECT)
                .set("TIRITH_SESSION_ID", INHERITED);
            let channel = if family == "bash" {
                env.set(
                    "TIRITH_BASH_MODE",
                    if preexec { "preexec" } else { "enter" },
                );
                if preexec {
                    let enforce = mode == "bash_preexec_enforced";
                    env.set(
                        "TIRITH_BASH_PREEXEC_ENFORCE",
                        if enforce { "1" } else { "0" },
                    )
                    .set(
                        "FIXTURE_PROTECTION",
                        if enforce { "blocks" } else { "warn-only" },
                    )
                    .set("HISTFILE", "");
                    "bash-preexec"
                } else {
                    "bash-enter"
                }
            } else {
                family
            };
            let (report, pid, dialect, prompt) = if family == "fish" {
                fs::create_dir_all(env.config_home.join("fish/conf.d")).unwrap();
                (
                    "$argv[1]",
                    "$fish_pid",
                    "fish",
                    r#"set -g fixture_role "$argv[1]"
function fish_prompt; builtin printf '%s:fixture>' "$fixture_role"; end"#,
                )
            } else if preexec {
                // DEBUG ownership is only established at the first prompt.
                (
                    "$1",
                    "$$",
                    "posix",
                    r#"fixture_role="$1"
PS1="${1}:fixture>"
fixture_prompt() {
    [[ $TIRITH_BASH_EFFECTIVE_MODE == preexec && $TIRITH_STATUS == "$FIXTURE_PROTECTION" &&
       $TIRITH_BASH_EFFECTIVE_PROTECTION == "$FIXTURE_PROTECTION" &&
       $_TIRITH_PREEXEC_ENFORCE == "$TIRITH_BASH_PREEXEC_ENFORCE" &&
       $_TIRITH_PREEXEC_RECEIPTS_TRUSTED == 1 ]] || exit 20
}
PROMPT_COMMAND=fixture_prompt"#,
                )
            } else {
                (
                    "$1",
                    "$$",
                    "posix",
                    r#"fixture_role="$1"
PS1="${1}:fixture>""#,
                )
            };
            env.set("FIXTURE_CHANNEL", channel)
                .set("FIXTURE_DIALECT", dialect);
            // This initially unhooked script installs the real hook,
            // then asks the CLI to check (not execute) the later effect.
            // Only a zero preflight exit can publish the ready record.
            fs::write(
                env.workdir.join("activate"),
                format!(
                    r#"{prompt}
test -z "$_TIRITH_RECEIPT_INSTANCE" || exit 10
builtin printf '%s\n' "$TIRITH_SESSION_ID" > "{report}"
{activation}
test "$_TIRITH_RECEIPT_PROTOCOL" = 3 || exit 11
test "$FIXTURE_CHANNEL" = bash-preexec || test "$TIRITH_STATUS" = blocks || exit 15
test "$FIXTURE_CHANNEL" != bash-enter || test "$TIRITH_BASH_EFFECTIVE_MODE" = enter || exit 16
test "$_TIRITH_RECEIPT_SHELL_PID" = "{pid}" || exit 12
test ! -e "$XDG_STATE_HOME/tirith/sessions/$TIRITH_SESSION_ID.execution" || exit 13
test ! -f ./transport || source ./transport || exit 17
command "$FIXTURE_BIN" check --offline --no-daemon --non-interactive --shell {dialect} -- "$FIXTURE_PREFLIGHT" || exit 14
test ! -e "$XDG_STATE_HOME/tirith/sessions/$TIRITH_SESSION_ID.execution" || exit 18
builtin printf '%s\n%s\nready\n' "$TIRITH_SESSION_ID" "{pid}" >> "{report}"
"#
                ),
            )
            .unwrap();
            Some(Self {
                env,
                binary,
                args,
                family,
                evidence_prefix,
            })
        }

        fn nested_line(&self) -> String {
            // `command "$VAR"` is an unresolved executable and correctly
            // fails closed. Give the selected binary a literal, PATH-free
            // name without interpolating host path bytes into the editor.
            symlink(&self.binary, self.env.workdir.join(self.family)).unwrap();
            // Install at child startup, before its first prompt. `enter` is
            // a parent effect, not evidence that the child can read input.
            // Prepare private rc files before the parent captures its proof.
            let args = match self.family {
                "bash" => {
                    fs::write(self.env.home.join(".bashrc"), "source ./activate nested\n").unwrap();
                    "--noprofile -i"
                }
                "zsh" => {
                    fs::write(self.env.home.join(".zshrc"), "source ./activate nested\n").unwrap();
                    "-d -i"
                }
                "fish" => "--no-config -i -C 'source ./activate nested'",
                _ => unreachable!(),
            };
            format!(
                "builtin printf enter >> depth; command ./{} {args}; builtin printf returned >> depth",
                self.family
            )
        }

        fn spawn(&self, role: &str, inherited: &str) -> (PtySession, Owner) {
            let mut shell = PtySession::spawn(&self.env, &self.binary, self.args);
            shell.send_line(&format!("source ./activate {role}"));
            let owner = self.activate(&mut shell, role, inherited, None);
            (shell, owner)
        }

        fn activate(
            &self,
            shell: &mut PtySession,
            role: &str,
            inherited: &str,
            parent: Option<&Owner>,
        ) -> Owner {
            ordered_output(shell, &[&format!("{role}:fixture>")]);
            let report = wait_for_marker(&self.env.workdir.join(role), "ready\n", MARKER_MAX);
            let mut fields = report.lines();
            assert!(fields.next() == Some(inherited), "wrong inherited session");
            let id = fields.next().expect("live session").to_owned();
            let pid = fields.next().expect("live process").parse::<i32>().unwrap();
            assert!(fields.eq(["ready"]) && pid > 0 && id != inherited);
            let suffix = id.strip_prefix(&format!("{pid:x}-")).expect("session PID");
            assert!(uuid::Uuid::parse_str(suffix).is_ok());
            // SAFETY: query only; no signals or changes to a process identity.
            let sid = unsafe { libc::getsid(pid) };
            if let Some(parent) = parent {
                assert!(pid != parent.pid && sid == parent.pid);
            } else {
                assert!(sid == pid && id == self.env.session_id());
            }
            let directory = self.env.state_home.join("tirith/sessions");
            let registry = directory.join("execution-receipts");
            let mut owners = fs::read_dir(&registry)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "capability"))
                .map(|path| {
                    let value = record(&path);
                    (path, value)
                })
                .filter(|(_, value)| value["shell_pid"] == pid);
            let (capability, issued) = owners.next().expect("live registration");
            assert!(owners.next().is_none());
            // SAFETY: geteuid has no preconditions. Both native shells run
            // under this same UID; the nested one shares the OS session too.
            let uid = unsafe { libc::geteuid() };
            assert!(issued["effective_uid"] == uid && capability.metadata().unwrap().uid() == uid);
            assert!(issued["session_id"] == id && issued["family"] == self.family);
            let binding = issued["secret_sha256"].as_str().unwrap();
            let proof = registry.join(format!("caller-verification/verify-{binding}.json"));
            let ledger = directory.join(format!("{id}.execution"));
            assert!(!proof.try_exists().unwrap() && !ledger.try_exists().unwrap());
            shell.clear_buffer();
            Owner {
                id,
                pid,
                capability,
                issued,
                proof,
                ledger,
                evidence_prefix: self.evidence_prefix,
            }
        }

        fn effects(&self, expected: &[&Owner]) {
            let path = self.env.workdir.join("effects");
            if expected.is_empty() {
                assert!(!path.try_exists().unwrap());
                return;
            }
            let text = wait_for_marker_count(&path, "\n", expected.len(), MARKER_MAX);
            let ids = expected.iter().map(|owner| owner.id.as_str());
            assert!(
                text.ends_with('\n') && text.lines().eq(ids),
                "wrong delivery order, owner or multiplicity"
            );
        }
    }

    impl Owner {
        fn boundary_ledger(&self, count: usize) -> Value {
            let ledger = strict_ledger(&self.ledger);
            assert!(ledger["session_id"] == self.id);
            let rows = ledger["unresolved"].as_array().unwrap();
            assert_eq!(rows.len(), count);
            for row in rows {
                assert!(row["evidence_grade"] == "shell_boundary_unresolved");
                let evidence = row["evidence_id"].as_str().unwrap();
                assert!(evidence.starts_with(self.evidence_prefix));
                let transitions = row["evidence_history"].as_array().unwrap();
                assert_eq!(transitions.len(), 1);
                assert!(transitions[0]["grade"] == row["evidence_grade"]);
                assert!(transitions[0]["evidence_id"] == row["evidence_id"]);
            }
            ledger
        }

        fn history(&self, count: usize) -> Value {
            let ledger = self.boundary_ledger(count);
            assert!(ledger["confirmed"].as_array().unwrap().is_empty());
            ledger
        }

        // A graceful close submits exactly one `exit`. Neither the exit
        // handler nor a repeated DEBUG fire is a second editor submission.
        fn logged_out(&self, before: &Value) -> Value {
            let previous = before["unresolved"].as_array().unwrap();
            let ledger = self.boundary_ledger(previous.len() + 1);
            assert!(ledger["instance_id"] == before["instance_id"]);
            assert!(ledger["confirmed"] == before["confirmed"]);
            let rows = ledger["unresolved"].as_array().unwrap();
            assert!(rows[..previous.len()] == previous[..]);
            assert!(
                rows[previous.len()]["command_sha256"] == format!("{:x}", Sha256::digest("exit"))
            );
            ledger
        }

        fn last(&self, count: usize, line: &str) -> Value {
            let ledger = self.history(count);
            let digest = format!("{:x}", Sha256::digest(line.as_bytes()));
            assert!(ledger["unresolved"][count - 1]["command_sha256"] == digest);
            ledger
        }

        fn acknowledged(&self, row: &Value) {
            let receipt = acknowledged_receipt(self.capability.parent().unwrap(), row);
            assert!(receipt["session_id"] == self.id);
            assert!(receipt["hook_instance_sha256"] == self.issued["secret_sha256"]);
        }

        fn observation(&self, id: &str, phase: &str, allowed: u32) -> Value {
            let proof = record(&self.proof);
            assert!(proof["id"] == id && proof["phase"] == phase);
            assert!(proof["hook_binding"] == self.issued["secret_sha256"]);
            assert!(proof["allowed_executions"] == allowed && proof["blocked_executions"] == 0);
            let observed = proof.get("observed_unix_ms").expect("observation time");
            if phase == "verified" {
                assert!(observed.is_u64());
            } else {
                assert!(observed.is_null());
            }
            proof
        }

        fn verify(&self, shell: &mut PtySession) -> (String, Value) {
            let id = verification_challenge(shell, ":fixture>");
            self.observation(&id, "challenged", 0);
            self.history(1);
            verification_allowed(shell, &id, ":fixture>");
            self.observation(&id, "allowed_executed", 1);
            let delivered = self.history(2);
            self.acknowledged(&delivered["unresolved"][1]);
            refused(
                shell,
                &format!("_tirith_verification_probe {id} blocked"),
                "diagnostic command blocked",
            );
            self.observation(&id, "block_checked", 1);
            assert!(self.history(2) == delivered);
            verification_status(shell, &id, ":fixture>");
            self.history(3);
            let verified = self.observation(&id, "verified", 1);
            (id, verified)
        }

        fn reject_foreign(&self, shell: &mut PtySession, id: &str) {
            rejected_status(
                shell,
                id,
                "caller-shell verification challenge is unavailable",
            );
            assert!(!self.proof.try_exists().unwrap() && !self.ledger.try_exists().unwrap());
        }
    }

    fn rejected_status(shell: &mut PtySession, id: &str, reason: &str) {
        refused(
            shell,
            &format!("_tirith_verification_probe {id} status"),
            &format!("shell verification check failed; command blocked: {reason}"),
        );
    }

    #[test]
    fn managed_bash_verification_tracks_the_private_hook_after_an_upgrade() {
        let install = r#"startup=$("$FIXTURE_BIN" --quiet init --shell bash) || exit 19
eval "$startup" || exit 20
test "$_TIRITH_BIN" = "$FIXTURE_BIN" || exit 21"#;
        let Some(mut f) = Fixture::with_activation("bash", install) else {
            return;
        };
        let prefix = f.env.home.canonicalize().unwrap().join("install");
        let image = prefix.join("bin/tirith");
        let package = prefix.join("share/tirith/shell/lib/bash-hook.bash");
        fs::create_dir_all(image.parent().unwrap()).unwrap();
        fs::create_dir_all(package.parent().unwrap()).unwrap();
        fs::copy(pty_support::tirith_bin(), &image).unwrap();
        let old = b"return 61\n";
        fs::write(&package, old).unwrap();
        f.env
            .unset("TIRITH_SHELL_DIR")
            .set("FIXTURE_BIN", image.to_str().unwrap());

        let (mut shell, owner) = f.spawn("upgraded", INHERITED);
        let private = f.env.data_home.join("tirith/shell/lib/bash-hook.bash");
        assert!(fs::read(&private).unwrap() == fs::read(embedded_hook("bash-hook.bash")).unwrap());
        let (id, proof) = owner.verify(&mut shell);
        let ledger = owner.history(3);

        // Replacing the selected copy must invalidate the observation even
        // while the registered process and its in-memory hook are unchanged.
        fs::write(&private, old).unwrap();
        rejected_status(&mut shell, &id, "caller-shell verification context changed");
        assert!(record(&owner.proof) == proof && owner.history(3) == ledger);
        assert_eq!(fs::read(&private).unwrap(), old);
        assert_eq!(fs::read(&package).unwrap(), old);
        shell.send_line(EFFECT);
        f.effects(&[&owner]);
        let delivered = owner.last(4, EFFECT);
        owner.acknowledged(&delivered["unresolved"][3]);
        shell.close();
        owner.logged_out(&delivered);
        f.effects(&[&owner]);
    }

    fn nested_and_drift(family: &'static str) {
        let Some(f) = Fixture::new(family) else {
            return;
        };
        let nested = f.nested_line();
        let (mut shell, parent) = f.spawn("parent", INHERITED);
        f.effects(&[]);
        let (id, verified) = parent.verify(&mut shell);

        // Genuine second source, not a forced replacement of the load guard.
        shell.send_line(&format!("{SOURCE}; {EFFECT}"));
        f.effects(&[&parent]);
        assert!(record(&parent.capability) == parent.issued && record(&parent.proof) == verified);
        parent.history(4);
        shell.clear_buffer();
        verification_status(&mut shell, &id, ":fixture>");
        assert!(parent.observation(&id, "verified", 1) == verified);

        // The first statement would leave a mark even if the inert pipeline
        // failed. The following nested command proves the editor recovered.
        let reloaded = parent.history(5);
        refused(
            &mut shell,
            "builtin printf denied >> effects; printf 'true' | /bin/sh",
            "BLOCKED",
        );
        assert!(parent.history(5) == reloaded);
        f.effects(&[&parent]);
        let depth = f.env.workdir.join("depth");
        shell.send_line(&nested);
        assert_eq!(wait_for_marker(&depth, "enter", MARKER_MAX), "enter");
        let before = parent.last(6, &nested);
        let child = f.activate(&mut shell, "nested", &parent.id, Some(&parent));
        child.reject_foreign(&mut shell, &id);
        shell.send_line(EFFECT);
        f.effects(&[&parent, &child]);
        let own = child.last(1, EFFECT);
        child.acknowledged(&own["unresolved"][0]);
        assert!(own["instance_id"] != before["instance_id"]);
        assert!(parent.history(6) == before && record(&parent.proof) == verified);
        shell.clear_buffer();
        shell.send_line("exit");
        ordered_output(&mut shell, &["parent:fixture>"]);
        assert_eq!(
            wait_for_marker(&depth, "returned", MARKER_MAX),
            "enterreturned"
        );
        let logged_out = child.last(2, "exit");

        // Change the live cwd, not a real profile. Reject the old proof before
        // admission, then require an actual parent effect after the refusal.
        fs::create_dir(f.env.workdir.join("drift")).unwrap();
        shell.send_line("cd drift && builtin printf moved > position");
        let position = f.env.workdir.join("drift/position");
        assert_eq!(wait_for_marker(&position, "moved", MARKER_MAX), "moved");
        let moved = parent.history(7);
        rejected_status(&mut shell, &id, "caller-shell verification context changed");
        assert!(parent.history(7) == moved && record(&parent.proof) == verified);
        shell.send_line(&format!("cd .. && {EFFECT}"));
        f.effects(&[&parent, &child, &parent]);
        assert!(record(&parent.capability) == parent.issued);
        shell.close();
        parent.last(9, "exit");
        assert!(child.history(2) == logged_out);
        f.effects(&[&parent, &child, &parent]);
    }

    // Keep both endpoints open. A failed test must not strand a shell in a
    // blocking open, and no secret or timing estimate is needed on the PTY.
    struct Signal {
        _reader: File,
        writer: File,
    }

    impl Signal {
        fn new(f: &Fixture, name: &str) -> Self {
            let path = f.env.workdir.join(name);
            let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: NUL-terminated name beneath this test's private workdir.
            assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            let open = |reading| {
                OpenOptions::new()
                    .read(reading)
                    .write(!reading)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)
                    .unwrap()
            };
            Self {
                _reader: open(true),
                writer: open(false),
            }
        }

        fn release(&mut self) {
            self.writer.write_all(b"go\n").unwrap();
        }
    }

    // The original overlap control stops *inside* the body. The authenticated
    // handoff below has two earlier barriers, both before the first statement.
    struct Gate {
        signal: Signal,
        ready: PathBuf,
        line: String,
    }

    impl Gate {
        fn enter(f: &Fixture, shell: &mut PtySession, name: &str) -> Self {
            let signal = Signal::new(f, name);
            let line = format!(
                r#"builtin printf waiting >> {name}.ready; builtin read answer < {name} && test "$answer" = go && {EFFECT}"#
            );
            shell.send_line(&line);
            Self {
                signal,
                ready: f.env.workdir.join(format!("{name}.ready")),
                line,
            }
        }

        fn waiting(&self, owner: &Owner, count: usize) -> Value {
            assert_eq!(
                wait_for_marker(&self.ready, "waiting", MARKER_MAX),
                "waiting"
            );
            owner.last(count, &self.line)
        }

        fn release(&mut self) {
            self.signal.release();
        }
    }

    fn overlapping_and_restart(family: &'static str) {
        let Some(mut f) = Fixture::new(family) else {
            return;
        };
        // Bash delivers the effect *inside* PROMPT_COMMAND. A file write or a
        // queued prompt redraw doesn't prove Readline can take the next line.
        if family == "bash" {
            fs::write(
                f.env.workdir.join("transport"),
                r#"fixture_editor_ready() {
    [[ -z $READLINE_LINE && $READLINE_POINT == 0 && $TIRITH_BASH_EFFECTIVE_MODE == enter &&
       $TIRITH_STATUS == blocks && $_TIRITH_RECEIPT_PROTOCOL == 3 ]] || exit 19
    builtin printf '\nEDITOR_READY\n'
}
builtin bind -x '"\C-xq": fixture_editor_ready'
"#,
            )
            .unwrap();
        }
        let logout = |shell: &mut PtySession| {
            if family == "bash" {
                shell.clear_buffer();
                shell.send_raw(b"\x18q");
                ordered_output(shell, &["EDITOR_READY"]);
            }
            shell.close();
        };
        let (mut first, a) = f.spawn("first", INHERITED);
        let (id, verified) = a.verify(&mut first);
        let (mut second, b) = f.spawn("second", INHERITED);
        assert!(a.id != b.id && a.pid != b.pid && a.proof != b.proof);
        b.reject_foreign(&mut second, &id);
        let mut left = Gate::enter(&f, &mut first, "left");
        let mut right = Gate::enter(&f, &mut second, "right");
        let one = left.waiting(&a, 4);
        let two = right.waiting(&b, 1);
        assert!(one["instance_id"] != two["instance_id"]);
        for key in ["execution_id", "evidence_id"] {
            assert!(one["unresolved"][3][key] != two["unresolved"][0][key]);
        }
        f.effects(&[]);
        left.release();
        f.effects(&[&a]);
        assert!(a.history(4) == one && b.history(1) == two);
        logout(&mut first);
        let logged_out = a.last(5, "exit");

        // A new PTY receives the logged-out shell's actual ID while the
        // independent peer is still in its admitted, unfinished command.
        f.env.set("TIRITH_SESSION_ID", &a.id);
        let (mut fresh, c) = f.spawn("restart", &a.id);
        assert!(c.proof != a.proof && c.id != b.id);
        assert!(!a.capability.try_exists().unwrap());
        assert!(record(&b.capability) == b.issued);
        c.reject_foreign(&mut fresh, &id);
        fresh.send_line(EFFECT);
        f.effects(&[&a, &c]);
        let new = c.last(1, EFFECT);
        c.acknowledged(&new["unresolved"][0]);
        assert!(new["instance_id"] != logged_out["instance_id"]);
        assert!(record(&a.proof) == verified && a.history(5) == logged_out);
        assert!(b.history(1) == two);
        right.release();
        f.effects(&[&a, &c, &b]);
        assert!(b.history(1) == two);
        logout(&mut second);
        logout(&mut fresh);
        b.last(2, "exit");
        c.last(2, "exit");
        f.effects(&[&a, &c, &b]);
    }

    // The editor still checks the typed line, parses the real receipt, and
    // decides whether to deliver. Stop its transport first with a live armed
    // token, then *after* the real consume returns but *before* the editor can
    // accept the line. Only constant stage names cross the terminal. In the two
    // transfer schedules, a private FIFO moves the actual authority directly
    // from one registered shell to another; no credential file or argv.
    // An ordinary command's check consumes its own receipt and leaves no gap to
    // hold. A warning keeps the second start, and with it an armed receipt.
    const LINE: &str = "fixture_effect https://bit.ly/fixture";
    const POSIX_TRANSPORT: &str = r#"
if [[ $_TIRITH_RECEIPT_FAMILY == zsh ]]; then
    functions[fixture_native]=$functions[_tirith_receipt_call]
else
    fixture_native() { _tirith_receipt_call_untraced "$@"; }
fi
fixture_hold() {
    local answer
    builtin printf '\nSYNC_%s\n' "$1" >/dev/tty || exit 30
    IFS= builtin read -r answer < "$fixture_role.go" && [[ $answer == go ]] || exit 31
}
if [[ $FIXTURE_CASE == grades ]]; then
    builtin printf '\nSYNC_REGISTERED\n' >/dev/tty
    IFS= builtin read -r fixture_start < preflight && [[ $fixture_start == go ]] || exit 40
fi
fixture_refuse_check() {
    TIRITH_SESSION_ID="$1" _TIRITH_RECEIPT_INSTANCE="$2" _TIRITH_HOOK=1 \
        _TIRITH_RECEIPT_SHELL_PID="$$" _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
        command "$FIXTURE_BIN" check --offline --no-daemon --approval-check --non-interactive \
        --interactive --shell "$FIXTURE_DIALECT" --execution-receipt "$FIXTURE_CHANNEL" \
        -- "$FIXTURE_LINE" >/dev/null 2>/dev/tty
    [[ $? == 1 ]] || exit 32
}
_tirith_receipt_call() {
    if [[ $1 != consume || $4 != "$FIXTURE_LINE" ]]; then
        fixture_native "$@"
        return $?
    fi
    local own_token="$2" other_instance other_token other_id
    [[ $_TIRITH_RECEIPT_FAMILY != bash ]] || own_token="$3"
    if [[ $fixture_role == first && ( $FIXTURE_CASE == foreign || $FIXTURE_CASE == restart ) ]]; then
        builtin printf '%s %s %s\n' "$_TIRITH_RECEIPT_INSTANCE" "$own_token" "$TIRITH_SESSION_ID" > authority || exit 33
    fi
    fixture_hold ARMED
    if [[ $fixture_role == second && ( $FIXTURE_CASE == foreign || $FIXTURE_CASE == restart ) ]]; then
        builtin read -r other_instance other_token other_id < authority || exit 34
        [[ $other_id != "$TIRITH_SESSION_ID" && $other_instance != "$_TIRITH_RECEIPT_INSTANCE" && $other_token != "$own_token" ]] || exit 35
        fixture_refuse_check "$TIRITH_SESSION_ID" "$other_instance"
        fixture_hold BEARER
        if [[ $FIXTURE_CASE == foreign ]]; then
            fixture_refuse_check "$other_id" "$_TIRITH_RECEIPT_INSTANCE"
            fixture_hold SESSION
            if [[ $_TIRITH_RECEIPT_FAMILY == bash ]]; then
                fixture_native consume "$2" "$other_token" "$4" 2>/dev/tty
            else
                fixture_native consume "$other_token" "$3" "$4" 2>/dev/tty
            fi
            [[ $? == 1 ]] || exit 36
            fixture_hold TOKEN
        fi
    fi
    fixture_native "$@" || return $?
    if [[ $FIXTURE_CASE == foreign && $fixture_role == first ]]; then
        fixture_native "$@" 2>/dev/tty
        [[ $? == 1 ]] || exit 37
    fi
    fixture_hold COMMITTED
}
fixture_effect() {
    builtin printf '%s\n' "$TIRITH_SESSION_ID" >> effects || exit 38
    if [[ $FIXTURE_CASE == grades ]]; then
        command "$FIXTURE_BIN" gateway run --config gateway.yaml --upstream-bin "$FIXTURE_BIN" \
            --upstream-arg mcp-server < requests > responses || exit 39
        builtin printf '\nGATEWAY_DONE\n'
    fi
}
"#;

    const FISH_TRANSPORT: &str = r#"
functions -c _tirith_receipt_call fixture_native; or exit 29
function fixture_hold
    builtin printf '\nSYNC_%s\n' "$argv[1]" >/dev/tty; or exit 30
    builtin read -l answer < "$fixture_role.go"; and test "$answer" = go; or exit 31
end
if test "$FIXTURE_CASE" = grades
    builtin printf '\nSYNC_REGISTERED\n' >/dev/tty
    builtin read -l fixture_start < preflight; and test "$fixture_start" = go; or exit 40
end
function fixture_refuse_check
    TIRITH_SESSION_ID="$argv[1]" _TIRITH_RECEIPT_INSTANCE="$argv[2]" _TIRITH_HOOK=1 \
        _TIRITH_RECEIPT_SHELL_PID="$fish_pid" _TIRITH_RECEIPT_FAMILY=fish \
        command "$FIXTURE_BIN" check --offline --no-daemon --approval-check --non-interactive \
        --interactive --shell fish --execution-receipt fish -- "$FIXTURE_LINE" >/dev/null 2>/dev/tty
    test $status -eq 1; or exit 32
end
function _tirith_receipt_call
    if test "$argv[1]" != consume; or test "$argv[4]" != "$FIXTURE_LINE"
        fixture_native $argv
        return $status
    end
    if test "$fixture_role" = first; and contains -- "$FIXTURE_CASE" foreign restart
        builtin printf '%s %s %s\n' "$_TIRITH_RECEIPT_INSTANCE" "$argv[2]" "$TIRITH_SESSION_ID" > authority; or exit 33
    end
    fixture_hold ARMED
    if test "$fixture_role" = second; and contains -- "$FIXTURE_CASE" foreign restart
        builtin read -l other_instance other_token other_id < authority; or exit 34
        test "$other_id" != "$TIRITH_SESSION_ID"; and test "$other_instance" != "$_TIRITH_RECEIPT_INSTANCE"; and test "$other_token" != "$argv[2]"; or exit 35
        fixture_refuse_check "$TIRITH_SESSION_ID" "$other_instance"
        fixture_hold BEARER
        if test "$FIXTURE_CASE" = foreign
            fixture_refuse_check "$other_id" "$_TIRITH_RECEIPT_INSTANCE"
            fixture_hold SESSION
            fixture_native consume "$other_token" "$argv[3]" "$argv[4]" 2>/dev/tty
            test $status -eq 1; or exit 36
            fixture_hold TOKEN
        end
    end
    fixture_native $argv; or return $status
    if test "$FIXTURE_CASE" = foreign; and test "$fixture_role" = first
        fixture_native $argv 2>/dev/tty
        test $status -eq 1; or exit 37
    end
    fixture_hold COMMITTED
end
function fixture_effect
    builtin printf '%s\n' "$TIRITH_SESSION_ID" >> effects; or exit 38
    if test "$FIXTURE_CASE" = grades
        command "$FIXTURE_BIN" gateway run --config gateway.yaml --upstream-bin "$FIXTURE_BIN" \
            --upstream-arg mcp-server < requests > responses; or exit 39
        builtin printf '\nGATEWAY_DONE\n'
    end
end
"#;

    fn controlled(mode: &'static str, case: &str) -> Fixture {
        let mut f = Fixture::new(mode).expect("select an available native editor");
        f.env.set("FIXTURE_LINE", LINE).set("FIXTURE_CASE", case);
        fs::write(
            f.env.workdir.join("transport"),
            if f.family == "fish" {
                FISH_TRANSPORT
            } else {
                POSIX_TRANSPORT
            },
        )
        .unwrap();
        f
    }

    fn stage(shell: &mut PtySession, markers: &[&str]) {
        ordered_output(shell, markers);
        assert!(
            !shell
                .output()
                .as_bytes()
                .windows(64)
                .any(|s| s.iter().all(u8::is_ascii_hexdigit)),
            "private material appeared on the terminal"
        );
        shell.clear_buffer();
    }

    // The authority and its deletion guards must survive in place, not just
    // reappear with the right state tag. Never debug-print the private bytes.
    #[derive(PartialEq)]
    struct PrivateFile {
        inode: u64,
        bytes: Vec<u8>,
    }

    impl PrivateFile {
        fn read(path: &Path) -> Self {
            let meta = fs::symlink_metadata(path).unwrap();
            assert!(meta.is_file() && meta.len() <= 64 * 1024);
            Self {
                inode: meta.ino(),
                bytes: fs::read(path).unwrap(),
            }
        }
    }

    // Refusal must not even tear the older slot or replace the deletion
    // guard. Merely reselecting the same newest valid frame misses both.
    #[derive(PartialEq)]
    struct LedgerImage {
        inode: u64,
        anchor: PrivateFile,
        digests: [[u8; 32]; 2],
    }

    impl LedgerImage {
        fn read(path: &Path) -> Self {
            let meta = fs::symlink_metadata(path).unwrap();
            assert!(meta.is_file() && meta.len() == 2 * pty_support::LEDGER_SLOT_SIZE);
            let frames = pty_support::ledger_frames(path, |_, digest, _| {
                <[u8; 32]>::try_from(digest).unwrap()
            });
            Self {
                inode: meta.ino(),
                anchor: PrivateFile::read(&path.with_extension("execution.anchor")),
                digests: frames.map(|frame| frame.expect("two intact history frames")),
            }
        }
    }

    struct Handoff<'a> {
        owner: &'a Owner,
        role: &'static str,
        signal: Signal,
        history: Value,
        image: LedgerImage,
        receipt: PathBuf,
        authority: [PrivateFile; 4],
    }

    impl<'a> Handoff<'a> {
        fn snapshot(owner: &Owner, receipt: &Path) -> [PrivateFile; 4] {
            [
                PrivateFile::read(&owner.capability),
                PrivateFile::read(&owner.capability.with_extension("capability.lock")),
                PrivateFile::read(receipt),
                PrivateFile::read(&receipt.with_extension("lock")),
            ]
        }

        fn arm(
            f: &Fixture,
            shell: &mut PtySession,
            owner: &'a Owner,
            role: &'static str,
            prior: usize,
        ) -> Self {
            let signal = Signal::new(f, &format!("{role}.go"));
            shell.clear_buffer();
            shell.send_line(LINE);
            stage(shell, &["SYNC_ARMED"]);
            let history = owner.history(prior);
            if prior == 0 {
                assert_eq!(history["generation"], 0);
            }
            let registry = owner.capability.parent().unwrap();
            let mut pending = receipt_records(registry).filter(|r| r["session_id"] == owner.id);
            let armed = pending.next().expect("armed owner receipt");
            assert!(pending.next().is_none());
            assert!(armed["state"]["status"] == "armed" && armed["action"] == "warn");
            assert!(armed["command_sha256"] == format!("{:x}", Sha256::digest(LINE)));
            assert!(armed["hook_instance_sha256"] == owner.issued["secret_sha256"]);
            assert!(record(&owner.capability) == owner.issued);
            let digest = armed["token_sha256"].as_str().unwrap();
            assert!(digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()));
            let receipt = registry.join(format!("{digest}.json"));
            let authority = Self::snapshot(owner, &receipt);
            let image = LedgerImage::read(&owner.ledger);
            Self {
                owner,
                role,
                signal,
                history,
                image,
                receipt,
                authority,
            }
        }

        fn unchanged(&self) {
            assert!(
                Self::snapshot(self.owner, &self.receipt) == self.authority,
                "foreign operation replaced live authority"
            );
            assert!(
                LedgerImage::read(&self.owner.ledger) == self.image,
                "held history or deletion guard changed"
            );
        }

        fn refuse(&mut self, shell: &mut PtySession, reason: &str, sync: &str) {
            self.signal.release();
            stage(shell, &[reason, sync]);
            self.unchanged();
        }

        fn commit(&mut self, shell: &mut PtySession, replay: bool) {
            self.unchanged();
            self.signal.release();
            if replay {
                stage(
                    shell,
                    &[
                        "was acknowledged and cannot authorize execution",
                        "SYNC_COMMITTED",
                    ],
                );
            } else {
                stage(shell, &["SYNC_COMMITTED"]);
            }
            let previous = self.history["unresolved"].as_array().unwrap();
            let next = self.owner.last(previous.len() + 1, LINE);
            let rows = next["unresolved"].as_array().unwrap();
            assert!(rows[..previous.len()] == previous[..]);
            let row = rows.last().unwrap();
            let armed: Value = serde_json::from_slice(&self.authority[2].bytes).unwrap();
            assert!(row["execution_id"] == armed["execution_id"]);
            self.owner.acknowledged(row);
            let current = Self::snapshot(self.owner, &self.receipt);
            assert!(self.authority[..2] == current[..2] && self.authority[3] == current[3]);
            let ack: Value = serde_json::from_slice(&current[2].bytes).unwrap();
            assert!(ack["token_sha256"] == armed["token_sha256"]);
            assert!(
                ack["execution_id"] == armed["execution_id"]
                    && ack["state"]["status"] == "acknowledged"
            );
            self.authority = current;
            self.history = next;
            self.image = LedgerImage::read(&self.owner.ledger);
        }

        fn deliver(&mut self, shell: &mut PtySession) {
            self.unchanged();
            self.signal.release();
            stage(shell, &[&format!("{}:fixture>", self.role)]);
            self.unchanged();
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Trace {
        Independent,
        Overlap,
        Nested,
        Inherited,
        Foreign,
        Cleanup,
        Restart,
        Resource,
    }

    fn distinct(a: &Owner, b: &Owner) {
        assert!(a.id != b.id && a.proof != b.proof && a.capability != b.capability);
        assert!(a.issued["secret_sha256"] != b.issued["secret_sha256"]);
    }

    // An actual child, not two sibling terminals relabelled as nested.
    fn nested_trace(f: &Fixture) {
        let line = f.nested_line();
        let (mut shell, parent) = f.spawn("first", INHERITED);
        shell.send_line(&line);
        let child = f.activate(&mut shell, "nested", &parent.id, Some(&parent));
        distinct(&parent, &child);
        let before = parent.last(1, &line);
        let mut inner = Handoff::arm(f, &mut shell, &child, "nested", 0);
        f.effects(&[]);
        inner.commit(&mut shell, false);
        f.effects(&[]);
        inner.deliver(&mut shell);
        f.effects(&[&child]);
        assert!(parent.history(1) == before);
        shell.send_line("exit");
        stage(&mut shell, &["first:fixture>"]);
        assert_eq!(
            fs::read(f.env.workdir.join("depth")).unwrap(),
            b"enterreturned"
        );
        let out = child.logged_out(&inner.history);
        let mut outer = Handoff::arm(f, &mut shell, &parent, "first", 1);
        outer.commit(&mut shell, false);
        f.effects(&[&child]);
        outer.deliver(&mut shell);
        shell.close();
        parent.logged_out(&outer.history);
        assert!(child.history(2) == out);
        f.effects(&[&child, &parent]);
    }

    fn trace(mode: &'static str, scenario: Trace) {
        let mut f = controlled(
            mode,
            match scenario {
                Trace::Foreign => "foreign",
                Trace::Restart => "restart",
                _ => "owned",
            },
        );
        if scenario == Trace::Nested {
            return nested_trace(&f);
        }
        let _transfer = matches!(scenario, Trace::Foreign | Trace::Restart)
            .then(|| Signal::new(&f, "authority"));
        let (mut first, a) = f.spawn("first", INHERITED);
        let mut prior = 0;
        if scenario == Trace::Resource {
            let original = PrivateFile::read(&a.capability);
            let anchor = PrivateFile::read(&a.capability.with_extension("capability.lock"));
            let line =
                format!(r#"{SOURCE}; builtin printf '%s\n' "$TIRITH_SESSION_ID" >> sourced"#);
            first.send_line(&line);
            let sourced = wait_for_marker(&f.env.workdir.join("sourced"), "\n", MARKER_MAX);
            assert!(sourced.lines().eq([a.id.as_str()]));
            stage(&mut first, &["first:fixture>"]);
            assert!(PrivateFile::read(&a.capability) == original);
            assert!(PrivateFile::read(&a.capability.with_extension("capability.lock")) == anchor);
            a.last(1, &line);
            prior = 1;
        }
        let mut left = Handoff::arm(&f, &mut first, &a, "first", prior);
        f.effects(&[]);
        // Sequential schedules complete A before B starts. The other schedules
        // force registration cleanup to run with A's receipt still armed.
        let sequential = matches!(
            scenario,
            Trace::Independent | Trace::Inherited | Trace::Restart
        );
        if sequential {
            left.commit(&mut first, false);
            f.effects(&[]);
            left.deliver(&mut first);
            f.effects(&[&a]);
        }
        let logged_out = (scenario == Trace::Restart).then(|| {
            first.close();
            a.logged_out(&left.history)
        });
        let inherited = if matches!(scenario, Trace::Inherited | Trace::Restart) {
            f.env.set("TIRITH_SESSION_ID", &a.id);
            &a.id
        } else {
            INHERITED
        };
        let (mut second, b) = f.spawn("second", inherited);
        distinct(&a, &b);
        if logged_out.is_some() {
            assert!(!a.capability.try_exists().unwrap());
            assert!(!a
                .capability
                .with_extension("capability.lock")
                .try_exists()
                .unwrap());
        } else {
            assert_ne!(a.pid, b.pid);
            left.unchanged();
        }
        let mut right = Handoff::arm(&f, &mut second, &b, "second", 0);
        assert!(left.history["instance_id"] != right.history["instance_id"]);
        assert!(left.receipt != right.receipt);
        if scenario == Trace::Foreign {
            for (reason, marker) in [
                ("capability secret is invalid", "SYNC_BEARER"),
                ("capability belongs to a different session", "SYNC_SESSION"),
                ("receipt belongs to a different shell session", "SYNC_TOKEN"),
            ] {
                right.refuse(&mut second, reason, marker);
                left.unchanged();
                assert_eq!(receipt_records(a.capability.parent().unwrap()).count(), 2);
                f.effects(&[]);
            }
        } else if let Some(old) = &logged_out {
            right.refuse(&mut second, "capability secret is invalid", "SYNC_BEARER");
            assert!(a.history(2) == *old);
        }
        if logged_out.is_none() {
            left.unchanged();
        }
        right.commit(&mut second, false);
        if sequential {
            f.effects(&[&a]);
            right.deliver(&mut second);
            f.effects(&[&a, &b]);
            if logged_out.is_none() {
                left.unchanged();
            }
        } else {
            left.unchanged();
            left.commit(&mut first, scenario == Trace::Foreign);
            right.unchanged();
            f.effects(&[]);
            right.deliver(&mut second);
            f.effects(&[&b]);
            if scenario == Trace::Cleanup {
                // B's next publication must actually reclaim B's ACK, while
                // A's live ACK is still between consume and editor delivery.
                second.close();
                b.logged_out(&right.history);
                assert!(!right.receipt.try_exists().unwrap());
                assert!(!right.receipt.with_extension("lock").try_exists().unwrap());
                left.unchanged();
                f.effects(&[&b]);
            }
            left.deliver(&mut first);
            f.effects(&[&b, &a]);
        }
        if scenario != Trace::Cleanup {
            second.close();
            b.logged_out(&right.history);
        }
        if let Some(old) = logged_out {
            assert!(a.history(2) == old);
        } else {
            left.unchanged();
            first.close();
            a.logged_out(&left.history);
        }
        if sequential {
            f.effects(&[&a, &b]);
        } else {
            f.effects(&[&b, &a]);
        }
    }

    fn isolated_sessions(mode: &'static str, variant: &str) {
        // One primary witness per complete trace. All eight additionally
        // require exactly one delivery by each owner and no confirmation.
        let mut counts = [0usize; 4];
        for scenario in [
            Trace::Independent,
            Trace::Overlap,
            Trace::Nested,
            Trace::Inherited,
            Trace::Foreign,
            Trace::Cleanup,
            Trace::Restart,
            Trace::Resource,
        ] {
            trace(mode, scenario);
            counts[match scenario {
                Trace::Foreign => 1,
                Trace::Restart => 2,
                Trace::Resource => 3,
                _ => 0,
            }] += 1;
        }
        let [delivered, foreign, restarted, stable] = counts;
        println!(
            "TIRITH_OBS isolated_sessions {variant} {} {delivered} {foreign} {restarted} {stable}",
            counts.iter().sum::<usize>()
        );
    }

    #[test]
    #[ignore = "requires a native zsh PTY"]
    fn zsh_isolated_sessions() {
        isolated_sessions("zsh", "zsh");
    }

    #[test]
    #[ignore = "requires a native fish PTY"]
    fn fish_isolated_sessions() {
        isolated_sessions("fish", "fish");
    }

    #[test]
    #[ignore = "requires a native Bash 5+ Readline PTY"]
    fn bash_enter_isolated_sessions() {
        isolated_sessions("bash", "bash_enter");
    }

    #[test]
    #[ignore = "requires a native Bash 5+ enforcing DEBUG trap"]
    fn bash_preexec_enforced_isolated_sessions() {
        isolated_sessions("bash_preexec_enforced", "bash_preexec_enforced");
    }

    // One native editor submission. The command body also runs a guarded,
    // session-local request against the real MCP server over private stdio.
    // The completed tool checked this same text; only *its* distinct execution
    // can be confirmed, never the editor's earlier delivery of that text.
    fn evidence_grades(mode: &'static str, variant: &str) {
        let f = controlled(mode, "grades");
        fs::write(
            f.env.workdir.join("gateway.yaml"),
            r#"guarded_tools:
  - pattern: '^tirith_check_command$'
    command_paths: ['/arguments/command']
    shell: posix
policy:
  fail_mode: closed
  timeout_ms: 10000
"#,
        )
        .unwrap();
        let mut requests = Signal::new(&f, "requests");
        let responses = f.env.workdir.join("responses");
        let mut counts = [0usize; 4];
        let mut preflight = Signal::new(&f, "preflight");
        let mut shell = PtySession::spawn(&f.env, &f.binary, f.args);
        shell.send_line("source ./activate first");
        stage(&mut shell, &["SYNC_REGISTERED"]);
        let path = f.env.strict_execution_ledger_path();
        let store = path.parent().unwrap().join("execution-receipts");
        assert!(!path.try_exists().unwrap() && receipt_records(&store).next().is_none());
        f.effects(&[]);
        counts[0] += 1;

        // Activation cannot publish ready until the plain checker exits zero.
        preflight.release();
        let owner = f.activate(&mut shell, "first", INHERITED, None);
        assert!(owner.ledger == path && !owner.ledger.try_exists().unwrap());
        assert!(!owner.proof.try_exists().unwrap() && receipt_records(&store).next().is_none());
        f.effects(&[]);
        let mut handoff = Handoff::arm(&f, &mut shell, &owner, "first", 0);
        f.effects(&[]);
        counts[1] += 1;
        handoff.commit(&mut shell, false);
        f.effects(&[]);
        assert!(!responses.try_exists().unwrap());
        counts[2] += 1;

        handoff.signal.release();
        f.effects(&[&owner]);
        handoff.unchanged();
        // Do not close stdin or infer completion from terminal quiet. Wait
        // for the initialization response before sending the only tools/call.
        writeln!(requests.writer, "{}", serde_json::json!({
            "jsonrpc":"2.0", "id":1, "method":"initialize",
            "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}
        })).unwrap();
        let init: Value =
            serde_json::from_str(&wait_for_marker(&responses, "\n", MARKER_MAX)).unwrap();
        assert!(init["id"] == 1 && init["result"]["serverInfo"]["name"] == "tirith");
        handoff.unchanged();
        writeln!(
            requests.writer,
            "{}",
            serde_json::json!({
                "jsonrpc":"2.0", "method":"notifications/initialized"
            })
        )
        .unwrap();
        writeln!(
            requests.writer,
            "{}",
            serde_json::json!({
                "jsonrpc":"2.0", "id":2, "method":"tools/call",
                "params":{"name":"tirith_check_command","arguments":{"command":LINE}}
            })
        )
        .unwrap();
        let output = wait_for_marker_count(&responses, "\n", 2, MARKER_MAX);
        drop(requests);
        stage(&mut shell, &["GATEWAY_DONE", "first:fixture>"]);
        assert!(fs::read_to_string(&responses).unwrap() == output);
        let mut answers = output.lines();
        assert!(answers.next().is_some());
        let response: Value = serde_json::from_str(answers.next().unwrap()).unwrap();
        assert!(answers.next().is_none());
        assert!(response["id"] == 2 && response.get("error").is_none());
        assert!(response["result"]["structuredContent"]["action"] == "warn");
        let completed = strict_ledger(&owner.ledger);
        assert!(completed["session_id"] == owner.id);
        assert!(completed["unresolved"] == handoff.history["unresolved"]);
        let boundary = &completed["unresolved"][0];
        let confirmed = completed["confirmed"].as_array().unwrap();
        assert_eq!(confirmed.len(), 1);
        let done = &confirmed[0];
        assert!(done["command_sha256"] == boundary["command_sha256"]);
        assert!(done["execution_id"] != boundary["execution_id"]);
        assert!(done["evidence_grade"] == "gateway_completed");
        let history = done["evidence_history"].as_array().unwrap();
        assert_eq!(history.len(), 2);
        assert!(history[0]["grade"] == "gateway_forwarded_unresolved");
        assert!(
            history[1]["grade"] == done["evidence_grade"]
                && history[1]["evidence_id"] == done["evidence_id"]
        );
        owner.acknowledged(boundary);
        counts[3] += 1;
        shell.close();
        f.effects(&[&owner]);
        owner.logged_out(&completed);
        let [missing, preflight, unresolved, confirmed] = counts;
        println!("TIRITH_OBS evidence_grades {variant} {} {missing} {preflight} {unresolved} {confirmed}", counts.iter().sum::<usize>());
    }

    #[test]
    #[ignore = "requires a native zsh PTY"]
    fn zsh_evidence_grades() {
        evidence_grades("zsh", "zsh");
    }

    #[test]
    #[ignore = "requires a native fish PTY"]
    fn fish_evidence_grades() {
        evidence_grades("fish", "fish");
    }

    #[test]
    #[ignore = "requires a native Bash 5+ Readline PTY"]
    fn bash_enter_evidence_grades() {
        evidence_grades("bash", "bash_enter");
    }

    #[test]
    #[ignore = "requires a native Bash 5+ enforcing DEBUG trap"]
    fn bash_preexec_enforced_evidence_grades() {
        evidence_grades("bash_preexec_enforced", "bash_preexec_enforced");
    }

    #[test]
    #[ignore = "requires a native Bash 5+ warn-only DEBUG trap with trustworthy history"]
    fn bash_preexec_warn_only_evidence_grades() {
        // A trustworthy whole line can still produce an observation in
        // warn-only mode. It is not a claim of enforcement or session safety.
        evidence_grades("bash_preexec_warn_only", "bash_preexec_warn_only");
    }

    #[test]
    #[ignore = "requires a native Bash 5+ DEBUG trap"]
    fn preexec_delivery_distinguishes_enforced_from_warn_only() {
        for (mode, delivered) in [
            ("bash_preexec_enforced", false),
            ("bash_preexec_warn_only", true),
        ] {
            let f = Fixture::new(mode).expect("select a native Bash 5+");
            let (mut shell, owner) = f.spawn("first", INHERITED);
            shell.send_line("builtin printf denied >> denied; printf 'true' | /bin/sh");
            stage(
                &mut shell,
                &[
                    if delivered { "DETECTED" } else { "BLOCKED" },
                    "first:fixture>",
                ],
            );
            let path = f.env.workdir.join("denied");
            if delivered {
                assert_eq!(fs::read(&path).unwrap(), b"denied");
            } else {
                assert!(!path.try_exists().unwrap());
            }
            shell.send_line(EFFECT);
            f.effects(&[&owner]);
            let allowed = owner.last(1, EFFECT);
            shell.close();
            owner.logged_out(&allowed);
            f.effects(&[&owner]);
            assert_eq!(path.try_exists().unwrap(), delivered);
        }
    }

    #[test]
    fn bash_enter_nested_resourcing_and_drift() {
        nested_and_drift("bash");
    }

    #[test]
    fn fish_nested_resourcing_and_drift() {
        nested_and_drift("fish");
    }

    #[test]
    fn zsh_nested_resourcing_and_drift() {
        nested_and_drift("zsh");
    }

    #[test]
    fn bash_enter_overlap_logout_and_restart() {
        overlapping_and_restart("bash");
    }

    #[test]
    fn fish_overlap_logout_and_restart() {
        overlapping_and_restart("fish");
    }

    #[test]
    fn zsh_overlap_logout_and_restart() {
        overlapping_and_restart("zsh");
    }
}

#[test]
fn bash_caller_shell_verification_observes_actual_blocking() {
    let mut env = IsolatedEnv::new();
    env.set("TIRITH_BASH_PREEXEC_ENFORCE", "1");
    let Some(mut session) = bash_preexec_session(&mut env) else {
        return;
    };
    let id = verification_challenge(&mut session, EDITOR_PROMPT);
    verification_complete(&mut session, &id);
    // A changed startup input invalidates an earlier successful observation.
    std::fs::write(env.home.join(".bashrc"), "# changed after verification\n").unwrap();
    session.send_line(&format!("_tirith_verification_probe {id} status"));
    session.expect("shell verification check failed");
    let output = session.wait_idle(QUIET, SETTLE_MAX);
    assert!(!output.contains("\"verified_blocking\": true"));
    session.close();
}

#[test]
fn fish_caller_shell_verification_observes_actual_blocking() {
    let mut env = IsolatedEnv::new();
    std::fs::create_dir_all(env.config_home.join("fish/conf.d")).unwrap();
    let Some(mut session) = fish_session(&mut env) else {
        return;
    };
    let id = verification_challenge(&mut session, EDITOR_PROMPT);
    verification_complete(&mut session, &id);
    session.close();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn zsh_caller_shell_verification_observes_actual_blocking_and_helper_drift() {
    let mut env = IsolatedEnv::new();
    let Some(mut session) = zsh_session(&mut env) else {
        return;
    };
    let id = verification_challenge(&mut session, EDITOR_PROMPT);
    verification_complete(&mut session, &id);
    // Ordinary analysis correctly refuses this dynamic function assignment.
    // Deliberately turn interception off inside this disposable fixture, prove
    // the redefinition executed, then restore protection before testing drift.
    session.send_line("zle -A .accept-line accept-line && builtin printf 'ZLE=%s\\n' original");
    ordered_output(&mut session, &["ZLE=original", EDITOR_PROMPT]);
    session.clear_buffer();
    let changed = env.workdir.join("helper-definition-changed");
    session.send_line(
        r#"functions[_tirith_verification_probe]="${functions[_tirith_verification_probe]}; :" && builtin print -r -- changed > helper-definition-changed && builtin printf 'ZLE=%s\n' changed"#,
    );
    ordered_output(&mut session, &["ZLE=changed", EDITOR_PROMPT]);
    assert_eq!(std::fs::read_to_string(changed).unwrap(), "changed\n");
    session.clear_buffer();
    session
        .send_line("zle -N accept-line _tirith_accept_line && builtin printf 'ZLE=%s\\n' restored");
    ordered_output(&mut session, &["ZLE=restored", EDITOR_PROMPT]);
    session.clear_buffer();
    session.send_line(&format!("_tirith_verification_probe {id} status"));
    ordered_output(
        &mut session,
        &["shell verification check failed", EDITOR_PROMPT],
    );
    assert!(!session.output().contains("\"verified_blocking\": true"));
    session.close();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn zsh_caller_shell_verification_rejects_disabled_interception() {
    let mut env = IsolatedEnv::new();
    let Some(mut session) = zsh_session(&mut env) else {
        return;
    };
    let id = verification_challenge(&mut session, EDITOR_PROMPT);
    verification_allowed(&mut session, &id, EDITOR_PROMPT);
    session.send_line("zle -A .accept-line accept-line && builtin printf 'ZLE=%s\\n' original");
    ordered_output(&mut session, &["ZLE=original", EDITOR_PROMPT]);
    session.clear_buffer();
    session.send_line(&format!("_tirith_verification_probe {id} blocked"));
    session.expect("\"verified_blocking\": false");
    session.wait_idle(QUIET, SETTLE_MAX);
    session.clear_buffer();
    session.send_line(&format!("_tirith_verification_probe {id} status"));
    session.expect("\"verified_blocking\": false");
    let output = session.wait_idle(QUIET, SETTLE_MAX);
    assert!(!output.contains("\"verified_blocking\": true"));
    session.close();
}

#[test]
fn bash_caller_shell_verification_rejects_debug_trap_removal() {
    let mut env = IsolatedEnv::new();
    env.set("TIRITH_BASH_PREEXEC_ENFORCE", "1");
    let Some(mut session) = bash_preexec_session(&mut env) else {
        return;
    };
    let id = verification_challenge(&mut session, EDITOR_PROMPT);
    verification_complete(&mut session, &id);
    // Deliberately remove the native interception inside one accepted command,
    // before another prompt can update the captured ownership facts.
    session.send_line(&format!(
        "trap - DEBUG; _tirith_verification_probe {id} status"
    ));
    let outcome = session.expect_any(
        &["\"verified_blocking\": false", "shell verification"],
        VERDICT_IDLE,
    );
    assert!(
        outcome.contains("\"verified_blocking\": false") || outcome.contains("shell verification"),
        "removed DEBUG trap produced no refusal: {outcome}"
    );
    let output = session.wait_idle(QUIET, SETTLE_MAX);
    assert!(
        !output.contains("\"verified_blocking\": true"),
        "removed DEBUG trap retained verification: {output}"
    );
    session.close();
}
