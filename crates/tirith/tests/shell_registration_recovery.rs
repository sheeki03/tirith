//! Protocol-v3 registration and receipt authority, not proof of command execution.
//! Recovery uses interactive shells on real PTYs. Drift tests use the Rust
//! process as the registered parent of the native CLI. Each trace has a
//! private registry and never evaluates the checked text.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tirith_core::execution_state::ExecutionLedger;

#[path = "pty_support/mod.rs"]
mod pty_support;

use pty_support::{fixture_helpers, tirith_bin, IsolatedEnv, PtySession, LEDGER_SLOT_SIZE};

// The hook must register as a direct child of the shell, not a command
// substitution. A private pipe on fd 9 deliberately supplies the *test* with
// the foreign bearer and armed receipt. Neither is exported to a new shell,
// passed in argv, written to the PTY, or interpolated into the driver.
const DRIVER: &str = r#"
phase=$1
inherited=$TIRITH_SESSION_ID
[[ -n $inherited && -z ${_TIRITH_RECEIPT_INSTANCE+x} ]] || exit 10
if [[ $phase != owner ]]; then
    [[ $inherited == "$3" ]] || exit 11
    IFS= read -r foreign_instance <&9 && IFS= read -r foreign_token <&9 || exit 12
    exec 9<&-
fi
source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN"
sid=$TIRITH_SESSION_ID
instance=$_TIRITH_RECEIPT_INSTANCE
protocol=$_TIRITH_RECEIPT_PROTOCOL
[[ -n $sid && $sid != "$inherited" && $_TIRITH_RECEIPT_SHELL_PID == "$$" ]] || exit 13
source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN"
[[ $sid == "$TIRITH_SESSION_ID" && $protocol == "$_TIRITH_RECEIPT_PROTOCOL" &&
   $instance == "$_TIRITH_RECEIPT_INSTANCE" ]] || exit 14

inert='printf registration-control'
arm() {
    local capture rc parsed
    capture=$(_tirith_new_capture_file) || exit 15
    _TIRITH_HOOK=1 _TIRITH_RECEIPT_INSTANCE="$1" _TIRITH_RECEIPT_SHELL_PID="$$" \
        _TIRITH_RECEIPT_FAMILY=bash builtin command "$FIXTURE_BIN" check \
        --offline --no-daemon --approval-check --non-interactive --interactive \
        --execution-receipt bash-preexec --shell posix -- "$inert" >|"$capture"
    rc=$?
    _tirith_parse_v3_receipt_response "$capture" "$rc"
    parsed=$?
    _tirith_remove_capture_file "$capture" || exit 16
    # Require a complete frame on allow, empty stdout on refusal.
    [[ $parsed == "$rc" ]] || exit 17
    return "$rc"
}

if [[ $phase != owner ]]; then
    # The new session has not even prepared a decision yet. Stop at each
    # boundary so the PTY owner can distinguish preparation from authority.
    [[ ! -e "$XDG_STATE_HOME/tirith/sessions/$sid.execution" ]] || exit 31
    builtin printf 'FOREIGN_READY\n'
    builtin read -r action && [[ $action == try-arm ]] || exit 32
    # Use the actual CLI even in the degraded shell: a local protocol guard
    # alone would not establish that the store rejected the old authority.
    arm "$foreign_instance"
    [[ $? == 1 ]] || exit 18
    builtin printf 'FOREIGN_ARM_REFUSED\n'
    builtin read -r action && [[ $action == try-consume ]] || exit 33
    _TIRITH_RECEIPT_INSTANCE="${instance:-$foreign_instance}" \
        _TIRITH_RECEIPT_SHELL_PID="$$" _TIRITH_RECEIPT_FAMILY=bash \
        builtin command "$FIXTURE_BIN" __execution-receipt consume --channel bash-preexec \
        < <(builtin printf '%s\n%s' "$foreign_token" "$inert") >/dev/null
    [[ $? == 1 ]] || exit 19
    builtin printf 'FOREIGN_CONSUME_REFUSED\n'
    builtin read -r action && [[ $action == proceed ]] || exit 34
fi
if [[ $phase == replaced ]]; then
    # The same process, but a program that never held the first bearer.
    [[ $$ == "$2" && $instance != "$foreign_instance" ]] || exit 20
    # Preexec has not reached the prompt where interception can start.
    [[ $TIRITH_STATUS == off && $TIRITH_BASH_EFFECTIVE_PROTECTION == off ]] || exit 29
fi
[[ $protocol == 3 && ${#instance} == 64 ]] || exit 21
arm "$instance" || exit 22
token=$_TIRITH_PARSED_RECEIPT
if [[ $phase == owner ]]; then
    builtin printf 'OWNER_ARMED\n'
    builtin read -r action || exit 23
    case $action in
        replace)
            exec "$BASH" --noprofile --norc -i -c 'source ./driver.bash' fixture replaced "$$" "$sid" \
                9< <(builtin printf '%s\n%s\n' "$instance" "$token")
            exit 24 ;;
        nest)
            "$BASH" --noprofile --norc -i -c 'source ./driver.bash' fixture nested "$$" "$sid" \
                9< <(builtin printf '%s\n%s\n' "$instance" "$token") || exit 25 ;;
        consume) ;;
        *) exit 26 ;;
    esac
elif [[ $phase == nested ]]; then
    [[ $PPID == "$2" && $$ != "$2" && $instance != "$foreign_instance" ]] || exit 27
fi
_tirith_receipt_call consume bash-preexec "$token" "$inert" || exit 28
builtin printf 'CONSUMED:%s\n' "$phase"
if [[ $phase != nested ]]; then builtin read -r done; fi
"#;

fn shell_env(hook: &str) -> IsolatedEnv {
    let mut env = fixture_helpers::shell_env(hook);
    env.set("HISTFILE", "");
    env
}

fn fixture() -> IsolatedEnv {
    let mut env = shell_env("bash-hook.bash");
    env.set("TIRITH_BASH_MODE", "preexec");
    fs::write(env.workdir.join("driver.bash"), DRIVER).unwrap();
    env
}

fn stage(shell: &mut PtySession, marker: &str) -> String {
    // Only fixed action names are sent to the PTY; no marker is input echo.
    // Never include a raw transcript in a failure, even on a privacy regression.
    let output = shell.expect_any(&[marker], Duration::from_secs(60));
    assert!(output.contains(marker), "shell did not reach {marker}");
    assert!(!output.contains("registration-control"), "checked text ran");
    assert!(!output
        .as_bytes()
        .windows(64)
        .any(|word| word.iter().all(u8::is_ascii_hexdigit)));
    shell.clear_buffer();
    output
}

fn owner(env: &IsolatedEnv) -> (PtySession, String) {
    let mut shell = PtySession::spawn(
        env,
        &fixture_helpers::registration_bash(),
        &[
            "--noprofile",
            "--norc",
            "-i",
            "-c",
            "source ./driver.bash",
            "fixture",
            "owner",
        ],
    );
    let output = stage(&mut shell, "OWNER_ARMED");
    assert!(!output.contains("execution receipts unavailable"));
    (shell, env.session_id())
}

fn store(env: &IsolatedEnv) -> PathBuf {
    env.state_home.join("tirith/sessions/execution-receipts")
}

type Records = BTreeMap<PathBuf, (u64, Vec<u8>)>;

// Both the one-time marker and its issued record must survive a refusal in
// place. Include inode identity: replacing either with equal bytes is not OK.
fn registration(env: &IsolatedEnv, shells: usize) -> Records {
    let mut pair = BTreeMap::new();
    for entry in fs::read_dir(store(env)).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if name.ends_with(".capability") || name.ends_with(".capability.lock") {
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(metadata.is_file() && metadata.len() <= 16 * 1024);
            let bytes = fs::read(&path).unwrap();
            pair.insert(path, (metadata.ino(), bytes));
        }
    }
    assert_eq!(
        pair.len(),
        2 * shells,
        "one capability and anchor per shell"
    );
    pair
}

/// `IsolatedEnv::session_id` keeps the first answer, so it cannot see an exec.
fn only_registered_session(env: &IsolatedEnv) -> String {
    let pair = registration(env, 1);
    let (_, (_, bytes)) = pair
        .iter()
        .find(|(path, _)| path.extension().is_some_and(|kind| kind == "capability"))
        .unwrap();
    let record: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    record["session_id"].as_str().unwrap().to_owned()
}

/// The record of the shell that the terminal started. Only one can exist.
fn registration_of_owner(env: &IsolatedEnv) -> Vec<u8> {
    let session = env.session_id();
    let mut records = fs::read_dir(store(env))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|kind| kind == "capability"))
        .map(|path| fs::read(path).unwrap())
        .filter(|bytes| {
            let record: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            record["session_id"] == session.as_str()
        });
    let record = records.next().expect("the owner is registered");
    assert!(records.next().is_none());
    record
}

fn checked_slots(path: &Path, visit: impl FnMut(u64, &[u8], &[u8])) {
    let frames = pty_support::ledger_frames(path, visit);
    assert!(
        frames.iter().all(Result::is_ok),
        "registration requires two intact ledger slots"
    );
}

#[test]
#[should_panic(expected = "registration requires two intact ledger slots")]
fn registration_rejects_damaged_inactive_ledger_slot() {
    let fixture = pty_support::damaged_inactive_ledger();
    checked_slots(fixture.path(), |_, _, payload| {
        let slot: serde_json::Value = serde_json::from_slice(payload).unwrap();
        assert_eq!(slot["generation"], 1);
    });
}

// `check` prepares a draft before authenticating the bearer. Preparation can
// initialize both fixed slots, but neither may contain any execution evidence.
// Compare only the checksummed frames, not the unused 8 MiB of slot space.
fn empty_ledgers(env: &IsolatedEnv) -> Records {
    let mut files = Records::new();
    for entry in fs::read_dir(env.state_home.join("tirith/sessions")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("execution") {
            continue;
        }
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file() && metadata.len() == 2 * LEDGER_SLOT_SIZE);
        checked_slots(&path, |offset, digest, payload| {
            if offset == 0 {
                let ledger: ExecutionLedger = serde_json::from_slice(payload).unwrap();
                assert!(path.file_stem().unwrap() == ledger.session_id.as_str());
                assert_eq!(ledger.generation, 0);
                assert_eq!(ledger.next_sequence, 1);
                assert!(ledger.confirmed.is_empty() && ledger.unresolved.is_empty());
                files.insert(path.clone(), (metadata.ino(), digest.to_vec()));
            } else {
                assert!(files[&path].1 == digest, "initial slots diverged");
            }
        });
        let anchor = path.with_extension("execution.anchor");
        let metadata = fs::symlink_metadata(&anchor).unwrap();
        assert!(metadata.is_file() && metadata.len() <= 1024);
        let bytes = fs::read(&anchor).unwrap();
        files.insert(anchor, (metadata.ino(), bytes));
    }
    files
}

// Snapshot the actual armed record, not just its status: a different receipt
// issued for the same session must not pass as the original unspent token.
fn unspent_authority(env: &IsolatedEnv, shells: usize) -> Records {
    let mut records = registration(env, shells);
    assert!(!store(env).join("caller-verification").try_exists().unwrap());
    for entry in fs::read_dir(store(env)).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(metadata.is_file() && metadata.len() <= 64 * 1024);
            let bytes = fs::read(&path).unwrap();
            let receipt: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(receipt["state"]["status"] == "armed");
            records.insert(path, (metadata.ino(), bytes));
        }
    }
    assert_eq!(records.len(), 2 * shells + 1, "only the owner's receipt");
    records
}

fn reject_foreign(env: &IsolatedEnv, shell: &mut PtySession, action: &str) -> String {
    let original = unspent_authority(env, 1);
    let owner_ledger = empty_ledgers(env);
    assert_eq!(owner_ledger.len(), 2, "owner's ledger and anchor");
    shell.send_line(action);
    let mut output = stage(shell, "FOREIGN_READY");
    let shells = if action == "replace" { 1 } else { 2 };
    let registered = unspent_authority(env, shells);
    if action == "replace" {
        // The new program takes over the place of the old registration, with
        // another bearer. The approval of the old program stays as it was.
        assert!(original.keys().eq(registered.keys()));
        for (path, (_, bytes)) in &original {
            let kept = path.extension().is_some_and(|kind| kind == "json");
            assert_eq!(registered[path].1 == *bytes, kept);
        }
    } else {
        assert!(original.iter().all(|(k, v)| registered.get(k) == Some(v)));
    }
    assert!(empty_ledgers(env) == owner_ledger);

    shell.send_line("try-arm");
    output.push_str(&stage(shell, "FOREIGN_ARM_REFUSED"));
    assert!(unspent_authority(env, shells) == registered);
    let prepared = empty_ledgers(env);
    assert!(owner_ledger.iter().all(|(k, v)| prepared.get(k) == Some(v)));
    assert!(prepared.len() <= owner_ledger.len() + 2);

    shell.send_line("try-consume");
    output.push_str(&stage(shell, "FOREIGN_CONSUME_REFUSED"));
    assert!(unspent_authority(env, shells) == registered);
    assert!(empty_ledgers(env) == prepared);

    shell.send_line("proceed");
    output.push_str(&stage(
        shell,
        if action == "replace" {
            "CONSUMED:replaced"
        } else {
            "CONSUMED:owner"
        },
    ));
    output
}

fn receipts(env: &IsolatedEnv) -> BTreeMap<String, String> {
    let mut states = BTreeMap::new();
    for entry in fs::read_dir(store(env)).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let receipt: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let session = receipt["session_id"].as_str().unwrap();
        let state = &receipt["state"];
        let status = state["status"].as_str().unwrap();
        if status == "acknowledged" {
            assert_eq!(state["outcome"]["status"], "committed");
        }
        assert!(states
            .insert(session.to_owned(), status.to_owned())
            .is_none());
    }
    states
}

fn assert_registration_refused(output: &str) {
    assert_eq!(output.matches("execution receipts unavailable").count(), 1);
    assert!(output.contains("already has a protocol-v3 registration"));
    let advice = "Open a new terminal or start a child shell";
    assert_eq!(output.matches(advice).count(), 1);
    assert!(output.contains("re-sourcing cannot restore receipts"));
    assert!(!output.contains("Fix the reported cause"));
}

// Unlike an issued marker, a full registry refuses *before* registration.
// Once space is available the very same process can register after exec.
fn assert_capacity_recovery(binary: &Path, no_config: &str, hook: &str) {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

    let mut env = shell_env(hook);
    env.set("FIXTURE_SHELL", binary.to_str().unwrap())
        .set("FIXTURE_NO_CONFIG", no_config);
    let directory = store(&env);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)
        .unwrap();
    // Unreadable receipt records still occupy slots. No authentic token or
    // live session needs to be created to exercise this maintenance limit.
    for slot in 0..256 {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(directory.join(format!("{slot:064x}.json")))
            .unwrap();
    }
    let mut shell = PtySession::spawn(
        &env,
        binary,
        &[
            no_config,
            "-i",
            "-c",
            r#"
source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN"
test "$_TIRITH_RECEIPT_PROTOCOL" = 0 || exit 10
test -z "$_TIRITH_RECEIPT_INSTANCE" || exit 11
builtin printf 'CAPACITY_REFUSED\n'
builtin read resume
exec "$FIXTURE_SHELL" "$FIXTURE_NO_CONFIG" -i -c '
source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN"
test "$_TIRITH_RECEIPT_PROTOCOL" = 3 || exit 12
builtin printf "CAPACITY_RECOVERED\n"
builtin read finish'
"#,
        ],
    );
    let refused = stage(&mut shell, "CAPACITY_REFUSED");
    assert_eq!(refused.matches("execution receipts unavailable").count(), 1);
    assert!(refused.contains("live shell receipt capacity is exhausted"));
    assert!(refused.contains("Fix the reported cause before retrying registration"));
    assert!(!refused.contains("Open a new terminal or start a child shell"));
    assert!(!refused.contains("re-sourcing cannot restore receipts"));
    assert!(registration(&env, 0).is_empty());
    fs::remove_file(directory.join(format!("{:064x}.json", 0))).unwrap();
    shell.send_line("retry");
    let recovered = stage(&mut shell, "CAPACITY_RECOVERED");
    assert!(!recovered.contains("execution receipts unavailable"));
    registration(&env, 1);
    env.session_id(); // Requires registration for the original PTY owner PID.
    shell.close();
}

#[test]
fn exec_registers_the_new_program_and_ends_the_authority_of_the_old_one() {
    let env = fixture();
    let (mut shell, original) = owner(&env);
    let issued = registration(&env, 1);
    let output = reject_foreign(&env, &mut shell, "replace");
    assert!(!output.contains("execution receipts unavailable"));
    assert!(output.contains("capability secret is invalid"));
    assert!(output.contains("receipt belongs to a different shell session"));
    // The unused approval of the old program cannot move to the new one.
    let replaced = only_registered_session(&env);
    assert_ne!(original, replaced);
    let states = receipts(&env);
    assert_eq!(states.len(), 2);
    assert_eq!(states[&original], "armed");
    assert_eq!(states[&replaced], "acknowledged");
    shell.close();

    // An exit still frees the place, as before.
    let (mut fresh, recovered) = owner(&env);
    assert!(![&original, &replaced].contains(&&recovered));
    let current = registration(&env, 1);
    assert!(issued.keys().all(|path| !current.contains_key(path)));
    fresh.close();
    assert_capacity_recovery(
        &fixture_helpers::registration_bash(),
        "--norc",
        "bash-hook.bash",
    );
}

// Zsh and fish share this subset of shell syntax. `reload` makes the loaded
// hook register again in the same program, which must stay refused.
fn exec_twice(binary: &Path, no_config: &str, hook: &str, reload: &str) {
    let mut env = shell_env(hook);
    env.set("FIXTURE_SHELL", binary.to_str().unwrap())
        .set("FIXTURE_NO_CONFIG", no_config);
    fs::write(
        env.workdir.join("register"),
        r#"
test -z "$_TIRITH_RECEIPT_INSTANCE" || exit 10
source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN"
test "$_TIRITH_RECEIPT_PROTOCOL" = 3 || exit 11
test -n "$_TIRITH_RECEIPT_INSTANCE" || exit 12
builtin printf 'FRESH_PROCESS_REGISTERED\n'
"#,
    )
    .unwrap();
    fs::write(
        env.workdir.join("replaced"),
        r#"
test -z "$_TIRITH_RECEIPT_INSTANCE" || exit 13
source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN"
source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN"
test "$_TIRITH_RECEIPT_PROTOCOL" = 3 || exit 14
test -n "$_TIRITH_RECEIPT_INSTANCE" || exit 15
test "$TIRITH_STATUS" = blocks || exit 16
builtin printf 'REPLACEMENT_REGISTERED\n'
test -z "$FIXTURE_AGAIN" && export FIXTURE_AGAIN=1 && exec "$FIXTURE_SHELL" "$FIXTURE_NO_CONFIG" -i -c 'source ./replaced'
"$FIXTURE_SHELL" "$FIXTURE_NO_CONFIG" -i -c 'source ./register' || exit 18
test "$TIRITH_STATUS" = blocks || exit 19
builtin printf 'CHILD_RETURNED\n'
builtin read again
source ./reload
source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN"
test "$_TIRITH_RECEIPT_PROTOCOL" = 0 || exit 20
test -z "$_TIRITH_RECEIPT_INSTANCE" || exit 21
test "$TIRITH_STATUS" = degraded || exit 22
builtin printf 'RELOAD_REFUSED\n'
builtin read finish
"#,
    )
    .unwrap();
    fs::write(env.workdir.join("reload"), reload).unwrap();
    let mut shell = PtySession::spawn(
        &env,
        binary,
        &[
            no_config,
            "-i",
            "-c",
            r#"source ./register; exec "$FIXTURE_SHELL" "$FIXTURE_NO_CONFIG" -i -c 'source ./replaced'"#,
        ],
    );
    let output = stage(&mut shell, "CHILD_RETURNED");
    assert!(!output.contains("execution receipts unavailable"));
    assert_eq!(output.matches("REPLACEMENT_REGISTERED").count(), 2);
    assert_eq!(output.matches("FRESH_PROCESS_REGISTERED").count(), 2);
    assert!(receipts(&env).is_empty());
    let current = registration_of_owner(&env);

    // Without an exec, a second registration is refused as before, and the
    // refusal leaves the first one in place.
    shell.send_line("reload");
    let refused = stage(&mut shell, "RELOAD_REFUSED");
    assert_registration_refused(&refused);
    assert!(refused.contains("running in legacy mode"));
    assert!(registration_of_owner(&env) == current);
    shell.close();
    assert_capacity_recovery(binary, no_config, hook);
}

#[test]
fn zsh_exec_registers_again_and_a_reload_does_not() {
    let Some(binary) = pty_support::zsh_bin() else {
        eprintln!("skipping registration recovery: zsh unavailable");
        return;
    };
    exec_twice(&binary, "-f", "zsh-hook.zsh", "unset _TIRITH_ZSH_LOADED");
}

#[test]
fn fish_exec_registers_again_and_a_reload_does_not() {
    let Some(binary) = pty_support::fish_bin() else {
        eprintln!("skipping registration recovery: fish unavailable");
        return;
    };
    exec_twice(
        &binary,
        "--no-config",
        "fish-hook.fish",
        "set -eg _TIRITH_FISH_LOADED",
    );
}

#[test]
fn nested_shell_rejects_the_parent_bearer_and_receipt_without_spending_either() {
    let env = fixture();
    let (mut shell, parent) = owner(&env);
    let output = reject_foreign(&env, &mut shell, "nest");
    assert!(output.contains("capability secret is invalid"));
    assert!(output.contains("receipt belongs to a different shell session"));
    assert!(output.contains("CONSUMED:nested"));
    let states = receipts(&env);
    assert_eq!(states.len(), 2);
    assert!(states.contains_key(&parent));
    assert!(states.values().all(|status| status == "acknowledged"));
    shell.close();
}

#[test]
fn overlapping_terminals_keep_independent_armed_receipts_in_one_registry() {
    let env = fixture();
    let (mut first, a) = owner(&env);
    let (mut second, b) = owner(&env);
    assert_ne!(a, b);
    let states = receipts(&env);
    assert_eq!(states[&a], "armed");
    assert_eq!(states[&b], "armed");
    first.send_line("consume");
    stage(&mut first, "CONSUMED:owner");
    let states = receipts(&env);
    assert_eq!(states[&a], "acknowledged");
    assert_eq!(states[&b], "armed");
    second.send_line("consume");
    stage(&mut second, "CONSUMED:owner");
    let states = receipts(&env);
    assert_eq!(states.len(), 2);
    assert_eq!(states[&a], "acknowledged");
    assert_eq!(states[&b], "acknowledged");
    first.close();
    second.close();
}

mod drift {
    use super::*;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Output, Stdio};

    const SESSION: &str = "receipt-drift";
    const INPUT: &str = "printf receipt-control";
    const CHANGED: &str = "fresh shell decision changed after receipt preparation";
    const CHANNELS: [&str; 3] = ["zsh", "bash-enter", "fish"];

    fn hook(channel: &str) -> (&'static str, &'static str, &'static str) {
        match channel {
            "zsh" => ("zsh", "posix", "zsh_accept_line"),
            "bash-enter" => ("bash", "posix", "bash_enter_preexec"),
            "fish" => ("fish", "fish", "fish_accept_line"),
            _ => unreachable!(),
        }
    }

    // One witness per fresh arm, not per rejected operation or recovery.
    // Expiry and authenticated retirement use the native receipt clock tests.
    #[derive(Default)]
    struct Pairs {
        unchanged_accepted: usize,
        identity_refused: usize,
    }

    impl Pairs {
        fn report(self, variant: &str, expected: (usize, usize)) {
            let Self {
                unchanged_accepted,
                identity_refused,
            } = self;
            assert_eq!((unchanged_accepted, identity_refused), expected);
            let total = unchanged_accepted + identity_refused;
            println!(
                "TIRITH_OBS authorization_drift {variant} {total} {unchanged_accepted} {identity_refused} 0 0"
            );
        }
    }

    fn isolated() -> IsolatedEnv {
        let env = IsolatedEnv::new();
        fs::create_dir(env.workdir.join(".git")).unwrap();
        fs::create_dir(env.config_home.join("tirith")).unwrap();
        env
    }

    fn cli(env: &IsolatedEnv, image: &Path) -> Command {
        assert!(image.is_absolute());
        let mut child = Command::new(image);
        child
            .env_clear()
            .current_dir(&env.workdir)
            .process_group(0)
            .env("HOME", &env.home)
            .env("TMPDIR", &env.home)
            .env("PATH", env.home.join("empty-bin"))
            .env("XDG_CONFIG_HOME", &env.config_home)
            .env("XDG_DATA_HOME", &env.data_home)
            .env("XDG_STATE_HOME", &env.state_home)
            .env("TIRITH_SESSION_ID", SESSION)
            .env("TIRITH_LOG", "0")
            .env("TIRITH_OFFLINE", "1")
            .stdin(Stdio::null());
        child
    }

    fn bearer(frame: &[u8]) -> String {
        let value = frame.strip_suffix(b"\n").expect("missing frame terminator");
        assert!(value.len() == 64 && value.iter().all(u8::is_ascii_hexdigit));
        std::str::from_utf8(value).unwrap().to_owned()
    }

    struct Armed<'a> {
        env: &'a IsolatedEnv,
        image: &'a Path,
        channel: &'a str,
        family: &'static str,
        observation: &'static str,
        input: &'a str,
        instance: String,
        token: String,
        authority: Records,
        ledger: Records,
    }

    impl<'a> Armed<'a> {
        fn issue(
            env: &'a IsolatedEnv,
            image: &'a Path,
            channel: &'a str,
            input: &'a str,
            comments: bool,
        ) -> Self {
            let (family, shell, observation) = hook(channel);
            let pid = std::process::id().to_string();
            let registered = cli(env, image)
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
            assert!(registered.status.success());
            let instance = bearer(&registered.stdout);
            let checked = cli(env, image)
                .env("_TIRITH_HOOK", "1")
                .env("_TIRITH_RECEIPT_INSTANCE", &instance)
                .env("_TIRITH_RECEIPT_SHELL_PID", &pid)
                .env("_TIRITH_RECEIPT_FAMILY", family)
                .args([
                    "check",
                    "--offline",
                    "--no-daemon",
                    "--interactive",
                    "--approval-check",
                    "--execution-receipt",
                    channel,
                    "--shell",
                    shell,
                ])
                .args((!comments).then_some("--no-interactive-comments"))
                .args(["--", input])
                .output()
                .unwrap();
            assert_eq!(checked.status.code(), Some(0), "{channel}");
            let token = bearer(
                checked
                    .stdout
                    .strip_prefix(b"TIRITH_EXECUTION_RECEIPT=")
                    .expect("missing armed receipt"),
            );
            let authority = unspent_authority(env, 1);
            let ledger = empty_ledgers(env);
            assert_eq!(ledger.len(), 2);
            Self {
                env,
                image,
                channel,
                family,
                observation,
                input,
                instance,
                token,
                authority,
                ledger,
            }
        }

        fn bound_child(&self, program: &Path) -> Command {
            let mut cmd = cli(self.env, program);
            cmd.env("_TIRITH_RECEIPT_INSTANCE", &self.instance)
                .env("_TIRITH_RECEIPT_SHELL_PID", std::process::id().to_string())
                .env("_TIRITH_RECEIPT_FAMILY", self.family)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            cmd
        }

        fn request(&self, operation: &str) -> Command {
            let mut cmd = self.bound_child(self.image);
            cmd.args(["__execution-receipt", operation, "--channel", self.channel]);
            cmd
        }

        fn indirect_request(&self, operation: &str) -> Command {
            let mut parent = self.bound_child(&std::env::current_exe().unwrap());
            parent
                .args([
                    "--ignored",
                    "--exact",
                    "drift::foreign_parent",
                    "--nocapture",
                ])
                .env("TIRITH_DRIFT_IMAGE", self.image)
                .env("TIRITH_DRIFT_CHANNEL", self.channel)
                .env("TIRITH_DRIFT_OPERATION", operation)
                .stdout(Stdio::null()); // libtest, not the CLI
            parent
        }

        fn send(&self, cmd: &mut Command, input: Option<&str>) -> Output {
            let mut child = cmd.spawn().unwrap();
            let mut pipe = child.stdin.take().unwrap();
            let sent = writeln!(pipe, "{}", self.token).and_then(|_| {
                if let Some(text) = input {
                    pipe.write_all(text.as_bytes())?;
                }
                Ok(())
            });
            drop(pipe);
            let out = child.wait_with_output().unwrap();
            sent.unwrap();
            assert!(out.stdout.is_empty());
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!stderr.contains(&self.token) && !stderr.contains(&self.instance));
            out
        }

        fn refused(&self, cmd: &mut Command, input: Option<&str>, reason: &str) {
            let out = self.send(cmd, input);
            assert_eq!(out.status.code(), Some(1), "{}", self.channel);
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(reason),
                "{reason}"
            );
            assert!(unspent_authority(self.env, 1) == self.authority);
            assert!(empty_ledgers(self.env) == self.ledger);
        }

        fn refused_context(&self, reason: &str, request: impl Fn(&str) -> Command) {
            for operation in ["consume", "reconcile", "discard"] {
                self.refused(
                    &mut request(operation),
                    (operation == "consume").then_some(self.input),
                    reason,
                );
            }
        }

        fn receipt(&self) -> (&Path, &[u8]) {
            let (path, (_, bytes)) = self
                .authority
                .iter()
                .find(|(path, _)| path.extension().is_some_and(|ext| ext == "json"))
                .unwrap();
            (path, bytes)
        }

        fn commit_once(self) {
            let missing = self.send(&mut self.request("reconcile"), None);
            assert_eq!(missing.status.code(), Some(1));
            assert!(missing.stderr.is_empty());
            assert!(unspent_authority(self.env, 1) == self.authority);
            assert!(empty_ledgers(self.env) == self.ledger);
            // `--cwd` must enter the original directory, not just trust argv.
            let mut restored = self.request("consume");
            restored
                .current_dir(&self.env.home)
                .arg("--cwd")
                .arg(&self.env.workdir);
            assert!(self.send(&mut restored, Some(self.input)).status.success());
            // Reconcile can itself ACK a commit. It must not mask an absent
            // ACK from the original successful consumption.
            let replay = self.send(&mut restored, Some(self.input));
            assert_eq!(replay.status.code(), Some(1));
            assert!(String::from_utf8_lossy(&replay.stderr)
                .contains("acknowledged and cannot authorize execution"));
            assert!(self
                .send(&mut self.request("reconcile"), None)
                .status
                .success());

            let (path, bytes) = self.receipt();
            let armed: Value = serde_json::from_slice(bytes).unwrap();
            let terminal: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            assert!(armed["action"] == "allow" && armed["bypass_honored"] == false);
            assert!(armed["requires_approval"] == false && armed["requires_warn_ack"] == false);
            assert!(terminal["execution_id"] == armed["execution_id"]);
            assert!(terminal["state"]["status"] == "acknowledged");
            let outcome = &terminal["state"]["outcome"];
            assert!(outcome["status"] == "committed" && outcome["generation"] == 1);
            assert!(outcome["observation"] == self.observation);
            let path = self
                .env
                .state_home
                .join(format!("tirith/sessions/{SESSION}.execution"));
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(metadata.is_file() && metadata.len() == 2 * LEDGER_SLOT_SIZE);
            assert_eq!(metadata.ino(), self.ledger[&path].0);

            // Both the commit and the clean ACK advance the ledger sequence.
            // Only the commit allocates an observation.
            let mut committed = None;
            let mut acknowledged = None;
            checked_slots(&path, |_, _, payload| {
                let slot: Value = serde_json::from_slice(payload).unwrap();
                let generation = slot["generation"].as_u64().unwrap();
                let snapshot = match generation {
                    1 => &mut committed,
                    2 => &mut acknowledged,
                    _ => panic!("unexpected ledger generation {generation}"),
                };
                assert!(slot["next_sequence"] == generation + 1);
                assert!(slot["session_id"] == SESSION);
                assert!(slot["confirmed"].as_array().unwrap().is_empty());
                let records = slot["unresolved"].as_array().unwrap();
                assert_eq!(records.len(), 1);
                let row = &records[0];
                assert!(row["generation"] == 1 && row["ledger_sequence"] == 1);
                assert!(row["execution_id"] == armed["execution_id"]);
                assert!(row["command_sha256"] == armed["command_sha256"]);
                assert!(row["policy_basis_sha256"] == armed["policy_basis_sha256"]);
                assert!(row["evidence_id"] == outcome["evidence_id"]);
                assert!(row["evidence_grade"] == "shell_boundary_unresolved");
                let history = row["evidence_history"].as_array().unwrap();
                assert_eq!(history.len(), 1);
                assert!(history[0]["generation"] == 1 && history[0]["ledger_sequence"] == 1);
                assert!(history[0]["evidence_id"] == row["evidence_id"]);
                assert!(history[0]["grade"] == row["evidence_grade"]);
                *snapshot = Some(slot);
            });
            let mut committed = committed.expect("missing commit generation");
            let mut acknowledged = acknowledged.expect("missing clean ACK generation");
            assert!(committed["instance_id"] == acknowledged["instance_id"]);
            let before = &mut committed["unresolved"][0];
            let after = &mut acknowledged["unresolved"][0];
            let original_end = before["retention_until_unix_ms"].take().as_u64().unwrap();
            let ack_end = after["retention_until_unix_ms"].take().as_u64().unwrap();
            assert!(before["committed_unix_ms"].as_u64().unwrap() <= ack_end);
            assert!(ack_end < original_end);
            assert!(
                before == after,
                "ACK changed more than observation retention"
            );
        }
    }

    // Keep the registered process alive and all of its claims unchanged.
    // Only the CLI's actual parent differs. The token stays on the private pipe.
    #[test]
    #[ignore = "subprocess helper for the same-session parent control"]
    fn foreign_parent() {
        let channel = std::env::var("TIRITH_DRIFT_CHANNEL").unwrap();
        let operation = std::env::var("TIRITH_DRIFT_OPERATION").unwrap();
        let image = PathBuf::from(std::env::var_os("TIRITH_DRIFT_IMAGE").unwrap());
        assert!(image.is_absolute() && CHANNELS.contains(&channel.as_str()));
        assert!(matches!(
            operation.as_str(),
            "consume" | "reconcile" | "discard"
        ));
        assert!(std::env::var("TIRITH_SESSION_ID").unwrap() == SESSION);
        let owner = std::env::var("_TIRITH_RECEIPT_SHELL_PID").unwrap();
        assert_ne!(owner, std::process::id().to_string());
        let out = Command::new(image)
            .args(["__execution-receipt", &operation, "--channel", &channel])
            .env_remove("TIRITH_DRIFT_IMAGE")
            .env_remove("TIRITH_DRIFT_CHANNEL")
            .env_remove("TIRITH_DRIFT_OPERATION")
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit())
            .output()
            .unwrap();
        assert!(out.stdout.is_empty());
        std::process::exit(out.status.code().unwrap());
    }

    #[test]
    fn strict_channels_recheck_bytes_family_directory_and_origin() {
        let image = tirith_bin();
        let mut pairs = Pairs::default();
        for channel in CHANNELS {
            for change in ["unchanged", "bytes", "family", "cwd", "parent", "origin"] {
                let env = isolated();
                let arm = Armed::issue(&env, &image, channel, INPUT, true);
                match change {
                    "unchanged" => {
                        arm.commit_once();
                        pairs.unchanged_accepted += 1;
                        continue;
                    }
                    "bytes" => arm.refused(
                        &mut arm.request("consume"),
                        Some(&format!("{INPUT}\n")),
                        "shell command changed after receipt preparation",
                    ),
                    "family" => {
                        arm.refused_context("hook family does not match its channel", |op| {
                            let other = if arm.family == "fish" { "bash" } else { "fish" };
                            let mut cmd = arm.request(op);
                            cmd.env("_TIRITH_RECEIPT_FAMILY", other);
                            cmd
                        })
                    }
                    "cwd" => arm.refused_context(
                        "receipt belongs to a different working directory",
                        |op| {
                            let mut cmd = arm.request(op);
                            cmd.arg("--cwd").arg(&env.home);
                            cmd
                        },
                    ),
                    "parent" => arm.refused_context("not being used by a direct child", |op| {
                        arm.indirect_request(op)
                    }),
                    // Caller attribution is an extra control, not process drift.
                    "origin" => arm.refused(
                        arm.request("consume")
                            .env("TIRITH_INTEGRATION", "local-observer"),
                        Some(INPUT),
                        CHANGED,
                    ),
                    _ => unreachable!(),
                }
                arm.commit_once();
                if change != "origin" {
                    pairs.identity_refused += 1;
                }
            }
        }
        pairs.report("caller", (3, 12));
    }

    /// #303: the directory can be lost after the check. The receipt is then of
    /// no use, but its shell must be able to end it, or it refuses everything.
    #[test]
    fn a_receipt_of_a_lost_directory_can_be_ended_but_not_used() {
        const LOST: &str = "receipt belongs to a different working directory";
        let image = tirith_bin();
        for channel in CHANNELS {
            for loss in [
                "rmdir work",
                "rmdir work; mkdir work",
                "mv work moved",
                "mv work moved; mkdir work",
            ] {
                for operation in ["consume", "discard"] {
                    let env = isolated();
                    fs::remove_dir(env.workdir.join(".git")).unwrap();
                    let arm = Armed::issue(&env, &image, channel, INPUT, true);
                    // Like a hook: enter, lose the directory, then ask from it.
                    let mut shell = arm.bound_child(Path::new("/bin/sh"));
                    shell
                        .env("PATH", "/usr/bin:/bin")
                        .env("PWD", "/")
                        .args([
                            "-c",
                            r#"cd "$1" && (cd .. && eval "$2") && shift 2 && exec "$@""#,
                        ])
                        .arg("sh")
                        .arg(&env.workdir)
                        .arg(loss)
                        .arg(&image)
                        .args(["__execution-receipt", operation, "--cwd", "."])
                        .args(["--channel", channel]);
                    if operation == "consume" {
                        arm.refused(&mut shell, Some(INPUT), LOST);
                        continue;
                    }
                    let mut elsewhere = arm.request(operation);
                    elsewhere
                        .current_dir(&env.home)
                        .env("PWD", &env.home)
                        .args(["--cwd", "."]);
                    arm.refused(&mut elsewhere, None, LOST);
                    let ended = arm.send(&mut shell, None);
                    assert!(
                        ended.status.success() && ended.stderr.is_empty(),
                        "{channel}, {loss}: {}",
                        String::from_utf8_lossy(&ended.stderr)
                    );
                    let receipt: serde_json::Value =
                        serde_json::from_slice(&fs::read(arm.receipt().0).unwrap()).unwrap();
                    assert_ne!(receipt["state"]["status"], "armed");
                }
            }
        }
    }

    fn private_copy(source: &Path, directory: &Path) -> u64 {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
        let target = directory.join("tirith");
        let size = fs::copy(source, &target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        let mut original = fs::File::open(source).unwrap();
        let mut copy = fs::File::open(target).unwrap();
        let metadata = copy.metadata().unwrap();
        assert!(size > 0 && original.metadata().unwrap().len() == size && metadata.len() == size);
        // Compare the actual images in bounded chunks, including debug builds.
        let (mut a, mut b) = ([0; 16384], [0; 16384]);
        loop {
            let n = original.read(&mut a).unwrap();
            if n == 0 {
                break;
            }
            copy.read_exact(&mut b[..n]).unwrap();
            assert!(a[..n] == b[..n]);
        }
        metadata.ino()
    }

    #[test]
    fn same_path_identical_image_replacement_cannot_use_the_live_registration() {
        let sandbox = tempfile::tempdir().unwrap();
        let active = sandbox.path().join("active");
        let next = sandbox.path().join("next");
        let parked = sandbox.path().join("parked");
        let source = tirith_bin();
        let original = private_copy(&source, &active);
        let replacement = private_copy(&source, &next);
        assert_ne!(original, replacement);
        let image = active.join("tirith");
        let mut pairs = Pairs::default();
        for channel in CHANNELS {
            let env = isolated();
            let arm = Armed::issue(&env, &image, channel, INPUT, true);
            // Move containing directories so rollback preserves even the
            // original file's ctime, which is part of the registered identity.
            fs::rename(&active, &parked).unwrap();
            fs::rename(&next, &active).unwrap();
            assert_eq!(fs::metadata(&image).unwrap().ino(), replacement);
            arm.refused_context(
                "capability belongs to a different Tirith executable",
                |op| arm.request(op),
            );
            fs::rename(&active, &next).unwrap();
            fs::rename(&parked, &active).unwrap();
            assert_eq!(fs::metadata(&image).unwrap().ino(), original);
            arm.commit_once();
            pairs.identity_refused += 1;
        }
        pairs.report("image", (0, 3));
    }

    #[test]
    fn strict_channels_authenticate_the_sealed_comment_reading() {
        use tirith_core::{
            engine::interactive_comments_reading, extract::ScanContext, tokenize::ShellType,
        };

        const TEXT: &str = "printf receipt-control #; printf comment-control";
        let image = tirith_bin();
        let mut pairs = Pairs::default();
        for channel in CHANNELS {
            let env = isolated();
            // No advisory inputs, cache edits or policy changes. Fish has no
            // interactive POSIX comment option and is a negative control only.
            let fish = channel == "fish";
            let shell = if fish {
                ShellType::Fish
            } else {
                ShellType::Posix
            };
            let reading = interactive_comments_reading(TEXT, shell, ScanContext::Exec, true, false);
            let mut arm = Armed::issue(&env, &image, channel, TEXT, fish);
            let (path, bytes) = arm.receipt();
            let mut stored: Value = serde_json::from_slice(bytes).unwrap();
            if fish {
                assert!(reading.is_none() && stored.get("interactive_comments").is_none());
                arm.commit_once();
                continue;
            }
            assert_eq!(
                reading.as_deref(),
                Some(r"printf receipt-control \#; printf comment-control")
            );
            assert!(stored["interactive_comments"] == false);
            // Change exactly the sealed reading in place; preserve the inode,
            // the immutable seal, the armed interaction and every other field.
            let altered = std::str::from_utf8(bytes).unwrap().replacen(
                r#""interactive_comments":false"#,
                r#""interactive_comments":true"#,
                1,
            );
            stored["interactive_comments"] = Value::Bool(true);
            assert!(serde_json::from_str::<Value>(&altered).unwrap() == stored);
            let path = path.to_owned();
            let replace = |arm: &mut Armed<'_>, bytes: Vec<u8>| {
                fs::write(&path, &bytes).unwrap();
                std::mem::replace(&mut arm.authority.get_mut(&path).unwrap().1, bytes)
            };
            let original = replace(&mut arm, altered.into_bytes());
            arm.refused_context("shell receipt immutable seal is invalid", |op| {
                arm.request(op)
            });
            replace(&mut arm, original);
            arm.commit_once();
            pairs.identity_refused += 1;
        }
        pairs.report("posix_comments", (0, 2));
    }

    // Independent local verdict: no receipt, no daemon and no execution.
    fn current(
        env: &IsolatedEnv,
        channel: &str,
        input: &str,
        comments: bool,
        expected: (i32, &str, &[&str]),
    ) -> Value {
        let out = cli(env, &tirith_bin())
            .args([
                "check",
                "--offline",
                "--no-daemon",
                "--interactive",
                "--json",
                "--shell",
                hook(channel).1,
            ])
            .args((!comments).then_some("--no-interactive-comments"))
            .args(["--", input])
            .output()
            .unwrap();
        let mut verdict: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(out.status.code(), Some(expected.0));
        assert!(verdict["action"] == expected.1);
        assert!(verdict["requires_approval"] == false && verdict["bypass_honored"] == false);
        assert!(verdict["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["rule_id"].as_str().unwrap())
            .eq(expected.2.iter().copied()));
        verdict.as_object_mut().unwrap().remove("timings_ms");
        verdict
    }

    #[test]
    fn forced_consumption_rereads_policy_before_spending_an_allow() {
        let image = tirith_bin();
        let mut pairs = Pairs::default();
        for channel in CHANNELS {
            let env = isolated();
            let path = env.config_home.join("tirith/policy.yaml");
            let cold = current(&env, channel, INPUT, true, (0, "allow", &[]));
            let arm = Armed::issue(&env, &image, channel, INPUT, true);
            fs::write(
                &path,
                "custom_rules:
  - id: receipt-policy
    pattern: '^printf receipt-control$'
    title: Local fixture
    severity: high
    context: [exec]
",
            )
            .unwrap();
            arm.refused(&mut arm.request("consume"), Some(INPUT), CHANGED);
            current(
                &env,
                channel,
                INPUT,
                true,
                (1, "block", &["custom_rule_match"]),
            );
            fs::remove_file(path).unwrap();
            assert!(current(&env, channel, INPUT, true, (0, "allow", &[])) == cold);
            arm.commit_once();
            pairs.identity_refused += 1;
        }
        pairs.report("policy", (0, 3));
    }

    #[test]
    fn offline_consumption_recaptures_advisories_for_the_sealed_comment_reading() {
        for channel in ["zsh", "bash-enter"] {
            for missing in [true, false] {
                advisory_change(channel, missing);
            }
        }
    }

    fn advisory_change(channel: &str, missing: bool) {
        const TEXT: &str = "echo hi #; pip install tirith-local-observation==1";
        let env = isolated();
        let image = tirith_bin();
        fs::write(
            env.config_home.join("tirith/policy.yaml"),
            "threat_intel: {osv_enabled: true, deps_dev_enabled: false}\n",
        )
        .unwrap();
        let cache = env.state_home.join("tirith/threatdb-api-cache");
        fs::create_dir_all(&cache).unwrap();
        let entry = |kind: &str, key: &str| {
            let digest = format!("{:x}", Sha256::digest(format!("{kind}:{key}")));
            cache.join(format!("{kind}-{}.json", &digest[..32]))
        };
        let now = tirith_core::utc::unix_seconds(jiff::Timestamp::now());
        let envelope = |value: Value| json!({"fetched_at": now, "value": value}).to_string();
        let osv = entry("osv", "pypi:tirith-local-observation:1");
        let negative = envelope(json!({"vulns": [], "has_more_pages": false}));
        fs::write(entry("kev", "active"), envelope(json!([]))).unwrap();
        fs::write(&osv, &negative).unwrap();

        let cold = current(&env, channel, TEXT, false, (0, "allow", &[]));
        let arm = Armed::issue(&env, &image, channel, TEXT, false);
        if missing {
            fs::remove_file(&osv).unwrap();
        } else {
            fs::write(
                &osv,
                envelope(json!({"vulns": [{"id": "OSV-FIXTURE"}], "has_more_pages": false})),
            )
            .unwrap();
        }
        // Only the cache changes. Dropping the sealed false reading at
        // consumption would silently take the clean, comments-enabled path.
        current(&env, channel, TEXT, true, (0, "allow", &[]));
        arm.refused(&mut arm.request("consume"), Some(TEXT), CHANGED);
        if missing {
            current(
                &env,
                channel,
                TEXT,
                false,
                (2, "warn", &["package_lookup_incomplete"]),
            );
            assert!(!osv.try_exists().unwrap());
        } else {
            current(
                &env,
                channel,
                TEXT,
                false,
                (1, "block", &["threat_osv_vulnerable"]),
            );
        }
        fs::write(osv, negative).unwrap();
        assert!(current(&env, channel, TEXT, false, (0, "allow", &[])) == cold);
        arm.commit_once();
    }
}
