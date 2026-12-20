//! Opt-in, uninstrumented observations. A direct sample spans process creation,
//! loader and runtime startup, CLI parsing, the requested work, output and exit.
//! It is neither a loader measurement nor a decomposition of the PTY interval.
//! Run this same driver separately with each binary and its own hook bundle.

#![cfg(any(target_os = "linux", target_os = "macos"))]

mod pty_support;

use pty_support::{embedded_loader, ledger_frames, tirith_bin, zsh_bin, IsolatedEnv, PtySession};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use tirith_core::util::{
    file_identity, is_lower_hex, open_read_no_follow_capped, read_text_no_follow_capped,
};

const ALLOW: &str = r"printf 'START:%s.\n' allowed";
// Even if erroneously delivered, this could only print a fixed inert marker.
const BLOCK: &str = r"printf 'echo START:%s.\n' refused | sh";
const RECOVERY: &str = r"printf 'START:%s.\n' recovered";
// The PTY owner submits this line, not the driver.
const EXIT: &str = "exit";
const MEMBERS: [&str; 7] = [
    "tirith.sh",
    "lib/zsh-hook.zsh",
    "lib/bash-hook.bash",
    "lib/fish-hook.fish",
    "lib/powershell-hook.ps1",
    "lib/nushell-hook.nu",
    ".hooks-version",
];

fn fixture() -> IsolatedEnv {
    let env = IsolatedEnv::for_latency();
    fs::create_dir(env.workdir.join(".git")).unwrap();
    env
}

fn direct(env: &IsolatedEnv, image: &Path) -> Command {
    let mut cmd = Command::new(image);
    cmd.env_clear()
        .current_dir(&env.workdir)
        .process_group(0)
        .env("HOME", &env.home)
        .env("TMPDIR", &env.home)
        .env("PATH", image.parent().unwrap())
        .env("XDG_CONFIG_HOME", &env.config_home)
        .env("XDG_DATA_HOME", &env.data_home)
        .env("XDG_STATE_HOME", &env.state_home)
        .env("TIRITH_OFFLINE", "1")
        .env("TIRITH_LOG", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn ns(duration: Duration) -> u64 {
    duration.as_nanos().try_into().unwrap()
}

// Drain both pipes with a hard size and wall-clock bound. Block on readiness,
// not a periodic child-status poll that would round up the short samples.
fn collect(child: &mut std::process::Child, deadline: Instant) -> io::Result<Output> {
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut pipes = [stdout.as_raw_fd(), stderr.as_raw_fd()].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    let mut bytes = [Vec::new(), Vec::new()];
    let mut buffer = [0; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if pipes.iter().all(|pipe| pipe.fd < 0) {
            if let Some(status) = child.try_wait()? {
                let [stdout, stderr] = bytes;
                return Ok(Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            // The last descriptor can close just before the exit is waitable.
            std::thread::yield_now();
            continue;
        }
        // SAFETY: both pipe handles are owned here for the entire call. A
        // drained pipe is marked -1 so poll ignores it.
        let ready = unsafe {
            libc::poll(
                pipes.as_mut_ptr(),
                pipes.len() as _,
                left.as_millis().max(1) as i32,
            )
        };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        for (i, pipe) in pipes.iter_mut().enumerate() {
            if pipe.revents == 0 {
                continue;
            }
            let n = if i == 0 {
                stdout.read(&mut buffer)?
            } else {
                stderr.read(&mut buffer)?
            };
            if n == 0 {
                pipe.fd = -1;
            } else if bytes[i].len() + n > 64 * 1024 {
                return Err(io::ErrorKind::InvalidData.into());
            } else {
                bytes[i].extend_from_slice(&buffer[..n]);
            }
        }
    }
}

// Never put a command, its output, a path or a bearer in a diagnostic. Only
// the fixed consume frame uses stdin; no shim or shell stands in for the parent.
fn complete(cmd: &mut Command, input: Option<&[u8]>, status: i32) -> (u64, Output) {
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let start = Instant::now();
    let mut child = cmd.spawn().expect("spawn native subject");
    let sent = input.map_or(Ok(()), |bytes| child.stdin.take().unwrap().write_all(bytes));
    let result = sent.and_then(|()| collect(&mut child, start + Duration::from_secs(30)));
    let elapsed = ns(start.elapsed());
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let result = result.expect("collect native subject");
    assert_eq!(
        result.status.code(),
        Some(status),
        "unexpected subject exit"
    );
    (elapsed, result)
}

// Command substitution removes the final newline. Check the same handoff
// before eval in the managed shell and on stdout in the direct samples.
fn init_script(image: &Path, hooks: &Path, version: &str) -> String {
    let quoted = |p: &Path| p.to_str().unwrap().replace('\'', "'\\''");
    format!(
        "_TIRITH_INIT_VERSION='{version}'\nsource '{}' --tirith-executable '{}'\nunset _TIRITH_INIT_VERSION",
        quoted(&hooks.join("lib/zsh-hook.zsh")), quoted(image)
    )
}

fn init(
    env: &IsolatedEnv,
    image: &Path,
    hooks: &Path,
    version: &str,
    explicit: bool,
    wrote: bool,
) -> u64 {
    let mut cmd = direct(env, image);
    if explicit {
        cmd.env("TIRITH_SHELL_DIR", hooks);
    }
    let (elapsed, result) = complete(cmd.args(["init", "--shell", "zsh"]), None, 0);
    let expected = init_script(image, hooks, version);
    assert!(
        result.stdout.strip_suffix(b"\n") == Some(expected.as_bytes()),
        "wrong version, hook or native image; fallback requires a binary-only layout"
    );
    let stderr = std::str::from_utf8(&result.stderr).unwrap();
    assert_eq!(stderr.contains("materialized shell hooks to"), wrote);
    elapsed
}

// Retain all seven files across the next launch. Comparing a pathname's inode
// alone after closing the old file can miss reuse during a bundle rewrite.
fn verified_bundle(root: &Path, expected: &[Vec<u8>; 7]) -> [File; 7] {
    std::array::from_fn(|i| {
        let size = expected[i].len() as u64;
        let file = open_read_no_follow_capped(&root.join(MEMBERS[i]), size).unwrap();
        let mut actual = Vec::with_capacity(expected[i].len());
        (&file).take(size + 1).read_to_end(&mut actual).unwrap();
        assert!(actual == expected[i], "wrong materialized bytes");
        file
    })
}

struct SealedBundle {
    expected: [Vec<u8>; 7],
    files: [File; 7],
}

fn replaced(a: &File, b: &File) -> bool {
    file_identity(a).unwrap() != file_identity(b).unwrap()
}

fn materialization(env: &IsolatedEnv, image: &Path, version: &str) -> (Value, SealedBundle) {
    let loader = embedded_loader();
    let source = loader.parent().unwrap();
    let expected = MEMBERS.map(|name| {
        if name == ".hooks-version" {
            let frame = format!("{version}\n").into_bytes();
            let stamp = source.join(name);
            if stamp.try_exists().unwrap() {
                assert!(read_text_no_follow_capped(&stamp, 256).unwrap() == frame);
            }
            frame
        } else {
            read_text_no_follow_capped(&source.join(name), 1024 * 1024).unwrap()
        }
    });
    let root = env.data_home.join("tirith/shell");
    let explicit = init(env, image, source, version, true, false);
    assert!(
        !root.try_exists().unwrap(),
        "explicit init wrote a fallback"
    );
    let empty = init(env, image, &root, version, false, true);
    let first = verified_bundle(&root, &expected);
    let unchanged = init(env, image, &root, version, false, false);
    let warm = verified_bundle(&root, &expected);
    assert!(
        first.iter().zip(&warm).all(|(a, b)| !replaced(a, b)),
        "warm rewrite"
    );

    // The same length and an intact version marker must not hide a stale script.
    let damaged = "lib/zsh-hook.zsh";
    let index = MEMBERS.iter().position(|name| *name == damaged).unwrap();
    let mut wrong = expected[index].clone();
    wrong[0] ^= 1;
    fs::write(root.join(damaged), wrong).unwrap();
    let repair = init(env, image, &root, version, false, true);
    let fixed = verified_bundle(&root, &expected);
    assert!(
        replaced(&warm[index], &fixed[index]),
        "repair was not atomic"
    );
    // Older subjects may republish other members too. Classify that outcome
    // rather than mistaking one damaged input for exactly one publication.
    let scope = match warm
        .iter()
        .zip(&fixed)
        .filter(|(a, b)| replaced(a, b))
        .count()
    {
        1 => "damaged_only",
        7 => "whole_bundle",
        _ => "partial_bundle",
    };
    let report = json!({
        "spawn_to_completion_ns": {
            "explicit": explicit, "empty": empty, "unchanged": unchanged,
            "one_file_damaged": repair,
        },
        "repair_publication": scope,
    });
    (
        report,
        SealedBundle {
            expected,
            files: fixed,
        },
    )
}

fn json_file(path: &Path) -> Value {
    serde_json::from_slice(&read_text_no_follow_capped(path, 64 * 1024).unwrap()).unwrap()
}

// Verify the exact current audit head, not just the visible JSONL append.
fn audit(env: &IsolatedEnv, session: &str, commands: &[&str]) {
    let log = env.data_home.join("tirith/log.jsonl");
    let bytes = read_text_no_follow_capped(&log, 1024 * 1024).unwrap();
    assert!(bytes.ends_with(b"\n"));
    let mut rows: Vec<Value> = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let mut verdicts = rows.iter().filter(|row| row["entry_type"] == "verdict");
    for &command in commands {
        let action = if command == BLOCK { "Block" } else { "Allow" };
        let row = verdicts.next().expect("missing audited decision");
        assert!(row["session_id"] == session && row["action"] == action);
        assert!(row["command_redacted"] == tirith_core::redact::redact_command_text(command, &[]));
        assert!(row["interactive"] == true && row["bypass_honored"] == false);
        let rules = row["rule_ids"].as_array().unwrap();
        if command == BLOCK {
            assert!(rules.iter().any(|r| r == "pipe_to_interpreter"));
        } else {
            assert!(rules.is_empty());
        }
    }
    assert!(verdicts.next().is_none());
    let last = rows.last_mut().unwrap();
    last.as_object_mut().unwrap().remove("sig");
    let hash = Sha256::digest(tirith_core::audit::canonical_json_for_hash(last));
    let head = json_file(&log.with_extension("jsonl.head"));
    assert!(head["head_hash"] == format!("{hash:x}") && head["count"] == rows.len());
    assert!(!env
        .state_home
        .join("tirith/audit-append-failure-v1.json")
        .try_exists()
        .unwrap());
}

// Check before a later publication can reclaim the acknowledged allow. A
// refusal must not add an execution observation to either fixed ledger slot.
fn receipt(env: &IsolatedEnv, session: &str, command: &str) {
    let sessions = env.state_home.join("tirith/sessions");
    let files = fs::read_dir(sessions.join("execution-receipts")).unwrap();
    let digest = format!("{:x}", Sha256::digest(command));
    let mut records = files
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .map(|path| json_file(&path))
        .filter(|row| row["session_id"] == session && row["command_sha256"] == digest);
    let row = records.next().expect("missing shell receipt");
    assert!(records.next().is_none());
    assert!(
        row["channel"] == "zsh" && row["interactive"] == true && row["bypass_honored"] == false
    );
    let state = &row["state"];
    if command != BLOCK {
        assert!(row["action"] == "allow" && state["status"] == "acknowledged");
        assert!(
            state["outcome"]["status"] == "committed"
                && state["outcome"]["observation"] == "zsh_accept_line"
        );
    } else {
        assert!(row["action"] == "block" && state["status"] == "discarded");
    }
    let delivered: &[&str] = match command {
        ALLOW | BLOCK => &[ALLOW],
        RECOVERY => &[ALLOW, RECOVERY],
        EXIT => &[ALLOW, RECOVERY, EXIT],
        _ => unreachable!(),
    };
    // open_strict_state initializes both slots. Each clean consume and its
    // acknowledged retirement then publish successive generations. Neither
    // slot may be unmarked or contain an observation of the refused line.
    let frames = ledger_frames(
        &sessions.join(format!("{session}.execution")),
        |_, _, payload| serde_json::from_slice::<Value>(payload).unwrap(),
    )
    .map(|frame| frame.expect("damaged execution ledger"));
    let observations = frames.each_ref().map(|ledger| {
        assert!(
            ledger["session_id"] == session && ledger["confirmed"].as_array().unwrap().is_empty()
        );
        let records = ledger["unresolved"].as_array().unwrap();
        assert!(records.len() == delivered.len());
        records
    });
    for (index, &line) in delivered.iter().enumerate() {
        let expected = format!("{:x}", Sha256::digest(line));
        for records in observations {
            let record = &records[index];
            assert!(record["command_sha256"] == expected);
            assert!(record["evidence_grade"] == "shell_boundary_unresolved");
            if line == command {
                assert!(record["execution_id"] == row["execution_id"]);
                assert!(record["evidence_id"] == state["outcome"]["evidence_id"]);
                assert!(record["generation"] == state["outcome"]["generation"]);
            }
        }
    }
}

fn frame(bytes: &[u8]) -> &str {
    let value =
        std::str::from_utf8(bytes.strip_suffix(b"\n").expect("missing terminator")).unwrap();
    assert!(is_lower_hex(value, 64), "invalid receipt frame");
    value
}

fn helpers(env: &IsolatedEnv, image: &Path, version: &str) -> (Value, String) {
    let (session_id, suffix) = complete(direct(env, image).arg("__session-id"), None, 0);
    let suffix = std::str::from_utf8(&suffix.stdout)
        .unwrap()
        .strip_suffix('\n')
        .unwrap();
    assert!(tirith_core::util::is_uuid(suffix));
    let pid = std::process::id();
    let session = format!("{pid:x}-{suffix}");
    let pid = pid.to_string();
    let child = || {
        let mut cmd = direct(env, image);
        cmd.env("TIRITH_SESSION_ID", &session);
        cmd
    };
    let (capability, protocol) = complete(
        child().args(["__execution-receipt", "capability", "--require-cwd"]),
        None,
        0,
    );
    assert!(protocol.stdout == b"TIRITH_EXECUTION_RECEIPT_PROTOCOL=3\n");
    let (register, registered) = complete(
        child().args([
            "__execution-receipt",
            "register",
            "--family",
            "zsh",
            "--shell-pid",
            &pid,
        ]),
        None,
        0,
    );
    let instance = frame(&registered.stdout);
    // Normally background work. This isolated launch is not added to the
    // synchronous path, nor does a zero exit by itself prove publication.
    let (snapshot, _) = complete(child().args(["env", "snapshot"]), None, 0);
    assert!(json_file(&env.state_home.join("tirith/env_snapshot.json")).is_object());
    let authenticated = || {
        let mut cmd = child();
        cmd.env("TIRITH_INTEGRATION_SHELL", "zsh")
            .env("TIRITH_INTEGRATION_VERSION", version)
            .env("_TIRITH_RECEIPT_INSTANCE", instance)
            .env("_TIRITH_RECEIPT_SHELL_PID", &pid)
            .env("_TIRITH_RECEIPT_FAMILY", "zsh");
        cmd
    };
    let check = |line: &str, code| {
        complete(
            authenticated()
                .env("_TIRITH_HOOK", "1")
                .env("_TIRITH_INTERACTIVE_COMMENTS", "0")
                .args([
                    "check",
                    "--approval-check",
                    "--non-interactive",
                    "--interactive",
                    "--shell",
                    "posix",
                    "--execution-receipt",
                    "zsh",
                    "--",
                    line,
                ]),
            None,
            code,
        )
    };
    let (check_allow, allowed) = check(ALLOW, 0);
    let token = frame(
        allowed
            .stdout
            .strip_prefix(b"TIRITH_EXECUTION_RECEIPT=")
            .expect("missing receipt"),
    );
    let input = format!("{token}\n{ALLOW}");
    let (consume, consumed) = complete(
        authenticated()
            .args(["__execution-receipt", "consume", "--cwd"])
            .arg(&env.workdir)
            .args(["--channel", "zsh"]),
        Some(input.as_bytes()),
        0,
    );
    assert!(consumed.stdout.is_empty());
    receipt(env, &session, ALLOW);
    let (check_block, blocked) = check(BLOCK, 1);
    assert!(
        blocked.stdout.is_empty() && String::from_utf8_lossy(&blocked.stderr).contains("BLOCKED")
    );
    receipt(env, &session, BLOCK);
    audit(env, &session, &[ALLOW, BLOCK]);
    (
        json!({
            "new_session": session_id, "capability": capability, "register": register,
            "snapshot_standalone": snapshot, "first_check_allow": check_allow,
            "consume": consume, "check_block": check_block,
        }),
        session,
    )
}

// Read the event timestamp from the PTY owner. The deadline is for cleanup
// of a broken fixture, not a latency requirement. Never print a transcript.
fn ready(pty: &mut PtySession, offset: usize, signal: &str, prompt: &str) -> Instant {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let at = pty
            .read_event(deadline.saturating_duration_since(Instant::now()))
            .expect("missing startup or editor event");
        assert!(
            pty.output().len() <= 256 * 1024,
            "unexpected terminal output volume"
        );
        if pty.output()[offset..]
            .split_once(signal)
            .is_some_and(|(_, rest)| rest.contains(prompt))
        {
            return at;
        }
    }
}

fn submit(pty: &mut PtySession, command: &str, signal: &str, prompt: &str) {
    let offset = pty.output().len();
    pty.send_line(command);
    ready(pty, offset, signal, prompt);
}

fn shell(
    zsh: &Path,
    image: &Path,
    hooks: &Path,
    version: &str,
    direct_session: &str,
    managed: bool,
) -> u64 {
    let mut env = fixture();
    let home = env.home.clone();
    env.set("TMPDIR", home.to_str().unwrap())
        .set("PATH", "/usr/bin:/bin");
    let (install, prompt) = if managed {
        env.set("STARTUP_BINARY", image.to_str().unwrap())
            .set("STARTUP_VERSION", version)
            .set("STARTUP_INIT", &init_script(image, hooks, version))
            .set("TIRITH_SHELL_DIR", hooks.to_str().unwrap())
            .set("TIRITH_SESSION_ID", direct_session);
        (
            r#"
_startup=$("$STARTUP_BINARY" init --shell zsh) || exit 1
[[ "$_startup" == "$STARTUP_INIT" ]] || exit 1
unset STARTUP_INIT
eval "$_startup" || exit 1
unset _startup
[[ $_TIRITH_BIN == "$STARTUP_BINARY" && -z ${_TIRITH_INIT_VERSION+x} &&
   $TIRITH_INTEGRATION_SHELL == zsh && $TIRITH_INTEGRATION_VERSION == "$STARTUP_VERSION" ]] || exit 1
"#,
            "READY:3:blocks>",
        )
    } else {
        env.unset("TIRITH_SHELL_DIR")
            .unset("TIRITH_SESSION_ID")
            .unset("TIRITH_OFFLINE");
        ("", "READY::>")
    };
    let editor = r#"
setopt prompt_subst
PROMPT='READY:${_TIRITH_RECEIPT_PROTOCOL}:${TIRITH_STATUS}>'
RPROMPT=''
"#;
    fs::write(home.join(".zshrc"), format!("{install}{editor}")).unwrap();
    let mut pty = PtySession::spawn(&env, zsh, &["-d", "-i"]);
    let at = ready(&mut pty, 0, "", prompt);
    let startup = ns(at.duration_since(pty.spawned_at));
    let session = managed.then(|| {
        let session = env.session_id();
        assert!(session != direct_session, "inherited shell session");
        assert!(!env.strict_execution_ledger_path().try_exists().unwrap());
        session
    });
    submit(&mut pty, ALLOW, "START:allowed.", prompt);
    if let Some(session) = session.as_deref() {
        receipt(&env, session, ALLOW);
        submit(&mut pty, BLOCK, "BLOCKED", prompt);
        receipt(&env, session, BLOCK);
        audit(&env, session, &[ALLOW, BLOCK]);

        // ZLE send-break can leave a nonzero status for a bare `exit` to
        // inherit. Prove the protected editor accepts a fresh, exact line
        // after refusal, including its effect and ACK, before owner teardown.
        submit(&mut pty, RECOVERY, "START:recovered.", prompt);
        receipt(&env, session, RECOVERY);
    }
    assert!(
        pty.close_for_latency(Duration::from_secs(10)),
        "natural shell exit and native cleanup required (managed={managed}): {:?}",
        pty.timing_exit
    );
    while pty.read_event(Duration::ZERO).is_some() {}
    let output = pty.output();
    assert!(
        output.len() <= 256 * 1024,
        "unexpected terminal output volume"
    );
    assert!(output.matches("START:allowed.").count() == 1);
    assert!(output.matches("START:recovered.").count() == usize::from(managed));
    assert!(!output.contains("START:refused."));
    assert!(
        !output.contains("TIRITH_EXECUTION_RECEIPT=")
            && !output
                .split(|c: char| !c.is_ascii_hexdigit())
                .any(|run| run.len() >= 64),
        "unexpected receipt material on terminal"
    );
    if let Some(session) = session.as_deref() {
        receipt(&env, session, EXIT);
        audit(&env, session, &[ALLOW, BLOCK, RECOVERY, EXIT]);
    } else {
        assert!(!env.state_home.join("tirith").try_exists().unwrap());
        assert!(!env.data_home.join("tirith").try_exists().unwrap());
    }
    startup
}

#[test]
#[ignore = "advisory native startup observations; needs zsh and a binary-only fallback layout"]
fn startup_components() {
    let env = fixture();
    let zsh = zsh_bin().expect("startup observations require zsh");
    // A private install, outside all workspace-relative packaged hook paths.
    // Copying and fixture construction are deliberately outside every sample.
    let bin = env.home.join("install/bin");
    fs::create_dir_all(&bin).unwrap();
    let image = bin.join("tirith");
    fs::copy(tirith_bin(), &image).unwrap();
    fs::set_permissions(&image, fs::Permissions::from_mode(0o700)).unwrap();
    let image = image.canonicalize().unwrap();
    let (version_ns, version) = complete(direct(&env, &image).arg("--version"), None, 0);
    let version = std::str::from_utf8(&version.stdout)
        .unwrap()
        .strip_prefix("tirith ")
        .and_then(|v| v.strip_suffix('\n'))
        .expect("version frame");
    assert!(
        !version.is_empty()
            && version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
    );
    if std::env::var_os("TIRITH_CERTIFY_BINARY").is_none() {
        assert!(version == env!("CARGO_PKG_VERSION"));
    }
    let (init, sealed) = materialization(&env, &image, version);
    let (helpers, session) = helpers(&env, &image, version);
    let hooks = env.data_home.join("tirith/shell");
    let plain = shell(&zsh, &image, &hooks, version, &session, false);
    let managed = shell(&zsh, &image, &hooks, version, &session, true);
    let after = verified_bundle(&hooks, &sealed.expected);
    assert!(
        sealed
            .files
            .iter()
            .zip(&after)
            .all(|(a, b)| !replaced(a, b)),
        "managed activation replaced a sealed hook"
    );
    let report = json!({
        "schema_version": 1, "shell": "zsh", "mode": "offline_v3_blocking",
        "version_spawn_to_completion_ns": version_ns,
        "init": init,
        "driver_child_spawn_to_completion_ns": helpers,
        "pty_spawn_to_prompt_ns": {"no_activation": plain, "managed": managed},
    });
    println!("\nTIRITH_STARTUP_COMPONENTS {report}");
}
