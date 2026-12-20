//! Rust-native PTY conformance harness: spawns a disposable interactive shell
//! through a real pseudo-terminal (`portable-pty`), sources a tirith hook,
//! sends commands + Enter, reads terminal output, and lets the caller assert
//! invariants — no dependency on the flaky external `expect` tool. Substrate
//! for the hook conformance contract (`docs/shell-hook-conformance.md`,
//! `tests/shell_conformance.rs`).
//!
//! Hermetic: every session points `HOME`/`XDG_*` at fresh temp dirs, so a test
//! never touches real tirith state. The hook shells out to `tirith check`,
//! which may do a background threat-DB refresh, so tests must not assert on
//! network behaviour. Helpers return `None` / early-return when a shell is
//! missing — `cargo test` stays green on a machine without bash/fish/etc.

#![cfg(unix)]
// Each integration test file is its own crate, so a shared support module
// inevitably has items a given file does not touch.
#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) mod fixture_helpers;
mod owned;
use std::thread;
use std::time::{Duration, Instant};

use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use tempfile::TempDir;

/// A writer shared between the reader thread (terminal-query answers) and the
/// test driver (commands); each side writes a complete sequence under the lock
/// so the two never interleave on the PTY master.
type SharedWriter = Arc<Mutex<std::fs::File>>;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) fn live_member(pid: i32, leader: i32) -> std::io::Result<bool> {
    owned::live_member(pid, leader)
}

/// Certification overrides are paired to prevent combining a shipped binary
/// with repository hook assets accidentally. Explicit invalid overrides fail.
fn candidate_paths() -> Option<(PathBuf, PathBuf)> {
    match (
        std::env::var_os("TIRITH_CERTIFY_BINARY"),
        std::env::var_os("TIRITH_CERTIFY_HOOK_DIR"),
    ) {
        (None, None) => None,
        (Some(binary), Some(hooks)) => {
            let binary = PathBuf::from(binary);
            let hooks = PathBuf::from(hooks);
            assert!(
                binary.is_absolute() && binary.is_file(),
                "certification binary must be an existing absolute file"
            );
            assert_eq!(
                binary.file_name().and_then(|s| s.to_str()),
                Some("tirith"),
                "certification binary must be named tirith for hook PATH resolution"
            );
            assert!(
                hooks.is_absolute() && hooks.is_dir(),
                "certification hook directory must be an existing absolute directory"
            );
            Some((binary, hooks))
        }
        _ => panic!("TIRITH_CERTIFY_BINARY and TIRITH_CERTIFY_HOOK_DIR must be set together"),
    }
}

fn selected_shell(family: &str, candidate: Option<PathBuf>) -> Option<PathBuf> {
    let key = format!("TIRITH_CERTIFY_{}", family.to_ascii_uppercase());
    let candidate = match std::env::var_os(key) {
        Some(path) => {
            let path = PathBuf::from(path);
            assert!(
                path.is_absolute() && path.is_file(),
                "explicit certification shell must be an existing absolute file"
            );
            Some(path)
        }
        None => candidate,
    };
    if std::env::var("TIRITH_CERTIFY_SHELLS")
        .unwrap_or_default()
        .split(',')
        .any(|value| value == family)
    {
        assert!(
            candidate.is_some(),
            "required certification shell {family} is unavailable"
        );
    }
    candidate
}

/// Hook from the exact candidate bundle in certification mode, otherwise the
/// embedded repository copy used by ordinary development tests.
pub fn embedded_hook(file: &str) -> PathBuf {
    assert!(
        Path::new(file).components().count() == 1,
        "hook name must be a basename"
    );
    let path = candidate_paths()
        .map(|(_, hooks)| hooks)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets/shell/lib"))
        .join(file);
    assert!(
        path.is_file(),
        "candidate hook is unavailable: {}",
        path.display()
    );
    path
}

/// Fixed loader beside the candidate bundle's lib directory. A separate
/// accessor keeps embedded_hook basename-only instead of admitting traversal.
pub fn embedded_loader() -> PathBuf {
    let root = candidate_paths()
        .map(|(_, hooks)| {
            assert_eq!(
                hooks.file_name().and_then(|name| name.to_str()),
                Some("lib"),
                "candidate hooks must use the packaged lib directory"
            );
            hooks
                .parent()
                .expect("absolute packaged lib has a parent")
                .to_path_buf()
        })
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("assets/shell"));
    let loader = root.join("tirith.sh");
    assert!(loader.is_file(), "candidate source loader is unavailable");
    loader
}

/// Path to the freshly-built `tirith` binary under test.
pub fn tirith_bin() -> PathBuf {
    candidate_paths()
        .map(|(binary, _)| binary)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_tirith")))
}

/// Directory of the freshly-built `tirith` binary. The hooks resolve `tirith`
/// by NAME, but cargo doesn't put `target/<profile>/` on `PATH` for integration
/// tests (only `CARGO_BIN_EXE_tirith`), so the harness prepends this itself (see
/// [`PtySession::spawn`]); otherwise `command tirith` exits 127 → false block.
pub fn tirith_bin_dir() -> PathBuf {
    tirith_bin()
        .parent()
        .expect("CARGO_BIN_EXE_tirith must have a parent directory")
        .to_path_buf()
}

/// Locate a modern bash (>= 5). macOS's `/bin/bash` is 3.2 (too old for enter
/// mode); checks the Homebrew paths and whatever's on `PATH`. `None` ⇒ skip.
pub fn modern_bash() -> Option<PathBuf> {
    if std::env::var_os("TIRITH_CERTIFY_BASH").is_some() {
        let path = selected_shell("bash", None).unwrap();
        assert!(
            bash_major_version(&path).is_some_and(|version| version >= 5),
            "certification Bash must be >= 5"
        );
        return Some(path);
    }
    let mut candidates: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin/bash"),
        PathBuf::from("/usr/local/bin/bash"),
    ];
    // Whatever `bash` resolves to on PATH — may already be modern.
    if let Ok(out) = Command::new("sh").args(["-c", "command -v bash"]).output() {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                candidates.push(PathBuf::from(p));
            }
        }
    }
    selected_shell(
        "bash",
        candidates
            .into_iter()
            .find(|p| p.exists() && bash_major_version(p).map(|v| v >= 5).unwrap_or(false)),
    )
}

/// Parse the major version of the bash binary at `path`.
pub fn bash_major_version(path: &Path) -> Option<u32> {
    let out = Command::new(path).arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let first = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    let marker = "version ";
    let idx = first.find(marker)?;
    let rest = &first[idx + marker.len()..];
    rest.split('.').next()?.trim().parse::<u32>().ok()
}

/// Read the full `$BASH_VERSION` string at `path`. The capability cache is keyed
/// on this exact string (not the differently-formatted `bash --version` banner),
/// so a test seeding a cache must use this value.
pub fn bash_version_string(path: &Path) -> Option<String> {
    let out = Command::new(path)
        .args(["-c", "printf '%s' \"$BASH_VERSION\""])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

/// Locate a fish shell. Returns `None` when fish is not installed.
pub fn fish_bin() -> Option<PathBuf> {
    if std::env::var_os("TIRITH_CERTIFY_FISH").is_some() {
        return selected_shell("fish", None);
    }
    let out = Command::new("sh").args(["-c", "command -v fish"]).output();
    let Ok(out) = out else {
        return selected_shell("fish", None);
    };
    if !out.status.success() {
        return selected_shell("fish", None);
    }
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if p.is_empty() {
        selected_shell("fish", None)
    } else {
        selected_shell("fish", Some(PathBuf::from(p)))
    }
}

/// Locate a zsh shell. Returns `None` when zsh is not installed.
pub fn zsh_bin() -> Option<PathBuf> {
    if std::env::var_os("TIRITH_CERTIFY_ZSH").is_some() {
        return selected_shell("zsh", None);
    }
    let mut candidates = vec![PathBuf::from("/bin/zsh"), PathBuf::from("/usr/bin/zsh")];
    if let Ok(out) = Command::new("sh").args(["-c", "command -v zsh"]).output() {
        if out.status.success() {
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !path.is_empty() {
                candidates.push(PathBuf::from(path));
            }
        }
    }
    selected_shell("zsh", candidates.into_iter().find(|path| path.is_file()))
}

/// A fresh, fully-isolated environment for one PTY session: holds the temp dirs
/// alive and exposes the env var map for the spawned shell. Drop cleans up.
/// The root outlives every actual PTY owner, including an unwinding caller.
struct Fixture {
    root: Option<TempDir>,
    failed: AtomicBool,
    emit_ownership: bool,
    reports: Mutex<Vec<serde_json::Value>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if self.failed.load(Ordering::Acquire) || thread::panicking() {
            if let Some(root) = self.root.take() {
                let retained = root.keep();
                if self.emit_ownership {
                    eprintln!("TIRITH_PTY_FIXTURE_RETAINED {}", retained.display());
                }
            }
        }
    }
}

pub struct IsolatedEnv {
    fixture: Arc<Fixture>,
    pub home: PathBuf,
    pub state_home: PathBuf,
    pub data_home: PathBuf,
    pub config_home: PathBuf,
    /// A scratch directory the test may use as the shell's cwd.
    pub workdir: PathBuf,
    env: HashMap<String, String>,
    // PID identifies which fixture capability supplies the observed session.
    // It is never used to signal a process.
    shell_pid: Cell<Option<u32>>,
    loaded_session_id: RefCell<Option<String>>,
}

impl IsolatedEnv {
    /// Build a fresh isolated environment with all XDG dirs under one temp root.
    pub fn new() -> Self {
        let root = tempfile::tempdir().expect("pty harness: tempdir");
        let base = root.path();
        let home = base.join("home");
        let state_home = base.join("state");
        let data_home = base.join("data");
        let config_home = base.join("config");
        let workdir = base.join("work");
        for d in [&home, &state_home, &data_home, &config_home, &workdir] {
            std::fs::create_dir_all(d).expect("pty harness: create dir");
        }

        let mut env = HashMap::new();
        env.insert("HOME".to_string(), home.display().to_string());
        env.insert(
            "XDG_STATE_HOME".to_string(),
            state_home.display().to_string(),
        );
        env.insert("XDG_DATA_HOME".to_string(), data_home.display().to_string());
        env.insert(
            "XDG_CONFIG_HOME".to_string(),
            config_home.display().to_string(),
        );
        env.insert("TERM".to_string(), "xterm-256color".to_string());
        // An inherited correlation ID deliberately exercises fresh-hook
        // isolation. Receipt assertions use the ID actually registered by the
        // spawned shell, never this parent value.
        use std::sync::atomic::{AtomicU64, Ordering};
        static SESSION_COUNTER: AtomicU64 = AtomicU64::new(0);
        env.insert(
            "TIRITH_SESSION_ID".to_string(),
            format!(
                "pty-conformance-{}-{}",
                std::process::id(),
                SESSION_COUNTER.fetch_add(1, Ordering::Relaxed)
            ),
        );
        // Audit log off: tests assert on terminal behaviour, not the log.
        env.insert("TIRITH_LOG".to_string(), "0".to_string());
        // Delivery evidence must not depend on DNS/HTTP enrichment or a
        // background ThreatDB refresh, including package certification runs.
        env.insert("TIRITH_OFFLINE".to_string(), "1".to_string());
        if let Some((_, hooks)) = candidate_paths() {
            env.insert(
                "TIRITH_SHELL_DIR".into(),
                hooks
                    .parent()
                    .expect("candidate lib directory has a parent")
                    .display()
                    .to_string(),
            );
        }

        Self {
            fixture: Arc::new(Fixture {
                root: Some(root),
                failed: AtomicBool::new(false),
                emit_ownership: true,
                reports: Mutex::new(Vec::new()),
            }),
            home,
            state_home,
            data_home,
            config_home,
            workdir,
            env,
            shell_pid: Cell::new(None),
            loaded_session_id: RefCell::new(None),
        }
    }

    /// Keep native ownership, cleanup checks and failure retention, but don't
    /// include fixture paths, processes or session IDs in latency diagnostics.
    pub(super) fn for_latency() -> Self {
        let mut env = Self::new();
        Arc::get_mut(&mut env.fixture).unwrap().emit_ownership = false;
        let bin = tirith_bin_dir();
        let path = format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", bin.to_str().unwrap());
        env.set("PATH", &path).unset("TIRITH_LOG");
        env
    }

    /// Set (or override) an env var for the spawned shell.
    pub fn set(&mut self, key: &str, val: &str) -> &mut Self {
        self.env.insert(key.to_string(), val.to_string());
        self
    }

    /// Remove an env var so the spawned shell does not inherit it.
    pub fn unset(&mut self, key: &str) -> &mut Self {
        self.env.remove(key);
        self
    }

    /// Observe the session that this actual spawned shell registered. This is
    /// test metadata, not a capability or an execution-proof shortcut: the
    /// conformance assertions still independently inspect the durable ledger.
    pub fn session_id(&self) -> String {
        if let Some(id) = self.loaded_session_id.borrow().as_ref() {
            return id.clone();
        }
        let pid = self
            .shell_pid
            .get()
            .expect("pty harness: spawned shell PID");
        let directory = self.state_home.join("tirith/sessions/execution-receipts");
        let mut matching = Vec::new();
        for entry in std::fs::read_dir(directory).expect("registered shell capability directory") {
            let path = entry.expect("capability directory entry").path();
            if path.extension().and_then(|part| part.to_str()) != Some("capability") {
                continue;
            }
            let metadata = std::fs::symlink_metadata(&path).expect("capability metadata");
            assert!(metadata.is_file() && metadata.len() <= 16 * 1024);
            let mut bytes = Vec::new();
            std::fs::File::open(path)
                .expect("read fixture capability")
                .take(16 * 1024 + 1)
                .read_to_end(&mut bytes)
                .unwrap();
            assert!(bytes.len() <= 16 * 1024);
            let value: serde_json::Value =
                serde_json::from_slice(&bytes).expect("fixture capability must be valid JSON");
            if value["shell_pid"].as_u64() == Some(u64::from(pid)) {
                let id = value["session_id"].as_str().expect("registered session ID");
                assert!(!id.is_empty() && id.len() <= 128);
                assert!(id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
                matching.push(id.to_owned());
            }
        }
        assert_eq!(
            matching.len(),
            1,
            "exactly one capability for the spawned shell"
        );
        let id = matching.pop().unwrap();
        assert!(
            Some(&id) != self.env.get("TIRITH_SESSION_ID"),
            "a fresh hook must not reuse the injected parent session ID"
        );
        *self.loaded_session_id.borrow_mut() = Some(id.clone());
        id
    }

    /// Fixed-slot execution ledger created by protocol-v3 receipt consumption.
    pub fn strict_execution_ledger_path(&self) -> PathBuf {
        self.state_home
            .join("tirith/sessions")
            .join(format!("{}.execution", self.session_id()))
    }

    /// Session record written by `session_warnings`. This is where a deletion
    /// OBSERVATION lands (`typed_events`), which is a different store from the
    /// execution ledger above: correlation rules such as `MassFileDeletion` read
    /// this ring, not the receipt ledger.
    pub fn session_record_path(&self) -> PathBuf {
        self.state_home
            .join("tirith/sessions")
            .join(format!("{}.json", self.session_id()))
    }

    /// Path to the persisted bash safe-mode flag (the hook writes it on enter-mode
    /// degrade, so a test can assert a visible degrade also persisted).
    pub fn bash_safe_mode_flag(&self) -> PathBuf {
        self.state_home.join("tirith").join("bash-safe-mode")
    }

    /// Path to the bash enter-mode capability cache for this environment.
    pub fn bash_enter_capability_file(&self) -> PathBuf {
        self.state_home.join("tirith").join("bash-enter-capability")
    }

    /// Seed the bash enter-mode capability cache (#111) with `verdict`
    /// (`works`/`broken`/`inconclusive`) to pin the hook's enter-vs-preexec
    /// decision. `bash_version`/`bash_path` must match the spawned shell's exact
    /// `$BASH_VERSION`/`$BASH` or the hook treats the cache as stale (also useful
    /// to test); pass the same path used for [`PtySession::spawn`].
    pub fn seed_bash_enter_capability(&self, verdict: &str, bash_version: &str, bash_path: &Path) {
        let path = self.bash_enter_capability_file();
        std::fs::create_dir_all(path.parent().expect("capability cache parent"))
            .expect("pty harness: create state dir");
        // Schema 3 mirrors `CACHE_SCHEMA` (repo-0211 binds mtime+size).
        // tirith_version is blank: the hook only enforces it when a sibling
        // `.hooks-version` exists, which the harness (sourcing the hook
        // directly) does not create.
        let fingerprint = std::fs::metadata(bash_path)
            .ok()
            .and_then(|m| {
                let secs = m
                    .modified()
                    .ok()?
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()?;
                Some(format!("{}:{}", secs.as_secs(), m.len()))
            })
            .unwrap_or_default();
        let body = format!(
            "schema=3\ntirith_version=\nshell=bash\nbash_version={bash_version}\n\
             bash_path={}\nbash_fingerprint={}\nenter_capability={verdict}\n\
             reason=seeded by pty conformance harness\n",
            bash_path.display(),
            fingerprint
        );
        std::fs::write(&path, body).expect("pty harness: write capability cache");
    }
}

impl Default for IsolatedEnv {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) const LEDGER_SLOT_SIZE: u64 = 4 * 1024 * 1024;
const LEDGER_MAGIC: &[u8; 8] = b"TIRXST02";

#[derive(Debug)]
pub(super) enum LedgerFrameError {
    Truncated,
    Magic,
    Length,
    Digest,
}

/// Read only the occupied part of each fixed slot. The caller decides whether
/// both frames are required, and how to decode and rank checksummed payloads.
pub(super) fn ledger_frames<T>(
    path: &Path,
    mut decode: impl FnMut(u64, &[u8], &[u8]) -> T,
) -> [Result<T, LedgerFrameError>; 2] {
    use sha2::{Digest as _, Sha256};
    use std::io::{Seek, SeekFrom};

    let mut file = std::fs::File::open(path).expect("strict execution ledger");
    let size = file.metadata().unwrap().len();
    let mut payload = Vec::new();
    [0, LEDGER_SLOT_SIZE].map(|offset| {
        let mut header = [0; 48];
        let start = offset + header.len() as u64;
        if size < start {
            return Err(LedgerFrameError::Truncated);
        }
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.read_exact(&mut header).unwrap();
        if &header[..8] != LEDGER_MAGIC {
            return Err(LedgerFrameError::Magic);
        }
        let len = u64::from_le_bytes(header[8..16].try_into().unwrap());
        if !(1..=LEDGER_SLOT_SIZE - header.len() as u64).contains(&len) {
            return Err(LedgerFrameError::Length);
        }
        if size < start + len {
            return Err(LedgerFrameError::Truncated);
        }
        payload.resize(len as usize, 0);
        file.read_exact(&mut payload).unwrap();
        if Sha256::digest(&payload)[..] != header[16..] {
            return Err(LedgerFrameError::Digest);
        }
        Ok(decode(offset, &header[16..], &payload))
    })
}

/// A torn inactive update: both payloads decode, but the higher generation
/// must never be eligible for selection.
pub(super) fn damaged_inactive_ledger() -> tempfile::NamedTempFile {
    use sha2::{Digest as _, Sha256};
    use std::io::{Seek, SeekFrom};

    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.as_file().set_len(2 * LEDGER_SLOT_SIZE).unwrap();
    for (offset, generation) in [(0, 1), (LEDGER_SLOT_SIZE, 2)] {
        let payload = serde_json::to_vec(&serde_json::json!({
            "schema_version": tirith_core::execution_state::EXECUTION_LEDGER_SCHEMA_VERSION,
            "session_id": "fixture", "instance_id": "ledger-fixture",
            "legacy_projection_sha256": null, "legacy_imported_unix_ms": 1,
            "generation": generation, "confirmed": [], "unresolved": []
        }))
        .unwrap();
        let mut digest = Sha256::digest(&payload);
        if offset != 0 {
            digest[0] ^= 1;
        }
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(LEDGER_MAGIC).unwrap();
        file.write_all(&(payload.len() as u64).to_le_bytes())
            .unwrap();
        file.write_all(&digest).unwrap();
        file.write_all(&payload).unwrap();
    }
    file
}

/// Answer the terminal-capability queries a shell emits at startup. Fish 4.x
/// probes DA1, cursor position, OSC 11, kitty-keyboard and XTGETTCAP; unanswered
/// in a bare PTY it blocks in startup forever, so this writes minimal honest
/// replies. Harmless for bash (which doesn't issue these), so always installed.
fn answer_terminal_queries(writer: &SharedWriter, data: &[u8]) {
    let contains = |needle: &[u8]| -> bool {
        !needle.is_empty() && data.windows(needle.len()).any(|w| w == needle)
    };
    let mut answer: Vec<u8> = Vec::new();
    // DA1: report as a plain VT100 with advanced video option.
    if contains(b"\x1b[0c") || contains(b"\x1b[c") || contains(b"\x1b[>0c") {
        answer.extend_from_slice(b"\x1b[?1;2c");
    }
    // OSC 11: background colour — answer "black".
    if contains(b"\x1b]11;?") {
        answer.extend_from_slice(b"\x1b]11;rgb:0000/0000/0000\x1b\\");
    }
    // Cursor position report: claim row 1, column 1.
    if contains(b"\x1b[6n") {
        answer.extend_from_slice(b"\x1b[1;1R");
    }
    // Kitty keyboard protocol query: report "not supported".
    if contains(b"\x1b[?u") {
        answer.extend_from_slice(b"\x1b[?0u");
    }
    // XTGETTCAP: reply with an empty/invalid capability response.
    if contains(b"\x1bP+q") {
        answer.extend_from_slice(b"\x1bP0+r\x1b\\");
    }
    if !answer.is_empty() {
        if let Ok(mut w) = writer.lock() {
            let _ = w.write_all(&answer);
            let _ = w.flush();
        }
    }
}

/// A live shell running inside a PTY. `send`/`expect`/`drain` drive it;
/// `output()` returns all read so far. Killed on `Drop` as a backstop, but
/// callers should still [`PtySession::close`] for a clean exit.
#[derive(Default, Clone, serde::Serialize)]
struct ReaderEnd {
    native_eof: bool,
    error: Option<String>,
}

#[derive(Debug, PartialEq)]
pub(super) enum TimingExit {
    Unproved,
    Natural,
    ForcedAfterLeaderAndEof,
}

pub struct PtySession {
    writer: Option<SharedWriter>,
    master: Option<Box<dyn portable_pty::MasterPty + Send>>,
    child: owned::Leader,
    fixture: Arc<Fixture>,
    reader: Option<thread::JoinHandle<()>>,
    reader_done: mpsc::Receiver<ReaderEnd>,
    reader_end: Option<ReaderEnd>,
    reader_stop: Arc<AtomicBool>,
    pub(super) spawned_at: Instant,
    rx: mpsc::Receiver<(Instant, Vec<u8>)>,
    buf: String,
    output_closed: bool,
    closed: bool,
    id: String,
    cleanup_passed: bool,
    pub(super) timing_exit: TimingExit,
}

/// How long any single `expect` may wait WITHOUT NEW OUTPUT before failing.
/// Hook commands spawn the debug `tirith` binary and can be descheduled behind
/// the other PTY tests for tens of seconds on high-core builders.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// An absolute ceiling on any single `expect`, so a wedged session cannot hang
/// the suite even though the idle deadline keeps resetting. Generous on
/// purpose: it is a backstop, not the thing that decides a test's verdict.
const MAX_TOTAL_WAIT: Duration = Duration::from_secs(180);

fn clone_master_file(master: &dyn portable_pty::MasterPty) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    let original = master
        .as_raw_fd()
        .ok_or_else(|| std::io::Error::other("native PTY FD missing"))?;
    // The master object retains original throughout this call. fcntl creates
    // a new owned descriptor; no sampled or borrowed descriptor is closed.
    let duplicate = unsafe { libc::fcntl(original, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(duplicate) })
}

impl PtySession {
    /// Spawn `program` with `args` in a fresh PTY under `env` (cwd = `workdir`).
    pub fn spawn(env: &IsolatedEnv, program: &Path, args: &[&str]) -> Self {
        Self::spawn_with_setup(env, program, args, || {})
    }

    fn spawn_with_setup(
        env: &IsolatedEnv,
        program: &Path,
        args: &[&str],
        after_spawn: impl FnOnce(),
    ) -> Self {
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: 40,
                cols: 100,
                pixel_width: 0,
                pixel_height: 0,
            })
            .expect("pty harness: openpty");

        let mut cmd = CommandBuilder::new(program);
        for a in args {
            cmd.arg(a);
        }
        // Clean slate + only the isolated env, so the developer's `_TIRITH_*` /
        // bash-mode / SSH_* vars don't leak in.
        cmd.env_clear();
        // PATH must survive (coreutils, shells) and PREPEND the tirith under
        // test: the hooks resolve `tirith` by name, cargo doesn't put
        // `target/<profile>/` on PATH, and a missing tirith → exit 127 → false
        // block. Prepending wins over any stale installed copy.
        if !env.env.contains_key("PATH") {
            let parent_path = std::env::var("PATH").unwrap_or_default();
            let path = if parent_path.is_empty() {
                tirith_bin_dir().display().to_string()
            } else {
                format!("{}:{}", tirith_bin_dir().display(), parent_path)
            };
            cmd.env("PATH", path);
        }
        for (k, v) in &env.env {
            cmd.env(k, v);
        }
        cmd.cwd(&env.workdir);

        owned::require_reaper().expect("pty harness: waitable child contract");
        // Configure the shared open-file description before any child exists.
        // Reader shutdown can therefore be bounded without closing a numeric
        // descriptor from a different thread or retrying an ambiguous close.
        let fd = pair
            .master
            .as_raw_fd()
            .expect("pty harness: native master FD");
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(
            flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0
        );
        let id = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = mpsc::channel();
        let (done_tx, reader_done) = mpsc::channel();
        let reader_stop = Arc::new(AtomicBool::new(false));
        let fixture = Arc::clone(&env.fixture);
        let spawned_at = Instant::now();
        let child = pair
            .slave
            .spawn_command(cmd)
            .expect("pty harness: spawn shell");
        drop(pair.slave);
        // Establish the RAII owner before any subsequent fallible setup.
        let mut session = Self {
            writer: None,
            master: Some(pair.master),
            child: owned::Leader::new(child),
            fixture,
            reader: None,
            reader_done,
            reader_end: None,
            reader_stop,
            spawned_at,
            rx,
            buf: String::new(),
            output_closed: false,
            closed: false,
            id,
            cleanup_passed: false,
            timing_exit: TimingExit::Unproved,
        };
        if session.fixture.emit_ownership {
            eprintln!(
                "TIRITH_PTY_OWNED_BEGIN {}",
                serde_json::json!({"schema_version":1,
                "id":session.id,"pid":session.child.pid,"scope":"original_owned_pty_session",
                "fixture_root":session.fixture.root.as_ref().map(|root| root.path())})
            );
        }
        assert!(
            session.child.valid_group(),
            "pty harness: native original session/group required"
        );
        after_spawn();
        env.shell_pid.set(Some(session.child.pid as u32));
        *env.loaded_session_id.borrow_mut() = None;
        // portable-pty's UnixMasterWriter Drop writes newline/EOT. Fresh
        // owned CLOEXEC File duplicates release this PTY without injecting
        // further input during teardown, including failure/unwind paths.
        let writer = Arc::new(Mutex::new(
            clone_master_file(session.master.as_ref().unwrap().as_ref())
                .expect("pty harness: writer handle"),
        ));
        session.writer = Some(Arc::clone(&writer));
        let mut reader = clone_master_file(session.master.as_ref().unwrap().as_ref())
            .expect("pty harness: reader handle");
        drop(session.master.take());
        let stop = Arc::clone(&session.reader_stop);
        session.reader = Some(
            thread::Builder::new()
                .name("tirith-pty-reader".into())
                .spawn(move || {
                    use std::os::fd::AsRawFd;
                    let mut input = libc::pollfd {
                        fd: reader.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let mut outcome = ReaderEnd::default();
                    let mut chunk = [0u8; 4096];
                    let mut total = 0usize;
                    while !stop.load(Ordering::Acquire) {
                        match reader.read(&mut chunk) {
                            Ok(0) => {
                                outcome.native_eof = true;
                                break;
                            }
                            Ok(n) => {
                                let at = Instant::now();
                                total += n;
                                if total > 8 * 1024 * 1024 {
                                    outcome.error = Some("PTY transcript bound exceeded".into());
                                    break;
                                }
                                answer_terminal_queries(&writer, &chunk[..n]);
                                if tx.send((at, chunk[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                // Wake on input, not on a timer tick. The timeout only
                                // bounds cancellation when the terminal stays silent.
                                // SAFETY: one pollfd, owned reader alive throughout.
                                if unsafe { libc::poll(&mut input, 1, 20) } < 0 {
                                    let error = std::io::Error::last_os_error();
                                    if error.kind() != std::io::ErrorKind::Interrupted {
                                        outcome.error = Some(error.to_string());
                                        break;
                                    }
                                }
                            }
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                                continue
                            }
                            // Unix PTY masters report EIO when the final slave closes.
                            Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                                outcome.native_eof = true;
                                break;
                            }
                            Err(error) => {
                                outcome.error = Some(error.to_string());
                                break;
                            }
                        }
                    }
                    // Close both cloned descriptors before acknowledging completion.
                    drop(reader);
                    drop(writer);
                    let _ = done_tx.send(outcome);
                })
                .expect("pty harness: reader thread"),
        );
        session
    }

    /// Append just one read, preserving its observation time even if the
    /// caller was descheduled or the next prompt is already queued.
    pub(super) fn read_event(&mut self, timeout: Duration) -> Option<Instant> {
        match self.rx.recv_timeout(timeout) {
            Ok((at, bytes)) => {
                self.buf.push_str(&String::from_utf8_lossy(&bytes));
                Some(at)
            }
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => {
                self.output_closed = true;
                None
            }
        }
    }

    /// Pull available output into the buffer, blocking at most `slice` for the
    /// first chunk.
    fn pump(&mut self, slice: Duration) {
        let _ = self.read_event(slice);
        // Greedily absorb any further queued chunks.
        while let Ok((_, bytes)) = self.rx.try_recv() {
            self.buf.push_str(&String::from_utf8_lossy(&bytes));
        }
    }

    fn lock_writer(&self) -> std::sync::MutexGuard<'_, std::fs::File> {
        self.writer
            .as_ref()
            .expect("live PTY writer")
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Sample the receipt prompt's line discipline, not the shell editor's.
    /// Send exactly one terminator: a second byte could reach the next editor.
    pub(super) fn prompt_enter(&self) -> u8 {
        use std::os::fd::AsRawFd;

        let writer = self.lock_writer();
        let mut mode = std::mem::MaybeUninit::<libc::termios>::uninit();
        let mode = loop {
            // SAFETY: the guard holds the master open and tcgetattr initializes
            // the termios output on success only.
            if unsafe { libc::tcgetattr(writer.as_raw_fd(), mode.as_mut_ptr()) } == 0 {
                break unsafe { mode.assume_init() };
            }
            let error = std::io::Error::last_os_error();
            assert!(
                error.kind() == std::io::ErrorKind::Interrupted,
                "pty harness: read prompt mode: {error}"
            );
        };
        // Enter is CR. In canonical mode it must become NL to release
        // the line. Zsh can swap both bytes; other editors disable ICRNL.
        let canonical = mode.c_lflag & libc::ICANON != 0;
        if mode.c_iflag & libc::IGNCR == 0 && (!canonical || mode.c_iflag & libc::ICRNL != 0) {
            b'\r'
        } else {
            assert!(
                !canonical || mode.c_iflag & libc::INLCR == 0,
                "pty harness: neither CR nor LF terminates the prompt line"
            );
            b'\n'
        }
    }

    /// Write raw bytes to the shell's stdin (the PTY master).
    pub fn send_raw(&mut self, bytes: &[u8]) {
        let mut w = self.lock_writer();
        w.write_all(bytes).expect("pty harness: write to pty");
        w.flush().expect("pty harness: flush pty");
    }

    /// Type `line` + a carriage return (`\r`, not `\n`, is what Enter sends and
    /// what the hooks bind).
    pub fn send_line(&mut self, line: &str) {
        let mut s = line.to_string();
        s.push('\r');
        self.send_raw(s.as_bytes());
    }

    /// Block until `needle` appears in cumulative output (panic on timeout),
    /// returning the full captured output.
    pub fn expect(&mut self, needle: &str) -> String {
        self.expect_within(needle, DEFAULT_TIMEOUT)
    }

    /// Like [`PtySession::expect`] but with a caller-chosen deadline.
    ///
    /// The deadline is an IDLE one: it measures time since the shell last
    /// produced a byte, not total elapsed time. These tests drive a real
    /// interactive bash whose hook shells out to `tirith`, and the whole
    /// workspace suite runs 35 test binaries at once, so a total deadline
    /// measures how loaded the machine is rather than whether the shell is
    /// making progress. That is what made
    /// `bash_enter_degradation_is_visible_not_silent` fail under a parallel run
    /// while passing every time on its own. An idle deadline still catches the
    /// failure that matters, a shell that has genuinely stopped responding,
    /// and `MAX_TOTAL_WAIT` keeps a wedged session from hanging the suite.
    pub fn expect_within(&mut self, needle: &str, timeout: Duration) -> String {
        let started = Instant::now();
        let mut last_progress = started;
        let mut seen = self.buf.len();
        loop {
            if self.buf.contains(needle) {
                return self.buf.clone();
            }
            if self.buf.len() != seen {
                seen = self.buf.len();
                last_progress = Instant::now();
            }
            if last_progress.elapsed() >= timeout || started.elapsed() >= MAX_TOTAL_WAIT {
                panic!(
                    "pty harness: no output for {:?} (total {:?}) waiting for {:?}\n\
                     ---- captured output ----\n{}\n-------------------------",
                    timeout,
                    started.elapsed(),
                    needle,
                    self.buf.trim_end()
                );
            }
            if self.output_closed && self.rx.try_recv().is_err() {
                panic!(
                    "pty harness: shell exited before {:?} appeared\n\
                     ---- captured output ----\n{}\n-------------------------",
                    needle,
                    self.buf.trim_end()
                );
            }
            self.pump(Duration::from_millis(100));
        }
    }

    /// Block until ANY of `needles` appears, returning the captured output; on
    /// timeout (or the shell exiting) returns what was captured WITHOUT panicking
    /// so the caller can assert with a domain message. Use this (not
    /// [`PtySession::wait_idle`]) when waiting on output from a command whose hook
    /// shells out to `tirith` — `wait_idle` would return mid-subprocess (the
    /// no-output race on [`wait_for_marker`]). Like [`PtySession::expect_within`],
    /// `timeout` is an idle deadline: output progress resets it, while
    /// [`MAX_TOTAL_WAIT`] still bounds a continuously noisy or wedged session.
    pub fn expect_any(&mut self, needles: &[&str], timeout: Duration) -> String {
        let started = Instant::now();
        let mut last_progress = started;
        let mut seen = self.buf.len();
        loop {
            if needles.iter().any(|n| self.buf.contains(n)) {
                return self.buf.clone();
            }
            if self.buf.len() != seen {
                seen = self.buf.len();
                last_progress = Instant::now();
            }
            if last_progress.elapsed() >= timeout || started.elapsed() >= MAX_TOTAL_WAIT {
                return self.buf.clone();
            }
            if self.output_closed && self.rx.try_recv().is_err() {
                return self.buf.clone();
            }
            self.pump(Duration::from_millis(100));
        }
    }

    /// Return `true` if `needle` appears anywhere in output within `timeout`,
    /// `false` otherwise. Never panics — use to assert a marker is *absent*.
    pub fn appears_within(&mut self, needle: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.buf.contains(needle) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            self.pump(Duration::from_millis(100));
        }
    }

    /// Passively collect output for `dur`, then return everything captured.
    pub fn drain(&mut self, dur: Duration) -> String {
        let deadline = Instant::now() + dur;
        while Instant::now() < deadline {
            self.pump(Duration::from_millis(100));
        }
        self.buf.clone()
    }

    /// All output captured from the shell so far.
    pub fn output(&self) -> &str {
        &self.buf
    }

    /// Discard captured output so a later [`PtySession::expect`] can't match an
    /// earlier command's echo.
    pub fn clear_buffer(&mut self) {
        self.buf.clear();
    }

    /// Block until no new output for `quiet` consecutively (bounded by `max`) —
    /// the "shell settled" signal, more robust than a fixed sleep.
    pub fn wait_idle(&mut self, quiet: Duration, max: Duration) -> String {
        let hard_deadline = Instant::now() + max;
        loop {
            let before = self.buf.len();
            self.pump(quiet);
            let settled = self.buf.len() == before;
            if settled || Instant::now() >= hard_deadline {
                return self.buf.clone();
            }
        }
    }

    /// Normal close requires separate output, reader, owner and native-session
    /// evidence. EOF never implies process exit, and no wait reaps early.
    pub fn close(&mut self) {
        self.finish(true);
        assert!(
            self.cleanup_passed,
            "pty harness: native cleanup incomplete; fixture retained"
        );
    }

    // A forced stop can satisfy conformance ownership, never timing admission.
    pub(super) fn close_for_latency(&mut self, grace: Duration) -> bool {
        self.close_observing_exit(grace, None)
    }

    pub(super) fn close_observing_exit(
        &mut self,
        grace: Duration,
        after_snapshot: Option<owned::SnapshotHook<'_>>,
    ) -> bool {
        self.finish_with_grace(Some(grace), after_snapshot);
        self.timing_exit == TimingExit::Natural && self.cleanup_passed
    }

    #[cfg(test)]
    pub(super) fn reader_release_check(&self) -> impl FnOnce(&Self) + 'static {
        let writer = Arc::downgrade(self.writer.as_ref().expect("live PTY writer"));
        let reader = Arc::downgrade(&self.reader_stop);
        move |session| {
            assert!(reader.ptr_eq(&Arc::downgrade(&session.reader_stop)));
            assert!(
                session.reader.is_none() && session.master.is_none() && session.writer.is_none()
            );
            // The reader drops both files before its acknowledgement, and
            // the joined thread must no longer hold either shared reference.
            assert!(session
                .reader_end
                .as_ref()
                .is_some_and(|end| end.native_eof && end.error.is_none()));
            assert_eq!(reader.strong_count(), 1);
            assert_eq!(writer.strong_count(), 0);
        }
    }

    fn finish(&mut self, graceful: bool) {
        self.finish_with_grace(graceful.then_some(Duration::from_secs(5)), None);
    }

    fn finish_with_grace(
        &mut self,
        grace: Option<Duration>,
        mut after_snapshot: Option<owned::SnapshotHook<'_>>,
    ) {
        if self.closed {
            return;
        }
        self.closed = true;
        let mut errors = Vec::new();
        let mut timely = false;
        if let Some(grace) = grace {
            let until = Instant::now() + grace;
            if let Some(writer) = self.writer.as_ref() {
                if let Ok(mut writer) = writer.lock() {
                    if let Err(error) = writer.write_all(b"exit\r").and_then(|_| writer.flush()) {
                        errors.push(error.to_string());
                    }
                }
            }
            while Instant::now() < until {
                if self.reader_end.is_none() {
                    self.reader_end = self.reader_done.try_recv().ok();
                }
                if let Some(end) = &self.reader_end {
                    if !end.native_eof {
                        break;
                    }
                    // A worker can close all slave descriptors and outlive a
                    // successful shell. Check the pinned session before any
                    // stop request, within the same grace as leader and EOF.
                    match self.child.observe_exit(&mut after_snapshot) {
                        Ok(true) => {
                            timely = Instant::now() < until;
                            break;
                        }
                        Ok(false) => {}
                        Err(error) => {
                            errors.push(error.to_string());
                            break;
                        }
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        // A failed interactive `exit` (for example, vi command mode), and
        // ordinary Drop, still need the reader alive when the actual owned
        // group terminates. Stopping it first would manufacture missing EOF.
        if self.reader_end.is_none() {
            self.reader_end = self.reader_done.try_recv().ok();
        }
        let leader_exited_before_reader_drain = match self.child.exited() {
            Ok(exited) => Some(exited),
            Err(error) => {
                errors.push(error.to_string());
                None
            }
        };
        let mut original_group_stop_requested_before_reader_drain = false;
        let mut group_signal_permission_denied_before_reader_drain = false;
        if self.reader.is_some()
            && self.reader_end.is_none()
            && !self.reader_stop.load(Ordering::Acquire)
        {
            original_group_stop_requested_before_reader_drain = true;
            match self.child.stop_original_group() {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    // As in native cleanup, this is a diagnostic, never proof
                    // of exit. Require actual EOF and the later native facts.
                    group_signal_permission_denied_before_reader_drain = true;
                }
                Err(error) => errors.push(error.to_string()),
            }
            self.reader_end = self.reader_done.recv_timeout(Duration::from_secs(1)).ok();
        }
        let reader_stop_fallback = self.reader.is_some() && self.reader_end.is_none();
        self.reader_stop.store(true, Ordering::Release);
        let mut reader_joined = self.reader.is_none();
        if self.reader.is_some() {
            if self.reader_end.is_none() {
                self.reader_end = self.reader_done.recv_timeout(Duration::from_secs(1)).ok();
            }
            // A completion acknowledgement precedes join; never join a known
            // live/unresponsive reader whose descriptor ownership is unknown.
            if self.reader_end.is_some() {
                reader_joined = self.reader.take().unwrap().join().is_ok();
            }
        }
        drop(self.master.take());
        drop(self.writer.take());
        let private_pty_handles_released = reader_joined;
        let native = self.child.cleanup();
        let native_eof = self.reader_end.as_ref().is_some_and(|end| end.native_eof);
        if let Some(error) = self.reader_end.as_ref().and_then(|end| end.error.as_ref()) {
            errors.push(error.clone());
        }
        self.cleanup_passed = native.leader_reaped
            && native.original_group_exited
            && native.original_session_exited
            && native.reaped_after_native_observation
            && native.errors.is_empty()
            && native_eof
            && private_pty_handles_released
            && reader_joined
            && errors.is_empty();
        if native_eof
            && native.leader_exit_success
            && leader_exited_before_reader_drain == Some(true)
            && !original_group_stop_requested_before_reader_drain
        {
            if native.original_group_stop_requested {
                self.timing_exit = TimingExit::ForcedAfterLeaderAndEof;
            } else if timely && self.cleanup_passed {
                self.timing_exit = TimingExit::Natural;
            }
        }
        if !self.cleanup_passed || thread::panicking() {
            self.fixture.failed.store(true, Ordering::Release);
        }
        let report = serde_json::json!({"schema_version":1,
            "id":self.id,"pid":self.child.pid,"scope":"original_owned_pty_session",
            "passed":self.cleanup_passed,"native":native,"native_eof":native_eof,
            "graceful_exit_requested":grace.is_some(),
            "natural_exit_before_deadline":self.timing_exit == TimingExit::Natural,
            "leader_exited_before_reader_drain":leader_exited_before_reader_drain,
            "original_group_stop_requested_before_reader_drain":original_group_stop_requested_before_reader_drain,
            "group_signal_permission_denied_before_reader_drain":group_signal_permission_denied_before_reader_drain,
            "reader_stop_fallback":reader_stop_fallback,
            "reader_joined":reader_joined,"private_pty_handles_released":private_pty_handles_released,"errors":errors,
            "descriptor_release":"portable-pty RAII handles dropped after reader acknowledgement/join; opaque Drop does not report close syscall status",
            "scope_limit":"No escaped-session, arbitrary process-tree or external-interruption claim"});
        self.fixture
            .reports
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(report.clone());
        if self.fixture.emit_ownership {
            eprintln!("TIRITH_PTY_OWNED_CLEANUP {report}");
        }
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        self.finish(false);
    }
}

/// Count non-overlapping occurrences of `needle` — the "executes EXACTLY ONCE"
/// primitive (a swallowed command yields 0, a double-delivery yields 2).
pub fn count_occurrences(haystack: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut count = 0;
    let mut rest = haystack;
    while let Some(idx) = rest.find(needle) {
        count += 1;
        rest = &rest[idx + needle.len()..];
    }
    count
}

/// Poll `marker` until it contains `needle` (or `timeout`), returning the
/// file's final contents.
///
/// The no-output race: [`PtySession::wait_idle`] keys on terminal quiet, but a
/// side-effect-only command (and an allow-verdict `tirith check`) prints
/// nothing, so `wait_idle` returns BEFORE the hook delivers the command and the
/// marker is read while empty (macOS wins this race, slow CI doesn't — #116).
/// Polling the filesystem side effect is correct at any machine speed.
pub fn wait_for_marker(marker: &Path, needle: &str, timeout: Duration) -> String {
    wait_for_marker_count(marker, needle, 1, timeout)
}

/// Poll `marker` until it contains `needle` at least `minimum` times (or the
/// timeout), returning the file's final contents.
pub fn wait_for_marker_count(
    marker: &Path,
    needle: &str,
    minimum: usize,
    timeout: Duration,
) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        let body = std::fs::read_to_string(marker).unwrap_or_default();
        if count_occurrences(&body, needle) >= minimum {
            return body;
        }
        if Instant::now() >= deadline {
            return body;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[path = "ownership_tests.rs"]
mod ownership_tests;
