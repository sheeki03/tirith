use std::fs;
use std::io::{Read as _, Seek as _, Write as _};
use std::path::PathBuf;

const DEFAULT_MAX_EVENTS: usize = 1000;
const DEFAULT_MAX_BYTES: u64 = 5 * 1024 * 1024; // 5 MiB
/// Absolute allocation/read ceiling even when a caller supplies a larger
/// retention value.
const ABSOLUTE_MAX_SPOOL_BYTES: u64 = 64 * 1024 * 1024;

/// Set by a command that was invoked with `--offline`. `TIRITH_OFFLINE` needs
/// no caller: [`upload_suppressed`] reads it directly.
static OFFLINE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Record whether the invoking command is offline.
///
/// Offline is a network boundary, not a logging one. While it holds, an event
/// is still appended to the durable spool and trimmed to retention, and the
/// next online invocation uploads it. Only the upload is skipped.
///
/// Call this from a one-shot command, never from a long-lived service that
/// answers for other callers: the setting is process-wide.
pub fn set_offline(offline: bool) {
    OFFLINE.store(offline, std::sync::atomic::Ordering::Release);
}

/// `true` when no upload may start: the command said `--offline`, or
/// `TIRITH_OFFLINE` is set.
fn upload_suppressed() -> bool {
    OFFLINE.load(std::sync::atomic::Ordering::Acquire) || crate::network::offline_env_active()
}

/// Dedicated cross-process lock guarding every spool read/append/rewrite
/// (repo-0250): without it, two drainers snapshot-then-rewrite from stale
/// state and can delete or duplicate each other's events.
fn spool_lock_path(spool: &std::path::Path) -> PathBuf {
    let mut name = spool.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

fn with_spool_lock<R>(
    spool: &std::path::Path,
    f: impl FnOnce() -> std::io::Result<R>,
) -> std::io::Result<R> {
    use crate::audit::health::{lock_append_for, APPEND_LOCK_TIMEOUT};
    let lock_path = spool_lock_path(spool);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(&lock_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::other(
            "audit spool lock is not a regular file",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        if metadata.file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            return Err(std::io::Error::other("audit spool lock is a reparse point"));
        }
    }
    lock_append_for(&file, APPEND_LOCK_TIMEOUT).map_err(|error| {
        if error.kind() == std::io::ErrorKind::TimedOut {
            std::io::Error::new(error.kind(), "audit spool lock deadline reached")
        } else {
            error
        }
    })?;
    let result = f();
    // Call the fs2 trait method explicitly: std gained an inherent
    // File::unlock in 1.89 that would otherwise shadow it above the MSRV.
    let _ = fs2::FileExt::unlock(&file);
    result
}

/// Spool file path: `$XDG_STATE_HOME/tirith/audit-queue.jsonl` (falls back to
/// `~/.local/state/...`).
fn spool_path() -> PathBuf {
    let state_dir = std::env::var("XDG_STATE_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home::home_dir().unwrap_or_default().join(".local/state"));
    state_dir.join("tirith").join("audit-queue.jsonl")
}

/// Append a redacted audit event to the spool file.
///
/// DLP redaction must be applied **before** calling this function.
pub fn spool_event(event_json: &str) -> std::io::Result<()> {
    if event_json.len() as u64 + 1 > ABSOLUTE_MAX_SPOOL_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "audit event exceeds the per-event spool limit",
        ));
    }
    let path = spool_path();
    with_spool_lock(&path, || spool_event_locked(&path, event_json))
}

fn spool_event_locked(path: &std::path::Path, event_json: &str) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        if fs::symlink_metadata(&path)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(std::io::Error::other(
                "refusing to append through a symlinked audit spool",
            ));
        }
    }
    let mut file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(
            "refusing to append to a non-regular audit spool",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    writeln!(file, "{event_json}")?;
    file.sync_data()?;
    Ok(())
}

/// Keep complete records only. One byte of lookbehind distinguishes an exact
/// byte boundary from a partial oldest line, even inside a UTF-8 sequence.
/// Keep the snapshot contiguous: many short records must not amplify the
/// configured read ceiling into an allocation per line.
fn read_spool_tail(
    path: &std::path::Path,
    max_events: usize,
    max_bytes: u64,
) -> std::io::Result<(String, bool)> {
    let mut file = match crate::util::open_read_no_follow_capped(path, u64::MAX) {
        Ok(file) => file,
        Err(crate::util::OpenRegularError::NotFound) => return Ok((String::new(), false)),
        Err(error) => {
            return Err(std::io::Error::other(format!(
                "cannot safely open audit spool: {error:?}"
            )))
        }
    };
    let length = file.metadata()?.len();
    if length == 0 {
        return Ok((String::new(), false));
    }
    let max_bytes = max_bytes.min(ABSOLUTE_MAX_SPOOL_BYTES);
    let start = length.saturating_sub(max_bytes + 1);
    file.seek(std::io::SeekFrom::Start(start))?;
    let mut bytes = vec![0; (length - start) as usize];
    file.read_exact(&mut bytes)?;
    if bytes.last() != Some(&b'\n') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "incomplete audit spool record",
        ));
    }
    let mut first = 0;
    if length > max_bytes {
        first = bytes.iter().take_while(|&&b| b != b'\n').count() + 1;
    }
    if bytes.len() - first > max_events {
        // The final newline terminates the newest event. The next newline
        // beyond the retained count terminates the last discarded event.
        if let Some((index, _)) = bytes[first..]
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, byte)| **byte == b'\n')
            .nth(max_events)
        {
            first += index + 1;
        }
    }
    if first != 0 {
        bytes.drain(..first);
    }
    let tail = String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid audit spool text")
    })?;
    Ok((tail, first != 0))
}

/// Take the lock once for both retention and append. If the queue is full,
/// publish the retained suffix and the new event together. A failed read or
/// publication cannot leave an ever-growing, untrimmed queue behind.
fn queue_with_retention(
    event_json: &str,
    max_events: usize,
    max_bytes: u64,
) -> std::io::Result<()> {
    let event_bytes = event_json.len() as u64 + 1;
    if max_events == 0
        || event_bytes > max_bytes
        || event_json.is_empty()
        || event_json.contains(['\n', '\r'])
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "audit event does not fit the configured spool limits",
        ));
    }
    let path = spool_path();
    with_spool_lock(&path, || {
        let (mut retained, trimmed) =
            read_spool_tail(&path, max_events - 1, max_bytes - event_bytes)?;
        if !trimmed {
            return spool_event_locked(&path, event_json);
        }
        retained.reserve_exact(event_bytes as usize);
        retained.push_str(event_json);
        retained.push('\n');
        crate::util::write_file_atomic_0600(&path, retained.as_bytes())?;
        crate::audit::audit_diagnostic(
            "tirith: audit-spool: dropped oldest events to enforce retention",
        );
        Ok(())
    })
}

/// Drain the spool by uploading events to the server (background, non-blocking).
/// Events go one at a time with exponential backoff; auth errors (401/403) stop
/// uploading immediately.
pub fn drain_spool(server_url: &str, api_key: &str, max_events: usize, max_bytes: u64) {
    // Reject server URLs that would let us SSRF into private/internal hosts.
    if let Err(reason) = crate::url_validate::validate_server_url(server_url) {
        crate::audit::audit_diagnostic(format!("tirith: audit-upload: {reason}"));
        return;
    }

    let path = spool_path();
    if !path.exists() {
        return;
    }

    // Snapshot under the spool lock (repo-0250); the network phase runs
    // unlocked so appends are not blocked behind slow sends, and the final
    // rewrite re-locks and removes only the prefix this drainer actually sent.
    let lines = match with_spool_lock(&path, || {
        let (retained, trimmed) = read_spool_tail(&path, max_events, max_bytes)?;
        if trimmed {
            crate::util::write_file_atomic_0600(&path, retained.as_bytes())?;
        }
        Ok(retained)
    }) {
        Ok(lines) => lines,
        Err(_) => return,
    };
    if lines.is_empty() {
        return;
    }

    let client = match crate::ssrf_guard::server_client_builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(_) => return,
    };

    let endpoint = format!("{}/api/audit/ingest", server_url.trim_end_matches('/'));
    let mut sent_count = 0usize;
    let mut backoff_ms = 1000u64;
    let max_retries = 3u32;

    for line in lines.lines() {
        let mut success = false;
        for _attempt in 0..max_retries {
            match client
                .post(&endpoint)
                .header("Authorization", format!("Bearer {api_key}"))
                .header("Content-Type", "application/json")
                .body(format!("[{line}]"))
                .send()
            {
                Ok(resp) if resp.status().is_success() => {
                    success = true;
                    backoff_ms = 1000;
                    break;
                }
                Ok(resp) if resp.status().as_u16() == 401 || resp.status().as_u16() == 403 => {
                    // Auth error — further retries will fail identically; stop early.
                    crate::audit::audit_diagnostic(
                        "tirith: audit-upload: auth failed, stopping upload",
                    );
                    rewrite_spool(&path, &lines, sent_count, max_bytes);
                    return;
                }
                _ => {
                    std::thread::sleep(std::time::Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(4000);
                }
            }
        }
        if success {
            sent_count += 1;
        } else {
            break;
        }
    }

    rewrite_spool(&path, &lines, sent_count, max_bytes);
}

/// Remove exactly the sent prefix of `snapshot`, preserving its unsent suffix
/// and every line appended after that snapshot. If another drainer or retention
/// pass changed the prefix, leave the file untouched: at-least-once delivery is
/// safer than guessing and deleting an event.
fn rewrite_spool(path: &std::path::Path, snapshot: &str, sent_count: usize, max_bytes: u64) {
    if sent_count == 0 {
        return;
    }
    let Some((last_sent, _)) = snapshot.match_indices('\n').nth(sent_count - 1) else {
        return;
    };
    let result = with_spool_lock(path, || {
        let (current, trimmed) = read_spool_tail(path, usize::MAX, max_bytes)?;
        if trimmed || !current.starts_with(snapshot) {
            return Ok(());
        }
        crate::util::write_file_atomic_0600(path, &current.as_bytes()[last_sent + 1..])
    });
    if let Err(error) = result {
        crate::audit::audit_diagnostic(format!(
            "tirith: audit-spool: failed to publish rewritten spool: {error}"
        ));
    }
}

/// repo-0194: coalesce bursts into ONE drainer. A thread per event lets a burst
/// create unbounded concurrent workers in a long-lived process.
static DRAIN_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// The running drainer snapshots the spool once, so an event appended after that
/// snapshot is not covered by it. Record that the spool changed and let the
/// drainer take another pass; without this the event waits for an unrelated
/// later append and retention can drop it undelivered.
static DRAIN_RESCAN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Releases the drainer claim even if the worker panics or never starts.
/// Without it a failed spawn or a panic inside `drain_spool` would leave
/// `DRAIN_ACTIVE` set forever and every later event would only flag a rescan
/// nobody performs, stranding the durable queue until the process restarts.
struct DrainOwnership {
    held: bool,
}

impl DrainOwnership {
    fn release(&mut self) {
        if self.held {
            self.held = false;
            DRAIN_ACTIVE.store(false, std::sync::atomic::Ordering::Release);
        }
    }

    fn retake(&mut self) -> bool {
        self.held = DRAIN_ACTIVE
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok();
        self.held
    }
}

impl Drop for DrainOwnership {
    fn drop(&mut self) {
        self.release();
    }
}

/// Primary entry point: append the event to the durable spool, then spawn a
/// background thread to attempt uploading accumulated events.
pub fn spool_and_upload(
    event_json: &str,
    server_url: &str,
    api_key: &str,
    max_events: Option<usize>,
    max_bytes: Option<u64>,
) {
    let max_ev = max_events.unwrap_or(DEFAULT_MAX_EVENTS);
    let max_b = max_bytes
        .unwrap_or(DEFAULT_MAX_BYTES)
        .min(ABSOLUTE_MAX_SPOOL_BYTES);
    if let Err(error) = queue_with_retention(event_json, max_ev, max_b) {
        // A failed sync need not mean the bytes are absent. Do not claim the
        // upload history is complete, or misreport a failed local audit append.
        let _ = writeln!(
            std::io::stderr(),
            "tirith: audit queue incomplete; uploads may be missing records."
        );
        crate::audit::audit_diagnostic(format!(
            "tirith: audit-spool: queue update failed: {error}"
        ));
        return;
    }

    // Offline: the event is queued and stays queued. Checked after the append
    // and the trim so an offline run neither loses the event nor lets the
    // queue outgrow its bounds.
    if upload_suppressed() {
        return;
    }

    if DRAIN_ACTIVE
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        DRAIN_RESCAN.store(true, std::sync::atomic::Ordering::Release);
        return; // a drainer is already running; the flag makes it rescan
    }

    // Drain runs on a background thread — the CLI path must never block on network I/O.
    let url = server_url.to_string();
    let key = api_key.to_string();
    let spawned = std::thread::Builder::new()
        .name("tirith-audit-drain".to_string())
        .spawn(move || {
            let mut ownership = DrainOwnership { held: true };
            loop {
                // Clear before draining: an append during this pass sets the
                // flag again and earns another one.
                DRAIN_RESCAN.store(false, std::sync::atomic::Ordering::Release);
                drain_spool(&url, &key, max_ev, max_b);
                if DRAIN_RESCAN.load(std::sync::atomic::Ordering::Acquire) {
                    continue;
                }
                ownership.release();
                // An append between the load above and that release saw an
                // active drainer and only set the flag, so re-take ownership for
                // it. If another caller already became the drainer, it owns the
                // work.
                if !DRAIN_RESCAN.load(std::sync::atomic::Ordering::Acquire) || !ownership.retake() {
                    break;
                }
            }
        });
    if spawned.is_err() {
        // Never leave the claim set for a worker that does not exist.
        DRAIN_ACTIVE.store(false, std::sync::atomic::Ordering::Release);
        crate::audit::audit_diagnostic(
            "tirith: audit-upload: could not start the drain worker; the spool is retained",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spool_path_uses_xdg_state() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let _path = spool_path();
    }

    /// Queue one event the way a verdict append does and report what happened:
    /// the spool contents, and whether a drain worker was claimed.
    fn queue_one_event() -> (String, bool) {
        spool_and_upload(
            "{\"n\":1}",
            "https://collector.invalid",
            "test-key",
            None,
            None,
        );
        let queued = fs::read_to_string(spool_path()).unwrap_or_default();
        let draining = DRAIN_ACTIVE.load(std::sync::atomic::Ordering::Acquire);
        (queued, draining)
    }

    #[test]
    fn offline_flag_queues_the_event_and_starts_no_upload() {
        let _global = tirith_test_support::GlobalStateGuard::new().expect("isolated state");
        set_offline(true);
        let suppressed = upload_suppressed();
        let (queued, draining) = queue_one_event();
        set_offline(false);

        assert!(suppressed);
        assert!(
            queued.contains("{\"n\":1}"),
            "event must stay queued: {queued:?}"
        );
        assert!(!draining, "an offline run must not claim a drain worker");
        assert!(
            !upload_suppressed(),
            "the flag must not outlive the command"
        );
    }

    #[test]
    fn offline_env_queues_the_event_and_starts_no_upload() {
        let mut global = tirith_test_support::GlobalStateGuard::new().expect("isolated state");
        global.set_env("TIRITH_OFFLINE", "1");
        let suppressed = upload_suppressed();
        let (queued, draining) = queue_one_event();

        assert!(suppressed);
        assert!(
            queued.contains("{\"n\":1}"),
            "event must stay queued: {queued:?}"
        );
        assert!(!draining, "an offline run must not claim a drain worker");
    }

    #[test]
    fn test_enforce_retention_max_events() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.set_env("TIRITH_OFFLINE", "1");
        let path = spool_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let records = |range: std::ops::Range<usize>| {
            range
                .map(|n| format!("{{\"n\":{n}}}\n"))
                .collect::<String>()
        };
        fs::write(&path, records(0..19)).unwrap();
        spool_and_upload(
            "{\"n\":19}",
            "https://collector.invalid",
            "test-key",
            Some(10),
            None,
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), records(10..20));
        spool_and_upload(
            "{\"n\":20}",
            "https://collector.invalid",
            "test-key",
            Some(10),
            None,
        );
        assert_eq!(fs::read_to_string(path).unwrap(), records(11..21));
    }

    #[test]
    fn test_enforce_retention_max_bytes() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.set_env("TIRITH_OFFLINE", "1");
        // The oldest event starts with a multibyte value. The byte budget
        // cuts inside it; no fragment may survive or hide the next event.
        for event in ["\"é\"", "7", "8"] {
            spool_and_upload(
                event,
                "https://collector.invalid",
                "test-key",
                None,
                Some(7),
            );
        }
        assert_eq!(fs::read_to_string(spool_path()).unwrap(), "7\n8\n");
        queue_with_retention("99", 3, 7).unwrap();
        assert_eq!(fs::read_to_string(spool_path()).unwrap(), "7\n8\n99\n");
        queue_with_retention("10", 3, 7).unwrap();
        assert_eq!(fs::read_to_string(spool_path()).unwrap(), "99\n10\n");
        let records = (100..199)
            .map(|n| format!("{{\"n\":{n}}}\n"))
            .collect::<String>();
        fs::write(spool_path(), records).unwrap();
        queue_with_retention("{\"n\":199}", usize::MAX, 55).unwrap();
        assert_eq!(
            fs::read_to_string(spool_path()).unwrap(),
            "{\"n\":195}\n{\"n\":196}\n{\"n\":197}\n{\"n\":198}\n{\"n\":199}\n"
        );
    }

    #[test]
    fn test_enforce_retention_within_limits() {
        let _state = tirith_test_support::GlobalStateGuard::new().unwrap();
        queue_with_retention("1", 2, 4).unwrap();
        queue_with_retention("2", 2, 4).unwrap();
        let path = spool_path();
        assert_eq!(fs::read_to_string(&path).unwrap(), "1\n2\n");
        for (event, count, bytes) in [("3", 0, 4), ("1234", 2, 4), ("3\n4", 2, 4)] {
            assert!(queue_with_retention(event, count, bytes).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), "1\n2\n");
        }
        queue_with_retention("3", 2, 4).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "2\n3\n");
    }

    #[test]
    fn test_spool_event_creates_file() {
        let _state = tirith_test_support::GlobalStateGuard::new().unwrap();
        spool_event("{\"test\":true}").unwrap();
        assert_eq!(
            fs::read_to_string(spool_path()).unwrap(),
            "{\"test\":true}\n"
        );
    }

    #[test]
    fn failed_retention_read_preserves_queue_until_repair() {
        let _state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let path = spool_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        for broken in [b"1\n2".as_slice(), b"1\n\xff\n"] {
            fs::write(&path, broken).unwrap();
            let error = queue_with_retention("3", 3, 16).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert_eq!(fs::read(&path).unwrap(), broken);
        }
        fs::write(&path, "1\n2\n").unwrap();
        queue_with_retention("3", 3, 16).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "1\n2\n3\n");
    }

    #[test]
    fn test_rewrite_spool_empty() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        fs::write(&path, "line1\nline2\n").unwrap();

        rewrite_spool(&path, "line1\nline2\n", 2, u64::MAX);
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.is_empty());
    }

    #[test]
    fn test_rewrite_spool_with_remaining() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        // The on-disk spool holds the drainer's snapshot (sent + unsent lines).
        fs::write(&path, "line1\nline2\nline3\nline4\n").unwrap();

        rewrite_spool(&path, "line1\nline2\nline3\nline4\n", 2, u64::MAX);
        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content, "line3\nline4\n");
    }

    #[test]
    fn test_rewrite_spool_preserves_concurrent_appends() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // repo-0250: lines appended by another process AFTER the drainer's
        // snapshot must survive when the snapshotted prefix is still intact.
        // A changed prefix is covered by the fail-closed test below.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        fs::write(&path, "line1\nline3\nline4\nline5-new\n").unwrap();

        rewrite_spool(&path, "line1\nline3\nline4\n", 1, u64::MAX);
        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(
            content, "line3\nline4\nline5-new\n",
            "the sent prefix is removed while a concurrent append survives"
        );
    }

    #[test]
    fn test_rewrite_spool_preserves_append_after_fully_sent_snapshot() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        fs::write(&path, "line1\nline2\nline3-new\n").unwrap();
        rewrite_spool(&path, "line1\nline2\n", 2, u64::MAX);

        assert_eq!(fs::read_to_string(&path).unwrap(), "line3-new\n");
    }

    #[test]
    fn rewrite_spool_cannot_mistake_a_retained_suffix_for_a_sent_prefix() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        fs::write(&path, "1\n2\n3\n").unwrap();
        rewrite_spool(&path, "2\n3\n", 2, 4);
        assert_eq!(fs::read_to_string(&path).unwrap(), "1\n2\n3\n");
    }

    #[test]
    fn test_rewrite_spool_refuses_changed_snapshot_prefix() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("spool.jsonl");
        fs::write(&path, "other\nline2\nline3-new\n").unwrap();
        rewrite_spool(&path, "line1\nline2\n", 1, u64::MAX);

        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "other\nline2\nline3-new\n"
        );
    }
}
