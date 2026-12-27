//! Utility helpers shared across the core crate.

use std::fs::File;
use std::io::BufRead;
use std::path::Path;
use std::process::ExitStatus;
use std::time::Duration;

mod contained_fs;
pub(crate) mod dirfd;

pub(crate) use contained_fs::ContainedFilePreimage;
#[doc(hidden)]
pub use contained_fs::{ContainedAtomicFile, ContainedExclusiveLock};

/// Why [`open_regular_capped`] refused to hand back a usable reader.
#[derive(Debug)]
pub enum OpenRegularError {
    /// The path does not exist (`ENOENT`); callers treat "absent" specially.
    NotFound,
    /// An `fstat` of the OPEN fd says it is not a regular file (FIFO / device /
    /// socket / directory) — refused since reading could block or stream forever.
    NotRegularFile,
    /// A regular file whose `fstat` size exceeds the cap; refused before any read.
    TooLarge,
    /// Any other open / stat / read failure (permission, I/O, post-open grow).
    Io(std::io::Error),
}

/// Open `path` and return its handle ONLY when it is a regular file no larger
/// than `cap` bytes — closing the metadata→open TOCTOU a plain `metadata` +
/// `open` leaves (CodeRabbit R11 #1/#2).
///
/// Race-free because we open FIRST, then `fstat` the OPEN fd (the inode we check
/// is exactly the one we will read) — a path swap after the open cannot
/// substitute a special file. On unix we pass `O_NONBLOCK` so opening a FIFO
/// returns immediately instead of blocking on a writer; the post-open `fstat`
/// then rejects it. It is a no-op for reads of a regular file. Symlinks are
/// followed; a symlink to a FIFO/device is rejected by the `fstat`.
pub fn open_regular_capped(path: &Path, cap: u64) -> Result<File, OpenRegularError> {
    let open_result = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            std::fs::OpenOptions::new()
                .read(true)
                // O_NONBLOCK so a writer-less FIFO open returns immediately;
                // the fstat below rejects it before any read.
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
        }
        #[cfg(not(unix))]
        {
            std::fs::OpenOptions::new().read(true).open(path)
        }
    };
    let file = match open_result {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(OpenRegularError::NotFound)
        }
        Err(e) => return Err(OpenRegularError::Io(e)),
    };
    check_regular_capped(file, cap)
}

/// Shared post-open guard: `fstat` the OPEN fd (not a path — the inode we will
/// actually read) and accept it ONLY when it is a regular file no larger than
/// `cap` bytes. Factored out of [`open_regular_capped`] so the `O_NOFOLLOW`
/// variants ([`open_read_no_follow_capped`]) share one TOCTOU-safe size/type
/// gate instead of duplicating it.
fn check_regular_capped(file: File, cap: u64) -> Result<File, OpenRegularError> {
    // fstat the OPEN fd, not the path — the inode we will read.
    let meta = file.metadata().map_err(OpenRegularError::Io)?;
    if !meta.is_file() {
        return Err(OpenRegularError::NotRegularFile);
    }
    if meta.len() > cap {
        return Err(OpenRegularError::TooLarge);
    }
    Ok(file)
}

/// Open `path` for writing, REFUSING to follow a symlink at the final path
/// component (defence against an attacker pre-planting a symlink at a known
/// write target to redirect the write onto a sensitive file). Creates the file
/// `0o600` if absent; `truncate` selects truncate-vs-append-position semantics.
///
/// On unix this is `O_NOFOLLOW`, so a symlinked final component makes `open`
/// fail with `ELOOP` — the write never reaches the link target. On non-unix
/// (no `O_NOFOLLOW`) we `symlink_metadata` first and refuse a symlink, accepting
/// the small metadata→open TOCTOU there as best-effort.
///
/// NOTE: `O_NOFOLLOW` only guards the FINAL component; an intermediate-directory
/// symlink is not caught here. Callers that must contain the resolved location
/// within a trusted root should additionally gate on [`canonical_within`].
pub fn open_write_no_follow(path: &Path, truncate: bool) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .append(!truncate)
            .create(true)
            .truncate(truncate)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        use std::io::Error;
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(Error::other("refusing to open symlink for write"));
        }
        std::fs::OpenOptions::new()
            .write(true)
            .append(!truncate)
            .create(true)
            .truncate(truncate)
            .open(path)
    }
}

/// Like [`open_regular_capped`] but ALSO refuses a symlinked final component, so
/// a reader cannot be redirected through an attacker-planted symlink. Combines
/// `O_NOFOLLOW` (no symlink follow) with the race-free open-then-`fstat` regular
/// /cap gate of [`open_regular_capped`].
///
/// On unix a symlinked final component yields `ELOOP`, mapped to
/// [`OpenRegularError::NotRegularFile`] (it is, by intent, not a regular file we
/// will read). `O_NONBLOCK` is also set so a FIFO open returns immediately. On
/// Windows the file is opened with `FILE_FLAG_OPEN_REPARSE_POINT` and the OPEN
/// handle's attributes are checked, so a final symlink/junction is rejected
/// without a metadata-to-open race. Other non-unix targets retain the portable
/// `symlink_metadata` fallback.
///
/// NOTE: as with [`open_write_no_follow`], `O_NOFOLLOW` only guards the FINAL
/// component; pair with [`canonical_within`] to also reject intermediate-dir
/// symlink escapes.
pub fn open_read_no_follow_capped(path: &Path, cap: u64) -> Result<File, OpenRegularError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let open_result = std::fs::OpenOptions::new()
            .read(true)
            // O_NOFOLLOW: a symlinked final component fails ELOOP (mapped below).
            // O_NONBLOCK: a writer-less FIFO open returns immediately; the fstat
            // in check_regular_capped then rejects it.
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path);
        let file = match open_result {
            Ok(f) => f,
            // A symlinked final component: refuse as "not a regular file" since
            // O_NOFOLLOW means we never opened the link target.
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(OpenRegularError::NotRegularFile)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(OpenRegularError::NotFound)
            }
            Err(e) => return Err(OpenRegularError::Io(e)),
        };
        check_regular_capped(file, cap)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        };

        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(OpenRegularError::NotFound)
            }
            Err(error) => return Err(OpenRegularError::Io(error)),
        };
        let metadata = file.metadata().map_err(OpenRegularError::Io)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(OpenRegularError::NotRegularFile);
        }
        check_regular_capped(file, cap)
    }
    #[cfg(all(not(unix), not(windows)))]
    {
        if std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(OpenRegularError::NotRegularFile);
        }
        open_regular_capped(path, cap)
    }
}

/// Read at most `cap` bytes from a regular file at `path`, refusing to follow a
/// symlinked final component. Like [`read_regular_capped`] but built on
/// [`open_read_no_follow_capped`]; reads through `take(cap + 1)` so a TOCTOU
/// grow between the `fstat` and the read is caught as
/// [`OpenRegularError::TooLarge`] rather than buffered.
pub fn read_text_no_follow_capped(path: &Path, cap: u64) -> Result<Vec<u8>, OpenRegularError> {
    use std::io::Read as _;
    let file = open_read_no_follow_capped(path, cap)?;
    let mut buf = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(OpenRegularError::Io)?;
    if buf.len() as u64 > cap {
        return Err(OpenRegularError::TooLarge);
    }
    Ok(buf)
}

/// Outcome of [`sha256_from_handle`]: either the streamed digest, or a signal
/// that the file exceeded the hash budget so no unbounded hashing occurred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashOutcome {
    /// The whole file fit within the budget; the lowercase-hex SHA-256.
    Digest(String),
    /// The file exceeded `budget` bytes; hashing was abandoned to avoid an
    /// unbounded read (a multi-terabyte file must not become a hashing DoS).
    BudgetExceeded,
}

/// Stream a SHA-256 over AT MOST `budget` bytes read from an ALREADY-OPEN handle,
/// returning the lowercase-hex digest, or [`HashOutcome::BudgetExceeded`] if the
/// file is larger than `budget` (so a giant payload cannot trigger an unbounded
/// hash).
///
/// Hashing FROM THE HANDLE (not re-opening by path) is the TOCTOU-safety point:
/// the caller opens the file once (no-follow, fstat the open fd), then hands that
/// same `File` here, so the bytes hashed are exactly the bytes the inode held —
/// a path swap after the open cannot substitute a different file between the stat
/// and the hash. It reads through `take(budget + 1)` so a file that grew past the
/// budget after the caller's stat is still caught here, not hashed unbounded.
pub fn sha256_from_handle(mut file: File, budget: u64) -> std::io::Result<HashOutcome> {
    use sha2::{Digest, Sha256};
    use std::io::Read as _;

    let mut hasher = Sha256::new();
    // 64 KiB streaming buffer — bounded memory regardless of file size.
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    // Read one byte past the budget so an exactly-budget file hashes but a
    // larger one is detected (the extra byte is never folded into the digest).
    let cap = budget.saturating_add(1);
    let mut reader = (&mut file).take(cap);
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > budget {
            // Over budget: abandon without folding the overflow byte(s) in.
            return Ok(HashOutcome::BudgetExceeded);
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let hex: String = hex::encode(digest);
    Ok(HashOutcome::Digest(hex))
}

/// Return `true` only when `path`'s REAL filesystem location resolves to
/// somewhere inside the canonical `root`. Unlike the `O_NOFOLLOW` openers (which
/// only guard the final component), this canonicalizes through ALL intermediate
/// directories, so an intermediate-directory symlink that escapes `root` is
/// rejected.
///
/// `path` need NOT already exist: its parent is canonicalized and the file name
/// re-attached, so a not-yet-created target is still containment-checked. A path
/// with no parent/filename is canonicalized directly. ANY canonicalization
/// failure (missing parent, broken link, permission) returns `false` —
/// fail-closed.
pub fn canonical_within(path: &Path, root: &Path) -> bool {
    let Ok(canonical_root) = std::fs::canonicalize(root) else {
        return false;
    };
    // Existing leaves must be canonicalized in full. Reattaching an existing
    // leaf name to its canonical parent would accept a final-component symlink
    // whose target escapes `root`.
    let resolved = match std::fs::symlink_metadata(path) {
        Ok(_) => match std::fs::canonicalize(path) {
            Ok(p) => p,
            Err(_) => return false,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A genuinely missing target can still be classified by its real
            // parent. A dangling symlink also reaches this arm via canonicalize,
            // but symlink_metadata above sees the link itself and rejects it.
            match (path.parent(), path.file_name()) {
                (Some(parent), Some(name)) => {
                    let Ok(canonical_parent) = std::fs::canonicalize(parent) else {
                        return false;
                    };
                    canonical_parent.join(name)
                }
                _ => return false,
            }
        }
        Err(_) => return false,
    };
    resolved.starts_with(&canonical_root)
}

/// Read at most `cap` bytes from a regular file at `path`, race-free. Wraps
/// [`open_regular_capped`] and reads through `take(cap + 1)` so a TOCTOU grow
/// between the `fstat` and the read is caught (rejected as
/// [`OpenRegularError::TooLarge`] rather than buffered).
pub fn read_regular_capped(path: &Path, cap: u64) -> Result<Vec<u8>, OpenRegularError> {
    use std::io::Read as _;
    let file = open_regular_capped(path, cap)?;
    let mut buf = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(OpenRegularError::Io)?;
    if buf.len() as u64 > cap {
        return Err(OpenRegularError::TooLarge);
    }
    Ok(buf)
}

/// Read a line-oriented store (JSONL baseline / canary / taint), returning the
/// TRIMMED, non-empty lines. Two failure behaviours are split so a corrupt file
/// can never silently drop the rest, nor spin forever: a single
/// [`std::io::ErrorKind::InvalidData`] (bad-UTF-8) line is SKIPPED, while any
/// other error kind BREAKS the loop (a persistent fault would otherwise spin).
///
/// Absent vs unreadable (CodeRabbit R9 #G): an absent store yields an empty vec
/// silently; a PRESENT-but-unreadable security store also returns empty but with
/// a one-line stderr diagnostic, so a fail-open miss isn't silent.
///
/// Special files (CodeRabbit R9 #C / R11 #1): goes through the race-free
/// [`open_regular_capped`] so an attacker-planted FIFO/device (or symlink to one)
/// is refused without blocking. No byte cap (`u64::MAX`): stores are legitimately
/// multi-MiB and compaction-bounded, so capping would drop live entries.
pub fn read_store_lines(path: &Path) -> Vec<String> {
    read_store_lines_complete(path).0
}

/// Like [`read_store_lines`] but also reports whether the store was read to
/// completion. `complete == false` means the lines are NOT a faithful image and
/// MUST NOT be used to rewrite the store (CodeRabbit R13 #1) — set when the loop
/// broke on a mid-file I/O fault, or the store is present-but-unreadable (an
/// empty image is not proof of emptiness). An ABSENT store returns
/// `(vec![], true)`: rewriting from "no lines" is correct.
pub fn read_store_lines_complete(path: &Path) -> (Vec<String>, bool) {
    read_store_lines_complete_inner(path, true)
}

/// Like [`read_store_lines_complete`] but yields each non-blank line RAW
/// (untrimmed) for the rewrite/preserve path (CodeRabbit R15 #3), so an
/// unparseable line survives byte-for-byte. Same open/stat/`complete` semantics;
/// only the per-line trimming differs.
pub fn read_store_lines_raw_complete(path: &Path) -> (Vec<String>, bool) {
    read_store_lines_complete_inner(path, false)
}

/// Shared open/stat core of the trimmed / raw store readers. `trim` selects the
/// per-line policy; the absent/unreadable classification and `complete` flag are
/// identical in both.
fn read_store_lines_complete_inner(path: &Path, trim: bool) -> (Vec<String>, bool) {
    let file = match open_regular_capped(path, u64::MAX) {
        Ok(f) => f,
        // Truly absent: an empty, COMPLETE image — rewriting from it is correct.
        Err(OpenRegularError::NotFound) => return (Vec::new(), true),
        // Present-but-unreadable: empty image is NOT proven-empty, so mark
        // incomplete to forbid a truncating rewrite.
        Err(OpenRegularError::NotRegularFile) => {
            warn_store_unreadable(path, "not a regular file");
            return (Vec::new(), false);
        }
        Err(OpenRegularError::TooLarge) => {
            warn_store_unreadable(path, "exceeds read cap");
            return (Vec::new(), false);
        }
        Err(OpenRegularError::Io(e)) => {
            warn_store_unreadable(path, &e.to_string());
            return (Vec::new(), false);
        }
    };
    let reader = std::io::BufReader::new(file);
    if trim {
        collect_store_lines_complete(reader)
    } else {
        collect_store_lines_raw_complete(reader)
    }
}

/// One-line stderr diagnostic when a PRESENT security store cannot be read, so
/// the unreadable case is not silent (CodeRabbit R9 #G).
fn warn_store_unreadable(path: &Path, reason: &str) {
    eprintln!(
        "tirith: warning: security store {} is present but unreadable ({reason}); \
         treating as empty",
        path.display()
    );
}

/// Reader-generic core of [`read_store_lines`]. Split out so the
/// skip-`InvalidData` / break-on-other-error contract is unit-testable against a
/// custom `BufRead`.
pub fn collect_store_lines<R: BufRead>(reader: R) -> Vec<String> {
    collect_store_lines_complete(reader).0
}

/// Like [`collect_store_lines`] but also reports whether the read reached EOF
/// cleanly. `complete == false` means the loop broke on a non-`InvalidData` I/O
/// fault, so `lines` is a partial prefix missing its unread tail.
///
/// A REWRITE path must check this (CodeRabbit R13 #1 — data loss): a skipped bad
/// line is recoverable and keeps `complete == true`, but rewriting from a
/// truncated prefix would permanently drop the unread tail. Such callers abort
/// the rewrite when `complete == false`.
///
/// This is the TRIMMED variant (JSON-parse read path); rewrite paths that
/// preserve an unparseable line verbatim use [`collect_store_lines_raw_complete`]
/// (CodeRabbit R15 #3).
pub fn collect_store_lines_complete<R: BufRead>(reader: R) -> (Vec<String>, bool) {
    collect_lines_inner(reader, true)
}

/// Like [`collect_store_lines_complete`] but yields each non-blank line RAW
/// (untrimmed) for the rewrite/preserve path, so an unparseable line survives
/// byte-for-byte (CodeRabbit R15 #3). Genuinely blank lines are STILL dropped, so
/// "verbatim" means "byte-for-byte for any line with content". `complete` has the
/// identical meaning as the trimmed variant.
pub fn collect_store_lines_raw_complete<R: BufRead>(reader: R) -> (Vec<String>, bool) {
    collect_lines_inner(reader, false)
}

/// Shared core of the trimmed / raw line collectors. `trim == true` pushes the
/// trimmed line (read path); `trim == false` the verbatim line (rewrite path).
/// Either way a blank-after-trimming line is skipped, and `complete` follows the
/// skip-`InvalidData` / break-on-other-fault contract of
/// [`collect_store_lines_complete`].
fn collect_lines_inner<R: BufRead>(reader: R, trim: bool) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    // Optimistically complete; flipped only on a real-fault BREAK.
    let mut complete = true;
    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => continue,
            Err(_) => {
                // Real I/O fault: the tail is unread. Stop (a persistent fault
                // would spin) and signal the partial read.
                complete = false;
                break;
            }
        };
        // Skip blank lines in both modes — they hold no data.
        if line.trim().is_empty() {
            continue;
        }
        if trim {
            out.push(line.trim().to_string());
        } else {
            out.push(line);
        }
    }
    (out, complete)
}

/// Outcome of [`run_trusted_with_timeout`]. Callers map this onto their own error
/// type (e.g. `ContextDetectFailure`).
#[derive(Debug)]
pub enum ShellTimeoutOutcome {
    /// Child completed within the deadline. Callers decide how to treat non-zero.
    Completed { status: ExitStatus, stdout: Vec<u8> },
    /// Trusted resolution found no installed binary (often "not configured").
    NotFound,
    /// `spawn()` failed otherwise; the string is a short reason.
    SpawnError(String),
    /// `try_wait()` errored after spawn succeeded.
    WaitError(String),
    /// Supervised process-group/Job or capture-worker cleanup was not proven.
    CleanupError(String),
    /// Deadline elapsed; the field reports whether bounded cleanup completed.
    Timeout { cleanup_succeeded: bool },
    /// Captured output exceeded the caller's explicit bound.
    OutputLimitExceeded { cleanup_succeeded: bool },
}

/// Compatibility adapter for the migrated core callers. The dangerous program
/// string is gone: callers must resolve a [`TrustedExecutable`] first. Capture,
/// timeout, environment clearing, and process-group/Job cleanup are owned by
/// the shared supervisor.
pub fn run_trusted_with_timeout(
    program: &crate::trusted_child::TrustedExecutable,
    args: &[&str],
    timeout: Duration,
    stdout_cap: usize,
    inherit_env: &[&str],
) -> ShellTimeoutOutcome {
    use crate::trusted_child::{ChildLimits, ChildOutcome, ChildSpec};

    let mut spec = ChildSpec::new(args, ChildLimits::new(timeout, stdout_cap, 64 * 1024))
        .inherit_env(inherit_env);
    if let Some(path) = crate::trusted_child::sanitized_ambient_path() {
        spec = spec.env("PATH", path);
    }
    match crate::trusted_child::run(program, &spec) {
        ChildOutcome::Completed { status, stdout, .. } => {
            ShellTimeoutOutcome::Completed { status, stdout }
        }
        ChildOutcome::SpawnError(reason) => ShellTimeoutOutcome::SpawnError(reason),
        ChildOutcome::WaitError(reason) => ShellTimeoutOutcome::WaitError(reason),
        ChildOutcome::CleanupError(reason) => ShellTimeoutOutcome::CleanupError(reason),
        ChildOutcome::Timeout { cleanup_succeeded } => {
            ShellTimeoutOutcome::Timeout { cleanup_succeeded }
        }
        ChildOutcome::OutputLimitExceeded {
            cleanup_succeeded, ..
        } => ShellTimeoutOutcome::OutputLimitExceeded { cleanup_succeeded },
    }
}

/// fsync the directory CONTAINING `path` so a freshly published/removed
/// directory entry (rename / unlink) is itself crash-durable, not just the file
/// body. On Unix the name→inode mutation isn't durable until the directory inode
/// is fsync'd; without this a crash right after an atomic publish can lose a
/// just-written entry (or resurrect a removed one). Callers fsync the body BEFORE
/// the rename; this makes the directory entry durable after it.
///
/// Unix-only real work; no-op `Ok(())` on non-Unix (no portable dir-fsync).
/// Returns the result (CodeRabbit R13 #5) and is `#[must_use]` so a dir-fsync
/// failure is logged or propagated, not silently dropped — see
/// [`fsync_parent_dir_logged`]. Consolidates per-module copies (CodeRabbit R9 #B).
#[cfg(unix)]
#[must_use = "a dir-fsync failure should be logged or propagated, not silently dropped"]
pub fn fsync_parent_dir(path: &Path) -> std::io::Result<()> {
    // A single-component relative destination (`commands.yaml`) flushes `.`
    // rather than skipping it (CodeRabbit R19 #2).
    Flush::Drive.parent(path)
}

/// How far a write must get before Tirith goes on.
///
/// The bytes are with the operating system either way, so a crash or a kill of
/// Tirith loses nothing. The two differ only after a power cut or a system crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flush {
    /// Fix the order and do not wait for the drive: nothing written later can be
    /// on disk without this. A power cut leaves an earlier, consistent state.
    ///
    /// Only macOS has a call for this. It is much cheaper than a full flush there
    /// (about 0.5 instead of 4 ms). Every other system waits for the drive.
    Order,
    /// Wait until the drive has stored the write.
    Drive,
}

impl Flush {
    pub(crate) fn file(self, file: &std::fs::File) -> std::io::Result<()> {
        #[cfg(target_os = "macos")]
        if self == Self::Order {
            use std::os::fd::AsRawFd as _;
            // SAFETY: `file` owns the descriptor for the whole call, and this
            // command takes no argument.
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_BARRIERFSYNC) } != -1 {
                return Ok(());
            }
            // Not every file system has a barrier. The full flush is stricter and
            // reports a real I/O error itself.
        }
        file.sync_all()
    }

    /// The same for the directory entry of `path`.
    #[cfg(unix)]
    pub(crate) fn parent(self, path: &Path) -> std::io::Result<()> {
        match path.parent() {
            Some(parent) if parent.as_os_str().is_empty() => {
                self.file(&std::fs::File::open(Path::new("."))?)
            }
            Some(parent) => self.file(&std::fs::File::open(parent)?),
            // No parent (root): nothing to flush.
            None => Ok(()),
        }
    }

    #[cfg(not(unix))]
    pub(crate) fn parent(self, _path: &Path) -> std::io::Result<()> {
        Ok(())
    }
}

/// No-op stand-in on non-Unix (directory fsync is not portable). See the unix
/// form for the durability rationale.
#[cfg(not(unix))]
#[must_use = "a dir-fsync failure should be logged or propagated, not silently dropped"]
pub fn fsync_parent_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// [`fsync_parent_dir`] for the common shape where the body is already fsync'd
/// and the publish succeeded: a trailing dir-fsync failure must not fail the
/// publish, but isn't silent either (CodeRabbit R13 #5) — logs a one-line stderr
/// diagnostic and returns nothing.
pub fn fsync_parent_dir_logged(path: &Path, context: &str) {
    if let Err(e) = fsync_parent_dir(path) {
        eprintln!(
            "tirith: warning: could not fsync parent directory of {} ({context}): {e}; \
             the write succeeded but its directory entry may not be crash-durable",
            path.display()
        );
    }
}

/// Create `dir` and any missing ancestors without following attacker-controlled
/// directory symlinks. Each component is opened relative to a retained parent
/// descriptor/handle before traversal continues, so replacing a checked parent
/// cannot redirect a later mkdir. Newly-created entries are made durable before
/// descent; durability failures retain the historical log-and-continue contract.
///
/// Unix permits only root-owned symlink aliases in a non-writable root-owned
/// parent (for example macOS `/var -> private/var`). User-writable symlink
/// components are refused. Windows retains no-reparse handles and verifies each
/// opened child's final identity against its held parent.
pub fn create_dir_durable(dir: &Path) -> std::io::Result<()> {
    contained_fs::create_dir_all_durable(dir)
}

/// Resolve the effective atomic-rewrite target for `path` (CodeRabbit R13b).
/// When `path` is a symlink to an existing target, returns the canonicalized
/// target so a `temp → rename` writes THROUGH the link (preserving it) instead of
/// replacing it. A regular/missing/dangling path returns `path` unchanged.
/// Callers must put their temp file in `dest.parent()` and fsync that parent.
pub fn resolve_symlink_target(path: &Path) -> std::path::PathBuf {
    match std::fs::symlink_metadata(path) {
        // Symlink whose target resolves: write through to the real file
        // (`canonicalize` errors on a dangling link, falling back to `path`).
        Ok(meta) if meta.file_type().is_symlink() => {
            std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
        }
        // Not a symlink: rename onto `path` directly.
        _ => path.to_path_buf(),
    }
}

/// Write `bytes` to `path` crash-atomically with `0600` permissions: write to a
/// randomly named temp file in the SAME directory (`O_EXCL` via
/// `NamedTempFile`), fsync its body, then atomically rename it onto `path`,
/// finally fsync the parent dir so the new name -> inode entry is durable. The
/// caller sees either the old file or the whole new file, never a torn one.
///
/// Two security properties fall out of the random temp name plus the rename:
/// there is no predictable temp path an attacker could pre-create or race, and
/// `rename` replaces whatever is at `path` (including a symlink) WITHOUT
/// following it, so a planted symlink at `path` cannot redirect the write onto a
/// sensitive file. (Contrast a fixed `path.with_extension("tmp")` opened without
/// `O_NOFOLLOW`, which both leaks a predictable name and follows a symlink.)
///
/// On unix the temp file is chmod'd `0600` before the rename and the chmod error
/// is propagated, so the `_0600` contract holds rather than silently publishing a
/// wider-mode file. The `NamedTempFile` default is already `0600`, so this is a
/// defensive re-assert that should never fail on a freshly created, owned temp.
/// Structured like `checkpoint::write_checkpoint_file_atomic`.
pub fn write_file_atomic_0600(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    replace_file_0600(path, bytes, Flush::Drive)?;
    // fsync the parent dir so the rename's name -> inode entry is durable. The
    // publish already succeeded, so a dir-fsync failure is LOGGED, not propagated;
    // no-op on non-unix.
    fsync_parent_dir_logged(path, "atomic file write");
    Ok(())
}

/// [`write_file_atomic_0600`] without the directory flush, for a caller that
/// must act on its failure.
pub(crate) fn replace_file_0600(path: &Path, bytes: &[u8], flush: Flush) -> std::io::Result<()> {
    use std::io::Write as _;
    // Always create the tempfile in the destination directory. A relative
    // filename (`build.receipt.json`) has no parent, and `NamedTempFile::new()`
    // then lands in `%TEMP%` / `/tmp`, which on Windows is often a different
    // volume (ERROR_NOT_SAME_DEVICE / os error 17 on persist/rename).
    let cwd;
    let dir = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(d) => d,
        None => {
            cwd = std::env::current_dir()?;
            &cwd
        }
    };
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    // Flush the body BEFORE the rename so the published name can never point at a
    // partially written file after a crash.
    flush.file(tmp.as_file())?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Truncate a string to a maximum number of bytes without breaking UTF-8.
/// Returns the original string if it is already within the limit.
pub fn truncate_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes == 0 {
        return String::new();
    }
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Simple Levenshtein distance for short strings.
pub fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (m, n) = (a.len(), b.len());
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in dp.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, val) in dp[0].iter_mut().enumerate() {
        *val = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            dp[i][j] = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
        }
    }
    dp[m][n]
}

/// Whether `levenshtein(a, b) <= 1`, in one linear pass without the distance
/// table: the hostname typosquat check asks this for every URL against every
/// known domain, so a command holding thousands of URLs paid a quadratic table
/// per pair (CORE-6).
pub fn within_one_edit(a: &str, b: &str) -> bool {
    let mut left = a.chars();
    let mut right = b.chars();
    loop {
        let (a, b) = (left.as_str(), right.as_str());
        match (left.next(), right.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if x == y => continue,
            _ => {
                // At the first difference, consume one scalar on either side
                // (insertion/deletion) or both (substitution). The rest must match.
                return left.as_str() == b
                    || a == right.as_str()
                    || left.as_str() == right.as_str();
            }
        }
    }
}

/// Normalize a path's separators to forward slashes for the `file.path_matches`
/// DSL predicate (its regexes are written with `/`, so a Windows `C:\repo\.env`
/// would never match otherwise). Both the FileScan path and `tirith rule test`
/// route through here for byte-identical normalization (CodeRabbit M13 PR #132).
/// `None` passes through (no path → no `file.path_matches` fact).
pub fn normalize_path_separators(path: Option<&Path>) -> Option<String> {
    path.map(|p| p.to_string_lossy().replace('\\', "/"))
}

/// Lowercase hex encoding of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Stable identity of an open file: Unix `(st_dev, st_ino)`, Windows volume
/// serial and file index. Taken from the open handle, never from a path.
pub fn file_identity(file: &std::fs::File) -> std::io::Result<(u64, u64)> {
    dirfd::file_identity(file)
}

/// Open one ancestor directory on a walk from the filesystem root. `name` is
/// relative to `parent`, or absolute when there is none. A link is refused.
///
/// Reading a directory and passing through it are different permissions.
/// Android gives an app only the second one on `/`, `/data` and `/data/data`,
/// which lead to every app's home, and a Linux host may do the same with
/// `/home`. Such a directory is opened for search only: the handle resolves
/// names and answers `fstat`, but it cannot be listed or synced.
#[cfg(unix)]
#[doc(hidden)]
pub fn open_ancestor_directory(
    parent: Option<&File>,
    name: &std::ffi::CStr,
) -> std::io::Result<File> {
    let opened = open_directory_without_links(parent, name, libc::O_RDONLY);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if matches!(&opened, Err(error) if error.raw_os_error() == Some(libc::EACCES)) {
        return open_directory_without_links(parent, name, libc::O_PATH);
    }
    opened
}

#[cfg(unix)]
fn open_directory_without_links(
    parent: Option<&File>,
    name: &std::ffi::CStr,
    access: libc::c_int,
) -> std::io::Result<File> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};

    // SAFETY: `name` is NUL-terminated and the parent is live, or AT_FDCWD.
    let fd = unsafe {
        libc::openat(
            parent.map_or(libc::AT_FDCWD, |parent| parent.as_raw_fd()),
            name.as_ptr(),
            access | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        // SAFETY: openat returned a fresh descriptor that nothing else owns.
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

/// Whether [`open_ancestor_directory`] opened this directory for search only.
#[cfg(unix)]
#[doc(hidden)]
pub fn is_search_only(directory: &File) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd as _;

        // SAFETY: F_GETFL only reads the flags of a live descriptor.
        let flags = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_GETFL) };
        flags >= 0 && flags & libc::O_PATH != 0
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = directory;
        false
    }
}

/// Whether Android guarantees that no other app can change this directory,
/// although the usual Unix owner and group rules would refuse it.
///
/// Android's `system` user owns `/data` and `/data/data`, and Android creates an
/// app's own `files` directory with group write access. Every Android user has
/// one group of the same number that no other app can join. Always false on
/// other systems, where such a group can have more members.
#[cfg(unix)]
#[doc(hidden)]
pub fn is_android_private_directory(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    cfg!(target_os = "android")
        && metadata.is_dir()
        && only_android_owner_can_write(
            metadata.uid(),
            metadata.gid(),
            metadata.mode(),
            // SAFETY: geteuid has no preconditions and cannot fail.
            unsafe { libc::geteuid() },
        )
}

#[cfg(unix)]
fn only_android_owner_can_write(uid: u32, gid: u32, mode: u32, effective_uid: u32) -> bool {
    const ANDROID_SYSTEM: u32 = 1000;
    (uid == ANDROID_SYSTEM || uid == effective_uid) && gid == uid && mode & 0o002 == 0
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// Whether `value` holds at least `len` hex digits in a row, in either case.
pub(crate) fn has_hex_run(value: &str, len: usize) -> bool {
    let mut run = 0;
    value.bytes().any(|byte| {
        run = if byte.is_ascii_hexdigit() { run + 1 } else { 0 };
        run >= len
    })
}

/// `value` is exactly `len` lowercase hex digits (`0-9a-f`; no uppercase).
pub fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// `value` is a UUID in canonical form: lowercase, hyphenated, 36 bytes, the
/// exact spelling `uuid::Uuid::to_string` produces. Uppercase, braced, URN and
/// simple (unhyphenated) spellings are refused.
pub fn is_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|parsed| parsed.to_string() == value)
}

/// Milliseconds since the Unix epoch, or `None` when the local clock reads
/// before the epoch.
pub fn now_ms() -> Option<u64> {
    crate::utc::unix_millis(jiff::Timestamp::now())
        .try_into()
        .ok()
}

/// CPU time the calling thread has used so far.
///
/// Wall-clock time also counts the time the thread waits for a CPU, so on
/// a loaded host (the parallel workspace test run) linear work looked slow.
/// A thread's CPU time is never more than its wall time, so a bound on it
/// is never stricter than the same bound on wall time.
#[cfg(all(test, unix))]
pub(crate) fn thread_cpu_time() -> std::time::Duration {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid, writable timespec for the call.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut now) };
    assert_eq!(
        rc,
        0,
        "CLOCK_THREAD_CPUTIME_ID: {}",
        std::io::Error::last_os_error()
    );
    std::time::Duration::new(
        u64::try_from(now.tv_sec).expect("non-negative seconds"),
        u32::try_from(now.tv_nsec).expect("nanoseconds below one second"),
    )
}

/// CPU time the calling thread has used so far (kernel plus user time).
#[cfg(all(test, windows))]
pub(crate) fn thread_cpu_time() -> std::time::Duration {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: the pseudo-handle names the calling thread and every out
    // pointer is a valid, writable FILETIME.
    let ok = unsafe {
        GetThreadTimes(
            GetCurrentThread(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    assert_ne!(ok, 0, "GetThreadTimes: {}", std::io::Error::last_os_error());
    // FILETIME counts 100-nanosecond intervals.
    let ticks = |t: FILETIME| (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime);
    std::time::Duration::from_nanos((ticks(kernel) + ticks(user)) * 100)
}

/// Stop later child processes from inheriting this process's open pipes.
///
/// A caller that reads Tirith's output waits until every copy of the pipe is
/// closed, so a background process that holds one delays the caller although
/// Tirith itself has ended. Rust marks the files it opens as private, but not
/// what the caller passed on: descriptors above 2 on Unix and the standard
/// handles on Windows. A child that is given the standard streams on purpose
/// still gets them.
pub fn keep_open_pipes_from_children() {
    #[cfg(unix)]
    for entry in std::fs::read_dir("/dev/fd").into_iter().flatten().flatten() {
        let name = entry.file_name();
        let descriptor = name.to_str().and_then(|name| name.parse::<i32>().ok());
        if let Some(descriptor) = descriptor.filter(|descriptor| *descriptor > 2) {
            // SAFETY: both calls only read and set the flags of a descriptor.
            // One that was closed in the meantime makes them fail.
            unsafe {
                let flags = libc::fcntl(descriptor, libc::F_GETFD);
                if flags != -1 {
                    libc::fcntl(descriptor, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};

        for handle in [
            std::io::stdin().as_raw_handle(),
            std::io::stdout().as_raw_handle(),
            std::io::stderr().as_raw_handle(),
        ] {
            // SAFETY: this only clears a flag of a standard handle, which lives
            // as long as the process. A missing one makes the call fail.
            unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
        }
    }
}

#[cfg(test)]
mod encoding_tests {
    use super::{has_hex_run, hex, is_lower_hex, is_uuid, now_ms, sha256_hex};

    #[test]
    fn hex_and_sha256_hex_are_lowercase() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(hex(&[]), "");
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_hex_run_has_to_be_unbroken() {
        for (value, expected) in [
            ("", false),
            ("abc", false),
            ("aBc9", true),
            ("xaBc9x", true),
            ("ab-c9", false),
            ("abg9ab", false),
            ("\u{e4}bc99", true),
        ] {
            assert_eq!(has_hex_run(value, 4), expected, "{value:?}");
        }
    }

    #[test]
    fn is_lower_hex_requires_exact_length_and_lowercase() {
        assert!(is_lower_hex("0123456789abcdef", 16));
        assert!(!is_lower_hex("0123456789ABCDEF", 16));
        assert!(!is_lower_hex("0123456789abcdeg", 16));
        assert!(!is_lower_hex("abc", 4));
        assert!(!is_lower_hex("abcd", 3));
        assert!(is_lower_hex("", 0));
    }

    #[test]
    fn is_uuid_accepts_only_the_canonical_spelling() {
        let id = uuid::Uuid::new_v4().to_string();
        assert!(is_uuid(&id));
        assert!(!is_uuid(&id.to_uppercase()));
        assert!(!is_uuid(&id.replace('-', "")));
        assert!(!is_uuid(&format!("{{{id}}}")));
        assert!(!is_uuid(&format!("urn:uuid:{id}")));
        assert!(!is_uuid("not-a-uuid"));
    }

    #[test]
    fn now_ms_reads_the_current_clock() {
        let now = now_ms().expect("test host clock is after the epoch");
        // 2020-01-01T00:00:00Z
        assert!(now > 1_577_836_800_000);
    }
}

#[cfg(test)]
mod open_regular_tests {
    use super::{
        open_regular_capped, read_regular_capped, read_store_lines, write_file_atomic_0600,
        OpenRegularError,
    };
    use std::path::Path;
    use tempfile::tempdir;

    #[test]
    fn atomic_write_of_a_relative_filename_stays_in_cwd() {
        // The cwd is process-global. Changing it without the shared guard races
        // every concurrent test that reads it: a guard built inside this window
        // records this test's temp directory as the cwd to restore, and once
        // that directory is removed every later `current_dir()` fails. Borrow
        // the guard's already-isolated cwd instead, which it restores before
        // removing its own root.
        let _global =
            tirith_test_support::GlobalStateGuard::new().expect("isolate process-global cwd state");
        let cwd = std::env::current_dir().unwrap();
        write_file_atomic_0600(Path::new("receipt.json"), b"{\"ok\":true}")
            .expect("relative persist must not cross volumes");
        assert_eq!(
            std::fs::read(cwd.join("receipt.json")).unwrap(),
            b"{\"ok\":true}"
        );
    }

    #[test]
    fn regular_file_within_cap_reads() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("ok.bin");
        std::fs::write(&p, b"hello").unwrap();
        let bytes = read_regular_capped(&p, 1024).expect("regular file reads");
        assert_eq!(bytes, b"hello");
        // The handle-returning form opens it too.
        assert!(open_regular_capped(&p, 1024).is_ok());
    }

    #[test]
    fn oversized_regular_file_is_rejected_before_read() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("big.bin");
        // One byte over the cap — the fstat size gate must reject it.
        std::fs::write(&p, vec![b'x'; 1025]).unwrap();
        assert!(matches!(
            read_regular_capped(&p, 1024),
            Err(OpenRegularError::TooLarge)
        ));
        assert!(matches!(
            open_regular_capped(&p, 1024),
            Err(OpenRegularError::TooLarge)
        ));
    }

    #[test]
    fn exactly_cap_bytes_is_accepted() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("exact.bin");
        std::fs::write(&p, vec![b'y'; 1024]).unwrap();
        let bytes = read_regular_capped(&p, 1024).expect("exactly cap is fine");
        assert_eq!(bytes.len(), 1024);
    }

    #[test]
    fn absent_path_is_not_found() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("nope.bin");
        assert!(matches!(
            read_regular_capped(&p, 1024),
            Err(OpenRegularError::NotFound)
        ));
        assert!(matches!(
            open_regular_capped(&p, 1024),
            Err(OpenRegularError::NotFound)
        ));
    }

    #[test]
    fn directory_is_not_regular_file() {
        let dir = tempdir().unwrap();
        // A directory must be rejected by the fstat (a dir is never a file).
        match open_regular_capped(dir.path(), 1024) {
            Err(OpenRegularError::NotRegularFile) => {}
            // Some platforms refuse to `open` a directory at all, surfacing an
            // Io error instead — also acceptable.
            Err(OpenRegularError::Io(_)) => {}
            other => panic!("a directory must not open as a regular file, got {other:?}"),
        }
    }

    /// R11 #1: a FIFO at a store path must NOT hang `read_store_lines` — the
    /// helper opens O_NONBLOCK and rejects it via the post-open fstat, reading
    /// empty. A regression to a blocking read would hang here. Unix-only.
    #[cfg(unix)]
    #[test]
    fn fifo_store_does_not_hang_and_reads_empty() {
        use std::ffi::CString;
        let dir = tempdir().unwrap();
        let fifo = dir.path().join("store.fifo");
        let c_path = CString::new(fifo.as_os_str().to_str().unwrap()).unwrap();
        if unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) } != 0 {
            eprintln!("skipping: mkfifo unsupported here");
            return;
        }
        // Must complete promptly; a blocking read on the FIFO would hang.
        assert!(
            read_store_lines(&fifo).is_empty(),
            "a FIFO store must read as empty, not block"
        );
        // And the helper itself rejects it as non-regular (no block).
        assert!(matches!(
            open_regular_capped(&fifo, u64::MAX),
            Err(OpenRegularError::NotRegularFile)
        ));
    }

    /// R11 #1: a symlink to a FIFO must also be rejected — `fstat` on the open fd
    /// follows it to the FIFO inode and refuses it without blocking. Unix-only.
    #[cfg(unix)]
    #[test]
    fn symlink_to_fifo_does_not_hang() {
        use std::ffi::CString;
        let dir = tempdir().unwrap();
        let real_fifo = dir.path().join("real.fifo");
        let c_path = CString::new(real_fifo.as_os_str().to_str().unwrap()).unwrap();
        if unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) } != 0 {
            eprintln!("skipping: mkfifo unsupported here");
            return;
        }
        let link = dir.path().join("link.fifo");
        std::os::unix::fs::symlink(&real_fifo, &link).unwrap();
        assert!(
            read_store_lines(&link).is_empty(),
            "a symlink-to-FIFO store must read as empty, not block"
        );
        assert!(matches!(
            read_regular_capped(&link, 4096),
            Err(OpenRegularError::NotRegularFile)
        ));
    }
}

#[cfg(test)]
mod no_follow_tests {
    use super::{
        canonical_within, open_read_no_follow_capped, open_write_no_follow,
        read_text_no_follow_capped, OpenRegularError,
    };
    use tempfile::tempdir;

    #[test]
    fn open_write_no_follow_writes_to_a_normal_path() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("out.txt");
        {
            use std::io::Write as _;
            let mut f = open_write_no_follow(&p, true).expect("write to a normal path");
            f.write_all(b"payload").unwrap();
        }
        assert_eq!(std::fs::read(&p).unwrap(), b"payload");
    }

    /// O_NOFOLLOW (unix) / symlink_metadata reject (non-unix): a write target that
    /// is a symlink to a sentinel must be REFUSED, leaving the sentinel untouched.
    /// A regression that followed the link would clobber the sentinel.
    #[cfg(unix)]
    #[test]
    fn open_write_no_follow_refuses_symlink_and_leaves_target_unchanged() {
        let dir = tempdir().unwrap();
        let sentinel = dir.path().join("sentinel.txt");
        std::fs::write(&sentinel, b"original").unwrap();
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&sentinel, &link).unwrap();

        let err = open_write_no_follow(&link, true)
            .expect_err("opening a symlinked write target must be refused");
        // unix surfaces ELOOP for an O_NOFOLLOW symlink; assert on the raw errno so
        // the refusal reason is exactly "followed-a-symlink", not some other I/O error.
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        // The sentinel must be byte-for-byte unchanged: the write never reached it.
        assert_eq!(
            std::fs::read(&sentinel).unwrap(),
            b"original",
            "the symlink target must be untouched"
        );
    }

    #[test]
    fn open_read_no_follow_capped_reads_a_normal_file() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("ok.bin");
        std::fs::write(&p, b"hello").unwrap();
        let file = open_read_no_follow_capped(&p, 1024).expect("a normal file opens");
        let meta = file.metadata().unwrap();
        assert_eq!(meta.len(), 5);
        // And the read helper returns its bytes.
        assert_eq!(
            read_text_no_follow_capped(&p, 1024).expect("reads bytes"),
            b"hello"
        );
    }

    #[test]
    fn open_read_no_follow_capped_respects_the_cap() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("big.bin");
        // One byte over the cap — open succeeds (regular file) but the size fstat
        // in check_regular_capped must reject it before any read.
        std::fs::write(&p, vec![b'x'; 1025]).unwrap();
        assert!(matches!(
            open_read_no_follow_capped(&p, 1024),
            Err(OpenRegularError::TooLarge)
        ));
        assert!(matches!(
            read_text_no_follow_capped(&p, 1024),
            Err(OpenRegularError::TooLarge)
        ));
        // Exactly at the cap is accepted.
        let exact = dir.path().join("exact.bin");
        std::fs::write(&exact, vec![b'y'; 1024]).unwrap();
        assert_eq!(
            read_text_no_follow_capped(&exact, 1024)
                .expect("exactly cap is fine")
                .len(),
            1024
        );
    }

    #[test]
    fn open_read_no_follow_capped_absent_is_not_found() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("nope.bin");
        assert!(matches!(
            open_read_no_follow_capped(&p, 1024),
            Err(OpenRegularError::NotFound)
        ));
    }

    /// A symlink to a perfectly ordinary regular file must STILL be refused — the
    /// no-follow reader rejects the link itself (ELOOP → NotRegularFile), never
    /// opening the target. This is the whole point of the helper.
    #[cfg(unix)]
    #[test]
    fn open_read_no_follow_capped_refuses_symlink_to_regular_file() {
        let dir = tempdir().unwrap();
        let real = dir.path().join("real.bin");
        std::fs::write(&real, b"secret-contents").unwrap();
        let link = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(matches!(
            open_read_no_follow_capped(&link, 4096),
            Err(OpenRegularError::NotRegularFile)
        ));
        assert!(matches!(
            read_text_no_follow_capped(&link, 4096),
            Err(OpenRegularError::NotRegularFile)
        ));
    }

    #[test]
    fn canonical_within_true_for_a_path_inside_root() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        // An existing child.
        let inside = root.join("child.txt");
        std::fs::write(&inside, b"x").unwrap();
        assert!(canonical_within(&inside, root));
        // A not-yet-created child: parent canonicalizes, name re-attached.
        let not_yet = root.join("does-not-exist-yet.txt");
        assert!(
            canonical_within(&not_yet, root),
            "a missing-but-inside target must still be contained"
        );
    }

    #[test]
    fn canonical_within_false_for_dotdot_escape() {
        let dir = tempdir().unwrap();
        // root/inner is the trusted root; root/inner/../escape resolves to
        // root/escape which is OUTSIDE inner.
        let inner = dir.path().join("inner");
        std::fs::create_dir(&inner).unwrap();
        let escape = dir.path().join("escape.txt");
        std::fs::write(&escape, b"x").unwrap();
        let traversal = inner.join("..").join("escape.txt");
        assert!(
            !canonical_within(&traversal, &inner),
            "a ../ escape must resolve outside the root and be rejected"
        );
    }

    #[cfg(unix)]
    #[test]
    fn canonical_within_resolves_existing_leaf_symlink() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir(&root).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let secret = outside.join("secret.txt");
        std::fs::write(&secret, b"secret").unwrap();
        let link = root.join("leaf.txt");
        std::os::unix::fs::symlink(&secret, &link).unwrap();

        assert!(
            !canonical_within(&link, &root),
            "an existing leaf symlink that resolves outside root must be rejected"
        );
    }

    /// `sha256_from_handle` streams a digest that matches an independent Rust
    /// computation, and a file over the budget yields `BudgetExceeded` (no
    /// unbounded hash, no digest).
    #[test]
    fn sha256_from_handle_matches_and_respects_budget() {
        use super::{open_read_no_follow_capped, sha256_from_handle, HashOutcome};
        use sha2::{Digest, Sha256};
        let dir = tempdir().unwrap();
        let p = dir.path().join("payload.bin");
        let bytes = b"the quick brown fox jumps over the lazy dog";
        std::fs::write(&p, bytes).unwrap();

        // Independent reference digest (NEVER shelling out to sha256sum).
        let expected: String = hex::encode(Sha256::digest(bytes));

        // Within budget: the streamed digest matches the reference exactly.
        let f = open_read_no_follow_capped(&p, u64::MAX).unwrap();
        assert_eq!(
            sha256_from_handle(f, 1024).unwrap(),
            HashOutcome::Digest(expected.clone())
        );

        // Exactly at the budget still hashes (boundary).
        let f = open_read_no_follow_capped(&p, u64::MAX).unwrap();
        assert_eq!(
            sha256_from_handle(f, bytes.len() as u64).unwrap(),
            HashOutcome::Digest(expected)
        );

        // One byte under the size: over budget, abandoned with no digest.
        let f = open_read_no_follow_capped(&p, u64::MAX).unwrap();
        assert_eq!(
            sha256_from_handle(f, (bytes.len() as u64) - 1).unwrap(),
            HashOutcome::BudgetExceeded
        );
    }

    /// The intermediate-directory symlink case O_NOFOLLOW alone does NOT catch:
    /// root/link is a symlink to an outside dir, so root/link/file resolves
    /// outside root even though `file` is not itself a symlink.
    #[cfg(unix)]
    #[test]
    fn canonical_within_false_when_intermediate_dir_is_symlink_outside_root() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let base = tempdir().unwrap();
        let root = base.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let outside = base.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"x").unwrap();

        // root/link → outside (an intermediate-directory symlink escape).
        let link = root.join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let escaping = link.join("secret.txt");
        assert!(
            !canonical_within(&escaping, &root),
            "an intermediate-dir symlink pointing outside root must be rejected"
        );
    }
}

#[cfg(all(test, unix))]
mod ancestor_directory_tests {
    use super::*;

    /// Android's `/data` and a `/home` with mode 0711 let a user pass but not
    /// look. A file below them must stay reachable and writable.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn walk_passes_a_directory_that_may_not_be_read() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let closed = base.join("closed");
        let home = closed.join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o311)).unwrap();

        let base_name = std::ffi::CString::new(base.to_str().unwrap()).unwrap();
        let base_dir = open_ancestor_directory(None, &base_name).unwrap();
        let closed_dir = open_ancestor_directory(Some(&base_dir), c"closed").unwrap();
        assert_eq!(closed_dir.metadata().unwrap().mode() & 0o777, 0o311);
        assert!(is_search_only(&closed_dir));
        assert!(!is_search_only(&base_dir));
        open_ancestor_directory(Some(&closed_dir), c"home").unwrap();

        let target = home.join("new/file");
        create_dir_durable(target.parent().unwrap()).unwrap();
        write_file_atomic_0600(&target, b"saved").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"saved");

        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn walk_refuses_a_link() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        std::fs::create_dir(base.join("real")).unwrap();
        std::os::unix::fs::symlink("real", base.join("link")).unwrap();
        let base_name = std::ffi::CString::new(base.to_str().unwrap()).unwrap();
        let base_dir = open_ancestor_directory(None, &base_name).unwrap();
        open_ancestor_directory(Some(&base_dir), c"real").unwrap();
        open_ancestor_directory(Some(&base_dir), c"link").unwrap_err();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn walk_refuses_a_link_at_a_directory_that_may_not_be_read() {
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let closed = base.join("closed");
        std::fs::create_dir_all(closed.join("real")).unwrap();
        symlink("real", closed.join("link")).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o311)).unwrap();
        let base_name = std::ffi::CString::new(base.to_str().unwrap()).unwrap();
        let base_dir = open_ancestor_directory(None, &base_name).unwrap();

        // A link below it.
        let closed_dir = open_ancestor_directory(Some(&base_dir), c"closed").unwrap();
        assert!(is_search_only(&closed_dir));
        open_ancestor_directory(Some(&closed_dir), c"real").unwrap();
        open_ancestor_directory(Some(&closed_dir), c"link").unwrap_err();

        // A link in its place, also if it comes between the two attempts to open.
        std::fs::rename(&closed, base.join("moved")).unwrap();
        symlink("moved", &closed).unwrap();
        open_ancestor_directory(Some(&base_dir), c"closed").unwrap_err();
        open_directory_without_links(Some(&base_dir), c"moved", libc::O_PATH).unwrap();
        open_directory_without_links(Some(&base_dir), c"closed", libc::O_PATH).unwrap_err();

        let moved = base.join("moved");
        std::fs::set_permissions(&moved, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn android_ownership_rule_accepts_only_the_system_and_the_app_itself() {
        const APP: u32 = 10234;
        // /data and /data/data, then the app's own files directory.
        assert!(only_android_owner_can_write(1000, 1000, 0o40771, APP));
        assert!(only_android_owner_can_write(APP, APP, 0o40771, APP));
        // Another app, a shared group, and a directory open to everyone.
        assert!(!only_android_owner_can_write(10235, 10235, 0o40771, APP));
        assert!(!only_android_owner_can_write(APP, 1015, 0o40771, APP));
        assert!(!only_android_owner_can_write(1000, 1015, 0o40771, APP));
        assert!(!only_android_owner_can_write(1000, 1000, 0o40777, APP));
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn android_ownership_rule_is_for_android_only() {
        let root = tempfile::tempdir().unwrap();
        assert!(!is_android_private_directory(
            &root.path().metadata().unwrap()
        ));
    }
}

#[cfg(test)]
mod store_line_tests {
    use super::{collect_store_lines, collect_store_lines_complete};
    use std::io::{self, BufRead, Read};

    /// A `BufRead` that yields good lines, then a PERSISTENT non-`InvalidData`
    /// error on every subsequent call (a hard I/O fault). The contract is to
    /// BREAK, not spin, so the call returns only the lines read before the fault.
    struct PersistentErrorReader {
        good: Vec<String>,
        idx: usize,
    }

    impl Read for PersistentErrorReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            // Only here to satisfy the `Read` supertrait bound; `lines()` uses
            // `read_line`.
            Err(io::Error::other("unused"))
        }
    }

    impl BufRead for PersistentErrorReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Ok(&[])
        }
        fn consume(&mut self, _amt: usize) {}
        // Override `read_line` directly (what `lines()` calls) to control each
        // iteration.
        fn read_line(&mut self, buf: &mut String) -> io::Result<usize> {
            if self.idx < self.good.len() {
                buf.push_str(&self.good[self.idx]);
                buf.push('\n');
                self.idx += 1;
                Ok(self.good[self.idx - 1].len() + 1)
            } else {
                // Persistent fault: the SAME error every call — a continue-on-all
                // -errors loop would never terminate.
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "persistent fault",
                ))
            }
        }
    }

    #[test]
    fn persistent_non_invaliddata_error_breaks_does_not_spin() {
        // CodeRabbit R6 #7: `collect_store_lines` must BREAK on a non-`InvalidData`
        // error (an unbounded continue would spin). A regression hangs here.
        let reader = PersistentErrorReader {
            good: vec!["one".to_string(), "two".to_string()],
            idx: 0,
        };
        let lines = collect_store_lines(reader);
        assert_eq!(lines, vec!["one".to_string(), "two".to_string()]);
    }

    #[test]
    fn invalid_utf8_line_is_skipped_not_fatal() {
        // Recoverable case: a single invalid-UTF-8 line is skipped, the reader
        // keeps going.
        let bytes: Vec<u8> = [b"good1\n".as_ref(), &[0xff, 0xfe, b'\n'], b"good2\n"].concat();
        let lines = collect_store_lines(std::io::BufReader::new(&bytes[..]));
        assert_eq!(lines, vec!["good1".to_string(), "good2".to_string()]);
    }

    #[test]
    fn complete_flag_false_on_mid_file_io_fault() {
        // CodeRabbit R13 #1: a mid-file I/O fault leaves the tail unread, so
        // `complete == false` forbids a rewrite (the partial lines are still
        // returned for the fail-open reader).
        let reader = PersistentErrorReader {
            good: vec!["one".to_string(), "two".to_string()],
            idx: 0,
        };
        let (lines, complete) = collect_store_lines_complete(reader);
        assert_eq!(lines, vec!["one".to_string(), "two".to_string()]);
        assert!(!complete, "a broken mid-file read must report incomplete");
    }

    #[test]
    fn complete_flag_true_on_clean_eof_and_skipped_invalid_utf8() {
        // A clean read (even skipping a bad-UTF-8 line) reaches EOF, so the image
        // is COMPLETE and safe to rewrite from.
        let bytes: Vec<u8> = [b"good1\n".as_ref(), &[0xff, 0xfe, b'\n'], b"good2\n"].concat();
        let (lines, complete) = collect_store_lines_complete(std::io::BufReader::new(&bytes[..]));
        assert_eq!(lines, vec!["good1".to_string(), "good2".to_string()]);
        assert!(
            complete,
            "a clean EOF (even skipping bad UTF-8) is complete"
        );
    }

    #[test]
    fn raw_variant_preserves_surrounding_whitespace_but_drops_blank_lines() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        use super::collect_store_lines_raw_complete;
        // CodeRabbit R15 #3 — the raw collector preserves surrounding whitespace
        // on content lines (for a byte-for-byte rewrite) but still drops blank ones.
        let input = "  {\"unknown\":\"x\"}  \n\t{\"a\":1}\n   \n\n\tplain content\t\n";
        let (raw, complete) =
            collect_store_lines_raw_complete(std::io::BufReader::new(input.as_bytes()));
        assert!(complete, "a clean read is complete");
        assert_eq!(
            raw,
            vec![
                "  {\"unknown\":\"x\"}  ".to_string(), // (1) verbatim: surrounding spaces kept
                "\t{\"a\":1}".to_string(),             // verbatim: leading tab kept
                "\tplain content\t".to_string(),       // verbatim: leading + trailing tab kept
            ],
            "raw variant must keep each non-blank line byte-for-byte and drop blank lines"
        );

        // CONTRAST: the TRIMMED variant (read path) strips that same whitespace,
        // proving the two variants differ exactly on the preserve property.
        let (trimmed, _) = collect_store_lines_complete(std::io::BufReader::new(input.as_bytes()));
        assert_eq!(
            trimmed,
            vec![
                "{\"unknown\":\"x\"}".to_string(),
                "{\"a\":1}".to_string(),
                "plain content".to_string(),
            ],
            "trimmed variant must still strip whitespace for the parse path"
        );
    }
}

#[cfg(all(test, unix))]
mod fsync_parent_dir_tests {
    use super::fsync_parent_dir;
    use std::path::Path;

    #[test]
    fn single_component_relative_path_fsyncs_cwd() {
        // CodeRabbit R19 #2: a single-component relative dest has `parent() ==
        // Some("")`; the fix fsyncs `.` rather than skipping. The test process
        // always has an openable cwd, so this must succeed.
        fsync_parent_dir(Path::new("commands.yaml"))
            .expect("single-component relative path must fsync the cwd, not skip");
    }

    #[test]
    fn root_path_with_no_parent_is_noop_ok() {
        // The no-parent case (`/`) stays a vacuous `Ok(())` no-op.
        fsync_parent_dir(Path::new("/")).expect("a path with no parent is a vacuous Ok no-op");
    }
}

#[cfg(test)]
mod write_file_atomic_tests {
    use super::write_file_atomic_0600;

    #[test]
    fn publishes_whole_file_and_leaves_no_temp() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // The crash-atomic write must publish the COMPLETE bytes under the target
        // name and leave NO temp sibling behind (proving it used temp+rename, not
        // an in-place write a crash mid-write could truncate). It must also fully
        // replace any pre-existing content rather than appending. Mirrors the
        // checkpoint helper's publish test.
        let tmpdir = tempfile::tempdir().unwrap();
        let target = tmpdir.path().join("data.bin");

        // A pre-existing (e.g. stale/partial) file must be fully replaced.
        std::fs::write(
            &target,
            "STALE PARTIAL CONTENT that must be replaced wholesale",
        )
        .unwrap();

        let payload = b"the complete new payload bytes";
        write_file_atomic_0600(&target, payload).expect("atomic write must succeed");

        assert_eq!(
            std::fs::read(&target).unwrap(),
            payload,
            "the target must hold exactly the new bytes (no truncation, no append)"
        );

        // The directory must contain ONLY the target file. A NamedTempFile that was
        // renamed into place leaves nothing behind, so a leftover temp sibling would
        // mean the publish was not a clean rename.
        let leftovers: Vec<String> = std::fs::read_dir(tmpdir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "data.bin")
            .collect();
        assert!(
            leftovers.is_empty(),
            "no temp file must remain after an atomic publish, found: {leftovers:?}"
        );
    }

    #[test]
    fn create_dir_durable_creates_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        // Missing ancestors -> exercises the create_dir_all fallback branch.
        let nested = tmp.path().join("a").join("b");
        super::create_dir_durable(&nested).expect("create nested");
        assert!(nested.is_dir());
        // Already-present -> Ok and idempotent (the no-fsync steady-state path).
        super::create_dir_durable(&nested).expect("idempotent on existing dir");
        assert!(nested.is_dir());
        // Single missing leaf under an existing parent -> the create_dir Ok path.
        let leaf = tmp.path().join("c");
        super::create_dir_durable(&leaf).expect("create leaf");
        assert!(leaf.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_durable_rejects_existing_symlink_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let link = tmp.path().join("linked-dir");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();

        assert!(
            super::create_dir_durable(&link).is_err(),
            "an existing directory symlink must not be accepted as a durable directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_durable_rejects_intermediate_symlink_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let link = tmp.path().join("linked-parent");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();

        let escaped_child = link.join("nested").join("leaf");
        super::create_dir_durable(&escaped_child)
            .expect_err("an intermediate directory symlink must be rejected");
        assert!(
            !outside.path().join("nested").exists(),
            "secure traversal must not create anything through the link target"
        );
    }

    #[test]
    fn create_dir_durable_rejects_existing_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("not-a-directory");
        std::fs::write(&file, b"x").unwrap();
        assert!(super::create_dir_durable(&file).is_err());
    }
}

#[cfg(test)]
mod normalize_path_separators_tests {
    use super::normalize_path_separators;
    use std::path::Path;

    #[test]
    fn backslashes_become_forward_slashes() {
        assert_eq!(
            normalize_path_separators(Some(Path::new(r"C:\repo\.env"))).as_deref(),
            Some("C:/repo/.env"),
            "Windows backslash separators must normalize to forward slashes so \
             `file.path_matches` regexes (written with `/`) match"
        );
    }

    #[test]
    fn none_passes_through() {
        assert_eq!(
            normalize_path_separators(None),
            None,
            "no path → None, so there is no `file.path_matches` fact"
        );
    }

    #[test]
    fn mixed_separators_normalize_to_forward_slashes() {
        assert_eq!(
            normalize_path_separators(Some(Path::new(r"a/b\c/d\.env"))).as_deref(),
            Some("a/b/c/d/.env"),
            "mixed `/` and `\\` separators all normalize to `/`"
        );
    }

    #[test]
    fn plain_forward_slash_path_is_unchanged() {
        // A POSIX path with no backslashes is returned byte-identical.
        assert_eq!(
            normalize_path_separators(Some(Path::new("src/secrets/.env"))).as_deref(),
            Some("src/secrets/.env"),
            "a path with no backslashes is returned unchanged"
        );
    }
}

#[cfg(test)]
mod one_edit_tests {
    use super::{levenshtein, within_one_edit};

    #[test]
    fn within_one_edit_matches_levenshtein() {
        let words = [
            "",
            "a",
            "ab",
            "ba",
            "aa",
            "aaa",
            "a\u{301}",
            "a\u{10400}",
            "\u{10400}b",
            "a\u{10400}b",
            "aßb",
            "abc",
            "acb",
            "abd",
            "abcd",
            "github.com",
            "githab.com",
            "githubb.com",
            "gthub.com",
            "gitlab.com",
            "glthub.com",
            "github.co",
            "xgithub.com",
            "githuc.org",
            "\u{440}\u{430}\u{443}\u{440}\u{430}l.com",
            "paypal.com",
            "paypa1.com",
        ];
        for a in words {
            for b in words {
                assert_eq!(
                    within_one_edit(a, b),
                    levenshtein(a, b) <= 1,
                    "{a:?} vs {b:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod flush_tests {
    use super::{replace_file_0600, Flush};

    #[test]
    fn both_levels_publish_the_whole_file_and_report_a_missing_directory() {
        let directory = tempfile::tempdir().unwrap();
        for (flush, body) in [(Flush::Order, "first"), (Flush::Drive, "second")] {
            let path = directory.path().join("state");
            replace_file_0600(&path, body.as_bytes(), flush).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
            flush.parent(&path).unwrap();
            // Windows flushes only a file that is open for writing.
            let writable = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            flush.file(&writable).unwrap();
            #[cfg(unix)]
            assert!(flush.parent(&directory.path().join("gone/state")).is_err());
        }
    }

    /// A pipe has nothing to flush. The call without the wait must not hide that.
    #[cfg(unix)]
    #[test]
    fn a_refused_flush_is_an_error_at_both_levels() {
        let (reader, _writer) = std::io::pipe().unwrap();
        let file = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
        assert!(Flush::Order.file(&file).is_err());
        assert!(Flush::Drive.file(&file).is_err());
    }
}

#[cfg(test)]
mod open_pipe_tests {
    use super::keep_open_pipes_from_children;

    #[cfg(unix)]
    #[test]
    fn a_descriptor_from_the_caller_does_not_reach_later_children() {
        use std::os::fd::AsRawFd as _;

        let (_reader, writer) = std::io::pipe().unwrap();
        let descriptor = writer.as_raw_fd();
        // SAFETY: `writer` keeps the descriptor open for both calls.
        let flags = |set: Option<i32>| unsafe {
            if let Some(set) = set {
                assert_ne!(libc::fcntl(descriptor, libc::F_SETFD, set), -1);
            }
            libc::fcntl(descriptor, libc::F_GETFD)
        };
        assert_eq!(flags(Some(0)) & libc::FD_CLOEXEC, 0);
        keep_open_pipes_from_children();
        assert_eq!(flags(None) & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
    }

    /// Three processes of this program: a caller that reads the output of a
    /// check, and the check, which ends and leaves a background process.
    #[test]
    #[allow(clippy::zombie_processes)] // The check ends before the background process.
    fn a_background_process_does_not_keep_the_caller_waiting() {
        use std::io::{copy, sink};
        use std::net::{Shutdown, TcpListener, TcpStream};
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        const ROLE: &str = "TIRITH_TEST_OPEN_PIPE_ROLE";
        const TEST: &str = "TIRITH_TEST_OPEN_PIPE_ADDRESS";
        const BACKGROUND: Duration = Duration::from_secs(20);
        let start = |role: &str| {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "util::open_pipe_tests::a_background_process_does_not_keep_the_caller_waiting",
                ])
                .env(ROLE, role);
            command
        };
        match std::env::var(ROLE).as_deref() {
            Ok("background") => {
                // It works until the test closes the connection.
                let mut test = TcpStream::connect(std::env::var(TEST).unwrap()).unwrap();
                test.set_read_timeout(Some(BACKGROUND)).unwrap();
                let _ = copy(&mut test, &mut sink());
            }
            Ok(_) => {
                keep_open_pipes_from_children();
                start("background")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap();
            }
            Err(_) => {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let address = listener.local_addr().unwrap().to_string();
                let started = Instant::now();
                let output = start("check").env(TEST, address).output().unwrap();
                assert!(output.status.success(), "{output:?}");
                assert!(started.elapsed() < BACKGROUND / 2);
                // The test leaves no process behind.
                let (mut background, _) = listener.accept().unwrap();
                background.shutdown(Shutdown::Write).unwrap();
                let _ = copy(&mut background, &mut sink());
            }
        }
    }
}
