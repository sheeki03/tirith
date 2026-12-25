//! Why the audit log cannot be written, and the repair for a log that belongs
//! to another account or is over the size limit.
//!
//! tirith appends only to a log that the current user owns. A first check from
//! an administrator or `sudo` shell can leave a log that belongs to somebody
//! else; from then on nothing is recorded. A log from a version without a size
//! limit can be too large for this one. The reasons here are categories: they
//! never carry a path, a command or an account name.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::{head_path, MAX_AUDIT_LOG_BYTES, MAX_AUDIT_LOG_LINES};

/// Room below which the log counts as full. Most entries are far smaller.
const ENTRY_ROOM: u64 = 64 * 1024;

/// Something about the log, its receipt or their folder that stops appends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LogObstacle {
    OtherOwner,
    NotARegularFile,
    NotWritable,
    FolderNotWritable,
    Full,
    TooLarge,
}

impl LogObstacle {
    /// One sentence that names the cause.
    pub fn explain(self) -> &'static str {
        match self {
            Self::OtherOwner => {
                "The audit log or its receipt belongs to another account, so new checks are \
                 not recorded. This happens after a check in an administrator or sudo shell."
            }
            Self::NotARegularFile => {
                "The audit log or its receipt is a link, a directory or another special file, \
                 so new checks are not recorded."
            }
            Self::NotWritable => {
                "The audit log or its receipt does not allow access, so new checks are not \
                 recorded."
            }
            Self::FolderNotWritable => {
                "Your account cannot write to the folder of the audit log, so new checks are \
                 not recorded."
            }
            Self::Full => "The audit log is full, so new checks may not be recorded.",
            Self::TooLarge => {
                "The audit log is larger than tirith allows, so new checks are not recorded."
            }
        }
    }

    /// What the user can do about it.
    pub fn remedy(self) -> &'static str {
        match self {
            Self::OtherOwner | Self::TooLarge => {
                "Run `tirith doctor --fix`; it keeps the old file."
            }
            Self::NotARegularFile => "Move it away from the log path that `tirith doctor` shows.",
            Self::NotWritable => "Allow your account to read and write it.",
            Self::FolderNotWritable => {
                "Give your account write access to it; `tirith doctor` shows the log path."
            }
            Self::Full => "Run `tirith audit rotate --apply`.",
        }
    }
}

/// Look at the log without writing to it. `None` means nothing visible explains
/// a failed append; it does not promise that the next one succeeds.
pub fn log_obstacle(path: &Path) -> Option<LogObstacle> {
    let log = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            return Some(LogObstacle::FolderNotWritable);
        }
        Err(_) => return folder_obstacle(path),
    };
    let head = head_path(path);
    let head_metadata = fs::symlink_metadata(&head).ok();
    if !log.is_file() || head_metadata.as_ref().is_some_and(|head| !head.is_file()) {
        return Some(LogObstacle::NotARegularFile);
    }
    if belongs_to_another(path) || belongs_to_another(&head) {
        return Some(LogObstacle::OtherOwner);
    }
    if let Some(obstacle) = folder_obstacle(path) {
        return Some(obstacle);
    }
    if is_denied(path, true) || (head_metadata.is_some() && is_denied(&head, false)) {
        return Some(LogObstacle::NotWritable);
    }
    if log.len() > MAX_AUDIT_LOG_BYTES {
        return Some(LogObstacle::TooLarge);
    }
    let lines = super::read_head(path)
        .ok()
        .flatten()
        .map_or(0, |head| head.count);
    (log.len() + ENTRY_ROOM > MAX_AUDIT_LOG_BYTES || lines >= MAX_AUDIT_LOG_LINES as u64)
        .then_some(LogObstacle::Full)
}

/// Opened without following a link or waiting for a pipe, in case the file was
/// replaced after its type was read.
fn is_denied(path: &Path, append: bool) -> bool {
    let mut options = fs::OpenOptions::new();
    options.read(true).append(append);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    matches!(options.open(path), Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
}

/// The first check creates the folder, so the nearest existing one counts.
#[cfg(unix)]
fn folder_obstacle(path: &Path) -> Option<LogObstacle> {
    use std::os::unix::ffi::OsStrExt;

    let folder = path
        .ancestors()
        .skip(1)
        .find(|folder| folder.as_os_str().is_empty() || folder.exists())?;
    let folder = if folder.as_os_str().is_empty() {
        Path::new(".")
    } else {
        folder
    };
    let name = std::ffi::CString::new(folder.as_os_str().as_bytes()).ok()?;
    // SAFETY: `name` is NUL-terminated and outlives the call.
    (unsafe { libc::access(name.as_ptr(), libc::W_OK | libc::X_OK) } != 0)
        .then_some(LogObstacle::FolderNotWritable)
}

#[cfg(not(unix))]
fn folder_obstacle(_path: &Path) -> Option<LogObstacle> {
    None
}

/// Whether an existing file belongs to an account other than the current one.
#[cfg(unix)]
fn belongs_to_another(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let user = unsafe { libc::geteuid() };
    // Root can write to and secure any user's log.
    user != 0 && fs::symlink_metadata(path).is_ok_and(|metadata| metadata.uid() != user)
}

#[cfg(windows)]
fn belongs_to_another(path: &Path) -> bool {
    match super::windows::is_owned_by_current_user(path) {
        Ok(own) => !own,
        // An owner may always read who owns the file.
        Err(error) => error.kind() == io::ErrorKind::PermissionDenied,
    }
}

#[cfg(not(any(unix, windows)))]
fn belongs_to_another(_path: &Path) -> bool {
    false
}

/// The result of [`set_log_aside`].
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SetAside {
    /// Where the log is now, or would be: a receipt has the same name with
    /// `.head` added.
    pub kept_as: PathBuf,
    /// Only the receipt was set aside; the log and its records stay in use.
    pub log_stays: bool,
}

/// Rename a log that belongs to another account or is over the size limit, so
/// that the next check starts one that tirith can write.
///
/// Nothing is copied: records that another account could have written are not
/// this user's history. If only the receipt is foreign, the log stays, except
/// for a signed log, which is not valid without its receipt.
pub fn set_log_aside(path: &Path) -> Result<SetAside, String> {
    match log_obstacle(path) {
        Some(LogObstacle::OtherOwner) => set_aside(path, "other-owner", &belongs_to_another),
        Some(LogObstacle::TooLarge) => set_aside(path, "too-large", &is_too_large),
        _ => Err("the audit log does not need to be set aside".into()),
    }
}

fn is_too_large(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.len() > MAX_AUDIT_LOG_BYTES)
}

/// `unusable` tells whether tirith has to give up a file, the log or its receipt.
fn set_aside(
    path: &Path,
    reason: &str,
    unusable: &dyn Fn(&Path) -> bool,
) -> Result<SetAside, String> {
    require_own_folder(path)?;
    let head = head_path(path);
    let log_is_unusable = unusable(path);
    let log_stays = !log_is_unusable && !is_signed(path);

    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{reason}-{}", uuid::Uuid::new_v4().simple()));
    let kept_as = PathBuf::from(name);
    let kept_head = head_path(&kept_as);

    // The receipt goes first. Once the log is gone, a check may start a new pair,
    // and its receipt must not replace the old one.
    let head_moved = match fs::rename(&head, &kept_head) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(format!("cannot rename the old audit receipt: {error}")),
    };
    if !log_stays {
        let moved = fs::rename(path, &kept_as)
            .map_err(|error| format!("cannot rename the old audit log: {error}"))
            .and_then(|()| {
                // A second repair may have finished first, and this is the new log.
                if log_is_unusable && !unusable(&kept_as) {
                    if !path.exists() {
                        let _ = fs::rename(&kept_as, path);
                    }
                    return Err("the audit log was replaced meanwhile; check again".into());
                }
                Ok(())
            });
        if let Err(reason) = moved {
            if head_moved && !head.exists() {
                let _ = fs::rename(&kept_head, &head);
            }
            return Err(reason);
        }
    }
    // Without this, a power cut may bring back the old names, which is harmless.
    let _ = crate::util::fsync_parent_dir(path);
    Ok(SetAside { kept_as, log_stays })
}

fn is_signed(path: &Path) -> bool {
    let last = fs::File::open(path)
        .map_err(|error| error.to_string())
        .and_then(|mut file| super::read_last_line_from(&mut file));
    super::audit_signing_expected()
        || matches!(last, Ok(Some(line)) if super::line_is_signed(&line))
}

/// Renaming a file needs only its folder. On Unix a foreign folder gets its own
/// explanation; elsewhere the system refuses the rename.
fn require_own_folder(path: &Path) -> Result<(), String> {
    let folder = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or("the audit log has no folder")?;
    let metadata = fs::symlink_metadata(folder)
        .map_err(|error| format!("cannot read the audit log folder: {error}"))?;
    if !metadata.is_dir() {
        return Err("the audit log folder is a link or not a folder".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions and cannot fail.
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err("the audit log folder belongs to another account too".into());
        }
    }
    Ok(())
}

/// Under root, create a missing log for the account that owns the folder, so
/// that a check in a sudo shell does not stop that account's own log.
///
/// Only a file created here changes hands: an existing one could be a link to
/// a file that the folder's owner must not get.
#[cfg(unix)]
pub(super) fn create_log_for_folder_owner(path: &Path) {
    use std::os::unix::fs::OpenOptionsExt;

    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 || fs::symlink_metadata(path).is_ok() {
        return;
    }
    let created = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path);
    if let (Ok(file), Some(folder)) = (created, path.parent()) {
        give_to_owner_of(&file, folder);
    }
}

/// Under root, give a file that this process has just created to the owner of
/// `other`. Without it, only root could continue the log.
#[cfg(unix)]
pub(super) fn give_to_owner_of(file: &fs::File, other: &Path) {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    // SAFETY: geteuid has no preconditions and cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if let Ok(owner) = fs::symlink_metadata(other) {
        if owner.uid() != 0 {
            // SAFETY: `file` owns the descriptor for the whole call. A failure
            // leaves the file with root, which `log_obstacle` reports.
            unsafe { libc::fchown(file.as_raw_fd(), owner.uid(), owner.gid()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn private_file(path: &Path) {
        #[cfg(windows)]
        drop(super::super::windows::open_log(path).unwrap());
        #[cfg(not(windows))]
        fs::write(path, b"").unwrap();
    }

    #[test]
    fn an_ordinary_log_has_no_obstacle() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("log.jsonl");
        assert_eq!(log_obstacle(&path), None, "no log yet");
        assert_eq!(log_obstacle(&directory.path().join("new/log.jsonl")), None);
        private_file(&path);
        assert_eq!(log_obstacle(&path), None);
        assert!(set_log_aside(&path).is_err());
        assert!(path.exists());
        assert_eq!(
            log_obstacle(directory.path()),
            Some(LogObstacle::NotARegularFile)
        );
    }

    #[test]
    fn a_full_log_and_one_over_the_limit_differ() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("log.jsonl");
        private_file(&path);
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        for (length, expected) in [
            (MAX_AUDIT_LOG_BYTES - ENTRY_ROOM, None),
            (MAX_AUDIT_LOG_BYTES - 100, Some(LogObstacle::Full)),
            (MAX_AUDIT_LOG_BYTES, Some(LogObstacle::Full)),
            (MAX_AUDIT_LOG_BYTES + 1, Some(LogObstacle::TooLarge)),
        ] {
            file.set_len(length).unwrap();
            assert_eq!(log_obstacle(&path), expected, "{length}");
        }
        file.set_len(0).unwrap();
        let receipt = |count: usize| format!(r#"{{"head_hash":"","count":{count}}}"#);
        fs::write(head_path(&path), receipt(MAX_AUDIT_LOG_LINES - 1)).unwrap();
        assert_ne!(log_obstacle(&path), Some(LogObstacle::Full));
        #[cfg(unix)]
        {
            fs::write(head_path(&path), receipt(MAX_AUDIT_LOG_LINES)).unwrap();
            assert_eq!(log_obstacle(&path), Some(LogObstacle::Full));
        }
    }

    #[cfg(unix)]
    mod unix {
        use super::super::super::tests::append_chain;
        use super::super::super::verify_audit_log;
        use super::*;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use tirith_test_support::GlobalStateGuard;

        fn mode(path: &Path, mode: u32) {
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }

        /// Judges by file identity, as an owner would stay with the file.
        fn was(path: &Path) -> impl Fn(&Path) -> bool {
            let inode = fs::symlink_metadata(path).unwrap().ino();
            move |other| fs::symlink_metadata(other).is_ok_and(|now| now.ino() == inode)
        }

        fn names(directory: &Path) -> Vec<String> {
            let mut names: Vec<_> = fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }

        #[test]
        fn special_and_closed_files_are_named() {
            let directory = tempfile::tempdir().unwrap();
            let target = directory.path().join("target");
            fs::write(&target, b"").unwrap();
            let link = directory.path().join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert_eq!(log_obstacle(&link), Some(LogObstacle::NotARegularFile));
            std::os::unix::fs::symlink(&target, head_path(&target)).unwrap();
            assert_eq!(log_obstacle(&target), Some(LogObstacle::NotARegularFile));
            fs::remove_file(head_path(&target)).unwrap();
            // SAFETY: geteuid has no preconditions and cannot fail.
            if unsafe { libc::geteuid() } == 0 {
                return;
            }
            mode(&target, 0o400);
            assert_eq!(log_obstacle(&target), Some(LogObstacle::NotWritable));
            mode(&target, 0o600);
            fs::write(head_path(&target), b"{}").unwrap();
            mode(&head_path(&target), 0o000);
            assert_eq!(log_obstacle(&target), Some(LogObstacle::NotWritable));
            // A file of the system account.
            assert_eq!(
                log_obstacle(Path::new("/etc/hosts")),
                Some(LogObstacle::OtherOwner)
            );
        }

        #[test]
        fn a_closed_folder_is_named() {
            // SAFETY: geteuid has no preconditions and cannot fail.
            if unsafe { libc::geteuid() } == 0 {
                return;
            }
            let directory = tempfile::tempdir().unwrap();
            let folder = directory.path().join("data");
            fs::create_dir(&folder).unwrap();
            fs::write(folder.join("log.jsonl"), b"").unwrap();
            for (bits, name) in [
                (0o500, "log.jsonl"),
                (0o500, "missing.jsonl"),
                (0o500, "missing/log.jsonl"),
                (0o000, "log.jsonl"),
            ] {
                mode(&folder, bits);
                assert_eq!(
                    log_obstacle(&folder.join(name)),
                    Some(LogObstacle::FolderNotWritable),
                    "{bits:o} {name}"
                );
            }
            mode(&folder, 0o700);
            assert_eq!(log_obstacle(&folder.join("log.jsonl")), None);
        }

        #[test]
        fn a_foreign_log_is_kept_and_a_new_one_starts() {
            let mut state = GlobalStateGuard::new().expect("isolate process-global test state");
            state.set_env("TIRITH_LOG", "1");
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("log.jsonl");
            append_chain(&path, &["Allow", "Block"]);
            let log = fs::read(&path).unwrap();
            let head = fs::read(head_path(&path)).unwrap();

            let foreign = was(&path);
            let result = set_aside(&path, "other-owner", &foreign).unwrap();
            assert!(!result.log_stays);
            assert!(!path.exists() && !head_path(&path).exists());
            assert_eq!(fs::read(&result.kept_as).unwrap(), log);
            assert_eq!(fs::read(head_path(&result.kept_as)).unwrap(), head);
            assert!(verify_audit_log(&result.kept_as, None).ok);

            append_chain(&path, &["Warn"]);
            let report = verify_audit_log(&path, None);
            assert!(report.ok, "{:?}", report.problems);
            assert_eq!(report.total_lines, 1);
        }

        #[test]
        fn a_log_over_the_limit_is_kept_and_a_new_one_starts() {
            let mut state = GlobalStateGuard::new().expect("isolate process-global test state");
            state.set_env("TIRITH_LOG", "1");
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("log.jsonl");
            append_chain(&path, &["Allow", "Block"]);
            let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(MAX_AUDIT_LOG_BYTES + 1).unwrap();
            assert_eq!(log_obstacle(&path), Some(LogObstacle::TooLarge));

            let result = set_log_aside(&path).unwrap();
            assert!(!result.log_stays);
            assert!(result.kept_as.to_str().unwrap().contains(".too-large-"));
            assert_eq!(
                fs::metadata(&result.kept_as).unwrap().len(),
                MAX_AUDIT_LOG_BYTES + 1
            );
            assert!(head_path(&result.kept_as).exists());
            assert!(!path.exists() && !head_path(&path).exists());

            append_chain(&path, &["Warn"]);
            assert_eq!(log_obstacle(&path), None);
            let report = verify_audit_log(&path, None);
            assert!(report.ok, "{:?}", report.problems);
            assert_eq!(report.total_lines, 1);
        }

        #[test]
        fn a_foreign_receipt_alone_leaves_the_log_in_use() {
            let mut state = GlobalStateGuard::new().expect("isolate process-global test state");
            state.set_env("TIRITH_LOG", "1");
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("log.jsonl");
            append_chain(&path, &["Allow", "Block"]);
            let foreign = was(&head_path(&path));
            let result = set_aside(&path, "other-owner", &foreign).unwrap();
            assert!(result.log_stays);
            assert!(head_path(&result.kept_as).exists() && !result.kept_as.exists());
            append_chain(&path, &["Warn"]);
            let report = verify_audit_log(&path, None);
            assert!(report.ok, "{:?}", report.problems);
            assert_eq!(report.total_lines, 3);
        }

        #[test]
        fn a_new_log_of_a_faster_repair_stays() {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("log.jsonl");
            fs::write(&path, b"new").unwrap();
            fs::write(head_path(&path), b"receipt").unwrap();
            // Foreign when first asked, the user's own after the rename.
            let asked = std::cell::Cell::new(false);
            let error = set_aside(&path, "other-owner", &|_| !asked.replace(true)).unwrap_err();
            assert!(error.contains("meanwhile"), "{error}");
            assert_eq!(names(directory.path()), ["log.jsonl", "log.jsonl.head"]);
            assert_eq!(fs::read(&path).unwrap(), b"new");
        }

        #[test]
        fn a_linked_folder_is_refused() {
            let directory = tempfile::tempdir().unwrap();
            let folder = directory.path().join("data");
            fs::create_dir(&folder).unwrap();
            fs::write(folder.join("log.jsonl"), b"").unwrap();
            let link = directory.path().join("link");
            std::os::unix::fs::symlink(&folder, &link).unwrap();
            assert!(set_aside(&link.join("log.jsonl"), "other-owner", &|_| true).is_err());
            assert_eq!(names(&folder), ["log.jsonl"]);
        }
    }
}
