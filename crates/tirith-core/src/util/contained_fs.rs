//! Capability-bound filesystem helpers for security-sensitive directory and
//! repository-contained file creation.
//!
//! The public wrappers deliberately retain an opened parent directory from
//! validation through publication.  Platform implementations must never fall
//! back to a checked pathname for the security-sensitive write itself.

use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use super::OpenRegularError;

/// A file destination whose parent was traversed beneath an explicit root
/// without following attacker-controlled directory links.  The platform
/// capability remains held until this value is dropped.
#[doc(hidden)]
pub struct ContainedAtomicFile {
    inner: platform::ContainedAtomicFile,
    observed_preimage: Mutex<Option<ContainedFilePreimage>>,
    mutation_lock: Arc<Mutex<Option<ContainedExclusiveLock>>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ContainedFilePreimage {
    Absent,
    Present {
        identity: String,
        len: u64,
        sha256: String,
    },
}

/// Bytes and identity sampled from one retained file handle. Platform readers
/// also verify the handle's generation metadata before and after streaming, so
/// this value can never combine one file's bytes with another file's identity.
#[derive(Debug)]
struct ContainedReadSnapshot {
    bytes: Vec<u8>,
    identity: String,
}

impl ContainedReadSnapshot {
    fn preimage(&self) -> ContainedFilePreimage {
        ContainedFilePreimage::Present {
            identity: self.identity.clone(),
            len: u64::try_from(self.bytes.len()).unwrap_or(u64::MAX),
            sha256: crate::command_card::sha256_hex(&self.bytes),
        }
    }
}

impl ContainedFilePreimage {
    pub(crate) fn projection_sha256(&self) -> String {
        let projection = match self {
            Self::Absent => "tirith-contained-preimage:v1:absent".to_string(),
            Self::Present {
                identity,
                len,
                sha256,
            } => format!("tirith-contained-preimage:v1:present:{identity}:{len}:{sha256}"),
        };
        crate::command_card::sha256_hex(projection.as_bytes())
    }
}

/// Opaque identity of the exact retained root and destination capability.
///
/// The values are deliberately not exposed: callers may compare identities,
/// while the ConfigWrite boundary hashes them before including them in an
/// authorization projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ContainedFileIdentity {
    root: String,
    destination: String,
}

impl ContainedFileIdentity {
    pub(crate) fn root(&self) -> &str {
        &self.root
    }

    pub(crate) fn destination(&self) -> &str {
        &self.destination
    }
}

/// A descriptor/handle-relative exclusive lock whose containing directory was
/// traversed without following attacker-controlled links. Dropping the value
/// releases the advisory lock.
#[doc(hidden)]
pub struct ContainedExclusiveLock(std::fs::File);

impl Drop for ContainedExclusiveLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.0);
    }
}

impl ContainedAtomicFile {
    /// Bind `path` to a retained parent capability beneath `root`.
    ///
    /// When `create_parent` is true, missing directory components are created
    /// relative to already-open parent capabilities. Unix attempts to fsync each
    /// new parent and warns on failure; Windows retains the directory handles but
    /// cannot promise portable directory-entry durability.
    pub fn prepare(root: &Path, path: &Path, create_parent: bool) -> io::Result<Self> {
        platform::ContainedAtomicFile::prepare(root, path, create_parent).map(Self::from_inner)
    }

    /// Derive another final component from the exact same retained root and
    /// parent capability, preserving one directory identity even if the visible
    /// parent moves.
    pub fn prepare_sibling(&self, final_name: &OsStr) -> io::Result<Self> {
        let inner = self.inner.prepare_sibling(final_name)?;
        Ok(Self {
            inner,
            observed_preimage: Mutex::new(None),
            mutation_lock: Arc::clone(&self.mutation_lock),
        })
    }

    /// After authorization, open or create the currently named leaf as a
    /// directory relative to its retained parent, then bind one child file
    /// beneath that exact directory. This lets callers authorize an absent
    /// cache directory without creating it before policy permits the effect.
    pub fn prepare_child(&self, final_name: &OsStr, create_directory: bool) -> io::Result<Self> {
        self.inner
            .prepare_child(final_name, create_directory)
            .map(Self::from_inner)
    }

    /// Read the currently named regular file through the retained parent
    /// capability, refusing a final symlink and bounding the complete read.
    pub fn read_capped(&self, cap: u64) -> Result<Vec<u8>, OpenRegularError> {
        match self.inner.read_capped(cap) {
            Ok(snapshot) => {
                let preimage = snapshot.preimage();
                *self
                    .observed_preimage
                    .lock()
                    .map_err(|error| OpenRegularError::Io(poisoned_lock(error)))? = Some(preimage);
                Ok(snapshot.bytes)
            }
            Err(OpenRegularError::NotFound) => {
                *self
                    .observed_preimage
                    .lock()
                    .map_err(|error| OpenRegularError::Io(poisoned_lock(error)))? =
                    Some(ContainedFilePreimage::Absent);
                Err(OpenRegularError::NotFound)
            }
            Err(error) => Err(error),
        }
    }

    /// Atomically publish `contents` through the retained parent capability.
    /// The prepared tempfile is flushed before publication; publication never
    /// follows a final-component symlink and refuses to replace anything except
    /// the same regular file observed before staging began.
    pub fn write_atomic(&self, contents: &[u8], overwrite: bool) -> io::Result<()> {
        self.inner.write_atomic(contents, overwrite)
    }

    /// Publish only if the exact identity and digest captured by the most
    /// recent [`Self::read_capped`] still name the current leaf.
    #[doc(hidden)]
    pub fn write_atomic_if_observed(&self, contents: &[u8], overwrite: bool) -> io::Result<()> {
        let expected = self.observed_preimage()?;
        if expected.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no contained preimage was observed before publication",
            ));
        }
        self.inner.write_atomic_checked(contents, overwrite, || {
            self.verify_observed_preimage(&expected)
        })
    }

    /// Stage and sync `contents`, invoke `before_publish` at the last safe seam,
    /// then atomically publish through the retained parent capability.
    pub(crate) fn write_atomic_checked<F>(
        &self,
        contents: &[u8],
        overwrite: bool,
        before_publish: F,
    ) -> io::Result<()>
    where
        F: FnOnce() -> io::Result<()>,
    {
        self.inner
            .write_atomic_checked(contents, overwrite, before_publish)
    }

    /// Return the exact retained root/parent/final-name identity.
    pub(crate) fn binding_identity(&self) -> io::Result<ContainedFileIdentity> {
        let (root, destination) = self.inner.binding_identity()?;
        Ok(ContainedFileIdentity { root, destination })
    }

    /// Open or create the prepared final component and hold an exclusive lock
    /// through the same retained parent capability used by atomic publication.
    pub fn lock_exclusive(&self) -> io::Result<ContainedExclusiveLock> {
        self.inner.lock_exclusive().map(ContainedExclusiveLock)
    }

    /// Serialize read-modify-write operations through an authority that cannot
    /// be replaced independently of the retained parent directory. The guard
    /// remains owned by this destination until it is dropped.
    #[doc(hidden)]
    pub fn lock_parent_for_mutation(&self) -> io::Result<()> {
        let mut slot = self.mutation_lock.lock().map_err(poisoned_lock)?;
        if slot.is_none() {
            *slot = Some(ContainedExclusiveLock(self.inner.lock_parent_exclusive()?));
        }
        Ok(())
    }

    /// Transfer the exact preimage observed through another capability for the
    /// same retained parent/final component to a fresh publication capability.
    #[doc(hidden)]
    pub fn inherit_observed_preimage(&self, source: &Self) -> io::Result<()> {
        if self.binding_identity()? != source.binding_identity()? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot inherit a preimage from a different contained destination",
            ));
        }
        let observed = source
            .observed_preimage
            .lock()
            .map_err(poisoned_lock)?
            .clone();
        *self.observed_preimage.lock().map_err(poisoned_lock)? = observed;
        Ok(())
    }

    /// Record that an earlier retained lookup established an absent leaf before
    /// a missing parent was created for publication.
    #[doc(hidden)]
    pub fn expect_absent_preimage(&self) -> io::Result<()> {
        *self.observed_preimage.lock().map_err(poisoned_lock)? =
            Some(ContainedFilePreimage::Absent);
        Ok(())
    }

    pub(crate) fn observed_preimage(&self) -> io::Result<Option<ContainedFilePreimage>> {
        self.observed_preimage
            .lock()
            .map_err(poisoned_lock)
            .map(|observed| observed.clone())
    }

    pub(crate) fn verify_observed_preimage(
        &self,
        expected: &Option<ContainedFilePreimage>,
    ) -> io::Result<()> {
        let current = match self.inner.read_capped(match expected {
            Some(ContainedFilePreimage::Present { len, .. }) => *len,
            Some(ContainedFilePreimage::Absent) => 0,
            None => return Ok(()),
        }) {
            Ok(snapshot) => snapshot.preimage(),
            Err(OpenRegularError::NotFound) => ContainedFilePreimage::Absent,
            Err(_) => return Err(stale_preimage()),
        };
        if expected.as_ref() != Some(&current) {
            return Err(stale_preimage());
        }
        Ok(())
    }

    /// Remove the prepared regular file only when its complete current bytes
    /// still equal `expected`. Used for rollback of a just-created member of a
    /// multi-file configuration update; a competing replacement is preserved.
    pub fn remove_if_contents(&self, expected: &[u8]) -> io::Result<()> {
        self.inner.remove_if_contents(expected)
    }

    /// Remove the prepared regular file only when it still has the exact
    /// identity and digest recorded by the most recent [`Self::read_capped`].
    ///
    /// The platform implementation opens the candidate first, runs the
    /// recorded-preimage check while that identity is held, and then either
    /// deletes that exact identity (Windows) or proves the quarantined rename
    /// moved the same identity (Unix).
    /// `before_remove` runs after the candidate identity is held and its
    /// recorded preimage has been revalidated, at the last safe seam before
    /// deletion.
    pub(crate) fn remove_if_observed_checked<F>(
        &self,
        expected: &[u8],
        before_remove: F,
    ) -> io::Result<()>
    where
        F: FnOnce() -> io::Result<()>,
    {
        let observed = self.observed_preimage()?;
        if observed.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no contained preimage was observed before deletion",
            ));
        }
        self.inner.remove_if_contents_checked(expected, || {
            self.verify_observed_preimage(&observed)?;
            before_remove()
        })
    }

    /// Confirm that resolving `path` beneath `root` still reaches this exact
    /// retained root/parent/final-name identity.
    pub fn matches_visible(&self, root: &Path, path: &Path) -> io::Result<bool> {
        let visible = Self::prepare(root, path, false)?;
        Ok(self.binding_identity()? == visible.binding_identity()?)
    }

    /// Compare retained root objects while both capabilities remain alive.
    /// This does not assert trust, authorize writes, or compare leaf contents.
    /// It prevents a pathname replacement during traversal from changing the
    /// project associated with an already open read-only service.
    pub fn shares_retained_root(&self, other: &Self) -> io::Result<bool> {
        Ok(self.binding_identity()?.root == other.binding_identity()?.root)
    }

    /// Streaming variant of [`ContainedAtomicFile::write_atomic`]: copy from
    /// `reader` into the prepared temporary file, fsync it, then publish
    /// relative to the retained parent capability. When `unix_mode` is
    /// `Some`, the temporary file is `fchmod`'d BEFORE publication so the
    /// destination entry appears with its final permissions atomically — no
    /// post-rename chmod window and no more-permissive intermediate mode.
    /// Ignored off unix. Existing destinations have the same regular-file and
    /// identity requirement as [`Self::write_atomic`].
    pub fn write_atomic_from_reader<R: std::io::Read + ?Sized>(
        &self,
        reader: &mut R,
        overwrite: bool,
        unix_mode: Option<u32>,
    ) -> io::Result<()> {
        self.inner
            .write_atomic_from_reader(reader, overwrite, unix_mode)
    }

    fn from_inner(inner: platform::ContainedAtomicFile) -> Self {
        Self {
            inner,
            observed_preimage: Mutex::new(None),
            mutation_lock: Arc::new(Mutex::new(None)),
        }
    }
}

fn poisoned_lock<T>(_error: std::sync::PoisonError<T>) -> io::Error {
    io::Error::other("contained filesystem state lock was poisoned")
}

fn stale_preimage() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "contained destination changed after it was read",
    )
}

/// Create `dir` and any missing ancestors through retained directory
/// capabilities.  Existing attacker-controlled symlink components are refused.
pub(super) fn create_dir_all_durable(dir: &Path) -> io::Result<()> {
    platform::create_dir_all_durable(dir)
}

#[cfg(unix)]
mod platform {
    use std::collections::VecDeque;
    use std::ffi::{CString, OsStr, OsString};
    use std::fs::File;
    use std::io::{self, Read as _, Write as _};
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::os::unix::fs::MetadataExt as _;
    use std::path::{Component, Path, PathBuf};

    use super::{ContainedReadSnapshot, OpenRegularError};

    const MAX_TRUSTED_SYMLINKS: usize = 40;
    const MAX_SYMLINK_BYTES: usize = 64 * 1024;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const PUBLICATION_HOLD_ACCESS: libc::c_int = libc::O_PATH;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const PUBLICATION_HOLD_ACCESS: libc::c_int = libc::O_EVTONLY;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    const PUBLICATION_HOLD_ACCESS: libc::c_int = libc::O_RDONLY | libc::O_NONBLOCK;

    #[cfg(test)]
    type DirectoryOpenTestHook = Option<Box<dyn FnMut(&OsStr)>>;

    #[cfg(test)]
    thread_local! {
        /// Runs immediately before a descriptor-relative directory open. The
        /// traversal regression replaces the visible parent at this exact seam
        /// and proves the retained fd remains the only authority.
        static DIRECTORY_OPEN_TEST_HOOK: std::cell::RefCell<DirectoryOpenTestHook> =
            std::cell::RefCell::new(None);
        /// Runs after a contained file's bytes are read but before its retained
        /// handle is revalidated. Tests replace the visible name here to prove
        /// bytes and identity still come from the one held descriptor.
        static READ_SNAPSHOT_TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            std::cell::RefCell::new(None);
    }

    fn stable_read_generation(before: &std::fs::Metadata, after: &std::fs::Metadata) -> bool {
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.len() == after.len()
            && before.mode() == after.mode()
            && before.nlink() == after.nlink()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
    }

    fn invalid_input(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message.into())
    }

    fn permission_denied(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, message.into())
    }

    fn absolute(path: &Path) -> io::Result<PathBuf> {
        if path.is_absolute() {
            Ok(path.to_path_buf())
        } else {
            Ok(std::env::current_dir()?.join(path))
        }
    }

    fn c_name(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes()).map_err(|_| invalid_input("path component contains NUL"))
    }

    #[cfg(test)]
    fn run_directory_open_test_hook(name: &CString) {
        DIRECTORY_OPEN_TEST_HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook(OsStr::from_bytes(name.as_bytes()));
            }
        });
    }

    /// Open a directory that the walk only passes through.
    fn open_ancestor_dir_at(parent: &File, name: &CString) -> io::Result<File> {
        #[cfg(test)]
        run_directory_open_test_hook(name);
        crate::util::open_ancestor_directory(Some(parent), name)
    }

    fn open_dir_at(parent: &File, name: &CString) -> io::Result<File> {
        #[cfg(test)]
        run_directory_open_test_hook(name);
        // SAFETY: both fd and C string stay valid for the duration of `openat`.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            // SAFETY: `fd` is a newly owned descriptor.
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }

    fn mkdir_at(parent: &File, name: &CString) -> io::Result<bool> {
        // SAFETY: both fd and C string stay valid for the duration of `mkdirat`.
        let result = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o755) };
        if result == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::AlreadyExists {
            Ok(false)
        } else {
            Err(error)
        }
    }

    fn parent_can_authorize_system_symlink(parent: &File) -> io::Result<bool> {
        let metadata = parent.metadata()?;
        Ok(metadata.uid() == 0 && metadata.mode() & 0o022 == 0)
    }

    fn read_link_at(parent: &File, name: &CString) -> io::Result<OsString> {
        let mut capacity = 256usize;
        loop {
            let mut buffer = vec![0u8; capacity];
            // SAFETY: the fd/name are live and `buffer` is writable for
            // `capacity` bytes. `readlinkat` does not append a NUL.
            let length = unsafe {
                libc::readlinkat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if length < 0 {
                return Err(io::Error::last_os_error());
            }
            let length = length as usize;
            if length < buffer.len() {
                buffer.truncate(length);
                return Ok(OsString::from_vec(buffer));
            }
            if capacity >= MAX_SYMLINK_BYTES {
                return Err(invalid_input("symlink target exceeds traversal limit"));
            }
            capacity = (capacity * 2).min(MAX_SYMLINK_BYTES);
        }
    }

    #[derive(Debug)]
    enum TraversalPart {
        Root,
        Parent,
        Normal(OsString),
    }

    fn parts(path: &Path, allow_parent: bool) -> io::Result<VecDeque<TraversalPart>> {
        let mut out = VecDeque::new();
        for component in path.components() {
            match component {
                Component::RootDir => out.push_back(TraversalPart::Root),
                Component::CurDir => {}
                Component::ParentDir if allow_parent => out.push_back(TraversalPart::Parent),
                Component::ParentDir => {
                    return Err(permission_denied(format!(
                        "refusing parent traversal in {}",
                        path.display()
                    )))
                }
                Component::Normal(name) => {
                    out.push_back(TraversalPart::Normal(name.to_os_string()))
                }
                Component::Prefix(_) => {
                    return Err(invalid_input("Windows path prefix on a Unix platform"))
                }
            }
        }
        Ok(out)
    }

    /// Traverse from the filesystem root.  User-controlled symlinks are never
    /// followed.  A root-owned link in a non-writable root-owned directory is
    /// resolved descriptor-relatively so normal platform aliases such as macOS
    /// `/var -> private/var` remain usable without admitting a planted link in a
    /// user-writable tree.
    fn secure_directory(path: &Path, create: bool) -> io::Result<File> {
        let absolute = absolute(path)?;
        let mut pending = parts(&absolute, false)?;
        if !matches!(pending.front(), Some(TraversalPart::Root)) {
            return Err(invalid_input("secure directory path is not absolute"));
        }
        pending.pop_front();

        let mut stack = vec![crate::util::open_ancestor_directory(None, c"/")?];
        let mut resolved_links = 0usize;
        while let Some(part) = pending.pop_front() {
            match part {
                TraversalPart::Root => {
                    stack.truncate(1);
                }
                TraversalPart::Parent => {
                    if stack.len() == 1 {
                        return Err(permission_denied(
                            "trusted system symlink target escapes filesystem root",
                        ));
                    }
                    stack.pop();
                }
                TraversalPart::Normal(name) => {
                    let encoded = c_name(&name)?;
                    let parent = stack.last().expect("root directory capability exists");
                    let opened = if pending.is_empty() {
                        open_dir_at(parent, &encoded)
                    } else {
                        open_ancestor_dir_at(parent, &encoded)
                    };
                    match opened {
                        Ok(directory) => stack.push(directory),
                        Err(open_error) => {
                            // `readlinkat` succeeds only for a symlink.  Do not
                            // classify errors by one OS-specific ELOOP value.
                            if let Ok(target) = read_link_at(parent, &encoded) {
                                if !parent_can_authorize_system_symlink(parent)? {
                                    return Err(permission_denied(format!(
                                        "refusing symlinked directory component {}",
                                        name.to_string_lossy()
                                    )));
                                }
                                resolved_links += 1;
                                if resolved_links > MAX_TRUSTED_SYMLINKS {
                                    return Err(invalid_input(
                                        "too many trusted system symlinks during traversal",
                                    ));
                                }
                                let target_path = PathBuf::from(target);
                                let mut target_parts = parts(&target_path, true)?;
                                while let Some(target_part) = target_parts.pop_back() {
                                    pending.push_front(target_part);
                                }
                                continue;
                            }

                            if open_error.kind() != io::ErrorKind::NotFound || !create {
                                return Err(open_error);
                            }
                            let created = mkdir_at(parent, &encoded)?;
                            if created {
                                // Persist each new directory entry before
                                // descending so the final file cannot outlive an
                                // uncommitted ancestor after a crash.
                                if let Err(error) = parent.sync_all() {
                                    eprintln!(
                                        "tirith: warning: could not fsync directory after creating {}: {error}; the directory exists but its entry may not be crash-durable",
                                        name.to_string_lossy()
                                    );
                                }
                            }
                            let directory = open_dir_at(parent, &encoded).map_err(|error| {
                                if read_link_at(parent, &encoded).is_ok() {
                                    permission_denied(format!(
                                        "directory component {} became a symlink: {error}",
                                        name.to_string_lossy()
                                    ))
                                } else {
                                    error
                                }
                            })?;
                            stack.push(directory);
                        }
                    }
                }
            }
        }
        stack
            .pop()
            .ok_or_else(|| invalid_input("directory traversal produced no capability"))
    }

    pub(super) fn create_dir_all_durable(dir: &Path) -> io::Result<()> {
        let directory = secure_directory(dir, true)?;
        if let Err(error) = directory.sync_all() {
            eprintln!(
                "tirith: warning: could not fsync newly validated directory {}: {error}; the directory exists but may not be crash-durable",
                dir.display()
            );
        }
        Ok(())
    }

    fn relative_normal_components<'a>(path: &'a Path, root: &Path) -> io::Result<Vec<&'a OsStr>> {
        let relative = path.strip_prefix(root).map_err(|_| {
            permission_denied(format!(
                "{} is outside contained root {}",
                path.display(),
                root.display()
            ))
        })?;
        relative
            .components()
            .map(|component| match component {
                Component::Normal(name) => Ok(name),
                _ => Err(permission_denied(format!(
                    "{} contains a non-normal component beneath {}",
                    path.display(),
                    root.display()
                ))),
            })
            .collect()
    }

    #[derive(Clone, Copy)]
    struct FinalEntry {
        mode: libc::mode_t,
        device: libc::dev_t,
        inode: libc::ino_t,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum PublicationPreimage {
        Absent,
        Regular {
            device: libc::dev_t,
            inode: libc::ino_t,
        },
    }

    /// Namespace identity plus a retained handle for an existing destination.
    ///
    /// Keeping the handle live until publication prevents the filesystem from
    /// recycling the observed inode after an unlink/recreate race. A bare
    /// `(device, inode)` comparison is otherwise insufficient on filesystems
    /// that immediately reuse the just-freed inode number.
    struct PublicationSnapshot {
        preimage: PublicationPreimage,
        _held: Option<File>,
    }

    fn inspect_final(parent: &File, name: &CString) -> io::Result<Option<FinalEntry>> {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: fd/name are live, `stat` points to writable storage, and
        // AT_SYMLINK_NOFOLLOW ensures the named entry itself is inspected.
        let result = unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == 0 {
            // SAFETY: successful `fstatat` initialized `stat`.
            let stat = unsafe { stat.assume_init() };
            return Ok(Some(FinalEntry {
                mode: stat.st_mode,
                device: stat.st_dev,
                inode: stat.st_ino,
            }));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(error)
        }
    }

    fn require_nonsymlink_final(parent: &File, name: &CString, display: &Path) -> io::Result<()> {
        if inspect_final(parent, name)?
            .is_some_and(|entry| entry.mode & libc::S_IFMT == libc::S_IFLNK)
        {
            return Err(invalid_input(format!(
                "refusing symlinked contained destination {}",
                display.display()
            )));
        }
        Ok(())
    }

    fn publication_preimage(
        parent: &File,
        name: &CString,
        display: &Path,
    ) -> io::Result<PublicationPreimage> {
        classify_publication_preimage(inspect_final(parent, name)?, display)
    }

    fn publication_snapshot(
        parent: &File,
        name: &CString,
        display: &Path,
    ) -> io::Result<PublicationSnapshot> {
        let preimage = publication_preimage(parent, name, display)?;
        if preimage == PublicationPreimage::Absent {
            return Ok(PublicationSnapshot {
                preimage,
                _held: None,
            });
        }

        // The namespace probe above rejects every stable non-regular shape
        // without opening it. Use a metadata-only handle where the platform
        // provides one (and nonblocking read access elsewhere), then prove the
        // held object is still the same regular inode the probe observed.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                PUBLICATION_HOLD_ACCESS | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(permission_denied(format!(
                "contained publication destination {} changed while its identity was retained: {}",
                display.display(),
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `fd` is a newly owned descriptor.
        let held = unsafe { File::from_raw_fd(fd) };
        let metadata = held.metadata()?;
        if !metadata.is_file() {
            return Err(permission_denied(format!(
                "contained publication destination {} changed to a non-regular object",
                display.display()
            )));
        }
        let held_device = libc::dev_t::try_from(metadata.dev()).map_err(|_| {
            permission_denied(format!(
                "contained publication destination {} has an unrepresentable device identity",
                display.display()
            ))
        })?;
        let held_preimage = PublicationPreimage::Regular {
            device: held_device,
            inode: metadata.ino(),
        };
        if held_preimage != preimage {
            return Err(permission_denied(format!(
                "contained publication destination {} changed while its identity was retained",
                display.display()
            )));
        }
        Ok(PublicationSnapshot {
            preimage,
            _held: Some(held),
        })
    }

    fn classify_publication_preimage(
        entry: Option<FinalEntry>,
        display: &Path,
    ) -> io::Result<PublicationPreimage> {
        let Some(entry) = entry else {
            return Ok(PublicationPreimage::Absent);
        };
        if entry.mode & libc::S_IFMT != libc::S_IFREG {
            return Err(invalid_input(format!(
                "refusing non-regular contained publication destination {}",
                display.display()
            )));
        }
        Ok(PublicationPreimage::Regular {
            device: entry.device,
            inode: entry.inode,
        })
    }

    pub(super) struct ContainedAtomicFile {
        _root: File,
        parent: File,
        name: CString,
        display: PathBuf,
    }

    impl ContainedAtomicFile {
        pub(super) fn prepare(root: &Path, path: &Path, create_parent: bool) -> io::Result<Self> {
            let absolute_root = absolute(root)?;
            let absolute_path = absolute(path)?;
            let components = relative_normal_components(&absolute_path, &absolute_root)?;
            let (name, parents) = components.split_last().ok_or_else(|| {
                invalid_input("contained atomic destination names its root, not a file")
            })?;

            if create_parent {
                create_dir_all_durable(&absolute_root)?;
            }
            let root = secure_directory(&absolute_root, false)?;
            let mut parent = root.try_clone()?;
            for (index, component) in parents.iter().enumerate() {
                let component = c_name(component)?;
                let opened = if index + 1 < parents.len() {
                    open_ancestor_dir_at(&parent, &component)
                } else {
                    open_dir_at(&parent, &component)
                };
                match opened {
                    Ok(next) => parent = next,
                    Err(error) if error.kind() == io::ErrorKind::NotFound && create_parent => {
                        let created = mkdir_at(&parent, &component)?;
                        if created {
                            if let Err(error) = parent.sync_all() {
                                eprintln!(
                                    "tirith: warning: could not fsync contained directory after creating {}: {error}; the directory exists but its entry may not be crash-durable",
                                    component.to_string_lossy()
                                );
                            }
                        }
                        parent = open_dir_at(&parent, &component).map_err(|open_error| {
                            if read_link_at(&parent, &component).is_ok() {
                                permission_denied(format!(
                                    "refusing symlinked contained directory component {}",
                                    component.to_string_lossy()
                                ))
                            } else {
                                open_error
                            }
                        })?;
                    }
                    Err(error) => {
                        return Err(if read_link_at(&parent, &component).is_ok() {
                            permission_denied(format!(
                                "refusing symlinked contained directory component {}",
                                component.to_string_lossy()
                            ))
                        } else {
                            error
                        })
                    }
                }
            }

            let name = c_name(name)?;
            require_nonsymlink_final(&parent, &name, &absolute_path)?;
            Ok(Self {
                _root: root,
                parent,
                name,
                display: absolute_path,
            })
        }

        pub(super) fn prepare_sibling(&self, final_name: &OsStr) -> io::Result<Self> {
            let components: Vec<_> = Path::new(final_name).components().collect();
            let [Component::Normal(name)] = components.as_slice() else {
                return Err(invalid_input(
                    "contained sibling must be exactly one normal final component",
                ));
            };
            let name = c_name(name)?;
            let display = self.display.with_file_name(final_name);
            require_nonsymlink_final(&self.parent, &name, &display)?;
            Ok(Self {
                _root: self._root.try_clone()?,
                parent: self.parent.try_clone()?,
                name,
                display,
            })
        }

        pub(super) fn prepare_child(
            &self,
            final_name: &OsStr,
            create_directory: bool,
        ) -> io::Result<Self> {
            let components: Vec<_> = Path::new(final_name).components().collect();
            let [Component::Normal(final_name)] = components.as_slice() else {
                return Err(invalid_input(
                    "contained child must be exactly one normal final component",
                ));
            };
            let child_parent = match open_dir_at(&self.parent, &self.name) {
                Ok(directory) => directory,
                Err(error) if error.kind() == io::ErrorKind::NotFound && create_directory => {
                    let created = mkdir_at(&self.parent, &self.name)?;
                    if created {
                        self.parent.sync_all()?;
                    }
                    open_dir_at(&self.parent, &self.name).map_err(|open_error| {
                        if read_link_at(&self.parent, &self.name).is_ok() {
                            permission_denied(format!(
                                "refusing symlinked contained directory {}",
                                self.display.display()
                            ))
                        } else {
                            open_error
                        }
                    })?
                }
                Err(error) => {
                    return Err(if read_link_at(&self.parent, &self.name).is_ok() {
                        permission_denied(format!(
                            "refusing symlinked contained directory {}",
                            self.display.display()
                        ))
                    } else {
                        error
                    })
                }
            };
            let name = c_name(final_name)?;
            let display = self.display.join(final_name);
            require_nonsymlink_final(&child_parent, &name, &display)?;
            Ok(Self {
                _root: self._root.try_clone()?,
                parent: child_parent,
                name,
                display,
            })
        }

        pub(super) fn read_capped(
            &self,
            cap: u64,
        ) -> Result<ContainedReadSnapshot, OpenRegularError> {
            // SAFETY: fd/name are live and the returned descriptor is uniquely
            // transferred to `File` on success.
            let fd = unsafe {
                libc::openat(
                    self.parent.as_raw_fd(),
                    self.name.as_ptr(),
                    libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::NotFound {
                    return Err(OpenRegularError::NotFound);
                }
                if error.raw_os_error() == Some(libc::ELOOP) {
                    return Err(OpenRegularError::NotRegularFile);
                }
                return Err(OpenRegularError::Io(error));
            }
            // SAFETY: `fd` is a newly owned descriptor.
            let mut file = unsafe { File::from_raw_fd(fd) };
            let metadata = file.metadata().map_err(OpenRegularError::Io)?;
            if !metadata.is_file() {
                return Err(OpenRegularError::NotRegularFile);
            }
            if metadata.len() > cap {
                return Err(OpenRegularError::TooLarge);
            }
            let mut bytes = Vec::new();
            (&mut file)
                .take(cap.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(OpenRegularError::Io)?;
            if bytes.len() as u64 > cap {
                return Err(OpenRegularError::TooLarge);
            }
            #[cfg(test)]
            READ_SNAPSHOT_TEST_HOOK.with(|slot| {
                if let Some(hook) = slot.borrow_mut().as_mut() {
                    hook();
                }
            });
            let after = file.metadata().map_err(OpenRegularError::Io)?;
            // File times can be coarse, so a rename is also looked up by name.
            let named = inspect_final(&self.parent, &self.name).map_err(OpenRegularError::Io)?;
            let still_named = named.is_some_and(|entry| {
                entry.device == metadata.dev() as libc::dev_t
                    && entry.inode == metadata.ino() as libc::ino_t
            });
            if !still_named || !stable_read_generation(&metadata, &after) {
                return Err(OpenRegularError::Io(super::stale_preimage()));
            }
            Ok(ContainedReadSnapshot {
                bytes,
                identity: format!("unix:{}:{}", metadata.dev(), metadata.ino()),
            })
        }

        pub(super) fn binding_identity(&self) -> io::Result<(String, String)> {
            let root = self._root.metadata()?;
            let parent = self.parent.metadata()?;
            Ok((
                format!("unix:{}:{}", root.dev(), root.ino()),
                format!(
                    "unix:{}:{}:{}",
                    parent.dev(),
                    parent.ino(),
                    hex::encode(self.name.as_bytes())
                ),
            ))
        }

        pub(super) fn lock_exclusive(&self) -> io::Result<File> {
            require_nonsymlink_final(&self.parent, &self.name, &self.display)?;
            // SAFETY: the retained parent fd and final component remain live;
            // O_NOFOLLOW prevents a planted final symlink from becoming the
            // object whose advisory lock is held.
            let fd = unsafe {
                libc::openat(
                    self.parent.as_raw_fd(),
                    self.name.as_ptr(),
                    libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a newly owned descriptor.
            let file = unsafe { File::from_raw_fd(fd) };
            if !file.metadata()?.is_file() {
                return Err(invalid_input("contained lock is not a regular file"));
            }
            fs2::FileExt::lock_exclusive(&file)?;
            Ok(file)
        }

        pub(super) fn lock_parent_exclusive(&self) -> io::Result<File> {
            let parent = self.parent.try_clone()?;
            fs2::FileExt::lock_exclusive(&parent)?;
            Ok(parent)
        }

        pub(super) fn remove_if_contents(&self, expected: &[u8]) -> io::Result<()> {
            self.remove_if_contents_checked(expected, || Ok(()))
        }

        pub(super) fn remove_if_contents_checked<F>(
            &self,
            expected: &[u8],
            before_remove: F,
        ) -> io::Result<()>
        where
            F: FnOnce() -> io::Result<()>,
        {
            require_nonsymlink_final(&self.parent, &self.name, &self.display)?;
            let fd = unsafe {
                libc::openat(
                    self.parent.as_raw_fd(),
                    self.name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let file = unsafe { File::from_raw_fd(fd) };
            let original = file.metadata()?;
            if !original.is_file() {
                return Err(invalid_input("rollback destination is not a regular file"));
            }
            before_remove()?;

            let rollback_name = CString::new(format!(
                ".tirith-rollback-{}.tmp",
                uuid::Uuid::new_v4().simple()
            ))
            .expect("UUID rollback name contains no NUL");
            let renamed = unsafe {
                libc::renameat(
                    self.parent.as_raw_fd(),
                    self.name.as_ptr(),
                    self.parent.as_raw_fd(),
                    rollback_name.as_ptr(),
                )
            };
            if renamed != 0 {
                return Err(io::Error::last_os_error());
            }

            let rollback_fd = unsafe {
                libc::openat(
                    self.parent.as_raw_fd(),
                    rollback_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if rollback_fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut rollback_file = unsafe { File::from_raw_fd(rollback_fd) };
            let moved = rollback_file.metadata()?;
            let same_identity = moved.dev() == original.dev() && moved.ino() == original.ino();
            let mut bytes = Vec::new();
            std::io::Read::by_ref(&mut rollback_file)
                .take(expected.len().saturating_add(1) as u64)
                .read_to_end(&mut bytes)?;
            if !same_identity || bytes != expected {
                // Never clobber a name an attacker inserted while the original
                // file was quarantined for comparison. Best-effort restoration
                // is safe only while the original name remains absent.
                let _ = rename_no_replace(&self.parent, &rollback_name, &self.name);
                return Err(permission_denied(
                    "rollback destination changed after publication",
                ));
            }
            if unsafe { libc::unlinkat(self.parent.as_raw_fd(), rollback_name.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error());
            }
            self.parent.sync_all()
        }

        pub(super) fn write_atomic(&self, contents: &[u8], overwrite: bool) -> io::Result<()> {
            let mut slice = contents;
            self.write_atomic_from_reader_checked(&mut slice, overwrite, None, || Ok(()))
        }

        pub(super) fn write_atomic_checked<F>(
            &self,
            contents: &[u8],
            overwrite: bool,
            before_publish: F,
        ) -> io::Result<()>
        where
            F: FnOnce() -> io::Result<()>,
        {
            let mut slice = contents;
            self.write_atomic_from_reader_checked(&mut slice, overwrite, None, before_publish)
        }

        pub(super) fn write_atomic_from_reader<R: std::io::Read + ?Sized>(
            &self,
            reader: &mut R,
            overwrite: bool,
            unix_mode: Option<u32>,
        ) -> io::Result<()> {
            self.write_atomic_from_reader_checked(reader, overwrite, unix_mode, || Ok(()))
        }

        fn write_atomic_from_reader_checked<R, F>(
            &self,
            reader: &mut R,
            overwrite: bool,
            unix_mode: Option<u32>,
            before_publish: F,
        ) -> io::Result<()>
        where
            R: std::io::Read + ?Sized,
            F: FnOnce() -> io::Result<()>,
        {
            // Snapshot only namespace identity here, without opening the leaf.
            // `fstatat(AT_SYMLINK_NOFOLLOW)` cannot block on a FIFO/device and
            // rejects every existing shape except a regular file. Content-
            // sensitive callers retain their stronger digest
            // preimage check in `before_publish`.
            let expected_destination =
                publication_snapshot(&self.parent, &self.name, &self.display)?;
            if !overwrite && expected_destination.preimage != PublicationPreimage::Absent {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} already exists", self.display.display()),
                ));
            }

            let temp_name = CString::new(format!(
                ".tirith-contained-{}.tmp",
                uuid::Uuid::new_v4().simple()
            ))
            .expect("UUID temporary name contains no NUL");
            // SAFETY: fd/name are live; O_EXCL gives this call exclusive
            // provenance for the newly created entry.
            let fd = unsafe {
                libc::openat(
                    self.parent.as_raw_fd(),
                    temp_name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut temp = TempEntry {
                parent: &self.parent,
                name: temp_name,
                armed: true,
            };
            // SAFETY: `fd` is a newly owned descriptor.
            let mut file = unsafe { File::from_raw_fd(fd) };
            // Apply the caller's final mode BEFORE any byte is published so the
            // destination entry never exists with a more permissive
            // intermediate mode and no post-rename chmod window exists
            // (repo-0261). The already-open O_WRONLY descriptor keeps writing
            // even to a read-only mode.
            if let Some(mode) = unix_mode {
                // SAFETY: `file` is a live, uniquely owned descriptor.
                if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            std::io::copy(reader, &mut file)?;
            file.flush()?;
            file.sync_all()?;

            before_publish()?;

            // Refuse a probe-to-publication identity swap. The following same-
            // parent rename remains the single atomic namespace operation; it
            // never opens or writes through the destination. A new hard link to
            // the same inode is safe: replacement detaches only this name and
            // leaves every sibling link and the shared old inode untouched.
            let current_destination =
                publication_preimage(&self.parent, &self.name, &self.display)?;
            if current_destination != expected_destination.preimage {
                return Err(permission_denied(format!(
                    "contained publication destination {} changed before atomic publication",
                    self.display.display()
                )));
            }
            let result = if overwrite {
                // SAFETY: both descriptors and names are live. Same-parent
                // rename is atomic and cannot escape the retained directory.
                unsafe {
                    libc::renameat(
                        self.parent.as_raw_fd(),
                        temp.name.as_ptr(),
                        self.parent.as_raw_fd(),
                        self.name.as_ptr(),
                    )
                }
            } else {
                rename_no_replace(&self.parent, &temp.name, &self.name)
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            temp.armed = false;

            // Publication has succeeded. Preserve the existing contract: a
            // directory-sync failure is visible but does not turn a completed
            // atomic replacement into a reported write failure.
            if let Err(error) = self.parent.sync_all() {
                eprintln!(
                    "tirith: warning: could not fsync parent directory of {} (atomic file write): {error}; the write succeeded but its directory entry may not be crash-durable",
                    self.display.display()
                );
            }
            Ok(())
        }
    }

    fn rename_no_replace(parent: &File, source: &CString, destination: &CString) -> libc::c_int {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: both names are live and relative to the same retained fd.
            unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    parent.as_raw_fd(),
                    source.as_ptr(),
                    parent.as_raw_fd(),
                    destination.as_ptr(),
                    libc::RENAME_NOREPLACE,
                ) as libc::c_int
            }
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            // SAFETY: both names are live and relative to the same retained fd.
            unsafe {
                libc::renameatx_np(
                    parent.as_raw_fd(),
                    source.as_ptr(),
                    parent.as_raw_fd(),
                    destination.as_ptr(),
                    libc::RENAME_EXCL,
                )
            }
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios"
        )))]
        {
            // Portable POSIX fallback: `linkat` is atomic no-clobber because it
            // fails when the destination exists. Remove the private name only
            // after the complete inode is visible under the destination.
            let linked = unsafe {
                libc::linkat(
                    parent.as_raw_fd(),
                    source.as_ptr(),
                    parent.as_raw_fd(),
                    destination.as_ptr(),
                    0,
                )
            };
            if linked < 0 {
                return linked;
            }
            unsafe { libc::unlinkat(parent.as_raw_fd(), source.as_ptr(), 0) }
        }
    }

    struct TempEntry<'a> {
        parent: &'a File,
        name: CString,
        armed: bool,
    }

    impl Drop for TempEntry<'_> {
        fn drop(&mut self) {
            if self.armed {
                // SAFETY: fd/name stay live for this cleanup attempt. We never
                // follow the entry being removed.
                unsafe {
                    let _ = libc::unlinkat(self.parent.as_raw_fd(), self.name.as_ptr(), 0);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::cell::Cell;
        use std::ffi::OsStr;
        use std::os::unix::fs::FileTypeExt as _;
        use std::os::unix::net::UnixListener;
        use std::rc::Rc;

        use super::*;

        fn clear_directory_open_hook() {
            DIRECTORY_OPEN_TEST_HOOK.with(|slot| *slot.borrow_mut() = None);
        }

        fn clear_read_snapshot_hook() {
            READ_SNAPSHOT_TEST_HOOK.with(|slot| *slot.borrow_mut() = None);
        }

        fn make_fifo(path: &Path) {
            let encoded = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: `encoded` is a live NUL-terminated path and mkfifo does
            // not retain the pointer.
            assert_eq!(unsafe { libc::mkfifo(encoded.as_ptr(), 0o600) }, 0);
        }

        #[test]
        fn contained_read_rejects_visible_rename_at_post_read_seam() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let root = tempfile::tempdir().unwrap();
            let destination = root.path().join("state.json");
            let replacement = root.path().join("replacement.json");
            let displaced = root.path().join("displaced.json");
            std::fs::write(&destination, b"first identity").unwrap();
            std::fs::write(&replacement, b"second identity").unwrap();
            let reader = ContainedAtomicFile::prepare(root.path(), &destination, false).unwrap();

            let swapped = Rc::new(Cell::new(false));
            let swapped_for_hook = Rc::clone(&swapped);
            let destination_for_hook = destination.clone();
            let replacement_for_hook = replacement.clone();
            let displaced_for_hook = displaced.clone();
            READ_SNAPSHOT_TEST_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    if swapped_for_hook.replace(true) {
                        return;
                    }
                    std::fs::rename(&destination_for_hook, &displaced_for_hook).unwrap();
                    std::fs::rename(&replacement_for_hook, &destination_for_hook).unwrap();
                }));
            });

            let error = reader
                .read_capped(1024)
                .expect_err("a rename during the read must invalidate the snapshot");
            clear_read_snapshot_hook();
            assert!(matches!(error, OpenRegularError::Io(_)));
            assert_eq!(std::fs::read(displaced).unwrap(), b"first identity");
            assert_eq!(std::fs::read(destination).unwrap(), b"second identity");
        }

        #[test]
        fn contained_read_rejects_same_size_mutation_during_streaming() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let root = tempfile::tempdir().unwrap();
            let destination = root.path().join("state.json");
            std::fs::write(&destination, b"first generation").unwrap();
            let reader = ContainedAtomicFile::prepare(root.path(), &destination, false).unwrap();

            let mutated = Rc::new(Cell::new(false));
            let mutated_for_hook = Rc::clone(&mutated);
            let destination_for_hook = destination.clone();
            READ_SNAPSHOT_TEST_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    if !mutated_for_hook.replace(true) {
                        tirith_test_support::wait_for_new_file_time();
                        std::fs::write(&destination_for_hook, b"later generation").unwrap();
                    }
                }));
            });

            let error = reader
                .read_capped(1024)
                .expect_err("one read must not span a same-size mutation");
            clear_read_snapshot_hook();
            assert!(matches!(error, OpenRegularError::Io(_)));
        }

        #[test]
        fn publication_classifier_refuses_device_nodes() {
            let display = Path::new("synthetic-device");
            for mode in [libc::S_IFCHR, libc::S_IFBLK] {
                let error = classify_publication_preimage(
                    Some(FinalEntry {
                        mode,
                        device: 1,
                        inode: 1,
                    }),
                    display,
                )
                .expect_err("device nodes must never be atomic-write destinations");
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            }
        }

        #[test]
        fn atomic_write_refuses_special_destinations_without_replacing_them() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let root = tempfile::tempdir().unwrap();
            let fifo = root.path().join("out.fifo");
            let socket = root.path().join("out.socket");
            let directory = root.path().join("out.directory");
            let symlink = root.path().join("out.symlink");
            let victim = root.path().join("victim");

            // Bind every capability while its leaf is absent. This exercises
            // publication-time validation, not prepare-time validation.
            let fifo_writer = ContainedAtomicFile::prepare(root.path(), &fifo, false).unwrap();
            let socket_writer = ContainedAtomicFile::prepare(root.path(), &socket, false).unwrap();
            let directory_writer =
                ContainedAtomicFile::prepare(root.path(), &directory, false).unwrap();
            let symlink_writer =
                ContainedAtomicFile::prepare(root.path(), &symlink, false).unwrap();

            make_fifo(&fifo);
            let _listener = UnixListener::bind(&socket).unwrap();
            std::fs::create_dir(&directory).unwrap();
            std::fs::write(&victim, b"victim sentinel").unwrap();
            std::os::unix::fs::symlink(&victim, &symlink).unwrap();

            for (kind, writer) in [
                ("FIFO", &fifo_writer),
                ("socket", &socket_writer),
                ("directory", &directory_writer),
                ("symlink", &symlink_writer),
            ] {
                let error = writer
                    .write_atomic(b"must not publish", true)
                    .expect_err(kind);
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{kind}");
            }

            assert!(std::fs::symlink_metadata(&fifo)
                .unwrap()
                .file_type()
                .is_fifo());
            assert!(std::fs::symlink_metadata(&socket)
                .unwrap()
                .file_type()
                .is_socket());
            assert!(directory.is_dir());
            assert!(std::fs::symlink_metadata(&symlink)
                .unwrap()
                .file_type()
                .is_symlink());
            assert_eq!(std::fs::read(&victim).unwrap(), b"victim sentinel");
        }

        #[test]
        fn checked_atomic_write_refuses_fifo_swap_at_final_publication_seam() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let root = tempfile::tempdir().unwrap();
            let destination = root.path().join("out.bin");
            std::fs::write(&destination, b"original").unwrap();
            let writer = ContainedAtomicFile::prepare(root.path(), &destination, false).unwrap();

            let error = writer
                .write_atomic_checked(b"must not publish", true, || {
                    std::fs::remove_file(&destination)?;
                    make_fifo(&destination);
                    Ok(())
                })
                .expect_err("a FIFO planted after staging must be refused");

            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(std::fs::symlink_metadata(&destination)
                .unwrap()
                .file_type()
                .is_fifo());
        }

        #[test]
        fn checked_atomic_write_refuses_regular_identity_swap() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let root = tempfile::tempdir().unwrap();
            let destination = root.path().join("out.bin");
            std::fs::write(&destination, b"original").unwrap();
            let writer = ContainedAtomicFile::prepare(root.path(), &destination, false).unwrap();

            let error = writer
                .write_atomic_checked(b"must not publish", true, || {
                    std::fs::remove_file(&destination)?;
                    std::fs::write(&destination, b"replacement")
                })
                .expect_err("a different regular inode must not satisfy the snapshot");

            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(std::fs::read(&destination).unwrap(), b"replacement");
        }

        #[test]
        #[cfg_attr(
            target_os = "android",
            ignore = "an Android app may not make hard links"
        )]
        fn checked_atomic_write_safely_detaches_hardlink_added_at_final_seam() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let root = tempfile::tempdir().unwrap();
            let destination = root.path().join("out.bin");
            let alias = root.path().join("alias.bin");
            std::fs::write(&destination, b"original").unwrap();
            let writer = ContainedAtomicFile::prepare(root.path(), &destination, false).unwrap();

            writer
                .write_atomic_checked(b"published", true, || {
                    std::fs::hard_link(&destination, &alias)
                })
                .unwrap();

            assert_eq!(std::fs::read(&destination).unwrap(), b"published");
            assert_eq!(std::fs::read(&alias).unwrap(), b"original");
        }

        #[test]
        fn atomic_write_stays_under_retained_parent_after_visible_parent_replacement() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let parent = root.join("parent");
            let displaced = root.join("held-parent");
            std::fs::create_dir_all(&parent).unwrap();

            let destination = parent.join("out.bin");
            let writer = ContainedAtomicFile::prepare(&root, &destination, false).unwrap();
            std::fs::rename(&parent, &displaced).unwrap();
            std::fs::create_dir(&parent).unwrap();

            writer.write_atomic(b"held identity", true).unwrap();

            assert_eq!(
                std::fs::read(displaced.join("out.bin")).unwrap(),
                b"held identity"
            );
            assert!(
                !parent.join("out.bin").exists(),
                "publication must not follow the visible replacement parent"
            );
        }

        #[test]
        fn checked_atomic_write_refuses_parent_swap_at_final_publication_seam() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let parent = root.join("parent");
            let displaced = root.join("held-parent");
            std::fs::create_dir_all(&parent).unwrap();
            let destination = parent.join("out.bin");
            let writer = ContainedAtomicFile::prepare(&root, &destination, false).unwrap();

            let error = writer
                .write_atomic_checked(b"must not publish", true, || {
                    std::fs::rename(&parent, &displaced)?;
                    std::fs::create_dir(&parent)?;
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "visible parent identity changed",
                    ))
                })
                .expect_err("the final-seam check must stop publication");

            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert!(!parent.join("out.bin").exists());
            assert!(!displaced.join("out.bin").exists());
            assert_eq!(std::fs::read_dir(&displaced).unwrap().count(), 0);
        }

        #[test]
        fn parent_mutation_lock_survives_replaceable_sidecar_replacement() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let parent = root.join(".tirith");
            std::fs::create_dir_all(&parent).unwrap();
            // Exercise the production owner: it retains the raw duplicated
            // directory descriptor inside `ContainedExclusiveLock`, whose Drop
            // explicitly unlocks before closing. Merely dropping a raw `dup`
            // does not release flock while the original parent fd remains open.
            let first =
                crate::util::ContainedAtomicFile::prepare(&root, &parent.join("mcp.lock"), false)
                    .unwrap();
            first.lock_parent_for_mutation().unwrap();

            let sidecar = parent.join(".mcp-lock.mutation.lock");
            let displaced = parent.join(".mcp-lock.displaced");
            std::fs::write(&sidecar, b"old").unwrap();
            std::fs::rename(&sidecar, &displaced).unwrap();
            std::fs::write(&sidecar, b"replacement").unwrap();

            let second =
                ContainedAtomicFile::prepare(&root, &parent.join("trust.json"), false).unwrap();
            let competing = second.parent.try_clone().unwrap();
            assert!(
                fs2::FileExt::try_lock_exclusive(&competing).is_err(),
                "replacing a legacy sidecar must not split the retained-parent lock"
            );
            drop(first);
            fs2::FileExt::try_lock_exclusive(&competing).unwrap();
            fs2::FileExt::unlock(&competing).unwrap();
        }

        #[test]
        fn directory_creation_stays_under_retained_parent_after_visible_parent_replacement() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let parent = root.join("parent");
            let displaced = root.join("held-parent");
            std::fs::create_dir_all(&parent).unwrap();

            let fired = Rc::new(Cell::new(false));
            let hook_fired = Rc::clone(&fired);
            let hook_parent = parent.clone();
            let hook_displaced = displaced.clone();
            DIRECTORY_OPEN_TEST_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move |name| {
                    if !hook_fired.get() && name == OsStr::new("child") {
                        hook_fired.set(true);
                        std::fs::rename(&hook_parent, &hook_displaced).unwrap();
                        std::fs::create_dir(&hook_parent).unwrap();
                    }
                }));
            });

            let result = create_dir_all_durable(&parent.join("child").join("grandchild"));
            clear_directory_open_hook();
            result.unwrap();

            assert!(fired.get(), "the deterministic replacement seam must run");
            assert!(displaced.join("child").join("grandchild").is_dir());
            assert!(
                !parent.join("child").exists(),
                "child creation must not follow the visible replacement parent"
            );
        }
    }
}

#[cfg(windows)]
mod platform {
    // The Windows implementation follows the same retained-capability model as
    // the repo-trust and setup writers: each no-reparse directory is held,
    // temp identity is verified against that held parent before bytes are
    // written, and NtSetInformationFile(FileRenameInformationEx) publishes
    // relative to the held parent handle with POSIX replacement semantics (the
    // Win32 rename wrapper refuses handle-relative names).
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::{self, Read as _, Write as _};
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::{
        AsRawHandle as _, FromRawHandle as _, OwnedHandle as NativeOwnedHandle, RawHandle,
    };
    use std::path::{Component, Path, PathBuf};
    use std::ptr::{null, null_mut};

    use super::{ContainedReadSnapshot, OpenRegularError};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        FileRenameInformationEx, NtCreateFile, NtSetInformationFile, FILE_CREATE,
        FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
        FILE_SYNCHRONOUS_IO_NONALERT,
    };
    use windows_sys::Win32::Foundation::{
        RtlNtStatusToDosError, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND,
        ERROR_PATH_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileBasicInfo, FileDispositionInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx, SetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_BASIC_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY,
        FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TRAVERSE, OPEN_EXISTING, SYNCHRONIZE,
    };
    use windows_sys::Win32::System::WindowsProgramming::{
        FILE_RENAME_FLAG_POSIX_SEMANTICS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    #[cfg(test)]
    thread_local! {
        /// Runs immediately before a descriptor-relative child open. Windows
        /// regressions use this seam to move the visible parent while its
        /// validated handle remains held and prove the open cannot follow the
        /// replacement path.
        static RELATIVE_OPEN_TEST_HOOK:
            std::cell::RefCell<Option<Box<dyn FnMut(&Path, &OsStr)>>> =
            std::cell::RefCell::new(None);
    }

    fn invalid_input(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message.into())
    }

    fn permission_denied(message: impl Into<String>) -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, message.into())
    }

    /// Name the syscall and its target on the way out. A bare `io::Error` from
    /// one of these handle-relative calls says only "The parameter is
    /// incorrect", which cannot be told apart from a dozen other call sites.
    /// The kind is preserved so `is_not_found` and `is_already_exists` still
    /// classify a wrapped error.
    fn with_context(
        operation: &str,
        target: impl std::fmt::Display,
        error: io::Error,
    ) -> io::Error {
        io::Error::new(error.kind(), format!("{operation} {target}: {error}"))
    }

    fn absolute(path: &Path) -> io::Result<PathBuf> {
        if path.is_absolute() {
            Ok(path.to_path_buf())
        } else {
            Ok(std::env::current_dir()?.join(path))
        }
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn relative_name(name: &OsStr) -> io::Result<Vec<u16>> {
        let encoded: Vec<u16> = name.encode_wide().collect();
        let byte_len = encoded
            .len()
            .checked_mul(std::mem::size_of::<u16>())
            .filter(|length| *length <= u16::MAX as usize)
            .ok_or_else(|| invalid_input("descriptor-relative Windows name is too long"))?;
        if encoded.is_empty()
            || (encoded.len() == 1 && encoded[0] == u16::from(b'.'))
            || (encoded.len() == 2
                && encoded[0] == u16::from(b'.')
                && encoded[1] == u16::from(b'.'))
            || encoded.iter().any(|unit| {
                *unit == 0
                    || *unit == u16::from(b'\\')
                    || *unit == u16::from(b'/')
                    || *unit == u16::from(b':')
            })
        {
            return Err(invalid_input(
                "descriptor-relative Windows name is not one safe path component",
            ));
        }
        debug_assert_eq!(byte_len, encoded.len() * std::mem::size_of::<u16>());
        Ok(encoded)
    }

    fn is_not_found(error: &io::Error) -> bool {
        error.kind() == io::ErrorKind::NotFound
            || matches!(
                error.raw_os_error().map(|code| code as u32),
                Some(ERROR_FILE_NOT_FOUND) | Some(ERROR_PATH_NOT_FOUND)
            )
    }

    fn is_already_exists(error: &io::Error) -> bool {
        error.kind() == io::ErrorKind::AlreadyExists
            || matches!(
                error.raw_os_error().map(|code| code as u32),
                Some(ERROR_ALREADY_EXISTS) | Some(ERROR_FILE_EXISTS)
            )
    }

    fn nt_open_relative(
        parent: HANDLE,
        display_parent: &Path,
        name: &OsStr,
        desired_access: u32,
        disposition: u32,
        options: u32,
        attributes: u32,
    ) -> io::Result<OwnedHandle> {
        nt_open_relative_with_share(
            parent,
            display_parent,
            name,
            desired_access,
            disposition,
            options,
            attributes,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn nt_open_relative_with_share(
        parent: HANDLE,
        display_parent: &Path,
        name: &OsStr,
        desired_access: u32,
        disposition: u32,
        options: u32,
        attributes: u32,
        share_access: u32,
    ) -> io::Result<OwnedHandle> {
        #[cfg(test)]
        RELATIVE_OPEN_TEST_HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook(display_parent, name);
            }
        });
        // Keep the caller's `name` in scope: the error path below joins it onto
        // `display_parent` for the diagnostic, and a UTF-16 buffer is not a path.
        let mut encoded_name = relative_name(name)?;
        let byte_len = u16::try_from(encoded_name.len() * std::mem::size_of::<u16>())
            .map_err(|_| invalid_input("descriptor-relative Windows name is too long"))?;
        let unicode_name = UNICODE_STRING {
            Length: byte_len,
            MaximumLength: byte_len,
            Buffer: encoded_name.as_mut_ptr(),
        };
        let object_attributes = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: parent,
            ObjectName: &unicode_name,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: null(),
            SecurityQualityOfService: null(),
        };
        let mut io_status = IO_STATUS_BLOCK::default();
        let mut handle: HANDLE = null_mut();
        // SAFETY: every pointer references live storage for the duration of the
        // call. `RootDirectory` is a retained directory handle, and ObjectName
        // is a validated single relative component with an explicit byte length.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                desired_access | SYNCHRONIZE,
                &object_attributes,
                &mut io_status,
                null(),
                attributes,
                share_access,
                disposition,
                options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                null(),
                0,
            )
        };
        if status < 0 {
            // NTSTATUS values are not Win32 error codes. Translate before
            // constructing io::Error so NotFound/AlreadyExists classification
            // remains correct at the Rust boundary.
            let code = unsafe { RtlNtStatusToDosError(status) };
            return Err(with_context(
                &format!(
                    "NtCreateFile (status 0x{:08x}, access 0x{:08x}, \
                     disposition {disposition}, options 0x{:08x})",
                    status as u32,
                    desired_access | SYNCHRONIZE,
                    options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
                ),
                display_parent.join(name).display(),
                io::Error::from_raw_os_error(code as i32),
            ));
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::other(
                "NtCreateFile succeeded without returning a valid handle",
            ));
        }
        // SAFETY: NtCreateFile returned a fresh non-null, non-invalid handle;
        // its ownership transfers exactly once to the standard RAII container.
        Ok(OwnedHandle(unsafe {
            NativeOwnedHandle::from_raw_handle(handle as RawHandle)
        }))
    }

    fn inspect_directory(handle: HANDLE, path: &Path) -> io::Result<()> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: handle is live and `info` is writable.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(with_context(
                "inspect directory handle",
                path.display(),
                io::Error::last_os_error(),
            ));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
        {
            return Err(permission_denied(format!(
                "refusing reparse or non-directory component {}",
                path.display()
            )));
        }
        Ok(())
    }

    fn open_directory_with_delete(
        path: &Path,
        request_delete: bool,
    ) -> io::Result<Option<OwnedHandle>> {
        let path_wide = wide(path);
        let access = FILE_LIST_DIRECTORY
            | FILE_TRAVERSE
            | FILE_READ_ATTRIBUTES
            | if request_delete { DELETE } else { 0 };
        // SAFETY: pointers are live and the call returns a new owned handle.
        let handle = unsafe {
            CreateFileW(
                path_wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let error = io::Error::last_os_error();
            if matches!(
                error.raw_os_error().map(|code| code as u32),
                Some(ERROR_FILE_NOT_FOUND) | Some(ERROR_PATH_NOT_FOUND)
            ) {
                return Ok(None);
            }
            return Err(with_context("open directory", path.display(), error));
        }
        // SAFETY: CreateFileW returned a fresh valid owned handle above.
        let handle =
            OwnedHandle(unsafe { NativeOwnedHandle::from_raw_handle(handle as RawHandle) });
        inspect_directory(handle.raw(), path)?;
        Ok(Some(handle))
    }

    fn open_directory(path: &Path) -> io::Result<Option<OwnedHandle>> {
        open_directory_with_delete(path, false)
    }

    fn mark_for_deletion(handle: HANDLE) -> io::Result<()> {
        let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: handle is live and the typed buffer is valid for the call.
        if unsafe {
            SetFileInformationByHandle(
                handle,
                FileDispositionInfo,
                (&disposition as *const FILE_DISPOSITION_INFO).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        } == 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    struct HeldDirectory {
        handle: OwnedHandle,
        path: PathBuf,
    }

    impl HeldDirectory {
        fn try_clone(&self) -> io::Result<Self> {
            Ok(Self {
                handle: self.handle.try_clone()?,
                path: self.path.clone(),
            })
        }
    }

    fn root_path(path: &Path) -> io::Result<(PathBuf, Vec<OsString>)> {
        let absolute = absolute(path)?;
        let mut components = absolute.components();
        let prefix = match components.next() {
            Some(Component::Prefix(prefix)) => prefix.as_os_str().to_os_string(),
            _ => return Err(invalid_input("Windows path has no absolute prefix")),
        };
        if !matches!(components.next(), Some(Component::RootDir)) {
            return Err(invalid_input("Windows path is not absolute"));
        }
        let mut root = PathBuf::from(prefix);
        root.push(Path::new(r"\"));
        let mut names = Vec::new();
        for component in components {
            match component {
                Component::Normal(name) => names.push(name.to_os_string()),
                Component::CurDir => {}
                _ => {
                    return Err(permission_denied(format!(
                        "refusing non-normal Windows directory path {}",
                        absolute.display()
                    )))
                }
            }
        }
        Ok((root, names))
    }

    fn open_or_create_child(
        parent: &HeldDirectory,
        name: &OsStr,
        create: bool,
    ) -> io::Result<Option<HeldDirectory>> {
        let path = parent.path.join(name);
        let directory_access = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES;
        let child = match nt_open_relative(
            parent.handle.raw(),
            &parent.path,
            name,
            directory_access,
            FILE_OPEN,
            FILE_DIRECTORY_FILE,
            FILE_ATTRIBUTE_NORMAL,
        ) {
            Ok(child) => child,
            Err(error) if is_not_found(&error) && !create => return Ok(None),
            Err(error) if is_not_found(&error) => match nt_open_relative(
                parent.handle.raw(),
                &parent.path,
                name,
                directory_access | DELETE,
                FILE_CREATE,
                FILE_DIRECTORY_FILE,
                FILE_ATTRIBUTE_NORMAL,
            ) {
                Ok(child) => child,
                Err(collision) if is_already_exists(&collision) => nt_open_relative(
                    parent.handle.raw(),
                    &parent.path,
                    name,
                    directory_access,
                    FILE_OPEN,
                    FILE_DIRECTORY_FILE,
                    FILE_ATTRIBUTE_NORMAL,
                )?,
                Err(error) => return Err(error),
            },
            Err(error) => return Err(error),
        };
        inspect_directory(child.raw(), &path)?;
        Ok(Some(HeldDirectory {
            handle: child,
            path,
        }))
    }

    fn secure_directory(path: &Path, create: bool) -> io::Result<HeldDirectory> {
        let (root_path, names) = root_path(path)?;
        let root = open_directory(&root_path)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("Windows root {} does not exist", root_path.display()),
            )
        })?;
        let mut current = HeldDirectory {
            handle: root,
            path: root_path,
        };
        for name in names {
            current = open_or_create_child(&current, &name, create)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "directory component {} does not exist",
                        name.to_string_lossy()
                    ),
                )
            })?;
        }
        Ok(current)
    }

    pub(super) fn create_dir_all_durable(dir: &Path) -> io::Result<()> {
        let directory = secure_directory(dir, true)?;
        // Windows does not provide portable directory fsync semantics. The
        // handle is nevertheless retained until traversal completes.
        drop(directory);
        Ok(())
    }

    fn relative_normal_components(path: &Path, root: &Path) -> io::Result<Vec<OsString>> {
        let relative = path.strip_prefix(root).map_err(|_| {
            permission_denied(format!(
                "{} is outside contained root {}",
                path.display(),
                root.display()
            ))
        })?;
        relative
            .components()
            .map(|component| match component {
                Component::Normal(name) => Ok(name.to_os_string()),
                _ => Err(permission_denied(format!(
                    "{} contains a non-normal component beneath {}",
                    path.display(),
                    root.display()
                ))),
            })
            .collect()
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum RelativeFileDisposition {
        OpenExisting,
        CreateNew,
    }

    fn open_named_file(
        parent: &HeldDirectory,
        name: &OsStr,
        access: u32,
        disposition: RelativeFileDisposition,
    ) -> io::Result<Option<OwnedHandle>> {
        open_named_file_with_share(
            parent,
            name,
            access,
            disposition,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
    }

    fn open_named_file_with_share(
        parent: &HeldDirectory,
        name: &OsStr,
        access: u32,
        disposition: RelativeFileDisposition,
        share_access: u32,
    ) -> io::Result<Option<OwnedHandle>> {
        let native_disposition = match disposition {
            RelativeFileDisposition::OpenExisting => FILE_OPEN,
            RelativeFileDisposition::CreateNew => FILE_CREATE,
        };
        match nt_open_relative_with_share(
            parent.handle.raw(),
            &parent.path,
            name,
            access,
            native_disposition,
            FILE_NON_DIRECTORY_FILE,
            FILE_ATTRIBUTE_NORMAL,
            share_access,
        ) {
            Ok(handle) => Ok(Some(handle)),
            Err(error)
                if disposition == RelativeFileDisposition::OpenExisting && is_not_found(&error) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Whether the named leaf currently holds something that is not a regular
    /// file (a directory or a reparse point), probed with directories
    /// permitted. Used to classify a failed regular-file open into
    /// `NotRegularFile` and to keep `prepare` from refusing the parent bind
    /// over the leaf's shape. `false` on any probe failure so callers fall
    /// back to the original error.
    fn non_regular_leaf(parent: &HeldDirectory, name: &OsStr, display: &Path) -> bool {
        match nt_open_relative(
            parent.handle.raw(),
            &parent.path,
            name,
            FILE_READ_ATTRIBUTES,
            FILE_OPEN,
            0,
            FILE_ATTRIBUTE_NORMAL,
        ) {
            Ok(probe) => inspect_regular(probe.raw(), display)
                .err()
                .is_some_and(|error| error.kind() == io::ErrorKind::InvalidInput),
            Err(_) => false,
        }
    }

    fn inspect_regular(handle: HANDLE, display: &Path) -> io::Result<u64> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: handle is live and `info` is writable.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(with_context(
                "inspect file handle",
                display.display(),
                io::Error::last_os_error(),
            ));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        {
            return Err(invalid_input(format!(
                "refusing reparse or non-regular contained destination {}",
                display.display()
            )));
        }
        Ok(((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64)
    }

    fn handle_identity(handle: HANDLE, display: &Path) -> io::Result<String> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(with_context(
                "inspect contained identity",
                display.display(),
                io::Error::last_os_error(),
            ));
        }
        Ok(format!(
            "windows:{}:{}",
            info.dwVolumeSerialNumber,
            ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64
        ))
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct WindowsReadGeneration {
        volume: u32,
        index: u64,
        size: u64,
        links: u32,
        attributes: u32,
        creation_time: i64,
        last_write_time: i64,
        change_time: i64,
    }

    fn read_generation(handle: HANDLE, display: &Path) -> io::Result<WindowsReadGeneration> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: handle is live and `info` is writable.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(with_context(
                "inspect contained read generation",
                display.display(),
                io::Error::last_os_error(),
            ));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        {
            return Err(invalid_input(format!(
                "refusing reparse or non-regular contained destination {}",
                display.display()
            )));
        }
        let mut basic = FILE_BASIC_INFO::default();
        // SAFETY: handle is live and the typed output buffer has the advertised size.
        if unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileBasicInfo,
                (&mut basic as *mut FILE_BASIC_INFO).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        } == 0
        {
            return Err(with_context(
                "inspect contained file change time",
                display.display(),
                io::Error::last_os_error(),
            ));
        }
        Ok(WindowsReadGeneration {
            volume: info.dwVolumeSerialNumber,
            index: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
            size: ((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64,
            links: info.nNumberOfLinks,
            attributes: basic.FileAttributes,
            creation_time: basic.CreationTime,
            last_write_time: basic.LastWriteTime,
            change_time: basic.ChangeTime,
        })
    }

    fn inspect_destination(
        parent: &HeldDirectory,
        name: &OsStr,
        display: &Path,
    ) -> io::Result<bool> {
        let Some(handle) = open_named_file(
            parent,
            name,
            FILE_READ_ATTRIBUTES,
            RelativeFileDisposition::OpenExisting,
        )?
        else {
            return Ok(false);
        };
        inspect_regular(handle.raw(), display)?;
        Ok(true)
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum PublicationPreimage {
        Absent,
        Regular { volume: u32, index: u64 },
    }

    /// Namespace identity plus the live handle that keeps an existing file ID
    /// from being recycled before the final publication comparison.
    struct PublicationSnapshot {
        preimage: PublicationPreimage,
        _held: Option<OwnedHandle>,
    }

    fn publication_snapshot(
        parent: &HeldDirectory,
        name: &OsStr,
        display: &Path,
    ) -> io::Result<PublicationSnapshot> {
        let Some(handle) = open_named_file(
            parent,
            name,
            FILE_READ_ATTRIBUTES,
            RelativeFileDisposition::OpenExisting,
        )?
        else {
            return Ok(PublicationSnapshot {
                preimage: PublicationPreimage::Absent,
                _held: None,
            });
        };
        inspect_regular(handle.raw(), display)?;

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: handle is live and `info` is writable.
        if unsafe { GetFileInformationByHandle(handle.raw(), &mut info) } == 0 {
            return Err(with_context(
                "inspect publication destination",
                display.display(),
                io::Error::last_os_error(),
            ));
        }
        Ok(PublicationSnapshot {
            preimage: PublicationPreimage::Regular {
                volume: info.dwVolumeSerialNumber,
                index: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
            },
            _held: Some(handle),
        })
    }

    fn publication_preimage(
        parent: &HeldDirectory,
        name: &OsStr,
        display: &Path,
    ) -> io::Result<PublicationPreimage> {
        Ok(publication_snapshot(parent, name, display)?.preimage)
    }

    pub(super) struct ContainedAtomicFile {
        _root: OwnedHandle,
        parent: HeldDirectory,
        name: OsString,
        display: PathBuf,
    }

    impl ContainedAtomicFile {
        pub(super) fn prepare(root: &Path, path: &Path, create_parent: bool) -> io::Result<Self> {
            let absolute_root = absolute(root)?;
            let absolute_path = absolute(path)?;
            let components = relative_normal_components(&absolute_path, &absolute_root)?;
            let (name, parents) = components.split_last().ok_or_else(|| {
                invalid_input("contained atomic destination names its root, not a file")
            })?;

            if create_parent {
                create_dir_all_durable(&absolute_root)?;
            }
            let root = secure_directory(&absolute_root, false)?;
            let root_handle = root.handle.try_clone()?;
            let mut parent = root;
            for component in parents {
                parent =
                    open_or_create_child(&parent, component, create_parent)?.ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!(
                                "contained parent {} does not exist",
                                component.to_string_lossy()
                            ),
                        )
                    })?;
            }
            match inspect_destination(&parent, name, &absolute_path) {
                Ok(_) => {}
                // A directory or reparse point AT THE LEAF must not fail the
                // bind: prepare's guarantee is the retained parent capability,
                // and the leaf's shape classifies at read/write time as
                // NotRegularFile — the same deferred classification the Unix
                // arm gets from fstat after a successful open. Any other
                // inspection failure still refuses the bind.
                Err(_) if non_regular_leaf(&parent, name, &absolute_path) => {}
                Err(error) => return Err(error),
            }
            Ok(Self {
                _root: root_handle,
                parent,
                name: name.clone(),
                display: absolute_path,
            })
        }

        pub(super) fn prepare_sibling(&self, final_name: &OsStr) -> io::Result<Self> {
            relative_name(final_name)?;
            let display = self.display.with_file_name(final_name);
            match inspect_destination(&self.parent, final_name, &display) {
                Ok(_) => {}
                Err(_) if non_regular_leaf(&self.parent, final_name, &display) => {}
                Err(error) => return Err(error),
            }
            Ok(Self {
                _root: self._root.try_clone()?,
                parent: self.parent.try_clone()?,
                name: final_name.to_os_string(),
                display,
            })
        }

        pub(super) fn prepare_child(
            &self,
            final_name: &OsStr,
            create_directory: bool,
        ) -> io::Result<Self> {
            relative_name(final_name)?;
            let parent = open_or_create_child(&self.parent, &self.name, create_directory)?
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "contained directory {} does not exist",
                            self.display.display()
                        ),
                    )
                })?;
            let display = self.display.join(final_name);
            match inspect_destination(&parent, final_name, &display) {
                Ok(_) => {}
                Err(_) if non_regular_leaf(&parent, final_name, &display) => {}
                Err(error) => return Err(error),
            }
            Ok(Self {
                _root: self._root.try_clone()?,
                parent,
                name: final_name.to_os_string(),
                display,
            })
        }

        pub(super) fn read_capped(
            &self,
            cap: u64,
        ) -> Result<ContainedReadSnapshot, OpenRegularError> {
            let handle = match open_named_file(
                &self.parent,
                &self.name,
                FILE_GENERIC_READ | FILE_READ_ATTRIBUTES,
                RelativeFileDisposition::OpenExisting,
            ) {
                Ok(Some(handle)) => handle,
                Ok(None) => return Err(OpenRegularError::NotFound),
                Err(error) => {
                    // `FILE_NON_DIRECTORY_FILE` makes the open ITSELF fail when
                    // a directory sits at the leaf, unlike the Unix arm where
                    // the open succeeds and fstat classifies. Probe the name
                    // once with directories permitted so a directory or reparse
                    // point classifies as NotRegularFile, exactly as it would
                    // have via `inspect_regular`.
                    if non_regular_leaf(&self.parent, &self.name, &self.display) {
                        return Err(OpenRegularError::NotRegularFile);
                    }
                    return Err(OpenRegularError::Io(error));
                }
            };
            let before = read_generation(handle.raw(), &self.display).map_err(|error| {
                if error.kind() == io::ErrorKind::InvalidInput {
                    OpenRegularError::NotRegularFile
                } else {
                    OpenRegularError::Io(error)
                }
            })?;
            if before.size > cap {
                return Err(OpenRegularError::TooLarge);
            }
            let mut file = handle.into_file();
            let mut bytes = Vec::new();
            (&mut file)
                .take(cap.saturating_add(1))
                .read_to_end(&mut bytes)
                .map_err(OpenRegularError::Io)?;
            if bytes.len() as u64 > cap {
                return Err(OpenRegularError::TooLarge);
            }
            let after = read_generation(file.as_raw_handle(), &self.display)
                .map_err(OpenRegularError::Io)?;
            if before != after {
                return Err(OpenRegularError::Io(super::stale_preimage()));
            }
            Ok(ContainedReadSnapshot {
                bytes,
                identity: format!("windows:{}:{}", before.volume, before.index),
            })
        }

        pub(super) fn binding_identity(&self) -> io::Result<(String, String)> {
            use std::os::windows::ffi::OsStrExt as _;
            let root = handle_identity(self._root.raw(), &self.display)?;
            let parent = handle_identity(self.parent.handle.raw(), &self.parent.path)?;
            let mut name_bytes = Vec::new();
            for unit in self.name.encode_wide() {
                name_bytes.extend_from_slice(&unit.to_le_bytes());
            }
            Ok((root, format!("{parent}:{}", hex::encode(name_bytes))))
        }

        pub(super) fn lock_exclusive(&self) -> io::Result<File> {
            let handle = match open_named_file(
                &self.parent,
                &self.name,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                RelativeFileDisposition::OpenExisting,
            )? {
                Some(handle) => handle,
                None => match open_named_file(
                    &self.parent,
                    &self.name,
                    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                    RelativeFileDisposition::CreateNew,
                ) {
                    Ok(Some(handle)) => handle,
                    Ok(None) => {
                        return Err(io::Error::other(
                            "exclusive contained lock creation returned absent",
                        ))
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => open_named_file(
                        &self.parent,
                        &self.name,
                        FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES,
                        RelativeFileDisposition::OpenExisting,
                    )?
                    .ok_or_else(|| io::Error::other("contained lock disappeared"))?,
                    Err(error) => return Err(error),
                },
            };
            inspect_regular(handle.raw(), &self.display)?;
            let file = handle.into_file();
            fs2::FileExt::lock_exclusive(&file)?;
            Ok(file)
        }

        pub(super) fn lock_parent_exclusive(&self) -> io::Result<File> {
            const MUTATION_LOCK_NAME: &str = ".tirith-parent-mutation.lock";
            let name = OsStr::new(MUTATION_LOCK_NAME);
            let access = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES;
            let share = FILE_SHARE_READ | FILE_SHARE_WRITE;
            let handle = match open_named_file_with_share(
                &self.parent,
                name,
                access,
                RelativeFileDisposition::OpenExisting,
                share,
            )? {
                Some(handle) => handle,
                None => match open_named_file_with_share(
                    &self.parent,
                    name,
                    access,
                    RelativeFileDisposition::CreateNew,
                    share,
                ) {
                    Ok(Some(handle)) => handle,
                    Ok(None) => {
                        return Err(io::Error::other(
                            "contained parent lock creation returned absent",
                        ))
                    }
                    Err(error) if is_already_exists(&error) => open_named_file_with_share(
                        &self.parent,
                        name,
                        access,
                        RelativeFileDisposition::OpenExisting,
                        share,
                    )?
                    .ok_or_else(|| io::Error::other("contained parent lock disappeared"))?,
                    Err(error) => return Err(error),
                },
            };
            let display = self.parent.path.join(name);
            inspect_regular(handle.raw(), &display)?;
            let file = handle.into_file();
            fs2::FileExt::lock_exclusive(&file)?;
            Ok(file)
        }

        pub(super) fn remove_if_contents(&self, expected: &[u8]) -> io::Result<()> {
            self.remove_if_contents_checked(expected, || Ok(()))
        }

        pub(super) fn remove_if_contents_checked<F>(
            &self,
            expected: &[u8],
            before_remove: F,
        ) -> io::Result<()>
        where
            F: FnOnce() -> io::Result<()>,
        {
            let handle = open_named_file(
                &self.parent,
                &self.name,
                FILE_GENERIC_READ | FILE_READ_ATTRIBUTES | DELETE,
                RelativeFileDisposition::OpenExisting,
            )?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "rollback file is absent"))?;
            inspect_regular(handle.raw(), &self.display)?;
            let mut file = handle.into_file();
            before_remove()?;
            let mut bytes = Vec::new();
            std::io::Read::by_ref(&mut file)
                .take(expected.len().saturating_add(1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes != expected {
                return Err(permission_denied(
                    "rollback destination changed after publication",
                ));
            }
            mark_for_deletion(raw_handle(&file))
        }

        pub(super) fn write_atomic(&self, contents: &[u8], overwrite: bool) -> io::Result<()> {
            let mut slice = contents;
            self.write_atomic_from_reader_checked(&mut slice, overwrite, None, || Ok(()))
        }

        pub(super) fn write_atomic_checked<F>(
            &self,
            contents: &[u8],
            overwrite: bool,
            before_publish: F,
        ) -> io::Result<()>
        where
            F: FnOnce() -> io::Result<()>,
        {
            let mut slice = contents;
            self.write_atomic_from_reader_checked(&mut slice, overwrite, None, before_publish)
        }

        pub(super) fn write_atomic_from_reader<R: std::io::Read + ?Sized>(
            &self,
            reader: &mut R,
            overwrite: bool,
            unix_mode: Option<u32>,
        ) -> io::Result<()> {
            self.write_atomic_from_reader_checked(reader, overwrite, unix_mode, || Ok(()))
        }

        fn write_atomic_from_reader_checked<R, F>(
            &self,
            reader: &mut R,
            overwrite: bool,
            _unix_mode: Option<u32>,
            before_publish: F,
        ) -> io::Result<()>
        where
            R: std::io::Read + ?Sized,
            F: FnOnce() -> io::Result<()>,
        {
            let expected_destination =
                publication_snapshot(&self.parent, &self.name, &self.display)?;
            if expected_destination.preimage != PublicationPreimage::Absent && !overwrite {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} already exists", self.display.display()),
                ));
            }

            let temp_name = OsString::from(format!(
                ".tirith-contained-{}.tmp",
                uuid::Uuid::new_v4().simple()
            ));
            let handle = open_named_file(
                &self.parent,
                &temp_name,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE,
                RelativeFileDisposition::CreateNew,
            )?
            .ok_or_else(|| io::Error::other("exclusive temporary file creation returned absent"))?;
            let mut temp = TempEntry {
                file: handle.into_file(),
                armed: true,
            };
            inspect_regular(raw_handle(&temp.file), &self.display)?;
            std::io::copy(reader, &mut temp.file)?;
            temp.file.flush()?;
            temp.file.sync_all()?;

            before_publish()?;

            // Revalidate the live destination immediately before a handle-
            // relative rename. A later path swap cannot redirect publication:
            // RootDirectory remains the retained parent handle.
            let current_destination =
                publication_preimage(&self.parent, &self.name, &self.display)?;
            if current_destination != expected_destination.preimage {
                return Err(permission_denied(format!(
                    "contained publication destination {} changed before atomic publication",
                    self.display.display()
                )));
            }
            rename_held_file(
                raw_handle(&temp.file),
                self.parent.handle.raw(),
                &self.name,
                overwrite,
            )?;
            temp.armed = false;
            Ok(())
        }
    }

    fn raw_handle(file: &File) -> HANDLE {
        file.as_raw_handle() as HANDLE
    }

    fn rename_held_file(
        file: HANDLE,
        parent: HANDLE,
        name: &OsStr,
        overwrite: bool,
    ) -> io::Result<()> {
        let display_name = name.to_string_lossy().into_owned();
        let name = relative_name(name)?;
        let offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let bytes = offset + name.len() * std::mem::size_of::<u16>();
        let words = bytes.div_ceil(std::mem::size_of::<usize>());
        let mut storage = vec![0usize; words];
        let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: storage is aligned for FILE_RENAME_INFO and sized through the
        // variable filename payload. The layout is also the kernel's
        // FILE_RENAME_INFORMATION_EX: the union's `Flags` member is the first
        // field, followed by the retained parent handle and relative name.
        unsafe {
            (*info).Anonymous.Flags = FILE_RENAME_FLAG_POSIX_SEMANTICS
                | if overwrite {
                    FILE_RENAME_FLAG_REPLACE_IF_EXISTS
                } else {
                    0
                };
            (*info).RootDirectory = parent;
            (*info).FileNameLength = (name.len() * std::mem::size_of::<u16>()) as u32;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
                name.len(),
            );
            // The Win32 wrapper (SetFileInformationByHandle + FileRenameInfo)
            // rejects a non-NULL RootDirectory with ERROR_INVALID_PARAMETER: it
            // accepts full destination paths only. The retained parent handle
            // IS the point of this rename (no by-name re-resolution an attacker
            // could redirect), so call the NT service directly — its
            // FileRenameInformationEx honors handle-relative names. POSIX
            // replacement semantics are required here because the validated
            // destination remains open (with FILE_SHARE_DELETE) so its file ID
            // cannot be recycled between comparison and publication.
            let mut io_status = IO_STATUS_BLOCK::default();
            let status = NtSetInformationFile(
                file,
                &mut io_status,
                info.cast(),
                bytes as u32,
                FileRenameInformationEx,
            );
            if status < 0 {
                // NTSTATUS values are not Win32 error codes. Translate before
                // classifying, mirroring the NtCreateFile path above.
                let code = RtlNtStatusToDosError(status);
                let error = io::Error::from_raw_os_error(code as i32);
                if matches!(code, ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS) {
                    return Err(io::Error::new(io::ErrorKind::AlreadyExists, error));
                }
                return Err(with_context(
                    &format!("publish held temp (replace_if_exists {overwrite}, {bytes} bytes)"),
                    &display_name,
                    error,
                ));
            }
        }
        Ok(())
    }

    struct TempEntry {
        file: File,
        armed: bool,
    }

    impl Drop for TempEntry {
        fn drop(&mut self) {
            if self.armed {
                let _ = mark_for_deletion(raw_handle(&self.file));
            }
        }
    }

    /// A uniquely owned kernel handle. Standard OwnedHandle supplies native
    /// ownership, close-on-drop and Send/Sync semantics; raw HANDLE pointers do
    /// not carry those guarantees. No borrowed or pseudo handle enters this type.
    struct OwnedHandle(NativeOwnedHandle);

    impl OwnedHandle {
        fn raw(&self) -> HANDLE {
            self.0.as_raw_handle() as HANDLE
        }

        fn try_clone(&self) -> io::Result<Self> {
            self.0.try_clone().map(Self)
        }

        fn into_file(self) -> File {
            File::from(self.0)
        }
    }

    #[cfg(test)]
    mod tests {
        use std::cell::Cell;
        use std::ffi::OsStr;
        use std::rc::Rc;

        use super::*;

        #[test]
        fn retained_atomic_capability_crosses_threads_without_reopening() {
            fn require_send_sync<T: Send + Sync>() {}
            require_send_sync::<ContainedAtomicFile>();
            require_send_sync::<super::super::ContainedAtomicFile>();
            let temp = tempfile::tempdir().unwrap();
            let destination = temp.path().join("thread-owned.bin");
            let writer = ContainedAtomicFile::prepare(temp.path(), &destination, false).unwrap();
            std::thread::spawn(move || writer.write_atomic(b"held across threads", false))
                .join()
                .unwrap()
                .unwrap();
            assert_eq!(std::fs::read(destination).unwrap(), b"held across threads");
        }

        fn clear_relative_open_hook() {
            RELATIVE_OPEN_TEST_HOOK.with(|slot| *slot.borrow_mut() = None);
        }

        #[test]
        fn atomic_write_stays_under_held_parent_after_visible_parent_replacement() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let parent = root.join("parent");
            let displaced = root.join("held-parent");
            std::fs::create_dir_all(&parent).unwrap();

            let destination = parent.join("out.bin");
            let writer = ContainedAtomicFile::prepare(&root, &destination, false).unwrap();
            let fired = Rc::new(Cell::new(false));
            let hook_fired = Rc::clone(&fired);
            let hook_parent = parent.clone();
            let hook_displaced = displaced.clone();
            RELATIVE_OPEN_TEST_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move |opened_parent, name| {
                    if !hook_fired.get()
                        && opened_parent == hook_parent.as_path()
                        && name == OsStr::new("out.bin")
                    {
                        hook_fired.set(true);
                        std::fs::rename(&hook_parent, &hook_displaced).unwrap();
                        std::fs::create_dir(&hook_parent).unwrap();
                    }
                }));
            });

            let result = writer.write_atomic(b"held identity", true);
            clear_relative_open_hook();
            result.unwrap();

            assert!(fired.get(), "the deterministic replacement seam must run");
            assert_eq!(
                std::fs::read(displaced.join("out.bin")).unwrap(),
                b"held identity"
            );
            assert!(
                !parent.join("out.bin").exists(),
                "publication must not follow the visible replacement parent"
            );
        }

        #[test]
        fn parent_mutation_lock_cannot_be_replaced_while_held() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let parent = root.join(".tirith");
            std::fs::create_dir_all(&parent).unwrap();
            let writer =
                ContainedAtomicFile::prepare(&root, &parent.join("mcp.lock"), false).unwrap();
            let _held = writer.lock_parent_exclusive().unwrap();
            let lock_path = parent.join(".tirith-parent-mutation.lock");

            std::fs::rename(&lock_path, parent.join("replacement.lock"))
                .expect_err("no-delete sharing must keep the lock name nonreplaceable");
            assert!(lock_path.is_file());
        }

        #[test]
        fn directory_creation_stays_under_held_parent_after_visible_parent_replacement() {
            let _shared_state = tirith_test_support::SharedStateGuard::acquire();
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("root");
            let parent = root.join("parent");
            let displaced = root.join("held-parent");
            std::fs::create_dir_all(&parent).unwrap();

            let fired = Rc::new(Cell::new(false));
            let hook_fired = Rc::clone(&fired);
            let hook_parent = parent.clone();
            let hook_displaced = displaced.clone();
            RELATIVE_OPEN_TEST_HOOK.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move |opened_parent, name| {
                    if !hook_fired.get()
                        && opened_parent == hook_parent.as_path()
                        && name == OsStr::new("child")
                    {
                        hook_fired.set(true);
                        std::fs::rename(&hook_parent, &hook_displaced).unwrap();
                        std::fs::create_dir(&hook_parent).unwrap();
                    }
                }));
            });

            let result = create_dir_all_durable(&parent.join("child").join("grandchild"));
            clear_relative_open_hook();
            result.unwrap();

            assert!(fired.get(), "the deterministic replacement seam must run");
            assert!(displaced.join("child/grandchild").is_dir());
            assert!(
                !parent.join("child").exists(),
                "child creation must not follow the visible replacement parent"
            );
        }
    }
}

#[cfg(all(test, any(unix, windows)))]
mod retained_child_tests {
    use super::{ContainedAtomicFile, OpenRegularError};

    #[test]
    fn regular_file_creation_and_update_remain_supported() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("state.json");
        let writer = ContainedAtomicFile::prepare(root.path(), &destination, false).unwrap();

        writer.write_atomic(b"first", true).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"first");

        writer.write_atomic(b"second", true).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"second");
    }

    #[test]
    #[cfg_attr(
        target_os = "android",
        ignore = "an Android app may not make hard links"
    )]
    fn existing_hardlinked_regular_file_is_safely_detached() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("state.json");
        let alias = root.path().join("alias.json");
        std::fs::write(&destination, b"original").unwrap();
        std::fs::hard_link(&destination, &alias).unwrap();
        let writer = ContainedAtomicFile::prepare(root.path(), &destination, false).unwrap();

        writer.write_atomic(b"published", true).unwrap();

        assert_eq!(std::fs::read(&destination).unwrap(), b"published");
        assert_eq!(std::fs::read(&alias).unwrap(), b"original");
    }

    #[test]
    fn observed_regular_file_update_and_stale_refusal_remain_supported() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let root = tempfile::tempdir().unwrap();
        let destination = root.path().join("state.json");
        std::fs::write(&destination, b"first").unwrap();
        let writer = ContainedAtomicFile::prepare(root.path(), &destination, false).unwrap();

        assert_eq!(writer.read_capped(16).unwrap(), b"first");
        writer.write_atomic_if_observed(b"second", true).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"second");

        assert_eq!(writer.read_capped(16).unwrap(), b"second");
        std::fs::remove_file(&destination).unwrap();
        std::fs::write(&destination, b"attacker replacement").unwrap();
        let error = writer
            .write_atomic_if_observed(b"must not publish", true)
            .expect_err("a stale observed snapshot must still refuse publication");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read(&destination).unwrap(),
            b"attacker replacement"
        );

        // Keep the NotFound observation path covered portably as well: an
        // absent preimage may create a new regular file.
        let created = root.path().join("created.json");
        let creator = ContainedAtomicFile::prepare(root.path(), &created, false).unwrap();
        assert!(matches!(
            creator.read_capped(0),
            Err(OpenRegularError::NotFound)
        ));
        creator.write_atomic_if_observed(b"created", true).unwrap();
        assert_eq!(std::fs::read(&created).unwrap(), b"created");
    }

    #[test]
    fn retained_absent_directory_creates_and_publishes_child_after_authorization() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cards");
        let cache_capability = ContainedAtomicFile::prepare(root.path(), &cache, false).unwrap();
        assert!(!cache.exists());

        let card = cache_capability
            .prepare_child(std::ffi::OsStr::new("abc.json"), true)
            .unwrap();
        card.write_atomic(br#"{"ok":true}"#, true).unwrap();

        assert_eq!(
            std::fs::read(cache.join("abc.json")).unwrap(),
            br#"{"ok":true}"#
        );
    }
}

#[cfg(all(not(unix), not(windows)))]
mod platform {
    use std::io;
    use std::path::Path;

    use super::{ContainedReadSnapshot, OpenRegularError};

    fn unsupported() -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "contained filesystem writes require Unix descriptor-relative or Windows handle-relative operations",
        )
    }

    pub(super) struct ContainedAtomicFile;

    impl ContainedAtomicFile {
        pub(super) fn prepare(
            _root: &Path,
            _path: &Path,
            _create_parent: bool,
        ) -> io::Result<Self> {
            Err(unsupported())
        }

        pub(super) fn prepare_sibling(&self, _final_name: &std::ffi::OsStr) -> io::Result<Self> {
            Err(unsupported())
        }

        pub(super) fn prepare_child(
            &self,
            _final_name: &std::ffi::OsStr,
            _create_directory: bool,
        ) -> io::Result<Self> {
            Err(unsupported())
        }

        pub(super) fn read_capped(
            &self,
            _cap: u64,
        ) -> Result<ContainedReadSnapshot, OpenRegularError> {
            Err(OpenRegularError::Io(unsupported()))
        }

        pub(super) fn binding_identity(&self) -> io::Result<(String, String)> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "contained identity is unsupported on this platform",
            ))
        }

        pub(super) fn lock_exclusive(&self) -> io::Result<std::fs::File> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "contained locking is unsupported on this platform",
            ))
        }

        pub(super) fn lock_parent_exclusive(&self) -> io::Result<std::fs::File> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "contained parent locking is unsupported on this platform",
            ))
        }

        pub(super) fn remove_if_contents(&self, _expected: &[u8]) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "contained rollback removal is unsupported on this platform",
            ))
        }

        pub(super) fn remove_if_contents_checked<F>(
            &self,
            _expected: &[u8],
            _before_remove: F,
        ) -> io::Result<()>
        where
            F: FnOnce() -> io::Result<()>,
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "contained rollback removal is unsupported on this platform",
            ))
        }

        pub(super) fn write_atomic(&self, _contents: &[u8], _overwrite: bool) -> io::Result<()> {
            Err(unsupported())
        }

        pub(super) fn write_atomic_checked<F>(
            &self,
            _contents: &[u8],
            _overwrite: bool,
            _before_publish: F,
        ) -> io::Result<()>
        where
            F: FnOnce() -> io::Result<()>,
        {
            Err(unsupported())
        }

        pub(super) fn write_atomic_from_reader<R: std::io::Read + ?Sized>(
            &self,
            _reader: &mut R,
            _overwrite: bool,
            _unix_mode: Option<u32>,
        ) -> io::Result<()> {
            Err(unsupported())
        }
    }

    pub(super) fn create_dir_all_durable(_dir: &Path) -> io::Result<()> {
        Err(unsupported())
    }
}
