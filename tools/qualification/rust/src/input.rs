//! Read only operator-selected inputs. The directory containing the selected
//! root is trusted; the root itself and every name below it must be link-free.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::{is_separator, Component, Path};

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{map::Entry, Map, Number, Value};
use sha2::{Digest, Sha256};

// Check the original spelling: Path::components normalizes embedded `.` and
// repeated separators. Reject drive prefixes, alternate streams and DOS device
// names on every host so a retained locator cannot change meaning on Windows.
fn safe_relative(path: &Path) -> bool {
    let Some(path) = path.to_str() else {
        return false;
    };
    path.len() <= 4096
        && path.split(is_separator).enumerate().all(|(depth, name)| {
            if depth >= 64
                || name.is_empty()
                || name.ends_with(['.', ' '])
                || name
                    .bytes()
                    .any(|b| b.is_ascii_control() || b"\\:*?\"<>|".contains(&b))
            {
                return false;
            }
            let stem = name
                .split('.')
                .next()
                .unwrap_or_default()
                .trim_end_matches(' ');
            if ["CON", "NUL", "PRN", "AUX", "CONIN$", "CONOUT$"]
                .iter()
                .any(|d| stem.eq_ignore_ascii_case(d))
            {
                return false;
            }
            let mut chars = stem.chars();
            !matches!(chars.next_back(), Some('0'..='9' | '¹' | '²' | '³'))
                || !(chars.as_str().eq_ignore_ascii_case("COM")
                    || chars.as_str().eq_ignore_ascii_case("LPT"))
        })
}

#[cfg(unix)]
fn open(root: &Path, relative: &Path) -> io::Result<(File, u64)> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let flags =
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(flags | libc::O_DIRECTORY)
        .open(root)?;
    let mut names = relative.iter().peekable();
    while let Some(name) = names.next() {
        let name = CString::new(name.as_bytes())?;
        let mut mode = flags;
        if names.peek().is_some() {
            mode |= libc::O_DIRECTORY;
        } else {
            // Avoid opening devices at all. Recheck the open handle below;
            // neither this preflight nor a pathname stat binds the read.
            let mut info = std::mem::MaybeUninit::uninit();
            // SAFETY: live directory fd, NUL-terminated single component and
            // writable stat storage, initialized only on successful return.
            if unsafe {
                libc::fstatat(
                    file.as_raw_fd(),
                    name.as_ptr(),
                    info.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: fstatat succeeded above.
            if unsafe { info.assume_init() }.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        // SAFETY: resolve one NUL-terminated component relative to the live
        // parent, with no creation flags and no following of its final name.
        let fd = unsafe { libc::openat(file.as_raw_fd(), name.as_ptr(), mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a fresh descriptor, transferred exactly once.
        file = unsafe { File::from_raw_fd(fd) };
    }
    let info = file.metadata()?;
    if !info.is_file() || info.nlink() != 1 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((file, info.len()))
}

#[cfg(windows)]
const OPEN_REPARSE: u32 = 0x0020_0000 | 0x0200_0000; // OPEN_REPARSE_POINT | BACKUP_SEMANTICS

#[cfg(windows)]
fn open(root: &Path, relative: &Path) -> io::Result<(File, u64)> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Prefix;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_SHARE_READ: u32 = 1;
    if let Some(Component::Prefix(prefix)) = root.components().next() {
        if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) || !root.has_root() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    // OPEN_REPARSE_POINT applies to the last component only. Keep each checked
    // directory open without write/delete sharing until the file is open.
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(OPEN_REPARSE)
        .share_mode(FILE_SHARE_READ);
    let mut path = root.to_path_buf();
    let mut parents = Vec::new();
    for name in relative {
        let parent = options.open(&path)?;
        let info = parent.metadata()?;
        if !info.is_dir() || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        parents.push(parent);
        path.push(name);
    }
    let file = options.open(path)?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !single_link(&file)
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((file, info.len()))
}

// The stable MetadataExt at the tool's Rust floor does not expose link count.
#[cfg(windows)]
fn single_link(file: &File) -> bool {
    use std::os::windows::io::{AsRawHandle, RawHandle};

    #[repr(C)]
    #[derive(Default)]
    struct FileStandardInfo {
        allocation_size: i64,
        end_of_file: i64,
        number_of_links: u32,
        delete_pending: u8,
        directory: u8,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandleEx(
            handle: RawHandle,
            class: i32,
            info: *mut FileStandardInfo,
            size: u32,
        ) -> i32;
    }
    let mut info = FileStandardInfo::default();
    // SAFETY: borrowed live file handle and a writable FILE_STANDARD_INFO of
    // the advertised size for FileStandardInfo (FILE_INFO_BY_HANDLE_CLASS 1).
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            1,
            &mut info,
            std::mem::size_of::<FileStandardInfo>() as u32,
        )
    };
    ok != 0 && info.number_of_links == 1
}

pub(crate) fn read(root: &Path, relative: &Path, max: usize) -> Result<Vec<u8>, String> {
    if !safe_relative(relative) {
        return Err("invalid input locator".into());
    }
    // Strip trailing separators and `/.` before applying no-follow to the root.
    let (file, size) =
        open(root.components().as_path(), relative).map_err(|_| "unsafe or unreadable input")?;
    bounded_bytes(&file, size, max)
}

fn bounded_bytes(file: &File, size: u64, max: usize) -> Result<Vec<u8>, String> {
    if size > max as u64 {
        return Err("input exceeds byte limit".into());
    }
    // Probe one byte past the observed size, never an unbounded read even
    // when a writer grows the file after the handle metadata check.
    let limit = (size as usize)
        .checked_add(1)
        .ok_or("input exceeds byte limit")?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(limit)
        .map_err(|_| "input allocation failed")?;
    file.take(limit as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "input read failed")?;
    if bytes.len() as u64 != size {
        return Err("input length changed".into());
    }
    Ok(bytes)
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn valid_sha(s: &str, digits: usize) -> bool {
    s.len() == digits
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && s.bytes().any(|b| b != b'0')
}

// The collector uses positive signed 64-bit integers. String controls must
// have exactly one spelling for each identity before comparison with JSON.
pub(crate) fn run_number(s: &str) -> Option<i64> {
    if s.len() > 19 || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

// An argv control selects the file's parent as the root. Keep the original
// spelling for the no-follow read; a bare file selects the current directory.
pub(crate) fn pinned_bytes(path: &Path, expected: &str, max: usize) -> Result<Vec<u8>, String> {
    if !valid_sha(expected, 64) {
        return Err("invalid control digest".into());
    }
    let name = path.file_name().ok_or("invalid control path")?;
    if !path
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(name.as_encoded_bytes())
        || path.components().any(|part| part == Component::ParentDir)
    {
        return Err("invalid control path".into());
    }
    let root = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let bytes = read(root, Path::new(name), max)?;
    if sha256(&bytes) != expected {
        return Err("control digest mismatch".into());
    }
    Ok(bytes)
}

pub(crate) fn pinned_json(path: &Path, expected: &str, max: usize) -> Result<Value, String> {
    json(&pinned_bytes(path, expected, max)?)
}

pub(crate) fn json(bytes: &[u8]) -> Result<Value, String> {
    let mut stream = serde_json::Deserializer::from_slice(bytes);
    let value = UniqueJson
        .deserialize(&mut stream)
        .map_err(|_| "invalid or ambiguous JSON")?;
    stream.end().map_err(|_| "trailing JSON data")?;
    Ok(value)
}

// Build the value once. Deserializing directly to Value would overwrite an
// earlier key before the consuming schema could see the duplicate.
struct UniqueJson;

impl<'de> DeserializeSeed<'de> for UniqueJson {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for UniqueJson {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON with unique object keys")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(Self)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut fields = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let Entry::Vacant(entry) = fields.entry(key) else {
                return Err(de::Error::custom("duplicate JSON key"));
            };
            entry.insert(map.next_value_seed(Self)?);
        }
        Ok(Value::Object(fields))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn paths_cannot_escape_or_alias_the_selected_file() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("retained");
        fs::create_dir_all(root.join("nested")).unwrap();
        let file = root.join("nested/index.json");
        fs::write(&file, b"{}").unwrap();
        fs::write(dir.path().join("outside"), b"{}").unwrap();
        assert_eq!(
            read(&root, Path::new("nested/index.json"), 2).unwrap(),
            b"{}"
        );
        assert!(read(&root, &file, 2).is_err());
        for path in [
            "../outside",
            "nested/../../outside",
            "nested/../nested/index.json",
            "./nested/index.json",
            "nested/./index.json",
            "nested//index.json",
            "nested/index.json/",
        ] {
            assert!(read(&root, Path::new(path), 2).is_err());
        }
        for path in [
            r"C:input",
            r"..\outside",
            r"\\host\share",
            "file:stream",
            "NUL.txt",
            "COM¹",
            "LPT2 .txt",
            "file.",
        ] {
            assert!(!safe_relative(Path::new(path)));
        }
        assert!(read(&root, Path::new("nested"), 8192).is_err());
        fs::hard_link(file, root.join("alias")).unwrap();
        assert!(read(&root, Path::new("alias"), 2).is_err());
    }

    #[test]
    fn directory_links_at_and_under_the_root_are_refused() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let link = dir.path().join("linked");
        fs::write(outside.path().join("index.json"), b"{}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        #[cfg(windows)]
        junction(&link, outside.path());
        assert_eq!(fs::read(link.join("index.json")).unwrap(), b"{}");
        assert!(read(dir.path(), Path::new("linked/index.json"), 2).is_err());
        assert!(read(&link, Path::new("index.json"), 2).is_err());
        assert!(read(&link.join("."), Path::new("index.json"), 2).is_err());
        assert!(pinned_bytes(&link.join("index.json"), &sha256(b"{}"), 2).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn final_symlinks_and_writerless_fifos_are_refused() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("control"), b"{}").unwrap();
        std::os::unix::fs::symlink("control", root.join("link")).unwrap();
        assert!(pinned_json(&root.join("link"), &sha256(b"{}"), 2).is_err());
        let pipe = CString::new(root.join("pipe").as_os_str().as_bytes()).unwrap();
        // SAFETY: a live NUL-terminated name in our private temporary directory.
        assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
        assert!(read(root, Path::new("pipe"), 2).is_err());
    }

    #[test]
    fn size_limit_applies_before_and_during_the_read() {
        use std::io::{Seek, Write};
        let dir = tempdir().unwrap();
        let path = dir.path().join("report");
        fs::write(&path, b"{}").unwrap();
        assert!(read(dir.path(), Path::new("report"), 1).is_err());
        let mut file = File::open(&path).unwrap();
        let size = file.metadata().unwrap().len();
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"more")
            .unwrap();
        assert!(bounded_bytes(&file, size, 2).is_err());
        assert_eq!(file.stream_position().unwrap(), 3);
    }

    #[test]
    fn duplicate_decoded_keys_and_trailing_data_are_refused() {
        let raw = br#"{"reports":[{"id":1},{"id":2}],"values":[null,true,-4,2.5,"ok"]} "#;
        assert_eq!(
            json(raw).unwrap(),
            serde_json::from_slice::<Value>(raw).unwrap()
        );
        for invalid in [
            r#"{"id":1,"id":1}"#,
            r#"{"reports":[{"id":1,"\u0069d":2}]}"#,
            "{} []",
            "{}x",
        ] {
            assert!(json(invalid.as_bytes()).is_err());
        }
    }

    #[test]
    fn control_pin_binds_the_exact_bytes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("control.json");
        let pin = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
        fs::write(&path, b"{}").unwrap();
        assert_eq!(pinned_json(&path, pin, 3).unwrap(), serde_json::json!({}));
        fs::write(&path, b"{}\n").unwrap();
        assert!(pinned_json(&path, pin, 3).is_err());
        assert!(!valid_sha(&pin.to_uppercase(), 64));
        assert!(!valid_sha(&"0".repeat(64), 64));
        assert!(!valid_sha(pin, 40));
    }

    // Create a real NTFS mount-point reparse record without invoking a shell
    // or requiring the symbolic-link privilege on Windows.
    #[cfg(windows)]
    fn junction(link: &Path, target: &Path) {
        use std::ffi::c_void;
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::{AsRawHandle, RawHandle};
        use std::ptr::null_mut;
        #[link(name = "kernel32")]
        extern "system" {
            fn DeviceIoControl(
                handle: RawHandle,
                code: u32,
                input: *const u8,
                len: u32,
                output: *mut c_void,
                output_len: u32,
                returned: *mut u32,
                overlapped: *mut c_void,
            ) -> i32;
        }
        fs::create_dir(link).unwrap();
        let dir = OpenOptions::new()
            .write(true)
            .custom_flags(OPEN_REPARSE)
            .open(link)
            .unwrap();
        let target = target.canonicalize().unwrap();
        let path = target.to_str().unwrap();
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        let name = format!(r"\??\{path}");
        let size = u16::try_from(name.encode_utf16().count() * 2).unwrap();
        // MountPointReparseBuffer: substitute name and an empty print name.
        let mut buffer = 0xA000_0003u32.to_le_bytes().to_vec();
        for unit in [12 + size, 0, 0, size, size + 2, 0]
            .into_iter()
            .chain(name.encode_utf16())
            .chain([0, 0])
        {
            buffer.extend_from_slice(&unit.to_le_bytes());
        }
        let mut returned = 0;
        // SAFETY: synchronous FSCTL_SET_REPARSE_POINT on a live directory
        // handle, with the complete input buffer and a writable byte count.
        let ok = unsafe {
            DeviceIoControl(
                dir.as_raw_handle(),
                0x0009_00A4,
                buffer.as_ptr(),
                buffer.len() as u32,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        };
        assert_ne!(ok, 0);
    }
}
