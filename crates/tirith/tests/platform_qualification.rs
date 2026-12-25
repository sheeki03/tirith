//! Explicit native observations, not a release gate. Supply a fresh private
//! TIRITH_PLATFORM_ROOT, the reviewed source commit (TIRITH_PLATFORM_SOURCE_SHA)
//! and the absolute TIRITH_PLATFORM_BINARY with its independently approved
//! TIRITH_PLATFORM_SHA256. Run one exact ignored test. Only a completed test
//! publishes <test>.json. No command text, terminal transcript or profile is
//! part of the retained evidence. The Windows installed test is destructive
//! by design and requires a disposable, otherwise unused standard account.

use serde_json::{json, Value};
use std::env;
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
#[cfg(any(
    windows,
    target_os = "linux",
    all(target_os = "android", target_arch = "aarch64")
))]
use tirith_core::util::read_text_no_follow_capped;
use tirith_core::util::{open_read_no_follow_capped, sha256_from_handle, HashOutcome};

const IMAGE_CAP: u64 = 512 * 1024 * 1024;
const OUTPUT_CAP: u64 = 2 * 1024 * 1024;
const VERSION: &str = env!("CARGO_PKG_VERSION");

// Libtest includes captured lines on failure. The workflow admits only fixed
// phase identifiers, numeric locations and control statuses, never panic text.
fn phase(name: &'static str) {
    eprintln!("native-phase: {name}");
}

fn required(name: &str) -> String {
    let value = env::var(name).unwrap_or_else(|_| panic!("missing UTF-8 {name}"));
    assert!(
        !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control),
        "invalid {name}"
    );
    value
}

fn absolute(name: &str) -> PathBuf {
    let path = PathBuf::from(required(name));
    assert!(
        path.is_absolute()
            && path.parent().is_some()
            && !path.components().any(|c| matches!(c, Component::ParentDir)),
        "expected an absolute {name}"
    );
    path
}

fn pin(name: &str, length: usize) -> String {
    let value = required(name).to_ascii_lowercase();
    assert!(
        value.len() == length
            && value.bytes().all(|b| b.is_ascii_hexdigit())
            && value.bytes().any(|b| b != b'0'),
        "invalid {name}"
    );
    value
}

fn digest(path: &Path) -> String {
    let file = open_read_no_follow_capped(path, IMAGE_CAP).expect("regular bounded input required");
    assert_ne!(file.metadata().unwrap().len(), 0);
    match sha256_from_handle(file, IMAGE_CAP).unwrap() {
        HashOutcome::Digest(value) => value,
        HashOutcome::BudgetExceeded => panic!("input grew beyond the digest bound"),
    }
}

fn document(bytes: &[u8]) -> Value {
    tirith_core::mcp_lock::parse_json_no_duplicates(std::str::from_utf8(bytes).unwrap())
        .expect("expected one unambiguous JSON document")
}

// A failed controller must not prevent the other probe from running. Keep
// only fixed categories and counters from its response in partial evidence.
fn controller_progress(summary: &Value, requested: &Path) -> String {
    let location = match summary["report"].as_str().map(Path::new) {
        Some(path) if path == requested => "matched",
        Some(_) => "different",
        None => "missing",
    };
    let info = &summary["diagnostic"];
    let source = match info["source"].as_str() {
        Some("hook") => "hook",
        Some("console") => "console",
        _ => "unknown",
    };
    let number = |value: &Value| value.as_u64().filter(|n| *n < 1_000_000).unwrap_or(0);
    format!(
        "{location} {source} {} {} {} {}",
        number(&info["line"]),
        number(&info["reference"]),
        number(&summary["cases"]),
        number(&info["interactions"])
    )
}

#[test]
fn controller_failure_never_discloses_terminal_or_report_text() {
    let path = Path::new("requested/report.json");
    let summary = json!({"report": "private/report.json", "cases": 2,
        "diagnostic": {"source": "hook", "line": 500, "reference": 15, "interactions": 0,
                       "failure": "private terminal text"}});
    assert_eq!(
        controller_progress(&summary, path),
        "different hook 500 15 2 0"
    );
    let malformed = json!({"report":"requested/report.json", "cases": -1,
        "diagnostic": {"source": "arbitrary text", "line": 1_000_000, "reference": "private"}});
    assert_eq!(
        controller_progress(&malformed, path),
        "matched unknown 0 0 0 0"
    );
    assert_eq!(
        controller_progress(&Value::Null, path),
        "missing unknown 0 0 0 0"
    );
}

#[cfg(any(windows, all(target_os = "android", target_arch = "aarch64")))]
fn read_document(path: &Path) -> Value {
    let bytes = read_text_no_follow_capped(path, OUTPUT_CAP).unwrap();
    document(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
}

// The approved files and their parents must be private or administrator-owned
// throughout the run. Keep the original file open; don't trust --version, a
// package slot, or the subject's own hash as authorization to execute it.
struct Image {
    path: PathBuf,
    sha: String,
    held: File,
    initial: fs::Metadata,
}

impl Image {
    fn approved(path: &str, hash: &str) -> Self {
        Self::open(absolute(path), pin(hash, 64))
    }

    fn open(path: PathBuf, sha: String) -> Self {
        assert!(path.is_absolute() && fs::symlink_metadata(&path).unwrap().is_file());
        #[cfg(unix)]
        let path = path.canonicalize().unwrap();
        #[cfg(windows)]
        let mut held = {
            use std::os::windows::fs::OpenOptionsExt;
            use windows::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            };
            // Open the leaf itself and deny writes and deletion while using it.
            File::options()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
                .share_mode(FILE_SHARE_READ.0)
                .open(&path)
                .unwrap()
        };
        #[cfg(not(windows))]
        let mut held = open_read_no_follow_capped(&path, IMAGE_CAP).unwrap();
        let initial = held.metadata().unwrap();
        assert!(initial.is_file() && (1..=IMAGE_CAP).contains(&initial.len()));
        let mut header = [0; 20];
        held.read_exact(&mut header).unwrap();
        #[cfg(windows)]
        assert!(
            header.starts_with(b"MZ")
                && path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        );
        #[cfg(target_os = "macos")]
        assert!(matches!(
            header[..4],
            [0xcf, 0xfa, 0xed, 0xfe] | [0xca, 0xfe, 0xba, 0xbe | 0xbf]
        ));
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            assert!(header.starts_with(b"\x7fELF\x02\x01"));
            let machine = u16::from_le_bytes([header[18], header[19]]);
            assert!(matches!(
                (env::consts::ARCH, machine),
                ("aarch64", 183) | ("x86_64", 62)
            ));
        }
        held.rewind().unwrap();
        assert!(
            sha256_from_handle(held.try_clone().unwrap(), IMAGE_CAP).unwrap()
                == HashOutcome::Digest(sha.clone()),
            "executable digest differs"
        );
        let image = Self {
            path,
            sha,
            held,
            initial,
        };
        image.check();
        image
    }

    fn check(&self) {
        #[cfg(windows)]
        {
            // A lease prevents replacing the leaf, not retargeting its parent.
            // Compare the open volume/file IDs as well as timestamps and bytes.
            use tirith_core::util::file_identity;
            let named = open_read_no_follow_capped(&self.path, IMAGE_CAP).unwrap();
            assert!(file_identity(&named).unwrap() == file_identity(&self.held).unwrap());
        }
        for now in [
            self.held.metadata().unwrap(),
            fs::symlink_metadata(&self.path).unwrap(),
        ] {
            assert!(
                now.is_file()
                    && now.len() == self.initial.len()
                    && now.modified().unwrap() == self.initial.modified().unwrap()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert!(
                    now.dev() == self.initial.dev()
                        && now.ino() == self.initial.ino()
                        && now.ctime() == self.initial.ctime()
                        && now.ctime_nsec() == self.initial.ctime_nsec()
                        && now.mode() & 0o111 != 0
                );
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                assert!(
                    now.file_attributes() & 0x400 == 0
                        && now.creation_time() == self.initial.creation_time()
                );
            }
        }
    }

    fn confirm(&self) {
        self.check();
        assert!(
            digest(&self.path) == self.sha,
            "executable changed during observation"
        );
    }
}

struct Fixture {
    root: PathBuf,
    work: tempfile::TempDir,
    cli: Image,
    source: String,
    attempt: Value,
}

impl Fixture {
    fn new() -> Self {
        phase("fixture");
        let source = pin("TIRITH_PLATFORM_SOURCE_SHA", 40);
        let attempt = if env::var_os("GITHUB_ACTIONS").is_some() {
            assert!(required("GITHUB_SHA") == source && required("GITHUB_WORKFLOW_SHA") == source);
            assert!(
                required("GITHUB_EVENT_NAME") == "push"
                    && required("GITHUB_REF").starts_with("refs/heads/qualification/rust-")
            );
            let run = required("GITHUB_RUN_ID").parse::<u64>().unwrap();
            let attempt = required("GITHUB_RUN_ATTEMPT").parse::<u64>().unwrap();
            assert!(run > 0 && attempt > 0);
            json!({"run_id":run, "run_attempt":attempt})
        } else {
            Value::Null
        };
        let root = absolute("TIRITH_PLATFORM_ROOT");
        let meta = fs::symlink_metadata(&root).unwrap();
        assert!(meta.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid has no preconditions.
            assert!(
                meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
                "private root required"
            );
        }
        #[cfg(windows)]
        windows_host::plain_directory(&root);
        {
            let mut search = env::split_paths(&root);
            assert!(
                search.next().as_ref() == Some(&root) && search.next().is_none(),
                "root must be one search-path component"
            );
        }
        // The runner's evidence volume need not be a trusted installation
        // root. Nested activation fixtures stage real binaries under TMP, so
        // keep their working files on the account's native temporary volume.
        #[cfg(windows)]
        let work_parent = {
            let path = env::temp_dir();
            windows_host::plain_directory(&path);
            path
        };
        #[cfg(not(windows))]
        let work_parent = &root;
        let work = tempfile::Builder::new()
            .prefix("probe-")
            .tempdir_in(work_parent)
            .unwrap();
        for dir in [
            "work/.git",
            "home/.config/tirith",
            "state",
            "data",
            "cache",
            "tmp",
            "bin",
        ] {
            fs::create_dir_all(native_path(work.path(), dir)).unwrap();
        }
        phase("candidate");
        let cli = Image::approved("TIRITH_PLATFORM_BINARY", "TIRITH_PLATFORM_SHA256");
        let fixture = Self {
            root,
            work,
            cli,
            source,
            attempt,
        };
        phase("provenance");
        let version = fixture.json(&["version", "--provenance", "--json"], 0);
        assert!(
            version["version"] == VERSION
                && version["binary_sha256"] == fixture.cli.sha
                && version["install_method_resolved"] == true
        );
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        native_path(self.work.path(), name)
    }

    fn command(&self, image: &Image) -> Command {
        let mut cmd = Command::new(&image.path);
        cmd.env_clear().current_dir(self.path("work"));
        for (name, dir) in [
            ("PATH", "bin"),
            ("HOME", "home"),
            ("USERPROFILE", "home"),
            ("APPDATA", "home/.config"),
            ("LOCALAPPDATA", "home/.config"),
            ("XDG_CONFIG_HOME", "home/.config"),
            ("XDG_DATA_HOME", "data"),
            ("XDG_CACHE_HOME", "cache"),
            ("XDG_STATE_HOME", "state"),
            ("TMPDIR", "tmp"),
            ("TMP", "tmp"),
            ("TEMP", "tmp"),
        ] {
            cmd.env(name, self.path(dir));
        }
        #[cfg(windows)]
        for key in ["SystemRoot", "WINDIR", "COMSPEC", "PATHEXT"] {
            cmd.env(key, required(key));
        }
        cmd.env("LANG", "C")
            .env("LC_ALL", "C")
            .env("TIRITH_OFFLINE", "1")
            .env("TIRITH_LOG", "0")
            .env("POWERSHELL_TELEMETRY_OPTOUT", "1")
            .env("POWERSHELL_UPDATECHECK", "Off");
        cmd
    }

    // Files avoid deadlocking a full stderr pipe or waiting for EOF from a
    // descendant. Controller processes have their own tree/console deadlines.
    fn run(
        &self,
        image: &Image,
        cmd: &mut Command,
        input: &[u8],
        code: i32,
        seconds: u64,
    ) -> Output {
        let (output, _) = self.capture(image, cmd, input, seconds);
        assert_eq!(output.status.code(), Some(code), "unexpected native exit");
        output
    }

    fn capture(
        &self,
        image: &Image,
        cmd: &mut Command,
        input: &[u8],
        seconds: u64,
    ) -> (Output, u32) {
        assert!(cmd.get_program() == image.path.as_os_str());
        image.check();
        let output = Self::bounded(self.work.path(), cmd, input, seconds);
        image.check();
        output
    }

    fn bounded(work: &Path, cmd: &mut Command, input: &[u8], seconds: u64) -> (Output, u32) {
        assert!(input.len() <= 512);
        let stdout = tempfile::tempfile_in(work).unwrap();
        let stderr = tempfile::tempfile_in(work).unwrap();
        cmd.stdin(Stdio::piped())
            .stdout(stdout.try_clone().unwrap())
            .stderr(stderr.try_clone().unwrap());
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let mut child = cmd.spawn().expect("native process did not start");
        // Command is reusable: spawn borrows its Stdio and leaves both file
        // clones open. On Windows the delete-on-close files otherwise survive
        // until the caller drops cmd, which can be *after* work.close().
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let pid = child.id();
        let sent = child.stdin.take().unwrap().write_all(input);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if sent.is_err()
                || Instant::now() >= deadline
                || stdout.metadata().unwrap().len() > OUTPUT_CAP
                || stderr.metadata().unwrap().len() > OUTPUT_CAP
            {
                let _ = child.kill();
                child.wait().unwrap();
                panic!("native process exceeded its bounds or refused stdin");
            }
            std::thread::sleep(Duration::from_millis(15));
        };
        sent.unwrap();
        let read = |mut file: File| {
            file.rewind().unwrap();
            let mut bytes = Vec::new();
            file.take(OUTPUT_CAP + 1).read_to_end(&mut bytes).unwrap();
            assert!(bytes.len() as u64 <= OUTPUT_CAP);
            bytes
        };
        (
            Output {
                status,
                stdout: read(stdout),
                stderr: read(stderr),
            },
            pid,
        )
    }

    fn json(&self, args: &[&str], code: i32) -> Value {
        document(
            &self
                .run(&self.cli, self.command(&self.cli).args(args), b"", code, 20)
                .stdout,
        )
    }

    fn exact(&self, image: &Image, cmd: &mut Command, name: &str, ignored: bool) -> u32 {
        cmd.args([
            "--exact",
            name,
            "--test-threads=1",
            "--color",
            "never",
            "--format",
            "pretty",
        ]);
        if ignored {
            cmd.arg("--ignored");
        }
        let (out, pid) = self.capture(image, cmd, b"", 180);
        image.confirm();
        assert!(
            out.status.success()
                && out.stderr.is_empty()
                && single_pass(std::str::from_utf8(&out.stdout).unwrap(), name),
            "missing exact native control: {name}"
        );
        pid
    }

    fn publish(self, test: &str, observations: Value) {
        phase("publish");
        self.cli.confirm();
        let report = json!({"schema_version":1, "test":test, "platform":env::consts::OS,
            "architecture":env::consts::ARCH, "version":VERSION, "binary_sha256":self.cli.sha,
            "harness_sha256":digest(&env::current_exe().unwrap()), "source_sha":self.source,
            "actions":self.attempt, "observations":observations});
        self.work.close().expect("private fixture cleanup failed");
        let mut file = tempfile::NamedTempFile::new_in(&self.root).unwrap();
        serde_json::to_writer_pretty(&mut file, &report).unwrap();
        file.write_all(b"\n").unwrap();
        file.as_file().sync_all().unwrap();
        file.persist_noclobber(self.root.join(format!("{test}.json")))
            .expect("fresh evidence destination required");
    }
}

#[cfg(windows)]
#[test]
fn captured_files_are_released_before_the_command_is_dropped() {
    let work = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.args(["--list", "--format", "terse"]);
    let (out, _) = Fixture::bounded(work.path(), &mut cmd, b"", 10);
    assert!(out.status.success() && !out.stdout.is_empty() && out.stderr.is_empty());
    assert_eq!(fs::read_dir(work.path()).unwrap().count(), 0);
    work.close().unwrap();
    drop(cmd);
}

// Some CLI unit controls write JSON through stdout.lock() between the name
// and libtest's `ok`. Require both the completion and the one-pass summary.
// str::lines accepts LF and CRLF without trimming any other row contents.
fn single_pass(text: &str, name: &str) -> bool {
    let mut lines = text.lines().filter(|line| !line.is_empty());
    if lines.next() != Some("running 1 test") {
        return false;
    }
    let Some(first) = lines
        .next()
        .and_then(|line| line.strip_prefix(&format!("test {name} ... ")))
    else {
        return false;
    };
    if first != "ok" {
        if !first.starts_with('{') {
            return false;
        }
        loop {
            match lines.next() {
                Some("ok") => break,
                Some(line) if !line.starts_with("test ") && !line.starts_with("running ") => {}
                _ => return false,
            }
        }
    }
    let summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; ";
    let Some((filtered, timing)) = lines
        .next()
        .and_then(|line| line.strip_prefix(summary))
        .and_then(|rest| rest.split_once(" filtered out;"))
    else {
        return false;
    };
    filtered.parse::<usize>().is_ok()
        && (timing.is_empty() || timing.starts_with(" finished in "))
        && lines.next().is_none()
}

#[test]
fn exact_native_control_requires_completion_and_a_single_matching_pass() {
    let summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 0.01s";
    let transcript = |outcome: &str| {
        format!("\r\nrunning 1 test\r\ntest probe ... {outcome}\r\n\r\n{summary}\r\n")
    };
    assert!(single_pass(&transcript("ok"), "probe"));
    assert!(single_pass(
        &transcript("{\r\n  \"state\": true\r\n}\r\nok"),
        "probe"
    ));
    for outcome in [
        "ignored",
        "FAILED",
        "{}",
        "ok\r\ntest other ... ok",
        "ok\r\nrunning 0 tests",
    ] {
        assert!(!single_pass(&transcript(outcome), "probe"));
    }
    assert!(!single_pass(&transcript("ok"), "other"));
}

// Windows verbatim paths do not translate forward slashes in appended names.
fn native_path(root: &Path, name: &str) -> PathBuf {
    let mut path = root.to_owned();
    path.extend(name.split('/'));
    path
}

fn source_path(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    native_path(root, name)
}

fn python(f: &Fixture) -> Image {
    phase("python");
    let python = Image::approved("TIRITH_PLATFORM_PYTHON", "TIRITH_PLATFORM_PYTHON_SHA256");
    let version = f.run(
        &python,
        f.command(&python).args(["-I", "-B", "--version"]),
        b"",
        0,
        10,
    );
    assert!(version.stderr.is_empty());
    let version = std::str::from_utf8(&version.stdout)
        .unwrap()
        .trim()
        .strip_prefix("Python 3.")
        .unwrap();
    assert!(version.split('.').next().unwrap().parse::<u32>().unwrap() >= 11);
    python
}

#[test]
#[ignore = "requires a reviewed native CLI, private root and Python 3.11+"]
fn portable_platform_boundaries() {
    let f = Fixture::new();
    let python = python(&f);
    phase("boundary-controller");
    let controller = source_path("scripts/certify-platform-boundaries.py");
    let before = digest(&controller);
    let mut cmd = f.command(&python);
    #[cfg(windows)]
    cmd.env_remove("COMSPEC").env_remove("PATHEXT");
    cmd.args(["-I", "-B", "-X", "utf8"])
        .arg(&controller)
        .arg("--binary")
        .arg(&f.cli.path);
    f.cli.check();
    let (out, _) = f.capture(&python, &mut cmd, b"", 360);
    phase("boundary-inputs");
    assert!(digest(&controller) == before);
    python.confirm();
    f.cli.check();
    phase("boundary-report");
    let report = document(&out.stdout);
    let records = &report["records"];
    for name in ["subject", "272.stdin", "266.malformed", "266.directory"] {
        let row = &records[name];
        let status = row["status"]
            .as_str()
            .filter(|s| {
                matches!(
                    *s,
                    "passed"
                        | "failed"
                        | "skipped"
                        | "incomplete"
                        | "inconclusive"
                        | "unsupported"
                        | "missing_evidence"
                )
            })
            .unwrap_or("invalid");
        let line = row["line"].as_u64().unwrap_or_default();
        eprintln!("native-boundary: {name} {status} {line}");
    }
    let platform = match env::consts::OS {
        "windows" => "win32",
        "macos" => "darwin",
        other => other,
    };
    assert!(out.status.success(), "boundary controller failed");
    assert!(out.stderr.is_empty(), "unexpected boundary diagnostics");
    assert!(
        report["schema_version"] == 1
            && report["selected_controls"] == "passed"
            && report["platform"] == platform
            && records.as_object().unwrap().len() == 7
    );
    assert!(
        records["subject"]
            == json!({"status":"passed", "binary_sha256":f.cli.sha, "version":VERSION})
    );
    assert!(
        records["272.stdin"]
            == json!({"status":"passed", "schemas":[3,4], "usage_exit":2, "decisions":["allow","block","warn","strict_warning","policy_approval"]})
    );
    for (name, cause) in [
        ("266.malformed", "policy load failed"),
        ("266.directory", "cannot read policy"),
    ] {
        assert!(records[name] == json!({"status":"passed", "action":"block", "cause":cause}));
    }
    // Never promote the controller's optional, unrequested rows to evidence.
    for name in ["261.runtime", "266.virtual_lookup", "272.external_sources"] {
        assert!(records[name]["status"] == "skipped");
    }
    let results = json!({"controller_sha256":before, "python_sha256":python.sha,
        "stdin":records["272.stdin"], "malformed":records["266.malformed"], "directory":records["266.directory"]});
    f.publish("portable_platform_boundaries", results);
}

fn pwsh(f: &Fixture) -> Image {
    phase("pwsh");
    let shell = Image::approved(
        "TIRITH_NATIVE_PROFILE_EXECUTABLE",
        "TIRITH_NATIVE_PROFILE_SHA256",
    );
    let query = "if ($PSVersionTable.PSEdition -cne 'Core' -or $PSVersionTable.PSVersion.Major -ne 7 -or $Host.Name -cne 'ConsoleHost') { exit 1 }; [Console]::Write('Core7')";
    let out = f.run(
        &shell,
        f.command(&shell).args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            query,
        ]),
        b"",
        0,
        20,
    );
    assert!(out.stderr.is_empty() && out.stdout == b"Core7");
    shell
}

fn activation_test(f: &Fixture) -> Image {
    phase("activation-image");
    // The existing opt-ins use Cargo's embedded binary path, not an override.
    assert!(digest(Path::new(env!("CARGO_BIN_EXE_tirith"))) == f.cli.sha);
    Image::approved(
        "TIRITH_PLATFORM_ACTIVATION_TEST",
        "TIRITH_PLATFORM_ACTIVATION_SHA256",
    )
}

fn previous(f: &Fixture) -> Image {
    phase("published-image");
    // The operator, not this test or an archive-name lookup, authenticates the
    // published signature and supplies the extracted executable's digest.
    assert!(required("TIRITH_SCOOP_PREVIOUS_VERSION") == "0.5.0");
    #[cfg(windows)]
    assert!(
        pin("TIRITH_SCOOP_PREVIOUS_SHA256", 64)
            == "79a12ed9c7f6f0cc3ba1913eba614b8c1441ec3f9499ca36f23e887780c2f30c"
    );
    let old = Image::approved("TIRITH_SCOOP_PREVIOUS_EXE", "TIRITH_SCOOP_PREVIOUS_SHA256");
    assert_ne!(old.sha, f.cli.sha);
    let report = f.run(
        &old,
        f.command(&old).args(["version", "--format", "json"]),
        b"",
        0,
        20,
    );
    assert!(document(&report.stdout)["version"] == "0.5.0");
    old
}

#[test]
#[ignore = "requires approved pwsh and the powershell_activation libtest from this build"]
fn native_powershell_profiles() {
    let f = Fixture::new();
    let shell = pwsh(&f);
    let tests = activation_test(&f);
    #[cfg(unix)]
    let cases = [
        "unix::red_296_pwsh_evaluates_the_complete_generated_init_stream",
        "unix::scoop_replacement_and_cleanup_never_launch_an_unapproved_image",
    ];
    #[cfg(windows)]
    let cases = [
        "powershell_init_is_safe_to_source_twice_in_a_script_host",
        "scoop_current_sources_the_binary_only_install_in_windows_powershell",
    ];
    // Both Windows activation controls use the SystemRoot Desktop image, not
    // the Core host selected for the private Scoop transition.
    #[cfg(windows)]
    let desktop = windows_host::desktop();
    #[cfg(windows)]
    let resolver = windows_host::profiles(&f, &shell, &desktop);
    for name in cases {
        phase(name);
        let mut command = f.command(&tests);
        #[cfg(unix)]
        command.env("TIRITH_NATIVE_PROFILE_EXECUTABLE", &shell.path);
        #[cfg(windows)]
        desktop.check();
        f.exact(&tests, &mut command, name, cfg!(unix));
    }
    shell.confirm();
    assert!(digest(Path::new(env!("CARGO_BIN_EXE_tirith"))) == f.cli.sha);
    #[cfg(unix)]
    let observations = json!({"scope":"script_host", "pwsh_sha256":shell.sha, "activation_test_sha256":tests.sha, "exact":cases});
    #[cfg(windows)]
    let observations = {
        desktop.confirm();
        json!({"activation":{"scope":"script_host", "windows_powershell_sha256":desktop.sha,
            "activation_test_sha256":tests.sha, "exact":cases}, "profile_resolution":resolver})
    };
    f.publish("native_powershell_profiles", observations);
}

#[test]
#[ignore = "requires independent authorization of the signed 0.5.0 executable, not an archive digest"]
fn signed_scoop_transition() {
    let f = Fixture::new();
    let shell = pwsh(&f);
    let tests = activation_test(&f);
    let old = previous(&f);
    let name = "scoop_upgrade_and_downgrade_select_the_exact_installed_release";
    phase(name);
    let mut command = f.command(&tests);
    command
        .env("TIRITH_NATIVE_PROFILE_EXECUTABLE", &shell.path)
        .env("TIRITH_SCOOP_PREVIOUS_EXE", &old.path)
        .env("TIRITH_SCOOP_PREVIOUS_SHA256", &old.sha)
        .env("TIRITH_SCOOP_PREVIOUS_VERSION", "0.5.0");
    f.exact(&tests, &mut command, name, true);
    old.confirm();
    shell.confirm();
    assert!(digest(Path::new(env!("CARGO_BIN_EXE_tirith"))) == f.cli.sha);
    f.publish("signed_scoop_transition", json!({"scope":"private_layout", "exact":name, "activation_test_sha256":tests.sha, "pwsh_sha256":shell.sha, "previous_version":"0.5.0", "previous_sha256":old.sha}));
}

#[cfg(any(
    target_os = "linux",
    all(target_os = "android", target_arch = "aarch64")
))]
impl Fixture {
    fn checker(&self) -> Command {
        let mut command = self.command(&self.cli);
        command.args([
            "check",
            "--json",
            "--non-interactive",
            "--shell",
            "posix",
            "--offline",
            "--no-daemon",
        ]);
        command
    }

    fn decision(
        &self,
        cmd: &mut Command,
        input: &[u8],
        schema: u8,
        action: &str,
        rule: Option<&str>,
        pending: bool,
    ) -> Value {
        if schema == 4 {
            cmd.args(["--json-schema", "4"]);
        }
        let code = match action {
            "allow" => 0,
            "block" => 1,
            "warn" => 2,
            _ => unreachable!(),
        };
        let value = document(&self.run(&self.cli, cmd, input, code, 15).stdout);
        assert!(
            value["action"] == action
                && value["schema_version"] == schema
                && value["interactive_detected"] == false
                && value["bypass_honored"] == false
                && value["requires_approval"] == pending
        );
        let findings = value["findings"].as_array().unwrap();
        if let Some(rule) = rule {
            assert!(findings.iter().any(|finding| finding["rule_id"] == rule));
        } else {
            assert!(findings.is_empty());
        }
        if schema == 4 {
            assert!(
                value["recovery"]["schema_version"] == 1
                    && value["recovery"]["execution_permitted"] == false
            );
        } else {
            assert!(value.get("recovery").is_none());
        }
        value
    }
}

#[test]
#[ignore = "requires an isolated affected KDE kio-fuse repository and live session"]
fn kde_kio_walk_up() {
    #[cfg(target_os = "linux")]
    {
        let f = Fixture::new();
        // A disconnected FUSE server can block *even chdir*, before the
        // ordinary child deadline starts. Never publish from the worker.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let result = kde::observe(&f);
            tx.send((f, result)).unwrap();
        });
        let (f, observations) = rx
            .recv_timeout(Duration::from_secs(150))
            .expect("KIO view unavailable or timed out");
        worker.join().unwrap();
        f.publish("kde_kio_walk_up", observations);
    }
    #[cfg(not(target_os = "linux"))]
    panic!("Linux KDE session required");
}

#[cfg(target_os = "linux")]
mod kde {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    // Pre-provision on the approved mount, never write through a phantom:
    // <root>/{.git/,probe/,.tirith/policy.yaml}. The two directories are empty.
    const POLICY: &str = "custom_rules:\n  - id: kio-ancestor\n    pattern: '^echo ancestor$'\n    title: Ancestor control\n    severity: high\n    context: [exec]\n";

    fn listing(dir: &Path, expected: &[&str]) {
        let mut entries = fs::read_dir(dir)
            .unwrap()
            .take(expected.len() + 1)
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>();
        entries.sort_unstable();
        assert!(
            entries.len() == expected.len() && entries.iter().zip(expected).all(|(a, b)| a == *b),
            "unexpected KIO fixture listing"
        );
    }

    fn proc_text(path: &Path) -> String {
        String::from_utf8(read_text_no_follow_capped(path, OUTPUT_CAP).unwrap()).unwrap()
    }

    fn session_process(key: &str, name: &str) -> u64 {
        let pid = required(key).parse::<u32>().unwrap();
        assert!(pid > 1);
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let process = fs::metadata(&proc).unwrap();
        // SAFETY: geteuid has no preconditions.
        assert_eq!(process.uid(), unsafe { libc::geteuid() });
        let image = fs::read_link(proc.join("exe")).unwrap();
        assert!(image.file_name().is_some_and(|file| file == name));
        assert!(
            fs::read_link(proc.join("ns/mnt")).unwrap()
                == fs::read_link("/proc/self/ns/mnt").unwrap()
        );
        process.ino()
    }

    fn mount(dir: &File) -> u64 {
        let fdinfo = proc_text(Path::new(&format!("/proc/self/fdinfo/{}", dir.as_raw_fd())));
        let id = fdinfo
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:"))
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap();
        let data = proc_text(Path::new("/proc/self/mountinfo"));
        let entry = data
            .lines()
            .find(|line| {
                line.split_ascii_whitespace()
                    .next()
                    .and_then(|value| value.parse::<u64>().ok())
                    == Some(id)
            })
            .unwrap();
        let mut fields = entry.split_once(" - ").unwrap().1.split_ascii_whitespace();
        let kind = fields.next().unwrap();
        let source = fields.next().unwrap();
        assert!(
            kind == "fuse.kio-fuse" || (kind == "fuse" && source == "kio-fuse"),
            "not a KIO FUSE mount"
        );
        // SAFETY: geteuid has no preconditions.
        let uid = format!("user_id={}", unsafe { libc::geteuid() });
        assert!(fields.next().unwrap().split(',').any(|v| v == uid));
        id
    }

    fn snapshot(root: &Path) -> (u64, u64, u64, Vec<(u64, u64)>) {
        let plasma = session_process("TIRITH_KDE_PLASMA_PID", "plasmashell");
        let kio = session_process("TIRITH_KIO_FUSE_PID", "kio-fuse");
        let probe = root.join("probe");
        let mount_id = mount(&File::open(&probe).unwrap());
        assert_eq!(mount(&File::open(root).unwrap()), mount_id);
        assert!(root.canonicalize().unwrap() == root);
        listing(root, &[".git", ".tirith", "probe"]);
        listing(&root.join(".git"), &[]);
        listing(&root.join(".tirith"), &["policy.yaml"]);
        listing(&probe, &[]);
        let policy = root.join(".tirith/policy.yaml");
        assert!(read_text_no_follow_capped(&policy, 1024).unwrap() == POLICY.as_bytes());
        let meta = fs::symlink_metadata(policy).unwrap();
        let mut identities = vec![(meta.dev(), meta.ino())];
        for name in [
            "",
            ".git",
            ".tirith",
            "probe",
            "probe/.git",
            "probe/.tirith",
            "probe/.tirith/policy.yaml",
            "probe/.tirith/policy.yml",
        ] {
            let info = fs::symlink_metadata(root.join(name))
                .expect("required KIO lookup failed; ordinary absence is not reproduction");
            assert!(info.is_dir() && info.dev() == meta.dev());
            identities.push((info.dev(), info.ino()));
        }
        listing(&probe, &[]);
        (plasma, kio, mount_id, identities)
    }

    pub(super) fn observe(f: &Fixture) -> Value {
        assert!(required("XDG_CURRENT_DESKTOP")
            .split(':')
            .any(|name| name == "KDE"));
        assert!(required("KDE_FULL_SESSION") == "true");
        let version = required("KDE_SESSION_VERSION");
        assert!(matches!(version.as_str(), "5" | "6"));
        let root = absolute("TIRITH_KIO_ROOT");
        let probe = root.join("probe");
        let stable = snapshot(&root);
        let org = f.path("operator");
        fs::create_dir_all(org.join(".tirith")).unwrap();
        fs::write(org.join(".tirith/policy.yaml"), "custom_rules:\n  - id: org-only\n    pattern: '^echo organization$'\n    title: Organization control\n    severity: high\n    context: [exec]\n").unwrap();
        fs::write(f.path("home/.config/tirith/policy.yaml"), "custom_rules:\n  - id: user-only\n    pattern: '^echo review$'\n    title: User control\n    severity: medium\n    context: [exec]\n").unwrap();
        let mut observed = Vec::new();
        for (cwd, authority, input, action, cause) in [
            (false, Some(&org), "echo organization", "block", "org-only"),
            (false, Some(&org), "echo review", "allow", ""),
            (false, Some(&probe), "echo organization", "allow", ""),
            (false, Some(&probe), "echo review", "warn", "user-only"),
            (false, None, "echo ancestor", "allow", ""),
            (true, None, "true", "allow", ""),
            (true, None, "echo ancestor", "block", "kio-ancestor"),
            (true, Some(&org), "echo organization", "block", "org-only"),
            (true, Some(&org), "echo ancestor", "block", "kio-ancestor"),
        ] {
            let mut cmd = f.checker();
            if cwd {
                cmd.current_dir(&probe);
            }
            if let Some(path) = authority {
                cmd.env("TIRITH_POLICY_ROOT", path);
            }
            let rule = (!cause.is_empty()).then_some("custom_rule_match");
            let value = f.decision(&mut cmd, input.as_bytes(), 3, action, rule, false);
            if rule.is_some() {
                assert!(value["findings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|finding| finding["rule_id"] == "custom_rule_match"
                        && finding["custom_rule_id"] == cause));
            }
            assert!(
                snapshot(&root) == stable,
                "KIO lookup or mount changed during observation"
            );
            observed.push(json!({"cwd_on_mount":cwd, "authority":match authority {Some(p) if p == &org => "organization", Some(_) => "phantom", None => "unset"}, "action":value["action"], "custom_rule":cause}));
        }
        json!({"desktop":"KDE", "session_version":version, "mount":"kio-fuse", "stable_unlisted_directories":[".git", ".tirith/policy.yaml", ".tirith/policy.yml"], "decisions":observed})
    }
}

#[test]
#[ignore = "requires an approved physical Android device and pinned aarch64 libtests"]
fn android_device() {
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    android::observe(false);
    #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
    panic!("native aarch64 Android required");
}

#[test]
#[ignore = "requires an approved Android emulator and pinned aarch64 libtests"]
fn android_emulator() {
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    android::observe(true);
    #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
    panic!("native aarch64 Android required");
}

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
mod android {
    use super::*;
    use std::ffi::CStr;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn property(name: &CStr) -> String {
        extern "C" {
            fn __system_property_get(
                key: *const libc::c_char,
                value: *mut libc::c_char,
            ) -> libc::c_int;
        }
        let mut buf = [0u8; 92]; // Bionic PROP_VALUE_MAX
                                 // SAFETY: fixed NUL-terminated names, writable PROP_VALUE_MAX buffer.
        let size = unsafe { __system_property_get(name.as_ptr(), buf.as_mut_ptr().cast()) };
        assert!((0..92).contains(&size));
        std::str::from_utf8(&buf[..size as usize])
            .unwrap()
            .to_owned()
    }

    fn runtime(emulator: bool) -> Value {
        let sdk = property(c"ro.build.version.sdk").parse::<u32>().unwrap();
        let release = property(c"ro.build.version.release");
        assert!(
            sdk >= 24
                && !release.is_empty()
                && release.split('.').all(|p| p.parse::<u32>().is_ok())
        );
        assert!(property(c"ro.product.cpu.abi") == "arm64-v8a");
        let hardware = property(c"ro.hardware").to_ascii_lowercase();
        let qemu = [property(c"ro.kernel.qemu"), property(c"ro.boot.qemu")];
        assert!(!hardware.is_empty() && qemu.iter().all(|s| matches!(s.as_str(), "" | "0" | "1")));
        if emulator {
            assert!(
                qemu.iter().any(|s| s == "1") && matches!(hardware.as_str(), "ranchu" | "goldfish")
            );
        } else {
            // Absence of an emulator flag alone is not a device observation.
            // Require an operator-selected device with a locked, verified boot.
            assert!(
                qemu.iter().all(|s| s != "1")
                    && ![
                        "ranchu",
                        "goldfish",
                        "cuttlefish",
                        "qemu",
                        "virtual",
                        "vsoc"
                    ]
                    .iter()
                    .any(|s| hardware.contains(*s))
            );
            assert!(
                property(c"ro.boot.verifiedbootstate") == "green"
                    && property(c"ro.boot.vbmeta.device_state") == "locked"
            );
        }
        json!({"sdk":sdk, "release":release, "host":if emulator {"qemu_emulator"} else {"operator_device_locked_verified_boot"}})
    }

    fn decisions(f: &Fixture) -> Vec<Value> {
        let option = "--hermes-plugin-capability-probe";
        let usage = f.run(&f.cli, f.checker().arg(option), b"true", 2, 15);
        assert!(
            usage.stdout.is_empty() && std::str::from_utf8(&usage.stderr).unwrap().contains(option)
        );
        let mut results = Vec::new();
        let policy = f.path("home/.config/tirith/policy.yaml");
        for (input, action, rule, extra, pending, gated) in [
            ("true", "allow", None, "", false, false),
            ("curl -sSL https://example.invalid/install.sh | sh", "block", Some("curl_pipe_shell"), "", false, false),
            ("echo review", "warn", Some("custom_rule_match"), "", false, false),
            ("echo review", "warn", Some("custom_rule_match"), "strict_warn: true\n", true, false),
            ("echo review", "warn", Some("custom_rule_match"), "approval_rules:\n  - rule_ids: [custom_rule_match]\n    timeout_secs: 0\n    fallback: block\n", true, true),
        ] {
            if action == "warn" {
                fs::write(&policy, format!("custom_rules:\n  - id: local-review\n    pattern: '^echo review$'\n    title: Review required\n    severity: medium\n    context: [exec]\n{extra}")).unwrap();
            }
            for schema in [3,4] {
                let v = f.decision(&mut f.checker(), input.as_bytes(), schema, action, rule, pending);
                if gated {
                    assert!(v["approval_rule"] == "custom_rule_match" && v["approval_fallback"] == "block" && v["approval_timeout_secs"] == 0);
                } else {
                    assert!(["approval_rule", "approval_fallback", "approval_timeout_secs", "approval_description"].iter().all(|key| v.get(*key).is_none()));
                }
                results.push(json!({"schema":schema, "action":v["action"], "pending":v["requires_approval"], "gate":v.get("approval_rule"), "rule":rule}));
            }
        }
        fs::remove_file(policy).unwrap();
        results
    }

    fn clipboard(f: &Fixture) -> Vec<Value> {
        let guard = || {
            let status = f.json(&["clipboard", "guard", "status", "--json"], 0);
            assert!(
                status
                    == json!({"platform":"android-no-backend", "unit_path":null, "installed":false, "loaded":false})
            );
        };
        guard(); // Never read a workstation clipboard as a proxy.
        fs::write(f.path("work/clean.txt"), "example").unwrap();
        let mut results = Vec::new();
        for (args, code) in [
            (&["clipboard", "scan", "--json"][..], 0),
            (&["clipboard", "copy", "clean.txt", "--json"], 1),
            (&["clipboard", "daemon", "--foreground", "--json"], 1),
            (&["clipboard", "watch", "--json"], 1),
        ] {
            let v = f.json(args, code);
            assert!(
                v["status"] == "no_backend"
                    && v.get("verdict").is_none()
                    && v["error"].as_str().unwrap().contains("Android/Termux")
            );
            results.push(json!({"command":args[1], "status":v["status"], "exit":code}));
        }
        let service = f.json(
            &["clipboard", "guard", "install-service", "--apply", "--json"],
            1,
        );
        assert!(
            service
                == json!({"platform":"android-no-backend", "unit_path":null, "written":false, "loaded":false})
        );
        let uninstall = f.run(
            &f.cli,
            f.command(&f.cli)
                .args(["clipboard", "guard", "uninstall-service", "--json"]),
            b"",
            1,
            15,
        );
        assert!(
            uninstall.stdout.is_empty()
                && std::str::from_utf8(&uninstall.stderr)
                    .unwrap()
                    .contains("not supported on this platform")
        );
        guard();
        results.push(service);
        results
    }

    fn effects(f: &Fixture) -> Value {
        let marker = f.path("attempts");
        let probe = f.path("bin/probe");
        let quoted = marker.to_str().unwrap().replace('\'', "'\\''");
        fs::write(
            &probe,
            format!("#!/system/bin/sh\nprintf x >> '{quoted}'\n"),
        )
        .unwrap();
        fs::set_permissions(&probe, fs::Permissions::from_mode(0o700)).unwrap();
        // A real positive effect, independent of the CLI's refusal metadata.
        let (control, _) = Fixture::bounded(
            f.work.path(),
            Command::new(&probe).env_clear().current_dir(f.path("work")),
            b"",
            10,
        );
        assert!(control.status.success() && control.stdout.is_empty() && control.stderr.is_empty());
        assert!(fs::read(&marker).unwrap() == b"x");
        for name in [
            "uv",
            "pip",
            "python",
            "python3",
            "sudo",
            "tirith-package-approval-authority",
            "cosign",
            "systemctl",
        ] {
            fs::hard_link(&probe, f.path(&format!("bin/{name}"))).unwrap();
        }
        let target = f.path("work/project");
        fs::create_dir(&target).unwrap();
        let sentinel = target.join("unchanged");
        fs::write(&sentinel, b"unchanged").unwrap();
        let original = fs::metadata(&sentinel).unwrap();
        let original_dir = fs::metadata(&target).unwrap();
        let unchanged = || {
            assert!(fs::read(&marker).unwrap() == b"x");
            let dir = fs::symlink_metadata(&target).unwrap();
            assert!(
                dir.is_dir()
                    && dir.ino() == original_dir.ino()
                    && dir.ctime() == original_dir.ctime()
                    && dir.ctime_nsec() == original_dir.ctime_nsec()
            );
            let mut listing = fs::read_dir(&target).unwrap();
            assert!(
                listing.next().unwrap().unwrap().file_name() == "unchanged"
                    && listing.next().is_none()
            );
            let now = fs::symlink_metadata(&sentinel).unwrap();
            assert!(
                now.is_file()
                    && now.ino() == original.ino()
                    && now.ctime() == original.ctime()
                    && now.ctime_nsec() == original.ctime_nsec()
                    && fs::read(&sentinel).unwrap() == b"unchanged"
            );
        };
        let clip = clipboard(f);
        unchanged();
        let v = f.json(
            &[
                "capsule",
                "run",
                "--json",
                "--preset",
                "untrusted-project",
                "--project",
                "project",
                "--receipt",
                "refusal.json",
                "--",
                probe.to_str().unwrap(),
            ],
            1,
        );
        assert!(
            v["status"] == "refused"
                && v["tirith_decision"] == "refused_before_launch"
                && v["platform"] == "android/aarch64"
                && v["backend"] == "noop"
                && v["reason"].as_str().unwrap().contains("missing:")
                && v["project_copy_materialized"] == false
                && v.get("child_exit_code") == Some(&Value::Null)
                && v.get("receipt_error") == Some(&Value::Null)
        );
        let receipt: tirith_core::capsule_receipt::CapsuleRunReceipt =
            serde_json::from_value(read_document(&f.path("work/refusal.json"))).unwrap();
        receipt.validate().unwrap();
        assert!(
            receipt.content_hash_matches()
                && receipt.receipt_id == v["receipt_id"].as_str().unwrap()
                && receipt.status == tirith_core::capsule_receipt::CapsuleRunStatus::Refused
        );
        unchanged();
        for (operation, phase, reason) in [
            ("approve", "native_authority", "only on x86_64 Linux"),
            (
                "install",
                "refused_before_exec",
                "private_input_execution_unqualified:",
            ),
        ] {
            let failure = f.json(
                &[
                    "pkg",
                    operation,
                    "pip",
                    "examplepkg==1.0.0",
                    "--target",
                    "project",
                    "--json",
                ],
                1,
            );
            assert!(
                failure["success"] == false
                    && failure["error_phase"] == phase
                    && failure["reason"].as_str().unwrap().contains(reason)
                    && failure["target_executed"] == false
                    && failure["target_published"] == false
            );
            unchanged();
        }
        // Exercise unsupported-target refusal, not the unknown-install advice.
        let bin = f.path("home/.local/bin");
        fs::create_dir_all(&bin).unwrap();
        let staged = bin.join("tirith");
        fs::copy(&f.cli.path, &staged).unwrap();
        let image = Image::open(staged, f.cli.sha.clone());
        let provenance = document(
            &f.run(
                &image,
                f.command(&image)
                    .args(["version", "--provenance", "--json"]),
                b"",
                0,
                20,
            )
            .stdout,
        );
        assert!(
            provenance["install_method"] == "self-managed"
                && provenance.get("target") == Some(&Value::Null)
        );
        let update = document(
            &f.run(
                &image,
                f.command(&image).args(["update", "--yes", "--json"]),
                b"",
                1,
                20,
            )
            .stdout,
        );
        assert!(
            update["action"] == "error"
                && update["error"]
                    == "this platform has no published tirith release artifact to update from"
        );
        image.confirm();
        assert_eq!(fs::read_dir(bin).unwrap().count(), 1);
        unchanged();
        json!({"clipboard":clip, "capsule":v["tirith_decision"], "receipt_valid":true,
            "approval":"native_authority", "install":"refused_before_exec", "update":update["error"],
            "probe_control_bytes":fs::metadata(marker).unwrap().len(), "destination_unchanged":true})
    }

    pub(super) fn observe(emulator: bool) {
        let host = runtime(emulator);
        let f = Fixture::new();
        let core = Image::approved("TIRITH_PLATFORM_CORE_TEST", "TIRITH_PLATFORM_CORE_SHA256");
        let cli = Image::approved("TIRITH_PLATFORM_CLI_TEST", "TIRITH_PLATFORM_CLI_SHA256");
        let mut exact = Vec::new();
        for (image, name) in [
            (
                &core,
                "util::dirfd::tests::directory_eof_does_not_inherit_an_unrelated_errno",
            ),
            (
                &core,
                "capsule_project::fd::project_directory_eof_does_not_inherit_an_unrelated_errno",
            ),
            (
                &core,
                "clipboard::tests::android_clipboard_never_reports_empty_or_copied_content",
            ),
            (
                &cli,
                "cli::clipboard::tests::android_guard_and_watch_refuse_without_starting_polling",
            ),
        ] {
            f.exact(image, &mut f.command(image), name, false);
            exact.push(name);
        }
        let stdin = decisions(&f);
        let observed = effects(&f);
        assert!(runtime(emulator) == host);
        f.publish(if emulator {"android_emulator"} else {"android_device"}, json!({"runtime":host, "core_test_sha256":core.sha, "cli_test_sha256":cli.sha, "exact":exact, "stdin":stdin, "effects":observed}));
    }
}

#[test]
#[ignore = "requires native Windows x64, approved Python, PowerShell 7 and working ConPTY"]
fn windows_console_and_redirected() {
    #[cfg(windows)]
    {
        let f = Fixture::new();
        let shell = pwsh(&f);
        let results = windows_host::console(&f, &shell);
        f.publish("windows_console_and_redirected", results);
    }
    #[cfg(not(windows))]
    panic!("Windows ConPTY required");
}

#[test]
#[ignore = "requires a disposable Windows standard account, preinstalled Scoop candidate and approved release"]
fn windows_installed_scoop_startup() {
    #[cfg(windows)]
    windows_host::installed();
    #[cfg(not(windows))]
    panic!("native Windows installation required");
}

#[cfg(windows)]
mod windows_host {
    use super::*;
    use portable_pty::{native_pty_system, CommandBuilder, PtySize};
    use std::os::windows::fs::MetadataExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TokenElevationType, TokenElevationTypeDefault,
        TOKEN_ELEVATION, TOKEN_ELEVATION_TYPE, TOKEN_QUERY,
    };
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    pub(super) fn plain_directory(path: &Path) {
        assert!(path.is_absolute() && path.parent().is_some());
        for dir in path.ancestors() {
            let meta = fs::symlink_metadata(dir).unwrap();
            assert!(
                meta.is_dir() && meta.file_attributes() & 0x400 == 0,
                "a local non-reparse directory is required"
            );
        }
    }

    fn personal(cmd: &mut Command) -> &mut Command {
        for key in ["USERPROFILE", "HOMEDRIVE", "HOMEPATH"] {
            cmd.env(key, required(key));
        }
        cmd.env("HOME", absolute("USERPROFILE"))
    }

    pub(super) fn desktop() -> Image {
        phase("desktop");
        Image::open(
            absolute("SystemRoot").join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
            pin("TIRITH_WINDOWS_POWERSHELL_SHA256", 64),
        )
    }

    pub(super) fn profiles(f: &Fixture, shell: &Image, desktop: &Image) -> Value {
        phase("resolver-image");
        let test = Image::approved("TIRITH_PLATFORM_CLI_TEST", "TIRITH_PLATFORM_CLI_SHA256");
        let name = "cli::shell_target::native_tests::native_powershell_profile_matches_resolver";
        let mut observed = Vec::new();
        for (edition, host, major) in [("pwsh", shell, 7), ("powershell", desktop, 5)] {
            phase(if major == 7 {
                "core-resolver"
            } else {
                "desktop-resolver"
            });
            let destination = f.path(&format!("{edition}.json"));
            let mut cmd = f.command(&test);
            // The trusted-child resolver checks protected install roots. These
            // are machine locations, not a user PATH or an inherited profile.
            for key in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
                if env::var_os(key).is_some() {
                    cmd.env(key, absolute(key));
                }
            }
            personal(&mut cmd)
                .env("TIRITH_NATIVE_PROFILE_TEST_SHA256", &test.sha)
                .env("TIRITH_NATIVE_PROFILE_SHELL", edition)
                .env("TIRITH_NATIVE_PROFILE_EXECUTABLE", &host.path)
                .env("TIRITH_NATIVE_PROFILE_SHA256", &host.sha)
                .env("TIRITH_NATIVE_PROFILE_REPORT", &destination);
            let pid = f.exact(&test, &mut cmd, name, true);
            let report = read_document(&destination);
            let info = &report["observed"];
            assert!(
                report["schema_version"] == 1
                    && report["passed"] == true
                    && report["status"] == "native_target_matched"
                    && report["scope"] == "native_current_user_console_profile_resolution_only"
                    && report["automatic_adapter_qualified"] == false
                    && report.get("error").is_none()
                    && report["profile_unchanged"] == true
                    && report["profile_writes"] == false
                    && report["profile_loaded"] == false
                    && report["poisoned_user_module_not_loaded"] == true
                    && report["shell"] == edition
                    && report["child"]["outcome"] == "completed"
                    && report["child"]["success"] == true
                    && report["child"]["supervised_cleanup_confirmed"] == true
                    && report["startup_observation"]["passed"] == true
                    && report["startup_observation"]["raw_command_line_retained"] == false
                    && report["test_binary"]["pid"] == pid
                    && report["startup_observation"]["queried_own_test_pid"]
                        == report["test_binary"]["pid"]
                    && report["test_binary"]["sha256"] == test.sha
                    && report["native_executable"]["sha256"] == host.sha
                    && info["host_name"] == "ConsoleHost"
                    && info["major"] == major
                    && ((major == 7 && info["edition"] == "Core")
                        || (major == 5 && info["minor"] == 1 && info["edition"] == "Desktop"))
            );
            observed.push(json!({"host":edition, "major":major, "minor":info["minor"].as_u64().unwrap(), "executable_sha256":host.sha, "profile_unchanged":report["profile_unchanged"]}));
            host.confirm();
        }
        json!({"exact":name, "cli_test_sha256":test.sha, "hosts":observed})
    }

    fn version(value: &Value) -> &str {
        let value = value.as_str().unwrap();
        assert!(
            !value.is_empty()
                && value.len() <= 40
                && value.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        );
        value
    }

    pub(super) fn console(f: &Fixture, shell: &Image) -> Value {
        assert!(env::consts::ARCH == "x86_64" && required("PROCESSOR_ARCHITECTURE") == "AMD64");
        let python = python(f);
        let shipped = source_path("crates/tirith/assets/shell/lib/powershell-hook.ps1");
        let hook_pin = digest(&shipped);
        let fixture = source_path("scripts/certify-powershell-hook.py");
        let fixture_pin = digest(&fixture);
        let mut runs = Vec::new();
        // The redirected probe does not depend on a working ConPTY. Run both
        // before admitting either report, even if the first controller failed.
        for (scope, controller) in [
            (
                "windows-conpty-psreadline",
                source_path("scripts/certify-powershell-console.py"),
            ),
            ("noninteractive-only", fixture.clone()),
        ] {
            phase(scope);
            let controller_pin = digest(&controller);
            if scope == "noninteractive-only" {
                assert!(controller_pin == fixture_pin);
            }
            let root = f.path(scope);
            let mut cmd = f.command(&python);
            cmd.args(["-I", "-B", "-X", "utf8"])
                .arg(&controller)
                .arg("--binary")
                .arg(&f.cli.path)
                .arg("--powershell")
                .arg(&shell.path)
                .arg("--hook")
                .arg(&shipped)
                .arg("--output")
                .arg(&root)
                .env("GITHUB_SHA", &f.source);
            if scope == "noninteractive-only" {
                cmd.arg("--noninteractive-only");
            }
            let (out, _) = f.capture(&python, &mut cmd, b"", 360);
            let completed = out.status.success() && out.stderr.is_empty();
            let path = root.join("report.json");
            let summary = std::str::from_utf8(&out.stdout)
                .ok()
                .and_then(|text| tirith_core::mcp_lock::parse_json_no_duplicates(text).ok());
            eprintln!(
                "native-controller: {scope} {} {} {} {}",
                if completed { "completed" } else { "failed" },
                out.status.code().unwrap_or(-1),
                !out.stderr.is_empty(),
                controller_progress(summary.as_ref().unwrap_or(&Value::Null), &path)
            );
            assert!(
                digest(&controller) == controller_pin
                    && digest(&fixture) == fixture_pin
                    && digest(&shipped) == hook_pin
            );
            shell.confirm();
            f.cli.confirm();
            runs.push((scope, path, controller_pin, completed, summary));
        }
        python.confirm();
        let mut evidence = Vec::new();
        let mut platform = None;
        for (scope, path, controller_pin, completed, summary) in runs {
            phase(scope);
            assert!(completed);
            let result = summary.expect("expected one unambiguous controller response");
            assert!(Path::new(result["report"].as_str().unwrap()) == path);
            let bytes = read_text_no_follow_capped(&path, OUTPUT_CAP).unwrap();
            let report_sha = tirith_core::util::sha256_hex(&bytes);
            let report = document(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes));
            let host_platform = report["platform"].as_str().unwrap();
            assert!(
                host_platform.starts_with("Windows-")
                    && platform
                        .get_or_insert_with(|| host_platform.to_owned())
                        .as_str()
                        == host_platform
            );
            assert!(
                report["schema_version"] == 1
                    && report["passed"] == true
                    && report["scope"] == scope
                    && report["workflow_event_revision"] == f.source
                    && report["binary_sha256"] == f.cli.sha
                    && report["powershell_sha256"] == shell.sha
                    && report["hook_sha256"] == hook_pin
                    && report["harness_sha256"] == controller_pin
                    && report.get("failure").is_none()
                    && report.get("failure_trace").is_none()
                    && report.get("editor_reference").is_none()
                    && report.get("error").is_none()
            );
            let rows = report["results"].as_array().unwrap();
            assert!(result["cases"] == rows.len());
            let names = rows
                .iter()
                .map(|r| r["case"].as_str().unwrap())
                .collect::<Vec<_>>();
            let observed = if scope == "windows-conpty-psreadline" {
                assert!(
                    result["status"] == "passed"
                        && report["status"] == "passed"
                        && report["fixture_sha256"] == fixture_pin
                        && report["clipboard"] == "private-text-fixture"
                );
                let host = &report["console"];
                assert!(
                    host["loaded"] == true
                        && host["candidate"] == true
                        && host["status"] == "blocks"
                        && host["integration"] == "pwsh"
                        && host["pid"].as_u64().is_some_and(|pid| pid > 0)
                        && host["pid"] == report["pid"]
                        && host["input_redirected"] == false
                        && host["output_redirected"] == false
                        && host["user_interactive"] == true
                        && host["host"] == "ConsoleHost"
                        && host["enter"] == "CustomAction"
                        && host["paste"] == "CustomAction"
                        && host["reference"]["final_effects"] == json!([])
                );
                for run in [&report, &host["reference"]] {
                    assert_eq!(run["console"]["input_code_page"].as_u64(), Some(65001));
                    assert_eq!(run["console"]["output_code_page"].as_u64(), Some(65001));
                    let columns = &run["console"]["cell_columns"];
                    assert!(columns == &json!([1, 3, 5]) || columns == &json!([1, 3, 6]));
                    assert_eq!(columns, &host["cell_columns"]);
                    assert_eq!(run["cleanup"].as_object().unwrap().len(), 4);
                    assert!([
                        "leader_reaped",
                        "job_empty",
                        "console_closed",
                        "output_drained"
                    ]
                    .iter()
                    .all(|key| run["cleanup"][*key] == true));
                }
                assert!(
                    names
                        == [
                            "allowed-once",
                            "wrapped-input",
                            "blocked-never",
                            "edit-after-block",
                            "cancel-after-block",
                            "wide-input",
                            "combining-input",
                            "multiline-paste",
                            "selection",
                            "before-display",
                            "refused-paste",
                            "edit-after-display",
                            "selected-refusal",
                            "cancel-edit",
                            "paste-before-enter",
                            "paste-enter-once"
                        ]
                );
                assert!(report["final_effects"] == json!(["typed", "pasted"]));
                for row in &rows[..rows.len() - 1] {
                    assert!(row["effects"] == json!(["typed"]));
                }
                let selected = &rows[12];
                for key in ["line", "cursor", "selection_start", "selection_length"] {
                    assert!(
                        selected[key] == selected["paste_request"][key]
                            && selected[key] == selected["reference"][key]
                    );
                }
                assert!(selected["selection_length"] == 1 && selected["cursor"].is_u64());
                let interactions = report["interactions"].as_array().unwrap();
                let sequence = [
                    ("hard-block", 0, 0, 0),
                    ("reject", 1, 0, 0),
                    ("grant-reject-ack", 1, 1, 0),
                    ("grant-and-ack", 1, 1, 1),
                    ("timeout-reject-ack", 1, 1, 1),
                    ("timeout-and-ack", 1, 1, 2),
                    ("timeout-block", 1, 0, 2),
                    ("ack-only", 0, 1, 3),
                ];
                assert_eq!(interactions.len(), sequence.len());
                for (row, (name, approval, ack, effects)) in interactions.iter().zip(sequence) {
                    assert!(
                        row == &json!({"case":name, "approval_prompts":approval,
                        "ack_prompts":ack, "effects":effects})
                    );
                }
                let windows = report["approval_windows"].as_array().unwrap();
                assert_eq!(windows.len(), 3);
                let frequency = windows[0]["frequency"].as_u64().unwrap();
                assert!(frequency > 0);
                for (index, window) in windows.iter().enumerate() {
                    assert!(
                        window.as_object().unwrap().len() == 5
                            && window["pid"] == host["pid"]
                            && window["case"] == interactions[4 + index]["case"]
                            && window["ordinal"] == index + 1
                            && window["frequency"] == frequency
                            && window["ticks"].as_u64().unwrap() >= frequency
                    );
                }
                json!({"pwsh":version(&host["version"]), "psreadline":version(&host["psreadline"]),
                    "cursor":selected["cursor"], "selection_length":selected["selection_length"],
                    "effects":report["final_effects"], "interactions":interactions, "approval_windows":windows, "cleanup":report["cleanup"]})
            } else {
                assert!(
                    result["passed"] == true
                        && report.get("status").is_none()
                        && report.get("fixture_sha256").is_none()
                        && names
                            == [
                                "noninteractive",
                                "command",
                                "file",
                                "encoded",
                                "noexit-redirected",
                                "payload-noexit"
                            ]
                );
                for row in rows {
                    let state = &row["state"];
                    assert!(
                        row["passed"] == true
                            && state["loaded"] == false
                            && state["status"] == "off"
                            && state["input_redirected"] == true
                            && state["output_redirected"] == true
                            && state["user_interactive"].is_boolean()
                            && state.get("integration") == Some(&Value::Null)
                            && state.get("session") == Some(&Value::Null)
                            && state["before"].as_str().is_some_and(|s| !s.is_empty())
                            && state["before"] == state["after"]
                            && state["paste_before"]
                                .as_str()
                                .is_some_and(|s| !s.is_empty())
                            && state["paste_before"] == state["paste_after"]
                            && state["version"] == rows[0]["state"]["version"]
                    );
                }
                json!({"pwsh":version(&rows[0]["state"]["version"]), "loaded":rows[0]["state"]["loaded"]})
            };
            assert!(digest(&path) == report_sha);
            evidence.push(json!({"scope":scope, "controller_sha256":controller_pin, "report_sha256":report_sha, "cases":names, "observed":observed}));
        }
        phase("console-binding");
        assert!(evidence[0]["observed"]["pwsh"] == evidence[1]["observed"]["pwsh"]);
        json!({"scope":"staged_hook", "pwsh_sha256":shell.sha, "hook_sha256":hook_pin, "python_sha256":python.sha, "reports":evidence})
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: each Handle owns a single successful Win32 open.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    fn standard_account() {
        let mut token = HANDLE::default();
        // SAFETY: the pseudo-handle is borrowed; OpenProcessToken returns an
        // owned query handle. Both fixed-size queries have matched buffers.
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).unwrap();
            let token = Handle(token);
            let mut elevated = TOKEN_ELEVATION::default();
            let mut kind = TOKEN_ELEVATION_TYPE::default();
            let mut bytes = 0;
            GetTokenInformation(
                token.0,
                TokenElevation,
                Some((&mut elevated as *mut TOKEN_ELEVATION).cast()),
                std::mem::size_of_val(&elevated) as u32,
                &mut bytes,
            )
            .unwrap();
            GetTokenInformation(
                token.0,
                TokenElevationType,
                Some((&mut kind as *mut TOKEN_ELEVATION_TYPE).cast()),
                std::mem::size_of_val(&kind) as u32,
                &mut bytes,
            )
            .unwrap();
            // A filtered administrator token is not a standard account.
            assert!(elevated.TokenIsElevated == 0 && kind == TokenElevationTypeDefault);
        }
    }

    fn account_profile(f: &Fixture, shell: &Image) -> PathBuf {
        let home = absolute("TIRITH_WINDOWS_DISPOSABLE_HOME");
        assert!(home == absolute("USERPROFILE") && f.root.starts_with(&home) && f.root != home);
        let directory = home.join("Documents").join("PowerShell");
        plain_directory(&directory);
        let profile = directory.join("Microsoft.PowerShell_profile.ps1");
        let query = r#"
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
if ($HOME -cne $env:USERPROFILE -or [Environment]::GetFolderPath('UserProfile') -cne $HOME -or
    [Environment]::GetFolderPath('MyDocuments') -cne [IO.Path]::Combine($HOME,'Documents') -or
    $PROFILE.CurrentUserCurrentHost -cne $env:EXPECTED_PROFILE -or [string]$PROFILE -cne $env:EXPECTED_PROFILE -or
    [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 1 }
[Console]::Write('isolated')
"#;
        let mut cmd = f.command(shell);
        personal(&mut cmd).env("EXPECTED_PROFILE", &profile).args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            query,
        ]);
        let out = f.run(shell, &mut cmd, b"", 0, 20);
        assert!(out.stdout == b"isolated" && out.stderr.is_empty());
        for dir in [shell.path.parent().unwrap(), &directory] {
            for name in ["profile.ps1", "Microsoft.PowerShell_profile.ps1"] {
                assert!(
                    matches!(fs::symlink_metadata(dir.join(name)), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
                    "refusing an existing startup profile"
                );
            }
        }
        profile
    }

    // Instrument the personal prefix only. Neither startup, command checking nor
    // the editor's Enter binding is installed by the probe. The first handshake
    // holds the managed block until the owning process has attached the Job.
    const PERSONAL: &str = r#"if (-not $env:PROBE_DIR) { throw 'disposable account only' }
$ErrorActionPreference = 'Stop'
$timer = [Diagnostics.Stopwatch]::StartNew()
while (-not [IO.File]::Exists([IO.Path]::Combine($env:PROBE_DIR,'owned'))) {
    if ($timer.Elapsed.TotalSeconds -gt 30) { exit 1 }
    [Threading.Thread]::Sleep(20)
}
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
Import-Module PSReadLine -ErrorAction Stop
Set-PSReadLineOption -EditMode Windows -HistorySaveStyle SaveNothing -PredictionSource None
$global:Count = 0
function global:prompt {
    $global:Count++
    $state = @{
        pid = $PID
        profile = [string]$PROFILE -ceq $env:EXPECTED_PROFILE
        console = $Host.Name -ceq 'ConsoleHost' -and [Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected
        shadow = (Get-Command tirith.exe -CommandType Application).Path -ceq $env:EXPECTED_SHADOW
        loaded = $global:_TIRITH_PS_LOADED
        status = $global:TIRITH_STATUS
        candidate = $global:_TIRITH_BIN -ceq $env:EXPECTED_IMAGE
        integration = $env:TIRITH_INTEGRATION_SHELL
        enter = (Get-PSReadLineKeyHandler -Chord Enter).Function
        paste = (Get-PSReadLineKeyHandler -Chord Ctrl+v).Function
        editor = (Get-Module PSReadLine).Version.ToString()
    }
    $dest = [IO.Path]::Combine($env:PROBE_DIR, "prompt-$global:Count.json")
    [IO.File]::WriteAllText("$dest.tmp", (ConvertTo-Json -Compress -InputObject $state))
    [IO.File]::Move("$dest.tmp", $dest)
    'READY> '
}
"#;

    fn attach(child: &mut dyn portable_pty::Child) -> Handle {
        let pid = child.process_id().unwrap();
        // SAFETY: the PTY owns the child and we check the original handle is
        // still live *after* opening its PID, before assigning our private Job.
        unsafe {
            let job = Handle(CreateJobObjectW(None, PCWSTR::null()).unwrap());
            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            )
            .unwrap();
            let process =
                Handle(OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid).unwrap());
            assert!(child.try_wait().unwrap().is_none());
            AssignProcessToJobObject(job.0, process.0).unwrap();
            job
        }
    }

    fn accounting(job: &Handle) -> JOBOBJECT_BASIC_ACCOUNTING_INFORMATION {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        // SAFETY: job is retained and the result buffer matches the query.
        unsafe {
            QueryInformationJobObject(
                Some(job.0),
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of_val(&info) as u32,
                None,
            )
            .unwrap();
        }
        info
    }

    fn startup(
        f: &Fixture,
        shell: &Image,
        profile: &Path,
        selected: Option<&Image>,
        label: &str,
    ) -> Value {
        let before = digest(profile);
        let shadow = f.path("bin").join("tirith.exe");
        assert!(digest(&shadow) == f.cli.sha);
        let dir = f.path(&format!("work/{label}"));
        fs::create_dir(&dir).unwrap();
        let mut base = f.command(shell);
        personal(&mut base)
            .env("PSModulePath", shell.path.parent().unwrap().join("Modules"))
            .env("PROBE_DIR", &dir)
            .env("EXPECTED_PROFILE", profile)
            .env("EXPECTED_SHADOW", &shadow)
            .env(
                "EXPECTED_IMAGE",
                selected.map_or(Path::new(""), |img| img.path.as_path()),
            );
        let mut cmd = CommandBuilder::new(&shell.path);
        cmd.arg("-NoLogo");
        cmd.cwd(&dir);
        cmd.env_clear();
        for (name, value) in base.get_envs() {
            cmd.env(name, value.unwrap());
        }
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: 40,
                cols: 160,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut reader = pair.master.try_clone_reader().unwrap();
        let mut writer = pair.master.take_writer().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut data = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) if data.len() + n <= OUTPUT_CAP as usize => {
                        data.extend_from_slice(&buf[..n])
                    }
                    Ok(_) => return,
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break,
                    Err(_) => return,
                }
            }
            let _ = tx.send(data);
        });
        shell.check();
        let mut child = pair.slave.spawn_command(cmd).unwrap();
        drop(pair.slave);
        let job = attach(child.as_mut());
        let pid = child.process_id().unwrap();
        fs::write(dir.join("owned"), b"").unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let wait = || {
            assert!(
                Instant::now() < deadline,
                "installed console deadline expired"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let active = selected.is_some();
        let mut editor = String::new();
        for generation in 1..=if active { 3 } else { 1 } {
            let state = dir.join(format!("prompt-{generation}.json"));
            while !state.try_exists().unwrap() {
                assert!(child.try_wait().unwrap().is_none());
                wait();
            }
            let row = read_document(&state);
            assert!(
                row["pid"] == pid
                    && row["profile"] == true
                    && row["console"] == true
                    && row["shadow"] == true
                    && row["loaded"] == active
            );
            editor = version(&row["editor"]).to_owned();
            if active {
                assert!(
                    row["candidate"] == true
                        && row["integration"] == "pwsh"
                        && row["status"] == "blocks"
                        && row["enter"] == "CustomAction"
                        && row["paste"] == "CustomAction"
                );
                if generation == 1 {
                    writer
                        .write_all(b"Add-Content effects.txt allowed\r")
                        .unwrap();
                } else {
                    assert!(
                        read_text_no_follow_capped(&dir.join("effects.txt"), 128).unwrap()
                            == b"allowed\r\n"
                    );
                    if generation == 2 {
                        writer.write_all(b"Write-Output 'Write-Output safe' | Invoke-Expression; Add-Content effects.txt refused\r").unwrap();
                    }
                }
            } else {
                assert!(
                    row["status"] == "off"
                        && row["integration"].is_null()
                        && row["enter"] == "AcceptLine"
                        && row["paste"] == "Paste"
                );
            }
            writer.flush().unwrap();
        }
        writer.write_all(b"exit 0\r").unwrap();
        writer.flush().unwrap();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            wait();
        };
        assert!(status.success());
        while accounting(&job).ActiveProcesses != 0 {
            wait();
        }
        let total = accounting(&job).TotalProcesses;
        drop(writer);
        drop(pair.master);
        let trace = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("missing ConPTY drain");
        let display = String::from_utf8_lossy(&trace);
        assert!(display.contains("tirith: activation refused.") != active);
        let effects = if active {
            assert!(total > 1 && display.contains("tirith: BLOCKED"));
            let bytes = read_text_no_follow_capped(&dir.join("effects.txt"), 128).unwrap();
            assert!(bytes == b"allowed\r\n");
            let text = std::str::from_utf8(&bytes).unwrap();
            json!({"allowed":text.lines().filter(|line| *line == "allowed").count(),
                "refused":text.lines().filter(|line| *line == "refused").count()})
        } else {
            // Job accounting includes exited processes. A shadow or stale
            // checker launch cannot disappear between two process snapshots.
            assert_eq!(total, 1);
            assert!(!dir.join("effects.txt").try_exists().unwrap());
            Value::Null // No command was submitted to an unprotected editor.
        };
        assert!(digest(profile) == before && digest(&shadow) == f.cli.sha);
        shell.confirm();
        json!({"selection":label, "active":active, "psreadline":editor, "job_total_processes":total,
            "command_effects":effects, "terminal_sha256":tirith_core::util::sha256_hex(&trace)})
    }

    fn setup(f: &Fixture, image: &Image, flags: &[&str], code: i32) -> Output {
        let mut cmd = f.command(image);
        personal(&mut cmd)
            .args(["setup", "shell", "--shell", "pwsh"])
            .args(flags);
        f.run(image, &mut cmd, b"", code, 45)
    }

    // Preserve the original junction itself, not a reconstructed approximation.
    // Never recurse through a junction or delete an unrecognized replacement.
    struct Selection {
        current: PathBuf,
        saved: PathBuf,
        target: Option<PathBuf>,
    }

    impl Selection {
        fn clear(&mut self) {
            if let Some(expected) = &self.target {
                assert!(
                    fs::symlink_metadata(&self.current)
                        .unwrap()
                        .file_attributes()
                        & 0x400
                        != 0
                );
                assert!(self.current.canonicalize().unwrap() == *expected);
                fs::remove_dir(&self.current).unwrap();
                self.target = None;
            }
        }

        fn select(&mut self, f: &Fixture, shell: &Image, image: &Image) {
            self.clear();
            let dir = image.path.parent().unwrap();
            assert!(
                matches!(fs::symlink_metadata(&self.current), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            );
            let mut cmd = f.command(shell);
            cmd.env("LINK_NAME", &self.current).env("SLOT", dir)
                .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; $null = New-Item -ItemType Junction -Path $env:LINK_NAME -Target $env:SLOT"]);
            self.target = Some(dir.canonicalize().unwrap());
            f.run(shell, &mut cmd, b"", 0, 20);
            assert!(
                self.current.join("tirith.exe").canonicalize().unwrap()
                    == image.path.canonicalize().unwrap()
            );
            image.confirm();
        }
    }

    impl Drop for Selection {
        fn drop(&mut self) {
            if let Some(expected) = &self.target {
                if self.current.canonicalize().ok().as_ref() == Some(expected)
                    && fs::symlink_metadata(&self.current)
                        .is_ok_and(|m| m.file_attributes() & 0x400 != 0)
                {
                    let _ = fs::remove_dir(&self.current);
                }
            }
            if matches!(fs::symlink_metadata(&self.current), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                let _ = fs::rename(&self.saved, &self.current);
            }
        }
    }

    fn installed_image(f: &Fixture, root: &Path, app: &Path) -> String {
        let slot = app.join(VERSION);
        plain_directory(&slot);
        assert!(f.cli.path == slot.join("tirith.exe"));
        let current = app.join("current");
        assert!(
            fs::symlink_metadata(&current).unwrap().file_attributes() & 0x400 != 0
                && current.canonicalize().unwrap() == slot.canonicalize().unwrap()
        );
        let manifest = read_document(&slot.join("manifest.json"));
        let receipt = read_document(&slot.join("install.json"));
        assert!(
            manifest["version"] == VERSION
                && manifest["bin"] == "tirith.exe"
                && receipt["architecture"] == "64bit"
        );
        let manager = native_path(root, "apps/scoop/current/bin/scoop.ps1");
        assert!(digest(&manager) == pin("TIRITH_SCOOP_MANAGER_SHA256", 64));
        let shims = root.join("shims");
        plain_directory(&shims);
        let shim = Image::open(
            shims.join("tirith.exe"),
            pin("TIRITH_SCOOP_SHIM_SHA256", 64),
        );
        let file = read_text_no_follow_capped(&shims.join("tirith.shim"), 4096).unwrap();
        let path = std::str::from_utf8(&file)
            .unwrap()
            .trim_start_matches('\u{feff}')
            .trim();
        let expected = current.join("tirith.exe");
        let expected = expected.to_str().unwrap();
        assert!(
            path == format!("path = \"{expected}\"") || path == format!("path = {expected}"),
            "unexpected Scoop shim target"
        );
        let output = f.run(
            &shim,
            f.command(&shim).args(["version", "--provenance", "--json"]),
            b"",
            0,
            30,
        );
        let info = document(&output.stdout);
        assert!(
            info["version"] == VERSION
                && info["binary_sha256"] == f.cli.sha
                && info["install_method"] == "scoop"
        );
        shim.confirm();
        shim.sha
    }

    // On a failed observation, remove only an exact image of the fresh
    // disposable profile we created. Never delete an unrelated user edit.
    struct CreatedProfile<'a> {
        path: &'a Path,
        owned: Vec<String>,
    }

    impl Drop for CreatedProfile<'_> {
        fn drop(&mut self) {
            if let Ok(bytes) = read_text_no_follow_capped(self.path, OUTPUT_CAP) {
                if self.owned.contains(&tirith_core::util::sha256_hex(&bytes)) {
                    let _ = fs::remove_file(self.path);
                }
            }
        }
    }

    pub(super) fn installed() {
        standard_account();
        let f = Fixture::new();
        let shell = pwsh(&f);
        let previous = previous(&f);
        let root = absolute("TIRITH_SCOOP_ROOT");
        assert!(
            root == absolute("TIRITH_WINDOWS_DISPOSABLE_HOME").join("scoop")
                && !f.root.starts_with(&root)
        );
        let app = root.join("apps").join("tirith");
        let shim = installed_image(&f, &root, &app);
        let console = console(&f, &shell);
        let profile = account_profile(&f, &shell);
        let stage = |image: &Image| {
            let dir = tempfile::Builder::new()
                .prefix("qualification-")
                .tempdir_in(&app)
                .unwrap();
            let path = dir.path().join("tirith.exe");
            fs::copy(&image.path, &path).unwrap();
            let copy = Image::open(path, image.sha.clone());
            (copy, dir)
        };
        let (replacement, replacement_dir) = stage(&f.cli);
        let (rollback, rollback_dir) = stage(&previous);
        fs::copy(&f.cli.path, f.path("bin/tirith.exe")).unwrap();
        File::options()
            .create_new(true)
            .write(true)
            .open(&profile)
            .unwrap()
            .write_all(PERSONAL.as_bytes())
            .unwrap();
        let mut created = CreatedProfile {
            path: &profile,
            owned: vec![tirith_core::util::sha256_hex(PERSONAL.as_bytes())],
        };
        let bytes = || read_text_no_follow_capped(&profile, OUTPUT_CAP).unwrap();
        setup(&f, &f.cli, &["--dry-run"], 0);
        assert!(bytes() == PERSONAL.as_bytes());
        setup(&f, &f.cli, &[], 0);
        let approved = bytes();
        created.owned.push(tirith_core::util::sha256_hex(&approved));
        let text = std::str::from_utf8(&approved).unwrap();
        assert!(
            text.starts_with(PERSONAL)
                && text.contains(&f.cli.sha)
                && text.matches("# BEGIN tirith-hook ").count() == 1
        );
        let mut observations = vec![startup(&f, &shell, &profile, Some(&f.cli), "installed")];
        let current = app.join("current");
        let saved = app.join(format!("qualification-{}", uuid::Uuid::new_v4()));
        fs::rename(&current, &saved).unwrap();
        let mut selection = Selection {
            current,
            saved,
            target: None,
        };
        selection.select(&f, &shell, &replacement);
        observations.push(startup(&f, &shell, &profile, None, "same-bytes-retarget"));
        let stale = setup(&f, &f.cli, &["--force"], 1);
        assert!(
            String::from_utf8_lossy(&stale.stderr).contains("selection changed")
                && bytes() == approved
        );
        setup(&f, &replacement, &["--force", "--dry-run"], 0);
        assert!(bytes() == approved);
        let repair = setup(&f, &replacement, &["--force"], 0);
        let repaired = bytes();
        assert!(repaired != approved);
        created.owned.push(tirith_core::util::sha256_hex(&repaired));
        observations.push(startup(
            &f,
            &shell,
            &profile,
            Some(&replacement),
            "explicit-repair",
        ));
        let message = std::str::from_utf8(&repair.stderr).unwrap();
        let id = message
            .split_once("undo with tirith policy operation ")
            .unwrap()
            .1
            .split_whitespace()
            .next()
            .unwrap();
        uuid::Uuid::parse_str(id).unwrap();
        let mut undo = f.command(&replacement);
        personal(&mut undo).args(["policy", "operation", id, "--action", "undo", "--json"]);
        let result = document(&f.run(&replacement, &mut undo, b"", 0, 45).stdout);
        assert!(result["state"] == "undone" && result["operation_id"] == id && bytes() == approved);
        selection.select(&f, &shell, &rollback);
        observations.push(startup(&f, &shell, &profile, None, "published-rollback"));
        selection.clear();
        observations.push(startup(&f, &shell, &profile, None, "missing-current"));
        drop(selection);
        assert!(installed_image(&f, &root, &app) == shim && bytes() == approved);
        observations.push(startup(&f, &shell, &profile, Some(&f.cli), "restored"));
        for _ in 0..2 {
            setup(&f, &f.cli, &["--remove"], 0);
            assert!(bytes() == PERSONAL.as_bytes());
        }
        fs::remove_file(&profile).unwrap();
        drop(created);
        drop((replacement, rollback));
        replacement_dir.close().unwrap();
        rollback_dir.close().unwrap();
        previous.confirm();
        f.publish("windows_installed_scoop_startup", json!({"scope":"preinstalled_scoop_with_fixture_retargets", "account":"standard", "shim_sha256":shim,
            "previous_sha256":previous.sha, "startup":observations, "repair_undo":"exact", "profile_removal":"exact", "staged_console":console}));
    }
}
