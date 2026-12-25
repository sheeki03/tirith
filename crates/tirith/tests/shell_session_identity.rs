//! Fresh-hook session ownership. The noninteractive startup controls use a
//! private HOME and empty PATH so sourcing cannot start Tirith or a worker.
//! Only Linux and macOS observe original group/session cleanup there. The
//! separate opt-in Windows control uses a real ConPTY and a kill-on-close job.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "pty_support/owned.rs"]
mod owned;

const PARENT_SESSION: &str = "parent-multiplexer-shared-session";
const OUTPUT_CAP: u64 = 64 * 1024;

struct Startup {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    child: owned::Leader,
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    child: std::process::Child,
    pid: u32,
    root: tempfile::TempDir,
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    reaped: bool,
}

impl Startup {
    fn spawn(mut command: Command, root: tempfile::TempDir) -> Self {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::process::CommandExt;
            owned::require_reaper().expect("startup requires a waitable child");
            // SAFETY: setsid is async-signal-safe. No unrelated process can
            // join this new session's group, even when fixtures run in parallel.
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let child = command.spawn().expect("start native shell session fixture");
        let startup = Self {
            pid: child.id(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            child: owned::Leader::of_own_session(Box::new(child)),
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            child,
            root,
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            reaped: false,
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert!(startup.child.valid_group(), "startup needs its own session");
        startup
    }

    fn wait_until(&mut self, deadline: Instant) -> io::Result<()> {
        loop {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if self.child.exited()? {
                // The status matters too. Do not use Child::try_wait here:
                // even a failed outer shell must pin the group through cleanup.
                let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
                let rc = unsafe {
                    libc::waitid(
                        libc::P_PID,
                        self.child.pid as libc::id_t,
                        &mut info,
                        libc::WEXITED | libc::WNOWAIT,
                    )
                };
                if rc != 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                // WEXITED reports either the exit code or the terminating
                // signal number. A signal is always nonzero.
                let status = unsafe { info.si_status() };
                if unsafe { info.si_pid() } == self.child.pid && status == 0 {
                    return Ok(());
                }
                return Err(io::Error::other(format!(
                    "child event {}, status {status}",
                    info.si_code
                )));
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            if let Some(status) = self.child.try_wait()? {
                self.reaped = true;
                if status.success() {
                    return Ok(());
                }
                return Err(io::Error::other(status.to_string()));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native shell startup deadline exceeded",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Startup {
    fn drop(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            // The native owner signals only the pinned original group, checks
            // both group and session for live members, then reaps the leader.
            self.root.disable_cleanup(true);
            let report = self.child.cleanup();
            if report.leader_reaped
                && report.reaped_after_native_observation
                && report.original_group_exited
                && report.original_session_exited
                && report.errors.is_empty()
            {
                self.root.disable_cleanup(false);
            } else {
                eprintln!(
                    "incomplete shell cleanup; retained {}: {}",
                    self.root.path().display(),
                    serde_json::json!(report)
                );
                if !std::thread::panicking() {
                    panic!("startup fixture cleanup failed");
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        if !self.reaped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn shell(name: &str) -> Option<PathBuf> {
    let file = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let mut paths: Vec<_> =
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
    paths.extend([PathBuf::from("/bin"), PathBuf::from("/usr/bin")]);
    paths
        .into_iter()
        .filter(|p| p.is_absolute())
        .map(|p| p.join(&file))
        .find(|p| p.is_file())
}

fn start(binary: &Path, family: &str, hook: &Path, inherited_guard: bool) -> Startup {
    let root = tempfile::tempdir().unwrap();
    let stdout = File::create(root.path().join("stdout")).unwrap();
    let stderr = File::create(root.path().join("stderr")).unwrap();
    let (script, guard) = match family {
        "bash" | "zsh" => (
            r#"builtin printf 'SESSION_INHERITED=%s\n' "$TIRITH_SESSION_ID"
source "$1"
first=$TIRITH_SESSION_ID
source "$1"
builtin printf 'SESSION_FIRST=%s\nSESSION_SECOND=%s\nSESSION_PID=%s\n' "$first" "$TIRITH_SESSION_ID" "$$"
if [[ $# -gt 1 ]]; then
    shift
    "$@" || exit 1
fi
"#,
            if family == "bash" {
                "_TIRITH_BASH_LOADED"
            } else {
                "_TIRITH_ZSH_LOADED"
            },
        ),
        "fish" => (
            r#"builtin printf 'SESSION_INHERITED=%s\n' "$TIRITH_SESSION_ID"
source "$argv[1]"
set -l first "$TIRITH_SESSION_ID"
source "$argv[1]"
builtin printf 'SESSION_FIRST=%s\nSESSION_SECOND=%s\nSESSION_PID=%s\n' "$first" "$TIRITH_SESSION_ID" "$fish_pid"
if test (count $argv) -gt 1
    command $argv[2] $argv[3..-1]; or exit 1
end
"#,
            "_TIRITH_FISH_LOADED",
        ),
        "pwsh" => (
            r#"param([string]$Hook)
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
Write-Output $env:TIRITH_SESSION_ID
foreach ($attempt in 1..2) {
    $global:TIRITH_STATUS = 'not-evaluated'
    $env:TIRITH_INTEGRATION_VERSION = 'inherited'
    $env:TIRITH_INTEGRATION_SHELL = 'inherited'
    . $Hook
    $inactive = $global:TIRITH_STATUS -ceq 'off' -and
        $global:_TIRITH_PS_LOADED -is [bool] -and -not $global:_TIRITH_PS_LOADED -and
        $null -eq $env:TIRITH_INTEGRATION_VERSION -and $null -eq $env:TIRITH_INTEGRATION_SHELL
    Write-Output $env:TIRITH_SESSION_ID "inactive=$inactive"
}
Write-Output $PID
"#,
            "_TIRITH_PS_LOADED",
        ),
        _ => unreachable!(),
    };
    let mut command = Command::new(binary);
    // The outer shell receives a complete, fixed child argv, not shell text
    // to eval. Only the outer invocation has arguments after the hook path.
    let mut nested = |args: &[&str]| {
        command
            .args(args)
            .arg(hook)
            .arg(binary)
            .args(args)
            .arg(hook);
    };
    match family {
        "bash" => nested(&["--noprofile", "--norc", "-c", script, "session-fixture"]),
        "zsh" => nested(&["-f", "-c", script, "session-fixture"]),
        "fish" => nested(&["--no-config", "-c", script]),
        "pwsh" => {
            let file = root.path().join("session.ps1");
            fs::write(&file, script).unwrap();
            command
                .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File"])
                .arg(file)
                .arg(hook);
        }
        _ => unreachable!(),
    }
    command
        .env_clear()
        .env("HOME", root.path())
        .env("USERPROFILE", root.path())
        .env("ZDOTDIR", root.path())
        .env("XDG_STATE_HOME", root.path().join("state"))
        .env("XDG_CONFIG_HOME", root.path().join("config"))
        .env("XDG_DATA_HOME", root.path().join("data"))
        .env("TMPDIR", root.path())
        .env("TEMP", root.path())
        .env("TMP", root.path())
        .env("PATH", "")
        .env("TIRITH_SESSION_ID", PARENT_SESSION)
        .current_dir(root.path())
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    // Windows needs its OS installation path even in an otherwise isolated
    // environment; this is runtime location metadata, not user configuration.
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        command.env("SystemRoot", system_root);
    }
    if inherited_guard {
        command.env(guard, "1");
    }
    Startup::spawn(command, root)
}

fn read_output(path: &Path) -> String {
    let mut bytes = Vec::new();
    File::open(path)
        .unwrap()
        .take(OUTPUT_CAP + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(
        bytes.len() as u64 <= OUTPUT_CAP,
        "startup output exceeded its cap"
    );
    String::from_utf8(bytes).expect("startup output is UTF-8")
}

fn finish(mut startup: Startup, deadline: Instant) -> (String, String) {
    let status = startup.wait_until(deadline);
    let stdout = read_output(&startup.root.path().join("stdout"));
    let stderr = read_output(&startup.root.path().join("stderr"));
    if let Err(error) = status {
        panic!("startup failed: {error}; stdout={stdout}; stderr={stderr}");
    }
    (stdout, stderr)
}

// No unreported output is allowed: a missing-executable refusal also leaves
// the session alone and resets labels, but prints a diagnostic via Write-Host.
fn inactive_powershell(pid: u32, stdout: &str, stderr: &str) -> bool {
    let mut rows = stdout.lines();
    let parent = Some(PARENT_SESSION);
    stderr.is_empty()
        && rows.next() == parent
        && (0..2).all(|_| rows.next() == parent && rows.next() == Some("inactive=True"))
        && rows.next().and_then(|s| s.parse::<u32>().ok()) == Some(pid)
        && rows.next().is_none()
}

fn fresh_sessions(outer_pid: u32, stdout: &str, identities: &mut HashSet<String>) {
    let mut rows = stdout.lines().filter(|line| line.starts_with("SESSION_"));
    let mut field = |prefix: &str| {
        rows.next()
            .and_then(|line| line.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("missing {prefix} in shell report"))
    };
    let mut parent = PARENT_SESSION;
    for depth in 0..2 {
        assert_eq!(field("SESSION_INHERITED="), parent, "wrong inherited ID");
        let first = field("SESSION_FIRST=");
        let second = field("SESSION_SECOND=");
        let pid = field("SESSION_PID=").parse::<u32>().unwrap();
        if depth == 0 {
            assert_eq!(pid, outer_pid);
        } else {
            assert_ne!(pid, outer_pid, "expected a nested shell, not exec");
        }
        assert_eq!(
            first, second,
            "genuine double-source changed the live session"
        );
        assert_ne!(first, parent, "fresh source reused the inherited session");
        assert!(first.len() <= 128);
        assert!(first.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'));
        assert!(
            first.starts_with(&format!("{pid:x}-")),
            "ID was not generated by this shell"
        );
        assert!(
            identities.insert(first.to_owned()),
            "reused a fresh session ID"
        );
        parent = first;
    }
    assert!(
        rows.next().is_none(),
        "unexpected additional session report"
    );
}

fn check(family: &str, file: &str) {
    let Some(binary) = shell(family) else {
        eprintln!("skipping session initialization: {family} unavailable");
        return;
    };
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    // The embedded hook directory is the single hook source; the top-level
    // `shell` path is only a symlink to it (and may not be materialized on a
    // Windows checkout).
    let hook = crate_root.join("assets/shell/lib").join(file);
    // Eight launches receive one multiplexer-style ID. Each participating
    // hook also starts a nested shell with its own exported ID.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut starts = Vec::new();
    for inherited_guard in [false, true] {
        for _ in 0..4 {
            starts.push(start(&binary, family, &hook, inherited_guard));
        }
    }
    // PowerShell intentionally returns before initialization in a
    // noninteractive process. Only the separate native editor tests can
    // observe delivery. These startup samples count identities, not grants.
    let mut identities = HashSet::new();
    for child in starts {
        let pid = child.pid;
        let (stdout, stderr) = finish(child, deadline);
        if family == "pwsh" {
            assert!(
                inactive_powershell(pid, &stdout, &stderr),
                "expected two quiet inactive sources in {pid}; stdout={stdout}; stderr={stderr}"
            );
        } else {
            fresh_sessions(pid, &stdout, &mut identities);
        }
    }
    if family != "pwsh" {
        assert_eq!(identities.len(), 16);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod startup_cleanup {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    // Only the nested shell reports readiness. It holds the socket until
    // stopped; a gate timeout reports a byte instead of imitating cleanup EOF.
    fn blocked_nested_shell(early_exit: bool) -> (Startup, BufReader<UnixStream>, i32) {
        let root = tempfile::tempdir().unwrap();
        let (mut watch, gate) = UnixStream::pair().unwrap();
        watch
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        gate.set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .env_clear()
            .env("HOME", root.path())
            .env("PATH", "")
            .current_dir(root.path())
            .stdin(OwnedFd::from(gate))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .args([
                "-c",
                r#"IFS= read -r mode || exit 1
exec 3<&0
if [ "$mode" = exit ]; then
    /bin/sh -c "$1" &
    exit 23
fi
/bin/sh -c "$1"
exit $?"#,
                "startup-owner",
                r#"printf '%s\n' "$$" >&3
IFS= read -r release <&3 || printf 'expired\n' >&3"#,
            ]);
        let startup = Startup::spawn(command, root);
        watch
            .write_all(if early_exit { b"exit\n" } else { b"wait\n" })
            .unwrap();
        let mut watch = BufReader::new(watch);
        let mut line = String::new();
        watch.read_line(&mut line).unwrap();
        let nested: i32 = line.trim().parse().unwrap();
        assert_ne!(nested, startup.child.pid);
        assert_eq!(unsafe { libc::getpgid(nested) }, startup.child.pid);
        assert_eq!(unsafe { libc::getsid(nested) }, startup.child.pid);
        (startup, watch, nested)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_disappearing_process_cannot_supply_an_exclusion() {
        use std::os::unix::process::CommandExt;

        let mut child = Command::new("/bin/sh")
            .env_clear()
            .args(["-c", "read -r line || exit 0"])
            .stdin(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id() as i32;
        let session = unsafe { libc::getsid(pid) };
        let unrelated = pid.max(session) + 1;
        let outside = owned::protected_birth(pid, unrelated, None);
        let group_member = owned::protected_birth(pid, pid, None);
        let session_member = owned::protected_birth(pid, session, None);

        // Child::wait closes our pipe. Reap between sysctl and getpgid,
        // or before asserting if the header lookup failed.
        let mut exit = None;
        let vanished =
            owned::protected_birth(pid, unrelated, Some(&mut || exit = Some(child.wait())));
        let reached_header = exit.is_some();
        let status = exit.unwrap_or_else(|| child.wait()).unwrap();
        assert!(status.success() && reached_header);
        assert!(session > 0 && session != pid);
        assert!(outside.unwrap().is_some());
        assert!(group_member.is_err() && session_member.is_err());
        assert!(vanished.unwrap().is_none());
        assert!(owned::protected_birth(pid, unrelated, None)
            .unwrap()
            .is_none());
    }

    #[test]
    fn unrelated_arrival_needs_a_fresh_census_but_cannot_hide_a_worker() {
        // Use actual native identities and control only which list first
        // sees them. No assumptions about other launches on a shared host.
        let (owner, mut witness, worker) = blocked_nested_shell(false);
        let leader = owner.child.pid;
        let outside = std::process::id() as i32;
        let run = |closing: &[i32]| {
            let mut pids = Vec::new();
            let mut lists = [std::slice::from_ref(&outside), closing].into_iter();
            let observation = owned::observe_census(leader, &mut pids, |pids| {
                pids.clear();
                pids.extend_from_slice(lists.next().expect("unbounded census"));
                Ok(())
            })
            .unwrap();
            assert!(lists.next().is_none());
            observation
        };
        assert!(run(&[outside]).complete());
        assert!(run(&[]).complete());

        let mut pids = vec![outside];
        let observed = owned::observe_census(leader, &mut pids, |pids| {
            assert_eq!(
                pids.as_slice(),
                [outside],
                "live worker must stop discovery"
            );
            pids.push(worker);
            Ok(())
        })
        .unwrap();
        assert!(!observed.complete());
        assert_eq!(observed.incomplete_reason, Some("live_member"));

        let mut transient = Command::new("/bin/cat")
            .env_clear()
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let extra = transient.id() as i32;
        for newcomer in [extra, worker] {
            let unclassified = run(&[outside, newcomer]);
            assert!(!unclassified.complete());
            assert_eq!(unclassified.incomplete_reason, Some("unclassified_pid"));
        }

        // Losing a closing lookup must not be confused with a PID
        // positively absent from the closing list.
        let mut pids = vec![extra];
        let lost = owned::observe_census(leader, &mut pids, |_| {
            assert!(transient.wait()?.success());
            Ok(())
        })
        .unwrap();
        assert!(!lost.complete());
        assert_eq!(lost.incomplete_reason, Some("closing_status_unavailable"));
        let missing = owned::observe_census(leader, &mut pids, |_| Ok(())).unwrap();
        assert!(!missing.complete());
        assert_eq!(
            missing.incomplete_reason,
            Some("initial_status_unavailable")
        );
        drop(owner);
        assert_eq!(witness.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn deadline_stops_nested_shell_but_not_another_startup() {
        let (mut stalled, mut witness, _) = blocked_nested_shell(false);
        let (mut other, mut other_witness, _) = blocked_nested_shell(false);
        let root = stalled.root.path().to_owned();
        assert_eq!(
            stalled.wait_until(Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        drop(stalled);
        assert_eq!(witness.read(&mut [0]).unwrap(), 0);
        assert!(!root.exists());
        assert!(!other.child.exited().unwrap());
        assert!(owned::live_member(other.child.pid, other.child.pid).unwrap());

        // A group interrupted independently must not count as a clean exit.
        other.child.stop_original_group().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        assert_eq!(
            other.wait_until(deadline).unwrap_err().kind(),
            io::ErrorKind::Other
        );
        drop(other);
        assert_eq!(other_witness.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn failed_outer_shell_pins_group_until_nested_shell_is_stopped() {
        let (mut startup, mut witness, _) = blocked_nested_shell(true);
        let deadline = Instant::now() + Duration::from_secs(3);
        assert_eq!(
            startup.wait_until(deadline).unwrap_err().kind(),
            io::ErrorKind::Other
        );
        assert!(
            startup.child.exited().unwrap(),
            "leader must still be waitable"
        );
        drop(startup);
        assert_eq!(witness.read(&mut [0]).unwrap(), 0);
    }
}

#[test]
#[cfg(unix)]
fn bash_fresh_hook_session_is_independent_and_double_source_is_stable() {
    check("bash", "bash-hook.bash");
}

#[test]
#[cfg(unix)]
fn zsh_fresh_hook_session_is_independent_and_double_source_is_stable() {
    check("zsh", "zsh-hook.zsh");
}

#[test]
#[cfg(unix)]
fn fish_fresh_hook_session_is_independent_and_double_source_is_stable() {
    check("fish", "fish-hook.fish");
}

#[test]
fn powershell_noninteractive_source_preserves_the_parent_session() {
    check("pwsh", "powershell-hook.ps1");
}

// An interactive desktop or a successful `-File` invocation alone says
// nothing about PSReadLine. Use a fresh console and its actual key handler.
// Never run profile setup, install a module, or change execution policy here.
#[cfg(windows)]
mod conpty {
    use super::*;
    use portable_pty::{native_pty_system, CommandBuilder, PtySize};
    use std::io::Write;
    use std::sync::mpsc;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: both the anonymous job and process handles are owned.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    fn contain(pid: u32) -> windows::core::Result<Owned> {
        // SAFETY: the launched ConPTY child is still owned, pinning its PID.
        // Its bootstrap waits for our release before starting any hook jobs.
        unsafe {
            let job = Owned(CreateJobObjectW(None, PCWSTR::null())?);
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                std::ptr::addr_of!(info).cast(),
                std::mem::size_of_val(&info) as u32,
            )?;
            let process = Owned(OpenProcess(
                PROCESS_SET_QUOTA | PROCESS_TERMINATE,
                false,
                pid,
            )?);
            AssignProcessToJobObject(job.0, process.0)?;
            Ok(job)
        }
    }

    // Use the filesystem's own spelling, including an 8.3 alias when the
    // volume supplies one. Do not change volume settings to force an alias.
    fn profile_temp(path: &Path) -> std::ffi::OsString {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use windows::Win32::Storage::FileSystem::GetShortPathNameW;

        let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let name = PCWSTR(wide.as_ptr());
        // SAFETY: `wide` is NUL-terminated and lives across both calls. The
        // size query includes the terminator; the written length excludes it.
        let size = unsafe { GetShortPathNameW(name, None) } as usize;
        assert_ne!(size, 0, "{}", io::Error::last_os_error());
        let mut buffer = vec![0; size];
        let len = unsafe { GetShortPathNameW(name, Some(&mut buffer)) } as usize;
        assert!(len > 0 && len < size, "{}", io::Error::last_os_error());
        std::ffi::OsString::from_wide(&buffer[..len])
    }

    const START: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::WriteLine('HOST_READY')
if ([Console]::ReadLine() -cne 'activate') { exit 10 }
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
# Exercise the TEMP-only profile as well as the normal TMP-first editor.
$savedTmp = $env:TMP
try {
    $env:TMP = $null
    $clean = _tirith_check_input 'Add-Content effects allowed'
    if ($null -ne $env:TMP -or $clean.Code -ne 0 -or $clean.Paths.Count -ne 1) { exit 18 }
    $fields = _tirith_read_requirements $clean.Code $clean.Paths
    if ($fields.TIRITH_REQUIRES_APPROVAL -cne 'no' -or [IO.File]::Exists($clean.Paths[0])) { exit 19 }
} finally {
    $env:TMP = $savedTmp
}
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
"#;

    fn observe(rx: &mpsc::Receiver<Vec<u8>>, markers: &[&str]) {
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut bytes = Vec::new();
        let mut cursor = 0;
        for marker in markers {
            loop {
                if let Some(offset) = bytes[cursor..]
                    .windows(marker.len())
                    .position(|s| s == marker.as_bytes())
                {
                    cursor += offset + marker.len();
                    break;
                }
                let next = rx
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .expect("native PowerShell did not reach the next editor boundary");
                bytes.extend_from_slice(&next);
            }
        }
    }

    fn no_receipt(root: &Path) {
        let sessions = root.join("state/tirith/sessions");
        if sessions.try_exists().unwrap() {
            assert!(!sessions.join("execution-receipts").try_exists().unwrap());
            for entry in fs::read_dir(sessions).unwrap() {
                assert!(!entry
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|e| e == "execution"));
            }
        }
    }

    #[test]
    #[ignore = "Windows ConPTY with PSReadLine and TIRITH_NATIVE_PROFILE_EXECUTABLE"]
    fn native_psreadline_delivery_does_not_confirm_history() {
        let host = PathBuf::from(std::env::var_os("TIRITH_NATIVE_PROFILE_EXECUTABLE").unwrap());
        assert!(host.is_absolute() && host.is_file());
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        for dir in [
            "home", "config", "state", "data", "local", "temp", ".tirith",
        ] {
            fs::create_dir(root.join(dir)).unwrap();
        }
        fs::write(
            root.join(".tirith/policy.yaml"),
            "blocklist: [deny.example]\n",
        )
        .unwrap();
        let start = root.join("start.ps1");
        fs::write(&start, START).unwrap();
        let mut cmd = CommandBuilder::new(&host);
        cmd.env_clear();
        cmd.cwd(root);
        for arg in ["-NoLogo", "-NoProfile", "-NoExit", "-File"] {
            cmd.arg(arg);
        }
        cmd.arg(&start);
        for (name, dir) in [
            ("HOME", "home"),
            ("USERPROFILE", "home"),
            ("APPDATA", "config"),
            ("LOCALAPPDATA", "local"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_DATA_HOME", "data"),
            ("XDG_STATE_HOME", "state"),
            ("TMP", "temp"),
        ] {
            cmd.env(name, root.join(dir));
        }
        let profile = root.join("temp").join("Profile Temporary Files");
        fs::create_dir(&profile).unwrap();
        cmd.env("TEMP", profile_temp(&profile));
        let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        cmd.env("SystemRoot", &windows);
        cmd.env("PATH", windows.join("System32"));
        cmd.env("TIRITH_POLICY_ROOT", root);
        cmd.env("TIRITH_OFFLINE", "1");
        cmd.env("TIRITH_LOG", "0");
        cmd.env("TIRITH_SESSION_ID", PARENT_SESSION);
        cmd.env("POWERSHELL_TELEMETRY_OPTOUT", "1");
        cmd.env("POWERSHELL_UPDATECHECK", "Off");
        cmd.env("PSModuleAnalysisCachePath", root.join("local/module-cache"));
        cmd.env("PSModulePath", host.parent().unwrap().join("Modules"));
        cmd.env("FIXTURE_BIN", env!("CARGO_BIN_EXE_tirith"));
        cmd.env(
            "FIXTURE_HOOK",
            Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/shell/lib/powershell-hook.ps1"),
        );

        let pair = native_pty_system()
            .openpty(PtySize {
                rows: 48,
                cols: 140,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        let mut reader = pair.master.try_clone_reader().unwrap();
        let mut writer = pair.master.take_writer().unwrap();
        let mut child = pair.slave.spawn_command(cmd).unwrap();
        drop(pair.slave);
        let job = match child.process_id().and_then(|pid| contain(pid).ok()) {
            Some(job) => job,
            None => {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("could not contain the selected PowerShell host");
            }
        };
        let (events, rx) = mpsc::channel();
        let output = std::thread::spawn(move || {
            let mut buffer = [0; 4096];
            let mut total = 0;
            while let Ok(n) = reader.read(&mut buffer) {
                if n == 0 {
                    break;
                }
                total += n;
                assert!(total <= 256 * 1024, "ConPTY output exceeded its bound");
                if events.send(buffer[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let (exited, exit) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let _ = exited.send(child.wait());
        });
        observe(&rx, &["HOST_READY"]);
        let effect = root.join("effects");
        for (line, markers, expected) in [
            ("activate", &["PSReadLine not found", "NATIVE-1>"][..], None),
            (
                "Add-Content effects allowed",
                &["NATIVE-2>"][..],
                Some("allowed\r\n"),
            ),
            (
                "Add-Content effects 'https://deny.example/test'",
                &["BLOCKED", "NATIVE-3>"][..],
                Some("allowed\r\n"),
            ),
            (
                "Add-Content effects after",
                &["NATIVE-4>"][..],
                Some("allowed\r\nafter\r\n"),
            ),
        ] {
            write!(writer, "{line}\r").unwrap();
            writer.flush().unwrap();
            observe(&rx, markers);
            match expected {
                None => assert!(!effect.try_exists().unwrap()),
                Some(expected) => assert_eq!(fs::read_to_string(&effect).unwrap(), expected),
            }
            no_receipt(root);
        }
        writer.write_all(b"exit 0\r").unwrap();
        writer.flush().unwrap();
        assert!(exit
            .recv_timeout(Duration::from_secs(30))
            .unwrap()
            .unwrap()
            .success());
        waiter.join().unwrap();
        drop(job);
        drop(writer);
        drop(pair.master);
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(_) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("ConPTY output did not close"),
            }
        }
        output.join().unwrap();
        assert_eq!(fs::read_to_string(effect).unwrap(), "allowed\r\nafter\r\n");
        no_receipt(root);
    }
}

#[test]
fn powershell_startup_rejects_inert_and_refusing_sources() {
    let Some(binary) = shell("pwsh") else {
        eprintln!("skipping session controls: pwsh unavailable");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let hook = root.path().join("control.ps1");
    let deadline = Instant::now() + Duration::from_secs(30);
    // Both controls exit successfully with the caller's ID. The second also
    // resets all labels, so only the refusal diagnostic distinguishes it.
    for script in [
        "# inert",
        r#"$global:TIRITH_STATUS = 'off'
$global:_TIRITH_PS_LOADED = $false
$env:TIRITH_INTEGRATION_VERSION = $null
$env:TIRITH_INTEGRATION_SHELL = $null
Write-Host 'Missing executable'
"#,
    ] {
        fs::write(&hook, script).unwrap();
        let child = start(&binary, "pwsh", &hook, false);
        let pid = child.pid;
        let (stdout, stderr) = finish(child, deadline);
        assert!(
            !inactive_powershell(pid, &stdout, &stderr),
            "accepted a control as an inactive hook: {script}"
        );
    }
}
