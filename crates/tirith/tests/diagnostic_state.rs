use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tirith_test_support::GlobalStateGuard;

const SESSION: &str = "diagnostic-contract";

// ToolHelp prefers an observed ancestor to SHELL. A PowerShell ancestor would
// select the installed account's Known Folder even with a private USERPROFILE.
// As in cli_integration, give the test parent the Nushell image name instead.
// Only the parent name is a fixture: the real CLI resolves and reads config.nu.
#[cfg(windows)]
fn run_under_private_parent(test: &str, witness: Option<&str>) -> bool {
    let exe = std::env::current_exe().unwrap();
    if exe.ends_with("nu.exe") {
        return false;
    }

    let state = GlobalStateGuard::new().unwrap();
    let parent = state.roots().root.join("nu.exe");
    fs::copy(exe, &parent).unwrap();
    let out = state
        .apply_to_command(&mut Command::new(parent))
        .env("PATH", &state.roots().cwd)
        .args(["--exact", test, "--show-output", "--color=never"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
        "private Windows diagnostic {test} did not pass exactly once: {}",
        out.status
    );

    // Keep the outer libtest result unambiguous. Forward only the original
    // observation, not nested test summaries, paths or process identifiers.
    let mut records = stdout.lines().filter(|line| line.starts_with("TIRITH_"));
    if let Some(prefix) = witness {
        let record = records.next().expect("missing diagnostic observation");
        assert!(record.starts_with(prefix));
        println!("{record}");
    }
    assert!(
        records.next().is_none(),
        "unexpected diagnostic observation"
    );
    true
}

fn diagnostic_state() -> GlobalStateGuard {
    let state = GlobalStateGuard::new().unwrap();
    let roots = state.roots();
    fs::create_dir(roots.root.join("empty-bin")).unwrap();
    fs::create_dir(roots.cwd.join(".git")).unwrap();
    #[cfg(windows)]
    {
        let profile = roots.xdg_config.join("nushell/config.nu");
        fs::create_dir(profile.parent().unwrap()).unwrap();
        fs::write(profile, "# Private Nushell profile\n").unwrap();
    }
    state
}

#[cfg(windows)]
fn assert_private_target(state: &GlobalStateGuard, report: &Value, refused: bool) {
    assert_eq!(report["detected_shell"], "nushell");
    if refused {
        assert_eq!(report.get("shell_profile"), Some(&Value::Null));
    } else {
        let expected = state.roots().xdg_config.join("nushell/config.nu");
        assert!(
            report["shell_profile"].as_str().map(Path::new) == Some(expected.as_path()),
            "doctor did not resolve the private Nushell profile"
        );
    }
}

fn command(state: &GlobalStateGuard) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tirith"));
    state
        .apply_to_command(&mut cmd)
        .env("PATH", state.roots().root.join("empty-bin"))
        .env("TIRITH_SESSION_ID", SESSION)
        .env("TIRITH_OFFLINE", "1")
        .env("TIRITH_LOG", "0")
        .env("TIRITH_BASH_EFFECTIVE_PROTECTION", "blocks")
        .env("TIRITH_VERIFIED_BLOCKING", "1")
        .stdin(Stdio::null());
    cmd
}

fn run(state: &GlobalStateGuard, args: &[&str], code: i32) -> Output {
    let out = command(state).args(args).output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(code),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

// Include previously absent paths, directory permissions and replacements,
// not atimes. Stream the fixed-size execution ledger rather than copying it.
#[derive(Debug, PartialEq, Eq)]
struct Entry {
    digest: Option<[u8; 32]>,
    #[cfg(unix)]
    identity: (u64, u64, u32, u32, u32),
    #[cfg(windows)]
    identity: (u32, u32, u32, [u8; 32]),
    #[cfg(not(unix))]
    readonly: bool,
}

#[cfg(windows)]
fn windows_identity(path: &Path) -> (u32, u32, u32, [u8; 32]) {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows::Win32::Security::{
        GetSecurityDescriptorLength, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL,
    };

    // Metadata rights only: this must also work on the data-denied policy.
    let file = fs::OpenOptions::new()
        .access_mode((FILE_READ_ATTRIBUTES | READ_CONTROL).0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).0)
        .open(path)
        .unwrap();
    let handle = HANDLE(file.as_raw_handle());
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the file owns the handle throughout. GetSecurityInfo returns a
    // self-relative descriptor, hashed before releasing its LocalAlloc storage.
    let security = unsafe {
        GetFileInformationByHandle(handle, &mut info).unwrap();
        let status = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&mut descriptor),
        );
        assert_eq!(status.0, 0);
        let len = GetSecurityDescriptorLength(descriptor) as usize;
        let bytes = std::slice::from_raw_parts(descriptor.0.cast::<u8>(), len);
        let digest = Sha256::digest(bytes).into();
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        digest
    };
    (
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
        security,
    )
}

fn snapshot(state: &GlobalStateGuard) -> BTreeMap<PathBuf, Entry> {
    snapshot_with_denied(state, None)
}

fn snapshot_with_denied(
    state: &GlobalStateGuard,
    denied: Option<(&Path, &fs::File)>,
) -> BTreeMap<PathBuf, Entry> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    if let Some((path, _)) = denied {
        let error = fs::File::open(path).expect_err(
            "native denial required: run without root or filesystem permission overrides",
        );
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }
    walkdir::WalkDir::new(&state.roots().root)
        .into_iter()
        .map(|entry| {
            let path = entry.unwrap().into_path();
            let meta = fs::symlink_metadata(&path).unwrap();
            assert!(
                meta.is_dir() || meta.is_file(),
                "unexpected entry: {path:?}"
            );
            let digest = meta.is_file().then(|| {
                let mut hash = Sha256::new();
                if let Some((_, mut file)) = denied.filter(|(p, _)| *p == path.as_path()) {
                    // Retained by the test only. Never relax the denial to
                    // compare bytes between two diagnostic processes.
                    use std::io::Seek;
                    file.rewind().unwrap();
                    std::io::copy(&mut file, &mut hash).unwrap();
                } else {
                    std::io::copy(&mut fs::File::open(&path).unwrap(), &mut hash).unwrap();
                }
                hash.finalize().into()
            });
            let entry = Entry {
                digest,
                #[cfg(unix)]
                identity: (meta.dev(), meta.ino(), meta.mode(), meta.uid(), meta.gid()),
                #[cfg(windows)]
                identity: windows_identity(&path),
                #[cfg(not(unix))]
                readonly: meta.permissions().readonly(),
            };
            (path, entry)
        })
        .collect()
}

#[derive(Default)]
struct InspectionCounts {
    comparisons: usize,
    unavailable_target: usize,
    unreadable_policy: usize,
    simulation_refused: usize,
}

fn assert_unreadable_policy(policy: &Value) {
    let resolution = &policy["resolution"];
    assert_eq!(policy["scope"], "org");
    assert_eq!(policy["source_path"], "fail-closed");
    assert_eq!(resolution["effective_fail_mode"], "closed");
    assert_eq!(resolution["effective_allow_bypass_env"], false);
    assert_eq!(
        resolution["effective_allow_bypass_env_noninteractive"],
        false
    );
    assert!(resolution["input_revisions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["source"]["kind"] == "policy" && r["state"] == "unreadable"));
}

// Check the same four readers before enrollment and with live enforcement state.
// Both doctors report target-resolution errors without failing JSON delivery.
// A named, unreadable policy instead selects a fail-closed policy for enforcement.
fn passive_inspections(state: &GlobalStateGuard, present: bool) -> InspectionCounts {
    let before = snapshot(state);
    let mut inspected = [0; 2];
    let mut counts = InspectionCounts::default();
    for failed in [false, true] {
        let mut inspect = |args: &[&str], code: i32| -> Value {
            let mut cmd = command(state);
            cmd.env("TIRITH_LOG", "1");
            // Refuse the selected Nushell root without redirecting the policy
            // controls away from their isolated configuration directory.
            let profile_root = if cfg!(windows) && args[0] == "doctor" {
                "XDG_CONFIG_HOME"
            } else {
                "ZDOTDIR"
            };
            if failed {
                cmd.env("TIRITH_POLICY_ROOT", state.roots().root.join("oversized"))
                    .env(profile_root, "relative");
            }
            let out = cmd.args(args).arg("--json").output().unwrap();
            assert_eq!(out.status.code(), Some(code));
            assert!(
                snapshot(state) == before,
                "passive inspection changed state"
            );
            if args[0] == "doctor" {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let unavailable = stderr.contains("shell target unavailable");
                assert_eq!(unavailable, failed);
                if failed {
                    assert!(stderr.contains(&format!(
                        "shell target unavailable: {profile_root} must be an absolute path"
                    )));
                }
                counts.unavailable_target += usize::from(unavailable);
            }
            inspected[usize::from(failed)] += 1;
            serde_json::from_slice(&out.stdout).unwrap()
        };
        let quick = inspect(&["doctor", "--quick"], 0);
        let full = inspect(&["doctor"], 0);
        #[cfg(windows)]
        assert_private_target(state, &full, failed);
        assert_eq!(full["bash_safe_mode"], present);
        assert_eq!(full["hook_freshness"]["blocking_proof"], false);
        let paths = full["policy_paths"].as_array().unwrap();
        assert_eq!(paths.len(), usize::from(present || failed));
        assert!(paths.first().and_then(Value::as_str) == quick["policy_path_used"].as_str());
        for report in [&quick, &full] {
            assert_eq!(report["protection_evidence"]["verified_blocking"], false);
            assert_eq!(report["hook_configured"], false);
            counts.comparisons += 1;
        }

        for (args, mode) in [
            (&["policy", "effective"][..], "local_only"),
            (&["policy", "effective", "--runtime"][..], "runtime"),
        ] {
            let policy = inspect(args, 0);
            let resolution = &policy["resolution"];
            assert_eq!(resolution["mode"], mode);
            if present || failed {
                assert_eq!(policy["scope"], "org");
                assert_eq!(resolution["effective_allow_bypass_env"], false);
            } else {
                assert_eq!(policy["scope"], "default");
                assert!(policy["source_path"].is_null());
            }
            if failed {
                assert_unreadable_policy(&policy);
                counts.unreadable_policy += 1;
            }
            counts.comparisons += 1;
        }
        if failed {
            let denied = inspect(
                &["policy", "simulate", "echo ready", "--session", SESSION],
                1,
            );
            assert_eq!(denied["execution_permitted"], false);
            assert_eq!(denied["after"]["verdict"]["action"], "block");
            counts.simulation_refused += 1;
        }
    }
    assert_eq!(inspected, [4, 5]);
    assert_eq!(counts.comparisons, 8);
    assert_eq!(counts.unavailable_target, 2);
    assert_eq!(counts.unreadable_policy, 2);
    assert_eq!(counts.simulation_refused, 1);
    counts
}

// Exercise live registration, a committed ledger and a still-armed receipt.
// Only the hook children get the bearer. No proposed shell command runs.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn with_live_receipt<T>(state: &GlobalStateGuard, inspect: impl FnOnce() -> T) -> T {
    use std::io::Write;

    let pid = std::process::id().to_string();
    let registration = run(
        state,
        &[
            "__execution-receipt",
            "register",
            "--family",
            "zsh",
            "--shell-pid",
            &pid,
        ],
        0,
    );
    let bearer = String::from_utf8(registration.stdout).unwrap();
    let hook = || {
        let mut cmd = command(state);
        cmd.env("_TIRITH_RECEIPT_INSTANCE", bearer.trim())
            .env("_TIRITH_RECEIPT_SHELL_PID", &pid)
            .env("_TIRITH_RECEIPT_FAMILY", "zsh");
        cmd
    };
    let mint = |input: &str| {
        let out = hook()
            .env("_TIRITH_HOOK", "1")
            .args([
                "check",
                "--approval-check",
                "--non-interactive",
                "--interactive",
                "--no-daemon",
                "--shell",
                "posix",
                "--execution-receipt",
                "zsh",
                "--",
                input,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let line = std::str::from_utf8(&out.stdout).unwrap();
        let token = line
            .trim_end()
            .strip_prefix("TIRITH_EXECUTION_RECEIPT=")
            .unwrap();
        format!("{token}\n{input}")
    };
    let consume = |frame: &str| {
        let mut child = hook()
            .args([
                "__execution-receipt",
                "consume",
                "--channel",
                "zsh",
                "--cwd",
            ])
            .arg(&state.roots().cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(frame.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap().status.code()
    };
    let committed = mint("printf prior");
    assert_eq!(consume(&committed), Some(0));
    let armed = mint("printf next");
    let observations = inspect();
    assert_eq!(consume(&committed), Some(1), "inspection revived a receipt");
    assert_eq!(consume(&armed), Some(0), "inspection invalidated a receipt");
    assert_eq!(consume(&armed), Some(1), "second authorization");
    observations
}

fn install_policies(state: &GlobalStateGuard) {
    let roots = state.roots();
    let org = roots.policy.join(".tirith");
    let repo = roots.cwd.join(".tirith");
    fs::create_dir(&org).unwrap();
    fs::create_dir(&repo).unwrap();
    fs::write(
        org.join("policy.yaml"),
        "allow_bypass_env: false\nthreat_intel: {osv_enabled: false, deps_dev_enabled: false}\n\
         approval_rules:\n  - rule_ids: [docker_untrusted_registry]\n    fallback: block\n",
    )
    .unwrap();
    fs::write(
        repo.join("policy.yaml"),
        "allow_bypass_env: true\nallowlist: [review.example.com]\n",
    )
    .unwrap();
}

fn grant_trust_and_set_safe_mode(state: &GlobalStateGuard) -> PathBuf {
    run(
        state,
        &[
            "trust",
            "add",
            "trusted.example.com",
            "--rule",
            "docker_untrusted_registry",
            "--broad",
            "--permanent",
        ],
        0,
    );
    let private = tirith_core::policy::state_dir().unwrap();
    fs::create_dir_all(&private).unwrap();
    fs::write(private.join("bash-safe-mode"), "1\n").unwrap();
    private
}

#[test]
fn diagnostics_preserve_authority_on_success_refusal_and_explicit_probe() {
    #[cfg(windows)]
    if run_under_private_parent(
        "diagnostics_preserve_authority_on_success_refusal_and_explicit_probe",
        Some("TIRITH_MATRIX passive_inspections "),
    ) {
        return;
    }
    let state = diagnostic_state();
    let roots = state.roots();
    // A regular file one byte beyond the bounded policy reader fails even
    // for privileged users. It is selected only by the failed-inspection arm.
    let oversized = roots.root.join("oversized/.tirith");
    fs::create_dir_all(&oversized).unwrap();
    fs::File::create(oversized.join("policy.yaml"))
        .unwrap()
        .set_len(1024 * 1024 + 1)
        .unwrap();
    let absent = passive_inspections(&state, false);

    install_policies(&state);
    fs::write(roots.cwd.join("bad.yaml"), "strict_warn: [false]\n").unwrap();
    let inspect = |args: &[&str], code, expected: &BTreeMap<PathBuf, Entry>| -> Value {
        let out = run(&state, args, code);
        assert_eq!(&snapshot(&state), expected, "state changed: {args:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let cold = snapshot(&state);
    let quick = inspect(&["doctor", "--quick", "--json"], 0, &cold);
    assert_eq!(quick["protection_evidence"]["verified_blocking"], false);

    // Only an explicit operator mutation gets to grant this one exception.
    let private = grant_trust_and_set_safe_mode(&state);
    let exercise = || {
        let before = snapshot(&state);
        let check_decisions = |expected: &BTreeMap<PathBuf, Entry>| {
            let policy = inspect(&["policy", "effective", "--runtime", "--json"], 0, expected);
            assert_eq!(policy["scope"], "org");
            assert_eq!(policy["policy"]["allow_bypass_env"], false);
            for (host, code, action) in [
                ("trusted.example.com", 0, "allow"),
                ("review.example.com", 2, "warn"),
            ] {
                let cmd = format!("docker pull {host}/group/image:1");
                let result = inspect(
                    &["policy", "simulate", &cmd, "--session", SESSION, "--json"],
                    code,
                    expected,
                );
                assert_eq!(result["execution_permitted"], false);
                let verdict = &result["after"]["verdict"];
                assert_eq!(verdict["action"], action);
                if code == 2 {
                    assert_eq!(verdict["requires_approval"], true);
                    assert_eq!(verdict["approval_fallback"], "block");
                }
            }
        };
        check_decisions(&before);
        let present = passive_inspections(&state, true);
        let doctor = inspect(&["doctor", "--json"], 0, &before);
        assert_eq!(doctor["bash_safe_mode"], true);
        assert_eq!(doctor["hook_freshness"]["blocking_proof"], false);
        assert_eq!(doctor["protection_evidence"]["verified_blocking"], false);
        let invalid = inspect(&["policy", "validate", "bad.yaml", "--json"], 1, &before);
        assert_eq!(invalid["valid"], false);
        let strict = ["status", "--require-verified-blocking", "--json"];
        let denied = inspect(&strict, 1, &before);
        assert_eq!(denied["protected"], false);
        assert_eq!(denied["requirement"]["satisfied"], false);

        #[cfg(unix)]
        let before = {
            // Empty PATH deliberately makes the disposable probe inconclusive.
            // Its one authorized cache write must not certify the caller.
            let cache = private.join("bash-enter-capability");
            assert!(!cache.exists());
            run(&state, &["doctor", "--simulate-enter"], 0);
            let mut after = snapshot(&state);
            let entry = after
                .remove(&cache)
                .expect("explicit probe wrote its cache");
            assert_eq!(after, before);
            after.insert(cache, entry);
            let report = inspect(&["doctor", "--json"], 0, &after);
            assert_eq!(report["bash_enter_capability"], "inconclusive");
            assert_eq!(report["protection_evidence"]["verified_blocking"], false);
            assert_eq!(inspect(&strict, 1, &after)["protected"], false);
            after
        };
        check_decisions(&before);

        // Only this explicit repair may remove the flag. It must not turn
        // inherited claims or an inconclusive probe into blocking evidence.
        let mut repaired = before;
        assert!(repaired.remove(&private.join("bash-safe-mode")).is_some());
        run(&state, &["doctor", "--reset-bash-safe-mode"], 0);
        assert!(snapshot(&state) == repaired);
        let report = inspect(&["doctor", "--json"], 0, &repaired);
        assert_eq!(report["bash_safe_mode"], false);
        assert_eq!(report["protection_evidence"]["verified_blocking"], false);
        assert_eq!(inspect(&strict, 1, &repaired)["protected"], false);
        check_decisions(&repaired);
        present
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let present = with_live_receipt(&state, exercise);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let present = exercise();

    println!(
        "TIRITH_MATRIX passive_inspections {} {} {} {} {} {}",
        absent.comparisons + present.comparisons,
        absent.comparisons,
        present.comparisons,
        absent.unavailable_target + present.unavailable_target,
        absent.unreadable_policy + present.unreadable_policy,
        absent.simulation_refused + present.simulation_refused,
    );
}

#[cfg(unix)]
fn deny_policy_reads(path: &Path) -> fs::File {
    use std::os::unix::fs::PermissionsExt;
    let file = fs::File::open(path).unwrap();
    file.set_permissions(fs::Permissions::from_mode(0o000))
        .unwrap();
    file
}

#[cfg(windows)]
fn deny_policy_reads(path: &Path) -> fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        SetKernelObjectSecurity, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::Win32::Storage::FileSystem::{FILE_GENERIC_READ, WRITE_DAC};

    let file = fs::OpenOptions::new()
        .access_mode((FILE_GENERIC_READ | WRITE_DAC).0)
        .open(path)
        .unwrap();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // Deny FILE_READ_DATA to everyone on this disposable file, retaining
    // metadata and deletion rights for its owner. This is not a sharing lock.
    // SAFETY: the descriptor and file handle remain valid through the call.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows::core::w!("D:P(D;;0x00000001;;;WD)(A;;FA;;;OW)"),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
        .unwrap();
        let result = SetKernelObjectSecurity(
            HANDLE(file.as_raw_handle()),
            DACL_SECURITY_INFORMATION,
            descriptor,
        );
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        result.unwrap();
    }
    file
}

#[cfg(any(unix, windows))]
#[test]
#[cfg_attr(
    unix,
    ignore = "native permission denial requires an unprivileged filesystem owner"
)]
fn diagnostics_preserve_authority_across_native_read_denial() {
    #[cfg(windows)]
    if run_under_private_parent(
        "diagnostics_preserve_authority_across_native_read_denial",
        Some("TIRITH_OBS read_only_inspection native_policy "),
    ) {
        return;
    }
    let mut total = 0;
    let mut successful = 0;
    let mut failed = 0;
    let mut unchanged = 0;
    for present in [false, true] {
        let state = diagnostic_state();
        let roots = state.roots();
        if present {
            install_policies(&state);
            grant_trust_and_set_safe_mode(&state);
        }

        // Only inspection children select this input. The control decision
        // always resolves the original absent or enrolled enforcement state.
        let input = roots.root.join("inspection");
        let path = input.join(".tirith").join("policy.yaml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "baseline_enabled: true\nallow_bypass_env: false\n").unwrap();
        let mut exercise = || {
            for restrict in [false, true] {
                let file = restrict.then(|| deny_policy_reads(&path));
                let denied = file.as_ref().map(|f| (path.as_path(), f));
                let before = snapshot_with_denied(&state, denied);
                let inspect = |args: &[&str], code: i32, select_input: bool| -> Value {
                    let mut cmd = command(&state);
                    cmd.env("TIRITH_LOG", "1");
                    if select_input {
                        cmd.env("TIRITH_POLICY_ROOT", &input);
                    }
                    let out = cmd.args(args).arg("--json").output().unwrap();
                    assert_eq!(out.status.code(), Some(code), "{args:?}");
                    assert!(
                        snapshot_with_denied(&state, denied) == before,
                        "{args:?} changed state"
                    );
                    serde_json::from_slice(&out.stdout).unwrap()
                };
                let authority = || {
                    let result = inspect(
                        &[
                            "policy",
                            "simulate",
                            "docker pull trusted.example.com/group/image:1",
                            "--session",
                            SESSION,
                        ],
                        if present { 0 } else { 2 },
                        false,
                    );
                    assert_eq!(result["execution_permitted"], false);
                    match result["after"]["verdict"]["action"].as_str() {
                        Some("allow") => true,
                        Some("warn") => false,
                        _ => panic!("unexpected trust decision"),
                    }
                };
                let prior = authority();
                assert_eq!(prior, present);
                let quick = inspect(&["doctor", "--quick"], 0, true);
                let full = inspect(&["doctor"], 0, true);
                let compat = inspect(&["doctor", "--compat"], 0, true);
                // Quick status discovers the name, not the document. Full
                // status must lose the opt-in baseline when the read fails.
                assert_eq!(quick["policy_path_used"], path.to_str().unwrap());
                assert_eq!(full["baseline"]["enabled"], !restrict);
                assert_eq!(full["hook_freshness"]["blocking_proof"], false);
                for report in [&full, &compat] {
                    #[cfg(windows)]
                    assert_private_target(&state, report, false);
                    assert_eq!(report["policy_paths"][0], quick["policy_path_used"]);
                    assert_eq!(report["bash_safe_mode"], present);
                }
                for report in [&quick, &full, &compat] {
                    let evidence = &report["protection_evidence"];
                    assert_eq!(evidence["verified_blocking"], false);
                    assert_eq!(evidence["fresh"], false);
                    assert_eq!(evidence["source"], "inherited-environment-unverified");
                }
                for (args, mode) in [
                    (&["policy", "effective"][..], "local_only"),
                    (&["policy", "effective", "--runtime"][..], "runtime"),
                ] {
                    let policy = inspect(args, 0, true);
                    assert_eq!(policy["resolution"]["mode"], mode);
                    if restrict {
                        assert_unreadable_policy(&policy);
                    } else {
                        assert_eq!(policy["scope"], "org");
                        assert_eq!(policy["policy"]["baseline_enabled"], true);
                        assert_eq!(policy["resolution"]["effective_allow_bypass_env"], false);
                    }
                }
                let result = inspect(
                    &["policy", "simulate", "echo ready", "--session", SESSION],
                    i32::from(restrict),
                    true,
                );
                assert_eq!(result["execution_permitted"], false);
                match result["after"]["verdict"]["action"].as_str() {
                    Some("block") if restrict => failed += 1,
                    Some("allow") if !restrict => successful += 1,
                    _ => panic!("simulation did not reflect policy readability"),
                }
                assert_eq!(authority(), prior);
                unchanged += 1;
                total += 1;
            }
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if present {
            with_live_receipt(&state, exercise);
            continue;
        }
        exercise();
    }
    assert_eq!((total, successful, failed, unchanged), (4, 2, 2, 4));
    println!(
        "TIRITH_OBS read_only_inspection native_policy {total} {successful} {failed} {unchanged}"
    );
}

#[test]
fn doctor_keeps_installed_threat_db_local_and_separates_human_bash_refresh() {
    #[cfg(windows)]
    if run_under_private_parent(
        "doctor_keeps_installed_threat_db_local_and_separates_human_bash_refresh",
        None,
    ) {
        return;
    }
    let mut state = diagnostic_state();
    // An unpaired endpoint exposes runtime resolution without ever having
    // credentials or a request. The installed DB takes the stale-age path.
    state.set_env("TIRITH_SERVER_URL", "https://policy.example.invalid");
    state.set_env("SHELL", "bash");
    let roots = state.roots();
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/test-threatdb.dat"),
        &roots.threatdb,
    )
    .unwrap();
    let private = tirith_core::policy::state_dir().unwrap();
    fs::create_dir_all(&private).unwrap();
    let before = snapshot(&state);
    let runtime = run(&state, &["policy", "effective", "--runtime", "--json"], 0);
    assert!(String::from_utf8_lossy(&runtime.stderr).contains("TIRITH_SERVER_URL"));
    let runtime: Value = serde_json::from_slice(&runtime.stdout).unwrap();
    assert_eq!(
        runtime["resolution"]["remote"]["failure"],
        "ambient_endpoint_requires_paired_credential"
    );
    assert!(snapshot(&state) == before);
    let doctor = |args: &[&str]| {
        let out = run(&state, args, 0);
        assert!(!String::from_utf8_lossy(&out.stderr).contains("TIRITH_SERVER_URL"));
        out.stdout
    };
    let inspect_db = |stale: bool, expected: &BTreeMap<PathBuf, Entry>| {
        let full: Value = serde_json::from_slice(&doctor(&["doctor", "--format", "json"])).unwrap();
        assert!(&snapshot(&state) == expected);
        let compat: Value =
            serde_json::from_slice(&doctor(&["doctor", "--compat", "--json"])).unwrap();
        assert!(&snapshot(&state) == expected);
        for report in [&full, &compat] {
            #[cfg(windows)]
            assert_private_target(&state, report, false);
            assert_eq!(report["threat_db"]["installed"], true);
            assert!(report["threat_db"]["total_entries"].is_number());
            assert_eq!(report["threat_db"]["signature_valid"], true);
            assert_eq!(report["threat_db"]["stale"], stale);
            assert_eq!(report["protection_evidence"]["verified_blocking"], false);
        }
        // Without a TTY or --yes, repair may offer a download but cannot start it.
        let fixes = doctor(&["doctor", "--fix"]);
        assert_eq!(
            String::from_utf8_lossy(&fixes).contains("Fix: Download threat DB"),
            stale
        );
        assert!(&snapshot(&state) == expected);
        full
    };
    inspect_db(true, &before);
    for args in [["doctor", "--quick"], ["doctor", "--compat"]] {
        assert!(String::from_utf8_lossy(&doctor(&args)).contains("blocking unverified"));
        assert!(snapshot(&state) == before);
    }

    // The same old signed DB is not stale when the operator disables updates.
    let org = roots.policy.join(".tirith");
    fs::create_dir(&org).unwrap();
    let policy = org.join("policy.yaml");
    fs::write(&policy, "threat_intel: {auto_update_hours: 0}\n").unwrap();
    let before = snapshot(&state);
    let full = inspect_db(false, &before);
    assert_eq!(full["policy_paths"][0], policy.to_str().unwrap());

    // Shell detection prefers a real ancestor over the fallback SHELL. Only
    // plain human doctor on Unix Bash runs the implicit disposable probe.
    assert!(String::from_utf8_lossy(&doctor(&["doctor"])).contains("blocking unverified"));
    let after = snapshot(&state);
    #[cfg(unix)]
    if full["detected_shell"] == "bash" {
        let cache = private.join("bash-enter-capability");
        let mut expected = after;
        let entry = expected.remove(&cache).expect("human Bash probe cache");
        assert!(expected == before);
        expected.insert(cache, entry);
        let report: Value = serde_json::from_slice(&doctor(&["doctor", "--json"])).unwrap();
        assert_eq!(report["bash_enter_capability"], "inconclusive");
        assert_eq!(report["protection_evidence"]["verified_blocking"], false);
        assert!(snapshot(&state) == expected);
        return;
    }
    assert!(after == before);
}
