//! Exercise check dispatch and the state observed by its real callers.

use std::fs;
use std::io::Write as _;
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use tirith_test_support::GlobalStateGuard;

const WARNING: &str = "custom_rules:
  - id: review
    pattern: '^echo review$'
    title: Review requested
    severity: medium
    context: [exec]
";

fn fixture() -> GlobalStateGuard {
    let state = GlobalStateGuard::new().unwrap();
    fs::create_dir(state.roots().cwd.join(".git")).unwrap();
    let config = tirith_core::policy::config_dir().unwrap();
    assert!(config.starts_with(&state.roots().root));
    fs::create_dir_all(config).unwrap();
    state
}

fn tirith(state: &GlobalStateGuard) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tirith"));
    state
        .apply_to_command(&mut cmd)
        .env_remove("TIRITH_POLICY_ROOT")
        .env("TIRITH_OFFLINE", "1")
        .env("TIRITH_LOG", "1")
        .stdin(Stdio::null());
    cmd
}

#[test]
fn scan_ci_distinguishes_target_findings_from_unavailable_caller_profiles() {
    let state = fixture();
    let caller = &state.roots().cwd;
    fs::create_dir_all(caller.join(".tirith")).unwrap();
    fs::write(
        caller.join(".tirith/policy.yaml"),
        "schema_version: 1\ninternal_package_names: broken\n",
    )
    .unwrap();
    let project = caller.join("project");
    fs::create_dir_all(project.join(".git")).unwrap();
    fs::write(project.join("note.txt"), "A\u{fe0f}").unwrap();

    for (args, location, below_threshold) in [
        (["--", "project/note.txt"], "", 2),
        (["--file", "project/note.txt"], "", 2),
        (["--", "project"], "/files/0", 0),
    ] {
        let scan = |profile: bool, expected| {
            let mut command = tirith(&state);
            command.args(["scan", "--ci", "--fail-on", "critical", "--format", "json"]);
            if profile {
                command.args(["--profile", "review"]);
            }
            let output = command.args(args).output().unwrap();
            assert_eq!(output.status.code(), Some(expected), "{output:?}");
            serde_json::from_slice::<Value>(&output.stdout).unwrap()
        };

        // Without a profile only the target supplies scan authority.
        let ordinary = scan(false, below_threshold);
        assert_eq!(ordinary["analysis_incomplete"], false);
        let file = ordinary.pointer(location).unwrap();
        assert!(file["findings"].as_array().unwrap().iter().any(|finding| {
            finding["rule_id"] == "variation_selector" && finding["severity"] == "MEDIUM"
        }));

        // The requested profile needs the caller's policy. Its absence is a
        // CI failure even though the refusal itself is below Critical.
        let refused = scan(true, 1);
        assert_eq!(refused["analysis_incomplete"], true);
        let file = refused.pointer(location).unwrap();
        assert_eq!(file["path"], "");
        assert_eq!(file["findings"][0]["rule_id"], "analysis_incomplete");
        assert_eq!(file["findings"][0]["severity"], "HIGH");
        assert_eq!(file["findings"][0]["evidence"], json!([]));
    }
}

#[test]
fn startup_keeps_clap_errors_and_literal_command_operands_separate() {
    let state = fixture();
    let help = tirith(&state).args(["check", "--help"]).output().unwrap();
    assert!(help.status.success());
    assert!(std::str::from_utf8(&help.stdout)
        .unwrap()
        .contains("--approval-check"));

    let bad = tirith(&state)
        .args(["check", "--json", "--not-a-check-flag", "--", "printf ok"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(bad.stdout.is_empty());
    assert!(std::str::from_utf8(&bad.stderr)
        .unwrap()
        .contains("--not-a-check-flag"));

    for args in [
        &["check", "--json", "--format", "human", "--", "true"][..],
        &["check", "--execution-receipt", "zsh", "--", "true"],
        &["__execution-receipt", "consume", "--channel", "unknown"],
        &["__execution-receipt", "not-an-operation"],
    ] {
        let out = tirith(&state).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty() && !out.stderr.is_empty(), "{args:?}");
    }

    let command = "--help __capsule-child -- --quiet 'two words' ''";
    fs::write(
        tirith_core::policy::config_dir()
            .unwrap()
            .join("policy.yaml"),
        WARNING.replace("'^echo review$'", &format!("\"^{command}$\"")),
    )
    .unwrap();
    for prefix in [["--quiet", "check"], ["check", "--quiet"]] {
        let literal = tirith(&state)
            .args(prefix)
            .args([
                "--no-daemon",
                "--json",
                "--",
                "--help",
                "__capsule-child",
                "--",
                "--quiet",
                "two words",
                "",
            ])
            .output()
            .unwrap();
        assert_eq!(literal.status.code(), Some(2));
        let verdict: Value = serde_json::from_slice(&literal.stdout).unwrap();
        assert_eq!(verdict["findings"][0]["custom_rule_id"], "review");
    }
    let path = tirith_core::audit::audit_log_path().unwrap();
    let log = fs::read_to_string(path).unwrap();
    let mut entries = log.lines();
    for _ in 0..2 {
        let entry: Value = serde_json::from_str(entries.next().unwrap()).unwrap();
        assert_eq!(entry["command_redacted"], command);
        assert_eq!(entry["action"], "Warn");
    }
    assert!(entries.next().is_none());
}

#[cfg(unix)]
#[test]
fn startup_preserves_non_utf8_path_bytes_but_rejects_non_utf8_commands() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    let state = fixture();
    let raw = OsStr::from_bytes(b"directory-\xff");
    // Only the lossy spelling exists. Entering it reaches frame parsing;
    // trying the original bytes must stop at the failed chdir instead.
    let lossy: &str = &raw.to_string_lossy();
    fs::create_dir(state.roots().cwd.join(lossy)).unwrap();
    let consume = |dir: &OsStr| {
        tirith(&state)
            .args([
                "__execution-receipt",
                "consume",
                "--channel",
                "zsh",
                "--cwd",
            ])
            .arg(dir)
            .output()
            .unwrap()
    };
    let entered = consume(OsStr::new(lossy));
    assert_eq!(entered.status.code(), Some(1));
    assert!(std::str::from_utf8(&entered.stderr)
        .unwrap()
        .contains("command separator"));
    let absent = consume(raw);
    assert_eq!(absent.status.code(), Some(1));
    assert!(absent.stdout.is_empty() && absent.stderr.is_empty());

    let command = tirith(&state)
        .args(["check", "--json", "--"])
        .arg(raw)
        .output()
        .unwrap();
    assert_eq!(command.status.code(), Some(2));
    assert!(command.stdout.is_empty());
    assert!(std::str::from_utf8(&command.stderr)
        .unwrap()
        .contains("UTF-8"));
}

#[test]
fn startup_routes_capsule_child_before_clap_help() {
    let state = fixture();
    // Neither invocation can name a target. In the launcher grammar --help
    // occupies the spec slot; it must never turn a refusal into CLI success.
    for (args, reason) in [
        (&["__capsule-child", "--help"][..], "missing `--` separator"),
        (
            &["__capsule-child", "{}", "--"][..],
            "missing program after `--`",
        ),
    ] {
        let output = tirith(&state).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = std::str::from_utf8(&output.stderr).unwrap();
        assert!(error.starts_with("tirith __capsule-child: ") && error.contains(reason));
    }
}

#[test]
fn startup_prefers_an_explicit_hook_even_if_its_version_is_unknown() {
    let state = fixture();
    let hooks = state.roots().cwd.join("external");
    fs::create_dir_all(hooks.join("lib")).unwrap();
    let hook = hooks.join("lib/zsh-hook.zsh");
    fs::write(&hook, "# external hook\n").unwrap();
    let data = tirith_core::policy::data_dir().unwrap().join("shell");
    let result = tirith(&state)
        .env("TIRITH_SHELL_DIR", &hooks)
        .args(["init", "--shell", "zsh"])
        .output()
        .unwrap();
    assert!(result.status.success());
    let script = std::str::from_utf8(&result.stdout).unwrap();
    assert!(script.contains("_TIRITH_INIT_VERSION='unknown'"));
    assert!(String::from_utf8(result.stderr)
        .unwrap()
        .contains("Unset TIRITH_SHELL_DIR"));
    assert!(script.contains("external") && script.contains("zsh-hook.zsh"));
    assert_eq!(fs::read(hook).unwrap(), b"# external hook\n");
    assert!(!data.try_exists().unwrap());
}

#[test]
fn explicit_hook_directory_must_supply_the_requested_script() {
    let state = fixture();
    let hooks = state.roots().cwd.join("external");
    let lib = hooks.join("lib");
    let script = lib.join("zsh-hook.zsh");
    let data = tirith_core::policy::data_dir().unwrap().join("shell");
    let init = || {
        tirith(&state)
            .env("TIRITH_SHELL_DIR", &hooks)
            .args(["--quiet", "init", "--shell", "zsh"])
            .output()
            .unwrap()
    };
    let refused = || {
        let out = init();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8(out.stderr)
            .unwrap()
            .contains("TIRITH_SHELL_DIR"));
        assert!(!data.try_exists().unwrap());
    };
    refused();
    fs::create_dir_all(&lib).unwrap();
    fs::write(lib.join("bash-hook.bash"), "# other shell\n").unwrap();
    refused();
    fs::create_dir(&script).unwrap();
    refused();
    fs::remove_dir(&script).unwrap();
    // An explicit regular script can be larger than the embedded one.
    let mut contents = include_bytes!("../assets/shell/lib/zsh-hook.zsh").to_vec();
    contents.extend_from_slice(b"\n# local customization\n");
    fs::write(&script, &contents).unwrap();
    let out = init();
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("_TIRITH_INIT_VERSION='unknown'"));
    assert!(fs::read(&script).unwrap() == contents);
    assert!(!data.try_exists().unwrap());
}

#[cfg(unix)]
#[test]
fn managed_init_pairs_the_requested_script_with_the_running_image() {
    let state = fixture();
    let prefix = state.roots().cwd.join("package");
    let installed = prefix.join("share/tirith/shell/lib");
    let binary = prefix.join("bin/tirith");
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    fs::create_dir_all(&installed).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_tirith"), &binary).unwrap();
    let data = tirith_core::policy::data_dir().unwrap().join("shell");
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/shell/lib");
    let init = |shell: &str| {
        let mut command = Command::new(&binary);
        state
            .apply_to_command(&mut command)
            .env_remove("TIRITH_SHELL_DIR")
            .args(["--quiet", "init", "--shell", shell]);
        command
    };
    let check = |result: std::process::Output, path: &std::path::Path| {
        assert!(result.status.success(), "{result:?}");
        let script = String::from_utf8(result.stdout).unwrap();
        assert!(
            script.contains(&format!(
                "_TIRITH_INIT_VERSION='{}'",
                env!("CARGO_PKG_VERSION")
            )) || script.contains(&format!(
                "set -g _TIRITH_INIT_VERSION '{}'",
                env!("CARGO_PKG_VERSION")
            ))
        );
        assert!(script.contains(path.to_str().unwrap()), "{script}");
        assert!(script.contains(&format!(
            "--tirith-executable '{}'",
            binary.canonicalize().unwrap().display()
        )));
    };
    // A real Bash ancestor takes precedence over the invoking user's shell.
    let doctor = |override_dir: Option<&std::path::Path>, home: Option<&std::path::Path>| {
        let mut cmd = Command::new("bash");
        state
            .apply_to_command(&mut cmd)
            .env_remove("TIRITH_SHELL_DIR")
            .env("TIRITH_OFFLINE", "1")
            .args([
                "--norc",
                "--noprofile",
                "-c",
                r#""$1" doctor --compat --json; exit $?"#,
                "fixture",
            ])
            .arg(&binary);
        cmd.env("SHELL", "/bin/bash");
        if let Some(dir) = override_dir {
            cmd.env("TIRITH_SHELL_DIR", dir);
        }
        if let Some(home) = home {
            cmd.env("XDG_DATA_HOME", home);
        }
        let result = cmd.output().unwrap();
        assert!(result.status.success(), "{result:?}");
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["detected_shell"], "bash");
        report
    };
    let bash = installed.join("bash-hook.bash");
    let stale = b"# older receipt implementation\n";
    fs::write(&bash, stale).unwrap();
    fs::copy(source.join("zsh-hook.zsh"), installed.join("zsh-hook.zsh")).unwrap();
    check(
        init("zsh").output().unwrap(),
        &installed.canonicalize().unwrap().join("zsh-hook.zsh"),
    );
    let before = doctor(None, None);
    assert_eq!(before["hook_source"], "unavailable");
    assert!(before["hook_dir"].is_null());
    assert!(!data.try_exists().unwrap());

    let unavailable = prefix.join("not-a-directory");
    fs::write(&unavailable, b"").unwrap();
    let failed = init("bash")
        .env("XDG_DATA_HOME", &unavailable)
        .output()
        .unwrap();
    assert!(!failed.status.success() && failed.stdout.is_empty());
    for (family, name) in [("bash", "bash-hook.bash"), ("fish", "fish-hook.fish")] {
        let personal = data.join("lib").join(name);
        check(init(family).output().unwrap(), &personal);
        assert_eq!(
            fs::read(&personal).unwrap(),
            fs::read(source.join(name)).unwrap()
        );
    }
    assert_eq!(fs::read(&bash).unwrap(), stale);
    assert!(!installed.join("fish-hook.fish").try_exists().unwrap());
    let current = doctor(None, None);
    assert_eq!(current["hook_source"], "materialized");
    assert_eq!(current["hooks_materialized"], true);
    assert_eq!(current["hook_dir"], data.to_str().unwrap());
    let private = data.join("lib/bash-hook.bash");
    fs::write(&private, stale).unwrap();
    let rejected = doctor(None, None);
    assert_eq!(rejected["hook_source"], "stale");
    assert_eq!(rejected["hooks_stale"], true);
    assert!(rejected["hook_dir"].is_null());
    let explicit = doctor(Some(&data), None);
    assert_eq!(explicit["hook_source"], "explicit_mismatch");
    assert_eq!(explicit["hooks_materialized"], false);
    assert_eq!(explicit["hook_dir"], data.to_str().unwrap());
    assert_eq!(fs::read(&private).unwrap(), stale);

    let missing = doctor(Some(&unavailable), None);
    assert_eq!(missing["hook_source"], "explicit_unavailable");
    assert!(missing["hook_dir"].is_null());

    // In a user-local install XDG_DATA_HOME can also be the package's share
    // directory. Try both the direct layout and an alias on the package side.
    let share = prefix.join("share");
    for (home, alias) in [(&share, false), (&prefix.join("other"), true)] {
        if alias {
            fs::create_dir(home).unwrap();
            fs::rename(share.join("tirith"), home.join("tirith")).unwrap();
            std::os::unix::fs::symlink(home.join("tirith"), share.join("tirith")).unwrap();
        }
        let bundled = home.join("tirith/bundled/shell");
        if alias {
            fs::write(bundled.join("lib/bash-hook.bash"), stale).unwrap();
        }
        let before = doctor(None, Some(home));
        assert_eq!(
            before["hook_source"],
            if alias { "stale" } else { "unavailable" }
        );
        let fallback = bundled.join("lib/bash-hook.bash");
        check(
            init("bash").env("XDG_DATA_HOME", home).output().unwrap(),
            &fallback,
        );
        assert!(fs::read(&fallback).unwrap() == fs::read(source.join("bash-hook.bash")).unwrap());
        let after = doctor(None, Some(home));
        assert_eq!(after["hook_source"], "materialized");
        assert_eq!(after["hook_dir"], bundled.to_str().unwrap());
        assert_eq!(fs::read(&bash).unwrap(), stale);
        assert!(!installed.join("fish-hook.fish").try_exists().unwrap());
        assert!(!installed
            .parent()
            .unwrap()
            .join(".hooks-version")
            .try_exists()
            .unwrap());
    }

    // The package can share its library without sharing the shell root.
    let home = prefix.join("shared-library");
    let shell = home.join("tirith/shell");
    let shared = shell.join("lib");
    fs::create_dir_all(&shell).unwrap();
    fs::rename(&installed, &shared).unwrap();
    std::os::unix::fs::symlink(&shared, &installed).unwrap();
    let bundled = home.join("tirith/bundled/shell");
    assert_eq!(doctor(None, Some(&home))["hook_source"], "unavailable");
    assert!(!bundled.try_exists().unwrap());
    check(
        init("bash").env("XDG_DATA_HOME", &home).output().unwrap(),
        &bundled.join("lib/bash-hook.bash"),
    );
    let after = doctor(None, Some(&home));
    assert_eq!(after["hook_source"], "materialized");
    assert_eq!(after["hook_dir"], bundled.to_str().unwrap());
    assert_eq!(fs::read(&bash).unwrap(), stale);
    assert!(!shell.join(".hooks-version").try_exists().unwrap());

    // Neither location is private. Refuse before publishing even the
    // top-level script or marker, rather than relying on a failed lib write.
    let home = prefix.join("both-shared");
    for path in ["tirith/shell", "tirith/bundled/shell"] {
        let root = home.join(path);
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(&shared, root.join("lib")).unwrap();
    }
    let out = init("bash").env("XDG_DATA_HOME", &home).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(doctor(None, Some(&home))["hook_source"], "unavailable");
    for path in ["tirith/shell", "tirith/bundled/shell"] {
        assert!(!home.join(path).join("tirith.sh").try_exists().unwrap());
        assert!(!home.join(path).join(".hooks-version").try_exists().unwrap());
    }
    assert_eq!(fs::read(&bash).unwrap(), stale);
    assert!(!shared.join("fish-hook.fish").try_exists().unwrap());
}

#[cfg(unix)]
#[test]
fn missing_packaged_library_does_not_make_the_loader_private() {
    let state = fixture();
    let prefix = state.roots().cwd.join("prefix");
    let binary = prefix.join("bin/tirith");
    let share = prefix.join("share");
    let package = share.join("tirith/shell");
    let loader = package.join("tirith.sh");
    let bundled = share.join("tirith/bundled/shell");
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_tirith"), &binary).unwrap();
    fs::create_dir_all(&package).unwrap();
    fs::write(&loader, b"# packaged loader\n").unwrap();

    let init = || {
        let mut cmd = Command::new(&binary);
        state
            .apply_to_command(&mut cmd)
            .env_remove("TIRITH_SHELL_DIR")
            .env("XDG_DATA_HOME", &share)
            .args(["--quiet", "init", "--shell", "bash"])
            .output()
            .unwrap()
    };
    let out = init();
    assert!(out.status.success(), "{out:?}");
    let selected = bundled.join("lib/bash-hook.bash");
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains(selected.to_str().unwrap()));
    assert_eq!(fs::read(&loader).unwrap(), b"# packaged loader\n");
    assert!(!package.join("lib").try_exists().unwrap());

    // A second installation can occupy the fallback without supplying a
    // matching script. Neither package may be repaired by private init.
    std::os::unix::fs::symlink(&bundled, prefix.join("shell")).unwrap();
    fs::write(&selected, b"# other package\n").unwrap();
    let refused = init();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(fs::read(&selected).unwrap(), b"# other package\n");
    assert_eq!(fs::read(&loader).unwrap(), b"# packaged loader\n");
    assert!(!package.join("lib").try_exists().unwrap());
    assert!(!package.join(".hooks-version").try_exists().unwrap());
}

#[cfg(unix)]
#[test]
fn private_hook_publication_keeps_crossed_package_directories_intact() {
    use std::os::unix::fs::symlink;

    let state = fixture();
    let prefix = state.roots().cwd.join("package");
    let binary = prefix.join("bin/tirith");
    let package = prefix.join("share/tirith/shell");
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    fs::create_dir_all(package.parent().unwrap()).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_tirith"), &binary).unwrap();
    for layout in ["lib-to-shell", "shell-to-lib", "both", "lib-to-data"] {
        let home = state.roots().cwd.join(layout);
        let data = home.join("tirith");
        let primary = data.join("shell");
        let fallback = data.join("bundled/shell");
        fs::create_dir_all(&primary).unwrap();
        let installed = if layout == "shell-to-lib" {
            let root = primary.join("lib");
            fs::create_dir_all(root.join("lib")).unwrap();
            root
        } else {
            let root = home.join("installed");
            fs::create_dir(&root).unwrap();
            let target = if layout == "lib-to-data" {
                &data
            } else {
                &primary
            };
            symlink(target, root.join("lib")).unwrap();
            if layout == "both" {
                fs::create_dir_all(&fallback).unwrap();
                symlink(&root, fallback.join("lib")).unwrap();
            }
            root
        };
        symlink(&installed, &package).unwrap();
        let stale = package.join("lib/bash-hook.bash");
        fs::write(&stale, "# previous generation\n").unwrap();

        let run = |args: &[&str]| {
            let mut cmd = Command::new("bash");
            state
                .apply_to_command(&mut cmd)
                .env_remove("TIRITH_SHELL_DIR")
                .env("TIRITH_OFFLINE", "1")
                .env("XDG_DATA_HOME", &home)
                .args(["--norc", "--noprofile", "-c", r#""$@"; exit $?"#, "fixture"])
                .arg(&binary)
                .args(args);
            cmd.output().unwrap()
        };
        let report = || {
            let out = run(&["doctor", "--compat", "--json"]);
            assert!(out.status.success(), "{layout}: {out:?}");
            serde_json::from_slice::<Value>(&out.stdout).unwrap()
        };
        assert_eq!(report()["hook_source"], "unavailable", "{layout}");
        assert!(!fallback.join("tirith.sh").exists());
        let out = run(&["--quiet", "init", "--shell", "bash"]);
        if matches!(layout, "both" | "lib-to-data") {
            assert_eq!(out.status.code(), Some(1), "{layout}");
            assert!(out.stdout.is_empty());
            assert_eq!(report()["hook_source"], "unavailable");
            assert!(!fallback.join("tirith.sh").exists());
            assert!(!fallback.join(".hooks-version").exists());
        } else {
            assert!(out.status.success(), "{layout}: {out:?}");
            let selected = fallback.join("lib/bash-hook.bash");
            assert!(String::from_utf8(out.stdout)
                .unwrap()
                .contains(selected.to_str().unwrap()));
            assert!(
                fs::read(selected).unwrap() == include_bytes!("../assets/shell/lib/bash-hook.bash")
            );
            let after = report();
            assert_eq!(after["hook_source"], "materialized");
            assert_eq!(after["hook_dir"], fallback.to_str().unwrap());
        }
        assert_eq!(fs::read(&stale).unwrap(), b"# previous generation\n");
        assert_eq!(fs::read_dir(&installed).unwrap().count(), 1, "{layout}");
        assert!(!primary.join("tirith.sh").exists());
        assert!(!primary.join(".hooks-version").exists());
        assert!(!package.join("lib/lib").exists());
        fs::remove_file(&package).unwrap();
    }
}

#[test]
fn native_origin_scopes_warning_history_and_audit_unless_session_is_explicit() {
    let state = fixture();
    fs::write(
        tirith_core::policy::config_dir()
            .unwrap()
            .join("policy.yaml"),
        format!(
            "{WARNING}escalation:
  - trigger: repeat_count
    rule_ids: [custom_rule_match]
    threshold: 2
    action: block
"
        ),
    )
    .unwrap();
    let direct = tirith(&state)
        .args(["check", "--no-daemon", "--json", "--", "echo review"])
        .output()
        .unwrap();
    assert_eq!(direct.status.code(), Some(2), "{direct:?}");
    let path = tirith_core::audit::audit_log_path().unwrap();
    let cli: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(cli["action"], "Warn");
    let cli_session = cli["session_id"].as_str().unwrap();

    let native = |cmd: &mut Command| {
        let mut child = cmd
            .args(["agent", "codex-pre-tool-use"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let event = json!({
            "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": { "command": "echo review" }
        });
        writeln!(child.stdin.take().unwrap(), "{event}").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    // The first call must not inherit the CLI warning. Changing the ambient
    // integration must not reset Codex's own count on the second call.
    let first = native(&mut tirith(&state));
    assert!(first["systemMessage"].as_str().unwrap().contains("warning"));
    assert!(first.get("hookSpecificOutput").is_none());
    let second = native(tirith(&state).env("TIRITH_INTEGRATION", "other-agent"));
    assert_eq!(second["hookSpecificOutput"]["permissionDecision"], "deny");
    let deferred = native(
        tirith(&state)
            .env("TIRITH_SESSION_ID", cli_session)
            .env("TIRITH_DEFER", "1"),
    );
    assert_eq!(deferred["hookSpecificOutput"]["permissionDecision"], "deny");

    let log = fs::read_to_string(&path).unwrap();
    let rows: Vec<Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 5);
    let codex_session = rows[1]["session_id"].as_str().unwrap();
    assert_ne!(codex_session, cli_session);
    assert_eq!(rows[2]["session_id"], codex_session);
    assert_eq!(rows[3]["session_id"], cli_session);
    assert_eq!(rows[4]["session_id"], cli_session);
    assert_eq!(rows[4]["event"], "deferred_block");
    for (entry, action) in rows[1..4].iter().zip(["Warn", "Block", "Block"]) {
        assert_eq!(entry["agent_origin"]["tool"], "codex");
        assert_eq!(entry["action"], action);
        assert_eq!(entry["raw_action"], "Warn");
        assert_eq!(entry["command_redacted"], "[agent command withheld]");
    }
    for (session, preview) in [
        (cli_session, "echo review"),
        (codex_session, "[agent command withheld]"),
    ] {
        let history = tirith_core::session_warnings::load(session);
        assert_eq!(history.events.len(), 1);
        assert_eq!(history.events[0].command_redacted, preview);
        assert_eq!(history.escalation_events.len(), 1);
    }
    let why = tirith(&state).args(["why", "--json"]).output().unwrap();
    let trigger: Value = serde_json::from_slice(&why.stdout).unwrap();
    assert_eq!(trigger["command_redacted"], "echo review");
    assert!(tirith_core::audit::verify_audit_log(&path, None).ok);
}

#[test]
fn legacy_powershell_approval_keeps_strict_ack_separate() {
    let state = fixture();
    for (policy_strict, cli_strict, expected) in
        [(false, false, 2), (true, false, 3), (false, true, 3)]
    {
        fs::write(
            tirith_core::policy::config_dir()
                .unwrap()
                .join("policy.yaml"),
            format!(
                "{WARNING}strict_warn: {policy_strict}
approval_rules:
  - rule_ids: [custom_rule_match]
    timeout_secs: 7
    fallback: warn
"
            ),
        )
        .unwrap();
        let output = tirith(&state)
            .args([
                "check",
                "--approval-check",
                "--non-interactive",
                "--interactive",
                "--shell",
                "powershell",
            ])
            .args(cli_strict.then_some("--strict-warn"))
            .args(["--", "echo review"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        let mut paths = std::str::from_utf8(&output.stdout).unwrap().lines();
        let mut next_record = || {
            let path = std::path::Path::new(paths.next().unwrap());
            assert!(path.starts_with(&state.roots().temp));
            fs::read_to_string(path).unwrap()
        };
        let approval = next_record();
        assert!(approval.contains("TIRITH_REQUIRES_APPROVAL=yes\n"));
        assert!(approval.contains("TIRITH_APPROVAL_TIMEOUT=7\n"));
        assert!(approval.contains("TIRITH_APPROVAL_FALLBACK=warn\n"));
        if expected == 3 {
            let ack = next_record();
            assert!(ack.contains("TIRITH_WARN_ACK_REQUIRED=yes\n"));
            assert!(ack.contains("TIRITH_WARN_ACK_FINDINGS=1\n"));
            assert!(ack.contains("TIRITH_WARN_ACK_MAX_SEVERITY=MEDIUM\n"));
        }
        assert!(paths.next().is_none());
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "dragonfly"
))]
#[test]
fn withheld_daemon_triggers_retire_stale_trust_and_keep_a_private_checkpoint() {
    use std::io::BufRead as _;
    use std::time::Duration;

    struct Daemon(std::process::Child);
    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    // Keep the shared socket path short enough for Darwin. Only the server
    // recognizes the move and knows the corresponding DLP marker.
    let root = tempfile::tempdir_in("/tmp").unwrap();
    let mut state = fixture();
    state.set_env("XDG_STATE_HOME", root.path().join("state"));
    fs::write(state.roots().cwd.join("sample"), "original").unwrap();
    let home = root.path().join("server");
    let config = home.join(".config");
    let policy = config.join("tirith/policy.yaml");
    fs::create_dir_all(policy.parent().unwrap()).unwrap();
    fs::write(
        &policy,
        "dlp_custom_patterns: ['daemonmarker']
custom_rules:
  - id: daemon-move
    pattern: '^mv sample daemonmarker$'
    title: Review requested
    severity: medium
    context: [exec]
",
    )
    .unwrap();
    let mut server = Daemon(
        tirith(&state)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_DATA_HOME", home.join("data"))
            .args(["daemon", "start"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let socket = tirith_core::policy::state_dir()
        .unwrap()
        .join("daemon.sock");
    // Warm the real server outside the client's five-second request window.
    let mut stream =
        tirith_test_support::connect_test_daemon(&mut server.0, &socket, Duration::from_secs(5))
            .unwrap();
    let timeout = Some(Duration::from_secs(10));
    stream.set_read_timeout(timeout).unwrap();
    stream.set_write_timeout(timeout).unwrap();
    let warm = json!({
        "command": "check", "input": "echo ready", "cwd": state.roots().cwd,
        "offline": true, "shell": "posix"
    });
    writeln!(stream, "{warm}").unwrap();
    let mut answer = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut answer)
        .unwrap();
    let warm: Value = serde_json::from_str(&answer).unwrap();
    assert_eq!(warm["policy_path_used"], policy.to_str().unwrap());
    assert_eq!(warm["raw_action"], "Allow");

    let run = |args: &[&str], code| {
        let output = tirith(&state).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let seed = || {
        run(
            &[
                "check",
                "--no-daemon",
                "--json",
                "--",
                "curl http://old.example/file",
            ],
            1,
        );
        let suggestion = run(&["trust", "from-last-trigger"], 0);
        assert!(suggestion.contains("http://old.example/file"));
        assert!(suggestion.contains("--rule plain_http_to_sink"));
    };
    let no_target = || {
        assert!(run(&["why", "--json"], 1).is_empty());
        assert!(run(&["trust", "from-last-trigger"], 0).is_empty());
        assert!(run(&["trust", "from-last-trigger", "--apply"], 0).is_empty());
    };
    seed();
    run(&["check", "--json", "--", "echo ready"], 0);
    assert!(run(&["why", "--json"], 0).contains("http://old.example/file"));
    let warning = run(
        &[
            "check",
            "--interactive",
            "--json",
            "--",
            "mv sample daemonmarker",
        ],
        2,
    );
    let warning: Value = serde_json::from_str(&warning).unwrap();
    assert_eq!(warning["policy_path_used"], policy.to_str().unwrap());
    assert_eq!(warning["findings"][0]["custom_rule_id"], "daemon-move");
    no_target();
    let checkpoints = tirith_core::checkpoint::list().unwrap();
    assert_eq!(checkpoints.len(), 1);
    let snapshot = &checkpoints[0];
    assert_eq!(
        snapshot.trigger_command.as_deref(),
        Some("[command withheld]")
    );
    assert!(snapshot.total_bytes >= 8);
    let metadata = tirith_core::checkpoint::checkpoints_dir()
        .join(&snapshot.id)
        .join("meta.json");
    assert!(!fs::read_to_string(metadata)
        .unwrap()
        .contains("daemonmarker"));

    // A later ordinary trigger must still be actionable. The previous --apply
    // must not have granted it. Local policy refusal must also retire it.
    seed();
    let client_policy = tirith_core::policy::config_dir()
        .unwrap()
        .join("policy.yaml");
    fs::write(
        &client_policy,
        "schema_version: 1\ninternal_package_names: broken\n",
    )
    .unwrap();
    let refusal = run(&["check", "--json", "--", "echo ready"], 1);
    let refusal: Value = serde_json::from_str(&refusal).unwrap();
    assert_eq!(refusal["policy_path_used"], "fail-closed");
    no_target();
    fs::remove_file(client_policy).unwrap();
    seed();
}
