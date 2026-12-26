//! Helper discovery must work on non-FHS hosts without allowing later PATH or
//! command-cache changes to redirect a hook's capture/receipt operations.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sha2::{Digest, Sha256};

#[path = "pty_support/mod.rs"]
mod pty_support;

fn shells() -> Vec<(&'static str, PathBuf)> {
    let mut shells = vec![(
        "bash",
        pty_support::modern_bash().unwrap_or_else(|| PathBuf::from("/bin/bash")),
    )];
    if let Some(shell) = pty_support::zsh_bin() {
        shells.push(("zsh", shell));
    }
    if let Some(shell) = pty_support::fish_bin() {
        shells.push(("fish", shell));
    }
    shells
}

fn quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

fn run(shell: &Path, family: &str, root: &Path, interactive: bool, script: &str) -> Output {
    let mut command = Command::new(shell);
    match family {
        "bash" => command.args(["--noprofile", "--norc"]),
        "zsh" => command.arg("-f"),
        "fish" => command.arg("--no-config"),
        _ => unreachable!(),
    };
    if interactive {
        command.arg("-i");
    }
    let output = command
        .args(["-c", script])
        .env_clear()
        .env("HOME", root)
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("TERM", "xterm")
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{family}: script failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn executable(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    for directory in ["good bin", "fixed", "shadow", "relative"] {
        fs::create_dir(root.path().join(directory)).unwrap();
    }
    for directory in ["good bin", "fixed"] {
        executable(
            &root.path().join(directory).join("tool"),
            "printf 'PINNED_OK\\n'",
        );
    }
    for directory in ["shadow", "relative"] {
        executable(
            &root.path().join(directory).join("tool"),
            "printf 'SHADOWED\\n'",
        );
    }
    executable(&root.path().join("good bin/tirith"), "exit 1");
    root
}

#[test]
fn explicit_native_source_argument_bypasses_launchers_without_changing_path() {
    for (family, shell) in shells() {
        let root = fixture();
        let native = root.path().join("native's binary");
        executable(&native, "printf 'NATIVE_EXECUTED\\n'");
        let bin = quote(&root.path().join("good bin"));
        let hook = quote(&pty_support::embedded_hook(&format!(
            "{family}-hook.{family}"
        )));
        let native = quote(&native);
        let script = if family == "fish" {
            format!(
                r#"set -gx PATH {bin}; set argv caller arguments
source {hook} --tirith-executable {native}
test "$argv[1]" = caller; and test "$argv[2]" = arguments; or exit 1
test "$PATH" = {bin}; or exit 2
command "$_TIRITH_BIN"
"#
            )
        } else {
            format!(
                r#"PATH={bin}; set -- caller arguments
source {hook} --tirith-executable {native}
[[ "$1" == caller && "$2" == arguments ]] || exit 1
[[ "$PATH" == {bin} ]] || exit 2
command "$_TIRITH_BIN"
"#
            )
        };
        let output = run(&shell, family, root.path(), false, &script);
        assert_eq!(output.stdout, b"NATIVE_EXECUTED\n", "{family}");
    }
}

#[test]
fn source_loader_resolves_itself_independently_of_caller_and_cdpath() {
    let mut candidates = shells();
    if !candidates
        .iter()
        .any(|(_, path)| path == Path::new("/bin/bash"))
    {
        candidates.push(("bash", PathBuf::from("/bin/bash")));
    }
    for (family, shell) in candidates {
        if family == "fish" {
            continue;
        }
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("hook's directory");
        fs::create_dir_all(directory.join("lib")).unwrap();
        let loader = directory.join("tirith.sh");
        fs::copy(pty_support::embedded_loader(), &loader).unwrap();
        fs::write(
            directory.join(format!("lib/{family}-hook.{family}")),
            "builtin printf 'LOADED_FROM_SOURCE\\n'\n",
        )
        .unwrap();
        for source in [&loader, &PathBuf::from("hook's directory/tirith.sh")] {
            let script = format!(
                "PATH=/missing; CDPATH=/does/not/exist; {}; source {}",
                if family == "zsh" {
                    "unsetopt functionargzero"
                } else {
                    ":"
                },
                quote(source)
            );
            let output = run(&shell, family, root.path(), false, &script);
            assert_eq!(output.stdout, b"LOADED_FROM_SOURCE\n", "{family}");
            assert!(output.stderr.is_empty(), "{family}: {output:?}");
        }
    }
}

#[test]
fn bash_prompt_fast_path_preserves_typed_sentinels_and_history_drift() {
    for shell in [
        PathBuf::from("/bin/bash"),
        pty_support::modern_bash().unwrap_or_else(|| PathBuf::from("/bin/bash")),
    ] {
        let root = fixture();
        let history_log = root.path().join("history.log");
        let check_log = root.path().join("check.log");
        executable(
            &root.path().join("good bin/tirith"),
            &format!("printf '%s\\n' \"$*\" >> {}", quote(&check_log)),
        );
        let script = format!(
            r#"PATH={bin}:/usr/bin:/bin
source {hook}
_TIRITH_PREEXEC_PROMPT_GUARDS=1
_TIRITH_RECEIPT_PROTOCOL=0
_tirith_read_history_entry() {{ printf 'read\n' >> {history_log}; printf '%s\n' "$_TEST_HISTORY"; }}
_tirith_preexec_prompt_guards_attached() {{ return 0; }}
_tirith_preexec_block_current_line() {{ printf 'DRIFT_BLOCKED\n'; return 1; }}
for phase in startup prompt off; do
    _TIRITH_PREEXEC_PHASE="$phase"
    _tirith_preexec 1 1 'automatic_prompt_work'
    _tirith_preexec 1 1 '_tirith_preexec_prompt_begin'
done
[[ ! -e {history_log} ]] || exit 11
_TIRITH_PREEXEC_PHASE=user
_TIRITH_PREEXEC_ACTIVE_DECISION=''
_TEST_HISTORY='1|_tirith_preexec_prompt_begin'
_tirith_preexec 2 1 '_tirith_preexec_prompt_begin'
[[ "$_TIRITH_PREEXEC_PHASE" == user ]] || exit 12
_TIRITH_PREEXEC_PHASE=user
_TIRITH_PREEXEC_ENFORCE=1
_TIRITH_PREEXEC_ACTIVE_DECISION=''
_TEST_HISTORY='2|echo prior_command'
_tirith_preexec 3 1 'echo changed_command'
[[ $? == 1 ]] || exit 13
"#,
            bin = quote(&root.path().join("good bin")),
            hook = quote(&pty_support::embedded_hook("bash-hook.bash")),
            history_log = quote(&history_log),
        );
        let output = run(&shell, "bash", root.path(), false, &script);
        assert_eq!(fs::read_to_string(history_log).unwrap(), "read\nread\n");
        // Sourcing asks the pinned binary once for this shell's session ID;
        // after that, only the drifted user line reaches `check`.
        assert_eq!(
            fs::read_to_string(check_log).unwrap(),
            "__session-id\ncheck --shell posix --warn-only -- _tirith_preexec_prompt_begin\n"
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("DRIFT_BLOCKED"));
    }
}

// The DEBUG trap sees more than one command in the line. Each new prompt
// still needs one fresh, complete preflight, even for identical input.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn bash_preexec_repeated_blocks_render_and_audit_once_per_prompt() {
    use serde_json::Value;
    use sha2::{Digest as _, Sha256};
    use std::collections::BTreeMap;
    use tirith_core::execution_state::{ExecutionLedger, EXECUTION_LEDGER_SCHEMA_VERSION};

    // Inventory every receipt, not just records already matching the expected
    // verdict. A second check or a token issued for a different line must fail.
    fn registry(dir: &Path, session: &str) -> (String, BTreeMap<PathBuf, Value>) {
        let mut owner = None;
        let mut receipts = BTreeMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let capability = match path.extension().and_then(|ext| ext.to_str()) {
                Some("capability") => true,
                Some("json") => false,
                _ => continue,
            };
            let meta = fs::symlink_metadata(&path).unwrap();
            assert!(meta.is_file() && meta.len() <= 64 * 1024);
            let row: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert!(row["session_id"] == session);
            if capability {
                assert!(owner.is_none() && row["family"] == "bash");
                owner = Some(row["secret_sha256"].as_str().unwrap().to_owned());
            } else {
                assert!(row["token_sha256"] == path.file_stem().unwrap().to_str().unwrap());
                assert!(receipts.insert(path, row).is_none());
            }
        }
        (owner.expect("registered Bash instance"), receipts)
    }

    let bash =
        pty_support::modern_bash().unwrap_or_else(pty_support::fixture_helpers::registration_bash);
    let line = "builtin printf denied >> effects; printf 'true' | /bin/sh";
    let digest = format!("{:x}", Sha256::digest(line.as_bytes()));
    let redacted = tirith_core::redact::redact_command_text(line, &[]);
    for (enforce, status, banner) in [("0", "warn-only", "DETECTED"), ("1", "blocks", "BLOCKED")] {
        let mut env = pty_support::fixture_helpers::shell_env("bash-hook.bash");
        env.set("TIRITH_BASH_MODE", "preexec")
            .set("TIRITH_BASH_PREEXEC_ENFORCE", enforce)
            .set("HISTFILE", "")
            .unset("TIRITH_LOG");
        fs::write(
            env.workdir.join("activate"),
            r#"ready() {
    [[ $_TIRITH_RECEIPT_PROTOCOL == 3 && $_TIRITH_PREEXEC_RECEIPTS_TRUSTED == 1 &&
       $_TIRITH_PREEXEC_ENFORCE == "$TIRITH_BASH_PREEXEC_ENFORCE" &&
       -z ${_TIRITH_WARN_ONLY_RESULT+x} ]] || exit 70
    builtin printf '\nREADY:%s\n' "$TIRITH_STATUS"
}
PROMPT_COMMAND=ready
source "$FIXTURE_HOOK" --tirith-executable "$FIXTURE_BIN"
"#,
        )
        .unwrap();
        let mut shell =
            pty_support::PtySession::spawn(&env, &bash, &["--noprofile", "--norc", "-i"]);
        shell.send_line("source ./activate");
        let ready = format!("READY:{status}");
        shell.expect(&ready);

        let session = env.session_id();
        let store = env.state_home.join("tirith/sessions/execution-receipts");
        let (owner, mut seen) = registry(&store, &session);
        let audit = env.data_home.join("tirith/log.jsonl");
        let mut prior_log = if audit.try_exists().unwrap() {
            fs::read_to_string(&audit).unwrap()
        } else {
            String::new()
        };
        let ledger = env.strict_execution_ledger_path();
        let snapshot = || {
            let slots = pty_support::ledger_frames(&ledger, |_, _, payload| {
                let frame: ExecutionLedger = serde_json::from_slice(payload).unwrap();
                assert_eq!(frame.schema_version, EXECUTION_LEDGER_SCHEMA_VERSION);
                assert!(frame.session_id == session);
                frame
            })
            .map(|frame| frame.expect("invalid execution ledger slot"));
            (
                slots,
                fs::read(ledger.with_extension("execution.anchor")).unwrap(),
            )
        };
        let mut baseline = ledger.try_exists().unwrap().then(snapshot);
        let history = env.session_record_path();
        let typed_events = || {
            if !history.try_exists().unwrap() {
                return Default::default();
            }
            let state: tirith_core::session_warnings::SessionWarnings =
                serde_json::from_slice(&fs::read(&history).unwrap()).unwrap();
            assert!(state.session_id == session);
            state.typed_events
        };
        let prior_events = typed_events();

        for turn in 1..=2 {
            shell.clear_buffer();
            shell.send_line(line);
            let output = shell.expect(&ready);
            assert!(output.contains(banner), "{status} turn {turn}");
            assert_eq!(
                output.matches("BLOCKED").count() + output.matches("DETECTED").count(),
                1,
                "{status} turn {turn}"
            );
            assert!(!output.contains("execution receipts unavailable"));
            assert!(!output.contains("TIRITH_EXECUTION_RECEIPT="));
            let effects = env.workdir.join("effects");
            if enforce == "1" {
                assert!(!effects.try_exists().unwrap());
            } else {
                assert_eq!(fs::read_to_string(effects).unwrap(), "denied".repeat(turn));
            }
            let log = fs::read_to_string(&audit).unwrap();
            let appended = log.strip_prefix(&prior_log).expect("audit prefix changed");
            assert!(appended.ends_with('\n'));
            let mut verdicts = appended
                .lines()
                .map(|entry| serde_json::from_str::<Value>(entry).unwrap())
                .filter(|entry| entry["entry_type"] == "verdict");
            let row = verdicts.next().expect("missing preflight verdict");
            assert!(verdicts.next().is_none(), "duplicate {status} preflight");
            assert!(row["session_id"] == session && row["action"] == "Block");
            assert!(row["command_redacted"] == redacted && row["bypass_honored"] == false);
            prior_log = log;

            let (current_owner, mut receipts) = registry(&store, &session);
            assert!(current_owner == owner);
            for (path, earlier) in &seen {
                // Issuance may reclaim an acknowledged setup receipt, but
                // cannot change or reclaim either freshly discarded Block.
                match receipts.remove(path) {
                    Some(retained) => assert!(retained == *earlier),
                    None => assert!(earlier["state"]["status"] == "acknowledged"),
                }
            }
            assert_eq!(receipts.len(), 1, "{status} turn {turn}: new receipts");
            let (path, receipt) = receipts.pop_first().unwrap();
            assert!(
                receipt["hook_instance_sha256"] == owner && receipt["channel"] == "bash_preexec"
            );
            assert!(receipt["command_sha256"] == digest && receipt["action"] == "block");
            assert!(receipt["interactive"] == true && receipt["bypass_honored"] == false);
            let state = receipt["state"].as_object().unwrap();
            assert!(state["status"] == "discarded");
            assert!(state.len() == 2 && state["finished_unix_ms"].is_u64());
            let id = receipt["execution_id"].as_str().unwrap();
            assert!(!id.is_empty() && seen.values().all(|old| old["execution_id"] != id));

            // Preparation, even for a Block, initializes both strict slots
            // and the anchor. Only promotion may add execution evidence.
            let current = snapshot();
            if let Some(initial) = &baseline {
                assert!(&current == initial, "{status} turn {turn}: ledger changed");
            } else {
                let [left, right] = &current.0;
                assert!(left == right && left.generation == 0 && left.next_sequence == 1);
                assert!(left.confirmed.is_empty() && left.unresolved.is_empty());
            }
            for frame in &current.0 {
                assert!(frame
                    .confirmed
                    .iter()
                    .chain(&frame.unresolved)
                    .all(|record| record.execution_id() != id));
            }
            assert!(typed_events() == prior_events);
            baseline = Some(current);
            seen.insert(path, receipt);
        }
        shell.close();
    }
}

#[test]
fn helper_resolution_ignores_hashes_functions_and_relative_path_entries() {
    for (family, shell) in shells() {
        let root = fixture();
        let hook = pty_support::embedded_hook(&format!("{family}-hook.{family}"));
        let good = quote(&root.path().join("good bin"));
        let fixed = quote(&root.path().join("fixed/tool"));
        let shadow = quote(&root.path().join("shadow"));
        let script = if family == "fish" {
            format!(
                r#"set -gx PATH {good}; source {hook};
function tool; builtin printf 'FUNCTION_BAD\n'; end
builtin printf 'FIXED=%s\n' (_tirith_resolve_helper tool /missing/helper {fixed})
set -gx PATH relative '' {good}
set -l pinned (_tirith_resolve_helper tool /missing/helper)
builtin printf 'FALLBACK=%s\n' "$pinned"
_tirith_resolve_helper printf /missing/helper; builtin printf 'BUILTIN_RC=%s\n' $status
set -gx PATH relative ''
_tirith_resolve_helper tool /missing/helper; builtin printf 'RELATIVE_RC=%s\n' $status
set -gx PATH {shadow}
command "$pinned"
"#,
                hook = quote(&hook),
            )
        } else {
            // Both shells can retain a stale hash even while the named file
            // exists on PATH; this was missed by the original PR #241 probe.
            let stale_hash = if family == "zsh" {
                "hash tool=/missing/cached/tool"
            } else {
                "hash -p /missing/cached/tool tool"
            };
            format!(
                r#"PATH={good}; source {hook};
tool() {{ builtin printf 'FUNCTION_BAD\n'; }}
{stale_hash}
builtin printf 'FIXED=%s\n' "$(_tirith_resolve_helper tool /missing/helper {fixed})"
PATH=relative::{good}
pinned="$(_tirith_resolve_helper tool /missing/helper)"
builtin printf 'FALLBACK=%s\n' "$pinned"
_tirith_resolve_helper printf /missing/helper; builtin printf 'BUILTIN_RC=%s\n' "$?"
PATH=relative:
_tirith_resolve_helper tool /missing/helper; builtin printf 'RELATIVE_RC=%s\n' "$?"
PATH={shadow}
command "$pinned"
"#,
                hook = quote(&hook),
            )
        };
        let output = run(&shell, family, root.path(), false, &script);
        let stdout = String::from_utf8_lossy(&output.stdout);
        for expected in [
            format!("FIXED={}/fixed/tool", root.path().display()),
            format!("FALLBACK={}/good bin/tool", root.path().display()),
            "BUILTIN_RC=1".into(),
            "RELATIVE_RC=1".into(),
            "PINNED_OK".into(),
        ] {
            assert!(stdout.contains(&expected), "{family}: {stdout}");
        }
        assert!(!stdout.contains("SHADOWED"), "{family}: {stdout}");
        assert!(!stdout.contains("FUNCTION_BAD"), "{family}: {stdout}");
    }
}

// Remove only the fixed helper candidates in a private hook copy to reproduce
// NixOS on an FHS test host. The fallback and all capture logic remain intact.
fn non_fhs_hook(family: &str, root: &Path) -> PathBuf {
    let name = format!("{family}-hook.{family}");
    let mut hook = fs::read_to_string(pty_support::embedded_hook(&name)).unwrap();
    for helper in ["mktemp", "rm", "wc", "mkdir", "stty", "env", "sh", "bash"] {
        for prefix in ["/usr/bin/", "/bin/"] {
            hook = hook.replace(
                &format!("{prefix}{helper}"),
                &format!("/missing-tirith-test-helper/{helper}"),
            );
        }
    }
    let destination = root.join(name);
    fs::write(&destination, hook).unwrap();
    destination
}

fn system_helper(helper: &str) -> PathBuf {
    let output = Command::new("sh")
        .args(["-c", "command -v \"$1\"", "sh", helper])
        .output()
        .unwrap();
    assert!(output.status.success(), "test needs {helper}");
    PathBuf::from(String::from_utf8(output.stdout).unwrap().trim())
}

#[test]
fn non_fhs_hooks_pin_all_helpers_and_create_private_captures() {
    for (family, shell) in shells() {
        let root = fixture();
        let bin = root.path().join("good bin");
        for helper in ["mktemp", "rm", "wc", "mkdir", "stty", "env", "sh", "bash"] {
            symlink(system_helper(helper), bin.join(helper)).unwrap();
        }
        let hook = non_fhs_hook(family, root.path());
        // Bash creates its capture files itself.
        let expected: &[&str] = if family == "bash" {
            &["RM", "WC"]
        } else {
            &["MKTEMP", "RM", "WC"]
        };
        let script = if family == "fish" {
            format!(
                r#"set -gx PATH {bin}; source {hook}
builtin printf 'PINS=%s|%s|%s\n' "$_TIRITH_MKTEMP_BIN" "$_TIRITH_RM_BIN" "$_TIRITH_WC_BIN"
builtin printf 'READY=%s\n' "$_TIRITH_V3_HELPERS_READY"
set -gx PATH /missing-after-source
set -l capture (_tirith_v3_new_capture_file)
test -f "$capture"; and test -O "$capture"; and not test -L "$capture"; or exit 1
_tirith_v3_remove_capture_files "$capture"; or exit 1
test ! -e "$capture"; or exit 1
builtin printf 'CAPTURE_OK\n'
"#,
                bin = quote(&bin),
                hook = quote(&hook),
            )
        } else {
            let capture_function = if family == "bash" {
                "_tirith_new_capture_file"
            } else {
                "_tirith_v3_new_capture_file"
            };
            let remove_function = if family == "bash" {
                "_tirith_remove_capture_file"
            } else {
                "_tirith_v3_remove_capture_files"
            };
            format!(
                r#"PATH={bin}; source {hook}
builtin printf 'PINS=%s|%s|%s\n' "$_TIRITH_MKTEMP_BIN" "$_TIRITH_RM_BIN" "$_TIRITH_WC_BIN"
PATH=/missing-after-source
capture="$({capture_function})" || exit 1
[[ -f "$capture" && -O "$capture" && ! -L "$capture" ]] || exit 1
{remove_function} "$capture" || exit 1
[[ ! -e "$capture" ]] || exit 1
builtin printf 'CAPTURE_OK\n'
"#,
                bin = quote(&bin),
                hook = quote(&hook),
            )
        };
        let output = run(&shell, family, root.path(), false, &script);
        let stdout = String::from_utf8_lossy(&output.stdout);
        for helper in expected {
            assert!(
                stdout.contains(&format!("{}/{}", bin.display(), helper.to_lowercase())),
                "{family}: {stdout}"
            );
        }
        assert!(stdout.contains("CAPTURE_OK"), "{family}: {stdout}");
        if family == "fish" {
            assert!(stdout.contains("READY=1"), "{family}: {stdout}");
        }
    }
}

fn count_fixture(root: &Path, wc: &str) -> PathBuf {
    let bin = root.join("good bin");
    for helper in ["mktemp", "rm", "env", "sh"] {
        symlink(system_helper(helper), bin.join(helper)).unwrap();
    }
    // Multicall binaries dispatch by basename. Keep the real wc off the stub PATH.
    symlink(system_helper("wc"), root.join("fixed/wc")).unwrap();
    executable(&bin.join("wc"), wc);
    bin
}

#[test]
fn receipt_checks_require_one_exact_pinned_line_and_byte_count() {
    // A recoverable first-line token must be discarded, never consumed, on
    // malformed output. Empty blocks and invalid tokens have nothing to retire.
    let cases = [
        ("allow", "consume"),
        ("warn", "consume"),
        ("block", ""),
        ("embedded_nul", ""),
        ("trailing_nul", "discard"),
        ("extra_line", "discard"),
        ("missing_lf", "discard"),
        ("block_with_token", "discard"),
        ("false_empty", "discard"),
        ("wrong_lines", "discard"),
        ("wrong_bytes", "discard"),
        ("split_number", "discard"),
        ("expression", "discard"),
        ("count_nul", "discard"),
        ("count_trailing_nul", "discard"),
        ("count_cr", "discard"),
        ("count_extra_lf", "discard"),
        ("count_missing_lf", "discard"),
        ("count_stderr", "discard"),
        ("count_failed", "discard"),
        ("count_interrupted", "discard"),
    ];
    // The first eight faults are in Tirith's own answer. zsh has to find them with
    // its own read as well. The others are faults of the `wc` program.
    let runs = shells()
        .into_iter()
        .filter(|(name, _)| *name != "bash")
        .flat_map(|(family, shell)| {
            let mut runs = vec![(family, shell.clone(), false)];
            if family == "zsh" {
                runs.push((family, shell, true));
            }
            runs
        });
    for (family, shell, own_calls) in runs {
        let cases = if own_calls { &cases[..8] } else { &cases[..] };
        let samples = cases
            .iter()
            .map(|(sample, _)| *sample)
            .collect::<Vec<_>>()
            .join(" ");
        let builtins = u8::from(own_calls);
        let root = fixture();
        let bin = count_fixture(
            root.path(),
            r#"printf 'wc:%s:%s\n' "$SAMPLE" "$*" >> "$HOME/calls"
printf 'private helper diagnostic\n' >&2
case "$SAMPLE" in
    warn) printf '\t 1 \t90  \t\n' ;;
    false_empty) printf '0 0\n' ;;
    wrong_lines) printf '2 90\n' ;;
    wrong_bytes) printf '1 89\n' ;;
    split_number) printf '1 9 0\n' ;;
    expression) printf '1 9*10\n' ;;
    count_nul) printf '1 90\n\0000' ;;
    count_trailing_nul) printf '1 90\n\000' ;;
    count_cr) printf '1 90\r\n' ;;
    count_extra_lf) printf '1 90\n\n' ;;
    count_missing_lf) printf '1 90' ;;
    count_stderr) printf '1 90\n' >&2 ;;
    count_failed) printf '1 90\n'; exit 7 ;;
    count_interrupted) printf '1 90\n'; kill -TERM "$$" ;;
    *) exec "$HOME/fixed/wc" "$@" ;;
esac"#,
        );
        executable(
            &bin.join("tirith"),
            r#"[ "$PPID" = "$_TIRITH_RECEIPT_SHELL_PID" ] || exit 71
case "$1" in
    check)
        printf 'checker:%s\n' "$SAMPLE" >&2
        case "$SAMPLE" in
            block) exit 1 ;;
            embedded_nul) printf 'TIRITH_EXECUTION_RECEIPT=%032d\000%031d\n' 0 0; exit 0 ;;
        esac
        printf 'TIRITH_EXECUTION_RECEIPT=%064d' 0
        case "$SAMPLE" in
            missing_lf) exit 0 ;;
            extra_line) printf '\n\n' ;;
            trailing_nul) printf '\n\000' ;;
            warn) printf '\n'; exit 2 ;;
            block_with_token|false_empty) printf '\n'; exit 1 ;;
            *) printf '\n' ;;
        esac ;;
    __execution-receipt)
        IFS= read -r token
        [ "$token" = "$(printf '%064d' 0)" ] || exit 72
        if [ "$2" = consume ]; then
            IFS= read -r cmd
            [ "$cmd" = 'printf inert' ] || exit 73
        fi
        printf '%s:%s\n' "$2" "$SAMPLE" >> "$HOME/calls" ;;
    *) exit 1 ;;
esac"#,
        );
        let bin = quote(&bin);
        let hook = quote(&non_fhs_hook(family, root.path()));
        let script = if family == "fish" {
            format!(
                r#"set -gx PATH {bin}; set -gx TMPDIR "$HOME"
source {hook}
set -gx PATH /missing-after-source
set -g _TIRITH_RECEIPT_PROTOCOL 3
set -g IFS 'T:190'
function commandline
    if test (count $argv) -eq 0
        builtin printf 'printf inert\n'
    else if test "$argv[1]" = -f
        builtin printf '%s:%s\n' "$SAMPLE" "$argv[2]"
    end
end
for sample in {samples}
    set -gx SAMPLE "$sample"
    _tirith_check_command
end
builtin true
"#
            )
        } else {
            format!(
                r#"PATH={bin}; export TMPDIR="$HOME"
source {hook}
PATH=/missing-after-source
[[ $_TIRITH_V3_BUILTINS == 1 ]] || exit 74
_TIRITH_V3_BUILTINS={builtins}
_TIRITH_RECEIPT_PROTOCOL=3
IFS='T:190'
setopt shwordsplit globsubst pipefail nocasematch
zle() {{ builtin printf '%s:%s\n' "$SAMPLE" "$1"; }}
export SAMPLE
for SAMPLE in {samples}; do
    BUFFER='printf inert'
    _tirith_accept_line
done
"#
            )
        };
        let output = run(&shell, family, root.path(), false, &script);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("private helper diagnostic"), "{family}");
        assert!(stderr.contains("checker:warn"), "{family}: {stderr}");
        assert!(stderr.contains("checker:block\n"), "{family}: {stderr}");
        assert_eq!(
            stderr.matches("invalid execution-receipt response").count(),
            cases.len() - 3,
            "{family}: {stderr}"
        );
        let mut calls = Vec::new();
        let mut editor = Vec::new();
        for &(sample, operation) in cases {
            if !own_calls {
                calls.push(format!("wc:{sample}:-lc"));
            }
            if !operation.is_empty() {
                calls.push(format!("{operation}:{sample}"));
            }
            let action = match (family, operation) {
                ("fish", "consume") => "execute",
                ("fish", _) => "repaint",
                (_, "consume") => ".accept-line",
                _ => "send-break",
            };
            editor.push(format!("{sample}:{action}"));
        }
        assert_eq!(
            fs::read_to_string(root.path().join("calls")).unwrap(),
            calls.join("\n") + "\n",
            "{family}: {stderr}"
        );
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            editor.join("\n") + "\n",
            "{family}: {stderr}"
        );
    }
}

#[test]
fn only_a_complete_session_probe_can_select_the_registration_identity() {
    const COMBINED: &str = "01234567-89ab-4cde-8f01-23456789abcd";
    const LEGACY: &str = "76543210-ba98-4edc-9012-dcba98765432";
    let mut candidates = shells();
    if !candidates
        .iter()
        .any(|(_, path)| path == Path::new("/bin/bash"))
    {
        candidates.push(("bash", PathBuf::from("/bin/bash")));
    }
    for (family, shell) in candidates {
        let root = fixture();
        let native = root.path().join("checker");
        let observer = r#"
protocol=TIRITH_EXECUTION_RECEIPT_PROTOCOL=3
case "$1:$2" in
  __execution-receipt:capability)
    shift 2
    if [ "$FAMILY" != bash ]; then [ "$1" = --require-cwd ] || exit 2; shift; fi
    if [ "$#" = 0 ]; then
      [ "$SAMPLE" = older ] || [ "$SAMPLE" = ignores ] || exit 2
      printf '%s\n' "$protocol"; exit 0
    fi
    [ "$*" = --new-session ] || exit 2
    reply="$protocol @COMBINED@"
    case "$SAMPLE" in
      older) exit 2 ;;
      bare|ignores) printf '%s\n' "$protocol" ;;
      failed) printf '%s\n' "$reply"; exit 1 ;;
      nul) printf '%s\000\n' "$reply" ;;
      trailing) printf '%s\n\000' "$reply" ;;
      variant) printf '%s 01234567-89ab-4cde-cf01-23456789abcd\n' "$protocol" ;;
      extra) printf '%s\n\n' "$reply" ;;
      short) printf '%s' "$reply" ;;
      version) printf '%s 01234567-89ab-1cde-8f01-23456789abcd\n' "$protocol" ;;
      uppercase) printf '%s 01234567-89AB-4cde-8f01-23456789abcd\n' "$protocol" ;;
      *) printf '%s\n' "$reply" ;;
    esac ;;
  __session-id:) printf '%s\n' '@LEGACY@' ;;
  env:snapshot) printf '%s\n' "$TIRITH_SESSION_ID" >> "$HOME/snapshot-$SAMPLE" ;;
  __execution-receipt:register)
    [ "$PPID" = "$6" ] || exit 1
    printf '%s\n' "$TIRITH_SESSION_ID" >> "$HOME/registrations"
    printf '%064d\n' 0
    [ "$SAMPLE" != refused ] ;;
esac"#;
        executable(
            &native,
            &observer
                .replace("@COMBINED@", COMBINED)
                .replace("@LEGACY@", LEGACY),
        );
        let hook = quote(&pty_support::embedded_hook(&format!(
            "{family}-hook.{family}"
        )));
        let source = format!("source {hook} --tirith-executable {}", quote(&native));
        let registrations = root.path().join("registrations");
        for sample in [
            "current",
            "older",
            "ignores",
            "refused",
            "bare",
            "failed",
            "nul",
            "trailing",
            "variant",
            "extra",
            "short",
            "version",
            "uppercase",
        ] {
            fs::write(&registrations, b"").unwrap();
            let script = if family == "fish" {
                format!(
                    r#"set -gx SAMPLE {sample}; set -gx FAMILY fish; set -gx TIRITH_SESSION_ID parent
set -gx TMPDIR "$HOME"; set -gx PATH /usr/bin /bin
{source}; {source}
builtin printf '%x %s %s\n' $fish_pid "$TIRITH_SESSION_ID" "$_TIRITH_RECEIPT_PROTOCOL"
"#
                )
            } else {
                format!(
                    r#"export SAMPLE={sample} FAMILY={family} TIRITH_SESSION_ID=parent TMPDIR="$HOME" PATH=/usr/bin:/bin
export TIRITH_BASH_MODE=enter; _TIRITH_TEST_SKIP_HEALTH=1
if [[ $FAMILY == zsh ]]; then setopt nocasematch; else shopt -s nocasematch; fi
{source}; {source}
builtin printf '%x %s %s\n' "$$" "$TIRITH_SESSION_ID" "$_TIRITH_RECEIPT_PROTOCOL"
"#
                )
            };
            let output = run(&shell, family, root.path(), true, &script);
            let stdout = String::from_utf8(output.stdout).unwrap();
            let (pid, actual) = stdout.trim_end().split_once(' ').unwrap();
            let combined = matches!(sample, "current" | "refused");
            let id = format!("{pid}-{}", if combined { COMBINED } else { LEGACY });
            let protocol = if matches!(sample, "current" | "older" | "ignores") {
                3
            } else {
                0
            };
            assert_eq!(actual, format!("{id} {protocol}"), "{shell:?} {sample}");
            // The asynchronous snapshot must observe the same final identity
            // as registration, not the inherited or provisional shell value.
            let snapshot = root.path().join(format!("snapshot-{sample}"));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                match fs::read_to_string(&snapshot) {
                    Ok(value) if value.ends_with('\n') => {
                        assert_eq!(value, format!("{id}\n"), "{shell:?} {sample}");
                        break;
                    }
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => panic!("{error}"),
                    _ => {}
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "snapshot: {shell:?} {sample}"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let attempts = fs::read_to_string(&registrations).unwrap();
            if combined || protocol == 3 {
                assert_eq!(attempts, format!("{id}\n"), "{shell:?} {sample}");
            } else {
                assert!(attempts.is_empty(), "{shell:?} {sample}");
            }
        }
    }
}

// Run the real registration and checker in the same interactive shell. A
// helper that omits the LF must be rejected before advertising v3, not on
// every subsequent Enter. The editor adapters record the requested action.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn receipt_count_framing_is_negotiated_before_the_first_submission() {
    let native = quote(&pty_support::tirith_bin());
    for (family, shell) in shells().into_iter().filter(|(name, _)| *name != "bash") {
        for sample in ["padded", "count_missing_lf"] {
            let root = fixture();
            let bin = count_fixture(
                root.path(),
                r#"counts=$("$HOME/fixed/wc" "$@") || exit 71
printf '%s\n' "$counts" >> "$HOME/counts"
case "$SAMPLE" in
    padded) printf '\t%s \t\n' "$counts" ;;
    count_missing_lf) printf '%s' "$counts" ;;
esac"#,
            );
            let bin = quote(&bin);
            let hook = quote(&non_fhs_hook(family, root.path()));
            let script = if family == "fish" {
                format!(
                    r#"set -gx PATH {bin}; set -gx TMPDIR "$HOME"
set -gx TIRITH_OFFLINE 1; set -gx SAMPLE {sample}
source {hook} --tirith-executable {native}
builtin printf 'STATUS:%s:%s\n' "$_TIRITH_RECEIPT_PROTOCOL" "$TIRITH_STATUS"
set -gx PATH /missing-after-source
function commandline
    if test (count $argv) -eq 0
        builtin printf 'printf inert\n'
    else
        builtin printf 'EDITOR:%s\n' "$argv[2]"
    end
end
_tirith_check_command
"#
                )
            } else {
                format!(
                    // A zsh without these modules has only the helper programs.
                    r#"PATH={bin}; export TMPDIR="$HOME" TIRITH_OFFLINE=1 SAMPLE={sample}
zmodload zsh/parameter && module_path=(/missing) || exit 75
source {hook} --tirith-executable {native}
builtin printf 'STATUS:%s:%s\n' "$_TIRITH_RECEIPT_PROTOCOL" "$TIRITH_STATUS"
PATH=/missing-after-source
zle() {{ builtin printf 'EDITOR:%s\n' "$1"; }}
BUFFER='printf inert'
_tirith_accept_line
"#
                )
            };
            let output = run(&shell, family, root.path(), true, &script);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let strict = sample == "padded";
            let status = if strict { "3:blocks" } else { "0:degraded" };
            let action = match (family, strict) {
                ("fish", _) => "execute",
                (_, true) => ".accept-line",
                (_, false) => "_tirith_original_accept_line",
            };
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!("STATUS:{status}\nEDITOR:{action}\n"),
                "{family} {sample}: {stderr}"
            );
            assert_eq!(
                stderr.contains("invalid protocol-v3 registration response"),
                !strict,
                "{family} {sample}: {stderr}"
            );
            assert!(!stderr.contains("unexpected exit code"), "{stderr}");
            let counts = fs::read_to_string(root.path().join("counts")).unwrap();
            let expected = if strict { "1 65 1 90" } else { "1 65" };
            assert!(
                counts.split_ascii_whitespace().eq(expected.split(' ')),
                "{family} {sample}: {counts}"
            );
        }
    }
}

fn every_bash() -> Vec<PathBuf> {
    let bash = pty_support::modern_bash().unwrap_or_else(|| system_helper("bash"));
    let mut candidates = vec![bash];
    let system = Path::new("/bin/bash");
    if system.is_file() && system != candidates[0] {
        candidates.push(system.to_owned());
    }
    candidates
}

#[test]
fn bash_byte_count_rejects_malformed_single_fields() {
    let root = fixture();
    let bin = root.path().join("good bin");
    executable(
        &bin.join("wc"),
        r#"case "$SAMPLE" in
    plain) printf '90\n' ;;
    padded) printf '\t 90 \t\n' ;;
    split_number) printf '9 0\n' ;;
    expression) printf '9*0\n' ;;
    nul) printf '90\000\n' ;;
    cr) printf '90\r\n' ;;
    extra_lf) printf '90\n\n' ;;
    count_missing_lf) printf '90' ;;
    failed) printf '90\n'; exit 7 ;;
esac"#,
    );
    let script = format!(
        r#"PATH={bin}; source {hook}
PATH=/missing-after-source
IFS='T:190'
: > "$HOME/single"
export SAMPLE
for SAMPLE in plain padded split_number expression nul cr extra_lf count_missing_lf failed; do
    if _tirith_read_byte_count "$HOME/single"; then
        builtin printf 'admitted:%s:%s\n' "$SAMPLE" "$byte_count"
    fi
done
"#,
        bin = quote(&bin),
        hook = quote(&non_fhs_hook("bash", root.path())),
    );
    for shell in every_bash() {
        let output = run(&shell, "bash", root.path(), false, &script);
        assert_eq!(output.stdout, b"admitted:plain:90\nadmitted:padded:90\n");
    }
}

/// Bash reads the answer of a check itself. `read` drops NUL bytes and accepts
/// a line without an end, so the answer is compared as a whole.
#[test]
fn bash_accepts_only_one_exact_answer_line() {
    let root = fixture();
    let script = format!(
        r#"source {hook}
PATH=/missing-after-source
IFS='T:190'
file="$HOME/answer"
builtin printf -v token '%064d' 0
receipt="TIRITH_EXECUTION_RECEIPT=$token" committed="TIRITH_COMMITTED_RECEIPT=$token"
shopt -s nocasematch
ask() {{ # NAME STATUS
    local rc=0
    _tirith_parse_v3_receipt_response "$file" "$2" || rc=$?
    case "$_TIRITH_PARSED_RECEIPT" in
        "$token") kept=token ;;
        committed|'') kept=$_TIRITH_PARSED_RECEIPT ;;
        *) kept=unexpected ;;
    esac
    builtin printf '%s:%s:%s\n' "$1" "$rc" "$kept"
}}
builtin printf '%s\n' "$receipt" >"$file"; ask allow 0; ask warn 2; ask block 1
builtin printf '%s' "$receipt" >"$file"; ask no_end 0
builtin printf '%s\n\n' "$receipt" >"$file"; ask extra_line 0
builtin printf '%s\n\0' "$receipt" >"$file"; ask nul_after 0
builtin printf '%s\0\n' "$receipt" >"$file"; ask nul_before_end 0
builtin printf 'TIRITH_\0%s\n' "${{receipt#TIRITH_}}" >"$file"; ask nul_inside 0
builtin printf '%s\r\n' "$receipt" >"$file"; ask cr 0
builtin printf 'tirith_execution_receipt=%s\n' "$token" >"$file"; ask lower_case 0
builtin printf '%s\n' "$committed" >"$file"; ask committed 0; ask committed_warn 2; ask committed_block 1
builtin printf '%s\n\0' "$committed" >"$file"; ask committed_nul 0
builtin printf '%s0\n' "$committed" >"$file"; ask committed_long 0
: >"$file"; ask empty 0; ask empty_block 1
shopt -q nocasematch || exit 73
"#,
        hook = quote(&pty_support::embedded_hook("bash-hook.bash")),
    );
    for shell in every_bash() {
        let output = run(&shell, "bash", root.path(), false, &script);
        assert_eq!(
            // Bash 3.2 ends a line at a NUL byte, later versions drop the byte.
            String::from_utf8_lossy(&output.stdout).replace("nul_inside:2:token", "nul_inside:2:"),
            "allow:0:token\nwarn:0:token\nblock:2:token\nno_end:2:token\n\
             extra_line:2:token\nnul_after:2:token\nnul_before_end:2:token\n\
             nul_inside:2:\ncr:2:\nlower_case:2:\ncommitted:0:committed\n\
             committed_warn:2:\ncommitted_block:2:\ncommitted_nul:2:\n\
             committed_long:2:\nempty:2:\nempty_block:1:\n",
            "{}",
            shell.display()
        );
    }
}

/// Bash creates its capture files without `mktemp`. A file is new, private and
/// named at random. An existing name is never opened, whatever it is.
#[test]
fn bash_creates_private_capture_files_and_never_opens_an_existing_name() {
    let root = fixture();
    let script = format!(
        r#"source {hook}
PATH=/usr/bin:/bin
export TMPDIR="$HOME/capture [z]*?'s"
mkdir "$TMPDIR" || exit 70
umask 000
for ((i=0; i<40; i++)); do
    first="" second=""
    _tirith_new_capture_file first second || exit 71
    [[ "$first" != "$second" && -f "$first" && -f "$second" && -O "$first" ]] || exit 72
    [[ "$(ls -l "$first" "$second" | cut -c1-10 | sort -u)" == -rw------- ]] || exit 73
done
[[ $(ls "$TMPDIR" | wc -l) -eq 80 && $(umask) == 0000 && $- != *C* ]] || exit 74
rm -f "$TMPDIR"/tmp*
# Variables of the user do not reach the names, whatever their attributes.
readonly letters=x mix=x
declare -i suffix
_tirith_new_capture_file first second && [[ "$first" != "$second" ]] || exit 85
rm -f "$first" "$second"
# Nor do they collide when nothing adds chance any more.
unset SRANDOM RANDOM
_tirith_new_capture_file first second && [[ "$first" != "$second" ]] || exit 86
rm -f "$first" "$second"
# With this value every name of this shell is the same one.
SRANDOM=$(( ((-74 * $$ - 74) % 65537 + 65537) % 65537 ))
_tirith_new_capture_file first && name="$first" && rm -f "$name" || exit 87
builtin printf kept >"$HOME/victim"
for kind in file link dangling fifo directory; do
    case $kind in
        file) builtin printf kept >"$name" ;;
        link) ln -s "$HOME/victim" "$name" ;;
        dangling) ln -s "$HOME/absent" "$name" ;;
        fifo) mkfifo "$name" ;;
        directory) mkdir "$name" ;;
    esac
    before="$(ls -ld "$name")"
    if made="$(_tirith_new_capture_file)"; then exit 75; fi
    first="" second=""
    if _tirith_new_capture_file first second; then exit 76; fi
    [[ -z "$made$first$second" && "$(ls -ld "$name")" == "$before" ]] || exit 77
    [[ $kind != file || "$(<"$name")" == kept ]] || exit 78
    rm -rf "$name"
done
[[ "$(<"$HOME/victim")" == kept && ! -e "$HOME/absent" ]] || exit 79
# One name is free, the second of the pair is not: the first file goes away.
if _tirith_new_capture_file first second; then exit 80; fi
[[ -z "$(ls -A "$TMPDIR")" ]] || exit 81
_tirith_new_capture_file first && [[ "$first" == "$name" ]] || exit 82
rm -f "$name"
chmod 500 "$TMPDIR"
if [[ $(id -u) -ne 0 ]] && _tirith_new_capture_file first; then exit 83; fi
chmod 700 "$TMPDIR"
for TMPDIR in relative "$HOME/absent" "$HOME/victim" "$HOME/"$'line\nend'; do
    if _tirith_new_capture_file first; then exit 84; fi
done
builtin printf done
"#,
        hook = quote(&pty_support::embedded_hook("bash-hook.bash")),
    );
    for shell in every_bash() {
        let output = run(&shell, "bash", root.path(), false, &script);
        assert_eq!(
            output.stdout,
            b"done",
            "{}: {}",
            shell.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        fs::remove_dir(root.path().join("capture [z]*?'s")).unwrap();
        fs::remove_file(root.path().join("victim")).unwrap();
    }
}

#[test]
fn missing_startup_capture_helpers_preserve_interactive_enter_bindings() {
    for (family, shell) in shells().into_iter().filter(|(name, _)| *name != "bash") {
        let root = fixture();
        let bin = root.path().join("good bin");
        let hook = non_fhs_hook(family, root.path());
        let script = if family == "fish" {
            format!(
                r#"set -gx PATH {bin}
bind \r 'commandline -f execute'
set -l before (bind \r | string collect)
source {hook}
set -l after (bind \r | string collect)
test "$before" = "$after"; or exit 1
functions -q _tirith_check_command; and exit 1
set -q _TIRITH_FISH_LOADED; and exit 1
builtin printf 'STATUS=%s\nENTER_UNCHANGED\n' "$TIRITH_STATUS"
"#,
                bin = quote(&bin),
                hook = quote(&hook),
            )
        } else {
            format!(
                r#"PATH={bin}
before="$widgets[accept-line]"
source {hook}
[[ "$before" == "$widgets[accept-line]" ]] || exit 1
(( $+functions[_tirith_accept_line] )) && exit 1
[[ -z "${{_TIRITH_ZSH_LOADED:-}}" ]] || exit 1
builtin printf 'STATUS=%s\nENTER_UNCHANGED\n' "$TIRITH_STATUS"
"#,
                bin = quote(&bin),
                hook = quote(&hook),
            )
        };
        let output = run(&shell, family, root.path(), true, &script);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("STATUS=off"), "{family}: {stdout}");
        assert!(stdout.contains("ENTER_UNCHANGED"), "{family}: {stdout}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("hooks disabled"),
            "{family}: expected an explicit startup warning"
        );
    }
}

// Drive the installed callbacks, including Bash's deferred delivery. Only the
// editor is substituted. The observers never log argv, stdin, or environment
// values. In the native case they exec the real program in place, so a
// successful receipt still requires the original interactive shell parent.
mod protected_framing {
    use super::*;

    fn enter_shells() -> impl Iterator<Item = (&'static str, PathBuf)> {
        shells().into_iter().filter(|(family, path)| {
            *family != "bash" || pty_support::bash_major_version(path).is_some_and(|v| v >= 5)
        })
    }

    const OBSERVER: &str = r#"
role=${0##*/}
fail() { printf '%s:%s\n' "$role" "$1" >> "$HOME/failure"; exit 87; }
event() { printf '%s\n' "$1" >> "$HOME/events"; }
case "$role:$1:$2" in
    tirith:check:*|tirith:__execution-receipt:consume|tirith:__execution-receipt:reconcile|tirith:__execution-receipt:discard)
        [ "$PPID" = "$FRAME_OWNER" ] || fail parent
        if [ "$SAMPLE" != legacy ]; then
            [ "$_TIRITH_RECEIPT_SHELL_PID" = "$FRAME_OWNER" ] || fail owner
            [ "$_TIRITH_RECEIPT_FAMILY" = "$FAMILY" ] || fail family
            [ "${#_TIRITH_RECEIPT_INSTANCE}" = 64 ] || fail capability
            [ "$SAMPLE" = native ] || [ "$_TIRITH_RECEIPT_INSTANCE" = '@INSTANCE@' ] || fail instance
        else
            [ -z "${_TIRITH_RECEIPT_INSTANCE+x}" ] || fail legacy
        fi ;;
    *) [ -z "${_TIRITH_RECEIPT_INSTANCE+x}" ] || fail exported ;;
esac
[ -z "${_TIRITH_UNRESOLVED_RECEIPT+x}${_TIRITH_UNRESOLVED_RECEIPT_CWD+x}" ] || fail inherited
case "$token$receipt_token$candidate_token$receipt_line$_TIRITH_CAPTURE_LINE$_TIRITH_PARSED_RECEIPT$_TIRITH_PENDING_RECEIPT" in
    *'@TOKEN@'*) fail token ;;
esac
for arg do
    case "$arg" in
        *'@TOKEN@'*|*'@INSTANCE@'*) fail argv ;;
        _TIRITH_RECEIPT_INSTANCE=*) [ "$role:$SAMPLE" = env:native ] || fail assignment ;;
        *'printf delivered'*) [ "$role:$1" = tirith:check ] || fail command ;;
    esac
done
case "$role" in
    ordinary) exit 0 ;;
    tirith)
        case "$1:$2" in
            __execution-receipt:register)
                [ "$PPID" = "$FRAME_OWNER" ] && [ "$6" = "$FRAME_OWNER" ] || fail registration
                printf 'register\n' >> "$HOME/registrations" ;;
            check:*) event check ;;
            __execution-receipt:consume|__execution-receipt:discard|__execution-receipt:reconcile)
                event "$2"
                if [ "$FAMILY" != bash ]; then
                    # The directory itself, and only its name once a retry may
                    # come from another directory.
                    if [ "$ACTIVE" = first ]; then
                        [ "$4" = . ] && [ . -ef "$FRAME_CWD" ] || fail cwd
                    else
                        [ "$4" = "$FRAME_CWD" ] || fail cwd
                    fi
                    [ "$3" = --cwd ] || fail cwd
                fi
                if [ "$2" = consume ]; then
                    for file in "$TMPDIR"/tmp*; do [ ! -e "$file" ] || fail cleanup; done
                fi ;;
        esac
        if [ "$SAMPLE" = native ]; then exec "$HOME/fixed/tirith" "$@"; fi
        case "$1:$2" in
            __session-id:*|env:snapshot) exit 0 ;;
            __execution-receipt:capability)
                printf 'TIRITH_EXECUTION_RECEIPT_PROTOCOL=3\n'
                [ "$SAMPLE" != legacy ] || exit 64 ;;
            __execution-receipt:register) printf '%s\n' '@INSTANCE@' ;;
            check:*)
                expected='check --approval-check --non-interactive --interactive --shell '
                if [ "$FAMILY" = fish ]; then expected=${expected}fish; else expected=${expected}posix; fi
                if [ "$SAMPLE" = legacy ]; then
                    [ "$*" = "$expected -- printf delivered" ] || fail legacy-flags
                    exit 0
                fi
                channel=$FAMILY
                [ "$channel" != bash ] || channel=bash-enter
                [ "$*" = "$expected --execution-receipt $channel -- printf delivered" ] || fail flags
                case "$SAMPLE" in
                    committed*)
                        [ "$_TIRITH_RECEIPT_COMMIT" = 1 ] || fail commit
                        case "$SAMPLE" in
                            committed_short) printf 'TIRITH_COMMITTED_RECEIPT=%063d\n' 0 ;;
                            committed_upper) printf 'TIRITH_COMMITTED_RECEIPT=A%063d\n' 0 ;;
                            *) printf 'TIRITH_COMMITTED_RECEIPT=%s\n' '@TOKEN@' ;;
                        esac
                        case "$SAMPLE" in
                            committed_note) printf 'tirith: a note from the commit\n' >&2 ;;
                            committed_extra) printf 'extra\n' ;;
                            committed_warn) exit 2 ;;
                            committed_block) exit 1 ;;
                        esac
                        exit 0 ;;
                esac
                printf 'TIRITH_EXECUTION_RECEIPT=%s\n' '@TOKEN@' ;;
            __execution-receipt:consume)
                IFS= read -r token || fail frame
                [ "$token" = '@TOKEN@' ] || fail token
                if IFS= read -r line; then fail newline; fi
                [ "$line" = 'printf delivered' ] || fail command
                [ "$SAMPLE" != recover ] || exit 7 ;;
            __execution-receipt:discard|__execution-receipt:reconcile)
                if IFS= read -r token; then fail newline; fi
                [ "$token" = '@TOKEN@' ] || fail token
                if [ "$SAMPLE" = recover ] && [ "$FAMILY" != bash ] && [ "$ACTIVE" = first ]; then exit 7; fi ;;
            *) fail unexpected ;;
        esac
        exit 0 ;;
esac
if [ -n "$ACTIVE" ]; then
    if [ "$role" = rm ]; then event "rm:$(($# - 2))"; else event "$role"; fi
    case "$role:$SAMPLE" in
        mktemp:partial|mktemp:duplicate|mktemp:hardlink|mktemp:symlink|mktemp:outside|mktemp:extra|mktemp:missing|mktemp:nul|mktemp:no_lf|mktemp:first_no_lf|mktemp:first_nul|mktemp:first_partial)
            if [ ! -e "$HOME/first" ]; then
                first=$("$HOME/fixed/mktemp" "$@") || fail creation
                printf '%s\n' "$first" > "$HOME/first"
                case "$SAMPLE" in
                    first_no_lf) printf '%s' "$first"; exit 0 ;;
                    first_nul) printf '%s\n\000' "$first"; exit 0 ;;
                    first_partial) printf '%s\n' "$first"; exit 7 ;;
                esac
                printf '%s\n' "$first"
                exit 0
            elif [ ! -e "$HOME/fault" ]; then
                : > "$HOME/fault"
                IFS= read -r first < "$HOME/first" || fail first
                next="${TMPDIR%/}/tmp00000001"
                case "$SAMPLE" in
                    first_no_lf|first_nul|first_partial) exec "$HOME/fixed/mktemp" "$@" ;;
                    partial) "$HOME/fixed/mktemp" "$@"; exit 7 ;;
                    extra) "$HOME/fixed/mktemp" "$@"; printf 'junk\n'; exit 0 ;;
                    nul) "$HOME/fixed/mktemp" "$@"; printf '\000'; exit 0 ;;
                    no_lf) next=$("$HOME/fixed/mktemp" "$@") || fail creation
                           printf '%s' "$next"; exit 0 ;;
                    duplicate) next=$first ;;
                    hardlink) "$HOME/fixed/ln" "$first" "$next" || fail link ;;
                    symlink) "$HOME/fixed/ln" -s "$HOME/unrelated" "$next" || fail link ;;
                    outside) next=$HOME/unrelated ;;
                    missing) : ;;
                esac
                printf '%s\n' "$next"
                exit 0
            fi ;;
        wc:failed_count) "$HOME/fixed/wc" "$@"; exit 7 ;;
        rm:stdout|rm:stderr|rm:residue)
            if [ "$#" = 4 ]; then
                [ -s "$3" ] && [ ! -s "$4" ] || fail streams
                if [ "$SAMPLE" = stdout ]; then good=$4; else good=$3; fi
                "$HOME/fixed/rm" -f -- "$good" || fail removal
                [ "$SAMPLE" = residue ] && exit 0
                exit 7
            fi ;;
    esac
fi
exec "$HOME/fixed/$role" "$@"
"#;

    const POSIX_DRIVER: &str = r#"
export FRAME_OWNER=$$ FRAME_CWD="$PWD" PATH="$HOME/good bin" TIRITH_OFFLINE=1
export TMPDIR="$HOME/capture [z]*?'s/" TIRITH_BASH_MODE=enter
_TIRITH_TEST_SKIP_HEALTH=1
if [[ $SAMPLE != native ]]; then
    export _TIRITH_UNRESOLVED_RECEIPT=foreign _TIRITH_UNRESOLVED_RECEIPT_CWD=foreign _TIRITH_RECEIPT_INSTANCE=foreign
    export _TIRITH_BASH_LOADED='' _TIRITH_ZSH_LOADED=''
fi
if [[ $FAMILY == zsh ]]; then trap ':' WINCH; fi
set -ax
source "$HOME/$FAMILY-hook.$FAMILY"
set +x
[[ $- == *a* ]] || exit 68
set +a
# zsh makes, reads and removes the capture files itself. The fault cases below
# belong to the helper programs, which stay its fallback.
if [[ $FAMILY == zsh ]]; then
    case $SAMPLE in
        native|allow|legacy|recover|committed*) ;;
        errreturn) setopt errreturn ;;
        no_module) zmodload -u zsh/system zsh/files || exit 67 ;;
        *) _TIRITH_V3_BUILTINS=0 ;;
    esac
fi
if [[ $SAMPLE == allow ]]; then source "$HOME/$FAMILY-hook.$FAMILY"; fi
if [[ $SAMPLE == legacy ]]; then [[ $_TIRITH_RECEIPT_PROTOCOL == 0 ]] || exit 69
else [[ $_TIRITH_RECEIPT_PROTOCOL == 3 ]] || exit 70; fi
export PATH="$HOME/shadow" ACTIVE=first
if [[ $FAMILY == bash ]]; then
    [[ $_TIRITH_BASH_MODE == enter ]] || exit 71
    READLINE_LINE='printf delivered'
    READLINE_POINT=${#READLINE_LINE}
    set -ax
    _tirith_enter
    if [[ $SAMPLE == committed_changed ]]; then cd "$HOME/fixed" || exit 74; fi
    _tirith_prompt_hook
else
    zle() {
        if [[ $1 == .accept-line || $1 == _tirith_original_accept_line ]]; then builtin printf delivered; fi
    }
    BUFFER='printf delivered'
    if [[ $SAMPLE == committed_changed ]]; then
        functions[real_counts]=$functions[_tirith_v3_counts_match]
        _tirith_v3_counts_match() { real_counts "$@" || return 1; BUFFER='printf other'; }
    fi
    set -ax
    _tirith_accept_line
fi
[[ $- == *a* && $- == *x* ]] || exit 72
set +ax
if [[ $SAMPLE == recover && $FAMILY == zsh ]]; then
    source "$HOME/zsh-hook.zsh"
    [[ -n $_TIRITH_UNRESOLVED_RECEIPT && $_TIRITH_UNRESOLVED_RECEIPT_CWD == "$FRAME_CWD" ]] || exit 73
    cd "$HOME/fixed" || exit 74
    ACTIVE=retry
    _tirith_unresolved_receipt_cleanup || exit 75
    [[ -z ${_TIRITH_UNRESOLVED_RECEIPT:-} && -z ${_TIRITH_UNRESOLVED_RECEIPT_CWD:-} ]] || exit 76
fi
unset ACTIVE
command "$HOME/good bin/ordinary"
"#;

    const FISH_DRIVER: &str = r#"
set -gx FRAME_OWNER $fish_pid; set -gx FRAME_CWD "$PWD"
set -gx PATH "$HOME/good bin"; set -gx TIRITH_OFFLINE 1
set -gx TMPDIR "$HOME/capture [z]*?'s/"
if test "$SAMPLE" != native
    set -gx _TIRITH_UNRESOLVED_RECEIPT foreign
    set -gx _TIRITH_UNRESOLVED_RECEIPT_CWD foreign
    set -gx _TIRITH_RECEIPT_INSTANCE foreign
    set -gx _TIRITH_FISH_LOADED ""
end
set -g fish_trace 1
source "$HOME/fish-hook.fish"
set -e fish_trace
if test "$SAMPLE" = allow; source "$HOME/fish-hook.fish"; end
if test "$SAMPLE" = legacy
    test $_TIRITH_RECEIPT_PROTOCOL = 0; or exit 69
else
    test $_TIRITH_RECEIPT_PROTOCOL = 3; or exit 70
end
set -gx PATH "$HOME/shadow"; set -gx ACTIVE first
function commandline
    if test (count $argv) -eq 0
        if set -q CHANGED; builtin printf 'printf other\n'; else; builtin printf 'printf delivered\n'; end
    else if test "$argv[2]" = execute
        builtin printf delivered
    end
end
if test "$SAMPLE" = committed_changed
    functions -c _tirith_v3_counts_match real_counts
    function _tirith_v3_counts_match
        real_counts $argv; or return 1
        set -g CHANGED 1
    end
end
set -g fish_trace 1
_tirith_check_command
test "$fish_trace" = 1; or exit 72
set -e fish_trace
if test "$SAMPLE" = recover
    source "$HOME/fish-hook.fish"
    test -n "$_TIRITH_UNRESOLVED_RECEIPT"; and test "$_TIRITH_UNRESOLVED_RECEIPT_CWD" = "$FRAME_CWD"; or exit 73
    cd "$HOME/fixed"; or exit 74
    set -gx ACTIVE retry
    _tirith_unresolved_receipt_cleanup; or exit 75
    test -z "$_TIRITH_UNRESOLVED_RECEIPT"; and test -z "$_TIRITH_UNRESOLVED_RECEIPT_CWD"; or exit 76
end
set -e ACTIVE
command "$HOME/good bin/ordinary"
"#;

    fn submit(family: &str, shell: &Path, sample: &str) -> Vec<String> {
        let fixture = fixture();
        let root = fixture.path();
        let captures = root.join("capture [z]*?'s");
        fs::create_dir(&captures).unwrap();
        fs::write(root.join("unrelated"), b"").unwrap();
        fs::write(root.join("events"), b"").unwrap();
        fs::write(root.join("registrations"), b"").unwrap();
        non_fhs_hook(family, root);
        let instance = "c".repeat(64);
        let token = "d".repeat(64);
        let observer = OBSERVER
            .replace("@INSTANCE@", &instance)
            .replace("@TOKEN@", &token);
        let bin = root.join("good bin");
        executable(&bin.join("tirith"), &observer);
        fs::hard_link(bin.join("tirith"), bin.join("ordinary")).unwrap();
        static TOOLS: std::sync::LazyLock<[(&str, PathBuf); 6]> = std::sync::LazyLock::new(|| {
            ["mktemp", "rm", "wc", "sh", "env", "ln"].map(|name| (name, system_helper(name)))
        });
        for (name, path) in TOOLS.iter() {
            symlink(path, root.join("fixed").join(name)).unwrap();
            fs::hard_link(bin.join("tirith"), bin.join(name)).unwrap();
        }
        for name in ["mktemp", "rm", "wc", "sh", "env", "tirith"] {
            executable(
                &root.join("shadow").join(name),
                "printf 'shadow\\n' >> \"$HOME/failure\"; exit 87",
            );
        }
        symlink(pty_support::tirith_bin(), root.join("fixed/tirith")).unwrap();
        let script = if family == "fish" {
            format!("set -gx SAMPLE {sample}; set -gx FAMILY fish\n{FISH_DRIVER}")
        } else {
            format!("export SAMPLE={sample} FAMILY={family}\n{POSIX_DRIVER}")
        };
        let output = run(shell, family, root, true, &script);
        let events = fs::read_to_string(root.join("events")).unwrap();
        let context = format!("{family} {sample}: {events}");
        assert!(
            !root.join("failure").exists(),
            "{context}: {:?}",
            fs::read_to_string(root.join("failure"))
        );
        assert_eq!(
            fs::read_to_string(root.join("registrations")).unwrap(),
            if sample == "legacy" { "" } else { "register\n" },
            "{context}"
        );
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(
                !text.contains(&instance) && !text.contains(&token),
                "{context}: traced receipt"
            );
        }
        let delivered = matches!(
            sample,
            "native"
                | "allow"
                | "legacy"
                | "no_module"
                | "helpers"
                | "errreturn"
                | "committed"
                | "committed_note"
        );
        assert_eq!(
            output.stdout,
            if delivered {
                b"delivered".as_slice()
            } else {
                b""
            },
            "{context}"
        );
        let notes = String::from_utf8_lossy(&output.stderr);
        for (when, note) in [
            ("committed_note", "tirith: a note from the commit"),
            ("committed_changed", " changed after receipt commit"),
        ] {
            assert_eq!(notes.contains(note), sample == when, "{context}: {notes}");
        }
        assert!(
            fs::read(root.join("unrelated")).unwrap().is_empty(),
            "{context}"
        );
        let remaining: Vec<_> = fs::read_dir(captures)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        if matches!(sample, "stdout" | "stderr" | "residue") {
            assert_eq!(remaining.len(), 1, "{context}");
            let capture = fs::symlink_metadata(&remaining[0]).unwrap();
            assert!(capture.is_file(), "{context}");
            assert_eq!(capture.permissions().mode() & 0o777, 0o600, "{context}");
            assert_eq!(
                capture.len(),
                if sample == "stdout" { 90 } else { 0 },
                "{context}"
            );
        } else {
            assert!(remaining.is_empty(), "{context}: {remaining:?}");
        }
        events.lines().map(str::to_owned).collect()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn profile(previous: bool) {
        for (family, shell) in enter_shells() {
            let events = submit(family, &shell, "native");
            let expected = match (family, previous) {
                ("bash", true) => "mktemp mktemp check rm:1 wc rm:1 consume",
                ("zsh", true) => "mktemp mktemp check wc rm:2 env consume",
                ("fish", true) => "sh mktemp sh mktemp check wc rm:2 env consume",
                ("fish", false)
                    if Command::new(&shell)
                        .arg("--version")
                        .output()
                        .unwrap()
                        .stdout
                        .starts_with(b"fish, version 3.5.") =>
                {
                    "sh mktemp mktemp sh check wc rm:2"
                }
                ("fish", false) => "sh mktemp mktemp check wc rm:2",
                ("zsh", false) => "check",
                ("bash", false) => "check rm:2",
                _ => unreachable!(),
            };
            assert_eq!(events.join(" "), expected, "{family}");
            // Count completed capture/receipt images only. An exec of env and
            // its target are two images, not two independent shell children.
            eprintln!(
                "TIRITH_SHELL_FRAMING stage={} family={family} images={} sequence={}",
                if previous { "before" } else { "after" },
                events.len(),
                events.join(",")
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn protected_enter_launches() {
        profile(false);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    #[ignore = "run against the previous paired TIRITH_CERTIFY_BINARY and TIRITH_CERTIFY_HOOK_DIR"]
    fn previous_protected_enter_launches() {
        assert!(std::env::var_os("TIRITH_CERTIFY_HOOK_DIR").is_some());
        profile(true);
    }

    #[test]
    fn private_owner_scope_and_recovery_never_replay() {
        for (family, shell) in enter_shells() {
            for sample in ["allow", "legacy", "recover"] {
                let events = submit(family, &shell, sample);
                let operations: Vec<_> = events
                    .iter()
                    .map(String::as_str)
                    .filter(|op| {
                        matches!(*op, "check" | "consume" | "discard" | "reconcile" | "env")
                    })
                    .collect();
                let expected = match sample {
                    "legacy" => "check",
                    "allow" => "check consume",
                    _ if family == "bash" => "check consume reconcile",
                    _ => "check consume reconcile discard reconcile",
                };
                assert_eq!(operations.join(" "), expected, "{family} {sample}");
            }
        }
    }

    /// The check spends its own receipt only for an allowed command, on
    /// request, and as long as it has nothing to say. Anything else arms the
    /// receipt for the hook, as an older hook always gets it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn only_a_silent_allowed_check_commits_its_own_receipt() {
        let Some(zsh) = pty_support::zsh_bin() else {
            return;
        };
        let fixture = fixture();
        let root = fixture.path();
        fs::remove_file(root.join("good bin/tirith")).unwrap();
        symlink(pty_support::tirith_bin(), root.join("good bin/tirith")).unwrap();
        let policy = root.join(".tirith");
        fs::create_dir(&policy).unwrap();
        fs::create_dir(root.join(".git")).unwrap();
        fs::create_dir(root.join("kept")).unwrap();
        let hook = quote(&pty_support::embedded_hook("zsh-hook.zsh"));
        let script = format!(
            r#"export TIRITH_OFFLINE=1 PATH="$HOME/good bin:$PATH"
source {hook}
[[ $_TIRITH_RECEIPT_PROTOCOL == 3 ]] || exit 70
ask() {{ # NAME REQUEST CHANNEL STDERR COMMAND
  local name=$1 request=$2 channel=$3 to=$4 line kind spent; shift 4
  _TIRITH_HOOK=1 _TIRITH_RECEIPT_COMMIT=$request _TIRITH_RECEIPT_INSTANCE=$_TIRITH_RECEIPT_INSTANCE \
    _TIRITH_RECEIPT_SHELL_PID=$_TIRITH_RECEIPT_SHELL_PID _TIRITH_RECEIPT_FAMILY=$_TIRITH_RECEIPT_FAMILY \
    command "$_TIRITH_BIN" check --approval-check --non-interactive --interactive --shell posix \
    --execution-receipt $channel -- "$1" >"$HOME/answer" 2>>$to
  IFS= read -r line <"$HOME/answer"
  # A later receipt may reclaim this one, so keep what the test reads.
  [[ $name != silent ]] || cp -R "$HOME/answer" "$XDG_STATE_HOME/tirith/sessions/execution-receipts" "$HOME/kept/"
  kind=${{line%%=*}}
  # A spent receipt authorizes nothing. An armed one still works exactly once.
  if _tirith_receipt_call consume "${{line#*=}}" "$PWD" "$1" 2>/dev/null; then spent=no; else spent=yes; fi
  print -r -- "$name ${{kind:-none}} spent=$spent"
}}
: >"$HOME/empty1"; ask silent 1 zsh "$HOME/empty1" 'printf fine'
: >"$HOME/empty2"; ask not_asked 0 zsh "$HOME/empty2" 'printf fine'
print earlier >"$HOME/used"; ask earlier_message 1 zsh "$HOME/used" 'printf fine'
ask no_file 1 zsh /dev/null 'printf fine'
: >"$HOME/empty3"; ask warned 1 zsh "$HOME/empty3" 'curl -sI https://bit.ly/abc123'
: >"$HOME/empty4"; ask blocked 1 zsh "$HOME/empty4" 'curl https://example.com/install.sh | sh'
print -r -- 'fail_mode: {{broken' >"$HOME/.tirith/policy.yaml"
: >"$HOME/empty5"; ask bad_policy 1 zsh "$HOME/empty5" 'printf fine'
[[ -s $HOME/empty5 ]] && print -r -- told
"#
        );
        let output = run(&zsh, "zsh", root, true, &script);
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "silent TIRITH_COMMITTED_RECEIPT spent=yes\n\
             not_asked TIRITH_EXECUTION_RECEIPT spent=no\n\
             earlier_message TIRITH_EXECUTION_RECEIPT spent=no\n\
             no_file TIRITH_EXECUTION_RECEIPT spent=no\n\
             warned TIRITH_EXECUTION_RECEIPT spent=no\n\
             blocked none spent=yes\n\
             bad_policy none spent=yes\n\
             told\n",
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // The answer names the receipt that was committed, not just any refusal.
        let answer = fs::read_to_string(root.join("kept/answer")).unwrap();
        let token = answer
            .strip_prefix("TIRITH_COMMITTED_RECEIPT=")
            .and_then(|rest| rest.strip_suffix('\n'))
            .unwrap();
        let receipt = receipts(&root.join("kept/execution-receipts"))
            .into_iter()
            .find(|(name, _)| *name == format!("{:x}.json", Sha256::digest(token)))
            .expect("committed receipt")
            .1;
        assert_eq!(receipt["state"]["status"], "acknowledged");
        assert_eq!(receipt["state"]["outcome"]["status"], "committed");
    }

    fn receipts(directory: &Path) -> Vec<(String, serde_json::Value)> {
        fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .map(|path| {
                (
                    path.file_name().unwrap().to_str().unwrap().to_owned(),
                    serde_json::from_slice(&fs::read(&path).unwrap()).unwrap(),
                )
            })
            .collect()
    }

    /// Ctrl-C or a closed terminal can end the check at any moment. A receipt
    /// between its durable steps would then stay for good: the shell does not
    /// know its token, and cleanup never removes an unfinished consumption.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn an_interrupted_check_leaves_no_unfinished_consumption() {
        let Some(zsh) = pty_support::zsh_bin() else {
            return;
        };
        let fixture = fixture();
        let root = fixture.path();
        fs::remove_file(root.join("good bin/tirith")).unwrap();
        symlink(pty_support::tirith_bin(), root.join("good bin/tirith")).unwrap();
        let hook = quote(&pty_support::embedded_hook("zsh-hook.zsh"));
        // The first run is left alone and gives the length of the others. It is
        // often the slowest, so every run that ends before its signal shortens
        // the estimate. The last one is left alone too: its receipt is still
        // there, for no later run removes it.
        let script = format!(
            r#"export TIRITH_OFFLINE=1 PATH="$HOME/good bin:$PATH"
source {hook}
[[ $_TIRITH_RECEIPT_PROTOCOL == 3 ]] || exit 70
zmodload zsh/datetime
float began pause took length=0
integer i ended=0 finished=0
for (( i = 0; i <= 41; i++ )); do
  : >"$HOME/err"
  began=$EPOCHREALTIME
  _TIRITH_HOOK=1 _TIRITH_RECEIPT_COMMIT=1 _TIRITH_RECEIPT_INSTANCE=$_TIRITH_RECEIPT_INSTANCE \
    _TIRITH_RECEIPT_SHELL_PID=$_TIRITH_RECEIPT_SHELL_PID _TIRITH_RECEIPT_FAMILY=$_TIRITH_RECEIPT_FAMILY \
    command "$_TIRITH_BIN" check --approval-check --non-interactive --interactive --shell posix \
    --execution-receipt zsh -- 'printf fine' >"$HOME/answer" 2>"$HOME/err" &
  if (( i > 0 && i <= 40 )); then
    # The commit is the second half of the check.
    # A check can be over in 15 ms, and zsh sleeps in steps of 10.
    pause=$(( length * (0.4 + 0.6 * i / 40) ))
    while (( EPOCHREALTIME - began < pause )); do :; done
    kill -TERM $! 2>/dev/null
  fi
  if wait $!; then
    took=$(( EPOCHREALTIME - began ))
    (( ++finished ))
    if (( i == 0 || took < length )); then length=$took; fi
  else
    (( $? == 143 )) || exit 71
    (( ++ended ))
  fi
done
print -r -- "$ended $finished"
"#
        );
        let output = run(&zsh, "zsh", root, true, &script);
        let counts = String::from_utf8_lossy(&output.stdout);
        let mut counts = counts.split_whitespace().map(|n| n.parse::<u32>().unwrap());
        let (ended, finished) = (counts.next().unwrap(), counts.next().unwrap());
        assert_eq!(ended + finished, 42);
        assert!(
            ended >= 5 && finished >= 2,
            "{ended} ended, {finished} finished"
        );
        let states: Vec<_> = receipts(&root.join("state/tirith/sessions/execution-receipts"))
            .iter()
            .map(|(_, receipt)| receipt["state"]["status"].as_str().unwrap().to_owned())
            .collect();
        assert!(states.iter().any(|state| state == "acknowledged"));
        assert!(
            !states.iter().any(|state| state == "consuming"),
            "{states:?}"
        );
    }

    /// The check consumed the receipt itself. The shell still accepts only the
    /// exact answer for the unchanged line, and never starts a second operation.
    #[test]
    fn a_committed_answer_needs_no_second_start() {
        for (family, shell) in enter_shells() {
            for sample in [
                "committed",
                "committed_note",
                "committed_changed",
                "committed_warn",
                "committed_block",
                "committed_extra",
                "committed_short",
                "committed_upper",
            ] {
                let events = submit(family, &shell, sample);
                let operations: Vec<_> = events
                    .iter()
                    .filter(|op| {
                        matches!(op.as_str(), "check" | "consume" | "discard" | "reconcile")
                    })
                    .collect();
                assert_eq!(operations, ["check"], "{family} {sample}");
            }
        }
    }

    /// A command can unload a zsh module. The next check then uses the pinned
    /// helpers, exactly like a zsh that has no such module.
    #[test]
    fn zsh_without_its_own_calls_uses_the_pinned_helpers() {
        for (family, shell) in enter_shells().filter(|(family, _)| *family == "zsh") {
            for sample in ["no_module", "helpers"] {
                assert_eq!(
                    submit(family, &shell, sample).join(" "),
                    "mktemp mktemp check wc rm:2 consume",
                    "{sample}"
                );
            }
        }
    }

    /// `setopt errreturn` ends a function at its first failing command. The end
    /// of a capture file is not a failure.
    #[test]
    fn zsh_errreturn_still_delivers_an_allowed_command() {
        for (family, shell) in enter_shells().filter(|(family, _)| *family == "zsh") {
            assert_eq!(
                submit(family, &shell, "errreturn").join(" "),
                "check consume"
            );
        }
    }

    /// Bash has no `mktemp` answer to distrust: see
    /// `bash_creates_private_capture_files_and_never_opens_an_existing_name`.
    #[test]
    fn invalid_capture_pairs_are_rolled_back_before_check() {
        for (family, shell) in enter_shells().filter(|(family, _)| *family != "bash") {
            for sample in [
                "partial",
                "duplicate",
                "hardlink",
                "symlink",
                "outside",
                "extra",
                "missing",
                "nul",
                "no_lf",
            ] {
                let events = submit(family, &shell, sample);
                assert!(
                    events.iter().filter(|e| *e == "mktemp").count() >= 2,
                    "{family} {sample}"
                );
                assert!(!events.iter().any(|e| e == "check"), "{family} {sample}");
            }
        }
    }

    #[test]
    fn invalid_first_capture_cannot_borrow_the_second_frame() {
        for (family, shell) in enter_shells().filter(|(family, _)| *family != "bash") {
            for sample in ["first_no_lf", "first_nul", "first_partial"] {
                // Some shells stop before calling mktemp a second time.
                // submit also requires complete rollback of every creation.
                let events = submit(family, &shell, sample);
                assert!(events.iter().any(|e| e == "mktemp"), "{family} {sample}");
                assert!(!events.iter().any(|e| e == "check"), "{family} {sample}");
            }
        }
    }

    #[test]
    fn either_capture_cleanup_failure_retires_without_delivery() {
        for (family, shell) in enter_shells() {
            for sample in ["stdout", "stderr", "residue", "failed_count"] {
                // Bash checks the answer itself, so there is no count to fail.
                if family == "bash" && sample == "failed_count" {
                    continue;
                }
                let events = submit(family, &shell, sample);
                let operations: Vec<_> = events
                    .iter()
                    .map(String::as_str)
                    .filter(|op| {
                        matches!(
                            *op,
                            "check" | "wc" | "rm:2" | "consume" | "discard" | "reconcile"
                        )
                    })
                    .collect();
                let expected: &[&str] = if family == "bash" {
                    &["check", "rm:2", "discard"]
                } else {
                    &["check", "wc", "rm:2", "discard"]
                };
                assert_eq!(operations, expected, "{family} {sample}");
            }
        }
    }
}

/// A pinned binary older than the hooks (the hooks support one: they fall
/// back to the legacy flow when the receipt capability probe fails) must keep
/// its own protection. 0.4.1 reads an unknown `check` flag before `--` as the
/// start of the checked command and allows `curl ... | sh`, and rejects one on
/// `paste` as a usage error, so the bash and zsh hooks report their
/// interactive-comments option only through `_TIRITH_INTERACTIVE_COMMENTS`,
/// which an older binary ignores: never as a flag, and on every `check` and
/// `paste` call.
#[test]
fn hooks_report_comment_recognition_without_a_new_flag() {
    let lib = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/shell/lib");
    for hook in ["zsh-hook.zsh", "bash-hook.bash"] {
        let source = fs::read_to_string(lib.join(hook)).expect("read hook");
        assert!(
            !source.contains("--no-interactive-comments"),
            "{hook}: an older binary rejects or misreads this flag"
        );
        // Logical commands: continuation lines joined.
        let mut commands = Vec::new();
        let mut current = String::new();
        for line in source.lines() {
            match line.strip_suffix('\\') {
                Some(head) => current.push_str(head),
                None => {
                    current.push_str(line);
                    commands.push(std::mem::take(&mut current));
                }
            }
        }
        let calls: Vec<&String> = commands
            .iter()
            .filter(|command| {
                command.contains("\"$_TIRITH_BIN\" check ")
                    || command.contains("\"$_TIRITH_BIN\" paste ")
            })
            .collect();
        assert!(calls.len() >= 4, "{hook}: {calls:#?}");
        for call in calls {
            assert!(
                call.contains("_TIRITH_INTERACTIVE_COMMENTS=\"$comment_reading\""),
                "{hook}: a check or paste call must report the option: {call}"
            );
        }
    }
}
