#[cfg(unix)]
use libc;
use std::path::{Path, PathBuf};

use crate::assets;

fn posix_single_quote(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

fn powershell_single_quote(path: &str) -> String {
    if path.is_ascii() && !path.contains(char::is_control) {
        return format!("'{}'", path.replace('\'', "''"));
    }
    // A Windows PowerShell 5.1 profile without a BOM uses the local code
    // page. Keep inserted text ASCII without changing the user's encoding.
    // This also keeps smart quotes and newlines out of the script grammar.
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(path);
    format!("([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')))")
}

/// The text of a literal that [`powershell_single_quote`] wrote.
pub(super) fn powershell_literal_text(literal: &str) -> Option<String> {
    use base64::Engine as _;
    if let Some(encoded) = literal
        .strip_prefix("([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('")
        .and_then(|rest| rest.strip_suffix("')))"))
    {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?;
        return String::from_utf8(bytes).ok();
    }
    let quoted = literal.strip_prefix('\'')?.strip_suffix('\'')?;
    Some(quoted.replace("''", "'"))
}

pub(super) fn powershell_path_literal(path: &Path) -> Result<String, String> {
    let text = path
        .to_str()
        .filter(|_| path.is_absolute())
        .ok_or("PowerShell requires an absolute UTF-8 path")?;
    // canonicalize() returns a verbatim path on Windows. Windows PowerShell
    // cannot reliably invoke that syntax. Only shorten an identical DOS path.
    #[cfg(windows)]
    let text = if let Some(dos) = text.strip_prefix(r"\\?\") {
        let canonical = path
            .canonicalize()
            .map_err(|_| "cannot verify the native PowerShell path")?;
        if !Path::new(dos).is_absolute() || std::fs::canonicalize(dos).ok() != Some(canonical) {
            return Err("PowerShell cannot represent the selected path without ambiguity".into());
        }
        dos
    } else {
        text
    };
    Ok(powershell_single_quote(text))
}

fn fish_single_quote(path: &str) -> String {
    // Fish interprets backslash escapes inside single quotes, unlike POSIX
    // shells. Escape backslashes before apostrophes to preserve exact bytes.
    format!("'{}'", path.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn receipt_hook(shell: &str) -> Option<(&'static str, &'static str)> {
    match shell {
        "bash" => Some(("bash-hook.bash", assets::BASH_HOOK)),
        "zsh" => Some(("zsh-hook.zsh", assets::ZSH_HOOK)),
        "fish" => Some(("fish-hook.fish", assets::FISH_HOOK)),
        _ => None,
    }
}

/// Offer a version handoff before sourcing. Only newly initialized hook code
/// consumes it; a successful double-source return cannot relabel older functions.
/// An external bundle must match the embedded bytes to receive a known version.
pub(crate) fn integration_stamp(shell: &str, hook_dir: &Path) -> String {
    let (file, expected) = match shell {
        "powershell" | "pwsh" => ("powershell-hook.ps1", assets::POWERSHELL_HOOK),
        "nushell" | "nu" => ("nushell-hook.nu", assets::NUSHELL_HOOK),
        _ => match receipt_hook(shell) {
            Some(hook) => hook,
            None => return String::new(),
        },
    };
    let matches = matches_embedded_hook(&hook_dir.join("lib").join(file), expected);
    let version = if matches == Some(true) {
        env!("CARGO_PKG_VERSION")
    } else {
        "unknown"
    };
    integration_handoff(shell, version)
}

// A readable custom script can differ in length. An absent, unreadable or
// non-regular file is not an alternate implementation to source.
fn matches_embedded_hook(path: &Path, expected: &str) -> Option<bool> {
    use std::io::Read as _;
    use tirith_core::util::{open_regular_capped, OpenRegularError};
    let mut file = match open_regular_capped(path, expected.len() as u64) {
        Ok(file) => file,
        Err(OpenRegularError::TooLarge) => return Some(false),
        Err(_) => return None,
    };
    let mut remaining = expected.as_bytes();
    let mut chunk = [0; 8192];
    loop {
        let len = file.read(&mut chunk).ok()?;
        if len == 0 {
            return Some(remaining.is_empty());
        }
        let Some(rest) = remaining.strip_prefix(&chunk[..len]) else {
            return Some(false);
        };
        remaining = rest;
    }
}

pub(crate) fn integration_handoff(shell: &str, version: &str) -> String {
    match shell {
        "fish" => format!("set -g _TIRITH_INIT_VERSION '{version}'"),
        "powershell" | "pwsh" => format!("$global:_TIRITH_INIT_VERSION = '{version}'"),
        "nushell" | "nu" => format!("$env._TIRITH_INIT_VERSION = \"{version}\""),
        "bash" | "zsh" => format!("_TIRITH_INIT_VERSION='{version}'"),
        _ => String::new(),
    }
}

pub(crate) fn integration_handoff_cleanup(shell: &str) -> &'static str {
    match shell {
        "fish" => "set -e _TIRITH_INIT_VERSION",
        "powershell" | "pwsh" => "$global:_TIRITH_INIT_VERSION = $null",
        "nushell" | "nu" => "hide-env --ignore-errors _TIRITH_INIT_VERSION",
        "bash" | "zsh" => "unset _TIRITH_INIT_VERSION",
        _ => "",
    }
}

fn native_hook_source_line(shell: &str, hook: &Path, executable: &Path) -> Result<String, String> {
    let hook = hook
        .to_str()
        .ok_or_else(|| "shell hook path is not valid UTF-8".to_string())?;
    let quote = if shell == "fish" {
        fish_single_quote
    } else {
        posix_single_quote
    };
    // Native Windows paths do not satisfy the POSIX hooks' absolute-path
    // contract. Strict receipts are unavailable there, so preserve each
    // shell's existing PATH resolution instead of passing a native path.
    if !cfg!(unix) {
        return Ok(format!("source {}", quote(hook)));
    }
    let executable = executable
        .to_str()
        .ok_or_else(|| "native executable path is not valid UTF-8".to_string())?;
    Ok(format!(
        "source {} --tirith-executable {}",
        quote(hook),
        quote(executable)
    ))
}

/// Render an exact Nushell string literal. Nushell's single-quoted strings do
/// not support embedded apostrophes or escapes, so paths are always emitted as
/// double-quoted literals with every special/control character encoded.
pub(crate) fn nushell_string_literal(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            control if control.is_control() => {
                use std::fmt::Write as _;
                write!(quoted, "\\u{{{:x}}}", control as u32)
                    .expect("writing to a String cannot fail");
            }
            ordinary => quoted.push(ordinary),
        }
    }
    quoted.push('"');
    quoted
}

/// Warn if another `tirith` binary shadows us on PATH.
fn check_path_shadow() -> Option<String> {
    let shadows = super::find_shadow_binaries();
    if shadows.is_empty() {
        return None;
    }
    let our_exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "unknown".into());
    Some(format!(
        "tirith: WARNING: '{}' may shadow this binary ({})\n\
         tirith: This may be a different package (e.g. pip-installed).\n\
         tirith: Run '{}' to inspect these installations before removing anything.",
        shadows[0],
        our_exe,
        super::tirith_path_lookup_command(),
    ))
}

/// How long to suppress a repeat PATH-shadow warning. `eval "$(tirith init)"`
/// runs on every new shell, so without this the warning would print every time.
const SHADOW_WARN_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// True when the shadow warning hasn't fired in the last 24h (or ever). Cheap
/// marker stat — checked BEFORE the `check_path_shadow` PATH walk.
fn shadow_warn_due() -> bool {
    let Some(marker) = tirith_core::policy::state_dir().map(|d| d.join("shadow-warned")) else {
        return true;
    };
    match std::fs::metadata(&marker).and_then(|m| m.modified()) {
        Ok(modified) => modified
            .elapsed()
            .map(|age| age.as_secs() >= SHADOW_WARN_INTERVAL_SECS)
            .unwrap_or(true),
        Err(_) => true,
    }
}

fn mark_shadow_warned() {
    if let Some(dir) = tirith_core::policy::state_dir() {
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("shadow-warned"), b"");
    }
}

/// Stream the actual initializer, including the embedded hook for binary-only
/// installs. Profile recognition tests use this same output without launching
/// a shell or relying on the machine's installed hook layout.
pub(super) struct PowerShellInit<'a> {
    pub(super) shell: &'a str,
    pub(super) hook: Option<&'a str>,
    pub(super) launcher: &'a str,
}

impl std::fmt::Display for PowerShellInit<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let version = integration_handoff(self.shell, env!("CARGO_PKG_VERSION"));
        writeln!(f, "{version}\ntry {{")?;
        if let Some(hook) = self.hook {
            writeln!(f, "    . {hook} -TirithExecutable {}", self.launcher)?;
        } else {
            writeln!(
                f,
                "    . {{\n{}\n    }} -TirithExecutable {}",
                assets::POWERSHELL_HOOK,
                self.launcher
            )?;
        }
        write!(
            f,
            "}} finally {{ {} }}",
            integration_handoff_cleanup(self.shell)
        )
    }
}

// A second init can add the prompt without replacing the first hook. Only
// that hook knows the active, PowerShell-compatible physical executable.
const POWERSHELL_PROMPT_STATUS: &str = r#"# >>> tirith prompt-status (M8 ch6) >>>
if (-not $global:_TIRITH_PROMPT_STATUS_LOADED) {
    $global:_TIRITH_PROMPT_STATUS_LOADED = $true
    if (Test-Path Function:prompt) {
        Copy-Item Function:prompt Function:_tirith_orig_prompt -Force
    }
    function global:prompt {
        $line = '[tirith:unknown]'
        if ($global:_TIRITH_PS_LOADED -and $global:_TIRITH_BIN -and
            [IO.Path]::GetFullPath($global:_TIRITH_BIN) -ceq $global:_TIRITH_BIN) {
            # Snapshot the value, not just the mutable PSVariable. Restore it
            # before the owner's prompt, which may run native commands itself.
            $_tpsExit = $ExecutionContext.SessionState.PSVariable.Get('global:LASTEXITCODE')
            if ($null -ne $_tpsExit) { $_tpsCode = $_tpsExit.Value }
            $_tps = $env:TIRITH_STATUS
            $env:TIRITH_STATUS = $global:TIRITH_STATUS
            try { $line = (& $global:_TIRITH_BIN prompt-status --short) 2>$null }
            finally {
                $env:TIRITH_STATUS = $_tps
                if ($null -ne $_tpsExit) {
                    $global:LASTEXITCODE = $_tpsCode
                } else {
                    $ExecutionContext.SessionState.PSVariable.Remove('global:LASTEXITCODE')
                }
            }
        }
        if (Test-Path Function:_tirith_orig_prompt) {
            "$line $(_tirith_orig_prompt)"
        } else {
            "$line PS $($executionContext.SessionState.Path.CurrentLocation)> "
        }
    }
}
# <<< tirith prompt-status (M8 ch6) <<<"#;

fn powershell_init(shell: &str, prompt_status: bool) -> Result<(), String> {
    let executable = tirith_core::trusted_child::TrustedExecutable::current()
        .map_err(|error| format!("cannot bind PowerShell to the running executable: {error}"))?;
    let launcher = powershell_path_literal(executable.path())?;
    // A binary-only package (including Scoop) can initialize directly from
    // its own embedded hook. Startup never installs or repairs files, nor
    // does an unrelated older script get to rediscover a launcher on PATH.
    let hook = installed_hook_dir()
        .and_then(|(dir, _)| dir.join("lib/powershell-hook.ps1").canonicalize().ok())
        .filter(|path| matches_embedded_hook(path, assets::POWERSHELL_HOOK) == Some(true))
        .map(|path| powershell_path_literal(&path))
        .transpose()?;
    executable.revalidate().map_err(|error| error.to_string())?;
    let script = PowerShellInit {
        shell,
        hook: hook.as_deref(),
        launcher: &launcher,
    };
    println!("{script}");
    if prompt_status {
        println!("{POWERSHELL_PROMPT_STATUS}");
    }
    Ok(())
}

pub fn run(shell: Option<&str>, prompt_status: bool) -> i32 {
    // Throttled (once/24h) + `--quiet`-gated: a sourced `tirith init` runs on every
    // new shell. The PATH walk is skipped entirely when a warning isn't due.
    if !crate::cli::is_quiet() && shadow_warn_due() {
        if let Some(warning) = check_path_shadow() {
            eprintln!("{warning}");
            mark_shadow_warned();
        }
    }

    let shell = shell.unwrap_or_else(|| detect_shell());
    if matches!(shell, "powershell" | "pwsh") {
        return match powershell_init(shell, prompt_status) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("tirith: {error}");
                1
            }
        };
    }

    let prompt_executable = if prompt_status {
        match tirith_core::trusted_child::TrustedExecutable::current() {
            Ok(executable) => Some(executable),
            Err(error) => {
                eprintln!("tirith: cannot bind prompt status to the running executable: {error}");
                return 1;
            }
        }
    } else {
        None
    };

    if let Some((file, _)) = receipt_hook(shell) {
        // A launcher between the shell and Tirith would break direct-parent
        // registration. Keep the native executable and its own hook together.
        let executable = match std::env::current_exe().and_then(std::fs::canonicalize) {
            Ok(path) => path,
            Err(error) => {
                eprintln!("tirith: cannot locate the native executable for shell hooks: {error}");
                return 1;
            }
        };
        let (source, dir) = prepare_hook_dir(shell);
        let Some(dir) = dir else {
            if source == HookSource::ExplicitUnavailable {
                eprintln!("tirith: TIRITH_SHELL_DIR has no readable {file}. Unset the override or install the requested hook.");
            } else {
                eprintln!("tirith: could not locate or materialize matching shell hooks.");
            }
            return 1;
        };
        let line = match native_hook_source_line(shell, &dir.join("lib").join(file), &executable) {
            Ok(line) => line,
            Err(error) => {
                eprintln!("tirith: {error}");
                return 1;
            }
        };
        let version = if source == HookSource::ExplicitMismatch {
            eprintln!("tirith: explicit shell hook differs from this CLI. Unset TIRITH_SHELL_DIR or install matching hooks, then start a new shell.");
            "unknown"
        } else {
            env!("CARGO_PKG_VERSION")
        };
        println!("{}", integration_handoff(shell, version));
        println!("{line}");
        println!("{}", integration_handoff_cleanup(shell));
        if let Some(executable) = prompt_executable {
            println!("{}", prompt_status_snippet_for(shell, executable.path()));
        }
        return 0;
    }

    match shell {
        "nushell" | "nu" => {
            if let (_, Some(dir)) = prepare_hook_dir(shell) {
                let hook_path = dir.join("lib/nushell-hook.nu");
                if !hook_path.is_file() {
                    eprintln!(
                        "tirith: resolved nushell hook is missing or not a file: {}",
                        hook_path.display()
                    );
                    return 1;
                }
                let Some(hook_path) = hook_path.to_str() else {
                    eprintln!(
                        "tirith: resolved nushell hook path is not valid UTF-8 and cannot be emitted without changing its identity"
                    );
                    return 1;
                };
                println!("{}", integration_stamp(shell, &dir));
                println!("source {}", nushell_string_literal(hook_path));
                println!("{}", integration_handoff_cleanup(shell));
            } else {
                eprintln!("tirith: could not locate or materialize shell hooks.");
                return 1;
            }
            if prompt_status {
                // Nushell can't be wired via eval; emit a manual-install pointer
                // (the shipped hook does the real wiring).
                println!(
                    "{}",
                    prompt_status_snippet_for(
                        "nushell",
                        prompt_executable.as_ref().unwrap().path(),
                    )
                );
            }
            0
        }
        _ => {
            eprintln!("tirith: unsupported shell '{shell}'");
            eprintln!("Supported: zsh, bash, fish, powershell, nushell");
            eprintln!("  try: tirith init --shell zsh");
            1
        }
    }
}

/// Render the non-PowerShell `--prompt-status` snippet. Each snippet is
/// guarded against double-eval (so PS1/PROMPT isn't double-wrapped) and uses
/// single quotes around the command substitution so it defers to prompt-render
/// time (the only quoting that produces a live status).
pub(crate) fn prompt_status_snippet_for(shell: &str, executable: &std::path::Path) -> String {
    let executable = executable.display().to_string();
    let posix_executable = posix_single_quote(&executable);
    match shell {
        "zsh" => {
            let substitution = posix_single_quote(&format!(
                "$(TIRITH_STATUS=\"${{TIRITH_STATUS:-}}\" {posix_executable} prompt-status --short) "
            ));
            [
                "# >>> tirith prompt-status (M8 ch6) >>>".to_string(),
                "if [[ -z \"${_TIRITH_PROMPT_STATUS_LOADED:-}\" ]]; then".to_string(),
                "  _TIRITH_PROMPT_STATUS_LOADED=1".to_string(),
                "  setopt PROMPT_SUBST".to_string(),
                format!("  PROMPT={substitution}\"$PROMPT\""),
                "fi".to_string(),
                "# <<< tirith prompt-status (M8 ch6) <<<".to_string(),
            ]
            .join("\n")
        }
        "bash" => {
            let substitution = posix_single_quote(&format!(
                "$(TIRITH_STATUS=\"${{TIRITH_STATUS:-}}\" {posix_executable} prompt-status --short) "
            ));
            [
                "# >>> tirith prompt-status (M8 ch6) >>>".to_string(),
                "if [ -z \"${_TIRITH_PROMPT_STATUS_LOADED:-}\" ]; then".to_string(),
                "  _TIRITH_PROMPT_STATUS_LOADED=1".to_string(),
                format!("  PS1={substitution}\"$PS1\""),
                "fi".to_string(),
                "# <<< tirith prompt-status (M8 ch6) <<<".to_string(),
            ]
            .join("\n")
        }
        "fish" => [
            "# >>> tirith prompt-status (M8 ch6) >>>".to_string(),
            "if not set -q _TIRITH_PROMPT_STATUS_LOADED".to_string(),
            "    set -g _TIRITH_PROMPT_STATUS_LOADED 1".to_string(),
            "    functions -q fish_right_prompt; and functions -e _tirith_orig_fish_right_prompt".to_string(),
            "    if functions -q fish_right_prompt".to_string(),
            "        functions -c fish_right_prompt _tirith_orig_fish_right_prompt".to_string(),
            "    end".to_string(),
            "    function fish_right_prompt".to_string(),
            format!("        env TIRITH_STATUS=\"$TIRITH_STATUS\" {posix_executable} prompt-status --short"),
            "        if functions -q _tirith_orig_fish_right_prompt".to_string(),
            "            _tirith_orig_fish_right_prompt".to_string(),
            "        end".to_string(),
            "    end".to_string(),
            "end".to_string(),
            "# <<< tirith prompt-status (M8 ch6) <<<".to_string(),
        ]
        .join("\n"),
        // Nushell wiring lives in config.nu and can't be spliced via `eval`;
        // print a manual-install pointer instead.
        "nushell" | "nu" => [
            "# >>> tirith prompt-status (M8 ch6) >>>",
            "# Nushell exposes no non-exported TIRITH_STATUS variable, so a live",
            "# status segment would always read `off`. nushell protection is",
            "# warn-only regardless — there is no live prompt status to wire up",
            "# here. See docs/prompt-status.md.",
            "# <<< tirith prompt-status (M8 ch6) <<<",
        ]
        .join("\n"),
        _ => String::new(),
    }
}

pub(crate) fn detect_shell() -> &'static str {
    detect_shell_identity().shell
}

pub(crate) struct ShellIdentity {
    pub shell: &'static str,
    pub executable: Option<PathBuf>,
    pub source: &'static str,
    pub startup_mode: &'static str,
    pub process_id: Option<u32>,
}

pub(crate) fn detect_shell_identity() -> ShellIdentity {
    if let Some(identity) = detect_shell_from_parent() {
        return identity;
    }

    if let Ok(shell) = std::env::var("SHELL") {
        if let Some(shell) = normalize_shell_name(&shell) {
            return ShellIdentity {
                shell,
                executable: std::env::var_os("SHELL").map(PathBuf::from),
                source: "environment-default-shell",
                startup_mode: "unknown",
                process_id: None,
            };
        }
    }
    ShellIdentity {
        shell: "unknown",
        executable: None,
        source: "unobservable",
        startup_mode: "unknown",
        process_id: None,
    }
}

fn normalize_shell_name(name: &str) -> Option<&'static str> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .trim_start_matches('-')
        .to_ascii_lowercase();

    if matches!(base.as_str(), "zsh" | "zsh.exe") {
        Some("zsh")
    } else if matches!(base.as_str(), "bash" | "bash.exe") {
        Some("bash")
    } else if matches!(base.as_str(), "fish" | "fish.exe") {
        Some("fish")
    } else if matches!(base.as_str(), "pwsh" | "pwsh.exe") {
        Some("pwsh")
    } else if matches!(base.as_str(), "powershell" | "powershell.exe") {
        Some("powershell")
    } else if matches!(base.as_str(), "nu" | "nu.exe" | "nushell" | "nushell.exe") {
        Some("nushell")
    } else {
        None
    }
}

#[cfg(unix)]
fn detect_shell_from_parent() -> Option<ShellIdentity> {
    let mut pid = unsafe { libc::getppid() };

    // Walk ancestors: the immediate parent may be a wrapper (timeout/env) or a
    // shell that exec'd into another program.
    for _ in 0..8 {
        if pid <= 1 {
            return None;
        }
        let (name, parent_pid) = read_process(pid)?;
        if let Some(shell) = normalize_shell_name(&name) {
            return Some(ShellIdentity {
                shell,
                executable: process_executable(pid).or_else(|| {
                    PathBuf::from(&name)
                        .is_absolute()
                        .then(|| PathBuf::from(&name))
                }),
                source: "observed-ancestor-process",
                startup_mode: process_arguments(pid)
                    .as_deref()
                    .map(|args| startup_mode_from_args(shell, args))
                    .unwrap_or(if name.starts_with('-') {
                        "login"
                    } else {
                        "unknown"
                    }),
                process_id: Some(pid as u32),
            });
        }
        if parent_pid == pid {
            break;
        }
        pid = parent_pid;
    }

    None
}

/// The Bash that a person types in, when the nearest shell above this process
/// is one. A Bash that runs a script or a single command does not count.
#[cfg(unix)]
pub(crate) fn bash_a_person_types_in() -> Option<PathBuf> {
    let shell = detect_shell_from_parent().filter(|shell| shell.shell == "bash")?;
    let arguments = process_arguments(shell.process_id? as libc::pid_t)?;
    takes_typed_commands(&arguments)
        .then_some(shell.executable)?
        .filter(|path| path.is_file())
}

/// Whether these arguments start a Bash that reads from its terminal.
#[cfg(unix)]
fn takes_typed_commands(arguments: &[String]) -> bool {
    let mut value_follows = false;
    for argument in arguments.iter().skip(1) {
        if std::mem::take(&mut value_follows) {
            continue;
        }
        value_follows = matches!(argument.as_str(), "--rcfile" | "--init-file" | "-o" | "-O");
        let one_command = !argument.starts_with("--") && argument.contains('c');
        if !argument.starts_with('-') || one_command {
            return false;
        }
    }
    true
}

/// Classify only shell options before a command/script payload. Arguments are
/// transient process evidence and must never be returned in diagnostics.
pub(crate) fn startup_mode_from_args(shell: &str, args: &[String]) -> &'static str {
    let mut login = args.first().is_some_and(|arg| arg.starts_with('-'));
    let mut interactive = false;
    let mut bash_option_value = false;
    for arg in args.iter().skip(1) {
        let lower = arg.to_ascii_lowercase();
        if bash_option_value {
            if lower == "posix" {
                return "custom-profile";
            }
            bash_option_value = false;
            continue;
        }
        if shell == "bash" && lower == "--posix" {
            return "custom-profile";
        }
        if shell == "bash" && arg == "-o" {
            bash_option_value = true;
            continue;
        }
        if lower == "--" {
            break;
        }
        if matches!(shell, "powershell" | "pwsh") {
            if matches!(lower.as_str(), "-noprofile" | "-nop") {
                return "no-profile";
            }
            if matches!(
                lower.as_str(),
                "-command" | "-c" | "-file" | "-f" | "-encodedcommand" | "-enc"
            ) {
                return "noninteractive-command";
            }
            continue;
        }
        if matches!(
            lower.as_str(),
            "--norc" | "--noprofile" | "--no-config" | "--no-config-file"
        ) || (shell == "fish" && arg == "-N")
            || (shell == "zsh"
                && arg.starts_with('-')
                && !arg.starts_with("--")
                && arg.contains('f'))
        {
            return "no-profile";
        }
        if ["--rcfile", "--init-file", "--config", "--env-config"]
            .iter()
            .any(|option| lower == *option || lower.starts_with(&format!("{option}=")))
        {
            return "custom-profile";
        }
        if lower == "--login" {
            login = true;
            continue;
        }
        if lower == "--interactive" {
            interactive = true;
            continue;
        }
        if arg.starts_with('-') && !arg.starts_with("--") {
            login |= arg.contains('l');
            interactive |= arg.contains('i');
            if arg.contains('c') {
                return if interactive {
                    "interactive-command"
                } else {
                    "noninteractive-command"
                };
            }
        } else if !arg.starts_with('-') {
            break;
        }
    }
    if login {
        "login"
    } else if interactive {
        "interactive-non-login"
    } else {
        "unknown"
    }
}

#[cfg(unix)]
fn process_arguments(pid: libc::pid_t) -> Option<Vec<String>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(format!("/proc/{pid}/cmdline"))
            .ok()?
            .take(16 * 1024 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > 16 * 1024 {
            return None;
        }
        bytes
            .split(|b| *b == 0)
            .filter(|arg| !arg.is_empty())
            .map(|arg| String::from_utf8(arg.to_vec()).ok())
            .collect()
    }
    #[cfg(target_os = "macos")]
    {
        macos_process_arguments(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        use tirith_core::trusted_child::{ChildLimits, ChildOutcome, ChildSpec, TrustedExecutable};
        let program = TrustedExecutable::from_system_candidates(&[
            Path::new("/bin/ps"),
            Path::new("/usr/bin/ps"),
        ])
        .ok()?;
        let pid = pid.to_string();
        let spec = ChildSpec::new(
            ["-ww", "-p", pid.as_str(), "-o", "args="],
            ChildLimits::new(std::time::Duration::from_secs(1), 16 * 1024, 1024),
        );
        let ChildOutcome::Completed { status, stdout, .. } =
            tirith_core::trusted_child::run(&program, &spec)
        else {
            return None;
        };
        if !status.success() {
            return None;
        }
        // ps has already flattened argv. Only option-like tokens before a
        // command payload are used; ambiguous values remain unobservable.
        Some(
            String::from_utf8(stdout)
                .ok()?
                .split_whitespace()
                .map(str::to_owned)
                .collect(),
        )
    }
}

#[cfg(unix)]
fn process_executable(pid: libc::pid_t) -> Option<PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut bytes = vec![0u8; 4096];
        // SAFETY: proc_pidpath writes at most the supplied buffer length.
        let length =
            unsafe { libc::proc_pidpath(pid, bytes.as_mut_ptr().cast(), bytes.len() as u32) };
        if length <= 0 {
            return None;
        }
        let end = bytes
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(length as usize);
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(&bytes[..end])))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}

// macOS ps truncates comm to its output width, which can hide a Homebrew
// shell's basename. Use native process metadata instead of flattened output.
#[cfg(target_os = "macos")]
fn read_process(pid: libc::pid_t) -> Option<(String, libc::pid_t)> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let expected = std::mem::size_of::<libc::proc_bsdinfo>();
    // SAFETY: proc_pidinfo receives a correctly sized writable native struct.
    let count = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            expected as libc::c_int,
        )
    };
    if count != expected as libc::c_int {
        return None;
    }
    // SAFETY: the API initialized the complete struct above.
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != u32::try_from(pid).ok()? {
        return None;
    }
    let path = process_executable(pid)?;
    Some((
        path.to_str()?.to_owned(),
        libc::pid_t::try_from(info.pbi_ppid).ok()?,
    ))
}

#[cfg(target_os = "macos")]
fn macos_process_arguments(pid: libc::pid_t) -> Option<Vec<String>> {
    // PROCARGS2 contains argc, executable path, argv, then environment. Bound
    // the native buffer; decode only argv and never retain or display env.
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut bytes = vec![0u8; 256 * 1024];
    let mut size = bytes.len();
    // SAFETY: MIB and byte buffer are valid for their supplied lengths.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            bytes.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size > bytes.len() {
        return None;
    }
    decode_macos_process_arguments(&bytes[..size])
}

#[cfg(target_os = "macos")]
fn decode_macos_process_arguments(bytes: &[u8]) -> Option<Vec<String>> {
    let count = i32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?);
    if !(1..=4096).contains(&count) {
        return None;
    }
    let remaining = bytes.get(4..)?;
    let executable_end = remaining.iter().position(|byte| *byte == 0)?;
    let mut remaining = remaining.get(executable_end + 1..)?;
    // The executable pathname is padded with NUL bytes before argv[0].
    let start = remaining.iter().position(|byte| *byte != 0)?;
    remaining = &remaining[start..];
    let mut args = Vec::new();
    let mut total = 0usize;
    for _ in 0..count {
        let end = remaining.iter().position(|byte| *byte == 0)?;
        total = total.checked_add(end + 1)?;
        if total > 16 * 1024 {
            return None;
        }
        args.push(std::str::from_utf8(&remaining[..end]).ok()?.to_owned());
        remaining = &remaining[end + 1..];
    }
    Some(args)
}

/// Android has no `ps` at a fixed place before version 10, but an app may read
/// `/proc` for its own processes.
#[cfg(target_os = "android")]
fn read_process(pid: libc::pid_t) -> Option<(String, libc::pid_t)> {
    name_and_parent(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// `42 (name) S 1 ...`: the name can contain spaces and brackets.
#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
fn name_and_parent(stat: &str) -> Option<(String, libc::pid_t)> {
    let (start, rest) = stat.rsplit_once(')')?;
    let (_, name) = start.split_once('(')?;
    let parent = rest.split_whitespace().nth(1)?.parse().ok()?;
    Some((name.to_owned(), parent))
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "android"))))]
fn read_process(pid: libc::pid_t) -> Option<(String, libc::pid_t)> {
    use tirith_core::trusted_child::{ChildLimits, ChildOutcome, ChildSpec, TrustedExecutable};

    let program = TrustedExecutable::from_system_candidates(&[
        std::path::Path::new("/bin/ps"),
        std::path::Path::new("/usr/bin/ps"),
    ])
    .ok()?;
    let pid = pid.to_string();
    let spec = ChildSpec::new(
        ["-ww", "-p", pid.as_str(), "-o", "comm=", "-o", "ppid="],
        ChildLimits::new(std::time::Duration::from_secs(1), 16 * 1024, 16 * 1024),
    );
    let ChildOutcome::Completed { status, stdout, .. } =
        tirith_core::trusted_child::run(&program, &spec)
    else {
        return None;
    };
    if !status.success() {
        return None;
    }

    let line = String::from_utf8_lossy(&stdout);
    let (name, ppid) = line.trim().rsplit_once(char::is_whitespace)?;
    let name = name.trim().to_owned();
    let ppid = ppid.parse::<libc::pid_t>().ok()?;
    Some((name, ppid))
}

#[cfg(windows)]
fn detect_shell_from_parent() -> Option<ShellIdentity> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    // SAFETY: Toolhelp fills a correctly sized structure; the snapshot handle
    // is closed before any return and UTF-16 names are bounded by szExeFile.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut processes = std::collections::HashMap::new();
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|c| *c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                processes.insert(entry.th32ProcessID, (entry.th32ParentProcessID, name));
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        let mut pid = std::process::id();
        for _ in 0..8 {
            let (parent, _) = processes.get(&pid)?;
            if *parent == pid || *parent == 0 {
                break;
            }
            let (_, name) = processes.get(parent)?;
            if let Some(shell) = normalize_shell_name(name) {
                use windows::Win32::System::Threading::{
                    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
                    PROCESS_QUERY_LIMITED_INFORMATION,
                };
                let executable = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, *parent)
                    .ok()
                    .and_then(|handle| {
                        let mut buffer = vec![0u16; 32768];
                        let mut length = buffer.len() as u32;
                        let result = QueryFullProcessImageNameW(
                            handle,
                            PROCESS_NAME_WIN32,
                            windows::core::PWSTR(buffer.as_mut_ptr()),
                            &mut length,
                        );
                        let _ = CloseHandle(handle);
                        result.ok().map(|_| {
                            PathBuf::from(String::from_utf16_lossy(&buffer[..length as usize]))
                        })
                    });
                return Some(ShellIdentity {
                    shell,
                    executable,
                    source: "observed-ancestor-process",
                    startup_mode: "unknown",
                    process_id: Some(*parent),
                });
            }
            pid = *parent;
        }
        None
    }
}

#[cfg(not(any(unix, windows)))]
fn detect_shell_from_parent() -> Option<ShellIdentity> {
    None
}

/// Disk selection only. A matching file does not establish what's loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum HookSource {
    Packaged,
    Explicit,
    ExplicitMismatch,
    ExplicitUnavailable,
    Materialized,
    Stale,
    Unavailable,
}

fn installed_hook_dir() -> Option<(PathBuf, HookSource)> {
    if let Ok(dir) = std::env::var("TIRITH_SHELL_DIR") {
        let dir = PathBuf::from(dir);
        if dir.join("lib").exists() {
            return Some((dir, HookSource::Explicit));
        }
    }
    packaged_hook_dir().map(|dir| (dir, HookSource::Packaged))
}

// A user-local package and the default data directory can both name
// ~/.local/share/tirith/shell. Compare existing directories, not spellings.
fn directory_identity(path: &Path) -> std::io::Result<impl Eq> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = path.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        path.canonicalize()
    }
}

fn private_hook_root() -> Option<PathBuf> {
    let mut data = tirith_core::policy::data_dir()?;
    // A partial installation still owns its loader, even when a later
    // package supplies the first discoverable library.
    let mut installed = Vec::new();
    for package in packaged_hook_dirs() {
        for path in [&package, &package.join("lib")] {
            match directory_identity(path) {
                Ok(id) => installed.push(id),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Err(_) => return None,
            }
        }
    }
    if !installed.is_empty() {
        let shared = |path: &Path| match directory_identity(path) {
            Ok(id) => Some(installed.contains(&id)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
            Err(_) => None,
        };
        let overlaps = |root: &Path| {
            let shell = root.join("shell");
            Some(shared(&shell)? || shared(&shell.join("lib"))?)
        };
        if shared(&data)? {
            return None;
        }
        if overlaps(&data)? {
            data.push("bundled");
            if shared(&data)? || overlaps(&data)? {
                return None;
            }
        }
    }
    Some(data)
}

/// Homebrew, system package, then development layouts. Never creates anything.
fn packaged_hook_dirs() -> impl Iterator<Item = PathBuf> {
    std::env::current_exe()
        .ok()
        .into_iter()
        .flat_map(|mut bin_dir| {
            bin_dir.pop();
            [
                "../share/tirith/shell",
                #[cfg(unix)]
                "/usr/share/tirith/shell",
                "../shell",
                "../../shell",
                "../../crates/tirith/assets/shell",
            ]
            .into_iter()
            .map(move |relative| bin_dir.join(relative))
        })
}

fn packaged_hook_dir() -> Option<PathBuf> {
    let dir = packaged_hook_dirs().find(|dir| dir.join("lib").exists())?;
    Some(dir.canonicalize().unwrap_or(dir))
}

type HookDirectory = (HookSource, Option<PathBuf>);

// Only a deliberate override may select a script with different bytes.
// Both callers must consult the same private location on package drift.
fn select_hook_dir(shell: &str, private: fn(&Path) -> HookDirectory) -> HookDirectory {
    if let Some((file, expected)) = receipt_hook(shell) {
        if let Some(dir) = std::env::var_os("TIRITH_SHELL_DIR") {
            let dir = PathBuf::from(dir);
            let matches = if dir.as_os_str().is_empty() {
                None
            } else {
                matches_embedded_hook(&dir.join("lib").join(file), expected)
            };
            return match matches {
                Some(true) => (HookSource::Explicit, Some(dir)),
                Some(false) => (HookSource::ExplicitMismatch, Some(dir)),
                None => (HookSource::ExplicitUnavailable, None),
            };
        }
        if let Some(dir) = packaged_hook_dir() {
            if matches_embedded_hook(&dir.join("lib").join(file), expected) == Some(true) {
                return (HookSource::Packaged, Some(dir));
            }
        }
    } else if let Some((dir, source)) = installed_hook_dir() {
        return (source, Some(dir));
    }
    match private_hook_root() {
        Some(root) => private(&root),
        None => (HookSource::Unavailable, None),
    }
}

pub(super) fn find_hook_dir_readonly(shell: &str) -> HookDirectory {
    select_hook_dir(shell, |data| {
        let dir = data.join("shell");
        if materialized_hooks_match_at(data).unwrap_or(false) {
            (HookSource::Materialized, Some(dir))
        } else if dir.is_dir() {
            (HookSource::Stale, None)
        } else {
            (HookSource::Unavailable, None)
        }
    })
}

pub(super) fn prepare_hook_dir(shell: &str) -> HookDirectory {
    select_hook_dir(shell, |data| match materialize_hooks_at(data) {
        Ok((shell_dir, wrote)) => {
            if wrote {
                eprintln!(
                    "tirith: materialized shell hooks to {}",
                    shell_dir.display()
                );
            }
            (HookSource::Materialized, Some(shell_dir))
        }
        Err(error) => {
            eprintln!("tirith: failed to materialize shell hooks: {error}");
            (HookSource::Unavailable, None)
        }
    })
}

// Publication order: the exact version frame comes last, and is never a
// substitute for checking the contents of every script.
const MATERIALIZED_FILES: [(&str, &[u8]); 7] = [
    ("tirith.sh", assets::TIRITH_SH.as_bytes()),
    ("lib/zsh-hook.zsh", assets::ZSH_HOOK.as_bytes()),
    ("lib/bash-hook.bash", assets::BASH_HOOK.as_bytes()),
    ("lib/fish-hook.fish", assets::FISH_HOOK.as_bytes()),
    (
        "lib/powershell-hook.ps1",
        assets::POWERSHELL_HOOK.as_bytes(),
    ),
    ("lib/nushell-hook.nu", assets::NUSHELL_HOOK.as_bytes()),
    (
        ".hooks-version",
        concat!(env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
    ),
];

const MATERIALIZED_READ_RETRIES: u64 = 20;

fn prepared_file_matches(
    destination: &tirith_core::util::ContainedAtomicFile,
    path: &Path,
    expected: &[u8],
) -> Result<bool, String> {
    let cap = u64::try_from(expected.len())
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    // Concurrent first runs rename identical bytes over these names. A read
    // whose file is replaced mid-read reports a changed generation rather than
    // returning bytes, so retry that briefly before treating it as an error.
    let mut read = destination.read_capped(cap);
    for attempt in 1..=MATERIALIZED_READ_RETRIES {
        match &read {
            Err(tirith_core::util::OpenRegularError::Io(error))
                if error.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                std::thread::sleep(std::time::Duration::from_millis(attempt));
                read = destination.read_capped(cap);
            }
            _ => break,
        }
    }
    match read {
        Ok(observed) => Ok(observed == expected),
        Err(tirith_core::util::OpenRegularError::NotFound)
        | Err(tirith_core::util::OpenRegularError::TooLarge) => Ok(false),
        Err(tirith_core::util::OpenRegularError::NotRegularFile) => Err(format!(
            "refusing non-regular materialized hook destination {}",
            path.display()
        )),
        Err(tirith_core::util::OpenRegularError::Io(error)) => Err(format!(
            "could not read materialized hook {}: {error}",
            path.display()
        )),
    }
}

fn materialized_hooks_match_at(data_dir: &Path) -> Result<bool, String> {
    let shell_dir = data_dir.join("shell");
    for (name, expected) in MATERIALIZED_FILES {
        let path = shell_dir.join(name);
        let destination =
            match tirith_core::util::ContainedAtomicFile::prepare(data_dir, &path, false) {
                Ok(destination) => destination,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(error) => {
                    return Err(format!(
                        "could not bind materialized hook {}: {error}",
                        path.display()
                    ))
                }
            };
        if !prepared_file_matches(&destination, &path, expected)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Materialize through retained directory capabilities. All destinations are
/// prepared before the first write and each file is published atomically, but
/// the group is not transactional: a later failure can leave earlier files
/// published. Any error denotes failed materialization, successful completion
/// verifies every file, and a stale version is published last.
fn materialize_hooks_at(data_dir: &Path) -> Result<(PathBuf, bool), String> {
    use tirith_core::util::ContainedAtomicFile;

    struct PreparedHook {
        path: PathBuf,
        expected: &'static [u8],
        destination: ContainedAtomicFile,
        needs_write: bool,
    }

    let shell_dir = data_dir.join("shell");
    let mut prepared: Vec<PreparedHook> = Vec::with_capacity(MATERIALIZED_FILES.len());
    for (name, expected) in MATERIALIZED_FILES {
        let path = shell_dir.join(name);
        // Traverse and durably prepare each parent once. Siblings still bind
        // and validate their own leaf, relative to that same held directory.
        let parent = path.parent();
        let destination = match prepared
            .iter()
            .rev()
            .find(|hook| hook.path.parent() == parent)
        {
            Some(hook) => hook.destination.prepare_sibling(path.file_name().unwrap()),
            None => ContainedAtomicFile::prepare(data_dir, &path, true),
        }
        .map_err(|error| {
            format!(
                "could not bind materialized hook destination {}: {error}",
                path.display()
            )
        })?;
        let needs_write = !prepared_file_matches(&destination, &path, expected)?;
        prepared.push(PreparedHook {
            path,
            expected,
            destination,
            needs_write,
        });
    }
    if !prepared.iter().any(|hook| hook.needs_write) {
        return Ok((shell_dir, false));
    }

    for hook in prepared.iter().filter(|hook| hook.needs_write) {
        if let Err(error) = hook.destination.write_atomic(hook.expected, true) {
            // Many shells starting at once on a fresh install all publish the
            // same embedded bytes. Losing that publication race is success when
            // the file now named here is exactly what this process would write.
            if prepared_file_matches(&hook.destination, &hook.path, hook.expected).unwrap_or(false)
            {
                continue;
            }
            return Err(format!(
                "failed to write materialized hook {}: {error}",
                hook.path.display()
            ));
        }
    }
    // Recheck the entire bundle, including members not rewritten by us.
    for hook in &prepared {
        if !prepared_file_matches(&hook.destination, &hook.path, hook.expected)? {
            return Err(format!(
                "materialized hook did not verify after publication: {}",
                hook.path.display()
            ));
        }
    }

    Ok((shell_dir, true))
}

#[cfg(test)]
mod tests {
    use super::{
        integration_stamp, materialize_hooks_at, materialized_hooks_match_at,
        native_hook_source_line, normalize_shell_name, nushell_string_literal, posix_single_quote,
        powershell_literal_text, powershell_single_quote, prompt_status_snippet_for,
    };
    use crate::assets;
    use std::path::Path;

    fn prompt_status_snippet(shell: &str) -> String {
        prompt_status_snippet_for(shell, Path::new("/opt/Tirith Bin/tirith"))
    }

    #[test]
    fn powershell_literals_can_be_read_back() {
        for path in [
            r"C:\Tools\tirith.exe",
            "/home/o'brien/tirith",
            "/Users/J\u{f6}rg\u{2019}s/tirith",
        ] {
            let literal = powershell_single_quote(path);
            assert_eq!(powershell_literal_text(&literal).as_deref(), Some(path));
        }
        assert_eq!(powershell_literal_text("$other"), None);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn a_process_record_gives_the_name_and_the_parent() {
        assert_eq!(
            super::name_and_parent("42 (a) b (c) S 7 42 42 0 -1"),
            Some(("a) b (c".to_owned(), 7))
        );
        assert_eq!(super::name_and_parent("42 (zsh"), None);
        let own = std::fs::read_to_string("/proc/self/stat").unwrap();
        // SAFETY: getppid has no preconditions and cannot fail.
        let parent = unsafe { libc::getppid() };
        assert_eq!(super::name_and_parent(&own).unwrap().1, parent);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_process_identity_keeps_the_full_executable_path() {
        let (name, parent) = super::read_process(std::process::id() as libc::pid_t).unwrap();
        assert_eq!(
            std::path::Path::new(&name),
            std::env::current_exe().unwrap().canonicalize().unwrap()
        );
        assert_eq!(parent, unsafe { libc::getppid() });
        let args = super::process_arguments(std::process::id() as libc::pid_t).unwrap();
        assert!(!args.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn native_arguments_preserve_boundaries_and_exclude_environment() {
        let mut bytes = 4i32.to_ne_bytes().to_vec();
        bytes.extend_from_slice(b"/long/installed/shell/bash\0\0bash\0--rcfile\0/a profile with spaces\0-i\0PRIVATE_ENV=value\0");
        let args = super::decode_macos_process_arguments(&bytes).unwrap();
        assert_eq!(args, ["bash", "--rcfile", "/a profile with spaces", "-i"]);
        assert_eq!(
            super::startup_mode_from_args("bash", &args),
            "custom-profile"
        );
        assert!(super::decode_macos_process_arguments(&[0; 4]).is_none());
        assert!(super::decode_macos_process_arguments(
            &bytes[..bytes.len() - b"-i\0PRIVATE_ENV=value\0".len() + 1]
        )
        .is_none());
        let mut oversized = 1i32.to_ne_bytes().to_vec();
        oversized.extend_from_slice(b"/bin/bash\0");
        oversized.extend(std::iter::repeat_n(b'x', 16385));
        oversized.push(0);
        assert!(super::decode_macos_process_arguments(&oversized).is_none());
    }

    #[test]
    #[cfg(unix)]
    fn native_hook_binding_quotes_both_paths_as_literal_source_arguments() {
        let line = native_hook_source_line(
            "bash",
            Path::new("/hook's dir/$hook\nfile"),
            Path::new("/native's dir/$(not-a-command)/tirith"),
        )
        .unwrap();
        assert_eq!(
            line,
            "source '/hook'\\''s dir/$hook\nfile' --tirith-executable '/native'\\''s dir/$(not-a-command)/tirith'"
        );
    }

    #[test]
    #[cfg(not(unix))]
    fn native_hook_binding_preserves_non_unix_shell_path_resolution() {
        for (shell, expected) in [
            ("bash", "source 'C:/hook'\\''s dir/hook'"),
            ("zsh", "source 'C:/hook'\\''s dir/hook'"),
            ("fish", "source 'C:/hook\\'s dir/hook'"),
        ] {
            let line = native_hook_source_line(
                shell,
                Path::new("C:/hook's dir/hook"),
                Path::new(r"\\?\C:\native\tirith.exe"),
            )
            .unwrap();
            assert_eq!(line, expected, "shell={shell}");
            assert!(!line.contains("--tirith-executable"));
        }
    }

    #[test]
    #[cfg(unix)]
    fn native_hook_binding_rejects_lossy_path_identity() {
        use std::os::unix::ffi::OsStrExt as _;
        let invalid = Path::new(std::ffi::OsStr::from_bytes(b"/bin/non-utf8-\xff"));
        for shell in ["bash", "zsh", "fish"] {
            assert!(native_hook_source_line(shell, invalid, Path::new("/bin/tirith")).is_err());
            assert!(native_hook_source_line(shell, Path::new("/shell/hook"), invalid).is_err());
        }
    }

    #[test]
    #[cfg(unix)]
    fn native_hook_binding_preserves_fish_source_argument_identity() {
        use std::process::Command;

        let root = tempfile::tempdir().unwrap();
        for component in [
            r"double\\backslash",
            "mixed\\'apostrophe",
            "trailing\\",
            "white space\tand\nnewline",
        ] {
            let directory = root.path().join(component);
            std::fs::create_dir(&directory).unwrap();
            let hook = directory.join("hook.fish");
            std::fs::write(&hook, "builtin printf '%s\\0' \"$argv[1]\" \"$argv[2]\"\n").unwrap();
            // Include a trailing backslash in the executable argument as well
            // as its directory: the closing quote must remain unambiguous.
            let executable = directory.join("native's binary\\");
            let line = native_hook_source_line("fish", &hook, &executable).unwrap();
            let output = match Command::new("fish")
                .args(["--no-config", "-c", &line])
                .env("HOME", root.path())
                .output()
            {
                Ok(output) => output,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    eprintln!("skipping fish source argument test: fish is not installed");
                    return;
                }
                Err(error) => panic!("could not execute fish: {error}"),
            };
            assert!(
                output.status.success(),
                "component={component:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let expected = format!("--tirith-executable\0{}\0", executable.to_str().unwrap());
            assert_eq!(
                output.stdout,
                expected.as_bytes(),
                "component={component:?}"
            );
        }
    }

    #[test]
    fn nushell_literal_quotes_apostrophe_hash_backslash_quote_and_controls() {
        assert_eq!(
            nushell_string_literal("/tmp/it's \\quoted\" #hook\n\t\u{001f}"),
            "\"/tmp/it's \\\\quoted\\\" #hook\\n\\t\\u{1f}\""
        );
    }

    #[test]
    fn integration_version_is_reported_only_for_matching_embedded_hook_bytes() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("lib")).unwrap();
        let hook = root.path().join("lib/bash-hook.bash");
        std::fs::write(&hook, assets::BASH_HOOK).unwrap();
        let matching = integration_stamp("bash", root.path());
        assert!(matching.contains(&format!(
            "_TIRITH_INIT_VERSION='{}'",
            env!("CARGO_PKG_VERSION")
        )));
        assert!(!matching.contains("TIRITH_INTEGRATION_VERSION"));
        std::fs::write(&hook, "# older external hook\n").unwrap();
        assert!(integration_stamp("bash", root.path()).contains("_TIRITH_INIT_VERSION='unknown'"));
        assert!(integration_stamp("unsupported", root.path()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn double_source_does_not_relabel_already_loaded_hook_generation() {
        // Exercise the actual shipped guard. No new hook or Tirith command is
        // installed: each child starts with a session-local loaded sentinel.
        for (shell, candidates, hook, loaded) in [
            (
                "bash",
                &["/bin/bash"][..],
                assets::BASH_HOOK,
                "_TIRITH_BASH_LOADED=1",
            ),
            (
                "zsh",
                &["/bin/zsh", "/usr/bin/zsh"][..],
                assets::ZSH_HOOK,
                "_TIRITH_ZSH_LOADED=1",
            ),
            (
                "fish",
                &["/opt/homebrew/bin/fish", "/usr/bin/fish"][..],
                assets::FISH_HOOK,
                "set -g _TIRITH_FISH_LOADED 1",
            ),
        ] {
            let Some(executable) = candidates.iter().find(|path| Path::new(path).is_file()) else {
                continue; // Optional native guard regression, not qualification evidence.
            };
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("hook");
            std::fs::write(&path, hook).unwrap();
            let set_old = if shell == "fish" {
                "set -gx TIRITH_INTEGRATION_VERSION old-generation"
            } else {
                "export TIRITH_INTEGRATION_VERSION=old-generation"
            };
            let script = format!("{loaded}\n{set_old}\n{}\nsource '{}'\n{}\nprintf '%s' \"$TIRITH_INTEGRATION_VERSION\"",
                super::integration_handoff(shell, "new-generation"), path.display(),
                super::integration_handoff_cleanup(shell));
            let output = std::process::Command::new(executable)
                .args(["-c", &script])
                .env_clear()
                .env("HOME", root.path())
                .env("PATH", "/usr/bin:/bin")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{shell}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(output.stdout, b"old-generation", "{shell}");
        }
    }

    #[test]
    fn startup_options_stop_at_command_payload_and_identify_custom_profiles() {
        for (shell, args, expected) in [
            (
                "bash",
                vec!["bash", "--rcfile", "/custom/rc"],
                "custom-profile",
            ),
            ("bash", vec!["bash", "--norc", "-i"], "no-profile"),
            ("bash", vec!["-bash"], "login"),
            ("bash", vec!["bash", "-i"], "interactive-non-login"),
            ("bash", vec!["bash", "--posix", "-i"], "custom-profile"),
            ("bash", vec!["bash", "-o", "posix", "-i"], "custom-profile"),
            (
                "bash",
                vec!["bash", "-c", "echo --norc"],
                "noninteractive-command",
            ),
            ("zsh", vec!["zsh", "-f"], "no-profile"),
            ("fish", vec!["fish", "--no-config"], "no-profile"),
            (
                "nushell",
                vec!["nu", "--config=/private/custom.nu"],
                "custom-profile",
            ),
            ("pwsh", vec!["pwsh", "-NoProfile"], "no-profile"),
            (
                "powershell",
                vec!["powershell.exe", "-Command", "Write-Host -NoProfile"],
                "noninteractive-command",
            ),
        ] {
            let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert_eq!(
                super::startup_mode_from_args(shell, &args),
                expected,
                "{args:?}"
            );
        }
    }

    #[test]
    fn normalize_shell_name_from_paths_and_login_shells() {
        assert_eq!(normalize_shell_name("/bin/bash"), Some("bash"));
        assert_eq!(normalize_shell_name("/opt/homebrew/bin/fish"), Some("fish"));
        assert_eq!(normalize_shell_name("-zsh"), Some("zsh"));
    }

    #[test]
    fn normalize_shell_name_supports_case_insensitive_names() {
        assert_eq!(normalize_shell_name("BASH"), Some("bash"));
        assert_eq!(normalize_shell_name("PwSh"), Some("pwsh"));
        assert_eq!(normalize_shell_name("PowerShell"), Some("powershell"));
    }

    #[test]
    fn normalize_shell_name_distinguishes_pwsh_and_windows_powershell() {
        // pwsh (PowerShell 7+) is a distinct label from legacy powershell 5.1;
        // the hook script is the same, only the label differs.
        assert_eq!(normalize_shell_name("/usr/local/bin/pwsh"), Some("pwsh"));
        assert_eq!(
            normalize_shell_name("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
            Some("powershell")
        );
        // Non-PowerShell shells are unaffected by the split.
        assert_eq!(normalize_shell_name("/bin/bash"), Some("bash"));
    }

    #[test]
    fn normalize_shell_name_supports_nushell() {
        assert_eq!(normalize_shell_name("nu"), Some("nushell"));
        assert_eq!(normalize_shell_name("nu.exe"), Some("nushell"));
        assert_eq!(normalize_shell_name("nushell"), Some("nushell"));
        assert_eq!(normalize_shell_name("nushell.exe"), Some("nushell"));
        assert_eq!(normalize_shell_name("/usr/bin/nu"), Some("nushell"));
        assert_eq!(
            normalize_shell_name("C:\\Program Files\\nu.exe"),
            Some("nushell")
        );
    }

    #[test]
    fn normalize_shell_name_no_false_positive_on_gnu() {
        // "gnu" contains "nu" but is not nushell — require exact match.
        assert_eq!(normalize_shell_name("gnu"), None);
    }

    #[test]
    fn normalize_shell_name_rejects_unknown_values() {
        assert_eq!(normalize_shell_name(""), None);
        assert_eq!(normalize_shell_name("python"), None);
    }

    #[test]
    fn quote_helpers_escape_shell_metacharacters() {
        assert_eq!(
            posix_single_quote("/tmp/hook' > file"),
            "'/tmp/hook'\\'' > file'"
        );
        assert_eq!(
            powershell_single_quote("C:\\temp\\it's.ps1"),
            "'C:\\temp\\it''s.ps1'"
        );
    }

    /// Each per-shell snippet must carry the BEGIN/END markers (for external
    /// dedupe), reference `tirith prompt-status --short`, guard against double-eval,
    /// and single-quote the substitution so it defers to prompt render.
    #[test]
    fn prompt_status_snippet_zsh_is_marker_wrapped_and_deferred() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let s = prompt_status_snippet("zsh");
        assert!(s.contains("# >>> tirith prompt-status (M8 ch6) >>>"));
        assert!(s.contains("# <<< tirith prompt-status (M8 ch6) <<<"));
        assert!(s.contains("setopt PROMPT_SUBST"));
        assert!(s.contains("_TIRITH_PROMPT_STATUS_LOADED"));
        // Single-quoted so PROMPT re-renders each redraw, AND the non-exported
        // TIRITH_STATUS is forwarded inline so the child can actually read it
        // (a bare `tirith prompt-status` child sees a non-exported var as unset).
        assert!(s.contains("/opt/Tirith Bin/tirith"));
        assert!(!s.contains(" tirith prompt-status --short"));
    }

    #[test]
    fn prompt_status_snippet_bash_uses_ps1_with_single_quoted_subst() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let s = prompt_status_snippet("bash");
        assert!(s.contains("/opt/Tirith Bin/tirith"));
        assert!(!s.contains(" tirith prompt-status --short"));
        assert!(s.contains("_TIRITH_PROMPT_STATUS_LOADED"));
        assert!(s.contains("# >>> tirith prompt-status (M8 ch6) >>>"));
        assert!(s.contains("# <<< tirith prompt-status (M8 ch6) <<<"));
    }

    #[test]
    fn prompt_status_snippet_fish_wraps_right_prompt() {
        let s = prompt_status_snippet("fish");
        assert!(s.contains("function fish_right_prompt"));
        // Forwards the non-exported TIRITH_STATUS via `env` so the child sees it.
        assert!(s.contains("'/opt/Tirith Bin/tirith' prompt-status --short"));
        assert!(s.contains("_TIRITH_PROMPT_STATUS_LOADED"));
    }

    #[cfg(any(unix, windows))]
    #[cfg_attr(
        unix,
        ignore = "requires TIRITH_NATIVE_PROFILE_EXECUTABLE pointing to pwsh"
    )]
    #[test]
    fn prompt_status_powershell_uses_only_the_loaded_checker() {
        use super::{powershell_path_literal, PowerShellInit, POWERSHELL_PROMPT_STATUS};
        use std::fs;
        use std::path::PathBuf;

        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let cwd = &state.roots().cwd;
        // Emptying this file makes both native checkers exit 1 without output.
        fs::write(cwd.join("--short"), "active prompt-status\r\n").unwrap();
        #[cfg(unix)]
        let (host, checker) = {
            use std::os::unix::fs::PermissionsExt as _;

            let host = PathBuf::from(std::env::var_os("TIRITH_NATIVE_PROFILE_EXECUTABLE").unwrap());
            let checker = cwd.join("owner's $checker");
            fs::write(
                &checker,
                r#"#!/bin/sh
[ "$#" = 2 ] && [ "$1" = prompt-status ] && [ "$2" = --short ] && [ "$TIRITH_STATUS" = blocks ] || exit 1
[ -s ./--short ] || exit 1
printf 'active prompt-status\n'
"#,
            )
            .unwrap();
            fs::set_permissions(&checker, fs::Permissions::from_mode(0o700)).unwrap();
            (host, checker)
        };
        #[cfg(windows)]
        let (host, checker) = {
            // Exercise a real .exe from Windows PowerShell 5.1: findstr
            // searches the file "--short" for the pattern "prompt-status".
            let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
            (
                system.join("WindowsPowerShell/v1.0/powershell.exe"),
                system.join("findstr.exe"),
            )
        };
        assert!(host.is_absolute());
        let child = powershell_path_literal(&host).unwrap();
        let active = powershell_path_literal(&checker.canonicalize().unwrap()).unwrap();
        let other = std::env::current_exe().unwrap().canonicalize().unwrap();
        let init = PowerShellInit {
            shell: if cfg!(windows) { "powershell" } else { "pwsh" },
            hook: None,
            launcher: &powershell_path_literal(&other).unwrap(),
        };
        // Like the other double-source tests, start at the shipped guard:
        // this script host is not evidence of interactive PSReadLine activation.
        let script = cwd.join("prompt.ps1");
        fs::write(
            &script,
            format!(
                r#"{bom}$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
function Get-CallerExit {{
    $code = Get-Variable -Scope Global -Name LASTEXITCODE -ErrorAction Ignore
    if ($null -eq $code) {{ return 'unset' }}
    if ($null -eq $code.Value) {{ return 'null' }}
    $code.Value
}}
$global:ownerRunsChild = $false
function global:prompt {{
    "owner=$env:TIRITH_STATUS code=$(Get-CallerExit)"
    if ($global:ownerRunsChild) {{ & {child} -NoLogo -NoProfile -NonInteractive -Command 'exit 0' }}
}}
function Show-Prompt {{
    $rendered = prompt
    if ($rendered -isnot [string]) {{ throw 'unexpected prompt output' }}
    [Console]::Out.WriteLine("$rendered after=$(Get-CallerExit)")
}}
$env:TIRITH_STATUS = 'outer'
$global:TIRITH_STATUS = 'blocks'
$global:_TIRITH_BIN = {active}
$global:_TIRITH_PS_LOADED = $true
{init}
{POWERSHELL_PROMPT_STATUS}
{POWERSHELL_PROMPT_STATUS}
& {child} -NoLogo -NoProfile -NonInteractive -Command 'exit 37'
Show-Prompt
$global:_TIRITH_PS_LOADED = $false
Show-Prompt
$global:_TIRITH_PS_LOADED = $true
$global:_TIRITH_BIN = 'tirith'
function global:tirith {{ throw 'unexpected name lookup' }}
Show-Prompt

$global:_TIRITH_BIN = {active}
$global:LASTEXITCODE = $null
Show-Prompt
Remove-Variable -Scope Global -Name LASTEXITCODE
Set-StrictMode -Version Latest
Show-Prompt
$global:ownerRunsChild = $true
Show-Prompt
$global:ownerRunsChild = $false
[IO.File]::WriteAllText([IO.Path]::Combine($PSScriptRoot, '--short'), '')
Show-Prompt

$global:_TIRITH_BIN = [IO.Path]::Combine($PSScriptRoot, 'missing.exe')
try {{ $null = prompt; throw 'missing checker did not fail' }}
catch [System.Management.Automation.CommandNotFoundException] {{
    [Console]::Out.WriteLine("failed=$env:TIRITH_STATUS after=$(Get-CallerExit)")
}}
"#,
                bom = '\u{feff}'
            ),
        )
        .unwrap();
        let output = state
            .apply_to_command(&mut std::process::Command::new(host))
            .env("POWERSHELL_TELEMETRY_OPTOUT", "1")
            .env("POWERSHELL_UPDATECHECK", "Off")
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-File"])
            .arg(script)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = std::str::from_utf8(&output.stdout).unwrap();
        assert!(
            stdout.lines().eq([
                "active prompt-status owner=outer code=37 after=37",
                "[tirith:unknown] owner=outer code=37 after=37",
                "[tirith:unknown] owner=outer code=37 after=37",
                "active prompt-status owner=outer code=null after=null",
                "active prompt-status owner=outer code=unset after=unset",
                "active prompt-status owner=outer code=unset after=0",
                " owner=outer code=0 after=0",
                "failed=outer after=0",
            ]),
            "{stdout:?}"
        );
    }

    #[test]
    fn prompt_status_snippet_quotes_an_executable_with_a_single_quote() {
        let executable = Path::new("/opt/Tirith's Bin/tirith");
        for shell in ["zsh", "bash", "fish"] {
            let snippet = prompt_status_snippet_for(shell, executable);
            assert!(snippet.contains("Tirith"), "shell={shell}: {snippet}");
            assert!(!snippet.contains(" tirith prompt-status --short"));
        }
    }

    #[test]
    fn prompt_status_snippet_nushell_explains_no_live_status() {
        let s = prompt_status_snippet("nushell");
        // Nushell exposes no non-exported TIRITH_STATUS, so the snippet must be an
        // HONEST explanation (warn-only, no live status), NOT a prompt-status
        // command that would always render `off`.
        assert!(s.contains("warn-only"));
        assert!(s.contains("docs/prompt-status.md"));
        // Must NOT hand the user runnable prompt wiring that would render `off`.
        // (The `# >>> tirith prompt-status` MARKER legitimately names the command;
        // we guard against the old `$env.PROMPT_COMMAND` closure instead.)
        assert!(
            !s.contains("PROMPT_COMMAND"),
            "nushell snippet must not suggest a runnable prompt closure (always reads off); got: {s}"
        );
    }

    #[test]
    fn materialized_hooks_require_and_repair_exact_asset_and_version_bytes() {
        let data_dir = tempfile::tempdir().unwrap();
        let (shell_dir, wrote) = materialize_hooks_at(data_dir.path()).unwrap();
        assert!(wrote);
        assert_eq!(
            std::fs::read(shell_dir.join("tirith.sh")).unwrap(),
            crate::assets::TIRITH_SH.as_bytes()
        );
        assert_eq!(
            std::fs::read(shell_dir.join("lib/zsh-hook.zsh")).unwrap(),
            crate::assets::ZSH_HOOK.as_bytes()
        );
        assert_eq!(
            std::fs::read(shell_dir.join("lib/bash-hook.bash")).unwrap(),
            crate::assets::BASH_HOOK.as_bytes()
        );
        assert_eq!(
            std::fs::read(shell_dir.join("lib/fish-hook.fish")).unwrap(),
            crate::assets::FISH_HOOK.as_bytes()
        );
        assert_eq!(
            std::fs::read(shell_dir.join("lib/powershell-hook.ps1")).unwrap(),
            crate::assets::POWERSHELL_HOOK.as_bytes()
        );
        assert_eq!(
            std::fs::read(shell_dir.join("lib/nushell-hook.nu")).unwrap(),
            crate::assets::NUSHELL_HOOK.as_bytes()
        );
        assert_eq!(
            std::fs::read(shell_dir.join(".hooks-version")).unwrap(),
            format!("{}\n", env!("CARGO_PKG_VERSION")).as_bytes()
        );
        assert!(materialized_hooks_match_at(data_dir.path()).unwrap());

        std::fs::write(shell_dir.join("lib/zsh-hook.zsh"), b"tampered\n").unwrap();
        std::fs::write(
            shell_dir.join(".hooks-version"),
            format!("{}\n", env!("CARGO_PKG_VERSION")),
        )
        .unwrap();
        assert!(!materialized_hooks_match_at(data_dir.path()).unwrap());
        let (_, repaired) = materialize_hooks_at(data_dir.path()).unwrap();
        assert!(repaired);
        assert_eq!(
            std::fs::read(shell_dir.join("lib/zsh-hook.zsh")).unwrap(),
            crate::assets::ZSH_HOOK.as_bytes()
        );

        std::fs::write(shell_dir.join(".hooks-version"), env!("CARGO_PKG_VERSION")).unwrap();
        assert!(!materialized_hooks_match_at(data_dir.path()).unwrap());
        let (_, repaired_version) = materialize_hooks_at(data_dir.path()).unwrap();
        assert!(repaired_version);
        assert_eq!(
            std::fs::read(shell_dir.join(".hooks-version")).unwrap(),
            format!("{}\n", env!("CARGO_PKG_VERSION")).as_bytes()
        );
        let (_, rewrote_current_bundle) = materialize_hooks_at(data_dir.path()).unwrap();
        assert!(!rewrote_current_bundle);
    }

    #[cfg(unix)]
    #[test]
    fn materialization_keeps_exact_siblings_in_place_during_repair() {
        use std::fs::{self, File};
        use std::os::unix::fs::MetadataExt as _;

        let data = tempfile::tempdir().unwrap();
        let (shell, _) = materialize_hooks_at(data.path()).unwrap();
        // Hold the old files open so a replacement cannot recycle an inode.
        let original =
            super::MATERIALIZED_FILES.map(|(name, _)| File::open(shell.join(name)).unwrap());
        let damaged = "lib/fish-hook.fish";
        let mut bytes = assets::FISH_HOOK.as_bytes().to_vec();
        bytes[0] ^= 1;
        fs::write(shell.join(damaged), bytes).unwrap();
        assert!(materialize_hooks_at(data.path()).unwrap().1);
        assert!(!materialize_hooks_at(data.path()).unwrap().1);
        for ((name, expected), old) in super::MATERIALIZED_FILES.into_iter().zip(original) {
            let path = shell.join(name);
            let replaced = fs::metadata(&path).unwrap().ino() != old.metadata().unwrap().ino();
            assert_eq!(replaced, name == damaged, "{name}");
            assert!(fs::read(path).unwrap() == expected, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn materialization_refuses_a_linked_version_before_publishing_repairs() {
        let data = tempfile::tempdir().unwrap();
        let (shell, _) = materialize_hooks_at(data.path()).unwrap();
        let damaged = shell.join("lib/bash-hook.bash");
        std::fs::write(&damaged, b"stale\n").unwrap();
        let version = shell.join(".hooks-version");
        let target = data.path().join("version");
        std::fs::rename(&version, &target).unwrap();
        std::os::unix::fs::symlink(&target, version).unwrap();
        assert!(materialize_hooks_at(data.path()).is_err());
        assert_eq!(std::fs::read(damaged).unwrap(), b"stale\n");
        assert_eq!(
            std::fs::read(target).unwrap(),
            concat!(env!("CARGO_PKG_VERSION"), "\n").as_bytes()
        );
    }

    #[test]
    fn concurrent_first_materialization_succeeds_for_every_caller() {
        for _ in 0..4 {
            let data_dir = tempfile::tempdir().unwrap();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
            let workers: Vec<_> = (0..16)
                .map(|_| {
                    let root = data_dir.path().to_path_buf();
                    let barrier = std::sync::Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        materialize_hooks_at(&root)
                    })
                })
                .collect();
            for worker in workers {
                let (shell_dir, _) = worker.join().unwrap().unwrap();
                assert_eq!(shell_dir, data_dir.path().join("shell"));
            }
            assert!(materialized_hooks_match_at(data_dir.path()).unwrap());
        }
    }

    #[cfg(unix)]
    #[test]
    fn materialized_hooks_reject_symlinked_lib_directory_without_external_write() {
        use std::os::unix::fs::symlink;

        let data_dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let shell_dir = data_dir.path().join("shell");
        std::fs::create_dir(&shell_dir).unwrap();
        symlink(outside.path(), shell_dir.join("lib")).unwrap();

        let error = materialize_hooks_at(data_dir.path()).unwrap_err();
        assert!(error.contains("could not bind materialized hook destination"));
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
        assert!(!shell_dir.join("tirith.sh").exists());
    }

    #[cfg(unix)]
    #[test]
    fn materialized_hooks_reject_symlinked_leaf_without_touching_target() {
        use std::os::unix::fs::symlink;

        let data_dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let sentinel = outside.path().join("sentinel");
        std::fs::write(&sentinel, b"unchanged").unwrap();
        let lib_dir = data_dir.path().join("shell/lib");
        std::fs::create_dir_all(&lib_dir).unwrap();
        symlink(&sentinel, lib_dir.join("zsh-hook.zsh")).unwrap();

        let error = materialize_hooks_at(data_dir.path()).unwrap_err();
        assert!(error.contains("could not bind materialized hook destination"));
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"unchanged");
        assert!(!data_dir.path().join("shell/tirith.sh").exists());
    }

    #[test]
    fn materialized_hooks_reject_non_directory_parents_and_non_regular_leaves() {
        let file_shell_root = tempfile::tempdir().unwrap();
        std::fs::write(file_shell_root.path().join("shell"), b"not a directory").unwrap();
        let shell_error = materialize_hooks_at(file_shell_root.path()).unwrap_err();
        assert!(shell_error.contains("could not bind materialized hook destination"));

        let file_lib_root = tempfile::tempdir().unwrap();
        let shell_dir = file_lib_root.path().join("shell");
        std::fs::create_dir(&shell_dir).unwrap();
        std::fs::write(shell_dir.join("lib"), b"not a directory").unwrap();
        let lib_error = materialize_hooks_at(file_lib_root.path()).unwrap_err();
        assert!(lib_error.contains("could not bind materialized hook destination"));
        assert!(!shell_dir.join("tirith.sh").exists());

        let directory_leaf_root = tempfile::tempdir().unwrap();
        let directory_leaf = directory_leaf_root.path().join("shell/lib/zsh-hook.zsh");
        std::fs::create_dir_all(&directory_leaf).unwrap();
        let leaf_error = materialize_hooks_at(directory_leaf_root.path()).unwrap_err();
        assert!(leaf_error.contains("refusing non-regular materialized hook destination"));
        assert!(!directory_leaf_root.path().join("shell/tirith.sh").exists());
    }
}
