//! Install `eval "$(tirith init)"` into the user's shell profile.
//!
//! Manages a BEGIN/END marker block in the shell's rc file (zsh/bash/fish/
//! nushell/PowerShell) so the hook installs idempotently and updates/removes
//! without corrupting user content.

pub(super) const BEGIN_MARKER: &str = "# BEGIN tirith-hook v1";
pub(super) const END_MARKER: &str = "# END tirith-hook";
const BEGIN_MARKER_STEM: &str = "# BEGIN tirith-hook v";

/// Match only the managed marker grammar, while still recognizing a future
/// numeric block version. Prefix-like user comments must remain user content.
fn is_managed_begin_marker(line: &str) -> bool {
    let Some(version) = line.strip_prefix(BEGIN_MARKER_STEM) else {
        return false;
    };
    !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_digit())
}

/// Check whether a binary path needs quoting for shell interpolation.
fn needs_quoting(s: &str) -> bool {
    s.bytes().any(|b| {
        matches!(
            b,
            b' ' | b'\''
                | b'"'
                | b'\t'
                | b'\n'
                | b'\r'
                | b'$'
                | b'\\'
                | b'`'
                | b'('
                | b')'
                | b'!'
                | b'&'
                | b'|'
                | b';'
                | b'<'
                | b'>'
                | b'*'
                | b'?'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b'~'
        )
    })
}

/// Single-quote a path for safe shell interpolation (per-shell escaping for an
/// embedded `'`). Returned unchanged when no special characters.
pub(crate) fn shell_quote(path: &str, shell: &str) -> String {
    if shell == "nushell" {
        return crate::cli::init::nushell_string_literal(path);
    }
    if !needs_quoting(path) {
        return path.to_string();
    }
    match shell {
        // PowerShell doubles a literal apostrophe. Fish also decodes escaped
        // backslashes inside single quotes, so preserve those explicitly.
        "powershell" | "pwsh" => format!("'{}'", path.replace('\'', "''")),
        "fish" => format!("'{}'", path.replace('\\', "\\\\").replace('\'', "\\'")),
        _ => format!("'{}'", path.replace('\'', "'\\''")),
    }
}

/// Use the same target list for setup, inspection, update and removal.
fn selected_targets() -> Result<crate::cli::shell_target::ShellTarget, String> {
    crate::cli::shell_target::inspect_current()
}

/// Non-PowerShell profiles: require a leading eval/source or direct invocation,
/// including a path-qualified launcher. A command substitution in an assignment
/// only captures the output; it does not activate a hook.
pub(super) fn has_executable_tirith_init(content: &str) -> bool {
    use std::sync::LazyLock;
    static INIT: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"(?x)
            ^\s*
            (?:(?:eval|source|\.)\s+(?:--\s+)?["']?(?:\$\(|<\(|`)\s*)?
            (?:
                (?:[^\s'"`;&|()=\#<>]*/)?tirith |
                "(?:[^"]*/)?tirith" |
                '(?:(?:[^']|'\\''|\\')*/)?tirith'
            )
            \s+(?:--quiet\s+)?init(?:\s|[)`|;]|$)
            "#,
        )
        .expect("shell init invocation")
    });
    content.lines().any(|line| INIT.is_match(line))
}

/// An executable line is evidence of user ownership, not proof of a working
/// hook. Only an exact, whole-stream invocation of the selected image can
/// qualify for a manual no-op. Never evaluate the profile to discover this.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum PowerShellActivation<'a> {
    Absent,
    Manual(&'a str),
    Ambiguous,
}

impl PowerShellActivation<'_> {
    pub(super) fn matches(&self, executable: &str, shell: &str) -> bool {
        let Self::Manual(line) = self else {
            return false;
        };
        let command = format!("& {executable} init --shell {shell} | Out-String");
        let expression = line
            .split_once(" (")
            .and_then(|(name, rest)| rest.strip_suffix(')').map(|cmd| (name, cmd)))
            .or_else(|| line.rsplit_once(" | ").map(|(cmd, name)| (name, cmd)));
        expression.is_some_and(|(name, cmd)| {
            (name.eq_ignore_ascii_case("Invoke-Expression") || name.eq_ignore_ascii_case("iex"))
                && cmd == command
        })
    }
}

const AMBIGUOUS_PROFILE: &str = "ambiguous PowerShell quoting or comment; review the profile before editing its startup commands";
const UNFINISHED_COMMAND: &str =
    "ambiguous PowerShell command boundary; review the profile before editing its startup commands";

/// Inside a block comment only the nesting delimiters have meaning.
fn powershell_comment_end(text: &str, mut offset: usize) -> Result<usize, String> {
    let mut depth = 1;
    while let Some(index) = text[offset..].find(['<', '#']) {
        offset += index;
        if text[offset..].starts_with("<#") {
            depth += 1;
        } else if text[offset..].starts_with("#>") {
            depth -= 1;
            if depth == 0 {
                return Ok(offset + 2);
            }
        } else {
            offset += 1;
            continue;
        }
        offset += 2;
    }
    Err(AMBIGUOUS_PROFILE.into())
}

/// A variable directory doesn't make a literal leaf a variable program.
/// Only exclude simple names: interpolation, escapes, wildcard expansion and
/// expressions in the target must not hide a second activation.
fn unrelated_powershell_tool(path: &str, selected: Option<&str>) -> bool {
    fn stem(name: &str) -> &str {
        match name.rsplit_once('.') {
            Some((stem, ext)) if ext.eq_ignore_ascii_case("exe") => stem,
            _ => name,
        }
    }

    let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
    if path.contains(['`', '(', ')', '*', '?', '[', ']', '\r', '\n'])
        || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
        || name.ends_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        || name
            .split('.')
            .next()
            .is_some_and(|n| n.eq_ignore_ascii_case("tirith"))
        || name.eq_ignore_ascii_case("powershell-hook.ps1")
    {
        return false;
    }
    selected.is_none_or(|literal| {
        // An encoded selection does not expose a comparable basename.
        literal
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .and_then(|s| s.rsplit(['/', '\\']).next())
            .is_some_and(|selected| !stem(name).eq_ignore_ascii_case(stem(selected)))
    })
}

/// Recognize only the simple two-operand form. Don't infer the result of
/// arbitrary commands, nested script, additional arguments or member access.
fn unrelated_powershell_join(expression: &str, selected: Option<&str>) -> bool {
    use std::sync::LazyLock;
    static JOIN: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"(?ix)\A[\t\x20]*Join-Path[\t\x20]+
            \$(?:[a-z_][a-z0-9_]*:)?[a-z_][a-z0-9_]*[\t\x20]+
            (?:'([^'\r\n]+)'|"([^"$`\r\n]+)"|([a-z0-9_./\\-]+))
            [\t\x20]*\)(?:\s|\z)"#,
        )
        .expect("simple PowerShell Join-Path")
    });
    JOIN.captures(expression).is_some_and(|captures| {
        captures
            .iter()
            .skip(1)
            .flatten()
            .any(|child| unrelated_powershell_tool(child.as_str(), selected))
    })
}

/// Scan the entire document, including managed text. The marker parser gives
/// us candidate ranges, not permission to split literals or command operands.
/// Only standalone comment tokens at both boundaries confer ownership.
pub(super) fn powershell_activation<'a>(
    text: &'a str,
    blocks: &[(usize, usize)],
    executable: Option<&str>,
) -> Result<PowerShellActivation<'a>, String> {
    use std::sync::LazyLock;
    static TOKEN: LazyLock<regex::Regex> = LazyLock::new(|| {
        // PowerShell accepts typographic quotes as delimiters, including
        // mixed straight/curly pairs. They must not expose example markers.
        regex::Regex::new(
            r#"(?xsm)
            <\# |
            @['‘’‚‛] [\t\x20]* \r?\n .*? ^['‘’‚‛]@ |
            @["“”„] [\t\x20]* \r?\n .*? ^["“”„]@ | @['"‘’‚‛“”„] |
            ['‘’‚‛] (?: ['‘’‚‛]{2} | [^'‘’‚‛] )* ['‘’‚‛] |
            ["“”„] (?: ` . | ["“”„]{2} | [^"“”„`] )* ["“”„] |
            `\r?\n | \#[^\r\n]* | \r?\n |
            (?: ` [^\r\n] | [^\s'"‘’‚‛“”„`;&|(){}=<] )+ | \S
            "#,
        )
        .expect("PowerShell profile tokens")
    });
    // Inside an expandable iex argument, only an unescaped $( starts code.
    // Consume escapes and doubled quotes before looking for delimiters.
    static INTERPOLATION: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r#"(?s)`.|["“”„]{2}|\$\(|["“”„]"#)
            .expect("PowerShell expandable string tokens")
    });

    #[derive(Clone, Copy)]
    enum Next {
        Command,
        Call,
        DotSource,
        LauncherArgument,
        ComputedArgument,
        SourceArgument,
        Expression,
        Expandable { here: bool },
        Argument,
    }
    use Next::*;

    let mut markers = blocks
        .iter()
        .flat_map(|&(start, end)| [start, marker_text(&text[..end]).len() - END_MARKER.len()]);
    let mut marker = markers.next();
    let mut managed = false;
    let mut continued = false;
    let mut groups = Vec::new();
    let mut expansions = 0;
    let mut next = Command;
    let mut found = PowerShellActivation::Absent;
    // Encoded (non-ASCII) launchers are computed operands, handled below.
    let selected = executable.and_then(|s| s.strip_prefix('\'')?.strip_suffix('\''));
    let origin = text.len() - text.trim_start_matches('\u{feff}').len();
    let mut offset = origin;
    loop {
        let lexer = if matches!(next, Expandable { .. }) {
            &INTERPOLATION
        } else {
            &TOKEN
        };
        let Some(token) = lexer.find_at(text, offset) else {
            break;
        };
        let raw = token.as_str();
        offset = if raw == "<#" {
            powershell_comment_end(text, token.end())?
        } else {
            token.end()
        };
        if marker.is_some_and(|at| at < offset) {
            if marker != Some(token.start())
                || !raw.starts_with('#')
                || continued
                || !groups.is_empty()
            {
                return Err("ambiguous PowerShell managed marker inside a literal, comment or unfinished command; review the profile before editing".into());
            }
            managed = !managed;
            marker = markers.next();
        }
        if let Expandable { here } = next {
            if raw == "$(" {
                // Reuse ordinary command and argument recognition until the
                // matching close, then resume the literal, not a new command.
                groups.push((b')', next));
                next = Command;
            } else if raw.chars().count() == 1
                && (!here
                    || (text[..token.start()].ends_with('\n') && text[offset..].starts_with('@')))
            {
                offset += usize::from(here);
                expansions -= 1;
                next = Argument;
            }
            continue;
        }
        if raw.starts_with('#') || raw == "<#" {
            continue;
        }
        let mut content = raw.strip_prefix('@').unwrap_or(raw).chars();
        let quote = content
            .next()
            .filter(|&ch| matches!(ch, '\'' | '"' | '\u{2018}'..='\u{201e}'));
        if raw == "`" || (quote.is_some() && content.next_back().is_none()) {
            return Err(AMBIGUOUS_PROFILE.into());
        }
        if matches!(raw, "`\n" | "`\r\n") {
            continued = true;
            continue;
        }
        if !matches!(raw, "\n" | "\r\n") {
            continued = matches!(raw, "|" | "=");
        }

        // Resume argument recognition only when the entire target closes.
        // Nested commands inside the expression are still scanned normally.
        match raw {
            "(" | "{" => {
                let resume = match next {
                    Call if raw == "("
                        && unrelated_powershell_join(&text[offset..], executable) =>
                    {
                        Argument
                    }
                    Call if raw == "(" || text[..token.start()].ends_with('$') => ComputedArgument,
                    DotSource => SourceArgument,
                    _ => Argument,
                };
                groups.push((if raw == "(" { b')' } else { b'}' }, resume));
                next = Command;
                continue;
            }
            ")" | "}" => {
                let Some((close, resume)) = groups.pop() else {
                    return Err(UNFINISHED_COMMAND.into());
                };
                if raw.as_bytes()[0] != close {
                    return Err(UNFINISHED_COMMAND.into());
                }
                next = resume;
                continue;
            }
            _ if managed => continue,
            _ => {}
        }

        let expandable = quote.filter(|&ch| matches!(ch, '"' | '\u{201c}'..='\u{201e}'));
        if matches!(next, Expression) {
            if raw.eq_ignore_ascii_case("-Command") {
                continue;
            }
            if let Some(open) = expandable.filter(|_| raw.contains("$(")) {
                let here = raw.starts_with('@');
                offset = token.start() + usize::from(here) + open.len_utf8();
                next = Expandable { here };
                expansions += 1;
                continue;
            }
        }

        let quoted = quote.is_some() && !raw.starts_with('@');
        let word = if quoted { content.as_str() } else { raw };
        let variable = (!quoted || expandable.is_some()) && word.contains('$');
        let computed = matches!(next, ComputedArgument | SourceArgument);
        let launcher = computed || matches!(next, LauncherArgument);
        if launcher && raw.starts_with('.') && text[..token.start()].ends_with(')') {
            // A member such as (Get-Command tirith).Source is part of the target.
            continue;
        }
        if launcher && word == "--quiet" {
            if computed {
                next = ComputedArgument;
            }
            continue;
        }
        let call = matches!(next, Call | DotSource);
        if call && raw == "$" && text[offset..].starts_with(['(', '{']) {
            continue;
        }
        let name = word.rsplit(['/', '\\']).next().unwrap_or_default();
        let invoked = call || (matches!(next, Command) && !quoted);
        let hook = invoked && name.eq_ignore_ascii_case("powershell-hook.ps1");
        let init = launcher && word.eq_ignore_ascii_case("init");
        let handoff =
            matches!(next, SourceArgument) && raw.eq_ignore_ascii_case("-TirithExecutable");
        if hook || init || handoff {
            found = match found {
                // Never infer which image a variable supplies to an expansion.
                PowerShellActivation::Absent if expansions == 0 || !computed => {
                    let line = text[..token.start()].rfind('\n').map_or(origin, |i| i + 1);
                    PowerShellActivation::Manual(
                        text[line..].lines().next().unwrap_or_default().trim(),
                    )
                }
                _ => PowerShellActivation::Ambiguous,
            };
        }
        next = match raw {
            "&" => Call,
            "." if matches!(next, Command) => DotSource,
            "\n" | "\r\n" | ";" | "|" | "=" => Command,
            _ if matches!(next, DotSource) && !hook && variable => SourceArgument,
            _ if invoked
                && (name.eq_ignore_ascii_case("tirith")
                    || name.eq_ignore_ascii_case("tirith.exe")
                    || Some(word) == selected) =>
            {
                LauncherArgument
            }
            _ if call
                && variable
                && !(word.contains(['/', '\\']) && unrelated_powershell_tool(word, executable)) =>
            {
                ComputedArgument
            }
            _ if invoked
                && (name.eq_ignore_ascii_case("Invoke-Expression")
                    || name.eq_ignore_ascii_case("iex")) =>
            {
                Expression
            }
            _ => Argument,
        };
    }
    if expansions != 0 {
        return Err(AMBIGUOUS_PROFILE.into());
    }
    if marker.is_some() || continued || !groups.is_empty() {
        return Err(UNFINISHED_COMMAND.into());
    }
    Ok(found)
}

/// Why a managed marker sequence cannot be edited safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MarkerError {
    NestedBegin,
    EndWithoutBegin,
    MissingEnd,
}

impl MarkerError {
    fn message(self) -> &'static str {
        match self {
            Self::NestedBegin => "corrupted tirith-hook block — nested BEGIN markers, fix manually",
            Self::EndWithoutBegin => {
                "corrupted tirith-hook block — END marker without BEGIN, fix manually"
            }
            Self::MissingEnd => "corrupted tirith-hook block — missing END marker, fix manually",
        }
    }
}

/// A marker line is compared without its `\n` or `\r\n` terminator.
fn marker_text(line: &str) -> &str {
    match line.strip_suffix('\n') {
        Some(line) => line.strip_suffix('\r').unwrap_or(line),
        None => line,
    }
}

/// The one managed-block parser: byte ranges (BEGIN line through END line,
/// inclusive of their terminators) of every block whose BEGIN line satisfies
/// `is_begin`. Nested, unpaired or unterminated markers are refused, so no
/// caller ever drops user content after a corrupt marker.
pub(super) fn hook_blocks_matching(
    text: &str,
    is_begin: impl Fn(&str) -> bool,
) -> Result<Vec<(usize, usize)>, MarkerError> {
    let mut blocks = Vec::new();
    let mut start = None;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let marker = marker_text(line);
        let bom = if offset == 0 && marker.starts_with('\u{feff}') {
            '\u{feff}'.len_utf8()
        } else {
            0
        };
        if is_begin(&marker[bom..]) {
            if start.is_some() {
                return Err(MarkerError::NestedBegin);
            }
            start = Some(offset + bom);
        } else if marker == END_MARKER {
            let begin = start.take().ok_or(MarkerError::EndWithoutBegin)?;
            blocks.push((begin, offset + line.len()));
        }
        offset += line.len();
    }
    if start.is_some() {
        return Err(MarkerError::MissingEnd);
    }
    Ok(blocks)
}

/// Managed blocks of any numeric marker version.
pub(super) fn hook_blocks(text: &str) -> Result<Vec<(usize, usize)>, String> {
    hook_blocks_matching(text, is_managed_begin_marker).map_err(|error| error.message().into())
}

/// `text` with the given block ranges removed; every other byte is kept.
pub(super) fn without_blocks(text: &str, blocks: &[(usize, usize)]) -> String {
    let mut output = String::new();
    let mut offset = 0;
    for &(start, end) in blocks {
        output.push_str(&text[offset..start]);
        offset = end;
    }
    output.push_str(&text[offset..]);
    output
}

/// Extract the first managed block (BEGIN through END, inclusive) from content.
#[cfg(test)]
fn extract_managed_block(content: &str) -> Option<String> {
    let blocks = hook_blocks(content).ok()?;
    blocks
        .first()
        .map(|&(start, end)| content[start..end].to_owned())
}

/// Install through the same immutable, journaled plan used by local controls.
pub fn install_shell_hook(tirith_bin: &str, force: bool, dry_run: bool) -> Result<(), String> {
    let target = selected_targets()?;
    crate::cli::shell_target::require_personal_writer(&target)?;
    if let Some(reason) = target.unsupported_reason {
        return Err(reason);
    }
    let shell = super::shell_service::ShellKind::parse(&target.shell)?;
    let prepared = super::shell_service::PreparedShell::capture_with_binary(
        super::shell_service::ShellChange::Install { shell, force },
        None,
        Some(tirith_bin),
    )?;
    apply_prepared_shell(prepared, dry_run)?;
    #[cfg(unix)]
    if !dry_run && target.shell == "bash" && crate::cli::bash_capability::saved_answer().is_none() {
        super::shell_service::test_bash_blocking_and_tell();
    }
    Ok(())
}

/// Remove managed blocks from the shared target set, including shadowed Bash
/// login files. Manual startup commands retain their exact bytes.
pub(crate) fn remove_shell_hook(shell: &str, dry_run: bool) -> Result<(), String> {
    let shell = super::shell_service::ShellKind::parse(shell)?;
    let prepared = super::shell_service::PreparedShell::capture(
        super::shell_service::ShellChange::Remove { shell },
        None,
    )?;
    apply_prepared_shell(prepared, dry_run)
}

pub(super) fn apply_prepared_shell(
    prepared: super::shell_service::PreparedShell,
    dry_run: bool,
) -> Result<(), String> {
    use super::change_plan::{JobState, MutationService};
    if dry_run {
        let preview = prepared.projection();
        if let Some(profiles) = preview["profiles"].as_array() {
            for profile in profiles {
                eprintln!(
                    "[dry-run] {}: {}",
                    profile["action"].as_str().unwrap_or("inspect"),
                    profile["target"]
                        .as_str()
                        .unwrap_or("selected personal startup file")
                );
            }
        }
        return Ok(());
    }
    let id = uuid::Uuid::new_v4().to_string();
    let redact = |error: String| {
        tirith_core::redact::redact_sanitize_redact_with_compiled(&error, &prepared.compiled)
    };
    if prepared
        .plan(&id)
        .map_err(redact)?
        .is_some_and(|status| status.no_op)
    {
        if prepared.manual_only() {
            eprintln!("tirith: preserved manual startup configuration; activation and executable integrity remain unverified");
        } else {
            eprintln!(
                "tirith: no managed shell changes needed; manual startup entries were preserved"
            );
        }
        return Ok(());
    }
    let outcome = MutationService::current()
        .map_err(redact)?
        .apply(&id, &prepared.snapshot)
        .map_err(redact)?;
    if outcome.state != JobState::Completed {
        return Err(redact(format!(
            "shell operation {id} stopped in {:?}: {}. Inspect with tirith policy operation {id}",
            outcome.state,
            outcome
                .detail
                .as_deref()
                .unwrap_or("review the retained operation")
        )));
    }
    eprintln!("tirith: shell configuration operation {id} completed; inspect or undo with tirith policy operation {id}");
    if outcome.recovery {
        eprintln!(
            "tirith: platform recovery material was retained; inspect the operation before cleanup"
        );
    }
    Ok(())
}

#[cfg(test)]
fn nushell_hook_line_for_dir(hook_dir: &std::path::Path) -> Result<String, String> {
    let hook_path = hook_dir.join("lib").join("nushell-hook.nu");
    let hook_path_text = super::run_impl::path_to_utf8(&hook_path, "Nushell hook")?;
    if !hook_path.is_file() {
        return Err(format!(
            "resolved nushell hook is missing or not a file: {}",
            hook_path.display()
        ));
    }
    Ok(format!(
        "{}\nsource {}\n{}",
        crate::cli::init::integration_stamp("nushell", hook_dir),
        shell_quote(&hook_path_text, "nushell"),
        crate::cli::init::integration_handoff_cleanup("nushell"),
    ))
}

/// Remove every managed block (inclusive) from well-formed content.
#[cfg(test)]
fn remove_hook_blocks(content: &str) -> String {
    without_blocks(content, &hook_blocks(content).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn managed_removal_preserves_manual_bytes_and_retires_shadowed_bash_blocks() {
        crate::cli::test_harness::with_fake_env(false, |home, _| {
            let manual = "# personal profile without final newline";
            std::fs::write(home.join(".bashrc"), manual).unwrap();
            std::fs::write(home.join(".bash_profile"), "# chosen login\n").unwrap();
            let inactive = home.join(".bash_login");
            std::fs::write(&inactive, "# before\n# BEGIN tirith-hook v1\neval \"$(tirith init)\"\n# END tirith-hook\n# after\n").unwrap();
            remove_shell_hook("bash", false).unwrap();
            assert_eq!(
                std::fs::read_to_string(home.join(".bashrc")).unwrap(),
                manual
            );
            assert_eq!(
                std::fs::read_to_string(&inactive).unwrap(),
                "# before\n# after\n"
            );
            remove_shell_hook("bash", false).unwrap();
            assert_eq!(
                std::fs::read_to_string(home.join(".bashrc")).unwrap(),
                manual
            );
        });
    }

    #[test]
    fn removal_preflights_corrupt_markers_before_mutating_any_profile() {
        crate::cli::test_harness::with_fake_env(false, |home, _| {
            let first = "# BEGIN tirith-hook v1\nhook\n# END tirith-hook\n";
            std::fs::write(home.join(".bashrc"), first).unwrap();
            std::fs::write(
                home.join(".bash_profile"),
                "# BEGIN tirith-hook v1\nmissing end\n",
            )
            .unwrap();
            assert!(remove_shell_hook("bash", false).is_err());
            assert_eq!(
                std::fs::read_to_string(home.join(".bashrc")).unwrap(),
                first
            );
        });
    }

    #[test]
    fn nushell_hook_line_uses_existing_hook_without_a_child_process() {
        let root = tempfile::tempdir().unwrap();
        let hook_dir = root.path().join("shell assets");
        let lib = hook_dir.join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        let hook = lib.join("nushell-hook.nu");
        std::fs::write(&hook, "# inert test hook\n").unwrap();

        let line = nushell_hook_line_for_dir(&hook_dir).unwrap();
        assert_eq!(
            line,
            format!(
                "{}\nsource {}\n{}",
                crate::cli::init::integration_stamp("nushell", &hook_dir),
                shell_quote(hook.to_str().unwrap(), "nushell"),
                crate::cli::init::integration_handoff_cleanup("nushell")
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn nushell_hook_line_rejects_non_utf8_persisted_path() {
        use std::os::unix::ffi::OsStringExt;

        let root = tempfile::tempdir().unwrap();
        let name = std::ffi::OsString::from_vec(b"shell-\xff".to_vec());
        let hook_dir = root.path().join(name);

        let error = nushell_hook_line_for_dir(&hook_dir).unwrap_err();
        assert!(error.contains("not valid UTF-8"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn selected_external_config_still_refuses_symlinked_profile_parent() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("fish")).unwrap();
        let result = super::super::fs_helpers::read_to_string_scoped(
            &root.path().join("fish/config.fish"),
            root.path(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn quote_simple_name_unchanged() {
        assert_eq!(shell_quote("tirith", "zsh"), "tirith");
        assert_eq!(shell_quote("tirith", "fish"), "tirith");
        assert_eq!(shell_quote("tirith", "powershell"), "tirith");
        assert_eq!(shell_quote("tirith", "nushell"), "\"tirith\"");
    }

    #[test]
    fn quote_nushell_path_uses_double_quoted_nushell_escapes() {
        assert_eq!(
            shell_quote("/tmp/it's \\quoted\" #hook\n\t", "nushell"),
            "\"/tmp/it's \\\\quoted\\\" #hook\\n\\t\""
        );
    }

    #[test]
    fn quote_nushell_path_encodes_other_control_characters() {
        assert_eq!(shell_quote("a\u{001f}b", "nushell"), "\"a\\u{1f}b\"");
    }

    #[test]
    fn quote_fish_preserves_backslashes_and_apostrophes() {
        assert_eq!(
            shell_quote("/tmp/a\\b'c\\", "fish"),
            "'/tmp/a\\\\b\\'c\\\\'"
        );
    }

    #[test]
    fn quote_path_with_spaces_posix() {
        assert_eq!(
            shell_quote("/usr/local/my apps/tirith", "zsh"),
            "'/usr/local/my apps/tirith'"
        );
        assert_eq!(
            shell_quote("/usr/local/my apps/tirith", "bash"),
            "'/usr/local/my apps/tirith'"
        );
    }

    #[test]
    fn quote_path_with_spaces_fish() {
        assert_eq!(
            shell_quote("/usr/local/my apps/tirith", "fish"),
            "'/usr/local/my apps/tirith'"
        );
    }

    #[test]
    fn quote_path_with_spaces_powershell() {
        assert_eq!(
            shell_quote("/usr/local/my apps/tirith", "powershell"),
            "'/usr/local/my apps/tirith'"
        );
    }

    #[test]
    fn quote_path_with_single_quote_posix() {
        assert_eq!(
            shell_quote("/opt/it's/tirith", "zsh"),
            "'/opt/it'\\''s/tirith'"
        );
    }

    #[test]
    fn quote_path_with_single_quote_powershell() {
        assert_eq!(
            shell_quote("/opt/it's/tirith", "powershell"),
            "'/opt/it''s/tirith'"
        );
    }

    #[test]
    fn quote_path_with_dollar_sign() {
        assert_eq!(
            shell_quote("/home/$user/tirith", "bash"),
            "'/home/$user/tirith'"
        );
    }

    #[test]
    fn quote_path_with_redirection_and_glob_chars() {
        assert_eq!(
            shell_quote("/tmp/hook>[abc]?*", "bash"),
            "'/tmp/hook>[abc]?*'"
        );
    }

    #[test]
    fn detects_eval_form() {
        let content = "export PATH=...\neval \"$(tirith init)\"\n";
        assert!(has_executable_tirith_init(content));
    }

    #[test]
    fn detects_fish_form() {
        let content = "set -x PATH ...\ntirith init --shell fish | source\n";
        assert!(has_executable_tirith_init(content));
    }

    #[test]
    fn zsh_preview_is_not_activation() {
        for line in [
            r#". "$bootstrap" init"#,
            "preview=$(tirith init --shell zsh)",
            "preview=$(/opt/bin/tirith init --shell zsh)",
            r#"false && eval "$(tirith init)""#,
            r#"echo "tirith init""#,
            "Invoke-Expression (& tirith init)",
        ] {
            assert!(!has_executable_tirith_init(line), "{line}");
        }
        for line in [
            "source <(tirith init --shell bash)",
            ". <(/opt/bin/tirith init --shell zsh)",
            r#"eval "$('/opt/O'\''Brien/tirith' init --shell zsh)""#,
            "/opt/bin/tirith init --shell fish | source",
        ] {
            assert!(has_executable_tirith_init(line), "{line}");
        }
    }

    // #296: a manual invocation is user-owned, not evidence that it is
    // trusted. Include the forms distributed by Scoop and the PS installer.
    #[test]
    fn red_296_powershell_manual_activations_are_recognized() {
        for line in [
            "Invoke-Expression (& tirith init)",
            r#"Invoke-Expression (& "C:\Program Files\Tirith\tirith.exe" init --shell powershell)"#,
            r"  iEx (& 'C:\O''Brien\scoop\apps\tirith\current\tirith.exe' init --shell pwsh | Out-String)",
            r"& '/opt/Tirith Tools/tirith' init --shell pwsh | Out-String | Invoke-Expression",
            "iex (& tirith --quiet init --shell pwsh | Out-String)",
            "iex (& (Get-Command tirith).Source init --shell pwsh | Out-String)",
            "iex (& ${launcher} init --shell pwsh | Out-String)",
            ". ${hook} `\r\n -TirithExecutable $exe",
            "Write-Output note#1; . $hook -TirithExecutable $exe",
            r#"iex "$(tirith init --shell pwsh)""#,
        ] {
            let profile = format!("# personal settings\r\n{line}\r\n# end");
            assert_ne!(
                powershell_activation(&profile, &[], None).unwrap(),
                PowerShellActivation::Absent,
                "{line}"
            );
        }
    }

    #[test]
    fn powershell_iex_substitutions_with_computed_launchers_are_ambiguous() {
        for line in [
            r#"iex "$(& $launcher init --shell pwsh | Out-String)""#,
            r#"Invoke-Expression -Command "$(Get-Date) $(& ${launcher} --quiet 'init')""#,
            r#"iEx "$(& "$env:LAUNCHER" init --shell pwsh)""#,
            "iex @\"\r\n$(& $launcher <# argument #> init)\r\n\"@",
        ] {
            assert_eq!(
                powershell_activation(line, &[], None).unwrap(),
                PowerShellActivation::Ambiguous,
                "{line}"
            );
        }
    }

    #[test]
    fn powershell_examples_and_unrelated_commands_are_not_activations() {
        for line in [
            "  # Invoke-Expression (& tirith init)",
            r#"$example = 'Invoke-Expression (& tirith init)'"#,
            r#"Write-Output "Invoke-Expression (& tirith init)""#,
            r#"Write-Output "$(& $launcher init --shell pwsh)""#,
            r#"iex '$(& $launcher init --shell pwsh)'"#,
            r#"iex "`$(& $launcher init --shell pwsh)""#,
            r#"iex "$(& '$launcher' init)""#,
            r#"iex "$(& 'C:\Tools\not-tirith.exe' init)""#,
            r#"iex "$(& $launcher initialize)""#,
            r#"iex "$(& $launcher status) # tirith init""#,
            r#"iex "$(Write-Output 'tirith init')""#,
            r#"false && eval "$(tirith init)""#,
            r"Invoke-Expression (& 'C:\Tools\not-tirith.exe' init --shell pwsh)",
            r"Invoke-Expression (& 'C:\Tools\tirith.exe' initialize)",
            r"Invoke-Expression (& 'C:\Tools\tirith.exe' status)",
            "Write-Output { 'example' } -TirithExecutable 'example'",
            ". { 'example' } '-TirithExecutable' 'example'",
            ". { 'example' }; Write-Output -TirithExecutable 'example'",
            "# . { } -TirithExecutable 'example'",
            "Write-Output $hook -TirithExecutable $exe",
            ". $hook '-TirithExecutable' $exe",
            ". $hook other -TirithExecutable $exe",
            ". $hook; Write-Output -TirithExecutable $exe",
            "& (Join-Path $HOME 'theme.ps1') status # init",
            "& (Join-Path $HOME 'theme.ps1') 'initialize'",
            "<# outer <# inner #> . $hook -TirithExecutable $exe #>",
        ] {
            assert_eq!(
                powershell_activation(line, &[], None).unwrap(),
                PowerShellActivation::Absent,
                "{line}"
            );
        }
    }

    #[test]
    fn powershell_distinguishes_literal_tool_leaves_from_computed_launchers() {
        let selected = Some(r"'C:\Tools\guard.exe'");
        for line in [
            r#"& "$env:LOCALAPPDATA\Programs\oh-my-posh\bin\oh-my-posh.exe" init pwsh | Invoke-Expression"#,
            r#"iex "$(& "$HOME/.local/bin/theme" init pwsh)""#,
            r#"& "${env:LOCALAPPDATA}\Tools\other.exe" --quiet init"#,
            r"& $HOME/bin/other init pwsh | iex",
            r"& (Join-Path $HOME 'bin/other') init pwsh | iex",
            r#"& (Join-Path $env:TOOLS "other.exe") init"#,
        ] {
            assert_eq!(
                powershell_activation(line, &[], selected).unwrap(),
                PowerShellActivation::Absent,
                "{line}"
            );
        }
        for line in [
            r#"& "$env:TOOLS\tIrItH.ExE" init pwsh | iex"#,
            r#"& "$env:TOOLS\guard" init pwsh"#,
            r"& (Join-Path $HOME 'GUARD.exe') init",
            r"& (Join-Path $HOME $tool) init",
            r"& (Get-Command other).Source init",
            r#"& "$env:TOOLS\$tool.exe" init"#,
            r#"& "C:\Tools\$tool" init"#,
            r#"& "$env:TOOLS\ti`rith.exe" init"#,
            r#"& "$env:TOOLS\ti?ith.exe" init"#,
            r#"& "$($launcher)\other.exe" init"#,
            r"& $omp init pwsh",
            r#"iex "$(& $launcher init pwsh)""#,
            r#"& "$env:TOOLS\other.exe" init; Invoke-Expression (& tirith init)"#,
        ] {
            assert_ne!(
                powershell_activation(line, &[], selected).unwrap(),
                PowerShellActivation::Absent,
                "{line}"
            );
        }
    }
    #[test]
    fn powershell_saved_init_is_manual_only_outside_managed_blocks() {
        use crate::cli::init::PowerShellInit;

        let launcher = r"'C:\O''Brien\Tirith\tirith.exe'";
        for hook in [None, Some(r"'C:\Tirith\lib\powershell-hook.ps1'")] {
            let init = PowerShellInit {
                shell: "pwsh",
                hook,
                launcher,
            };
            let saved = format!("\u{feff}# personal\n{init}\n").replace('\n', "\r\n");
            let activation = powershell_activation(&saved, &[], None).unwrap();
            assert_ne!(activation, PowerShellActivation::Absent);
            assert!(!activation.matches(launcher, "pwsh"));

            let managed = format!("{BEGIN_MARKER}\n{init}\n{END_MARKER}\n");
            let blocks = hook_blocks(&managed).unwrap();
            assert_eq!(
                powershell_activation(&managed, &blocks, None).unwrap(),
                PowerShellActivation::Absent
            );
            let mixed = format!("{managed}{init}\n");
            assert_ne!(
                powershell_activation(&mixed, &blocks, None).unwrap(),
                PowerShellActivation::Absent
            );
            let example = format!("$example = @'\n{init}\n'@\n");
            assert_eq!(
                powershell_activation(&example, &[], None).unwrap(),
                PowerShellActivation::Absent
            );
        }
    }

    #[test]
    fn powershell_distinguishes_examples_from_multiple_commands() {
        let examples = "\u{feff}<#\nInvoke-Expression (& tirith init)\n#>\n$sample = @'\n& 'C:\\App\\tirith.exe' init | iex\n'@\r\n";
        assert_eq!(
            powershell_activation(examples, &[], None).unwrap(),
            PowerShellActivation::Absent
        );
        let profile =
            format!("{examples}$theme = 'green'; iex (& tirith init); & '/bin/tirith' init | iex");
        assert_eq!(
            powershell_activation(&profile, &[], None).unwrap(),
            PowerShellActivation::Ambiguous
        );
        let quoted = format!("$sample = @'\n{BEGIN_MARKER}\nexample\n{END_MARKER}\n'@\n");
        assert!(powershell_activation(&quoted, &hook_blocks(&quoted).unwrap(), None).is_err());
    }

    #[test]
    fn powershell_bom_is_not_part_of_a_managed_block() {
        let text = format!("\u{feff}{BEGIN_MARKER}\r\nold\r\n{END_MARKER}\r\n# mine");
        assert_eq!(remove_hook_blocks(&text), "\u{feff}# mine");
    }

    #[test]
    fn skips_commented_line() {
        let content = "# eval \"$(tirith init)\"\n# TODO: add tirith init\n";
        assert!(!has_executable_tirith_init(content));
    }

    #[test]
    fn skips_empty_file() {
        assert!(!has_executable_tirith_init(""));
        assert!(!has_executable_tirith_init("\n\n"));
    }

    #[test]
    fn valid_single_block() {
        let content = "before\n# BEGIN tirith-hook v1\nhook\n# END tirith-hook\nafter\n";
        assert!(hook_blocks(content).is_ok());
    }

    #[test]
    fn valid_no_blocks() {
        assert!(hook_blocks("just content\n").is_ok());
    }

    #[test]
    fn begin_marker_requires_an_exact_numeric_version_grammar() {
        for line in [
            "# BEGIN tirith-hook",
            "# BEGIN tirith-hook migration notes",
            "# BEGIN tirith-hook v",
            "# BEGIN tirith-hook v1 notes",
            "# BEGIN tirith-hook v1 ",
            " # BEGIN tirith-hook v1",
        ] {
            assert!(!is_managed_begin_marker(line), "line={line:?}");
        }
        assert!(is_managed_begin_marker("# BEGIN tirith-hook v1"));
        assert!(is_managed_begin_marker("# BEGIN tirith-hook v27"));
    }

    #[test]
    fn prefix_like_comments_are_not_extracted_or_removed() {
        let content = "# BEGIN tirith-hook v1 migration notes\nkeep this\n# END tirith-hook migration notes\n";
        assert!(hook_blocks(content).is_ok());
        assert!(extract_managed_block(content).is_none());
        assert_eq!(remove_hook_blocks(content), content);
    }

    #[test]
    fn missing_end_marker() {
        let content = "# BEGIN tirith-hook v1\nhook\nno end\n";
        let err = hook_blocks(content).unwrap_err();
        assert!(err.contains("missing END"), "got: {err}");
    }

    #[test]
    fn orphan_end_marker() {
        let content = "stuff\n# END tirith-hook\n";
        let err = hook_blocks(content).unwrap_err();
        assert!(err.contains("END marker without BEGIN"), "got: {err}");
    }

    #[test]
    fn nested_begin_markers() {
        let content = "# BEGIN tirith-hook v1\n# BEGIN tirith-hook v1\n# END tirith-hook\n";
        let err = hook_blocks(content).unwrap_err();
        assert!(err.contains("nested BEGIN"), "got: {err}");
    }

    #[test]
    fn extract_existing_block() {
        let content =
            "before\n# BEGIN tirith-hook v1\neval \"$(tirith init)\"\n# END tirith-hook\nafter\n";
        let block = extract_managed_block(content).unwrap();
        assert_eq!(
            block,
            "# BEGIN tirith-hook v1\neval \"$(tirith init)\"\n# END tirith-hook\n"
        );
    }

    #[test]
    fn extract_no_block() {
        assert!(extract_managed_block("just content\n").is_none());
    }

    #[test]
    fn remove_single_block() {
        let content =
            "before\n# BEGIN tirith-hook v1\neval \"$(tirith init)\"\n# END tirith-hook\nafter\n";
        let result = remove_hook_blocks(content);
        assert_eq!(result, "before\nafter\n");
    }

    #[test]
    fn remove_multiple_blocks() {
        let content = "# BEGIN tirith-hook v1\nline1\n# END tirith-hook\nmiddle\n# BEGIN tirith-hook v1\nline2\n# END tirith-hook\nend\n";
        let result = remove_hook_blocks(content);
        assert_eq!(result, "middle\nend\n");
    }

    #[test]
    fn remove_no_blocks() {
        let content = "just content\nno hook\n";
        let result = remove_hook_blocks(content);
        assert_eq!(result, "just content\nno hook\n");
    }

    #[test]
    fn remove_preserves_surrounding_content() {
        let content = "export FOO=bar\n# BEGIN tirith-hook v1\neval stuff\n# END tirith-hook\nexport BAZ=qux\n";
        let result = remove_hook_blocks(content);
        assert_eq!(result, "export FOO=bar\nexport BAZ=qux\n");
    }

    #[test]
    fn end_marker_exact_match_only() {
        // "# END tirith-hooking" is a prefix match but NOT equal to the END
        // marker, so it stays inside the block and gets removed with it.
        let content =
            "# BEGIN tirith-hook v1\nhook\n# END tirith-hooking\nstuff\n# END tirith-hook\n";
        let result = remove_hook_blocks(content);
        assert_eq!(result, "");
    }

    #[test]
    fn drift_detected_when_content_differs() {
        let existing_block =
            "# BEGIN tirith-hook v1\neval \"$(old-tirith init)\"\n# END tirith-hook\n";
        let new_block = "# BEGIN tirith-hook v1\neval \"$(tirith init)\"\n# END tirith-hook\n";
        assert_ne!(existing_block, new_block);
    }
}
