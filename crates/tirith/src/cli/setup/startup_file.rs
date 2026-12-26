//! Does a shell's start-up file start Tirith?
//!
//! Judged from the text and the programs that it names, line by line: a file
//! that only mentions Tirith does not start it. Nothing here runs the file.

use super::shell_profile::{
    has_executable_tirith_init, hook_blocks, powershell_activation, PowerShellActivation,
};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Startup {
    Absent,
    Starts,
    Fails(Failure),
}

/// The file names Tirith, and Tirith does not start from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub cause: Cause,
    /// The line, when the person wrote it. Setup never changes such a line.
    pub own_line: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Cause {
    /// PowerShell cannot run the line, or the reviewed program has changed.
    PowerShellRefuses,
    ProgramMissing(PathBuf),
}

/// `thorough` also hashes the program that a PowerShell block was reviewed for.
/// That is too slow for callers that poll.
pub(crate) fn judge(shell: &str, text: &str, home: Option<&Path>, thorough: bool) -> Startup {
    let powershell = matches!(shell, "powershell" | "pwsh");
    // Markers that do not pair up leave every line to the person.
    let blocks = hook_blocks(text).unwrap_or_default();
    let mut failure = None;
    if powershell {
        for &(start, end) in &blocks {
            let block = &text[start..end];
            if super::shell_service::powershell_block_refuses(block, thorough) {
                failure = Some(Failure {
                    cause: Cause::PowerShellRefuses,
                    own_line: None,
                });
            } else if block.contains(HANDOFF) {
                return Startup::Starts;
            }
        }
    }
    // The parser knows quotes, comments and nested commands. Only a file that it
    // cannot decide is left to the lines alone.
    let own_lines_start_nothing = powershell
        && powershell_activation(text, &blocks, None) == Ok(PowerShellActivation::Absent);
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let managed = blocks
            .iter()
            .any(|&(start, end)| (start..end).contains(&offset));
        offset += line.len();
        let line = line.trim_start_matches('\u{feff}').trim();
        let starts = if powershell {
            powershell_line_names_tirith(line)
        } else {
            line_names_tirith(without_comment(line))
        };
        // Blocks that pass the program on were judged above.
        let judged = powershell && managed && line.contains(HANDOFF);
        let own_nothing = !managed && own_lines_start_nothing;
        if line.starts_with('#') || !starts || judged || own_nothing {
            continue;
        }
        let cause = if powershell && powershell_refuses(line) {
            Cause::PowerShellRefuses
        } else if let Some(program) = missing_program(line, home) {
            Cause::ProgramMissing(program)
        } else {
            return Startup::Starts;
        };
        failure.get_or_insert(Failure {
            cause,
            own_line: (!managed).then(|| line.to_string()),
        });
    }
    failure.map_or(Startup::Absent, Startup::Fails)
}

/// What a PowerShell start-up file passes to the hook, which refuses to start
/// without it.
const HANDOFF: &str = "-TirithExecutable";

/// The line without a comment at its end. Zsh, Bash, Fish and Nushell agree on
/// this much: a `#` outside quotes at the start of a word.
fn without_comment(line: &str) -> &str {
    let mut quote = None;
    let mut word_starts = true;
    let mut characters = line.char_indices();
    while let Some((at, c)) = characters.next() {
        match quote {
            Some('\'') if c == '\\' => {}
            _ if c == '\\' => {
                characters.next();
            }
            Some(open) if c == open => quote = None,
            Some(_) => {}
            None if c == '#' && word_starts => return line[..at].trim_end(),
            None if c == '\'' || c == '"' => quote = Some(c),
            None => {}
        }
        word_starts = c.is_whitespace() || c == ';';
    }
    line
}

fn line_names_tirith(line: &str) -> bool {
    has_executable_tirith_init(line)
        || ["tirith init", "tirith-hook", "_tirith_", "nushell-hook.nu"]
            .iter()
            .any(|name| line.contains(name))
}

fn powershell_line_names_tirith(line: &str) -> bool {
    static INIT: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"(?i)(?:^|[\s(&'"\\/|;=])tirith(?:\.exe)?['"]?\s+(?:--quiet\s+)?['"]?init\b"#,
        )
        .expect("PowerShell init invocation")
    });
    line.contains(HANDOFF) || INIT.is_match(line)
}

/// Whether PowerShell cannot run this line. `tirith init` prints many lines, and
/// `Invoke-Expression` takes one string: it stops at "Cannot convert
/// 'System.Object[]'", or gets every line as a command of its own. Tirith 0.5.0
/// and 0.5.1 wrote such a line, and older guides told people to add it.
fn powershell_refuses(line: &str) -> bool {
    static INVOKED: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)\b(?:iex|invoke-expression)\s+(?:-command\s+)?\(|\|\s*(?:iex|invoke-expression)\b",
        )
        .expect("PowerShell expression")
    });
    let lower = line.to_ascii_lowercase();
    !line.contains(HANDOFF)
        && INVOKED.is_match(line)
        && !lower.contains("out-string")
        && !lower.contains("-join")
}

/// The full path of a Tirith that the line starts, when nothing is there.
fn missing_program(line: &str, home: Option<&Path>) -> Option<PathBuf> {
    static PROGRAM: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r#"(?ix)
            (?: ' (?P<single> (?:/|[a-z]:[\\/]) [^']* [/\\] tirith(?:\.exe)? ) '
              | " (?P<double> (?:/|[a-z]:[\\/]|\$HOME/|\$\{HOME\}/) [^"$`]* tirith(?:\.exe)? ) "
              | (?: ^ | [\s(`"&] )
                (?P<plain> (?:/|~/|\$HOME/|\$\{HOME\}/) [^\s'"`;&|()\\$]* tirith )
            )
            \s+ (?:--quiet\s+)? init (?: \s | [)`|;"'] | $ )
            "#,
        )
        .expect("absolute Tirith path")
    });
    let found = PROGRAM.captures(line)?;
    let named = ["single", "double", "plain"]
        .iter()
        .find_map(|group| found.name(group))?
        .as_str();
    let below_home = ["~/", "$HOME/", "${HOME}/"]
        .iter()
        .find_map(|prefix| named.strip_prefix(prefix));
    let program = match below_home {
        Some(rest) => home?.join(rest),
        None => PathBuf::from(named),
    };
    // A path that cannot be looked at is no proof that it is gone.
    matches!(program.try_exists(), Ok(false)).then_some(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quick(shell: &str, text: &str) -> Startup {
        judge(shell, text, None, false)
    }

    fn refused(own_line: Option<&str>) -> Startup {
        Startup::Fails(Failure {
            cause: Cause::PowerShellRefuses,
            own_line: own_line.map(str::to_owned),
        })
    }

    #[test]
    fn powershell_lines_that_cannot_run_are_told_apart_from_working_ones() {
        for line in [
            "Invoke-Expression (& tirith init --shell powershell)",
            "Invoke-Expression (tirith init --shell pwsh)",
            "Invoke-Expression (& 'tirith.exe' init --shell pwsh)",
            "iex (& \"tirith\" init)",
            "if (Get-Command tirith) { Invoke-Expression (& tirith init) }",
            "& tirith init --shell pwsh | Invoke-Expression",
        ] {
            assert_eq!(quick("pwsh", line), refused(Some(line)), "{line}");
        }
        let with_bom = "\u{feff}Invoke-Expression (& tirith init)\r\n";
        assert_eq!(
            quick("powershell", with_bom),
            refused(Some("Invoke-Expression (& tirith init)"))
        );
        for line in [
            "Invoke-Expression (& tirith init --shell pwsh | Out-String)",
            "Invoke-Expression ((& tirith init) -join \"`n\")",
            "& tirith init --shell pwsh | Out-String | Invoke-Expression",
            ". ([scriptblock]::Create($hook)) -TirithExecutable '/usr/bin/tirith'",
        ] {
            assert_eq!(quick("pwsh", line), Startup::Starts, "{line}");
        }
    }

    #[test]
    fn a_powershell_profile_that_only_names_tirith_does_not_start_it() {
        for text in [
            "",
            "# tirith init belongs here\n",
            "# Invoke-Expression (& tirith init)\n",
            "<#\nInvoke-Expression (& tirith init | Out-String)\n#>\n",
            "Invoke-Expression (& starship init powershell)\n",
            // Two tools in two lines.
            "tirith completions powershell | Out-String | Invoke-Expression\n\
             Invoke-Expression (&starship init powershell)\n",
            "$env:PATH += ':/opt/tirith/bin'\nInvoke-Expression (& { (zoxide init powershell | Out-String) })\n",
            // The hook refuses to start without the program it belongs to.
            ". \"$HOME/.local/share/tirith/shell/lib/powershell-hook.ps1\"\n",
        ] {
            assert_eq!(quick("pwsh", text), Startup::Absent, "{text}");
        }
    }

    #[test]
    fn the_block_of_setup_counts_and_the_line_of_an_old_one_is_not_the_persons() {
        let block = |body: &str| format!("# BEGIN tirith-hook v1\n{body}\n# END tirith-hook\n");
        let now = block("& {\n    . $hook -TirithExecutable $physical\n    [Console]::Error.WriteLine('tirith: activation refused.')\n}");
        assert_eq!(quick("pwsh", &now), Startup::Starts);
        let old = block("Invoke-Expression (& tirith init --shell pwsh)");
        assert_eq!(quick("pwsh", &old), refused(None));
        // A working line beside the old one starts Tirith.
        let both = format!("{old}Invoke-Expression (& tirith init | Out-String)\n");
        assert_eq!(quick("pwsh", &both), Startup::Starts);
        // The markers alone start nothing, in any shell.
        for shell in ["zsh", "bash", "fish", "nushell", "pwsh"] {
            assert_eq!(quick(shell, &block("")), Startup::Absent, "{shell}");
        }
    }

    #[test]
    fn a_line_in_a_comment_starts_nothing() {
        assert_eq!(
            quick(
                "zsh",
                "# eval \"$(tirith init --shell zsh)\"\nalias t=tirith\n"
            ),
            Startup::Absent
        );
        for line in [
            "export EDITOR=vim # tirith init",
            "alias ll='ls -l' # see tirith-hook",
            "echo it\\'s; # eval \"$(tirith init)\"",
        ] {
            assert_eq!(quick("zsh", line), Startup::Absent, "{line}");
        }
        for (shell, line) in [
            ("zsh", "eval \"$(tirith init --shell zsh)\""),
            ("zsh", "eval \"$(tirith init --shell zsh)\" # Tirith"),
            ("zsh", "PS1='# '; eval \"$(tirith init --shell zsh)\""),
            (
                "bash",
                "[ ${#PATH} -gt 0 ] && eval \"$(tirith init --shell bash)\"",
            ),
            (
                "bash",
                "command -v tirith >/dev/null && eval \"$(tirith init --shell bash)\"",
            ),
            ("fish", "    tirith init --shell fish | source"),
            ("nushell", "source \"/opt/tirith/lib/nushell-hook.nu\""),
        ] {
            assert_eq!(quick(shell, line), Startup::Starts, "{line}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_is_gone_starts_nothing() {
        let home = tempfile::tempdir().unwrap();
        let here = home.path().join("tirith");
        std::fs::write(&here, "").unwrap();
        let judge = |text: &str| judge("zsh", text, Some(home.path()), false);
        let gone = |program: PathBuf, line: Option<&str>| {
            Startup::Fails(Failure {
                cause: Cause::ProgramMissing(program),
                own_line: line.map(str::to_owned),
            })
        };

        let there = here.display();
        for line in [
            format!("eval \"$({there} init --shell zsh)\""),
            format!("eval \"$('{there}' init --shell zsh)\""),
            "eval \"$(~/tirith init --shell zsh)\"".to_string(),
            "eval \"$($HOME/tirith init --shell zsh)\"".to_string(),
        ] {
            assert_eq!(judge(&line), Startup::Starts, "{line}");
        }

        let line = "eval \"$(/nowhere/bin/tirith init --shell zsh)\"";
        assert_eq!(
            judge(line),
            gone("/nowhere/bin/tirith".into(), Some(line)),
            "the person's own line"
        );
        let quoted = "eval \"$('/no where/tirith' init --shell zsh)\"";
        let managed = format!("# BEGIN tirith-hook v1\n{quoted}\n# END tirith-hook\n");
        assert_eq!(judge(&managed), gone("/no where/tirith".into(), None));
        let below_home = "eval \"$(~/old/tirith init --shell zsh)\"";
        assert_eq!(
            judge(below_home),
            gone(home.path().join("old/tirith"), Some(below_home))
        );
        // A second line that works is enough.
        let both = format!("{line}\neval \"$(tirith init --shell zsh)\"\n");
        assert_eq!(judge(&both), Startup::Starts);
    }
}
