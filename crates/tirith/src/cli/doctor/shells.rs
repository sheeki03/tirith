//! Which shells on this computer start Tirith, and can it block there?
//!
//! Read from start-up files and the saved Bash self-test, so it says how a new
//! terminal will start. It is no evidence about a terminal that is open now.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ShellState {
    SetUp,
    /// The start-up file names Tirith, and Tirith does not start from it.
    Broken,
    NotSetUp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ShellReach {
    Blocks,
    WarnsOnly,
    /// Bash blocks only after a self-test, and none has finished yet.
    NotTested,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ShellStatus {
    /// The word `--shell` takes.
    pub shell: &'static str,
    pub name: &'static str,
    /// The shell this account starts by default, as far as Tirith can tell.
    pub usual: bool,
    pub state: ShellState,
    pub reach: ShellReach,
    /// A limit, or a step that only the person can take, in plain words.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// What to run next; absent when there is nothing to do, or when setup
    /// would refuse because of what `note` says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// How a new terminal of one shell starts, and what makes it start Tirith.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShellStartup {
    pub state: ShellState,
    /// See [`ShellStatus::note`].
    pub note: Option<String>,
    /// See [`ShellStatus::command`].
    pub command: Option<String>,
}

impl ShellStartup {
    /// The command that gets a person started: where one plan covers both, it
    /// also saves the Balanced profile that is still missing.
    pub(crate) fn first_command(&self, shell: &str) -> Option<String> {
        let command = self.command.clone()?;
        let new = self.state == ShellState::NotSetUp;
        if new && matches!(shell, "bash" | "zsh" | "fish") && personal_policy().is_none() {
            return Some(format!("tirith setup recommended --shell {shell}"));
        }
        Some(command)
    }
}

/// `(shell, name, program)`
const SHELLS: &[(&str, &str, &str)] = &[
    ("zsh", "Zsh", "zsh"),
    ("bash", "Bash", "bash"),
    ("fish", "Fish", "fish"),
    ("pwsh", "PowerShell 7", "pwsh"),
    ("powershell", "Windows PowerShell", "powershell"),
    ("nushell", "Nushell", "nu"),
];

/// Every shell that is installed or set up here, the usual one first.
pub(crate) fn shell_statuses() -> Vec<ShellStatus> {
    let usual = crate::cli::init::detect_shell();
    let path = std::env::var("PATH").unwrap_or_default();
    let mut shells: Vec<_> = SHELLS
        .iter()
        .filter_map(|&(shell, name, program)| {
            let usual = shell == usual;
            let startup = shell_startup(shell, "tirith:");
            let state = startup.state;
            let installed = || !tirith_core::path_audit::which_all(program, &path).is_empty();
            (usual || state != ShellState::NotSetUp || (setup_knows(shell) && installed())).then(
                || {
                    let (reach, limit) = shell_reach(shell);
                    ShellStatus {
                        shell,
                        name,
                        usual,
                        state,
                        reach,
                        note: startup
                            .note
                            .or(limit.filter(|_| state == ShellState::SetUp)),
                        command: startup.command,
                    }
                },
            )
        })
        .collect();
    shells.sort_by_key(|shell| !shell.usual);
    shells
}

/// Whether `tirith setup shell` can write a start-up file for this shell here.
/// Git for Windows brings a Bash that it cannot set up.
fn setup_knows(shell: &str) -> bool {
    SHELLS.iter().any(|(known, ..)| *known == shell)
        && (!cfg!(windows) || matches!(shell, "pwsh" | "powershell" | "nushell"))
}

/// Only the state of [`shell_startup`].
pub(crate) fn shell_state(shell: &str, command_label: &str) -> ShellState {
    shell_startup(shell, command_label).state
}

/// Reads the start-up file and, for PowerShell, the program that it names. Too
/// slow for callers that poll: they use [`check_shell_profile`].
pub(crate) fn shell_startup(shell: &str, command_label: &str) -> ShellStartup {
    if !setup_knows(shell) {
        return ShellStartup {
            state: ShellState::NotSetUp,
            note: Some(unknown_shell_text(shell)),
            command: None,
        };
    }
    let (profile, startup) = read_startup(shell, command_label, true);
    let (state, note, command) = match startup {
        Startup::Starts => (ShellState::SetUp, None, None),
        Startup::Absent => (
            ShellState::NotSetUp,
            None,
            Some(shell_setup_command(shell, false)),
        ),
        Startup::Fails(failure) => {
            let file = profile.map_or("your start-up file".to_string(), |path| {
                path.display().to_string()
            });
            let mut command = None;
            let what = match (&failure.cause, &failure.own_line) {
                (startup_file::Cause::PowerShellRefuses, None) => {
                    "PowerShell refuses to start Tirith from your start-up file. Either Tirith \
                     was upgraded since, or the file is from Tirith 0.5.1 or older."
                        .to_string()
                }
                (startup_file::Cause::PowerShellRefuses, Some(_)) => {
                    format!("PowerShell cannot run the line that starts Tirith in {file}.")
                }
                (startup_file::Cause::ProgramMissing(program), _) => format!(
                    "{file} starts Tirith from {}, and there is no program there any more.",
                    program.display()
                ),
            };
            let next = match failure.own_line {
                // Setup never changes a line that it did not write.
                Some(line) => format!(
                    "Delete this line there: `{line}`. Then run `{}`.",
                    shell_setup_command(shell, false)
                ),
                None => {
                    command = Some(shell_setup_command(shell, true));
                    match failure.cause {
                        startup_file::Cause::PowerShellRefuses => {
                            "If you wanted that upgrade, approve it with the command below."
                        }
                        startup_file::Cause::ProgramMissing(_) => "The command below repairs it.",
                    }
                    .to_string()
                }
            };
            let note = tirith_core::output::sanitize_human_field(&format!("{what} {next}"), &[]);
            (ShellState::Broken, Some(note), command)
        }
    };
    ShellStartup {
        state,
        note,
        command,
    }
}

fn unknown_shell_text(shell: &str) -> String {
    let known: Vec<_> = SHELLS
        .iter()
        .map(|(shell, ..)| *shell)
        .filter(|shell| setup_knows(shell))
        .collect();
    let command = format!("`tirith setup shell --shell <{}>`", known.join("|"));
    match SHELLS.iter().find(|(known, ..)| *known == shell) {
        Some((_, name, _)) => {
            format!("Tirith cannot set up {name} on Windows. Run {command} for another shell.")
        }
        None => format!("Tirith cannot tell which shell you use. Run {command} for yours."),
    }
}

/// What a hook can do in a new terminal of this shell, and why it cannot do more
/// where the person can change that.
fn shell_reach(shell: &str) -> (ShellReach, Option<String>) {
    match shell {
        "nushell" => (ShellReach::WarnsOnly, None),
        #[cfg(unix)]
        "bash" => {
            use crate::cli::bash_capability::{NextTerminal, WarnsBecause};
            let next = NextTerminal::expected();
            match next {
                NextTerminal::Blocks => (ShellReach::Blocks, None),
                NextTerminal::NotTested => (ShellReach::NotTested, None),
                NextTerminal::WarnsOnly(WarnsBecause::SelfTest) => (ShellReach::WarnsOnly, None),
                NextTerminal::BlocksUntested => (ShellReach::Blocks, Some(next.text().into())),
                NextTerminal::WarnsOnly(_) => (ShellReach::WarnsOnly, Some(next.text().into())),
            }
        }
        _ => (ShellReach::Blocks, None),
    }
}

/// The command that writes the start-up file, for a person to copy. PowerShell
/// on Windows gets the full path, because `PATH` can hold another Tirith.
fn shell_setup_command(shell: &str, repair: bool) -> String {
    let powershell = matches!(shell, "powershell" | "pwsh");
    let program = std::env::current_exe()
        .ok()
        .filter(|_| cfg!(windows) && powershell)
        .and_then(|path| path.to_str().map(str::to_owned))
        .map_or_else(
            || "tirith".to_string(),
            |path| {
                // `current_exe` can carry the prefix that PowerShell refuses.
                let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
                format!("& {}", crate::cli::setup::shell_quote(path, "pwsh"))
            },
        );
    let force = if repair { " --force" } else { "" };
    format!("{program} setup shell --shell {shell}{force}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_shell_that_does_not_start_tirith_says_what_to_do_about_it() {
        use crate::cli::test_harness::{with_fake_env, EnvGuard};
        with_fake_env(true, |home, _| {
            let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
            let profile = home.join(".config/powershell/Microsoft.PowerShell_profile.ps1");
            std::fs::create_dir_all(profile.parent().unwrap()).unwrap();
            let pwsh = || shell_startup("pwsh", "tirith:");
            assert_eq!(
                pwsh(),
                ShellStartup {
                    state: ShellState::NotSetUp,
                    note: None,
                    command: Some("tirith setup shell --shell pwsh".into()),
                }
            );

            // A block from 0.5.1 is Tirith's own, so setup repairs it.
            let old = "Invoke-Expression (& tirith init --shell pwsh)";
            let block = format!("# BEGIN tirith-hook v1\n{old}\n# END tirith-hook\n");
            std::fs::write(&profile, &block).unwrap();
            let managed = pwsh();
            assert_eq!(managed.state, ShellState::Broken);
            assert!(managed.note.unwrap().contains("command below"));
            let repair = Some("tirith setup shell --shell pwsh --force");
            assert_eq!(managed.command.as_deref(), repair);
            let shells = shell_statuses();
            let listed = shells.iter().find(|shell| shell.shell == "pwsh").unwrap();
            assert_eq!(listed.command.as_deref(), repair);

            // Setup refuses to touch the same line without the markers.
            std::fs::write(&profile, format!("Set-Alias ll Get-ChildItem\n{old}\n")).unwrap();
            let own = pwsh();
            assert_eq!((own.state, own.command), (ShellState::Broken, None));
            let note = own.note.unwrap();
            assert!(note.contains(&format!("Delete this line there: `{old}`")));
            assert!(note.contains("`tirith setup shell --shell pwsh`"));

            let zshrc = home.join(".zshrc");
            let gone = "eval \"$(/nowhere/bin/tirith init --shell zsh)\"";
            let block = format!("# BEGIN tirith-hook v1\n{gone}\n# END tirith-hook\n");
            std::fs::write(&zshrc, block).unwrap();
            let zsh = shell_startup("zsh", "tirith:");
            assert_eq!(zsh.state, ShellState::Broken);
            assert!(zsh.note.unwrap().contains("/nowhere/bin/tirith"));
            assert_eq!(
                zsh.command.as_deref(),
                Some("tirith setup shell --shell zsh --force")
            );
            // The callers that poll agree.
            assert!(!check_shell_profile("zsh", "tirith:").1);
        });
    }

    #[test]
    fn a_shell_that_tirith_cannot_name_gets_no_command_that_fails() {
        let unknown = shell_startup("unknown", "tirith:");
        assert_eq!(unknown.state, ShellState::NotSetUp);
        assert_eq!(unknown.command, None);
        assert_eq!(unknown.first_command("unknown"), None);
        let note = unknown.note.unwrap();
        assert!(note.contains("cannot tell which shell"));
        assert!(note.contains("pwsh|powershell|nushell>`"));
    }
}
