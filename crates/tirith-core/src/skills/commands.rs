//! The commands in an input, and what their words name.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use once_cell::sync::Lazy;
use regex::Regex;

use crate::npm_command::launcher_basename;
use crate::rules::command::normalize_shell_token;
use crate::tokenize::{Segment, ShellType};

/// Names a glob may stand for. A shell sorts them, so the first ones are what
/// an interpreter would run.
const MAX_GLOB: usize = 256;

/// One command: a segment between `;`, `|`, `&&` and the like, from the input
/// itself or from a shell body inside it.
pub(super) struct Command {
    pub segment: Segment,
    pub shell: ShellType,
    /// Program and arguments without quotes, wrappers such as `sudo` included.
    pub words: Vec<String>,
}

impl Command {
    /// The program's name, without folder or `.exe`, and its arguments. A word
    /// that only opens a group or a branch is not the program.
    fn parts(&self) -> (String, &[String]) {
        let opens = |word: &str| {
            matches!(
                word,
                "" | "!" | "if" | "then" | "else" | "elif" | "while" | "until" | "do" | "time"
            )
        };
        let bare = |word: &String| word.trim_start_matches(['(', '{']).to_string();
        let words = &self.words;
        let first = words.iter().position(|word| !opens(&bare(word)));
        let first = first.unwrap_or_default();
        let program = words.get(first).map(bare).unwrap_or_default();
        (
            launcher_basename(&program, self.shell),
            words.get(first + 1..).unwrap_or_default(),
        )
    }

    pub(super) fn program(&self) -> String {
        self.parts().0
    }

    /// Whether a bare name runs a file of the current folder, and a name
    /// without its extension too.
    pub(super) fn is_windows(&self) -> bool {
        matches!(self.shell, ShellType::Cmd | ShellType::PowerShell)
    }

    /// Whether the command shows or prints what it names and runs none of it.
    pub(super) fn only_reads(&self) -> bool {
        matches!(
            self.program().as_str(),
            "cat"
                | "less"
                | "more"
                | "head"
                | "tail"
                | "bat"
                | "grep"
                | "egrep"
                | "fgrep"
                | "rg"
                | "ls"
                | "echo"
                | "printf"
                | "wc"
                | "file"
                | "stat"
                | "diff"
                | "rm"
                | "rmdir"
                | "mkdir"
                | "touch"
                | "code"
                | "vi"
                | "vim"
                | "nvim"
                | "nano"
                | "jq"
                | "tirith"
                | "write-host"
                | "write-output"
                | "get-content"
                | "type"
                | "dir"
                | "del"
        )
    }
}

pub(super) fn split<'a>(inputs: impl Iterator<Item = (&'a str, ShellType)>) -> Vec<Command> {
    inputs
        .flat_map(|(input, shell)| {
            crate::tokenize::tokenize(input, shell)
                .into_iter()
                .map(move |segment| {
                    let words = segment
                        .command
                        .iter()
                        .chain(&segment.args)
                        .map(|word| normalize_shell_token(word, shell))
                        .collect();
                    Command {
                        segment,
                        shell,
                        words,
                    }
                })
        })
        .collect()
}

/// `input` in lower case and without quotes and escapes, so `sk''ills` counts
/// as `skills`. For cheap checks before any parsing.
pub(super) fn plain(input: &str) -> String {
    input
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\' | '^' | '`'))
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Variables and folders that earlier commands of the same input set.
#[derive(Clone)]
pub(super) struct Place {
    /// By name as written and in lower case: some shells ignore the case.
    variables: HashMap<String, String>,
    /// Every folder the input may be in, the current one last.
    pub folders: Vec<PathBuf>,
    /// Where each open group `(...)` began, and where it leads back to.
    groups: Vec<Option<PathBuf>>,
    /// The skill that each folder belongs to, so a long list of files in one
    /// folder is one lookup.
    skills: RefCell<HashMap<PathBuf, Option<PathBuf>>>,
    deadline: Instant,
    late: Cell<bool>,
}

impl Place {
    /// Lookups end at `deadline`. See [`Self::is_late`].
    pub(super) fn new(cwd: Option<&Path>, deadline: Instant) -> Self {
        let cwd = cwd
            .map(Path::to_path_buf)
            .or_else(|| std::env::current_dir().ok());
        Self {
            variables: HashMap::new(),
            folders: cwd.into_iter().collect(),
            groups: Vec::new(),
            skills: RefCell::default(),
            deadline,
            late: Cell::new(false),
        }
    }

    /// Whether time ran out, so that a lookup may have found less than there is.
    pub(super) fn is_late(&self) -> bool {
        if !self.late.get() && Instant::now() >= self.deadline {
            self.late.set(true);
        }
        self.late.get()
    }

    /// Take in one command: what it assigns, and the groups it opens. Returns
    /// the assigned values. [`Self::leave`] has to follow.
    pub(super) fn arrive(&mut self, command: &Command) -> Vec<String> {
        for _ in 0..group_ends(command).0 {
            self.groups.push(self.folders.last().cloned());
        }
        self.assign(command)
    }

    /// Close the groups that a command ends: a folder change in one is over.
    pub(super) fn leave(&mut self, command: &Command) {
        for _ in 0..group_ends(command).1 {
            let before = self.groups.pop().flatten();
            self.enter(before);
        }
    }

    /// Follow a command that changes the folder. Returns whether it is one.
    pub(super) fn follow(&mut self, command: &Command) -> bool {
        let (program, arguments) = command.parts();
        if !matches!(
            program.as_str(),
            "cd" | "pushd" | "chdir" | "set-location" | "sl" | "push-location"
        ) {
            return false;
        }
        let target = arguments
            .iter()
            .find(|word| !word.starts_with('-') && !word.eq_ignore_ascii_case("/d"))
            .and_then(|target| self.path(&self.expand(target)));
        self.enter(target);
        true
    }

    /// Make a folder the current one. The others stay possible.
    pub(super) fn enter(&mut self, folder: Option<PathBuf>) {
        if let Some(folder) = folder {
            self.folders.retain(|known| *known != folder);
            self.folders.push(folder);
        }
    }

    /// The skill that holds a file.
    pub(super) fn skill_of(&self, file: &Path) -> Option<PathBuf> {
        let is_link = file
            .symlink_metadata()
            .map_or(true, |kind| kind.file_type().is_symlink());
        let Some(folder) = file.parent().filter(|_| !is_link) else {
            return super::root_of(file);
        };
        self.skills
            .borrow_mut()
            .entry(folder.to_path_buf())
            .or_insert_with(|| super::root_of(file))
            .clone()
    }

    /// Note what a command assigns. Returns the values.
    fn assign(&mut self, command: &Command) -> Vec<String> {
        // `S=x`, `export S=x`, `set S=x`, `$s = "x"` and `$env:S = "x"`.
        static ASSIGNS: Lazy<Regex> = Lazy::new(|| {
            Regex::new(
                r#"(?:^|\s)\$?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("[^"]*"|'[^']*'|\S+)"#,
            )
            .expect("static pattern")
        });
        let mut found: Vec<(String, String)> = ASSIGNS
            .captures_iter(&command.segment.raw)
            .map(|found| {
                let value = normalize_shell_token(&found[2], command.shell);
                (found[1].to_string(), value)
            })
            .collect();
        // fish: `set -gx S x`.
        if let [set, rest @ ..] = command.words.as_slice() {
            let mut rest = rest.iter().filter(|word| !word.starts_with('-'));
            if let ("set", Some(name), Some(value)) = (set.as_str(), rest.next(), rest.next()) {
                found.push((name.clone(), value.clone()));
            }
        }
        found
            .into_iter()
            .map(|(name, value)| {
                let value = self.expand(&value);
                if command.is_windows() {
                    self.variables
                        .retain(|known, _| !known.eq_ignore_ascii_case(&name));
                }
                self.variables
                    .insert(name.to_ascii_lowercase(), value.clone());
                self.variables.insert(name, value.clone());
                value
            })
            .collect()
    }

    /// Replace the variables whose value is known. The rest stay as typed.
    pub(super) fn expand(&self, word: &str) -> String {
        // `$_` is the shell's own, whatever this process inherited.
        self.fill(word, |name| {
            (name != "_").then(|| std::env::var(name).ok())?
        })
    }

    /// Replace only what this input itself sets. Another shell may hold other
    /// values than the environment of this process.
    pub(super) fn expand_assigned(&self, word: &str) -> String {
        self.fill(word, |_| None)
    }

    fn fill(&self, word: &str, other: impl Fn(&str) -> Option<String>) -> String {
        static NAMES: Lazy<Regex> = Lazy::new(|| {
            Regex::new(
                r"(?i)\$\(pwd\)|`pwd`|\$\{(?:env:)?([a-z_][a-z0-9_]*)\}|\$(?:env:)?([a-z_][a-z0-9_]*)|%([a-z_][a-z0-9_]*)%",
            )
            .expect("static pattern")
        });
        if !word.contains(['$', '%', '`']) {
            return word.to_string();
        }
        let here = || {
            self.folders
                .last()
                .map(|here| here.to_string_lossy().into_owned())
        };
        NAMES
            .replace_all(word, |found: &regex::Captures| {
                let typed = found[0].to_string();
                let name = (1..=3).find_map(|group| found.get(group));
                let Some(name) = name.map(|name| name.as_str()) else {
                    return here().unwrap_or(typed);
                };
                let lower = name.to_ascii_lowercase();
                let set = self.variables.get(name);
                let set = set.or_else(|| self.variables.get(&lower)).cloned();
                match lower.as_str() {
                    _ if set.is_some() => set,
                    "pwd" | "cd" => here(),
                    "home" | "userprofile" => {
                        home::home_dir().map(|home| home.to_string_lossy().into_owned())
                    }
                    _ => other(name),
                }
                .unwrap_or(typed)
            })
            .into_owned()
    }

    /// The path a word names in the current folder.
    pub(super) fn path(&self, word: &str) -> Option<PathBuf> {
        self.paths(word).pop()
    }

    /// The paths a word may name, one per folder this input was in.
    pub(super) fn paths(&self, word: &str) -> Vec<PathBuf> {
        let word = word.strip_prefix("file://").unwrap_or(word);
        if cfg!(windows) && is_network_path(word) {
            return Vec::new();
        }
        let home = word
            .strip_prefix('~')
            .filter(|rest| rest.is_empty() || rest.starts_with(['/', '\\']))
            .and_then(|rest| Some(home::home_dir()?.join(rest.trim_start_matches(['/', '\\']))));
        if let Some(home) = home {
            return vec![home];
        }
        if self.folders.is_empty() {
            return vec![PathBuf::from(word)];
        }
        self.folders
            .iter()
            .map(|folder| folder.join(word))
            .collect()
    }

    /// The files and folders that exist under a name or a glob.
    pub(super) fn existing(&self, word: &str) -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = Vec::new();
        for path in self.paths(word) {
            if self.is_late() {
                break;
            }
            if is_glob(word) {
                found.extend(self.glob(&path));
            } else {
                found.push(path);
            }
        }
        found
    }

    /// What a glob could name. A part with a wildcard matches by the text in
    /// front of the wildcard, which finds too much rather than too little.
    fn glob(&self, pattern: &Path) -> Vec<PathBuf> {
        let mut found = vec![PathBuf::new()];
        for part in pattern.components() {
            let name = part.as_os_str().to_string_lossy();
            let Some(wildcard) = name.find(WILDCARDS) else {
                found.iter_mut().for_each(|path| path.push(part));
                found.retain(|path| !self.is_late() && path.exists());
                continue;
            };
            let start = &name[..wildcard];
            found = found
                .iter()
                .take_while(|_| !self.is_late())
                .filter_map(|folder| std::fs::read_dir(folder).ok())
                .flat_map(|entries| entries.flatten().take_while(|_| !self.is_late()))
                .filter(|entry| entry.file_name().to_string_lossy().starts_with(start))
                .map(|entry| entry.path())
                .collect();
        }
        found.sort();
        found.truncate(MAX_GLOB);
        found
    }
}

/// How many groups `(...)` a command opens and closes.
fn group_ends(command: &Command) -> (usize, usize) {
    let raw = command.segment.raw.trim();
    let count = |wanted: char| raw.chars().filter(|c| *c == wanted).count();
    let (open, close) = (count('('), count(')'));
    // `(cd a; b)` may be one segment.
    let whole = usize::from(raw.starts_with('('));
    (
        open.saturating_sub(close).max(whole),
        close
            .saturating_sub(open)
            .max(usize::from(whole == 1 && open == close)),
    )
}

const WILDCARDS: [char; 4] = ['*', '?', '[', '{'];

pub(super) fn is_glob(word: &str) -> bool {
    word.contains(WILDCARDS)
}

/// `\\host\share`. Opening one contacts that host and may sign in to it, so no
/// check may do that before anyone decided to run the command.
pub(super) fn is_network_path(word: &str) -> bool {
    let mut start = word.chars();
    let mut slash = || matches!(start.next(), Some('/' | '\\'));
    slash() && slash()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn place(folder: &Path) -> Place {
        Place::new(Some(folder), Instant::now() + Duration::from_secs(60))
    }

    fn command(input: &str, shell: ShellType) -> Command {
        split(std::iter::once((input, shell))).remove(0)
    }

    #[test]
    fn a_folder_change_is_followed_in_every_spelling() {
        for (input, shell) in [
            ("cd sub", ShellType::Posix),
            ("(cd sub", ShellType::Posix),
            ("then pushd sub", ShellType::Posix),
            ("cd -P -- sub", ShellType::Posix),
            ("cd /D sub", ShellType::Cmd),
            ("Set-Location sub", ShellType::PowerShell),
        ] {
            let mut place = place(Path::new("/work"));
            assert!(place.follow(&command(input, shell)), "{input}");
            assert_eq!(place.path("x"), Some("/work/sub/x".into()), "{input}");
        }
        let mut place = place(Path::new("/work"));
        assert!(!place.follow(&command("cdx sub", ShellType::Posix)));
        for input in ["cd a", "cd ..", "cd /work/a"] {
            place.follow(&command(input, ShellType::Posix));
        }
        assert_eq!(place.path("x"), Some("/work/a/x".into()));
    }

    #[test]
    fn a_variable_keeps_its_own_name_where_case_counts() {
        let mut place = place(Path::new("/work"));
        for input in ["S=skills", "s=other"] {
            place.arrive(&command(input, ShellType::Posix));
        }
        assert_eq!(place.expand_assigned("$S ${s}"), "skills other");
        for input in ["set S=skills", "set s=other"] {
            place.arrive(&command(input, ShellType::Cmd));
        }
        assert_eq!(place.expand_assigned("%S% %s%"), "other other");
        assert_eq!(place.expand_assigned("$HOMEWARD"), "$HOMEWARD");
        assert_eq!(place.expand("$_"), "$_");
    }

    #[test]
    fn a_glob_finds_the_first_names_and_ends_in_time() {
        let folder = tempfile::tempdir().unwrap();
        for n in 0..400 {
            std::fs::create_dir(folder.path().join(format!("d{n:03}"))).unwrap();
        }
        std::fs::write(folder.path().join("d399/a.mjs"), "1").unwrap();
        let place = place(folder.path());
        assert_eq!(
            place.existing("*/a.mj?"),
            [folder.path().join("d399/a.mjs")]
        );
        assert_eq!(place.existing("d*")[0], folder.path().join("d000"));
        assert!(!place.is_late());

        let late = Place::new(Some(folder.path()), Instant::now());
        assert!(late.existing("*").is_empty());
        assert!(late.is_late());
    }

    #[test]
    fn a_network_path_is_recognised() {
        for path in [r"\\host\share\x", "//host/share", r"\\?\UNC\host\share"] {
            assert!(is_network_path(path), "{path}");
        }
        for path in ["/usr/bin", r"\windows", r"C:\x", "x//y", ""] {
            assert!(!is_network_path(path), "{path}");
        }
    }
}
