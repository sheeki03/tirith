//! Redirections, file names and literal variables, read the way the shell
//! reads them, for the rules that have to know which file a command writes,
//! which file it later runs, or which descriptor a shell talks to.
//!
//! Everything here ADDS to the text matches in [`super::command`]. Nothing in
//! this module is used to drop a finding, so an unreadable word only means that
//! this module has nothing to add.

use std::collections::{BTreeMap, BTreeSet};

use crate::tokenize::{self, Segment, ShellType};

/// Longest command text the variable view is built for.
const MAX_VIEW_INPUT_BYTES: usize = 64 * 1024;
/// Longest rewritten text: a value used many times must not grow the input
/// without limit.
const MAX_VIEW_OUTPUT_BYTES: usize = 256 * 1024;
/// Most variables remembered for one input.
const MAX_VIEW_VARIABLES: usize = 256;
/// Deepest nesting of quotes and substitutions that is read.
const MAX_NESTING: usize = 64;
/// Most words one word with braces is expanded to.
const MAX_BRACE_WORDS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Fd {
    Number(u32),
    /// `{name}<>file`, later used as `<&$name`.
    Named(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RedirectionKind {
    Read,
    Write,
    ReadWrite,
    /// `>&3`, `<&$fd`: a copy of another descriptor.
    Duplicate,
    /// Here-document or here-string: no file.
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Redirection {
    pub fds: Vec<Fd>,
    pub kind: RedirectionKind,
    /// The target word exactly as written.
    pub target: String,
}

/// One simple command: its words and its redirections.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SimpleCommand {
    pub words: Vec<String>,
    pub redirections: Vec<Redirection>,
}

/// Words that may stand in front of a command without being its name.
const LEADING_KEYWORDS: &[&str] = &[
    "{", "}", "!", "if", "then", "elif", "else", "do", "while", "until", "time", "coproc", "fi",
    "done", "esac", "begin", "end", "and", "or", "not",
];

impl SimpleCommand {
    /// The words from the command name on.
    pub fn command_words(&self) -> &[String] {
        let skip = self
            .words
            .iter()
            .take_while(|word| LEADING_KEYWORDS.contains(&word.as_str()))
            .count();
        &self.words[skip..]
    }
}

/// Index just past the text that `open` at `start - 1` began, honouring quotes
/// and nesting. Unclosed or too deeply nested text ends at the end of the input.
fn skip_balanced(chars: &[char], start: usize, open: char, close: char) -> usize {
    skip_nested(chars, start, open, close, 0)
}

fn skip_nested(chars: &[char], start: usize, open: char, close: char, level: usize) -> usize {
    if level > MAX_NESTING {
        return chars.len();
    }
    let mut depth = 1usize;
    let mut index = start;
    while index < chars.len() {
        match chars[index] {
            '\\' => index += 1,
            '\'' => {
                index += 1;
                while index < chars.len() && chars[index] != '\'' {
                    index += 1;
                }
            }
            '"' => index = skip_double_quoted(chars, index + 1, level) - 1,
            ch if ch == open => depth += 1,
            ch if ch == close => {
                depth -= 1;
                if depth == 0 {
                    return index + 1;
                }
            }
            _ => {}
        }
        index += 1;
    }
    chars.len()
}

/// Index just past the closing `"` of a double-quoted string whose text begins
/// at `start`.
fn skip_double_quoted(chars: &[char], start: usize, level: usize) -> usize {
    let mut index = start;
    while index < chars.len() {
        match chars[index] {
            '\\' => index += 2,
            '"' => return index + 1,
            '$' if chars.get(index + 1) == Some(&'(') => {
                index = skip_nested(chars, index + 2, '(', ')', level + 1);
            }
            _ => index += 1,
        }
    }
    chars.len()
}

/// Index just past the quoted text, expansion or escape that begins at `index`,
/// or `None` when `chars[index]` is an ordinary character.
fn skip_opaque(chars: &[char], index: usize, shell: ShellType) -> Option<usize> {
    let escape = if shell == ShellType::PowerShell {
        '`'
    } else {
        '\\'
    };
    let next = chars.get(index + 1).copied();
    let end = match chars[index] {
        ch if ch == escape => index + 2,
        '\'' => {
            let ansi_c = index > 0 && chars[index - 1] == '$' && shell == ShellType::Posix;
            let mut end = index + 1;
            while end < chars.len() && chars[end] != '\'' {
                if chars[end] == '\\' && (ansi_c || shell == ShellType::Fish) {
                    end += 1;
                }
                end += 1;
            }
            end + 1
        }
        '"' => skip_double_quoted(chars, index + 1, 0),
        '$' if next == Some('(') => skip_balanced(chars, index + 2, '(', ')'),
        '$' if next == Some('{') => skip_balanced(chars, index + 2, '{', '}'),
        '(' if shell == ShellType::Fish => skip_balanced(chars, index + 1, '(', ')'),
        '<' | '>' if next == Some('(') && shell == ShellType::Posix => {
            skip_balanced(chars, index + 2, '(', ')')
        }
        '`' if shell == ShellType::Posix => {
            let mut end = index + 1;
            while end < chars.len() && chars[end] != '`' {
                if chars[end] == '\\' {
                    end += 1;
                }
                end += 1;
            }
            end + 1
        }
        _ => return None,
    };
    Some(end.min(chars.len()))
}

/// Split one command into words and redirections. Quoted text, expansions and
/// substitutions stay inside their word, so a `>` in a message is not a
/// redirection.
pub(super) fn simple_command(raw: &str, shell: ShellType) -> SimpleCommand {
    struct Pending {
        fds: Vec<Fd>,
        kind: RedirectionKind,
        /// `>&word`: a number or variable copies a descriptor, a name is a file.
        ampersand: bool,
    }

    fn flush(command: &mut SimpleCommand, word: &mut String, pending: &mut Option<Pending>) {
        if word.is_empty() {
            return;
        }
        let word = std::mem::take(word);
        match pending.take() {
            Some(mut redirection) => {
                if redirection.ampersand {
                    if descriptor_reference(&word).is_some() || word == "-" || word == "p" {
                        redirection.kind = RedirectionKind::Duplicate;
                    } else if redirection.kind == RedirectionKind::Write
                        && redirection.fds == [Fd::Number(1)]
                    {
                        redirection.fds.push(Fd::Number(2));
                    }
                }
                command.redirections.push(Redirection {
                    fds: redirection.fds,
                    kind: redirection.kind,
                    target: word,
                });
            }
            None => command.words.push(word),
        }
    }

    let chars: Vec<char> = raw.chars().collect();
    let mut command = SimpleCommand::default();
    let mut word = String::new();
    let mut pending: Option<Pending> = None;
    // `[[ a > b ]]` and `(( a > b ))` compare; they do not redirect.
    let mut comparing = false;
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        // A backslash before the line end joins the lines.
        if ch == '\\' && chars.get(index + 1) == Some(&'\n') && shell != ShellType::PowerShell {
            index += 2;
            continue;
        }
        if ch == '('
            && chars.get(index + 1) == Some(&'(')
            && word.is_empty()
            && shell == ShellType::Posix
        {
            index = skip_balanced(&chars, index + 1, '(', ')');
            continue;
        }
        // An array value (`a=(x y)`) belongs to its assignment.
        if ch == '(' && word.ends_with('=') && shell == ShellType::Posix {
            let end = skip_balanced(&chars, index + 1, '(', ')');
            word.extend(&chars[index..end]);
            index = end;
            continue;
        }
        if let Some(end) = skip_opaque(&chars, index, shell) {
            word.extend(&chars[index..end]);
            index = end;
            continue;
        }
        if ch.is_whitespace() || matches!(ch, '(' | ')' | ';' | '|') {
            flush(&mut command, &mut word, &mut pending);
            comparing = match command.words.last().map(String::as_str) {
                Some("[[") => true,
                Some("]]") => false,
                _ => comparing,
            };
            index += 1;
            continue;
        }
        let both = ch == '&' && chars.get(index + 1) == Some(&'>');
        if ch == '&' && !both {
            flush(&mut command, &mut word, &mut pending);
            index += 1;
            continue;
        }
        if comparing || !(both || matches!(ch, '<' | '>')) {
            word.push(ch);
            index += 1;
            continue;
        }

        // A redirection. A bare number or `{name}` right before it is its
        // descriptor; anything else is a finished word.
        let prefix = if word.is_empty() {
            None
        } else if let Ok(number) = word.parse::<u32>() {
            word.clear();
            Some(Fd::Number(number))
        } else if let Some(name) = word
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'))
            .filter(|name| is_name(name))
        {
            let name = name.to_string();
            word.clear();
            Some(Fd::Named(name))
        } else {
            if word == "*" && shell == ShellType::PowerShell {
                word.clear();
            }
            flush(&mut command, &mut word, &mut pending);
            None
        };
        index += usize::from(both);
        let operator_start = index;
        while matches!(chars.get(index), Some('<' | '>')) && index < operator_start + 3 {
            // `2><(cmd)`, `< <(cmd)`: the second sign opens a substitution.
            if index > operator_start && chars.get(index + 1) == Some(&'(') {
                break;
            }
            index += 1;
        }
        let operator: String = chars[operator_start..index].iter().collect();
        let kind = match operator.as_str() {
            "<" => RedirectionKind::Read,
            "<>" => RedirectionKind::ReadWrite,
            "<<" | "<<<" => RedirectionKind::Text,
            _ => RedirectionKind::Write,
        };
        let ampersand = chars.get(index) == Some(&'&');
        while matches!(chars.get(index), Some('&' | '|' | '!' | '?'))
            || (kind == RedirectionKind::Text && chars.get(index) == Some(&'-'))
        {
            index += 1;
        }
        let default = u32::from(kind == RedirectionKind::Write);
        let mut fds = vec![prefix.unwrap_or(Fd::Number(default))];
        if both {
            fds = vec![Fd::Number(1), Fd::Number(2)];
        }
        pending = Some(Pending {
            fds,
            kind,
            ampersand,
        });
    }
    flush(&mut command, &mut word, &mut pending);
    command
}

/// The words `~/{.bashrc,.zshrc}` stands for; any other word stands for itself.
pub(crate) fn expand_braces(word: &str) -> Vec<String> {
    let mut words = vec![word.to_string()];
    let mut index = 0usize;
    while index < words.len() && words.len() < MAX_BRACE_WORDS {
        let word = &words[index];
        let group = word.match_indices('{').find_map(|(open, _)| {
            let inner = &word[open + 1..];
            let close = open + 1 + inner.find('}')?;
            let body = &word[open + 1..close];
            // A list longer than the limit is not read, which bounds the work.
            (!word[..open].ends_with(['$', '\\'])
                && body.contains(',')
                && body.matches(',').count() < MAX_BRACE_WORDS
                && !body.contains(['{', '"', '\'', '$', '`'])
                && !ends_in_quotes(&word[..open]))
            .then_some((open, close))
        });
        let Some((open, close)) = group else {
            index += 1;
            continue;
        };
        let expanded: Vec<String> = word[open + 1..close]
            .split(',')
            .map(|item| format!("{}{item}{}", &word[..open], &word[close + 1..]))
            .collect();
        words.splice(index..=index, expanded);
    }
    words
}

/// Whether what follows this start of a word is inside quotes.
fn ends_in_quotes(start: &str) -> bool {
    let mut quote = None;
    let mut chars = start.chars();
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some(open), _) if ch == open => quote = None,
            (Some('\''), _) => {}
            (_, '\\') => {
                chars.next();
            }
            (None, '\'' | '"') => quote = Some(ch),
            _ => {}
        }
    }
    quote.is_some()
}

/// A command that is a group, `( … )` or `{ …; }`: the text in it and what
/// follows it (its redirections). `None` for any other command.
pub(super) fn group(raw: &str, shell: ShellType) -> Option<(String, String)> {
    let chars: Vec<char> = raw.trim_start().chars().collect();
    let close = match (chars.first()?, chars.get(1)) {
        ('(', Some('(')) => return None,
        ('(', _) if shell != ShellType::Fish => ')',
        ('{', Some(next)) if next.is_whitespace() => '}',
        _ => return None,
    };
    let end = skip_balanced(&chars, 1, chars[0], close);
    if chars[end - 1] != close || end < 2 {
        return None;
    }
    Some((
        chars[1..end - 1].iter().collect(),
        chars[end..].iter().collect(),
    ))
}

/// The text of every command substitution in a word.
pub(super) fn substitutions(word: &str) -> Vec<String> {
    let chars: Vec<char> = word.chars().collect();
    let mut texts = Vec::new();
    let mut quoted = false;
    let mut index = 0usize;
    while index < chars.len() {
        let end = match chars[index] {
            '\\' => index + 2,
            '"' => {
                quoted = !quoted;
                index + 1
            }
            '\'' if !quoted => skip_opaque(&chars, index, ShellType::Posix).unwrap_or(index + 1),
            '$' if chars.get(index + 1) == Some(&'(') => {
                let end = skip_balanced(&chars, index + 2, '(', ')');
                texts.push(
                    chars[index + 2..end.saturating_sub(1).max(index + 2)]
                        .iter()
                        .collect(),
                );
                end
            }
            '`' => {
                let end = skip_opaque(&chars, index, ShellType::Posix).unwrap_or(index + 1);
                texts.push(
                    chars[index + 1..end.saturating_sub(1).max(index + 1)]
                        .iter()
                        .collect(),
                );
                end
            }
            _ => index + 1,
        };
        index = end.min(chars.len());
    }
    texts
}

fn is_name(text: &str) -> bool {
    !text.is_empty()
        && !text.as_bytes()[0].is_ascii_digit()
        && text
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
}

/// The descriptor a duplication target names: `3`, `3-`, `$fd`, `"${fd}"`.
pub(super) fn descriptor_reference(target: &str) -> Option<Fd> {
    let target = target.trim_matches('"');
    let target = target.strip_suffix('-').unwrap_or(target);
    if let Ok(number) = target.parse::<u32>() {
        return Some(Fd::Number(number));
    }
    let name = target.strip_prefix('$')?;
    let name = name
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or(name);
    is_name(name).then(|| Fd::Named(name.to_string()))
}

/// The home directory, however the word spells it.
const HOME: &str = "~";

/// A directory variable and where it points when it has its usual value.
fn known_directory(name: &str, shell: ShellType) -> Option<&'static str> {
    let name = if shell == ShellType::PowerShell {
        name.strip_prefix("env:")
            .or_else(|| name.strip_prefix("Env:"))
            .unwrap_or(name)
    } else {
        name
    };
    let matches = |known: &str| {
        name == known || (shell == ShellType::PowerShell && name.eq_ignore_ascii_case(known))
    };
    if matches("HOME") || matches("ZDOTDIR") || matches("USERPROFILE") {
        Some(HOME)
    } else if matches("XDG_CONFIG_HOME") {
        Some("~/.config")
    } else if shell == ShellType::PowerShell && matches("PROFILE") {
        Some("~/.config/powershell/profile.ps1")
    } else {
        None
    }
}

/// The directory a substitution such as `$(echo ~)` prints.
fn printed_directory(body: &str, shell: ShellType) -> Option<String> {
    let command = simple_command(body, shell);
    match command.words.as_slice() {
        [name, word]
            if matches!(name.as_str(), "echo" | "printf") && !word.contains(['`', '(']) =>
        {
            file_key(word, shell, None).filter(|key| key.starts_with(HOME))
        }
        _ => None,
    }
}

/// The file a word names, spelled one way: quotes removed, the home directory
/// written as `~`, and empty, `.` and `..` components resolved. A variable
/// that is not a known directory stays as `${NAME}`, so two uses of the same
/// variable still name the same file. `working_directory` is the directory a
/// relative name starts from, when the command itself changed to it.
pub(super) fn file_key(
    word: &str,
    shell: ShellType,
    working_directory: Option<&str>,
) -> Option<String> {
    let chars: Vec<char> = word.chars().collect();
    let mut text = String::new();
    let mut quoted = false;
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        match ch {
            '~' if index == 0 => {
                let end = chars
                    .iter()
                    .position(|ch| matches!(ch, '/' | '\\'))
                    .unwrap_or(chars.len());
                let user: String = chars[1..end].iter().collect();
                match user.as_str() {
                    "+" => text.push('.'),
                    "-" => return None,
                    // `~name` is that user's home directory.
                    name if name.is_empty()
                        || name.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                        }) =>
                    {
                        text.push_str(HOME)
                    }
                    _ => return None,
                }
                index = end;
            }
            '\'' if !quoted => {
                let end = skip_opaque(&chars, index, shell)?;
                let body: String = chars[index + 1..end.saturating_sub(1).max(index + 1)]
                    .iter()
                    .collect();
                text.push_str(&body);
                index = end;
            }
            '"' => {
                quoted = !quoted;
                index += 1;
            }
            '\\' if shell == ShellType::PowerShell => {
                text.push('/');
                index += 1;
            }
            '\\' => {
                match chars.get(index + 1) {
                    Some('\n') | None => {}
                    Some(next) => text.push(*next),
                }
                index += 2;
            }
            '$' if !quoted && chars.get(index + 1) == Some(&'\'') && shell == ShellType::Posix => {
                let end = skip_opaque(&chars, index + 1, shell)?;
                let body: String = chars[index..end].iter().collect();
                text.push_str(&super::command::normalize_shell_token(&body, shell));
                index = end;
            }
            // Bash's `$"…"` is a double-quoted string that may be translated.
            '$' if !quoted && chars.get(index + 1) == Some(&'"') && shell == ShellType::Posix => {
                index += 1;
            }
            '$' if chars.get(index + 1) == Some(&'(') => {
                let end = skip_balanced(&chars, index + 2, '(', ')');
                let body: String = chars[index + 2..end.saturating_sub(1).max(index + 2)]
                    .iter()
                    .collect();
                match printed_directory(&body, shell).filter(|_| text.is_empty()) {
                    Some(directory) => text.push_str(&directory),
                    None => text.extend(&chars[index..end]),
                }
                index = end;
            }
            '`' if shell == ShellType::Posix => {
                let end = skip_opaque(&chars, index, shell)?;
                let body: String = chars[index + 1..end.saturating_sub(1).max(index + 1)]
                    .iter()
                    .collect();
                match printed_directory(&body, shell).filter(|_| text.is_empty()) {
                    Some(directory) => text.push_str(&directory),
                    None => text.extend(&chars[index..end]),
                }
                index = end;
            }
            '$' => {
                let (reference, end) = if chars.get(index + 1) == Some(&'{') {
                    let end = skip_balanced(&chars, index + 2, '{', '}');
                    let body: String = chars[index + 2..end.saturating_sub(1).max(index + 2)]
                        .iter()
                        .collect();
                    (body, end)
                } else {
                    let mut end = index + 1;
                    while chars.get(end).is_some_and(|ch| {
                        ch.is_ascii_alphanumeric()
                            || *ch == '_'
                            || (*ch == ':' && shell == ShellType::PowerShell)
                    }) {
                        end += 1;
                    }
                    (chars[index + 1..end].iter().collect(), end)
                };
                if reference.is_empty() {
                    text.push('$');
                    index += 1;
                    continue;
                }
                // `${HOME:?}`, `${HOME%/}`: still the home directory.
                let name_end = reference
                    .find(|ch: char| {
                        !(ch.is_ascii_alphanumeric()
                            || ch == '_'
                            || (ch == ':' && shell == ShellType::PowerShell))
                    })
                    .unwrap_or(reference.len());
                match known_directory(&reference[..name_end], shell) {
                    Some(directory) if text.is_empty() => text.push_str(directory),
                    _ => {
                        text.push_str("${");
                        text.push_str(&reference);
                        text.push('}');
                    }
                }
                index = end;
            }
            _ => {
                text.push(ch);
                index += 1;
            }
        }
    }
    if text.is_empty() {
        return None;
    }
    let text = match working_directory {
        Some(directory) if !text.starts_with(['/', '~', '$']) => format!("{directory}/{text}"),
        _ => text,
    };
    let absolute = text.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in text.split('/') {
        match part {
            "" | "." => {}
            ".." if parts
                .last()
                .is_some_and(|last| *last != ".." && *last != HOME && !last.starts_with('$')) =>
            {
                parts.pop();
            }
            ".." if absolute && parts.is_empty() => {}
            _ => parts.push(part),
        }
    }
    let joined = parts.join("/");
    Some(if absolute {
        format!("/{joined}")
    } else {
        joined
    })
}

/// Files a login, a shell, an SSH server or a desktop session reads without
/// being asked, relative to the home directory.
const START_UP_FILES: &[&str] = &[
    ".bash_aliases",
    ".bash_login",
    ".bash_logout",
    ".bash_profile",
    ".bashrc",
    ".cshrc",
    ".gitconfig",
    ".inputrc",
    ".kshrc",
    ".login",
    ".netrc",
    ".npmrc",
    ".pam_environment",
    ".profile",
    ".pypirc",
    ".tcshrc",
    ".tmux.conf",
    ".vimrc",
    ".xinitrc",
    ".xprofile",
    ".xsession",
    ".xsessionrc",
    ".zlogin",
    ".zlogout",
    ".zprofile",
    ".zshenv",
    ".zshrc",
    ".config/fish/config.fish",
    ".config/git/config",
    ".config/nvim/init.lua",
    ".config/nvim/init.vim",
    ".ssh/authorized_keys",
    ".ssh/config",
    ".ssh/environment",
    ".ssh/rc",
];

/// In small letters, as the files above: [`is_start_up_file`] ignores case.
const START_UP_DIRECTORIES: &[&str] = &[
    ".config/autostart/",
    ".config/fish/conf.d/",
    ".config/fish/functions/",
    ".config/environment.d/",
    ".config/powershell/",
    ".config/systemd/user/",
    "library/launchagents/",
];

/// The part of an absolute path, in small letters, below a home directory
/// (`/home/name/…`).
fn below_absolute_home(path: &str) -> Option<&str> {
    for root in ["/root/", "/var/root/"] {
        if let Some(rest) = path.strip_prefix(root) {
            return Some(rest);
        }
    }
    for root in ["/home/", "/users/"] {
        if let Some((_, rest)) = path
            .strip_prefix(root)
            .and_then(|rest| rest.split_once('/'))
        {
            return Some(rest);
        }
    }
    None
}

/// Whether the text may name a start-up file. Checked first, so an ordinary
/// copy or download costs a few text searches.
pub(super) fn may_name_start_up_file(text: &str) -> bool {
    // PowerShell's variable names ignore case (`$profile`).
    let plain: String = text
        .chars()
        .filter(|ch| !matches!(ch, '\'' | '"' | '\\'))
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    let last = |path: &'static str| path.trim_end_matches('/').rsplit('/').next();
    plain.contains("rc")
        || plain.contains("profile")
        || START_UP_FILES
            .iter()
            .chain(START_UP_DIRECTORIES)
            .filter_map(|path| last(path))
            .any(|name| plain.contains(&name.to_ascii_lowercase()))
}

/// Whether a file of this name in a start-up directory is loaded. A copy with
/// another ending (`app.service.bak`, `nvm.fish.off`) is not.
fn loads_from(directory: &str, name: &str) -> bool {
    // Below it, only systemd reads some folders (`app.service.d/x.conf`).
    if let Some((folder, _)) = name.rsplit_once('/') {
        if ![".d", ".wants", ".requires"]
            .iter()
            .any(|kind| folder.ends_with(kind))
        {
            return false;
        }
    }
    let kinds: &[&str] = if directory.contains("autostart") {
        &[".desktop"]
    } else if directory.contains("launchagents") {
        &[".plist"]
    } else if directory.contains("fish") {
        &[".fish"]
    } else if directory.contains("environment.d") {
        &[".conf"]
    } else if directory.contains("powershell") {
        &[".ps1"]
    } else {
        &[
            ".service",
            ".timer",
            ".socket",
            ".path",
            ".target",
            ".mount",
            ".automount",
            ".slice",
            ".conf",
        ]
    };
    // A variable or a pattern can stand for any name.
    kinds.iter().any(|kind| name.ends_with(kind)) || name.ends_with('*') || name.contains('$')
}

/// Whether this file (a [`file_key`]) is one of the start-up files in a home
/// directory. Other dotfiles (logs, `known_hosts`, a project below `~/.x/`) are
/// written by ordinary commands all the time.
pub(super) fn is_start_up_file(key: &str) -> bool {
    // macOS and Windows open `~/library/launchagents` as `~/Library/LaunchAgents`.
    let key = key.to_ascii_lowercase();
    key.strip_prefix("~/")
        .or_else(|| below_absolute_home(&key))
        .is_some_and(|rest| {
            // `~/.${SHELL##*/}rc`: a start-up file named by a variable.
            let named_by_variable = rest.starts_with('.')
                && rest
                    .find(['/', '$'])
                    .is_some_and(|at| rest[at..].starts_with('$'))
                && (rest.ends_with("rc") || rest.ends_with("profile"));
            named_by_variable
                || START_UP_FILES.contains(&rest)
                || START_UP_DIRECTORIES.iter().any(|directory| {
                    rest.strip_prefix(directory)
                        .is_some_and(|name| loads_from(directory, name))
                })
        })
}

/// The directory relative names start from, while the commands of one level are
/// read in order. `None` when it is not known.
#[derive(Clone, Default)]
pub(super) struct WorkingDirectory {
    now: Option<String>,
    pushed: Vec<Option<String>>,
}

impl WorkingDirectory {
    pub fn new(cwd: Option<&str>) -> Self {
        Self {
            now: cwd
                .filter(|cwd| cwd.starts_with('/'))
                .map(|cwd| cwd.trim_end_matches('/').to_string()),
            pushed: Vec::new(),
        }
    }

    pub fn get(&self) -> Option<&str> {
        self.now.as_deref()
    }

    /// Apply a command that changes the directory of the shell itself: `cd ~`,
    /// `cd "$HOME/x"`, bare `cd`, `pushd`, `popd`.
    pub fn follow(&mut self, command: &SimpleCommand, shell: ShellType) {
        let words = command.command_words();
        let Some(name) = words.first() else {
            return;
        };
        match name.as_str() {
            "popd" => self.now = self.pushed.pop().flatten(),
            "cd" | "pushd" | "chdir" | "Set-Location" => {
                let target = words[1..]
                    .iter()
                    .find(|word| !matches!(word.as_str(), "--" | "-P" | "-L" | "-e" | "-q"));
                let next = match target {
                    None if name != "pushd" => Some(HOME.to_string()),
                    None => None,
                    Some(word) if word == "-" => None,
                    Some(word) => file_key(word, shell, self.get())
                        .filter(|key| key.starts_with(['/', '~']) || self.now.is_some()),
                };
                let before = std::mem::replace(&mut self.now, next);
                if name == "pushd" {
                    self.pushed.push(before);
                }
            }
            _ => {}
        }
    }
}

/// `/dev/tcp/HOST/PORT` or `/dev/udp/HOST/PORT`, quoted or not.
pub(super) fn is_network_device(word: &str) -> bool {
    file_key(word, ShellType::Posix, None)
        .is_some_and(|key| key.starts_with("/dev/tcp/") || key.starts_with("/dev/udp/"))
}

/// The descriptor behind `/dev/fd/3`, `/proc/self/fd/3` or `/dev/stdin`.
pub(super) fn descriptor_path(word: &str) -> Option<Fd> {
    let key = file_key(word, ShellType::Posix, None)?;
    match key.as_str() {
        "/dev/stdin" => return Some(Fd::Number(0)),
        "/dev/stdout" => return Some(Fd::Number(1)),
        "/dev/stderr" => return Some(Fd::Number(2)),
        _ => {}
    }
    key.strip_prefix("/dev/fd/")
        .or_else(|| key.strip_prefix("/proc/self/fd/"))
        .and_then(descriptor_reference)
}

/// The descriptors connected to the network after `redirections`, applied from
/// left to right as the shell does.
pub(super) fn network_descriptors(
    before: &BTreeSet<Fd>,
    redirections: &[Redirection],
) -> BTreeSet<Fd> {
    let mut network = before.clone();
    for redirection in redirections {
        let connected = match redirection.kind {
            RedirectionKind::Duplicate => descriptor_reference(&redirection.target)
                .is_some_and(|source| network.contains(&source)),
            RedirectionKind::Text => false,
            _ => {
                is_network_device(&redirection.target)
                    || descriptor_path(&redirection.target)
                        .is_some_and(|source| network.contains(&source))
            }
        };
        for fd in &redirection.fds {
            if connected {
                network.insert(fd.clone());
            } else {
                network.remove(fd);
            }
        }
    }
    network
}

/// A piece of a variable's value.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    /// Text the shell takes as it is.
    Literal(String),
    /// An expansion or substitution that is kept as written.
    Expansion(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    One(Vec<Piece>),
    /// An array or the positional parameters: one entry per element.
    Many(Vec<Vec<Piece>>),
}

fn quote_for_double(text: &str, out: &mut String) {
    for ch in text.chars() {
        if matches!(ch, '"' | '\\' | '$' | '`') {
            out.push('\\');
        }
        out.push(ch);
    }
}

fn quote_for_bare(text: &str, out: &mut String) {
    for ch in text.chars() {
        // White space splits an unquoted expansion into words, so it stays.
        if ch.is_whitespace() {
            out.push(' ');
            continue;
        }
        if "\"'\\$`;&|<>()*?[]{}#!".contains(ch) {
            out.push('\\');
        }
        out.push(ch);
    }
}

fn splice(pieces: &[Piece], quoted: bool, out: &mut String) {
    for piece in pieces {
        match piece {
            Piece::Literal(text) if quoted => quote_for_double(text, out),
            Piece::Literal(text) => quote_for_bare(text, out),
            Piece::Expansion(text) => out.push_str(text),
        }
    }
}

/// Variables set to a known value earlier in the same input.
#[derive(Default)]
struct Variables(BTreeMap<String, Value>);

impl Variables {
    fn set(&mut self, name: &str, value: Option<Value>) {
        match value {
            Some(value) if self.0.len() < MAX_VIEW_VARIABLES || self.0.contains_key(name) => {
                self.0.insert(name.to_string(), value);
            }
            _ => {
                self.0.remove(name);
            }
        }
    }

    /// Copy `chars[index..]` to `out` with every known variable replaced, up to
    /// an unquoted `close` when there is one. Returns the index after it. Text
    /// nested too deeply is copied as it is.
    fn expand(
        &self,
        chars: &[char],
        mut index: usize,
        close: Option<char>,
        level: usize,
        out: &mut String,
    ) -> usize {
        if level > MAX_NESTING {
            out.extend(&chars[index.min(chars.len())..]);
            return chars.len();
        }
        let mut quoted = false;
        while index < chars.len() && out.len() <= MAX_VIEW_OUTPUT_BYTES {
            let ch = chars[index];
            if !quoted && Some(ch) == close {
                out.push(ch);
                return index + 1;
            }
            match ch {
                '\\' => {
                    out.push(ch);
                    out.extend(chars.get(index + 1));
                    index += 2;
                }
                '\'' if !quoted => {
                    let end = skip_opaque(chars, index, ShellType::Posix).unwrap_or(index + 1);
                    out.extend(&chars[index..end]);
                    index = end;
                }
                '"' => {
                    quoted = !quoted;
                    out.push(ch);
                    index += 1;
                }
                '(' if !quoted && close.is_some() => {
                    out.push(ch);
                    index = self.expand(chars, index + 1, close, level + 1, out);
                }
                '$' if chars.get(index + 1) == Some(&'(') => {
                    out.push_str("$(");
                    index = self.expand(chars, index + 2, Some(')'), level + 1, out);
                }
                '$' => {
                    let Some((name, all, end)) = variable_reference(chars, index) else {
                        out.push(ch);
                        index += 1;
                        continue;
                    };
                    match self.0.get(&name) {
                        Some(Value::One(pieces)) if !all => splice(pieces, quoted, out),
                        Some(Value::Many(items)) if all => {
                            for (position, item) in items.iter().enumerate() {
                                if position > 0 {
                                    // `"$@"` keeps its elements apart.
                                    out.push_str(if quoted { "\" \"" } else { " " });
                                }
                                splice(item, quoted, out);
                            }
                        }
                        Some(Value::Many(items)) if !items.is_empty() => {
                            splice(&items[0], quoted, out)
                        }
                        _ => out.extend(&chars[index..end]),
                    }
                    index = end;
                }
                _ => {
                    out.push(ch);
                    index += 1;
                }
            }
        }
        index
    }

    fn expand_text(&self, text: &str) -> String {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        self.expand(&chars, 0, None, 0, &mut out);
        out
    }

    /// Record what one command assigns.
    fn observe(&mut self, segment: &Segment, sensitive: Secret) {
        let command = simple_command(&segment.raw, ShellType::Posix);
        let words = command.command_words();
        let Some(first) = words.first() else {
            return;
        };
        // A command that may not run leaves the variable with one of two
        // values. Either is a true reading, so the first one stays.
        let certain = !matches!(
            segment.preceding_separator.as_deref(),
            Some("&&" | "||" | "|" | "|&")
        ) && words.len() == command.words.len();
        if words.iter().all(|word| assignment(word).is_some()) {
            for word in words {
                self.assign(word, certain, sensitive);
            }
            return;
        }
        match first.as_str() {
            "export" | "declare" | "typeset" | "local" | "readonly" => {
                for word in words[1..].iter().filter(|word| assignment(word).is_some()) {
                    self.assign(word, certain, sensitive);
                }
            }
            "set" => {
                if let Some(start) = words.iter().position(|word| word == "--") {
                    let items = words[start + 1..]
                        .iter()
                        .map(|word| self.value(word, sensitive))
                        .collect::<Option<Vec<_>>>();
                    for (position, item) in items.iter().flatten().enumerate().take(9) {
                        self.set(
                            &(position + 1).to_string(),
                            certain.then(|| Value::One(item.clone())),
                        );
                    }
                    self.set("@", items.map(Value::Many).filter(|_| certain));
                }
            }
            "for" if words.get(2).map(String::as_str) == Some("in") => {
                // Each item is used in turn, so any of them is a true reading.
                // Take the first that could be an option or a dotfile.
                let items: Vec<String> = words[3..]
                    .iter()
                    .flat_map(|word| expand_braces(word))
                    .collect();
                let item = items
                    .iter()
                    .find(|item| item.starts_with(['-', '@', '~', '$']) || item.contains("/."))
                    .or(items.first());
                let value = item
                    .and_then(|item| self.value(item, sensitive))
                    .map(Value::One);
                self.set(&words[1].clone(), value);
            }
            "read" => {
                let secret = command
                    .redirections
                    .iter()
                    .find(|item| item.kind == RedirectionKind::Read && item.fds == [Fd::Number(0)])
                    .and_then(|item| sensitive(&format!("cat {}", item.target)))
                    .map(|body| Value::One(vec![Piece::Expansion(format!("$({body})"))]));
                for word in &words[1..] {
                    self.0.remove(word.as_str());
                }
                if let Some(name) = words[1..].last().filter(|word| is_name(word)) {
                    self.set(name, secret);
                }
            }
            "unset" | "mapfile" | "readarray" | "getopts" | "printf" | "let" => {
                for word in &words[1..] {
                    self.0.remove(word.as_str());
                }
            }
            _ => {}
        }
    }

    fn assign(&mut self, word: &str, certain: bool, sensitive: Secret) {
        let Some((name, append, raw)) = assignment(word) else {
            return;
        };
        let has_value = match self.0.get(name) {
            Some(Value::One(pieces)) => !pieces.is_empty(),
            Some(Value::Many(items)) => !items.is_empty(),
            None => false,
        };
        if !certain && has_value {
            return;
        }
        let value = if let Some(items) = raw
            .strip_prefix('(')
            .and_then(|rest| rest.strip_suffix(')'))
        {
            simple_command(items, ShellType::Posix)
                .words
                .iter()
                .map(|item| self.value(item, sensitive))
                .collect::<Option<Vec<_>>>()
                .map(Value::Many)
        } else {
            self.value(raw, sensitive).map(Value::One)
        };
        let value = if append {
            match (self.0.get(name).cloned(), value) {
                (Some(Value::One(mut before)), Some(Value::One(after))) => {
                    before.extend(after);
                    Some(Value::One(before))
                }
                (Some(Value::Many(mut before)), Some(Value::Many(after))) => {
                    before.extend(after);
                    Some(Value::Many(before))
                }
                _ => None,
            }
        } else {
            value
        };
        self.set(name, value);
    }

    /// The value of a word, with known variables replaced. `None` when it
    /// holds a substitution whose output is unknown.
    fn value(&self, word: &str, sensitive: Secret) -> Option<Vec<Piece>> {
        let expanded = self.expand_text(word);
        let chars: Vec<char> = expanded.chars().collect();
        let mut pieces = Vec::new();
        let mut literal = String::new();
        let mut quoted = false;
        let mut index = 0usize;
        while index < chars.len() {
            match chars[index] {
                '\\' => {
                    match chars.get(index + 1) {
                        Some('\n') | None => {}
                        Some(next) if quoted && !matches!(next, '$' | '`' | '"' | '\\') => {
                            literal.push('\\');
                            literal.push(*next);
                        }
                        Some(next) => literal.push(*next),
                    }
                    index += 2;
                }
                '\'' if !quoted => {
                    let end = skip_opaque(&chars, index, ShellType::Posix)?;
                    literal.extend(&chars[index + 1..end.saturating_sub(1).max(index + 1)]);
                    index = end;
                }
                '"' => {
                    quoted = !quoted;
                    index += 1;
                }
                '`' => {
                    let end = skip_opaque(&chars, index, ShellType::Posix)?;
                    let body: String = chars[index + 1..end.saturating_sub(1).max(index + 1)]
                        .iter()
                        .collect();
                    let body = sensitive(&body)?;
                    if !literal.is_empty() {
                        pieces.push(Piece::Literal(std::mem::take(&mut literal)));
                    }
                    pieces.push(Piece::Expansion(format!("$({body})")));
                    index = end;
                }
                '$' if !quoted && chars.get(index + 1) == Some(&'\'') => {
                    let end = skip_opaque(&chars, index + 1, ShellType::Posix)?;
                    let body: String = chars[index..end].iter().collect();
                    literal.push_str(&super::command::normalize_shell_token(
                        &body,
                        ShellType::Posix,
                    ));
                    index = end;
                }
                '$' => {
                    let mut shown = None;
                    let end = if chars.get(index + 1) == Some(&'(') {
                        let end = skip_balanced(&chars, index + 2, '(', ')');
                        let body: String = chars[index + 2..end.saturating_sub(1).max(index + 2)]
                            .iter()
                            .collect();
                        shown = Some(format!("$({})", sensitive(&body)?));
                        end
                    } else if chars.get(index + 1) == Some(&'{') {
                        skip_balanced(&chars, index + 2, '{', '}')
                    } else {
                        let mut end = index + 1;
                        while chars
                            .get(end)
                            .is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
                        {
                            end += 1;
                        }
                        end.max(index + 1)
                    };
                    if !literal.is_empty() {
                        pieces.push(Piece::Literal(std::mem::take(&mut literal)));
                    }
                    pieces.push(Piece::Expansion(
                        shown.unwrap_or_else(|| chars[index..end].iter().collect()),
                    ));
                    index = end;
                }
                ch => {
                    literal.push(ch);
                    index += 1;
                }
            }
        }
        if !literal.is_empty() {
            pieces.push(Piece::Literal(literal));
        }
        Some(pieces)
    }
}

/// `NAME=VALUE` or `NAME+=VALUE`: the name, whether it appends, and the value
/// as written.
pub(super) fn assignment(word: &str) -> Option<(&str, bool, &str)> {
    let (left, right) = word.split_once('=')?;
    let (name, append) = match left.strip_suffix('+') {
        Some(name) => (name, true),
        None => (left, false),
    };
    is_name(name).then_some((name, append, right))
}

/// The variable `$` at `index` refers to: its name (`@` for the positional
/// parameters), whether it means every element, and the index after it. Forms
/// that change the value (`${NAME%x}`, `${#NAME}`, `${!NAME}`) are not read;
/// a default (`${NAME:-x}`) is, because the value is known to be set.
fn variable_reference(chars: &[char], index: usize) -> Option<(String, bool, usize)> {
    match chars.get(index + 1)? {
        '@' | '*' => Some(("@".to_string(), true, index + 2)),
        digit if digit.is_ascii_digit() && *digit != '0' => {
            Some((digit.to_string(), false, index + 2))
        }
        '{' => {
            // Judged before the closing brace is looked for: text full of
            // `${` would otherwise be read again and again.
            let name_end = (index + 2..chars.len())
                .find(|at| !(chars[*at].is_ascii_alphanumeric() || chars[*at] == '_'))?;
            let first = chars[index + 2];
            if !(first.is_ascii_alphanumeric() || matches!(first, '_' | '@' | '*'))
                || !matches!(
                    chars[name_end],
                    '}' | '[' | '-' | ':' | '=' | '?' | '@' | '*'
                )
            {
                return None;
            }
            let end = skip_balanced(chars, index + 2, '{', '}');
            let body: String = chars[index + 2..end.saturating_sub(1).max(index + 2)]
                .iter()
                .collect();
            if matches!(body.as_str(), "@" | "*") {
                return Some(("@".to_string(), true, end));
            }
            if body.len() == 1 && body.as_bytes()[0].is_ascii_digit() && body != "0" {
                return Some((body, false, end));
            }
            let name_end = body
                .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
                .unwrap_or(body.len());
            let (name, rest) = body.split_at(name_end);
            let all = matches!(rest, "[@]" | "[*]");
            let kept = rest.is_empty()
                || all
                || ["-", ":-", "=", ":=", "?", ":?"]
                    .iter()
                    .any(|operator| rest.starts_with(operator));
            (is_name(name) && kept).then(|| (name.to_string(), all, end))
        }
        first if *first == '_' || first.is_ascii_alphabetic() => {
            let mut end = index + 1;
            while chars
                .get(end)
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
            {
                end += 1;
            }
            Some((chars[index + 1..end].iter().collect(), false, end))
        }
        _ => None,
    }
}

/// The text to show for a command substitution that is proven to read a secret,
/// or `None` for any other.
pub(super) type Secret<'a> = &'a dyn Fn(&str) -> Option<String>;

/// The input with each variable that the same input sets to a known value
/// written out (`F=--data-binary; curl "$F" @.env …` reads as `curl
/// "--data-binary" @.env …`), or `None` when nothing changes. The caller
/// analyzes the result in addition to the input.
///
/// A substitution that is not proven to read a secret leaves its variable
/// alone, because the value is unknown and an ordinary token
/// (`TOKEN=$(gh auth token)`) is not a finding.
pub(super) fn known_variable_view(
    input: &str,
    shell: ShellType,
    sensitive: Secret,
) -> Option<String> {
    if shell != ShellType::Posix
        || input.len() > MAX_VIEW_INPUT_BYTES
        || !input.contains('$')
        || !(input.contains('=')
            || ["set ", "for ", "read "]
                .iter()
                .any(|word| input.contains(word)))
    {
        return None;
    }
    let mut variables = Variables::default();
    let mut view = String::with_capacity(input.len());
    let mut copied = 0usize;
    for segment in tokenize::tokenize(input, shell) {
        let range = segment.byte_range.clone();
        if range.start < copied || input.get(range.clone()) != Some(segment.raw.as_str()) {
            continue;
        }
        if !variables.0.is_empty() && segment.raw.contains('$') {
            view.push_str(&input[copied..range.start]);
            view.push_str(&variables.expand_text(&segment.raw));
            copied = range.end;
            if view.len() > MAX_VIEW_OUTPUT_BYTES {
                return None;
            }
        }
        variables.observe(&segment, sensitive);
    }
    view.push_str(&input[copied..]);
    (view != input).then_some(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    const POSIX: ShellType = ShellType::Posix;

    fn redirections(raw: &str) -> Vec<(Vec<Fd>, RedirectionKind, String)> {
        simple_command(raw, POSIX)
            .redirections
            .into_iter()
            .map(|item| (item.fds, item.kind, item.target))
            .collect()
    }

    fn one(fd: u32, kind: RedirectionKind, target: &str) -> (Vec<Fd>, RedirectionKind, String) {
        (vec![Fd::Number(fd)], kind, target.to_string())
    }

    #[test]
    fn redirections_are_read_like_the_shell_reads_them() {
        use RedirectionKind::*;
        for (raw, expected) in [
            ("echo x >f", vec![one(1, Write, "f")]),
            ("echo x >> f", vec![one(1, Write, "f")]),
            ("echo x >| f", vec![one(1, Write, "f")]),
            ("echo x>f", vec![one(1, Write, "f")]),
            ("echo x 2>f", vec![one(2, Write, "f")]),
            ("echo x2>f", vec![one(1, Write, "f")]),
            (
                "sh <&3 >&3",
                vec![one(0, Duplicate, "3"), one(1, Duplicate, "3")],
            ),
            ("exec 3<>/dev/x", vec![one(3, ReadWrite, "/dev/x")]),
            (
                "cat <<EOF >f",
                vec![one(0, Text, "EOF"), one(1, Write, "f")],
            ),
            ("cat <<< word", vec![one(0, Text, "word")]),
            ("sh < <(cat f)", vec![one(0, Read, "<(cat f)")]),
            ("echo \"a > b\" 'c > d' e\\>f", vec![]),
            ("echo $(cat x > y)", vec![]),
            ("echo x >> \\\n  f", vec![one(1, Write, "f")]),
            ("[[ a > b ]]", vec![]),
            ("(( a > b ))", vec![]),
        ] {
            assert_eq!(redirections(raw), expected, "{raw}");
        }
        let both = vec![Fd::Number(1), Fd::Number(2)];
        for raw in ["echo x &> f", "echo x &>> f", "echo x >& f"] {
            assert_eq!(
                redirections(raw),
                vec![(both.clone(), Write, "f".to_string())],
                "{raw}"
            );
        }
        assert_eq!(
            redirections("exec {s}<>/dev/x"),
            vec![(vec![Fd::Named("s".into())], ReadWrite, "/dev/x".to_string())]
        );
        assert_eq!(
            simple_command("then sudo tee a >b c", POSIX).command_words(),
            ["sudo", "tee", "a", "c"]
        );
    }

    #[test]
    fn every_spelling_of_a_home_file_has_one_name() {
        for word in [
            "~/.bashrc",
            "$HOME/.bashrc",
            "${HOME}/.bashrc",
            "\"$HOME/.bashrc\"",
            "\"${HOME}\"/.bashrc",
            "\"$HOME\"'/.bashrc'",
            "~//.bashrc",
            "~/./.bashrc",
            "~/a/../.bashrc",
            "${HOME%/}/.bashrc",
            "${HOME:?}/.bashrc",
            "~/.bash\\rc",
            "~/$'.bashrc'",
            "~alice/.bashrc",
        ] {
            assert_eq!(
                file_key(word, POSIX, None).as_deref(),
                Some("~/.bashrc"),
                "{word}"
            );
        }
        // A quoted tilde is an ordinary directory name.
        assert_eq!(
            file_key("'~x'/.bashrc", POSIX, None).as_deref(),
            Some("~x/.bashrc")
        );
        assert_eq!(
            file_key("./p", POSIX, None),
            file_key("p", POSIX, None),
            "a leading ./ does not change the file"
        );
        assert_eq!(
            file_key("$HOME\\.config\\x", ShellType::PowerShell, None).as_deref(),
            Some("~/.config/x")
        );
    }

    #[test]
    fn dotfiles_are_told_from_other_files() {
        for key in [
            "~/.bashrc",
            "~/.config/autostart/x.desktop",
            "~/.${SHELL##*/}rc",
            "/home/u/.bashrc",
            "/Users/u/.ssh/authorized_keys",
            "/root/.profile",
            "/home/u/.config/systemd/user/x.service",
        ] {
            assert!(is_start_up_file(key), "{key}");
        }
        for key in [
            "~/notes.txt",
            "~/a/.env",
            "~/.cache/x",
            "~/.ssh/known_hosts",
            "~/.${APP}/settings.json",
            "~/.app/${NAME}rc",
            "~/.worktrees/x/.nvmrc",
            "/home/u/.cache/x",
            "/home/u/project/.bashrc",
            "/tmp/.bashrc",
            ".bashrc",
            "~/..",
        ] {
            assert!(!is_start_up_file(key), "{key}");
        }
    }

    #[test]
    fn the_working_directory_follows_the_shell() {
        let mut directory = WorkingDirectory::new(Some("/work/"));
        for (raw, expected) in [
            ("cd sub", Some("/work/sub")),
            ("pushd ~/.nvm", Some("~/.nvm")),
            ("popd", Some("/work/sub")),
            ("echo cd /tmp", Some("/work/sub")),
            ("cd", Some("~")),
            ("cd -", None),
            ("cd sub", None),
            ("popd", None),
        ] {
            directory.follow(&simple_command(raw, POSIX), POSIX);
            assert_eq!(directory.get(), expected, "{raw}");
        }
    }

    #[test]
    fn a_group_is_told_from_its_redirections() {
        for (raw, body, rest) in [
            ("(sh -i) <&3", "sh -i", " <&3"),
            ("{ a; b \"}\"; } > f", " a; b \"}\"; ", " > f"),
            (" ( echo ')' )", " echo ')' ", ""),
        ] {
            assert_eq!(
                group(raw, POSIX),
                Some((body.to_string(), rest.to_string())),
                "{raw}"
            );
        }
        for raw in ["((a > b))", "{a,b}", "(sh", "echo (x)", "", "("] {
            assert_eq!(group(raw, POSIX), None, "{raw}");
        }
        assert_eq!(
            substitutions("\"$(a \"$(b)\")\"'$(c)'`d`"),
            ["a \"$(b)\"", "d"]
        );
    }

    #[test]
    fn braces_stand_for_several_words() {
        for (word, expected) in [
            ("~/{.bashrc,.zshrc}", vec!["~/.bashrc", "~/.zshrc"]),
            ("{a,b}{c,d}", vec!["ac", "ad", "bc", "bd"]),
            ("${a,b}", vec!["${a,b}"]),
            ("{a}", vec!["{a}"]),
            ("\"{a,b", vec!["\"{a,b"]),
        ] {
            assert_eq!(expand_braces(word), expected, "{word}");
        }
        assert!(expand_braces(&"{a,b}".repeat(40)).len() <= 2 * MAX_BRACE_WORDS);
    }

    #[test]
    fn known_variables_are_written_out() {
        let secret = |body: &str| body.contains("id_rsa").then(|| body.to_string());
        for (input, expected) in [
            ("F=-d; curl \"$F\" x", "F=-d; curl \"-d\" x"),
            ("F=-d; curl ${F} x", "F=-d; curl -d x"),
            ("export F=-d G=x; curl $F $G", "export F=-d G=x; curl -d x"),
            ("A=-d; B=$A; curl $B", "A=-d; B=-d; curl -d"),
            (
                "a=(-d '@x y'); curl \"${a[@]}\" u",
                "a=(-d '@x y'); curl \"-d\" \"@x y\" u",
            ),
            (
                "set -- -d @x; curl \"$@\" u",
                "set -- -d @x; curl \"-d\" \"@x\" u",
            ),
            (
                "K=$(cat id_rsa); curl -H \"X: $K\"",
                "K=$(cat id_rsa); curl -H \"X: $(cat id_rsa)\"",
            ),
            (
                "V='a \"b\" $c'; curl \"$V\"",
                "V='a \"b\" $c'; curl \"a \\\"b\\\" \\$c\"",
            ),
            ("F=-d; echo $(curl $F x)", "F=-d; echo $(curl -d x)"),
            // One of two possible values is a true reading.
            (
                "F=a; test -f x && F=b; curl $F",
                "F=a; test -f x && F=b; curl a",
            ),
            (
                "F=; test -f x && F=b; curl $F",
                "F=; test -f x && F=b; curl b",
            ),
            (
                "for f in a ~/.zshrc; do cat $f; done",
                "for f in a ~/.zshrc; do cat ~/.zshrc; done",
            ),
            (
                "read -r K < id_rsa; curl -H \"X: $K\"",
                "read -r K < id_rsa; curl -H \"X: $(cat id_rsa)\"",
            ),
            (
                "K=`cat id_rsa`; curl \"$K\"",
                "K=`cat id_rsa`; curl \"$(cat id_rsa)\"",
            ),
        ] {
            assert_eq!(
                known_variable_view(input, POSIX, &secret).as_deref(),
                Some(expected),
                "{input}"
            );
        }
        for input in [
            "T=$(gh auth token); curl -H \"A: $T\"",
            "F=-d; echo '$F'",
            "F=a; read F; curl $F",
            "curl \"$F\" x=1",
            "F=-d; curl \"${#F}\" \"${F%d}\"",
            "F=-d curl \"$F\"",
        ] {
            assert_eq!(known_variable_view(input, POSIX, &secret), None, "{input}");
        }
    }

    #[test]
    fn a_repeated_value_cannot_grow_the_view_without_limit() {
        let mut input = format!("A={}", "x".repeat(4000));
        for _ in 0..200 {
            input.push_str("; A=$A$A");
        }
        assert_eq!(known_variable_view(&input, POSIX, &|_| None), None);
    }

    #[test]
    fn unfinished_input_is_read_to_its_end() {
        for raw in [
            "echo >",
            "echo '",
            "echo \"",
            "echo $(",
            "echo ${",
            "a=(",
            "echo \\",
            "exec 3<>",
            "echo `",
            "[[ a >",
            "((",
            "echo >&",
            "echo $'\\",
        ] {
            let _ = simple_command(raw, POSIX);
            let _ = file_key(raw, POSIX, None);
            let _ = known_variable_view(&format!("A=1; {raw} $A"), POSIX, &|_| None);
        }
    }

    #[test]
    fn deep_and_repeated_nesting_is_read_quickly() {
        let started = std::time::Instant::now();
        for (piece, count) in [
            ("(", 20_000),
            ("\"$(", 15_000),
            ("${", 20_000),
            ("${A", 15_000),
        ] {
            let input = format!("A=1; echo > .x {}$A", piece.repeat(count));
            let _ = known_variable_view(&input, POSIX, &|_| None);
            let _ = simple_command(&input, POSIX);
            let _ = group(&input, POSIX);
            let _ = substitutions(&input);
            let _ = expand_braces(&input);
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }
}
