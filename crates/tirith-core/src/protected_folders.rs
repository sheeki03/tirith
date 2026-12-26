//! Which folder a deletion really takes: wildcards, `..`, variables that hold a
//! known folder and an earlier `cd` are resolved from the text alone, before a
//! path is compared with the folders whose loss cannot be undone.

use crate::blast_radius::glob_match;
use crate::tokenize::{self, ShellType};

/// Folders of a home folder that hold what cannot be made again.
const PERSONAL: &[&[&str]] = &[
    &["documents"],
    &["desktop"],
    &["pictures"],
    &["music"],
    &["movies"],
    &["videos"],
    &["library"],
    &["library", "keychains"],
    &["library", "application support"],
    &["library", "cloudstorage"],
    &["library", "mail"],
    &["library", "messages"],
    &["library", "mobile documents"],
    &["dropbox"],
    &["onedrive"],
    &["projects"],
    &["code"],
    &["src"],
    &["repos"],
    &["work"],
    &["workspace"],
    &[".mozilla"],
    &[".ssh"],
    &[".gnupg"],
    &[".password-store"],
    &[".aws"],
    &[".kube"],
    &[".config"],
    &[".local", "share"],
];

/// Files in `~/.ssh` that a pattern like `id_*` takes with it.
const SSH_FILES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "authorized_keys",
    "config",
];

/// Folders of a Windows drive, below the drive. `*` is any user's name.
const WINDOWS: &[&[&str]] = &[
    &[],
    &["windows"],
    &["windows", "system32"],
    &["windows", "syswow64"],
    &["program files"],
    &["program files (x86)"],
    &["programdata"],
    &["users"],
    &["users", "*"],
    &["users", "*", "appdata"],
    &["users", "*", "appdata", "local"],
    &["users", "*", "appdata", "roaming"],
];

/// What a variable of Windows holds, with the home folder of some user.
const WINDOWS_VARIABLES: &[(&str, &str)] = &[
    ("userprofile", "c:\\users\\me"),
    ("localappdata", "c:\\users\\me\\appdata\\local"),
    ("appdata", "c:\\users\\me\\appdata\\roaming"),
    ("temp", "c:\\users\\me\\appdata\\local\\temp"),
    ("tmp", "c:\\users\\me\\appdata\\local\\temp"),
    ("programdata", "c:\\programdata"),
    ("allusersprofile", "c:\\programdata"),
    ("programfiles", "c:\\program files"),
    ("systemroot", "c:\\windows"),
    ("windir", "c:\\windows"),
    ("systemdrive", "c:"),
    ("homedrive", "c:"),
];

pub(crate) fn has_wildcard(name: &str) -> bool {
    name.contains(['*', '?', '['])
}

/// Whether a pattern takes any name: `*`, `**`, `?*`, `*.*`, `.*`, `[a-z]*`.
pub(crate) fn takes_any_name(pattern: &str) -> bool {
    let mut in_set = false;
    pattern.contains('*')
        && pattern.chars().all(|ch| {
            let was_in_set = in_set;
            in_set = match ch {
                '[' => true,
                ']' => false,
                _ => in_set,
            };
            was_in_set || matches!(ch, '*' | '?' | '.' | '[')
        })
}

/// Whether one part of a path can name this folder (`doc*`, `[dD]ocuments`).
fn names(part: &str, folder: &str) -> bool {
    /// No file system has longer names; matching is recursive.
    const LONGEST_PATTERN: usize = 255;
    let part = part.to_lowercase();
    folder == "*"
        || part == folder
        || has_wildcard(&part) && (part.len() > LONGEST_PATTERN || glob_match(&part, folder))
}

/// Whether a path is this folder, or a pattern for everything in it.
fn takes(path: &[String], folder: &[&str]) -> bool {
    path.len() >= folder.len()
        && path
            .iter()
            .zip(folder)
            .all(|(part, name)| names(part, name))
        && path[folder.len()..].iter().all(|part| takes_any_name(part))
}

/// The parts of a path without `.` and with every `..` applied. A wildcard is
/// a part like any other: `*/..` is the folder it stands in.
fn resolve(parts: impl Iterator<Item = String>, resolved: &mut Vec<String>, root: usize) {
    for part in parts {
        match part.as_str() {
            "" | "." => {}
            ".." => {
                if resolved.len() > root {
                    resolved.pop();
                }
            }
            _ => resolved.push(part),
        }
    }
}

fn posix_parts(path: &str) -> Vec<String> {
    let mut parts = Vec::new();
    resolve(path.split('/').map(str::to_string), &mut parts, 0);
    parts
}

/// The path below the home folder, if it is there.
fn below_home(path: &str, home: Option<&str>) -> Option<Vec<String>> {
    if !path.starts_with('/') {
        return None;
    }
    let home = posix_parts(home?);
    let mut path = posix_parts(path);
    (!home.is_empty() && path.starts_with(&home)).then(|| path.split_off(home.len()))
}

/// Whether an absolute path takes all of a personal folder: `~/Documents`,
/// `~/Documents/*`. Losing it is as bad as losing the home folder.
pub(crate) fn takes_personal_folder(path: &str, home: Option<&str>) -> bool {
    below_home(path, home).is_some_and(|below| {
        !below.is_empty()
            && (PERSONAL.iter().any(|folder| takes(&below, folder)) || takes_keys_below(&below))
    })
}

/// Whether a pattern takes the keys in `~/.ssh` or `~/.gnupg` (`~/.ssh/id_*`).
pub(crate) fn takes_keys(path: &str, home: Option<&str>) -> bool {
    has_wildcard(path) && below_home(path, home).is_some_and(|below| takes_keys_below(&below))
}

fn takes_keys_below(below: &[String]) -> bool {
    match below {
        [folder, file] if has_wildcard(file) => {
            names(folder, ".gnupg")
                || names(folder, ".ssh") && SSH_FILES.iter().any(|name| names(file, name))
        }
        _ => false,
    }
}

/// `$env:TEMP\x`, `${env:TEMP}\x`, `%TEMP%\x`, `$HOME\x` or `~\x` with the
/// folder the variable holds.
fn with_known_variable(path: &str) -> Option<String> {
    const HOME: &str = "c:\\users\\me";
    let (folder, rest) = if let Some(rest) = path.strip_prefix('~') {
        (HOME, rest)
    } else if let Some(inner) = path.strip_prefix('%') {
        let (name, rest) = inner.split_once('%')?;
        (known_variable(name)?, rest)
    } else if let Some(inner) = path.strip_prefix("${") {
        let (name, rest) = inner.split_once('}')?;
        (powershell_variable(name)?, rest)
    } else {
        let inner = path.strip_prefix('$')?;
        let end = inner.find('\\').unwrap_or(inner.len());
        (powershell_variable(&inner[..end])?, &inner[end..])
    };
    (rest.is_empty() || rest.starts_with('\\')).then(|| format!("{folder}{rest}"))
}

fn powershell_variable(name: &str) -> Option<&'static str> {
    match name.strip_prefix("env:") {
        Some(name) => known_variable(name),
        None => (name == "home").then_some("c:\\users\\me"),
    }
}

fn known_variable(name: &str) -> Option<&'static str> {
    WINDOWS_VARIABLES
        .iter()
        .find_map(|(known, folder)| (*known == name).then_some(*folder))
}

/// A Windows path as its drive and the folders below it, or `None` when the
/// text does not say where it leads.
fn windows_parts(path: &str, location: Option<&[String]>) -> Option<Vec<String>> {
    let lower = path.trim().to_lowercase().replace('/', "\\");
    let mut path = lower.as_str();
    if let Some((provider, rest)) = path.split_once("::") {
        if provider.rsplit('\\').next() != Some("filesystem") {
            return None;
        }
        path = rest;
    }
    path = path
        .strip_prefix("\\\\?\\")
        .or_else(|| path.strip_prefix("\\\\.\\"))
        .unwrap_or(path);
    let known = with_known_variable(path);
    let path = known.as_deref().unwrap_or(path);
    if path.is_empty() || path.starts_with("\\\\") || path.starts_with(['$', '%']) {
        return None;
    }
    let bytes = path.as_bytes();
    let (mut parts, rest) =
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            (vec![path[..2].to_string()], &path[2..])
        } else if path.contains(':') {
            // `HKLM:\SOFTWARE`
            return None;
        } else if path.starts_with('\\') {
            let drive = location.and_then(|parts| parts.first());
            (vec![drive.map_or("c:", String::as_str).to_string()], path)
        } else {
            (location?.to_vec(), path)
        };
    // Windows ignores dots and spaces at the end of a name.
    let names = rest.split('\\').map(|part| {
        let short = part.trim_end_matches(['.', ' ']);
        if short.is_empty() || has_wildcard(part) {
            part.trim().to_string()
        } else {
            short.to_string()
        }
    });
    resolve(names, &mut parts, 1);
    Some(parts)
}

/// Git Bash writes `C:\Users` as `/c/Users`.
pub(crate) fn drive_path(path: &str) -> Option<String> {
    let mut chars = path.strip_prefix('/')?.chars();
    let drive = chars.next().filter(char::is_ascii_alphabetic)?;
    let folder = chars.as_str();
    (folder.is_empty() || folder.starts_with('/')).then(|| format!("{drive}:{folder}"))
}

/// Whether a path of Git Bash is a drive, a folder of Windows or a user's home
/// folder.
pub(crate) fn takes_windows_system_folder(path: &str) -> bool {
    drive_path(path)
        .and_then(|path| windows_parts(&path, None))
        .is_some_and(|parts| WINDOWS.iter().any(|folder| takes(&parts[1..], folder)))
}

/// Whether a path is a drive, a folder of Windows, a user's home folder or one
/// of the personal folders in it, itself or with a pattern for all of it.
pub(crate) fn takes_windows_folder(path: &str, location: &Location) -> bool {
    let Some(parts) = windows_parts(path, location.windows()) else {
        return false;
    };
    let below = &parts[1..];
    WINDOWS.iter().any(|folder| takes(below, folder))
        || below.len() > 2
            && names(&below[0], "users")
            && (PERSONAL.iter().any(|folder| takes(&below[2..], folder))
                || takes_keys_below(&below[2..]))
}

/// The folder a command line is in after its `cd` commands, as far as the text
/// says. A command line starts in a folder nobody named.
#[derive(Debug, Default)]
pub(crate) enum Location {
    #[default]
    Unknown,
    Posix(String),
    Windows(Vec<String>),
}

impl Location {
    fn windows(&self) -> Option<&[String]> {
        match self {
            Location::Windows(parts) => Some(parts),
            _ => None,
        }
    }

    /// The absolute path of a relative POSIX path, if the folder is known.
    pub(crate) fn posix_path(&self, path: &str) -> Option<String> {
        match self {
            Location::Posix(folder) if !path.starts_with(['/', '~', '$']) => {
                Some(format!("{folder}/{path}"))
            }
            _ => None,
        }
    }

    /// Follow one command of the same command line. `expand` fills in the
    /// variables of a POSIX path.
    pub(crate) fn follow(
        &mut self,
        segment: &tokenize::Segment,
        command: &str,
        args: &[String],
        shell: ShellType,
        expand: impl Fn(&str) -> Option<String>,
    ) {
        let separator = segment.preceding_separator.as_deref();
        if separator.is_none() {
            *self = Location::Unknown;
        }
        let words: Vec<String> = args
            .iter()
            .map(|arg| crate::rules::command::normalize_shell_token(arg, shell))
            .collect();
        match command.to_ascii_lowercase().as_str() {
            "cd" | "chdir" | "pushd" | "set-location" | "sl" | "push-location" => {}
            "popd" | "pop-location" => {
                *self = Location::Unknown;
                return;
            }
            _ => return,
        }
        // In a pipeline the command changes the folder of its own shell only.
        if matches!(separator, Some("|" | "|&")) {
            return;
        }
        let is_option = |word: &str| {
            word.starts_with('-') && word.len() > 1 || shell == ShellType::Cmd && word == "/d"
        };
        let target = words.iter().find(|word| !is_option(word));
        *self = match (shell, target) {
            (ShellType::PowerShell | ShellType::Cmd, Some(target)) => {
                windows_parts(target, self.windows())
                    .filter(|parts| !parts.iter().any(|part| has_wildcard(part)))
                    .map_or(Location::Unknown, Location::Windows)
            }
            (ShellType::PowerShell | ShellType::Cmd, None) => return,
            (_, target) => {
                let target = target.map_or("~", String::as_str);
                expand(target)
                    .and_then(|path| match path.starts_with('/') {
                        true => Some(path),
                        false => self.posix_path(&path),
                    })
                    .filter(|path| target != "-" && !has_wildcard(path))
                    .map_or(Location::Unknown, |path| {
                        Location::Posix(format!("/{}", posix_parts(&path).join("/")))
                    })
            }
        };
    }
}

/// The words of a `cmd` command: `rmdir/s/q C:\ >nul` is `rmdir`, `/s`, `/q`
/// and `C:\`.
pub(crate) fn cmd_words(raw: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut skip_target = false;
    let mut chars = raw.trim().trim_start_matches(['@', '(']).chars().peekable();
    let mut finish = |word: &mut String, skip_target: &mut bool| {
        if !word.is_empty() && !std::mem::take(skip_target) {
            words.push(std::mem::take(word));
        }
        word.clear();
    };
    while let Some(ch) = chars.next() {
        match ch {
            '"' => quoted = !quoted,
            _ if quoted => word.push(ch),
            '^' => word.extend(chars.next()),
            '<' | '>' => {
                // `2>nul`
                if word.chars().all(|ch| ch.is_ascii_digit()) {
                    word.clear();
                }
                finish(&mut word, &mut skip_target);
                while chars.next_if(|next| matches!(next, '>' | '&')).is_some() {}
                skip_target = true;
            }
            ' ' | '\t' | ',' | ';' | '=' => finish(&mut word, &mut skip_target),
            '/' if !word.contains(['\\', ':', '%', '.']) => {
                finish(&mut word, &mut skip_target);
                word.push(ch);
            }
            _ => word.push(ch),
        }
    }
    finish(&mut word, &mut skip_target);
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    fn location(path: &str) -> Location {
        Location::Windows(windows_parts(path, None).unwrap())
    }

    #[test]
    fn a_windows_path_is_judged_by_the_folder_it_takes() {
        for path in [
            r"C:\",
            "C:/*",
            r"\*",
            r"C:\*\*",
            r"C:\Win*",
            r"C:\?indows",
            r"C:\P*",
            r"C:\Windows\*.*",
            r"C:\Windows\S*",
            r"C:\Windows.",
            r"\\?\C:\Windows",
            r"FileSystem::C:\Windows",
            r"C:\Users\*",
            r"C:\Users\me\D*",
            r"C:\Users\*\Documents",
            r"~\D*",
            r"~\.*",
            r"$HOME\.ss*",
            r"$HOME\..",
            r"$HOME\.ssh\id_*",
            r"${env:USERPROFILE}\Desktop\*",
            r"$env:USERPROFILE\..\*",
            r"$env:TEMP\..\..\..\Documents",
            r"$env:PROGRAMDATA\..\Windows",
            r"%SystemRoot%\System32",
            r"$env:APPDATA\*",
        ] {
            assert!(takes_windows_folder(path, &Location::Unknown), "{path}");
        }
        for path in [
            "",
            "*",
            r"dist\*",
            r"..\dist\*",
            r"C:\Temp\*",
            r"C:\Temp*",
            r"C:\Windows\Temp\*",
            r"C:\Windows\*.log",
            r"C:\Users\*\AppData\Local\Temp\*",
            r"C:\Users\me\old-*",
            r"C:\Program Files\MyApp",
            r"$env:TEMP\*",
            r"$env:TEMP\build*",
            r"$env:UNKNOWN\*",
            r"%TEMP%\build",
            r"~\Downloads\*.zip",
            r"\\server\share\*",
            r"HKLM:\SOFTWARE\*",
        ] {
            assert!(!takes_windows_folder(path, &Location::Unknown), "{path}");
        }
        for (folder, path) in [
            (r"C:\", "*"),
            (r"C:\", "Windows"),
            (r"C:\Windows\Temp", r"..\*"),
            (r"D:\work", r"\*"),
            ("~", "D*"),
        ] {
            assert!(
                takes_windows_folder(path, &location(folder)),
                "{folder} {path}"
            );
        }
        for (folder, path) in [(r"C:\work\app", "*"), (r"C:\work", "bin")] {
            assert!(
                !takes_windows_folder(path, &location(folder)),
                "{folder} {path}"
            );
        }
    }

    #[test]
    fn a_home_path_is_judged_by_the_folder_it_takes() {
        let home = Some("/home/me");
        for path in [
            "/home/me/Documents",
            "/home/me/documents/*",
            "/home/me/Documents/**",
            "/home/me/Documents/?*",
            "/home/me/Documents/[a-z]*",
            "/home/me/Documents/*.*",
            "/home/me/Documents/*/*",
            "/home/me/projects/*/../../.ssh",
            "/home/me/.ssh/id_*",
            "/home/me/.ssh/i*",
            "/home/me/.gnupg/priv*",
            "/home/me/.local/share/*",
            "/home/me/Library/Keychains/*",
        ] {
            assert!(takes_personal_folder(path, home), "{path}");
        }
        for path in [
            "/home/me",
            "/home/me/projects/app/dist/*",
            "/home/me/Documents/*.tmp",
            "/home/me/Documents/old/*",
            "/home/me/Library/Caches/*",
            "/home/me/.ssh/cm-*",
            "/home/me/.config/app/*",
            "/home/you/Documents",
            "Documents/*",
        ] {
            assert!(!takes_personal_folder(path, home), "{path}");
        }
        assert!(!takes_personal_folder("/Documents", Some("/")));
        assert!(!takes_personal_folder("/home/me/Documents", None));
        assert!(takes_keys("/home/me/.ssh/*", home));
        assert!(!takes_keys("/home/me/.ssh", home));
        // Matching is recursive, so a very long pattern is not matched.
        let long = format!("/home/me/Documents/{}", "?*".repeat(200_000));
        assert!(takes_personal_folder(&long, home));
        let long = format!("/home/me/{}/*", "a*".repeat(200_000));
        assert!(takes_personal_folder(&long, home));
    }

    #[test]
    fn cmd_words_follow_cmd() {
        for (raw, words) in [
            (
                r"rmdir/s/q C:\Windows",
                &["rmdir", "/s", "/q", r"C:\Windows"][..],
            ),
            (r#"rd "C:\" /s /q"#, &["rd", r"C:\", "/s", "/q"]),
            (r"@rd /s C:\ >nul 2>&1", &["rd", "/s", r"C:\"]),
            (r#"rd "C:\Program Files""#, &["rd", r"C:\Program Files"]),
            ("r^d /s C:/Windows", &["rd", "/s", "C:/Windows"]),
        ] {
            assert_eq!(cmd_words(raw), words, "{raw}");
        }
    }
}
