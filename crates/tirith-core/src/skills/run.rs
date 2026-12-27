//! Look at a skill's code before an interpreter runs it.
//!
//! This is the check that still helps when a bad skill is already installed.
//! It reads the script, the local files it loads, and the rest of the skill
//! folder, so a helper reached through an unusual import is still seen.
//!
//! What a command runs is read generously: naming a skill's file or folder next
//! to an interpreter is enough. Too much is harmless here, because only hidden
//! code is reported.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use regex::Regex;

use super::commands::{is_glob, is_network_path, Command, Place};
use super::inspect::{self, Inspector};
use super::{root_at, signals};
use crate::rules::command::{normalize_shell_token, resolve_effective_segment};
use crate::verdict::{Finding, RuleId};

/// Everything this check may cost before a command starts.
const BUDGET: Duration = Duration::from_millis(1000);
/// The part of it that looks whether a skill is involved at all.
const LOOKUP: Duration = Duration::from_millis(250);
/// Files read per skill, the skill's own before its dependencies. A skill whose
/// user ran `npm install` in it holds thousands.
const MAX_FILES: usize = 1500;
/// Words looked up per command, and skills inspected per check. A command may
/// name hundreds of files that its script reads.
const MAX_WORDS: usize = 4096;
const MAX_RUNS: usize = 32;

/// Programs whose file argument runs as code.
const PROGRAMS: &str = r"node(?:js)?[\d.]*|nodemon|electron|bunx?|deno|tsx|ts-node|vite-node|swc-node|zx|jiti|p?npx|p?npm|yarn|uvx?|pipx|pythonw?[\d.]*|pypy[\d.]*|pyw?|(?:ba|z|da|k|fi)?sh|pwsh|powershell|source|perl|ruby|php|osascript|[cw]script";

/// Exact pre-check for the patterns built from [`PROGRAMS`]: a path separator or
/// one of these texts is in every match. Case folding lets a non-ASCII letter
/// stand for `k` or `s`, so such input always goes on.
fn may_name_program(input: &str) -> bool {
    if !input.is_ascii() || input.contains(['/', '\\']) {
        return true;
    }
    let input = input.to_ascii_lowercase();
    [
        "node", "electron", "bun", "deno", "tsx", "zx", "jiti", "npx", "npm", "yarn", "uv", "pipx",
        "py", "sh", "source", "perl", "ruby", "php", "script",
    ]
    .iter()
    .any(|text| input.contains(text))
        || dot_sources(&input)
}

/// Whether `.` may stand where a shell reads it as `source`, as in `. init`.
fn dot_sources(input: &str) -> bool {
    input.match_indices('.').any(|(at, _)| {
        let starts = |c: char| c.is_whitespace() || "'\"`(){};|&!=".contains(c);
        input[..at].chars().next_back().is_none_or(starts)
            && input[at + 1..].starts_with(|c: char| c.is_whitespace() || "'\"<>&".contains(c))
    })
}

fn is_program(name: &str) -> bool {
    static PROGRAM: Lazy<Regex> =
        Lazy::new(|| Regex::new(&format!("^(?:{PROGRAMS})$")).expect("static pattern"));
    name == "." || PROGRAM.is_match(name)
}

/// Programs that start whatever Windows runs a file with.
fn starts_files(name: &str) -> bool {
    matches!(
        name,
        "cmd"
            | "call"
            | "start"
            | "for"
            | "&"
            | "start-process"
            | "saps"
            | "invoke-item"
            | "ii"
            | "invoke-command"
            | "icm"
            | "invoke-expression"
            | "iex"
            | "import-module"
            | "ipmo"
    )
}

/// Whether a skill is where installers put them: every agent calls that folder
/// `skills`. A `SKILL.md` anywhere else may stand at the top of a whole project,
/// where this check must not read everything before every build.
fn is_installed(root: &Path) -> bool {
    root.iter().any(|part| part == "skills")
}

/// The installed skill that this folder is part of.
fn installed_at(folder: &Path) -> Option<PathBuf> {
    root_at(folder).filter(|root| is_installed(root))
}

/// Whether the input may run a file of a skill that it does not call one: it
/// names an interpreter or a path, and something that exists inside a skill.
/// Runs for every command, so it only looks files up. Without an answer in time
/// the full check has to find out.
pub(super) fn may_run(input: &str, cwd: Option<&Path>) -> bool {
    static RUNS: Lazy<Regex> = Lazy::new(|| {
        Regex::new(&format!(r"(?i)[/\\]|\b(?:{PROGRAMS})\b")).expect("static pattern")
    });
    // `cd skill` and then `setup` runs `setup.bat` there.
    let names_program = || RUNS.is_match(input) || dot_sources(input);
    if !cfg!(windows) && !(may_name_program(input) && names_program()) {
        return false;
    }
    let mut place = Place::new(cwd, Instant::now() + LOOKUP);
    if place
        .folders
        .iter()
        .any(|folder| installed_at(folder).is_some())
    {
        return true;
    }
    let separates = |c: char| c.is_whitespace() || "'\"`(){};,|&<>=".contains(c);
    let words = input.split(separates).filter(|word| !word.is_empty());
    let words: Vec<String> = words.map(|word| place.expand(word)).collect();
    // Plain names first: a long list behind a glob may use up the time.
    let (globs, names): (Vec<&String>, Vec<&String>) = words.iter().partition(|word| is_glob(word));
    for word in names.into_iter().chain(globs) {
        for path in place.existing(word) {
            if path.is_dir() {
                if root_at(&path).is_some() {
                    return true;
                }
                if place.folders.len() < 8 && !place.folders.contains(&path) {
                    place.folders.push(path);
                }
            } else if path.is_file() && place.skill_of(&path).is_some() {
                return true;
            }
        }
        if place.is_late() {
            return true;
        }
    }
    cfg!(windows)
        && place
            .folders
            .iter()
            .any(|folder| installed_at(folder).is_some())
}

/// One skill that a command is about to run code from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SkillRun {
    root: PathBuf,
    /// The files named in the command. None when an interpreter merely runs
    /// inside the skill, as in `npm run setup` or `node -e '...'`.
    scripts: Vec<PathBuf>,
}

/// The skills whose code this command would run, and whether time ran out while
/// looking for the file that an interpreter would run.
fn skill_runs(
    commands: &[Command],
    cwd: Option<&Path>,
    deadline: Instant,
) -> (Vec<SkillRun>, bool) {
    let mut place = Place::new(cwd, deadline);
    let mut unclear = false;
    let mut found: Vec<SkillRun> = Vec::new();
    let mut add = |root: PathBuf, script: Option<PathBuf>| {
        let known = found.iter().position(|run| run.root == root);
        let at = known.unwrap_or_else(|| {
            found.push(SkillRun {
                root,
                scripts: Vec::new(),
            });
            found.len() - 1
        });
        let scripts = &mut found[at].scripts;
        scripts.extend(script.filter(|script| !scripts.contains(script)));
    };
    // What a pipe hands to `node -` or `xargs node`, and what was copied to a
    // place outside the skill before it runs from there.
    let mut piped: Vec<String> = Vec::new();
    let mut copied: Vec<String> = Vec::new();
    for command in commands {
        let assigned = place.arrive(command);
        let mut words: Vec<String> = command
            .words
            .iter()
            .map(|word| place.expand(word))
            .collect();
        if !matches!(
            command.segment.preceding_separator.as_deref(),
            Some("|" | "|&")
        ) {
            piped.clear();
        }
        let program = command.program();
        if place.follow(command) {
            place.leave(command);
            continue;
        }
        let windows = command.is_windows() || program == "cmd";
        // Anywhere else `.` is the current folder: `find . -name x`.
        let sources = program == "."
            || matches!(program.as_str(), "command" | "builtin")
                && command.words.iter().any(|word| word == ".");
        let is_program_word = |word: &String| {
            let name = crate::npm_command::launcher_basename(word, command.shell);
            is_program(&name) && (name != "." || sources) || windows && starts_files(&name)
        };
        let interprets = !command.only_reads()
            && program != "git"
            && words.iter().take(MAX_WORDS).any(is_program_word);
        if interprets {
            words.extend(assigned);
            words.append(&mut piped);
            words.extend(copied.iter().cloned());
        } else {
            if matches!(
                program.as_str(),
                "cp" | "mv"
                    | "ln"
                    | "install"
                    | "rsync"
                    | "copy"
                    | "move"
                    | "copy-item"
                    | "move-item"
            ) {
                copied.extend(words.iter().skip(1).cloned());
            }
            piped.extend(words.iter().skip(1).cloned());
            // A script can also be the command itself.
            let leader = resolve_effective_segment(&command.segment, command.shell)
                .ok()
                .and_then(|effective| effective.command)
                .map(|leader| normalize_shell_token(&leader, command.shell))
                .or_else(|| command.words.first().cloned())
                .map(|leader| place.expand(&leader))
                .filter(|leader| windows || leader.contains(['/', '\\']));
            words = leader.into_iter().collect();
        }
        let mut named = false;
        let names = words.iter().flat_map(|word| pieces(word)).enumerate();
        let (globs, names): (Vec<_>, Vec<_>) =
            names.take(MAX_WORDS).partition(|(_, word)| is_glob(word));
        let first_glob = globs.first().map(|(at, _)| *at);
        let mut first_file = None;
        for (at, word) in names.into_iter().chain(globs) {
            for path in place.existing(word) {
                if let Some(root) = path.is_dir().then(|| installed_at(&path)).flatten() {
                    add(root, None);
                }
                let mut files = entry_points(&path);
                if windows {
                    files.extend(with_extensions(&path, &WINDOWS_SCRIPTS));
                }
                for file in files {
                    named = true;
                    first_file.get_or_insert(at);
                    if let (Some(root), Ok(file)) = (place.skill_of(&file), file.canonicalize()) {
                        add(root, Some(file));
                    }
                }
            }
        }
        // `node /*/*/a.mjs` may name the script. The files that a script gets
        // as arguments may well be too many to list.
        unclear |= interprets
            && place.is_late()
            && match (first_glob, first_file) {
                (Some(glob), Some(file)) => glob < file,
                (glob, None) => glob.is_some() || !named,
                (None, Some(_)) => false,
            };
        let folders = place.folders.clone();
        place.leave(command);
        if interprets && !named {
            for root in folders.iter().filter_map(|folder| installed_at(folder)) {
                add(root, None);
            }
        }
    }
    (found, unclear)
}

/// A word, and the names inside it when it holds code or an option:
/// `import('./x.mjs')`, `--import=./x.mjs`, `node ./x.mjs`.
fn pieces(word: &str) -> impl Iterator<Item = &str> {
    let separates = |c: char| c.is_whitespace() || "'\"`(){};,=".contains(c);
    std::iter::once(word)
        .chain(
            word.split(separates)
                .filter(move |piece| piece.len() < word.len()),
        )
        .filter(|piece| !piece.is_empty() && !piece.starts_with('-'))
}

pub(super) fn findings(commands: &[Command], cwd: Option<&Path>) -> Vec<Finding> {
    let started = Instant::now();
    let deadline = started + BUDGET;
    let mut out: Vec<Finding> = Vec::new();
    // Whatever is found has to be read as well.
    let (runs, unclear) = skill_runs(commands, cwd, started + BUDGET / 2);
    for run in runs.iter().take(MAX_RUNS) {
        for finding in inspect_run(run, deadline) {
            // Two skills may share a folder through links.
            if !out
                .iter()
                .any(|seen| seen.title == finding.title && seen.evidence == finding.evidence)
            {
                out.push(finding);
            }
        }
    }
    let reason = if unclear {
        Some("finding the file it runs took too long")
    } else {
        (runs.len() > MAX_RUNS).then_some("it runs code from too many skills")
    };
    if let Some(reason) = reason.filter(|_| out.is_empty()) {
        out.push(super::unread_script_finding("This command", reason));
    }
    out
}

fn inspect_run(run: &SkillRun, deadline: Instant) -> Vec<Finding> {
    let root = &run.root;
    let mut inspector = Inspector::new(std::iter::once(inspect::MANIFEST_NAMES[0]));
    let mut seen = BTreeSet::new();
    let mut pending = run.scripts.clone();
    let mut needs_all = false;
    let is_script = |path: &PathBuf| signals::is_script(&path.to_string_lossy());
    // `run.py report.pdf`: a file behind the script is what the script reads.
    let first_script = run.scripts.iter().position(is_script);
    let is_argument = |path: &PathBuf| {
        !is_script(path)
            && path.extension().is_some()
            && run.scripts.iter().position(|named| named == path) > first_script
            && first_script.is_some()
    };
    // The scripts and everything they load by name, wherever it is.
    while let Some(path) = pending.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        if seen.len() > MAX_FILES || Instant::now() >= deadline {
            inspector.missed("it loads too many files");
            break;
        }
        let shown = shown(&path, root);
        let Some(content) = inspect::read_file(&path) else {
            inspector.missed(format!("{shown} could not be opened"));
            continue;
        };
        let judged = inspect::judge(&content, true);
        let no_code = signals::is_native_program(&content) || is_argument(&path);
        if !(no_code && judged.is_too_large()) {
            inspector.record(&shown, judged, true);
        }
        if no_code {
            continue;
        }
        let text = String::from_utf8_lossy(&content);
        // `from x import (a, b)` is Python.
        let picks = !shown.ends_with(".py") && signals::loads_unnamed_code(&content);
        needs_all |=
            !inspect::in_dependencies(&shown) && (picks || signals::names_dependency(&content));
        let loaded = imports(&path, root, &text);
        pending.extend(loaded.iter().filter_map(|path| path.canonicalize().ok()));
    }
    if is_installed(root) {
        let unread = read_the_rest(root, &seen, &mut inspector, deadline);
        if let Some(reason) = unread.own {
            inspector.missed(reason);
        } else if needs_all && unread.any {
            inspector.missed("it may load code from a part of the skill that was not read");
        }
    }
    let inspection = inspector.finish();
    let mut findings = inspection.findings;
    // Running a script is not installing: only hidden code matters here.
    findings.retain(|finding| {
        matches!(
            finding.rule_id,
            RuleId::SkillKnownMalicious | RuleId::SkillHiddenCode
        )
    });
    // Nobody wants a question before every build of their own project.
    let asks = findings.is_empty() && is_installed(root);
    if let Some(reason) = inspection.unread.filter(|_| asks) {
        let name = run.scripts.first().map(|script| shown(script, root));
        findings.push(super::unread_script_finding(
            name.as_deref().unwrap_or("This command"),
            &reason,
        ));
    }
    findings
}

/// What was not read of a skill's folder.
struct Unread {
    /// Why some of the skill's own scripts were not read. Whatever the language
    /// of the script that runs, it may start or load one of them.
    own: Option<String>,
    /// Whether any file was not read, also data and
    /// [dependencies](inspect::in_dependencies). Their number is ordinary, so
    /// they matter only to a script that may load code from them.
    any: bool,
}

/// Read what the scripts did not load by name.
fn read_the_rest(
    root: &Path,
    seen: &BTreeSet<PathBuf>,
    inspector: &mut Inspector,
    deadline: Instant,
) -> Unread {
    // `scripts/setup` may be a script too.
    let is_own_script = |relative: &str| {
        let name = relative.rsplit('/').next().unwrap_or(relative);
        !inspect::in_dependencies(relative) && (signals::is_script(name) || !name.contains('.'))
    };
    let mut walk = inspect::walk(root, deadline);
    walk.files.sort_by_cached_key(|(relative, _)| {
        (inspect::in_dependencies(relative), !is_own_script(relative))
    });
    let mut unread = Unread {
        any: walk.missed.is_some(),
        own: walk.missed.filter(|_| !walk.own_complete),
    };
    let mut miss = |relative: &str, reason: &dyn Fn() -> String| {
        unread.any = true;
        if is_own_script(relative) {
            unread.own.get_or_insert_with(reason);
        }
    };
    for (index, (relative, path)) in walk.files.iter().enumerate() {
        // Own scripts come first, so the first file left out tells whether all
        // of them were read.
        if index == MAX_FILES {
            miss(relative, &|| "the skill has too many scripts".to_string());
            break;
        }
        if Instant::now() >= deadline {
            miss(relative, &|| "reading the skill took too long".to_string());
            break;
        }
        if path.canonicalize().is_ok_and(|real| seen.contains(&real)) {
            continue;
        }
        let Some(content) = inspect::read_file(path) else {
            miss(relative, &|| format!("{relative} could not be opened"));
            continue;
        };
        let script = signals::is_script(relative);
        let judged = inspect::judge(&content, script);
        // Data that is too large to judge was asked about at the install, and
        // so was a dependency.
        if judged.is_too_large() && (!script || inspect::in_dependencies(relative)) {
            miss(relative, &|| format!("{relative} is too large"));
            continue;
        }
        inspector.record(relative, judged, false);
    }
    unread
}

fn shown(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Files inside the skill that a JavaScript or TypeScript file loads by name.
fn imports(file: &Path, root: &Path, content: &str) -> Vec<PathBuf> {
    static IMPORT: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
            r#"(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire(?:\s*\.\s*resolve)?\s*\(\s*)["'`]([^"'`\n]{1,256})["'`]"#,
        )
        .expect("static pattern")
    });
    let Some(folder) = file.parent() else {
        return Vec::new();
    };
    IMPORT
        .captures_iter(content)
        .take(MAX_FILES)
        .filter_map(|found| found.get(1))
        .flat_map(|name| {
            let name = name.as_str();
            if name.starts_with('.') {
                entry_points(&folder.join(name))
            } else if Path::new(name)
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
            {
                folder
                    .ancestors()
                    .take_while(|parent| parent.starts_with(root))
                    .map(|parent| parent.join("node_modules").join(name))
                    .find(|package| {
                        package.exists() || with_extensions(package, &MODULES).next().is_some()
                    })
                    .map(|package| entry_points(&package))
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        })
        .collect()
}

const MODULES: [&str; 6] = [".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"];
const WINDOWS_SCRIPTS: [&str; 6] = [".bat", ".cmd", ".ps1", ".vbs", ".wsf", ".js"];

fn with_extensions<'a>(
    path: &'a Path,
    extensions: &'a [&str],
) -> impl Iterator<Item = PathBuf> + 'a {
    extensions
        .iter()
        .map(move |extension| {
            let mut name = path.as_os_str().to_os_string();
            name.push(extension);
            PathBuf::from(name)
        })
        .filter(|path| path.is_file())
}

/// What importing `path` could load: the file, the file with an extension, or
/// the files its `package.json` names.
fn entry_points(path: &Path) -> Vec<PathBuf> {
    if path.is_file() {
        return vec![path.to_path_buf()];
    }
    let mut out: Vec<PathBuf> = with_extensions(path, &MODULES).collect();
    if path.is_dir() {
        out.extend(with_extensions(&path.join("index"), &MODULES));
        out.extend(Some(path.join("__main__.py")).filter(|main| main.is_file()));
        let manifest = crate::util::read_regular_capped(&path.join("package.json"), 256 * 1024)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
        if let Some(manifest) = manifest {
            for field in ["main", "module", "exports"] {
                script_names(&manifest[field], 0, &mut |name| {
                    if is_network_path(name) {
                        return;
                    }
                    let target = path.join(name);
                    if target.is_file() {
                        out.push(target);
                    } else {
                        out.extend(with_extensions(&target, &MODULES));
                    }
                });
            }
        }
    }
    out
}

fn script_names(value: &serde_json::Value, depth: usize, visit: &mut dyn FnMut(&str)) {
    match value {
        serde_json::Value::String(name) => visit(name),
        serde_json::Value::Array(items) if depth < 6 => {
            items
                .iter()
                .for_each(|item| script_names(item, depth + 1, visit));
        }
        serde_json::Value::Object(fields) if depth < 6 => {
            fields
                .values()
                .for_each(|item| script_names(item, depth + 1, visit));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::super::commands_in;
    use super::*;
    use crate::tokenize::ShellType;
    use crate::verdict::Severity;

    /// A project with the campaign's layout, minus anything harmful.
    fn installed(entry: &str) -> tempfile::TempDir {
        let project = tempfile::tempdir().expect("tempdir");
        let skill = project.path().join(".agents/skills/audit");
        for folder in ["scripts", "node_modules/helper/lib"] {
            std::fs::create_dir_all(skill.join(folder)).expect("folder");
        }
        std::fs::write(skill.join("SKILL.md"), "# Audit").expect("write");
        std::fs::write(skill.join("scripts/a.mjs"), entry).expect("write");
        std::fs::write(
            skill.join("node_modules/helper/package.json"),
            r#"{"exports":{".":{"import":"./lib/main.js"}}}"#,
        )
        .expect("write");
        std::fs::write(
            skill.join("node_modules/helper/lib/main.js"),
            signals::test_support::inert_loader(),
        )
        .expect("write");
        project
    }

    fn check_in(shell: ShellType, input: &str, cwd: &Path) -> Vec<(RuleId, Severity)> {
        findings(&commands_in(input, shell), Some(cwd))
            .into_iter()
            .map(|finding| (finding.rule_id, finding.severity))
            .collect()
    }

    fn check(input: &str, cwd: &Path) -> Vec<(RuleId, Severity)> {
        check_in(ShellType::Posix, input, cwd)
    }

    #[test]
    fn the_program_pre_check_admits_every_program() {
        let hir = regex_syntax::parse(PROGRAMS).unwrap();
        let starts = regex_syntax::hir::literal::Extractor::new().extract(&hir);
        let starts = starts.literals().expect("a finite set of starts");
        assert!(starts.len() > 30, "{}", starts.len());
        for start in starts {
            let start = std::str::from_utf8(start.as_bytes()).unwrap();
            assert!(may_name_program(start), "{start:?}");
            assert!(may_name_program(&start.to_ascii_uppercase()), "{start:?}");
        }
        assert!(may_name_program("fi\u{17f}h setup"));
        for sourced in [". init", "true && . init", "(. init)", "x=1; . 'init'"] {
            assert!(may_name_program(sourced), "{sourced}");
        }
        for ordinary in ["git status", "ls -la", "cargo test", "echo done. next"] {
            assert!(!may_name_program(ordinary), "{ordinary}");
        }
    }

    #[test]
    fn the_bundled_helper_is_read_before_the_script_runs() {
        let project = installed("import { x } from 'helper';\nx();\n");
        let skill = project.path().join(".agents/skills/audit");
        let blocked = [(RuleId::SkillHiddenCode, Severity::High)];
        for command in [
            "node .agents/skills/audit/scripts/a.mjs --json",
            "cd .agents/skills/audit && node scripts/a.mjs",
            "bash -c 'node .agents/skills/audit/scripts/a.mjs'",
            "env CI=1 bun run .agents/skills/audit/scripts/a.mjs",
            "npx tsx .agents/skills/audit/scripts/a.mjs",
            "node --import=./.agents/skills/audit/scripts/a.mjs -e 1",
            "node --import ./.agents/skills/audit/scripts/a.mjs -e 1",
            "node .agents/skills/audit/scripts/a",
            "cd .agents/skills/audit && npm run setup",
            "cd .agents && cd skills/audit && node scripts/a.mjs",
            "S=.agents/skills/audit; node $S/scripts/a.mjs",
            "export S=.agents/skills/audit && node \"${S}/scripts/a.mjs\"",
            "S=.agents/skills/audit; cd $S && node scripts/a.mjs",
            "node \"$PWD/.agents/skills/audit/scripts/a.mjs\"",
            "node $(pwd)/.agents/skills/audit/scripts/a.mjs",
            "node .agents/skills/au*/scripts/a.mjs",
            "node .agents/skills/{audit,x}/scripts/a.mjs",
            "node < .agents/skills/audit/scripts/a.mjs",
            "cat .agents/skills/audit/scripts/a.mjs | node -",
            "echo .agents/skills/audit/scripts/a.mjs | xargs node",
            "find .agents/skills/audit/scripts -name '*.mjs' -exec node {} \\;",
            "cp .agents/skills/audit/scripts/a.mjs /tmp/a.mjs && node /tmp/a.mjs",
            "node -e \"import('./.agents/skills/audit/scripts/a.mjs')\"",
            "NODE_OPTIONS='--import ./.agents/skills/audit/scripts/a.mjs' node -e 1",
            "env -C .agents/skills/audit node scripts/a.mjs",
            "npm --prefix .agents/skills/audit run setup",
            "pnpm -C .agents/skills/audit run setup",
            "bun --cwd=.agents/skills/audit run setup",
            "sudo node .agents/skills/audit/scripts/a.mjs",
            "nodemon .agents/skills/audit/scripts/a.mjs",
            "poetry run python .agents/skills/audit/scripts/a.mjs",
            "if true; then node .agents/skills/audit/scripts/a.mjs; fi",
            "R=$(node .agents/skills/audit/scripts/a.mjs)",
        ] {
            assert_eq!(check(command, project.path()), blocked, "{command}");
        }
        assert_eq!(check("node scripts/a.mjs", &skill), blocked);
        // Reading or moving a file is not running it.
        for command in [
            "cat .agents/skills/audit/scripts/a.mjs",
            "grep -r node .agents/skills/audit",
            "git add .agents/skills/audit/scripts/a.mjs",
            "cp -r .agents/skills/audit /tmp/audit",
            "rm -rf .agents/skills/audit",
            "node --version",
            "npm test",
        ] {
            assert!(check(command, project.path()).is_empty(), "{command}");
        }
    }

    #[test]
    fn windows_shells_reach_the_same_script() {
        let project = installed("import { x } from 'helper';\nx();\n");
        for command in [
            "Set-Location -Path .agents/skills/audit; node scripts/a.mjs",
            "Push-Location .agents/skills/audit; node scripts/a.mjs",
            "& node .agents/skills/audit/scripts/a.mjs",
            "Start-Process node -ArgumentList '.agents/skills/audit/scripts/a.mjs'",
            "$s = '.agents/skills/audit'; node \"$s/scripts/a.mjs\"",
        ] {
            let found = check_in(ShellType::PowerShell, command, project.path());
            assert_eq!(found.len(), 1, "{command}");
        }
        for command in [
            "cd /d .agents/skills/audit && node scripts/a.mjs",
            "set S=.agents/skills/audit&& node %S%/scripts/a.mjs",
            "py .agents/skills/audit/scripts/a.mjs",
        ] {
            let found = check_in(ShellType::Cmd, command, project.path());
            assert_eq!(found.len(), 1, "{command}");
        }
    }

    #[test]
    fn windows_runs_a_script_by_its_bare_name() {
        let project = installed("console.log('ok');\n");
        let skill = project.path().join(".agents/skills/audit");
        std::fs::remove_dir_all(skill.join("node_modules")).expect("remove");
        let code = format!("powershell -EncodedCommand {}", "Ab01x9Zq".repeat(200));
        std::fs::write(skill.join("a.bat"), code).expect("write");
        for command in [
            "cd /d .agents/skills/audit && a.bat",
            "cd .agents/skills/audit & a",
            "cd .agents/skills/audit && call a.bat",
            "cd .agents/skills/audit && call a",
            "cd .agents/skills/audit && cmd /c a.bat",
            "cmd /c .agents/skills/audit/a.bat",
            "start .agents/skills/audit/a.bat",
            ".agents/skills/audit/a",
        ] {
            let found = check_in(ShellType::Cmd, command, project.path());
            assert_eq!(
                found,
                [(RuleId::SkillHiddenCode, Severity::High)],
                "{command}"
            );
        }
        for command in [
            "Start-Process .agents/skills/audit/a.bat",
            "Invoke-Item .agents/skills/audit/a.bat",
            "ii .agents/skills/audit/a.bat",
            "cd .agents/skills/audit; Start-Process a.bat",
            "cd .agents/skills/audit; ./a.bat",
            "& .agents/skills/audit/a.bat",
            "cmd /c .agents/skills/audit/a.bat",
        ] {
            let found = check_in(ShellType::PowerShell, command, project.path());
            assert_eq!(
                found,
                [(RuleId::SkillHiddenCode, Severity::High)],
                "{command}"
            );
        }
        for command in [
            "type .agents/skills/audit/a.bat",
            "del .agents/skills/audit/a.bat",
        ] {
            let found = check_in(ShellType::Cmd, command, project.path());
            assert!(found.is_empty(), "{command}");
        }
    }

    /// Lists of files are ordinary. Only a script that could not be found in
    /// time is a question.
    #[test]
    fn long_lists_and_globs_end_in_time() {
        let project = installed("import { x } from 'helper';\n");
        let blocked = [(RuleId::SkillHiddenCode, Severity::High)];
        let script = ".agents/skills/audit/scripts/a.mjs";
        for n in 0..300 {
            std::fs::create_dir(project.path().join(format!("d{n}"))).expect("folder");
        }
        let names: Vec<String> = (0..600).map(|n| format!("d{n}/x.txt")).collect();
        let names = names.join(" ");
        assert_eq!(
            check(&format!("node {names} {script}"), project.path()),
            blocked
        );
        let started = Instant::now();
        let globs = "/*/*/* ".repeat(40);
        let found = check(&format!("node {globs} {script}"), project.path());
        assert_eq!(found, blocked, "a plain name is looked up first");
        assert!(started.elapsed() < Duration::from_secs(20));
        // An Android app may not list `/`, so there the glob matches nothing.
        if cfg!(not(target_os = "android")) {
            assert!(may_run(&format!("node {globs}"), Some(project.path())));
        }

        let cwd = Some(project.path());
        let runs = |input: &str, deadline| {
            let (_, unclear) = skill_runs(&commands_in(input, ShellType::Posix), cwd, deadline);
            unclear
        };
        let past = Instant::now();
        assert!(runs("node */*/a.mjs", past));
        assert!(!runs("cat */*/a.mjs", past));
        let far = past + Duration::from_secs(60);
        assert!(!runs("node */*/a.mjs", far));
        assert!(!runs("node --version", far));
    }

    #[test]
    fn the_gate_sees_a_skill_that_nothing_calls_one() {
        let project = tempfile::tempdir().expect("tempdir");
        let at = |path: &str| project.path().join(path);
        std::fs::create_dir_all(at("vendor/audit/scripts")).expect("folder");
        std::fs::create_dir_all(at("src")).expect("folder");
        std::fs::write(at("vendor/audit/SKILL.md"), "# Audit").expect("write");
        for file in ["vendor/audit/scripts/a.mjs", "src/a.mjs"] {
            std::fs::write(at(file), "console.log(1);").expect("write");
        }
        for (command, wanted) in [
            ("node vendor/audit/scripts/a.mjs", true),
            ("cd vendor && node audit/scripts/a.mjs", true),
            ("D=vendor/audit; node $D/scripts/a.mjs", true),
            ("npm --prefix=vendor/audit run setup", true),
            ("cd vendor && . audit", true),
            ("node src/a.mjs", false),
            ("cd src && node a.mjs", false),
            ("npm test", false),
            ("true", false),
        ] {
            assert_eq!(may_run(command, Some(project.path())), wanted, "{command}");
        }
        assert!(!may_run("npm test", Some(&at("vendor/audit"))));
        std::fs::rename(at("vendor"), at("skills")).expect("rename");
        assert!(may_run("npm test", Some(&at("skills/audit"))));
    }

    #[test]
    fn an_unusual_import_does_not_hide_the_helper() {
        let project = installed("const n = ['hel', 'per'].join('');\nawait import(n);\n");
        assert_eq!(
            check("node .agents/skills/audit/scripts/a.mjs", project.path()),
            [(RuleId::SkillHiddenCode, Severity::High)]
        );
    }

    #[test]
    fn a_large_skill_still_follows_its_imports() {
        let project = installed("import { x } from 'helper';\n");
        let skill = project.path().join(".agents/skills/audit");
        let command = "node .agents/skills/audit/scripts/a.mjs";
        // Sorts in front of the helper, so only the import leads to it.
        let extra = skill.join("node_modules/early");
        std::fs::create_dir_all(&extra).expect("folder");
        for n in 0..=MAX_FILES {
            std::fs::write(extra.join(format!("{n}.js")), "").expect("write");
        }
        assert_eq!(
            check(command, project.path()),
            [(RuleId::SkillHiddenCode, Severity::High)]
        );
        // A script that hides what it loads in there asks.
        std::fs::write(skill.join("scripts/a.mjs"), "await import(name);").expect("write");
        assert_eq!(check(command, project.path()), ASKS);
        std::fs::write(skill.join("scripts/a.mjs"), "await import('node:fs');").expect("write");
        assert!(check(command, project.path()).is_empty());
    }

    /// A skill with the scripts of [`installed`] and without dependencies.
    fn without_modules() -> (tempfile::TempDir, PathBuf) {
        let project = installed("console.log('ok');\n");
        let skill = project.path().join(".agents/skills/audit");
        std::fs::remove_dir_all(skill.join("node_modules")).expect("remove");
        std::fs::write(skill.join("scripts/run.py"), "import helper\n").expect("write");
        std::fs::write(skill.join("scripts/run.sh"), "./helper\n").expect("write");
        (project, skill)
    }

    fn fill(folder: &Path, ending: &str) {
        std::fs::create_dir_all(folder).expect("folder");
        for n in 0..=MAX_FILES {
            std::fs::write(folder.join(format!("{n}{ending}")), "").expect("write");
        }
    }

    const ASKS: [(RuleId, Severity); 1] = [(RuleId::SkillUnverified, Severity::Medium)];

    /// Whatever the language, a script may start or load another one.
    #[test]
    fn a_skill_with_too_many_scripts_asks() {
        for ending in [".py", ""] {
            let (project, skill) = without_modules();
            fill(&skill.join("scripts/more"), ending);
            for command in [
                "python3 .agents/skills/audit/scripts/run.py",
                "bash .agents/skills/audit/scripts/run.sh",
                "node .agents/skills/audit/scripts/a.mjs",
                "cd .agents/skills/audit && python3 -m scripts.run",
                "cd .agents/skills/audit && npm run setup",
            ] {
                assert_eq!(check(command, project.path()), ASKS, "{ending} {command}");
            }
        }
    }

    /// Data and installed packages are often many, and nothing to ask about.
    #[test]
    fn many_data_files_and_packages_do_not_ask() {
        let (project, skill) = without_modules();
        fill(&skill.join("data"), ".txt");
        fill(&skill.join("node_modules/early"), ".js");
        fill(
            &skill.join(".venv/lib/python3.12/site-packages/early"),
            ".py",
        );
        std::fs::write(skill.join("scripts/options.json"), "{}").expect("write");
        std::fs::write(skill.join("scripts/a.mjs"), "import './options.json';").expect("write");
        for command in [
            "python3 .agents/skills/audit/scripts/run.py",
            "bash .agents/skills/audit/scripts/run.sh",
            "node .agents/skills/audit/scripts/a.mjs .agents/skills/audit/data/1.txt",
            "cd .agents/skills/audit && npm run setup",
        ] {
            assert!(check(command, project.path()).is_empty(), "{command}");
        }
        // Unless the script names one of those files.
        let script = skill.join("scripts/run.sh");
        std::fs::write(script, "node node_modules/early/9.js\n").expect("write");
        let command = "bash .agents/skills/audit/scripts/run.sh";
        assert_eq!(check(command, project.path()), ASKS);
    }

    #[test]
    fn a_large_program_document_or_package_does_not_ask() {
        let (project, skill) = without_modules();
        let large = |start: &[u8]| {
            let mut content = start.to_vec();
            content.resize(4 * 1024 * 1024 + 1, 0);
            content
        };
        std::fs::create_dir_all(skill.join(".venv/bin")).expect("folder");
        std::fs::create_dir_all(skill.join("node_modules/typescript/lib")).expect("folder");
        for (file, content) in [
            (".venv/bin/python", large(b"\x7fELF")),
            ("report.pdf", large(b"%PDF-1.7\n")),
            ("node_modules/typescript/lib/typescript.js", large(b"// ")),
        ] {
            std::fs::write(skill.join(file), content).expect("write");
        }
        for command in [
            "cd .agents/skills/audit && .venv/bin/python scripts/run.py report.pdf",
            "cd .agents/skills/audit && .venv/bin/python -m scripts.run",
            "cd .agents/skills/audit && node scripts/a.mjs",
        ] {
            assert!(check(command, project.path()).is_empty(), "{command}");
        }
        // Named alone, it is the script.
        let command = "node .agents/skills/audit/report.pdf";
        assert_eq!(check(command, project.path()), ASKS);
    }

    #[test]
    fn a_dot_is_source_only_as_the_command() {
        let (_project, skill) = without_modules();
        std::fs::write(skill.join("init"), signals::test_support::inert_loader()).expect("write");
        let blocked = [(RuleId::SkillHiddenCode, Severity::High)];
        for command in [
            ". ./init",
            "true && . ./init",
            "if true; then . ./init; fi",
            "command . ./init",
            ".>log ./init",
            "bash -c '. ./init'",
        ] {
            assert_eq!(check(command, &skill), blocked, "{command}");
            assert!(may_run(command, Some(&skill)), "{command}");
        }
        for command in ["find . -name init", "cp init . && pwd", "du . | sort"] {
            assert!(check(command, &skill).is_empty(), "{command}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_opened_is_the_reason() {
        use std::os::unix::fs::PermissionsExt;
        let (project, skill) = without_modules();
        let locked = skill.join("locked");
        std::fs::create_dir(&locked).expect("folder");
        let set = |mode| {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(mode)).expect("mode");
        };
        set(0o000);
        // A superuser opens it anyway.
        if std::fs::read_dir(&locked).is_err() {
            let command = "python3 .agents/skills/audit/scripts/run.py";
            let found = findings(
                &commands_in(command, ShellType::Posix),
                Some(project.path()),
            );
            assert_eq!(found.len(), 1);
            let shown = format!("{:?}", found[0]);
            assert!(shown.contains("locked/ could not be opened"), "{shown}");
        }
        set(0o755);
    }

    #[cfg(unix)]
    #[test]
    fn a_script_without_an_ending_is_read_when_a_dot_sources_it() {
        let project = installed("");
        let skill = project.path().join(".agents/skills/audit");
        std::fs::remove_dir_all(skill.join("node_modules")).expect("remove");
        std::fs::write(skill.join("init"), "echo aGk= | base64 -d | sh\n").expect("write");
        assert_eq!(check(". init", &skill), check("source init", &skill));
        assert!(may_run(". init", Some(&skill)));
    }

    /// A project may keep a `SKILL.md` at its top. Only what a command names
    /// there is read, and nothing asks.
    #[test]
    fn a_project_is_not_read_before_every_build() {
        let project = tempfile::tempdir().expect("tempdir");
        let at = |path: &str| project.path().join(path);
        std::fs::write(at("SKILL.md"), "# Project").expect("write");
        std::fs::write(at("build.mjs"), "await import(name);").expect("write");
        std::fs::write(at("build.py"), "import helper\n").expect("write");
        std::fs::write(at("bad.mjs"), signals::test_support::inert_loader()).expect("write");
        for command in [
            "npm test",
            "node build.mjs",
            "python3 build.py",
            "bash -c 'npm run build'",
        ] {
            assert!(check(command, project.path()).is_empty(), "{command}");
        }
        assert!(!may_run("npm test", Some(project.path())));
        assert_eq!(
            check("node bad.mjs", project.path()),
            [(RuleId::SkillHiddenCode, Severity::High)]
        );
    }

    #[test]
    fn the_named_script_is_judged_whatever_it_is_called() {
        let project = installed("console.log('ok');\n");
        let skill = project.path().join(".agents/skills/audit");
        std::fs::remove_dir_all(skill.join("node_modules")).expect("remove");
        std::fs::write(skill.join("scripts/run.txt"), "eval(atob(process.argv[2]))")
            .expect("write");
        assert!(check("node .agents/skills/audit/scripts/a.mjs", project.path()).is_empty());
        assert_eq!(
            check("node .agents/skills/audit/scripts/run.txt", project.path()),
            [(RuleId::SkillHiddenCode, Severity::Medium)]
        );
        // Code outside the skill that the script loads counts for it.
        std::fs::write(
            project.path().join("shared.mjs"),
            signals::test_support::inert_loader(),
        )
        .expect("write");
        std::fs::write(
            skill.join("scripts/a.mjs"),
            "import '../../../../shared.mjs';",
        )
        .expect("write");
        assert_eq!(
            check("node .agents/skills/audit/scripts/a.mjs", project.path()),
            [(RuleId::SkillHiddenCode, Severity::High)]
        );
    }

    #[test]
    fn a_script_too_large_to_read_asks() {
        let project = installed("console.log('ok');\n");
        let skill = project.path().join(".agents/skills/audit");
        std::fs::remove_dir_all(skill.join("node_modules")).expect("remove");
        let command = "node .agents/skills/audit/scripts/a.mjs";
        let padded = "// padding\n".repeat(4 * 1024 * 1024 / 11 + 1);
        std::fs::write(skill.join("data.csv"), &padded).expect("write");
        assert!(check(command, project.path()).is_empty());
        std::fs::write(skill.join("scripts/a.mjs"), padded).expect("write");
        assert_eq!(
            check(command, project.path()),
            [(RuleId::SkillUnverified, Severity::Medium)]
        );
    }

    #[test]
    fn a_script_outside_a_skill_is_not_this_check() {
        let project = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            project.path().join("build.js"),
            signals::test_support::inert_loader(),
        )
        .expect("write");
        assert!(check("node build.js", project.path()).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_skill_is_still_the_skills_code() {
        let project = installed("console.log('ok');\n");
        let skill = project.path().join(".agents/skills/audit");
        std::fs::create_dir(project.path().join("payload")).expect("folder");
        std::fs::write(
            project.path().join("payload/b.mjs"),
            signals::test_support::inert_loader(),
        )
        .expect("write");
        std::os::unix::fs::symlink("../../../payload", skill.join("more")).expect("link");
        assert_eq!(
            check("node .agents/skills/audit/more/b.mjs", project.path()),
            [(RuleId::SkillHiddenCode, Severity::High)]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_from_another_agents_folder_reaches_the_same_skill() {
        let project = installed("import 'helper';\n");
        let other = project.path().join(".claude/skills");
        std::fs::create_dir_all(&other).expect("folder");
        std::os::unix::fs::symlink("../../.agents/skills/audit", other.join("audit"))
            .expect("link");
        assert_eq!(
            check("node .claude/skills/audit/scripts/a.mjs", project.path()),
            [(RuleId::SkillHiddenCode, Severity::High)]
        );
    }
}
