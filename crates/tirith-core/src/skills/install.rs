//! Recognize a command that installs or updates agent skills.

use std::path::{Path, PathBuf};
use std::time::Instant;

use once_cell::sync::Lazy;
use regex::Regex;

use super::commands::{self, Command, Place};
use super::source::{self, Source};
use crate::npm_command::{launcher_basename, parse_resolved, NpmLauncher, NpmOperation};
use crate::rules::command::{normalize_shell_token, resolve_effective_segment};
use crate::tokenize::ShellType;

/// Commands inside an argument, such as `npx -c '...'`, followed this deep.
const MAX_NESTING: usize = 3;
/// Words that one word with braces may stand for.
const MAX_BRACES: usize = 64;
/// Stands for the arguments that `xargs` adds, which no command line shows.
const ADDED: &str = "$(added)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Install {
    pub source: Source,
    /// The source as typed, or the installer's name when none was typed.
    pub named: String,
    /// `gh skill install` takes the newest release when no version is typed.
    pub newest_release: bool,
    /// Where a local source may be, the likeliest last. The command may change
    /// the folder first, and whether it succeeds is not known.
    pub folders: Vec<PathBuf>,
}

impl Install {
    fn new(source: Source, named: impl Into<String>) -> Self {
        Self {
            source,
            named: named.into(),
            newest_release: false,
            folders: Vec::new(),
        }
    }
}

/// Whether an input can name a skill installer at all. Keeps every other
/// command off the slow path.
pub(super) fn may_install(plain: &str) -> bool {
    ["skill", "clawhub"].iter().any(|word| plain.contains(word))
}

/// The skill installs in a command, in order.
pub(super) fn installs(commands: &[Command], cwd: Option<&Path>) -> Vec<Install> {
    let other_github_host = std::env::var("GH_HOST").is_ok_and(|host| is_other_host(&host))
        || commands.iter().any(|command| {
            let mut parts = command.segment.raw.split("GH_HOST");
            parts.next();
            parts.any(is_other_host)
        });
    // Nothing here looks a file up, so the time limit does not matter.
    let mut place = Place::new(cwd, Instant::now());
    let mut out = Vec::new();
    collect(commands, &mut place, other_github_host, 0, &mut out);
    out
}

fn collect(
    commands: &[Command],
    place: &mut Place,
    other_github_host: bool,
    depth: usize,
    out: &mut Vec<Install>,
) {
    for command in commands {
        place.arrive(command);
        if !place.follow(command) {
            for mut install in command_installs(command, place, other_github_host, depth) {
                if let Source::Local(typed) = &install.source {
                    if install.folders.is_empty() {
                        install.folders = moved(command, place).paths(typed);
                    }
                }
                if !out.contains(&install) {
                    out.push(install);
                }
            }
        }
        place.leave(command);
    }
}

/// The folders a launcher may run its program in: `pnpm -C folder`.
fn moved(command: &Command, place: &Place) -> Place {
    let mut place = place.clone();
    let mut words = command.words.iter().map(|word| place.expand_assigned(word));
    let mut folders = Vec::new();
    while let Some(word) = words.next() {
        // What follows is the installer's own.
        if TOOLS.contains(&package_name(&word).as_str()) {
            break;
        }
        let (option, value) = match word.split_once('=') {
            Some((option, value)) => (option.to_string(), Some(value.to_string())),
            None => (word, None),
        };
        let moves = matches!(
            option.as_str(),
            "-C" | "-D" | "--chdir" | "--dir" | "--cwd" | "--directory"
        );
        if moves || option == "--prefix" {
            let folder = value.or_else(|| words.next());
            folders.push((moves, folder.and_then(|folder| place.path(&folder))));
        }
    }
    for (moves, folder) in folders {
        let current = place.folders.last().cloned();
        place.enter(folder);
        if !moves {
            place.enter(current);
        }
    }
    place
}

/// The value of `GH_HOST`, with whatever joins it to the name.
fn is_other_host(value: &str) -> bool {
    let value = value.trim_start_matches([' ', '=', '"', '\'', ':']);
    let host = value.split([' ', '"', '\'', ';', '&']).next().unwrap_or("");
    !matches!(host.to_ascii_lowercase().as_str(), "" | "github.com")
}

/// How an installer's options and positionals are laid out.
struct Grammar {
    /// Options followed by one or more values, up to the next option.
    lists: &'static [&'static str],
    /// Options followed by exactly one value.
    values: &'static [&'static str],
}

const SKILLS: Grammar = Grammar {
    lists: &["-a", "--agent", "-s", "--skill", "--exclude", "--subagent"],
    values: &["--metadata", "--rename"],
};
const SINGLE_VALUES: Grammar = Grammar {
    lists: &[],
    values: &["-a", "--agent", "-s", "--skill", "--skills", "--path"],
};
const GITHUB_CLI: Grammar = Grammar {
    lists: &[],
    values: &["--agent", "--scope", "--pin", "--dir"],
};

/// Programs that install skills.
const TOOLS: [&str; 7] = [
    "skills",
    "add-skill",
    "openskills",
    "skillkit",
    "clawhub",
    "openclaw",
    "gh",
];

/// Programs that start another program named among their arguments.
fn is_launcher(program: &str) -> bool {
    NpmLauncher::from_basename(program).is_some()
        || matches!(
            program,
            "node"
                | "nodejs"
                | "deno"
                | "dx"
                | "tsx"
                | "corepack"
                | "mise"
                | "rtx"
                | "asdf"
                | "volta"
                | "fnm"
                | "nvm"
                | "n"
                | "nodenv"
                | "direnv"
                | "devbox"
                | "nix"
                | "docker"
                | "podman"
                | "nerdctl"
                | "wsl"
                | "cmd"
                | "start"
                | "start-process"
                | "saps"
                | "xargs"
                | "parallel"
                | "caffeinate"
                | "winpty"
                | "op"
                | "doppler"
                | "dotenv"
        )
}

/// Options whose value is a folder or a workspace, never a program.
fn names_a_place(option: &str, program: &str) -> bool {
    // For pnpm this option takes no value.
    if option == "-w" {
        return !program.starts_with("pn");
    }
    matches!(
        option,
        "workspace"
            | "--workspace"
            | "--filter"
            | "-F"
            | "-C"
            | "--dir"
            | "--prefix"
            | "--cwd"
            | "--name"
    )
}

/// A word without the parts that only a shell can fill in.
struct Reading {
    text: String,
    /// Whether there are such parts.
    open: bool,
}

fn reading(word: &str) -> Reading {
    static EXPANSIONS: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
            r"\$\{[^{}]*?(?::?[-=+]([^{}]*))?\}|\$\(.*\)|`[^`]*`|\$\w+|%\w+%|\$\W?|^@\w+$|^\(.*\)$",
        )
        .expect("static pattern")
    });
    // `${X:-skills}` shows what it stands for when X is not set.
    let text = EXPANSIONS.replace_all(word, "$1").into_owned();
    Reading {
        open: text != word || text.contains(['{', '*', '?', '[']),
        text,
    }
}

/// The words that a shell makes of `{add,owner/name}` and `skills{,}`.
fn braces(word: String) -> Vec<String> {
    let mut done = Vec::new();
    let mut pending = vec![word];
    while let Some(word) = pending.pop() {
        let close = word.find('}');
        let open = close.and_then(|close| word[..close].rfind('{'));
        let list = open
            .zip(close)
            .map(|(open, close)| (open, close, &word[open + 1..close]));
        match list.filter(|(open, _, list)| list.contains(',') && !word[..*open].ends_with('$')) {
            Some((open, close, list)) if done.len() + pending.len() < MAX_BRACES => {
                let (start, end) = (&word[..open], &word[close + 1..]);
                let words = list.split(',').rev();
                let words: Vec<String> = words.map(|part| format!("{start}{part}{end}")).collect();
                pending.extend(words);
            }
            _ => done.push(word),
        }
    }
    done
}

/// Program and arguments as the shell would pass them, as far as this input
/// shows it.
fn words(command: &Command, place: &Place) -> Vec<String> {
    // Through `sudo`, `env` and the like. When that cannot be settled, the
    // words as typed still show an installer behind a launcher.
    let typed: Vec<String> = match resolve_effective_segment(&command.segment, command.shell) {
        Ok(effective) => effective
            .command
            .iter()
            .chain(&effective.args)
            .map(|word| normalize_shell_token(word, command.shell))
            .collect(),
        Err(_) => command.words.clone(),
    };
    // The end of a group such as `(npx skills add owner/name)`.
    let typed = typed.into_iter().map(|word| match word.contains('(') {
        true => word,
        false => word.trim_end_matches(')').to_string(),
    });
    let powershell = command.shell == ShellType::PowerShell;
    let mut out = Vec::new();
    for word in typed {
        // PowerShell's `npx @list` passes on what `$list` holds.
        let splat = word
            .strip_prefix('@')
            .filter(|_| powershell && !word.contains('/'));
        let filled = match splat {
            Some(name) => place.expand_assigned(&format!("${name}")),
            None => place.expand_assigned(&word),
        };
        if filled == word || filled.starts_with('$') && splat.is_some() {
            out.extend(match command.shell {
                ShellType::Posix | ShellType::Fish => braces(word),
                ShellType::PowerShell | ShellType::Cmd => vec![word],
            });
        } else if splat.is_some() {
            out.extend(array(&filled));
        } else {
            // One variable may hold several words.
            out.extend(filled.split_whitespace().map(str::to_string));
        }
    }
    // What `xargs` adds to the command it runs.
    let adds = |word: &String| {
        matches!(
            launcher_basename(word, command.shell).as_str(),
            "xargs" | "parallel"
        )
    };
    if command.words.iter().any(adds) {
        out.push(ADDED.to_string());
    }
    let starts = |word: &String| {
        matches!(
            launcher_basename(word, command.shell).as_str(),
            "start-process" | "saps" | "start"
        )
    };
    if powershell && out.first().is_some_and(starts) {
        out = out.iter().flat_map(|word| array(word)).collect();
    }
    out
}

/// The items of a PowerShell list: `'a','b'` or `@('a', 'b')`.
fn array(word: &str) -> Vec<String> {
    word.trim_start_matches(['@', '('])
        .trim_end_matches(')')
        .split(',')
        .map(|item| item.trim_matches(['\'', '"', ' ']).to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

fn command_installs(
    command: &Command,
    place: &Place,
    other_github_host: bool,
    depth: usize,
) -> Vec<Install> {
    let words = words(command, place);
    let Some((first, rest)) = words.split_first() else {
        return Vec::new();
    };
    let first = reading(first);
    let program = launcher_basename(&first.text, command.shell);
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    if TOOLS.contains(&program.as_str()) {
        return tool_installs(&program, &rest, other_github_host);
    }
    let inside = |text: &str, shell: ShellType| {
        let mut found = Vec::new();
        if depth < MAX_NESTING && may_install(&commands::plain(text)) {
            let inner = commands::split(std::iter::once((text, shell)));
            let mut place = moved(command, place);
            collect(&inner, &mut place, other_github_host, depth + 1, &mut found);
        }
        found
    };
    // `C='npx skills add x'; eval "$C"`.
    if matches!(
        program.as_str(),
        "eval" | "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "iex" | "invoke-expression"
    ) {
        let text = rest.iter().skip_while(|word| word.starts_with('-'));
        let text: Vec<&str> = text.copied().collect();
        return inside(&text.join(" "), command.shell);
    }
    if !is_launcher(&program) {
        return Vec::new();
    }
    // `npm install skills` puts the installer on disk and runs nothing, while
    // `pnpm skills add x` runs it.
    if let Some(launcher) = NpmLauncher::from_basename(&program) {
        let parsed = parse_resolved(launcher, &words[1..]);
        let first = rest.iter().find(|word| !word.starts_with('-'));
        if parsed.operation == NpmOperation::Install
            && first.map(|word| word.to_ascii_lowercase()) == parsed.subcommand
        {
            return Vec::new();
        }
    }
    for (index, word) in rest.iter().enumerate() {
        if index > 0 && names_a_place(rest[index - 1], &program) {
            continue;
        }
        // `npx -c 'skills add x'` and `cmd /c "npx skills add x"`.
        if word.contains(' ') {
            let inner = word.split_once('=').map_or(*word, |(option, value)| {
                if option.starts_with('-') {
                    value
                } else {
                    word
                }
            });
            let found = inside(inner, ShellType::Posix);
            if !found.is_empty() {
                return found;
            }
        }
        let shown = reading(word);
        let mut tool = package_name(&shown.text);
        let after = &rest[index + 1..];
        // `npx $T add x` and `npx $(echo skills) x`: the input names an
        // installer, and this command runs something it does not show here.
        if shown.open
            && !TOOLS.contains(&tool.as_str())
            && (matches!(
                after.first(),
                Some(&("add" | "a" | "install" | "i" | "use"))
            ) || may_install(&commands::plain(word)) && !word.contains('/'))
        {
            tool = "skills".to_string();
        }
        if TOOLS.contains(&tool.as_str()) {
            let found = tool_installs(&tool, after, other_github_host);
            if !found.is_empty() {
                return found;
            }
        }
    }
    Vec::new()
}

/// Where a tool's verb is among its arguments.
enum Verb<'a> {
    /// One of the wanted verbs, and what follows it.
    Found(&'a str, &'a [&'a str]),
    /// A word that the shell fills in stands there.
    Hidden,
    /// Another verb, or none.
    Other,
}

/// Options may stand in front of a verb, with a value or without. Which ones
/// take a value differs by version, so a wanted verb always counts.
fn verb<'a>(args: &'a [&'a str], wanted: &[&str]) -> Verb<'a> {
    let mut after_option = false;
    for (index, arg) in args.iter().enumerate() {
        if arg.starts_with('-') {
            after_option = !arg.contains('=') && *arg != "--";
            continue;
        }
        let shown = reading(arg);
        if wanted.contains(&shown.text.as_str()) {
            return Verb::Found(arg, &args[index + 1..]);
        }
        if shown.open {
            return Verb::Hidden;
        }
        if !std::mem::take(&mut after_option) {
            return Verb::Other;
        }
    }
    Verb::Other
}

fn tool_installs(tool: &str, args: &[&str], other_github_host: bool) -> Vec<Install> {
    let recorded = || vec![Install::new(Source::Recorded, tool)];
    let hidden = || vec![Install::new(Source::Unreadable, tool)];
    let sources = |rest: &[&str], grammar: &Grammar| -> Vec<Install> {
        parse_arguments(rest, grammar)
            .positionals
            .iter()
            .map(|raw| {
                let named = if raw == ADDED { tool } else { raw };
                Install::new(source::parse(raw, other_github_host), named)
            })
            .collect()
    };
    // `npm exec skills -- add x` hands the separator to nobody.
    let args = match args {
        ["--", rest @ ..] => rest,
        args => args,
    };
    let (installs, updates): (&[&str], &[&str]) = match tool {
        "gh" => return github_cli_installs(args, other_github_host),
        "add-skill" => return sources(args, &SKILLS),
        "skills" => (
            &["add", "a", "use", "install", "i"],
            &[
                "update",
                "upgrade",
                "check",
                "sync",
                "experimental_install",
                "experimental_sync",
            ],
        ),
        "openskills" | "skillkit" => (&["install", "i", "add"], &["update"]),
        _ => (&["install", "i"], &["update"]),
    };
    let args = match tool {
        "openclaw" => match verb(args, &["skills", "skill"]) {
            Verb::Found(_, rest) => rest,
            Verb::Hidden => return hidden(),
            Verb::Other => return Vec::new(),
        },
        _ => args,
    };
    let (verb, rest) = match verb(args, &[installs, updates].concat()) {
        Verb::Found(verb, rest) => (verb, rest),
        Verb::Hidden => return hidden(),
        Verb::Other => return Vec::new(),
    };
    let verb = reading(verb).text;
    match tool {
        _ if updates.contains(&verb.as_str()) && !matches!(tool, "clawhub" | "openclaw") => {
            recorded()
        }
        // A registry name such as `clawhub install my-skill` is not a
        // repository.
        "clawhub" | "openclaw" => match parse_arguments(rest, &GITHUB_CLI).positionals.first() {
            Some(slug) if slug != ADDED => vec![Install::new(Source::Unreadable, slug)],
            _ => recorded(),
        },
        // `install` without a source restores the lockfile; `add` without one
        // prints its usage.
        "skills" => match sources(rest, &SKILLS) {
            found if found.is_empty() && matches!(verb.as_str(), "install" | "i") => recorded(),
            found => found,
        },
        _ => sources(rest, &SINGLE_VALUES),
    }
}

fn github_cli_installs(args: &[&str], other_github_host: bool) -> Vec<Install> {
    let hidden = || vec![Install::new(Source::Unreadable, "gh skill")];
    let args = match verb(args, &["extension", "extensions", "ext"]) {
        Verb::Found(_, ["exec", rest @ ..]) => rest,
        _ => args,
    };
    let args = match verb(args, &["skill", "skills"]) {
        Verb::Found(_, rest) => rest,
        // `gh $A` alone may be anything that the GitHub tool does.
        Verb::Hidden if args.contains(&"install") || args.contains(&"add") => return hidden(),
        Verb::Hidden | Verb::Other => return Vec::new(),
    };
    let args = match verb(args, &["install", "add", "update"]) {
        Verb::Found("update", _) => return vec![Install::new(Source::Recorded, "gh skill")],
        Verb::Found(_, rest) => rest,
        Verb::Hidden => return hidden(),
        Verb::Other => return Vec::new(),
    };
    let parsed = parse_arguments(args, &GITHUB_CLI);
    let Some(named) = parsed.positionals.first() else {
        return Vec::new();
    };
    if named == ADDED {
        return hidden();
    }
    if args.contains(&"--from-local") {
        return vec![Install::new(Source::Local(named.clone()), named)];
    }
    // `gh skill install OWNER/NAME SKILL@VERSION` is another way to pin.
    let version = parsed
        .positionals
        .get(1)
        .and_then(|skill| skill.split_once('@'));
    let version = parsed
        .pin
        .or(version.map(|(_, version)| version.to_string()));
    let mut install = Install::new(source::parse(named, other_github_host), named);
    if let Source::GitHub { reference, .. } = &mut install.source {
        match version {
            Some(version) if source::valid_reference(&version) => *reference = Some(version),
            Some(_) => install.source = Source::Unreadable,
            None => install.newest_release = reference.is_none(),
        }
    }
    vec![install]
}

/// The program that a package spec, an address or a path stands for:
/// `skills@latest`, `npm:skills`, `github:vercel-labs/skills#main`, a tarball,
/// `node_modules/.bin/skills` and `node_modules/skills/bin/cli.mjs` are one.
fn package_name(spec: &str) -> String {
    let spec = spec
        .split(['#', '?'])
        .next()
        .unwrap_or(spec)
        .to_ascii_lowercase();
    let spec = spec
        .strip_prefix("npm:")
        .unwrap_or(&spec)
        .replace('\\', "/");
    if spec.starts_with('@') {
        return spec;
    }
    let parts: Vec<&str> = spec.split('/').filter(|part| !part.is_empty()).collect();
    let name = match parts.as_slice() {
        // A tarball: `https://registry.npmjs.org/skills/-/skills-1.12.2.tgz`.
        [.., name, "-", _] => name,
        parts => {
            let installed = parts.iter().rposition(|part| *part == "node_modules");
            match installed.and_then(|folder| parts.get(folder + 1)) {
                Some(name) if *name != ".bin" => name,
                _ => parts.last().unwrap_or(&""),
            }
        }
    };
    let name = name.strip_suffix(".git").unwrap_or(name);
    let name = name.split('@').next().unwrap_or(name);
    launcher_basename(name, ShellType::Posix)
}

#[derive(Default)]
struct Arguments {
    positionals: Vec<String>,
    pin: Option<String>,
}

fn parse_arguments(args: &[&str], grammar: &Grammar) -> Arguments {
    let mut out = Arguments::default();
    let mut record = |option: &str, value: &str| {
        if option == "--pin" {
            out.pin = Some(value.to_string());
        }
    };
    let mut index = 0;
    let mut options = true;
    while let Some(arg) = args.get(index) {
        index += 1;
        if options && *arg == "--" {
            options = false;
        } else if options && arg.len() > 1 && arg.starts_with('-') {
            if let Some((option, value)) = arg.split_once('=') {
                record(option, value);
                continue;
            }
            let is_list = grammar.lists.contains(arg);
            let mut wanted = if is_list {
                usize::MAX
            } else {
                usize::from(grammar.values.contains(arg))
            };
            while wanted > 0 {
                match args.get(index) {
                    Some(value) if !value.starts_with('-') => {
                        record(arg, value);
                        index += 1;
                        wanted -= 1;
                    }
                    _ => break,
                }
            }
        } else {
            out.positionals.push((*arg).to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::commands_in;
    use super::*;

    fn installs(input: &str, shell: ShellType) -> Vec<Install> {
        super::installs(&commands_in(input, shell), Some(Path::new("/work")))
    }

    fn named(input: &str) -> Vec<String> {
        installs(input, ShellType::Posix)
            .into_iter()
            .map(|install| install.named)
            .collect()
    }

    #[test]
    fn every_launcher_reaches_the_installer() {
        for command in [
            "npx skills add example-org/skills",
            "npx -y skills@latest add example-org/skills -g -y",
            "npx --yes skills a example-org/skills --skill lint docs",
            "npx skills i example-org/skills",
            "npx skills use example-org/skills",
            "npx github:vercel-labs/skills add example-org/skills",
            "npx add-skill example-org/skills",
            "npx openskills install example-org/skills",
            "bunx skills add example-org/skills",
            "bun x skills add example-org/skills",
            "pnpm dlx skills add example-org/skills",
            "pnpx skills add example-org/skills",
            "yarn dlx skills add example-org/skills",
            "npm exec skills -- add example-org/skills",
            "npx -p skills skills add example-org/skills",
            "skills add example-org/skills",
            "sudo -u dev env CI=1 npx skills add example-org/skills",
            "cd app && npx skills add example-org/skills",
            "bash -c 'npx skills add example-org/skills'",
            "npx sk''ills add example-org/skills",
            "T=skills; npx $T add example-org/skills",
            "gh skill install example-org/skills lint --scope user",
            "gh skills install --agent claude-code example-org/skills",
            "gh -R x/y skill install example-org/skills",
            "gh extension exec skill install example-org/skills",
            "npx npm:skills add example-org/skills",
            "npx skills@npm:skills add example-org/skills",
            "npx vercel-labs/skills add example-org/skills",
            "npx https://github.com/vercel-labs/skills add example-org/skills",
            "npx git+https://github.com/vercel-labs/skills.git add example-org/skills",
            "npx https://registry.npmjs.org/skills/-/skills-1.12.2.tgz add example-org/skills",
            "npx -c 'skills add example-org/skills'",
            "npx --package skills --call='skills add example-org/skills'",
            "npm exec --package=skills -c \"skills add example-org/skills\"",
            "pnpm skills add example-org/skills",
            "pnpm exec skills add example-org/skills",
            "yarn run skills add example-org/skills",
            "bun skills add example-org/skills",
            "corepack pnpm dlx skills add example-org/skills",
            "deno run -A npm:skills add example-org/skills",
            "deno x npm:skills@1 add example-org/skills",
            "dx skills add example-org/skills",
            "mise exec node -- npx skills add example-org/skills",
            "volta run npx skills add example-org/skills",
            "nvm exec 22 npx skills add example-org/skills",
            "docker run --rm node npx skills add example-org/skills",
            "./node_modules/.bin/skills add example-org/skills",
            "node node_modules/skills/bin/cli.mjs add example-org/skills",
            "npx skillkit install example-org/skills",
            "npx skillkit install --agent claude-code example-org/skills",
            "(npx skills add example-org/skills)",
            "A=add; npx skills $A example-org/skills",
            "T=skills; npx $T a example-org/skills",
            "N='npx skills add'; $N example-org/skills",
            "C='npx skills add example-org/skills'; eval \"$C\"",
            "R=example-org/skills; npx skills add $R",
            "npx skills$X add example-org/skills",
            "npx ${X:-skills} a${Y}dd example-org/skills",
            "npx skills {add,example-org/skills}",
            "npx {skills,add,example-org/skills}",
            "npx $(echo skills) add example-org/skills",
            "pnpm -w skills add example-org/skills",
            "npx skills --global add example-org/skills",
        ] {
            let found: Vec<String> = named(command)
                .into_iter()
                .map(|name| name.replace("skills$X", "skills"))
                .collect();
            assert_eq!(found, ["example-org/skills"], "{command}");
        }
    }

    /// An installer whose verb or source only the shell knows is a question.
    #[test]
    fn what_the_command_hides_is_asked_about() {
        for command in [
            "npx skills $VERB example-org/skills",
            "npx skills \"$@\"",
            "npx skills $(cat verb) example-org/skills",
            "npx skills add $REPOSITORY",
            "npx skills add \"$(cat source)\"",
            "npx $TOOL add example-org/skills; ls skills",
            "echo example-org/skills | xargs npx skills add",
            "echo add example-org/skills | xargs npx skills",
            "echo example-org/skills | xargs -I{} npx skills add {}",
            "npx clawhub install $NAME",
            "openclaw $GROUP install my-skill",
            "gh $GROUP install example-org/skills; ls skills",
            "gh skill $VERB example-org/skills",
            "npx clawhub --workdir . install my-skill",
            "clawhub --no-input install my-skill",
            "openclaw --profile work skills install my-skill",
        ] {
            let found = installs(command, ShellType::Posix);
            let asks = |install: &Install| {
                matches!(install.source, Source::Unreadable)
                    || command.contains("$TOOL") && install.named == "example-org/skills"
            };
            assert!(found.iter().any(asks), "{command}: {found:?}");
        }
        // What is shown still counts next to what is not.
        assert_eq!(
            named("echo x | xargs npx skills add example-org/skills"),
            ["example-org/skills", "skills"]
        );
    }

    #[test]
    fn a_local_source_belongs_to_the_folder_the_command_is_in() {
        for (command, wanted) in [
            ("npx skills add .", "/work/."),
            ("npx skills add ./a", "/work/./a"),
            ("cd sub && npx skills add .", "/work/sub/."),
            ("(cd sub; npx skills add .)", "/work/sub/."),
            ("pushd sub && npx skills add .", "/work/sub/."),
            ("D=sub; cd $D && npx skills add .", "/work/sub/."),
            ("cd sub && gh skill install . --from-local", "/work/sub/."),
            ("gh skill install . --from-local --dir sub", "/work/."),
            ("pnpm -C sub dlx skills add .", "/work/sub/."),
            ("env -C sub npx skills add .", "/work/sub/."),
            ("yarn --cwd=sub dlx skills add .", "/work/sub/."),
            ("npx -c 'cd sub && skills add .'", "/work/sub/."),
        ] {
            let found = installs(command, ShellType::Posix);
            let folder = found[0].folders.last().map(PathBuf::as_path);
            assert_eq!(folder, Some(Path::new(wanted)), "{command}");
        }
        // This option may or may not change the folder, so both count.
        let found = installs("npx --prefix sub skills add .", ShellType::Posix);
        let wanted: [PathBuf; 2] = ["/work/sub/.".into(), "/work/.".into()];
        assert_eq!(found[0].folders, wanted);
    }

    #[test]
    fn options_do_not_become_sources() {
        let found = installs(
            "npx skills add example-org/skills --agent claude-code cursor --skill lint docs -y",
            ShellType::Posix,
        );
        assert_eq!(found.len(), 1);
    }

    #[test]
    fn the_github_cli_pins_or_takes_the_newest_release() {
        for (command, wanted) in [
            ("gh skill install example-org/skills lint", None),
            (
                "gh skill install example-org/skills --pin v2.0",
                Some("v2.0"),
            ),
            (
                "gh skill install example-org/skills --pin=v2.0 lint",
                Some("v2.0"),
            ),
            (
                "gh skill install example-org/skills lint@v2.0",
                Some("v2.0"),
            ),
            (
                "GH_HOST=github.com gh skill install example-org/skills lint",
                None,
            ),
        ] {
            let found = &installs(command, ShellType::Posix)[0];
            let Source::GitHub { reference, .. } = &found.source else {
                panic!("{command}: {found:?}");
            };
            assert_eq!(reference.as_deref(), wanted, "{command}");
            assert_eq!(found.newest_release, wanted.is_none(), "{command}");
        }
        for command in [
            "GH_HOST=github.com.example-cli.dev gh skill install example-org/skills lint",
            "export GH_HOST=git.example-cli.dev; gh skill install example-org/skills lint",
            "gh skill install example-org/skills lint --pin ../x",
        ] {
            let found = &installs(command, ShellType::Posix)[0];
            assert_eq!(found.source, Source::Unreadable, "{command}");
        }
        let plain = &installs("npx skills add example-org/skills", ShellType::Posix)[0];
        assert!(!plain.newest_release);
    }

    #[test]
    fn updates_and_registries_have_no_readable_source() {
        for command in [
            "npx skills update",
            "npx skills upgrade -g",
            "npx skills install",
            "npx skills experimental_install",
            "gh skill update --all",
        ] {
            assert_eq!(
                installs(command, ShellType::Posix)
                    .first()
                    .map(|install| install.source.clone()),
                Some(Source::Recorded),
                "{command}"
            );
        }
        for command in [
            "npx clawhub install my-skill",
            "openclaw skills install my-skill",
        ] {
            assert_eq!(
                installs(command, ShellType::Posix)[0].source,
                Source::Unreadable,
                "{command}"
            );
        }
    }

    #[test]
    fn other_commands_are_left_alone() {
        for command in [
            "npx skills list",
            "npx skills find react",
            "npx skills remove lint",
            "npx skills init my-skill",
            "npx skills add",
            "npm install -g skills",
            "gh skill list",
            "gh skill preview example-org/skills lint",
            "cat ~/.claude/skills/lint/SKILL.md",
            "echo npx skills add example-org/skills",
            "git commit -m 'npx skills add example-org/skills'",
            "npx @example-org/skills add button",
            "yarn workspace skills add lodash",
            "pnpm --filter skills add lodash",
            "npm install skills add example-org/skills",
            "mkdir skills install",
            "gh repo clone skill install",
            "gh search repos skill",
            "openclaw --profile skills status",
            "openclaw skills list",
            "npx clawhub --workdir . search skill",
            "ls skills; npx $TOOL --version",
            "echo skills | xargs npx eslint",
        ] {
            assert_eq!(named(command), Vec::<String>::new(), "{command}");
        }
    }

    #[test]
    fn powershell_and_cmd_spellings() {
        for shell in [ShellType::PowerShell, ShellType::Cmd] {
            for command in [
                "npx.cmd skills add example-org/skills",
                "npx.ps1 skills add example-org/skills",
                "cmd /c npx skills add example-org/skills",
            ] {
                assert_eq!(installs(command, shell).len(), 1, "{shell:?} {command}");
            }
        }
        for (shell, command) in [
            (
                ShellType::PowerShell,
                "Start-Process npx -ArgumentList 'skills','add','example-org/skills'",
            ),
            (
                ShellType::PowerShell,
                "Start-Process -FilePath npx -ArgumentList @('skills','add','example-org/skills') -Wait",
            ),
            (
                ShellType::PowerShell,
                "$a = @('skills','add','example-org/skills'); npx @a",
            ),
            (
                ShellType::PowerShell,
                "$s = 'skills'; npx $s add example-org/skills",
            ),
            (
                ShellType::Cmd,
                "set S=skills& npx %S% add example-org/skills",
            ),
            (
                ShellType::Cmd,
                "set S=other& set s=skills& npx %S% a example-org/skills",
            ),
            (ShellType::Cmd, "(npx skills add example-org/skills)"),
        ] {
            let found = installs(command, shell);
            assert!(
                found
                    .iter()
                    .any(|install| install.named == "example-org/skills"),
                "{shell:?} {command}: {found:?}"
            );
        }
        for command in [
            "npx skills ('a'+'dd') example-org/skills",
            "@('example-org/skills') | % { npx skills add $_ }",
        ] {
            let found = installs(command, ShellType::PowerShell);
            assert!(
                found
                    .iter()
                    .any(|install| install.source == Source::Unreadable),
                "{command}: {found:?}"
            );
        }
    }
}
