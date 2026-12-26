//! Which PyPI packages the command line of a Python package manager fetches:
//! pip (also as `python -m pip`), uv, uvx, pipx, Poetry, PDM, Pipenv and Rye.
//!
//! The value of an option is no package. A name found here is compared with the
//! threat database and can be sent to the lookup services, so a value that is
//! read as a package is a false alarm at best and a leaked token at worst.

use crate::rules::threatintel::PackageRef;
use crate::threatdb::{self, Ecosystem};
use crate::version_intent::VersionIntent;

/// The options of a program that take the next word as their value.
struct Grammar {
    long: &'static [&'static str],
    /// One-letter options, which can also have the value attached.
    short: &'static str,
    /// Long options without a value, for a program that accepts abbreviations.
    switches: &'static [&'static str],
}

const PIP: Grammar = Grammar {
    long: &[
        "--abi",
        "--all-releases",
        "--build",
        "--build-constraint",
        "--build-dir",
        "--build-option",
        "--cache-dir",
        "--cert",
        "--client-cert",
        "--config-setting",
        "--config-settings",
        "--constraint",
        "--default-timeout",
        "--dest",
        "--destination-dir",
        "--editable",
        "--exists-action",
        "--extra-index-url",
        "--find-links",
        "--global-option",
        "--group",
        "--implementation",
        "--index-url",
        "--install-option",
        "--keyring-provider",
        "--local-log",
        "--log",
        "--log-file",
        "--no-binary",
        "--only-binary",
        "--only-final",
        "--platform",
        "--prefix",
        "--progress-bar",
        "--proxy",
        "--pypi-url",
        "--python",
        "--python-version",
        "--report",
        "--requirement",
        "--requirements-from-script",
        "--resume-retries",
        "--retries",
        "--root",
        "--root-user-action",
        "--source",
        "--source-dir",
        "--source-directory",
        "--src",
        "--target",
        "--timeout",
        "--trusted-host",
        "--upgrade-strategy",
        "--uploaded-prior-to",
        "--use-deprecated",
        "--use-feature",
        "--wheel-dir",
    ],
    short: "Cbcdefirtw",
    switches: &[
        "--break-system-packages",
        "--check-build-dependencies",
        "--compile",
        "--debug",
        "--disable-pip-version-check",
        "--dry-run",
        "--egg",
        "--force-reinstall",
        "--help",
        "--ignore-installed",
        "--ignore-requires-python",
        "--isolated",
        "--no-build-isolation",
        "--no-cache-dir",
        "--no-clean",
        "--no-color",
        "--no-compile",
        "--no-dependencies",
        "--no-deps",
        "--no-index",
        "--no-input",
        "--no-python-version-warning",
        "--no-use-pep517",
        "--no-user",
        "--no-verify",
        "--no-warn-conflicts",
        "--no-warn-script-location",
        "--pre",
        "--prefer-binary",
        "--process-dependency-links",
        "--quiet",
        "--require-hashes",
        "--require-virtualenv",
        "--require-venv",
        "--upgrade",
        "--use-pep517",
        "--user",
        "--verbose",
        "--version",
    ],
};

/// The options of uv that take a value, with those only some commands have.
macro_rules! uv_options {
    ($($more:literal),*) => {
        &[
            $($more,)*
            "--allow-insecure-host",
            "--bounds",
            "--branch",
            "--build-constraint",
            "--build-constraints",
            "--cache-dir",
            "--color",
            "--config-file",
            "--config-setting",
            "--config-settings",
            "--config-settings-package",
            "--constraint",
            "--constraints",
            "--default-index",
            "--directory",
            "--env-file",
            "--exclude",
            "--exclude-newer",
            "--exclude-newer-package",
            "--excludes",
            "--extra",
            "--extra-index-url",
            "--find-links",
            "--fork-strategy",
            "--from",
            "--group",
            "--index",
            "--index-strategy",
            "--index-url",
            "--keyring-provider",
            "--link-mode",
            "--marker",
            "--no-binary-package",
            "--no-build-isolation-package",
            "--no-build-package",
            "--no-editable-package",
            "--no-extra",
            "--no-group",
            "--no-install-package",
            "--no-sources-package",
            "--only-binary",
            "--only-group",
            "--optional",
            "--override",
            "--overrides",
            "--package",
            "--prefix",
            "--prerelease",
            "--prerelease-package",
            "--preview-features",
            "--project",
            "--python",
            "--python-fetch",
            "--python-platform",
            "--python-preference",
            "--python-version",
            "--refresh-package",
            "--reinstall-package",
            "--requirement",
            "--requirements",
            "--resolution",
            "--rev",
            "--script",
            "--tag",
            "--target",
            "--torch-backend",
            "--trusted-host",
            "--upgrade-group",
            "--upgrade-package",
            "--with",
            "--with-editable",
            "--with-executables-from",
            "--with-requirements",
        ]
    };
}

const UV: Grammar = Grammar {
    long: uv_options!(),
    short: "CPbcfimprtw",
    switches: &[],
};

/// `uv add --no-binary PACKAGE` has a switch there, `uv pip install` does not.
const UV_PIP: Grammar = Grammar {
    long: uv_options!("--cert", "--editable", "--no-binary"),
    short: "CPbcefimprtw",
    switches: &[],
};

const PIPX: Grammar = Grammar {
    long: &[
        "--backend",
        "--fetch-python",
        "--index-url",
        "--pip-args",
        "--preinstall",
        "--python",
        "--requirement",
        "--spec",
        "--suffix",
        "--with",
    ],
    short: "ir",
    switches: &[],
};

const POETRY: Grammar = Grammar {
    long: &[
        "--directory",
        "--extras",
        "--group",
        "--markers",
        "--platform",
        "--project",
        "--python",
        "--source",
    ],
    short: "CEGP",
    switches: &[],
};

const PDM: Grammar = Grammar {
    long: &[
        "--config",
        "--config-setting",
        "--editable",
        "--group",
        "--lockfile",
        "--override",
        "--project",
        "--skip",
        "--venv",
    ],
    short: "CGLcekp",
    switches: &[],
};

const PIPENV: Grammar = Grammar {
    long: &[
        "--categories",
        "--editable",
        "--extra-pip-args",
        "--index",
        "--pypi-mirror",
        "--python",
        "--requirements",
    ],
    short: "ceir",
    switches: &[],
};

const RYE: Grammar = Grammar {
    long: &[
        "--branch",
        "--extra-requirement",
        "--features",
        "--git",
        "--include-dep",
        "--optional",
        "--path",
        "--pin",
        "--python",
        "--rev",
        "--tag",
        "--url",
    ],
    short: "p",
    switches: &[],
};

enum Argument<'a> {
    Word(&'a str),
    /// The name (`--with`, or the letter `w`) and the value it takes.
    Option(&'a str, Option<&'a str>),
}

struct Arguments<'a> {
    args: &'a [String],
    index: usize,
    grammar: &'static Grammar,
    /// Behind `--` everything is a word.
    only_words: bool,
}

impl<'a> Arguments<'a> {
    fn new(grammar: &'static Grammar, args: &'a [String]) -> Self {
        Self {
            args,
            index: 0,
            grammar,
            only_words: false,
        }
    }

    fn next_word(&mut self) -> Option<&'a str> {
        self.find_map(|argument| match argument {
            Argument::Word(word) => Some(word),
            Argument::Option(..) => None,
        })
    }

    /// Go on behind the first of these words. Any word before it is read as the
    /// value of an option this grammar does not know. List a command that can
    /// have one of the others as an argument, such as `uv python install`.
    fn subcommand(&mut self, names: &[&str]) -> Option<String> {
        std::iter::from_fn(|| self.next_word())
            .map(str::to_ascii_lowercase)
            .find(|word| names.contains(&word.as_str()))
    }

    fn rest(&self) -> &'a [String] {
        self.args.get(self.index..).unwrap_or_default()
    }

    fn take_value(&mut self) -> Option<&'a str> {
        let value = self.args.get(self.index).map(String::as_str);
        self.index += 1;
        value
    }
}

impl<'a> Iterator for Arguments<'a> {
    type Item = Argument<'a>;

    fn next(&mut self) -> Option<Argument<'a>> {
        let mut arg = self.args.get(self.index)?.as_str();
        self.index += 1;
        if arg == "--" && !self.only_words {
            self.only_words = true;
            arg = self.args.get(self.index)?.as_str();
            self.index += 1;
        }
        if self.only_words || !arg.starts_with('-') || arg == "-" {
            return Some(Argument::Word(arg));
        }
        if arg.starts_with("--") {
            if let Some((name, value)) = arg.split_once('=') {
                return Some(Argument::Option(name, Some(value)));
            }
            // `uv run --script --with PACKAGE FILE` has no value there.
            let is_switch = arg == "--script"
                && self
                    .args
                    .get(self.index)
                    .is_some_and(|next| next.starts_with('-'));
            let value = (!is_switch && takes_value(self.grammar, arg))
                .then(|| self.take_value())
                .flatten();
            return Some(Argument::Option(arg, value));
        }
        // `-Ur FILE`, `-rFILE`
        for (at, letter) in arg.char_indices().skip(1) {
            if self.grammar.short.contains(letter) {
                let attached = &arg[at + 1..];
                let value = if attached.is_empty() {
                    self.take_value()
                } else {
                    Some(attached.strip_prefix('=').unwrap_or(attached))
                };
                return Some(Argument::Option(&arg[at..at + 1], value));
            }
        }
        Some(Argument::Option(arg, None))
    }
}

/// Whether a long option takes the next word. The programs refuse an option
/// they do not know, so the word behind one is read as a package, which keeps a
/// newer switch from hiding it. Only a name that promises a secret does not.
fn takes_value(grammar: &Grammar, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if grammar.long.contains(&lower.as_str()) {
        return true;
    }
    if grammar.switches.contains(&lower.as_str()) {
        return false;
    }
    let abbreviates = |names: &[&str]| names.iter().any(|full| full.starts_with(&lower));
    if !grammar.switches.is_empty() && lower.len() > 2 && !abbreviates(grammar.switches) {
        return abbreviates(grammar.long) || names_secret(&lower);
    }
    names_secret(&lower)
}

fn names_secret(name: &str) -> bool {
    ["token", "password", "secret", "credential", "api-key"]
        .iter()
        .any(|word| name.contains(word))
}

/// What is left to do after a program was read.
enum Next<'a> {
    Nothing,
    /// It starts another program: `poetry run pip install PACKAGE`.
    Read(String, &'a [String]),
    /// The program is none of those read here.
    Unknown,
}

/// Add the packages of this command. `program` is the lower-case name without
/// its folder. Returns whether it is one of the programs read here.
pub(crate) fn extract(program: &str, args: &[String], packages: &mut Vec<PackageRef>) -> bool {
    let mut next = read(program, args, packages);
    let known = !matches!(next, Next::Unknown);
    // A loop: a command can name thousands of programs in a row.
    while let Next::Read(program, args) = next {
        next = read(&program, args, packages);
    }
    known
}

fn read<'a>(program: &str, args: &'a [String], packages: &mut Vec<PackageRef>) -> Next<'a> {
    match program {
        "uv" => return uv(args, packages),
        "uvx" => run_tool(Arguments::new(&UV, args), packages),
        "pipx" => return pipx(args, packages),
        "poetry" => return all_words(&POETRY, args, &["add"], named_version, packages),
        "pdm" => return all_words(&PDM, args, &["add"], requirement, packages),
        "pipenv" => {
            let subcommands = &["install", "upgrade"];
            return all_words(&PIPENV, args, subcommands, requirement, packages);
        }
        "rye" => return rye(args, packages),
        _ if is_versioned(program, "pip") => {
            let subcommands = &["install", "download", "wheel"];
            return all_words(&PIP, args, subcommands, requirement, packages);
        }
        "py" | "pythonw" => return module_of(args),
        _ if is_versioned(program, "python") || is_versioned(program, "pypy") => {
            return module_of(args)
        }
        _ => return Next::Unknown,
    }
    Next::Nothing
}

/// `pip`, `pip3`, `pip3.12`
fn is_versioned(program: &str, name: &str) -> bool {
    program.strip_prefix(name).is_some_and(|version| {
        version
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    })
}

/// The package manager that `python -m NAME`, `-mNAME` or `-Im NAME` runs.
fn module_of(args: &[String]) -> Next<'_> {
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        index += 1;
        if arg == "--check-hash-based-pycs" {
            index += 1;
            continue;
        }
        if arg.starts_with("--") && arg.len() > 2 {
            continue;
        }
        if !arg.starts_with('-') || arg == "-" || arg == "--" {
            break;
        }
        for (at, letter) in arg.char_indices().skip(1) {
            match letter {
                'c' => return Next::Unknown,
                'm' | 'W' | 'X' => {
                    let mut value = &arg[at + 1..];
                    if value.is_empty() {
                        let Some(word) = args.get(index) else {
                            return Next::Unknown;
                        };
                        value = word;
                        index += 1;
                    }
                    if letter == 'm' {
                        return module(value, &args[index..]);
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    Next::Unknown
}

fn module<'a>(name: &str, args: &'a [String]) -> Next<'a> {
    let name = name.to_ascii_lowercase();
    match name.as_str() {
        "pip" | "uv" | "pipx" | "poetry" | "pdm" | "pipenv" => Next::Read(name, args),
        _ => Next::Unknown,
    }
}

/// Read all words behind one of `subcommands` as packages.
fn all_words<'a>(
    grammar: &'static Grammar,
    args: &'a [String],
    subcommands: &[&str],
    read: fn(&str) -> Option<PackageRef>,
    packages: &mut Vec<PackageRef>,
) -> Next<'a> {
    let mut arguments = Arguments::new(grammar, args);
    let names: Vec<&str> = subcommands.iter().copied().chain(["run"]).collect();
    match arguments.subcommand(&names).as_deref() {
        Some("run") => {
            if let Some(program) = arguments.next_word() {
                return run_program(program, &arguments);
            }
        }
        Some(_) => packages.extend(std::iter::from_fn(|| arguments.next_word()).filter_map(read)),
        None => {}
    }
    Next::Nothing
}

/// `arguments` stand behind the name of the program.
fn run_program<'a>(program: &str, arguments: &Arguments<'a>) -> Next<'a> {
    let program = program.rsplit(['/', '\\']).next().unwrap_or(program);
    Next::Read(program.to_ascii_lowercase(), arguments.rest())
}

fn uv<'a>(args: &'a [String], packages: &mut Vec<PackageRef>) -> Next<'a> {
    let mut arguments = Arguments::new(&UV, args);
    let subcommand =
        arguments.subcommand(&["add", "install", "pip", "python", "run", "self", "tool"]);
    match subcommand.as_deref() {
        Some("python" | "self") | None => {}
        Some("run") => {
            while let Some(argument) = arguments.next() {
                match argument {
                    Argument::Word(program) => return run_program(program, &arguments),
                    // `uv run -m pip`
                    Argument::Option("m", Some(name)) => return module(name, arguments.rest()),
                    Argument::Option(name, value) => with_packages(name, value, packages),
                }
            }
        }
        Some("tool") => match arguments.subcommand(&["install", "run"]).as_deref() {
            Some("run") => run_tool(arguments, packages),
            Some(_) => install_tool(arguments, packages),
            None => {}
        },
        Some(subcommand) => {
            if subcommand == "pip" {
                arguments.grammar = &UV_PIP;
            }
            if subcommand != "pip" || arguments.subcommand(&["install"]).is_some() {
                packages
                    .extend(std::iter::from_fn(|| arguments.next_word()).filter_map(requirement));
            }
        }
    }
    Next::Nothing
}

/// `--with A,B`, `-w A`
fn with_packages(name: &str, value: Option<&str>, packages: &mut Vec<PackageRef>) {
    if matches!(name, "--with" | "w" | "--with-executables-from") {
        packages.extend(
            value
                .into_iter()
                .flat_map(split_requirements)
                .filter_map(named_version),
        );
    }
}

/// `requests,rich` are two requirements, `rich>=13,<14` is one.
fn split_requirements(list: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    for (at, ch) in list.char_indices() {
        match ch {
            '[' | '(' => depth += 1,
            ']' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0
                && list[at + 1..]
                    .trim_start()
                    .starts_with(|next: char| next.is_ascii_alphanumeric()) =>
            {
                parts.push(&list[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    parts.push(&list[start..]);
    parts
}

/// `uvx [--from PACKAGE] [--with PACKAGE] COMMAND[@VERSION] …`
fn run_tool(arguments: Arguments<'_>, packages: &mut Vec<PackageRef>) {
    let mut from = None;
    for argument in arguments {
        match argument {
            Argument::Option("--from", value) => from = value,
            Argument::Option(name, value) => with_packages(name, value, packages),
            Argument::Word(command) => {
                // `uvx python@3.12` runs an interpreter that uv downloads.
                let is_python =
                    is_versioned(command.split('@').next().unwrap_or(command), "python");
                from = from.or((!is_python).then_some(command));
                break;
            }
        }
    }
    packages.extend(from.and_then(named_version));
}

fn install_tool(arguments: Arguments<'_>, packages: &mut Vec<PackageRef>) {
    let mut from = None;
    let mut tools = Vec::new();
    for argument in arguments {
        match argument {
            Argument::Option("--from", value) => from = value,
            Argument::Option(name, value) => with_packages(name, value, packages),
            Argument::Word(word) => tools.push(word),
        }
    }
    let tools = from.map_or(tools, |from| vec![from]);
    packages.extend(tools.into_iter().filter_map(named_version));
}

fn pipx<'a>(args: &'a [String], packages: &mut Vec<PackageRef>) -> Next<'a> {
    let mut arguments = Arguments::new(&PIPX, args);
    let subcommand = arguments.subcommand(&["inject", "install", "run", "runpip"]);
    match subcommand.as_deref() {
        Some("runpip") => {
            if arguments.next_word().is_some() {
                return Next::Read("pip".to_string(), arguments.rest());
            }
        }
        Some("run") => {
            let mut spec = None;
            for argument in arguments {
                match argument {
                    Argument::Option("--spec", value) => spec = value,
                    Argument::Option("--with", value) => {
                        packages.extend(value.and_then(requirement))
                    }
                    Argument::Option(..) => {}
                    Argument::Word(command) => {
                        spec = spec.or(Some(command));
                        break;
                    }
                }
            }
            packages.extend(spec.and_then(requirement));
        }
        Some(subcommand) => {
            // The first word of `inject` is the environment.
            let mut skip = usize::from(subcommand == "inject");
            for argument in arguments {
                match argument {
                    Argument::Option("--preinstall", value) => {
                        packages.extend(value.and_then(requirement));
                    }
                    Argument::Option(..) => {}
                    Argument::Word(_) if skip > 0 => skip -= 1,
                    Argument::Word(word) => packages.extend(requirement(word)),
                }
            }
        }
        None => {}
    }
    Next::Nothing
}

fn rye<'a>(args: &'a [String], packages: &mut Vec<PackageRef>) -> Next<'a> {
    let mut arguments = Arguments::new(&RYE, args);
    match arguments.subcommand(&["add", "install", "run"]).as_deref() {
        Some("run") => {
            return match arguments.next_word() {
                Some(program) => run_program(program, &arguments),
                None => Next::Nothing,
            }
        }
        Some(_) => {}
        None => return Next::Nothing,
    }
    let mut found = Vec::new();
    for argument in arguments {
        match argument {
            // The name is a label for these files.
            Argument::Option("--git" | "--path" | "--url", _) => return Next::Nothing,
            Argument::Option("--extra-requirement", value) => {
                found.extend(value.and_then(requirement));
            }
            Argument::Option(..) => {}
            Argument::Word(word) => found.extend(requirement(word)),
        }
    }
    packages.append(&mut found);
    Next::Nothing
}

/// `ruff@0.4.1`, `ruff@latest` (uv) and `ruff@^0.4` (Poetry), else a
/// requirement.
fn named_version(spec: &str) -> Option<PackageRef> {
    let spec = unquoted(spec);
    let Some((name, version)) = spec.split_once('@') else {
        return requirement(spec);
    };
    let version = version.trim();
    if version.contains(['/', ':']) {
        return None;
    }
    let mut package = requirement(name)?;
    package.version = match version.chars().next() {
        None => VersionIntent::Unspecified,
        _ if version.eq_ignore_ascii_case("latest") => VersionIntent::Unspecified,
        Some(first) if first.is_ascii_digit() => {
            VersionIntent::from_pep440_specifier(&format!("=={version}"))
        }
        Some('=' | '<' | '>' | '!') => VersionIntent::from_pep440_specifier(version),
        Some(_) => VersionIntent::Constraint {
            raw: version.to_string(),
            parsed: None,
        },
    };
    Some(package)
}

/// The shell tokenizer used by `tirith check` can retain a matching outer
/// quote pair around a complex requirement, whereas the install CLI's exact
/// argv has already had shell quoting removed.
fn unquoted(arg: &str) -> &str {
    let arg = arg.trim();
    ['\'', '"']
        .iter()
        .find_map(|quote| arg.strip_prefix(*quote)?.strip_suffix(*quote))
        .unwrap_or(arg)
}

/// The registry package of a PEP 508 requirement. A URL, a direct reference and
/// a local path have none.
fn requirement(arg: &str) -> Option<PackageRef> {
    // PEP 508 evaluates the requirement before the optional environment
    // marker. Registry identity and version scoring must therefore ignore the
    // `; marker` suffix just as pip does. Do this before URL/local-path
    // classification too: marker expressions can themselves contain `/` and
    // must not make an ordinary registry requirement disappear.
    let requirement = unquoted(arg);
    let requirement = requirement
        .split_once(';')
        .map_or(requirement, |(requirement, _)| requirement)
        .trim();
    // PyPI distribution names cannot contain `@`, so retaining one here would
    // falsely score a direct source as a registry identity (including
    // schemeless VCS refs such as `git+ssh:host/repo`).
    if requirement.is_empty()
        || requirement.starts_with('.')
        || requirement.contains(['@', '/', '\\'])
        || requirement.to_ascii_lowercase().starts_with("git+")
    {
        return None;
    }

    // Strip extras: `foo[bar,baz]==1.0` -> name=`foo`, rest=`==1.0`.
    let (name, rest) = match requirement.split_once('[') {
        Some((name, rest)) => match rest.split_once(']') {
            Some((_, rest)) => (name, rest),
            None => (requirement, ""),
        },
        None => requirement
            .find(['=', '<', '>', '~', '!'])
            .map_or((requirement, ""), |at| requirement.split_at(at)),
    };

    // PEP 508 permits whitespace around a specifier, and accepts the legacy
    // parenthesized form (`name (==1.2.3)`). Normalize only this grammar
    // punctuation; the original argv remains untouched for execution, coverage
    // labels, JSON, and audit records.
    let mut name = name.trim();
    let mut rest = rest.trim();
    if let Some(inner) = rest
        .strip_prefix('(')
        .and_then(|inner| inner.strip_suffix(')'))
    {
        rest = inner.trim();
    } else if let (Some(short), Some(specifier)) = (name.strip_suffix('('), rest.strip_suffix(')'))
    {
        name = short.trim_end();
        rest = specifier.trim_end();
    }
    if name.is_empty() {
        return None;
    }
    Some(PackageRef {
        ecosystem: Ecosystem::PyPI,
        // The registry identity used by all ThreatDb indices (PEP 503
        // separator-run folding included).
        name: threatdb::canonical_package_name(Ecosystem::PyPI, name),
        alias: None,
        // An exact pin stays exact and a range is resolved or excluded properly
        // instead of being dropped.
        version: VersionIntent::from_pep440_specifier(rest),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `name`, `name==1.0` or `name ^1` for each package.
    fn names(command: &str) -> Vec<String> {
        let mut words = command.split(' ').map(str::to_string);
        let program = words.next().unwrap();
        let mut packages = Vec::new();
        extract(&program, &words.collect::<Vec<_>>(), &mut packages);
        packages
            .iter()
            .map(|package| match &package.version {
                VersionIntent::Unspecified => package.name.clone(),
                VersionIntent::Exact(version) => format!("{}=={version}", package.name),
                version => format!("{} {}", package.name, version.as_version_str().unwrap()),
            })
            .collect()
    }

    #[test]
    fn every_way_to_fetch_a_package_is_read() {
        for (command, expected) in [
            ("pip install a b==1.2", "a b==1.2"),
            ("pip3.12 install a", "a"),
            ("pip -q install a", "a"),
            ("pip download a", "a"),
            ("pip wheel a -w dist", "a"),
            ("python -m pip install a", "a"),
            ("python3.12 -Im pip install a", "a"),
            ("python3 -W ignore -mpip install a", "a"),
            ("py -3.12 -m pip install a", "a"),
            ("python -m pipx run a", "a"),
            ("uv pip install a", "a"),
            ("uv pip install --no-binary b a", "a"),
            ("uv pip install -e ./b --cert c.pem a", "a"),
            ("uv add --no-binary a", "a"),
            ("uv add --prerelease-package b=allow a", "a"),
            ("uv tool install -e a", "a"),
            ("uvx --no-binary a", "a"),
            ("uv --project web add a>=2 b", "a >=2 b"),
            ("uv tool install a --with b,c", "b c a"),
            ("uv tool install a@1.2", "a==1.2"),
            ("uv tool run --from a==1.2 b", "a==1.2"),
            ("uvx a@latest b", "a"),
            ("uvx --with b a c", "b a"),
            (
                "uv run --with a,b>=1,<2 --with=c app.py --with d",
                "a b >=1,<2 c",
            ),
            ("pipx install a b", "a b"),
            ("pipx run --spec a==1.2 b", "a==1.2"),
            ("pipx run a b", "a"),
            ("pipx inject env a b", "a b"),
            ("pipx runpip env install a", "a"),
            ("poetry add a@^2.0 b@1.5 c[x]", "a ^2.0 b==1.5 c"),
            ("poetry add --group dev a", "a"),
            ("poetry self add a", "a"),
            ("pdm add -G dev a", "a"),
            ("pdm add -dG lint a", "a"),
            ("pipenv install a --python 3.12", "a"),
            ("rye add a --features x", "a"),
            ("uv run pip install a", "a"),
            ("poetry run python -m pip install a", "a"),
            ("pipenv run pip install a", "a"),
            ("rye run pip install a", "a"),
            ("uv run -m pip install a", "a"),
            ("uv run --script --with a app.py", "a"),
        ] {
            assert_eq!(names(command).join(" "), expected, "{command}");
        }
    }

    #[test]
    fn programs_that_start_each_other_do_not_exhaust_the_stack() {
        let command = format!("{}pip install a", "uv run python -m uv run ".repeat(50_000));
        assert_eq!(names(&command), ["a"]);
    }

    #[test]
    fn nothing_else_is_taken_for_a_package() {
        for command in [
            "pip install -r requirements.txt",
            "pip install -Ur requirements.txt",
            "pip install -e mypackage",
            "pip install .",
            "pip install --group dev",
            "pip list",
            "pip uninstall a",
            "python app.py -m pip install a",
            "python -c pip install a",
            "python -m http.server install a",
            "uv python install 3.12",
            "uv sync --group dev",
            "uv run pytest --with a",
            "uv run app.py install a",
            "uvx python@3.12",
            "uvx --from git+https://example.com/a.git a",
            "pipx run https://example.com/a.py",
            "pipx list",
            "poetry install --with dev",
            "poetry add ./a",
            "poetry add git+https://example.com/a.git",
            "rye add a --git https://example.com/a.git",
        ] {
            assert_eq!(names(command), [""; 0], "{command}");
        }
    }

    #[test]
    fn the_value_of_an_option_is_no_package() {
        let mut checked = 0;
        for (program, subcommand, grammar) in [
            ("pip", "install", &PIP),
            ("uv", "pip install", &UV),
            ("uv", "add", &UV),
            ("pipx", "install", &PIPX),
            ("poetry", "add", &POETRY),
            ("pdm", "add", &PDM),
            ("pipenv", "install", &PIPENV),
            ("rye", "add", &RYE),
        ] {
            let letters = grammar.short.chars().map(|letter| format!("-{letter}"));
            for option in grammar
                .long
                .iter()
                .map(|name| name.to_string())
                .chain(letters)
                .chain(["--publish-token".to_string()])
            {
                // These name a package, or the source of the one beside them.
                if matches!(
                    option.as_str(),
                    "--preinstall" | "--extra-requirement" | "--git" | "--path" | "--url"
                ) {
                    continue;
                }
                let command = format!("{program} {subcommand} {option} value a");
                assert_eq!(names(&command), ["a"], "{command}");
                checked += 1;
            }
        }
        assert!(checked > 200);
        // pip accepts an abbreviation when only one option begins like it.
        assert_eq!(names("pip install --upgrade-s eager a"), ["a"]);
        assert_eq!(names("pip install --upg a"), ["a"]);
    }
}
