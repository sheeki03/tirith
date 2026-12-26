//! The single npm-family command grammar.
//!
//! Every consumer that needs to know "which npm-family launcher is this, what
//! is it doing, and which packages does it name" goes through this module.
//! Before C13 the grammar existed four times over with four different coverage
//! sets, and a form one copy missed was a form that reached a user unanalyzed:
//! the threat-intelligence extractor knew `install|i|add` and `npx` but not
//! `npm exec|x`, `pnpm exec|dlx`, `yarn dlx`, `bun x`, `bunx` or `pnpx`; the
//! repository-hook scanner knew the exec family only as an opaque string set
//! with no package identity; the Web3 runner grammar was the most complete but
//! was private and tool-specific.
//!
//! This module owns the LEXICAL layer only: launcher identity (including
//! platform executable suffixes), the subcommand/alias tables, the
//! value-taking option tables, the runner-option-versus-child boundary, and
//! package-spec parsing. Resolution semantics (which binary a project-local
//! `node_modules/.bin` entry actually is, whether a config layer is trusted,
//! whether an argument is statically bound) stay with their owners; this
//! module deliberately answers no question that needs the filesystem or a
//! policy.

use crate::rules::threatintel::PackageRef;
use crate::threatdb::Ecosystem;
use crate::tokenize::{Segment, ShellType};
use crate::version_intent::VersionIntent;

/// Hard cap on the explicit packages one invocation contributes.
///
/// This is a memory bound, NOT a detection window. Set low it becomes an
/// evasion primitive: padding a line with filler names until the real operand
/// falls off the end costs an attacker nothing, and the cap is per invocation
/// so it never bounded total work anyway (`npm i a...; npm i b...` doubles it).
/// It is therefore set far above any command a human writes, and every security
/// consumer MUST surface [`NpmInvocation::truncated`] rather than reporting a
/// truncated assessment as a complete one.
pub const MAX_PACKAGES_PER_INVOCATION: usize = 256;

/// How many leading positionals may precede the real subcommand.
///
/// The first positional is not always the subcommand. yarn spells several
/// installs behind a prefix word (`yarn global add`, `yarn workspace <name>
/// add`, `yarn workspaces foreach add`), and ANY manager can be handed a
/// value-carrying global option this grammar does not know, which shifts the
/// subcommand one token to the right. Pre-C13 the threat-intelligence extractor
/// scanned every argument for an install verb and caught all of these, so
/// stopping at the first positional would narrow coverage; this bound restores
/// them without walking an unbounded command line.
const MAX_SUBCOMMAND_PREFIX_WORDS: usize = 3;

/// How many readings of the subcommand are followed. Each needs an option that
/// npm versions read differently, so a real command has one or two. More than
/// this sets [`NpmInvocation::truncated`].
const MAX_SUBCOMMAND_READINGS: usize = 8;

/// The package manager behind a launcher word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NpmManager {
    Npm,
    Pnpm,
    Yarn,
    Bun,
}

/// A launcher word, after wrapper resolution and executable-suffix stripping.
/// `npx`, `pnpx` and `bunx` are separate variants rather than
/// `(manager, subcommand)` pairs because they carry their operation in the
/// launcher itself and take no subcommand token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NpmLauncher {
    Npm,
    Npx,
    Pnpm,
    Pnpx,
    Yarn,
    Bun,
    Bunx,
}

impl NpmLauncher {
    /// Resolve a normalized launcher basename. The caller must already have
    /// stripped wrappers, the directory prefix and any executable suffix; use
    /// [`launcher_basename`] for that.
    pub fn from_basename(name: &str) -> Option<Self> {
        Some(match name {
            "npm" => NpmLauncher::Npm,
            "npx" => NpmLauncher::Npx,
            "pnpm" => NpmLauncher::Pnpm,
            "pnpx" => NpmLauncher::Pnpx,
            "yarn" => NpmLauncher::Yarn,
            "bun" => NpmLauncher::Bun,
            "bunx" => NpmLauncher::Bunx,
            _ => return None,
        })
    }

    pub fn manager(self) -> NpmManager {
        match self {
            NpmLauncher::Npm | NpmLauncher::Npx => NpmManager::Npm,
            NpmLauncher::Pnpm | NpmLauncher::Pnpx => NpmManager::Pnpm,
            NpmLauncher::Yarn => NpmManager::Yarn,
            NpmLauncher::Bun | NpmLauncher::Bunx => NpmManager::Bun,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            NpmLauncher::Npm => "npm",
            NpmLauncher::Npx => "npx",
            NpmLauncher::Pnpm => "pnpm",
            NpmLauncher::Pnpx => "pnpx",
            NpmLauncher::Yarn => "yarn",
            NpmLauncher::Bun => "bun",
            NpmLauncher::Bunx => "bunx",
        }
    }

    /// Launchers that carry their operation in the launcher word. They take no
    /// subcommand, so option parsing starts at the first argument.
    fn implicit_operation(self) -> Option<NpmOperation> {
        match self {
            // `npx`, `pnpx` and `bunx` all fetch a package on demand and run
            // its entrypoint. `pnpx` is pnpm's deprecated spelling of
            // `pnpm dlx`; it behaves identically here.
            NpmLauncher::Npx | NpmLauncher::Pnpx | NpmLauncher::Bunx => Some(NpmOperation::Exec),
            _ => None,
        }
    }
}

/// What the invocation does. The distinction that matters for security is
/// whether a package name on the command line becomes bytes fetched from a
/// registry, so a locally-resolved exec is a separate variant from a
/// fetch-and-run exec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NpmOperation {
    /// Adds packages to the project: `npm install|i|add`, `pnpm add|install|i`,
    /// `yarn add|install`, `bun add|install|i`.
    Install,
    /// Fetches a package on demand and runs its entrypoint: `npx`, `pnpx`,
    /// `bunx`, `npm exec|x`, `pnpm dlx`, `yarn dlx`, `bun x`.
    Exec,
    /// Runs an already-installed local binary: `pnpm exec`, `yarn exec`,
    /// `bun exec`. No package identity is named, so none is inferred.
    LocalExec,
    /// Runs a `package.json` script. The target is manifest indirection, never
    /// a package name, and this grammar does not read `package.json`.
    RunScript,
    /// A recognized launcher doing something this grammar does not model.
    Other,
}

/// The child command a runner hands control to, plus every token after it.
/// Once the entrypoint is located, its arguments belong to the child and are
/// never reconsidered as runner options or package specs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpmChild {
    pub command: String,
    pub args: Vec<String>,
}

/// One parsed npm-family invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpmInvocation {
    pub launcher: NpmLauncher,
    pub operation: NpmOperation,
    /// The subcommand token that selected the operation, when one was written.
    /// `None` for `npx`/`pnpx`/`bunx`, which carry the operation in the
    /// launcher.
    pub subcommand: Option<String>,
    /// Every package the command names, in written order, de-duplicated and
    /// bounded by [`MAX_PACKAGES_PER_INVOCATION`].
    pub explicit_packages: Vec<PackageRef>,
    pub child: Option<NpmChild>,
    /// True when the package list was cut at the cap, or the options allow more
    /// readings of the subcommand than are followed. The list is still a
    /// deterministic prefix; the flag exists so a consumer can say the
    /// assessment is partial instead of pretending it is complete.
    pub truncated: bool,
}

impl NpmInvocation {
    pub fn manager(&self) -> NpmManager {
        self.launcher.manager()
    }

    /// Whether this invocation fetches a package from a registry and executes
    /// it in one step. `pnpm exec` and `yarn exec` run something already on
    /// disk and are deliberately excluded.
    pub fn fetches_remote_package(&self) -> bool {
        self.operation == NpmOperation::Exec
    }

    /// A stable human label for the runner: the launcher word, plus the
    /// subcommand when one was written (`npx`, `npm exec`, `pnpm dlx`).
    pub fn runner_label(&self) -> String {
        match &self.subcommand {
            Some(sub) => format!("{} {}", self.launcher.as_str(), sub),
            None => self.launcher.as_str().to_string(),
        }
    }
}

/// Return a normalized package-manager launcher name. Both path separators are
/// accepted deliberately: commands can arrive from copied cross-platform
/// snippets, and PowerShell accepts `/` as well as `\` in executable paths.
/// Windows launcher suffixes are stripped only at the final path component.
pub(crate) fn launcher_basename(command: &str, shell: ShellType) -> String {
    let normalized = crate::rules::command::normalize_shell_token(command.trim(), shell);
    let basename = normalized
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(normalized.as_str())
        .to_ascii_lowercase();

    for suffix in [".exe", ".cmd", ".bat", ".com", ".ps1"] {
        if let Some(stem) = basename.strip_suffix(suffix) {
            return stem.to_string();
        }
    }
    basename
}

/// Whether a normalized command word is an npm-family launcher. Used by the
/// Web3 runner grammar to detect a runner nested inside another runner.
pub fn is_package_runner_name(value: &str) -> bool {
    NpmLauncher::from_basename(value).is_some()
}

/// Parse one tokenized shell segment. Resolves `sudo` / `env -S` / `command` /
/// absolute-path wrappers through the same resolver the URL and command rules
/// use, then normalizes every argument for the selected shell.
pub fn parse_segment(segment: &Segment, shell: ShellType) -> Option<NpmInvocation> {
    let (command, args) = crate::extract::resolve_wrapped_command_for_shell(segment, shell)?;
    let launcher = NpmLauncher::from_basename(&launcher_basename(&command, shell))?;
    let args: Vec<String> = args
        .iter()
        .map(|arg| crate::rules::command::normalize_shell_token(arg, shell))
        .collect();
    Some(parse_resolved(launcher, &args))
}

/// Parse every npm-family invocation in a raw command line, including the
/// bodies of statically visible executable substitutions.
pub fn parse_input(input: &str, shell: ShellType) -> Vec<NpmInvocation> {
    let mut out = Vec::new();
    let execution_view = crate::extract::shell_execution_view(input, shell);
    for segment in crate::tokenize::tokenize(execution_view.as_ref(), shell) {
        if let Some(invocation) = parse_segment(&segment, shell) {
            out.push(invocation);
        }
    }
    out
}

/// Parse an invocation whose launcher and arguments are already resolved and
/// normalized. This is the seam repository-hook scanning uses, because it has
/// already run its own wrapper resolution and must not run a second one.
pub fn parse_resolved(launcher: NpmLauncher, args: &[String]) -> NpmInvocation {
    parse_with_package_words(launcher, args).0
}

/// What a package manager does with one word of its command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NpmWord {
    /// It can name a package.
    Package,
    /// A value that connects to no host: of an option (`--fetch-timeout 60000`),
    /// or the new version of the project itself (`npm version 1.2.3`).
    Setting,
    /// The value of an option that names a host, such as `--proxy`.
    Address,
    Other,
}

/// The role of every argument of a package manager, for a caller that looks for
/// network destinations among them.
pub(crate) fn npm_word_roles(launcher: NpmLauncher, args: &[String]) -> Vec<NpmWord> {
    let (invocation, package_words) = parse_with_package_words(launcher, args);
    let mut roles = vec![NpmWord::Other; args.len()];
    for index in package_words {
        roles[index] = NpmWord::Package;
    }
    let subcommand = invocation.subcommand.as_deref().unwrap_or_default();
    let subcommand_at = args.iter().position(|word| word == subcommand);
    // The words behind the command belong to it.
    let child_args = invocation.child.map_or(0, |child| child.args.len());
    for index in 1..args.len() - child_args {
        let (before, word) = (&args[index - 1], &args[index]);
        if is_setting(launcher, before, word) {
            roles[index] = NpmWord::Setting;
        }
        if names_host(before) {
            roles[index] = NpmWord::Address;
            continue;
        }
        if subcommand_at.is_none_or(|at| index <= at) {
            continue;
        }
        match subcommand {
            "version" | "verison" if is_version_number(word) => roles[index] = NpmWord::Setting,
            "update" | "up" | "upgrade" | "uninstall" | "remove" | "rm" | "ls" | "list" | "why"
            | "explain" | "outdated"
                if !word.starts_with('-') && roles[index] == NpmWord::Other =>
            {
                roles[index] = NpmWord::Package;
            }
            _ => {}
        }
    }
    roles
}

/// Whether the word behind this option is an address.
fn names_host(option: &str) -> bool {
    option.starts_with('-')
        && matches!(
            split_option(option),
            ("registry" | "reg" | "proxy" | "https-proxy", None)
        )
}

/// `1.2.3`, also with a leading `v`, a pre-release or build data. An address
/// has four numbers.
fn is_version_number(word: &str) -> bool {
    let word = word.strip_prefix('v').unwrap_or(word);
    let numbers = word.split(['-', '+']).next().unwrap_or_default();
    numbers.split('.').count() == 3
        && numbers
            .split('.')
            .all(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether every npm version takes `word` as the value of `option`, and the
/// value names no host. `//host/share` is a network path on Windows.
fn is_setting(launcher: NpmLauncher, option: &str, word: &str) -> bool {
    let (name, attached) = split_option(option);
    option.starts_with('-')
        && launcher.manager() == NpmManager::Npm
        && attached.is_none()
        && !word.starts_with("//")
        && !names_host(option)
        && (npm_option_reading(launcher, name) == OptionReading::Value
            || (NPM_NEWER_VALUE_OPTIONS.contains(&name) && is_plain_setting(word)))
}

/// The invocation, and the index of every argument that was read as a package.
fn parse_with_package_words(launcher: NpmLauncher, args: &[String]) -> (NpmInvocation, Vec<usize>) {
    let mut package_words = Vec::new();
    let mut invocation = NpmInvocation {
        launcher,
        operation: NpmOperation::Other,
        subcommand: None,
        explicit_packages: Vec::new(),
        child: None,
        truncated: false,
    };

    if let Some(operation) = launcher.implicit_operation() {
        invocation.operation = operation;
        parse_body(
            launcher,
            args,
            0,
            operation,
            &mut invocation,
            &mut package_words,
        );
        return (invocation, package_words);
    }

    let (subcommands, truncated) = resolve_subcommands(launcher, args);
    invocation.truncated = truncated;
    // The first reading names the invocation. The packages of all readings are
    // kept, because only the installed npm version can tell them apart.
    if let Some((_, word, operation)) = subcommands.first() {
        invocation.subcommand = Some(word.clone());
        invocation.operation = *operation;
    }
    for (index, _, operation) in subcommands {
        parse_body(
            launcher,
            args,
            index + 1,
            operation,
            &mut invocation,
            &mut package_words,
        );
    }

    (invocation, package_words)
}

fn parse_body(
    launcher: NpmLauncher,
    args: &[String],
    start: usize,
    operation: NpmOperation,
    invocation: &mut NpmInvocation,
    package_words: &mut Vec<usize>,
) {
    match operation {
        NpmOperation::Install => {
            parse_install_body(launcher, args, start, invocation, package_words)
        }
        NpmOperation::Exec => parse_exec_body(launcher, args, start, invocation, package_words),
        NpmOperation::LocalExec | NpmOperation::RunScript => {
            if invocation.child.is_none() {
                if let Some(index) = first_positional_index(launcher, args, start) {
                    invocation.child = Some(NpmChild {
                        command: args[index].clone(),
                        args: args[index + 1..].to_vec(),
                    });
                }
            }
        }
        NpmOperation::Other => {}
    }
}

/// Locate the token that selects the operation, plus the operation it selects.
///
/// Returns the first positional whose word maps to a modelled operation, so a
/// prefix word cannot hide an install behind it. An npm option that may or may
/// not take the next word gives two readings, and then there is one entry per
/// reading that differs. Falls back to the first positional when nothing within
/// [`MAX_SUBCOMMAND_PREFIX_WORDS`] resolves, so an unmodelled invocation still
/// reports the subcommand it was written with. The flag says that there were
/// more than [`MAX_SUBCOMMAND_READINGS`].
fn resolve_subcommands(
    launcher: NpmLauncher,
    args: &[String],
) -> (Vec<(usize, String, NpmOperation)>, bool) {
    let mut found = Vec::new();
    let mut first: Option<(usize, String)> = None;
    // The fewest prefix words with which a reading gets to each argument.
    let mut reached: Vec<Option<usize>> = vec![None; args.len() + 2];
    let reach = |reached: &mut Vec<Option<usize>>, index: usize, prefix_words: usize| {
        let best = reached[index].map_or(prefix_words, |old| old.min(prefix_words));
        reached[index] = Some(best);
    };
    reach(&mut reached, 0, 0);
    for index in 0..args.len() {
        let Some(prefix_words) = reached[index] else {
            continue;
        };
        let arg = args[index].as_str();
        let word = if ends_options(launcher, arg) {
            None
        } else if arg.starts_with('-') {
            attached_command_word(launcher, arg).map(|(word, _)| word)
        } else {
            Some(arg)
        };
        let Some(word) = word else {
            let (next, after_next) = option_steps(launcher, args, index);
            if next {
                reach(&mut reached, index + 1, prefix_words);
            }
            if after_next {
                reach(&mut reached, index + 2, prefix_words);
            }
            continue;
        };
        let word = word.to_ascii_lowercase();
        let operation = operation_for(launcher, &word);
        if operation != NpmOperation::Other {
            if found.len() == MAX_SUBCOMMAND_READINGS {
                return (found, true);
            }
            found.push((index, word, operation));
            continue;
        }
        if first.is_none() {
            first = Some((index, word));
        }
        if prefix_words < MAX_SUBCOMMAND_PREFIX_WORDS {
            reach(&mut reached, index + 1, prefix_words + 1);
        }
    }
    if found.is_empty() {
        found.extend(first.map(|(index, word)| (index, word, NpmOperation::Other)));
    }
    (found, false)
}

/// Map a launcher plus its subcommand token to an operation. Subcommand
/// spellings are kept in one table so no consumer has to guess that `bun x` is
/// `npm exec` and `pnpm exec` is not.
fn operation_for(launcher: NpmLauncher, subcommand: &str) -> NpmOperation {
    match (launcher, subcommand) {
        // `ci` / `clean-install` install the whole lockfile and name no
        // package, but they are still installs. The historical misspelling
        // aliases install exactly as `install` does, so omitting them would let
        // one extra keystroke (`npm isntall evil`) buy an unanalyzed install.
        // The list is the one `crate::repo_hooks` already treats as an install
        // for lifecycle-script purposes; the two tables must not disagree about
        // what an install is. The `*-test` family installs first and then runs
        // `npm test`, so it belongs here too. npm also accepts a short form of
        // a subcommand when it is unique (`npm exe`, and `npm ad` since npm 12).
        (
            NpmLauncher::Npm,
            "install" | "i" | "in" | "ins" | "inst" | "insta" | "instal" | "isnt" | "isnta"
            | "isntal" | "isntall" | "add" | "ad" | "ci" | "clean-install" | "ic" | "install-clean"
            | "isntall-clean" | "install-test" | "install-t" | "install-te" | "install-tes" | "it"
            | "install-ci-test" | "cit" | "clean-install-test" | "sit",
        ) => NpmOperation::Install,
        (NpmLauncher::Npm, "exec" | "exe" | "x") => NpmOperation::Exec,
        (NpmLauncher::Npm, "run" | "run-script") => NpmOperation::RunScript,

        (NpmLauncher::Pnpm, "add" | "install" | "i") => NpmOperation::Install,
        (NpmLauncher::Pnpm, "dlx") => NpmOperation::Exec,
        // `pnpm exec` runs a binary already present in the project's
        // `node_modules/.bin`; it never fetches, so its first positional is not
        // a package name.
        (NpmLauncher::Pnpm, "exec") => NpmOperation::LocalExec,
        (NpmLauncher::Pnpm, "run" | "run-script") => NpmOperation::RunScript,

        (NpmLauncher::Yarn, "add" | "install") => NpmOperation::Install,
        (NpmLauncher::Yarn, "dlx") => NpmOperation::Exec,
        (NpmLauncher::Yarn, "exec") => NpmOperation::LocalExec,
        (NpmLauncher::Yarn, "run" | "run-script") => NpmOperation::RunScript,

        (NpmLauncher::Bun, "add" | "install" | "i") => NpmOperation::Install,
        (NpmLauncher::Bun, "x") => NpmOperation::Exec,
        (NpmLauncher::Bun, "exec") => NpmOperation::LocalExec,
        (NpmLauncher::Bun, "run") => NpmOperation::RunScript,

        _ => NpmOperation::Other,
    }
}

fn parse_install_body(
    launcher: NpmLauncher,
    args: &[String],
    start: usize,
    invocation: &mut NpmInvocation,
    package_words: &mut Vec<usize>,
) {
    let mut index = start;
    while index < args.len() {
        let mut arg = args[index].as_str();
        if arg.starts_with('-') {
            if install_option_takes_value(launcher, args, index) {
                index += 1;
            }
            let Some((word, _)) = attached_command_word(launcher, arg) else {
                index += 1;
                continue;
            };
            arg = word;
        }
        // Registry identity only exists for a registry spec. A URL, a relative
        // path or an absolute path selects bytes that never pass through a
        // package name.
        if arg.contains("://") || arg.starts_with('.') || arg.starts_with('/') {
            index += 1;
            continue;
        }
        if let Some(package) = parse_npm_package_spec(arg) {
            package_words.push(index);
            push_package(invocation, package);
        }
        index += 1;
    }
}

/// Parse the body of a fetch-and-run invocation.
///
/// The runner boundary is the load-bearing part. Options belong to the runner
/// only until the first positional or an explicit `--`; from there every token
/// is the child's. `npx --package foo bar --package baz` therefore names one
/// package (`foo`), runs `bar`, and hands the second `--package baz` to `bar`.
/// `npm exec` is different: npm reads its options everywhere before `--`, so
/// `npm --package foo exec bar` and `npm exec bar --package foo` both fetch
/// `foo`.
///
/// An option can have two readings (see [`OptionReading`]). All of them are
/// followed in one pass over the arguments, and every package that one of them
/// fetches is reported.
fn parse_exec_body(
    launcher: NpmLauncher,
    args: &[String],
    start: usize,
    invocation: &mut NpmInvocation,
    package_words: &mut Vec<usize>,
) {
    let npm_exec = launcher == NpmLauncher::Npm;
    let npx = launcher == NpmLauncher::Npx;
    let mut reads_past_command = npm_exec;
    // Readings that get to each argument, by [package named][command passed].
    let mut reached = vec![[[false; 2]; 2]; args.len() + 2];
    reached[if npm_exec { 0 } else { start }][0][0] = true;
    let mut named_packages: Vec<(usize, &str)> = Vec::new();
    // Words that are the command and, without `--package`, also the package.
    let mut command_packages: Vec<(usize, &str)> = Vec::new();
    let mut child: Option<(usize, &str)> = None;
    let mut ends_unnamed = false;
    let mut found_command = |at: usize, word, named: usize| {
        if child.is_none_or(|(first, _)| at < first) {
            child = Some((at, word));
        }
        if named == 0 {
            command_packages.push((at, word));
        }
    };

    for index in 0..args.len() {
        let arg = args[index].as_str();
        let next = args.get(index + 1).map(String::as_str);
        for (named, passed) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
            if !reached[index][named][passed] {
                continue;
            }
            let before_subcommand = index < start;
            let ends_options = ends_options(launcher, arg);
            if before_subcommand && (ends_options || !arg.starts_with('-')) {
                // Behind `npm -- exec` npm reads no options, so `--package`
                // cannot replace the command.
                ends_unnamed |= ends_options && named == 0;
                reached[index + 1][named][passed] = true;
                continue;
            }

            if ends_options || !arg.starts_with('-') {
                let at = index + usize::from(ends_options);
                if let (Some(word), 0) = (args.get(at), passed) {
                    found_command(at, word.as_str(), named);
                }
                if reads_past_command && !ends_options {
                    reached[index + 1][named][1] = true;
                } else {
                    ends_unnamed |= named == 0;
                }
                continue;
            }

            if let Some(spec) = attached_package_spec(launcher, arg) {
                let is_named = names_package(spec);
                if is_named {
                    named_packages.push((index, spec));
                }
                reached[index + 1][named | usize::from(is_named)][passed] = true;
                // Only older npx versions read `-pNAME` as a package. Today the
                // command word behind it is the package.
                if !is_glued_package(launcher, arg) {
                    continue;
                }
            }
            // npx puts `--` in front of the command. npm takes it as the value
            // of `--browser` and reads the options behind the command as well.
            reads_past_command |= npx && split_option(arg) == ("browser", None);
            let reading = option_reading(launcher, arg, next);
            if reading == OptionReading::Package {
                if let Some(spec) = next.filter(|spec| names_package(spec)) {
                    named_packages.push((index + 1, spec));
                    reached[index + 2][1][passed] = true;
                    continue;
                }
            }
            if let (Some((word, certain)), false, 0) = (
                attached_command_word(launcher, arg),
                before_subcommand,
                passed,
            ) {
                found_command(index, word, named);
                reached[index + 1][named][1] = true;
                if certain {
                    continue;
                }
            }
            let (to_next, to_after_next) = option_steps(launcher, args, index);
            if to_next {
                reached[index + 1][named][passed] = true;
            }
            if to_after_next {
                reached[index + 2][named][passed] = true;
                // npx writes `--reg=NAME` as two words. A value that begins
                // with a dash is only the first of them.
                if let (true, Some(word), 0) = (npx, next.and_then(npx_shorthand_value), passed) {
                    found_command(index + 1, word, named);
                    reached[index + 2][named][1] = true;
                }
            }
            if npx
                && matches!(
                    reading,
                    OptionReading::Either | OptionReading::SwitchNpxStepsOver
                )
                && !arg.contains('=')
                && next.is_some_and(|word| !word.starts_with('-'))
            {
                reached[index + 2][named][1] = true;
            }
        }
    }
    ends_unnamed |= reached[args.len()..]
        .iter()
        .any(|readings| readings[0][0] || readings[0][1]);

    // `npm exec tsc --package typescript` fetches only `typescript`.
    if npm_exec && !ends_unnamed {
        command_packages.clear();
    }
    named_packages.append(&mut command_packages);
    named_packages.sort_by_key(|(index, _)| *index);
    for (index, spec) in named_packages {
        if let Some(package) = parse_runner_package_spec(spec) {
            package_words.push(index);
            push_package(invocation, package);
        }
    }
    if let (None, Some((index, command))) = (&invocation.child, child) {
        invocation.child = Some(NpmChild {
            command: command.to_string(),
            args: args[index + 1..].to_vec(),
        });
    }
}

/// Index of the first token that is not a runner option or an option value,
/// starting at `from`.
fn first_positional_index(launcher: NpmLauncher, args: &[String], from: usize) -> Option<usize> {
    let mut index = from;
    while index < args.len() {
        let arg = args[index].as_str();
        if ends_options(launcher, arg) {
            return (index + 1 < args.len()).then_some(index + 1);
        }
        if !arg.starts_with('-') {
            return Some(index);
        }
        let (to_next, _) = option_steps(launcher, args, index);
        index += if to_next { 1 } else { 2 };
    }
    None
}

/// `--`. npm reads a longer run of dashes in the same way.
fn ends_options(launcher: NpmLauncher, arg: &str) -> bool {
    arg == "--"
        || (launcher.manager() == NpmManager::Npm
            && arg.len() > 2
            && arg.bytes().all(|byte| byte == b'-'))
}

/// Explicit package forms accepted with the value attached. `-p` is npx's
/// package shorthand; under `npm exec` the same short option means
/// `--parseable`, so it is deliberately not read as a package there.
fn attached_package_spec(launcher: NpmLauncher, arg: &str) -> Option<&str> {
    if is_glued_package(launcher, arg) {
        return arg.strip_prefix("-p");
    }
    if launcher.manager() != NpmManager::Npm {
        return arg
            .strip_prefix("--package=")
            .filter(|_| launcher_accepts_package_option(launcher));
    }
    let (name, value) = split_option(arg);
    value.filter(|_| npm_option_reading(launcher, name) == OptionReading::Package)
}

/// `-pNAME`, which npx read as a package up to npm 6. npm takes one dash for
/// two, so `-parseable` and `-prefer-online` are ordinary options.
fn is_glued_package(launcher: NpmLauncher, arg: &str) -> bool {
    launcher == NpmLauncher::Npx
        && !arg.starts_with("--")
        && arg
            .strip_prefix("-p")
            .is_some_and(|spec| !spec.is_empty() && !spec.starts_with('='))
        && !is_npm_option_name(split_option(arg).0)
}

fn names_package(spec: &str) -> bool {
    !spec.is_empty() && !spec.starts_with('-')
}

/// Launchers whose fetch-and-run mode accepts `--package`. `bunx` and `bun x`
/// have no such option: their first positional is always the package.
fn launcher_accepts_package_option(launcher: NpmLauncher) -> bool {
    matches!(
        launcher,
        NpmLauncher::Npm
            | NpmLauncher::Npx
            | NpmLauncher::Pnpm
            | NpmLauncher::Pnpx
            | NpmLauncher::Yarn
    )
}

/// What an option does to the word behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OptionReading {
    /// The value, attached or in the next word, names a package.
    Package,
    /// The next word is the value.
    Value,
    /// The next word keeps its own meaning.
    Switch,
    /// The same, but `npx` steps over the next word when it looks for the end
    /// of its own options. `npx --no-color A --package=B C` runs `A` from `B`.
    SwitchNpxStepsOver,
    /// npm does not know the option, or not every npm version reads it in the
    /// same way: both readings are possible.
    Either,
}

// npm accepts every config key as an option of every command. The tables below
// are npm's own definitions (`@npmcli/config/lib/definitions`), compared across
// npm 10.8 to 12.2 and grouped by what `nopt` does with the next word. Names
// are written without dashes because npm takes `-name` for `--name`.

/// Options with a value.
const NPM_VALUE_OPTIONS: &[&str] = &[
    "cache",
    "cache-max",
    "cache-min",
    "cafile",
    "call",
    "diff-dst-prefix",
    "diff-src-prefix",
    "diff-unified",
    "editor",
    "fetch-retries",
    "fetch-retry-factor",
    "fetch-retry-maxtimeout",
    "fetch-retry-mintimeout",
    "fetch-timeout",
    "git",
    "globalconfig",
    "heading",
    "init-author-email",
    "init-author-name",
    "init-license",
    "init-module",
    "init-version",
    "init.author.email",
    "init.author.name",
    "init.license",
    "init.module",
    "init.version",
    "logs-max",
    "maxsockets",
    "message",
    "pack-destination",
    "prefix",
    "preid",
    "provenance-file",
    "registry",
    "save-prefix",
    "scope",
    "searchexclude",
    "searchlimit",
    "searchopts",
    "searchstaleness",
    "shell",
    "tag",
    "tag-version-prefix",
    "umask",
    "user-agent",
    "userconfig",
    "viewer",
];

/// Options with a value and more than one accepted type. `--no-NAME` can still
/// take the next word.
const NPM_MULTI_TYPE_VALUE_OPTIONS: &[&str] = &[
    "_auth",
    "access",
    "also",
    "audit-level",
    "auth-type",
    "before",
    "browser",
    "ca",
    "cert",
    "cidr",
    "cpu",
    "depth",
    "diff",
    "expect-result-count",
    "https-proxy",
    "include",
    "init-author-url",
    "init.author.url",
    "install-strategy",
    "key",
    "libc",
    "local-address",
    "location",
    "lockfile-version",
    "loglevel",
    "logs-dir",
    "node-options",
    "noproxy",
    "omit",
    "only",
    "os",
    "otp",
    "proxy",
    "replace-registry-host",
    "sbom-format",
    "sbom-type",
    "script-shell",
    "which",
    "workspace",
];

/// Options with a value that npm 10 does not know. It reads them as a switch
/// and the next word as the command.
const NPM_NEWER_VALUE_OPTIONS: &[&str] = &[
    "allow-directory",
    "allow-file",
    "allow-git",
    "allow-remote",
    "allow-scripts",
    "edit-dir",
    "expires",
    "extension-file",
    "global-ignore-file",
    "init-type",
    "min-release-age",
    "min-release-age-exclude",
    "name",
    "node-gyp",
    "orgs",
    "orgs-permission",
    "packages",
    "packages-and-scopes-permission",
    "password",
    "patches-dir",
    "scopes",
    "to",
    "token-description",
];

const NPM_SWITCHES: &[&str] = &[
    "all",
    "allow-same-version",
    "audit",
    "bin-links",
    "color",
    "commit-hooks",
    "description",
    "dev",
    "diff-ignore-all-space",
    "diff-name-only",
    "diff-no-prefix",
    "diff-text",
    "dry-run",
    "engine-strict",
    "expect-results",
    "force",
    "foreground-scripts",
    "format-package-lock",
    "fund",
    "git-tag-version",
    "global",
    "global-style",
    "if-present",
    "ignore-scripts",
    "include-staged",
    "include-workspace-root",
    "install-links",
    "json",
    "legacy-bundling",
    "legacy-peer-deps",
    "link",
    "long",
    "offline",
    "omit-lockfile-registry-resolved",
    "optional",
    "package-lock",
    "package-lock-only",
    "parseable",
    "prefer-dedupe",
    "prefer-offline",
    "prefer-online",
    "production",
    "progress",
    "provenance",
    "read-only",
    "rebuild-bundle",
    "save",
    "save-bundle",
    "save-dev",
    "save-exact",
    "save-optional",
    "save-peer",
    "save-prod",
    "sign-git-commit",
    "sign-git-tag",
    "strict-peer-deps",
    "strict-ssl",
    "timing",
    "unicode",
    "update-notifier",
    "usage",
    "version",
    "versions",
    "workspaces",
    "workspaces-update",
    "yes",
];

/// Switches that not every npm version knows. An unknown option is a switch too,
/// but `npx` steps over the word behind it.
const NPM_VERSION_DEPENDENT_SWITCHES: &[&str] = &[
    "allow-scripts-pending",
    "allow-scripts-pin",
    "allow-unused-patches",
    "bypass-2fa",
    "dangerously-allow-all-scripts",
    "ignore-existing",
    "ignore-extension",
    "ignore-patch-failures",
    "include-attestations",
    "init-private",
    "keep-edit-dir",
    "packages-all",
    "shrinkwrap",
    "strict-allow-scripts",
    "strict-npmrc",
];

/// Long shorthands that stand for a switch, or for an option with its value.
const NPM_SWITCH_SHORTHANDS: &[&str] = &[
    "dd",
    "ddd",
    "desc",
    "help",
    "iwr",
    "local",
    "porcelain",
    "quiet",
    "readonly",
    "silent",
    "verbose",
    "ws",
];

/// The one-letter shorthands. They can be written together (`-yq`).
const NPM_SHORT_OPTIONS: &str = "?BCDEHLOPSacdfghlmnpqsvwy";

/// Switches that only `npx` handles, and removes before npm reads the rest.
const NPX_SWITCHES: &[&str] = &[
    "always-spawn",
    "ignore-existing",
    "no-install",
    "shell-auto-fallback",
];

/// The name without its dashes, and the value behind `=`.
fn split_option(arg: &str) -> (&str, Option<&str>) {
    let body = arg.trim_start_matches('-');
    match body.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (body, None),
    }
}

/// Whether npm has an option or a long shorthand of exactly this name.
fn is_npm_option_name(name: &str) -> bool {
    matches!(name, "package" | "enjoy-by" | "reg")
        || [
            NPM_VALUE_OPTIONS,
            NPM_MULTI_TYPE_VALUE_OPTIONS,
            NPM_NEWER_VALUE_OPTIONS,
            NPM_SWITCHES,
            NPM_VERSION_DEPENDENT_SWITCHES,
            NPM_SWITCH_SHORTHANDS,
        ]
        .iter()
        .any(|names| names.contains(&name))
}

/// How npm or npx reads an option, by its name without dashes. The order is
/// that of `nopt`: exact names, shorthands, one-letter shorthands written
/// together, `no-`, and abbreviations.
fn npm_option_reading(launcher: NpmLauncher, name: &str) -> OptionReading {
    if launcher == NpmLauncher::Npx {
        match name {
            "p" => return OptionReading::Package,
            // npx removes these together with their value.
            "n" | "npm" | "node-arg" => return OptionReading::Value,
            // npm takes a browser name, but npx ends its options before it.
            "browser" => return OptionReading::Switch,
            _ if NPX_SWITCHES.contains(&name) => return OptionReading::Switch,
            _ => {}
        }
    }
    match name {
        "" => return OptionReading::Switch,
        "package" => return OptionReading::Package,
        "enjoy-by" | "reg" => return OptionReading::Value,
        "local" | "n" | "no" => return OptionReading::SwitchNpxStepsOver,
        _ => {}
    }
    if NPM_VALUE_OPTIONS.contains(&name) || NPM_MULTI_TYPE_VALUE_OPTIONS.contains(&name) {
        return OptionReading::Value;
    }
    if NPM_SWITCHES.contains(&name) || NPM_SWITCH_SHORTHANDS.contains(&name) {
        return OptionReading::Switch;
    }
    if NPM_VERSION_DEPENDENT_SWITCHES.contains(&name) {
        return OptionReading::SwitchNpxStepsOver;
    }
    if NPM_NEWER_VALUE_OPTIONS.contains(&name) {
        return OptionReading::Either;
    }
    if is_short_group(name) {
        let takes_value = |short: char| "CLcmw".contains(short);
        let mut from_last = name.chars().rev().map(takes_value);
        return match (from_last.next(), from_last.next()) {
            // In `-wc` the first option takes the second as its value.
            (Some(true), Some(true)) => OptionReading::Either,
            (Some(true), _) => OptionReading::Value,
            (_, None) => OptionReading::Switch,
            _ => OptionReading::SwitchNpxStepsOver,
        };
    }
    if let Some(negated) = negated_name(name) {
        // `--no-package NAME` still names a package.
        if negated == "package" {
            return OptionReading::Package;
        }
        let mut abbreviated = [
            NPM_VALUE_OPTIONS,
            NPM_MULTI_TYPE_VALUE_OPTIONS,
            NPM_SWITCHES,
        ]
        .into_iter()
        .flatten()
        .filter(|option| option.starts_with(negated));
        let only_match = abbreviated.next().filter(|_| abbreviated.next().is_none());
        return if NPM_MULTI_TYPE_VALUE_OPTIONS.contains(only_match.unwrap_or(&negated))
            || NPM_NEWER_VALUE_OPTIONS.contains(&negated)
        {
            OptionReading::Either
        } else {
            OptionReading::SwitchNpxStepsOver
        };
    }

    // An abbreviation of nothing but switches is a switch in every version. Any
    // other one depends on the names that the npm version knows.
    if begins_switch(name) && !begins_value_option(name) {
        OptionReading::SwitchNpxStepsOver
    } else {
        OptionReading::Either
    }
}

/// Whether the name is one or more one-letter shorthands.
fn is_short_group(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|short| NPM_SHORT_OPTIONS.contains(short))
}

/// The name behind `no-`, which npm accepts any number of times.
fn negated_name(name: &str) -> Option<&str> {
    let has_prefix = |name: &str| {
        name.get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("no-"))
    };
    let mut negated = name;
    while has_prefix(negated) {
        negated = &negated[3..];
    }
    has_prefix(name).then_some(negated)
}

fn begins_switch(prefix: &str) -> bool {
    begins_one_of(
        &[
            NPM_SWITCHES,
            NPM_VERSION_DEPENDENT_SWITCHES,
            NPM_SWITCH_SHORTHANDS,
        ],
        prefix,
    )
}

fn begins_one_of(tables: &[&[&str]], prefix: &str) -> bool {
    tables
        .iter()
        .any(|names| names.iter().any(|name| name.starts_with(prefix)))
}

fn begins_value_option(prefix: &str) -> bool {
    begins_one_of(
        &[
            NPM_VALUE_OPTIONS,
            NPM_MULTI_TYPE_VALUE_OPTIONS,
            NPM_NEWER_VALUE_OPTIONS,
            &["package", "enjoy-by"],
        ],
        prefix,
    )
}

/// How the launcher reads the option `arg`, given the word behind it.
fn option_reading(launcher: NpmLauncher, arg: &str, next: Option<&str>) -> OptionReading {
    if launcher.manager() != NpmManager::Npm {
        return if launcher_accepts_package_option(launcher) && arg == "--package" {
            OptionReading::Package
        } else if split_option_takes_value(launcher, arg)
            || split_option_takes_conditional_value(arg, next)
        {
            OptionReading::Value
        } else {
            OptionReading::Switch
        };
    }

    let (name, _) = split_option(arg);
    let is_color = negated_name(name).unwrap_or(name) == "color";
    let mut reading = npm_option_reading(launcher, name);
    let Some(next) = next else {
        return reading;
    };
    // `-C/dir` and the like: the value is attached, or there is none. A group
    // such as `-cC` really has both readings.
    if reading == OptionReading::Either
        && !arg.starts_with("--")
        && !is_short_group(name)
        && name.starts_with(['C', 'L', 'c', 'm', 'p', 'w'])
        && !begins_value_option(name)
    {
        reading = OptionReading::SwitchNpxStepsOver;
    }
    match reading {
        // A switch takes a Boolean word as its value. npx ends its options
        // before that word, so there it is the command.
        OptionReading::Switch | OptionReading::SwitchNpxStepsOver
            if matches!(next, "true" | "false") || (next == "always" && is_color) =>
        {
            if launcher == NpmLauncher::Npx {
                OptionReading::Either
            } else {
                OptionReading::Value
            }
        }
        OptionReading::Switch if name == "browser" && next.starts_with('-') => {
            OptionReading::Either
        }
        // Only some switches accept `null`.
        OptionReading::Switch | OptionReading::SwitchNpxStepsOver if next == "null" => {
            OptionReading::Either
        }
        // The next word can only be the value: npm 11's own settings
        // (`--min-release-age 7`, `--allow-git none`), or no package name.
        OptionReading::Either
            if !next.starts_with('-')
                && ((NPM_NEWER_VALUE_OPTIONS.contains(&name) && is_plain_setting(next))
                    || !could_name_registry_package(next)) =>
        {
            OptionReading::Value
        }
        _ => reading,
    }
}

fn is_plain_setting(word: &str) -> bool {
    word.bytes().all(|byte| byte.is_ascii_digit())
        || matches!(
            word,
            "all"
                | "none"
                | "root"
                | "read-only"
                | "read-write"
                | "read-write-stage-only"
                | "no-access"
        )
}

fn could_name_registry_package(word: &str) -> bool {
    parse_npm_package_spec(word).is_some_and(|package| {
        !package.name.starts_with(['.', '/', '~'])
            && package
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.~@/".contains(&byte))
    })
}

/// Where the launcher goes on reading after the option at `index`: at the next
/// word, at the word after that, or at both when the option has two readings.
fn option_steps(launcher: NpmLauncher, args: &[String], index: usize) -> (bool, bool) {
    let arg = args[index].as_str();
    let next = args.get(index + 1).map(String::as_str);
    if arg.contains('=') || next.is_none() {
        return (true, false);
    }
    match option_reading(launcher, arg, next) {
        OptionReading::Switch | OptionReading::SwitchNpxStepsOver => (true, false),
        OptionReading::Either => (true, true),
        // Whether a value may begin with a dash depends on its type in npm.
        OptionReading::Package | OptionReading::Value => (
            launcher.manager() == NpmManager::Npm && next.is_some_and(|word| word.starts_with('-')),
            true,
        ),
    }
}

/// Whether the word behind an option of `npm install`, `pnpm add` and the like
/// is certainly its value. In doubt the word is a package: pnpm, Yarn and Bun
/// have switches with the name of an npm option that takes a value.
fn install_option_takes_value(launcher: NpmLauncher, args: &[String], index: usize) -> bool {
    let arg = args[index].as_str();
    match launcher.manager() {
        NpmManager::Npm => !option_steps(launcher, args, index).0,
        NpmManager::Pnpm => {
            PNPM_VALUE_LONG_OPTIONS.contains(&arg) || matches!(arg, "-C" | "-F" | "--workspace")
        }
        NpmManager::Yarn => YARN_VALUE_LONG_OPTIONS.contains(&arg),
        // Bun reads a configuration file only from `--config=FILE`.
        NpmManager::Bun => BUN_VALUE_LONG_OPTIONS.contains(&arg) && arg != "--config",
    }
}

/// npm splits `--name=value` into two words. When `--name` is a switch that
/// does not accept the value, the value stays behind as an ordinary word:
/// `npx --yes=NAME` runs the package NAME. The flag is false when not every npm
/// version knows `--name` as a switch.
fn attached_command_word(launcher: NpmLauncher, arg: &str) -> Option<(&str, bool)> {
    if launcher.manager() != NpmManager::Npm {
        return None;
    }
    let (name, value) = split_option(arg);
    let value = value.filter(|value| !matches!(*value, "" | "true" | "false" | "null"))?;
    if matches!(name, "" | "browser")
        || (name == "color" && value == "always")
        || (launcher == NpmLauncher::Npx && NPX_SWITCHES.contains(&name))
    {
        return None;
    }
    match npm_option_reading(launcher, name) {
        OptionReading::Switch => Some((value, true)),
        OptionReading::SwitchNpxStepsOver => Some((value, false)),
        OptionReading::Either
            if negated_name(name).is_some() || is_short_group(name) || begins_switch(name) =>
        {
            Some((value, false))
        }
        _ => None,
    }
}

/// The value of a shorthand that npx replaces by the option and the value.
fn npx_shorthand_value(arg: &str) -> Option<&str> {
    let (name, value) = split_option(arg);
    value.filter(|value| {
        !value.is_empty() && matches!(name, "reg" | "enjoy-by" | "C" | "L" | "c" | "m" | "w")
    })
}

/// Value-taking options the non-npm managers add on top of the npm config
/// vocabulary. Without these, `pnpm dlx --dir /tmp pkg` would read `/tmp` as
/// the package and never assess `pkg`.
const PNPM_VALUE_LONG_OPTIONS: &[&str] = &[
    "--dir",
    "--filter",
    "--filter-prod",
    "--config",
    "--store-dir",
    "--virtual-store-dir",
    "--reporter",
    "--use-node-version",
    "--package",
    "--allow-build",
    "--resolution-mode",
    "--workspace-concurrency",
    "--ca",
    "--cache-dir",
    "--cafile",
    "--cert",
    "--child-concurrency",
    "--cpu",
    "--fetch-retries",
    "--fetch-timeout",
    "--global-bin-dir",
    "--global-dir",
    "--hoist-pattern",
    "--https-proxy",
    "--key",
    "--libc",
    "--lockfile-dir",
    "--loglevel",
    "--minimum-release-age",
    "--modules-dir",
    "--network-concurrency",
    "--node-linker",
    "--noproxy",
    "--os",
    "--otp",
    "--package-import-method",
    "--prefix",
    "--proxy",
    "--public-hoist-pattern",
    "--registry",
    "--save-catalog-name",
    "--save-prefix",
    "--scope",
    "--state-dir",
    "--tag",
];

/// yarn's own value-taking globals. `--network-timeout` and `--cache-folder`
/// are ordinary CI idioms, and an unlisted value-taking option would otherwise
/// push its value into the subcommand slot.
const YARN_VALUE_LONG_OPTIONS: &[&str] = &[
    "--cwd",
    "--package",
    "--registry",
    "--modules-folder",
    "--cache-folder",
    "--preferred-cache-folder",
    "--global-folder",
    "--link-folder",
    "--mutex",
    "--network-timeout",
    "--network-concurrency",
    "--use-yarnrc",
    "--https-proxy",
    "--mode",
    "--otp",
    "--prefix",
    "--proxy",
    "--scope",
    "--tag",
];

const BUN_VALUE_LONG_OPTIONS: &[&str] = &[
    "--cwd",
    "--filter",
    "--config",
    "--backend",
    "--conditions",
    "--tsconfig-override",
    "--ca",
    "--cache-dir",
    "--cafile",
    "--concurrent-scripts",
    "--cpu",
    "--linker",
    "--minimum-release-age",
    "--network-concurrency",
    "--omit",
    "--os",
    "--otp",
    "--registry",
    "--tag",
];

/// Short options with a value, as pnpm, yarn and bun are read here.
const SHORT_VALUE_OPTIONS: &[&str] = &["-c", "-n", "-C", "-L", "-m"];

fn split_option_takes_value(launcher: NpmLauncher, arg: &str) -> bool {
    if SHORT_VALUE_OPTIONS.contains(&arg)
        || arg.strip_prefix("--").is_some_and(|name| {
            NPM_VALUE_OPTIONS.contains(&name) || NPM_MULTI_TYPE_VALUE_OPTIONS.contains(&name)
        })
    {
        return true;
    }
    match launcher.manager() {
        NpmManager::Npm => false,
        NpmManager::Pnpm => PNPM_VALUE_LONG_OPTIONS.contains(&arg),
        NpmManager::Yarn => YARN_VALUE_LONG_OPTIONS.contains(&arg),
        NpmManager::Bun => BUN_VALUE_LONG_OPTIONS.contains(&arg),
    }
}

/// npm's `color` config is a Boolean with one extra enum value. Its following
/// token is consumed only when it is a Boolean spelling or `always`; an
/// arbitrary token remains the runner's entrypoint/package. Treating every
/// following token as the option value would hide `npx --color malicious-package`.
fn split_option_takes_conditional_value(arg: &str, next: Option<&str>) -> bool {
    arg == "--color"
        && next.is_some_and(|value| {
            value.eq_ignore_ascii_case("true")
                || value.eq_ignore_ascii_case("false")
                || value.eq_ignore_ascii_case("always")
        })
}

fn parse_runner_package_spec(spec: &str) -> Option<PackageRef> {
    if spec.is_empty() || spec.starts_with('-') {
        return None;
    }
    parse_npm_package_spec(spec)
}

/// Parse an npm-style package spec: `@scope/name@version` or `name@version`.
pub fn parse_npm_package_spec(spec: &str) -> Option<PackageRef> {
    // npm accepts the protocol form as the whole spec (`npm:lodash@4.17.21`),
    // not only as the version half of an alias (`safe@npm:lodash@4.17.21`).
    // Strip it before splitting the declared name; otherwise the parser would
    // assess the fictitious package `npm:lodash` and miss `lodash` entirely.
    if let Some(target_spec) = spec.strip_prefix("npm:") {
        let (target_name, target_version) =
            crate::ecosystem_scan::split_npm_name_version(target_spec)?;
        return Some(PackageRef {
            ecosystem: Ecosystem::Npm,
            name: target_name.to_string(),
            alias: None,
            version: target_version
                .map(crate::ecosystem_scan::npm_manifest_intent)
                .unwrap_or(VersionIntent::Unspecified),
        });
    }

    let (declared_name, declared_version) = crate::ecosystem_scan::split_npm_name_version(spec)?;
    let (name, version, alias) = match declared_version.and_then(|v| v.strip_prefix("npm:")) {
        Some(target_spec) => {
            let (target_name, target_version) =
                crate::ecosystem_scan::split_npm_name_version(target_spec)?;
            (target_name, target_version, Some(declared_name.to_string()))
        }
        None => (declared_name, declared_version, None),
    };

    Some(PackageRef {
        ecosystem: Ecosystem::Npm,
        name: name.to_string(),
        alias,
        // npm treats a bare PARTIAL version as an X-range (`lodash@4` == `4.x`), so
        // classify the CLI spec the same way the manifest path does instead of a bogus
        // `Exact("4")` that would miss a threat record for the resolved `4.17.21`.
        version: match version {
            Some(v) => crate::ecosystem_scan::npm_manifest_intent(v),
            None => VersionIntent::Unspecified,
        },
    })
}

/// Append a package, preserving written order, skipping an exact repeat, and
/// stopping at the cap with an explicit truncation flag.
fn push_package(invocation: &mut NpmInvocation, package: PackageRef) {
    if invocation.explicit_packages.contains(&package) {
        return;
    }
    if invocation.explicit_packages.len() >= MAX_PACKAGES_PER_INVOCATION {
        invocation.truncated = true;
        return;
    }
    invocation.explicit_packages.push(package);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Vec<NpmInvocation> {
        parse_input(input, ShellType::Posix)
    }

    fn one(input: &str) -> NpmInvocation {
        let mut invocations = parse(input);
        assert_eq!(
            invocations.len(),
            1,
            "expected one invocation for {input:?}"
        );
        invocations.remove(0)
    }

    fn names(input: &str) -> Vec<String> {
        one(input)
            .explicit_packages
            .into_iter()
            .map(|package| package.name)
            .collect()
    }

    #[test]
    fn install_forms_across_every_manager() {
        for command in [
            "npm install left-pad",
            "npm i left-pad",
            "npm add left-pad",
            "pnpm add left-pad",
            "pnpm install left-pad",
            "pnpm i left-pad",
            "yarn add left-pad",
            "bun add left-pad",
            "bun install left-pad",
            "bun i left-pad",
        ] {
            let invocation = one(command);
            assert_eq!(
                invocation.operation,
                NpmOperation::Install,
                "operation for {command:?}"
            );
            assert_eq!(names(command), vec!["left-pad"], "packages for {command:?}");
        }
    }

    #[test]
    fn exec_forms_across_every_manager() {
        for command in [
            "npx some-tool",
            "npm exec some-tool",
            "npm x some-tool",
            "npm exe some-tool",
            "pnpm dlx some-tool",
            "pnpx some-tool",
            "yarn dlx some-tool",
            "bun x some-tool",
            "bunx some-tool",
        ] {
            let invocation = one(command);
            assert_eq!(
                invocation.operation,
                NpmOperation::Exec,
                "operation for {command:?}"
            );
            assert!(
                invocation.fetches_remote_package(),
                "{command:?} fetches a remote package"
            );
            assert_eq!(
                names(command),
                vec!["some-tool"],
                "packages for {command:?}"
            );
            assert_eq!(
                invocation
                    .child
                    .as_ref()
                    .map(|child| child.command.as_str()),
                Some("some-tool"),
                "child for {command:?}"
            );
        }
    }

    #[test]
    fn local_exec_names_no_package() {
        for command in [
            "pnpm exec some-tool",
            "yarn exec some-tool",
            "bun exec some-tool",
        ] {
            let invocation = one(command);
            assert_eq!(
                invocation.operation,
                NpmOperation::LocalExec,
                "operation for {command:?}"
            );
            assert!(
                !invocation.fetches_remote_package(),
                "{command:?} must not be a fetch-and-run"
            );
            assert!(
                invocation.explicit_packages.is_empty(),
                "{command:?} names no package"
            );
        }
    }

    #[test]
    fn run_script_is_manifest_indirection_not_a_package() {
        for command in [
            "npm run build",
            "npm run-script build",
            "pnpm run build",
            "yarn run build",
            "bun run build",
        ] {
            let invocation = one(command);
            assert_eq!(
                invocation.operation,
                NpmOperation::RunScript,
                "operation for {command:?}"
            );
            assert!(
                invocation.explicit_packages.is_empty(),
                "{command:?} names no package"
            );
        }
    }

    #[test]
    fn wrappers_and_executable_suffixes_resolve_to_the_same_grammar() {
        for command in [
            "sudo npm install left-pad",
            "sudo -u root npm install left-pad",
            "env NODE_ENV=production npm install left-pad",
            "env -S NODE_ENV=production npm install left-pad",
            "command npm install left-pad",
            "/usr/local/bin/npm install left-pad",
            "npm.cmd install left-pad",
            "npm.exe install left-pad",
            "npm.ps1 install left-pad",
        ] {
            assert_eq!(names(command), vec!["left-pad"], "packages for {command:?}");
        }
    }

    #[test]
    fn every_shell_sees_the_same_packages() {
        for shell in [ShellType::Posix, ShellType::Fish, ShellType::PowerShell] {
            let invocations = parse_input("npx some-tool", shell);
            assert_eq!(invocations.len(), 1, "one invocation under {shell:?}");
            assert_eq!(
                invocations[0]
                    .explicit_packages
                    .iter()
                    .map(|package| package.name.as_str())
                    .collect::<Vec<_>>(),
                vec!["some-tool"],
                "packages under {shell:?}"
            );
        }
    }

    #[test]
    fn repeated_and_attached_package_options() {
        assert_eq!(names("npx -p alpha -p beta runner"), vec!["alpha", "beta"]);
        assert_eq!(
            names("npx --package=alpha --package=beta runner"),
            vec!["alpha", "beta"]
        );
        // npm 6 read `alpha` as the package; npx of today runs `runner`.
        assert_eq!(names("npx -palpha runner arg"), vec!["alpha", "runner"]);
        assert_eq!(
            names("npm exec --package alpha --package beta -- runner"),
            vec!["alpha", "beta"]
        );
        assert_eq!(names("pnpm dlx --package alpha runner"), vec!["alpha"]);
    }

    #[test]
    fn child_arguments_are_never_reinterpreted_as_packages() {
        // The second `--package` belongs to `bar`, not to the runner.
        let invocation = one("npx --package foo bar --package baz");
        assert_eq!(
            invocation
                .explicit_packages
                .iter()
                .map(|package| package.name.as_str())
                .collect::<Vec<_>>(),
            vec!["foo"]
        );
        let child = invocation.child.expect("child entrypoint");
        assert_eq!(child.command, "bar");
        assert_eq!(child.args, vec!["--package", "baz"]);

        assert_eq!(names("npx cowsay --package evil"), vec!["cowsay"]);
        assert_eq!(names("npm exec -- pkg --package evil"), vec!["pkg"]);
        assert_eq!(names("bunx cowsay --package evil"), vec!["cowsay"]);
    }

    #[test]
    fn value_options_never_swallow_or_expose_the_package() {
        assert_eq!(names("npx --registry https://r.example pkg"), vec!["pkg"]);
        assert_eq!(names("npx --call echo pkg"), vec!["pkg"]);
        assert_eq!(names("npx -C /tmp pkg"), vec!["pkg"]);
        assert_eq!(names("pnpm dlx --dir /tmp pkg"), vec!["pkg"]);
        assert_eq!(names("pnpm dlx --filter web pkg"), vec!["pkg"]);
        assert_eq!(names("yarn dlx --cwd /tmp pkg"), vec!["pkg"]);
        assert_eq!(names("bun x --cwd /tmp pkg"), vec!["pkg"]);
        // A Boolean-with-enum config must not eat an arbitrary next token.
        assert_eq!(
            names("npx --color malicious-package"),
            vec!["malicious-package"]
        );
        assert_eq!(names("npm exec --color always pkg"), vec!["pkg"]);
        // npx ends its options at the first word that is not one, so the
        // command is `always` here.
        assert_eq!(names("npx --color always pkg"), vec!["always", "pkg"]);
    }

    /// Checked against npm's own parser (npx-cli.js, nopt and the option
    /// definitions) of npm 10.8.2, 10.9.2, 11.19.1, 11.21.3 and 12.2.1.
    #[test]
    fn npm_options_are_read_as_npm_reads_them() {
        for (command, expected) in [
            // One dash works like two.
            ("npx -parseable left-pad", vec!["left-pad"]),
            ("npx -prefer-online left-pad x", vec!["left-pad"]),
            ("npx -package left-pad x", vec!["left-pad"]),
            ("npx -package=left-pad x", vec!["left-pad"]),
            // Shorthands and abbreviations.
            ("npx --reg https://r.example left-pad x", vec!["left-pad"]),
            ("npx --regis https://r.example left-pad x", vec!["left-pad"]),
            ("npx --enjoy-by 2026-01-01 left-pad x", vec!["left-pad"]),
            ("npx -yq left-pad x", vec!["left-pad"]),
            ("npx -yw web left-pad x", vec!["left-pad"]),
            ("npx --prefer-on left-pad x", vec!["left-pad"]),
            // The last letter of a group takes its value from the letter
            // before it, or from the next word.
            ("npx -cC . left-pad x", vec!["left-pad"]),
            ("npx -mC a left-pad x", vec!["a", "left-pad"]),
            ("npm x -cw a left-pad", vec!["a", "left-pad"]),
            ("npx -C/tmp create-app my-app", vec!["create-app"]),
            // The same option can differ between npx and npm.
            ("npx --browser left-pad x", vec!["left-pad"]),
            ("npm exec --no-color always left-pad x", vec!["left-pad"]),
            ("npx --no-color always left-pad", vec!["always", "left-pad"]),
            // npm 12 dropped this switch, so its npx steps over `a`.
            (
                "npx --shrinkwrap a --package left-pad",
                vec!["a", "left-pad"],
            ),
            ("npm exec --browser firefox left-pad x", vec!["left-pad"]),
            ("npx -n ignored left-pad x", vec!["left-pad"]),
            ("npm exec -n left-pad x", vec!["left-pad"]),
            // Newer options with npm's own settings.
            ("npx --min-release-age 0 left-pad x", vec!["left-pad"]),
            ("npx --allow-git all left-pad x", vec!["left-pad"]),
            ("npm exec --min-release-age 7 left-pad x", vec!["left-pad"]),
            ("npm --allow-git none exec left-pad x", vec!["left-pad"]),
            // Newer options with a word that npm 10 runs as the package.
            ("npx --name a left-pad x", vec!["a", "left-pad"]),
            ("npx --allow-scripts a left-pad x", vec!["a", "left-pad"]),
            ("npx --packages a left-pad x", vec!["a", "left-pad"]),
            // Switches never offer the command's arguments as packages.
            ("npx --no-cache create-app my-app", vec!["create-app"]),
            ("npx --no create-app my-app", vec!["create-app"]),
            (
                "npm exec --no-install create-app my-app",
                vec!["create-app"],
            ),
            ("npx --strict-npmrc create-app my-app", vec!["create-app"]),
            ("npx --yes=true create-app my-app", vec!["create-app"]),
            (
                "npx --browser=firefox create-app my-app",
                vec!["create-app"],
            ),
            // A value that a switch does not accept becomes the command.
            ("npx --yes=left-pad x", vec!["left-pad"]),
            ("npx -y=left-pad x", vec!["left-pad"]),
            ("npm exec --yes=left-pad x", vec!["left-pad"]),
            ("npm --yes=exec left-pad x", vec!["left-pad"]),
            ("npm install --save=left-pad", vec!["left-pad"]),
            // A value option does not hide the option behind it.
            ("npx --cert --package=left-pad x", vec!["left-pad", "x"]),
        ] {
            assert_eq!(names(command), expected, "packages for {command:?}");
        }
    }

    #[test]
    fn an_unknown_option_is_read_both_ways() {
        assert_eq!(names("npx --future one two three"), vec!["one", "two"]);
        assert_eq!(names("npm exec --future one two three"), vec!["one", "two"]);
        // The word cannot be a registry package.
        assert_eq!(names("npx --future ./dir two three"), vec!["two"]);
        assert_eq!(
            names("npx --future https://r.example two three"),
            vec!["two"]
        );
        // npx steps over the word behind the option, so `--package` is its own.
        assert!(names("npx --future one --package=evil two").contains(&"evil".to_string()));
        assert!(names("npx --no-color one --package=evil two").contains(&"evil".to_string()));
        // Both readings of the subcommand.
        let both = one("npm --name exec install evil");
        assert_eq!(both.operation, NpmOperation::Exec);
        assert_eq!(
            names("npm --name exec install evil"),
            vec!["install", "evil"]
        );
    }

    #[test]
    fn npm_exec_reads_its_options_everywhere_before_the_separator() {
        assert_eq!(
            names("npm exec tsc --package typescript"),
            vec!["typescript"]
        );
        assert_eq!(
            names("npm --package=typescript exec tsc"),
            vec!["typescript"]
        );
        assert_eq!(names("npm --package typescript x tsc"), vec!["typescript"]);
        assert_eq!(names("npm exec -- tsc --package typescript"), vec!["tsc"]);
        assert_eq!(names("npm exec tsc -- --package typescript"), vec!["tsc"]);
        assert_eq!(
            names("npm -- exec tsc --package typescript"),
            vec!["tsc", "typescript"]
        );
        // `--browser` takes the separator of npx.
        assert_eq!(
            names("npx --browser tsc --package typescript"),
            vec!["tsc", "typescript"]
        );
        assert_eq!(
            names("npx --browser -- tsc --package typescript"),
            vec!["tsc", "typescript"]
        );
    }

    #[test]
    fn too_many_readings_of_the_subcommand_are_reported() {
        let command = format!("npm {}", "--name exec ".repeat(20));
        assert!(one(&command).truncated);
        assert!(!one("npm --name exec install evil").truncated);
    }

    #[test]
    fn scoped_alias_and_version_specs() {
        let scoped = one("npm install @scope/pkg@1.2.3");
        assert_eq!(scoped.explicit_packages[0].name, "@scope/pkg");
        assert_eq!(
            scoped.explicit_packages[0].version,
            VersionIntent::from_npm_version("1.2.3")
        );
        assert_eq!(names("npm install @scope/pkg@^1"), vec!["@scope/pkg"]);
        assert_eq!(names("npm install @scope/pkg@next"), vec!["@scope/pkg"]);

        // An address behind an option is no package.
        assert_eq!(
            names("npm install --proxy proxy.example --reg registry.example lodash"),
            vec!["lodash"]
        );
        assert_eq!(
            names("npm install --registry=https://registry.example lodash"),
            vec!["lodash"]
        );

        let alias = one("npm install safe@npm:lodash@4.17.21");
        assert_eq!(alias.explicit_packages[0].name, "lodash");
        assert_eq!(
            alias.explicit_packages[0].alias.as_deref(),
            Some("safe"),
            "the alias never becomes the looked-up identity"
        );

        let protocol = one("npm install npm:lodash@4.17.21");
        assert_eq!(protocol.explicit_packages[0].name, "lodash");
        assert!(protocol.explicit_packages[0].alias.is_none());
    }

    /// The subcommand is not always the word right after the launcher. Each of
    /// these really does install the named package, and each was invisible when
    /// only the first positional was considered.
    #[test]
    fn a_prefix_word_or_unmodelled_option_cannot_hide_the_subcommand() {
        for command in [
            "yarn global add evil-pkg",
            "yarn workspace child add evil-pkg",
            "yarn workspaces foreach add evil-pkg",
            "yarn --network-timeout 100000 add evil-pkg",
            "yarn --cache-folder /tmp/c add evil-pkg",
            "yarn --mutex network add evil-pkg",
            // An option no table knows: the grammar must still find the verb.
            "yarn --some-future-flag value add evil-pkg",
            "npm --some-future-flag value install evil-pkg",
            "pnpm --some-future-flag value add evil-pkg",
        ] {
            let invocation = one(command);
            assert_eq!(
                invocation.operation,
                NpmOperation::Install,
                "operation for {command:?}"
            );
            assert_eq!(names(command), vec!["evil-pkg"], "packages for {command:?}");
        }
    }

    /// A word that already selects an operation is the subcommand; the rescan
    /// must not run past it and re-classify the invocation.
    #[test]
    fn a_resolved_subcommand_stops_the_prefix_rescan() {
        let run = one("npm run add");
        assert_eq!(run.operation, NpmOperation::RunScript);
        assert!(run.explicit_packages.is_empty());

        let local = one("pnpm exec add");
        assert_eq!(local.operation, NpmOperation::LocalExec);
        assert!(local.explicit_packages.is_empty());

        // Nothing resolves within the bound: the invocation stays unmodelled
        // and still reports the subcommand it was written with.
        let other = one("npm view left-pad versions");
        assert_eq!(other.operation, NpmOperation::Other);
        assert_eq!(other.subcommand.as_deref(), Some("view"));
        assert!(other.explicit_packages.is_empty());
    }

    /// npm's historical install misspellings and the install-test family
    /// install exactly as `install` does, so one extra keystroke must not buy
    /// an unanalyzed install.
    #[test]
    fn every_documented_npm_install_alias_is_an_install() {
        for alias in [
            "install",
            "i",
            "in",
            "ins",
            "inst",
            "insta",
            "instal",
            "isnt",
            "isnta",
            "isntal",
            "isntall",
            "add",
            "ad",
            "install-t",
            "install-te",
            "install-tes",
            "install-test",
            "it",
        ] {
            let command = format!("npm {alias} evil-pkg");
            assert_eq!(
                one(&command).operation,
                NpmOperation::Install,
                "operation for {command:?}"
            );
            assert_eq!(
                names(&command),
                vec!["evil-pkg"],
                "packages for {command:?}"
            );
        }
        // The whole-lockfile forms name no package but are still installs.
        for alias in [
            "ci",
            "clean-install",
            "ic",
            "install-clean",
            "isntall-clean",
            "install-ci-test",
            "cit",
            "clean-install-test",
            "sit",
        ] {
            let command = format!("npm {alias}");
            assert_eq!(
                one(&command).operation,
                NpmOperation::Install,
                "operation for {command:?}"
            );
        }
    }

    /// `-w` takes a workspace in npm. In pnpm it is the switch for the
    /// workspace root, and so is `-W` in yarn.
    #[test]
    fn the_workspace_root_switch_does_not_hide_the_package() {
        for command in [
            "pnpm add -w left-pad",
            "pnpm add left-pad -w",
            "pnpm -w add left-pad",
            "pnpm add -wD left-pad",
            "yarn add -W left-pad",
            "yarn -W add left-pad",
            "npm install -w web left-pad",
            "npm -w web install left-pad",
        ] {
            assert_eq!(names(command), vec!["left-pad"], "packages for {command:?}");
        }
    }

    #[test]
    fn packages_are_bounded_and_deduplicated_in_order() {
        let mut command = String::from("npm install");
        for index in 0..(MAX_PACKAGES_PER_INVOCATION + 10) {
            command.push_str(&format!(" pkg{index}"));
        }
        let invocation = one(&command);
        assert_eq!(
            invocation.explicit_packages.len(),
            MAX_PACKAGES_PER_INVOCATION
        );
        assert_eq!(invocation.explicit_packages[0].name, "pkg0");
        assert!(invocation.truncated, "the cut must be reported, not silent");

        let deduped = one("npm install left-pad left-pad left-pad");
        assert_eq!(deduped.explicit_packages.len(), 1);
        assert!(!deduped.truncated);
    }

    #[test]
    fn runner_labels_are_stable() {
        assert_eq!(one("npx pkg").runner_label(), "npx");
        assert_eq!(one("npm exec pkg").runner_label(), "npm exec");
        assert_eq!(one("pnpm dlx pkg").runner_label(), "pnpm dlx");
        assert_eq!(one("bun x pkg").runner_label(), "bun x");
    }

    #[test]
    fn non_registry_install_arguments_are_not_packages() {
        assert!(names("npm install ./local-dir").is_empty());
        assert!(names("npm install /abs/path").is_empty());
        assert!(names("npm install https://example.com/pkg.tgz").is_empty());
    }
}
