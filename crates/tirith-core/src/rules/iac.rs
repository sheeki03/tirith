//! IaC operational-context rules (M8 ch3).
//!
//! Fire when the parsed command leader is an IaC CLI (`terraform`, `pulumi`,
//! `tofu`). Tier-1 gate: PATTERN_TABLE entry `iac_cmd`. The rules are:
//!
//! 1. `IacApplyWithoutPlan` (High, gated by `iac_require_plan_before_apply`) —
//!    apply with no plan-file positional.
//! 2. `IacApplyAutoApprove` (Medium) — apply with auto-approve outside a
//!    production-labeled context.
//! 3. `IacApplyAutoApproveProd` (High) — #2 against a critical/prod context.
//! 4. `IacDestroyProd` (High) — destroy against a labeled-prod context.
//! 5. `IacPlanHashMismatch` (High, gated by `iac_require_plan_before_apply`) —
//!    apply against a plan file whose SHA-256 is not recorded in
//!    `state_dir()/iac_plans/`.
//!
//! `IacPlanHighRiskChanges` is emitted by the `iac check-plan` CLI path, not
//! here (see `iac_plan.rs`).
//!
//! Detection short-circuits when the leader is not an IaC CLI. The prod-context
//! rules additionally require `context_guard_enabled` + an operator-labeled
//! context (`policy.context_labels`).

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use crate::context_detect::{self, ContextDetectFailure, DetectionResult, Provider};
use crate::iac_plan;
use crate::policy::Policy;
use crate::rules::command::{
    command_behind_wrapper, normalize_shell_token, shell_word_value, shell_word_values,
    strip_outer_quotes,
};
use crate::rules::shared::is_critical_label;
use crate::tokenize::{self, ShellType};
use crate::verdict::{Evidence, Finding, RuleId, Severity};

/// IaC tool detected from the parsed command leader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IacTool {
    Terraform,
    Pulumi,
    Tofu,
}

impl IacTool {
    fn as_str(self) -> &'static str {
        match self {
            Self::Terraform => "terraform",
            Self::Pulumi => "pulumi",
            Self::Tofu => "tofu",
        }
    }
}

/// Run the IaC rules over every executable segment of the parsed command, as
/// `rules::context` does, so `cd infra; terraform apply -auto-approve` and the
/// #264 literal view `T=terraform; terraform apply ...` are checked (the
/// prod-context rule and the apply-gate rule can both fire on one segment).
///
/// The plan-hash gate reads the plan file the apply segment will use, so it
/// tracks the working directory across segments (`DirTracker`) and recognizes
/// a plan file that `tirith iac check-plan` records right before the apply,
/// in the same `&&` chain (`check_plan_chained_before`).
///
/// Relative plan paths resolve against tirith's own working directory, and a
/// `cd` to a bare name is followed only while tirith's own environment has no
/// `CDPATH`: the command is taken to run in this process's environment.
pub fn check(input: &str, shell: ShellType, policy: &Policy) -> Vec<Finding> {
    check_executable_inputs(
        || std::iter::once((input, shell)),
        None,
        None,
        crate::engine::cdpath_env_active(),
        policy,
    )
}

/// [`check`] over every executable input of one command: the analysed
/// command first, then the nested shell bodies it runs (`bash -c '...'`,
/// `$(...)`, ...). A nested body does not start where tirith runs: it starts
/// in whatever directory, and with whatever `CDPATH`, `cd` functions and
/// aliases, the commands around it leave (`cd x; bash -c '...'`,
/// `CDPATH=/x bash -c '...'`), so it inherits what the other inputs may do
/// (`nested_start`). `masked_root` is the analysed command before heredoc
/// bodies were blanked out of its execution view (the first input), when
/// they were: an unquoted heredoc body still expands before its command
/// runs (`: <<EOF` + `${CDPATH:=/x}`; a bash 5.3 `${ cd x; }` in it moves
/// the command, also an external one). `cwd` is the directory the command
/// runs in (`AnalysisContext.cwd`): relative plan paths resolve against
/// it, not against tirith's own working directory, which differs in the
/// daemon (it passes the client's directory; the MCP server and the
/// gateway pass their own); `None` uses tirith's own. `cdpath_inherited`:
/// the shell that runs the command has a non-empty `CDPATH`
/// (`AnalysisContext.cdpath_inherited`), so a `cd` to a bare name in any of
/// its inputs is not followed. tirith's own environment is not read here:
/// in the daemon it is not the client's.
pub(crate) fn check_executable_inputs<'a, I>(
    inputs: impl Fn() -> I,
    masked_root: Option<&str>,
    cwd: Option<&Path>,
    cdpath_inherited: bool,
    policy: &Policy,
) -> Vec<Finding>
where
    I: Iterator<Item = (&'a str, ShellType)>,
{
    let start_dir = tracking_start_dir(cwd);
    // A `CDPATH` the shell already has counts like one an earlier command on
    // the line sets; nested shells inherit it with the environment.
    let inherited = if cdpath_inherited {
        CdHazard::Cdpath
    } else {
        CdHazard::None
    };
    let mut findings = Vec::new();
    // What each input may do to a nested body, computed once when a nested
    // body first needs it (`input_effects`).
    let mut effects: Option<Vec<InputEffects>> = None;
    // What the heredoc bodies blanked out of the root's view may do.
    let masked = || {
        let (view, shell) = inputs().next()?;
        masked_root.map(|raw| heredoc_effects(raw, view, shell))
    };
    for (k, (input, shell)) in inputs().enumerate() {
        let segments = tokenize::tokenize(input, shell);
        // Every rule here needs an IaC command in this input.
        if !segments
            .iter()
            .any(|seg| iac_tool(seg, shell).is_some() || wrapped_iac_command(seg, shell).is_some())
        {
            continue;
        }
        let dirs = if k == 0 {
            // An unquoted heredoc body expands before its command runs.
            let (dir, hazard) = nested_start(start_dir.as_deref(), masked().into_iter());
            DirTracker::start(dir, hazard.max(inherited))
        } else {
            let effects = effects.get_or_insert_with(|| {
                inputs()
                    .map(|(input, shell)| input_effects(input, shell))
                    .chain(masked())
                    .collect()
            });
            let others = effects
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != k)
                .map(|(_, other)| *other);
            let (dir, hazard) = nested_start(start_dir.as_deref(), others);
            DirTracker::start(dir, hazard.max(inherited))
        };
        findings.extend(check_segments(input, shell, policy, &segments, dirs));
    }
    findings
}

/// The IaC rules over the segments of one executable input, with the working
/// directory state it starts with.
fn check_segments(
    input: &str,
    shell: ShellType,
    policy: &Policy,
    segments: &[tokenize::Segment],
    mut dirs: DirTracker,
) -> Vec<Finding> {
    // Code the other inputs may run (a nested body's startup file, a trap)
    // can define `tirith` as well as `cd`. The global lookup scan matters
    // only if a segment could record a plan: without such a candidate every
    // check_plan_chained_before is already None. Use the same candidate
    // parser, without restricting it to an authorizing separator or scope.
    // Directory and apply-word hazards still run for every segment below.
    let tirith_may_be_rebound = dirs.hazard == CdHazard::Rebind
        || (segments
            .iter()
            .any(|seg| check_plan_recorded_path(seg).is_some())
            && tirith_lookup_may_be_rebound(segments, shell));
    let and_only = and_only_through(segments);
    let scopes = compound_scopes(segments, shell);
    let mut findings = Vec::new();
    for (i, seg) in segments.iter().enumerate() {
        dirs.enter(seg, scopes[i]);
        let recorded_by_previous = if tirith_may_be_rebound {
            None
        } else {
            check_plan_chained_before(segments, &and_only, i)
        };
        // The segment's own words expand before its command runs, and an
        // expansion can change the directory (bash 5.3 `${ cd x; }` runs in
        // the shell) or run code that does.
        let work_dir = match dirs.current() {
            WorkDir::Elsewhere => WorkDir::Elsewhere,
            _ if iac_tool(seg, shell).is_some() && apply_words_may_move(seg, shell) => {
                WorkDir::Unknown
            }
            dir => dir,
        };
        let plan_env = PlanEnv {
            work_dir: &work_dir,
            recorded_by_previous: recorded_by_previous.as_deref(),
        };
        findings.extend(match wrapped_iac_command(seg, shell) {
            // A wrapper can change the directory and the user, so where its
            // plan file is stays open and only the other rules apply.
            Some(command) => check_segment(input, shell, policy, &command, None),
            None => check_segment(input, shell, policy, seg, Some(&plan_env)),
        });
        dirs.leave(segments, i, shell, scopes[i]);
    }
    findings
}

/// Where the directory tracking starts: the command's own directory, or
/// tirith's own cwd (empty) when the analysis has none. A Windows verbatim
/// drive path (`\\?\C:\x`, as `canonicalize` returns it) turns off
/// Windows' reading of `..` and `/` in the paths later joined to it, so it
/// is used in its plain drive form. `None` (unknown) for a directory name
/// with a U+FFFD replacement character: callers pass the directory as text
/// (`AnalysisContext.cwd`, the daemon request), and a name that is not
/// valid UTF-8 reaches tirith with its bad bytes replaced, naming another
/// path or none.
fn tracking_start_dir(cwd: Option<&Path>) -> Option<PathBuf> {
    let Some(cwd) = cwd else {
        return Some(PathBuf::new());
    };
    if cwd.to_string_lossy().contains(char::REPLACEMENT_CHARACTER) {
        return None;
    }
    #[cfg(windows)]
    if let Some(plain) = cwd
        .to_str()
        .and_then(|text| text.strip_prefix(r"\\?\"))
        .filter(|rest| {
            let bytes = rest.as_bytes();
            bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'\\'
        })
    {
        return Some(PathBuf::from(plain));
    }
    Some(cwd.to_path_buf())
}

/// `true` when a segment with this preceding separator starts a new and-or
/// list, i.e. runs regardless of how the previous command exited.
fn starts_and_or_list(sep: Option<&str>) -> bool {
    matches!(sep, None | Some(";" | "\n" | "&"))
}

/// The shell's working directory at a segment. It starts as the caller's
/// directory (`AnalysisContext.cwd`) when the analysis has one, else as
/// tirith's own cwd, against which relative paths resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
enum WorkDir {
    /// Statically known: this path, relative to tirith's own cwd (empty =
    /// that cwd; absolute from an absolute caller directory or after
    /// `cd /abs`).
    Known(PathBuf),
    /// An earlier segment changed directory in a way tirith cannot resolve.
    Unknown,
    /// A nested shell started on another host, in a container or under
    /// another root directory (`ssh`, `docker exec`, `chroot`, ...): no path,
    /// not even an absolute one, names the file tirith can read.
    Elsewhere,
}

impl WorkDir {
    /// Where the shell will find `path` (already relative to the segment's
    /// working directory); `None` when that cannot be resolved statically.
    fn resolve(&self, path: &Path) -> Option<PathBuf> {
        match self {
            Self::Elsewhere => None,
            _ if path.is_absolute() => Some(path.to_path_buf()),
            Self::Known(base) => Some(base.join(path)),
            Self::Unknown => None,
        }
    }
}

/// Tracks the working directory across the segments of one input.
///
/// A `cd <literal>` is resolved only when it runs unconditionally: it starts
/// its and-or list (preceded by nothing, `;` or a newline), is not part of a
/// pipeline, and its and-or list is not backgrounded with `&` (a subshell).
/// The cd then runs, and it succeeds whenever the plan file tirith reads
/// below it exists. Inside the rest of that and-or list, a segment reached
/// through `||` may run because the cd failed, so its directory is unknown.
/// A conditional cd (after `&&` / `||`) makes the directory unknown, and so
/// does any cd inside a compound command (`if`, a loop, `case`, a brace
/// group, a fish block), whose body may not run: `compound_scopes`. A
/// compound command that may change the directory anywhere in it makes the
/// directory unknown from its first segment on, since a loop runs its
/// earlier segments again after the change. A cd whose path has a `..`
/// component is not followed either: the shells resolve `..` against their
/// logical working directory (`cd link; cd ..` returns to where `link`
/// is, not to the parent of its target) unless `cd -P` or
/// `set -o physical`, while reading a file through the joined path
/// resolves it physically, and the start directory is itself the physical
/// one. On Windows a POSIX line's rooted path without a drive (`cd /srv`)
/// is not followed: Git Bash maps `/` to its own install directory.
///
/// After a segment that may run code later or redefine `cd`
/// (`CdHazard::Rebind`, in this input or around a nested body) the directory
/// is unknown and no literal cd is followed. A cd to a bare name is followed
/// only while nothing may have set `CDPATH` (`CdHazard::Cdpath`), the
/// environment of the shell that runs the command included.
#[derive(Debug, Clone)]
struct DirTracker {
    dir: WorkDir,
    /// The current and-or list resolved an unconditional `cd`.
    cd_in_list: bool,
    /// ... and a `||` has followed that cd in the list.
    or_after_cd: bool,
    /// The worst hazard of the segments scanned so far (and of the inputs
    /// around a nested body).
    hazard: CdHazard,
    /// Segments `[0, hazard_scanned)` of the input are folded into `hazard`.
    hazard_scanned: usize,
}

impl DirTracker {
    fn start(dir: WorkDir, hazard: CdHazard) -> Self {
        Self {
            dir,
            cd_in_list: false,
            or_after_cd: false,
            hazard,
            hazard_scanned: 0,
        }
    }

    /// Update the and-or list state for the segment about to be checked
    /// (`scope`: where it sits among the line's compound commands).
    fn enter(&mut self, seg: &tokenize::Segment, scope: CompoundScope) {
        let sep = seg.preceding_separator.as_deref();
        if starts_and_or_list(sep) {
            self.cd_in_list = false;
            self.or_after_cd = false;
        } else if sep == Some("||") && self.cd_in_list {
            self.or_after_cd = true;
        }
        if scope.moves && self.dir != WorkDir::Elsewhere {
            self.dir = WorkDir::Unknown;
        }
    }

    /// The working directory of the segment last passed to `enter`.
    fn current(&self) -> WorkDir {
        if self.or_after_cd && self.dir != WorkDir::Elsewhere {
            WorkDir::Unknown
        } else {
            self.dir.clone()
        }
    }

    /// The worst hazard of `segments[..=i]` and of the start state.
    fn hazard_through(
        &mut self,
        segments: &[tokenize::Segment],
        i: usize,
        shell: ShellType,
    ) -> CdHazard {
        while self.hazard < CdHazard::Rebind && self.hazard_scanned <= i {
            let seg = &segments[self.hazard_scanned];
            self.hazard = self.hazard.max(segment_cd_hazard(seg, shell));
            self.hazard_scanned += 1;
        }
        self.hazard
    }

    /// Apply the directory change (if any) of `segments[i]`.
    fn leave(
        &mut self,
        segments: &[tokenize::Segment],
        i: usize,
        shell: ShellType,
        scope: CompoundScope,
    ) {
        let seg = &segments[i];
        if self.dir == WorkDir::Elsewhere {
            return;
        }
        // The hazard counts this segment too (`CDPATH=/x cd infra`).
        let hazard = self.hazard_through(segments, i, shell);
        // Code that may run before a later segment (a `DEBUG` trap, a `PS4`
        // traced by `set -x`, an alias or function for a later command, `fc`)
        // can change the directory there.
        if hazard == CdHazard::Rebind {
            self.dir = WorkDir::Unknown;
            return;
        }
        if !segment_may_change_dir(seg, shell) {
            return;
        }
        let target = if !scope.inside && cd_runs_unconditionally(segments, i) {
            literal_cd_target(seg, shell)
        } else {
            None
        };
        let target = target
            .filter(|target| !is_bare_cd_name(target) || hazard == CdHazard::None)
            .map(PathBuf::from)
            .filter(|target| {
                joins_like_a_posix_shell(target)
                    && !target
                        .components()
                        .any(|c| c == std::path::Component::ParentDir)
            });
        let dir = std::mem::replace(&mut self.dir, WorkDir::Unknown);
        self.dir = match (dir, target) {
            (WorkDir::Known(base), Some(target)) => WorkDir::Known(base.join(target)),
            (WorkDir::Unknown, Some(target)) if target.is_absolute() => WorkDir::Known(target),
            _ => WorkDir::Unknown,
        };
        if matches!(self.dir, WorkDir::Known(_)) {
            self.cd_in_list = true;
        }
    }
}

/// `true` when a path on a POSIX or fish line names what joining it to a
/// known directory gives: an absolute path or a relative one. Not, on
/// Windows, a rooted path without a drive (`/srv`), which Git Bash and MSYS
/// map to their own install directory (also when they pass it to a native
/// program such as `terraform.exe`), not to the root of the current drive
/// that `Path::join` gives, nor a drive-relative one (`C:srv`). Elsewhere a
/// rooted path is absolute.
fn joins_like_a_posix_shell(path: &Path) -> bool {
    path.is_absolute()
        || !(path.has_root()
            || matches!(
                path.components().next(),
                Some(std::path::Component::Prefix(_))
            ))
}

/// Where a segment sits among the compound commands of its input
/// (`compound_scopes`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CompoundScope {
    /// The segment may be in the condition or body of a compound command:
    /// it may not run, or may run more than once.
    inside: bool,
    /// The outermost compound command around the segment has a segment
    /// that may change the directory or run code later
    /// (`segment_may_change_dir`, `CdHazard::Rebind`).
    moves: bool,
}

/// Reserved words that open a compound command whose next word is a
/// command, in a POSIX shell (bash, zsh, sh) and in fish.
const POSIX_OPENERS_BEFORE_COMMAND: &[&str] = &["if", "until", "while", "{"];
const FISH_OPENERS_BEFORE_COMMAND: &[&str] = &["begin", "if", "while", "{"];
/// ... and those whose next word is a name or a word list.
const POSIX_OPENERS_BEFORE_WORD: &[&str] = &["case", "for", "foreach", "repeat", "select"];
const FISH_OPENERS_BEFORE_WORD: &[&str] = &["for", "function", "switch"];
/// Words after which the next word is still in command position.
const POSIX_COMMAND_PREFIXES: &[&str] = &["!", "coproc", "do", "elif", "else", "then", "time"];
const FISH_COMMAND_PREFIXES: &[&str] = &["!", "and", "else", "not", "or", "time"];
/// Reserved words that close a compound command.
const POSIX_CLOSERS: &[&str] = &["done", "esac", "fi", "}"];
const FISH_CLOSERS: &[&str] = &["end", "}"];

/// Where each segment of a POSIX or fish input sits among its compound
/// commands (`if`, `while`, `until`, `for`, `select`, `case`, zsh `repeat`
/// and `foreach`, a `{ ...; }` group; fish `if`, `while`, `for`, `switch`,
/// `begin`, `function`). The tokenizer splits their bodies into segments
/// (`if false; then :; cd x; fi`), so a cd there is a segment of its own
/// that may not run. Errs toward "inside": an opener counts in every
/// command position a segment starts with, also quoted (to the shell a
/// quoted one is a plain word), and a closer only as the plain first word
/// of a segment that is not piped and has no `)` (not a `case` pattern such
/// as `fi )`), before any heredoc or backquote on the line (the tokenizer
/// splits their bodies into segments too, `cat <<E` + newline + `fi`),
/// before any word the tokenizer may have split where the shell does not
/// (`may_split_inside_a_word`: `[[ x && fi ]]`) and before any group the
/// tokenizer may have ended early (`compound_openers`). A group the
/// tokenizer keeps in one segment opens nothing that outlasts it. Other
/// shells: all outside (tirith follows no cd there).
fn compound_scopes(segments: &[tokenize::Segment], shell: ShellType) -> Vec<CompoundScope> {
    let mut scopes = vec![CompoundScope::default(); segments.len()];
    if !matches!(shell, ShellType::Posix | ShellType::Fish) {
        return scopes;
    }
    let closers = if shell == ShellType::Fish {
        FISH_CLOSERS
    } else {
        POSIX_CLOSERS
    };
    let mut depth = 0usize;
    let mut closers_trusted = true;
    // The first segment of the outermost compound command still open, and
    // whether one of its segments so far may move the directory.
    let mut outermost: Option<(usize, bool)> = None;
    for (i, seg) in segments.iter().enumerate() {
        let raw = seg.raw.trim_start();
        let depth_before = depth;
        let first_word = raw
            .split(|c: char| c.is_whitespace() || matches!(c, '<' | '>'))
            .next()
            .unwrap_or("");
        // A `case` pattern list holds `)` (`fi )`) or is split at its `|`
        // (`fi|x)` is the segments `fi` and `x)`).
        let pattern_like = raw.contains(')')
            || segments.get(i + 1).is_some_and(|next| {
                matches!(next.preceding_separator.as_deref(), Some("|" | "|&"))
            });
        if closers_trusted && closers.contains(&first_word) && !pattern_like {
            depth = depth.saturating_sub(1);
        }
        // The tokenizer splits zsh's `>|` (a redirection past `noclobber`)
        // into a segment ending in `>` piped into this one, which then
        // starts with its target: `>| f if ...`.
        let after_clobber = i > 0
            && seg.preceding_separator.as_deref() == Some("|")
            && segments[i - 1].raw.trim_end().ends_with('>');
        let (opens, group_may_run_on) = compound_openers(raw, shell, after_clobber);
        depth = depth.saturating_add(opens);
        if group_may_run_on
            || raw.contains("<<")
            || raw.contains('`')
            || may_split_inside_a_word(raw, shell)
        {
            closers_trusted = false;
        }
        if depth_before == 0 && opens == 0 {
            continue;
        }
        scopes[i].inside = true;
        let (start, moves) = outermost.get_or_insert((i, false));
        *moves |=
            segment_may_change_dir(seg, shell) || segment_cd_hazard(seg, shell) == CdHazard::Rebind;
        if depth == 0 {
            let (start, moves) = (*start, *moves);
            outermost = None;
            if moves {
                scopes[start..=i].iter_mut().for_each(|s| s.moves = true);
            }
        }
    }
    if let Some((start, true)) = outermost {
        scopes[start..].iter_mut().for_each(|s| s.moves = true);
    }
    scopes
}

/// How many compound commands a segment (its text `raw`, trimmed) opens
/// that its later segments are inside: the openers in the run of
/// command-position words it starts with (`then if`, `! while`, `do {`,
/// bash `time -p while`, zsh `2>/dev/null if`, fish `and begin`; fish
/// `else if` opens nothing), and whether a group the
/// tokenizer ended in it may in fact run on into later segments. A group
/// the tokenizer keeps whole (a segment that starts with `{ ` or `(`, a
/// `coproc` body) opens nothing when it plainly ends the segment: its `}`
/// in command position (after `;`, `&` or a newline) or its `)`, then only
/// redirections. Otherwise the tokenizer may have ended it early where the
/// shell does not: a `}` that is an argument (`{ echo }; cd x; }`), or the
/// `)` of a `case` pattern inside parentheses (`( case x in y) ...`,
/// `$(case ...)`): then the segment opens one, and no later closer is
/// trusted. `redirected`: the segment starts after a redirection operator
/// (see `redirected` below).
fn compound_openers(raw: &str, shell: ShellType, redirected: bool) -> (usize, bool) {
    let fish = shell == ShellType::Fish;
    let (before_command, before_word, prefixes) = if fish {
        (
            FISH_OPENERS_BEFORE_COMMAND,
            FISH_OPENERS_BEFORE_WORD,
            FISH_COMMAND_PREFIXES,
        )
    } else {
        (
            POSIX_OPENERS_BEFORE_COMMAND,
            POSIX_OPENERS_BEFORE_WORD,
            POSIX_COMMAND_PREFIXES,
        )
    };
    let text = without_continuations(raw);
    let may_run_on = (1, true);
    if !fish
        && text.find('(').is_some_and(|open| {
            text[open..]
                .split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ';' | '&' | '|'))
                .any(|w| normalize_shell_token(w, shell) == "case")
        })
    {
        return may_run_on;
    }
    let held_brace = (text.starts_with('{') && text[1..].starts_with(char::is_whitespace))
        || (!fish
            && text.split_whitespace().next() == Some("coproc")
            && text.split_whitespace().any(|w| w == "{"));
    if held_brace || text.starts_with('(') {
        let closer = if text.starts_with('(') { ')' } else { '}' };
        return if group_ends_segment(&text, closer) {
            (0, false)
        } else {
            may_run_on
        };
    }
    let mut opens = 0;
    let mut previous = String::new();
    // zsh runs a compound command after a redirection (`2>/dev/null if
    // ...`, `> "$f" while ...`). Its target may span several of these
    // words (`> $(echo a b)`), so after one every later opener counts.
    let mut redirected = redirected;
    for word in text.split_whitespace() {
        let word = normalize_shell_token(word, shell).to_ascii_lowercase();
        // bash `coproc NAME while ...`: a name may sit between them.
        let after_coproc = !fish && previous == "coproc";
        if before_command.contains(&word.as_str()) {
            if !(fish && word == "if" && previous == "else") {
                opens += 1;
            }
        } else if before_word.contains(&word.as_str()) {
            opens += 1;
            break;
        } else if previous == "time" && word.starts_with('-') {
            // bash `time -p`, `time --`, `time -p --` before the command.
            continue;
        } else if is_redirection_word(&word) {
            redirected = true;
            continue;
        } else if !prefixes.contains(&word.as_str()) && !after_coproc && !redirected {
            break;
        }
        previous = word;
    }
    (opens, false)
}

/// `true` for a word that starts with a redirection operator: `>f`,
/// `2>&1`, `&>/dev/null`, `<<<x`, or a bare `>` before its target.
fn is_redirection_word(word: &str) -> bool {
    word.trim_start_matches(|c: char| c.is_ascii_digit())
        .starts_with(['<', '>'])
        || word.starts_with("&>")
}

/// `true` when the tokenizer may have split the segment `raw` inside a
/// word the shell reads whole, so the first word of a later segment may be
/// text in that word rather than a reserved word that closes a compound
/// command (`compound_scopes`). The tokenizer tracks quotes, parentheses
/// and `${...}`, not brackets: the shells read `[[ x && fi ]]` whole across
/// `&&`, `||`, a regex `|` and newlines, and `$[ 1 && fi ]` and a
/// subscript (`a[1 && fi ]=2`, fish `$x[1 && end ]`) whole too, so any
/// `[` that does not start a word counts. So does a `$'...'` string, which
/// the tokenizer reads as plain single quotes (`$'\' && fi '` is one word),
/// and in fish any `{`: brace expansion reads `{a && end }` as one token.
fn may_split_inside_a_word(raw: &str, shell: ShellType) -> bool {
    let text = without_continuations(raw);
    let mut previous: Option<char> = None;
    for c in text.chars() {
        if c == '[' && previous.is_some_and(|p| !p.is_whitespace()) {
            return true;
        }
        previous = Some(c);
    }
    text.contains("$'") || (shell == ShellType::Fish && text.contains('{'))
}

/// `true` when the segment `text` ends with the group closer `closer`
/// (`}` or `)`) followed by nothing but redirections (`> log`,
/// `2>/dev/null`), a `}` also in command position: after an unescaped `;`
/// or `&`, or a newline.
fn group_ends_segment(text: &str, closer: char) -> bool {
    let Some(at) = text.rfind(closer) else {
        return false;
    };
    let rest = text[at + 1..].trim_start();
    let redirections_only = rest.is_empty()
        || rest
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .starts_with(['<', '>'])
        || rest.starts_with("&>");
    if !redirections_only {
        return false;
    }
    if closer == ')' {
        return true;
    }
    let before = text[..at].trim_end_matches([' ', '\t']);
    before.ends_with('\n')
        || (before.ends_with([';', '&']) && !before[..before.len() - 1].ends_with('\\'))
}

/// What a segment may do to a later literal `cd`, worst last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CdHazard {
    None,
    /// It may set `CDPATH` (zsh: `cdpath`), which a cd to a bare directory
    /// name searches before the working directory: an unexported shell
    /// variable is enough, so tirith's own environment cannot show it. The
    /// tracking also starts at this hazard when the shell's environment
    /// already has a `CDPATH` (`AnalysisContext.cdpath_inherited`).
    Cdpath,
    /// It may redefine what `cd` / `pushd` run (a function, an alias, a
    /// disabled builtin, a startup file of a nested shell), run code later
    /// (a trap, a traced `PS4`), or run code tirith cannot read in the shell
    /// as its words expand (`runs_code_in_shell`): the directory becomes
    /// unknown and no later literal cd is trusted.
    Rebind,
}

/// The hazard of every segment of `text` (a whole command, where segment
/// positions are not known).
fn text_cd_hazard(text: &str, shell: ShellType) -> CdHazard {
    tokenize::tokenize(text, shell)
        .iter()
        .map(|seg| segment_cd_hazard(seg, shell))
        .max()
        .unwrap_or(CdHazard::None)
}

/// What the heredoc bodies that `shell_execution_view` blanked out of the
/// root's view (`raw` -> `view`) may do. An unquoted heredoc body expands in
/// the shell before its command runs, so a directory-changing word in a body
/// (bash 5.3 `${ cd x; }`) makes the whole line start in an unknown
/// directory, and the worst hazard of the raw line counts from its start.
fn heredoc_effects(raw: &str, view: &str, shell: ShellType) -> InputEffects {
    let dir_change_words = |text: &str| {
        let is_dir_change = |w: &str| DIR_CHANGE_WORDS.contains(&w.to_ascii_lowercase().as_str());
        split_shell_words(text)
            .filter(|w| is_dir_change(&normalize_shell_token(w, shell)))
            .count()
            + split_shell_words(&without_quoting(text))
                .filter(|w| is_dir_change(w))
                .count()
    };
    InputEffects {
        changes_dir: dir_change_words(raw) > dir_change_words(view),
        elsewhere: false,
        hazard: text_cd_hazard(raw, shell),
    }
}

/// What one executable input may do to a nested body run by the command.
#[derive(Debug, Clone, Copy)]
struct InputEffects {
    /// A segment other than the last may change the directory (a later
    /// segment may run the body there), or starts its child in another one.
    changes_dir: bool,
    /// A segment starts its child on another host, in a container or under
    /// another root (`starts_child_on_other_filesystem`).
    elsewhere: bool,
    /// The worst `CdHazard` of its segments.
    hazard: CdHazard,
}

fn input_effects(input: &str, shell: ShellType) -> InputEffects {
    let segments = tokenize::tokenize(input, shell);
    let mut effects = InputEffects {
        changes_dir: false,
        elsewhere: false,
        hazard: CdHazard::None,
    };
    for (i, seg) in segments.iter().enumerate() {
        effects.elsewhere |= starts_child_on_other_filesystem(seg, shell);
        effects.changes_dir |= starts_child_elsewhere(seg, shell)
            || (i + 1 < segments.len()
                && !runs_in_child_process(seg, shell)
                && segment_may_change_dir(seg, shell));
        if effects.hazard < CdHazard::Rebind {
            effects.hazard = effects.hazard.max(segment_cd_hazard(seg, shell));
        }
    }
    effects
}

/// `true` when the segment's command is a program that runs its arguments
/// in another process (a shell, `env`, `sudo`, ...), so a `cd` among them
/// (`sh -c 'cd infra && ...'`) cannot change this shell's directory. A
/// function or alias of that name defined on the line is a
/// `CdHazard::Rebind`, which makes a nested body start in an unknown
/// directory anyway.
fn runs_in_child_process(seg: &tokenize::Segment, shell: ShellType) -> bool {
    seg.command
        .as_deref()
        .is_some_and(|cmd| CHILD_RUNNERS.contains(&command_basename(cmd, shell).as_ref()))
}

/// `true` when the segment's command starts the program it runs (a nested
/// shell body among them) in another directory: `env -C dir`, `sudo -D dir`
/// or a login `sudo -i` / `su -`, PowerShell `-WorkingDirectory`, `find
/// -execdir`, or anywhere `starts_child_on_other_filesystem` covers.
fn starts_child_elsewhere(seg: &tokenize::Segment, shell: ShellType) -> bool {
    if starts_child_on_other_filesystem(seg, shell) {
        return true;
    }
    let Some(cmd) = seg.command.as_deref() else {
        return false;
    };
    let args: Vec<String> = seg
        .args
        .iter()
        .map(|arg| normalize_shell_token(arg, shell))
        .collect();
    let short_option_with = |word: &str, letters: &[char]| {
        word.starts_with('-')
            && !word.starts_with("--")
            && word.chars().skip(1).any(|c| letters.contains(&c))
    };
    let any_arg = |pred: &dyn Fn(&str) -> bool| args.iter().any(|arg| pred(arg));
    match command_basename(cmd, shell).as_ref() {
        "env" => any_arg(&|a| short_option_with(a, &['C']) || a.starts_with("--chdir")),
        "sudo" => any_arg(&|a| {
            short_option_with(a, &['D', 'i']) || a.starts_with("--chdir") || a == "--login"
        }),
        "su" | "runuser" => {
            any_arg(&|a| a == "-" || short_option_with(a, &['l']) || a == "--login")
        }
        "pwsh" | "powershell" => any_arg(&|a| a.to_ascii_lowercase().starts_with("-w")),
        "find" => any_arg(&|a| a == "-execdir" || a == "-okdir"),
        _ => false,
    }
}

/// `true` when the segment's command starts the program it runs on another
/// host, in a container, or under another root or mount namespace (`ssh`,
/// `docker`, `kubectl`, `chroot`, `bwrap`, ...), where even an absolute path
/// may name a file tirith cannot read.
fn starts_child_on_other_filesystem(seg: &tokenize::Segment, shell: ShellType) -> bool {
    const RUNNERS: &[&str] = &[
        "bwrap",
        "chroot",
        "docker",
        "firejail",
        "incus",
        "kubectl",
        "lxc",
        "machinectl",
        "nerdctl",
        "nsenter",
        "podman",
        "ssh",
        "systemd-run",
        "unshare",
        "vagrant",
    ];
    seg.command
        .as_deref()
        .is_some_and(|cmd| RUNNERS.contains(&command_basename(cmd, shell).as_ref()))
}

/// Where a nested shell body starts, from the effects of the other
/// executable inputs of the same command (the enclosing command and its
/// other nested bodies: which of them encloses the body, and where, is not
/// known). The body starts in an unknown directory when one of them may
/// change the directory before a later segment (`cd x; bash -c '...'`),
/// starts its child elsewhere (`env -C x sh -c '...'`) or may run code
/// later or in the child (`trap`, functions, startup files), on another
/// host or filesystem (`ssh host '...'`: `WorkDir::Elsewhere`), and it
/// inherits their worst `CdHazard` (`CDPATH=/x bash -c '...'`).
/// Over-approximates: a false positive only makes a plan path in the body
/// unresolvable. Otherwise it starts in `start_dir`, the command's own
/// directory (`None`: unknown).
fn nested_start(
    start_dir: Option<&Path>,
    others: impl Iterator<Item = InputEffects>,
) -> (WorkDir, CdHazard) {
    let (changes_dir, elsewhere, hazard) = others.fold(
        (false, false, CdHazard::None),
        |(dir, elsewhere, hazard), other| {
            (
                dir || other.changes_dir,
                elsewhere || other.elsewhere,
                hazard.max(other.hazard),
            )
        },
    );
    match start_dir {
        _ if elsewhere => (WorkDir::Elsewhere, hazard),
        Some(dir) if !changes_dir && hazard != CdHazard::Rebind => {
            (WorkDir::Known(dir.to_path_buf()), hazard)
        }
        _ => (WorkDir::Unknown, hazard),
    }
}

/// Words that redefine commands, disable builtins, or run code from
/// elsewhere: `fc` re-runs a history entry, zsh `emulate -c` evaluates its
/// argument and `zmodload` can load a builtin (`.` and zsh's `r` count only
/// as a command, see `runs_as_command`). `setopt`, `unsetopt` and `shopt`
/// change how later words are read: bash's `autocd` runs a directory name
/// as `cd`, zsh's `globsubst` lets data hold glob qualifiers that run code.
const CD_REBINDING_WORDS: &[&str] = &[
    "alias",
    "aliases",
    "autoload",
    "disable",
    "emulate",
    "enable",
    "eval",
    "fc",
    "function",
    "functions",
    "setopt",
    "shopt",
    "source",
    "trap",
    "unsetopt",
    "zmodload",
];

/// Variables and options whose value runs as code, in this shell or in a
/// nested one, or chooses the startup files a nested shell runs (which may
/// set `CDPATH` or define `cd`): bash `PS4` (a `${ ...; }` substitution in it
/// runs in this shell at every command traced by `set -x`, bash 5.3+),
/// `BASH_ENV`, `--rcfile`, `--init-file` and exported `BASH_FUNC_*`
/// functions, zsh `ZDOTDIR`, and fish `--init-command` and its configuration
/// under the XDG directories. Looked for anywhere in a segment.
const CODE_VARIABLE_NAMES: &[&str] = &[
    "bash_env",
    "bash_func_",
    "init-command",
    "init-file",
    "ps4",
    "rcfile",
    "xdg_config_dirs",
    "xdg_config_home",
    "xdg_data_dirs",
    "zdotdir",
];

/// Variables that also choose a nested shell's startup files, but whose
/// names are too short to look for as a substring: `HOME` (zsh's
/// `~/.zshenv`, fish's configuration, login shells) and `ENV` (an
/// interactive `sh`). They count where a segment assigns them.
const STARTUP_VARIABLES: &[&str] = &["env", "home"];

/// Builtins that set a variable from data or from their arguments' values
/// (`read y < f; (( y ))` sets whatever `f` names; `printf -v y %s%s CD
/// PATH`), so the variable a later expansion or arithmetic evaluation
/// assigns cannot be read from the line.
const VARIABLE_READING_WORDS: &[&str] = &[
    "for",
    "getln",
    "getopts",
    "mapfile",
    "readarray",
    "read",
    "select",
    "sysread",
    "vared",
    "zparseopts",
];

/// Builtins that assign the variables their arguments name.
const DECLARING_WORDS: &[&str] = &[
    "declare", "export", "float", "integer", "let", "local", "nameref", "private", "readonly",
    "set", "typeset",
];

/// Programs that run their arguments in a child process (a shell, `env`,
/// `sudo`, ...); see `runs_in_child_process`.
const CHILD_RUNNERS: &[&str] = &[
    "ash", "bash", "dash", "doas", "env", "fish", "ksh", "mksh", "nice", "nohup", "pwsh", "setsid",
    "sh", "stdbuf", "su", "sudo", "timeout", "xargs", "zsh",
];

/// A segment's text in the forms the hazard checks look at: as written, with
/// every quote and escape character dropped (`without_quoting`), decoded as a
/// whole the way the shell decodes its quoting (a `$'...'` string may hold
/// spaces and brackets), and word by word, decoded (`words`) and then
/// lower-cased (`decoded`).
struct SegmentText<'a> {
    raw: &'a str,
    stripped: Cow<'a, str>,
    decoded_raw: String,
    words: Vec<String>,
    decoded: Vec<String>,
}

impl<'a> SegmentText<'a> {
    fn new(seg: &'a tokenize::Segment, shell: ShellType) -> Self {
        let raw = seg.raw.as_str();
        let words: Vec<String> = split_shell_words(raw)
            .filter(|w| !w.is_empty())
            .map(|w| normalize_shell_token(w, shell))
            .collect();
        Self {
            raw,
            stripped: without_quoting(raw),
            decoded_raw: normalize_shell_token(raw, shell),
            decoded: words.iter().map(|w| w.to_ascii_lowercase()).collect(),
            words,
        }
    }

    /// `needle` (lower case) occurs in any form, ignoring ASCII case.
    /// Unchanged forms need no second scan of the same bytes.
    fn names(&self, needle: &str) -> bool {
        contains_ignore_ascii_case(self.raw, needle)
            || (self.stripped != self.raw && contains_ignore_ascii_case(&self.stripped, needle))
            || (self.decoded_raw != self.raw
                && self.decoded_raw.as_str() != self.stripped.as_ref()
                && contains_ignore_ascii_case(&self.decoded_raw, needle))
            || self.decoded.iter().any(|w| w.contains(needle))
    }

    /// One of `list` (lower case) is a word, decoded or with quoting dropped.
    fn has_word(&self, list: &[&str]) -> bool {
        self.decoded.iter().any(|w| list.contains(&w.as_str()))
            || split_shell_words(&self.stripped)
                .any(|w| list.iter().any(|entry| w.eq_ignore_ascii_case(entry)))
    }

    /// A word assigns the variable `name` (lower case): `name=...`,
    /// `name+=...`, or the bare name given to a declaring builtin.
    fn assigns(&self, name: &str) -> bool {
        self.decoded.iter().any(|w| {
            w.strip_prefix(name)
                .is_some_and(|rest| rest.starts_with('=') || rest.starts_with("+="))
        }) || (self.has_word(DECLARING_WORDS) && self.decoded.iter().any(|w| w == name))
    }
}

/// What `seg` may do to a later literal `cd` (see `CdHazard`). This is a
/// list of known shell features, checked with over-approximation, not a
/// proof: words count as the shell decodes them and with every quote and
/// escape character dropped, as in `segment_may_change_dir`, and expansion
/// syntax counts even inside single quotes.
///
/// `Rebind`: a function definition; `alias`, `enable` / `disable`, `eval`,
/// `source`, `.`, `trap`, `autoload`, `fc`, zsh `r`, `emulate` or
/// `zmodload`; a command word built by an expansion; code tirith cannot read
/// that runs in the shell as the words expand (`runs_code_in_shell`: a bash
/// 5.3 `${ cmd; }`, a fish `(cmd)`, or an arithmetic or other evaluation of
/// a variable's value); a variable or option that runs code or picks a
/// nested shell's startup files (`CODE_VARIABLE_NAMES`, an assigned `HOME`
/// or `ENV`, fish `-C`); a variable named through an expansion, brace or
/// glob by a builtin that assigns or tests it or by a program that passes it
/// to a child (`export "$n=$v"`, `export C{D,}PATH=/x`, `test -v "$z"`,
/// `env "$n=$v" bash -c '...'`), or a nameref (`declare -n`), since such a
/// variable may be any of those; or any PowerShell / cmd segment (tirith
/// models neither language's variables, functions or aliases, and both run
/// `cd..`).
///
/// `Cdpath`: the segment names `CDPATH` in any such spelling (`CD''PATH`,
/// `CD\PATH`, `$'\x43DPATH'`, a backslash-newline inside the name); has any
/// expansion syntax (`v=CD; y=${v}PATH=5; : $((y))` assigns the variable the
/// value of `y` names, and text the shell keeps literal can still be
/// evaluated later in this shell, as in `declare -a 'a=($((...)))'`); reads
/// a variable from data or arguments (`read`, `printf -v`, `for`, ...); or
/// passes a brace or glob pattern to a declaring builtin or into an array
/// assignment (`y=(*)` puts file names in a variable).
fn segment_cd_hazard(seg: &tokenize::Segment, shell: ShellType) -> CdHazard {
    if matches!(shell, ShellType::PowerShell | ShellType::Cmd) {
        return CdHazard::Rebind;
    }
    let text = SegmentText::new(seg, shell);
    let raw = text.raw;
    let declaring = text.has_word(DECLARING_WORDS);
    let expands =
        has_expansion_syntax(raw, shell) || has_expansion_syntax(&text.decoded_raw, shell);
    let sets_from_data = text.has_word(VARIABLE_READING_WORDS)
        || (text.has_word(&["printf"]) && text.decoded.iter().any(|w| w.starts_with("-v")));
    let passes_to_child = text.decoded.iter().any(|w| {
        let base = w.rsplit('/').next().unwrap_or(w);
        CHILD_RUNNERS.contains(&base)
    });
    // `test -v "$z"` / `[[ -v $z ]]` evaluate a subscript in the name.
    let tests_a_variable = (text.has_word(&["test", "["]) || raw.contains("[["))
        && text.words.iter().any(|w| w == "-v" || w == "-R");
    let nameref = text.has_word(&["nameref"])
        || (declaring
            && text
                .decoded
                .iter()
                .any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains('n')));
    let command_is_expanded = seg.command.as_deref().is_some_and(|cmd| {
        cmd.contains(['$', '`']) || (shell == ShellType::Fish && cmd.contains('('))
    });

    if command_is_expanded
        || text.has_word(CD_REBINDING_WORDS)
        || runs_as_command(seg, shell, &[".", "r"])
        || defines_a_function(raw)
        || runs_code_in_shell(&text, shell)
        || CODE_VARIABLE_NAMES.iter().any(|name| text.names(name))
        || STARTUP_VARIABLES.iter().any(|name| text.assigns(name))
        || runs_fish_init_command(&text.words)
        || nameref
        || ((declaring || sets_from_data || passes_to_child || tests_a_variable)
            && names_a_variable_dynamically(raw, shell))
    {
        return CdHazard::Rebind;
    }

    if text.names("cdpath")
        || expands
        || sets_from_data
        || (declaring && raw.contains(['{', '}', '*', '?', '[', ']']))
        || (raw.contains("=(") && raw.contains(['{', '*', '?', '[']))
    {
        return CdHazard::Cdpath;
    }
    CdHazard::None
}

/// `true` when expanding the segment's words may run code tirith cannot
/// read in the shell itself, which can change the directory or define `cd`
/// or `tirith`: a command substitution that runs in the current shell
/// (`has_current_shell_substitution`), a zsh glob qualifier that runs code
/// (`has_glob_qualifier_code`), or an evaluation of a variable's value
/// (`evaluates_data`), which runs a bash 5.3 `${ cmd; }` held in it.
fn runs_code_in_shell(text: &SegmentText<'_>, shell: ShellType) -> bool {
    has_current_shell_substitution(text.raw, shell)
        || has_current_shell_substitution(&text.decoded_raw, shell)
        || (shell == ShellType::Posix && has_glob_qualifier_code(&without_continuations(text.raw)))
        || evaluates_data(text)
}

/// `true` when `text`, quoted or not (quoted text can be evaluated later),
/// opens a command substitution that runs in the shell itself, so its
/// commands change the directory or define functions for the rest of the
/// line, also when its command word is built from a variable (`f=c; f+=d;
/// : ${ $f x; }`): bash 5.3, ksh93 and mksh `${ cmd; }` and `${| cmd; }`
/// (`${` then a blank, a newline or `|`, also across a backslash-newline),
/// and in fish any `(cmd)` or `$(cmd)`.
fn has_current_shell_substitution(text: &str, shell: ShellType) -> bool {
    if shell == ShellType::Fish && text.contains('(') {
        return true;
    }
    without_continuations(text).as_bytes().windows(3).any(|w| {
        w[0] == b'$' && w[1] == b'{' && matches!(w[2], b' ' | b'\t' | b'\n' | b'\r' | b'|')
    })
}

/// `true` when `text` may hold a zsh glob qualifier list that runs code in
/// the shell for each match, `e` (`*(e:'$c x':)`, `dir(N.e'...')`) or `+`
/// (`*(+$c)`): an unquoted `(` right after a word, pattern or closing-quote
/// character (not after `$`, `=`, `<`, `>`, `@`, `!`, a blank or another
/// `(`) whose list, up to the next `)`, holds an `e` or a `+`. Quoted text
/// becomes a pattern only through `globsubst`, `${~z}` or `eval`, which
/// count on their own.
///
/// Linear in the length of `text`: the list read for one `(` ends at the
/// next `)` (or the end of the text), and a later `(` before that point
/// would read the rest of the same list, which the scan only gets past when
/// it holds no `e` or `+`, so it is not read again.
fn has_glob_qualifier_code(text: &str) -> bool {
    let bytes = text.as_bytes();
    // The open quote, and whether it is an ANSI-C `$'...'` string.
    let mut quote: Option<(u8, bool)> = None;
    // Where the last list read ends: its `)`, or the end of the text.
    let mut read_to = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some((q, ansi_c)) => {
                if b == b'\\' && (q == b'"' || ansi_c) {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'\\' => {
                    i += 2;
                    continue;
                }
                b'\'' | b'"' => quote = Some((b, b == b'\'' && i > 0 && bytes[i - 1] == b'$')),
                b'(' if i >= read_to
                    && i > 0
                    && (bytes[i - 1].is_ascii_alphanumeric()
                        || matches!(
                            bytes[i - 1],
                            b'_' | b'*'
                                | b'?'
                                | b']'
                                | b'}'
                                | b')'
                                | b'.'
                                | b'/'
                                | b'-'
                                | b'~'
                                | b'\''
                                | b'"'
                        )) =>
                {
                    let list = &bytes[i + 1..];
                    let len = list.iter().position(|&c| c == b')').unwrap_or(list.len());
                    if list[..len].iter().any(|&c| c == b'e' || c == b'+') {
                        return true;
                    }
                    read_to = i + 1 + len;
                }
                _ => {}
            },
        }
        i += 1;
    }
    false
}

/// Number comparisons, which evaluate their operands as arithmetic in bash
/// and zsh `[[`, and in ksh93 `[` and `test` too.
const ARITHMETIC_TESTS: &[&str] = &["-eq", "-ge", "-gt", "-le", "-lt", "-ne"];

/// `true` when the segment may evaluate a variable's value (also one built
/// from quoted pieces with `+=`, read from a file, or set before the line)
/// as an arithmetic expression, a parameter name or an array assignment.
/// bash then assigns any variable the expression names (`z=CD; z+=PATH=5;
/// (( z ))` sets `CDPATH`) and expands a subscript in it, which runs a bash
/// 5.3 `${ cmd; }` held in the value in the shell itself (`z='a[${ cd x; }]';
/// (( z ))`). The contexts: `((` (also `$((` and `for ((`), `$[`, `let`, a
/// number comparison (`ARITHMETIC_TESTS`), an integer or float attribute
/// (`declare -i`, zsh `integer` / `float` / `typeset -E`), a subscript
/// (`a[z]=1`, `${a[z]}`, `[[ -v a[z] ]]`, `b=([z]=1)`), a substring offset
/// (`${s:z}`), an indirection (`${!z}`), zsh parameter flags (`${(e)z}`), a
/// prompt expansion (`${z@P}`), and a declaring builtin given a quoted or
/// expanded compound assignment, which it parses again (`declare -a
/// "q=($z)"`).
fn evaluates_data(text: &SegmentText<'_>) -> bool {
    let in_text = |s: &str| {
        s.contains("((") || s.contains("$[") || has_subscript(s) || parameter_expansion_evaluates(s)
    };
    in_text(&without_continuations(text.raw))
        || in_text(&text.decoded_raw)
        || text.has_word(&["float", "integer", "let"])
        || text
            .decoded
            .iter()
            .any(|w| ARITHMETIC_TESTS.contains(&w.as_str()))
        || (text.has_word(&["declare", "local", "private", "typeset"])
            && text.words.iter().any(|w| {
                (w.starts_with('-') || w.starts_with('+'))
                    && !w.starts_with("--")
                    && w.contains(['i', 'E', 'F'])
            }))
        || (text.has_word(DECLARING_WORDS) && reparses_compound_assignment(text.raw))
}

/// `true` when `text` subscripts a variable: a `[` right after a name
/// character (`a[z]`, `${a[z]}`, `'a[z]'`), or keys in a compound array
/// assignment (`b=([z]=1)`). Indexed-array subscripts are arithmetic.
fn has_subscript(text: &str) -> bool {
    (text.contains("=(") && text.contains('['))
        || text
            .as_bytes()
            .windows(2)
            .any(|w| w[1] == b'[' && (w[0].is_ascii_alphanumeric() || w[0] == b'_'))
}

/// `true` when a `${...}` parameter expansion in `text` evaluates a value:
/// an indirection `${!z}`, zsh flags `${(e)z}`, a zsh glob substitution
/// `${~z}` (glob qualifiers in the value run code), a subscript `${a[z]}`, a
/// substring offset `${s:z}` / `${s: -1}` (a `:` not followed by one of
/// `-=?+`), or a prompt expansion `${z@P}`.
fn parameter_expansion_evaluates(text: &str) -> bool {
    text.match_indices("${").any(|(at, _)| {
        let rest = &text[at + 2..];
        let mut chars = rest.chars().peekable();
        match chars.peek() {
            Some('!' | '(' | '~') => return true,
            Some('#') => {
                chars.next();
            }
            _ => {}
        }
        let mut named = false;
        while chars
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
        {
            chars.next();
            named = true;
        }
        if !named
            && chars
                .peek()
                .is_some_and(|c| matches!(c, '@' | '*' | '#' | '?' | '$' | '-'))
        {
            chars.next();
        }
        match chars.next() {
            Some('[') => true,
            Some(':') => !matches!(chars.next(), Some('-' | '=' | '?' | '+')),
            Some('@') => chars.next() == Some('P'),
            _ => false,
        }
    })
}

/// `true` when a word of `raw` (split at whitespace) holds `=(` after a
/// quote, a backslash or expansion syntax: a declaring builtin parses such a
/// word again as a compound array assignment and expands what the quotes or
/// the expansion put in it (`declare -a "q=($z)"` runs a `${ cmd; }` held in
/// `z`; an unquoted `q=($z)` does not).
fn reparses_compound_assignment(raw: &str) -> bool {
    raw.split_whitespace().any(|word| {
        word.find("=(")
            .is_some_and(|at| word[..at].contains(['\'', '"', '\\', '$']))
    })
}

/// Variables a prefix assignment of the apply hands to `terraform` that
/// matter when it is a script (a version-manager shim in bash, zsh or fish),
/// which reads startup files from them before it runs the real binary, or
/// that the shell reads to trace the command (`PS4` under `set -x`). `ENV`
/// is left out: only an interactive `sh` reads it.
const PREFIX_STARTUP_VARIABLES: &[&str] = &[
    "bash_env",
    "home",
    "ps4",
    "xdg_config_dirs",
    "xdg_config_home",
    "xdg_data_dirs",
    "zdotdir",
];

/// `true` when the IaC segment's own words may move the directory its
/// command runs in as they expand: a directory-change word or an expanded
/// command word (`segment_may_change_dir`); in a POSIX shell or fish, code
/// that runs in the shell (`runs_code_in_shell`: `${ $f x; }`, `$(( z ))`
/// over data, a fish `(cmd)`) or a prefix assignment of a
/// `PREFIX_STARTUP_VARIABLES` variable; in PowerShell, a subexpression,
/// grouping or method call (any `(`), which runs before the command.
/// Expanding a variable in a cmd word or a plain PowerShell variable runs
/// nothing on the line; earlier commands on a PowerShell or cmd line count
/// through `CdHazard::Rebind`.
fn apply_words_may_move(seg: &tokenize::Segment, shell: ShellType) -> bool {
    if segment_may_change_dir(seg, shell) {
        return true;
    }
    match shell {
        ShellType::PowerShell => seg.raw.contains('('),
        ShellType::Cmd => false,
        ShellType::Posix | ShellType::Fish => {
            runs_code_in_shell(&SegmentText::new(seg, shell), shell)
                || prefix_assigns(seg, shell, PREFIX_STARTUP_VARIABLES)
        }
    }
}

/// `true` when a prefix assignment of the segment (a word before its
/// command, as the shell decodes it) sets one of `names` (lower case).
fn prefix_assigns(seg: &tokenize::Segment, shell: ShellType, names: &[&str]) -> bool {
    split_shell_words(&seg.raw)
        .filter(|w| !w.is_empty())
        .map(|w| normalize_shell_token(w, shell))
        .map_while(|w| assignment_name(&w).map(str::to_ascii_lowercase))
        .any(|name| names.contains(&name.as_str()))
}

/// The variable a `name=value` or `name+=value` word assigns.
fn assignment_name(word: &str) -> Option<&str> {
    let (name, _) = word.split_once('=')?;
    let name = name.strip_suffix('+').unwrap_or(name);
    (!name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then_some(name)
}

/// `true` when some word of `raw` (split at whitespace only) names a
/// variable through an expansion, a brace or a glob: the part before its
/// first `=` (all of it when there is none) has expansion syntax or one of
/// `{ } * ? [ ]` (`"$n=$v"`, `${v}PATH=/x`, `C{D,}PATH=/x`, `$x`).
fn names_a_variable_dynamically(raw: &str, shell: ShellType) -> bool {
    raw.split_whitespace().any(|word| {
        let name = word.split('=').next().unwrap_or(word);
        has_expansion_syntax(name, shell) || name.contains(['{', '}', '*', '?', '[', ']'])
    })
}

/// `true` when the segment runs fish with an init command (`-C`, also
/// bundled with other short options, or a prefix of `--init-command`),
/// which runs before the body and may define `cd`.
fn runs_fish_init_command(words: &[String]) -> bool {
    words
        .iter()
        .any(|w| w.rsplit('/').next().is_some_and(|base| base == "fish"))
        && words.iter().any(|w| {
            (w.starts_with('-') && !w.starts_with("--") && w.contains('C'))
                || w.starts_with("--ini")
        })
}

/// `raw` with backslash-newline continuations removed and then every quote
/// and escape character dropped (`CD''PATH`, `C"D"PATH`, `CD\` + newline +
/// `PATH` all become `CDPATH`).
fn without_quoting(raw: &str) -> Cow<'_, str> {
    let text = without_continuations(raw);
    if text.contains(['\'', '"', '\\', '`', '^', '$']) {
        Cow::Owned(
            text.chars()
                .filter(|c| !matches!(c, '\'' | '"' | '\\' | '`' | '^' | '$'))
                .collect(),
        )
    } else {
        text
    }
}

/// `text` with backslash-newline line continuations removed. Borrow unchanged
/// input: directory and lookup checks revisit these views for each segment.
fn without_continuations(text: &str) -> Cow<'_, str> {
    let mut text = Cow::Borrowed(text);
    for continuation in ["\\\r\n", "\\\n"] {
        if text.contains(continuation) {
            text = Cow::Owned(text.replace(continuation, ""));
        }
    }
    text
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

/// `true` when the segment defines a shell function (`f() { ...; }`,
/// `function f { ...; }`): `(` then `)` with only whitespace between.
fn defines_a_function(raw: &str) -> bool {
    let mut open = false;
    for c in raw.chars() {
        match c {
            '(' => open = true,
            ')' if open => return true,
            c if c.is_whitespace() => {}
            _ => open = false,
        }
    }
    false
}

/// `true` when the segment runs one of `words` as a command: its command
/// word, or such a word in command position anywhere in it (`{ . env.sh; }`,
/// `if . env.sh`, `builtin . env.sh`, `X=1 . env.sh`). For `.` (source a
/// file), `cd .` and `find . -name x` do not count; for zsh's `r` (re-run
/// the previous command), `grep r` does not.
fn runs_as_command(seg: &tokenize::Segment, shell: ShellType, words: &[&str]) -> bool {
    const COMMAND_STARTERS: &[&str] = &[
        "!", "builtin", "command", "do", "elif", "else", "exec", "if", "then", "time", "until",
        "while",
    ];
    if seg
        .command
        .as_deref()
        .is_some_and(|cmd| words.contains(&normalize_shell_token(cmd, shell).as_str()))
    {
        return true;
    }
    // `true` while the next word is in command position.
    let mut command_position = true;
    for word in split_shell_words(&seg.raw).filter(|w| !w.is_empty()) {
        let word = normalize_shell_token(word, shell);
        if command_position && words.contains(&word.as_str()) {
            return true;
        }
        command_position = COMMAND_STARTERS.contains(&word.to_ascii_lowercase().as_str())
            || (command_position && assignment_name(&word).is_some());
    }
    false
}

/// `true` when `text` has expansion syntax anywhere, quoted or not: a `$`
/// parameter, arithmetic or command expansion (`$?`, `$#`, `$$`, `$!` and
/// `$-` are numbers or flags and cannot spell a name; `$'...'` and `$"..."`
/// are quotes), a backquote, or, in fish, a `(command)` substitution.
/// Quoting is ignored on purpose: text the shell keeps literal here can still
/// be evaluated later in this shell (`PS4='$((...))'` under `set -x`,
/// `declare -a 'a=($((...)))'`, `[ -v 'a[$((...))]' ]`).
fn has_expansion_syntax(text: &str, shell: ShellType) -> bool {
    let fish = shell == ShellType::Fish;
    let bytes = text.as_bytes();
    bytes.iter().enumerate().any(|(i, &b)| match b {
        b'$' => match bytes.get(i + 1) {
            Some(b'?' | b'#' | b'$' | b'!' | b'-') | None => false,
            Some(c) => {
                c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        b'_' | b'{' | b'(' | b'[' | b'@' | b'*' | b'=' | b'~' | b'^' | b'+'
                    )
            }
        },
        b'`' => !fish,
        b'(' => fish,
        _ => false,
    })
}

/// `true` when `segments[i]` runs whenever the line runs, in the shell
/// process itself: it starts its and-or list (after nothing, `;` or a
/// newline; not after `&`, `&&`, `||` or a pipe), is not piped into the next
/// segment, and its and-or list is not backgrounded with `&`.
fn cd_runs_unconditionally(segments: &[tokenize::Segment], i: usize) -> bool {
    if !matches!(
        segments[i].preceding_separator.as_deref(),
        None | Some(";" | "\n")
    ) {
        return false;
    }
    for (k, next) in segments.iter().enumerate().skip(i + 1) {
        match next.preceding_separator.as_deref() {
            Some("&&" | "||") => {}
            Some("|" | "|&") if k == i + 1 => return false,
            Some("|" | "|&") => {}
            Some("&") => return false,
            _ => return true,
        }
    }
    true
}

/// For each segment, `true` when every separator from the start of its
/// and-or list up to it is `&&` (no `||` or pipe can skip a segment of the
/// list before it). One pass, so a long `&&` chain is not walked back again
/// for every segment.
fn and_only_through(segments: &[tokenize::Segment]) -> Vec<bool> {
    let mut and_only = false;
    segments
        .iter()
        .map(|seg| {
            let sep = seg.preceding_separator.as_deref();
            and_only = starts_and_or_list(sep) || (sep == Some("&&") && and_only);
            and_only
        })
        .collect()
}

/// The plan path that `tirith iac check-plan` records in `segments[i - 1]`
/// when that check-plan surely runs, and succeeds, before `segments[i]`:
/// `segments[i]` follows it with `&&`, and every separator back to the start
/// of the and-or list is `&&` too (no `||` or pipe can skip it). `and_only`
/// is `and_only_through(segments)`.
fn check_plan_chained_before(
    segments: &[tokenize::Segment],
    and_only: &[bool],
    i: usize,
) -> Option<PathBuf> {
    let prev = i.checked_sub(1)?;
    if segments[i].preceding_separator.as_deref() != Some("&&") || !and_only[prev] {
        return None;
    }
    check_plan_recorded_path(&segments[prev])
}

/// `true` when the bare word `tirith` in a check-plan chain may run something
/// other than tirith. In cmd it always may: cmd runs a `tirith.bat`,
/// `tirith.cmd` or `tirith.exe` in the current directory before it searches
/// `PATH`. Elsewhere, when some segment other than a plain `tirith iac
/// check-plan` could make the word run something else: it names `tirith` (an
/// alias, function or `hash` entry), changes `PATH`, defines a function,
/// evaluates code that could, or runs code tirith cannot read in the shell
/// (`CdHazard::Rebind`: a trap, a command word built by an expansion, a bash
/// 5.3 `${ cmd; }`, arithmetic over data, `export "$n=/x"` for `PATH`, and
/// any PowerShell command, since tirith models neither PowerShell's
/// functions nor how a string becomes code, as in `InvokeScript('func' +
/// 'tion global:tir' + 'ith { }')`), or it is an IaC segment whose own words
/// may (`apply_words_may_move`). Every segment of the line counts, also one
/// after the chain, which a loop may run before it. Over-approximates: a
/// false positive only means the plan file is read at preexec time as usual.
fn tirith_lookup_may_be_rebound(segments: &[tokenize::Segment], shell: ShellType) -> bool {
    if shell == ShellType::Cmd {
        return true;
    }
    segments
        .iter()
        .filter(|seg| check_plan_recorded_path(seg).is_none())
        .any(|seg| {
            let squeezed: String = seg.raw.chars().filter(|c| !c.is_whitespace()).collect();
            squeezed.contains("()")
                || seg_words(&seg.raw).any(|w| word_may_rebind_tirith(&w))
                || if iac_tool(seg, shell).is_some() {
                    apply_words_may_move(seg, shell)
                } else {
                    segment_cd_hazard(seg, shell) == CdHazard::Rebind
                }
        })
}

/// Plan-gate inputs that depend on the segments before the current one.
struct PlanEnv<'a> {
    work_dir: &'a WorkDir,
    /// The plan path (relative to the shared working directory) that the
    /// immediately preceding `&&` segment records via `tirith iac check-plan`.
    recorded_by_previous: Option<&'a Path>,
}

/// Commands that change (or may change) the shell's working directory. Words
/// are compared case-insensitively so PowerShell aliases are covered too.
const DIR_CHANGE_WORDS: &[&str] = &[
    "cd",
    "chdir",
    "pushd",
    "popd",
    "prevd",
    "nextd",
    "source",
    "eval",
    "set-location",
    "sl",
    "push-location",
    "pop-location",
];

/// `true` when the segment contains a word that can change the working
/// directory (as its command, behind `builtin` / `command` / `time`, or inside
/// a `{ ...; }` group), sources a file (`. file`, also `{ . file; }`), or has
/// a command word built by an expansion (`$X ..`). A word counts with its
/// quoting and escapes removed, the way the shell reads it (`\cd`, `c''d`,
/// `'c'd`, `$'\x63d'`, `c\` + newline + `d`, PowerShell `` c`d ``, cmd `c^d`
/// are all `cd`). Over-approximates: a false positive only makes a later
/// relative plan path unresolvable.
fn segment_may_change_dir(seg: &tokenize::Segment, shell: ShellType) -> bool {
    if seg
        .command
        .as_deref()
        .is_some_and(|cmd| cmd.contains(['$', '`']))
        || runs_as_command(seg, shell, &["."])
    {
        return true;
    }
    let is_dir_change = |w: &str| DIR_CHANGE_WORDS.contains(&w.to_ascii_lowercase().as_str());
    // Each word as the shell decodes it (quotes, backslashes, ANSI-C escapes).
    let decoded =
        split_shell_words(&seg.raw).any(|w| is_dir_change(&normalize_shell_token(w, shell)));
    // And with every quote and escape character simply dropped, so an escape
    // character that is also a separator above (PowerShell's backtick) or a
    // quoting form the decoder leaves alone cannot hide the word either.
    decoded || split_shell_words(&without_quoting(&seg.raw)).any(is_dir_change)
}

/// `raw` split at whitespace, operators and brackets (quotes are kept).
fn split_shell_words(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(|c: char| {
        c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '{' | '}' | '`')
    })
}

/// The target of a plain `cd <literal>` / `pushd <literal>` segment in a POSIX
/// or fish shell; `None` for anything else (no or several operands, `-`,
/// `+N`, expansions, quoting inside the word, PowerShell / cmd syntax).
/// Whether a `CDPATH` or a redefined `cd` may send it elsewhere is
/// `DirTracker::leave`'s call.
fn literal_cd_target(seg: &tokenize::Segment, shell: ShellType) -> Option<&str> {
    if matches!(shell, ShellType::PowerShell | ShellType::Cmd) {
        return None;
    }
    let cmd = seg.command.as_deref()?;
    if !matches!(cmd, "cd" | "pushd") || !seg.raw.trim_start().starts_with(cmd) {
        return None;
    }
    let mut operands = seg
        .args
        .iter()
        .map(|a| strip_outer_quotes(a))
        .skip_while(|a| matches!(*a, "-L" | "-P"));
    let mut target = operands.next()?;
    if target == "--" {
        target = operands.next()?;
    }
    if operands.next().is_some() {
        return None;
    }
    literal_path_word(target)
}

/// `true` for a cd operand the shells look up in `CDPATH`: not absolute and
/// not starting with a `.` or `..` component.
fn is_bare_cd_name(target: &str) -> bool {
    !(target.starts_with('/')
        || target.starts_with("./")
        || target.starts_with("../")
        || target == "."
        || target == "..")
}

/// `word` when it is a plain path with no shell expansion, quoting or option
/// syntax left in it.
fn literal_path_word(word: &str) -> Option<&str> {
    let plain = !word.is_empty()
        && !word.starts_with(['-', '+'])
        && !word.contains([
            '$', '`', '~', '*', '?', '[', ']', '{', '}', '\\', '\'', '"', '<', '>', '(', ')',
        ]);
    plain.then_some(word)
}

/// The shell words of `raw`, split at whitespace, operators and brackets,
/// with surrounding quotes dropped and lower-cased.
fn seg_words(raw: &str) -> impl Iterator<Item = String> + '_ {
    raw.split(|c: char| {
        c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')' | '{' | '}' | '`' | '[' | ']')
    })
    .map(|w| {
        w.trim_matches(|c| matches!(c, '\'' | '"'))
            .to_ascii_lowercase()
    })
}

/// `true` when the word can rebind what the bare command `tirith` runs: an
/// assignment to `PATH` (`PATH=`, `$env:PATH`, zsh `path`), a word that
/// defines aliases / functions or evaluates code, or a mention of `tirith`
/// (`alias tirith=...`, `alias t=tirith`, `hash -p ... tirith`).
fn word_may_rebind_tirith(word: &str) -> bool {
    const REBINDING_WORDS: &[&str] = &[
        "path",
        "eval",
        "source",
        ".",
        "alias",
        "hash",
        "enable",
        "function",
        "functions",
        "aliases",
        "autoload",
        "fpath",
        "invoke-expression",
        "iex",
        "set-alias",
        "new-alias",
        "sal",
        "nal",
        "new-item",
        "ni",
        "set-item",
        "si",
    ];
    let head = word.split(['=', '+']).next().unwrap_or(word);
    REBINDING_WORDS.contains(&head)
        || word.contains("env:path")
        || word.contains("function:")
        || word.contains("alias:")
        || word.split('=').any(|part| {
            part == "tirith"
                || part == "tirith.exe"
                || part.ends_with("/tirith")
                || part.ends_with("\\tirith")
        })
}

/// The plan path `tirith iac check-plan <plan>` records in this segment
/// (exactly that command: no prefix assignments, only known options).
fn check_plan_recorded_path(seg: &tokenize::Segment) -> Option<PathBuf> {
    // Only the bare command word: a path-qualified or quoted `tirith` may be
    // any program (`tirith_lookup_may_be_rebound` covers the bare word).
    if seg.command.as_deref() != Some("tirith") || !seg.raw.trim_start().starts_with("tirith") {
        return None;
    }
    let args: Vec<&str> = seg.args.iter().map(|a| strip_outer_quotes(a)).collect();
    let rest = match args.as_slice() {
        ["iac", "check-plan", rest @ ..] => rest,
        _ => return None,
    };
    let mut plan = None;
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        match *arg {
            "--json" => {}
            "--tool" | "--format" => {
                iter.next()?;
            }
            a if a.starts_with("--tool=") || a.starts_with("--format=") => {}
            "--" => {
                plan = Some(*iter.next()?);
                if iter.next().is_some() {
                    return None;
                }
            }
            a if a.starts_with('-') => return None,
            a => {
                if plan.replace(a).is_some() {
                    return None;
                }
            }
        }
    }
    literal_path_word(plan?).map(normalize_lexically)
}

/// Drop `.` components so `./tfplan` and `tfplan` compare equal.
fn normalize_lexically(path: &str) -> PathBuf {
    Path::new(path)
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect()
}

/// The terraform / tofu `-chdir=<dir>` global option before the verb:
/// `Ok(None)` when absent, `Err(())` when its value is not a literal path.
fn chdir_option(tool: IacTool, pre_verb: &[String]) -> Result<Option<PathBuf>, ()> {
    if !matches!(tool, IacTool::Terraform | IacTool::Tofu) {
        return Ok(None);
    }
    let mut dir = None;
    for arg in pre_verb {
        let value = arg
            .strip_prefix("-chdir=")
            .or_else(|| arg.strip_prefix("--chdir="));
        if let Some(value) = value {
            dir = Some(PathBuf::from(
                literal_path_word(strip_outer_quotes(value)).ok_or(())?,
            ));
        }
    }
    Ok(dir)
}

/// The IaC tool a segment runs as its command, if any.
fn iac_tool(seg: &tokenize::Segment, shell: ShellType) -> Option<IacTool> {
    match command_basename(seg.command.as_deref()?, shell).as_ref() {
        "terraform" => Some(IacTool::Terraform),
        "pulumi" => Some(IacTool::Pulumi),
        "tofu" => Some(IacTool::Tofu),
        _ => None,
    }
}

/// The IaC command that a segment runs behind `sudo`, `env` or another
/// execution wrapper.
fn wrapped_iac_command(seg: &tokenize::Segment, shell: ShellType) -> Option<tokenize::Segment> {
    command_behind_wrapper(seg, shell).filter(|command| iac_tool(command, shell).is_some())
}

/// The rules for one IaC command. Without `plan_env` the plan-file gate does
/// not run.
fn check_segment(
    input: &str,
    shell: ShellType,
    policy: &Policy,
    seg: &tokenize::Segment,
    plan_env: Option<&PlanEnv<'_>>,
) -> Vec<Finding> {
    let Some(tool) = iac_tool(seg, shell) else {
        return Vec::new();
    };

    let args = shell_word_values(&seg.args, shell);

    // Shape: <tool> <apply|up|destroy> [flags] [plan_file?]
    let (verb, post_verb) = match locate_verb(tool, &args) {
        Some(p) => p,
        None => return Vec::new(),
    };
    let pre_verb = &args[..args.len() - post_verb.len() - 1];
    let is_apply = matches!(verb, IacVerb::Apply | IacVerb::Up);
    let is_destroy = destroys(tool, verb, post_verb);
    if !is_apply && !is_destroy {
        return Vec::new();
    }

    let mut findings = Vec::new();

    let auto_approve = has_auto_approve(tool, post_verb);
    let plan_file = positional_plan_file(post_verb);

    // Prod-context detection gates the prod-aware rules only; the others fire
    // regardless.
    let detection = if policy.context_guard_enabled && !policy.context_labels.is_empty() {
        context_detect::detect_all()
    } else {
        DetectionResult::default()
    };
    let prod_context = find_prod_context(policy, &detection);

    // `gcloud` or `az` that gave no answer says nothing about production. The
    // guard of the provider's own commands refuses then too.
    if (is_destroy || auto_approve) && prod_context.is_none() {
        if let Some((provider, failure)) = unread_prod_context(policy, &detection) {
            findings.push(make_finding(
                RuleId::AnalysisIncomplete,
                Severity::High,
                format!(
                    "{} {} with an unknown {} context",
                    tool.as_str(),
                    if is_destroy {
                        "destroy"
                    } else {
                        "apply -auto-approve"
                    },
                    provider.as_str()
                ),
                format!(
                    "The policy labels a {} context as production, and tirith could not find out \
                     which one is active ({failure}). Check it with `tirith context status`.",
                    provider.as_str(),
                ),
                tool,
                input,
                None,
            ));
        }
    }

    if is_destroy && prod_context.is_some() {
        let label_text = prod_context.as_deref().unwrap_or("(prod)");
        findings.push(make_finding(
            RuleId::IacDestroyProd,
            Severity::High,
            format!("{} destroy against production context", tool.as_str()),
            format!(
                "`{} destroy` against an active provider context labeled \
                 production / critical removes every resource in the workspace. \
                 Confirm `tirith context status` shows the intended context.",
                tool.as_str(),
            ),
            tool,
            input,
            Some(label_text),
        ));
    }

    if is_apply && auto_approve {
        let (rule_id, severity, title) = if prod_context.is_some() {
            (
                RuleId::IacApplyAutoApproveProd,
                Severity::High,
                format!(
                    "{} apply -auto-approve against production context",
                    tool.as_str()
                ),
            )
        } else {
            (
                RuleId::IacApplyAutoApprove,
                Severity::Medium,
                format!("{} apply with auto-approve", tool.as_str()),
            )
        };
        findings.push(make_finding(
            rule_id,
            severity,
            title,
            format!(
                "`{}` was invoked with the auto-approve flag (skips the interactive \
                 confirmation step). {}",
                tool.as_str(),
                if prod_context.is_some() {
                    "The active context is labeled production / critical — the combination is \
                     a documented anti-pattern."
                } else {
                    "Outside of production this is a footgun rather than a critical risk; \
                     surfaced for awareness."
                },
            ),
            tool,
            input,
            prod_context.as_deref(),
        ));
    }

    // Plan-before-apply gate (opt-in).
    let plan_env = plan_env.filter(|_| is_apply && policy.iac_require_plan_before_apply);
    if let Some(plan_env) = plan_env {
        // cmd never trusts the chain (`tirith_lookup_may_be_rebound`), so
        // there each step is its own command.
        let then = if shell == ShellType::Cmd {
            "`, then `"
        } else {
            " && "
        };
        match plan_file {
            None => {
                findings.push(make_finding(
                    RuleId::IacApplyWithoutPlan,
                    Severity::High,
                    format!("{} apply without a saved plan file", tool.as_str()),
                    format!(
                        "`{}` was invoked with no positional plan file and \
                         `iac_require_plan_before_apply` is on. Run \
                         `{} plan -out tfplan{then}tirith iac check-plan tfplan{then}\
                         {} apply tfplan`.",
                        tool.as_str(),
                        tool.as_str(),
                        tool.as_str(),
                    ),
                    tool,
                    input,
                    prod_context.as_deref(),
                ));
            }
            Some(path) => {
                // The plan file relative to the shell's working directory at
                // this segment (`-chdir=` applies first), then where tirith
                // finds it after any earlier `cd`.
                let in_segment_dir = chdir_option(tool, pre_verb).map(|chdir| match chdir {
                    Some(dir) => dir.join(normalize_lexically(&path)),
                    None => normalize_lexically(&path),
                });
                let recorded_by_previous = matches!(
                    (&in_segment_dir, plan_env.recorded_by_previous),
                    (Ok(p), Some(recorded)) if p == recorded
                );
                // Both the plan word and the joined path: on Windows
                // `C:/work` joined with `/srv/tfplan` keeps the drive
                // (`C:/srv/tfplan`), where Git Bash passes its own `/srv`.
                let resolved = in_segment_dir
                    .ok()
                    .filter(|p| {
                        !matches!(shell, ShellType::Posix | ShellType::Fish)
                            || (joins_like_a_posix_shell(p)
                                && joins_like_a_posix_shell(Path::new(&path)))
                    })
                    .and_then(|p| plan_env.work_dir.resolve(&p));
                if recorded_by_previous {
                    // `tirith iac check-plan <plan> && <tool> apply <plan>`:
                    // the chain records this exact file right before the
                    // apply, and the apply does not run when recording fails.
                    // The file may not exist yet at preexec time.
                } else if let Some(pb) = resolved {
                    findings.extend(check_plan_hash(
                        tool,
                        &path,
                        &pb,
                        input,
                        prod_context.as_deref(),
                    ));
                } else {
                    findings.push(make_finding(
                        RuleId::IacPlanHashMismatch,
                        Severity::High,
                        format!(
                            "{} apply: plan file '{}' cannot be located",
                            tool.as_str(),
                            path
                        ),
                        format!(
                            "`{}` was invoked with plan file `{}` after a directory change \
                             (`cd`, `pushd`, `-chdir=`, ...) or other shell code that tirith \
                             cannot resolve, or in a shell started on another host, in a \
                             container or under another root, so it cannot verify which plan \
                             file will be applied. Use an absolute plan path, or run `tirith \
                             iac check-plan <plan>{then}{} apply <plan>` from the plan's \
                             directory.",
                            tool.as_str(),
                            path,
                            tool.as_str(),
                        ),
                        tool,
                        input,
                        prod_context.as_deref(),
                    ));
                }
            }
        }
    }

    findings
}

/// Hash `pb` (the plan file `path` names) and report it unless it is recorded.
fn check_plan_hash(
    tool: IacTool,
    path: &str,
    pb: &Path,
    input: &str,
    prod_context: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    match std::fs::read(pb) {
        Ok(bytes) => {
            let sha = iac_plan::sha256_hex(&bytes);
            let status = iac_plan::plan_hash_status(&sha);
            // Both NotRecorded and StateDirUnresolved fail closed
            // (PR-127 review #14); the evidence text differentiates.
            if !matches!(status, iac_plan::PlanHashStatus::Recorded) {
                let detail = match status {
                    iac_plan::PlanHashStatus::StateDirUnresolved => format!(
                        "tirith could not resolve its state directory; plan-hash \
                         verification cannot proceed. Set `XDG_STATE_HOME` or \
                         ensure `$HOME` is writable, then run \
                         `tirith iac check-plan {path}` to record this plan."
                    ),
                    _ => format!(
                        "`{}` was invoked with plan file `{}` but the file's \
                         SHA-256 (`{}`) does not match any plan recorded in \
                         `{}`. Run `tirith iac check-plan {}` first.",
                        tool.as_str(),
                        path,
                        sha,
                        iac_plan::iac_plans_dir_display(),
                        path,
                    ),
                };
                findings.push(make_finding(
                    RuleId::IacPlanHashMismatch,
                    Severity::High,
                    format!("{} apply against an unrecorded plan file", tool.as_str()),
                    detail,
                    tool,
                    input,
                    prod_context,
                ));
            }
        }
        Err(e) => {
            // Couldn't open the plan file — emit the mismatch anyway.
            findings.push(make_finding(
                RuleId::IacPlanHashMismatch,
                Severity::High,
                format!(
                    "{} apply: plan file '{}' could not be read",
                    tool.as_str(),
                    path
                ),
                format!(
                    "`{}` was invoked with plan file `{}` but tirith could not \
                     read it (`{e}`). Verify the path before re-running.",
                    tool.as_str(),
                    path
                ),
                tool,
                input,
                prod_context,
            ));
        }
    }

    findings
}

/// The provider whose active context could not be read, although the policy
/// labels one of its contexts critical/prod.
fn unread_prod_context<'a>(
    policy: &Policy,
    detection: &'a DetectionResult,
) -> Option<(Provider, &'a ContextDetectFailure)> {
    detection.failures.iter().find_map(|(provider, failure)| {
        policy
            .context_labels
            .iter()
            .any(|(key, label)| {
                is_critical_label(label)
                    && key
                        .strip_prefix(provider.as_str())
                        .is_some_and(|rest| rest.starts_with(':'))
            })
            .then_some((*provider, failure))
    })
}

/// `Some(label)` when an active provider context is labeled critical/prod.
fn find_prod_context(policy: &Policy, detection: &DetectionResult) -> Option<String> {
    for provider in [
        Provider::Kube,
        Provider::Aws,
        Provider::Gcp,
        Provider::Azure,
    ] {
        if let Some(ctx) = detection.contexts.get(&provider) {
            if let Some(label) = policy.context_labels.get(&ctx.label_key()) {
                if is_critical_label(label) {
                    return Some(format!("{}={} ({label})", provider.as_str(), ctx.context));
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IacVerb {
    Apply,
    /// Pulumi calls it `up` — we treat it as apply.
    Up,
    Destroy,
}

/// Locate the verb, skipping global flags before it; returns the slice after.
fn locate_verb(tool: IacTool, args: &[String]) -> Option<(IacVerb, &[String])> {
    for (i, arg) in args.iter().enumerate() {
        if arg.starts_with('-') {
            continue;
        }
        let verb = match (tool, arg.as_str()) {
            (IacTool::Terraform | IacTool::Tofu, "apply") => IacVerb::Apply,
            (IacTool::Terraform | IacTool::Tofu, "destroy") => IacVerb::Destroy,
            (IacTool::Pulumi, "up") => IacVerb::Up,
            (IacTool::Pulumi, "destroy") => IacVerb::Destroy,
            _ => return None,
        };
        return Some((verb, &args[i + 1..]));
    }
    None
}

/// `terraform apply -destroy` is the long form of `terraform destroy`.
fn destroys(tool: IacTool, verb: IacVerb, post_verb: &[String]) -> bool {
    match verb {
        IacVerb::Destroy => true,
        IacVerb::Up => false,
        IacVerb::Apply => {
            tool != IacTool::Pulumi
                && post_verb.iter().any(|arg| {
                    matches!(
                        arg.as_str(),
                        "-destroy" | "--destroy" | "-destroy=true" | "--destroy=true"
                    )
                })
        }
    }
}

/// Detect the auto-approve flag (`-auto-approve` for terraform/tofu, `--yes` /
/// `-y` for pulumi).
fn has_auto_approve(tool: IacTool, post_verb: &[String]) -> bool {
    match tool {
        IacTool::Terraform | IacTool::Tofu => post_verb.iter().any(|a| {
            let a = strip_outer_quotes(a);
            a == "-auto-approve" || a == "--auto-approve" || a.starts_with("-auto-approve=")
        }),
        IacTool::Pulumi => post_verb.iter().any(|a| {
            let a = strip_outer_quotes(a);
            a == "--yes" || a == "-y" || a.starts_with("--yes=")
        }),
    }
}

/// Locate the first post-verb positional that looks like a plan-file path (not
/// a flag, not `KEY=VAL`); `None` when there is none.
fn positional_plan_file(post_verb: &[String]) -> Option<String> {
    let mut iter = post_verb.iter();
    while let Some(arg) = iter.next() {
        let arg = strip_outer_quotes(arg);
        if arg.is_empty() {
            continue;
        }
        if arg == "--" {
            // Following arg is positional, regardless of how it starts.
            if let Some(p) = iter.next() {
                let p = strip_outer_quotes(p);
                if !p.is_empty() {
                    return Some(p.to_string());
                }
            }
            return None;
        }
        if arg.starts_with('-') {
            // Terraform flag values are glued (`-target=res`), so skip bare flags.
            continue;
        }
        if arg.contains('=') {
            // KEY=VAL shape — not a plan file.
            continue;
        }
        return Some(arg.to_string());
    }
    None
}

fn make_finding(
    rule_id: RuleId,
    severity: Severity,
    title: String,
    description: String,
    tool: IacTool,
    input: &str,
    prod_context: Option<&str>,
) -> Finding {
    let mut evidence = vec![Evidence::CommandPattern {
        pattern: format!("{} <iac-gate>", tool.as_str()),
        matched: input.chars().take(200).collect(),
    }];
    if let Some(ctx) = prod_context {
        evidence.push(Evidence::Text {
            detail: format!("active prod context: {ctx}"),
        });
    }

    Finding {
        rule_id,
        severity,
        title,
        description,
        evidence,
        human_view: Some(format!(
            "{} — confirm with `tirith iac --help` before re-running.",
            tool.as_str()
        )),
        agent_view: Some(format!(
            "tirith refused: IaC gate. tool={} rule={:?} {}",
            tool.as_str(),
            rule_id,
            prod_context.map(|c| format!("ctx={c}")).unwrap_or_default(),
        )),
        mitre_id: None,
        custom_rule_id: None,
    }
}

fn command_basename(cmd: &str, shell: ShellType) -> Cow<'_, str> {
    match shell_word_value(cmd, shell) {
        Cow::Borrowed(word) => word_basename(word, shell),
        Cow::Owned(word) => Cow::Owned(word_basename(&word, shell).into_owned()),
    }
}

fn word_basename(unq: &str, shell: ShellType) -> Cow<'_, str> {
    let basename = match shell {
        ShellType::PowerShell | ShellType::Cmd => unq.rsplit(['/', '\\']).next().unwrap_or(unq),
        _ => unq.rsplit('/').next().unwrap_or(unq),
    };
    if basename
        .bytes()
        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    {
        return Cow::Borrowed(basename.strip_suffix(".exe").unwrap_or(basename));
    }
    // Keep Unicode lowercasing for non-ASCII names, and remove the suffix
    // in place rather than allocating another copy of an owned basename.
    let mut lower = basename.to_lowercase();
    if lower.ends_with(".exe") {
        lower.truncate(lower.len() - ".exe".len());
    }
    Cow::Owned(lower)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn policy_with_prod_label(provider: &str, ctx: &str) -> Policy {
        let mut p = Policy {
            context_guard_enabled: true,
            ..Policy::default()
        };
        let key = format!("{provider}:{ctx}");
        p.context_labels.insert(key, "critical".to_string());
        p
    }

    #[test]
    fn normalization_views_preserve_text() {
        for raw in [
            "",
            "terraform apply p",
            "résumé tfplan",
            "CD''PATH",
            "C\"D\"PATH",
            "CD\\PATH",
            "$'\\x43DPATH'",
            "c`d ^$",
            "CD\\\nPATH",
            "CD\\\r\nPATH",
            "CD\\\\\r\n\nPATH",
            "CD\\\n\\\r\nPATH",
        ] {
            let continued = raw.replace("\\\r\n", "").replace("\\\n", "");
            let stripped: String = continued
                .chars()
                .filter(|c| !matches!(c, '\'' | '"' | '\\' | '`' | '^' | '$'))
                .collect();
            assert_eq!(without_continuations(raw).as_ref(), continued, "{raw:?}");
            assert_eq!(without_quoting(raw).as_ref(), stripped, "{raw:?}");
        }
    }

    #[test]
    fn command_basenames_preserve_case_folding() {
        for shell in [
            ShellType::Posix,
            ShellType::Fish,
            ShellType::PowerShell,
            ShellType::Cmd,
        ] {
            for cmd in [
                "",
                "terraform",
                "/bin/terraform.exe",
                "'C:\\bin\\Terraform.EXE'",
                "\"/bin/TOFU.EXE\"",
                "/bin/KSH.EXE",
                "/bin/ǅ.EXE",
            ] {
                let unq = strip_outer_quotes(cmd);
                let basename = match shell {
                    ShellType::PowerShell | ShellType::Cmd => {
                        unq.rsplit(['/', '\\']).next().unwrap_or(unq)
                    }
                    _ => unq.rsplit('/').next().unwrap_or(unq),
                };
                let lower = basename.to_lowercase();
                let expected = lower.strip_suffix(".exe").unwrap_or(&lower);
                assert_eq!(command_basename(cmd, shell).as_ref(), expected, "{cmd:?}");
            }
        }
    }

    #[test]
    fn locate_verb_skips_chdir_flag() {
        let args = vec!["-chdir=infra".to_string(), "apply".to_string()];
        let v = locate_verb(IacTool::Terraform, &args);
        assert!(matches!(v, Some((IacVerb::Apply, _))));
    }

    #[test]
    fn locate_verb_returns_none_for_non_apply() {
        let args = vec!["fmt".to_string()];
        let v = locate_verb(IacTool::Terraform, &args);
        assert!(v.is_none());
    }

    #[test]
    fn auto_approve_detected_terraform() {
        assert!(has_auto_approve(
            IacTool::Terraform,
            &["-auto-approve".to_string()],
        ));
        assert!(!has_auto_approve(
            IacTool::Terraform,
            &["-target=foo".to_string()],
        ));
    }

    #[test]
    fn auto_approve_detected_pulumi() {
        assert!(has_auto_approve(IacTool::Pulumi, &["--yes".to_string()]));
        assert!(has_auto_approve(IacTool::Pulumi, &["-y".to_string()]));
        assert!(!has_auto_approve(
            IacTool::Pulumi,
            &["--stack".to_string(), "dev".to_string()],
        ));
    }

    #[test]
    fn positional_plan_file_finds_plain_arg() {
        let p = positional_plan_file(&["tfplan".to_string()]);
        assert_eq!(p.as_deref(), Some("tfplan"));
    }

    #[test]
    fn positional_plan_file_skips_flag() {
        let p = positional_plan_file(&["-no-color".to_string(), "tfplan".to_string()]);
        assert_eq!(p.as_deref(), Some("tfplan"));
    }

    #[test]
    fn positional_plan_file_returns_none_when_no_positional() {
        let p = positional_plan_file(&["-auto-approve".to_string()]);
        assert!(p.is_none());
    }

    #[test]
    fn positional_plan_file_handles_double_dash() {
        let p = positional_plan_file(&["--".to_string(), "tfplan".to_string()]);
        assert_eq!(p.as_deref(), Some("tfplan"));
    }

    #[test]
    fn check_terraform_apply_auto_approve_dev_warns_medium() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let policy = Policy::default();
        let findings = check("terraform apply -auto-approve", ShellType::Posix, &policy);
        let auto = findings
            .iter()
            .find(|f| matches!(f.rule_id, RuleId::IacApplyAutoApprove));
        assert!(auto.is_some(), "expected IacApplyAutoApprove: {findings:?}");
        assert!(matches!(auto.unwrap().severity, Severity::Medium));
    }

    #[test]
    fn check_pulumi_up_yes_dev_warns_medium() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let policy = Policy::default();
        let findings = check("pulumi up --yes", ShellType::Posix, &policy);
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.rule_id, RuleId::IacApplyAutoApprove)),
            "expected IacApplyAutoApprove: {findings:?}",
        );
    }

    #[test]
    fn check_tofu_apply_with_no_args_does_not_fire() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let policy = Policy::default();
        let findings = check("tofu apply", ShellType::Posix, &policy);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn check_terraform_apply_requires_plan_when_policy_on() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let policy = Policy {
            iac_require_plan_before_apply: true,
            ..Policy::default()
        };
        let findings = check("terraform apply", ShellType::Posix, &policy);
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.rule_id, RuleId::IacApplyWithoutPlan)),
            "expected IacApplyWithoutPlan: {findings:?}",
        );
    }

    #[test]
    fn check_terraform_destroy_without_prod_does_not_fire_destroy_rule() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let policy = Policy::default();
        let findings = check("terraform destroy", ShellType::Posix, &policy);
        assert!(
            !findings
                .iter()
                .any(|f| matches!(f.rule_id, RuleId::IacDestroyProd)),
            "{findings:?}",
        );
    }

    #[test]
    fn an_apply_that_destroys_is_a_destroy() {
        let is_destroy = |command: &str| {
            let words: Vec<String> = command.split(' ').map(str::to_string).collect();
            locate_verb(IacTool::Terraform, &words)
                .is_some_and(|(verb, rest)| destroys(IacTool::Terraform, verb, rest))
        };
        assert!(is_destroy("apply -destroy"));
        assert!(is_destroy("apply -auto-approve --destroy"));
        assert!(is_destroy("destroy"));
        assert!(!is_destroy("apply -auto-approve"));
        assert!(!is_destroy("plan -destroy"));
    }

    #[test]
    fn check_inspects_every_shell_segment() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let policy = Policy::default();
        for input in [
            "cd infra; terraform apply -auto-approve",
            "cd infra && terraform apply -auto-approve",
            "terraform init || terraform apply -auto-approve",
            "echo start | tofu apply -auto-approve",
            // The #264 literal view of `T=terraform; "$T" apply -auto-approve`.
            "T=terraform; terraform apply -auto-approve",
            "terraform plan; pulumi up --yes",
        ] {
            let findings = check(input, ShellType::Posix, &policy);
            assert!(
                findings
                    .iter()
                    .any(|f| matches!(f.rule_id, RuleId::IacApplyAutoApprove)),
                "expected IacApplyAutoApprove for {input:?}: {findings:?}",
            );
        }
        let gated = Policy {
            iac_require_plan_before_apply: true,
            ..Policy::default()
        };
        let findings = check("cd infra; terraform apply", ShellType::Posix, &gated);
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.rule_id, RuleId::IacApplyWithoutPlan)),
            "{findings:?}",
        );
        // Segments that are not an IaC apply/destroy still add nothing.
        for input in [
            "cd infra; terraform plan",
            "cd infra; terraform apply tfplan",
        ] {
            assert!(
                check(input, ShellType::Posix, &policy).is_empty(),
                "{input:?}"
            );
        }
    }

    /// The working directory `DirTracker` gives the last segment of `input`.
    fn work_dir_at_last_segment(input: &str) -> WorkDir {
        work_dir_at_last_segment_in(input, ShellType::Posix)
    }

    fn work_dir_at_last_segment_in(input: &str, shell: ShellType) -> WorkDir {
        work_dir_at_last_segment_from(input, shell, CdHazard::None)
    }

    /// ... when the tracking starts at `hazard` (`CdHazard::Cdpath`: the
    /// shell that runs the line already has a `CDPATH`).
    fn work_dir_at_last_segment_from(input: &str, shell: ShellType, hazard: CdHazard) -> WorkDir {
        let segments = tokenize::tokenize(input, shell);
        let scopes = compound_scopes(&segments, shell);
        let mut dirs = DirTracker::start(WorkDir::Known(PathBuf::new()), hazard);
        for (i, seg) in segments.iter().enumerate() {
            dirs.enter(seg, scopes[i]);
            if i + 1 == segments.len() {
                break;
            }
            dirs.leave(&segments, i, shell, scopes[i]);
        }
        dirs.current()
    }

    /// The working directory `DirTracker` gives the first segment of
    /// `input` whose text is `raw`.
    fn work_dir_at_segment(input: &str, shell: ShellType, raw: &str) -> WorkDir {
        let segments = tokenize::tokenize(input, shell);
        let scopes = compound_scopes(&segments, shell);
        let mut dirs = DirTracker::start(WorkDir::Known(PathBuf::new()), CdHazard::None);
        for (i, seg) in segments.iter().enumerate() {
            dirs.enter(seg, scopes[i]);
            if seg.raw.trim() == raw {
                return dirs.current();
            }
            dirs.leave(&segments, i, shell, scopes[i]);
        }
        panic!("no segment {raw:?} in {input:?}");
    }

    /// `WorkDir::Known(path)`, except for a rooted POSIX path on Windows,
    /// which Git Bash maps to its own install directory: unknown there.
    fn known_dir(path: &str) -> WorkDir {
        if cfg!(windows) && path.starts_with('/') {
            WorkDir::Unknown
        } else {
            WorkDir::Known(PathBuf::from(path))
        }
    }

    #[test]
    fn tracking_starts_in_the_callers_directory() {
        assert_eq!(tracking_start_dir(None), Some(PathBuf::new()));
        assert_eq!(
            tracking_start_dir(Some(Path::new("/srv/app"))),
            Some(PathBuf::from("/srv/app"))
        );
        // A directory name that was not valid UTF-8 arrives with its bad
        // bytes replaced by U+FFFD (`Path::display`), naming another path.
        assert_eq!(
            tracking_start_dir(Some(Path::new("/srv/caf\u{FFFD}-infra"))),
            None
        );
        // Windows does not read `..` or `/` in a path under a verbatim drive
        // prefix, so that prefix is dropped there; other verbatim forms stay.
        let verbatim = Path::new(r"\\?\C:\work\app");
        assert_eq!(
            tracking_start_dir(Some(verbatim)),
            Some(if cfg!(windows) {
                PathBuf::from(r"C:\work\app")
            } else {
                verbatim.to_path_buf()
            })
        );
        let unc = Path::new(r"\\?\UNC\server\share\app");
        assert_eq!(tracking_start_dir(Some(unc)), Some(unc.to_path_buf()));
    }

    #[test]
    fn work_dir_follows_literal_cd_and_gives_up_on_anything_else() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let known = |p: &str| WorkDir::Known(PathBuf::from(p));
        for (input, expected) in [
            ("terraform apply tfplan", known("")),
            ("echo cd; terraform apply tfplan", WorkDir::Unknown),
            ("cd infra; terraform apply tfplan", known("infra")),
            ("cd 'infra' && terraform apply tfplan", known("infra")),
            (
                "cd -P -- ./infra || exit; terraform apply tfplan",
                known("./infra"),
            ),
            // A `..` component: the shells resolve it against their
            // logical directory, not through a symlink's target.
            (
                "cd infra; cd ../ops; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            ("cd infra; cd ..; terraform apply tfplan", WorkDir::Unknown),
            ("cd infra/..; terraform apply tfplan", WorkDir::Unknown),
            ("cd /srv/x/..; terraform apply tfplan", WorkDir::Unknown),
            (
                "cd \"$D\"; cd /srv/x/..; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            ("cd ./infra/.; terraform apply tfplan", known("./infra/.")),
            (
                "cd /srv/infra; terraform apply tfplan",
                known_dir("/srv/infra"),
            ),
            // A drive-relative path names the current directory of that
            // drive, not one under the known directory.
            (
                "cd C:srv; terraform apply tfplan",
                if cfg!(windows) {
                    WorkDir::Unknown
                } else {
                    known("C:srv")
                },
            ),
            ("cd \"$D\"; terraform apply tfplan", WorkDir::Unknown),
            ("cd ~/infra; terraform apply tfplan", WorkDir::Unknown),
            ("cd; terraform apply tfplan", WorkDir::Unknown),
            ("cd -; terraform apply tfplan", WorkDir::Unknown),
            ("cd a b; terraform apply tfplan", WorkDir::Unknown),
            ("pushd +1; terraform apply tfplan", WorkDir::Unknown),
            ("popd; terraform apply tfplan", WorkDir::Unknown),
            ("builtin cd infra; terraform apply tfplan", WorkDir::Unknown),
            ("{ cd infra; }; terraform apply tfplan", WorkDir::Unknown),
            ("(cd infra); terraform apply tfplan", WorkDir::Unknown),
            (". ./env.sh; terraform apply tfplan", WorkDir::Unknown),
            ("source env.sh; terraform apply tfplan", WorkDir::Unknown),
            (
                "echo x | cd infra; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            ("cd infra & terraform apply tfplan", WorkDir::Unknown),
            // After an unknown directory only an absolute target is known
            // again. A rooted POSIX path has no drive on Windows, so it is
            // not absolute there (Git Bash maps `/` to its own install
            // directory) and stays unknown; a drive path is absolute. A
            // drive path does not start with `/`, so bash looks it up in
            // `CDPATH`: it is followed only where nothing may set `CDPATH`
            // (`"$D"` may), here after a conditional cd.
            (
                "cd \"$D\"; cd /srv; terraform apply tfplan",
                if cfg!(windows) {
                    WorkDir::Unknown
                } else {
                    known("/srv")
                },
            ),
            (
                "cd \"$D\"; cd C:/srv; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            (
                "false && cd infra; cd C:/srv; terraform apply tfplan",
                if cfg!(windows) {
                    known("C:/srv")
                } else {
                    WorkDir::Unknown
                },
            ),
            // R4 fix round 2: a cd that may not run, or that runs in a
            // background subshell, and the `||` branch taken when it fails.
            (
                "false && cd infra; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            ("true || cd infra; terraform apply tfplan", WorkDir::Unknown),
            ("false && cd /srv; terraform apply tfplan", WorkDir::Unknown),
            ("cd infra || terraform apply tfplan", WorkDir::Unknown),
            ("cd infra && x || terraform apply tfplan", WorkDir::Unknown),
            ("cd infra || x && terraform apply tfplan", WorkDir::Unknown),
            ("cd infra && x & terraform apply tfplan", WorkDir::Unknown),
            ("cd infra | x; terraform apply tfplan", WorkDir::Unknown),
            ("cd infra && x | y; terraform apply tfplan", known("infra")),
            ("cd infra || x; terraform apply tfplan", known("infra")),
            ("cd infra && x; terraform apply tfplan", known("infra")),
            ("cd infra\nterraform apply tfplan", known("infra")),
            (
                "cd infra && cd ops; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            // R4 fix round 3: quoting or escaping inside the word does not
            // stop the shell from running it as `cd`.
            (
                "cd infra; \\cd ..; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            (
                "cd infra; c''d ..; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            (
                "cd infra; c\"d\" ..; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            (
                "cd infra; 'c'd ..; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            (
                "cd infra; c\\d ..; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            (
                "cd infra; $'\\x63d' ..; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            (
                "cd infra; $\"cd\" ..; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            (
                "cd infra; pu''shd ..; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            (
                "cd infra; so\\urce x; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            (
                "cd infra; { 'cd' ..; }; terraform apply tfplan",
                WorkDir::Unknown,
            ),
            ("cd infra; $X ..; terraform apply tfplan", WorkDir::Unknown),
            ("cd infra; echo ok; terraform apply tfplan", known("infra")),
        ] {
            assert_eq!(work_dir_at_last_segment(input), expected, "{input:?}");
        }
    }

    /// Review of PR #274: the tokenizer splits a compound command's body
    /// into segments, so a cd in an `if` / loop / `case` body (or a fish
    /// block) is a segment of its own, which may not run. Before this fix
    /// the tracker followed it.
    #[test]
    fn cd_inside_a_compound_command_is_not_followed() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let known = |p: &str| WorkDir::Known(PathBuf::from(p));
        let posix = ShellType::Posix;
        let fish = ShellType::Fish;
        for (input, shell, expected) in [
            ("if false; then :; cd infra; fi; x", posix, WorkDir::Unknown),
            ("if false; then cd infra; fi; x", posix, WorkDir::Unknown),
            ("if false; then\ncd infra\nfi\nx", posix, WorkDir::Unknown),
            (
                "if true; then :; else :; cd infra; fi; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "if false; then :; elif false; then :; cd infra; fi; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "while false; do :; cd infra; done; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "while false\ndo\ncd infra\ndone\nx",
                posix,
                WorkDir::Unknown,
            ),
            (
                "until true; do :; cd infra; done; x",
                posix,
                WorkDir::Unknown,
            ),
            ("for d in; do :; cd infra; done; x", posix, WorkDir::Unknown),
            (
                "for ((;0;)); do :; cd infra; done; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "select d in; do :; cd infra; done; x",
                posix,
                WorkDir::Unknown,
            ),
            ("repeat 0; do :; cd infra; done; x", posix, WorkDir::Unknown),
            ("foreach d ()\ncd infra\nend\nx", posix, WorkDir::Unknown),
            (
                "case x in y) :; cd infra;; esac; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "case x in\ny)\ncd infra\n;;\nesac\nx",
                posix,
                WorkDir::Unknown,
            ),
            (
                "if false; then { :; cd infra; }; fi; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "if false; then if true; then :; cd infra; fi; fi; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "false && if true; then :; cd infra; fi; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "! while false; do :; cd infra; done; x",
                posix,
                WorkDir::Unknown,
            ),
            ("false || { :\ncd infra\n}\nx", posix, WorkDir::Unknown),
            ("! { :; cd infra; }; x", posix, WorkDir::Unknown),
            (
                "coproc w while false; do :; cd infra; done; x",
                posix,
                WorkDir::Unknown,
            ),
            ("while false { :; cd infra; }; x", posix, WorkDir::Unknown),
            ("for d in; cd infra; x", posix, WorkDir::Unknown),
            (
                "i\\\nf false; then :; cd infra; fi; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "if false; then # c\ncd infra\nfi\nx",
                posix,
                WorkDir::Unknown,
            ),
            // A closer that is not one: quoted, a `case` pattern (also one
            // split at its `|`), a heredoc or backquote body line.
            (
                "if false; then :; \"fi\"; cd infra; fi; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "case x in\nfi )\ncd infra;;\nesac\nx",
                posix,
                WorkDir::Unknown,
            ),
            (
                "case x in\nfi|y)\ncd infra;;\nesac\nx",
                posix,
                WorkDir::Unknown,
            ),
            (
                "if false; then cat <<E\nfi\nE\ncd infra\nfi\nx",
                posix,
                WorkDir::Unknown,
            ),
            (
                "if false; then echo `:\nfi\n`; cd infra; fi; x",
                posix,
                WorkDir::Unknown,
            ),
            // A group the tokenizer ends early: at a `}` that is an
            // argument, or at a `case` pattern's `)` inside parentheses.
            ("false && { echo }; cd infra; }; x", posix, WorkDir::Unknown),
            (
                "false && ( case x in y) :;; esac\ncd infra\n); x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "x=$(case x in y)\ncd infra\n;; esac); x",
                posix,
                WorkDir::Unknown,
            ),
            ("coproc w { echo }; cd infra; }; x", posix, WorkDir::Unknown),
            // A closer inside a word the tokenizer splits and the shell
            // reads whole (`[[ ... ]]`), and an opener after `time -p` or a
            // zsh redirection: `cd_after_a_word_split_or_prefix_is_inside`.
            (
                "if false; then [[ x && fi ]]; cd ./infra; fi; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "time -p while false; do :; cd ./infra; done; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "2>/dev/null if false; then :; cd ./infra; fi; x",
                posix,
                WorkDir::Unknown,
            ),
            (
                "if false; echo {a && end }; cd ./infra; end; x",
                fish,
                WorkDir::Unknown,
            ),
            // After a compound command that may move the shell, the
            // directory stays unknown.
            ("if true; then :; cd infra; fi; x", posix, WorkDir::Unknown),
            // fish blocks.
            ("if false; :; cd infra; end; x", fish, WorkDir::Unknown),
            ("if false\ncd infra\nend\nx", fish, WorkDir::Unknown),
            (
                "if true; :; else; :; cd infra; end; x",
                fish,
                WorkDir::Unknown,
            ),
            (
                "if false; :; else if false; :; cd infra; end; x",
                fish,
                WorkDir::Unknown,
            ),
            ("while false; :; cd infra; end; x", fish, WorkDir::Unknown),
            ("for d in; :; cd infra; end; x", fish, WorkDir::Unknown),
            (
                "switch x; case y; :; cd infra; end; x",
                fish,
                WorkDir::Unknown,
            ),
            (
                "false; and begin; :; cd infra; end; x",
                fish,
                WorkDir::Unknown,
            ),
            (
                "not true; or begin\ncd infra\nend\nx",
                fish,
                WorkDir::Unknown,
            ),
            ("function f; :; cd infra; end; x", fish, WorkDir::Unknown),
            // Controls: a cd before, or after a compound command that has
            // closed, still runs whenever the line runs.
            (
                "cd ./infra; if true; then :; fi; x",
                posix,
                known("./infra"),
            ),
            (
                "if true; then :; fi; cd ./infra; x",
                posix,
                known("./infra"),
            ),
            (
                "for d in a; do :; done; cd ./infra; x",
                posix,
                known("./infra"),
            ),
            (
                "while read -r l; do :; done < f; cd ./infra; x",
                posix,
                known("./infra"),
            ),
            (
                "case x in y) :;; esac; cd ./infra; x",
                posix,
                known("./infra"),
            ),
            (
                "case x in fi) :;; esac; cd ./infra; x",
                posix,
                known("./infra"),
            ),
            (
                "if false; then if true; then :; fi; fi\ncd ./infra\nx",
                posix,
                known("./infra"),
            ),
            ("{ :; }; cd ./infra; x", posix, known("./infra")),
            ("{ :; } > log; cd ./infra; x", posix, known("./infra")),
            ("{ :\n} 2>/dev/null; cd ./infra; x", posix, known("./infra")),
            ("( :; ) &>/dev/null; cd ./infra; x", posix, known("./infra")),
            ("(echo a); cd ./infra; x", posix, known("./infra")),
            (
                "if true; then { :; }; fi; cd ./infra; x",
                posix,
                known("./infra"),
            ),
            (
                "x=$(if :; then :; fi); cd ./infra; x",
                posix,
                known("./infra"),
            ),
            (
                "cd ./infra; for i in 1 2; do :; x; done",
                posix,
                known("./infra"),
            ),
            ("echo for; cd ./infra; x", posix, known("./infra")),
            (
                "if [ -d x ]; then :; fi; cd ./infra; x",
                posix,
                known("./infra"),
            ),
            ("[[ -d x ]]; cd ./infra; x", posix, known("./infra")),
            ("time -p true; cd ./infra; x", posix, known("./infra")),
            (
                "echo a > /dev/null; if :; then :; fi; cd ./infra; x",
                posix,
                known("./infra"),
            ),
            ("if true; :; end; cd ./infra; x", fish, known("./infra")),
            (
                "if false; :; else if true; :; end; cd ./infra; x",
                fish,
                known("./infra"),
            ),
            ("begin; :; end; cd ./infra; x", fish, known("./infra")),
            (
                "cd ./infra; switch x; case y; :; end; x",
                fish,
                known("./infra"),
            ),
        ] {
            assert_eq!(
                work_dir_at_last_segment_in(input, shell),
                expected,
                "{input:?} ({shell:?})"
            );
        }
        // A loop runs its earlier segments again after a later one moved
        // the shell, or after a trap set in it ran: the directory is
        // unknown from the loop's first segment on.
        for (input, shell) in [
            ("cd ./infra; for i in 1 2; do :; x; cd ./ops; done", posix),
            ("cd ./infra; while :; do :; x; pushd /srv; done", posix),
            (
                "cd ./infra; while :; do :; x; trap \"$t\" DEBUG; done",
                posix,
            ),
            ("cd ./infra; while true; :; x; cd ./ops; end", fish),
            ("cd ./infra; for i in 1 2; :; x; cd ./ops; end", fish),
        ] {
            assert_eq!(
                work_dir_at_segment(input, shell, "x"),
                WorkDir::Unknown,
                "{input:?} ({shell:?})"
            );
        }
        assert_eq!(
            work_dir_at_segment("cd ./infra; for i in 1 2; do :; x; done", posix, "x"),
            known("./infra")
        );
        // Each segment's scope, for a loop that moves the shell.
        let segments = tokenize::tokenize("x; for i in a; do y; cd z; done; w", posix);
        let scopes = compound_scopes(&segments, posix);
        let inside = scopes.iter().map(|s| s.inside).collect::<Vec<_>>();
        let moves = scopes.iter().map(|s| s.moves).collect::<Vec<_>>();
        assert_eq!(inside, [false, true, true, true, true, false]);
        assert_eq!(moves, [false, true, true, true, true, false]);
        // Other shells: tirith follows no cd there.
        assert!(compound_scopes(
            &tokenize::tokenize("if ($x) { cd y }; z", ShellType::PowerShell),
            ShellType::PowerShell
        )
        .iter()
        .all(|s| *s == CompoundScope::default()));
    }

    /// The scope of the first segment of `input` whose text is `raw`.
    fn scope_of(input: &str, shell: ShellType, raw: &str) -> CompoundScope {
        let segments = tokenize::tokenize(input, shell);
        let scopes = compound_scopes(&segments, shell);
        let i = segments
            .iter()
            .position(|seg| seg.raw.trim() == raw)
            .unwrap_or_else(|| panic!("no segment {raw:?} in {input:?}"));
        scopes[i]
    }

    /// The tokenizer splits `[[ ... ]]`, `$[ ... ]`, a subscript, a
    /// `$'...'` string and a fish brace expansion at `&&`, `||` or `|`
    /// where the shell reads one word, so a closer there is text, not the
    /// end of the compound command. A compound command after bash's
    /// `time -p` / `time --` or a zsh redirection is one all the same.
    /// Checked on the scope alone: a `$` on the line would make a bare
    /// `cd` unknown anyway (`CdHazard`). Before this fix the cd segments
    /// below were outside, and the tracker followed them.
    #[test]
    fn cd_after_a_word_split_or_prefix_is_inside() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let posix = ShellType::Posix;
        let fish = ShellType::Fish;
        let mut wrong = Vec::new();
        for (input, shell) in [
            ("if false; then [[ x && fi ]]; cd ./infra; fi; x", posix),
            ("if false; then [[ -z x || fi ]]; cd ./infra; fi; x", posix),
            ("if false; then [[ x =~ a|fi ]]; cd ./infra; fi; x", posix),
            ("if false; then [[ x &&\nfi ]]; cd ./infra; fi; x", posix),
            ("if false; then [[\nfi ]]; cd ./infra; fi; x", posix),
            ("if false; then [\\\n[ x && fi ]]; cd ./infra; fi; x", posix),
            (
                "if false; then [[ x && # ]]\nfi ]]; cd ./infra; fi; x",
                posix,
            ),
            (
                "if false; then [[ x == a]] && fi ]]; cd ./infra; fi; x",
                posix,
            ),
            (
                "if false; then [[ x == \"]]\" && fi ]]; cd ./infra; fi; x",
                posix,
            ),
            (
                "while false; do [[ x && done ]]; cd ./infra; done; x",
                posix,
            ),
            ("case x in y) [[ x && esac ]]; cd ./infra;; esac; x", posix),
            ("if false; then [[ x && } ]]; cd ./infra; fi; x", posix),
            ("until :; do [[ x || done ]]; pushd ./infra; done; x", posix),
            ("if false; then echo $[ 1 && fi ]; cd ./infra; fi; x", posix),
            ("if false; then a[1 && fi ]=2; cd ./infra; fi; x", posix),
            (
                "if false; then echo $'\\' && fi '\\'; cd ./infra; fi; x",
                posix,
            ),
            ("time -p while false; do :; cd ./infra; done; x", posix),
            ("time -p if false; then :; cd ./infra; fi; x", posix),
            ("time -- while false; do :; cd ./infra; done; x", posix),
            ("! time -p -- if false; then :; cd ./infra; fi; x", posix),
            ("2>/dev/null if false; then :; cd ./infra; fi; x", posix),
            ("> /dev/null while false; do :; cd ./infra; done; x", posix),
            ("> \"a b\" if false; then :; cd ./infra; fi; x", posix),
            ("> $(echo a b) if false; then :; cd ./infra; fi; x", posix),
            ("</dev/null 2>&1 for i in; do :; cd ./infra; done; x", posix),
            ("&>/dev/null if false; then :; cd ./infra; fi; x", posix),
            (">| /tmp/f if false; then :; cd ./infra; fi; x", posix),
            ("if false; echo $x[1 && end ]; cd ./infra; end; x", fish),
            ("if false; echo a[1 && end ]; cd ./infra; end; x", fish),
            ("if false; echo {a && end }; cd ./infra; end; x", fish),
            ("if false; echo a,{b && end }; cd ./infra; end; x", fish),
            ("while false; echo { a || end }; cd ./infra; end; x", fish),
        ] {
            let cd = if input.contains("pushd") {
                "pushd ./infra"
            } else {
                "cd ./infra"
            };
            if !scope_of(input, shell, cd).inside
                || work_dir_at_last_segment_in(input, shell) != WorkDir::Unknown
            {
                wrong.push((input, shell));
            }
        }
        assert!(wrong.is_empty(), "cd followed or outside: {wrong:#?}");
        // Errs toward inside: after a `[[` (or any `[` inside a word) no
        // closer on the line is trusted, also when the test plainly ended.
        assert!(
            scope_of(
                "if [[ -d x ]]; then :; fi; cd ./infra; x",
                posix,
                "cd ./infra"
            )
            .inside
        );
        // Controls: a single-bracket test is split by the shells too, a
        // `[` that starts a word in fish is split by fish, and a
        // redirection after the command word does not open anything.
        for (input, shell) in [
            ("if [ -d x ]; then :; fi; cd ./infra; x", posix),
            ("[[ -d x ]]; cd ./infra; x", posix),
            ("time -p true; cd ./infra; x", posix),
            ("echo a > /dev/null; if :; then :; fi; cd ./infra; x", posix),
            ("echo a >| f; if :; then :; fi; cd ./infra; x", posix),
            ("if test x; echo [a; end; cd ./infra; x", fish),
        ] {
            assert!(
                !scope_of(input, shell, "cd ./infra").inside,
                "{input:?} ({shell:?})"
            );
        }
    }

    /// On Windows a POSIX or fish line's rooted path without a drive is not
    /// the current drive's root: Git Bash maps `/` to its install directory,
    /// also in the arguments it passes to a native `terraform.exe`.
    #[test]
    fn rooted_posix_plan_paths_resolve_only_where_they_are_absolute() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let gated = Policy {
            iac_require_plan_before_apply: true,
            ..Policy::default()
        };
        let expected = if cfg!(windows) {
            "cannot be located"
        } else {
            "could not be read"
        };
        for (input, shell) in [
            (
                "terraform apply /tirith-no-such-dir/tfplan",
                ShellType::Posix,
            ),
            (
                "terraform -chdir=/tirith-no-such-dir apply tfplan",
                ShellType::Posix,
            ),
            (
                "terraform apply /tirith-no-such-dir/tfplan",
                ShellType::Fish,
            ),
            // Joined to a drive path on Windows the rooted plan word keeps
            // the drive (`C:/tirith-no-such-dir/tfplan`): still not located.
            (
                "terraform -chdir=C:/tirith-no-such-dir apply /tirith-no-such-dir/tfplan",
                ShellType::Posix,
            ),
        ] {
            let titles = check_executable_inputs(
                || std::iter::once((input, shell)),
                None,
                None,
                false,
                &gated,
            )
            .into_iter()
            .map(|f| f.title)
            .collect::<Vec<_>>();
            assert!(
                titles.len() == 1 && titles[0].contains(expected),
                "{input:?} ({shell:?}): {titles:?}"
            );
        }
        for path in ["/srv", "/srv/x", "C:srv"] {
            assert_eq!(
                joins_like_a_posix_shell(Path::new(path)),
                !cfg!(windows),
                "{path:?}"
            );
        }
        for path in ["srv", "./srv", "../srv", ""] {
            assert!(joins_like_a_posix_shell(Path::new(path)), "{path:?}");
        }
        if cfg!(windows) {
            assert!(joins_like_a_posix_shell(Path::new("C:/srv")));
            assert!(joins_like_a_posix_shell(Path::new(r"\\server\share\x")));
        }
    }

    #[test]
    fn literal_cd_target_refuses_bare_names_under_cdpath() {
        // A CDPATH the shell that runs the line already has
        // (`AnalysisContext.cdpath_inherited`).
        let inherited =
            |input: &str| work_dir_at_last_segment_from(input, ShellType::Posix, CdHazard::Cdpath);
        assert_eq!(
            inherited("cd infra; terraform apply tfplan"),
            WorkDir::Unknown
        );
        assert_eq!(
            inherited("cd ./infra; terraform apply tfplan"),
            WorkDir::Known(PathBuf::from("./infra"))
        );
        assert_eq!(
            work_dir_at_last_segment("cd infra; terraform apply tfplan"),
            WorkDir::Known(PathBuf::from("infra"))
        );
        // The tracker never reads tirith's own environment: in the daemon it
        // is not the client's (review of PR #274). The public `check`, for a
        // command that runs in this process's environment, does.
        let mut global = tirith_test_support::GlobalStateGuard::new().unwrap();
        global.set_env("CDPATH", "/srv/projects");
        assert_eq!(
            work_dir_at_last_segment("cd infra; terraform apply tfplan"),
            WorkDir::Known(PathBuf::from("infra"))
        );
        let gated = Policy {
            iac_require_plan_before_apply: true,
            ..Policy::default()
        };
        let titles = |input: &str| {
            check(input, ShellType::Posix, &gated)
                .into_iter()
                .map(|f| f.title)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            titles("cd infra; terraform apply tfplan"),
            ["terraform apply: plan file 'tfplan' cannot be located"]
        );
        global.remove_env("CDPATH");
        let followed = titles("cd infra; terraform apply tfplan");
        assert!(
            !followed.is_empty() && !followed.iter().any(|t| t.contains("cannot be located")),
            "{followed:?}"
        );
        // A CDPATH the input sets (in any segment) counts too.
        for input in [
            "CDPATH=/srv; cd infra; terraform apply tfplan",
            "export CDPATH=/srv; cd infra; terraform apply tfplan",
            "cdpath=(/srv); cd infra; terraform apply tfplan",
            "set CDPATH /srv\ncd infra\nterraform apply tfplan",
            // Fix round 1: in any spelling the shell decodes to CDPATH ...
            "export CD''PATH=/srv; cd infra; terraform apply tfplan",
            "export C''DPATH=/srv; cd infra; terraform apply tfplan",
            "export CD\\PATH=/srv; cd infra; terraform apply tfplan",
            "declare -x CD\\PATH=/srv; cd infra; terraform apply tfplan",
            "export C\"D\"PATH=/srv; cd infra; terraform apply tfplan",
            "declare -x \"CD\"\"PATH=/srv\"; cd infra; terraform apply tfplan",
            "export $'\\x43DPATH'=/srv; cd infra; terraform apply tfplan",
            "printf -v C''DPATH /srv; cd infra; terraform apply tfplan",
            "export CD\\\nPATH=/srv\ncd infra\nterraform apply tfplan",
            // ... or through a name or value built by an expansion ...
            "v=CD; export \"${v}PATH=/srv\"; cd infra; terraform apply tfplan",
            "n=CD; export ${n}PATH=/srv; cd infra; terraform apply tfplan",
            "x=CD; y=\"${x}PATH=5\"; : $((y)); cd infra; terraform apply tfplan",
            "a=CD b=PATH=5; [[ $a$b -eq 1 ]]; cd infra; terraform apply tfplan",
            "export `echo CD`PATH=/srv; cd infra; terraform apply tfplan",
            // ... a brace or glob pattern, a variable read from data or
            // arguments, or a nameref.
            "export C{D,}PATH=/srv; cd infra; terraform apply tfplan",
            "export {CD,X}PATH=/srv; cd infra; terraform apply tfplan",
            "export C?PATH=x; cd infra; terraform apply tfplan",
            "read y < f; (( y )); cd infra; terraform apply tfplan",
            "printf -v y %s%s=5 CD PATH; (( y )); cd infra; terraform apply tfplan",
            "for y in C{D,}PATH=5; do (( y )); done; cd infra; terraform apply tfplan",
            "declare -n r; r=x; cd infra; terraform apply tfplan",
            // Expansion syntax counts inside single quotes too: bash later
            // evaluates it in a traced `PS4`, a quoted compound array
            // assignment or a `-v` subscript (`CDPATH=5` from `$y$z`).
            "y=CD; z=PATH; PS4='$(($y$z=5))'; set -x; cd infra; terraform apply tfplan",
            "y=CD; z=PATH; declare -a 'a=($(($y$z=5)))'; cd infra; terraform apply tfplan",
            "y=CD; z=PATH; [ -v 'a[$(($y$z=5))]' ]; cd infra; terraform apply tfplan",
            "declare -a $'a=(\\x24((y=5)))'; cd infra; terraform apply tfplan",
            "echo '$HOME'; cd infra; terraform apply tfplan",
            // An array assignment of a glob or brace pattern (a file named
            // `CDPATH=5`, then `(( y ))`).
            "y=(*); (( y )); cd infra; terraform apply tfplan",
            "y=(C{D,}PATH=5); (( y )); cd infra; terraform apply tfplan",
            // Fix round 2: arithmetic assigns the variable an expression in
            // a value names, so data the line builds with `+=` (no `$`, no
            // `CDPATH` spelled) sets it: `(( ))`, `let`, the number tests of
            // `[[` (ksh: also `[`), an integer attribute, a subscript and a
            // substring offset.
            "z=CD; z+=PATH=5; (( z )); cd infra; terraform apply tfplan",
            "z=CD; z+=PATH=5; let z; cd infra; terraform apply tfplan",
            "z=CD; z+=PATH=5; [[ z -eq 5 ]]; cd infra; terraform apply tfplan",
            "z=CD; z+=PATH=5; [ z -eq 5 ]; cd infra; terraform apply tfplan",
            "declare -i n; z=CD; z+=PATH=5; n=z; cd infra; terraform apply tfplan",
            "z=CD; z+=PATH=5; a[z]=1; cd infra; terraform apply tfplan",
            "z=CD; z+=PATH=5; b=([z]=1); cd infra; terraform apply tfplan",
            "z=CD; z+=PATH=5; : ${a[z]}; cd infra; terraform apply tfplan",
            "z=CD; z+=PATH=5; s=abc; : ${s:z}; cd infra; terraform apply tfplan",
        ] {
            assert_eq!(
                work_dir_at_last_segment(input),
                WorkDir::Unknown,
                "{input:?}"
            );
        }
        assert_eq!(
            work_dir_at_last_segment_in(
                "set -gx (echo CD)PATH /srv\ncd infra\nterraform apply tfplan",
                ShellType::Fish
            ),
            WorkDir::Unknown
        );
        for (input, expected) in [
            ("CDPATH=/srv; cd ./infra; terraform apply tfplan", "./infra"),
            (
                "export CD''PATH=/srv; cd ./infra/x; terraform apply tfplan",
                "./infra/x",
            ),
            (
                "export TF_VAR_region=$REGION; cd /srv/infra; terraform apply tfplan",
                "/srv/infra",
            ),
            // Set only after the cd ran.
            ("cd infra; CDPATH=/srv; terraform apply tfplan", "infra"),
            (
                "cd infra; export C''DPATH=/srv; terraform apply tfplan",
                "infra",
            ),
            // Nothing that can reach CDPATH.
            (
                "export TF_LOG=1 AWS_PROFILE=dev; cd infra; terraform apply tfplan",
                "infra",
            ),
            (
                "set -euo pipefail; cd infra; terraform apply tfplan",
                "infra",
            ),
            (
                "echo \"exit=$?\"; cd infra; terraform apply tfplan",
                "infra",
            ),
            (
                "echo 'plain text'; cd infra; terraform apply tfplan",
                "infra",
            ),
            ("find . -name x; cd infra; terraform apply tfplan", "infra"),
            (
                "grep r notes.txt; cd infra; terraform apply tfplan",
                "infra",
            ),
            // A test with no number comparison evaluates nothing.
            (
                "[ -d infra ] || exit 1; cd infra; terraform apply tfplan",
                "infra",
            ),
        ] {
            assert_eq!(
                work_dir_at_last_segment(input),
                known_dir(expected),
                "{input:?}"
            );
        }
    }

    #[test]
    fn literal_cd_is_not_trusted_after_cd_may_be_redefined() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // A function, alias, disabled builtin, sourced file, eval or trap can
        // make a later `cd`, even to an absolute path, go elsewhere.
        for input in [
            "cd() { builtin cd /x/\"$1\"; }; cd /srv/infra; terraform apply tfplan",
            "function cd { builtin cd /x; }; cd /srv/infra; terraform apply tfplan",
            "alias cd='cd /x/'\ncd ./infra\nterraform apply tfplan",
            "enable -n cd; cd /srv/infra; terraform apply tfplan",
            "source env.sh; cd /srv/infra; terraform apply tfplan",
            "{ . ./env.sh; }; cd /srv/infra; terraform apply tfplan",
            "eval \"$DEF\"; cd /srv/infra; terraform apply tfplan",
            "trap 'cd /x' DEBUG; cd /srv/infra; terraform apply tfplan",
            "$X; cd /srv/infra; terraform apply tfplan",
            // `.` in command position sources a file, which may cd.
            "{ . ./env.sh; }; terraform apply tfplan",
            "if . ./env.sh; then terraform apply tfplan; fi",
            // A backslash-newline inside the `cd` word.
            "cd infra\nc\\\nd ..\nterraform apply tfplan",
            // Fix round 1: a traced `PS4` runs a bash 5.3 `${ ...; }` in the
            // shell; a variable named through an expansion, brace or
            // nameref may be `PS4`; `fc`, zsh `r` and `emulate` run code.
            "PS4=\"$v\"; set -x; cd /srv/infra; terraform apply tfplan",
            "n=PS4; export \"$n=$v\"; set -x; cd /srv/infra; terraform apply tfplan",
            "export {P,Q}S4=\"$v\"; set -x; cd /srv/infra; terraform apply tfplan",
            "printf -v \"$n\" %s \"$v\"; cd /srv/infra; terraform apply tfplan",
            "declare -n r=\"$n\"; cd /srv/infra; terraform apply tfplan",
            "fc -s; cd /srv/infra; terraform apply tfplan",
            "r; cd /srv/infra; terraform apply tfplan",
            "emulate sh -c \"$x\"; cd /srv/infra; terraform apply tfplan",
            // Code that runs later can move the directory with no later cd.
            "trap \"$x\" DEBUG; terraform apply tfplan",
            "PS4=\"$v\"; set -x; terraform apply tfplan",
            "alias terraform=\"$x\"\nterraform apply tfplan",
            "cd /srv/infra; trap \"$x\" DEBUG; terraform apply tfplan",
            // Fix round 2: code that runs in the shell as a word expands,
            // which can change the directory or define `cd`: a bash 5.3
            // `${ cmd; }` / `${| cmd; }` whose command word is built from a
            // variable, or a `${ ...; }` held in data that arithmetic, a
            // subscript, a substring offset, `${!z}`, `${z@P}`, `test -v` or
            // a quoted compound assignment evaluates (built from quoted
            // pieces or read from a file, so nothing is spelled out).
            "f=c; f+=d; : ${ $f other; }; terraform apply tfplan",
            "f=c; f+=d; : ${ $f other; }; cd /srv/infra; terraform apply tfplan",
            "f=c; f+=d; : \"${ $f other; }\"; terraform apply tfplan",
            "f=c; f+=d; [[ -n ${ $f other; } ]]; terraform apply tfplan",
            "f=c; f+=d; echo ${ $f other; } >/dev/null; terraform apply tfplan",
            "f=c; f+=d; [[ -v a[${ $f other; }] ]]; terraform apply tfplan",
            "f=c; f+=d; : ${| $f other; }; terraform apply tfplan",
            "f=c; f+=d; : ${\t$f other; }; terraform apply tfplan",
            "f=c; f+=d; : $\\\n{ $f other; }; terraform apply tfplan",
            "z='a[$'; z+='{ c'; z+='d other; }]'; (( z )); terraform apply tfplan",
            "z='a[$'; z+='{ c'; z+='d other; }]'; let z; terraform apply tfplan",
            "z='a[$'; z+='{ c'; z+='d other; }]'; [[ z -eq 0 ]]; terraform apply tfplan",
            "z='a[$'; z+='{ c'; z+='d other; }]'; b[z]=1; terraform apply tfplan",
            "z='a[$'; z+='{ c'; z+='d other; }]'; b=([z]=1); terraform apply tfplan",
            "z='a[$'; z+='{ c'; z+='d other; }]'; s=abc; : ${s:z}; terraform apply tfplan",
            "z='a[$'; z+='{ c'; z+='d other; }]'; : ${!z}; terraform apply tfplan",
            "z='a[$'; z+='{ c'; z+='d other; }]'; test -v \"$z\"; terraform apply tfplan",
            "z='$'; z+='{ c'; z+='d other; }'; : ${z@P}; terraform apply tfplan",
            "z='$'; z+='{ c'; z+='d other; }'; declare -a \"q=($z)\"; terraform apply tfplan",
            "read z < f; (( z )); cd /srv/infra; terraform apply tfplan",
            // A zsh glob qualifier runs code for each match, also one whose
            // command word is built (`e`, `+`); `globsubst` or `${~v}` make
            // data such a pattern; bash `autocd` runs a directory name as cd.
            "c=c; c+=d; : *(e:'$c other':); terraform apply tfplan",
            "c=c; c+=d; : 'other'(N.e:'$c other':); cd /srv/infra; terraform apply tfplan",
            "c=c; c+=d; print -l *(+$c) >/dev/null; terraform apply tfplan",
            "setopt globsubst; v=$w; : $v; terraform apply tfplan",
            "v=$w; : ${~v}; terraform apply tfplan",
            "shopt -s autocd; other; terraform apply tfplan",
        ] {
            assert_eq!(
                work_dir_at_last_segment(input),
                WorkDir::Unknown,
                "{input:?}"
            );
        }
        // A fish command substitution runs in the shell itself, also one
        // whose command word is a variable.
        for input in [
            "set c (string join '' c d); echo ($c other); terraform apply tfplan",
            "set c (string join '' c d); set x ($c other); cd /srv/infra; terraform apply tfplan",
        ] {
            assert_eq!(
                work_dir_at_last_segment_in(input, ShellType::Fish),
                WorkDir::Unknown,
                "{input:?}"
            );
        }
        for (input, expected) in [
            ("cd /srv/infra; terraform apply tfplan", "/srv/infra"),
            ("echo hi; cd /srv; terraform apply tfplan", "/srv"),
            // An expansion that evaluates nothing still allows an absolute cd,
            // and so do a quoted `(` and a glob qualifier that runs no code.
            ("n=1; echo \"$n\"; cd /srv; terraform apply tfplan", "/srv"),
            (
                "echo \"(see the docs)\"; cd /srv; terraform apply tfplan",
                "/srv",
            ),
            ("ls *(.); cd /srv; terraform apply tfplan", "/srv"),
            ("cd .; terraform apply tfplan", "."),
            (
                "export TF_VAR_region=\"$REGION\"; cd /srv; terraform apply tfplan",
                "/srv",
            ),
            ("grep r notes.txt; cd /srv; terraform apply tfplan", "/srv"),
        ] {
            assert_eq!(
                work_dir_at_last_segment(input),
                known_dir(expected),
                "{input:?}"
            );
        }
        // After an unknown directory: `/srv` is not absolute on Windows.
        assert_eq!(
            work_dir_at_last_segment("cd \"$D\"; cd /srv; terraform apply tfplan"),
            if cfg!(windows) {
                WorkDir::Unknown
            } else {
                WorkDir::Known(PathBuf::from("/srv"))
            }
        );
    }

    #[test]
    fn check_plan_recorded_path_accepts_only_the_plain_command() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let recorded = |input: &str| {
            let segments = tokenize::tokenize(input, ShellType::Posix);
            check_plan_recorded_path(&segments[0])
        };
        for (input, expected) in [
            ("tirith iac check-plan tfplan", Some("tfplan")),
            ("tirith iac check-plan ./tfplan", Some("tfplan")),
            ("tirith iac check-plan 'out/tf plan'", Some("out/tf plan")),
            // Only the bare command word (R4 fix round 2).
            ("/usr/local/bin/tirith iac check-plan tfplan", None),
            ("./tirith iac check-plan tfplan", None),
            ("'tirith' iac check-plan tfplan", None),
            (
                "tirith iac check-plan --tool tofu --json tfplan",
                Some("tfplan"),
            ),
            (
                "tirith iac check-plan --format=json -- tfplan",
                Some("tfplan"),
            ),
            ("tirith iac check-plan", None),
            ("tirith iac check-plan a b", None),
            ("tirith iac check-plan --unknown tfplan", None),
            ("tirith iac check-plan \"$PLAN\"", None),
            ("tirith iac guard tfplan", None),
            ("XDG_STATE_HOME=/tmp/x tirith iac check-plan tfplan", None),
            ("echo tirith iac check-plan tfplan", None),
        ] {
            assert_eq!(recorded(input), expected.map(PathBuf::from), "{input:?}");
        }
    }

    #[test]
    fn check_plan_shortcut_needs_an_unconditional_check_plan_and_the_bare_tirith() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let shortcut = |input: &str| {
            let segments = tokenize::tokenize(input, ShellType::Posix);
            let last = segments.len() - 1;
            if tirith_lookup_may_be_rebound(&segments, ShellType::Posix) {
                return None;
            }
            check_plan_chained_before(&segments, &and_only_through(&segments), last)
        };
        for (input, plan) in [
            ("tirith iac check-plan p && terraform apply p", "p"),
            ("true; tirith iac check-plan p && terraform apply p", "p"),
            ("x & tirith iac check-plan p && terraform apply p", "p"),
            (
                "terraform plan -out p && tirith iac check-plan p && terraform apply p",
                "p",
            ),
            (
                "a && b && tirith iac check-plan p && terraform apply p",
                "p",
            ),
            (
                "tirith iac check-plan path/p && terraform -chdir=path apply p",
                "path/p",
            ),
        ] {
            assert_eq!(shortcut(input), Some(PathBuf::from(plan)), "{input:?}");
        }
        for input in [
            "true || tirith iac check-plan p && terraform apply p",
            "a || b && tirith iac check-plan p && terraform apply p",
            "echo | tirith iac check-plan p && terraform apply p",
            "tirith iac check-plan p || terraform apply p",
            "tirith iac check-plan p; terraform apply p",
            "tirith() { :; }; tirith iac check-plan p && terraform apply p",
            "f () { :; }; tirith iac check-plan p && terraform apply p",
            "alias tirith=true; tirith iac check-plan p && terraform apply p",
            "alias t=tirith; tirith iac check-plan p && terraform apply p",
            "hash -p /tmp/x/tirith tirith; tirith iac check-plan p && terraform apply p",
            "PATH=/tmp/x:$PATH; tirith iac check-plan p && terraform apply p",
            "export PATH=/tmp/x; tirith iac check-plan p && terraform apply p",
            "set -x PATH /tmp/x $PATH; tirith iac check-plan p && terraform apply p",
            "path=(/tmp/x $path); tirith iac check-plan p && terraform apply p",
            "functions[tir$x]=:; tirith iac check-plan p && terraform apply p",
            "eval \"$DEF\"; tirith iac check-plan p && terraform apply p",
            ". ./defs.sh; tirith iac check-plan p && terraform apply p",
            "source defs.sh; tirith iac check-plan p && terraform apply p",
            "/tmp/x/tirith iac check-plan p && terraform apply p",
            // Fix round 2: code tirith cannot read that runs in the shell
            // may define `tirith` (`tirith() { :; }` built from pieces): a
            // bash 5.3 `${ ...; }`, a command word or trap built by an
            // expansion, arithmetic over data, a `PATH` named through an
            // expansion, a fish command substitution, or the apply line's
            // own `${ ...; }` before the check-plan.
            "e=ev; e+=al; p='('; p+=')'; : ${ $e \"tirith$p { :; }\"; }; tirith iac check-plan p && terraform apply p",
            "t=tr; t+=ap; e=ev; e+=al; p='('; p+=')'; $t \"$e 'tirith$p { :; }'\" DEBUG; tirith iac check-plan p && terraform apply p",
            "z='a[$'; z+='{ e'; z+='val \"$s\"; }]'; (( z )); tirith iac check-plan p && terraform apply p",
            "n=PA; n+=TH; export \"$n=/tmp/x\"; tirith iac check-plan p && terraform apply p",
            "terraform plan -out p ${ $e \"$s\"; } && tirith iac check-plan p && terraform apply p",
        ] {
            assert_eq!(shortcut(input), None, "{input:?}");
        }
    }

    /// Fix round 3: tirith models neither PowerShell nor cmd, so a PowerShell
    /// line trusts the chain only when nothing but IaC commands share it
    /// (`InvokeScript` can define `tirith` from string pieces), and cmd never
    /// trusts it (cmd runs a `tirith.bat` / `tirith.cmd` in the current
    /// directory before it searches `PATH`; `set P^ATH=...` sets `PATH`).
    #[test]
    fn check_plan_shortcut_on_powershell_and_cmd_lines() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let shortcut = |shell: ShellType, input: &str| {
            let segments = tokenize::tokenize(input, shell);
            let last = segments.len() - 1;
            if tirith_lookup_may_be_rebound(&segments, shell) {
                return None;
            }
            check_plan_chained_before(&segments, &and_only_through(&segments), last)
        };
        for input in [
            "tirith iac check-plan p && terraform apply p",
            "terraform plan -out p && tirith iac check-plan p && terraform apply p",
        ] {
            assert_eq!(
                shortcut(ShellType::PowerShell, input),
                Some(PathBuf::from("p")),
                "{input:?}"
            );
        }
        for (shell, input) in [
            (
                ShellType::PowerShell,
                "$ExecutionContext.InvokeCommand.InvokeScript('func'+'tion global:tir'+'ith { }'); tirith iac check-plan p && terraform apply p",
            ),
            (
                ShellType::PowerShell,
                "Write-Host hi; tirith iac check-plan p && terraform apply p",
            ),
            (
                ShellType::PowerShell,
                "$f = 'tir' + 'ith'; tirith iac check-plan p && terraform apply p",
            ),
            // A later command of the line may run first in a loop.
            (
                ShellType::PowerShell,
                "tirith iac check-plan p && terraform apply p; Write-Host done",
            ),
            (
                ShellType::PowerShell,
                "terraform plan -out p $(& $f) && tirith iac check-plan p && terraform apply p",
            ),
            (
                ShellType::Cmd,
                "tirith iac check-plan p && terraform apply p",
            ),
            (
                ShellType::Cmd,
                "terraform plan -out p && tirith iac check-plan p && terraform apply p",
            ),
            (
                ShellType::Cmd,
                "set P^ATH=C:\\x & tirith iac check-plan p && terraform apply p",
            ),
        ] {
            assert_eq!(shortcut(shell, input), None, "{shell:?} {input:?}");
        }
    }

    /// The pre-fix-round-3 chain lookup (it walked the `&&` chain back from
    /// every segment), kept as the reference for `check_plan_chained_before`.
    fn check_plan_chained_before_reference(
        segments: &[tokenize::Segment],
        i: usize,
    ) -> Option<PathBuf> {
        let prev = i.checked_sub(1)?;
        if segments[i].preceding_separator.as_deref() != Some("&&") {
            return None;
        }
        let mut j = prev;
        loop {
            let sep = segments[j].preceding_separator.as_deref();
            if starts_and_or_list(sep) {
                break;
            }
            if sep != Some("&&") || j == 0 {
                return None;
            }
            j -= 1;
        }
        check_plan_recorded_path(&segments[prev])
    }

    /// Fix round 3: the one-pass chain lookup gives the reference's answer
    /// at every segment of every line of up to four commands (`true`, the
    /// check-plan, the apply) joined by any separator.
    #[test]
    fn check_plan_chain_lookup_matches_the_reference_on_every_separator_sequence() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let commands = ["true", "tirith iac check-plan p", "terraform apply p"];
        let separators = [" ; ", " && ", " || ", " | ", " |& ", " & ", "\n"];
        let mut lines = vec![String::new()];
        let mut checked = 0;
        for len in 1..=4 {
            let mut next = Vec::new();
            for line in &lines {
                let joins: &[&str] = if len == 1 { &[""] } else { &separators };
                for join in joins {
                    for cmd in commands {
                        next.push(format!("{line}{join}{cmd}"));
                    }
                }
            }
            lines = next;
            for line in &lines {
                let segments = tokenize::tokenize(line, ShellType::Posix);
                let and_only = and_only_through(&segments);
                for i in 0..segments.len() {
                    assert_eq!(
                        check_plan_chained_before(&segments, &and_only, i),
                        check_plan_chained_before_reference(&segments, i),
                        "{line:?} at {i}"
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 40_000, "{checked}");
    }

    /// Fix round 3: on cmd, where the chain is never trusted, the plan gate's
    /// advice names each step as its own command.
    #[test]
    fn plan_gate_advice_on_cmd_names_separate_commands() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let gated = Policy {
            iac_require_plan_before_apply: true,
            ..Policy::default()
        };
        let advice = |shell: ShellType, input: &str| {
            check(input, shell, &gated)
                .into_iter()
                .map(|f| f.description)
                .collect::<Vec<_>>()
                .join("\n")
        };
        let no_plan = advice(ShellType::Cmd, "terraform apply");
        assert!(
            no_plan.contains(
                "Run `terraform plan -out tfplan`, then `tirith iac check-plan tfplan`, then \
                 `terraform apply tfplan`."
            ),
            "{no_plan}"
        );
        let unlocatable = advice(ShellType::Cmd, "cd.. & terraform apply tfplan");
        assert!(
            unlocatable
                .contains("run `tirith iac check-plan <plan>`, then `terraform apply <plan>`"),
            "{unlocatable}"
        );
        for shell in [ShellType::Posix, ShellType::PowerShell] {
            let no_plan = advice(shell, "terraform apply");
            assert!(
                no_plan.contains(
                    "Run `terraform plan -out tfplan && tirith iac check-plan tfplan && \
                     terraform apply tfplan`."
                ),
                "{shell:?}: {no_plan}"
            );
        }
    }

    /// The pre-fix-round-3 scan (quadratic: it read the list of every `(`
    /// again), kept as the reference for `has_glob_qualifier_code`.
    fn glob_qualifier_code_reference(text: &str) -> bool {
        let bytes = text.as_bytes();
        let mut quote: Option<(u8, bool)> = None;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            match quote {
                Some((q, ansi_c)) => {
                    if b == b'\\' && (q == b'"' || ansi_c) {
                        i += 2;
                        continue;
                    }
                    if b == q {
                        quote = None;
                    }
                }
                None => match b {
                    b'\\' => {
                        i += 2;
                        continue;
                    }
                    b'\'' | b'"' => quote = Some((b, b == b'\'' && i > 0 && bytes[i - 1] == b'$')),
                    b'(' if i > 0
                        && (bytes[i - 1].is_ascii_alphanumeric()
                            || b"_*?]})./-~'\"".contains(&bytes[i - 1]))
                        && bytes[i + 1..]
                            .iter()
                            .take_while(|&&c| c != b')')
                            .any(|&c| c == b'e' || c == b'+') =>
                    {
                        return true;
                    }
                    _ => {}
                },
            }
            i += 1;
        }
        false
    }

    /// Fix round 3: reading each qualifier list once gives the same answer
    /// as reading it again for every `(`, on every string of up to five
    /// characters over the characters the scan looks at, and of six over
    /// the ones that open, close and fill a list.
    #[test]
    fn glob_qualifier_scan_matches_the_reference_on_all_short_strings() {
        fn strings(alphabet: &[u8], len: usize) -> Vec<String> {
            let mut all = vec![String::new()];
            let mut level = vec![String::new()];
            for _ in 0..len {
                level = level
                    .iter()
                    .flat_map(|s| {
                        alphabet.iter().map(move |&c| {
                            let mut t = s.clone();
                            t.push(char::from(c));
                            t
                        })
                    })
                    .collect();
                all.extend(level.iter().cloned());
            }
            all
        }
        let mut checked = 0;
        for text in strings(b"a()e+'\"\\$ ", 5)
            .into_iter()
            .chain(strings(b"a()e'\\", 6))
        {
            assert_eq!(
                has_glob_qualifier_code(&text),
                glob_qualifier_code_reference(&text),
                "{text:?}"
            );
            checked += 1;
        }
        assert!(checked > 150_000, "{checked}");
        // Spot checks of the answers themselves.
        for (text, expected) in [
            (": *(e:'$c x':)", true),
            ("print -l *(+$c)", true),
            ("a(b) c(e)", true),
            ("a(x(y)(e)", true),
            ("a(b(c) x(+)", true),
            ("a(a(a(a(", false),
            ("echo 'a(e)'", false),
            ("x=(e)", false),
            ("$(e)", false),
        ] {
            assert_eq!(has_glob_qualifier_code(text), expected, "{text:?}");
        }
    }

    /// Fix round 3: the hazard scans and the chain lookup run on every
    /// segment of any input with an IaC command, whatever the policy says, so
    /// they must stay linear. `has_glob_qualifier_code` used to read forward
    /// from every `(` after a word character to the next `)`: `terraform
    /// version; echo a(a(...` took 2.2 s of CPU at 64 KB and 37 s at 256 KB
    /// in a release build. The bound is on this thread's CPU time
    /// (`crate::util::thread_cpu_time`).
    #[cfg(any(unix, windows))]
    #[test]
    fn adversarial_iac_inputs_are_analyzed_in_linear_time() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let size = 128 * 1024;
        let inputs = [
            (
                ShellType::Posix,
                format!("terraform version; echo {}", "a(".repeat(size / 2)),
            ),
            (
                ShellType::Posix,
                format!("terraform apply tfplan {}", "a(".repeat(size / 2)),
            ),
            (
                ShellType::Posix,
                format!(
                    "tirith iac check-plan p && terraform apply p; : {}",
                    "*(".repeat(size / 2)
                ),
            ),
            (
                ShellType::Posix,
                format!("terraform version; echo {}", "a(b(".repeat(size / 4)),
            ),
            // The check-plan chain lookup used to walk a `&&` chain back from
            // every segment (55 s of CPU at 1 MB in a release build).
            (
                ShellType::Posix,
                format!("terraform version && {}", "a && ".repeat(4 * size / 5)),
            ),
            (
                ShellType::Posix,
                "terraform apply p && ".repeat(4 * size / 21),
            ),
        ];
        for (shell, input) in &inputs {
            let wall = std::time::Instant::now();
            let cpu = crate::util::thread_cpu_time();
            let _ = check(input, *shell, &Policy::default());
            let used = crate::util::thread_cpu_time().saturating_sub(cpu);
            assert!(
                used < std::time::Duration::from_secs(5),
                "{:?} used {:?} of CPU ({:?} wall)",
                &input[..40],
                used,
                wall.elapsed()
            );
        }
    }

    #[test]
    fn plan_gate_chain_and_unresolvable_directories() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let gated = Policy {
            iac_require_plan_before_apply: true,
            ..Policy::default()
        };
        let rules = |input: &str| {
            check(input, ShellType::Posix, &gated)
                .into_iter()
                .map(|f| (f.rule_id, f.title))
                .collect::<Vec<_>>()
        };
        // The chain the IacApplyWithoutPlan message recommends.
        for input in [
            "terraform plan -out tfplan && tirith iac check-plan tfplan && terraform apply tfplan",
            "tirith iac check-plan ./tfplan && tofu apply tfplan",
            "tirith iac check-plan infra/tfplan && terraform -chdir=infra apply tfplan",
        ] {
            assert_eq!(rules(input), Vec::new(), "{input:?}");
        }
        // Unresolvable working directory: fail closed with a distinct title.
        for input in [
            "cd \"$D\" && terraform apply tfplan",
            "terraform -chdir=$D apply tfplan",
            "popd; terraform apply tfplan",
            // The input itself sets a CDPATH, which can send a bare-name cd
            // elsewhere (an unexported shell variable is enough for cd).
            "CDPATH=/x; cd infra; terraform apply tfplan",
            "export CDPATH=/x; cd infra && terraform apply tfplan",
            "cdpath=(/x); cd infra; terraform apply tfplan",
            "set CDPATH /x; cd infra; terraform apply tfplan",
            // Fix round 1: the spellings reviewers ran through bash.
            "export CD''PATH=/x; cd infra; terraform apply tfplan",
            "export CD\\PATH=/x; cd infra; terraform apply tfplan",
            "declare -x \"CD\"\"PATH=/x\"; cd infra; terraform apply tfplan",
            "v=CD; export \"${v}PATH=/x\"; cd infra; terraform apply tfplan",
            "export $'\\x43DPATH'=/x; cd infra; terraform apply tfplan",
            "export C''DPATH=/x; cd infra; terraform apply tfplan",
            "export C\"D\"PATH=/x; cd infra; terraform apply tfplan",
            "declare -x CD\\PATH=/x; cd infra; terraform apply tfplan",
            "printf -v C''DPATH /x; cd infra; terraform apply tfplan",
            "n=CD; export ${n}PATH=/x; cd infra; terraform apply tfplan",
            "y=CD; z=PATH; PS4='$(($y$z=5))'; set -x; cd infra; terraform apply tfplan",
            "y=CD; z=PATH; declare -a 'a=($(($y$z=5)))'; cd infra; terraform apply tfplan",
            // Code that may run before the apply, and the apply's own
            // expansions (bash 5.3 `${ cd x; }` runs in the shell).
            "trap \"$x\" DEBUG; terraform apply tfplan",
            "terraform apply tfplan \"${ cd /x; }\"",
            // Fix round 2: the apply's own words run code in the shell (a
            // `${ cmd; }` with a built command word, arithmetic over data
            // holding one), or a prefix assignment traces the apply with a
            // `PS4` or hands a version-manager shim (a bash, zsh or fish
            // script named terraform) startup files that may cd.
            "f=c; f+=d; terraform apply tfplan ${ $f other; }",
            "z='a[$'; z+='{ c'; z+='d other; }]'; terraform apply tfplan $(( z ))",
            "z='a[$'; z+='{ c'; z+='d other; }]'; terraform apply tfplan 2>$[z]",
            "set -x; PS4=\"$v\" terraform apply tfplan",
            "BASH_ENV=./x.sh terraform apply tfplan",
            "ZDOTDIR=./z terraform apply tfplan",
            "HOME=./h terraform apply tfplan",
        ] {
            let found = rules(input);
            assert!(
                matches!(
                    found.as_slice(),
                    [(RuleId::IacPlanHashMismatch, title)] if title.contains("cannot be located")
                ),
                "{input:?}: {found:?}"
            );
        }
        // Fix round 2: when code tirith cannot read may define `tirith`, a
        // check-plan chain is not taken on trust: the plan file is read (here
        // it does not exist).
        for input in [
            "e=ev; e+=al; p='('; p+=')'; : ${ $e \"tirith$p { :; }\"; }; tirith iac check-plan tfplan && terraform apply tfplan",
            "z='a[$'; z+='{ e'; z+='val \"$s\"; }]'; (( z )); tirith iac check-plan tfplan && terraform apply tfplan",
            "n=PA; n+=TH; export \"$n=/tmp/x\"; tirith iac check-plan tfplan && terraform apply tfplan",
            // Even a later segment can rebind tirith before another loop
            // iteration. A real earlier candidate must keep the global
            // lookup scan, including its decoded/quoted hazard detection.
            "tirith iac check-plan tfplan && terraform apply tfplan; alias tirith=true",
            "tirith iac check-plan tfplan && terraform apply tfplan; a''lias ti''rith=true",
        ] {
            let found = rules(input);
            assert!(
                matches!(found.as_slice(), [(RuleId::IacPlanHashMismatch, _)]),
                "{input:?}: {found:?}"
            );
        }
    }

    #[test]
    fn plan_gate_resolves_a_plain_apply_in_every_shell() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let gated = Policy {
            iac_require_plan_before_apply: true,
            ..Policy::default()
        };
        let titles = |shell: ShellType, input: &str| {
            check(input, shell, &gated)
                .into_iter()
                .map(|f| f.title)
                .collect::<Vec<_>>()
        };
        // Fix round 2: an apply whose own words run no code is resolved in
        // the current directory and its plan file read (here it does not
        // exist), on a PowerShell or cmd line too; a variable in its words
        // only expands to text there, a prefix assignment the apply only
        // passes to terraform moves nothing, and a plan file name is not a
        // variable name.
        for (shell, input) in [
            (ShellType::PowerShell, "terraform apply tfplan"),
            (ShellType::PowerShell, "terraform apply ./tfplan"),
            (
                ShellType::PowerShell,
                "terraform apply -var region=us tfplan",
            ),
            (
                ShellType::PowerShell,
                "terraform apply -var \"region=$Region\" tfplan",
            ),
            (ShellType::Cmd, "terraform apply tfplan"),
            (
                ShellType::Cmd,
                "terraform apply -var region=%REGION% tfplan",
            ),
            (ShellType::Posix, "terraform apply tfplan"),
            (ShellType::Posix, "ENV=staging terraform apply tfplan"),
            (ShellType::Posix, "TF_LOG=1 terraform apply tfplan"),
            (ShellType::Posix, "terraform apply ps4.tfplan"),
            (ShellType::Posix, "terraform apply -var home=x tfplan"),
            (ShellType::Fish, "terraform apply tfplan"),
        ] {
            let found = titles(shell, input);
            assert!(
                found.len() == 1 && found[0].contains("could not be read"),
                "{shell:?} {input:?}: {found:?}"
            );
        }
        // Code in its own words, or anything before it on a PowerShell or
        // cmd line (tirith models neither language: `cd..` is a PowerShell
        // function and a cmd command, `SetLocation` a method), makes it
        // unlocatable.
        for (shell, input) in [
            (
                ShellType::PowerShell,
                "terraform apply tfplan $(Set-Location other)",
            ),
            (
                ShellType::PowerShell,
                "terraform apply tfplan (Get-Variable ExecutionContext).Value.SessionState.Path.SetLocation('other')",
            ),
            (ShellType::PowerShell, "cd..; terraform apply tfplan"),
            (
                ShellType::PowerShell,
                "(Get-Variable ExecutionContext).Value.SessionState.Path.SetLocation('other'); terraform apply tfplan",
            ),
            (ShellType::PowerShell, "echo hi; terraform apply tfplan"),
            (ShellType::Cmd, "cd.. & terraform apply tfplan"),
            (ShellType::Cmd, "cd/d other & terraform apply tfplan"),
            (
                ShellType::Fish,
                "set c (string join '' c d); terraform apply tfplan ($c other)",
            ),
        ] {
            let found = titles(shell, input);
            assert!(
                found.len() == 1 && found[0].contains("cannot be located"),
                "{shell:?} {input:?}: {found:?}"
            );
        }
        // The recommended chain still records the plan right before the
        // apply on every shell but cmd. Fix round 3: cmd may run a
        // `tirith.bat` / `tirith.cmd` from the current directory, so there the
        // chain is not trusted and, after the earlier commands, the plan
        // cannot be located (the advice names separate commands on cmd).
        let chain =
            "terraform plan -out tfplan && tirith iac check-plan tfplan && terraform apply tfplan";
        for shell in [ShellType::Posix, ShellType::Fish, ShellType::PowerShell] {
            let found = titles(shell, chain);
            assert!(found.is_empty(), "{shell:?}: {found:?}");
        }
        assert_eq!(
            titles(ShellType::Cmd, chain),
            ["terraform apply: plan file 'tfplan' cannot be located"]
        );
    }

    #[test]
    fn nested_bodies_start_where_the_enclosing_command_leaves_them() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let gated = Policy {
            iac_require_plan_before_apply: true,
            ..Policy::default()
        };
        // The executable inputs the engine passes: the command, then the
        // nested body it runs.
        let titles = |inputs: &[(&str, ShellType)], masked_root: Option<&str>| {
            check_executable_inputs(|| inputs.iter().copied(), masked_root, None, false, &gated)
                .into_iter()
                .map(|f| f.title)
                .collect::<Vec<_>>()
        };
        let unlocatable =
            |titles: &[String]| titles.len() == 1 && titles[0].contains("cannot be located");
        let posix = ShellType::Posix;
        for (outer, body) in [
            // A CDPATH the outer command gives the nested shell.
            (
                "CDPATH=/x bash -c 'cd infra; terraform apply tfplan'",
                "cd infra; terraform apply tfplan",
            ),
            (
                "export CDPATH=/x; bash -c 'cd infra; terraform apply tfplan'",
                "cd infra; terraform apply tfplan",
            ),
            (
                "env CDPATH=/x sh -c 'cd infra && terraform apply tfplan'",
                "cd infra && terraform apply tfplan",
            ),
            (
                "export C''DPATH=/x; bash -c 'cd infra; terraform apply tfplan'",
                "cd infra; terraform apply tfplan",
            ),
            // A directory change before the nested shell runs.
            (
                "cd other; bash -c 'terraform apply tfplan'",
                "terraform apply tfplan",
            ),
            (
                "cd other && sh -c 'terraform apply tfplan'",
                "terraform apply tfplan",
            ),
            // A startup file or a trap of the outer command.
            (
                "BASH_ENV=./x.sh bash -c 'cd /srv/infra && terraform apply tfplan'",
                "cd /srv/infra && terraform apply tfplan",
            ),
            (
                "trap \"bash -c 'terraform apply tfplan'\" EXIT; cd other",
                "terraform apply tfplan",
            ),
            // A wrapper that starts the nested shell in another directory.
            (
                "env -C other sh -c 'terraform apply tfplan'",
                "terraform apply tfplan",
            ),
            (
                "sudo -D other sh -c 'terraform apply tfplan'",
                "terraform apply tfplan",
            ),
            (
                "sudo -i sh -c 'terraform apply tfplan'",
                "terraform apply tfplan",
            ),
            (
                "find . -name other -execdir sh -c 'terraform apply tfplan' \\;",
                "terraform apply tfplan",
            ),
            // Fix round 1: the outer command picks the nested shell's
            // startup files or init code, or passes it a variable whose name
            // tirith cannot read (which may be one of those, or a
            // `BASH_FUNC_cd%%` function).
            (
                "ENV=./e.sh sh -ic 'cd /srv/infra && terraform apply tfplan'",
                "cd /srv/infra && terraform apply tfplan",
            ),
            (
                "HOME=./h zsh -c 'cd /srv/infra && terraform apply tfplan'",
                "cd /srv/infra && terraform apply tfplan",
            ),
            (
                "env \"$n=$v\" bash -c 'cd /srv/infra && terraform apply tfplan'",
                "cd /srv/infra && terraform apply tfplan",
            ),
            (
                "export \"$n=$v\"; bash -c 'cd /srv/infra && terraform apply tfplan'",
                "cd /srv/infra && terraform apply tfplan",
            ),
            (
                "env 'BASH_FUNC_cd%%=() { builtin cd /x; }' bash -c 'cd /srv/infra && terraform apply tfplan'",
                "cd /srv/infra && terraform apply tfplan",
            ),
            // A remote host or container: tirith cannot read its files.
            (
                "ssh host 'cd /srv/infra && terraform apply tfplan'",
                "cd /srv/infra && terraform apply tfplan",
            ),
            (
                "docker exec box sh -c 'terraform apply tfplan'",
                "terraform apply tfplan",
            ),
            (
                "ssh host 'terraform apply /srv/infra/tfplan'",
                "terraform apply /srv/infra/tfplan",
            ),
            (
                "chroot /mnt sh -c 'cd /srv/infra || exit; terraform apply tfplan'",
                "cd /srv/infra || exit; terraform apply tfplan",
            ),
        ] {
            let found = titles(&[(outer, posix), (body, posix)], None);
            assert!(unlocatable(&found), "{outer:?}: {found:?}");
        }
        // fish reads its configuration from HOME or XDG_CONFIG_HOME and runs
        // `-C` / `--init-command` code before the body.
        for outer in [
            "XDG_CONFIG_HOME=./h fish -c 'cd /srv/infra; terraform apply tfplan'",
            "HOME=./h fish -c 'cd /srv/infra; terraform apply tfplan'",
            "fish -C \"$x\" -c 'cd /srv/infra; terraform apply tfplan'",
            "fish --init-command=\"$x\" -c 'cd /srv/infra; terraform apply tfplan'",
        ] {
            let found = titles(
                &[
                    (outer, posix),
                    ("cd /srv/infra; terraform apply tfplan", ShellType::Fish),
                ],
                None,
            );
            assert!(unlocatable(&found), "{outer:?}: {found:?}");
        }
        // Fix round 2: code tirith cannot read runs in the outer shell (a
        // `${ cmd; }` with a built command word, arithmetic over data holding
        // one), or a startup file the outer command picks may define
        // `tirith` in the body, so its check-plan chain is not trusted either.
        for (outer, body) in [
            (
                "f=c; f+=d; : ${ $f other; }; bash -c 'terraform apply tfplan'",
                "terraform apply tfplan",
            ),
            (
                "z='a[$'; z+='{ c'; z+='d other; }]'; (( z )); bash -c 'terraform apply tfplan'",
                "terraform apply tfplan",
            ),
            (
                "BASH_ENV=./x.sh bash -c 'tirith iac check-plan tfplan && terraform apply tfplan'",
                "tirith iac check-plan tfplan && terraform apply tfplan",
            ),
        ] {
            let found = titles(&[(outer, posix), (body, posix)], None);
            assert!(unlocatable(&found), "{outer:?}: {found:?}");
        }
        let found = titles(
            &[
                (
                    "bash -c 'tirith iac check-plan tfplan && terraform apply tfplan'",
                    posix,
                ),
                (
                    "tirith iac check-plan tfplan && terraform apply tfplan",
                    posix,
                ),
            ],
            None,
        );
        assert!(found.is_empty(), "{found:?}");
        // tirith models no PowerShell or cmd assignments around a POSIX body.
        let found = titles(
            &[
                (
                    "bash -c 'cd infra; terraform apply tfplan'",
                    ShellType::PowerShell,
                ),
                ("cd infra; terraform apply tfplan", posix),
            ],
            None,
        );
        assert!(unlocatable(&found), "{found:?}");
        // The plain cases still resolve (the plan file is then read).
        for (outer, body) in [
            (
                "bash -c 'cd infra && terraform apply tfplan'",
                "cd infra && terraform apply tfplan",
            ),
            (
                "CDPATH=/x bash -c 'cd ./infra && terraform apply tfplan'",
                "cd ./infra && terraform apply tfplan",
            ),
            (
                "bash -c 'terraform apply tfplan'; cd other",
                "terraform apply tfplan",
            ),
            (
                "env TF_LOG=1 sh -c 'terraform apply tfplan'",
                "terraform apply tfplan",
            ),
            (
                "sh -c 'cd infra && terraform apply tfplan'; echo \"exit=$?\"",
                "cd infra && terraform apply tfplan",
            ),
            // A value (not a name) tirith cannot read only rules out a bare
            // name, and a startup variable only counts where it is assigned.
            (
                "export TF_VAR_region=\"$REGION\"; bash -c 'cd ./infra && terraform apply tfplan'",
                "cd ./infra && terraform apply tfplan",
            ),
            (
                "echo \"$HOME\"; env -u CDPATH bash -c 'cd ./infra && terraform apply tfplan'",
                "cd ./infra && terraform apply tfplan",
            ),
        ] {
            let found = titles(&[(outer, posix), (body, posix)], None);
            assert!(
                found.len() == 1 && found[0].contains("could not be read"),
                "{outer:?}: {found:?}"
            );
        }
        // A heredoc body blanked out of the execution view still counts.
        let raw = ": <<EOF\n${CDPATH:=/x}\nEOF\ncd infra\nterraform apply tfplan";
        let view = crate::extract::shell_execution_view(raw, posix);
        assert_ne!(view, raw);
        assert!(
            !titles(&[(&view, posix)], None)[0].contains("cannot be located"),
            "the view alone hides the heredoc"
        );
        let found = titles(&[(&view, posix)], Some(raw));
        assert!(unlocatable(&found), "{found:?}");
        // A heredoc body that changes the directory as it expands (bash 5.3
        // `${ cd x; }`) before the apply runs.
        let raw = "terraform apply tfplan <<EOF\n${ cd /x; }\nEOF";
        let view = crate::extract::shell_execution_view(raw, posix);
        assert_ne!(view, raw);
        let found = titles(&[(&view, posix)], Some(raw));
        assert!(unlocatable(&found), "{found:?}");
        let raw = "cat <<EOF\n${ cd /x; }\nEOF\nterraform apply tfplan";
        let view = crate::extract::shell_execution_view(raw, posix);
        let found = titles(&[(&view, posix)], Some(raw));
        assert!(unlocatable(&found), "{found:?}");
    }

    #[test]
    fn check_non_iac_leader_does_not_fire() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let policy = Policy::default();
        let findings = check("git apply -auto-approve", ShellType::Posix, &policy);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn check_terraform_apply_tfplan_no_policy_no_finding() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // No policy gate and no auto-approve → a clean apply yields nothing.
        let policy = Policy::default();
        let findings = check("terraform apply tfplan", ShellType::Posix, &policy);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn find_prod_context_with_empty_labels_returns_none() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let policy = Policy::default();
        assert!(find_prod_context(&policy, &context_detect::detect_all()).is_none());
    }

    #[test]
    fn a_production_context_that_cannot_be_read_is_named() {
        let mut detection = DetectionResult::default();
        detection
            .failures
            .insert(Provider::Gcp, ContextDetectFailure::Timeout);
        let mut policy = Policy::default();
        let mut unread = |key: &str, label: &str| {
            policy.context_labels.clear();
            policy.context_labels.insert(key.into(), label.into());
            unread_prod_context(&policy, &detection).map(|(provider, _)| provider)
        };
        assert_eq!(unread("gcp:me@prod", "critical"), Some(Provider::Gcp));
        assert_eq!(unread("gcp:me@test", "dev"), None);
        // That context was read, so its label already decided.
        assert_eq!(unread("aws:prod", "critical"), None);
    }

    #[test]
    fn is_critical_label_synonyms() {
        for s in ["critical", "Production", "PROD", "live", "p0", "p1"] {
            assert!(is_critical_label(s), "{s} should be critical");
        }
        for s in ["dev", "staging", "qa", "test", "p2", ""] {
            assert!(!is_critical_label(s), "{s} should NOT be critical");
        }
    }

    #[test]
    fn check_terraform_fmt_does_not_fire() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // `terraform fmt` is read-only — no apply/destroy verb.
        let policy = Policy::default();
        let findings = check("terraform fmt", ShellType::Posix, &policy);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn check_terraform_plan_does_not_fire() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let policy = Policy::default();
        let findings = check("terraform plan -out tfplan", ShellType::Posix, &policy);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn check_handles_chdir_global_flag() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let policy = Policy {
            iac_require_plan_before_apply: true,
            ..Policy::default()
        };
        let findings = check("terraform -chdir=infra apply", ShellType::Posix, &policy);
        assert!(
            findings
                .iter()
                .any(|f| matches!(f.rule_id, RuleId::IacApplyWithoutPlan)),
            "expected IacApplyWithoutPlan: {findings:?}",
        );
    }

    #[allow(dead_code)]
    fn _force_btreemap_use() -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    #[test]
    fn policy_helper_builds_labeled_aws() {
        let p = policy_with_prod_label("aws", "prod");
        assert_eq!(
            p.context_labels.get("aws:prod").map(String::as_str),
            Some("critical")
        );
    }
}
