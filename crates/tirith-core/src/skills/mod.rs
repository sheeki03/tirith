//! Agent skills: folders of instructions and scripts that a coding agent
//! installs, reads and follows. A skill is third-party code that skips every
//! package-registry check, so Tirith looks at one at three moments:
//!
//! 1. before a command installs it ([`late_findings`] downloads it as data);
//! 2. when a scan walks over it ([`file_findings`]);
//! 3. when a command is about to run one of its scripts ([`command_findings`]).
//!
//! Nothing here executes, extracts or installs anything. The rules and their
//! limits are described in the skill section of `docs/implementation-plan.md`.

mod archive;
mod commands;
mod fetch;
mod inspect;
mod install;
pub mod known;
mod run;
mod signals;
mod source;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::approval::ApprovalMetadata;
use crate::policy::Policy;
use crate::threatdb_api::RuntimeThreatNetwork;
use crate::tokenize::ShellType;
use crate::verdict::{Evidence, Finding, RuleId, Severity, Verdict};

use inspect::Inspection;
use install::Install;
use source::Source;

/// How long [`late_findings`] may take. Agent hooks stop waiting after ten
/// seconds, so an inspection ends sooner.
pub const INSTALL_BUDGET: Duration = Duration::from_secs(5);
/// How long a confirmation waits before the command is refused.
const CONFIRMATION_SECS: u64 = 120;

fn finding(
    rule_id: RuleId,
    severity: Severity,
    title: &str,
    description: String,
    evidence: Vec<Evidence>,
) -> Finding {
    Finding {
        rule_id,
        severity,
        title: title.to_string(),
        description,
        evidence,
        human_view: None,
        agent_view: None,
        mitre_id: None,
        custom_rule_id: None,
    }
}

fn text(detail: impl Into<String>) -> Evidence {
    Evidence::Text {
        detail: detail.into(),
    }
}

fn known_source_finding(named: &str) -> Finding {
    finding(
        RuleId::SkillKnownMalicious,
        Severity::Critical,
        "Known malicious skill source",
        format!(
            "'{named}' is on Tirith's list of sources that distributed malicious agent skills. \
             Do not install from it. If you already did, remove those skills and treat the \
             computer as compromised."
        ),
        vec![Evidence::Url {
            raw: named.to_string(),
        }],
    )
}

fn unverified_finding(named: &str, reason: &str) -> Finding {
    finding(
        RuleId::SkillUnverified,
        Severity::Medium,
        "Skill could not be checked before it is installed",
        format!(
            "Tirith could not read all of '{named}': {reason}. A skill tells your agent what to \
             run, so continue only if you trust this source."
        ),
        vec![text(format!("not checked: {reason}"))],
    )
}

fn unread_script_finding(script: &str, reason: &str) -> Finding {
    finding(
        RuleId::SkillUnverified,
        Severity::Medium,
        "Skill script could not be checked before it runs",
        format!(
            "'{script}' belongs to an agent skill and Tirith could not read all of its code: \
             {reason}. Continue only if you trust this skill."
        ),
        vec![text(format!("not checked: {reason}"))],
    )
}

/// Whether an allowlist entry itself names a listed source. An entry for all of
/// GitHub does not vouch for a repository on it that distributed malware.
pub(crate) fn names_known_source(pattern: &str) -> bool {
    let pattern = pattern.trim();
    let address = url::Url::parse(pattern).ok();
    let host = address.as_ref().and_then(url::Url::host_str);
    known::site(host.unwrap_or(pattern.trim_start_matches("*.")))
        || known::names_repository(pattern)
}

/// Whether the source is known to be malicious and the policy lets that stand,
/// so the command is refused and there is nothing left to look at.
fn is_refused(install: &Install, policy: &Policy) -> bool {
    let known = || known_source_finding(&install.named);
    let lowered = policy
        .severity_override(&RuleId::SkillKnownMalicious)
        .is_some_and(|severity| severity < Severity::High);
    is_known_malicious(install)
        && !lowered
        && !crate::engine::finding_url_is_allowlisted(policy, &known(), &install.named, &[])
}

fn is_known_malicious(install: &Install) -> bool {
    let site = match &install.source {
        Source::Website(url) => url.host_str().is_some_and(known::site),
        _ => false,
    };
    site || known::names_repository(&install.named)
}

/// Whether the engine's fast exit must stay open for this command. It runs for
/// every command, so it reads the text and looks files up, and parses nothing.
pub(crate) fn may_apply(input: &str, cwd: Option<&str>) -> bool {
    // The second list holds commands that fetch a repository by its short name.
    let plain = commands::plain(input);
    install::may_install(&plain)
        || ["clone", "degit", "giget", "marketplace"]
            .iter()
            .any(|word| plain.contains(word))
        || run::may_run(input, cwd.map(Path::new))
}

/// Checks that need no network: the policy switch, known bad sources, local
/// folders, and a skill script that the command is about to run. `inputs` are
/// the command and the shell bodies it runs. `reported` holds earlier findings,
/// so a source given as a URL is not listed twice.
pub(crate) fn command_findings<'a>(
    inputs: impl Iterator<Item = (&'a str, ShellType)> + Clone,
    cwd: Option<&str>,
    policy: &Policy,
    reported: &[Finding],
) -> Vec<Finding> {
    if !inputs.clone().any(|(input, _)| may_apply(input, cwd)) {
        return Vec::new();
    }
    let commands = commands::split(inputs);
    let cwd = cwd.map(Path::new);
    let installs = install::installs(&commands, cwd);
    let mut findings = Vec::new();
    if let Some(first) = installs.first().filter(|_| policy.block_skill_installs) {
        findings.push(finding(
            RuleId::SkillInstallBlocked,
            Severity::High,
            "Skill installs are turned off",
            format!(
                "Your policy blocks every agent skill install and update \
                 (block_skill_installs: true), so '{}' was not checked or installed. Turn the \
                 setting off in the dashboard, or with `tirith policy setting \
                 block_skill_installs false`.",
                first.named
            ),
            vec![text(format!("skill source: {}", first.named))],
        ));
    }
    let named = commands
        .iter()
        .filter(|command| !command.only_reads())
        .flat_map(|command| &command.words)
        .find(|word| known::names_repository(word));
    let sites = installs
        .iter()
        .filter(|install| is_known_malicious(install));
    for named in sites.map(|install| &install.named).chain(named) {
        let known = known_source_finding(named);
        let is_new = |seen: &Finding| seen.rule_id != known.rule_id;
        if reported.iter().chain(&findings).all(is_new) {
            findings.push(known);
        }
    }
    let deadline = Instant::now() + inspect::FOLDER_BUDGET;
    for install in &installs {
        if policy.block_skill_installs || is_refused(install, policy) {
            continue;
        }
        match &install.source {
            Source::Local(_) => findings.extend(local_findings(install, deadline)),
            Source::Unreadable => findings.push(unverified_finding(
                &install.named,
                "it is not a public GitHub repository or website that Tirith can read",
            )),
            Source::Recorded => findings.push(unverified_finding(
                &install.named,
                "the command does not name the skills it changes",
            )),
            Source::GitHub { .. } | Source::Website(_) => {}
        }
    }
    // An installer is an interpreter too, and its source was just read.
    let runs = commands.into_iter().filter(|command| {
        installs.is_empty() || install::installs(std::slice::from_ref(command), cwd).is_empty()
    });
    findings.extend(run::findings(&runs.collect::<Vec<_>>(), cwd));
    findings
}

/// Read a local source in every folder the command may be in by then.
fn local_findings(install: &Install, deadline: Instant) -> Vec<Finding> {
    let mut read: Vec<Option<Inspection>> = install
        .folders
        .iter()
        .map(|folder| inspect::folder(folder, deadline))
        .collect();
    // The last one is where the command ends up if all of it succeeds. It may
    // not exist yet, as after `git clone`.
    if let Some(None) | None = read.last() {
        read.push(Some(Inspection::unread("no SKILL.md was found there")));
    }
    let mut findings: Vec<Finding> = Vec::new();
    for finding in read
        .into_iter()
        .flatten()
        .flat_map(|inspection| report(install, inspection))
    {
        let same = |seen: &Finding| {
            seen.rule_id == finding.rule_id && seen.description == finding.description
        };
        if !findings.iter().any(same) {
            findings.push(finding);
        }
    }
    findings
}

/// A URL in any command that points at a known bad host or repository, such as
/// `curl` to a payload host or `git clone` of a listed repository.
pub(crate) fn url_findings(urls: &[crate::extract::ExtractedUrl]) -> Vec<Finding> {
    let is_known = |url: &&crate::extract::ExtractedUrl| {
        url.parsed.host().is_some_and(known::host) || known::names_repository(&url.raw)
    };
    urls.iter()
        .filter(is_known)
        .take(8)
        .map(|url| known_source_finding(&url.raw))
        .collect()
}

/// Every command an input runs, for callers outside the engine's own pass.
fn commands_in(input: &str, shell: ShellType) -> Vec<commands::Command> {
    let _budget = crate::extract::ScanWorkScope::enter_for(input.len());
    let literal = crate::extract::posix_variable_command_literal_view(input, shell);
    let input = literal.as_deref().unwrap_or(input);
    let root = crate::extract::shell_execution_view(input, shell);
    let (bodies, _) = crate::engine::collect_nested_executable_inputs(input, shell);
    let bodies = bodies.iter().map(|body| (body.input.as_str(), body.shell));
    commands::split(std::iter::once((root.as_ref(), shell)).chain(bodies))
}

/// Whether [`late_findings`] can have anything to do.
pub(crate) fn may_install(input: &str) -> bool {
    install::may_install(&commands::plain(input))
}

/// Download and read the skills a command is about to install, for at most
/// `budget`.
///
/// Called after the engine, next to the runtime package lookups. Contacts only
/// the source named in the command, and nothing at all when offline.
pub fn late_findings(
    input: &str,
    interactive_comments_reading: Option<&str>,
    shell: ShellType,
    policy: &Policy,
    network: RuntimeThreatNetwork,
    budget: Duration,
) -> Vec<Finding> {
    let deadline = Instant::now() + budget;
    if policy.block_skill_installs {
        return Vec::new();
    }
    let mut installs: Vec<Install> = Vec::new();
    for reading in std::iter::once(input).chain(interactive_comments_reading) {
        if !may_install(reading) {
            continue;
        }
        for install in install::installs(&commands_in(reading, shell), None) {
            if !installs.contains(&install) {
                installs.push(install);
            }
        }
    }
    let online = network == RuntimeThreatNetwork::Online && !crate::policy::check_offline();
    installs
        .iter()
        .filter(|install| {
            matches!(install.source, Source::GitHub { .. } | Source::Website(_))
                && !is_refused(install, policy)
        })
        .flat_map(|install| report(install, fetch::inspect(install, online, deadline)))
        .collect()
}

fn report(install: &Install, inspection: Inspection) -> Vec<Finding> {
    let blocked = inspection
        .findings
        .iter()
        .any(|finding| finding.severity >= Severity::High);
    let mut findings = inspection.findings;
    for finding in &mut findings {
        finding
            .evidence
            .insert(0, text(format!("skill source: {}", install.named)));
    }
    // Nothing is gained by asking about the rest of something already refused.
    if let Some(reason) = inspection.unread.filter(|_| !blocked) {
        findings.push(unverified_finding(&install.named, &reason));
    }
    findings
}

/// Checks for one file during a scan. Only files inside a skill folder count.
pub(crate) fn file_findings(content: &str, path: Option<&Path>) -> Vec<Finding> {
    let Some(path) = path else {
        return Vec::new();
    };
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Vec::new();
    };
    let script = signals::is_script(name) || !name.contains('.') && content.starts_with("#!");
    if script || inspect::is_manifest(name) {
        return root_of(path).map_or_else(Vec::new, |root| {
            inspect::file(&root, path, inspect::judge(content.as_bytes(), script))
        });
    }
    // Any other text counts only when it is plainly code, so look for that
    // before looking for a skill.
    let judged = inspect::judge(content.as_bytes(), false);
    match judged.is_code().then(|| root_of(path)).flatten() {
        Some(root) => inspect::file(&root, path, judged),
        None => Vec::new(),
    }
}

/// The skill folder that holds the file `path`.
pub(crate) fn root_of(path: &Path) -> Option<PathBuf> {
    // The link itself, not its folder, may be what leads into the skill.
    let real = root_at(path.canonicalize().ok()?.parent()?);
    // Or the skill holds a link that leads out of it.
    real.or_else(|| nearest_root(&std::path::absolute(path).ok()?))
        .and_then(|root| root.canonicalize().ok())
}

/// The nearest folder with a `SKILL.md`, starting at `folder` itself. Links are
/// resolved first, because agents share one copy of a skill through links.
fn root_at(folder: &Path) -> Option<PathBuf> {
    nearest_root(&folder.canonicalize().ok()?)
}

fn nearest_root(folder: &Path) -> Option<PathBuf> {
    const MAX_PARENTS: usize = 16;
    let mut found = None;
    for folder in folder.ancestors().take(MAX_PARENTS) {
        if inspect::MANIFEST_NAMES
            .iter()
            .any(|name| folder.join(name).is_file())
        {
            found = Some(folder.to_path_buf());
            // A dependency may hold its own SKILL.md. The skill that ships the
            // dependency is the one to judge.
            if !folder.iter().any(|part| part == "node_modules") {
                break;
            }
        }
    }
    found
}

/// Whether a finding is a doubt about a skill that someone has to settle.
pub fn asks(finding: &Finding) -> bool {
    finding.severity >= Severity::Medium
        && matches!(
            finding.rule_id,
            RuleId::SkillUnverified
                | RuleId::SkillHiddenCode
                | RuleId::SkillBundledModules
                | RuleId::SkillRunsOnInstall
        )
}

/// The question to ask when the only thing left is a doubt about a skill.
///
/// Agent adapters let a plain warning through by default, so a warning would
/// not hold anything. This uses the approval contract, whose fallback refuses.
/// Lowering a rule below Medium in policy also removes its question.
pub(crate) fn confirmation(verdict: &Verdict) -> Option<ApprovalMetadata> {
    if verdict.bypass_honored {
        return None;
    }
    let cause = verdict.findings.iter().find(|finding| asks(finding))?;
    Some(ApprovalMetadata {
        requires_approval: true,
        timeout_secs: CONFIRMATION_SECS,
        fallback: "block".to_string(),
        rule_id: cause.rule_id.to_string(),
        description: crate::approval::sanitize_description(&cause.description),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_entry_that_names_a_listed_source_excuses_it() {
        let list = known::built_in();
        let repository = list.repositories.iter().min().expect("a repository");
        let host = list.hosts.iter().min().expect("a host");
        let install = |named: &str| {
            let command = format!("npx skills add {named}");
            install::installs(&commands_in(&command, ShellType::Posix), None).remove(0)
        };
        let policy = |entry: &str| Policy {
            allowlist: vec![entry.to_string()],
            ..Policy::default()
        };
        let address = format!("https://github.com/{repository}");
        let page = format!("https://{host}/skills");
        for (named, entry, refused) in [
            (address.as_str(), "github.com", true),
            (
                address.as_str(),
                "https://github.com/example-org/skills",
                true,
            ),
            (address.as_str(), address.as_str(), false),
            (host.as_str(), "example-cli.dev", true),
            (host.as_str(), host.as_str(), false),
            (page.as_str(), page.as_str(), false),
        ] {
            let install = install(named);
            assert!(is_known_malicious(&install), "{named}");
            assert_eq!(
                is_refused(&install, &policy(entry)),
                refused,
                "{named} {entry}"
            );
        }
        let mut lowered = Policy::default();
        let rule = RuleId::SkillKnownMalicious.to_string();
        lowered.severity_overrides.insert(rule, Severity::Low);
        assert!(!is_refused(&install(host), &lowered));
    }
}
