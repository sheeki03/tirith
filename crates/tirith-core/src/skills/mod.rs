//! Agent skills: folders of instructions and scripts that a coding agent
//! installs, reads and follows. A skill is third-party code that skips every
//! package-registry check, so Tirith looks at its files during a scan
//! ([`file_findings`]) and at the addresses in a command ([`url_findings`]).
//!
//! Nothing here executes, extracts or installs anything. The rules and their
//! limits are described in the skill section of `docs/implementation-plan.md`.

// The check before an install uses the rest of it.
#[allow(dead_code)]
mod inspect;
pub mod known;
mod signals;
mod source;

use std::path::{Path, PathBuf};

use crate::verdict::{Evidence, Finding, RuleId, Severity};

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

/// Whether an allowlist entry itself names a listed source. An entry for all of
/// GitHub does not vouch for a repository on it that distributed malware.
pub(crate) fn names_known_source(pattern: &str) -> bool {
    let pattern = pattern.trim();
    let address = url::Url::parse(pattern).ok();
    let host = address.as_ref().and_then(url::Url::host_str);
    known::site(host.unwrap_or(pattern.trim_start_matches("*.")))
        || known::names_repository(pattern)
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
