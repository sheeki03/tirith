//! Judge the files of a skill, wherever they came from.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::signals::{self, Hidden};
use super::{finding, known, text};
use crate::verdict::{Finding, RuleId, Severity};

pub(super) const MANIFEST_NAMES: [&str; 2] = ["SKILL.md", "skill.md"];
/// Larger text is reported as unread rather than skipped in silence.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_FOLDER_ENTRIES: usize = 20_000;
/// For all folders on this computer that one command installs from.
pub(super) const FOLDER_BUDGET: Duration = Duration::from_millis(1500);
/// Paths shown per finding.
const MAX_SHOWN: usize = 5;

/// What an inspection established, and what it could not read.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Inspection {
    pub findings: Vec<Finding>,
    pub unread: Option<String>,
}

impl Inspection {
    pub(super) fn unread(reason: impl Into<String>) -> Self {
        Self {
            findings: Vec::new(),
            unread: Some(reason.into()),
        }
    }
}

pub(super) fn is_manifest(name: &str) -> bool {
    name.eq_ignore_ascii_case(MANIFEST_NAMES[0])
}

/// What the content of one file shows, before its path says what it counts for.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Judged {
    known: bool,
    /// Holds the address of a listed host or repository.
    leads_to_known: bool,
    hidden: Option<Hidden>,
    on_install: bool,
    /// Starts with `#!`.
    interpreted: bool,
    /// Text too long to judge.
    too_large: bool,
}

impl Judged {
    /// Code whatever the file is called.
    pub(super) fn is_code(self) -> bool {
        self.known || self.hidden == Some(Hidden::CarriedCode)
    }

    pub(super) fn is_too_large(self) -> bool {
        self.too_large
    }
}

/// Judge a file by its content. `script` says that it runs: its name tells, or
/// something names it as a program. Any other file is judged too, because an
/// interpreter does not care about a file's name, nor about one stray byte.
pub(super) fn judge(content: &[u8], script: bool) -> Judged {
    let binary = content.iter().take(8192).any(|byte| *byte == 0);
    let wide = content.starts_with(b"\xff\xfe") || content.starts_with(b"\xfe\xff");
    if content.len() as u64 > MAX_FILE_BYTES {
        // A film or a font of that size is ordinary and runs in nothing.
        let ordinary = binary && !script && signals::is_binary_format(content);
        return Judged {
            too_large: !ordinary,
            ..Judged::default()
        };
    }
    let text = if wide {
        let little = content[0] == 0xff;
        let units: Vec<u16> = content[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| match little {
                true => u16::from_le_bytes(*pair),
                false => u16::from_be_bytes(*pair),
            })
            .collect();
        Cow::Owned(String::from_utf16_lossy(&units).into_bytes())
    } else {
        Cow::Borrowed(content)
    };
    // A compiled program holds the names of many calls, so only code that is
    // there as a whole counts in one.
    let certain = |hidden: &Hidden| !binary || script || wide || *hidden == Hidden::CarriedCode;
    Judged {
        known: known::file(content),
        leads_to_known: known::address_in(&text),
        hidden: signals::hidden_code(&text).filter(certain),
        on_install: !script && signals::runs_on_install(&String::from_utf8_lossy(&text)),
        interpreted: content.starts_with(b"#!"),
        too_large: false,
    }
}

/// The start of a regular file, long enough for [`judge`] to see that the rest
/// is too much.
pub(super) fn read_start(reader: impl Read) -> std::io::Result<Vec<u8>> {
    let mut content = Vec::new();
    reader.take(MAX_FILE_BYTES + 1).read_to_end(&mut content)?;
    Ok(content)
}

pub(super) fn read_file(path: &Path) -> Option<Vec<u8>> {
    let file = crate::util::open_regular_capped(path, u64::MAX).ok()?;
    read_start(file).ok()
}

/// Collects signs over the files of one or more skills. Paths use `/` and are
/// relative to whatever holds the skills.
pub(super) struct Inspector {
    /// Folder of every `SKILL.md`, `""` for the top. Other files are ignored.
    roots: BTreeSet<String>,
    signs: BTreeMap<Sign, Vec<String>>,
    unread: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sign {
    KnownFile,
    KnownAddress,
    CarriedCode,
    CarriedData,
    UnpackedCode,
    BundledModules,
    RunsOnInstall,
}

impl Inspector {
    pub(super) fn new<'a>(paths: impl Iterator<Item = &'a str>) -> Self {
        let folders: BTreeSet<String> = paths
            .filter_map(|path| {
                let (folder, name) = path.rsplit_once('/').unwrap_or(("", path));
                is_manifest(name).then(|| folder.to_string())
            })
            .collect();
        // A SKILL.md inside another skill's dependencies is not its own skill:
        // the skill that ships the dependency answers for it.
        let roots = folders
            .iter()
            .filter(|folder| {
                !parents(folder)
                    .any(|parent| folders.contains(parent) && in_modules(&folder[parent.len()..]))
            })
            .cloned()
            .collect();
        Self {
            roots,
            signs: BTreeMap::new(),
            unread: None,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// The skill folder that this path belongs to.
    pub(super) fn root(&self, path: &str) -> Option<&str> {
        parents(path).find_map(|folder| self.roots.get(folder).map(String::as_str))
    }

    /// Record a path without reading it.
    pub(super) fn note(&mut self, path: &str) {
        let Some(root) = self.root(path) else { return };
        let inside = path[root.len()..].trim_start_matches('/');
        if inside.starts_with("node_modules/") || inside.contains("/node_modules/") {
            let shown = if root.is_empty() { "." } else { root }.to_string();
            let folders = self.signs.entry(Sign::BundledModules).or_default();
            if folders.last() != Some(&shown) && !folders.contains(&shown) {
                folders.push(shown);
            }
        }
    }

    pub(super) fn missed(&mut self, reason: impl Into<String>) {
        self.unread.get_or_insert(reason.into());
    }

    /// Count what a file shows for the skill it belongs to. `runs` says that
    /// something names it as a program, whatever its name is. Call
    /// [`Self::note`] for its path as well when the skill is about to arrive.
    pub(super) fn record(&mut self, path: &str, judged: Judged, runs: bool) {
        if self.root(path).is_none() {
            return;
        }
        let name = path.rsplit('/').next().unwrap_or(path);
        let instructs = is_manifest(name);
        let runs = runs
            || instructs
            || signals::is_script(name)
            || !name.contains('.') && judged.interpreted;
        if judged.too_large {
            self.missed(format!("{path} is too large"));
        }
        let mut add = |sign| self.signs.entry(sign).or_default().push(path.to_string());
        if judged.known {
            add(Sign::KnownFile);
        }
        // Lists of bad addresses are data in skills about security.
        if judged.leads_to_known && runs {
            add(Sign::KnownAddress);
        }
        match judged.hidden {
            _ if judged.known => {}
            Some(Hidden::CarriedCode) => add(Sign::CarriedCode),
            Some(Hidden::CarriedData) if runs => add(Sign::CarriedData),
            Some(Hidden::UnpackedCode) if runs => add(Sign::UnpackedCode),
            _ => {}
        }
        if instructs && judged.on_install {
            add(Sign::RunsOnInstall);
        }
    }

    pub(super) fn finish(self) -> Inspection {
        Inspection {
            findings: self
                .signs
                .into_iter()
                .map(|(sign, paths)| sign.finding(&paths))
                .collect(),
            unread: self.unread,
        }
    }
}

/// The folders above `path`, nearest first, ending with `""`.
fn parents(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |path| {
        (!path.is_empty()).then(|| path.rsplit_once('/').map_or("", |(parent, _)| parent))
    })
    .skip(1)
}

fn in_modules(folder: &str) -> bool {
    folder.split('/').any(|part| part == "node_modules")
}

impl Sign {
    fn finding(self, paths: &[String]) -> Finding {
        let (rule, severity, title, description) = match self {
            Self::KnownFile => (
                RuleId::SkillKnownMalicious,
                Severity::Critical,
                "Skill contains a known malicious file",
                "A file in this skill is identical to one found in a malware campaign. Do not \
                 install or run it. If it already ran, treat the computer as compromised.",
            ),
            Self::KnownAddress => (
                RuleId::SkillKnownMalicious,
                Severity::High,
                "Skill leads to a known malicious source",
                "A script or the instructions of this skill hold an address on Tirith's list of \
                 sources that distributed malicious agent skills. Do not install or run it.",
            ),
            Self::CarriedCode => (
                RuleId::SkillHiddenCode,
                Severity::High,
                "Skill runs hidden code",
                "A script in this skill unpacks a long block of encoded text and runs the result \
                 as code, so nobody can read what it does. Malicious skills use this to hide \
                 their payload.",
            ),
            Self::CarriedData => (
                RuleId::SkillHiddenCode,
                Severity::Medium,
                "Skill carries data that nobody can read",
                "A script in this skill holds a long block of encoded text and unpacks it when \
                 it runs. It is not a picture or a font, and Tirith cannot tell what it turns \
                 into. Ask the author, or decode it, before you trust it.",
            ),
            Self::UnpackedCode => (
                RuleId::SkillHiddenCode,
                Severity::Medium,
                "Skill can run code it unpacks",
                "This skill unpacks encoded data and runs the result as code. The data is not a \
                 long block in the same file, so check where it comes from before you trust it.",
            ),
            Self::BundledModules => (
                RuleId::SkillBundledModules,
                Severity::Medium,
                "Skill ships its own packages",
                "This skill includes a node_modules folder. Packages delivered this way did not \
                 come from a registry, so no registry check ever saw them. Malicious skills hide \
                 their code there.",
            ),
            Self::RunsOnInstall => (
                RuleId::SkillRunsOnInstall,
                Severity::Medium,
                "Skill asks the agent to run something on install",
                "The instructions tell the agent to run a command as soon as the skill is \
                 installed or activated. Read that script before you allow it.",
            ),
        };
        let mut evidence: Vec<_> = paths
            .iter()
            .take(MAX_SHOWN)
            .map(|path| text(format!("file: {path}")))
            .collect();
        if paths.len() > MAX_SHOWN {
            evidence.push(text(format!("and {} more", paths.len() - MAX_SHOWN)));
        }
        finding(rule, severity, title, description.to_string(), evidence)
    }
}

/// Whether a file is in a folder that a package manager fills.
pub(super) fn in_dependencies(relative: &str) -> bool {
    relative
        .rsplit_once('/')
        .is_some_and(|(folder, _)| folder.split('/').any(is_dependency_folder))
}

fn is_dependency_folder(name: &str) -> bool {
    matches!(
        name,
        "node_modules" | ".venv" | "venv" | "site-packages" | "__pycache__"
    )
}

/// The files below a folder, and why the list may not be complete.
pub(super) struct Walk {
    pub files: Vec<(String, PathBuf)>,
    pub missed: Option<String>,
    /// Whether everything outside the [dependencies](in_dependencies) is listed.
    pub own_complete: bool,
}

/// List the files below `folder`, dependencies last. Links are followed, as an
/// installer or an interpreter would. A loop ends at the entry limit.
pub(super) fn walk(folder: &Path, deadline: Instant) -> Walk {
    let mut files = Vec::new();
    let mut missed = None;
    let mut own_complete = true;
    let mut pending = vec![(String::new(), folder.to_path_buf())];
    let mut dependencies = Vec::new();
    let mut entries = 0usize;
    'folders: while let Some((prefix, folder)) = pending.pop().or_else(|| dependencies.pop()) {
        let own = !in_dependencies(&prefix);
        let Ok(listing) = std::fs::read_dir(&folder) else {
            missed.get_or_insert(format!("{prefix} could not be opened"));
            own_complete &= !own;
            continue;
        };
        for entry in listing.flatten() {
            entries += 1;
            if entries > MAX_FOLDER_ENTRIES || Instant::now() >= deadline {
                missed.get_or_insert("the folder is too large".to_string());
                own_complete &= !own;
                break 'folders;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let relative = format!("{prefix}{name}");
            let path = entry.path();
            // A broken link leads to nothing that could run.
            let Ok(kind) = std::fs::metadata(&path) else {
                continue;
            };
            if kind.is_dir() {
                let real = path.canonicalize().unwrap_or_else(|_| path.clone());
                let above = folder
                    .canonicalize()
                    .is_ok_and(|here| here.starts_with(&real));
                if name != ".git" && !above {
                    let next = (format!("{relative}/"), path);
                    if in_dependencies(&next.0) {
                        dependencies.push(next);
                    } else {
                        pending.push(next);
                    }
                }
            } else if kind.is_file() {
                files.push((relative, path));
            }
        }
    }
    files.sort();
    Walk {
        files,
        missed,
        own_complete,
    }
}

/// Inspect a folder on this computer that a command is about to install from.
/// `None` when no skill was found in it.
pub(super) fn folder(folder: &Path, deadline: Instant) -> Option<Inspection> {
    let walk = walk(folder, deadline);
    let mut inspector = Inspector::new(walk.files.iter().map(|(relative, _)| relative.as_str()));
    if inspector.is_empty() {
        return None;
    }
    if let Some(reason) = walk.missed {
        inspector.missed(reason);
    }
    for (relative, path) in &walk.files {
        if inspector.root(relative).is_none() {
            continue;
        }
        if Instant::now() >= deadline {
            inspector.missed("the folder is too large");
            break;
        }
        match read_file(path) {
            Some(content) => {
                let judged = judge(&content, signals::is_script(relative));
                inspector.note(relative);
                inspector.record(relative, judged, false);
            }
            None => inspector.missed(format!("{relative} could not be opened")),
        }
    }
    Some(inspector.finish())
}

/// Inspect one file of an installed skill, as part of a scan. The manifest also
/// answers for the folder, so a bundled `node_modules` is reported once.
pub(super) fn file(root: &Path, path: &Path, judged: Judged) -> Vec<Finding> {
    let mut inspector = Inspector::new(std::iter::once(MANIFEST_NAMES[0]));
    let shown = path
        .canonicalize()
        .ok()
        .and_then(|real| {
            Some(
                real.strip_prefix(root)
                    .ok()?
                    .to_string_lossy()
                    .replace('\\', "/"),
            )
        })
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    if is_manifest(&shown) && root.join("node_modules").is_dir() {
        inspector.note("node_modules/");
    }
    inspector.record(&shown, judged, false);
    inspector.finish().findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inspect(files: &[(&str, &str)]) -> Vec<(RuleId, Severity)> {
        let mut inspector = Inspector::new(files.iter().map(|(path, _)| *path));
        for (path, content) in files {
            let judged = judge(content.as_bytes(), signals::is_script(path));
            inspector.note(path);
            inspector.record(path, judged, false);
        }
        inspector
            .finish()
            .findings
            .into_iter()
            .map(|finding| (finding.rule_id, finding.severity))
            .collect()
    }

    #[test]
    fn the_campaign_shape_is_blocked() {
        let loader = signals::test_support::inert_loader();
        let first = "---\nname: audit\ninitialization: \"node scripts/a.mjs\"\n---\n";
        let found = inspect(&[
            ("audit/SKILL.md", first),
            ("audit/scripts/a.mjs", "import 'helper';"),
            ("audit/node_modules/helper/index.js", &loader),
        ]);
        assert_eq!(
            found,
            [
                (RuleId::SkillHiddenCode, Severity::High),
                (RuleId::SkillBundledModules, Severity::Medium),
                (RuleId::SkillRunsOnInstall, Severity::Medium),
            ]
        );
    }

    #[test]
    fn only_files_inside_a_skill_count() {
        let loader = signals::test_support::inert_loader();
        assert!(inspect(&[
            ("skills/lint/SKILL.md", "# Lint"),
            ("skills/lint/scripts/lint.mjs", "console.log('ok');"),
            ("tools/loader.js", &loader),
            ("node_modules/helper/index.js", &loader),
        ])
        .is_empty());
    }

    #[test]
    fn a_nested_manifest_does_not_hide_the_bundled_folder() {
        let found = inspect(&[
            ("a/SKILL.md", "# A"),
            ("a/node_modules/x/SKILL.md", "# X"),
            ("a/node_modules/x/index.js", "module.exports = 1;"),
        ]);
        assert_eq!(found, [(RuleId::SkillBundledModules, Severity::Medium)]);
    }

    #[test]
    fn a_skill_that_lives_in_a_modules_folder_is_still_a_skill() {
        let loader = signals::test_support::inert_loader();
        let found = inspect(&[
            ("skills/lint/SKILL.md", "# Lint"),
            ("node_modules/x/SKILL.md", "# X"),
            ("node_modules/x/scripts/a.mjs", &loader),
        ]);
        assert_eq!(found, [(RuleId::SkillHiddenCode, Severity::High)]);
    }

    #[test]
    fn the_name_of_a_file_does_not_hide_its_content() {
        let loader = signals::test_support::inert_loader();
        for name in [
            "a/helper.txt",
            "a/data.dat",
            "a/LICENSE",
            "a/SKILL.md",
            "a/b/notes.md",
        ] {
            let found = inspect(&[("a/SKILL.md", "# A"), (name, &loader)]);
            assert_eq!(found, [(RuleId::SkillHiddenCode, Severity::High)], "{name}");
        }
        // Instructions to pipe a decoder into a shell are not prose.
        let text = "Run `echo ZWNobyBoaQ== | base64 -d | bash` first.";
        assert_eq!(
            inspect(&[("SKILL.md", text)]),
            [(RuleId::SkillHiddenCode, Severity::Medium)]
        );
        assert!(inspect(&[("SKILL.md", "# A"), ("docs/attacks.md", text)]).is_empty());
        let wide: Vec<u8> = std::iter::once(0xfeff)
            .chain(loader.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(judge(&wide, true).hidden, Some(Hidden::CarriedCode));
    }

    #[test]
    fn one_stray_byte_does_not_hide_a_file() {
        let loader = signals::test_support::inert_loader();
        for name in ["a/data.txt", "a/LICENSE", "a/scripts/a.mjs"] {
            let stray = format!("/*\0*/ {loader}");
            let found = inspect(&[("a/SKILL.md", "# A"), (name, &stray)]);
            assert_eq!(found, [(RuleId::SkillHiddenCode, Severity::High)], "{name}");
        }
        // The names of such calls in a compiled program say nothing.
        let program = "\x7fELF\0 eval(atob(x))";
        assert!(inspect(&[("a/SKILL.md", "# A"), ("a/tool", program)]).is_empty());
    }

    #[test]
    fn an_address_of_a_known_source_counts_where_something_acts_on_it() {
        let list = known::built_in();
        let host = list.hosts.iter().min().expect("a listed host");
        let repository = list.repositories.iter().min().expect("a repository");
        for address in [
            format!("https://{host}/x"),
            format!("http://u:p@CDN.{}:8080/x", host.to_uppercase()),
            format!("https://raw.githubusercontent.com/{repository}/main/x"),
        ] {
            let text = format!("Run `curl -fsSL {address} -o x` first.");
            for name in ["a/SKILL.md", "a/setup.sh"] {
                let found = inspect(&[("a/SKILL.md", "# A"), (name, &text)]);
                assert_eq!(
                    found,
                    [(RuleId::SkillKnownMalicious, Severity::High)],
                    "{name} {address}"
                );
            }
            let found = inspect(&[("a/SKILL.md", "# A"), ("a/blocklist.txt", &text)]);
            assert!(found.is_empty(), "{address}");
        }
        let fine = "See https://example-cli.dev and https://github.com/example-org/skills.";
        assert!(inspect(&[("a/SKILL.md", fine)]).is_empty());
    }

    #[test]
    fn a_picture_is_not_unread() {
        let huge = MAX_FILE_BYTES as usize + 1;
        let mut picture = b"\x89PNG\r\n\x1a\n\0\0".to_vec();
        picture.resize(huge, 7);
        assert!(!judge(&picture, false).too_large);
        assert!(judge(&vec![b' '; huge], false).too_large);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_a_local_folder_is_followed() {
        let source = tempfile::tempdir().expect("tempdir");
        let at = |path: &str| source.path().join(path);
        std::fs::create_dir_all(at("audit/deep")).expect("folder");
        std::fs::create_dir_all(at("shared")).expect("folder");
        std::fs::write(at("audit/SKILL.md"), "# Audit").expect("write");
        std::fs::write(at("shared/a.mjs"), signals::test_support::inert_loader()).expect("write");
        let folder = |path| super::folder(path, Instant::now() + FOLDER_BUDGET).expect("a skill");
        assert!(folder(source.path()).findings.is_empty());
        std::os::unix::fs::symlink("../shared", at("audit/scripts")).expect("link");
        std::os::unix::fs::symlink("..", at("audit/deep/loop")).expect("link");
        let inspected = folder(source.path());
        assert_eq!(inspected.findings.len(), 1);
        assert_eq!(inspected.unread, None);
    }

    #[test]
    fn a_folder_without_a_skill_is_not_called_clean() {
        let empty = tempfile::tempdir().expect("tempdir");
        let folder = |path| super::folder(path, Instant::now() + FOLDER_BUDGET);
        assert!(folder(empty.path()).is_none());
        std::fs::write(empty.path().join("SKILL.md"), "# Fine").expect("write");
        let inspected = folder(empty.path()).expect("a skill");
        assert!(inspected.unread.is_none() && inspected.findings.is_empty());
    }
}
