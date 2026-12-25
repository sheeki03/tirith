//! Where a skill comes from, as written on the command line.
//!
//! Follows the `skills` CLI's own source grammar (version 1.12.2) closely
//! enough to reach the same repository or site. Anything it accepts that is
//! not modelled here is [`Source::Unreadable`], which asks instead of guessing.

use once_cell::sync::Lazy;
use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Source {
    GitHub {
        owner: String,
        name: String,
        /// Branch, tag or commit. `None` is the default branch.
        reference: Option<String>,
    },
    /// A site with a skill catalog, or a direct link to a file or archive.
    Website(url::Url),
    /// A folder on this computer, as typed.
    Local(String),
    /// Another forge, a private address, a registry name, or a shell variable.
    Unreadable,
    /// An update or restore: the sources are recorded in files, not typed.
    Recorded,
}

/// GitHub's own rule for account names.
pub(super) fn valid_owner(owner: &str) -> bool {
    (1..=39).contains(&owner.len())
        && owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// GitHub's own rule for repository names.
pub(super) fn valid_repository_name(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// A branch, tag or commit that needs no encoding in a URL.
pub(super) fn valid_reference(reference: &str) -> bool {
    !reference.is_empty()
        && !reference.contains("..")
        && !reference.starts_with(['-', '/', '.'])
        && reference.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b'+')
        })
}

/// The host a bare `owner/name` belongs to can be redirected by `GH_HOST`.
pub(crate) fn parse(raw: &str, other_github_host: bool) -> Source {
    let raw = raw.trim();
    if raw.is_empty() || raw.contains(['$', '`', '*']) || raw.contains(char::is_control) {
        return Source::Unreadable;
    }
    if super::commands::is_network_path(raw) {
        return Source::Unreadable;
    }
    if is_local(raw) {
        return Source::Local(raw.to_string());
    }
    // A URL parser resolves these and the installer reads them as written, so
    // the two would not agree on the repository.
    let unclear =
        |part: &str| matches!(part, "." | "..") || part.to_ascii_lowercase().contains("%2e");
    if raw.contains(['\\', ' ']) || raw.split(['/', '?', '#']).any(unclear) {
        return Source::Unreadable;
    }
    let (body, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let body = body.strip_prefix("github:").unwrap_or(body);
    // `#ref`, `#ref@skill` and `#@skill`.
    let fragment = fragment.split('@').next().unwrap_or_default();

    if let Some((account, path)) = body.split_once(':') {
        if account.eq_ignore_ascii_case("git@github.com") {
            return github(path.split('/').collect(), fragment, true);
        }
    }
    let has_scheme = body.contains("://");
    if let Ok(url) = url::Url::parse(body) {
        if has_scheme {
            return from_url(url, fragment);
        }
    }
    if has_scheme || body.contains(':') && !has_port_only(body) {
        return Source::Unreadable;
    }
    let first = body.split('/').next().unwrap_or_default();
    if matches!(
        first.to_ascii_lowercase().as_str(),
        "github.com" | "www.github.com"
    ) {
        return github(body.split('/').skip(1).collect(), fragment, true);
    }
    if body.contains('/') && !first.contains('.') {
        if other_github_host {
            return Source::Unreadable;
        }
        return github(body.split('/').collect(), fragment, false);
    }
    // A bare domain, with or without a path.
    match url::Url::parse(&format!("https://{body}")) {
        Ok(url) if url.host_str().is_some_and(|host| host.contains('.')) => from_url(url, fragment),
        _ => Source::Unreadable,
    }
}

fn is_local(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    raw == "."
        || raw == ".."
        || ["./", "../", "/", "~", ".\\", "..\\", "\\"]
            .iter()
            .any(|prefix| raw.starts_with(prefix))
        || bytes.len() > 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\')
}

fn has_port_only(body: &str) -> bool {
    let authority = body.split('/').next().unwrap_or_default();
    body.matches(':').count() == 1
        && authority.rsplit_once(':').is_some_and(|(_, port)| {
            !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn from_url(url: url::Url, fragment: &str) -> Source {
    let scheme = url.scheme().to_string();
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let segments: Vec<&str> = url
        .path_segments()
        .map(|parts| parts.filter(|part| !part.is_empty()).collect())
        .unwrap_or_default();
    match host.as_str() {
        "github.com" | "www.github.com" if matches!(scheme.as_str(), "https" | "http" | "ssh") => {
            // Archives, raw files and releases are downloads, not clones.
            if matches!(
                segments.get(2),
                Some(&"archive") | Some(&"raw") | Some(&"releases")
            ) {
                return Source::Website(url);
            }
            github(segments, fragment, true)
        }
        // The installer compares names as written, so it sees another host.
        host if host.ends_with('.') => Source::Unreadable,
        // A forge the installer clones with git, which Tirith does not do.
        "gitlab.com" | "www.gitlab.com" | "bitbucket.org" | "huggingface.co" => Source::Unreadable,
        _ if !matches!(scheme.as_str(), "https" | "http")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path().ends_with(".git")
            || segments
                .iter()
                .any(|part| matches!(*part, "_git" | "github.com" | "gitlab.com")) =>
        {
            Source::Unreadable
        }
        _ => Source::Website(url),
    }
}

/// `owner/name[@skill-or-version][/subpath]`. Only an address has the form
/// `owner/name/tree/ref[/subpath]`; in the short form `tree` is a folder.
fn github(segments: Vec<&str>, fragment: &str, address: bool) -> Source {
    let (Some(owner), Some(name)) = (segments.first(), segments.get(1)) else {
        return Source::Unreadable;
    };
    let (name, suffix) = name.split_once('@').unwrap_or((name, ""));
    let name = name.strip_suffix(".git").unwrap_or(name);
    if !valid_owner(owner) || !valid_repository_name(name) {
        return Source::Unreadable;
    }
    let reference = match segments.get(2) {
        Some(&"tree") if address && segments.len() > 3 => segments.get(3).copied(),
        _ if !fragment.is_empty() => Some(fragment),
        _ => Some(suffix).filter(|suffix| is_version(suffix)),
    };
    // A name with an encoded or unusual character is not worth guessing.
    if reference.is_some_and(|reference| !valid_reference(reference)) {
        return Source::Unreadable;
    }
    Source::GitHub {
        owner: (*owner).to_string(),
        name: name.to_string(),
        reference: reference.map(str::to_string),
    }
}

/// `v1.2`, `1.2.3-beta` or a full commit. Anything else after `@` names a skill.
fn is_version(suffix: &str) -> bool {
    static VERSION: Lazy<Regex> = Lazy::new(|| {
        Regex::new(
            r"^(?:v?\d+(?:\.\d+)+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?|[0-9a-fA-F]{40})$",
        )
        .expect("static pattern")
    });
    VERSION.is_match(suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(owner: &str, name: &str, reference: Option<&str>) -> Source {
        Source::GitHub {
            owner: owner.into(),
            name: name.into(),
            reference: reference.map(str::to_string),
        }
    }

    #[test]
    fn github_sources_reach_the_same_repository() {
        for raw in [
            "example-org/skills",
            "example-org/skills@lint",
            "example-org/skills/packages/lint",
            "github:example-org/skills",
            "github.com/example-org/skills",
            "https://github.com/example-org/skills",
            "https://github.com/example-org/skills.git",
            "https://www.github.com/example-org/skills/",
            "git@github.com:example-org/skills.git",
            "git@GitHub.com:example-org/skills.git",
            "example-org/skills/tree/dev/lint",
            "example-org/skills@1.x",
            "https://github.com/example-org/skills/blob/main/SKILL.md",
            "ssh://git@github.com/example-org/skills.git",
            "example-org/skills#@lint",
        ] {
            assert_eq!(
                parse(raw, false),
                repo("example-org", "skills", None),
                "{raw}"
            );
        }
        for (raw, reference) in [
            ("example-org/skills#next", "next"),
            ("example-org/skills#next@lint", "next"),
            ("example-org/skills@v1.2", "v1.2"),
            ("example-org/skills@1.2.0-beta.1", "1.2.0-beta.1"),
            ("https://github.com/example-org/skills/tree/dev/a/b", "dev"),
        ] {
            assert_eq!(
                parse(raw, false),
                repo("example-org", "skills", Some(reference)),
                "{raw}"
            );
        }
    }

    #[test]
    fn sites_and_folders() {
        for raw in [
            "https://example-cli.dev",
            "example-cli.dev",
            "example-cli.dev:8443/docs",
            "http://example-cli.dev/skill.zip",
            "https://github.com/example-org/skills/archive/main.zip",
        ] {
            assert!(matches!(parse(raw, false), Source::Website(_)), "{raw}");
        }
        for raw in [
            ".",
            "./skills",
            "../x",
            "/opt/skills",
            "~/skills",
            "C:\\skills",
        ] {
            assert_eq!(parse(raw, false), Source::Local(raw.into()), "{raw}");
        }
    }

    #[test]
    fn anything_else_asks() {
        for raw in [
            "",
            "$SOURCE",
            "single-word",
            "https://gitlab.com/group/project",
            "gitlab:group/project",
            "git@example-tool.sh:group/project.git",
            "https://example-tool.sh/group/project.git",
            "https://user:secret@example-tool.sh/x",
            "https://proxy.example-tool.sh/github.com/example-org/skills",
            "example-org/skills#a%2Fb",
            "file:///opt/skills",
            "https://github.com/example-org/first/../../example-org/second",
            "https://github.com/example-org/first/%2e%2E/second",
            "https://github.com\\example-org/skills",
        ] {
            assert_eq!(parse(raw, false), Source::Unreadable, "{raw}");
        }
        // The short form means another server when `GH_HOST` is set.
        assert_eq!(parse("example-org/skills", true), Source::Unreadable);
        assert_eq!(
            parse("https://github.com/example-org/skills", true),
            repo("example-org", "skills", None)
        );
    }
}
