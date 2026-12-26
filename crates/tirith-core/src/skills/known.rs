//! Known malicious skill sources: exact hosts, GitHub repositories and hashes.
//!
//! The reviewed list ships in the binary, so it works offline and before the
//! first database update. The signed threat database extends it: the compiler
//! reads the same file format and stores a repository as its canonical URL.

use std::collections::HashSet;

use once_cell::sync::Lazy;
use sha2::{Digest, Sha256};

const LIST: &str = include_str!("../../assets/data/malicious_skill_sources.txt");

/// A parsed source list.
#[derive(Debug, Default)]
pub struct SkillSources {
    pub hosts: HashSet<String>,
    /// Lower-case `owner/name`. GitHub treats both parts case-insensitively.
    pub repositories: HashSet<String>,
    pub files: HashSet<[u8; 32]>,
}

impl SkillSources {
    /// Parse the list format. Every line must be a record, a comment or blank:
    /// a typo must fail the build of a database, not drop an entry silently.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut list = Self::default();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let accepted = match line.split_once(' ') {
                Some(("host", host)) => valid_host(host) && list.hosts.insert(host.into()),
                Some(("repo", repo)) => {
                    valid_repository(repo) && list.repositories.insert(repo.into())
                }
                Some(("sha256", digest)) => {
                    <[u8; 32]>::try_from(hex::decode(digest).unwrap_or_default())
                        .is_ok_and(|digest| list.files.insert(digest))
                }
                _ => false,
            };
            if !accepted {
                return Err(format!(
                    "line {}: expected one new `host`, `repo` or `sha256` record in lower case",
                    index + 1
                ));
            }
        }
        Ok(list)
    }
}

fn valid_host(host: &str) -> bool {
    host.contains('.')
        && host == host.to_ascii_lowercase()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn valid_repository(repo: &str) -> bool {
    repo == repo.to_ascii_lowercase()
        && repo.split_once('/').is_some_and(|(owner, name)| {
            super::source::valid_owner(owner) && super::source::valid_repository_name(name)
        })
}

/// The list in this build.
pub fn built_in() -> &'static SkillSources {
    static SOURCES: Lazy<SkillSources> =
        Lazy::new(|| SkillSources::parse(LIST).expect("the reviewed list is valid"));
    &SOURCES
}

/// The URL under which the threat database stores a GitHub repository.
pub fn repository_url(owner: &str, name: &str) -> String {
    format!("https://github.com/{owner}/{name}").to_ascii_lowercase()
}

/// A listed host, or a subdomain of one: whoever holds a name holds those too.
pub(crate) fn host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let hosts = &built_in().hosts;
    std::iter::successors(Some(host.as_str()), |rest| {
        rest.split_once('.').map(|(_, parent)| parent)
    })
    .any(|name| hosts.contains(name))
}

/// A site named as a skill source. A URL gets the database check from the
/// ordinary host rules; a bare host in an install command is no URL to them.
pub(crate) fn site(name: &str) -> bool {
    host(name)
        || crate::threatdb::ThreatDb::cached()
            .and_then(|db| db.check_hostname(name))
            .is_some_and(|listed| !listed.source.only_warns())
}

pub(crate) fn repository(owner: &str, name: &str) -> bool {
    built_in()
        .repositories
        .contains(&format!("{owner}/{name}").to_ascii_lowercase())
        || crate::threatdb::ThreatDb::cached().is_some_and(|db| {
            db.check_malicious_url(&repository_url(owner, name))
                .is_some()
        })
}

/// Whether `text` names a listed repository: as `owner/name`, or in any address
/// that holds both, such as a page, an archive, a raw file or an API answer.
pub(crate) fn names_repository(text: &str) -> bool {
    let text = percent_encoding::percent_decode_str(text).decode_utf8_lossy();
    text.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.' | '/'))
        .filter(|word| word.contains('/'))
        .any(|word| {
            let parts: Vec<&str> = word.split('/').filter(|part| !part.is_empty()).collect();
            parts
                .windows(2)
                .any(|pair| repository(pair[0], pair[1].strip_suffix(".git").unwrap_or(pair[1])))
        })
}

/// Whether a program or an instruction holds an address on a listed host or of
/// a listed repository.
pub(super) fn address_in(text: &[u8]) -> bool {
    static ADDRESS: Lazy<regex::bytes::Regex> = Lazy::new(|| {
        regex::bytes::Regex::new(
            r#"(?-u)://(?:[^\s/"'`<>\\]{0,100}@)?([^\s/?#"'`<>\\:)]{1,253})[^\s"'`<>\\)]{0,200}"#,
        )
        .expect("static pattern")
    });
    ADDRESS.captures_iter(text).any(|found| {
        let name = String::from_utf8_lossy(&found[1]).to_ascii_lowercase();
        host(&name)
            || name.contains("github") && names_repository(&String::from_utf8_lossy(&found[0][3..]))
    })
}

pub(crate) fn file(bytes: &[u8]) -> bool {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    built_in().files.contains(&digest)
        || crate::threatdb::ThreatDb::cached()
            .is_some_and(|db| db.check_file_sha256(&digest).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reviewed_list_is_exact() {
        let list = built_in();
        assert_eq!(
            (list.hosts.len(), list.repositories.len(), list.files.len()),
            (50, 350, 7)
        );
        // A shared hosting domain would block every unrelated site on it.
        for shared in [
            "surge.sh",
            "trycloudflare.com",
            "lhr.life",
            "github.com",
            "github.io",
        ] {
            assert!(!host(shared), "{shared} is shared hosting");
        }
    }

    #[test]
    fn matching_ignores_case_and_covers_subdomains() {
        let listed = built_in().hosts.iter().next().expect("a host");
        assert!(host(&listed.to_ascii_uppercase()));
        assert!(host(&format!("cdn.{listed}.")));
        assert!(!host(&format!("not-{listed}")));

        let listed = built_in().repositories.iter().next().expect("a repo");
        let (owner, name) = listed.split_once('/').expect("owner/name");
        assert!(repository(&owner.to_ascii_uppercase(), name));
        assert!(!repository(owner, "another-repository"));
        assert!(!repository("example-org", "example-skills"));
    }

    #[test]
    fn every_address_of_a_repository_names_it() {
        let listed = built_in().repositories.iter().next().expect("a repo");
        for text in [
            listed.to_ascii_uppercase(),
            format!("gh:{listed}"),
            format!("/{listed}"),
            format!("{listed}@v1"),
            format!("git@github.com:{listed}.git"),
            format!("https://github.com./{listed}.git"),
            format!("https://github.com/{listed}/archive/refs/heads/main.zip"),
            format!("https://github.com/{}", listed.replace('-', "%2D")),
            format!("https://codeload.github.com/{listed}/tar.gz/main"),
            format!("https://raw.githubusercontent.com/{listed}/main/SKILL.md"),
            format!("https://api.github.com/repos/{listed}/tarball"),
        ] {
            assert!(names_repository(&text), "{text}");
        }
        for text in [
            "example-org/skills",
            listed.split('/').next().expect("owner"),
        ] {
            assert!(!names_repository(text), "{text}");
        }
    }

    #[test]
    fn a_malformed_record_is_refused() {
        for text in [
            "host UPPER.example",
            "host nodots",
            "repo owner",
            "repo owner/..",
            "sha256 1234",
            "url https://example-cli.dev/",
            "host a.example\nhost a.example",
        ] {
            assert!(SkillSources::parse(text).is_err(), "accepted: {text}");
        }
    }
}
