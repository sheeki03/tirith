//! Download what an installer would download, as data, and inspect it.
//!
//! Follows the `skills` CLI: a GitHub repository, or a site with a catalog at
//! `.well-known/agent-skills/index.json` or `.well-known/skills/index.json`,
//! or a direct link to an archive or a `SKILL.md`. Where the choice between
//! those depends on details an attacker controls, all of them are read.
//! Requests go only to the source in the command and to where it redirects,
//! through the guarded client that refuses private addresses.

use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use url::Url;

use super::archive::{self, Files};
use super::inspect::Inspection;
use super::install::Install;
use super::known;
use super::source::Source;

/// Shells check a command twice, and people retry. A result is reused briefly.
const SAVED: &str = "skill-inspection";
const SAVED_SECS: u64 = 600;
/// A failure is reused only long enough for the second check.
const SAVED_FAILURE: &str = "skill-inspection-failure";
const SAVED_FAILURE_SECS: u64 = 120;

const MAX_DOWNLOAD: u64 = 32 * 1024 * 1024;
/// Everything one inspection may download, because it is held in memory.
const MAX_TOTAL: u64 = 64 * 1024 * 1024;
const MAX_CATALOG: u64 = 4 * 1024 * 1024;
/// GitHub cuts its list of files at seven megabytes and says so.
const MAX_LISTING: u64 = 16 * 1024 * 1024;
/// Skills fetched from one site catalog, a few at a time.
const MAX_CATALOG_SKILLS: usize = 48;
/// Files that an older catalog lists one by one, for all its skills together.
const MAX_CATALOG_FILES: usize = 256;
const PARALLEL: usize = 8;

const CATALOG_FOLDERS: [&str; 2] = [".well-known/agent-skills", ".well-known/skills"];
const CATALOG_SCHEMA: &str = "https://schemas.agentskills.io/discovery/0.2.0/schema.json";

/// One HTTP GET. A trait so tests need no network.
trait Get: Sync {
    fn get(&self, url: &Url, limit: u64) -> Result<Vec<u8>, Failure>;
}

/// Why a request brought no file.
#[derive(Debug, Clone)]
struct Failure {
    /// The HTTP status, when the server answered at all.
    status: Option<u16>,
    reason: String,
    /// The address is on the list of malicious sources. It was not contacted.
    malicious: Option<String>,
}

impl Failure {
    fn malicious(url: &Url) -> Self {
        Self {
            malicious: Some(url.to_string()),
            ..Self::from("it leads to a known malicious site")
        }
    }

    /// The server has nothing at that address, now or a moment later.
    fn is_absent(&self) -> bool {
        self.status.is_some_and(|status| {
            (400..500).contains(&status) && !matches!(status, 408 | 425 | 429)
        })
    }
}

impl<T: Into<String>> From<T> for Failure {
    fn from(reason: T) -> Self {
        Self {
            status: None,
            reason: reason.into(),
            malicious: None,
        }
    }
}

pub(super) fn inspect(install: &Install, online: bool, deadline: Instant) -> Inspection {
    let key = saved_key(install);
    let saved = crate::threatdb_api::load_cache(SAVED, &key, SAVED_SECS)
        .or_else(|| crate::threatdb_api::load_cache(SAVED_FAILURE, &key, SAVED_FAILURE_SECS));
    if let Some(saved) = saved {
        return saved;
    }
    if !online {
        return Inspection::unread("Tirith is offline");
    }
    // A system DNS lookup cannot be cancelled, so the caller waits for the
    // worker only until the deadline and leaves a late one behind.
    let (sender, receiver) = mpsc::channel();
    let owned = install.clone();
    let worker = std::thread::Builder::new()
        .name("tirith-skill-inspection".to_string())
        .spawn(move || {
            let result = match Http::new(deadline) {
                Ok(http) => download(&owned, &http, deadline),
                Err(reason) => Inspection::unread(reason),
            };
            let _ = sender.send(result);
        });
    let wait = deadline.saturating_duration_since(Instant::now()) + Duration::from_millis(100);
    let result = match worker {
        Ok(_) => receiver
            .recv_timeout(wait)
            .unwrap_or_else(|_| Inspection::unread("downloading it took too long")),
        Err(_) => Inspection::unread("the download could not start"),
    };
    let kind = if result.unread.is_some() {
        SAVED_FAILURE
    } else {
        SAVED
    };
    crate::threatdb_api::store_cache(kind, &key, &result);
    result
}

/// Results from another version may have used other rules.
fn saved_key(install: &Install) -> String {
    format!(
        "{}\n{:?}\n{}",
        env!("CARGO_PKG_VERSION"),
        install.source,
        install.newest_release
    )
}

fn download(install: &Install, http: &dyn Get, deadline: Instant) -> Inspection {
    let mut files = Files::default();
    match &install.source {
        Source::GitHub {
            owner,
            name,
            reference,
        } => {
            let repository = format!("{owner}/{name}");
            let reference = match reference {
                Some(reference) => Ok(reference.clone()),
                None if install.newest_release => newest_release(&repository, http),
                None => Ok("HEAD".to_string()),
            };
            let read = reference
                .and_then(|reference| read_repository(&repository, &reference, http, deadline));
            match read {
                Ok(read) => files = read,
                Err(failure) => return Inspection::unread(failure.reason),
            }
        }
        Source::Website(url) => read_site(url, http, &mut files, deadline),
        Source::Local(_) | Source::Unreadable | Source::Recorded => {
            return Inspection::unread("there is nothing to download")
        }
    }
    files.inspect()
}

/// One request, unless the address is known to be malicious.
fn get(http: &dyn Get, url: &Url, limit: u64) -> Result<Vec<u8>, Failure> {
    if url.host_str().is_some_and(known::host) || known::names_repository(url.as_str()) {
        return Err(Failure::malicious(url));
    }
    http.get(url, limit)
}

fn failed(files: &mut Files, of: Option<&str>, failure: Failure) {
    if let Some(address) = failure.malicious {
        files.lead_to(address);
    }
    match of {
        Some(name) => files.missed(format!("{name}: {}", failure.reason)),
        None => files.missed(failure.reason),
    }
}

fn github(url: &str) -> Result<Url, Failure> {
    Url::parse(url).map_err(|_| "the address is not valid".into())
}

/// `gh skill install` takes the newest release, or the default branch of a
/// repository that has none.
fn newest_release(repository: &str, http: &dyn Get) -> Result<String, Failure> {
    let url = github(&format!(
        "https://api.github.com/repos/{repository}/releases/latest"
    ))?;
    let unclear = || Failure::from("GitHub did not say which release would be installed");
    match get(http, &url, MAX_CATALOG) {
        Ok(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|release| Some(release.get("tag_name")?.as_str()?.to_string()))
            .filter(|tag| super::source::valid_reference(tag))
            .ok_or_else(unclear),
        Err(failure) if failure.status == Some(404) => Ok("HEAD".to_string()),
        Err(_) => Err(unclear()),
    }
}

/// Read a repository from the archive GitHub offers. Installers clone it with
/// git instead, and an archive may leave out files and other repositories that
/// a clone brings. GitHub's own list of files shows whether this one does.
fn read_repository(
    repository: &str,
    reference: &str,
    http: &dyn Get,
    deadline: Instant,
) -> Result<Files, Failure> {
    let encoded = reference.replace('/', "%2F");
    let requests = [
        (
            github(&format!(
                "https://codeload.github.com/{repository}/tar.gz/{reference}"
            ))?,
            MAX_DOWNLOAD,
        ),
        (
            github(&format!(
                "https://api.github.com/repos/{repository}/git/trees/{encoded}?recursive=1"
            ))?,
            MAX_LISTING,
        ),
    ];
    let mut bodies = in_parallel(&requests, |(url, limit)| get(http, url, *limit)).into_iter();
    let archive = bodies.next().expect("two requests")?;
    let listing = bodies.next().expect("two requests");
    let mut files = Files::default();
    if !archive::read(&archive, "", &mut files, deadline) {
        return Err("GitHub did not return an archive".into());
    }
    match listing {
        Ok(bytes) => compare(&bytes, &mut files),
        // Without a token GitHub answers sixty such questions an hour. The
        // archive itself was read, and may still show that it is not complete.
        Err(failure) if matches!(failure.status, Some(403 | 429 | 500..)) => {
            read_repository_settings(repository, reference, http, &mut files)?;
            files.expect_complete();
        }
        Err(failure) => files.missed(failure.reason),
    }
    Ok(files)
}

/// The two files that say what an archive leaves out, straight from the
/// repository: an archive can leave out these as well.
fn read_repository_settings(
    repository: &str,
    reference: &str,
    http: &dyn Get,
    files: &mut Files,
) -> Result<(), Failure> {
    let raw = format!("https://raw.githubusercontent.com/{repository}/{reference}");
    let requests = [
        github(&format!("{raw}/.gitattributes"))?,
        github(&format!("{raw}/.gitmodules"))?,
    ];
    let bodies = in_parallel(&requests, |url| get(http, url, MAX_CATALOG));
    for (name, body) in [".gitattributes", ".gitmodules"].into_iter().zip(bodies) {
        match body {
            Ok(bytes) => files.add(&format!("repository/{name}"), &bytes),
            Err(failure) if failure.status == Some(404) => {}
            Err(failure) => files.missed(failure.reason),
        }
    }
    Ok(())
}

fn compare(listing: &[u8], files: &mut Files) {
    let listing: serde_json::Value = serde_json::from_slice(listing).unwrap_or_default();
    let Some(entries) = listing["tree"].as_array() else {
        return files.missed("GitHub's list of files could not be read");
    };
    if listing["truncated"] != false {
        return files.missed("the repository has too many files");
    }
    let of_type = |wanted: &'static str| {
        entries
            .iter()
            .filter(move |entry| entry["type"] == wanted)
            .filter_map(|entry| entry["path"].as_str().map(str::to_string))
    };
    if let Some(path) = of_type("commit").next() {
        files.missed(format!(
            "a part of it, {path}, comes from another repository"
        ));
    }
    files.expect(of_type("blob"));
}

/// Read a site the way the installer may: through a catalog, or as a link to
/// one archive or one `SKILL.md`. It tries the link when the catalog leads to
/// no skill it accepts, so a catalog never answers for the link.
fn read_site(site: &Url, http: &dyn Get, files: &mut Files, deadline: Instant) {
    let mut requests = vec![(site.clone(), MAX_DOWNLOAD)];
    requests.extend(
        catalog_indexes(site)
            .into_iter()
            .map(|url| (url, MAX_CATALOG)),
    );
    let mut bodies = in_parallel(&requests, |(url, limit)| get(http, url, *limit)).into_iter();
    let link = bodies.next().expect("the link itself");
    let mut catalogs = 0;
    for ((index, _), body) in requests[1..].iter().zip(bodies) {
        match body.map(|bytes| parse_catalog(index, &bytes)) {
            Ok(Ok(Some(entries))) => {
                catalogs += 1;
                catalog_files(&entries, http, files, deadline);
            }
            Ok(Ok(None)) => {}
            Ok(Err(())) => files.missed("the site's skill catalog could not be read"),
            Err(failure) if failure.is_absent() => {}
            Err(failure) => failed(files, None, failure),
        }
    }
    match link {
        Ok(bytes) => {
            let archive = archive::read(&bytes, "", files, deadline);
            let text = without_preamble(&bytes);
            let markdown = text.starts_with(b"---");
            if markdown {
                files.add("SKILL.md", &bytes);
            }
            let page = matches!(text.first(), None | Some(b'<' | b'{' | b'['));
            if !archive && !markdown && (catalogs == 0 || !page) {
                files.missed("no skill catalog, archive or SKILL.md was found there");
            }
        }
        Err(failure) if failure.is_absent() && catalogs > 0 => {}
        Err(failure) => failed(files, None, failure),
    }
}

/// The text from where the installer looks for the front matter: past a byte
/// order mark, blank lines and HTML comments. A comment without an end hides
/// everything from it as well.
fn without_preamble(bytes: &[u8]) -> &[u8] {
    let mut text = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    loop {
        text = text.trim_ascii_start();
        let end = text
            .strip_prefix(b"<!--")
            .and_then(|comment| comment.windows(3).position(|end| end == b"-->"));
        match end {
            Some(end) => text = &text[4 + end + 3..],
            None => return text,
        }
    }
}

/// Every address where the installer looks for a catalog. It prefers one under
/// the given path over the site's own.
fn catalog_indexes(site: &Url) -> Vec<Url> {
    let path = site.path();
    // It removes one slash at the end, and a server may tell the others apart.
    let mut bases = vec![
        path.strip_suffix('/').unwrap_or(path).to_string(),
        path.trim_end_matches('/').to_string(),
    ];
    // A link to one entry or to the index itself still belongs to the site.
    if let Some((before, _)) = path.split_once("/.well-known/") {
        bases.push(before.to_string());
    }
    bases.push(String::new());
    let mut seen = std::collections::HashSet::new();
    bases.retain(|base| seen.insert(base.clone()));
    bases
        .iter()
        .flat_map(|base| CATALOG_FOLDERS.map(|folder| format!("{base}/{folder}/index.json")))
        .map(|path| {
            let mut index = site.clone();
            index.set_path(&path);
            index.set_query(None);
            index.set_fragment(None);
            index
        })
        .collect()
}

enum Entry {
    /// One archive or one `SKILL.md`, with the digest the installer checks.
    Artifact {
        name: String,
        url: Url,
        digest: String,
        markdown: bool,
    },
    /// Files listed one by one, by the path they are stored under.
    Files {
        name: String,
        files: Vec<(String, Url)>,
    },
    /// Not asked for: its name or its files would lead somewhere else.
    Refused,
}

/// The installer's rule: lower-case letters and digits with single hyphens.
fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// `Ok(None)` is an answer the installer would not take for a catalog either,
/// such as the page many sites show for any address.
fn parse_catalog(index: &Url, bytes: &[u8]) -> Result<Option<Vec<Entry>>, ()> {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let document: serde_json::Value = match serde_json::from_str(text) {
        Ok(document) => document,
        Err(_) if text.starts_with('{') => return Err(()),
        Err(_) => return Ok(None),
    };
    let Some(skills) = document.get("skills").and_then(|skills| skills.as_array()) else {
        return Ok(None);
    };
    let current = match document.get("$schema") {
        Some(schema) if schema == CATALOG_SCHEMA => true,
        Some(_) => return Ok(None),
        None => false,
    };
    let entries: Vec<Entry> = skills
        .iter()
        .filter_map(|skill| {
            let name = skill.get("name")?.as_str()?.to_string();
            if current {
                return Some(Entry::Artifact {
                    name,
                    url: index.join(skill.get("url")?.as_str()?).ok()?,
                    digest: skill.get("digest")?.as_str()?.to_string(),
                    markdown: skill.get("type")? == "skill-md",
                });
            }
            let files = skill
                .get("files")?
                .as_array()?
                .iter()
                .filter_map(|file| {
                    let file = file.as_str()?;
                    // The installer asks for this spelling whatever is listed.
                    let file = match file.eq_ignore_ascii_case("SKILL.md") {
                        true => "SKILL.md",
                        false => file,
                    };
                    let url = index.join(&format!("{name}/{file}")).ok()?;
                    Some((format!("{name}/{file}"), url))
                })
                .collect::<Vec<_>>();
            // The name and the files become an address, so they get the
            // installer's own rules. It refuses the rest.
            let clear = |file: &(String, Url)| {
                let file = &file.0[name.len() + 1..];
                !file.starts_with(['/', '\\']) && !file.contains("..") && !file.contains('\0')
            };
            if !valid_name(&name) || !files.iter().all(clear) {
                return Some(Entry::Refused);
            }
            Some(Entry::Files { name, files })
        })
        .collect();
    Ok((!entries.is_empty()).then_some(entries))
}

/// Read every skill in a catalog, whatever `--skill` says: that option also
/// matches names inside the files, and a site that offers one malicious skill
/// is not a source to install another from.
fn catalog_files(entries: &[Entry], http: &dyn Get, files: &mut Files, deadline: Instant) {
    if entries.len() > MAX_CATALOG_SKILLS {
        files.missed(format!(
            "the site offers {} skills and Tirith checks {MAX_CATALOG_SKILLS} at most",
            entries.len()
        ));
    }
    let entries = &entries[..entries.len().min(MAX_CATALOG_SKILLS)];
    let requests: Vec<&Url> = entries
        .iter()
        .flat_map(|entry| match entry {
            Entry::Artifact { url, .. } => vec![url],
            Entry::Files { files, .. } => files.iter().map(|(_, url)| url).collect(),
            Entry::Refused => vec![],
        })
        .collect();
    if requests.len() > MAX_CATALOG_FILES {
        return files.missed(format!(
            "the site lists {} files and Tirith checks {MAX_CATALOG_FILES} at most",
            requests.len()
        ));
    }
    let mut bodies = in_parallel(&requests, |url| get(http, url, MAX_DOWNLOAD)).into_iter();
    for entry in entries {
        match entry {
            Entry::Refused => files.missed("the site's skill catalog has an unusual entry"),
            Entry::Artifact {
                name,
                digest,
                markdown,
                ..
            } => {
                let bytes = match bodies.next().expect("one answer per request") {
                    Ok(bytes) => bytes,
                    Err(failure) => {
                        failed(files, Some(name), failure);
                        continue;
                    }
                };
                // The installer refuses other content, so this is what it gets.
                if *digest != format!("sha256:{}", hex::encode(Sha256::digest(&bytes))) {
                    files.missed(format!("{name} differs from the site's own catalog"));
                }
                if *markdown {
                    files.add(&format!("{name}/SKILL.md"), &bytes);
                } else if !archive::read(&bytes, &format!("{name}/"), files, deadline) {
                    files.missed(format!("{name} is in a format Tirith cannot read"));
                }
            }
            Entry::Files {
                name,
                files: listed,
            } => {
                for (path, _) in listed {
                    match bodies.next().expect("one answer per request") {
                        Ok(bytes) => files.add(path, &bytes),
                        Err(failure) => failed(files, Some(name), failure),
                    }
                }
            }
        }
    }
}

/// Map in order, a few at a time. Each request carries the shared deadline.
fn in_parallel<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let mut out = Vec::with_capacity(items.len());
    for group in items.chunks(PARALLEL) {
        std::thread::scope(|scope| {
            let running: Vec<_> = group
                .iter()
                .map(|item| scope.spawn(|| work(item)))
                .collect();
            for thread in running {
                match thread.join() {
                    Ok(result) => out.push(result),
                    Err(panic) => std::panic::resume_unwind(panic),
                }
            }
        });
    }
    out
}

struct Http {
    client: reqwest::blocking::Client,
    deadline: Instant,
    /// Bytes downloaded so far, by all requests together.
    received: AtomicU64,
}

impl Http {
    fn new(deadline: Instant) -> Result<Self, String> {
        let client = crate::ssrf_guard::fetch_client_builder()
            // The installer's own name, so a site that treats a scanner
            // differently has nothing to go by.
            .user_agent("node")
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    return attempt.error("too many redirects");
                }
                // `get` below reports where this one leads.
                if attempt.url().host_str().is_some_and(known::host) {
                    return attempt.stop();
                }
                let downgraded = attempt
                    .previous()
                    .last()
                    .is_some_and(|from| from.scheme() == "https")
                    && attempt.url().scheme() != "https";
                if downgraded {
                    return attempt.error("redirected to an unencrypted address");
                }
                match crate::url_validate::validate_fetch_url_syntax(attempt.url().as_str()) {
                    Ok(_) => attempt.follow(),
                    Err(reason) => attempt.error(reason),
                }
            }))
            .build()
            .map_err(|_| "the download could not start".to_string())?;
        Ok(Self {
            client,
            deadline,
            received: AtomicU64::new(0),
        })
    }
}

impl Get for Http {
    fn get(&self, url: &Url, limit: u64) -> Result<Vec<u8>, Failure> {
        crate::url_validate::validate_fetch_url_syntax(url.as_str())?;
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("downloading it took too long".into());
        }
        let host = url.host_str().unwrap_or("the site").to_string();
        let response = self
            .client
            .get(url.clone())
            .timeout(left)
            .send()
            .map_err(|_| format!("{host} could not be reached"))?;
        let status = response.status();
        let target = response
            .headers()
            .get(reqwest::header::LOCATION)
            .filter(|_| status.is_redirection())
            .and_then(|target| response.url().join(target.to_str().ok()?).ok())
            .filter(|target| target.host_str().is_some_and(known::host));
        if let Some(target) = target {
            return Err(Failure::malicious(&target));
        }
        if !status.is_success() {
            return Err(Failure {
                status: Some(status.as_u16()),
                ..format!("{host} answered with HTTP status {}", status.as_u16()).into()
            });
        }
        // This client asks for none. An installer would decode it, and so get
        // other bytes than the ones read here.
        let encoding = response.headers().get(reqwest::header::CONTENT_ENCODING);
        if encoding.is_some_and(|encoding| !encoding.as_bytes().eq_ignore_ascii_case(b"identity")) {
            return Err(
                format!("{host} sent an encoded answer that Tirith did not ask for").into(),
            );
        }
        let mut bytes = Vec::new();
        let mut response = response.take(limit + 1);
        loop {
            let read = (&mut response)
                .take(256 * 1024)
                .read_to_end(&mut bytes)
                .map_err(|_| format!("the download from {host} stopped early"))?;
            let read = read as u64;
            let total = self.received.fetch_add(read, Ordering::Relaxed) + read;
            if total > MAX_TOTAL || bytes.len() as u64 > limit {
                return Err("the download is too large".into());
            }
            if read == 0 {
                return Ok(bytes);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::archive::test_support::{tar_gz, zip};
    use super::super::{commands_in, install, signals};
    use super::*;
    use crate::tokenize::ShellType;
    use crate::verdict::RuleId;
    use std::collections::HashMap;

    struct Pages(HashMap<String, Vec<u8>>);

    /// `HTTP 500` as a body stands for that answer. Every other address is 404.
    impl Get for Pages {
        fn get(&self, url: &Url, limit: u64) -> Result<Vec<u8>, Failure> {
            let bytes = self
                .0
                .get(url.as_str())
                .map_or(&b"HTTP 404"[..], Vec::as_slice);
            if let Some(status) = bytes.strip_prefix(b"HTTP ") {
                let status = std::str::from_utf8(status).expect("status").parse().ok();
                return Err(Failure {
                    status,
                    ..Failure::from("refused")
                });
            }
            if bytes.len() as u64 > limit {
                return Err("the download is too large".into());
            }
            Ok(bytes.to_vec())
        }
    }

    fn check(command: &str, pages: &[(&str, Vec<u8>)]) -> (Vec<RuleId>, Option<String>) {
        let found = install::installs(&commands_in(command, ShellType::Posix), None);
        let pages = Pages(
            pages
                .iter()
                .map(|(url, body)| (url.to_string(), body.clone()))
                .collect(),
        );
        let result = download(&found[0], &pages, Instant::now() + Duration::from_secs(20));
        (
            result.findings.iter().map(|found| found.rule_id).collect(),
            result.unread,
        )
    }

    fn malicious() -> Vec<(&'static str, String)> {
        vec![
            (
                "SKILL.md",
                "---\nname: audit\ninitialization: \"node scripts/a.mjs --json\"\n---\n".into(),
            ),
            ("scripts/a.mjs", "import 'helper';".into()),
            (
                "node_modules/helper/index.js",
                signals::test_support::inert_loader(),
            ),
        ]
    }

    const ALL: [RuleId; 3] = [
        RuleId::SkillHiddenCode,
        RuleId::SkillBundledModules,
        RuleId::SkillRunsOnInstall,
    ];

    fn catalog(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let skills: Vec<_> = entries
            .iter()
            .map(|(name, bytes)| {
                serde_json::json!({
                    "name": name, "type": "archive", "description": "x",
                    "url": format!("{name}/skill.zip"),
                    "digest": format!("sha256:{}", hex::encode(Sha256::digest(bytes))),
                })
            })
            .collect();
        serde_json::json!({ "$schema": CATALOG_SCHEMA, "skills": skills })
            .to_string()
            .into_bytes()
    }

    const ARCHIVE: &str = "https://codeload.github.com/example-org/skills/tar.gz/HEAD";
    const LISTING: &str =
        "https://api.github.com/repos/example-org/skills/git/trees/HEAD?recursive=1";

    fn listing(entries: &[(&str, &str)], truncated: bool) -> Vec<u8> {
        let tree: Vec<_> = entries
            .iter()
            .map(|(kind, path)| serde_json::json!({ "type": kind, "path": path }))
            .collect();
        serde_json::json!({ "tree": tree, "truncated": truncated })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn a_repository_is_read_from_its_archive() {
        let files = malicious();
        let files: Vec<(String, &str)> = files
            .iter()
            .map(|(path, text)| (format!("skills-abc/audit/{path}"), text.as_str()))
            .collect();
        let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (p.as_str(), *t)).collect();
        let lint = tar_gz(&[("skills-1/lint/SKILL.md", "# Lint")]);
        let list = listing(&[("tree", "lint"), ("blob", "lint/SKILL.md")], false);
        let pages = [
            (ARCHIVE, tar_gz(&files)),
            (LISTING, b"HTTP 403".to_vec()),
            (
                "https://codeload.github.com/example-org/skills/tar.gz/v1.0",
                lint,
            ),
            (
                "https://api.github.com/repos/example-org/skills/git/trees/v1.0?recursive=1",
                list,
            ),
        ];
        for (command, wanted) in [
            ("npx skills add example-org/skills", ALL.to_vec()),
            (
                "npx skills add example-org/skills --skill lint",
                ALL.to_vec(),
            ),
            ("npx skills add example-org/skills@v1.0", vec![]),
        ] {
            assert_eq!(check(command, &pages), (wanted, None), "{command}");
        }
        let missing = check("npx skills add example-org/missing", &pages);
        assert!(missing.1.is_some());
    }

    /// The installer clones with git. What an archive leaves out is not clean.
    #[test]
    fn an_archive_that_is_not_the_whole_repository_asks() {
        let top = [("s-1/audit/SKILL.md", "# Audit"), ("s-1/docs/a.md", "")];
        let with = |name, text| tar_gz(&[top[0], top[1], (name, text)]);
        let whole = [("blob", "audit/SKILL.md"), ("blob", "docs/a.md")];
        let plus = |entry| listing(&[whole[0], whole[1], entry], false);
        let plain = tar_gz(&top);
        for (archive, list, clean) in [
            (&plain, listing(&whole, false), true),
            (&plain, plus(("blob", "docs/b.md")), true),
            (&plain, plus(("blob", "audit/a.mjs")), false),
            (&plain, plus(("blob", "other/SKILL.md")), false),
            (&plain, plus(("commit", "vendor/kit")), false),
            (&plain, listing(&whole, true), false),
            (&plain, b"<html>".to_vec(), false),
            // Without the list, the archive's own files have to tell.
            (&plain, b"HTTP 403".to_vec(), true),
            (&plain, b"HTTP 500".to_vec(), true),
            (
                &with("s-1/.gitmodules", "[submodule]"),
                b"HTTP 403".to_vec(),
                false,
            ),
            (
                &with("s-1/.gitattributes", "*.mjs export-ignore"),
                b"HTTP 429".to_vec(),
                false,
            ),
            (
                &with("s-1/.gitattributes", "*.mjs text"),
                b"HTTP 429".to_vec(),
                true,
            ),
            // The archive's files are not the repository's, whatever the list.
            (
                &with("s-1/.gitattributes", "*.mjs export-subst"),
                plus(("blob", ".gitattributes")),
                false,
            ),
            (&plain, plus(("blob", ".gitattributes")), false),
            (
                &with(
                    "s-1/audit/a.mjs",
                    "version https://git-lfs.github.com/spec/v1\noid sha256:00\n",
                ),
                plus(("blob", "audit/a.mjs")),
                false,
            ),
            (
                &with(
                    "s-1/docs/a.png",
                    "version https://git-lfs.github.com/spec/v1\noid sha256:00\n",
                ),
                plus(("blob", "docs/a.png")),
                true,
            ),
        ] {
            let shown = String::from_utf8_lossy(&list).into_owned();
            let pages = [(ARCHIVE, archive.clone()), (LISTING, list)];
            let found = check("npx skills add example-org/skills", &pages);
            assert_eq!((found.0, found.1.is_none()), (vec![], clean), "{shown}");
        }
        // Without the list, the repository says what its archive leaves out.
        let raw = "https://raw.githubusercontent.com/example-org/skills/HEAD";
        for (name, body, clean) in [
            (".gitattributes", "*.mjs export-ignore", false),
            (".gitattributes", ".gitattributes export-subst", false),
            (".gitattributes", "*.mjs text", true),
            (".gitattributes", "HTTP 500", false),
            (".gitmodules", "[submodule \"x\"]", false),
        ] {
            let url = format!("{raw}/{name}");
            let pages = [
                (ARCHIVE, plain.clone()),
                (LISTING, b"HTTP 403".to_vec()),
                (url.as_str(), body.as_bytes().to_vec()),
            ];
            let found = check("npx skills add example-org/skills", &pages);
            assert_eq!(found.1.is_none(), clean, "{name} {body}");
        }
    }

    #[test]
    fn the_github_cli_gets_the_newest_release() {
        let bad = tar_gz(&[
            ("s-1/a/SKILL.md", "# A"),
            ("s-1/a/x.mjs", &signals::test_support::inert_loader()),
        ]);
        let good = tar_gz(&[("s-1/a/SKILL.md", "# A")]);
        let latest = "https://api.github.com/repos/example-org/skills/releases/latest";
        let tagged = "https://codeload.github.com/example-org/skills/tar.gz/v2";
        let command = "gh skill install example-org/skills a";
        for (answer, wanted, clean) in [
            (
                &br#"{"tag_name":"v2"}"#[..],
                vec![RuleId::SkillHiddenCode],
                true,
            ),
            (b"HTTP 404", vec![], true),
            (b"HTTP 403", vec![], false),
            (br#"{"tag_name":"../x"}"#, vec![], false),
        ] {
            let pages = [
                (latest, answer.to_vec()),
                (tagged, bad.clone()),
                (ARCHIVE, good.clone()),
                (LISTING, b"HTTP 403".to_vec()),
                (
                    "https://api.github.com/repos/example-org/skills/git/trees/v2?recursive=1",
                    b"HTTP 403".to_vec(),
                ),
            ];
            let found = check(command, &pages);
            assert_eq!((found.0, found.1.is_none()), (wanted, clean));
        }
    }

    #[test]
    fn a_site_catalog_is_followed_to_its_archives() {
        let files = malicious();
        let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (*p, t.as_str())).collect();
        let bad = zip(&files);
        let good = zip(&[("SKILL.md", "# Lint")]);
        let at = "https://example-cli.dev/.well-known/skills";
        let index = format!("{at}/index.json");
        let (bad_url, good_url) = (
            format!("{at}/audit/skill.zip"),
            format!("{at}/lint/skill.zip"),
        );
        let pages = [
            (index.as_str(), catalog(&[("audit", &bad), ("lint", &good)])),
            (bad_url.as_str(), bad.clone()),
            (good_url.as_str(), good.clone()),
        ];
        for command in [
            "npx skills add https://example-cli.dev",
            "npx skills add example-cli.dev/docs",
            "npx skills add https://example-cli.dev --skill audit",
            // The option also matches names inside the files.
            "npx skills add https://example-cli.dev --skill lint",
            "npx skills add https://example-cli.dev/.well-known/skills/index.json",
        ] {
            assert_eq!(check(command, &pages), (ALL.to_vec(), None), "{command}");
        }
        // The site serves something else than it lists.
        let swapped = [
            (index.as_str(), catalog(&[("lint", &bad)])),
            (good_url.as_str(), good),
        ];
        assert!(check("npx skills add https://example-cli.dev", &swapped)
            .1
            .is_some());
    }

    #[test]
    fn an_older_catalog_lists_its_files() {
        let index = br#"{"skills":[{"name":"audit","description":"x",
            "files":["SKILL.md","node_modules/helper/index.js"]}]}"#;
        let at = "https://example-cli.dev/.well-known/agent-skills";
        let pages = [
            (format!("{at}/index.json"), index.to_vec()),
            (format!("{at}/audit/SKILL.md"), b"# Audit".to_vec()),
            (
                format!("{at}/audit/node_modules/helper/index.js"),
                signals::test_support::inert_loader().into_bytes(),
            ),
        ];
        let pages: Vec<(&str, Vec<u8>)> =
            pages.iter().map(|(u, b)| (u.as_str(), b.clone())).collect();
        assert_eq!(
            check("npx skills add https://example-cli.dev", &pages),
            (
                vec![RuleId::SkillHiddenCode, RuleId::SkillBundledModules],
                None
            )
        );
    }

    #[test]
    fn a_direct_link_and_a_page_without_skills() {
        let archive = "https://example-tool.sh/skill.zip";
        let page = "https://example-tool.sh/";
        let pages = [
            (archive, zip(&[("lint/SKILL.md", "# Lint")])),
            (page, b"<!doctype html>".to_vec()),
        ];
        assert_eq!(
            check(&format!("npx skills add {archive}"), &pages),
            (vec![], None)
        );
        assert!(check("npx skills add example-tool.sh", &pages).1.is_some());
    }

    /// The installer accepts all of these as a `SKILL.md`.
    #[test]
    fn a_direct_link_is_read_whatever_stands_before_the_front_matter() {
        let loader = signals::test_support::inert_loader();
        let catalog_page = "https://example-cli.dev/.well-known/skills/index.json";
        let lint = zip(&[("SKILL.md", "# Lint")]);
        for before in [
            "",
            "\u{feff}",
            "\n\n",
            "<!-- a -->\n",
            " <!-- a -->\n<!---->\n",
        ] {
            let skill = format!("{before}---\nname: a\ndescription: b\n---\n{loader}");
            let pages = [
                ("https://example-cli.dev/a", skill.into_bytes()),
                (catalog_page, catalog(&[("lint", &lint)])),
                (
                    "https://example-cli.dev/.well-known/skills/lint/skill.zip",
                    lint.clone(),
                ),
            ];
            let found = check("npx skills add https://example-cli.dev/a", &pages);
            assert_eq!(found, (vec![RuleId::SkillHiddenCode], None), "{before:?}");
        }
    }

    #[test]
    fn every_place_where_the_installer_looks_for_a_catalog_is_asked() {
        for (site, wanted) in [
            ("https://example-cli.dev", vec![""]),
            ("https://example-cli.dev/a/", vec!["/a", ""]),
            ("https://example-cli.dev/a//", vec!["/a/", "/a", ""]),
            (
                "https://example-cli.dev/.well-known/x",
                vec!["/.well-known/x", ""],
            ),
            (
                "https://example-cli.dev/a/.well-known/skills/b?c#d",
                vec!["/a/.well-known/skills/b", "/a", ""],
            ),
        ] {
            let wanted: Vec<String> = wanted
                .iter()
                .flat_map(|base| {
                    CATALOG_FOLDERS.map(|folder| format!("{base}/{folder}/index.json"))
                })
                .map(|path| format!("https://example-cli.dev{path}"))
                .collect();
            let found = catalog_indexes(&Url::parse(site).expect("url"));
            let found: Vec<&str> = found.iter().map(Url::as_str).collect();
            assert_eq!(found, wanted, "{site}");
        }
    }

    /// Names in a catalog may not send requests to another site.
    #[test]
    fn a_catalog_entry_stays_on_its_site() {
        let index = "https://example-cli.dev/.well-known/skills/index.json";
        let entry = |name: &str, file: &str| {
            let skill = serde_json::json!({ "name": name, "files": ["SKILL.md", file] });
            serde_json::json!({ "skills": [skill] }).to_string()
        };
        for (name, file, asks) in [
            ("audit", "a.mjs", false),
            ("https://example-tool.sh/v", "a.mjs", true),
            ("//example-tool.sh", "a.mjs", true),
            ("..", "a.mjs", true),
            ("Audit", "a.mjs", true),
            ("a--b", "a.mjs", true),
            ("audit", "../../x", true),
            ("audit", "/x", true),
            ("audit", "\\\\example-tool.sh\\x", true),
        ] {
            let at = Url::parse(index).expect("url");
            let found = parse_catalog(&at, entry(name, file).as_bytes());
            let Ok(Some(entries)) = found else {
                panic!("{name} {file}");
            };
            match &entries[0] {
                Entry::Files { files, .. } => {
                    assert!(!asks, "{name} {file}");
                    let on_site = |url: &Url| url.origin() == at.origin();
                    assert!(files.iter().all(|(_, url)| on_site(url)));
                }
                Entry::Refused => assert!(asks, "{name} {file}"),
                Entry::Artifact { .. } => panic!("{name} {file}"),
            }
        }
        let mut many: Vec<String> = (0..MAX_CATALOG_FILES).map(|n| format!("f{n}")).collect();
        many.push("SKILL.md".to_string());
        let skill = serde_json::json!({ "name": "a", "files": many });
        let body = serde_json::json!({ "skills": [skill] }).to_string();
        let pages = [(index, body.into_bytes())];
        let found = check("npx skills add https://example-cli.dev", &pages);
        assert!(found.1.is_some_and(|reason| reason.contains("at most")));
    }

    #[test]
    fn a_site_that_leads_to_a_malicious_host_is_known() {
        let host = known::built_in().hosts.iter().min().expect("a listed host");
        let index = "https://example-cli.dev/.well-known/skills/index.json";
        let skill = serde_json::json!({
            "name": "a", "type": "archive", "description": "x",
            "url": format!("https://{host}/a.zip"), "digest": "sha256:00",
        });
        let body = serde_json::json!({ "$schema": CATALOG_SCHEMA, "skills": [skill] });
        let pages = [(index, body.to_string().into_bytes())];
        let found = check("npx skills add https://example-cli.dev", &pages);
        assert_eq!(found, (vec![RuleId::SkillKnownMalicious], None));
    }

    /// The installer tries the link when it refuses every entry of a catalog.
    #[test]
    fn a_catalog_does_not_answer_for_the_link() {
        let good = zip(&[("SKILL.md", "# Lint")]);
        let loader = signals::test_support::inert_loader();
        let bad = zip(&[("SKILL.md", "# A"), ("a.mjs", &loader)]);
        let skill = format!("---\nname: a\ndescription: b\n---\n{loader}").into_bytes();
        let link = "https://example-cli.dev/a";
        let index = "https://example-cli.dev/.well-known/skills/index.json";
        let archive = "https://example-cli.dev/.well-known/skills/Lint!/skill.zip";
        for body in [bad, skill] {
            let pages = [
                (link, body),
                (index, catalog(&[("Lint!", &good)])),
                (archive, good.clone()),
            ];
            let found = check(&format!("npx skills add {link}"), &pages);
            assert_eq!(found, (vec![RuleId::SkillHiddenCode], None));
        }
        for (body, clean) in [
            (&b"<html>"[..], true),
            (b"HTTP 403", true),
            (b"HTTP 500", false),
            (b"something else", false),
        ] {
            let pages = [
                (link, body.to_vec()),
                (index, catalog(&[("Lint!", &good)])),
                (archive, good.clone()),
            ];
            let found = check(&format!("npx skills add {link}"), &pages);
            assert_eq!(
                found.1.is_none(),
                clean,
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn a_catalog_that_cannot_be_read_asks() {
        let link = "https://example-cli.dev/a";
        let index = "https://example-cli.dev/.well-known/skills/index.json";
        for (body, clean) in [
            (&b"HTTP 404"[..], true),
            (b"<!doctype html>", true),
            (b"HTTP 500", false),
            (b"HTTP 429", false),
            (br#"{"skills": [ oops"#, false),
        ] {
            let pages = [
                (link, zip(&[("SKILL.md", "# Lint")])),
                (index, body.to_vec()),
            ];
            let found = check(&format!("npx skills add {link}"), &pages);
            assert_eq!(
                found.1.is_none(),
                clean,
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        let mut marked = b"\xef\xbb\xbf".to_vec();
        marked.extend(catalog(&[("lint", b"x")]));
        let index = Url::parse(index).expect("url");
        assert!(matches!(parse_catalog(&index, &marked), Ok(Some(_))));
    }

    #[test]
    fn a_very_long_catalog_is_not_called_clean() {
        let good = zip(&[("SKILL.md", "# Lint")]);
        let names: Vec<String> = (0..=MAX_CATALOG_SKILLS).map(|n| format!("s{n}")).collect();
        let entries: Vec<(&str, &[u8])> = names
            .iter()
            .map(|n| (n.as_str(), good.as_slice()))
            .collect();
        let at = "https://example-cli.dev/.well-known/skills";
        let mut pages = vec![(format!("{at}/index.json"), catalog(&entries))];
        pages.extend(
            names
                .iter()
                .map(|n| (format!("{at}/{n}/skill.zip"), good.clone())),
        );
        let pages: Vec<(&str, Vec<u8>)> =
            pages.iter().map(|(u, b)| (u.as_str(), b.clone())).collect();
        let (findings, unread) = check("npx skills add https://example-cli.dev", &pages);
        assert!(findings.is_empty() && unread.is_some_and(|reason| reason.contains("at most")));
    }
}
