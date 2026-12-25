//! Read a downloaded archive in memory. Nothing is written to disk.
//!
//! `npm_archive` refuses links because an npm package must not have them. A
//! repository may, so this reader follows them. What it refuses is everything
//! that another reader could take differently: an installer would then unpack a
//! skill that nobody checked. No common tool writes such an archive.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::time::Instant;

use super::inspect::{self, Inspection, Inspector, Judged};
use super::signals;

const MAX_ENTRIES: usize = 50_000;
/// Unpacked size. A larger archive is reported as unread, never as clean.
const MAX_UNPACKED: u64 = 256 * 1024 * 1024;
/// Files that links may show a second time.
const MAX_LINKED: usize = 50_000;
const BLOCK: usize = 512;
const LONG_NAME: u64 = 64 * 1024;
/// The refusal for what readers disagree about.
const UNUSUAL: &str = "the archive is built in an unusual way that could hide files";

/// The files of a skill source. Each is judged as it is read, so nothing but
/// the result stays in memory.
#[derive(Default)]
pub(super) struct Files {
    entries: BTreeMap<String, Vec<Judged>>,
    /// A link and what it points at, both from the top of the source.
    links: Vec<(String, Option<String>)>,
    /// Files that the source has and that did not arrive.
    absent: Vec<String>,
    /// Why the archive may be less than the repository, as far as it shows.
    partial: Option<String>,
    missed: Option<String>,
    /// An address the source leads to that is on the list of malicious ones.
    malicious: Option<String>,
}

impl Files {
    fn paths(&self) -> impl Iterator<Item = &str> {
        let links = self.links.iter().map(|(link, _)| link);
        let paths = self.entries.keys().chain(links).chain(&self.absent);
        paths.map(String::as_str)
    }

    /// Go by what the archive itself says about files it leaves out.
    pub(super) fn expect_complete(&mut self) {
        if let Some(reason) = self.partial.take() {
            self.missed(reason);
        }
    }

    /// Compare a repository's archive, which has one folder at the top, with
    /// the repository's own list of files. The archive may leave some out.
    pub(super) fn expect(&mut self, listed: impl Iterator<Item = String>) {
        let Some(top) = self.paths().next().and_then(|path| path.split('/').next()) else {
            return;
        };
        let top = top.to_string();
        let arrived: HashSet<&str> = self.paths().collect();
        let absent = listed
            .map(|path| format!("{top}/{path}"))
            .filter(|path| !arrived.contains(path.as_str()))
            .collect::<Vec<_>>();
        // That file says how the rest is changed, so it may not go unseen.
        if absent.iter().any(|path| path.ends_with("/.gitattributes")) {
            self.missed("the archive GitHub offers leaves out .gitattributes");
        }
        self.absent.extend(absent);
    }

    pub(super) fn add(&mut self, path: &str, content: &[u8]) {
        let judged = inspect::judge(content, signals::is_script(path));
        match path.split_once('/') {
            Some((_, ".gitmodules")) => {
                self.partial = Some("a part of it comes from another repository".to_string());
            }
            _ if path.ends_with("/.gitattributes") => self.attributes(content),
            // The content is on another server, and git fetches it.
            _ if content.starts_with(b"version https://git-lfs.github.com/spec/") => {
                self.absent.push(path.to_string());
            }
            _ => {}
        }
        // Two entries may claim one path. Which one wins is up to the reader.
        self.entries
            .entry(path.to_string())
            .or_default()
            .push(judged);
    }

    /// What a `.gitattributes` file does to the archive of its repository.
    pub(super) fn attributes(&mut self, content: &[u8]) {
        let content = String::from_utf8_lossy(content);
        if content.contains("export-ignore") {
            self.partial = Some("the archive GitHub offers leaves out files".to_string());
        }
        if content.contains("export-subst") {
            self.missed("the archive GitHub offers changes some of its files");
        }
    }

    pub(super) fn lead_to(&mut self, malicious: String) {
        self.malicious.get_or_insert(malicious);
    }

    fn link(&mut self, path: String, target: &str) {
        let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
        let target = target.replace('\\', "/");
        let mut parts: Vec<&str> = folder.split('/').filter(|part| !part.is_empty()).collect();
        let mut inside = !target.starts_with('/');
        for part in target.split('/').filter(|part| !matches!(*part, "" | ".")) {
            if part == ".." {
                inside &= parts.pop().is_some();
            } else {
                parts.push(part);
            }
        }
        let target = inside.then(|| parts.join("/"));
        self.links.push((path, target));
    }

    pub(super) fn missed(&mut self, reason: impl Into<String>) {
        self.missed.get_or_insert(reason.into());
    }

    pub(super) fn inspect(mut self) -> Inspection {
        if let Some(address) = self.malicious.take() {
            return Inspection {
                findings: vec![super::known_source_finding(&address)],
                unread: None,
            };
        }
        let mut inspector = Inspector::new(self.paths());
        if inspector.is_empty() {
            return Inspection::unread(
                self.missed
                    .unwrap_or_else(|| "no SKILL.md was found there".to_string()),
            );
        }
        for (path, versions) in &self.entries {
            inspector.note(path);
            for judged in versions {
                inspector.record(path, *judged, false);
            }
        }
        // What a link shows belongs to the skill that holds the link.
        let mut linked = 0usize;
        for (link, target) in &self.links {
            if inspector.root(link).is_none() {
                continue;
            }
            let Some(target) = target else {
                inspector.missed(format!("{link} is a link that leads outside the source"));
                continue;
            };
            let mut found = false;
            for (path, versions) in self.entries.range(target.clone()..) {
                let Some(rest) = path.strip_prefix(target.as_str()) else {
                    break;
                };
                let rest = match target.as_str() {
                    "" => format!("/{rest}"),
                    _ if rest.is_empty() || rest.starts_with('/') => rest.to_string(),
                    _ => continue,
                };
                found = true;
                linked += 1;
                if linked > MAX_LINKED {
                    break;
                }
                if inspector.root(path) != inspector.root(link) {
                    for judged in versions {
                        inspector.record(&format!("{link}{rest}"), *judged, false);
                    }
                }
            }
            if !found {
                inspector.missed(format!("{link} is a link to something that is not there"));
            }
        }
        if linked > MAX_LINKED {
            inspector.missed("it has too many links");
        }
        for path in &self.absent {
            if inspector.root(path).is_some() {
                inspector.missed(format!("the archive GitHub offers leaves out {path}"));
            }
        }
        if let Some(reason) = self.missed {
            inspector.missed(reason);
        }
        inspector.finish()
    }
}

/// A clean relative path, or `None` for one that would leave the folder.
fn clean(path: &str) -> Option<String> {
    let path = path.replace('\\', "/");
    if path.starts_with('/') {
        return None;
    }
    let parts: Vec<&str> = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    (!parts.is_empty() && !parts.contains(&"..")).then(|| parts.join("/"))
}

/// Read every archive that `bytes` can be opened as into `files`, below
/// `prefix`. Returns `false` when there is none.
///
/// A zip is found from its end and a tar from its start, so one file can be
/// both. Which one an installer opens may depend on the address or the content
/// type, so all of them count.
pub(super) fn read(bytes: &[u8], prefix: &str, files: &mut Files, deadline: Instant) -> bool {
    let mut results = Vec::new();
    if bytes.starts_with(b"\x1f\x8b") {
        let tar = flate2::read::MultiGzDecoder::new(bytes);
        results.push(read_tar(tar, prefix, files, deadline));
    } else if is_tar(bytes) {
        results.push(read_tar(bytes, prefix, files, deadline));
    }
    let end = &bytes[bytes.len().saturating_sub(22 + usize::from(u16::MAX))..];
    if bytes.starts_with(b"PK") || end.windows(4).any(|word| word == ZIP_END) {
        results.push(read_zip(bytes, prefix, files, deadline));
    }
    let found = !results.is_empty();
    for reason in results.into_iter().filter_map(Result::err) {
        files.missed(reason);
    }
    found
}

const ZIP_END: &[u8] = b"PK\x05\x06";

/// Whether every reader takes the same end record, and so the same files. Some
/// search from the end, some want the comment to reach the end of the file.
fn zip_is_clear(bytes: &[u8], archive: &zip::ZipArchive<std::io::Cursor<&[u8]>>) -> bool {
    let last = bytes
        .windows(ZIP_END.len())
        .rposition(|word| word == ZIP_END);
    let Some(end) = last.and_then(|at| bytes[at..].first_chunk::<22>().map(|end| (at, end))) else {
        return false;
    };
    let (at, end) = end;
    let number = |at: usize| usize::from(u16::from_le_bytes([end[at], end[at + 1]]));
    let start = u32::from_le_bytes([end[16], end[17], end[18], end[19]]);
    at + end.len() + number(20) == bytes.len()
        && archive.offset() == 0
        && archive.central_directory_start() == u64::from(start)
        && archive.len() == number(10)
        && !archive.has_duplicate_names()
}

fn read_zip(
    bytes: &[u8],
    prefix: &str,
    files: &mut Files,
    deadline: Instant,
) -> Result<(), String> {
    let damaged = |_| "the archive is damaged".to_string();
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|_| "the archive is damaged".to_string())?;
    if !zip_is_clear(bytes, &archive) {
        files.missed(UNUSUAL);
    }
    if archive.len() > MAX_ENTRIES {
        return Err("the archive has too many files".to_string());
    }
    let mut unpacked = 0u64;
    for index in 0..archive.len() {
        if Instant::now() >= deadline {
            return Err("reading it took too long".to_string());
        }
        // An encrypted or unsupported entry lands here too.
        let mut entry = archive
            .by_index(index)
            .map_err(|_| "the archive has an entry Tirith cannot read".to_string())?;
        if entry.is_dir() {
            if entry.size() > 0 {
                files.missed(UNUSUAL);
            }
            continue;
        }
        let name = entry
            .name()
            .map_err(|_| "the archive is damaged".to_string())?
            .into_owned();
        let Some(path) = clean(&name) else {
            files.missed("the archive has a file outside its own folder");
            continue;
        };
        unpacked = unpacked.saturating_add(entry.size());
        if unpacked > MAX_UNPACKED {
            return Err("the archive is too large".to_string());
        }
        let content = inspect::read_start(&mut entry).map_err(damaged)?;
        if entry.is_symlink() {
            let target = String::from_utf8_lossy(&content).into_owned();
            files.link(format!("{prefix}{path}"), &target);
        } else {
            files.add(&format!("{prefix}{path}"), &content);
        }
    }
    Ok(())
}

fn read_tar(
    tar: impl Read,
    prefix: &str,
    files: &mut Files,
    deadline: Instant,
) -> Result<(), String> {
    let damaged = |_| "the archive is damaged".to_string();
    let mut tar = tar.take(MAX_UNPACKED);
    let mut header = [0u8; BLOCK];
    let mut long_name: Option<String> = None;
    let mut long_target: Option<String> = None;
    for _ in 0..MAX_ENTRIES {
        if Instant::now() >= deadline {
            return Err("reading it took too long".to_string());
        }
        if tar.limit() < BLOCK as u64 {
            return Err("the archive is too large".to_string());
        }
        tar.read_exact(&mut header).map_err(damaged)?;
        if header.iter().all(|byte| *byte == 0) {
            // Some readers stop at the first empty block and some at the second,
            // so nothing may follow.
            let mut rest = [0u8; 8 * BLOCK];
            loop {
                match tar.read(&mut rest).map_err(damaged)? {
                    0 => return Ok(()),
                    read if rest[..read].iter().all(|byte| *byte == 0) => {}
                    _ => return Err(UNUSUAL.to_string()),
                }
                if Instant::now() >= deadline {
                    return Err("reading it took too long".to_string());
                }
            }
        }
        let size = tar_number(&header[124..136]).ok_or("the archive is damaged")?;
        let padded = size
            .checked_add(BLOCK as u64 - 1)
            .ok_or("the archive is damaged")?
            / BLOCK as u64
            * BLOCK as u64;
        if padded > tar.limit() {
            return Err("the archive is too large".to_string());
        }
        let mut body = (&mut tar).take(padded);
        // Only this one format has a folder name here. Some readers use what
        // stands there whatever the format is.
        if header[345..500].iter().any(|byte| *byte != 0) && header[257..265] != *b"ustar\x0000" {
            return Err(UNUSUAL.to_string());
        }
        match header[156] {
            // GNU and pax records that describe the next entry.
            kind @ (b'L' | b'K' | b'x' | b'g') if size <= LONG_NAME => {
                let mut text = Vec::new();
                (&mut body)
                    .take(size)
                    .read_to_end(&mut text)
                    .map_err(damaged)?;
                let (name, target) = match kind {
                    b'L' => (Some(text_until_nul(&text)), None),
                    b'K' => (None, Some(text_until_nul(&text))),
                    _ => pax_names(&text, kind == b'g').ok_or(UNUSUAL)?,
                };
                // Readers disagree about which of two names counts.
                if name.is_some() && long_name.is_some()
                    || target.is_some() && long_target.is_some()
                {
                    return Err(UNUSUAL.to_string());
                }
                long_name = name.or(long_name);
                long_target = target.or(long_target);
            }
            b'L' | b'K' | b'x' | b'g' => return Err("the archive is damaged".to_string()),
            kind @ (b'0' | b'7' | 0 | b'1' | b'2') => {
                let plain = tar_name(&header);
                let mut names = vec![long_name.take().unwrap_or_else(|| plain.clone())];
                // Some readers know nothing of the long names.
                names.extend(Some(plain).filter(|plain| *plain != names[0]));
                let target = long_target
                    .take()
                    .unwrap_or_else(|| text_until_nul(&header[157..257]));
                // Some readers take such an entry for a folder or a link and
                // skip no content after it.
                let holds_none = matches!(kind, b'1' | b'2');
                if size > 0 && (holds_none || names[0].ends_with('/')) {
                    return Err(UNUSUAL.to_string());
                }
                let content = inspect::read_start((&mut body).take(size)).map_err(damaged)?;
                for name in names {
                    let Some(path) = clean(&name) else {
                        files.missed("the archive has a file outside its own folder");
                        continue;
                    };
                    let path = format!("{prefix}{path}");
                    match kind {
                        b'2' => files.link(path, &target),
                        // A hard link names its target from the top.
                        b'1' => files.links.push((
                            path,
                            clean(&target).map(|target| format!("{prefix}{target}")),
                        )),
                        _ => files.add(&path, &content),
                    }
                }
            }
            b'5' if size == 0 => {
                long_name = None;
                long_target = None;
            }
            // Devices, sparse files, old forms of long names and the like.
            _ => return Err(UNUSUAL.to_string()),
        }
        std::io::copy(&mut body, &mut std::io::sink()).map_err(damaged)?;
        if body.limit() > 0 {
            return Err("the archive is damaged".to_string());
        }
    }
    Err("the archive has too many files".to_string())
}

fn text_until_nul(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn tar_name(header: &[u8; BLOCK]) -> String {
    let name = text_until_nul(&header[..100]);
    let folder = text_until_nul(&header[345..500]);
    if !folder.is_empty() {
        format!("{folder}/{name}")
    } else {
        name
    }
}

/// Octal, or the base-256 form that marks its first byte.
fn tar_number(field: &[u8]) -> Option<u64> {
    if field[0] & 0x80 != 0 {
        return field[1..]
            .iter()
            .try_fold(u64::from(field[0] & 0x7f), |value, byte| {
                value.checked_mul(256)?.checked_add(u64::from(*byte))
            });
    }
    let text = text_until_nul(field);
    let digits = text.trim();
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, 8).ok()
}

/// Whether the first block is a tar header, by its checksum. Old archives have
/// no other mark.
fn is_tar(bytes: &[u8]) -> bool {
    let Some(header) = bytes.first_chunk::<BLOCK>() else {
        return false;
    };
    let sum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
    let field: u64 = header[148..156].iter().map(|byte| u64::from(*byte)).sum();
    let wanted = sum - field + 8 * u64::from(b' ');
    header[257..262] == *b"ustar" || tar_number(&header[148..156]) == Some(wanted)
}

/// The name and the link target in a pax record: `LENGTH key=value\n` repeated.
/// `None` when it says anything that decides which files there are and that
/// readers treat differently, such as a size, or a name for all entries.
fn pax_names(text: &[u8], for_all: bool) -> Option<(Option<String>, Option<String>)> {
    const HARMLESS: [&[u8]; 13] = [
        b"comment",
        b"mtime",
        b"atime",
        b"ctime",
        b"uid",
        b"gid",
        b"uname",
        b"gname",
        b"LIBARCHIVE.creationtime",
        b"SCHILY.dev",
        b"SCHILY.ino",
        b"SCHILY.nlink",
        b"SCHILY.fflags",
    ];
    let mut rest = text;
    let (mut name, mut target) = (None, None);
    while !rest.is_empty() {
        let space = rest.iter().position(|byte| *byte == b' ')?;
        let length: usize = std::str::from_utf8(&rest[..space]).ok()?.parse().ok()?;
        let record = rest.get(space + 1..length)?.strip_suffix(b"\n")?;
        let equals = record.iter().position(|byte| *byte == b'=')?;
        let (key, value) = (&record[..equals], &record[equals + 1..]);
        let is_attribute = [&b"SCHILY.xattr."[..], b"LIBARCHIVE.xattr.", b"SCHILY.acl."]
            .iter()
            .any(|prefix| key.starts_with(prefix));
        let place = match key {
            b"path" if !for_all => &mut name,
            b"linkpath" if !for_all => &mut target,
            _ if is_attribute || HARMLESS.contains(&key) => {
                rest = &rest[length..];
                continue;
            }
            _ => return None,
        };
        if value.contains(&0)
            || place
                .replace(String::from_utf8_lossy(value).into_owned())
                .is_some()
        {
            return None;
        }
        rest = &rest[length..];
    }
    Some((name, target))
}

#[cfg(test)]
pub(super) mod test_support {
    use std::io::Write;

    /// One entry: its header, which `change` may alter, and its content.
    pub(in crate::skills) fn entry(
        kind: u8,
        name: &str,
        content: &[u8],
        change: impl Fn(&mut [u8; super::BLOCK]),
    ) -> Vec<u8> {
        let mut header = [0u8; super::BLOCK];
        let (name, target) = name.split_once(" -> ").unwrap_or((name, ""));
        header[157..157 + target.len()].copy_from_slice(target.as_bytes());
        let short = &name.as_bytes()[..name.len().min(100)];
        header[..short.len()].copy_from_slice(short);
        header[124..135].copy_from_slice(format!("{:011o}", content.len()).as_bytes());
        header[156] = kind;
        header[257..265].copy_from_slice(b"ustar\x0000");
        change(&mut header);
        header[148..156].fill(b' ');
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        let mut out = header.to_vec();
        out.extend_from_slice(content);
        out.resize(out.len().next_multiple_of(super::BLOCK), 0);
        out
    }

    pub(in crate::skills) fn gzip(tar: &[u8]) -> Vec<u8> {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(tar).expect("gzip");
        gzip.finish().expect("gzip")
    }

    pub(in crate::skills) fn tar_gz(files: &[(&str, &str)]) -> Vec<u8> {
        let mut tar = Vec::new();
        let mut entry = |kind: u8, name: &str, content: &[u8]| {
            tar.extend(entry(kind, name, content, |_| {}));
        };
        entry(b'g', "pax_global_header", b"17 comment=abcde\n");
        for (name, content) in files {
            if name.len() > 100 {
                let record = format!(" path={name}\n");
                let mut length = record.len() + 3;
                if format!("{length}").len() != 3 {
                    length = record.len() + format!("{length}").len();
                }
                entry(b'x', "pax", format!("{length}{record}").as_bytes());
            }
            let kind = if name.contains(" -> ") { b'2' } else { b'0' };
            entry(kind, name, content.as_bytes());
        }
        tar.extend_from_slice(&[0u8; 2 * super::BLOCK]);
        gzip(&tar)
    }

    pub(in crate::skills) fn zip(files: &[(&str, &str)]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, content) in files {
            let options = zip::write::SimpleFileOptions::default();
            if let Some((link, target)) = name.split_once(" -> ") {
                writer.add_symlink(link, target, options).expect("link");
                continue;
            }
            writer.start_file(*name, options).expect("entry");
            writer.write_all(content.as_bytes()).expect("content");
        }
        writer.finish().expect("zip").into_inner()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{entry, gzip, tar_gz, zip};
    use super::*;
    use crate::verdict::RuleId;
    use std::time::Duration;

    fn inspect(bytes: &[u8]) -> (Vec<RuleId>, Option<String>) {
        let mut files = Files::default();
        assert!(read(
            bytes,
            "",
            &mut files,
            Instant::now() + Duration::from_secs(20)
        ));
        let result = files.inspect();
        (
            result.findings.iter().map(|found| found.rule_id).collect(),
            result.unread,
        )
    }

    #[test]
    fn both_formats_show_a_bundled_loader() {
        let loader = super::super::signals::test_support::inert_loader();
        let long = format!("repo/{}/node_modules/helper/index.js", "deep/".repeat(30));
        let long_manifest = format!("repo/{}/SKILL.md", "deep/".repeat(30));
        let files = [
            (long_manifest.as_str(), "# Audit"),
            (long.as_str(), loader.as_str()),
        ];
        for bytes in [tar_gz(&files), zip(&files)] {
            assert_eq!(
                inspect(&bytes),
                (
                    vec![RuleId::SkillHiddenCode, RuleId::SkillBundledModules],
                    None
                )
            );
        }
    }

    #[test]
    fn a_plain_skill_is_clean() {
        let files = [
            ("repo/skills/lint/SKILL.md", "# Lint"),
            ("repo/skills/lint/scripts/lint.py", "print('ok')"),
        ];
        assert_eq!(inspect(&tar_gz(&files)), (vec![], None));
        assert_eq!(inspect(&zip(&files)), (vec![], None));
    }

    #[test]
    fn a_link_shows_its_target_to_the_skill_that_holds_it() {
        let loader = super::super::signals::test_support::inert_loader();
        let skill = ("repo/audit/SKILL.md", "# Audit");
        let bad = ("repo/shared/a.mjs", loader.as_str());
        for link in [
            "repo/audit/scripts -> ../shared",
            "repo/audit/a.mjs -> ../shared/a.mjs",
            "repo/audit/all -> ./../../repo",
        ] {
            for bytes in [
                tar_gz(&[skill, bad, (link, "")]),
                zip(&[skill, bad, (link, "")]),
            ] {
                assert_eq!(inspect(&bytes).0, [RuleId::SkillHiddenCode], "{link}");
            }
        }
        // Links outside every skill, and links within one, change nothing.
        for link in ["repo/docs -> ../shared", "repo/audit/README.md -> SKILL.md"] {
            assert_eq!(
                inspect(&tar_gz(&[skill, bad, (link, "")])),
                (vec![], None),
                "{link}"
            );
        }
        for link in [
            "repo/audit/key -> /etc/hosts",
            "repo/audit/up -> ../../../x",
            "repo/audit/x -> gone",
        ] {
            assert!(inspect(&tar_gz(&[skill, (link, "")])).1.is_some(), "{link}");
        }
    }

    #[test]
    fn a_file_that_is_two_archives_is_read_as_both() {
        let loader = super::super::signals::test_support::inert_loader();
        let bad = zip(&[("SKILL.md", "# A"), ("a.mjs", loader.as_str())]);
        for front in [&b"#!/bin/sh\n"[..], &tar_gz(&[("SKILL.md", "# A")])] {
            let mut bytes = front.to_vec();
            bytes.extend_from_slice(&bad);
            assert_eq!(inspect(&bytes).0, [RuleId::SkillHiddenCode]);
        }
    }

    /// Archives that show one reader a clean skill and another one a loader.
    #[test]
    fn an_archive_that_readers_take_differently_asks() {
        let loader = super::super::signals::test_support::inert_loader();
        let same = |_: &mut [u8; BLOCK]| {};
        let skill = entry(b'0', "audit/SKILL.md", b"# Audit", same);
        let bad = entry(b'0', "audit/a.mjs", loader.as_bytes(), same);
        let end = vec![0u8; 2 * BLOCK];
        let record = |kind, text: &[u8]| entry(kind, "record", text, same);
        let covers = |kind, name| {
            let size = format!("{:011o}", bad.len());
            entry(kind, name, b"", move |header| {
                header[124..135].copy_from_slice(size.as_bytes());
            })
        };
        let prefixed = |magic: &'static [u8]| {
            entry(b'0', "a.mjs", b"1", move |header| {
                header[257..265].copy_from_slice(magic);
                header[345..350].copy_from_slice(b"other");
            })
        };
        assert_eq!(inspect(&gzip(&[&skill[..], &end].concat())), (vec![], None));
        let usual = [&skill[..], &prefixed(b"ustar\x0000"), &end].concat();
        assert_eq!(inspect(&gzip(&usual)), (vec![], None));
        for (what, parts) in [
            ("more after the end", vec![vec![0; BLOCK], bad.clone()]),
            (
                "a folder with content",
                vec![covers(b'5', "audit/x/"), bad.clone()],
            ),
            (
                "a file named like a folder",
                vec![covers(b'0', "audit/x/"), bad.clone()],
            ),
            (
                "a link with content",
                vec![covers(b'2', "audit/x -> y"), bad.clone()],
            ),
            (
                "a size for all",
                vec![record(b'g', b"9 size=0\n"), bad.clone()],
            ),
            ("a name for all", vec![record(b'g', b"12 path=a/b\n")]),
            (
                "a size for one",
                vec![record(b'x', b"9 size=0\n"), bad.clone()],
            ),
            (
                "a sparse file",
                vec![record(b'x', b"22 GNU.sparse.major=1\n")],
            ),
            (
                "two names",
                vec![record(b'L', b"a\0"), record(b'L', b"b\0")],
            ),
            ("an old pax record", vec![record(b'X', b"12 path=a/b\n")]),
            ("an old long name", vec![record(b'N', b"audit/a.mjs\0")]),
            ("a broken record", vec![record(b'x', b"99 path=a/b\n")]),
            (
                "a prefix in another version",
                vec![prefixed(b"ustar\x0001")],
            ),
            ("a prefix in another format", vec![prefixed(b"ustar  \0")]),
            ("a device", vec![record(b'3', b"")]),
        ] {
            let tar = [&skill[..], &parts.concat(), &end].concat();
            assert_eq!(inspect(&gzip(&tar)).1.as_deref(), Some(UNUSUAL), "{what}");
        }

        let clean = zip(&[("SKILL.md", "# A")]);
        let evil = zip(&[("SKILL.md", "# A"), ("a.mjs", loader.as_str())]);
        let with_comment = |outer: &[u8], comment: &[u8]| {
            let mut out = outer.to_vec();
            let length = u16::try_from(comment.len()).unwrap();
            let at = out.len() - 2;
            out[at..].copy_from_slice(&length.to_le_bytes());
            out.extend_from_slice(comment);
            out
        };
        assert_eq!(inspect(&with_comment(&clean, b"hello")), (vec![], None));
        for tail in [&b""[..], b"!"] {
            let both = with_comment(&evil, &[&clean[..], tail].concat());
            let (found, unread) = inspect(&both);
            assert!(!found.is_empty() || unread.is_some(), "{tail:?}");
        }
        assert!(inspect(&[&clean[..], b"more"].concat()).1.is_some());
    }

    #[test]
    fn a_tar_without_a_format_mark_is_read() {
        let loader = super::super::signals::test_support::inert_loader();
        let old = |header: &mut [u8; BLOCK]| header[257..265].fill(0);
        let tar = [
            entry(0, "<a>/SKILL.md", b"# A", old),
            entry(0, "<a>/a.mjs", loader.as_bytes(), old),
            vec![0; 2 * BLOCK],
        ]
        .concat();
        assert_eq!(inspect(&tar), (vec![RuleId::SkillHiddenCode], None));
        assert!(!is_tar(&[b'<'; BLOCK]) && !is_tar(b"<html>"));
    }

    #[test]
    fn what_cannot_be_read_is_never_clean() {
        let whole = tar_gz(&[("repo/SKILL.md", "# A"), ("repo/b.js", "1")]);
        assert!(inspect(&whole[..whole.len() / 2]).1.is_some());
        assert!(inspect(b"PK\x03\x04 not a zip").1.is_some());
        assert!(inspect(&tar_gz(&[("repo/README.md", "# No skill")]))
            .1
            .is_some());
        assert!(inspect(&zip(&[("SKILL.md", "# A"), ("../out.js", "1")]))
            .1
            .is_some());
        let huge = " ".repeat(4 * 1024 * 1024 + 1);
        assert!(inspect(&zip(&[("SKILL.md", "# A"), ("big.js", &huge)]))
            .1
            .is_some());
    }
}
