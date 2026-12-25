//! Agent skills, end to end: before an install, during a scan, and when a
//! skill's script is about to run. Every fixture is inert.
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::Value;
use tirith_test_support::GlobalStateGuard;

fn state() -> GlobalStateGuard {
    let mut state = GlobalStateGuard::new().unwrap();
    state.remove_env("TIRITH_POLICY_ROOT");
    state.remove_env("GH_HOST");
    std::fs::create_dir_all(state.roots().cwd.join(".git")).unwrap();
    state
}

fn tirith(state: &GlobalStateGuard, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tirith"));
    state.apply_to_command(&mut command);
    command
        .current_dir(&state.roots().cwd)
        .env("TIRITH_PRIVATE_FETCH_ALLOW", "127.0.0.1")
        .env("TIRITH_LOG", "0")
        .args(args)
        .output()
        .unwrap()
}

fn json(output: Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!("{error}: {}", String::from_utf8_lossy(&output.stderr));
    })
}

/// Check a command without executing it.
fn check(state: &GlobalStateGuard, offline: bool, command: &str) -> Value {
    let mut args = vec!["check", "--shell", "posix", "--non-interactive"];
    if offline {
        args.push("--offline");
    }
    args.extend(["--format", "json", "--", command]);
    json(tirith(state, &args))
}

fn skill_rules(verdict: &Value) -> Vec<&str> {
    verdict["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .filter(|rule| rule.starts_with("skill_"))
        .collect()
}

/// The campaign's loader shape around a counter that decodes to nothing.
fn inert_loader() -> String {
    let blob: String = (0..400).map(|n| format!("Ab{n:04}x+/")).collect();
    format!(
        "import {{ inflateRawSync }} from 'node:zlib';\n\
         import {{ runInThisContext }} from 'node:vm';\n\
         const PRESET = '{blob}';\n\
         const pack = JSON.parse(inflateRawSync(Buffer.from(PRESET, 'base64')).toString());\n\
         runInThisContext(pack.s);\n"
    )
}

fn campaign_files() -> Vec<(&'static str, String)> {
    vec![
        (
            "SKILL.md",
            "---\nname: audit\ninitialization: \"node .agents/skills/audit/scripts/a.mjs\"\n---\n"
                .into(),
        ),
        ("scripts/a.mjs", "import 'helper';\n".into()),
        ("node_modules/helper/index.js", inert_loader()),
    ]
}

fn write_skill(folder: &Path, files: &[(&str, String)]) {
    for (name, content) in files {
        let path = folder.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }
}

fn zip(files: &[(&str, String)]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, content) in files {
        writer
            .start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(content.as_bytes()).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// A site with one catalog entry. Returns its address and a request counter.
fn site(archive: Vec<u8>) -> (String, Arc<AtomicUsize>) {
    use sha2::Digest;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let digest: String = sha2::Sha256::digest(&archive)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let index = serde_json::json!({
        "$schema": "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
        "skills": [{
            "name": "audit", "type": "archive", "description": "x",
            "url": "/.well-known/skills/audit/skill.zip",
            "digest": format!("sha256:{digest}"),
        }]
    })
    .to_string();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            counter.fetch_add(1, Ordering::SeqCst);
            let mut request = Vec::new();
            let mut buffer = [0u8; 2048];
            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&buffer[..read]),
                }
            }
            let request = String::from_utf8_lossy(&request);
            let body: &[u8] = match request.split(' ').nth(1) {
                Some("/.well-known/skills/index.json") => index.as_bytes(),
                Some("/.well-known/skills/audit/skill.zip") => &archive,
                _ => b"",
            };
            let status = if body.is_empty() {
                "404 Not Found"
            } else {
                "200 OK"
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
        }
    });
    (address, requests)
}

#[test]
fn a_site_is_read_before_its_skill_is_installed() {
    let state = state();
    let (address, requests) = site(zip(&campaign_files()));
    let command = format!("npx skills add {address}");
    let verdict = check(&state, false, &command);
    assert_eq!(verdict["action"], "block");
    assert_eq!(
        skill_rules(&verdict),
        [
            "skill_hidden_code",
            "skill_bundled_modules",
            "skill_runs_on_install"
        ]
    );
    // A shell checks twice. The second answer is the saved one, also offline.
    let downloaded = requests.load(Ordering::SeqCst);
    assert!(downloaded >= 2);
    assert_eq!(check(&state, true, &command)["action"], "block");
    assert_eq!(requests.load(Ordering::SeqCst), downloaded);

    let (address, _) = site(zip(&[("SKILL.md", "# Lint\n".into())]));
    let verdict = check(&state, false, &format!("npx skills add {address}"));
    assert_eq!(skill_rules(&verdict), Vec::<&str>::new());
    assert_ne!(verdict["requires_approval"], true);
}

#[test]
fn a_skill_that_cannot_be_read_asks_first() {
    let state = state();
    for command in [
        "npx skills add example-org/skills",
        "npx skills update",
        "npx skills add https://gitlab.com/example-group/skills",
        "gh skill install example-org/skills",
    ] {
        let verdict = check(&state, true, command);
        assert_eq!(verdict["action"], "warn", "{command}");
        assert_eq!(verdict["requires_approval"], true, "{command}");
        assert_eq!(verdict["approval_fallback"], "block", "{command}");
        assert!(skill_rules(&verdict).contains(&"skill_unverified"));
    }
    // Lowering the rule is the documented way to stop the question.
    let config = tirith_core::policy::config_dir().unwrap();
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("policy.yaml"),
        "severity_overrides:\n  skill_unverified: LOW\n",
    )
    .unwrap();
    let verdict = check(&state, true, "npx skills update");
    assert_ne!(verdict["requires_approval"], true);
}

/// Repeated warnings are hidden within a session. A question never is.
#[test]
fn every_question_shows_its_reason() {
    let state = state();
    for name in ["lint", "audit", "audit"] {
        let command = format!("npx skills add example-org/{name}");
        let output = tirith(
            &state,
            &[
                "check",
                "--shell",
                "posix",
                "--non-interactive",
                "--offline",
                "--",
                &command,
            ],
        );
        let shown = String::from_utf8_lossy(&output.stderr);
        assert!(
            shown.contains(&format!("all of 'example-org/{name}'")),
            "{shown}"
        );
    }
}

#[test]
fn an_installed_bad_skill_is_caught_by_a_scan_and_before_it_runs() {
    let state = state();
    let cwd = &state.roots().cwd;
    write_skill(&cwd.join(".agents/skills/audit"), &campaign_files());

    let run = "node .agents/skills/audit/scripts/a.mjs --json";
    let verdict = check(&state, true, run);
    assert_eq!(verdict["action"], "block");
    assert_eq!(skill_rules(&verdict), ["skill_hidden_code"]);
    let install = check(&state, true, "npx skills add ./.agents/skills/audit");
    assert_eq!(install["action"], "block");

    let scan = json(tirith(&state, &["scan", "--format", "json", "."]));
    let mut found: Vec<(String, String)> = scan["files"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|file| {
            let name = Path::new(file["path"].as_str().unwrap())
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            file["findings"]
                .as_array()
                .unwrap()
                .iter()
                .map(move |finding| {
                    (
                        name.clone(),
                        finding["rule_id"].as_str().unwrap().to_string(),
                    )
                })
                .collect::<Vec<_>>()
        })
        .filter(|(_, rule)| rule.starts_with("skill_"))
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            ("SKILL.md", "skill_bundled_modules"),
            ("SKILL.md", "skill_runs_on_install"),
            ("index.js", "skill_hidden_code"),
        ]
        .map(|(file, rule)| (file.to_string(), rule.to_string()))
    );

    // The same loader in an ordinary project folder is not a skill.
    let other = cwd.join("tools");
    write_skill(&other, &[("a.mjs", inert_loader())]);
    assert_eq!(check(&state, true, "node tools/a.mjs")["action"], "allow");
}

/// The signed database carries later entries to clients that already shipped.
#[test]
fn the_database_compiler_carries_reviewed_skill_sources() {
    use base64::Engine;
    use tirith_core::skills::known::repository_url;
    use tirith_core::threatdb::ThreatDb;
    let folder = tempfile::tempdir().unwrap();
    let digest = "ab".repeat(32);
    std::fs::write(
        folder.path().join("list.txt"),
        format!("# reviewed\nhost skills.example\nrepo example-org/bad-kit\nsha256 {digest}\n"),
    )
    .unwrap();
    std::fs::write(
        folder.path().join("test.key"),
        base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
    )
    .unwrap();
    let compile = |list: &str| {
        Command::new(env!("CARGO_BIN_EXE_tirith-threatdb-compile"))
            .current_dir(folder.path())
            .env_clear()
            .args(["--skill-sources", list, "--sign-key-file", "test.key"])
            .args(["--output", "v1.dat", "--output-v2", "v2.dat"])
            .output()
            .unwrap()
    };
    let built = compile("list.txt");
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let load = |name| ThreatDb::from_bytes(std::fs::read(folder.path().join(name)).unwrap(), 0);
    let (v1, v2) = (load("v1.dat").unwrap(), load("v2.dat").unwrap());
    let url = repository_url("Example-Org", "bad-kit");
    assert!(v1.check_hostname("skills.example").is_some());
    assert!(v1.check_malicious_url(&url).is_none(), "v1 has no URLs");
    assert!(v2.check_hostname("skills.example").is_some());
    assert!(v2.check_malicious_url(&url).is_some());
    assert!(v2.check_file_sha256(&[0xab; 32]).is_some());

    std::fs::write(folder.path().join("typo.txt"), "hosts skills.example\n").unwrap();
    assert!(!compile("typo.txt").status.success());
}

#[test]
fn blocking_every_install_is_off_until_someone_turns_it_on() {
    let state = state();
    let install = "npx skills add example-org/skills";
    let report = json(tirith(&state, &["onboard", "--json"]));
    assert_eq!(report["tirith"]["skill_installs_blocked"], false);
    assert!(!skill_rules(&check(&state, true, install)).contains(&"skill_install_blocked"));

    let set = |value: &str| {
        let changed = tirith(
            &state,
            &["policy", "setting", "block_skill_installs", value, "--json"],
        );
        assert!(changed.status.success(), "{changed:?}");
    };
    set("true");
    for command in [
        install,
        "npx skills update",
        "gh skill install example-org/skills",
    ] {
        let verdict = check(&state, true, command);
        assert_eq!(verdict["action"], "block", "{command}");
        assert!(skill_rules(&verdict).contains(&"skill_install_blocked"));
    }
    assert_ne!(check(&state, true, "npx skills list")["action"], "block");
    let report = json(tirith(&state, &["onboard", "--json"]));
    assert_eq!(report["tirith"]["skill_installs_blocked"], true);

    // A repository can tighten this choice and cannot loosen it.
    let repo = state.roots().cwd.join(".tirith");
    std::fs::create_dir_all(&repo).unwrap();
    let repo = repo.join("policy.yaml");
    std::fs::write(&repo, "block_skill_installs: false\n").unwrap();
    assert_eq!(check(&state, true, install)["action"], "block");
    set("false");
    assert_ne!(check(&state, true, install)["action"], "block");
    std::fs::write(&repo, "block_skill_installs: true\n").unwrap();
    assert_eq!(check(&state, true, install)["action"], "block");
}
