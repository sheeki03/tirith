//! #293: source that recognizes armor is not itself an exposed private key.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;
use tirith_core::extract::ScanContext;
use tirith_core::rules::credential;
use tirith_core::tokenize::ShellType;
use tirith_core::verdict::{RuleId, Severity};
use tirith_test_support::{GlobalStateGuard, SharedStateGuard};

const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const END: &str = "-----END PRIVATE KEY-----";
// Encodes "ABCDEFGHIJKL", the first 16 characters of FIRST.
const BODY: &str = "QUJDREVGR0hJSktM";
// Base64 of repeated A..X and a..x, not serialized key bytes.
const FIRST: &str = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYQUJDREVGR0hJSktMTU5PUFFSU1RVVldY";
const LAST: &str = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4";
const KEY: (&str, &str) = ("private_key_exposed", "CRITICAL");
const PROVIDER: (&str, &str) = ("credential_in_text", "HIGH");
const CODE: (&str, &str) = ("dynamic_code_execution", "MEDIUM");
const LABELS: [&str; 4] = [
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
];

fn scan(state: &GlobalStateGuard, target: &str, threshold: &str, exit: i32) -> Value {
    let out = state
        .apply_to_command(&mut Command::new(env!("CARGO_BIN_EXE_tirith")))
        .env("TIRITH_OFFLINE", "1")
        .env("TIRITH_LOG", "0")
        .args(["scan", "--format", "json", "--fail-on", threshold, target])
        .output()
        .unwrap();
    for stream in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(stream);
        for marker in [&FIRST[..16], &LAST[..16], "ghp_00000000"] {
            assert!(!text.contains(marker), "scan printed synthetic material");
        }
    }
    let report: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        let stderr = String::from_utf8_lossy(&out.stderr);
        panic!("scan JSON: {err}; stderr: {stderr}")
    });
    assert_eq!(out.status.code(), Some(exit), "{report}");
    report
}

// Batch files with the same expected outcome, but check each path separately:
// neither a skipped negative nor two findings on the wrong file can pass.
fn scan_text(files: &[(&str, &str)], expected: &[(&str, &str)], exit: i32) {
    let state = GlobalStateGuard::new().unwrap();
    let dir = state.roots().cwd.join("samples");
    fs::create_dir(&dir).unwrap();
    for (name, content) in files {
        fs::write(dir.join(name), content).unwrap();
    }
    let report = scan(&state, "samples", "critical", exit);
    assert_eq!(report["scanned_count"], files.len(), "{report}");
    assert_eq!(report["skipped_count"], 0, "{report}");
    assert_eq!(report["analysis_incomplete"], false, "{report}");
    assert!(report["coverage_gaps"].as_array().unwrap().is_empty());
    let mut actual = Vec::new();
    for file in report["files"].as_array().unwrap() {
        let path = Path::new(file["path"].as_str().unwrap());
        let name = path.strip_prefix("samples").unwrap().to_str().unwrap();
        for finding in file["findings"].as_array().unwrap() {
            actual.push((
                name,
                finding["rule_id"].as_str().unwrap(),
                finding["severity"].as_str().unwrap(),
            ));
        }
    }
    let mut wanted = Vec::new();
    for (name, _) in files {
        for (rule, severity) in expected {
            wanted.push((*name, *rule, *severity));
        }
    }
    actual.sort_unstable();
    wanted.sort_unstable();
    assert_eq!(actual, wanted);
}

#[test]
fn delimiter_only_source_is_not_key_material() {
    let parser = format!("def accepts(line):\n    return line.startswith(b'{BEGIN}')\n");
    let pair = format!("const markers = [\"{BEGIN}\", \"{END}\"];\n");
    let joined = format!("const markers = \"{BEGIN}\" +\n    \"\\r\\n{END}\";\n");
    let metadata = format!(
        "const marker = \"{BEGIN}\" +\n    \"\\nComment: café {FIRST}\\n\" +\n    \"{END}\\n{LAST}\";\n"
    );
    let unrelated = format!("const items = [\"{BEGIN}\", \"\\r\\n{FIRST}\"];\n");
    let separate = format!("OPEN = b'{BEGIN}'\nBANNER = b'{FIRST}'\nCLOSE = b'{END}'\n");
    let empty = format!(r#"$data = "{BEGIN}" + "`r`n{END}""#);
    let array = format!(r#"$items = @("{BEGIN}", "`n{BODY}")"#);
    let comment = format!("\u{feff}// Recognize {BEGIN} before parsing.\r\n");
    scan_text(
        &[
            ("reader.py", &parser),
            ("markers.js", &pair),
            ("joined.js", &joined),
            ("joined-metadata.js", &metadata),
            ("items.js", &unrelated),
            ("constants.py", &separate),
            ("empty.ps1", &empty),
            ("items.ps1", &array),
            ("reader.rs", &comment),
            ("markers.txt", &pair),
        ],
        &[],
        0,
    );
}

#[test]
fn lone_heading_and_malformed_armor_without_payload_are_not_exposures() {
    let empty = format!("{BEGIN}\n\n{END}\n");
    let invalid = format!("{BEGIN}\n[no bytes here!]\n{END}\n");
    let truncated = format!("{BEGIN}\nComment: {FIRST}");
    scan_text(
        &[
            ("heading.pem", BEGIN),
            ("footer.pem", END),
            ("empty.pem", &empty),
            ("invalid.pem", &invalid),
            ("metadata.pem", &truncated),
        ],
        &[],
        0,
    );
}

#[test]
fn payload_survives_source_quoting_line_endings_and_misleading_suffixes() {
    let block = format!("{BEGIN}\n{FIRST}\n{LAST}\n{END}");
    let windows = format!("\u{feff}{}\r\n", block.replace('\n', "\r\n"));
    let literal = format!("DATA = b\"\"\"{block}\"\"\"\n");
    let escaped = format!("const data = \"{}\";\n", block.replace('\n', "\\n"));
    let joined = format!("const data = \"{BEGIN}\\r\\n\" +\n    \"{FIRST}\\r\\n{END}\";\n");
    let joined_before = format!("const data = \"{BEGIN}\" +\n    \"\\r\\n{FIRST}\\r\\n{END}\";\n");
    let metadata = format!(
        "const data = \"{BEGIN}\" +\n    \"\\nComment: café {FIRST}\\n\" +\n    \"{LAST}\\n{END}\";\n"
    );
    let inline = format!("key: '{BEGIN} {FIRST} {END}'\n");
    let powershell = format!(r#"$data = "{BEGIN}`n{BODY}`n{END}""#);
    let mixed = format!("$data = \"{BEGIN}`r`nComment: café C:\\Keys\\archive\r\n`n{BODY}\"");
    let pgp = format!(
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\r\nX-Source: offline-backup\r\n\
         Comment: C:\\newkeys\\backup\r\n\r\n{BODY}\r\n-----END PGP PRIVATE KEY BLOCK-----"
    );
    let wrapped = format!("{BEGIN}\r\n{}\r\n{}\r\n{END}", &BODY[..2], &BODY[2..]);
    let padded = format!("{BEGIN}\nQU \n{}\n{LAST}\n{END}", &FIRST[2..]);
    scan_text(
        &[
            ("sample.pem", &block),
            ("sample.py", &literal),
            ("sample.js", &escaped),
            ("joined.js", &joined),
            ("joined-before.js", &joined_before),
            ("joined-metadata.js", &metadata),
            ("inline.txt", &inline),
            ("complete.ps1", &powershell),
            ("mixed.ps1", &mixed),
            ("pgp.pem", &pgp),
            ("wrapped.pem", &wrapped),
            ("padded.pem", &padded),
            ("sample.node", &windows),
            ("extensionless", &block),
        ],
        &[KEY],
        1,
    );
}

#[test]
fn powershell_armor_reaches_the_cli_in_exec_and_paste() {
    let state = GlobalStateGuard::new().unwrap();
    for (mode, newline) in [("check", "`n"), ("paste", "`r`n")] {
        let input = format!(r#"$data = "{BEGIN}{newline}{BODY}{newline}{END}""#);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tirith"));
        state
            .apply_to_command(&mut cmd)
            .env("TIRITH_OFFLINE", "1")
            .env("TIRITH_LOG", "0")
            .args([mode, "--shell", "powershell", "--non-interactive", "--json"]);
        if mode == "check" {
            cmd.args(["--offline", "--no-daemon"]);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        for stream in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains(BODY), "{mode}");
        }
        let verdict: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(out.status.code(), Some(1), "{mode}: {verdict}");
        assert_eq!(verdict["action"], "block", "{mode}: {verdict}");
        let mut keys = verdict["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["rule_id"] == KEY.0);
        assert_eq!(keys.next().unwrap()["severity"], KEY.1, "{mode}: {verdict}");
        assert!(keys.next().is_none(), "{mode}: {verdict}");
    }
}

fn assert_armor(input: &str, present: bool) {
    for context in [ScanContext::Exec, ScanContext::Paste, ScanContext::FileScan] {
        let findings = credential::check(input, ShellType::PowerShell, context);
        assert_eq!(
            findings.len(),
            usize::from(present),
            "{context:?} {input:?}: {findings:?}"
        );
        if let Some(finding) = findings.first() {
            assert_eq!(finding.rule_id, RuleId::PrivateKeyExposed);
            assert_eq!(finding.severity, Severity::Critical);
        }
    }
}

#[test]
fn powershell_literals_require_material_but_not_an_intact_footer() {
    let _state = SharedStateGuard::acquire();
    for br in ["`n", "`r`n"] {
        for footer in [END, "-----END PRIV", "-----END PUBLIC KEY-----", ""] {
            let full = format!(r#"$data = "{BEGIN}{br}{BODY}{br}{footer}""#);
            let empty = format!(r#"$data = "{BEGIN}{br}{footer}""#);
            assert_armor(&full, true);
            assert_armor(&empty, false);
        }
        let truncated = format!(r#"$data = "{BEGIN}{br}{}..."#, &BODY[..5]);
        assert_armor(&truncated, true);
        let joined = format!(r#"$data = "{BEGIN}" + "{br}{BODY}{br}" + "{END}""#);
        assert_armor(&joined, true);
        let unrelated = format!(r#"$data = "{BEGIN}"; $other = "{br}{BODY}""#);
        assert_armor(&unrelated, false);
    }
}

#[test]
fn metadata_consumes_whole_fields_across_literal_and_mixed_breaks() {
    let _state = SharedStateGuard::acquire();
    let pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----";
    let footer = "-----END PGP PRIVATE KEY BLOCK-----";
    for (a, b) in [
        ("\n", "\n"),
        ("\r\n", "`n"),
        ("`n", "\\r\\n"),
        ("\\n", "`r`n"),
        ("`r`n", "\n"),
    ] {
        let prefix = format!(r"{pgp}{a}Version: café{b}Comment: C:\Keys\archive{a}{b}");
        assert_armor(&format!("{prefix}{BODY}{b}{footer}"), true);
        assert_armor(&format!("{prefix}{footer}{b}{BODY}"), false);
        let field = format!(r"{pgp}{a}Comment: café C:\Keys\{BODY}");
        assert_armor(&field, false);
        assert_armor(&format!("{field}{b}{footer}{a}{BODY}"), false);
        assert_armor(&format!("{field}{b}{BODY}"), true);

        let extension = format!("{pgp}{a}X-Source: offline-backup{b}{a}");
        assert_armor(&format!("{extension}QU{b}JD{a}{footer}"), true);
        let empty = format!("{pgp}{a}X-Source: {BODY}{b}{a}{footer}{b}{BODY}");
        assert_armor(&empty, false);
        let late = format!("{pgp}{a}{b}X-Source: offline-backup{a}{BODY}");
        assert_armor(&late, false);
    }
    for br in ["\n", "\r\n", "\r", "`n", "`r`n"] {
        let path = format!(r"{pgp}{br}Comment: C:\newkeys\backup{br}{br}");
        assert_armor(&format!("{path}{BODY}{br}{footer}"), true);
        let literal = format!(r"{pgp}{br}Comment: café\n{BODY}{br}{br}{footer}{br}{BODY}");
        assert_armor(&literal, false);
    }
}

#[test]
fn first_quartet_can_wrap_but_must_be_present() {
    let _state = SharedStateGuard::acquire();
    for br in ["\n", "\r\n", "\\n", "\\r\\n", r"\\n", "`n", "`r`n"] {
        for split in 1..=3 {
            let (first, rest) = BODY.split_at(split);
            assert_armor(&format!("{BEGIN}{br}{first}{br}{rest}{br}{END}"), true);
            assert_armor(&format!("{BEGIN}{br}{first}{br}{END}{br}{rest}"), false);
        }
    }
    assert_armor(&format!("{BEGIN}\nQ\nU\nJ\nD\n{END}"), true);
    assert_armor(&format!("{BEGIN}\nQ\n\nUJD\n{END}"), false);
    for body in ["QU \nJD", "QU\t\r\nJD", "Q \t\\nU\t\\nJ \\nD", "QU\t`r`nJD"] {
        assert_armor(&format!("{BEGIN}\n{body}\n{END}"), true);
    }
    for body in [
        " \t\n \t",
        "QU \tJD",
        "QU \n\t\nJD",
        "QU\u{2003}\nJD",
        "QU \nＪＤ",
        "QU \nComment: JD",
    ] {
        assert_armor(&format!("{BEGIN}\n{body}\n{END}"), false);
    }
    assert_armor(&format!("{BEGIN}\nQU \n{END}\nJD"), false);
    assert_armor(&format!("{BEGIN}\nQU\t\n{BEGIN}\nJD\n{END}"), false);
}

#[test]
fn provider_dedup_only_suppresses_real_assignments() {
    use tirith_core::rules::command;
    use RuleId::{CredentialInText, SensitiveEnvExport};

    let _state = SharedStateGuard::acquire();
    let assignment = format!("GITHUB_TOKEN=ghp_{}", "0".repeat(36));
    let posix = ShellType::Posix;
    for (shell, input, expected) in [
        (
            posix,
            format!("env --argv0 {assignment} printf ok"),
            CredentialInText,
        ),
        (
            posix,
            format!("env -ia {assignment} printf ok"),
            CredentialInText,
        ),
        (posix, format!("env printf {assignment}"), CredentialInText),
        (
            posix,
            format!("env -S 'printf ok' {assignment}"),
            CredentialInText,
        ),
        (
            posix,
            format!("env --argv0 alias {assignment} printf ok"),
            SensitiveEnvExport,
        ),
        (
            posix,
            format!("env env {assignment} printf ok"),
            SensitiveEnvExport,
        ),
        (
            posix,
            format!("env NOTE=$(printf ok) {assignment} printf ok"),
            SensitiveEnvExport,
        ),
        (posix, format!("export -p > {assignment}"), CredentialInText),
        (posix, format!("export {assignment}"), SensitiveEnvExport),
        (
            posix,
            format!("cat <<'EOF'\nexport {assignment}\nEOF\n"),
            CredentialInText,
        ),
        (
            ShellType::Fish,
            format!("set -gx {assignment}"),
            CredentialInText,
        ),
        (
            ShellType::Fish,
            format!("set -gx {}", assignment.replace('=', " ")),
            SensitiveEnvExport,
        ),
    ] {
        for context in [ScanContext::Exec, ScanContext::Paste] {
            let mut findings = command::check(&input, shell, None, context);
            findings.extend(credential::check(&input, shell, context));
            let mut related = findings
                .iter()
                .filter(|finding| matches!(finding.rule_id, CredentialInText | SensitiveEnvExport));
            assert_eq!(
                related.next().map(|finding| &finding.rule_id),
                Some(&expected),
                "{input}: {findings:?}"
            );
            assert!(related.next().is_none(), "{input}: {findings:?}");
        }

        // File scans have no companion command rule to take over reporting.
        let file = credential::check(&input, shell, ScanContext::FileScan);
        assert!(matches!(file.as_slice(), [f] if f.rule_id == CredentialInText));
    }
}

fn markers_with_independent_indicators() -> String {
    // Harmless, never executed. Exercise both the provider and code-file rules.
    format!(
        "OPEN = b'{BEGIN}'\nCLOSE = b'{END}'\nsample = 'ghp_{}'\n\
         def demo():\n    exec(compile('pass', 'demo', 'exec'))\n",
        "0".repeat(36)
    )
}

#[test]
fn delimiter_suppression_preserves_independent_findings_below_threshold() {
    let source = markers_with_independent_indicators();
    scan_text(&[("without.py", &source)], &[PROVIDER, CODE], 2);
}

#[test]
fn mixed_source_counts_only_material_in_either_order() {
    let source = markers_with_independent_indicators();
    let data = format!("DATA = b'''{BEGIN}\n{FIRST}\n{LAST}\n{END}'''\n");
    let before = format!("{source}{data}");
    let after = format!("{data}{source}");
    scan_text(
        &[("before.py", &before), ("after.py", &after)],
        &[KEY, PROVIDER, CODE],
        1,
    );
}

#[test]
fn unsupported_encoding_is_a_coverage_gap_not_a_clean_negative() {
    let state = GlobalStateGuard::new().unwrap();
    let text = format!("\u{feff}{BEGIN}\n{FIRST}\n{LAST}\n{END}");
    let bytes: Vec<_> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    fs::write(state.roots().cwd.join("sample.ps1"), bytes).unwrap();
    let report = scan(&state, "sample.ps1", "medium", 1);
    assert_eq!(report["analysis_incomplete"], true, "{report}");
    assert_eq!(report["coverage_gaps"][0]["kind"], "unsupported");
    assert_eq!(report["coverage_gaps"][0]["location"], "sample.ps1");
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{report}");
    assert_eq!(findings[0]["rule_id"], "analysis_incomplete");
}

#[test]
fn credential_rule_ignores_delimiter_constants_across_armor_labels() {
    let _state = SharedStateGuard::acquire();
    for label in LABELS {
        let constants =
            format!("OPEN = '-----BEGIN {label}-----'\nCLOSE = '-----END {label}-----'");
        let findings = credential::check(&constants, ShellType::Posix, ScanContext::FileScan);
        assert!(findings.is_empty(), "{label}: {findings:?}");
    }
}

#[test]
fn armor_metadata_is_not_itself_material_or_a_reason_to_skip_the_body() {
    let _state = SharedStateGuard::acquire();
    for preamble in [
        format!("{BEGIN}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00000000\n\n"),
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\r\nVersion: Example\r\nComment: café\r\n\r\n"
            .to_string(),
    ] {
        let empty = format!("{preamble}{END}\n{FIRST}");
        assert!(credential::check(&empty, ShellType::Posix, ScanContext::FileScan).is_empty());

        let mixed = format!("{preamble}{preamble}{FIRST}");
        let findings = credential::check(&mixed, ShellType::Posix, ScanContext::FileScan);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, RuleId::PrivateKeyExposed);
        assert_eq!(findings[0].severity, Severity::Critical);
    }
}

#[test]
fn credential_rule_retains_material_even_if_truncated_or_mismatched() {
    let _state = SharedStateGuard::acquire();
    // Four labels × three footer states × three scan contexts.
    for label in LABELS {
        let open = format!("-----BEGIN {label}-----");
        let close = format!("-----END {label}-----");
        // Removing or damaging the footer cannot make visible bytes safe.
        for footer in [close.as_str(), "", "-----END PUBLIC KEY-----"] {
            let material = format!("{open}\n{FIRST}\n{LAST}\n{footer}");
            for context in [ScanContext::FileScan, ScanContext::Paste, ScanContext::Exec] {
                let findings = credential::check(&material, ShellType::Posix, context);
                assert_eq!(
                    findings.len(),
                    1,
                    "{label} {footer} {context:?}: {findings:?}"
                );
                assert_eq!(findings[0].rule_id, RuleId::PrivateKeyExposed);
                assert_eq!(findings[0].severity, Severity::Critical);
            }
        }
    }
}
