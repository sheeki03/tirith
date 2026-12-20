//! INV-15 / #293. Only `tirith package inspect` runs. The wheel stays zipped;
//! its synthetic ELF has no machine code, program headers or loadable segments.

use std::fmt::Write as _;
use std::io::{Cursor, Write as _};
use std::process::Command;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tirith_core::artifact::{
    evaluate_inspected_artifact, inspect::inspect_artifact_file, ArtifactFileKind,
    ArtifactInspection, ArtifactSignalKind, EdgeConfidence, ExecutionTrigger, InspectionSubject,
};
use tirith_core::location::SubjectLocation;
use tirith_core::policy::Policy;
use tirith_core::scan::CoverageGapKind;
use tirith_core::verdict::{Action, Evidence, Finding, RuleId, Severity};
use tirith_test_support::GlobalStateGuard;
use zip::write::SimpleFileOptions;

const WHEEL: &str = "atlas-1.0-cp311-cp311-linux_x86_64.whl";
const MEMBER: &str = "atlas/_core.so";

// Four ELF64 sections: null, dynamic symbols, shared string table, read-only
// data. Unlike a string containing "dlopen", an undefined dynamic symbol makes
// the loader capability reach the actual import parser.
fn extension(import: &str, rodata: &[u8]) -> Vec<u8> {
    extension_with_export("PyInit__core", import, rodata)
}

fn extension_with_export(export: &str, import: &str, rodata: &[u8]) -> Vec<u8> {
    const SYMBOLS: usize = 64 + 4 * 64;
    const STRINGS: usize = SYMBOLS + 3 * 24;
    const NAMES: &[u8] = b"\0.dynsym\0.dynstr\0.rodata\0";
    let import_offset = NAMES.len() + export.len() + 1;
    let data = STRINGS + import_offset + import.len() + 1;
    let mut elf = vec![0; data + rodata.len()];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01"); // 64-bit little endian
    elf[16] = 3; // ET_DYN
    elf[18] = 62; // EM_X86_64
    elf[20] = 1; // version
    elf[40] = 64; // section headers immediately after ELF header
    elf[52] = 64; // ELF header size
    elf[58] = 64; // section header size
    elf[60] = 4; // section count
    elf[62] = 2; // section names in .dynstr
    for (index, name, kind, offset, size) in [
        (1, 1, 11, SYMBOLS, 3 * 24),
        (2, 9, 3, STRINGS, data - STRINGS),
        (3, 17, 1, data, rodata.len()),
    ] {
        let start = 64 + index * 64;
        let section = &mut elf[start..start + 64];
        section[0] = name;
        section[4] = kind;
        section[24..32].copy_from_slice(&(offset as u64).to_le_bytes());
        section[32..40].copy_from_slice(&(size as u64).to_le_bytes());
    }
    let dynsym = &mut elf[128..192];
    dynsym[40] = 2; // linked string table
    dynsym[44] = 1; // first nonlocal symbol
    dynsym[48] = 8; // alignment
    dynsym[56] = 24; // symbol size
                     // Null symbol, defined export, then the undefined import.
    elf[SYMBOLS + 24] = NAMES.len() as u8;
    elf[SYMBOLS + 24 + 4] = 0x12; // global function
    elf[SYMBOLS + 24 + 6] = 3; // defined in the inert data section
    elf[SYMBOLS + 48] = import_offset as u8;
    elf[SYMBOLS + 48 + 4] = 0x12;
    elf[STRINGS..STRINGS + NAMES.len()].copy_from_slice(NAMES);
    elf[STRINGS + NAMES.len()..STRINGS + import_offset - 1].copy_from_slice(export.as_bytes());
    elf[STRINGS + import_offset..data - 1].copy_from_slice(import.as_bytes());
    elf[data..].copy_from_slice(rodata);
    elf
}

fn wheel(members: &[(&str, &[u8])], unlisted: Option<&str>) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut record = String::new();
    let metadata = b"Metadata-Version: 2.1\nName: atlas\nVersion: 1.0\n\n";
    for (path, bytes) in members.iter().copied().chain([
        ("atlas-1.0.dist-info/METADATA", metadata.as_slice()),
        (
            "atlas-1.0.dist-info/WHEEL",
            b"Wheel-Version: 1.0\n".as_slice(),
        ),
    ]) {
        zip.start_file(path, options).unwrap();
        zip.write_all(bytes).unwrap();
        let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(bytes));
        writeln!(record, "{path},sha256={hash},{}", bytes.len()).unwrap();
    }
    if let Some(path) = unlisted {
        zip.start_file(path, options).unwrap();
        zip.write_all(b"# inert unlisted member\n").unwrap();
    }
    record.push_str("atlas-1.0.dist-info/RECORD,,\n");
    zip.start_file("atlas-1.0.dist-info/RECORD", options)
        .unwrap();
    zip.write_all(record.as_bytes()).unwrap();
    zip.finish().unwrap().into_inner()
}

fn inspect(
    native: &[u8],
    unlisted: Option<&str>,
    expected: (Action, i32),
) -> (ArtifactInspection, Vec<Finding>) {
    #[derive(Deserialize)]
    struct Report {
        action: Action,
        artifacts: [Artifact; 1],
        findings: Vec<Finding>,
    }
    #[derive(Deserialize)]
    struct Artifact {
        rejected: bool,
        inspection: ArtifactInspection,
    }

    let guard = GlobalStateGuard::new().unwrap();
    let bytes = wheel(&[(MEMBER, native)], unlisted);
    let path = guard.roots().cwd.join(WHEEL);
    std::fs::write(&path, &bytes).unwrap();
    let output = guard
        .apply_to_command(&mut Command::new(env!("CARGO_BIN_EXE_tirith")))
        .env("TIRITH_OFFLINE", "1")
        .env("TIRITH_LOG", "0")
        .env("PATH", guard.roots().root.join("empty-bin"))
        .args(["package", "inspect", "--format", "json", "--artifact"])
        .arg(path)
        .output()
        .unwrap();
    let report: Report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stderr)));
    let [artifact] = report.artifacts;
    assert!(!artifact.rejected, "{:?}", report.findings);
    let inspection = artifact.inspection;
    inspection.check_schema().unwrap();
    let InspectionSubject::Artifact(identity) = &inspection.subject else {
        panic!("expected a wheel, not a generic archive");
    };
    assert_eq!(identity.filename, WHEEL);
    assert_eq!(identity.name, "atlas");
    assert_eq!(identity.version.as_deref(), Some("1.0"));
    assert_eq!(identity.sha256, format!("{:x}", Sha256::digest(&bytes)));
    let location = SubjectLocation::member(WHEEL, MEMBER);
    let file = inspection
        .files
        .iter()
        .find(|f| f.location == location)
        .unwrap();
    assert_eq!(file.kind, ArtifactFileKind::NativeModule);
    assert_eq!(file.size, native.len() as u64);
    assert_eq!(file.sha256, format!("{:x}", Sha256::digest(native)));
    let total = 4 + usize::from(unlisted.is_some());
    assert_eq!(inspection.coverage.members_total, total);
    assert_eq!(inspection.coverage.members_enumerated, total);
    assert_eq!(
        (report.action, output.status.code().expect("normal exit")),
        expected,
        "{:?}",
        report.findings
    );
    (inspection, report.findings)
}

fn only_finding(findings: &[Finding], rule: RuleId, severity: Severity) -> &Finding {
    let [finding] = findings else {
        panic!("expected only {rule:?}: {findings:?}");
    };
    assert_eq!(finding.rule_id, rule);
    assert_eq!(finding.severity, severity);
    finding
}

fn assert_loader_only(inspection: &ArtifactInspection) {
    assert!(inspection.coverage.is_complete());
    assert!(inspection.execution_edges.is_empty());
    let location = SubjectLocation::member(WHEEL, MEMBER);
    for (kind, confidence, label) in [
        (
            ArtifactSignalKind::NativeExecutionEntry,
            EdgeConfidence::High,
            "native execution entry evidence: defined Python init symbol(s): PyInit__core",
        ),
        (
            ArtifactSignalKind::NativeDangerCapability,
            EdgeConfidence::Medium,
            "native danger capability: dynamic-loader import(s) (dlopen)",
        ),
    ] {
        let signal = inspection.signals.iter().find(|s| s.kind == kind).unwrap();
        assert_eq!(signal.location, location);
        assert_eq!(signal.confidence, confidence);
        assert_eq!(signal.evidence, label);
    }
    assert!(!inspection
        .signals
        .iter()
        .any(|s| s.kind == ArtifactSignalKind::NativeCorroboration));
}

fn assert_static_chain(
    inspection: &ArtifactInspection,
    finding: &Finding,
    capability: &str,
    corroboration: &str,
    target: &str,
    confidence: EdgeConfidence,
) {
    let location = SubjectLocation::member(WHEEL, MEMBER);
    let [entry, danger, context] = inspection.signals.as_slice() else {
        panic!("expected three native signals");
    };
    assert_eq!(entry.kind, ArtifactSignalKind::NativeExecutionEntry);
    assert_eq!(entry.confidence, EdgeConfidence::High);
    assert_eq!(
        entry.evidence,
        "native execution entry evidence: defined Python init symbol(s): PyInit__core"
    );
    assert_eq!(danger.kind, ArtifactSignalKind::NativeDangerCapability);
    assert_eq!(danger.confidence, EdgeConfidence::Medium);
    assert_eq!(
        danger.evidence,
        format!("native danger capability: {capability}")
    );
    assert_eq!(context.kind, ArtifactSignalKind::NativeCorroboration);
    assert_eq!(context.confidence, EdgeConfidence::Medium);
    assert_eq!(
        context.evidence,
        format!("native chain corroboration: {corroboration}")
    );
    let [edge] = inspection.execution_edges.as_slice() else {
        panic!("expected one static relationship");
    };
    assert_eq!(edge.from, location);
    assert_eq!(edge.to, SubjectLocation::from_path(target));
    assert_eq!(edge.trigger, ExecutionTrigger::NativeModuleInit);
    assert_eq!(edge.confidence, confidence);
    assert_eq!(
        edge.mechanism,
        format!(
            "possible native initialization chain (static): {}",
            context.evidence
        )
    );
    assert_eq!(
        finding.title,
        "Possible native module import-execution chain"
    );
    assert_eq!(
        finding.description,
        "Static inspection found an initialization entry or marker, a dangerous \
         capability and corroborating evidence in the same native module. This suggests \
         a risk when the module is loaded, not proof of execution. Review the evidence \
         and verify the module's origin before installing or importing it."
    );
    let [Evidence::Text { detail }, rest @ ..] = finding.evidence.as_slice() else {
        panic!("missing member evidence");
    };
    assert_eq!(detail, &format!("native member: {location}"));
    assert_eq!(rest.len(), 3);
    for (item, signal) in rest.iter().zip(&inspection.signals) {
        assert_eq!(signal.location, location);
        assert!(matches!(item, Evidence::Text { detail } if detail == &signal.evidence));
    }
}

#[test]
fn loader_path_without_an_entry_is_not_a_chain() {
    let member = extension_with_export("ordinary", "dlopen", b"./plugins/self.node\0");
    let (inspection, findings) = inspect(&member, None, (Action::Allow, 0));
    assert!(inspection.coverage.is_complete());
    assert!(findings.is_empty() && inspection.execution_edges.is_empty());
    let [entry, loader, path] = inspection.signals.as_slice() else {
        panic!("expected entry absence, capability and independent path");
    };
    assert_eq!(entry.kind, ArtifactSignalKind::NativeExecutionEntry);
    assert_eq!(entry.confidence, EdgeConfidence::Low);
    assert_eq!(
        entry.evidence,
        "native module present, no execution entry identified (ELF, x86-64)"
    );
    assert_eq!(loader.kind, ArtifactSignalKind::NativeDangerCapability);
    assert_eq!(loader.confidence, EdgeConfidence::Medium);
    assert_eq!(
        loader.evidence,
        "native danger capability: dynamic-loader import(s) (dlopen)"
    );
    for signal in &inspection.signals {
        assert_eq!(signal.location, SubjectLocation::member(WHEEL, MEMBER));
    }
    assert_eq!(path.kind, ArtifactSignalKind::NativeCorroboration);
    assert_eq!(path.confidence, EdgeConfidence::Medium);
    assert_eq!(
        path.evidence,
        "native chain corroboration: loader import with native payload path './plugins/self.node'"
    );
}

#[test]
fn native_corroboration_must_share_the_loader_member() {
    const OTHER: &str = "atlas/_other.so";
    const KEYCHAIN: &[u8] = b"login.keychain-db\0";
    const BACKUP: &[u8] = b"login.keychain-db.bak\0";

    let guard = GlobalStateGuard::new().unwrap();
    let path = guard.roots().cwd.join(WHEEL);
    let loader = SubjectLocation::member(WHEEL, MEMBER);
    for (core_data, other_data, owner) in [(KEYCHAIN, BACKUP, MEMBER), (BACKUP, KEYCHAIN, OTHER)] {
        let core = extension("dlopen", core_data);
        let other = extension_with_export("PyInit__other", "strlen", other_data);
        std::fs::write(&path, wheel(&[(MEMBER, &core), (OTHER, &other)], None)).unwrap();
        let inspected = inspect_artifact_file(&path).unwrap();
        let inspection = &inspected.inspection;
        assert!(!inspected.rejected && inspection.coverage.is_complete());
        let source = SubjectLocation::member(WHEEL, owner);
        assert!(inspection.signals.iter().any(|s| {
            s.location == loader && s.kind == ArtifactSignalKind::NativeDangerCapability
        }));
        assert!(inspection.signals.iter().any(|s| {
            s.location == source
                && s.kind == ArtifactSignalKind::NativeCorroboration
                && s.evidence.contains("login.keychain-db")
        }));

        let verdict = evaluate_inspected_artifact(
            inspection,
            &inspected.native_findings,
            &Policy::default(),
            None,
        );
        if owner == OTHER {
            assert!(inspection.execution_edges.is_empty());
            assert!(inspected.native_findings.is_empty());
            assert!(verdict.findings.is_empty());
            assert_eq!(verdict.action, Action::Allow);
        } else {
            assert_eq!(verdict.action, Action::Block);
            for findings in [&inspected.native_findings, &verdict.findings] {
                only_finding(
                    findings,
                    RuleId::NativeImportExecutionChain,
                    Severity::Critical,
                );
            }
            let [edge] = inspection.execution_edges.as_slice() else {
                panic!("expected one static native chain");
            };
            assert_eq!(edge.from, loader);
            assert_eq!(edge.to, loader);
            assert_eq!(edge.confidence, EdgeConfidence::Medium);
        }
    }
}

fn member_database(digest: [u8; 32]) -> tirith_core::threatdb::ThreatDb {
    use ed25519_dalek::SigningKey;
    use tirith_core::threatdb::{
        Confidence, ThreatDb, ThreatDbFormat, ThreatDbWriter, ThreatSource,
    };

    let mut writer = ThreatDbWriter::new(1_700_000_000, 1);
    writer.add_file_sha256(
        digest,
        ThreatSource::DatadogMalicious,
        Confidence::Confirmed,
        &[],
        None,
    );
    let bytes = writer
        .build_format(ThreatDbFormat::V2, &SigningKey::from_bytes(&[7; 32]))
        .unwrap();
    ThreatDb::from_bytes(bytes, 0).unwrap()
}

#[test]
fn confirmed_member_hash_blocks_without_promoting_the_loader_to_a_chain() {
    let guard = GlobalStateGuard::new().unwrap();
    let member = extension("dlopen", b"extension metadata\0");
    let path = guard.roots().cwd.join(WHEEL);
    std::fs::write(&path, wheel(&[(MEMBER, &member)], None)).unwrap();
    let inspected = inspect_artifact_file(&path).unwrap();
    assert!(!inspected.rejected && inspected.native_findings.is_empty());
    assert_loader_only(&inspected.inspection);
    // Unlike a direct triage hint, the wheel reader correlates the member
    // digest at evaluation time. Only this member changes trust classification.
    let db = member_database(Sha256::digest(&member).into());
    let policy = Policy::default();
    let evaluate = |database| {
        evaluate_inspected_artifact(
            &inspected.inspection,
            &inspected.native_findings,
            &policy,
            database,
        )
    };
    let baseline = evaluate(None);
    assert_eq!(baseline.action, Action::Allow);
    assert!(baseline.findings.is_empty());
    let verdict = evaluate(Some(&db));
    assert_eq!(verdict.action, Action::Block);
    let f = only_finding(
        &verdict.findings,
        RuleId::ArtifactKnownMalicious,
        Severity::Critical,
    );
    assert_member_match(f);
}

fn assert_member_match(f: &Finding) {
    assert_eq!(f.rule_id, RuleId::ArtifactKnownMalicious);
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(
        f.title,
        "An inspected artifact or member matches a known-malicious hash"
    );
    let [Evidence::Text { detail }] = f.evidence.as_slice() else {
        panic!("expected only the database match");
    };
    assert_eq!(
        detail,
        &format!(
            "a bundled member's SHA-256 matches a known-malicious record \
             (member: {WHEEL}!/{MEMBER}, source: datadog_malicious, confidence: confirmed)"
        )
    );
}

#[test]
fn verified_member_hash_and_record_survive_the_native_buffer_limit() {
    use tirith_core::artifact::archive::{
        read_wheel, ArchiveLimits, ArchiveOutcome, MemberVisitor, NativeMemberHandoff,
    };
    use tirith_core::artifact::native::{triage_native, NativeCoverage};
    use tirith_core::artifact::record::{verify_wheel_record, WheelRecordViolation};
    use tirith_core::artifact::wheel::{parse_record, RecordEntry};

    #[derive(Default)]
    struct Capture {
        native: Option<NativeMemberHandoff>,
        record: Option<Vec<RecordEntry>>,
    }

    impl MemberVisitor for Capture {
        fn on_native_member(&mut self, handoff: NativeMemberHandoff) {
            assert!(self.native.replace(handoff).is_none());
        }

        fn on_text_member(
            &mut self,
            location: &SubjectLocation,
            kind: ArtifactFileKind,
            bytes: &[u8],
        ) {
            assert_eq!(kind, ArtifactFileKind::DistInfoMetadata);
            assert_eq!(
                location.member_path.as_deref(),
                Some("atlas-1.0.dist-info/RECORD")
            );
            let entries = parse_record(std::str::from_utf8(bytes).unwrap()).unwrap();
            assert!(self.record.replace(entries).is_none());
        }
    }

    let _shared_state = tirith_test_support::SharedStateGuard::acquire();
    let member = extension("dlopen", b"extension metadata\0");
    let bytes = wheel(&[(MEMBER, &member)], None);
    let outer_hash = format!("{:x}", Sha256::digest(&bytes));
    let digest = Sha256::digest(&member);
    let expected_hash = format!("{digest:x}");
    let db = member_database(digest.into());
    let location = SubjectLocation::member(WHEEL, MEMBER);
    let policy = Policy::default();
    for stream in [false, true] {
        let limits = ArchiveLimits {
            max_member_uncompressed: member.len() as u64 - u64::from(stream),
            ..ArchiveLimits::default()
        };
        let mut capture = Capture::default();
        let ArchiveOutcome::Accepted(mut inspection) = read_wheel(
            Cursor::new(&bytes),
            WHEEL,
            &outer_hash,
            &limits,
            &mut capture,
        ) else {
            panic!("a native parse limit is not an archive rejection");
        };
        assert_eq!(inspection.coverage.members_total, 4);
        assert_eq!(inspection.coverage.members_enumerated, 4);
        assert_eq!(
            inspection.coverage.members_inspected,
            if stream { 3 } else { 4 }
        );
        assert_eq!(inspection.files.len(), 4);
        let mut natives = inspection
            .files
            .iter()
            .filter(|f| f.kind == ArtifactFileKind::NativeModule);
        let file = natives.next().unwrap();
        assert!(natives.next().is_none());
        assert_eq!(file.location, location);
        assert_eq!(file.size, member.len() as u64);
        assert_eq!(file.sha256, expected_hash);

        let mut record = capture.record.unwrap();
        let verified = verify_wheel_record(&inspection, Some(&record));
        assert!(verified.is_clean() && verified.signals.is_empty());
        // A clean result must mean checked, not skipped. Alter only the
        // recorded digest, leaving the inspected bytes and DB unchanged.
        let row = record.iter_mut().find(|row| row.path == MEMBER).unwrap();
        row.hash.as_mut().unwrap().digest[0] ^= 1;
        let mismatch = verify_wheel_record(&inspection, Some(&record));
        assert!(matches!(mismatch.violations.as_slice(),
            [WheelRecordViolation::HashMismatch { member, actual, .. }]
                if member == MEMBER && actual == &expected_hash));
        assert!(matches!(mismatch.signals.as_slice(),
            [signal] if signal.kind == ArtifactSignalKind::RecordHashMismatch && signal.location == location));

        let handoff = capture.native.unwrap();
        let t = triage_native(&handoff, false, false);
        assert!(t.finding.is_none() && t.edges.is_empty());
        assert!(!t.facts.has_runtime_launch && !t.facts.has_corroboration());
        inspection.signals.extend(t.signals);
        if stream {
            assert!(matches!(handoff, NativeMemberHandoff::Streaming { .. }));
            assert_eq!(t.facts.coverage, NativeCoverage::Partial);
            assert!(t.facts.imports.is_empty());
            let [entry] = inspection.signals.as_slice() else {
                panic!("printable markers cannot establish an import");
            };
            assert_eq!(entry.location, location);
            assert_eq!(entry.kind, ArtifactSignalKind::NativeExecutionEntry);
            assert_eq!(entry.confidence, EdgeConfidence::Medium);
            assert!(entry.evidence.contains("printable string only"));
            assert!(entry.evidence.contains("streaming_view"));
            assert_eq!(inspection.coverage.gaps.len(), 2);
            for kind in [
                CoverageGapKind::NativeTruncated,
                CoverageGapKind::MemberTooLarge,
            ] {
                assert!(inspection
                    .coverage
                    .gaps
                    .iter()
                    .any(|g| g.kind == kind && g.location == location));
            }
        } else {
            assert!(matches!(handoff, NativeMemberHandoff::Buffered { .. }));
            assert_eq!(t.facts.coverage, NativeCoverage::Full);
            assert_loader_only(&inspection);
        }
        let evaluate =
            |db| evaluate_inspected_artifact(&inspection, t.finding.as_slice(), &policy, db);
        let baseline = evaluate(None);
        assert_eq!(
            baseline.action,
            if stream { Action::Warn } else { Action::Allow }
        );
        let verdict = evaluate(Some(&db));
        assert_eq!(verdict.action, Action::Block);
        for (result, hit) in [(&baseline, false), (&verdict, true)] {
            let gaps = if stream { 2 } else { 0 };
            assert_eq!(result.findings.len(), gaps + usize::from(hit));
            assert_eq!(
                result
                    .findings
                    .iter()
                    .filter(|f| {
                        f.rule_id == RuleId::AnalysisIncomplete && f.severity == Severity::Medium
                    })
                    .count(),
                gaps
            );
            if hit {
                assert_member_match(
                    result
                        .findings
                        .iter()
                        .find(|f| f.rule_id == RuleId::ArtifactKnownMalicious)
                        .unwrap(),
                );
            }
        }
    }
}

#[test]
fn loader_is_visible_but_not_actionable_alone() {
    let member = extension("dlopen", b"extension metadata\0");
    let (inspection, findings) = inspect(&member, None, (Action::Allow, 0));
    assert_loader_only(&inspection);
    assert!(findings.is_empty());
}

#[test]
fn separate_spawn_and_argv_block_without_an_integrity_or_coverage_failure() {
    let member = extension("posix_spawn", b"node\0./tasks/rotate.mjs\0");
    let (inspection, findings) = inspect(&member, None, (Action::Block, 1));
    assert!(inspection.coverage.is_complete());
    let f = only_finding(
        &findings,
        RuleId::NativeImportExecutionChain,
        Severity::Critical,
    );
    assert_static_chain(
        &inspection,
        f,
        "process-spawn import(s) (posix_spawn)",
        "spawn import with possible argv: runtime 'node', payload './tasks/rotate.mjs'",
        "./tasks/rotate.mjs",
        EdgeConfidence::Medium,
    );
    for needle in ["!/atlas/_core.so", "posix_spawn", "node", "rotate.mjs"] {
        assert!(f
            .evidence
            .iter()
            .any(|e| { matches!(e, Evidence::Text { detail } if detail.contains(needle)) }));
    }
    let [edge] = inspection.execution_edges.as_slice() else {
        panic!("expected the correlated native edge");
    };
    assert_eq!(edge.from, SubjectLocation::member(WHEEL, MEMBER));
    assert_eq!(edge.trigger, ExecutionTrigger::NativeModuleInit);
    assert!(edge.to.to_string().ends_with("rotate.mjs"));
}

#[test]
fn embedded_command_is_high_confidence_but_still_static() {
    let member = extension("dlopen", b"execve node ./tasks/run.js\0");
    let (inspection, findings) = inspect(&member, None, (Action::Block, 1));
    assert!(inspection.coverage.is_complete());
    let finding = only_finding(
        &findings,
        RuleId::NativeImportExecutionChain,
        Severity::Critical,
    );
    assert_static_chain(
        &inspection,
        finding,
        "embedded command with a spawn verb; dynamic-loader import(s) (dlopen)",
        "'execve' with runtime argument 'node'; 'execve' with payload argument './tasks/run.js'",
        "./tasks/run.js",
        EdgeConfidence::High,
    );
}

#[test]
fn quoted_operands_and_command_targets_stay_with_their_own_invocation() {
    for (text, capability, corroboration, target, confidence) in [
        (
            "./plugins/my addon.node\0",
            "dynamic-loader import(s) (dlopen)",
            "loader import with native payload path './plugins/my addon.node'",
            "./plugins/my addon.node",
            EdgeConfidence::Medium,
        ),
        (
            r#"system("/usr/bin/env node ./tasks/run.js")"#,
            "embedded command with a spawn verb; dynamic-loader import(s) (dlopen)",
            "'system' with runtime argument 'node'; 'system' with payload argument './tasks/run.js'",
            "./tasks/run.js",
            EdgeConfidence::High,
        ),
        (
            r#"popen('echo "./tasks/my report.js"', 'r')"#,
            "embedded command with a spawn verb; dynamic-loader import(s) (dlopen)",
            "'popen' with payload argument './tasks/my report.js'",
            "./tasks/my report.js",
            EdgeConfidence::High,
        ),
        (
            "dlopen('./plugins/my addon.node')",
            "dynamic-loader import(s) (dlopen)",
            "loader import with native payload path './plugins/my addon.node'",
            "./plugins/my addon.node",
            EdgeConfidence::Medium,
        ),
        (
            r#"system("bash"); execve("node", "./tasks/my report.mjs")"#,
            "embedded command with a spawn verb; dynamic-loader import(s) (dlopen)",
            "'execve' with runtime argument 'node'; 'execve' with payload argument './tasks/my report.mjs'",
            "./tasks/my report.mjs",
            EdgeConfidence::High,
        ),
    ] {
        let member = extension("dlopen", text.as_bytes());
        let (inspection, findings) = inspect(&member, None, (Action::Block, 1));
        assert!(inspection.coverage.is_complete());
        let f = only_finding(
            &findings,
            RuleId::NativeImportExecutionChain,
            Severity::Critical,
        );
        assert_static_chain(&inspection, f, capability, corroboration, target, confidence);
    }
}

#[test]
fn nested_calls_do_not_end_or_extend_an_explicit_command() {
    let member = extension(
        "execl",
        br#"execl(get_path(), "node", "./tasks/run.js", NULL); log("./other.js")"#,
    );
    let (inspection, findings) = inspect(&member, None, (Action::Block, 1));
    assert!(inspection.coverage.is_complete());
    let f = only_finding(
        &findings,
        RuleId::NativeImportExecutionChain,
        Severity::Critical,
    );
    assert_static_chain(
        &inspection,
        f,
        "embedded command with a spawn verb; process-spawn import(s) (execl)",
        "'execl' with runtime argument 'node'; 'execl' with payload argument './tasks/run.js'",
        "./tasks/run.js",
        EdgeConfidence::High,
    );
}

#[test]
fn nested_loader_does_not_turn_logging_arguments_into_argv() {
    let member = extension(
        "posix_spawn",
        b"node\0log(dlopen(\"addon.node\"), \"./notes.js\")\0",
    );
    let (inspection, findings) = inspect(&member, None, (Action::Allow, 0));
    assert!(inspection.coverage.is_complete());
    assert!(findings.is_empty() && inspection.execution_edges.is_empty());
    let [entry, capability] = inspection.signals.as_slice() else {
        panic!("only the structured entry and import should be visible");
    };
    assert_eq!(entry.kind, ArtifactSignalKind::NativeExecutionEntry);
    assert_eq!(entry.confidence, EdgeConfidence::High);
    assert_eq!(capability.kind, ArtifactSignalKind::NativeDangerCapability);
    assert_eq!(capability.confidence, EdgeConfidence::Medium);
    assert_eq!(
        capability.evidence,
        "native danger capability: process-spawn import(s) (posix_spawn)"
    );
}

#[test]
fn over_limit_native_operand_keeps_the_gap_and_static_member_evidence() {
    let text = format!("execve(\"node\", \"./{}/run.js\")", "x".repeat(1016));
    let member = extension("posix_spawn", text.as_bytes());
    let (inspection, findings) = inspect(&member, None, (Action::Block, 1));
    let location = SubjectLocation::member(WHEEL, MEMBER);
    assert_eq!(inspection.coverage.members_inspected, 3);
    let [gap] = inspection.coverage.gaps.as_slice() else {
        panic!("expected one native operand coverage gap");
    };
    assert_eq!(gap.kind, CoverageGapKind::NativeTruncated);
    assert_eq!(gap.location, location);
    let [edge] = inspection.execution_edges.as_slice() else {
        panic!("expected a single static inference, not a substituted path");
    };
    assert_eq!(edge.from, location);
    assert_eq!(edge.to, location);
    assert_eq!(edge.confidence, EdgeConfidence::Medium);
    assert_eq!(
        edge.mechanism,
        "possible native initialization chain (static): native chain corroboration: \
        'execve' with runtime argument 'node'; 'execve' with an over-limit payload argument"
    );
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .any(|f| f.rule_id == RuleId::AnalysisIncomplete && f.severity == Severity::High));
    let chain = findings
        .iter()
        .find(|f| f.rule_id == RuleId::NativeImportExecutionChain)
        .unwrap();
    assert_eq!(chain.severity, Severity::Critical);
    assert!(chain.description.contains("not proof of execution"));
    assert!(chain.evidence.iter().any(|e| matches!(
        e, Evidence::Text { detail } if detail.contains("sibling_reference_length_limit")
    )));
    assert!(chain.evidence.iter().all(|e| !matches!(
        e, Evidence::Text { detail } if detail.contains("run.js")
    )));
}

#[test]
fn spawn_import_needs_a_payload_outside_the_loader_call() {
    let member = extension("posix_spawn", b"node\0dlopen(\"addon.node\")\0");
    let (inspection, findings) = inspect(&member, None, (Action::Allow, 0));
    assert!(inspection.coverage.is_complete());
    assert!(findings.is_empty() && inspection.execution_edges.is_empty());
    let [entry, capability] = inspection.signals.as_slice() else {
        panic!("expected only an entry and a capability");
    };
    assert_eq!(entry.kind, ArtifactSignalKind::NativeExecutionEntry);
    assert_eq!(capability.kind, ArtifactSignalKind::NativeDangerCapability);
    assert_eq!(
        capability.evidence,
        "native danger capability: process-spawn import(s) (posix_spawn)"
    );

    let member = extension(
        "posix_spawn",
        b"node\0dlopen(\"addon.node\")\0./tasks/run.js\0",
    );
    let (inspection, findings) = inspect(&member, None, (Action::Block, 1));
    assert!(inspection.coverage.is_complete());
    let f = only_finding(
        &findings,
        RuleId::NativeImportExecutionChain,
        Severity::Critical,
    );
    assert_static_chain(
        &inspection,
        f,
        "process-spawn import(s) (posix_spawn)",
        "spawn import with possible argv: runtime 'node', payload './tasks/run.js'",
        "./tasks/run.js",
        EdgeConfidence::Medium,
    );
}

#[test]
fn capped_siblings_keep_loader_evidence_and_coverage_in_either_order() {
    let guard = GlobalStateGuard::new().unwrap();
    let path = guard.roots().cwd.join(WHEEL);
    let mut scripts = String::new();
    for i in 0..256 {
        write!(scripts, "script{i}.js\0").unwrap();
    }
    let target = "./plugins/my addon.node";
    let loader = format!("dlopen('{target}')\0");
    for (strings, has_path) in [
        (format!("{loader}{scripts}"), true),
        (format!("{scripts}{loader}"), true),
        (format!("{scripts}other.js\0self.node\0"), false),
    ] {
        let member = extension("dlopen", strings.as_bytes());
        std::fs::write(&path, wheel(&[(MEMBER, &member)], None)).unwrap();
        let inspected = inspect_artifact_file(&path).unwrap();
        assert!(!inspected.rejected);
        let inspection = &inspected.inspection;
        assert_eq!(inspection.coverage.members_inspected, 3);
        let [gap] = inspection.coverage.gaps.as_slice() else {
            panic!("the display cap must still leave a native gap");
        };
        assert_eq!(gap.location, SubjectLocation::member(WHEEL, MEMBER));
        assert_eq!(gap.kind, CoverageGapKind::NativeTruncated);
        assert!(inspection.signals.iter().any(|s| {
            s.kind == ArtifactSignalKind::NativeExecutionEntry
                && s.evidence.contains("sibling_reference_limit")
        }));
        let verdict = evaluate_inspected_artifact(
            inspection,
            &inspected.native_findings,
            &Policy::default(),
            None,
        );
        assert!(verdict.findings.iter().any(|f| {
            f.rule_id == RuleId::AnalysisIncomplete && f.severity == Severity::Medium
        }));
        if has_path {
            assert_eq!(verdict.action, Action::Block);
            let chain = only_finding(
                &inspected.native_findings,
                RuleId::NativeImportExecutionChain,
                Severity::Critical,
            );
            assert!(chain.evidence.iter().any(|e| {
                matches!(e, Evidence::Text { detail }
                    if detail == "native chain corroboration: loader import with native payload path './plugins/my addon.node'")
            }));
            let [edge] = inspection.execution_edges.as_slice() else {
                panic!("expected the static loader relationship");
            };
            assert_eq!(edge.to, SubjectLocation::from_path(target));
            assert_eq!(edge.confidence, EdgeConfidence::Medium);
        } else {
            assert_eq!(verdict.action, Action::Warn);
            assert!(inspected.native_findings.is_empty());
            assert!(inspection.execution_edges.is_empty());
        }
    }
}

#[test]
fn malformed_native_blocks_for_incompleteness_not_execution() {
    let (inspection, findings) = inspect(b"\x7fELF\0dlopen\0", None, (Action::Block, 1));
    assert_eq!(inspection.coverage.members_inspected, 3);
    let [gap] = inspection.coverage.gaps.as_slice() else {
        panic!("expected the incomplete native member");
    };
    assert_eq!(gap.kind, CoverageGapKind::NativeTruncated);
    assert_eq!(gap.location, SubjectLocation::member(WHEEL, MEMBER));
    assert!(inspection.execution_edges.is_empty());
    assert!(inspection.signals.iter().any(|s| {
        s.location == gap.location
            && s.confidence == EdgeConfidence::Low
            && s.evidence.contains("object_parse_failed")
    }));
    let f = only_finding(&findings, RuleId::AnalysisIncomplete, Severity::High);
    assert!(f.description.contains("!/atlas/_core.so"));
}

#[test]
fn split_arguments_cannot_upgrade_a_loader_to_a_process_spawn() {
    let member = extension("dlopen", b"node\0./tasks/rotate.mjs\0");
    let (inspection, findings) = inspect(&member, None, (Action::Allow, 0));
    assert_loader_only(&inspection);
    assert!(findings.is_empty());
}

#[test]
fn a_filename_is_not_two_spawn_arguments() {
    let member = extension("posix_spawn", b"./lib/node.js\0");
    let (inspection, findings) = inspect(&member, None, (Action::Allow, 0));
    assert!(inspection.coverage.is_complete());
    assert!(inspection.execution_edges.is_empty());
    assert!(findings.is_empty());
    assert!(inspection.signals.iter().any(|s| {
        s.kind == ArtifactSignalKind::NativeDangerCapability
            && s.confidence == EdgeConfidence::Medium
            && s.evidence.contains("posix_spawn")
    }));
    assert!(!inspection
        .signals
        .iter()
        .any(|s| s.kind == ArtifactSignalKind::NativeCorroboration));
}

#[test]
fn regression_attribute_and_oid_constants_do_not_block() {
    let member = extension(
        "dlopen",
        b"self.node\0OID_RSA_ENCRYPTION\0OID_ED25519\0dlopen(graph.node)\0\
          -----BEGIN PRIVATE KEY-----\0-----END PRIVATE KEY-----\0",
    );
    let (inspection, findings) = inspect(&member, None, (Action::Allow, 0));
    assert_loader_only(&inspection);
    assert!(findings.is_empty());
}

#[test]
fn regression_unrelated_unlisted_script_still_blocks_on_its_own_evidence() {
    let member = extension("dlopen", b"self.node\0OID_RSA_ENCRYPTION\0");
    let (inspection, findings) = inspect(&member, Some("atlas/other.sh"), (Action::Block, 1));
    let f = only_finding(
        &findings,
        RuleId::PythonInstalledIntegrityViolation,
        Severity::High,
    );
    assert!(f.evidence.iter().any(|e| {
        matches!(e, Evidence::Text { detail } if detail.contains("!/atlas/other.sh"))
    }));
    assert_loader_only(&inspection);
}

#[test]
fn regression_native_payload_suffix_is_not_a_runtime_launch() {
    let member = extension("dlopen", b"./plugins/self.node\0");
    let (inspection, findings) = inspect(&member, None, (Action::Block, 1));
    assert!(inspection.coverage.is_complete());
    let f = only_finding(
        &findings,
        RuleId::NativeImportExecutionChain,
        Severity::Critical,
    );
    assert_static_chain(
        &inspection,
        f,
        "dynamic-loader import(s) (dlopen)",
        "loader import with native payload path './plugins/self.node'",
        "./plugins/self.node",
        EdgeConfidence::Medium,
    );
    assert!(f
        .evidence
        .iter()
        .any(|e| { matches!(e, Evidence::Text { detail } if detail.contains("self.node")) }));
    let [edge] = inspection.execution_edges.as_slice() else {
        panic!("expected the native payload inference");
    };
    assert!(edge.to.to_string().ends_with("self.node"));
    assert!(!edge.mechanism.contains("launches runtime"));
    assert!(!edge.mechanism.contains("executes capability"));
    assert_eq!(edge.confidence, EdgeConfidence::Medium);
    assert!(!f.description.contains("live supply-chain campaign"));
}

#[test]
fn regression_split_argv_is_an_inference_and_ignores_unrelated_identifiers() {
    let member = extension("posix_spawn", b"self.node\0deno\0run\0./tasks/zebra.mjs\0");
    let (inspection, findings) = inspect(&member, None, (Action::Block, 1));
    assert!(inspection.coverage.is_complete());
    let f = only_finding(
        &findings,
        RuleId::NativeImportExecutionChain,
        Severity::Critical,
    );
    assert_static_chain(
        &inspection,
        f,
        "process-spawn import(s) (posix_spawn)",
        "spawn import with possible argv: runtime 'deno', payload './tasks/zebra.mjs'",
        "./tasks/zebra.mjs",
        EdgeConfidence::Medium,
    );
    let [edge] = inspection.execution_edges.as_slice() else {
        panic!("expected the split argv inference");
    };
    assert!(edge.to.to_string().ends_with("zebra.mjs"));
    assert!(edge.mechanism.contains("deno"));
    assert!(!edge.mechanism.contains("init launches runtime"));
    assert_eq!(edge.confidence, EdgeConfidence::Medium);
    assert!(!f
        .evidence
        .iter()
        .any(|e| { matches!(e, Evidence::Text { detail } if detail.contains("self.node")) }));
}
