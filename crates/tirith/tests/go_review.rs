//! Offline compiler/reader contract. Only the three advisory IDs and event
//! shapes are from OpenSSF; all modules, requests and keys are synthetic.

use std::fs;
use std::path::Path;
use std::process::Command;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tirith_core::util::{sha256_hex, write_file_atomic_0600};

const ARTIFACT: &str = "trial.go-review";
const FIRST: &str = "MAL-2026-21125.json";
const SECOND: &str = "MAL-2026-21955.json";
const THIRD: &str = "MAL-2026-21820.json";

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let seed = Sha256::digest(b"inert Go review compiler fixture");
    let key = SigningKey::from_bytes(&seed.into());
    write_file_atomic_0600(
        &dir.path().join("test.key"),
        BASE64.encode(key.to_bytes()).as_bytes(),
    )
    .unwrap();
    fs::write(
        dir.path().join("test.pub"),
        BASE64.encode(key.verifying_key().as_bytes()),
    )
    .unwrap();
    dir
}

fn record(file: &str, module: &str, events: Value) -> Value {
    json!({
        "id": file.strip_suffix(".json").unwrap(),
        "affected": [{
            "package": {"ecosystem":"Go", "name":module},
            "ranges": [{"type":"SEMVER", "events":events}]
        }]
    })
}

fn compiler(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tirith-threatdb-compile"));
    cmd.current_dir(root).env_clear();
    cmd
}

fn build(root: &Path, output: &str, records: &[&str]) -> Command {
    let mut cmd = compiler(root);
    cmd.args(["build-go-review", "--sequence", "7"]).args([
        "--review-key-file",
        "test.key",
        "--output",
        output,
    ]);
    for record in records {
        cmd.args(["--record", record]);
    }
    cmd
}

fn query(
    root: &Path,
    source: &str,
    sequence: &str,
    module: &str,
    version: Option<&str>,
) -> Command {
    let mut cmd = compiler(root);
    cmd.args(["query-go-review", "--input", ARTIFACT])
        .args(["--source-sha256", source])
        .args(["--public-key-file", "test.pub", "--sequence", sequence])
        .args(["--module", module]);
    if let Some(version) = version {
        cmd.args(["--version", version]);
    }
    cmd
}

fn success(mut cmd: Command) -> Value {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["scope"], "go_review_only");
    report
}

fn refuse(mut cmd: Command) {
    let out = cmd.output().unwrap();
    assert!(matches!(out.status.code(), Some(1 | 2)), "{cmd:?}");
    assert!(out.stdout.is_empty(), "{cmd:?}");
}

#[test]
fn go_review_reopens_all_three_ranges_without_widening_or_registry_enumeration() {
    let dir = fixture();
    let root = dir.path();
    for (file, module, events) in [
        (
            FIRST,
            "example.invalid/One",
            json!([{"introduced":"0.2.0"}]),
        ),
        (
            SECOND,
            "example.invalid/Two",
            json!([{"introduced":"0.1.3"}]),
        ),
        (
            THIRD,
            "example.invalid/Three",
            json!([{"introduced":"0"},{"fixed":"0.1.0"}]),
        ),
    ] {
        fs::write(root.join(file), record(file, module, events).to_string()).unwrap();
    }
    let receipt = success(build(root, ARTIFACT, &[FIRST, SECOND, THIRD]));
    let reordered = success(build(root, "other.go-review", &[THIRD, FIRST, SECOND]));
    assert_eq!(receipt, reordered);
    assert_eq!(receipt["claim_count"], 3);
    assert_eq!(receipt["sequence"], 7);
    let bytes = fs::read(root.join(ARTIFACT)).unwrap();
    assert_eq!(receipt["artifact_sha256"], sha256_hex(&bytes));
    let source = receipt["source_sha256"].as_str().unwrap();
    for (module, version, expected) in [
        ("One", Some("v0.2.0-rc.1"), "no_record"),
        ("One", Some("v0.2.0"), "exact_match"),
        (
            "One",
            Some("v0.2.1-0.20260102030405-abcdefabcdef"),
            "exact_match",
        ),
        ("Two", Some("v0.1.2"), "no_record"),
        ("Two", Some("v0.1.3"), "exact_match"),
        (
            "Three",
            Some("v0.0.0-20260102030405-abcdefabcdef"),
            "exact_match",
        ),
        ("Three", Some("v0.1.0"), "no_record"),
        ("Three", None, "unresolved"),
        ("One", Some("latest"), "unresolved"),
        ("one", Some("v0.2.0"), "no_record"),
    ] {
        let path = format!("example.invalid/{module}");
        let result = success(query(root, source, "7", &path, version));
        assert_eq!(result["assessment"]["kind"], expected, "{path} {version:?}");
        if expected == "exact_match" {
            assert_eq!(result["assessment"]["all_versions_malicious"], false);
        }
    }
    assert!(!root.join("tirith-threatdb.dat").exists());
}

#[test]
fn go_review_refuses_wrong_receipts_keys_and_overwrites() {
    let dir = fixture();
    let root = dir.path();
    let module = "example.invalid/Module";
    let text = record(FIRST, module, json!([{"introduced":"0"}])).to_string();
    fs::write(root.join(FIRST), &text).unwrap();
    let receipt = success(build(root, ARTIFACT, &[FIRST]));
    let source = receipt["source_sha256"].as_str().unwrap();
    let hit = success(query(root, source, "7", module, None));
    assert_eq!(hit["assessment"]["all_versions_malicious"], true);

    // Even a whitespace-only source change must invalidate the old receipt.
    fs::write(root.join(FIRST), format!("{text}\n")).unwrap();
    let alternate = success(build(root, "changed.go-review", &[FIRST]));
    let other = alternate["source_sha256"].as_str().unwrap();
    assert_ne!(source, other);
    refuse(build(root, ARTIFACT, &[FIRST]));
    refuse(build(root, "tirith-threatdb.dat", &[FIRST]));
    assert!(!root.join("tirith-threatdb.dat").exists());
    refuse(query(root, other, "7", module, None));
    refuse(query(root, source, "8", module, None));
    refuse(query(root, source, "0", module, None));
    refuse(query(root, "invalid", "7", module, None));
    refuse(query(root, source, "7", "example.invalid//Bad", None));
    assert_eq!(success(query(root, source, "7", module, None)), hit);
    let wrong = SigningKey::from_bytes(&Sha256::digest(b"unrelated test signer").into());
    fs::write(
        root.join("test.pub"),
        BASE64.encode(wrong.verifying_key().as_bytes()),
    )
    .unwrap();
    refuse(query(root, source, "7", module, None));
}

#[test]
fn go_review_never_signs_a_partial_or_ambiguous_input_set() {
    let dir = fixture();
    let root = dir.path();
    let mut valid = record(
        FIRST,
        "example.invalid/Module",
        json!([{"introduced":"0.2.0"}]),
    );
    let mut oversized = valid.to_string().into_bytes();
    fs::write(root.join(FIRST), &oversized).unwrap();
    refuse(build(root, ARTIFACT, &[]));
    refuse(build(root, ARTIFACT, &[FIRST, FIRST]));
    let mut mixed = compiler(root);
    mixed
        .args(["--output", "legacy.dat", "--sequence", "7"])
        .args(["build-go-review", "--record", FIRST])
        .args(["--review-key-file", "test.key"]);
    refuse(mixed);
    assert!(!root.join("legacy.dat").exists());

    valid["id"] = json!("MAL-2026-21955");
    let package = json!({"ecosystem":"Go", "name":"example.invalid/X"});
    for (field, value) in [
        ("id", json!("MAL-2026-21820")),
        ("withdrawn", json!("2026-01-01T00:00:00Z")),
        ("withdrawn", Value::Null),
        ("database_specific", json!({"type":"POTENTIALLY_UNWANTED"})),
        ("database_specific", json!({"type":null})),
        ("database_specific", json!([])),
        ("affected", json!([])),
        ("affected", json!([{"package":package}])),
        ("affected", json!([[package, ["v1.0.0"]]])),
        (
            "affected",
            json!([{"package":["Go","example.invalid/X"], "versions":["v1.0.0"]}]),
        ),
        (
            "affected",
            json!([{"package":package, "versions":["v1.0.0"], "unmodeled_scope":true}]),
        ),
        (
            "affected",
            json!([{"package":package, "versions":["latest"]}]),
        ),
        (
            "affected",
            json!([
                valid["affected"][0],
                {"package":{"ecosystem":"npm","name":"x"}, "versions":["1.2.3"]}
            ]),
        ),
        (
            "affected",
            json!([{
                "package":package, "versions":["v1.0.0"],
                "ranges":[{"type":"SEMVER","events":[{"introduced":"0","fixed":null}]}]
            }]),
        ),
    ] {
        let mut invalid = valid.clone();
        invalid[field] = value;
        fs::write(root.join(SECOND), invalid.to_string()).unwrap();
        refuse(build(root, ARTIFACT, &[FIRST, SECOND]));
    }
    oversized.resize(512 * 1024 + 1, b' ');
    fs::write(root.join(FIRST), oversized).unwrap();
    refuse(build(root, ARTIFACT, &[FIRST]));
    assert!(!root.join(ARTIFACT).exists());
}

#[test]
fn go_review_registry_fetch_is_separate_from_signing_and_offline_proofs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let name = format!("osv/malicious/{FIRST}");
    let text = record(
        FIRST,
        "example.invalid/One",
        json!([{"introduced":"0.2.0"}]),
    )
    .to_string();
    fs::create_dir_all(root.join("osv/malicious")).unwrap();
    fs::write(root.join(&name), &text).unwrap();
    fs::write(root.join("LICENSE"), b"fixture terms").unwrap();
    let digest = sha256_hex(format!("{name}\0{}\0", sha256_hex(text.as_bytes())).as_bytes());
    let identity = json!({
        "commit": "a".repeat(40), "root_tree": "b".repeat(40),
        "files": 1, "bytes": text.len(), "content_sha256": digest,
        "license_sha256": sha256_hex(b"fixture terms"),
    })
    .to_string();
    fs::write(root.join("pin.json"), &identity).unwrap();
    let pin = sha256_hex(identity.as_bytes());
    let source = [
        "--ossf",
        ".",
        "--identity",
        "pin.json",
        "--identity-sha256",
        &pin,
    ];
    let fetch = |prefix: &[&str]| {
        let mut cmd = compiler(root);
        cmd.args(prefix)
            .arg("fetch-go-review-registry")
            .args(source)
            .args(["--output", "review.json"]);
        cmd
    };
    refuse(fetch(&["--sign-key-env", "NOT_A_CREDENTIAL"]));
    refuse(fetch(&["--sign-key-file", "unused"]));
    assert!(!root.join("review.json").exists());
    // No package other than Go: the exact request set is empty. An empty
    // schema-2 snapshot is not a substitute for any of the five trial proofs.
    let out = fetch(&[]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["status"], "retained");
    assert_eq!(report["network"], false);
    assert_eq!(report["release_eligible"], false);
    let bytes = fs::read(root.join("review.json")).unwrap();
    let snapshot: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(snapshot["ossf_commit"], "a".repeat(40));
    assert_eq!(snapshot["packages"], json!([]));
    let hash = sha256_hex(&bytes);
    let offline = compiler(root)
        .arg("inventory-go-review")
        .args(source)
        .args([
            "--registry-snapshots",
            "review.json",
            "--registry-sha256",
            &hash,
        ])
        .output()
        .unwrap();
    assert_eq!(offline.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&offline.stdout).unwrap();
    assert_eq!(report["registry"]["status"], "consumed");
    assert_eq!(report["reason"], "missing_trial_proofs");
    assert!(!root.join("tirith-threatdb.dat").exists());
}

#[test]
fn go_review_enforces_the_aggregate_budget_across_valid_records() {
    let dir = fixture();
    let root = dir.path();
    let names: Vec<_> = (1..=9).map(|n| format!("MAL-2099-{n:04}.json")).collect();
    let mut body = Vec::new();
    for name in &names {
        let mut input = record(name, "example.invalid/X", json!([{"introduced":"1.0.0"}]));
        input["database_specific"] = json!({"type":"MALWARE"});
        body.clear();
        serde_json::to_writer(&mut body, &input).unwrap();
        body.resize(512 * 1024, b' ');
        fs::write(root.join(name), &body).unwrap();
    }
    let files: Vec<_> = names.iter().map(String::as_str).collect();
    refuse(build(root, ARTIFACT, &files));
    assert!(!root.join(ARTIFACT).exists());
    let receipt = success(build(root, ARTIFACT, &files[..8]));
    assert_eq!(receipt["claim_count"], 8);
}
