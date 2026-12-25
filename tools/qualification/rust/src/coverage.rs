//! Read-only join, not a ledger validator or a release gate. Pin the unchanged
//! security-evidence-index.py output at --source-sha. Without a reviewed mapping
//! every source (including every alias) is an explicit gap.
//!
//! Two separate, externally pinned JSON controls, outside --evidence:
//! * Expectations {schema_version:1, header:Header, sources:[{source:Source,
//!   cases:[Case]}]}. Include each owning link once; [] means unbound. Claim
//!   IDs come from review, not from the index's lossy surface projection.
//! * Observations {schema_version:1, expectations_sha256, records:[Record]}.
//!   This is the trusted collector's sanitized handoff after native verification,
//!   not a candidate's self-report. Repeat the subject and exact source/case on
//!   each record. evidence_digest hashes the original retained bytes, not JSON
//!   reserialization. Missing rows need no fabricated record or digest.

use crate::input;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const MAX_CONTROL: usize = 8 << 20;
const MAX_CASES: usize = 4096;
const MAX_STREAM: usize = 64 << 20;
const MAX_TOTAL: usize = 256 << 20;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Historical index from the selected committed source.
    #[arg(long)]
    history: PathBuf,
    #[arg(long)]
    history_sha256: String,
    #[arg(long)]
    source_sha: String,
    /// Independently reviewed crosswalk, not derived from observations.
    #[arg(long, requires_all = ["expectations_sha256", "inventory"])]
    expectations: Option<PathBuf>,
    #[arg(long, requires = "expectations")]
    expectations_sha256: Option<String>,
    /// Reviewed security-contracts.toml bytes referenced by the crosswalk.
    #[arg(long, requires = "expectations")]
    inventory: Option<PathBuf>,
    /// Independently authenticated collector index for this attempt.
    #[arg(long, requires_all = ["expectations", "observations_sha256", "evidence"])]
    observations: Option<PathBuf>,
    #[arg(long, requires = "observations")]
    observations_sha256: Option<String>,
    /// Fresh, immutable download directory, never a source of controls.
    #[arg(long, requires = "observations")]
    evidence: Option<PathBuf>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Header {
    reviewed_base_sha: String,
    candidate_sha: String,
    subject_tree_hash: String,
    workflow_sha: String,
    scope: String,
    historical_index_sha256: String,
    inventory_version: u32,
    inventory_sha256: String,
    run_id: String,
    attempt: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Source {
    ledger: String,
    source_id: String,
    canonical_root_id: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
struct Key {
    claim_id: Option<String>,
    consumer: String,
    item_id: String,
    case_id: String,
    platform: String,
    mode: String,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Case {
    key: Key,
    fix_revision: String,
    v_tags: Vec<String>,
    toolchain_sha256: String,
    binary_sha256: String,
    harness_sha256: String,
    evidence_location: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    source: Source,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expectations {
    schema_version: u8,
    header: Header,
    sources: Vec<Mapping>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observations {
    schema_version: u8,
    expectations_sha256: String,
    records: Vec<Record>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    header: Header,
    source_sha: String,
    source: Source,
    case: Case,
    status: String,
    reason: String,
    evidence_digest: Option<String>,
}

fn id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text.as_bytes()[0].is_ascii_alphanumeric()
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        && !text.ends_with('.')
}

fn numbered(text: &str, prefixes: &[&str], width: usize) -> bool {
    text.rsplit_once('-').is_some_and(|(prefix, n)| {
        prefixes.contains(&prefix)
            && n.len() == width
            && n.bytes().all(|c| c.is_ascii_digit())
            && n.bytes().any(|c| c != b'0')
    })
}

// Only project the ownership edges. Historical labels, attempts, holds and
// coarse module names cannot supply a case, consumer, disposition or result.
fn project(index: &Value, ledger: &str, links: &mut BTreeSet<Source>) -> Result<Value, String> {
    let group = &index["historical"][ledger];
    let sources = group["sources"]
        .as_object()
        .ok_or("missing historical sources")?;
    if sources.is_empty() || sources.len() > 1024 {
        return Err("invalid historical source count".into());
    }
    let mut roots = BTreeSet::new();
    let mut owners = BTreeSet::new();
    let mut aliases = 0_usize;
    let mut actions = 0_usize;
    for (source, row) in sources {
        let root = row["canonical_root_id"]
            .as_str()
            .ok_or("missing historical root")?;
        let valid = if ledger == "remediation" {
            let alias = row["mapping_type"] == "exact_duplicate";
            aliases += usize::from(alias);
            numbered(source, &["STACK", "ADDENDUM", "ADDITIONAL", "ORIGINAL"], 3)
                && numbered(root, &["TIRITH-SEC"], 4)
                && (alias || (row["mapping_type"] == "related" && owners.insert(root)))
                && group["roots"][root]["fix_commits"].is_array()
        } else {
            let alias = row["status"] == "duplicate";
            aliases += usize::from(alias);
            actions += usize::from(row["status"] == "action");
            numbered(source, &["pr172", "pr173", "repo"], 4)
                && if alias {
                    source != root
                        && sources
                            .get(root)
                            .is_some_and(|owner| owner["status"] == "action")
                } else {
                    source == root
                        && matches!(row["status"].as_str(), Some("action" | "hold" | "closed"))
                }
        };
        if !valid {
            return Err("invalid historical source or ownership link".into());
        }
        roots.insert(root);
        links.insert(Source {
            ledger: ledger.into(),
            source_id: source.clone(),
            canonical_root_id: root.into(),
        });
    }
    let measures = &group["measures"];
    if measures["source_records"] != sources.len()
        || measures["canonical_roots"] != roots.len()
        || roots.len() + aliases != sources.len()
        || (ledger == "remediation"
            && group["roots"].as_object().map(|r| r.len()) != Some(roots.len()))
        || (ledger == "deepsec" && measures["reviewed_obligations"] != actions)
    {
        return Err("inconsistent historical coverage counts".into());
    }
    let mut summary =
        json!({"source_records":sources.len(),"canonical_roots":roots.len(),"aliases":aliases});
    if ledger == "deepsec" {
        summary["reviewed_obligations"] = json!(actions);
    }
    Ok(summary)
}

fn control<T: DeserializeOwned>(path: &Path, pin: &str) -> Result<T, String> {
    serde_json::from_value(input::pinned_json(path, pin, MAX_CONTROL)?)
        .map_err(|_| "invalid coverage control schema".into())
}

fn check_header(h: &Header, args: &Args, inventory: &Path) -> Result<(), String> {
    #[derive(Deserialize)]
    struct Inventory {
        schema_version: u8,
        inventory_version: u32,
    }
    if !input::valid_sha(&h.reviewed_base_sha, 40)
        || h.candidate_sha != args.source_sha
        || h.workflow_sha != h.candidate_sha
        || !input::valid_sha(&h.subject_tree_hash, 64)
        || !id(&h.scope)
        || h.historical_index_sha256 != args.history_sha256
        || input::run_number(&h.run_id).is_none()
        || input::run_number(&h.attempt).is_none()
    {
        return Err("invalid reviewed coverage subject".into());
    }
    let bytes = input::pinned_bytes(inventory, &h.inventory_sha256, 1 << 20)?;
    let parsed: Inventory =
        toml::from_str(std::str::from_utf8(&bytes).map_err(|_| "invalid inventory")?)
            .map_err(|_| "invalid inventory")?;
    if parsed.schema_version != 1
        || h.inventory_version == 0
        || parsed.inventory_version != h.inventory_version
    {
        return Err("wrong reviewed inventory version".into());
    }
    Ok(())
}

fn valid_case(index: &Value, source: &Source, case: &Case) -> bool {
    let key = &case.key;
    if !input::valid_sha(&case.fix_revision, 40) {
        return false;
    }
    let bound = if source.ledger == "remediation" {
        key.claim_id.as_deref().is_some_and(|s| {
            (1..=64).contains(&s.len())
                && s.as_bytes()[0].is_ascii_lowercase()
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        }) && index["historical"]["remediation"]["roots"][&source.canonical_root_id]["fix_commits"]
            .as_array()
            .is_some_and(|fixes| {
                fixes.len() <= MAX_CASES && fixes.iter().any(|f| f == case.fix_revision.as_str())
            })
    } else {
        key.claim_id.is_none()
    };
    bound
        && [
            &key.item_id,
            &key.case_id,
            &key.consumer,
            &key.platform,
            &key.mode,
        ]
        .into_iter()
        .all(|s| id(s))
        && [
            &case.binary_sha256,
            &case.harness_sha256,
            &case.toolchain_sha256,
        ]
        .into_iter()
        .all(|s| input::valid_sha(s, 64))
        && case.v_tags.last().is_some_and(|tag| tag != "V0")
        && case.v_tags.windows(2).all(|pair| pair[0] < pair[1])
        && case
            .v_tags
            .iter()
            .all(|tag| matches!(tag.as_str(), "V0" | "V1" | "V2" | "V3" | "V4" | "V5"))
        && case.evidence_location.len() <= 256
        && case.evidence_location.split('/').all(id)
}

fn verify_streams(root: &Path, records: &[Record]) -> Result<(), String> {
    let mut remaining = MAX_TOTAL;
    let mut seen = BTreeMap::new();
    for row in records {
        if !id(&row.reason)
            || !matches!(
                row.status.as_str(),
                "passed"
                    | "failed"
                    | "skipped"
                    | "unsupported"
                    | "incomplete"
                    | "missing_evidence"
                    | "inconclusive"
            )
        {
            return Err("invalid observation outcome".into());
        }
        if row.status == "missing_evidence" && row.evidence_digest.is_none() {
            continue;
        }
        let digest = row
            .evidence_digest
            .as_deref()
            .ok_or("missing evidence digest")?;
        if row.status == "missing_evidence" || !input::valid_sha(digest, 64) {
            return Err("invalid evidence digest".into());
        }
        // A reviewed transcript may carry several explicit cases. Read its
        // bytes once and refuse conflicting pins even across alias records.
        let location = &row.case.evidence_location;
        if let Some(previous) = seen.insert(location, digest) {
            if previous != digest {
                return Err("conflicting stream digests".into());
            }
            continue;
        }
        let bytes = input::read(root, Path::new(location), remaining.min(MAX_STREAM))?;
        if bytes.is_empty() || input::sha256(&bytes) != digest {
            return Err("retained evidence digest mismatch".into());
        }
        remaining -= bytes.len();
    }
    Ok(())
}

pub(crate) fn run(args: Args) -> Result<Value, String> {
    if let Some(root) = &args.evidence {
        let root = root
            .canonicalize()
            .map_err(|_| "invalid evidence directory")?;
        for path in [
            Some(&args.history),
            args.expectations.as_ref(),
            args.inventory.as_ref(),
            args.observations.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if path
                .canonicalize()
                .map_err(|_| "invalid control path")?
                .starts_with(&root)
            {
                return Err("coverage controls must be external".into());
            }
        }
    }
    let index = input::pinned_json(&args.history, &args.history_sha256, MAX_CONTROL)?;
    let inputs = &index["input_sha256"];
    if index.as_object().map(|m| m.len()) != Some(6)
        || !index["current"].is_object()
        || index["historical"].as_object().map(|m| m.len()) != Some(2)
        || !input::valid_sha(&args.source_sha, 40)
        || index["source_sha"] != args.source_sha
        || index["schema_version"] != 1
        || index["scope"] != "historical_ledgers_only"
        || inputs.as_object().map(|m| m.len()) != Some(5)
        || ![
            "Cargo.toml",
            "docs/security/remediation/source-index.json",
            "docs/security/remediation/findings.json",
            "docs/security/deepsec-remediation/ledger-manifest.json",
            "docs/security/deepsec-remediation/remediation-map.json",
        ]
        .iter()
        .all(|path| {
            inputs[*path]
                .as_str()
                .is_some_and(|s| input::valid_sha(s, 64))
        })
    {
        return Err("wrong historical index or source".into());
    }
    let mut links = BTreeSet::new();
    let remediation = project(&index, "remediation", &mut links)?;
    let deepsec = project(&index, "deepsec", &mut links)?;
    let mut mappings = BTreeMap::new();
    let header = match (
        &args.expectations,
        &args.expectations_sha256,
        &args.inventory,
    ) {
        (None, None, None) => None,
        (Some(path), Some(pin), Some(inventory)) => {
            let expected: Expectations = control(path, pin)?;
            check_header(&expected.header, &args, inventory)?;
            if expected.schema_version != 1 || expected.sources.len() != links.len() {
                return Err("wrong coverage schema or source set".into());
            }
            for mapping in expected.sources {
                if !links.contains(&mapping.source)
                    || mappings.insert(mapping.source, mapping.cases).is_some()
                {
                    return Err("unknown or duplicate historical mapping".into());
                }
            }
            Some(expected.header)
        }
        _ => return Err("incomplete coverage controls".into()),
    };
    let records = match (
        &args.observations,
        &args.observations_sha256,
        &args.evidence,
    ) {
        (None, None, None) => Vec::new(),
        (Some(path), Some(pin), Some(_)) => {
            let observed: Observations = control(path, pin)?;
            if observed.schema_version != 1
                || observed.records.len() > MAX_CASES
                || Some(&observed.expectations_sha256) != args.expectations_sha256.as_ref()
            {
                return Err("wrong observations scope".into());
            }
            observed.records
        }
        _ => return Err("incomplete observation controls".into()),
    };
    let mut received = BTreeMap::new();
    for row in &records {
        if Some(&row.header) != header.as_ref()
            || row.source_sha != args.source_sha
            || received.insert((&row.source, &row.case.key), row).is_some()
        {
            return Err("mixed subjects or duplicate observation".into());
        }
    }
    let mut gaps = Vec::new();
    let mut required = 0;
    let mut passed = 0;
    for source in &links {
        let cases = mappings.get(source).map(Vec::as_slice).unwrap_or_default();
        if cases.is_empty() {
            gaps.push(
                json!({"source":source,"status":"missing_evidence","reason":"unbound_source"}),
            );
        }
        let mut seen = BTreeSet::new();
        for case in cases {
            required += 1;
            if required > MAX_CASES || !seen.insert(&case.key) || !valid_case(&index, source, case)
            {
                return Err("invalid or duplicate expected case".into());
            }
            let (status, reason) = match received.remove(&(source, &case.key)) {
                None => ("missing_evidence", "missing_case"),
                Some(row) if &row.case != case => return Err("wrong case binding".into()),
                Some(row) if row.status == "passed" => {
                    passed += 1;
                    continue;
                }
                Some(row) => (row.status.as_str(), "required_case_not_passed"),
            };
            gaps.push(json!({"source":source,"key":case.key,"status":status,"reason":reason}));
        }
    }
    if !received.is_empty() {
        return Err("unexpected coverage record".into());
    }
    if let Some(root) = &args.evidence {
        verify_streams(root, &records)?;
    }
    Ok(json!({
        "schema_version":1,"check":"historical_coverage_only",
        "status":if gaps.is_empty() {"passed"} else {"incomplete"},
        "source_sha":args.source_sha,"historical_index_sha256":args.history_sha256,
        "expectations_sha256":args.expectations_sha256,"observations_sha256":args.observations_sha256,
        "header":header,"remediation":remediation,"deepsec":deepsec,
        "required_cases":required,"observed_cases":records.len(),"passed_cases":passed,"gaps":gaps
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    const INVENTORY: &[u8] = b"schema_version = 1\ninventory_version = 4\n";
    const STREAM: &[u8] = b"direct: passed\nconsumer: passed\n";
    const ROOT: &str = "TIRITH-SEC-0901";

    // Deliberately overlapping case names and a shared native transcript.
    // Neither a primary source nor a different ledger can fill an alias gap.
    struct Fixture {
        dir: TempDir,
        history: Value,
        expected: Value,
        rows: Vec<Value>,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join("download")).unwrap();
            fs::write(dir.path().join("download/native.log"), STREAM).unwrap();
            fs::write(dir.path().join("inventory.toml"), INVENTORY).unwrap();
            let sha = "1".repeat(40);
            let fix = "2".repeat(40);
            let pin = input::sha256(b"reviewed input");
            let history = json!({
                "schema_version":1,"scope":"historical_ledgers_only","source_sha":sha,
                "input_sha256":{
                    "Cargo.toml":pin,"docs/security/remediation/source-index.json":pin,
                    "docs/security/remediation/findings.json":pin,
                    "docs/security/deepsec-remediation/ledger-manifest.json":pin,
                    "docs/security/deepsec-remediation/remediation-map.json":pin
                },
                "historical":{
                    "remediation":{
                        "sources":{
                            "STACK-901":{"canonical_root_id":ROOT,"mapping_type":"related"},
                            "ORIGINAL-901":{"canonical_root_id":ROOT,"mapping_type":"exact_duplicate"}
                        },
                        "roots":{(ROOT):{"fix_commits":[fix],"attempts":[{"result":"passed"}]}},
                        "measures":{"source_records":2,"canonical_roots":1}
                    },
                    "deepsec":{
                        "sources":{
                            "repo-0901":{"canonical_root_id":"repo-0901","status":"action"},
                            "pr173-0901":{"canonical_root_id":"repo-0901","status":"duplicate"}
                        },
                        "measures":{"source_records":2,"canonical_roots":1,"reviewed_obligations":1}
                    }
                },
                "current":{"exact_head_attempt_results":{},"release_candidate_gate":"skipped"}
            });
            let header = json!({
                "reviewed_base_sha":"3".repeat(40),"candidate_sha":sha,"workflow_sha":sha,
                "subject_tree_hash":input::sha256(b"subject"),"scope":"consumer-regressions",
                "historical_index_sha256":input::sha256(&serde_json::to_vec(&history).unwrap()),
                "inventory_version":4,"inventory_sha256":input::sha256(INVENTORY),
                "run_id":"41","attempt":"2"
            });
            let mut mappings = Vec::new();
            let mut rows = Vec::new();
            for (ledger, source_id, root) in [
                ("remediation", "STACK-901", ROOT),
                ("remediation", "ORIGINAL-901", ROOT),
                ("deepsec", "repo-0901", "repo-0901"),
                ("deepsec", "pr173-0901", "repo-0901"),
            ] {
                let source =
                    json!({"ledger":ledger,"source_id":source_id,"canonical_root_id":root});
                let case = json!({
                    "key":{"claim_id":(ledger == "remediation").then_some("main"),"consumer":"cli.check",
                        "item_id":"INV-01","case_id":"verdict_matrix","platform":"linux","mode":"libtest"},
                    "v_tags":["V1"],"fix_revision":fix,"evidence_location":"native.log",
                    "toolchain_sha256":input::sha256(b"toolchain"),"binary_sha256":input::sha256(b"binary"),
                    "harness_sha256":input::sha256(b"harness")
                });
                mappings.push(json!({"source":source,"cases":[case]}));
                rows.push(
                    json!({"header":header,"source_sha":sha,"source":source,"case":case,
                    "status":"passed","reason":"ok","evidence_digest":input::sha256(STREAM)}),
                );
            }
            let expected = json!({"schema_version":1,"header":header,"sources":mappings});
            Self {
                dir,
                history,
                expected,
                rows,
            }
        }

        fn args(&self) -> Args {
            let dir = self.dir.path().canonicalize().unwrap();
            let pin = |path: &str, value: &Value| {
                let bytes = serde_json::to_vec(value).unwrap();
                fs::write(dir.join(path), &bytes).unwrap();
                input::sha256(&bytes)
            };
            let expectations_sha256 = pin("review.json", &self.expected);
            let observations = json!({"schema_version":1,"expectations_sha256":expectations_sha256,"records":self.rows});
            Args {
                history: dir.join("history.json"),
                history_sha256: pin("history.json", &self.history),
                source_sha: "1".repeat(40),
                expectations: Some(dir.join("review.json")),
                expectations_sha256: Some(expectations_sha256),
                inventory: Some(dir.join("inventory.toml")),
                observations: Some(dir.join("observations.json")),
                observations_sha256: Some(pin("observations.json", &observations)),
                evidence: Some(dir.join("download")),
            }
        }
    }

    #[test]
    fn no_review_or_current_attempt_is_explicitly_incomplete() {
        let mut f = Fixture::new();
        f.history["historical"]["remediation"]["roots"][ROOT]["fix_commits"] = json!([]);
        let mut args = f.args();
        args.expectations = None;
        args.expectations_sha256 = None;
        args.inventory = None;
        args.observations = None;
        args.observations_sha256 = None;
        args.evidence = None;
        let out = run(args).unwrap();
        assert_eq!(out["status"], "incomplete");
        assert_eq!(
            out["remediation"],
            json!({"source_records":2,"canonical_roots":1,"aliases":1})
        );
        assert_eq!(out["deepsec"]["reviewed_obligations"], 1);
        assert_eq!(out["passed_cases"], 0);
        let gaps = out["gaps"].as_array().unwrap();
        assert_eq!(gaps.len(), 4);
        assert!(gaps.iter().all(|gap| gap["status"] == "missing_evidence"
            && gap["reason"] == "unbound_source"
            && gap.get("evidence_digest").is_none()));
    }

    #[test]
    fn exact_source_case_join_never_inherits_a_pass() {
        let mut f = Fixture::new();
        f.rows.reverse();
        let out = run(f.args()).unwrap();
        assert_eq!(out["status"], "passed");
        assert_eq!(out["passed_cases"], 4);
        let alias = f.rows.remove(0);
        let out = run(f.args()).unwrap();
        assert_eq!(out["status"], "incomplete");
        assert_eq!(
            out["gaps"],
            json!([{"source":alias["source"],"key":alias["case"]["key"],
            "status":"missing_evidence","reason":"missing_case"}])
        );
        f.rows.clear();
        let out = run(f.args()).unwrap();
        assert_eq!(out["status"], "incomplete");
        assert_eq!(out["passed_cases"], 0);
        assert_eq!(out["gaps"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn empty_ledgers_cannot_make_an_empty_join_pass() {
        let mut f = Fixture::new();
        f.history["historical"] = json!({
            "remediation":{"sources":{},"roots":{},
                "measures":{"source_records":0,"canonical_roots":0}},
            "deepsec":{"sources":{},
                "measures":{"source_records":0,"canonical_roots":0,"reviewed_obligations":0}}
        });
        f.expected["header"]["historical_index_sha256"] =
            json!(input::sha256(&serde_json::to_vec(&f.history).unwrap()));
        f.expected["sources"] = json!([]);
        f.rows.clear();
        assert!(run(f.args()).is_err());
    }

    #[test]
    fn coverage_requires_canonical_run_and_attempt_ids() {
        let mut f = Fixture::new();
        f.rows.clear();
        for field in ["run_id", "attempt"] {
            for invalid in ["", "0", "01", "+1", "1 ", "9223372036854775808"] {
                f.expected["header"][field] = json!(invalid);
                assert!(run(f.args()).is_err(), "{field}: {invalid}");
            }
            f.expected["header"][field] = json!("9223372036854775807");
            assert_eq!(run(f.args()).unwrap()["status"], "incomplete");
        }
    }

    #[test]
    fn non_passes_and_absent_artifacts_are_not_credit() {
        let mut f = Fixture::new();
        for status in [
            "failed",
            "skipped",
            "unsupported",
            "incomplete",
            "inconclusive",
            "missing_evidence",
        ] {
            f.rows[2]["status"] = json!(status);
            f.rows[2]["reason"] = json!("unqualified");
            if status == "missing_evidence" {
                assert!(run(f.args()).is_err());
                f.rows[2].as_object_mut().unwrap().remove("evidence_digest");
            }
            let out = run(f.args()).unwrap();
            assert_eq!(out["status"], "incomplete");
            assert_eq!(out["gaps"][0]["status"], status);
            assert_eq!(out["passed_cases"], 3);
        }
    }

    #[test]
    fn one_wrong_attempt_subject_or_digest_refuses_the_join() {
        for (field, wrong) in [
            ("/header/attempt", "1".into()),
            ("/header/run_id", "42".into()),
            ("/source_sha", "4".repeat(40)),
            ("/header/subject_tree_hash", "5".repeat(64)),
            ("/header/workflow_sha", "6".repeat(40)),
            ("/case/binary_sha256", "7".repeat(64)),
            ("/case/harness_sha256", "8".repeat(64)),
            ("/case/toolchain_sha256", "9".repeat(64)),
            ("/evidence_digest", "d".repeat(64)),
            ("/case/fix_revision", "a".repeat(40)),
        ] {
            let mut f = Fixture::new();
            *f.rows[3].pointer_mut(field).unwrap() = json!(wrong);
            assert!(run(f.args()).is_err(), "{field}");
        }
        let f = Fixture::new();
        let mut args = f.args();
        args.source_sha = "a".repeat(40);
        assert!(run(args).is_err());
        fs::write(f.dir.path().join("download/native.log"), b"other attempt").unwrap();
        assert!(run(f.args()).is_err());
    }

    #[test]
    fn aliases_unknown_keys_and_duplicate_rows_are_checked_exactly() {
        let mut f = Fixture::new();
        f.expected["sources"].as_array_mut().unwrap().remove(1);
        f.rows.remove(1);
        assert!(run(f.args()).is_err());

        let mut f = Fixture::new();
        f.expected["sources"][1] = f.expected["sources"][0].clone();
        assert!(run(f.args()).is_err());
        let mut f = Fixture::new();
        f.rows[2]["source"]["ledger"] = json!("remediation");
        assert!(run(f.args()).is_err());
        let mut f = Fixture::new();
        f.rows[2]["case"]["key"]["extra"] = json!("ignored");
        assert!(run(f.args()).is_err());
        let mut f = Fixture::new();
        f.rows.push(f.rows[1].clone());
        assert!(run(f.args()).is_err());
    }

    #[test]
    fn bare_relative_and_absolute_inventories_bind_the_same_bytes() {
        // Keep the process cwd unchanged, and close the writer before the
        // reader takes a non-write-sharing handle on Windows.
        let inventory = tempfile::Builder::new()
            .prefix("inventory-")
            .suffix(".toml")
            .tempfile_in(".")
            .unwrap()
            .into_temp_path();
        fs::write(&inventory, INVENTORY).unwrap();
        let name = inventory.file_name().unwrap();
        let f = Fixture::new();
        for path in [
            PathBuf::from(name),
            Path::new(".").join(name),
            inventory.canonicalize().unwrap(),
        ] {
            let mut args = f.args();
            args.inventory = Some(path);
            let report = run(args).unwrap();
            assert_eq!(report["status"], "passed");
            assert_eq!(report["passed_cases"], 4);
        }
    }

    #[test]
    fn reviewed_pins_and_safe_locators_are_required() {
        let f = Fixture::new();
        let mut args = f.args();
        args.expectations_sha256 = Some("b".repeat(64));
        assert!(run(args).is_err());
        let mut args = f.args();
        args.evidence = Some(f.dir.path().canonicalize().unwrap());
        assert!(run(args).is_err());
        let mut args = f.args();
        args.inventory = Some(f.dir.path().join("download/../inventory.toml"));
        assert!(run(args).is_err());
        fs::write(
            f.dir.path().join("inventory.toml"),
            b"inventory_version = 4\n",
        )
        .unwrap();
        assert!(run(f.args()).is_err());

        for (field, value) in [
            ("/key/claim_id", json!("main\n")),
            ("/key/case_id", json!(" ")),
            ("/key/consumer", json!("../unreviewed")),
            ("/v_tags", json!(["V0"])),
            ("/fix_revision", json!("a".repeat(40))),
            ("/evidence_location", json!("../inventory.toml")),
        ] {
            let mut f = Fixture::new();
            *f.expected["sources"][0]["cases"][0]
                .pointer_mut(field)
                .unwrap() = value.clone();
            *f.rows[0]["case"].pointer_mut(field).unwrap() = value;
            assert!(run(f.args()).is_err(), "{field}");
        }
    }
}
