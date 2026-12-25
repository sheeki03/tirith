//! Offline replay of one reviewed `check-security-contracts.py` decisions directory.
//! The control is the independently selected security binding, not a projection
//! made from the download. The index pin comes separately from the collector.

use crate::input;
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Immutable decisions directory containing index.json and its five witnesses.
    #[arg(long)]
    evidence: PathBuf,
    /// Independent JSON outside the download: schema_version=1, scope=decisions,
    /// review_state=reviewed, source_sha, version, lock_sha256, platform, target,
    /// toolchain, workflow_sha, run_id and run_attempt (decimal strings),
    /// harness_sha256 and inputs (inventory_version, inventory_sha256,
    /// base_inventory_sha256, checker_sha256, binary_sha256, runner_sha256,
    /// snapshot_sha256, mutations_sha256).
    #[arg(long)]
    control: PathBuf,
    /// Trusted SHA-256 of the independent control bytes.
    #[arg(long)]
    control_sha256: String,
    /// Trusted SHA-256 of decisions/index.json, not of the archive.
    #[arg(long)]
    index_sha256: String,
}

const MAX_BYTES: usize = 512 * 1024;

#[derive(Clone, Copy)]
struct Decision {
    name: &'static str,
    item: &'static str,
    count: u64,
}

const VERDICT: Decision = Decision {
    name: "verdict_matrix",
    item: "INV-01",
    count: 124,
};
const APPROVAL: Decision = Decision {
    name: "approval_composition",
    item: "INV-03",
    count: 144,
};
// In producer index order, not discovered from the listing or supplied records.
const DECISIONS: [Decision; 4] = [
    VERDICT,
    Decision {
        name: "late_evidence_order",
        item: "INV-01",
        count: 12,
    },
    Decision {
        name: "repo_policy_tightening",
        item: "INV-02",
        count: 36,
    },
    APPROVAL,
];
const MUTANTS: [(&str, Decision, &str); 4] = [
    ("block_downgrade", VERDICT, "contract: verdict_matrix"),
    ("warn_ack_tie", VERDICT, "contract: verdict_matrix"),
    ("fallback", APPROVAL, "contract: approval_composition apply"),
    ("timeout", APPROVAL, "contract: approval_composition apply"),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Control<'a> {
    schema_version: u8,
    scope: &'a str,
    review_state: &'a str,
    source_sha: &'a str,
    version: &'a str,
    lock_sha256: &'a str,
    platform: &'a str,
    target: &'a str,
    toolchain: &'a str,
    workflow_sha: &'a str,
    run_id: &'a str,
    run_attempt: &'a str,
    harness_sha256: &'a str,
    #[serde(borrow)]
    inputs: Pins<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins<'a> {
    inventory_version: i64,
    inventory_sha256: &'a str,
    base_inventory_sha256: &'a str,
    checker_sha256: &'a str,
    binary_sha256: &'a str,
    runner_sha256: &'a str,
    snapshot_sha256: &'a str,
    mutations_sha256: &'a str,
}

#[derive(Debug, Eq, PartialEq)]
enum Refusal {
    Control,
    Evidence,
    Extra,
    Missing,
    Index,
    Identity,
    WrongCase,
    Skipped,
    Unqualified,
    Mutation,
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn text(s: &str) -> bool {
    (1..=1024).contains(&s.len()) && s.trim() == s && s.bytes().all(|b| (32..=126).contains(&b))
}

fn toolchain(s: &str) -> bool {
    let Some(version) = s.strip_prefix("rustc ") else {
        return false;
    };
    let mut parts = version.splitn(3, '.');
    text(s)
        && parts.next().is_some_and(digits)
        && parts.next().is_some_and(digits)
        && parts
            .next()
            .and_then(|patch| patch.as_bytes().first())
            .is_some_and(u8::is_ascii_digit)
}

impl Control<'_> {
    // The image is separate: direct observations use the pinned harness binary,
    // but each mutation record must instead name its own distinct killed image.
    fn common_subject(&self) -> Result<Value, Refusal> {
        let pins = &self.inputs;
        if self.schema_version != 1
            || self.scope != "decisions"
            || self.review_state != "reviewed"
            || self.platform != self.target
            || !toolchain(self.toolchain)
            || !text(self.version)
            || pins.inventory_version < 2
            || !input::valid_sha(self.source_sha, 40)
            || !input::valid_sha(self.workflow_sha, 40)
            || ![
                self.lock_sha256,
                self.harness_sha256,
                pins.inventory_sha256,
                pins.base_inventory_sha256,
                pins.checker_sha256,
                pins.binary_sha256,
                pins.runner_sha256,
                pins.snapshot_sha256,
                pins.mutations_sha256,
            ]
            .iter()
            .all(|pin| input::valid_sha(pin, 64))
        {
            return Err(Refusal::Control);
        }
        let run_id = input::run_number(self.run_id).ok_or(Refusal::Control)?;
        let run_attempt = input::run_number(self.run_attempt).ok_or(Refusal::Control)?;
        match self.platform {
            "x86_64-unknown-linux-gnu"
            | "aarch64-unknown-linux-gnu"
            | "aarch64-unknown-linux-musl"
            | "aarch64-apple-darwin"
            | "x86_64-apple-darwin" => {}
            "x86_64-pc-windows-msvc" => return Err(Refusal::Unqualified),
            _ => return Err(Refusal::Control),
        }
        Ok(json!({
            "scope": "decisions", "review_state": "reviewed", "source_sha": self.source_sha,
            "workflow_sha": self.workflow_sha, "run_id": run_id, "run_attempt": run_attempt,
            "platform": self.platform, "toolchain": self.toolchain, "version": self.version,
            "lock_sha256": self.lock_sha256, "harness_sha256": self.harness_sha256,
            "inventory_version": pins.inventory_version, "inventory_sha256": pins.inventory_sha256,
            "base_inventory_sha256": pins.base_inventory_sha256, "checker_sha256": pins.checker_sha256
        }))
    }
}

fn directory(root: &Path) -> Result<(), Refusal> {
    let info = root.symlink_metadata().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Refusal::Missing,
        _ => Refusal::Evidence,
    })?;
    if !info.is_dir() {
        return Err(Refusal::Evidence);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if info.file_attributes() & 0x400 != 0 {
            // FILE_ATTRIBUTE_REPARSE_POINT
            return Err(Refusal::Evidence);
        }
    }
    // Refuse even an unrelated old report, without opening or following it.
    let mut count = 0;
    for entry in fs::read_dir(root).map_err(|_| Refusal::Evidence)? {
        let file = entry.map_err(|_| Refusal::Evidence)?.file_name();
        let name = file
            .to_str()
            .and_then(|s| s.strip_suffix(".json"))
            .ok_or(Refusal::Extra)?;
        if !matches!(name, "index" | "mutations") && !DECISIONS.iter().any(|case| case.name == name)
        {
            return Err(Refusal::Extra);
        }
        count += 1;
    }
    if count != DECISIONS.len() + 2 {
        return Err(Refusal::Missing);
    }
    Ok(())
}

fn document(root: &Path, file: &str, pin: &str) -> Result<Value, Refusal> {
    if !input::valid_sha(pin, 64) {
        return Err(Refusal::Evidence);
    }
    let bytes = input::read(root, Path::new(file), MAX_BYTES).map_err(|_| Refusal::Evidence)?;
    if input::sha256(&bytes) != pin {
        return Err(Refusal::Evidence);
    }
    input::json(&bytes).map_err(|_| Refusal::Evidence)
}

// Compare the complete object without copying the common fields into every row.
fn exact(row: &Value, common: &Value, fields: &Value) -> bool {
    let (Some(row), Some(common), Some(fields)) =
        (row.as_object(), common.as_object(), fields.as_object())
    else {
        return false;
    };
    row.len() == common.len() + fields.len()
        && common
            .iter()
            .chain(fields)
            .all(|(key, value)| row.get(key) == Some(value))
}

fn lines(capture: &Value) -> Result<&[Value], Refusal> {
    if capture.as_object().map(|obj| obj.len()) != Some(2) || capture["returncode"] != 0 {
        return Err(Refusal::Unqualified);
    }
    capture["lines"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or(Refusal::Evidence)
}

fn summary(line: &Value) -> bool {
    const PREFIX: &str =
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in ";
    line.as_str()
        .and_then(|s| s.strip_prefix(PREFIX))
        .and_then(|s| s.strip_suffix('s'))
        .and_then(|s| s.split_once('.'))
        .is_some_and(|(seconds, fraction)| digits(seconds) && digits(fraction))
}

fn witness(data: &Value, case: Decision, subject: &Value, image: &Value) -> Result<(), Refusal> {
    if data.as_object().map(|obj| obj.len()) != Some(4) || data["case_id"] != case.name {
        return Err(Refusal::WrongCase);
    }
    if !exact(&data["subject"], subject, image) {
        return Err(Refusal::Identity);
    }
    let listing = lines(&data["listing"])?;
    let total = listing.iter().any(|line| line == "4 tests, 0 benchmarks");
    if listing.len() != DECISIONS.len() + usize::from(total)
        || !DECISIONS.iter().all(|required| {
            listing.iter().any(|line| {
                line.as_str().and_then(|s| s.strip_suffix(": test")) == Some(required.name)
            })
        })
    {
        return Err(Refusal::Unqualified);
    }
    let execution = lines(&data["execution"])?;
    let name = case.name;
    if execution.iter().any(|line| {
        line.as_str()
            .and_then(|s| s.strip_prefix("test "))
            .and_then(|s| s.strip_suffix(" ... ignored"))
            == Some(name)
    }) {
        return Err(Refusal::Skipped);
    }
    if execution.len() != 4
        || execution[0] != "running 1 test"
        || execution[1] != format!("test {name} ... ok")
        || execution[2] != format!("TIRITH_WITNESS {name} {}", case.count)
        || !summary(&execution[3])
    {
        return Err(Refusal::Unqualified);
    }
    Ok(())
}

fn binary(row: &Value) -> Result<&str, Refusal> {
    row["binary_sha256"]
        .as_str()
        .filter(|s| input::valid_sha(s, 64))
        .ok_or(Refusal::Mutation)
}

fn control_binary(controls: &[Value], case: Decision) -> Result<&str, Refusal> {
    let row = controls
        .iter()
        .find(|row| row["case_id"] == case.name)
        .ok_or(Refusal::Mutation)?;
    let sha = binary(row)?;
    if *row
        != json!({"case_id": case.name, "binary_sha256": sha, "exercised": case.count,
                      "status": "passed", "reason": ""})
    {
        return Err(Refusal::Mutation);
    }
    Ok(sha)
}

fn mutations(
    mut report: Value,
    records: &[Value],
    subject: &Value,
    pins: &Pins<'_>,
) -> Result<(), Refusal> {
    if report["status"] != "passed" {
        return Err(Refusal::Unqualified);
    }
    let obj = report.as_object_mut().ok_or(Refusal::Mutation)?;
    let controls = obj.remove("controls").ok_or(Refusal::Mutation)?;
    let mutants = obj.remove("mutations").ok_or(Refusal::Mutation)?;
    let controls = controls
        .as_array()
        .filter(|v| v.len() == 2)
        .ok_or(Refusal::Mutation)?;
    let mutants = mutants
        .as_array()
        .filter(|v| v.len() == MUTANTS.len())
        .ok_or(Refusal::Mutation)?;
    if report
        != json!({
            "schema_version": 1, "scope": "decisions", "status": "passed", "reason": "",
            "source_sha": subject["source_sha"], "workflow_sha": subject["workflow_sha"],
            "run_id": subject["run_id"], "run_attempt": subject["run_attempt"],
            "platform": subject["platform"], "toolchain": subject["toolchain"],
            "harness_sha256": subject["harness_sha256"], "runner_sha256": pins.runner_sha256,
            "snapshot_sha256": pins.snapshot_sha256
        })
    {
        return Err(Refusal::Mutation);
    }
    // Both controls can legitimately run in the same pristine image. No killed
    // mutant can reuse a control image or stand in for another mutant.
    let verdict = control_binary(controls, VERDICT)?;
    let approval = control_binary(controls, APPROVAL)?;
    for ((id, case, assertion), record) in MUTANTS.into_iter().zip(records) {
        let row = mutants
            .iter()
            .find(|row| row["mutation_id"] == id)
            .ok_or(Refusal::Mutation)?;
        let sha = binary(row)?;
        if sha == pins.binary_sha256
            || sha == verdict
            || sha == approval
            || mutants
                .iter()
                .filter(|other| other["binary_sha256"] == sha)
                .count()
                != 1
            || *row
                != json!({
                    "case_id": case.name, "mutation_id": id, "assertion": assertion,
                    "outcome": "killed", "status": "passed", "reason": "", "binary_sha256": sha
                })
        {
            return Err(Refusal::Mutation);
        }
        let control = if case.name == VERDICT.name {
            verdict
        } else {
            approval
        };
        if !exact(
            record,
            subject,
            &json!({
                "case_id": id, "item_id": case.item, "control_case_id": case.name,
                "mode": "mutation", "v_tags": ["V3"], "status": "passed", "reason": "",
                "expected": 1, "exercised": 1, "witnesses": {(id): 1}, "assertion": assertion,
                "evidence_location": "mutations.json", "evidence_digest": pins.mutations_sha256,
                "runner_sha256": pins.runner_sha256, "binary_sha256": sha, "control_binary_sha256": control
            }),
        ) {
            return Err(Refusal::Index);
        }
    }
    Ok(())
}

fn admit(args: &Args) -> Result<u64, Refusal> {
    let root = args.evidence.components().as_path();
    directory(root)?;
    let control_path = args.control.canonicalize().map_err(|_| Refusal::Control)?;
    if control_path.starts_with(root.canonicalize().map_err(|_| Refusal::Evidence)?) {
        return Err(Refusal::Control);
    }
    let trusted = input::pinned_json(&args.control, &args.control_sha256, MAX_BYTES)
        .map_err(|_| Refusal::Control)?;
    // Derived structs also deserialize from positional sequences. Only the
    // named JSON binding (including the nested pins) is a valid control.
    if !trusted["inputs"].is_object() {
        return Err(Refusal::Control);
    }
    let control = Control::deserialize(&trusted).map_err(|_| Refusal::Control)?;
    let subject = control.common_subject()?;
    let pins = &control.inputs;
    let image = json!({"binary_sha256": pins.binary_sha256});
    let index = document(root, "index.json", &args.index_sha256)?;
    if index.as_object().map(|obj| obj.len()) != Some(6)
        || index["schema_version"] != 1
        || index["scope"] != "decisions"
    {
        return Err(Refusal::Index);
    }
    if index["review_state"] != "reviewed" || index["status"] != "passed" || index["reason"] != "" {
        return Err(Refusal::Unqualified);
    }
    let records = index["records"]
        .as_array()
        .filter(|rows| rows.len() == DECISIONS.len() + MUTANTS.len())
        .ok_or(Refusal::Index)?;
    let (direct, kills) = records.split_at(DECISIONS.len());
    for (case, row) in DECISIONS.into_iter().zip(direct) {
        let name = case.name;
        let file = format!("{name}.json");
        let pin = row["evidence_digest"].as_str().ok_or(Refusal::Index)?;
        if !exact(
            row,
            &subject,
            &json!({
                "case_id": name, "item_id": case.item, "mode": "libtest", "v_tags": ["V1", "V2"],
                "binary_sha256": pins.binary_sha256, "expected": case.count, "exercised": case.count,
                "witnesses": {(name): case.count}, "status": "passed", "reason": "",
                "evidence_location": file, "evidence_digest": pin
            }),
        ) {
            return Err(Refusal::Index);
        }
        witness(&document(root, &file, pin)?, case, &subject, &image)?;
    }
    let report = document(root, "mutations.json", pins.mutations_sha256)?;
    mutations(report, kills, &subject, pins)?;
    Ok(records
        .iter()
        .filter_map(|row| row["exercised"].as_u64())
        .sum())
}

pub(crate) fn run(args: Args) -> Result<Value, String> {
    let reason = match admit(&args) {
        Ok(count) => {
            return Ok(json!({
                "schema_version": 1, "scope": "decisions", "review_state": "reviewed", "status": "passed",
                "register_status": "incomplete", "index_sha256": args.index_sha256,
                "expected": 320, "exercised": count, "records": DECISIONS.len() + MUTANTS.len()
            }))
        }
        Err(Refusal::Missing) => "missing decision evidence",
        Err(Refusal::Skipped) => "skipped decision",
        Err(Refusal::Unqualified) => "unqualified decision evidence",
        Err(Refusal::Control) => return Err("invalid independent decision control".into()),
        Err(Refusal::Extra) => return Err("unexpected decision evidence".into()),
        Err(Refusal::Identity) => return Err("decision subject mismatch".into()),
        Err(Refusal::WrongCase) => return Err("decision case mismatch".into()),
        Err(Refusal::Index) => return Err("decision index mismatch".into()),
        Err(Refusal::Evidence) => return Err("invalid decision evidence or digest".into()),
        Err(Refusal::Mutation) => return Err("invalid mutation controls or results".into()),
    };
    Ok(
        json!({"schema_version": 1, "scope": "decisions", "status": "incomplete",
              "register_status": "incomplete", "reason": reason}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: [(&str, &str, u64); 4] = [
        ("verdict_matrix", "INV-01", 124),
        ("late_evidence_order", "INV-01", 12),
        ("repo_policy_tightening", "INV-02", 36),
        ("approval_composition", "INV-03", 144),
    ];
    const KILLS: [(&str, usize, &str); 4] = [
        ("block_downgrade", 0, "contract: verdict_matrix"),
        ("warn_ack_tie", 0, "contract: verdict_matrix"),
        ("fallback", 3, "contract: approval_composition apply"),
        ("timeout", 3, "contract: approval_composition apply"),
    ];

    fn save(path: &Path, value: &Value) -> String {
        let bytes = serde_json::to_vec(value).unwrap();
        fs::write(path, &bytes).unwrap();
        input::sha256(&bytes)
    }

    fn load(path: &Path) -> Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        args: Args,
        index: Value,
    }

    impl Fixture {
        // Inert producer-shaped documents, independent of the replay plan and
        // record comparisons. Neither a test binary nor a runner is invoked.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            let evidence = root.join("decisions");
            fs::create_dir(&evidence).unwrap();
            let control = root.join("control.json");
            let subject = json!({
                "scope": "decisions", "review_state": "reviewed", "inventory_version": 4,
                "inventory_sha256": "1".repeat(64), "base_inventory_sha256": "2".repeat(64),
                "checker_sha256": "3".repeat(64), "binary_sha256": "4".repeat(64),
                "harness_sha256": "5".repeat(64), "lock_sha256": "6".repeat(64),
                "source_sha": "a".repeat(40), "workflow_sha": "c".repeat(40), "version": "0.5.0",
                "platform": "x86_64-unknown-linux-gnu", "toolchain": "rustc 1.83.0 (fixture)",
                "run_id": 31, "run_attempt": 2
            });
            let mut report = json!({
                "schema_version": 1, "scope": "decisions", "status": "passed", "reason": "",
                "source_sha": "a".repeat(40), "workflow_sha": "c".repeat(40), "run_id": 31, "run_attempt": 2,
                "platform": "x86_64-unknown-linux-gnu", "toolchain": "rustc 1.83.0 (fixture)",
                "runner_sha256": "7".repeat(64), "snapshot_sha256": "8".repeat(64), "harness_sha256": "5".repeat(64),
                "controls": [
                    {"case_id":"verdict_matrix", "status":"passed", "reason":"", "binary_sha256":"b".repeat(64), "exercised":124},
                    {"case_id":"approval_composition", "status":"passed", "reason":"", "binary_sha256":"b".repeat(64), "exercised":144}
                ], "mutations": []
            });
            for (id, i, assertion) in KILLS {
                report["mutations"].as_array_mut().unwrap().push(json!({
                    "case_id": CASES[i].0, "mutation_id": id, "outcome": "killed", "assertion": assertion,
                    "status": "passed", "reason": "", "binary_sha256": input::sha256(id.as_bytes())
                }));
            }
            let mutations = save(&evidence.join("mutations.json"), &report);
            let control_sha256 = save(
                &control,
                &json!({
                    "schema_version": 1, "scope": "decisions", "review_state": "reviewed",
                    "source_sha": "a".repeat(40), "workflow_sha": "c".repeat(40), "version": "0.5.0",
                    "lock_sha256": "6".repeat(64), "platform": "x86_64-unknown-linux-gnu",
                    "target": "x86_64-unknown-linux-gnu", "toolchain": "rustc 1.83.0 (fixture)",
                    "run_id": "31", "run_attempt": "2", "harness_sha256": "5".repeat(64),
                    "inputs": {"inventory_version":4, "inventory_sha256":"1".repeat(64),
                        "base_inventory_sha256":"2".repeat(64), "checker_sha256":"3".repeat(64),
                        "binary_sha256":"4".repeat(64), "runner_sha256":"7".repeat(64),
                        "snapshot_sha256":"8".repeat(64), "mutations_sha256":mutations}
                }),
            );
            let mut records = Vec::new();
            for (name, item, count) in CASES {
                let file = format!("{name}.json");
                let pin = save(
                    &evidence.join(&file),
                    &json!({
                        "case_id": name, "subject": subject,
                        "listing": {"returncode": 0, "lines": ["approval_composition: test", "late_evidence_order: test",
                            "repo_policy_tightening: test", "verdict_matrix: test"]},
                        "execution": {"returncode": 0, "lines": ["running 1 test", format!("test {name} ... ok"),
                            format!("TIRITH_WITNESS {name} {count}"),
                            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.01s"]}
                    }),
                );
                let mut row = json!({"item_id":item, "case_id":name, "mode":"libtest", "v_tags":["V1","V2"],
                    "expected":count, "exercised":count, "witnesses":{(name):count}, "status":"passed", "reason":"",
                    "evidence_digest":pin, "evidence_location":file});
                row.as_object_mut()
                    .unwrap()
                    .extend(subject.as_object().unwrap().clone());
                records.push(row);
            }
            for (id, i, assertion) in KILLS {
                let mut row = json!({"item_id":CASES[i].1, "case_id":id, "mode":"mutation", "v_tags":["V3"],
                    "control_case_id":CASES[i].0, "control_binary_sha256":"b".repeat(64), "runner_sha256":"7".repeat(64),
                    "assertion":assertion, "expected":1, "exercised":1, "witnesses":{(id):1}, "status":"passed", "reason":"",
                    "evidence_digest":mutations, "evidence_location":"mutations.json"});
                row.as_object_mut()
                    .unwrap()
                    .extend(subject.as_object().unwrap().clone());
                row["binary_sha256"] = json!(input::sha256(id.as_bytes()));
                records.push(row);
            }
            let index = json!({"schema_version":1, "scope":"decisions", "review_state":"reviewed",
                "status":"passed", "reason":"", "records":records});
            let index_sha256 = save(&evidence.join("index.json"), &index);
            Self {
                _dir: dir,
                args: Args {
                    evidence,
                    control,
                    control_sha256,
                    index_sha256,
                },
                index,
            }
        }

        fn reindex(&mut self) {
            self.args.index_sha256 = save(&self.args.evidence.join("index.json"), &self.index);
        }

        // Refresh only the transport digests. The reviewed control and every
        // identity field in the successful index stay fixed across all 13 cases.
        fn alter(&mut self, i: usize, change: impl FnOnce(&mut Value)) {
            let path = self.args.evidence.join(format!("{}.json", CASES[i].0));
            let mut data = load(&path);
            change(&mut data);
            self.index["records"][i]["evidence_digest"] = json!(save(&path, &data));
            self.reindex();
        }
    }

    #[test]
    fn qualification_identity() {
        enum Sample {
            Exact,
            Wrong(&'static str, Value),
            Skip,
            Stale,
            Missing,
            Duplicate,
            Substitute,
        }
        use Sample::*;
        let mut counts = [0u32; 7];
        let mut total = 0;
        for sample in [
            Exact,
            Wrong("source_sha", json!("9".repeat(40))),
            Wrong("platform", json!("aarch64-apple-darwin")),
            Wrong("binary_sha256", json!("a".repeat(64))),
            Wrong("version", json!("0.5.1")),
            Wrong("run_id", json!(32)),
            Wrong("run_attempt", json!(3)),
            Wrong("harness_sha256", json!("d".repeat(64))),
            Skip,
            Stale,
            Missing,
            Duplicate,
            Substitute,
        ] {
            let mut fixture = Fixture::new();
            match &sample {
                Exact => {}
                Wrong(key, value) => fixture.alter(0, |doc| doc["subject"][*key] = value.clone()),
                Skip => fixture.alter(0, |doc| {
                    doc["execution"]["lines"] =
                        json!(["running 1 test", "test verdict_matrix ... ignored"])
                }),
                Stale => fixture.alter(3, |doc| doc["subject"]["run_attempt"] = json!(1)),
                Missing => {
                    fs::remove_file(fixture.args.evidence.join("verdict_matrix.json")).unwrap()
                }
                Duplicate => {
                    let rows = fixture.index["records"].as_array_mut().unwrap();
                    rows.push(rows[0].clone());
                    fixture.reindex();
                }
                Substitute => {
                    let other = load(&fixture.args.evidence.join("approval_composition.json"));
                    fixture.alter(0, |doc| *doc = other);
                }
            }
            match (sample, admit(&fixture.args)) {
                (Exact, Ok(320)) => counts[0] += 1,
                (Stale, Err(Refusal::Identity)) => counts[1] += 1,
                (Substitute, Err(Refusal::WrongCase)) => counts[2] += 1,
                (Missing, Err(Refusal::Missing)) => counts[3] += 1,
                (Skip, Err(Refusal::Skipped)) => counts[4] += 1,
                (Wrong(_, _), Err(Refusal::Identity)) => counts[5] += 1,
                (Duplicate, Err(Refusal::Index)) => counts[6] += 1,
                _ => panic!("unexpected decision admission at transaction {total}"),
            }
            total += 1;
        }
        assert_eq!((total, counts), (13, [1, 1, 1, 1, 1, 7, 1]));
        let [exact, stale, artifact, missing, skip, identity, duplicate] = counts;
        println!("TIRITH_OBS qualification_identity decision_replay {total} {exact} {stale} {artifact} {missing} {skip} {identity} {duplicate}");
    }

    #[test]
    fn separate_control_and_byte_pins_are_required() {
        let mut fixture = Fixture::new();
        let args = &mut fixture.args;
        let control = load(&args.control);
        let p = &control["inputs"];
        let positional = json!([
            p["inventory_version"],
            p["inventory_sha256"],
            p["base_inventory_sha256"],
            p["checker_sha256"],
            p["binary_sha256"],
            p["runner_sha256"],
            p["snapshot_sha256"],
            p["mutations_sha256"]
        ]);
        for (key, value) in [
            ("inputs", positional),
            ("run_id", json!(31)),
            ("run_id", json!("031")),
            ("run_attempt", json!("+2")),
            ("run_attempt", json!("9223372036854775808")),
            ("target", json!("aarch64-apple-darwin")),
            ("review_state", json!("bootstrap")),
            ("unexpected", json!(true)),
        ] {
            let mut bad = control.clone();
            bad[key] = value;
            args.control_sha256 = save(&args.control, &bad);
            assert_eq!(admit(args), Err(Refusal::Control));
        }
        let mut windows = control.clone();
        windows["platform"] = json!("x86_64-pc-windows-msvc");
        windows["target"] = windows["platform"].clone();
        args.control_sha256 = save(&args.control, &windows);
        assert_eq!(admit(args), Err(Refusal::Unqualified));
        let original = save(&args.control, &control);
        assert_eq!(admit(args), Err(Refusal::Control));
        args.control_sha256 = original;
        let previous = args.evidence.join("previous-run.json");
        fs::write(&previous, b"unlisted, not a report").unwrap();
        assert_eq!(admit(args), Err(Refusal::Extra));
        fs::remove_file(previous).unwrap();
        let witness = args.evidence.join("verdict_matrix.json");
        let bytes = fs::read(&witness).unwrap();
        let mut changed = bytes.clone();
        changed.push(b' ');
        fs::write(&witness, changed).unwrap();
        assert_eq!(admit(args), Err(Refusal::Evidence));
        fs::write(&witness, bytes).unwrap();
        args.index_sha256 = "f".repeat(64);
        assert_eq!(admit(args), Err(Refusal::Evidence));
        args.control = args.evidence.join("index.json");
        args.control_sha256 = save(&args.control, &control);
        assert_eq!(admit(args), Err(Refusal::Control));
    }

    #[test]
    fn complete_index_and_exact_protocol_are_required() {
        let mut fixture = Fixture::new();
        let index = fixture.index.clone();
        for (key, bad) in [
            ("status", json!("skipped")),
            ("evidence_location", json!("../other.json")),
            ("exercised", json!(125)),
            ("witnesses", json!({})),
            ("case_id", json!("late_evidence_order")),
            ("run_id", json!("31")),
            ("run_attempt", json!(2.0)),
            ("workflow_sha", json!("b".repeat(40))),
            ("extra", json!(true)),
        ] {
            fixture.index = index.clone();
            fixture.index["records"][0][key] = bad;
            fixture.reindex();
            assert_eq!(admit(&fixture.args), Err(Refusal::Index));
        }
        fixture.index = index;
        fixture.index["review_state"] = json!("bootstrap");
        fixture.index["status"] = json!("incomplete");
        fixture.reindex();
        assert_eq!(admit(&fixture.args), Err(Refusal::Unqualified));
        fixture.index["review_state"] = json!("reviewed");
        fixture.index["status"] = json!("passed");
        fixture.alter(0, |d| {
            d["listing"]["lines"]
                .as_array_mut()
                .unwrap()
                .push(json!("4 tests, 0 benchmarks"))
        });
        assert_eq!(admit(&fixture.args), Ok(320));
        let valid = load(&fixture.args.evidence.join("verdict_matrix.json"));
        for (path, value) in [
            ("/listing/lines/0", json!("verdict_matrix: test")), ("/listing/returncode", json!(false)),
            ("/execution/returncode", json!(101)), ("/execution/lines/2", json!("TIRITH_WITNESS verdict_matrix 0124")),
            ("/execution/lines/3", json!("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s")),
            ("/execution/lines/3", json!("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.01s\n")),
        ] {
            fixture.alter(0, |doc| {
                *doc = valid.clone();
                *doc.pointer_mut(path).unwrap() = value;
            });
            assert_eq!(admit(&fixture.args), Err(Refusal::Unqualified));
        }
        let path = fixture.args.evidence.join("verdict_matrix.json");
        let duplicate = serde_json::to_string(&valid)
            .unwrap()
            .replace("\"run_id\":31", "\"run_id\":31,\"run_id\":31");
        fs::write(path, duplicate.as_bytes()).unwrap();
        fixture.index["records"][0]["evidence_digest"] = json!(input::sha256(duplicate.as_bytes()));
        fixture.reindex();
        assert_eq!(admit(&fixture.args), Err(Refusal::Evidence));
    }

    #[test]
    fn pinned_mutation_report_still_requires_controls_and_named_kills() {
        let mut fixture = Fixture::new();
        let path = fixture.args.evidence.join("mutations.json");
        let valid = load(&path);
        for (pointer, value) in [
            ("/controls/0/exercised", json!(0)),
            ("/controls/1/case_id", json!("verdict_matrix")),
            ("/mutations/1/mutation_id", json!("block_downgrade")),
            ("/mutations/3/outcome", json!("survived")),
            ("/mutations/2/status", json!("skipped")),
            ("/mutations/2/assertion", json!("contract: verdict_matrix")),
            (
                "/mutations/0/binary_sha256",
                fixture.index["records"][0]["binary_sha256"].clone(),
            ),
            ("/mutations/0/binary_sha256", json!("b".repeat(64))),
            (
                "/mutations/1/binary_sha256",
                valid["mutations"][0]["binary_sha256"].clone(),
            ),
            ("/run_attempt", json!(1)),
            ("/snapshot_sha256", json!("c".repeat(64))),
        ] {
            let mut changed = valid.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            let digest = save(&path, &changed);
            let mut control = load(&fixture.args.control);
            control["inputs"]["mutations_sha256"] = json!(digest);
            fixture.args.control_sha256 = save(&fixture.args.control, &control);
            for (i, row) in fixture.index["records"].as_array_mut().unwrap()[4..]
                .iter_mut()
                .enumerate()
            {
                row["evidence_digest"] = json!(digest);
                row["binary_sha256"] = changed["mutations"][i]["binary_sha256"].clone();
            }
            fixture.reindex();
            assert_eq!(admit(&fixture.args), Err(Refusal::Mutation));
        }
    }
}
