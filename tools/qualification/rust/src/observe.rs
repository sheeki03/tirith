//! Offline replay, not a runner or a determination of register coverage.
//! The controller separately pins the plan and the reviewed inventory. Capture
//! stdout (not Cargo's stderr) from a single, non-quiet invocation such as
//! `cargo test --locked -p tirith-core --lib -- TEST --exact --nocapture --test-threads=1`.
//! Only a plan invocation with `opt_in: true` adds a final `--ignored`.
//! In either mode libtest must report one pass and no ignored tests.
//! Retain `<transcript_sha256>.stdout` and `<receipt_sha256>.json`. The latter
//! binds the controller's launch and exit observations to the *same* attempt;
//! libtest stdout by itself does not identify a build or an attempt.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::input;

const INVENTORY: &str = "tests/fixtures/security/security-contracts.toml";
const QUALIFICATION: &str = "tirith-qualification";
const MAX_PLAN: usize = 2 * 1024 * 1024;
const MAX_INVENTORY: usize = 512 * 1024;
const MAX_RECEIPT: usize = 16 * 1024;
const MAX_TRANSCRIPT: usize = 512 * 1024;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Independently retained controller plan, not an index from the test.
    #[arg(long)]
    plan: PathBuf,
    #[arg(long)]
    plan_sha256: String,
    /// Reviewed tree containing tests/fixtures/security/security-contracts.toml.
    #[arg(long)]
    inventory_root: PathBuf,
    #[arg(long)]
    inventory_sha256: String,
    /// Controller-owned directory of content-addressed receipts and stdout.
    #[arg(long)]
    root: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema_version: u32,
    subject: Subject,
    invocations: Vec<Invocation>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    inventory_sha256: String,
    source_sha: String,
    // The exact source snapshot is required even for a local working tree.
    source_sha256: String,
    lock_sha256: String,
    version: String,
    platform: String,
    toolchain: String,
    run_id: i64,
    run_attempt: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invocation {
    test: Test,
    #[serde(default)]
    opt_in: bool,
    observations: Vec<Expectation>,
    // No retained invocation (including a host that was not available).
    // A promised capture with missing or invalid bytes is instead an error.
    capture: Option<Capture>,
}

#[derive(Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
struct Test {
    package: String,
    target_kind: String,
    target_name: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expectation {
    case_id: String,
    variant: String,
    total: u64,
    // Arrays preserve marker order. Every counter needs an independent pin.
    counters: Vec<(String, u64)>,
    total_masks: TotalMasks,
}

// A schedule can have several effects, or be ineligible for a later probe.
// Each count is pinned. {"partitions":[["accepted","refused"]]} requires
// exact coverage per mask; "disjoint_subset" bounds the sum of all counters
// without naming the remainder; "overlapping" makes no additive claim.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TotalMasks {
    Partitions(Vec<Vec<String>>),
    DisjointSubset,
    Overlapping,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    build: Build,
    receipt_sha256: String,
    transcript_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Build {
    build_sha256: String,
    harness_sha256: String,
    binary_sha256: String,
    runtime_sha256: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema_version: u32,
    inventory_version: u32,
    case: Vec<Case>,
}

// Only these fields participate in the additional observation protocol. The
// independent digest, not a reconstruction of these fields, pins all the rest.
#[derive(Deserialize)]
struct Case {
    item_id: Option<String>,
    case_id: String,
    scope: String,
    platforms: Vec<String>,
    locators: Vec<String>,
    witnesses: Vec<String>,
}

fn identifier(s: &str) -> bool {
    s.len() <= 80
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.split('_').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

fn version_token(version: &str) -> bool {
    if version.len() > 80
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
    {
        return false;
    }
    let mut parts = version
        .split(['-', '+'])
        .next()
        .unwrap_or_default()
        .split('.');
    (0..3).all(|_| {
        parts
            .next()
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    }) && parts.next().is_none()
}

fn platform(subject: &Subject) -> Result<&'static str, String> {
    if !input::valid_sha(&subject.source_sha, 40)
        || !input::valid_sha(&subject.source_sha256, 64)
        || !input::valid_sha(&subject.lock_sha256, 64)
        || subject.run_id <= 0
        || subject.run_attempt <= 0
        || !version_token(&subject.version)
        || subject.toolchain.len() > 256
        || !subject
            .toolchain
            .strip_prefix("rustc ")
            .and_then(|s| s.split(' ').next())
            .is_some_and(version_token)
        || subject.toolchain.trim() != subject.toolchain
        || !subject
            .toolchain
            .bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ')
    {
        return Err("invalid observation subject".into());
    }
    match subject.platform.as_str() {
        "x86_64-unknown-linux-gnu" | "aarch64-unknown-linux-gnu" | "aarch64-unknown-linux-musl" => {
            Ok("linux")
        }
        "aarch64-apple-darwin" | "x86_64-apple-darwin" => Ok("macos"),
        "x86_64-pc-windows-msvc" => Ok("windows"),
        _ => Err("unknown observation platform".into()),
    }
}

fn inventory(args: &Args) -> Result<BTreeMap<String, Case>, String> {
    let bytes = input::read(&args.inventory_root, Path::new(INVENTORY), MAX_INVENTORY)?;
    if input::sha256(&bytes) != args.inventory_sha256 {
        return Err("wrong observation inventory".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "invalid inventory encoding")?;
    let inventory: Inventory = toml::from_str(text).map_err(|_| "invalid observation inventory")?;
    if inventory.schema_version != 1 || inventory.inventory_version != 4 {
        return Err("unsupported observation inventory".into());
    }
    let mut index = BTreeMap::new();
    for mut case in inventory.case {
        let id = std::mem::take(&mut case.case_id);
        if !identifier(&id)
            || case.platforms.is_empty()
            || !case
                .platforms
                .iter()
                .all(|p| matches!(p.as_str(), "linux" | "macos" | "windows"))
            || index.insert(id, case).is_some()
        {
            return Err("invalid or duplicate inventory case".into());
        }
    }
    Ok(index)
}

impl Test {
    fn target(&self) -> (&str, &str, &str) {
        (&self.package, &self.target_kind, &self.target_name)
    }

    fn validate(&self) -> Result<(), String> {
        let known = match self.target() {
            ("tirith-core", "lib", "tirith_core")
            | ("tirith", "bin", "tirith" | "tirith-threatdb-compile") => true,
            ("tirith" | "tirith-core", "test", name) => identifier(name),
            (QUALIFICATION, "bin", QUALIFICATION) => {
                self.name == "replay::tests::qualification_identity"
            }
            _ => false,
        };
        if !known
            || self.name.len() > 512
            || !self.name.split("::").all(|part| {
                !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        {
            return Err("invalid exact test selector".into());
        }
        Ok(())
    }

    fn is_caller(&self, case: &Case, opt_in: bool) -> bool {
        let target = if self.target_kind == "lib" {
            "--lib".to_owned()
        } else {
            format!("--{} {}", self.target_kind, self.target_name)
        };
        let selection = if opt_in { " --ignored" } else { "" };
        let locator = format!(
            "cargo test -p {} {target} -- {} --exact{selection}",
            self.package, self.name
        );
        case.locators.contains(&locator)
    }
}

impl Expectation {
    fn validate(&self, case: &Case, invocation: &Invocation) -> Result<(), String> {
        let test = &invocation.test;
        // The standalone verifier can witness only its own replay control.
        // Other pending rows have sample locators; callers have frozen selectors.
        let permitted = match (test.package.as_str(), self.case_id.as_str()) {
            (QUALIFICATION, "qualification_identity") => {
                case.item_id.as_deref() == Some("INV-21")
                    && case.scope == "pending"
                    && self.variant == "decision_replay"
                    && !invocation.opt_in
            }
            (QUALIFICATION, _) | (_, "qualification_identity") => false,
            _ => {
                case.scope == "pending"
                    || (case.scope == "callers" && test.is_caller(case, invocation.opt_in))
            }
        };
        if !permitted
            || !identifier(&self.variant)
            || self.total == 0
            || !(1..=64).contains(&self.counters.len())
            || !self.counters.iter().any(|(_, n)| *n != 0)
        {
            return Err("invalid observation scope or bound".into());
        }
        let mut names = BTreeSet::new();
        let mut next_witness = 0;
        for (name, _) in &self.counters {
            if !identifier(name) || !names.insert(name) {
                return Err("invalid or duplicate counter".into());
            }
            if let Some(index) = case.witnesses.iter().position(|w| w == name) {
                if index < next_witness {
                    return Err("inventory witnesses out of order".into());
                }
                next_witness = index + 1;
            }
        }
        Ok(())
    }

    fn check_masks<S: AsRef<str>>(&self, total: u64, counters: &[(S, u64)]) -> Result<(), String> {
        let masks = match &self.total_masks {
            TotalMasks::Overlapping => return Ok(()),
            TotalMasks::DisjointSubset => {
                let sum = counters
                    .iter()
                    .try_fold(0u64, |sum, (_, count)| sum.checked_add(*count))
                    .ok_or("observation total overflow")?;
                if sum > total {
                    return Err("disjoint counters exceed observation total".into());
                }
                return Ok(());
            }
            TotalMasks::Partitions(masks) => masks,
        };
        if !(1..=64).contains(&masks.len()) {
            return Err("invalid observation partitions".into());
        }
        for (at, mask) in masks.iter().enumerate() {
            if mask.is_empty() || mask.len() > counters.len() || masks[..at].contains(mask) {
                return Err("invalid total mask".into());
            }
            // Require canonical counter order and never count one branch twice.
            let mut available = counters.iter();
            let mut sum = 0u64;
            for name in mask {
                let (_, count) = available
                    .find(|(n, _)| n.as_ref() == name)
                    .ok_or("unknown, duplicate or unordered total component")?;
                sum = sum
                    .checked_add(*count)
                    .ok_or("observation total overflow")?;
            }
            if total != sum {
                return Err("observation partition does not cover total".into());
            }
        }
        Ok(())
    }

    fn observe(&self, line: &str) -> Result<Value, String> {
        let mut fields = line.split(' ');
        if fields.next() != Some("TIRITH_OBS")
            || fields.next() != Some(self.case_id.as_str())
            || fields.next() != Some(self.variant.as_str())
        {
            return Err("wrong or unordered observation marker".into());
        }
        let total = decimal(fields.next())?;
        let mut counters = Vec::with_capacity(self.counters.len());
        for (name, expected) in &self.counters {
            let count = decimal(fields.next())?;
            if count != *expected {
                return Err("wrong observed branch count".into());
            }
            counters.push((name.as_str(), count));
        }
        if fields.next().is_some() || total != self.total {
            return Err("wrong observation total or width".into());
        }
        self.check_masks(total, &counters)?;
        Ok(
            json!({"case_id":self.case_id, "variant":self.variant, "status":"passed",
                  "total":total, "counters":counters, "total_masks":self.total_masks}),
        )
    }
}

fn decimal(value: Option<&str>) -> Result<u64, String> {
    let field = value.ok_or("missing observation number")?;
    if (field.len() > 1 && field.starts_with('0')) || !field.bytes().all(|b| b.is_ascii_digit()) {
        return Err("noncanonical observation number".into());
    }
    field
        .parse()
        .map_err(|_| "invalid observation number".into())
}

fn summary(line: &str) -> Result<u64, String> {
    let (filtered, duration) = line
        .strip_prefix("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; ")
        .and_then(|s| s.split_once(" filtered out; finished in "))
        .ok_or("wrong libtest result")?;
    let (seconds, fraction) = duration
        .strip_suffix('s')
        .and_then(|s| s.split_once('.'))
        .ok_or("invalid libtest duration")?;
    decimal(Some(seconds))?;
    if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid libtest duration".into());
    }
    decimal(Some(filtered))
}

fn transcript(raw: &[u8], invocation: &Invocation) -> Result<(Vec<Value>, u64), String> {
    let text = std::str::from_utf8(raw).map_err(|_| "invalid libtest encoding")?;
    // Accept only the pretty, single-threaded stdout protocol. In particular,
    // do not extract markers from diagnostics or silently drop skip messages.
    let mut lines = text.lines().filter(|s| !s.is_empty());
    if !text.ends_with('\n') || lines.next() != Some("running 1 test") {
        return Err("expected one complete libtest invocation".into());
    }
    let first = lines
        .next()
        .and_then(|s| s.strip_prefix("test "))
        .and_then(|s| s.strip_prefix(&invocation.test.name))
        .and_then(|s| s.strip_prefix(" ... "))
        .ok_or("wrong libtest name")?;
    // libtest normally writes the prefix without LF, before the first println!.
    let mut body = std::iter::once(first)
        .filter(|s| !s.is_empty())
        .chain(lines);
    let mut rows = Vec::with_capacity(invocation.observations.len());
    for row in &invocation.observations {
        rows.push(row.observe(body.next().ok_or("missing observation")?)?);
    }
    if body.next() != Some("ok") {
        return Err("missing libtest success or unexpected output".into());
    }
    let filtered = summary(body.next().ok_or("missing libtest summary")?)?;
    if body.next().is_some() {
        return Err("trailing libtest output".into());
    }
    Ok((rows, filtered))
}

fn retained(root: &Path, digest: &str, extension: &str, limit: usize) -> Result<Vec<u8>, String> {
    if !input::valid_sha(digest, 64) {
        return Err("invalid retained evidence digest".into());
    }
    let file = format!("{digest}.{extension}");
    let bytes = input::read(root, Path::new(&file), limit)?;
    if input::sha256(&bytes) != digest {
        return Err("retained evidence digest mismatch".into());
    }
    Ok(bytes)
}

fn replay(
    root: &Path,
    subject: &Subject,
    invocation: &Invocation,
    capture: &Capture,
) -> Result<Value, String> {
    let test = &invocation.test;
    let build = &capture.build;
    if !input::valid_sha(&build.build_sha256, 64)
        || !input::valid_sha(&build.harness_sha256, 64)
        || !input::valid_sha(&build.binary_sha256, 64)
        || (test.package == "tirith"
            && test.target_kind == "test"
            && build.runtime_sha256.is_none())
        || build
            .runtime_sha256
            .as_ref()
            .is_some_and(|sha| !input::valid_sha(sha, 64) || sha == &build.binary_sha256)
    {
        return Err("invalid build, harness or runtime identity".into());
    }
    let receipt = retained(root, &capture.receipt_sha256, "json", MAX_RECEIPT)?;
    let argv = [
        test.name.as_str(),
        "--exact",
        "--nocapture",
        "--test-threads=1",
        "--ignored",
    ];
    let selected = if invocation.opt_in {
        &argv[..]
    } else {
        &argv[..4]
    };
    let expected = json!({
        "schema_version":1, "subject":subject, "test":test, "build":build,
        "libtest_args":selected,
        "returncode":0, "transcript_sha256":capture.transcript_sha256
    });
    if input::json(&receipt)? != expected {
        return Err("failed or mismatched controller receipt".into());
    }
    let stdout = retained(root, &capture.transcript_sha256, "stdout", MAX_TRANSCRIPT)?;
    let (observations, filtered) = transcript(&stdout, invocation)?;
    Ok(
        json!({"test":test, "opt_in":invocation.opt_in, "capture":capture,
               "filtered_out":filtered, "observations":observations}),
    )
}

pub(crate) fn run(args: Args) -> Result<Value, String> {
    let value = input::pinned_json(&args.plan, &args.plan_sha256, MAX_PLAN)?;
    let plan: Plan = serde_json::from_value(value).map_err(|_| "invalid observation plan")?;
    if plan.schema_version != 1
        || !(1..=256).contains(&plan.invocations.len())
        || plan.subject.inventory_sha256 != args.inventory_sha256
    {
        return Err("invalid observation plan inputs".into());
    }
    let host = platform(&plan.subject)?;
    let cases = inventory(&args)?;
    let mut tests = BTreeSet::new();
    let mut variants = BTreeSet::new();
    let mut transcripts = BTreeSet::new();
    let mut binaries = BTreeMap::new();
    let mut results = Vec::with_capacity(plan.invocations.len());
    let mut status = "passed";
    for invocation in &plan.invocations {
        let test = &invocation.test;
        test.validate()?;
        if !tests.insert(test) || !(1..=256).contains(&invocation.observations.len()) {
            return Err("duplicate test or invalid observation selection".into());
        }
        let mut missing = Vec::new();
        for row in &invocation.observations {
            if !variants.insert((&row.case_id, &row.variant)) {
                return Err("repeated case and variant".into());
            }
            let case = cases.get(&row.case_id).ok_or("unknown observation case")?;
            row.validate(case, invocation)?;
            let applicable = case.platforms.iter().any(|p| p == host);
            if invocation.capture.is_none() {
                row.check_masks(row.total, &row.counters)?;
                let reason = if applicable {
                    "missing_evidence"
                } else {
                    "unsupported"
                };
                missing
                    .push(json!({"case_id":row.case_id, "variant":row.variant, "status":reason}));
            } else if !applicable {
                return Err("evidence on inapplicable host".into());
            }
        }
        if let Some(capture) = &invocation.capture {
            if test.package == QUALIFICATION {
                // This libtest calls replay directly, in a separate workspace.
                // It neither shares the product build nor launches its runtime.
                let build = &capture.build;
                if build.runtime_sha256.is_some()
                    || plan
                        .invocations
                        .iter()
                        .filter(|other| other.test.package != QUALIFICATION)
                        .filter_map(|other| other.capture.as_ref())
                        .any(|other| {
                            other.build.build_sha256 == build.build_sha256
                                || other.build.harness_sha256 == build.harness_sha256
                                || other.build.runtime_sha256.as_ref() == Some(&build.binary_sha256)
                        })
                {
                    return Err("mismatched standalone build identity".into());
                }
            }
            if !transcripts.insert(&capture.transcript_sha256)
                || binaries
                    .insert(&capture.build.binary_sha256, test.target())
                    .is_some_and(|other| other != test.target())
            {
                return Err("reused transcript or mismatched test image".into());
            }
            results.push(replay(&args.root, &plan.subject, invocation, capture)?);
        } else {
            status = "incomplete";
            results.push(json!({"test":test, "opt_in":invocation.opt_in,
                                "capture":null, "observations":missing}));
        }
    }
    Ok(
        json!({"status":status, "scope":"selected_observations", "plan_sha256":args.plan_sha256,
              "subject":plan.subject, "invocations":results}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const REGISTER: &str = r#"
        schema_version = 1
        inventory_version = 4
        [[case]]
        case_id = "coverage_truth"
        scope = "pending"
        platforms = ["linux", "macos", "windows"]
        locators = []
        witnesses = ["disabled", "not_applicable", "complete", "partial", "failed"]
        [[case]]
        case_id = "reconciliation"
        scope = "pending"
        platforms = ["linux", "macos"]
        locators = []
        witnesses = ["prior_commit_found", "missing_not_success", "conflict_refused", "replay_refused"]
        [[case]]
        item_id = "INV-21"
        case_id = "qualification_identity"
        scope = "pending"
        platforms = ["linux", "macos", "windows"]
        locators = []
        witnesses = ["accepted_exact", "stale_refused"]
    "#;
    const CACHE: &str = "TIRITH_OBS coverage_truth cache 6 1 1 2 1 1 6";
    const INLINE: &str = "TIRITH_OBS coverage_truth inline 6 1 1 2 1 1 6";
    const SUMMARY: &str = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 8 filtered out; finished in 0.01s";

    fn output(first: &str, second: &str) -> String {
        format!("\nrunning 1 test\ntest checks::paths ... {first}\n{second}\nok\n\n{SUMMARY}\n\n")
    }

    fn retain_launch(root: &Path, plan: &mut Value, index: usize, argv: &Value, stdout: &str) {
        let transcript = input::sha256(stdout.as_bytes());
        fs::write(root.join(format!("{transcript}.stdout")), stdout).unwrap();
        let invocation = &plan["invocations"][index];
        let receipt = json!({"schema_version":1, "subject":plan["subject"], "test":invocation["test"],
                            "build":invocation["capture"]["build"], "libtest_args":argv,
                            "returncode":0, "transcript_sha256":transcript});
        let receipt = serde_json::to_vec(&receipt).unwrap();
        let pin = input::sha256(&receipt);
        fs::write(root.join(format!("{pin}.json")), receipt).unwrap();
        let capture = &mut plan["invocations"][index]["capture"];
        capture["transcript_sha256"] = json!(transcript);
        capture["receipt_sha256"] = json!(pin);
    }

    fn retain(root: &Path, stdout: &str) -> Value {
        let inventory = root.join(INVENTORY);
        fs::create_dir_all(inventory.parent().unwrap()).unwrap();
        fs::write(inventory, REGISTER).unwrap();
        let subject = json!({
            "inventory_sha256":input::sha256(REGISTER.as_bytes()),
            "source_sha":"a".repeat(40), "source_sha256":"b".repeat(64), "lock_sha256":"c".repeat(64),
            "version":"0.5.0", "platform":"x86_64-pc-windows-msvc", "toolchain":"rustc 1.83.0",
            "run_id":13, "run_attempt":2
        });
        let test = json!({"package":"tirith", "target_kind":"test", "target_name":"provider_checks", "name":"checks::paths"});
        let build = json!({"build_sha256":"d".repeat(64), "binary_sha256":"e".repeat(64),
                           "harness_sha256":"f".repeat(64), "runtime_sha256":"1".repeat(64)});
        let row = |variant: &str| {
            json!({"case_id":"coverage_truth", "variant":variant, "total":6,
            "counters":[["disabled",1],["not_applicable",1],["complete",2],["partial",1],["failed",1],["decisions",6]],
            "total_masks":{"partitions":[["disabled","not_applicable","complete","partial","failed"],["decisions"]]}})
        };
        let mut plan = json!({"schema_version":1, "subject":subject, "invocations":[{"test":test,
            "observations":[row("cache"),row("inline")], "capture":{"build":build}}]});
        let argv = json!([
            "checks::paths",
            "--exact",
            "--nocapture",
            "--test-threads=1"
        ]);
        retain_launch(root, &mut plan, 0, &argv, stdout);
        plan
    }

    fn args(root: &Path, plan: &Value) -> Args {
        let bytes = serde_json::to_vec(plan).unwrap();
        let plan = root.join("plan.json");
        fs::write(&plan, &bytes).unwrap();
        Args {
            plan,
            plan_sha256: input::sha256(&bytes),
            inventory_root: root.to_owned(),
            inventory_sha256: input::sha256(REGISTER.as_bytes()),
            root: root.to_owned(),
        }
    }

    #[test]
    fn observes_multiple_partitions_and_variants_in_one_invocation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for stdout in [
            output(CACHE, INLINE),
            output(CACHE, INLINE).replace('\n', "\r\n"),
        ] {
            let plan = retain(root, &stdout);
            let report = run(args(root, &plan)).unwrap();
            assert_eq!(report["status"], "passed");
            let invocation = &report["invocations"][0];
            assert_eq!(invocation["opt_in"], false);
            assert_eq!(invocation["filtered_out"], 8);
            assert_eq!(
                invocation["observations"][0]["counters"][2],
                json!(["complete", 2])
            );
            assert_eq!(invocation["observations"][1]["variant"], "inline");
            assert_eq!(invocation["observations"][1]["total"], 6);
        }
    }

    #[test]
    fn opt_in_binds_the_final_argument_and_requires_one_pass() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let good = output(CACHE, INLINE);
        let mut plan = retain(root, &good);
        plan["invocations"][0]["opt_in"] = json!(true);
        assert!(run(args(root, &plan)).is_err());

        let argv = json!([
            "checks::paths",
            "--exact",
            "--nocapture",
            "--test-threads=1",
            "--ignored"
        ]);
        let mut wrong = argv.clone();
        wrong.as_array_mut().unwrap().swap(3, 4);
        retain_launch(root, &mut plan, 0, &wrong, &good);
        assert!(run(args(root, &plan)).is_err());
        for stdout in [
            good.replace("1 passed", "0 passed"),
            good.replace("0 ignored", "1 ignored"),
            good.replace("\nok\n", "\nignored\n"),
        ] {
            retain_launch(root, &mut plan, 0, &argv, &stdout);
            assert!(run(args(root, &plan)).is_err());
        }
        retain_launch(root, &mut plan, 0, &argv, &good);
        let report = run(args(root, &plan)).unwrap();
        assert_eq!(report["status"], "passed");
        assert_eq!(report["invocations"][0]["opt_in"], true);
        for selection in [json!(false), json!("true"), Value::Null] {
            plan["invocations"][0]["opt_in"] = selection;
            assert!(run(args(root, &plan)).is_err());
        }

        plan["invocations"][0]["opt_in"] = json!(true);
        plan["invocations"][0]["capture"] = Value::Null;
        let report = run(args(root, &plan)).unwrap();
        assert_eq!(report["status"], "incomplete");
        assert_eq!(report["invocations"][0]["opt_in"], true);
        // A different selection mode does not make a second exact test.
        let mut duplicate = plan["invocations"][0].clone();
        duplicate["opt_in"] = json!(false);
        duplicate["observations"][0]["variant"] = json!("other_cache");
        duplicate["observations"][1]["variant"] = json!("other_inline");
        plan["invocations"].as_array_mut().unwrap().push(duplicate);
        assert!(run(args(root, &plan)).is_err());
    }

    #[test]
    fn standalone_replay_requires_its_exact_role_and_separate_build() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut plan = retain(root, &output(CACHE, INLINE));
        let name = "replay::tests::qualification_identity";
        let argv = json!([name, "--exact", "--nocapture", "--test-threads=1"]);
        let stdout = format!(
            "\nrunning 1 test\ntest {name} ... TIRITH_OBS qualification_identity decision_replay 2 1 1\nok\n\n{SUMMARY}\n"
        );
        let standalone = json!({
            "test":{"package":"tirith-qualification","target_kind":"bin",
                    "target_name":"tirith-qualification","name":name},
            "observations":[{"case_id":"qualification_identity","variant":"decision_replay",
                "total":2,"counters":[["accepted_exact",1],["stale_refused",1]],
                "total_masks":{"partitions":[["accepted_exact","stale_refused"]]}}],
            "capture":{"build":{"build_sha256":"2".repeat(64),"binary_sha256":"3".repeat(64),
                                "harness_sha256":"4".repeat(64),"runtime_sha256":null}}
        });
        plan["invocations"].as_array_mut().unwrap().push(standalone);
        retain_launch(root, &mut plan, 1, &argv, &stdout);
        let report = run(args(root, &plan)).unwrap();
        assert_eq!(report["status"], "passed");
        assert_eq!(report["invocations"][1]["observations"][0]["total"], 2);

        // Give the substituted identity a matching receipt, not just a bad pin.
        for field in [
            "build_sha256",
            "harness_sha256",
            "binary_sha256",
            "runtime_sha256",
        ] {
            let mut changed = plan.clone();
            changed["invocations"][1]["capture"]["build"][field] =
                plan["invocations"][0]["capture"]["build"][field].clone();
            retain_launch(root, &mut changed, 1, &argv, &stdout);
            assert!(run(args(root, &changed)).is_err(), "{field}");
        }

        // Scope checks apply even without a receipt or a transcript.
        plan["invocations"].as_array_mut().unwrap().remove(0);
        plan["invocations"][0]["capture"] = Value::Null;
        plan["invocations"][0]["opt_in"] = json!(false);
        assert_eq!(run(args(root, &plan)).unwrap()["status"], "incomplete");
        for (field, wrong) in [
            ("/test/name", json!("replay::tests::other")),
            ("/test/target_name", json!("tirith")),
            ("/test/target_kind", json!("test")),
            (
                "/test",
                json!({"package":"tirith","target_kind":"bin","target_name":"tirith","name":name}),
            ),
            ("/opt_in", json!(true)),
            ("/observations/0/case_id", json!("coverage_truth")),
            ("/observations/0/variant", json!("other")),
        ] {
            let mut changed = plan.clone();
            *changed["invocations"][0].pointer_mut(field).unwrap() = wrong;
            assert!(run(args(root, &changed)).is_err(), "{field}");
        }
        let inventory = REGISTER.replace("INV-21", "INV-20");
        fs::write(root.join(INVENTORY), &inventory).unwrap();
        let pin = input::sha256(inventory.as_bytes());
        plan["subject"]["inventory_sha256"] = json!(pin);
        let mut request = args(root, &plan);
        request.inventory_sha256 = pin;
        assert!(run(request).is_err());
    }

    fn disjoint_plan(root: &Path, total: u64, counts: [u64; 4]) -> Value {
        let [disabled, na, complete, partial] = counts;
        let marker =
            format!("TIRITH_OBS coverage_truth cache {total} {disabled} {na} {complete} {partial}");
        let mut plan = retain(root, &output(&marker, INLINE));
        let row = &mut plan["invocations"][0]["observations"][0];
        row["total_masks"] = json!("disjoint_subset");
        row["total"] = json!(total);
        row["counters"] = json!([
            ["disabled", disabled],
            ["not_applicable", na],
            ["complete", complete],
            ["partial", partial]
        ]);
        plan
    }

    #[test]
    fn disjoint_subset_accepts_partial_and_exact_coverage_without_a_residual() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (total, counts) in [
            (6, [1, 1, 2, 1]),
            (6, [0, 1, 0, 1]),
            (6, [1, 1, 2, 2]),
            (u64::MAX, [1, 1, 2, u64::MAX - 4]),
        ] {
            let plan = disjoint_plan(root, total, counts);
            let report = run(args(root, &plan)).unwrap();
            let row = &report["invocations"][0]["observations"][0];
            assert_eq!(row["status"], "passed");
            assert_eq!(row["total_masks"], "disjoint_subset");
            assert_eq!(row["total"], total);
            assert_eq!(
                row["counters"],
                plan["invocations"][0]["observations"][0]["counters"]
            );
        }
    }

    #[test]
    fn disjoint_subset_rejects_pinned_excess_and_overflow_even_without_capture() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for (total, counts) in [(6, [1, 1, 2, 3]), (u64::MAX, [1, 1, 2, u64::MAX - 3])] {
            let mut plan = disjoint_plan(root, total, counts);
            assert!(run(args(root, &plan)).is_err());
            plan["invocations"][0]["capture"] = Value::Null;
            assert!(run(args(root, &plan)).is_err());
        }
    }

    #[test]
    fn disjoint_subset_requires_explicit_mode_and_exact_pins() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut plan = disjoint_plan(root, 6, [1, 1, 2, 1]);
        for (field, wrong) in [
            ("/total", json!(7)),
            ("/counters/2/1", json!(1)),
            ("/total_masks", json!("disjoint")),
            ("/total_masks", json!({"disjoint_subset":[]})),
            ("/total_masks", Value::Null),
        ] {
            let mut changed = plan.clone();
            *changed["invocations"][0]["observations"][0]
                .pointer_mut(field)
                .unwrap() = wrong;
            assert!(run(args(root, &changed)).is_err(), "{field}");
        }
        plan["invocations"][0]["observations"][0]
            .as_object_mut()
            .unwrap()
            .remove("total_masks");
        assert!(run(args(root, &plan)).is_err());
    }

    #[test]
    fn overlapping_effects_still_require_every_exact_count() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut plan = retain(
            root,
            &output("TIRITH_OBS coverage_truth cache 6 4 4 3", INLINE),
        );
        let row = &mut plan["invocations"][0]["observations"][0];
        row["total_masks"] = json!("overlapping");
        row["counters"] = json!([["lookups", 4], ["decisions", 4], ["explanations", 3]]);
        let report = run(args(root, &plan)).unwrap();
        let observed = &report["invocations"][0]["observations"][0];
        assert_eq!(observed["total"], 6);
        assert_eq!(observed["total_masks"], "overlapping");
        for (field, wrong) in [
            ("/total", json!(7)),
            ("/counters/1/1", json!(3)),
            (
                "/total_masks",
                json!({"partitions":[["lookups","decisions"]]}),
            ),
            ("/total_masks", Value::Null),
        ] {
            let mut changed = plan.clone();
            *changed["invocations"][0]["observations"][0]
                .pointer_mut(field)
                .unwrap() = wrong;
            assert!(run(args(root, &changed)).is_err());
        }
    }

    #[test]
    fn rejects_reordered_missing_duplicate_skipped_and_malformed_transcripts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let good = output(CACHE, INLINE);
        for stdout in [
            output(INLINE, CACHE),
            output(CACHE, ""),
            output(CACHE, CACHE),
            output(CACHE, &format!("{INLINE}\n{INLINE}")),
            format!("{good}{good}"),
            good.replace("checks::paths", "other::paths"),
            good.replace("running 1 test", "running 0 tests"),
            good.replace("1 passed", "0 passed"),
            good.replace("0 ignored", "1 ignored"),
            good.replace(" ... ", " ... skipped: unavailable\n"),
            good.replace("\nok\n", "\nignored\n"),
            good.replace(" 2 1 1 6", " 1 2 1 6"),
            good.replace(" 2 1 1 6", " 2 1 1"),
            good.replace(" 2 1 1 6", " 2 1 1 6 9"),
            good.replace(" 2 1 1 6", " 02 1 1 6"),
            good.replace("TIRITH_OBS", "\x1b[0mTIRITH_OBS"),
            good.replace("TIRITH_OBS", "TIRITH_MATRIX"),
            good.replace("cache 6", "cache 7"),
            format!("{good}{CACHE}\n"),
        ] {
            // Give each bad output its own valid pins; digest checks alone do not suffice.
            let plan = retain(root, &stdout);
            assert!(run(args(root, &plan)).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_selections_and_false_totals_even_when_pinned() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let plan = retain(root, &output(CACHE, INLINE));
        for bad in [
            json!([]),
            json!([["complete"]]),
            json!([["decisions", "decisions"]]),
            json!([["decisions"], ["unknown"]]),
            json!([["decisions"], ["decisions"]]),
        ] {
            let mut changed = plan.clone();
            changed["invocations"][0]["observations"][0]["total_masks"]["partitions"] = bad;
            assert!(run(args(root, &changed)).is_err());
        }
        let mut changed = plan.clone();
        let row = &mut changed["invocations"][0]["observations"][0];
        row["counters"].as_array_mut().unwrap().swap(0, 1);
        row["total_masks"]["partitions"][0]
            .as_array_mut()
            .unwrap()
            .swap(0, 1);
        assert!(run(args(root, &changed)).is_err());
        let mut changed = plan.clone();
        changed["invocations"]
            .as_array_mut()
            .unwrap()
            .push(plan["invocations"][0].clone());
        assert!(run(args(root, &changed)).is_err());
        let mut changed = retain(root, &output(CACHE, CACHE));
        changed["invocations"][0]["observations"][1]["variant"] = json!("cache");
        assert!(run(args(root, &changed)).is_err());
        let mut changed = retain(root, &output(&CACHE.replace("cache 6", "cache 7"), INLINE));
        changed["invocations"][0]["observations"][0]["total"] = json!(7);
        assert!(run(args(root, &changed)).is_err());
    }

    #[test]
    fn successful_stdout_cannot_override_a_failed_or_different_launch() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut plan = retain(root, &output(CACHE, INLINE));
        let pin = plan["invocations"][0]["capture"]["receipt_sha256"]
            .as_str()
            .unwrap();
        let bytes = fs::read(root.join(format!("{pin}.json"))).unwrap();
        for (field, wrong) in [
            ("/returncode", json!(1)),
            ("/libtest_args/1", json!("--ignored")),
            ("/libtest_args/3", json!("--test-threads=2")),
            ("/transcript_sha256", json!("7".repeat(64))),
        ] {
            let mut receipt: Value = serde_json::from_slice(&bytes).unwrap();
            *receipt.pointer_mut(field).unwrap() = wrong;
            let changed = serde_json::to_vec(&receipt).unwrap();
            let digest = input::sha256(&changed);
            fs::write(root.join(format!("{digest}.json")), changed).unwrap();
            plan["invocations"][0]["capture"]["receipt_sha256"] = json!(digest);
            assert!(run(args(root, &plan)).is_err());
        }
    }

    #[test]
    fn rejects_stale_receipts_and_substituted_retained_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let plan = retain(root, &output(CACHE, INLINE));
        for (field, wrong) in [
            ("/subject/run_attempt", json!(3)),
            ("/subject/run_id", json!(14)),
            ("/subject/platform", json!("aarch64-apple-darwin")),
            ("/subject/toolchain", json!("rustc 1.84.0")),
            ("/subject/source_sha", json!("8".repeat(40))),
            ("/subject/source_sha256", json!("8".repeat(64))),
            ("/subject/lock_sha256", json!("8".repeat(64))),
            ("/subject/version", json!("0.5.1")),
            ("/invocations/0/test/target_name", json!("other")),
            (
                "/invocations/0/capture/build/build_sha256",
                json!("8".repeat(64)),
            ),
            (
                "/invocations/0/capture/build/binary_sha256",
                json!("8".repeat(64)),
            ),
            (
                "/invocations/0/capture/build/harness_sha256",
                json!("8".repeat(64)),
            ),
            (
                "/invocations/0/capture/build/runtime_sha256",
                json!("8".repeat(64)),
            ),
        ] {
            let mut changed = plan.clone();
            *changed.pointer_mut(field).unwrap() = wrong;
            assert!(run(args(root, &changed)).is_err());
        }
        let mut wrong_pin = args(root, &plan);
        wrong_pin.plan_sha256 = "9".repeat(64);
        assert!(run(wrong_pin).is_err());
        let sha = plan["invocations"][0]["capture"]["transcript_sha256"]
            .as_str()
            .unwrap();
        fs::write(
            root.join(format!("{sha}.stdout")),
            output(CACHE, INLINE).replace("0.01s", "0.02s"),
        )
        .unwrap();
        assert!(run(args(root, &plan)).is_err());
        let plan = retain(root, &output(CACHE, INLINE));
        fs::write(root.join(INVENTORY), REGISTER.replace("macos", "linux")).unwrap();
        assert!(run(args(root, &plan)).is_err());
    }

    #[test]
    fn unobserved_invocations_still_require_valid_run_numbers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut plan = retain(root, &output(CACHE, INLINE));
        plan["invocations"][0]["capture"] = Value::Null;
        for field in ["run_id", "run_attempt"] {
            for invalid in [
                json!("1"),
                json!(1.0),
                json!(-1),
                json!(0),
                json!(1u64 << 63),
            ] {
                plan["subject"][field] = invalid;
                assert!(run(args(root, &plan)).is_err(), "{field}");
            }
            plan["subject"][field] = json!(i64::MAX);
            assert_eq!(run(args(root, &plan)).unwrap()["status"], "incomplete");
        }
    }

    #[test]
    fn unobserved_hosts_are_never_credited() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut plan = retain(root, &output(CACHE, INLINE));
        plan["invocations"][0]["observations"][1]["case_id"] = json!("reconciliation");
        assert!(run(args(root, &plan)).is_err());
        plan["invocations"][0]["capture"] = Value::Null;
        let report = run(args(root, &plan)).unwrap();
        assert_eq!(report["status"], "incomplete");
        let rows = &report["invocations"][0]["observations"];
        assert_eq!(rows[0]["status"], "missing_evidence");
        assert_eq!(rows[1]["status"], "unsupported");
        assert!(rows[0].get("total").is_none());
        assert!(rows[1].get("counters").is_none());
    }
}
