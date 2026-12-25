//! Replay one disposable historical_reader_probe exchange, never a live downgrade.
//! The operator pins the graph map before collection and authenticates the ordered
//! observations separately. Harness hashes identify compiled integration tests;
//! the common probe hash identifies their reviewed source. Retain each invocation's
//! stdout as <transcript_sha256>.stdout, including `version --provenance --format json`
//! for each CLI. Do not publish raw provenance (which can contain local paths).

use crate::input;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const GRAPHS: [&str; 3] = ["published", "supported", "proposed"];
const SCOPE: &str = "disposable_historical_records";
const LEGACY_DATES: [&str; 2] = ["2016-12-31T23:59:60Z", "9999-12-31T23:59:59Z"];
// Signed v0.5.0 release-compatibility.json executable pins and source lock,
// as in scripts/measure-shell-latency.py. A source rebuild is not the release.
const PUBLISHED_LOCK: &str = "c530f7189a5c690b843121961fe4c56707854d877a9b8f621b7162422468bdb4";
const MACOS_CLI: &str = "e86179e44459fef0d0e8790cf1c12ccc9729b870557ebbd68adfee4eff6c6bbc";
const LINUX_CLI: &str = "f85be2e601d26e2995bc85c9df7a85a2fff141f7166153b7e0f82a037a2a8835";

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Preselected graph identities, not inferred from probe output.
    #[arg(long)]
    expectations: PathBuf,
    #[arg(long)]
    expectations_sha256: String,
    /// Independently retained controller receipts, in execution order.
    #[arg(long)]
    observations: PathBuf,
    #[arg(long)]
    observations_sha256: String,
    /// Immutable content-addressed stdout directory.
    #[arg(long)]
    root: PathBuf,
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Selection {
    scope: String,
    observed_on: String,
    target: String,
    probe_sha256: String,
    legacy_dates: [String; 2],
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Build {
    source_sha256: String,
    lock_sha256: String,
    harness_sha256: String,
    cli_sha256: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Expectations {
    schema_version: u8,
    selection: Selection,
    graphs: BTreeMap<String, Build>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observations {
    schema_version: u8,
    expectations_sha256: String,
    selection: Selection,
    substituted_users: bool,
    proofs: BTreeMap<String, Capture>,
    phases: Vec<Phase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    returncode: i32,
    transcript_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Phase {
    phase: String,
    writer: String,
    reader: String,
    build: Build,
    // Controller hash of the original writer's index.json, also the witness
    // checked by the recovery harness after the proposed reader's cross-read.
    writer_index_sha256: String,
    capture: Capture,
}

impl Capture {
    fn stdout(&self, root: &Path) -> Result<Vec<u8>, String> {
        let pin = &self.transcript_sha256;
        if self.returncode != 0 || !input::valid_sha(pin, 64) {
            return Err("failed or unpinned invocation".into());
        }
        let bytes = input::read(root, Path::new(&format!("{pin}.stdout")), 128 << 10)?;
        if input::sha256(&bytes) != *pin {
            return Err("reader transcript mismatch".into());
        }
        Ok(bytes)
    }
}

fn date(s: &str) -> bool {
    let mut fields = s.split('-');
    let mut part = |width| {
        fields
            .next()
            .filter(|v| v.len() == width && v.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|v| v.parse::<u16>().ok())
    };
    let (Some(y), Some(m), Some(d)) = (part(4), part(2), part(2)) else {
        return false;
    };
    let days = match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return false,
    };
    y != 0 && (1..=days).contains(&d) && fields.next().is_none()
}

fn identities(plan: &Expectations, observed: &Observations, args: &Args) -> Result<(), String> {
    let selection = &plan.selection;
    let published = match selection.target.as_str() {
        "aarch64-apple-darwin" => MACOS_CLI,
        "x86_64-unknown-linux-gnu" => LINUX_CLI,
        _ => return Err("no signed executable pin for selected target".into()),
    };
    if plan.schema_version != 1
        || observed.schema_version != 1
        || observed.expectations_sha256 != args.expectations_sha256
        || observed.selection != *selection
        || observed.substituted_users
        || selection.scope != SCOPE
        || !date(&selection.observed_on)
        || selection.legacy_dates != LEGACY_DATES
        || !input::valid_sha(&selection.probe_sha256, 64)
        || plan.graphs.len() != 3
        || observed.proofs.len() != 3
        || observed.phases.len() != 11
    {
        return Err("wrong reader selection".into());
    }
    let mut images = BTreeSet::new();
    for name in GRAPHS {
        let build = plan.graphs.get(name).ok_or("missing reader graph")?;
        let proof = observed.proofs.get(name).ok_or("missing CLI proof")?;
        if ![
            &build.source_sha256,
            &build.lock_sha256,
            &build.harness_sha256,
            &build.cli_sha256,
        ]
        .into_iter()
        .all(|s| input::valid_sha(s, 64))
            || !images.insert(&build.cli_sha256)
            || !images.insert(&build.harness_sha256)
            || build.version.is_empty()
            || build.version.len() > 80
            || !build
                .version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
            || (name == "published"
                && (build.version != "0.5.0"
                    || build.cli_sha256 != published
                    || build.lock_sha256 != PUBLISHED_LOCK))
        {
            return Err("invalid reader identity".into());
        }
        let facts = input::json(&proof.stdout(&args.root)?)?;
        let compatibility = &facts["lifecycle"]["compatibility"];
        let (contract, receipts) = if name == "published" {
            (1, json!([3, 4]))
        } else {
            (2, json!([3, 4, 5, 6]))
        };
        if facts["binary_sha256"] != build.cli_sha256
            || facts["version"] != build.version
            || facts["target"] != selection.target
            || compatibility["state_contract_version"] != contract
            || compatibility["persisted_formats"]["shell_execution_receipt"] != receipts
        {
            return Err("wrong CLI proof".into());
        }
    }
    Ok(())
}

// The integration test has three opt-in tests. Accept pretty libtest's serial
// and parallel prefix placement, never a marker embedded in other diagnostics.
fn marker(raw: &[u8], test: &str) -> Result<Value, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "invalid reader stdout")?;
    let mut lines = text.lines().filter(|s| !s.is_empty());
    if !text.ends_with('\n') || lines.next() != Some("running 1 test") {
        return Err("expected one reader invocation".into());
    }
    let prefix = format!("test {test} ... ");
    let first = lines.next().ok_or("missing reader output")?;
    let second = lines.next().ok_or("missing reader result")?;
    let body = match (first.strip_prefix(&prefix), second.strip_prefix(&prefix)) {
        (Some(m), None) if second == "ok" => m,
        (None, Some("ok")) => first,
        _ => return Err("wrong reader test or outcome".into()),
    };
    let duration = lines
        .next()
        .and_then(|s| {
            s.strip_prefix(
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in ")
        })
        .and_then(|s| s.strip_suffix('s'))
        .and_then(|s| s.split_once('.'))
        .ok_or("missing reader summary")?;
    if lines.next().is_some()
        || [duration.0, duration.1]
            .iter()
            .any(|v| v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("unexpected reader output".into());
    }
    input::json(
        body.strip_prefix("TIRITH_HISTORY ")
            .ok_or("missing reader marker")?
            .as_bytes(),
    )
}

fn writer_decisions() -> Value {
    let changed = b"# preserve layout\nstrict_warn: true   # operator\nparanoia: 2\n";
    let yaml = json!(["YAML parse error", null, "block"]);
    json!({"setup":[input::sha256(changed),"undone",1],
        "diagnostics":[yaml,yaml,yaml,yaml,["Policy migration error","schema_version","block"]],
        "warning":["warn",true,"schemeless_to_sink"],"obligations":[[2,false,2,false],[3,true,3,true]],
        "deny":"block","permissions":[true,false],"steps":[2,1]})
}

fn exchange(plan: &Expectations, phases: &[Phase], root: &Path) -> Result<(), String> {
    let mut bundles = BTreeMap::new();
    let mut reads = BTreeSet::new();
    let mut recoveries = BTreeSet::new();
    let decisions = writer_decisions();
    for row in phases {
        let (w, r) = (row.writer.as_str(), row.reader.as_str());
        let writer = plan.graphs.get(w).ok_or("unknown writer")?;
        let reader = plan.graphs.get(r).ok_or("unknown reader")?;
        let index = &row.writer_index_sha256;
        if row.build != *reader || !input::valid_sha(index, 64) {
            return Err("mismatched reader launch".into());
        }
        let records = 15;
        let (test, expected) = if row.phase == "write" {
            if w != r
                || bundles.values().any(|old| *old == index)
                || bundles.insert(w, index).is_some()
            {
                return Err("invalid or duplicate writer".into());
            }
            (
                "historical_writer",
                json!({"phase":"write","graph":w,"cli_sha256":writer.cli_sha256,
                "writer_index_sha256":index,"records":records,"decisions":decisions}),
            )
        } else {
            if bundles.get(w) != Some(&index) || !bundles.contains_key(r) {
                return Err("unpaired reader or substituted bundle".into());
            }
            let test = match row.phase.as_str() {
                "read" if w != r && reads.insert((w, r)) => "historical_reader",
                "recover"
                    if w == r
                        && w != "proposed"
                        && reads.contains(&(w, "proposed"))
                        && recoveries.insert(w) =>
                {
                    "historical_recovery"
                }
                _ => return Err("invalid read or recovery sequence".into()),
            };
            let downgrade = if w != "published" && r == "published" {
                "refused_by_probe_contract_2"
            } else {
                "not_qualified"
            };
            (
                test,
                json!({"phase":row.phase,"writer":w,"reader":r,"writer_sha256":writer.cli_sha256,
                "reader_sha256":reader.cli_sha256,"writer_index_sha256":index,
                "records":records,"signed_lines":2,"replay":"replayed",
                "legacy_deadlines":"preserved","live_downgrade":downgrade}),
            )
        };
        if marker(&row.capture.stdout(root)?, test)? != expected {
            return Err("mismatched historical observation".into());
        }
    }
    if (bundles.len(), reads.len(), recoveries.len()) != (3, 6, 2) {
        return Err("incomplete historical exchange".into());
    }
    Ok(())
}

pub(crate) fn run(args: Args) -> Result<Value, String> {
    let plan: Expectations = serde_json::from_value(input::pinned_json(
        &args.expectations,
        &args.expectations_sha256,
        64 << 10,
    )?)
    .map_err(|_| "invalid reader expectations")?;
    let observed: Observations = serde_json::from_value(input::pinned_json(
        &args.observations,
        &args.observations_sha256,
        64 << 10,
    )?)
    .map_err(|_| "invalid reader observations")?;
    identities(&plan, &observed, &args)?;
    exchange(&plan, &observed.phases, &args.root)?;
    Ok(
        json!({"status":"passed","scope":SCOPE,"target":plan.selection.target,
        "observed_on":plan.selection.observed_on,"legacy_dates":LEGACY_DATES,
        "expectations_sha256":args.expectations_sha256,"observations_sha256":args.observations_sha256,
        "writers":3,"directed_reads":6,"original_reader_recoveries":2,
        "live_downgrade":"not_qualified","migration":"not_qualified","release":"not_qualified"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn capture(root: &Path, stdout: &str) -> Value {
        let hash = input::sha256(stdout.as_bytes());
        fs::write(root.join(format!("{hash}.stdout")), stdout).unwrap();
        json!({"returncode":0,"transcript_sha256":hash})
    }

    fn history(root: &Path, test: &str, marker: &Value) -> Value {
        capture(root, &format!("\nrunning 1 test\ntest historical_{test} ... TIRITH_HISTORY {marker}\nok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out; finished in 0.15s\n\n"))
    }

    fn fixture(root: &Path) -> (Value, Value) {
        let selection = json!({"scope":SCOPE,"target":"aarch64-apple-darwin","observed_on":"2024-02-29",
            "probe_sha256":"f".repeat(64),"legacy_dates":LEGACY_DATES});
        let mut graphs = json!({});
        let mut proofs = json!({});
        let mut phases = Vec::new();
        let hash = |name: &str, kind: &str| input::sha256(format!("{name}-{kind}").as_bytes());
        for name in GRAPHS {
            let published = name == "published";
            let cli = if published {
                MACOS_CLI.to_owned()
            } else {
                hash(name, "cli")
            };
            let lock = if published {
                PUBLISHED_LOCK.to_owned()
            } else {
                hash(name, "lock")
            };
            graphs[name] = json!({"cli_sha256":cli,"version":"0.5.0","lock_sha256":lock,
                "source_sha256":hash(name,"source"),"harness_sha256":hash(name,"harness")});
            let (contract, formats) = if published {
                (1, json!([3, 4]))
            } else {
                (2, json!([3, 4, 5, 6]))
            };
            let facts = json!({"version":"0.5.0","binary_sha256":cli,"target":selection["target"],
                "lifecycle":{"compatibility":{"state_contract_version":contract,
                "persisted_formats":{"shell_execution_receipt":formats}}}});
            proofs[name] = capture(root, &facts.to_string());
            let marker = json!({"phase":"write","graph":name,"cli_sha256":cli,
                "writer_index_sha256":hash(name,"index"),"records":15,"decisions":writer_decisions()});
            phases.push(
                json!({"phase":"write","writer":name,"reader":name,"build":graphs[name],
                "writer_index_sha256":hash(name,"index"),"capture":history(root,"writer",&marker)}),
            );
        }
        for (w, r, downgrade) in [
            ("published", "supported", false),
            ("published", "proposed", false),
            ("supported", "published", true),
            ("supported", "proposed", false),
            ("proposed", "published", true),
            ("proposed", "supported", false),
            ("published", "published", false),
            ("supported", "supported", false),
        ] {
            let (phase, test) = if w == r {
                ("recover", "recovery")
            } else {
                ("read", "reader")
            };
            let marker = json!({"phase":phase,"writer":w,"reader":r,"records":15,
                "writer_sha256":graphs[w]["cli_sha256"],"reader_sha256":graphs[r]["cli_sha256"],
                "writer_index_sha256":hash(w,"index"),
                "legacy_deadlines":"preserved","signed_lines":2,"replay":"replayed",
                "live_downgrade":if downgrade {"refused_by_probe_contract_2"} else {"not_qualified"}});
            phases.push(
                json!({"phase":phase,"writer":w,"reader":r,"build":graphs[r],
                "writer_index_sha256":hash(w,"index"),"capture":history(root,test,&marker)}),
            );
        }
        (
            json!({"schema_version":1,"selection":selection,"graphs":graphs}),
            json!({"schema_version":1,"selection":selection,"substituted_users":false,
            "proofs":proofs,"phases":phases}),
        )
    }

    // Re-pin each mutated collection so rejection cannot rely on a stale outer digest.
    fn args(root: &Path, plan: &Value, mut observed: Value) -> Args {
        let expectations = root.join("expected.json");
        let observations = root.join("observed.json");
        let bytes = serde_json::to_vec(plan).unwrap();
        let expectations_sha256 = input::sha256(&bytes);
        fs::write(&expectations, bytes).unwrap();
        observed["expectations_sha256"] = json!(expectations_sha256);
        let bytes = serde_json::to_vec(&observed).unwrap();
        let observations_sha256 = input::sha256(&bytes);
        fs::write(&observations, bytes).unwrap();
        Args {
            expectations,
            expectations_sha256,
            observations,
            observations_sha256,
            root: root.into(),
        }
    }

    #[test]
    fn complete_exchange_is_not_a_live_downgrade_or_migration() {
        let dir = tempdir().unwrap();
        let (plan, observed) = fixture(dir.path());
        let report = run(args(dir.path(), &plan, observed)).unwrap();
        assert_eq!(report["status"], "passed");
        assert_eq!(report["original_reader_recoveries"], 2);
        assert_eq!(report["live_downgrade"], "not_qualified");
        assert_eq!(report["migration"], "not_qualified");
    }

    #[test]
    fn same_version_cli_and_harness_swaps_are_refused() {
        let dir = tempdir().unwrap();
        let (plan, observed) = fixture(dir.path());
        for field in [
            "cli_sha256",
            "lock_sha256",
            "harness_sha256",
            "source_sha256",
        ] {
            let mut changed = observed.clone();
            changed["phases"][4]["build"][field] = plan["graphs"]["supported"][field].clone();
            assert!(run(args(dir.path(), &plan, changed)).is_err());
        }
        let mut swapped = observed.clone();
        swapped["proofs"]["proposed"] = observed["proofs"]["supported"].clone();
        swapped["proofs"]["supported"] = observed["proofs"]["proposed"].clone();
        assert!(run(args(dir.path(), &plan, swapped)).is_err());
        let mut wrong_version = plan.clone();
        wrong_version["graphs"]["supported"]["version"] = json!("0.5.0-dev");
        assert_eq!(
            run(args(dir.path(), &wrong_version, observed.clone())).unwrap_err(),
            "wrong CLI proof"
        );
        let mut unsigned = plan;
        unsigned["graphs"]["published"]["cli_sha256"] = json!(LINUX_CLI);
        assert_eq!(
            run(args(dir.path(), &unsigned, observed)).unwrap_err(),
            "invalid reader identity"
        );
    }

    #[test]
    fn skipped_proofs_substituted_users_and_wrong_scope_are_refused() {
        let dir = tempdir().unwrap();
        let (plan, observed) = fixture(dir.path());
        let mut missing = observed.clone();
        missing["proofs"]
            .as_object_mut()
            .unwrap()
            .remove("published");
        assert!(run(args(dir.path(), &plan, missing)).is_err());
        for (pointer, value) in [
            ("/proofs/supported/returncode", json!(77)),
            ("/phases/3/capture/returncode", json!(1)),
            ("/substituted_users", json!(true)),
            ("/selection/observed_on", json!("2023-02-29")),
            ("/selection/scope", json!("live_downgrade")),
            ("/selection/legacy_dates/1", json!("9998-12-31T23:59:59Z")),
        ] {
            let mut changed = observed.clone();
            let mut selected = plan.clone();
            *changed.pointer_mut(pointer).unwrap() = value.clone();
            if let Some(field) = selected.pointer_mut(pointer) {
                *field = value;
            }
            assert!(run(args(dir.path(), &selected, changed)).is_err());
        }
    }

    #[test]
    fn every_direction_and_original_bundle_recovery_are_required() {
        let dir = tempdir().unwrap();
        let (plan, observed) = fixture(dir.path());
        for index in 0..11 {
            let mut missing = observed.clone();
            missing["phases"].as_array_mut().unwrap().remove(index);
            assert!(run(args(dir.path(), &plan, missing)).is_err());
        }
        for (dst, src) in [(2, 1), (4, 3), (9, 10)] {
            let mut repeated = observed.clone();
            repeated["phases"][dst] = observed["phases"][src].clone();
            assert!(run(args(dir.path(), &plan, repeated)).is_err());
        }
        let mut early = observed.clone();
        early["phases"].as_array_mut().unwrap().swap(4, 9);
        assert!(run(args(dir.path(), &plan, early)).is_err());
        let mut substituted = observed.clone();
        for phase in substituted["phases"].as_array_mut().unwrap() {
            if phase["writer"] == "published" {
                phase["writer_index_sha256"] = json!("e".repeat(64));
            }
        }
        assert_eq!(
            run(args(dir.path(), &plan, substituted)).unwrap_err(),
            "mismatched historical observation"
        );
        let mut replaced = observed;
        replaced["phases"][9]["writer_index_sha256"] = json!("e".repeat(64));
        assert!(run(args(dir.path(), &plan, replaced)).is_err());
    }

    #[test]
    fn transcript_must_bind_cli_audit_replay_and_preserved_deadlines() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let (plan, observed) = fixture(root);
        let hash = observed["phases"][4]["capture"]["transcript_sha256"]
            .as_str()
            .unwrap();
        let path = root.join(format!("{hash}.stdout"));
        let raw = fs::read(&path).unwrap();
        let original = marker(&raw, "historical_reader").unwrap();
        for (key, value) in [
            (
                "reader_sha256",
                plan["graphs"]["supported"]["cli_sha256"].clone(),
            ),
            ("signed_lines", json!(1)),
            ("replay", json!("blocked_native")),
            ("records", json!(12)),
            ("legacy_deadlines", json!("recovery_required")),
            ("legacy_deadlines", json!("not_written")),
            ("live_downgrade", json!("allowed")),
        ] {
            let mut changed = observed.clone();
            let mut body = original.clone();
            body[key] = value;
            changed["phases"][4]["capture"] = history(root, "reader", &body);
            assert!(run(args(root, &plan, changed)).is_err());
        }
        let skipped = String::from_utf8(raw).unwrap().replace(
            "1 passed; 0 failed; 0 ignored",
            "0 passed; 0 failed; 1 ignored",
        );
        let mut changed = observed.clone();
        changed["phases"][4]["capture"] = capture(root, &skipped);
        assert!(run(args(root, &plan, changed)).is_err());
        fs::write(path, skipped).unwrap();
        assert_eq!(
            run(args(root, &plan, observed)).unwrap_err(),
            "reader transcript mismatch"
        );
    }
}
