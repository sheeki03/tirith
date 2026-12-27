//! Release-profile security controls that must survive the CLI's default
//! feature graph. The release workflow runs this target with `--release` before
//! packaging so a feature-gated security regression cannot ship silently.

use ed25519_dalek::SigningKey;
use std::collections::HashSet;
use tirith_core::artifact::{ArtifactIdentity, ArtifactInspection, InspectionSubject};
use tirith_core::threatdb::{
    Confidence, Ecosystem, ThreatDb, ThreatDbFormat, ThreatDbWriter, ThreatSource,
};
use tirith_core::verdict::{action_from_findings, Action, RuleId, Severity};

#[test]
fn default_cli_feature_graph_blocks_a_known_malicious_artifact_hash() {
    let malicious_sha = [0xA5; 32];
    let signing_key = SigningKey::from_bytes(&[0x17; 32]);
    let mut writer = ThreatDbWriter::new(1_700_000_000, 1);
    writer.add_artifact_sha256(
        malicious_sha,
        ThreatSource::OssfMalicious,
        Confidence::Confirmed,
        true,
        Some("release-regression"),
    );
    let bytes = writer
        .build_format(ThreatDbFormat::V2, &signing_key)
        .expect("build signed v2 test database");
    let db = ThreatDb::from_bytes(bytes, 0).expect("load signed v2 test database");

    let inspection = ArtifactInspection::new(InspectionSubject::Artifact(ArtifactIdentity {
        ecosystem: Ecosystem::PyPI,
        name: "release-regression".to_string(),
        version: Some("1.0.0".to_string()),
        filename: "release_regression-1.0.0-py3-none-any.whl".to_string(),
        sha256: malicious_sha
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    }));
    let findings = tirith_core::artifact::correlate::correlate_inspection_findings(
        &inspection,
        &[],
        Some(&db),
    );

    assert!(findings.iter().any(|finding| {
        finding.rule_id == RuleId::ArtifactKnownMalicious && finding.severity == Severity::Critical
    }));
    assert_eq!(action_from_findings(&findings), Action::Block);
}

fn yaml_key<'a>(mapping: &'a serde_yaml::Mapping, key: &str) -> &'a serde_yaml::Value {
    mapping
        .get(serde_yaml::Value::String(key.to_string()))
        .unwrap_or_else(|| panic!("YAML mapping is missing {key:?}"))
}

fn workflow_job<'a>(jobs: &'a serde_yaml::Mapping, name: &str) -> &'a serde_yaml::Mapping {
    yaml_key(jobs, name)
        .as_mapping()
        .unwrap_or_else(|| panic!("workflow job {name:?} must be a mapping"))
}

fn joined_run_scripts(job: &serde_yaml::Mapping) -> String {
    yaml_key(job, "steps")
        .as_sequence()
        .expect("workflow job steps sequence")
        .iter()
        .filter_map(|step| {
            step.as_mapping()?
                .get(serde_yaml::Value::String("run".to_string()))?
                .as_str()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(unix)]
fn named_step_run<'a>(job: &'a serde_yaml::Mapping, name: &str) -> &'a str {
    yaml_key(job, "steps")
        .as_sequence()
        .expect("workflow job steps sequence")
        .iter()
        .filter_map(serde_yaml::Value::as_mapping)
        .find(|step| {
            step.get(serde_yaml::Value::String("name".to_string()))
                .and_then(serde_yaml::Value::as_str)
                == Some(name)
        })
        .unwrap_or_else(|| panic!("workflow job is missing step {name:?}"))
        .get(serde_yaml::Value::String("run".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .unwrap_or_else(|| panic!("workflow step {name:?} must have a run script"))
}

fn uses_is_immutably_pinned(uses: &str) -> bool {
    if uses.starts_with("./") {
        return true;
    }
    if let Some(image) = uses.strip_prefix("docker://") {
        let digest = image
            .rsplit_once("@sha256:")
            .map(|(_, digest)| digest)
            .unwrap_or_default();
        return digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    let revision = uses
        .rsplit_once('@')
        .map(|(_, revision)| revision)
        .unwrap_or_default();
    revision.len() == 40 && revision.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn assert_immutable_action_reference(
    config_path: &std::path::Path,
    location: &str,
    value: &serde_yaml::Value,
) {
    let uses = value.as_str().unwrap_or_else(|| {
        panic!(
            "action reference at {}:{location} must be a string, got {value:?}",
            config_path.display()
        )
    });
    assert!(
        uses_is_immutably_pinned(uses),
        "action reference at {}:{location} ({uses:?}) must be a local path, a full commit SHA, or a sha256-digest container",
        config_path.display()
    );
}

fn assert_composite_action_uses_are_immutable(
    action_path: &std::path::Path,
    document: &serde_yaml::Value,
) {
    let root = document
        .as_mapping()
        .expect("composite action root mapping");
    let runs = yaml_key(root, "runs")
        .as_mapping()
        .expect("composite action runs mapping");
    let steps = yaml_key(runs, "steps")
        .as_sequence()
        .expect("composite action steps sequence");

    for (index, step) in steps.iter().enumerate() {
        let step = step.as_mapping().expect("composite action step mapping");
        // Skip only when the key is absent. Folding a non-string value into the
        // same `continue` would let `uses: 123` pass the pinning gate unchecked.
        let Some(value) = step.get(serde_yaml::Value::String("uses".to_string())) else {
            continue;
        };
        assert_immutable_action_reference(action_path, &format!("runs.steps[{index}].uses"), value);
    }
}

fn assert_workflow_uses_are_immutable(
    workflow_path: &std::path::Path,
    document: &serde_yaml::Value,
) {
    let root = document.as_mapping().expect("workflow root mapping");
    let jobs = yaml_key(root, "jobs")
        .as_mapping()
        .expect("workflow jobs mapping");

    for (job_name, job) in jobs {
        let job_name = job_name.as_str().expect("string workflow job name");
        let job = job.as_mapping().expect("workflow job mapping");

        // Reusable workflows are referenced directly from a job.
        if let Some(value) = job.get(serde_yaml::Value::String("uses".to_string())) {
            assert_immutable_action_reference(
                workflow_path,
                &format!("jobs.{job_name}.uses"),
                value,
            );
        }

        let Some(steps) = job.get(serde_yaml::Value::String("steps".to_string())) else {
            continue;
        };
        let steps = steps.as_sequence().unwrap_or_else(|| {
            panic!(
                "workflow steps at {}:jobs.{job_name}.steps must be a sequence, got {steps:?}",
                workflow_path.display()
            )
        });
        for (index, step) in steps.iter().enumerate() {
            let step = step.as_mapping().unwrap_or_else(|| {
                panic!(
                    "workflow step at {}:jobs.{job_name}.steps[{index}] must be a mapping, got {step:?}",
                    workflow_path.display()
                )
            });
            let Some(value) = step.get(serde_yaml::Value::String("uses".to_string())) else {
                continue;
            };
            assert_immutable_action_reference(
                workflow_path,
                &format!("jobs.{job_name}.steps[{index}].uses"),
                value,
            );
        }
    }
}

// Index only ordinary workflow files, under the exact local `jobs.*.uses`
// spelling. Never resolve a reference from workflow YAML as a filesystem path.
type Workflows = std::collections::BTreeMap<String, serde_yaml::Value>;

static WORKFLOWS: std::sync::LazyLock<Workflows> = std::sync::LazyLock::new(|| {
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows");
    let mut workflows = Workflows::new();
    for entry in std::fs::read_dir(&directory).expect("read workflow directory") {
        let entry = entry.expect("read workflow directory entry");
        let path = entry.path();
        if !matches!(
            path.extension().and_then(std::ffi::OsStr::to_str),
            Some("yml" | "yaml")
        ) {
            continue;
        }
        assert!(
            entry.file_type().unwrap().is_file(),
            "workflow path must be a regular file: {}",
            path.display()
        );
        let workflow = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let document = serde_yaml::from_str(&workflow)
            .unwrap_or_else(|error| panic!("parse {} as YAML: {error}", path.display()));
        let name = entry
            .file_name()
            .into_string()
            .expect("UTF-8 workflow name");
        workflows.insert(format!("./.github/workflows/{name}"), document);
    }
    assert!(
        !workflows.is_empty(),
        "no workflows in {}",
        directory.display()
    );
    workflows
});

fn action_revision<'a>(steps: &'a serde_yaml::Value, action: &str) -> &'a str {
    let mut revisions = steps.as_sequence().unwrap().iter().filter_map(|step| {
        let (name, revision) = step["uses"].as_str()?.split_once('@')?;
        name.eq_ignore_ascii_case(action).then_some(revision)
    });
    let revision = revisions
        .next()
        .unwrap_or_else(|| panic!("missing {action}"));
    assert!(revisions.next().is_none(), "ambiguous {action} revision");
    revision
}

#[test]
fn github_automation_keeps_all_action_references_immutably_pinned() {
    let repository_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let action_path = repository_root.join("action.yml");
    let action = std::fs::read_to_string(&action_path).expect("read composite action");
    let document: serde_yaml::Value =
        serde_yaml::from_str(&action).expect("composite action must be valid YAML");
    assert_composite_action_uses_are_immutable(&action_path, &document);

    for (path, document) in WORKFLOWS.iter() {
        assert_workflow_uses_are_immutable(std::path::Path::new(path), document);
    }

    // All three entry points ship from one repository. A reviewed pin bump
    // must cover the composite uploader and both analysis modes together.
    let uploader = action_revision(
        &document["runs"]["steps"],
        "github/codeql-action/upload-sarif",
    );
    let jobs = &WORKFLOWS["./.github/workflows/codeql.yml"]["jobs"];
    for job in ["analyze", "local"] {
        for action in ["github/codeql-action/init", "github/codeql-action/analyze"] {
            assert_eq!(
                action_revision(&jobs[job]["steps"], action),
                uploader,
                "{job}: {action}"
            );
        }
    }
}

#[test]
fn composite_scan_action_terminates_options_before_the_input_path() {
    let repository_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let action =
        std::fs::read_to_string(repository_root.join("action.yml")).expect("read composite action");
    let document: serde_yaml::Value =
        serde_yaml::from_str(&action).expect("composite action must be valid YAML");
    let root = document.as_mapping().expect("composite action root");
    let runs = yaml_key(root, "runs").as_mapping().expect("runs mapping");
    let steps = yaml_key(runs, "steps").as_sequence().expect("steps");
    let scan = steps
        .iter()
        .filter_map(serde_yaml::Value::as_mapping)
        .find(|step| yaml_key(step, "name").as_str() == Some("Run scan"))
        .expect("Run scan step");
    let script = yaml_key(scan, "run").as_str().expect("Run scan script");
    assert!(script.contains("tirith scan --sarif \"${IGNORE_ARGS[@]}\" -- \"$INPUT_PATH\""));
    assert!(script.contains(
        "tirith scan --ci --fail-on \"$INPUT_FAIL_ON\" \"${IGNORE_ARGS[@]}\" -- \"$INPUT_PATH\""
    ));
    assert!(!script.contains("tirith scan \"$INPUT_PATH\""));
}

#[test]
fn mutable_docker_tags_are_not_immutable_pins() {
    assert!(!uses_is_immutably_pinned(
        "docker://ghcr.io/example/tool:latest"
    ));
    assert!(uses_is_immutably_pinned(&format!(
        "docker://ghcr.io/example/tool@sha256:{}",
        "ab".repeat(32)
    )));
    assert!(uses_is_immutably_pinned(
        "actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5"
    ));
    assert!(!uses_is_immutably_pinned(
        "github/codeql-action/upload-sarif@v4"
    ));
    assert!(!uses_is_immutably_pinned("actions/checkout@v7"));
    assert!(!uses_is_immutably_pinned("actions/checkout@main"));
    assert!(!uses_is_immutably_pinned("actions/checkout"));
}

fn workflow_dependencies(job: &serde_yaml::Mapping) -> HashSet<&str> {
    yaml_key(job, "needs")
        .as_sequence()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap())
        .collect()
}

fn mentions_secrets(expression: &str) -> bool {
    expression
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .any(|word| word.eq_ignore_ascii_case("secrets"))
}

fn references_secret(value: &serde_yaml::Value) -> bool {
    match value {
        serde_yaml::Value::Mapping(map) => map.iter().any(|(key, value)| {
            // `if` allows expressions without the usual delimiters.
            (key.as_str() == Some("if") && value.as_str().is_some_and(mentions_secrets))
                || references_secret(value)
        }),
        serde_yaml::Value::Sequence(items) => items.iter().any(references_secret),
        serde_yaml::Value::String(text) => text
            .split_once("${{")
            .is_some_and(|(_, tail)| mentions_secrets(tail)),
        _ => false,
    }
}

fn contents_read_only(value: &serde_yaml::Value) -> bool {
    value.as_mapping().is_some_and(|map| {
        map.len() == 1 && map.get("contents").and_then(serde_yaml::Value::as_str) == Some("read")
    })
}

const DEPENDENCY_HEALTH: &str = "./.github/workflows/dependency-health.yml";
const SECURITY_CONTRACTS: &str = "./.github/workflows/security-contracts.yml";
const EVENT_REF: &str = "${{ github.sha }}";
const HISTORICAL_SHA: &str = "3a1a806ce4f20f824f6dccdb0898b8f8345ad39c";

fn dependency_lanes_are_pinned(job: &serde_yaml::Value) -> bool {
    // Only an include-only matrix proves which jobs can enter the historical
    // checkout. The witness must independently name the same immutable tree.
    let matrix = &job["strategy"]["matrix"];
    let Some(rows) = matrix["include"].as_sequence() else {
        return false;
    };
    if matrix.as_mapping().map(serde_yaml::Mapping::len) != Some(1)
        || job.get("if").is_some()
        || job["defaults"]["run"]["working-directory"].as_str() != Some("candidate")
        || job["env"]["HISTORICAL_SHA"].as_str() != Some("${{ matrix.base }}")
    {
        return false;
    }
    let (mut historical, mut current) = (0, 0);
    for row in rows {
        let (Some(mode), Some(rust), Some(fields)) =
            (row["mode"].as_str(), row["rust"].as_str(), row.as_mapping())
        else {
            return false;
        };
        match (mode, rust, row["slot"].as_str(), fields.len()) {
            ("historical", "1.83.0", Some("msrv_183"), 4)
                if row["base"].as_str() == Some(HISTORICAL_SHA) =>
            {
                historical += 1;
            }
            ("msrv", "1.89.0", Some("msrv_189"), 3) => current += 1,
            ("policy" | "deny" | "development" | "release" | "fuzz", _, None, 2)
                if !rust.starts_with("1.83") && !rust.contains("${{") => {}
            _ => return false,
        }
    }
    (historical, current) == (1, 1)
}

fn check_read_only_job(workflow: &str, name: &str, job: &serde_yaml::Value) -> Result<(), String> {
    for forbidden in ["environment", "secrets", "continue-on-error"] {
        if job.get(forbidden).is_some() {
            return Err(format!("{workflow}:{name} sets {forbidden}"));
        }
    }
    if job
        .get("permissions")
        .is_some_and(|p| !contents_read_only(p))
    {
        return Err(format!("{workflow}:{name} overrides read-only permissions"));
    }
    if references_secret(job) {
        return Err(format!("{workflow}:{name} uses a secret"));
    }
    // Check the complete sequence for jobs that pin or consume comparison
    // trees. A second checkout of a permitted path could replace the first.
    let required: &[(&str, &str)] = match (workflow, name) {
        (DEPENDENCY_HEALTH, "observe") => {
            if !dependency_lanes_are_pinned(job) {
                return Err(format!("{workflow}:{name} has unsafe dependency lanes"));
            }
            &[("candidate", EVENT_REF), ("historical", HISTORICAL_SHA)]
        }
        (SECURITY_CONTRACTS, "base") => &[("history", EVENT_REF)],
        (SECURITY_CONTRACTS, "decisions") => &[
            ("reviewed", "${{ needs.base.outputs.sha }}"),
            ("candidate", EVENT_REF),
        ],
        _ => &[],
    };
    let mut remaining = required.iter();
    let steps = job
        .get("steps")
        .map(|steps| steps.as_sequence().expect("workflow steps").as_slice())
        .unwrap_or_default();
    for step in steps {
        let Some((action, _)) = step["uses"].as_str().and_then(|s| s.split_once('@')) else {
            continue;
        };
        if !action.eq_ignore_ascii_case("actions/checkout") {
            continue;
        }
        let inputs = &step["with"];
        let unsafe_checkout = || format!("{workflow}:{name} has an unsafe checkout");
        let expected = if required.is_empty() {
            match (workflow, inputs["path"].as_str()) {
                ("./.github/workflows/shell-latency.yml", Some("baseline")) => {
                    "${{ env.BASELINE_SHA }}"
                }
                ("./.github/workflows/shell-latency.yml", Some("reviewed")) => {
                    "${{ needs.inputs.outputs.driver }}"
                }
                _ => EVENT_REF,
            }
        } else {
            let &(path, reference) = remaining.next().ok_or_else(unsafe_checkout)?;
            let condition_ok = if path == "historical" {
                step["if"].as_str() == Some("matrix.mode == 'historical'")
            } else {
                step.get("if").is_none()
            };
            // No repository, token, or other checkout input overrides. Only
            // the event-history reader needs a fourth input (full history).
            let full_history = path == "history";
            if !condition_ok
                || step.get("env").is_some()
                || step.get("continue-on-error").is_some()
                || inputs["path"].as_str() != Some(path)
                || inputs.as_mapping().map(serde_yaml::Mapping::len)
                    != Some(if full_history { 4 } else { 3 })
                || (full_history && inputs["fetch-depth"].as_u64() != Some(0))
            {
                return Err(unsafe_checkout());
            }
            reference
        };
        if inputs["ref"].as_str() != Some(expected)
            || inputs["persist-credentials"].as_bool() != Some(false)
        {
            return Err(unsafe_checkout());
        }
    }
    if remaining.next().is_some() {
        return Err(format!("{workflow}:{name} is missing a required checkout"));
    }
    Ok(())
}

// Only release.yml mixes qualification and publication. Follow every local
// reusable job below the selected roots, including conditionally run gates.
fn check_candidate_graph<'a>(
    workflows: &'a Workflows,
    path: &'a str,
    release_jobs: Option<&HashSet<&str>>,
    stack: &mut Vec<&'a str>,
) -> Result<(), String> {
    if stack.contains(&path) || stack.len() >= 10 {
        return Err(format!("cyclic or over-deep workflow call to {path}"));
    }
    let root = workflows
        .get(path)
        .and_then(serde_yaml::Value::as_mapping)
        .ok_or_else(|| format!("unresolved local workflow {path}"))?;
    if !root.get("permissions").is_some_and(contents_read_only) {
        return Err(format!("{path} must default to contents: read only"));
    }
    if release_jobs.is_none() {
        let call = root
            .get("on")
            .and_then(|events| events.get("workflow_call"))
            .ok_or_else(|| format!("{path} is not a reusable workflow"))?;
        if call.get("secrets").is_some() {
            return Err(format!("{path} accepts secrets"));
        }
    }
    if root
        .iter()
        .any(|(key, value)| key.as_str() != Some("jobs") && references_secret(value))
    {
        return Err(format!("{path} uses a workflow-level secret"));
    }

    let jobs = yaml_key(root, "jobs").as_mapping().expect("workflow jobs");
    if path == DEPENDENCY_HEALTH {
        if !jobs.contains_key("observe") {
            return Err(format!("{path} is missing its dependency observer"));
        }
        let events = yaml_key(root, "on");
        for event in ["workflow_call", "workflow_dispatch"] {
            if events[event].get("inputs").is_some() {
                return Err(format!("{path} accepts {event} overrides"));
            }
        }
    }

    stack.push(path);
    for (name, job) in jobs {
        let name = name.as_str().expect("workflow job ID");
        if release_jobs.is_some_and(|selected| !selected.contains(name)) {
            continue;
        }
        check_read_only_job(path, name, job)?;
        if let Some(target) = job.get("uses") {
            let target = target
                .as_str()
                .ok_or_else(|| format!("{path}:{name} invalid workflow"))?;
            check_candidate_graph(workflows, target, None, stack)?;
        }
    }
    stack.pop();
    Ok(())
}

#[test]
fn candidate_graph_rejects_nested_inherited_secrets_and_write_permissions() {
    // Inert YAML: every mutation starts with the same valid graph, and must
    // fail for the specific authority change, not a missing file or job.
    const ENTRY: &str = "./.github/workflows/entry.yml";
    const MIDDLE: &str = "./.github/workflows/middle.yml";
    const LEAF: &str = "./.github/workflows/leaf.yml";
    let fixture = || {
        serde_yaml::from_str::<Workflows>(
            r#"
./.github/workflows/entry.yml:
  on: {workflow_call: {}}
  permissions: {contents: read}
  jobs:
    optional:
      if: github.ref == 'refs/heads/main'
      uses: ./.github/workflows/middle.yml
./.github/workflows/middle.yml:
  on: {workflow_call: {}}
  permissions: {contents: read}
  jobs:
    call:
      uses: ./.github/workflows/leaf.yml
./.github/workflows/leaf.yml:
  on: {workflow_call: {}}
  permissions: {contents: read}
  jobs:
    probe:
      runs-on: ubuntu-24.04
      steps:
        - run: echo checked
"#,
        )
        .unwrap()
    };
    let check =
        |workflows: &Workflows| check_candidate_graph(workflows, ENTRY, None, &mut Vec::new());
    check(&fixture()).unwrap();

    let mut inherited = fixture();
    inherited.get_mut(MIDDLE).unwrap()["jobs"]["call"]["secrets"] = "inherit".into();
    assert_eq!(
        check(&inherited).unwrap_err(),
        format!("{MIDDLE}:call sets secrets")
    );

    let mut writable = fixture();
    writable.get_mut(LEAF).unwrap()["jobs"]["probe"]["permissions"] =
        serde_yaml::from_str("{contents: read, id-token: write}").unwrap();
    assert_eq!(
        check(&writable).unwrap_err(),
        format!("{LEAF}:probe overrides read-only permissions")
    );

    let mut defaults = fixture();
    defaults.get_mut(LEAF).unwrap()["permissions"]["contents"] = "write".into();
    assert_eq!(
        check(&defaults).unwrap_err(),
        format!("{LEAF} must default to contents: read only")
    );

    let mut secret = fixture();
    secret.get_mut(LEAF).unwrap()["jobs"]["probe"]["steps"][0]["env"]["INPUT"] =
        "${{ secrets['EXAMPLE'] }}".into();
    assert_eq!(
        check(&secret).unwrap_err(),
        format!("{LEAF}:probe uses a secret")
    );
}

#[test]
fn candidate_graph_limits_the_historical_checkout_to_one_pinned_lane() {
    let workflow = &WORKFLOWS[DEPENDENCY_HEALTH];
    let observer = &workflow["jobs"]["observe"];
    let check = |job: &serde_yaml::Value| check_read_only_job(DEPENDENCY_HEALTH, "observe", job);
    check(observer).unwrap();
    assert!(check_read_only_job(DEPENDENCY_HEALTH, "other", observer).is_err());
    assert!(check_read_only_job("./.github/workflows/other.yml", "observe", observer).is_err());

    let reject = |label: &str, change: &dyn Fn(&mut serde_yaml::Value)| {
        let mut changed = observer.clone();
        change(&mut changed);
        assert!(check(&changed).is_err(), "accepted {label}");
    };
    let steps = observer["steps"].as_sequence().unwrap();
    let checkout = |path: &str| {
        steps
            .iter()
            .position(|step| step["with"]["path"].as_str() == Some(path))
            .unwrap()
    };
    let candidate = checkout("candidate");
    let historical = checkout("historical");
    for (index, key, value) in [
        (candidate, "ref", HISTORICAL_SHA),
        (candidate, "path", "historical"),
        (historical, "ref", "${{ matrix.base }}"),
        (historical, "ref", "${{ inputs.ref }}"),
        (historical, "ref", "refs/heads/main"),
        (
            historical,
            "ref",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (historical, "path", "candidate/historical"),
        (historical, "repository", "${{ inputs.repository }}"),
    ] {
        reject(value, &|job| {
            job["steps"][index]["with"][key] = value.into()
        });
    }
    for index in [candidate, historical] {
        reject("retained credentials", &|job| {
            job["steps"][index]["with"]["persist-credentials"] = true.into();
        });
    }
    reject("wrong checkout mode", &|job| {
        job["steps"][historical]["if"] = "matrix.mode == 'msrv'".into();
    });
    reject("missing checkout", &|job| {
        job["steps"].as_sequence_mut().unwrap().remove(historical);
    });
    reject("duplicate checkout", &|job| {
        job["steps"]
            .as_sequence_mut()
            .unwrap()
            .push(steps[historical].clone());
    });

    let rows = observer["strategy"]["matrix"]["include"]
        .as_sequence()
        .unwrap();
    let lane = |mode: &str| {
        rows.iter()
            .position(|row| row["mode"].as_str() == Some(mode))
            .unwrap()
    };
    let old = lane("historical");
    let current = lane("msrv");
    for (index, key, value) in [
        (old, "base", "${{ inputs.ref }}"),
        (old, "base", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        (old, "mode", "msrv"),
        (old, "slot", "msrv_189"),
        (current, "rust", "1.83.0"),
        (current, "base", HISTORICAL_SHA),
    ] {
        reject(value, &|job| {
            job["strategy"]["matrix"]["include"][index][key] = value.into();
        });
    }
    reject("extra matrix axis", &|job| {
        job["strategy"]["matrix"]["base"] = "${{ inputs.base }}".into();
    });
    reject("witness pin override", &|job| {
        job["env"]["HISTORICAL_SHA"] = "${{ inputs.ref }}".into();
    });
    for index in [old, current] {
        reject("missing compiler lane", &|job| {
            job["strategy"]["matrix"]["include"]
                .as_sequence_mut()
                .unwrap()
                .remove(index);
        });
        reject("duplicate compiler lane", &|job| {
            job["strategy"]["matrix"]["include"]
                .as_sequence_mut()
                .unwrap()
                .push(rows[index].clone());
        });
    }

    let check_graph = |workflow| {
        let graph = Workflows::from([(DEPENDENCY_HEALTH.to_owned(), workflow)]);
        check_candidate_graph(&graph, DEPENDENCY_HEALTH, None, &mut Vec::new())
    };
    check_graph(workflow.clone()).unwrap();
    for event in ["workflow_call", "workflow_dispatch"] {
        let mut changed = workflow.clone();
        changed["on"][event]["inputs"]["ref"]["type"] = "string".into();
        assert_eq!(
            check_graph(changed).unwrap_err(),
            format!("{DEPENDENCY_HEALTH} accepts {event} overrides")
        );
    }
    let mut missing = workflow.clone();
    missing["jobs"].as_mapping_mut().unwrap().remove("observe");
    assert_eq!(
        check_graph(missing).unwrap_err(),
        format!("{DEPENDENCY_HEALTH} is missing its dependency observer")
    );
}

#[test]
fn candidate_graph_binds_comparison_history_to_the_event_commit() {
    let jobs = &WORKFLOWS[SECURITY_CONTRACTS]["jobs"];
    let mut base = jobs["base"].clone();
    let check = |job: &serde_yaml::Value| check_read_only_job(SECURITY_CONTRACTS, "base", job);
    check(&base).unwrap();
    base["steps"][0]["with"]["ref"] = "refs/heads/main".into();
    assert!(check(&base).is_err());
    base["steps"][0]["with"]["path"] = "reviewed".into();
    assert!(check(&base).is_err());
    let decisions = &jobs["decisions"];
    check_read_only_job(SECURITY_CONTRACTS, "decisions", decisions).unwrap();
    assert!(check_read_only_job(SECURITY_CONTRACTS, "other", decisions).is_err());
}

#[test]
fn codeql_limits_upload_authority_to_protected_main_and_same_repository_prs() {
    const PATH: &str = "./.github/workflows/codeql.yml";
    let workflow = &WORKFLOWS[PATH];
    let events: serde_yaml::Value = serde_yaml::from_str(
        "push: {branches: [main, 'qualification/rust-*']}\npull_request: {branches: [main]}",
    )
    .unwrap();
    assert_eq!(workflow["on"], events);
    assert!(contents_read_only(&workflow["permissions"]));
    assert!(!references_secret(workflow));
    let jobs = workflow["jobs"].as_mapping().unwrap();
    assert_eq!(jobs.len(), 2);
    let analyze = workflow_job(jobs, "analyze");
    let permissions: serde_yaml::Value =
        serde_yaml::from_str("{contents: read, security-events: write}").unwrap();
    assert_eq!(yaml_key(analyze, "permissions"), &permissions);
    assert!(!analyze.contains_key("environment"));
    assert!(!analyze.contains_key("secrets"));
    assert_eq!(
        yaml_key(analyze, "if").as_str(),
        Some(concat!(
            "github.repository == 'sheeki03/tirith' && ",
            "((github.event_name == 'push' && github.ref == 'refs/heads/main' && github.ref_protected && !github.event.deleted) || ",
            "(github.event_name == 'pull_request' && github.base_ref == 'main' && ",
            "github.event.pull_request.head.repo.full_name == github.repository && ",
            "github.actor != 'dependabot[bot]' && github.event.pull_request.user.login != 'dependabot[bot]'))"
        ))
    );

    let local = &workflow["jobs"]["local"];
    check_read_only_job(PATH, "local", local).unwrap();
    for step in local["steps"].as_sequence().unwrap() {
        let Some(action) = step["uses"].as_str() else {
            continue;
        };
        match action.split_once('@').unwrap().0 {
            "actions/checkout" | "github/codeql-action/init" => {}
            "github/codeql-action/analyze" => {
                assert_eq!(step["with"]["upload"].as_str(), Some("never"));
                assert_eq!(step["with"]["upload-database"].as_bool(), Some(false));
            }
            _ => panic!("unapproved action in local-only analysis: {action}"),
        }
    }
}

#[test]
fn release_workflow_keeps_manual_dispatch_non_publishing() {
    const RELEASE: &str = "./.github/workflows/release.yml";
    let root = WORKFLOWS[RELEASE]
        .as_mapping()
        .expect("release workflow root mapping");

    let triggers = yaml_key(root, "on")
        .as_mapping()
        .expect("release workflow trigger mapping");
    let push = yaml_key(triggers, "push")
        .as_mapping()
        .expect("release push trigger mapping");
    let tags = yaml_key(push, "tags")
        .as_sequence()
        .expect("release tag filter");
    assert_eq!(
        tags,
        &[serde_yaml::Value::String("v*".to_string())],
        "release pushes must remain version-tag-only"
    );

    let pull_request = yaml_key(triggers, "pull_request")
        .as_mapping()
        .expect("release pull-request trigger mapping");
    let pull_request_paths = yaml_key(pull_request, "paths")
        .as_sequence()
        .expect("release pull-request path filter");
    assert!(
        !pull_request_paths.is_empty(),
        "release pull requests must remain path-filtered"
    );
    for required_path in [
        ".github/workflows/release.yml",
        ".github/scripts/smoke-linux-release.sh",
        ".github/scripts/verify-glibc-compat.sh",
        "Dockerfile",
        "npm/**",
        "scripts/install.sh",
        "scripts/prepare-npm-packages.sh",
        "scripts/validate-npm-packages.mjs",
    ] {
        assert!(
            pull_request_paths
                .iter()
                .any(|path| path.as_str() == Some(required_path)),
            "release pull-request path filter must include {required_path:?}"
        );
    }

    // Dispatch can request additional checks, never a different revision,
    // publication permission, or a bypass of a mandatory gate.
    let dispatch = yaml_key(triggers, "workflow_dispatch");
    let inputs = dispatch["inputs"].as_mapping().expect("dispatch inputs");
    assert_eq!(inputs.len(), 1);
    let performance = yaml_key(inputs, "performance_required");
    assert_eq!(performance["type"].as_str(), Some("boolean"));
    assert_eq!(performance["required"].as_bool(), Some(false));
    assert_eq!(performance["default"].as_bool(), Some(false));

    // Shared producers and the dispatch-only jobs have no publication
    // authority. All other jobs (including the independent tag fuzz gate)
    // require a real push event, even for a dispatch selecting a version tag.
    const PUBLICATION_GATE: &str =
        "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')";

    let validation_jobs: HashSet<&str> = [
        "enforcement-check",
        "completions",
        "build",
        "smoke-test",
        "linux-runtime-compat",
        "native-arm-runtime",
        "android-runtime",
        "build-deb",
        "build-rpm",
        "rpm-runtime-compat",
        "npm-package-validation",
    ]
    .into_iter()
    .collect();
    let jobs = yaml_key(root, "jobs")
        .as_mapping()
        .expect("release workflow jobs mapping");
    let validation = workflow_job(jobs, "release-validation");
    let candidate = workflow_job(jobs, "candidate-qualification");
    let candidate_fuzz = workflow_job(jobs, "candidate-fuzz-gate");
    let required = workflow_job(jobs, "candidate-required-gates");
    let tag_fuzz = workflow_job(jobs, "fuzz-gate");
    assert_eq!(yaml_key(validation, "if").as_str(), Some("always()"));
    assert_eq!(workflow_dependencies(validation), validation_jobs);
    let candidate_gates = HashSet::from([
        "candidate-fuzz-gate",
        "candidate-required-gates",
        "release-validation",
        "npm-package-validation",
        "build-deb",
        "build-rpm",
    ]);
    assert_eq!(workflow_dependencies(candidate), candidate_gates);
    let publication = workflow_dependencies(workflow_job(jobs, "release"));
    for gate in ["fuzz-gate", "release-validation", "attest-packages"] {
        assert!(publication.contains(gate), "release bypasses {gate}");
    }
    for gate in [
        "candidate-fuzz-gate",
        "candidate-required-gates",
        "candidate-qualification",
    ] {
        assert!(!publication.contains(gate), "publication depends on {gate}");
    }
    assert_eq!(
        yaml_key(candidate, "if").as_str(),
        Some("always() && github.event_name == 'workflow_dispatch'")
    );
    for gate in [candidate_fuzz, required] {
        assert_eq!(
            yaml_key(gate, "if").as_str(),
            Some("github.event_name == 'workflow_dispatch'")
        );
        assert!(gate.get("needs").is_none());
    }
    assert_eq!(
        yaml_key(required, "uses").as_str(),
        Some("./.github/workflows/candidate-gates.yml")
    );
    let forwarded = yaml_key(required, "with").as_mapping().unwrap();
    assert_eq!(forwarded.len(), 1);
    assert_eq!(
        yaml_key(forwarded, "performance_required").as_str(),
        Some("${{ inputs.performance_required }}")
    );
    assert_eq!(
        yaml_key(tag_fuzz, "needs").as_str(),
        Some("release-authority")
    );
    for fuzz in [candidate_fuzz, tag_fuzz] {
        assert_eq!(
            yaml_key(fuzz, "uses").as_str(),
            Some("./.github/workflows/fuzz.yml")
        );
    }
    let fuzz = WORKFLOWS["./.github/workflows/fuzz.yml"]
        .as_mapping()
        .unwrap();
    let fuzz_events = yaml_key(fuzz, "on").as_mapping().unwrap();
    // The caller can read observations but cannot select a revision, a
    // subset of targets, or pass credentials.
    let call = yaml_key(fuzz_events, "workflow_call").as_mapping().unwrap();
    assert_eq!(call.len(), 1);
    assert!(yaml_key(call, "outputs")["observations"].is_mapping());
    let fuzz_jobs = yaml_key(fuzz, "jobs").as_mapping().unwrap();
    assert!(workflow_job(fuzz_jobs, "fuzz").get("if").is_none());

    let mut read_only = validation_jobs;
    read_only.extend(candidate_gates);
    read_only.insert("candidate-qualification");
    check_candidate_graph(&WORKFLOWS, RELEASE, Some(&read_only), &mut Vec::new()).unwrap();
    for (job_name, job) in jobs {
        let job_name = job_name.as_str().expect("string release job name");
        let job = job.as_mapping().expect("release job mapping");
        if read_only.contains(job_name) {
            continue;
        }
        let condition = yaml_key(job, "if")
            .as_str()
            .expect("publication job condition");
        // Exact match, not `contains`. A substring test passes for
        // `(push && tag) || workflow_dispatch`, which is precisely the shape
        // that would hand publication to anyone who can press Run workflow —
        // and it is already the shape the build-only jobs above use, so it is
        // one copy-paste away at all times.
        let normalized = condition.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(
            normalized, PUBLICATION_GATE,
            "release job {job_name:?} must carry exactly the pushed-v*-tag gate, got {condition:?}"
        );
    }

    // Every job that can mint attestations, mutate a registry/repository, or
    // consume a publication secret must cross the protected release
    // environment. Repository administrators still configure that
    // environment's reviewers and deployment-tag rule in GitHub settings.
    for job_name in [
        "release-authority",
        "attest-packages",
        "release",
        "publish-crates",
        "publish-homebrew",
        "publish-npm",
        "publish-scoop",
        "publish-docker",
        "publish-chocolatey",
        "publish-aur",
    ] {
        let environment = yaml_key(workflow_job(jobs, job_name), "environment")
            .as_str()
            .unwrap_or_else(|| panic!("release job {job_name:?} must name an environment"));
        assert_eq!(environment, "release");
    }

    let authority_runs = joined_run_scripts(workflow_job(jobs, "release-authority"));
    assert!(
        authority_runs.contains(r#"^v[0-9]+\.[0-9]+\.[0-9]+$"#),
        "stable channels must reject prerelease and build-metadata tags"
    );
    assert!(
        authority_runs.contains("refs/remotes/origin/${DEFAULT_BRANCH}"),
        "release authority must bind a tag to the fetched default branch"
    );
    assert!(
        authority_runs.contains("[[ \"$RELEASE_SHA\" != \"$default_sha\" ]]"),
        "release authority must require the tag and current default branch to name the same commit"
    );

    let release_runs = joined_run_scripts(workflow_job(jobs, "release"));
    assert!(
        release_runs.contains("--certificate-identity \"$EXPECTED_CERT_IDENTITY\""),
        "release verification must use the exact workflow-and-tag certificate identity"
    );
    assert!(
        !release_runs.contains("--certificate-identity-regexp"),
        "release verification must not broaden signer authority with an identity regexp"
    );
}

#[cfg(unix)]
#[test]
fn candidate_qualification_rejects_missing_skipped_and_failed_dependencies() {
    const ATTEMPT: &str = "${{ needs.candidate-required-gates.outputs.run_attempt }}";
    const ARTIFACT: &str = "${{ needs.candidate-required-gates.outputs.artifact_id }}";
    const DIGEST: &str = "${{ needs.candidate-required-gates.outputs.artifact_digest }}";
    const RETENTION: &str = "${{ steps.retain.outcome }}";
    const RECEIPTS: &str = "${{ needs.candidate-required-gates.outputs.artifact_receipts }}";
    const PERFORMANCE: &str = "${{ inputs.performance_required }}";
    const FUZZ: &str = "${{ needs.candidate-fuzz-gate.outputs.observations }}";
    const RELEASE: &str = "${{ needs.release-validation.outputs.observations }}";
    const IDENTITIES: &str = "${{ steps.identities.outcome }}";
    const RETAIN_ID: &str = "${{ steps.retain.outputs.artifact-id }}";
    const RETAIN_URL: &str = "${{ steps.retain.outputs.artifact-url }}";
    const RETAIN_DIGEST: &str = "${{ steps.retain.outputs.artifact-digest }}";
    const HELPER: &str =
        "${{ steps.evidence_helper.outcome == 'success' && steps.evidence_helper.outputs.path || '' }}";
    const HELPER_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../.github/scripts/release-candidate-evidence.py"
    );

    let sha = "a".repeat(40);
    let digest = "c".repeat(64);
    let retained = "d".repeat(64);
    let upload_url = "https://github.com/example/tirith/actions/runs/77/artifacts/12346";
    // The non-performance dispatch retains 11 native artifacts, 7 probes,
    // 2 consoles and 3 decision reports in addition to the platform index.
    let mut uploads: Vec<_> = (1..=23)
        .map(|id| {
            serde_json::json!({"artifact-id": id.to_string(), "artifact-digest": format!("{id:064x}")})
        })
        .collect();
    uploads.push(serde_json::json!({"artifact-id": "12345", "artifact-digest": digest}));
    let receipts = serde_json::to_string(&uploads).unwrap();
    let missing_upload = serde_json::to_string(&uploads[1..]).unwrap();
    uploads[0]["artifact-digest"] = digest.as_str().into();
    let duplicate_digest = serde_json::to_string(&uploads).unwrap();
    // The manifest, not the workflow under test, selects required targets.
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/Cargo.toml");
    let fuzz: toml::Value = std::fs::read_to_string(manifest).unwrap().parse().unwrap();
    let witness = |target: &str| {
        serde_json::json!({
            "target": target, "result": "success", "source_sha": sha,
            "workflow_sha": sha, "run_id": "77", "run_attempt": "2"
        })
    };
    let mut observations = serde_json::Map::new();
    for bin in fuzz["bin"].as_array().unwrap() {
        let target = bin["name"].as_str().unwrap();
        observations.insert(target.to_owned(), witness(target).to_string().into());
    }
    let observations = serde_json::to_string(&observations).unwrap();

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.github/workflows/release.yml");
    let workflow: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let jobs = workflow["jobs"].as_mapping().unwrap();
    // Exercise the gate with the actual workflow matrix, independently of
    // the Python verifier's required set and of the job output declarations.
    let mut release = serde_json::Map::new();
    for name in ["enforcement-check", "completions"] {
        release.insert(name.to_string(), witness(name));
    }
    for name in [
        "build",
        "smoke-test",
        "native-arm-runtime",
        "android-runtime",
        "linux-runtime-compat",
        "rpm-runtime-compat",
    ] {
        let matrix = &workflow["jobs"][name]["strategy"]["matrix"];
        let rows = matrix.get("include").unwrap_or_else(|| &matrix["target"]);
        for row in rows.as_sequence().unwrap() {
            let subject = if let Some(target) = row.as_str().or_else(|| row["target"].as_str()) {
                target.to_owned()
            } else {
                let distro = row["distro"].as_str().unwrap();
                match row["arch"].as_str() {
                    Some(arch) => format!("{distro}-{arch}"),
                    None => distro.to_owned(),
                }
            };
            let leg = format!("{name}-{subject}");
            let receipt = witness(&leg);
            assert!(release.insert(leg, receipt).is_none());
        }
    }
    let release_observations = serde_json::to_string(&release).unwrap();
    let native_arm = "native-arm-runtime-aarch64-unknown-linux-gnu";
    release.get_mut(native_arm).unwrap()["run_attempt"] = "1".into();
    let stale_arm = serde_json::to_string(&release).unwrap();
    for (name, step_name) in [
        (
            "release-validation",
            "Require every build, package, and runtime gate",
        ),
        ("candidate-qualification", "Require every candidate gate"),
    ] {
        let job = workflow_job(jobs, name);
        let gate = yaml_key(job, "steps")
            .as_sequence()
            .unwrap()
            .iter()
            .find(|step| step["name"].as_str() == Some(step_name))
            .unwrap();
        if name == "candidate-qualification" {
            assert_eq!(gate["if"].as_str(), Some("always()"));
        } else {
            assert!(gate.get("if").is_none());
        }
        assert!(gate.get("continue-on-error").is_none());
        let inputs = gate["env"].as_mapping().unwrap();
        let script = gate["run"].as_str().unwrap();
        let run = |changed: &str, result: &str, workflow_sha: &str| {
            let mut command = std::process::Command::new("bash");
            command
                .args(["--noprofile", "--norc", "-c", script])
                .env_clear()
                .env("GITHUB_SHA", &sha)
                .env("GITHUB_WORKFLOW_SHA", workflow_sha)
                .env("GITHUB_REPOSITORY", "example/tirith")
                .env("GITHUB_SERVER_URL", "https://github.com")
                .env("GITHUB_RUN_ID", "77")
                .env("GITHUB_RUN_ATTEMPT", "2");
            for (variable, binding) in inputs {
                let value = match binding.as_str().unwrap() {
                    key if key == changed => result,
                    ATTEMPT => "2",
                    ARTIFACT => "12345",
                    DIGEST => digest.as_str(),
                    FUZZ => observations.as_str(),
                    RELEASE => release_observations.as_str(),
                    RECEIPTS => receipts.as_str(),
                    PERFORMANCE => "false",
                    HELPER => HELPER_PATH,
                    RETAIN_ID => "12346",
                    RETAIN_URL => upload_url,
                    RETAIN_DIGEST => retained.as_str(),
                    _ => "success",
                };
                command.env(variable.as_str().unwrap(), value);
            }
            command.output().unwrap().status.success()
        };
        assert!(run("", "", &sha), "{name} rejected successful checks");
        for dependency in yaml_key(job, "needs").as_sequence().unwrap() {
            let dependency = dependency.as_str().unwrap();
            let binding = format!("${{{{ needs.{dependency}.result }}}}");
            for result in ["", "skipped", "failure", "cancelled"] {
                assert!(
                    !run(&binding, result, &sha),
                    "{name} accepted {dependency}={result:?}"
                );
            }
        }
        if name == "candidate-qualification" {
            assert!(!run("", "", &"b".repeat(40)), "workflow revision drift");
            for (binding, invalid) in [
                (RETENTION, "skipped"),
                (RETENTION, "failure"),
                (IDENTITIES, "failure"),
                (IDENTITIES, "skipped"),
                (FUZZ, "{}"),
                (RELEASE, ""),
                (RELEASE, "{}"),
                (RELEASE, stale_arm.as_str()),
                (HELPER, ""),
                (RECEIPTS, "[]"),
                (RECEIPTS, missing_upload.as_str()),
                (RECEIPTS, duplicate_digest.as_str()),
                (PERFORMANCE, "true"),
                (PERFORMANCE, ""),
                (RETAIN_ID, ""),
                (RETAIN_URL, ""),
                (RETAIN_DIGEST, ""),
                (RETAIN_DIGEST, digest.as_str()),
                (ATTEMPT, ""),
                (ATTEMPT, "1"),
                (ARTIFACT, ""),
                (ARTIFACT, "0"),
                (DIGEST, ""),
                (DIGEST, "not-a-digest"),
                (DIGEST, &"0".repeat(64)),
            ] {
                assert!(!run(binding, invalid, &sha), "accepted {binding}={invalid}");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn linux_package_admission_survives_unrelated_smoke_failure_only_on_dispatch() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.github/workflows/release.yml");
    let workflow: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let jobs = workflow["jobs"].as_mapping().unwrap();
    for name in ["build-deb", "build-rpm"] {
        let package = workflow_job(jobs, name);
        let needs = workflow_dependencies(package);
        // Evaluate the workflow's boolean guard with Bash's matching string
        // and logical operators. Supply the Actions-only operands for a run
        // with successful completions and a version-tag ref.
        let condition = yaml_key(package, "if")
            .as_str()
            .unwrap()
            .replace("github.event_name", "$event")
            .replace("startsWith(github.ref, 'refs/tags/v')", "1 == 1")
            .replace("!cancelled()", "$smoke != cancelled")
            .replace(
                "success()",
                "$smoke == success && $build == success && $metadata == success",
            )
            .replace("needs.completions.result", "$metadata")
            .replace("needs.completions.outputs.receipt", "$receipt")
            .replace("needs.build.result", "$build")
            .replace(
                "fromJSON(needs.build.outputs.x86_64-unknown-linux-gnu).result",
                "$linux",
            )
            .replace("needs.build.outputs.x86_64-unknown-linux-gnu", "$linux");
        let guard = format!("[[ {condition} ]]");
        let metadata = if needs.contains("completions") {
            "success"
        } else {
            ""
        };
        for (event, smoke, build, linux, receipt, expected) in [
            (
                "workflow_dispatch",
                "failure",
                "success",
                "success",
                "yes",
                0,
            ),
            (
                "workflow_dispatch",
                "skipped",
                "failure",
                "success",
                "yes",
                0,
            ),
            (
                "workflow_dispatch",
                "skipped",
                "success",
                "success",
                "yes",
                0,
            ),
            (
                "workflow_dispatch",
                "cancelled",
                "success",
                "success",
                "yes",
                1,
            ),
            (
                "workflow_dispatch",
                "skipped",
                "cancelled",
                "success",
                "yes",
                1,
            ),
            (
                "workflow_dispatch",
                "skipped",
                "skipped",
                "success",
                "yes",
                1,
            ),
            (
                "workflow_dispatch",
                "skipped",
                "failure",
                "failure",
                "yes",
                1,
            ),
            ("workflow_dispatch", "skipped", "failure", "", "yes", 1),
            ("workflow_dispatch", "skipped", "success", "success", "", 1),
            ("pull_request", "failure", "success", "success", "yes", 1),
            ("push", "failure", "success", "success", "yes", 1),
            ("push", "success", "success", "", "", 0),
            ("pull_request", "success", "success", "", "", 0),
        ] {
            let smoke_status = if needs.contains("smoke-test") {
                smoke
            } else {
                "success"
            };
            let status = std::process::Command::new("bash")
                .args(["--noprofile", "--norc", "-c", &guard])
                .env_clear()
                .env("event", event)
                .env("metadata", metadata)
                .env("receipt", receipt)
                .env("build", if needs.contains("build") { build } else { "" })
                .env("linux", if needs.contains("build") { linux } else { "" })
                .env("smoke", smoke_status)
                .status()
                .unwrap();
            assert_eq!(
                status.code(),
                Some(expected),
                "{name}: {event}, smoke={smoke}, build={build}, linux={linux}, receipt={receipt}"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn candidate_package_checksums_reject_stale_or_ambiguous_packages() {
    use sha2::{Digest, Sha256};

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.github/workflows/release.yml");
    let workflow: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let jobs = workflow["jobs"].as_mapping().unwrap();
    for (job, step, package, stale) in [
        (
            "build-deb",
            "Identify candidate Debian package",
            "tirith_1.2.3_amd64.deb",
            "tirith_1.2.2_amd64.deb",
        ),
        (
            "build-rpm",
            "Identify candidate RPM package",
            "tirith-1.2.3-1.el9.x86_64.rpm",
            "tirith-1.2.2-1.el9.x86_64.rpm",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("candidate output [1]");
        let script = named_step_run(workflow_job(jobs, job), step);
        let run = || {
            std::process::Command::new("bash")
                .args(["--noprofile", "--norc", "-c", script])
                .current_dir(dir.path())
                .env_clear()
                .env("PACKAGE_VERSION", "1.2.3")
                .env("GITHUB_OUTPUT", &output)
                .output()
                .unwrap()
                .status
                .success()
        };
        let stale = dir.path().join(stale);
        std::fs::write(&stale, b"old package").unwrap();
        assert!(!run(), "{job} accepted a different version");
        std::fs::write(dir.path().join(package), package).unwrap();
        assert!(!run(), "{job} ignored an extra upload subject");
        assert!(!output.exists());
        std::fs::remove_file(stale).unwrap();
        assert!(run(), "{job} rejected the single current package");
        let digest = Sha256::digest(package.as_bytes());
        assert_eq!(
            std::fs::read_to_string(&output).unwrap(),
            format!("checksum={digest:x}  {package}\n")
        );
    }
}

// The two exercised release jobs run on Ubuntu. On Windows, the `bash.exe`
// found by normal process lookup is the WSL launcher, not a POSIX shell, and a
// test must not require an installed WSL distribution to validate Linux-only
// workflow scripts. Linux and macOS CI execute this against GNU and BSD userland.
#[cfg(unix)]
#[test]
fn portable_release_version_resolvers_accept_toml_inline_comments() {
    let repository_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workflow_path = repository_root.join(".github/workflows/release.yml");
    let workflow = std::fs::read_to_string(&workflow_path).expect("read release workflow");
    let document: serde_yaml::Value =
        serde_yaml::from_str(&workflow).expect("release workflow must be valid YAML");
    let jobs = yaml_key(
        document.as_mapping().expect("release workflow root"),
        "jobs",
    )
    .as_mapping()
    .expect("release workflow jobs");

    let fixture = tempfile::tempdir().expect("temporary Cargo manifest fixture");
    std::fs::write(
        fixture.path().join("Cargo.toml"),
        "[ workspace . package ] # shared metadata\n  version = \"1.2.3-beta.1\"  # release version\n",
    )
    .expect("write Cargo manifest fixture");

    for (job_name, output_env, expected_line) in [
        (
            "npm-package-validation",
            "GITHUB_OUTPUT",
            "version=1.2.3-beta.1",
        ),
        ("build-rpm", "GITHUB_ENV", "PACKAGE_VERSION=1.2.3-beta.1"),
    ] {
        // Keep the workflow output path relative to the controlled working
        // directory. Git Bash does not translate a native `D:\...` path handed
        // to it through an arbitrary environment variable, while GitHub's real
        // output files and Unix paths are already shell-native.
        let output_name = format!("{job_name}.output");
        let output_path = fixture.path().join(&output_name);
        let script = named_step_run(workflow_job(jobs, job_name), "Resolve package version");
        let output = std::process::Command::new("bash")
            .args(["--noprofile", "--norc", "-c", script])
            .current_dir(fixture.path())
            .env("GITHUB_REF", "refs/heads/version-parser-test")
            .env("GITHUB_REF_NAME", "version-parser-test")
            .env(output_env, &output_name)
            .output()
            .unwrap_or_else(|error| panic!("run {job_name} version resolver: {error}"));
        assert!(
            output.status.success(),
            "{job_name} version resolver rejected valid TOML (status={}): stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let resolved = std::fs::read_to_string(&output_path)
            .unwrap_or_else(|error| panic!("read {job_name} output: {error}"));
        assert_eq!(resolved.trim(), expected_line);
    }
}

#[test]
fn release_downloads_retain_artifact_producer_identity() {
    let repository_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workflow_path = repository_root.join(".github/workflows/release.yml");
    let workflow = std::fs::read_to_string(&workflow_path).expect("read release workflow");
    assert!(
        !workflow.contains("merge-multiple: true"),
        "release artifacts must never be concurrently flattened into one directory"
    );
    for producer_path in [
        "downloaded/tirith-aarch64-apple-darwin/tirith-aarch64-apple-darwin.tar.gz",
        "downloaded/tirith-aarch64-linux-android/tirith-aarch64-linux-android.tar.gz",
        "downloaded/tirith-aarch64-unknown-linux-gnu/tirith-aarch64-unknown-linux-gnu.tar.gz",
        "downloaded/tirith-aarch64-unknown-linux-musl/tirith-aarch64-unknown-linux-musl.tar.gz",
        "downloaded/tirith-x86_64-apple-darwin/tirith-x86_64-apple-darwin.tar.gz",
        "downloaded/tirith-x86_64-pc-windows-msvc/tirith-x86_64-pc-windows-msvc.zip",
        "downloaded/tirith-x86_64-unknown-linux-gnu/tirith-x86_64-unknown-linux-gnu.tar.gz",
        "downloaded/tirith-deb/tirith_*.deb",
        "downloaded/tirith-rpm/tirith-*.rpm",
    ] {
        assert!(
            workflow.contains(producer_path),
            "release assembly must map exact producer path {producer_path:?}"
        );
    }
    assert!(workflow.contains("release artifact producer set changed"));
    assert!(workflow.contains("expected exactly one"));
    assert_eq!(
        workflow
            .matches("node scripts/validate-npm-packages.mjs")
            .count(),
        2,
        "credential-free validation and publication must share exact npm package checks"
    );

    let document: serde_yaml::Value =
        serde_yaml::from_str(&workflow).expect("release workflow must be valid YAML");
    let jobs = yaml_key(
        document.as_mapping().expect("release workflow root"),
        "jobs",
    )
    .as_mapping()
    .expect("release jobs");
    assert!(
        workflow_job(jobs, "publish-aur")
            .get(serde_yaml::Value::String("continue-on-error".to_string()))
            .is_none(),
        "AUR publication must not turn a failed push into a green release"
    );
}

#[test]
fn pull_request_benchmarks_have_no_write_token() {
    let repository_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workflow_path = repository_root.join(".github/workflows/bench.yml");
    let workflow = std::fs::read_to_string(&workflow_path).expect("read benchmark workflow");
    let document: serde_yaml::Value =
        serde_yaml::from_str(&workflow).expect("benchmark workflow must be valid YAML");
    let root = document.as_mapping().expect("benchmark workflow root");
    let permissions = yaml_key(root, "permissions")
        .as_mapping()
        .expect("benchmark workflow permissions");
    assert_eq!(yaml_key(permissions, "contents").as_str(), Some("read"));
    assert!(
        permissions
            .get(serde_yaml::Value::String("pull-requests".to_string()))
            .is_none(),
        "PR benchmark workflow must not request pull-request write authority"
    );

    let jobs = yaml_key(root, "jobs").as_mapping().expect("benchmark jobs");
    let benchmark = workflow_job(jobs, "benchmark");
    assert!(
        benchmark
            .get(serde_yaml::Value::String("permissions".to_string()))
            .is_none(),
        "untrusted benchmark code must inherit read-only workflow permissions"
    );
    let publisher = workflow_job(jobs, "publish-baseline");
    assert_eq!(
        yaml_key(
            yaml_key(publisher, "permissions")
                .as_mapping()
                .expect("publisher permissions"),
            "contents",
        )
        .as_str(),
        Some("write")
    );
    assert_eq!(
        yaml_key(publisher, "if").as_str(),
        Some("github.event_name == 'push' && github.ref == 'refs/heads/main'")
    );
}

#[cfg(unix)]
#[test]
fn glibc_scanner_rejects_nonnumeric_namespaces() {
    use std::os::unix::fs::PermissionsExt as _;

    let repository_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let temp = tempfile::tempdir().expect("temporary GLIBC scanner fixture");
    let root = temp.path().join("root");
    std::fs::create_dir(&root).expect("create fixture root");
    std::fs::write(root.join("binary"), b"\x7fELFfixture").expect("write fake ELF");
    let readelf = temp.path().join("readelf-fixture");
    std::fs::write(
        &readelf,
        r#"#!/bin/sh
case "$1" in
  --file-header) printf '  Machine: Advanced Micro Devices X86-64\n' ;;
  --version-info) printf 'Name: GLIBC_2.28\nName: GLIBC_PRIVATE\n' ;;
  *) exit 2 ;;
esac
"#,
    )
    .expect("write fake readelf");
    let mut permissions = std::fs::metadata(&readelf).unwrap().permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&readelf, permissions).unwrap();

    let output = std::process::Command::new("bash")
        .arg(repository_root.join(".github/scripts/verify-glibc-compat.sh"))
        .args(["x86_64", "2.28"])
        .arg(&root)
        .env("READELF", &readelf)
        .output()
        .expect("run GLIBC scanner");
    assert!(!output.status.success(), "scanner accepted GLIBC_PRIVATE");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("unsupported GLIBC namespace"), "{stderr}");
    assert!(stderr.contains("GLIBC_PRIVATE"), "{stderr}");
}

#[test]
fn installer_pins_cosign_to_the_exact_release_workflow_and_resolved_tag() {
    let repository_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let installer = std::fs::read_to_string(repository_root.join("scripts/install.sh"))
        .expect("read installer");
    assert!(installer.contains(
        "--certificate-identity \"https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${VERSION}\""
    ));
    assert!(!installer.contains("--certificate-identity-regexp"));
    assert!(
        installer.contains("https://api.github.com/repos/${REPO}/releases/latest"),
        "the latest installer path must resolve an exact release tag before signature verification"
    );
}

#[test]
fn release_publication_refuses_mutable_inputs_and_version_conflicts() {
    let repository_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workflow = std::fs::read_to_string(repository_root.join(".github/workflows/release.yml"))
        .expect("read release workflow");

    for mutable_runner in ["ubuntu-latest", "macos-latest", "windows-latest"] {
        assert!(
            !workflow.contains(mutable_runner),
            "release workflow must not use moving runner label {mutable_runner}"
        );
    }
    assert!(workflow.contains("node-version: \"22.17.0\""));
    assert!(!workflow.contains("softprops/action-gh-release@"));
    assert!(workflow.contains("release assets are immutable"));
    assert!(workflow.contains("gh release create \"$GITHUB_REF_NAME\" artifacts/*"));

    for forbidden_conflict_fallback in [
        "already (uploaded|exists)",
        "previously published version|previously published versions",
        "cannot publish over the previously published",
    ] {
        assert!(
            !workflow.contains(forbidden_conflict_fallback),
            "registry conflict must fail instead of matching {forbidden_conflict_fallback:?}"
        );
    }
    for required_guard in [
        "Refuse crates.io version conflicts",
        "Refuse existing versioned container tags",
        "already exists on npm; refusing to accept a registry conflict",
    ] {
        assert!(
            workflow.contains(required_guard),
            "missing publication conflict guard {required_guard:?}"
        );
    }
}

#[test]
fn linux_packages_do_not_depend_on_or_suggest_sudo() {
    let repository_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest: toml::Value = toml::from_str(include_str!("../Cargo.toml")).unwrap();
    let deb = &manifest["package"]["metadata"]["deb"];
    assert_eq!(deb["depends"].as_str(), Some("ca-certificates"));
    assert!(deb.get("suggests").is_none());
    assert!(deb.get("recommends").is_none());

    let spec = std::fs::read_to_string(repository_root.join("packaging/rpm/tirith.spec"))
        .expect("read RPM spec");
    let requires: Vec<_> = spec
        .lines()
        .filter_map(|line| line.strip_prefix("Requires:"))
        .map(str::trim)
        .collect();
    assert_eq!(requires, ["ca-certificates"]);
    for weak_dependency in ["Suggests:", "Recommends:", "Supplements:", "Enhances:"] {
        assert!(!spec.lines().any(|line| line.starts_with(weak_dependency)));
    }

    let pkgbuild = std::fs::read_to_string(repository_root.join("packaging/aur/PKGBUILD"))
        .expect("read AUR PKGBUILD");
    assert!(pkgbuild.lines().any(|line| line == "depends=('gcc-libs')"));
    assert!(!pkgbuild.lines().any(|line| line.starts_with("optdepends")));
}

#[test]
fn linux_release_keeps_glibc_and_canonical_package_contracts() {
    let repository_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workflow_path = repository_root.join(".github/workflows/release.yml");
    let workflow = std::fs::read_to_string(&workflow_path).expect("read release workflow");
    let document: serde_yaml::Value =
        serde_yaml::from_str(&workflow).expect("release workflow must be valid YAML");
    let root = document
        .as_mapping()
        .expect("release workflow root mapping");
    let jobs = yaml_key(root, "jobs")
        .as_mapping()
        .expect("release workflow jobs mapping");

    let build = workflow_job(jobs, "build");
    let build_matrix = yaml_key(
        yaml_key(build, "strategy")
            .as_mapping()
            .expect("build strategy mapping"),
        "matrix",
    )
    .as_mapping()
    .expect("build matrix mapping");
    let build_targets: HashSet<&str> = yaml_key(build_matrix, "include")
        .as_sequence()
        .expect("build matrix include sequence")
        .iter()
        .map(|row| {
            yaml_key(
                row.as_mapping().expect("build matrix row mapping"),
                "target",
            )
            .as_str()
            .expect("build target string")
        })
        .collect();
    for target in ["x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"] {
        assert!(
            build_targets.contains(target),
            "GNU release matrix must keep {target}"
        );
    }

    let build_runs = joined_run_scripts(build);
    assert!(
        build_runs.contains("cargo zigbuild --release --locked --bins")
            && build_runs.contains("--target ${{ matrix.target }}.2.28"),
        "both GNU architectures must be linked through the explicit GLIBC 2.28 Zig target"
    );
    for verified_tool_contract in [
        "CARGO_ZIGBUILD_VERSION: \"0.19.8\"",
        "CARGO_ZIGBUILD_SHA256: 72cc1bd7d42819641db917977b0a7025c9e95e1cc7d19bab79af4a875b5eaa6e",
        "ZIG_VERSION: \"0.13.0\"",
        "ZIG_SHA256: d45312e61ebcc48032b77bc4cf7fd6915c11fa16e4aad116b66c9468211230ea",
        "CARGO_DEB_VERSION: \"3.7.0\"",
        "CARGO_DEB_SHA256: a40a401a79fd1bd9d2cb41fd783d0c80f3504f657002bfae49dfd55049dce8f8",
    ] {
        assert!(
            workflow.contains(verified_tool_contract),
            "release tool acquisition must retain verified contract {verified_tool_contract:?}"
        );
    }
    assert!(
        !build_runs.contains(".2.17"),
        "the rejected GLIBC 2.17 link target must not return to an executable step"
    );
    assert!(
        build_runs.contains("verify-glibc-compat.sh \"$ARCH\" 2.28 staging"),
        "every staged GNU ELF must retain the GLIBC 2.28 scan"
    );
    for required in [
        "qemu-aarch64-static \"$BIN\" capsule run",
        "CAPSULE_RC",
        "REFUSED before launch (nothing was copied or spawned)",
        "grep -Fq 'network_raw_denied'",
        "TIRITH_CAPSULE_CHILD_MUST_NOT_RUN",
    ] {
        assert!(
            build_runs.contains(required),
            "aarch64 musl smoke must retain fail-closed contract fragment {required:?}"
        );
    }

    let runtime = workflow_job(jobs, "linux-runtime-compat");
    let runtime_matrix = yaml_key(
        yaml_key(runtime, "strategy")
            .as_mapping()
            .expect("runtime strategy mapping"),
        "matrix",
    )
    .as_mapping()
    .expect("runtime matrix mapping");
    let mut runtime_pairs = HashSet::new();
    for row in yaml_key(runtime_matrix, "include")
        .as_sequence()
        .expect("runtime matrix include sequence")
    {
        let row = row.as_mapping().expect("runtime matrix row mapping");
        let distro = yaml_key(row, "distro").as_str().expect("runtime distro");
        let arch = yaml_key(row, "arch").as_str().expect("runtime arch");
        let image = yaml_key(row, "image").as_str().expect("runtime image");
        let digest = image
            .rsplit_once("@sha256:")
            .map(|(_, digest)| digest)
            .unwrap_or_default();
        assert!(
            digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "runtime image for {distro}/{arch} must remain digest-pinned"
        );
        runtime_pairs.insert((distro, arch));
    }
    let expected_runtime_pairs: HashSet<_> = [
        ("almalinux-8", "x86_64"),
        ("almalinux-8", "aarch64"),
        ("amazonlinux-2023", "x86_64"),
        ("amazonlinux-2023", "aarch64"),
        ("rocky-9", "x86_64"),
        ("rocky-9", "aarch64"),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        runtime_pairs, expected_runtime_pairs,
        "runtime proof must cover both GNU architectures on EL8, Amazon Linux 2023, and Rocky 9"
    );
    for qemu_contract in [
        "image: tonistiigi/binfmt:qemu-v9.2.0@sha256:ea2f0dd74e74f101df59f9a6b31d0960994060c7982a921cbceecee0f1841125",
        "platforms: arm64",
        "cache-image: false",
    ] {
        assert!(
            workflow.contains(qemu_contract),
            "aarch64 runtime proof must retain pinned QEMU contract {qemu_contract:?}"
        );
    }

    for (job_name, expected_paths) in [
        (
            "build-deb",
            [
                "deb-extract/usr/bin/tirith",
                "deb-extract/usr/libexec/tirith-package-approval-authority",
            ],
        ),
        (
            "build-rpm",
            [
                "usr/bin/tirith",
                "usr/libexec/tirith-package-approval-authority",
            ],
        ),
    ] {
        let runs = joined_run_scripts(workflow_job(jobs, job_name));
        assert!(
            runs.matches("cmp --silent").count() >= 2,
            "{job_name} must byte-compare both packaged executables"
        );
        for path in expected_paths {
            assert!(
                runs.contains(path),
                "{job_name} must verify canonical identity for {path}"
            );
        }
        assert!(
            runs.contains("verify-glibc-compat.sh") && runs.contains("2.28"),
            "{job_name} must scan every packaged ELF against GLIBC 2.28"
        );
    }
    let rpm_runs = joined_run_scripts(workflow_job(jobs, "build-rpm"));
    assert!(
        rpm_runs.contains("--define \"__strip /bin/true\"")
            && !rpm_runs.contains("cargo build")
            && !rpm_runs.contains("cargo zigbuild"),
        "RPM creation must package canonical bytes without stripping or a distro-native Rust relink"
    );
    assert!(
        rpm_runs.contains(r#"${GITHUB_WORKSPACE}:/workspace:ro"#)
            && rpm_runs.contains(r#"${rpm_output}:/output"#)
            && rpm_runs.contains(r#"rpm_output="${RUNNER_TEMP}/tirith-rpm-output""#),
        "the RPM tool container must receive a read-only checkout and a narrowly writable output mount"
    );

    for (job_name, installation, installed_state, forbidden_bypass) in [
        (
            "build-deb",
            "dpkg -i /workspace/tirith_*.deb",
            "install ok installed",
            "dpkg --unpack",
        ),
        (
            "rpm-runtime-compat",
            "rpm -Uvh --replacepkgs /packages/tirith-*.x86_64.rpm",
            "rpm -q tirith",
            "--nodeps",
        ),
    ] {
        let runs = joined_run_scripts(workflow_job(jobs, job_name));
        assert!(
            runs.contains(installation) && runs.contains(installed_state),
            "{job_name} must install a fully configured package with dependency validation"
        );
        assert!(
            !runs.contains(forbidden_bypass),
            "{job_name} must not bypass dependency validation with {forbidden_bypass:?}"
        );
        assert_eq!(
            runs.matches("test ! -e /usr/bin/sudo").count(),
            2,
            "{job_name} must prove sudo is absent before and after installation"
        );
    }

    let smoke_path = repository_root.join(".github/scripts/smoke-linux-release.sh");
    let smoke = std::fs::read_to_string(smoke_path).expect("read Linux release smoke script");
    assert!(
        smoke.contains("TIRITH_OFFLINE=1"),
        "release smoke must suppress detached threat-DB refreshes so its isolated state cleanup cannot race a surviving child"
    );
    for required in [
        "$(uname -m)\" == \"aarch64",
        "capsule run",
        "capsule_rc -ne 1",
        "REFUSED before launch (nothing was copied or spawned)",
        "grep -Fq 'network_raw_denied'",
        "TIRITH_CAPSULE_CHILD_MUST_NOT_RUN",
    ] {
        assert!(
            smoke.contains(required),
            "aarch64 runtime smoke must retain fail-closed contract fragment {required:?}"
        );
    }
}

#[cfg(all(unix, not(target_os = "android")))]
#[test]
fn installer_refuses_android_outside_termux_before_downloads_or_destination_changes() {
    let root = tempfile::tempdir().expect("fixture");
    let destination = root.path().join("must-not-exist");
    let repository = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = std::process::Command::new("/bin/sh")
        .arg(repository.join("scripts/install.sh"))
        .env_clear()
        .env("PATH", "/missing")
        .env("TERMUX_VERSION", "fixture")
        .env("TIRITH_VERSION", "invalid-android-fixture")
        .env("TIRITH_INSTALL_DIR", &destination)
        .env("TIRITH_INSTALL_APPROVAL_HELPER", "1")
        .current_dir(root.path())
        .output()
        .expect("run installer");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("run this installer in the Termux app"),
        "{stderr}"
    );
    assert!(stderr.contains("Do not use sudo"), "{stderr}");
    assert!(!destination.exists());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}
