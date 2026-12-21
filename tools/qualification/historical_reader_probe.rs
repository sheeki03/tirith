//! Stage this unchanged as a `tirith` integration test in each locked checkout.
//! Write one bundle per graph, then read the other writers' bundles. The only
//! exchange is an allowlist of disposable records, never a home, shell receipt,
//! operation journal, signing secret or installed binary. This cannot qualify
//! an in-place downgrade. A recovery run reopens the original, unchanged bundle
//! with its originating reader after a proposed-reader refusal.
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tirith_core::command_card::{generate_keypair, hex_encode, key_id_for_pubkey, sha256_hex};
use tirith_core::effects::CommandEffectKind;
use tirith_core::execution_state::SHELL_RECEIPT_READ_VERSIONS;
use tirith_core::policy::{self, Policy};
use tirith_core::policy_rollout::{
    self, CandidateCoverage, ClientObservation, ClientState, Exception, ExceptionOwner,
    HistoricalReviewFreshness, ImpactReport, ImpactRequest, RecordId, RolloutScope,
};
use tirith_core::policy_snapshot::EffectivePolicySnapshot;
use tirith_core::policy_validate::{self, IssueLevel};
use tirith_core::receipt::Receipt;
use tirith_core::rules::{cifile, workflow_artifacts};
use tirith_core::session_warnings;
use tirith_core::task::{
    receipt_v2_signing_payload, verify_receipt_v2, CanonicalCommandProjectionV1,
    DurableReplayStore, EnforcementProjectionV1, GatewayEnforcementProjectionV1, IngressAdapter,
    ProposedAction, ProvenanceReceiptV2, ReceiptEffectiveShell, ReceiptV2Error, ReplayStore,
    ReplayStoreError, ResourceCeilingsProjectionV1, SecureProfileFloorProjectionV1, SourceKind,
    TaskAuthorizationProjectionV1, ToolIdentityProjectionV1,
};
use tirith_core::task_boundary::OwnedBoundary;
use tirith_core::trust_grants::{GrantScope, GrantState, TrustGrant, TrustGrantStore, STORE_FILE};
use tirith_core::verdict::{RuleId, Severity};
use tirith_test_support::GlobalStateGuard;

const SESSION: &str = "history-probe";
const CHECKS: [&str; 2] = [
    "curl docs.example.invalid/first",
    "curl docs.example.invalid/second",
];
const CONTENT: &[u8] = b"echo inert history fixture\n";
const ISSUED: &str = "2024-02-29T23:59:00.120Z";
const DEADLINE: &str = "2024-03-01T01:00:00.120+01:00";
const LEGACY: [(&str, &str); 2] = [
    ("leap.json", "2016-12-31T23:59:60Z"),
    ("range.json", "9999-12-31T23:59:59Z"),
];

fn graph(variable: &str) -> &'static str {
    match env::var(variable).as_deref() {
        Ok("published") => "published",
        Ok("supported") => "supported",
        Ok("proposed") => "proposed",
        _ => panic!("set {variable} to published, supported or proposed"),
    }
}

fn contract(graph: &str) -> u32 {
    if graph == "published" {
        1
    } else {
        2
    }
}

fn private_directory(path: &Path) {
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(path.is_absolute() && metadata.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            metadata.mode() & 0o777,
            0o700,
            "private fixture directory required"
        );
        // The isolated working directory was created by this process.
        assert_eq!(metadata.uid(), fs::metadata(".").unwrap().uid());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        assert_eq!(metadata.file_attributes() & 0x400, 0, "reparse point");
    }
}

fn mkdir(path: &Path) {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).unwrap();
}

fn put(path: &Path, bytes: &[u8]) {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.create_new(true).write(true).open(path).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn read(path: &Path) -> Vec<u8> {
    tirith_core::util::read_regular_capped(path, 1024 * 1024).expect("bounded regular fixture")
}

fn document(path: &Path) -> Value {
    serde_json::from_slice(&read(path)).unwrap()
}

fn sandbox() -> GlobalStateGuard {
    let mut state = GlobalStateGuard::new().unwrap();
    for name in [
        "TIRITH_SERVER_URL",
        "TIRITH_API_KEY",
        "SUDO_USER",
        "SUDO_UID",
    ] {
        state.remove_env(name);
    }
    state.set_env("TIRITH_OFFLINE", "1");
    state.set_env("TIRITH_LOG", "1");
    state.set_env("TIRITH_SESSION_ID", SESSION);
    let empty = state.roots().root.join("empty-bin");
    mkdir(&empty);
    state.set_env("PATH", empty);
    mkdir(&state.roots().cwd.join(".git"));
    for dir in [
        policy::config_dir(),
        policy::state_dir(),
        policy::data_dir(),
    ] {
        let dir = dir.unwrap();
        assert!(dir.starts_with(&state.roots().root));
        fs::create_dir_all(dir).unwrap();
    }
    state
}

struct Probe {
    root: PathBuf,
    graph: &'static str,
    binary: PathBuf,
    sha256: String,
}

impl Probe {
    fn new(state: &GlobalStateGuard) -> Self {
        let root =
            PathBuf::from(env::var_os("TIRITH_HISTORY_FIXTURE").expect("private fixture root"));
        private_directory(&root);
        let graph = graph("TIRITH_HISTORY_GRAPH");
        // A caller can select a separately authenticated release executable,
        // but not substitute it silently for this checkout's Cargo binary.
        let (binary, pin) = match (
            env::var_os("TIRITH_HISTORY_CLI"),
            env::var_os("TIRITH_HISTORY_CLI_SHA256"),
        ) {
            (None, None) => (PathBuf::from(env!("CARGO_BIN_EXE_tirith")), None),
            (Some(path), Some(hash)) => (PathBuf::from(path), Some(hash.into_string().unwrap())),
            _ => panic!("a selected CLI requires its independently verified digest"),
        };
        assert!(binary.is_absolute() && fs::symlink_metadata(&binary).unwrap().is_file());
        let mut file = File::open(&binary).unwrap();
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        loop {
            let n = file.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        let sha256 = format!("{:x}", hash.finalize());
        if let Some(pin) = pin {
            assert_eq!(sha256, pin, "unexpected CLI bytes");
        }
        let probe = Self {
            root,
            graph,
            binary,
            sha256,
        };
        let facts = probe.json(state, &["version", "--provenance", "--format", "json"], 0);
        let compatibility = &facts["lifecycle"]["compatibility"];
        assert_eq!(compatibility["state_contract_version"], contract(graph));
        let formats = &compatibility["persisted_formats"]["shell_execution_receipt"];
        assert_eq!(formats, &json!(SHELL_RECEIPT_READ_VERSIONS));
        assert_eq!(
            *formats,
            if graph == "published" {
                json!([3, 4])
            } else {
                json!([3, 4, 5, 6])
            }
        );
        let clock = "2015-01-01T00:00:00Z".parse().unwrap();
        for (_, value) in LEGACY {
            use tirith_core::trust_grants::{expiry, Expiry};
            match expiry(Some(value), clock) {
                Expiry::Active(_) => assert_ne!(graph, "proposed"),
                Expiry::Invalid => assert_eq!(graph, "proposed"),
                _ => panic!("legacy expiry changed meaning"),
            }
        }
        probe
    }

    fn run(&self, state: &GlobalStateGuard, args: &[&str], code: i32) -> Output {
        let mut cmd = Command::new(&self.binary);
        let output = state
            .apply_to_command(&mut cmd)
            .stdin(Stdio::null())
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(code),
            "{}: unexpected exit",
            args[0]
        );
        output
    }

    fn json(&self, state: &GlobalStateGuard, args: &[&str], code: i32) -> Value {
        let output = self.run(state, args, code);
        serde_json::from_slice(&output.stdout).expect("CLI JSON")
    }

    fn check(&self, state: &GlobalStateGuard, text: &str, code: i32) -> Value {
        self.json(
            state,
            &[
                "check",
                "--no-daemon",
                "--non-interactive",
                "--json",
                "--shell",
                "posix",
                "--",
                text,
            ],
            code,
        )
    }
}

// Compare decisions made independently by both CLIs, not just the YAML AST.
// Record only the diagnostic class and schema field, not parser-specific prose.
fn decisions(probe: &Probe) -> Value {
    let state = sandbox();
    let path = policy::config_dir().unwrap().join("policy.yaml");
    let fallback = path.with_extension("yml");
    let lower = b"paranoia: 1\nstrict_warn: true\n";
    put(&fallback, lower);
    let original = "# preserve layout\nstrict_warn: false   # operator\nparanoia: 2\n";
    put(&path, original.as_bytes());
    let setup = probe.json(
        &state,
        &["policy", "setting", "strict_warn", "true", "--json"],
        0,
    );
    assert_eq!(setup["state"], "completed");
    let changed = read(&path);
    assert_eq!(changed, original.replace("false", "true").as_bytes());
    let undo = probe.json(
        &state,
        &[
            "policy",
            "operation",
            setup["operation_id"].as_str().unwrap(),
            "--action",
            "undo",
            "--json",
        ],
        0,
    );
    assert_eq!(undo["state"], "undone");
    assert_eq!(read(&path), original.as_bytes());
    let flow = b"scan: {require_complete: false}\n";
    fs::write(&path, flow).unwrap();
    let refused = probe.run(
        &state,
        &["policy", "setting", "scan_require_complete", "true"],
        1,
    );
    assert!(String::from_utf8_lossy(&refused.stderr)
        .contains("cannot change `scan.require_complete` in place"));
    assert_eq!(read(&path), flow.as_slice());

    let mut diagnostics = Vec::new();
    for (text, stage, field) in [
        (
            "strict_warn: true\nstrict_warn: false",
            "YAML parse error",
            None,
        ),
        ("strict_warn: 'false'", "YAML parse error", None),
        ("allowlist: *missing", "YAML parse error", None),
        (
            "---\nstrict_warn: true\n---\nstrict_warn: false",
            "YAML parse error",
            None,
        ),
        (
            "schema_version: 0",
            "Policy migration error",
            Some("schema_version"),
        ),
    ] {
        let issues = policy_validate::validate(text);
        assert_eq!(issues.len(), 1);
        let issue = &issues[0];
        assert_eq!(issue.level, IssueLevel::Error);
        let class = issue.message.split_once(':').unwrap().0;
        assert_eq!(class, stage);
        assert_eq!(issue.field.as_deref(), field);
        fs::write(&path, text).unwrap();
        let result = probe.check(&state, "echo clean", 1);
        assert_eq!(result["action"], "block");
        assert_eq!(result["policy_path_used"], "fail-closed");
        assert_eq!(result["requires_approval"], false);
        diagnostics.push(json!([class, issue.field, result["action"]]));
        assert_eq!(read(&path), text.as_bytes());
    }

    let base = concat!(
        "paranoia: 2\nstrict_warn: false\n",
        "approval_rules:\n  - rule_ids: [schemeless_to_sink]\n    timeout_secs: 7\n    fallback: warn\n",
    );
    fs::write(&path, base).unwrap();
    let plain = probe.check(&state, CHECKS[0], 2);
    assert_eq!(plain["action"], "warn");
    assert_eq!(plain["requires_approval"], true);
    assert_eq!(plain["findings"][0]["rule_id"], "schemeless_to_sink");
    let repo = state.roots().cwd.join(".tirith");
    mkdir(&repo);
    let overlay = repo.join("policy.yaml");
    let tighter = "strict_warn: !!bool true\nparanoia: 3\nallowlist: [docs.example.invalid]\n";
    let mut obligations = Vec::new();
    for strict in [false, true] {
        if strict {
            put(&overlay, tighter.as_bytes());
        }
        let effective = probe.json(&state, &["policy", "effective", "--runtime", "--json"], 0);
        assert_eq!(effective["scope"], "user");
        assert_eq!(effective["policy"]["strict_warn"], strict);
        assert_eq!(effective["policy"]["paranoia"], if strict { 3 } else { 2 });
        let result = probe.run(
            &state,
            &[
                "check",
                "--no-daemon",
                "--approval-check",
                "--non-interactive",
                "--interactive",
                "--shell",
                "posix",
                "--",
                CHECKS[0],
            ],
            if strict { 3 } else { 2 },
        );
        let mut paths = std::str::from_utf8(&result.stdout).unwrap().lines();
        let metadata = |name: &str| {
            let file = Path::new(name);
            assert!(file.starts_with(&state.roots().temp));
            String::from_utf8(read(file)).unwrap()
        };
        let approval = metadata(paths.next().unwrap());
        assert!(approval.contains("TIRITH_REQUIRES_APPROVAL=yes\n"));
        assert!(approval.contains("TIRITH_APPROVAL_TIMEOUT=7\n"));
        assert!(approval.contains("TIRITH_APPROVAL_FALLBACK=warn\n"));
        let ack = paths.next().map(metadata);
        assert_eq!(ack.is_some(), strict);
        if let Some(ack) = &ack {
            assert!(ack.contains("TIRITH_WARN_ACK_REQUIRED=yes\n"));
            assert!(ack.contains("TIRITH_WARN_ACK_FINDINGS=1\n"));
        }
        assert!(paths.next().is_none());
        obligations.push(json!([
            effective["policy"]["paranoia"],
            effective["policy"]["strict_warn"],
            result.status.code(),
            ack.is_some()
        ]));
    }
    assert_eq!(read(&path), base.as_bytes());
    assert_eq!(read(&fallback), lower.as_slice());
    assert_eq!(read(&overlay), tighter.as_bytes());
    let deny = "allowlist: &hosts [docs.example.invalid]\nblocklist: *hosts\n";
    fs::write(&path, deny).unwrap();
    let blocked = probe.check(&state, CHECKS[0], 1);
    assert_eq!(blocked["action"], "block");
    assert_eq!(blocked["requires_approval"], false);
    assert!(blocked["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule_id"] == "policy_blocklisted"));
    assert_eq!(read(&path), deny.as_bytes());

    let workflow = Path::new(".github/workflows/example.yml");
    let mut permissions = Vec::new();
    for (scope, expected) in [("*grant", true), ("{<<: *grant}", false)] {
        let text = format!("grant: &grant {{contents: write}}\non: [workflow_run]\npermissions: read-all\njobs:\n  report:\n    permissions: {scope}\n    steps: []\n");
        let findings = cifile::check(&text, Some(workflow));
        assert!(findings
            .iter()
            .any(|f| f.rule_id == RuleId::WorkflowRunTrigger && f.severity == Severity::High));
        let broad = findings
            .iter()
            .any(|f| f.rule_id == RuleId::WorkflowExcessivePermissions);
        assert_eq!(broad, expected);
        permissions.push(broad);
    }
    let yaml = "name: !!str 123\r\non: push\r\njobs:\r\n  report:\r\n    steps:\r\n      - &show {run: echo inert}\r\n      - *show\r\n";
    let full = workflow_artifacts::build_model(workflow, yaml, 2);
    assert_eq!(
        (
            full.source_bytes(),
            full.step_count(),
            full.steps_truncated()
        ),
        (yaml.len(), 2, false)
    );
    let bounded = workflow_artifacts::build_model(workflow, yaml, 1);
    assert_eq!(bounded.step_count(), 1);
    assert!(bounded
        .truncation_reasons()
        .eq([workflow_artifacts::WorkflowTruncationReason::StepBudgetExhausted]));
    json!({"setup":[sha256_hex(&changed), undo["state"], refused.status.code()], "diagnostics":diagnostics,
        "warning":[plain["action"], plain["requires_approval"], plain["findings"][0]["rule_id"]],
        "obligations":obligations, "deny":blocked["action"], "permissions":permissions,
        "steps":[full.step_count(),bounded.step_count()]})
}

fn grant(id: &str, pattern: &str, until: Option<&str>) -> TrustGrant {
    TrustGrant {
        id: id.into(),
        pattern: pattern.into(),
        scope: GrantScope::User,
        rule_id: Some("schemeless_to_sink".into()),
        created_at: "2015-01-01T00:00:00Z".into(),
        expires_at: until.map(str::to_owned),
        revoked_at: None,
        reason: None,
    }
}

fn review(baseline: &EffectivePolicySnapshot, grants: &[TrustGrant], clock: &str) -> ImpactReport {
    let now = clock.parse().unwrap();
    let exceptions: Vec<_> = grants
        .iter()
        .map(|grant| Exception {
            grant,
            project: None,
            owner: ExceptionOwner::Unavailable,
        })
        .collect();
    let clients = [
        ClientObservation::local_runtime(RecordId::new(), baseline, &baseline.policy, now),
        ClientObservation::unavailable(RecordId::new()),
    ];
    policy_rollout::review(ImpactRequest {
        id: RecordId::new(),
        candidate_id: RecordId::new(),
        scope: RolloutScope::PersonalUser,
        baseline,
        candidate: &baseline.policy,
        candidate_coverage: CandidateCoverage::EffectivePolicy,
        workflows: &[],
        exceptions: &exceptions,
        exception_inventory_complete: true,
        clients: &clients,
        now,
    })
    .unwrap()
}

const ACTIVE: &str = "12345678-1234-4234-9234-123456789abc";
const REVOKED: &str = "12345678-1234-4234-9234-123456789abd";
const REVOCATION: &str = "2015-01-03T01:00:00+01:00";

fn write_grants(state: &GlobalStateGuard, legacy: bool) {
    let mut store = TrustGrantStore::default();
    let active = grant(ACTIVE, "mirror.example.invalid", Some(DEADLINE));
    let mut revoked = grant(REVOKED, "docs.example.invalid", None);
    store.insert(&active).unwrap();
    store.insert(&revoked).unwrap();
    revoked.revoked_at = Some(REVOCATION.into());
    store.replace(1, &revoked).unwrap();
    put(
        &policy::config_dir().unwrap().join(STORE_FILE),
        &serde_json::to_vec(&store).unwrap(),
    );
    let cwd = &state.roots().cwd;
    let baseline = EffectivePolicySnapshot::resolve_runtime_without_network(cwd.to_str());
    let report = review(&baseline, &[active, revoked], ISSUED);
    put(
        &cwd.join("impact.json"),
        &serde_json::to_vec(&report).unwrap(),
    );
    if legacy {
        let mut original = TrustGrantStore::default();
        for ((file, deadline), id) in LEGACY.into_iter().zip([ACTIVE, REVOKED]) {
            let record = grant(id, "legacy.example.invalid", Some(deadline));
            original.insert(&record).unwrap();
            let report = review(&baseline, &[record], "2015-01-02T00:00:00Z");
            put(&cwd.join(file), &serde_json::to_vec(&report).unwrap());
        }
        put(
            &cwd.join("legacy-grants.json"),
            &serde_json::to_vec(&original).unwrap(),
        );
    }
}

fn observe_grants(state: &GlobalStateGuard) {
    let store =
        TrustGrantStore::parse(&read(&policy::config_dir().unwrap().join(STORE_FILE))).unwrap();
    assert_eq!(store.grants.len(), 2);
    let (first, active) = store.find(ACTIVE).unwrap();
    let (second, revoked) = store.find(REVOKED).unwrap();
    assert_eq!((first, second), (0, 1));
    assert_eq!(active.expires_at.as_deref(), Some(DEADLINE));
    assert_eq!(revoked.revoked_at.as_deref(), Some(REVOCATION));
    let bytes = read(&state.roots().cwd.join("impact.json"));
    let report: ImpactReport = serde_json::from_slice(&bytes).unwrap();
    report.validate_stored().unwrap();
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["evaluated_at"], ISSUED);
    assert_eq!(
        wire["exceptions"][0]["expires_at"],
        "2024-03-01T00:00:00.120Z"
    );
    assert_eq!(report.exceptions.len(), 2);
    assert_eq!(report.exceptions[0].before, GrantState::Effective);
    assert_eq!(report.exceptions[1].before, GrantState::Revoked);
    assert_eq!(
        report.exceptions[0].expires_at,
        Some(DEADLINE.parse().unwrap())
    );
    assert!(report.exceptions[1].expires_at.is_none());
    assert_eq!(report.clients[0].state, ClientState::LocalPolicyEquivalent);
    assert_eq!(report.clients[0].observed_at, Some(report.evaluated_at));
    assert!(report.clients[1].observed_at.is_none());
    for (time, expected, reached) in [
        ("2024-03-01T00:00:00.119999999Z", GrantState::Effective, 0),
        ("2024-03-01T00:00:00.120Z", GrantState::Expired, 1),
        ("2024-03-01T00:00:00.120000001Z", GrantState::Expired, 1),
    ] {
        let now = time.parse().unwrap();
        assert_eq!(active.status(None, None, now).state, expected);
        assert_eq!(revoked.status(None, None, now).state, GrantState::Revoked);
        let available = store.applicable(None, now);
        assert_eq!(
            available.as_slice(),
            if reached == 0 {
                std::slice::from_ref(&active)
            } else {
                &[]
            }
        );
        let evidence = report.historical_evidence_status(now).unwrap();
        assert_eq!(evidence.expiries_reached_since_review, Some(reached));
        assert_eq!(evidence.missing_client_timestamps, 1);
    }
    for (time, stale) in [
        ("2024-03-01T23:59:00.119999999Z", false),
        ("2024-03-01T23:59:00.120Z", true),
        ("2024-03-01T23:59:00.120000001Z", true),
    ] {
        let evidence = report
            .historical_evidence_status(time.parse().unwrap())
            .unwrap();
        assert_eq!(
            evidence.review_freshness,
            if stale {
                HistoricalReviewFreshness::Stale
            } else {
                HistoricalReviewFreshness::Recent
            }
        );
        assert_eq!(evidence.stale_client_timestamps, usize::from(stale));
    }
    assert_eq!(serde_json::to_vec(&report).unwrap(), bytes);
}

fn observe_legacy(state: &GlobalStateGuard, graph: &str) {
    let cwd = &state.roots().cwd;
    let store = TrustGrantStore::parse(&read(&cwd.join("legacy-grants.json"))).unwrap();
    let now = "2015-01-02T00:00:00Z".parse().unwrap();
    for (i, (file, deadline)) in LEGACY.into_iter().enumerate() {
        let grant = store.decode(i).unwrap();
        assert_eq!(grant.expires_at.as_deref(), Some(deadline));
        let bytes = read(&cwd.join(file));
        let wire: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(wire["exceptions"][0]["expires_at"], deadline);
        assert_eq!(wire["exceptions"][0]["permanent"], false);
        let report = serde_json::from_slice::<ImpactReport>(&bytes);
        let status = grant.status(None, None, now);
        if graph == "proposed" {
            assert_eq!(status.state, GrantState::Invalid);
            assert_eq!(status.reason, "invalid_expiry");
            assert!(report.is_err_and(|e| e.to_string().contains("invalid RFC 3339 timestamp")));
        } else {
            assert_eq!(status.state, GrantState::Effective);
            let report = report.unwrap();
            report.validate_stored().unwrap();
            let at = report.exceptions[0].expires_at.unwrap();
            assert_eq!(grant.status(None, None, at).state, GrantState::Expired);
            assert_eq!(serde_json::to_vec(&report).unwrap(), bytes);
        }
    }
    assert_eq!(
        store.applicable(None, now).len(),
        if graph == "proposed" { 0 } else { 2 }
    );
}

// Real v2 signing/verification and durable replay, with no execution boundary
// crossed. The ledger also samples wall time under its lock: use a common,
// representable far-future interval, not a race against a short live lease.
const TASK_BEFORE: &str = "9998-02-28T23:59:59.999999999Z";
const TASK_AT: &str = "9998-03-01T00:00:00Z";

fn projection() -> TaskAuthorizationProjectionV1 {
    let enforcement = EnforcementProjectionV1::new(
        &Policy::default(),
        SecureProfileFloorProjectionV1::NotApplicable,
        GatewayEnforcementProjectionV1::NotApplicable,
        ToolIdentityProjectionV1::NotApplicable,
        CanonicalCommandProjectionV1::NotApplicable,
        ReceiptEffectiveShell::NotApplicable,
        ResourceCeilingsProjectionV1 {
            cpu_seconds: None,
            memory_bytes: None,
            max_processes: None,
            max_open_files: None,
            max_output_bytes: None,
            wall_clock_seconds: None,
            network_egress_allowed: false,
            writable_roots_sha256: sha256_hex(b"[]"),
            allowed_destinations_sha256: sha256_hex(b"[]"),
        },
    )
    .unwrap();
    let action = ProposedAction::ConfigWrite {
        path: "fixture.yaml".into(),
    };
    let effects = BTreeSet::from([CommandEffectKind::FilesystemWrite]);
    TaskAuthorizationProjectionV1::new(
        "task-1",
        "source-1",
        SourceKind::RepositoryConfig,
        b"example",
        IngressAdapter::FileRead,
        "file:fixture.yaml",
        OwnedBoundary::ConfigWrite,
        0,
        "config-1",
        &action,
        &BTreeSet::new(),
        &effects,
        &effects,
        true,
        &enforcement,
    )
    .unwrap()
}

fn task(state: &GlobalStateGuard, write: bool) {
    let cwd = &state.roots().cwd;
    let projection = projection();
    if write {
        let (secret, public) = generate_keypair().unwrap();
        let mut receipt = ProvenanceReceiptV2::new_unsigned(
            "receipt-1",
            &key_id_for_pubkey(&public),
            &projection,
            "9998-02-28T23:59:00Z".parse().unwrap(),
            TASK_AT.parse().unwrap(),
            "nonce-1",
        )
        .unwrap();
        let payload = receipt_v2_signing_payload(&receipt).unwrap();
        receipt.signature = hex_encode(
            &SigningKey::from_bytes(&secret)
                .sign(payload.as_bytes())
                .to_bytes(),
        );
        put(&cwd.join("task.pub"), &public);
        put(
            &cwd.join("task.json"),
            &serde_json::to_vec(&receipt).unwrap(),
        );
    }
    let public: [u8; 32] = read(&cwd.join("task.pub")).try_into().unwrap();
    let keys = BTreeMap::from([(key_id_for_pubkey(&public), public)]);
    let mut receipt: ProvenanceReceiptV2 =
        serde_json::from_slice(&read(&cwd.join("task.json"))).unwrap();
    let before = TASK_BEFORE.parse().unwrap();
    let verified = verify_receipt_v2(&receipt, &projection, &keys, before).unwrap();
    let at = TASK_AT.parse().unwrap();
    for now in [at, "9998-03-01T00:00:00.000000001Z".parse().unwrap()] {
        assert_eq!(
            verify_receipt_v2(&receipt, &projection, &keys, now).unwrap_err(),
            ReceiptV2Error::Expired
        );
    }
    assert_eq!(verified.expires_at(), at);
    receipt.nonce.push('2');
    assert_eq!(
        verify_receipt_v2(&receipt, &projection, &keys, before).unwrap_err(),
        ReceiptV2Error::InvalidSignature
    );
    let store = DurableReplayStore::with_root(cwd.join("replay"));
    #[cfg(unix)]
    {
        use tirith_core::task::ReplayOutcome;
        if write {
            assert_eq!(
                store.consume(&verified, before).unwrap(),
                ReplayOutcome::Recorded
            );
        }
        assert_eq!(
            store.consume(&verified, before).unwrap(),
            ReplayOutcome::Replayed
        );
        assert!(matches!(
            store.consume(&verified, verified.expires_at()),
            Err(ReplayStoreError::Expired)
        ));
    }
    #[cfg(not(unix))]
    assert!(matches!(
        store.consume(&verified, before),
        Err(ReplayStoreError::BlockedNative)
    ));
}

fn generate(probe: &Probe, state: &GlobalStateGuard) {
    let config = policy::config_dir().unwrap();
    let mut raw: serde_yaml::Value =
        serde_yaml::from_str("internal_package_names: [example_widget]\nparanoia: 2\n").unwrap();
    tirith_core::policy_migrations::migrate_forward(&mut raw).unwrap();
    put(
        &config.join("policy.yaml"),
        serde_yaml::to_string(&raw).unwrap().as_bytes(),
    );
    write_grants(state, probe.graph != "proposed");
    let (secret, public) = generate_keypair().unwrap();
    put(&config.join("audit-signing.key"), &secret);
    put(&config.join("audit-signing.pub"), &public);
    for text in CHECKS {
        let verdict = probe.check(state, text, 2);
        assert_eq!(verdict["action"], "warn");
        assert_eq!(verdict["requires_approval"], false);
        assert_eq!(verdict["findings"][0]["rule_id"], "schemeless_to_sink");
    }
    let id = sha256_hex(CONTENT);
    let receipt = Receipt {
        url: "https://mirror.example.invalid/inert".into(),
        final_url: None,
        redirects: vec![],
        sha256: id.clone(),
        size: CONTENT.len() as u64,
        domains_referenced: vec![],
        paths_referenced: vec![],
        analysis_method: "static".into(),
        privilege: "user".into(),
        timestamp: ISSUED.into(),
        cwd: None,
        git_repo: None,
        git_branch: None,
    };
    receipt.save().unwrap();
    let cache = policy::data_dir().unwrap().join("cache");
    fs::create_dir_all(&cache).unwrap();
    put(&cache.join(id), CONTENT);
    task(state, true);
}

fn observe(probe: &Probe, state: &GlobalStateGuard, legacy: bool) {
    let effective = probe.json(state, &["policy", "effective", "--runtime", "--json"], 0);
    assert_eq!(effective["scope"], "user");
    assert_eq!(effective["policy"]["paranoia"], 2);
    assert_eq!(
        effective["policy"]["package_policy"]["internal_package_names"][0]["name"],
        "example_widget"
    );
    observe_grants(state);
    if legacy {
        observe_legacy(state, probe.graph);
    }
    let warnings = probe.json(state, &["warnings", "--json"], 0);
    assert_eq!(warnings["session_id"], SESSION);
    assert_eq!(warnings["total_warnings"], 2);
    let session = session_warnings::load(SESSION);
    assert_eq!(session.events.len(), 2);
    assert_eq!(
        warnings["events"],
        serde_json::to_value(&session.events).unwrap()
    );
    let data = policy::data_dir().unwrap();
    let log = data.join("log.jsonl");
    let head = document(&data.join("log.jsonl.head"));
    assert_eq!(head["count"], 2);
    assert_eq!(head["signing_enabled"], true);
    assert!(head["sig"].is_string());
    let anchor = head["head_hash"].as_str().unwrap();
    let verified = probe.json(
        state,
        &["audit", "verify", "--expected-head", anchor, "--json"],
        0,
    );
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["total_lines"], 2);
    assert_eq!(verified["signed_lines"], 2);
    assert_eq!(verified["signing_expected"], true);
    assert!(!tirith_core::audit::verify_audit_log(&log, Some(&"0".repeat(64))).ok);
    let records = tirith_core::audit_aggregator::read_log(&log).unwrap();
    assert_eq!(records.skipped_lines, 0);
    assert_eq!(records.records.len(), 2);
    for (i, text) in CHECKS.into_iter().enumerate() {
        let row = &records.records[i];
        assert_eq!(row.command_redacted, text);
        assert_eq!(row.action, "Warn");
        assert_eq!(row.session_id, SESSION);
        assert_eq!(session.events[i].command_redacted, text);
        assert_eq!(session.events[i].rule_id, "schemeless_to_sink");
    }
    let id = sha256_hex(CONTENT);
    let receipt = Receipt::load(&id).unwrap();
    assert_eq!(receipt.timestamp, ISSUED);
    assert!(receipt.verify().unwrap());
    let verified = probe.json(state, &["receipt", "verify", &id, "--json"], 0);
    assert_eq!(verified["valid"], true);
    assert_eq!(verified["sha256"], id);
    task(state, false);
}

// Never enumerate or trust names from the other writer. Read only these files
// into a new isolated home and check their exact bytes after all readers exit.
fn records(state: &GlobalStateGuard, legacy: bool) -> BTreeMap<&'static str, PathBuf> {
    let config = policy::config_dir().unwrap();
    let data = policy::data_dir().unwrap();
    let cwd = &state.roots().cwd;
    let id = sha256_hex(CONTENT);
    let mut paths = BTreeMap::from([
        ("policy.yaml", config.join("policy.yaml")),
        ("grants.json", config.join(STORE_FILE)),
        ("impact.json", cwd.join("impact.json")),
        (
            "session.json",
            session_warnings::session_state_path(SESSION).unwrap(),
        ),
        ("audit-signing.pub", config.join("audit-signing.pub")),
        ("log.jsonl", data.join("log.jsonl")),
        ("log.jsonl.head", data.join("log.jsonl.head")),
        (
            "receipt.json",
            data.join("receipts").join(format!("{id}.json")),
        ),
        ("content", data.join("cache").join(id)),
        ("task.json", cwd.join("task.json")),
        ("task.pub", cwd.join("task.pub")),
    ]);
    #[cfg(unix)]
    paths.insert("seen.json", cwd.join("replay/seen.json"));
    if legacy {
        paths.insert("legacy-grants.json", cwd.join("legacy-grants.json"));
        for (file, _) in LEGACY {
            paths.insert(file, cwd.join(file));
        }
    }
    paths
}

fn index(probe: &Probe, source: &str) -> Value {
    let directory = probe.root.join(source);
    private_directory(&directory);
    let index = document(&directory.join("index.json"));
    assert_eq!(index["schema"], 1);
    assert_eq!(index["graph"], source);
    assert_eq!(index["contract"], contract(source));
    assert!(index["cli_sha256"].as_str().is_some_and(|v| v.len() == 64));
    index
}

#[test]
#[ignore = "requires an explicit private exchange root and a selected graph"]
fn historical_writer() {
    let state = sandbox();
    let probe = Probe::new(&state);
    let bundle = probe.root.join(probe.graph);
    mkdir(&bundle);
    generate(&probe, &state);
    let legacy = probe.graph != "proposed";
    let mut hashes = BTreeMap::new();
    for (name, path) in records(&state, legacy) {
        let bytes = read(&path);
        hashes.insert(name, sha256_hex(&bytes));
        put(&bundle.join(name), &bytes);
    }
    drop(state);
    let paired = decisions(&probe);
    let index = json!({"schema":1, "graph":probe.graph, "cli_sha256":probe.sha256,
        "contract":contract(probe.graph), "decisions":paired, "records":hashes});
    put(
        &bundle.join("index.json"),
        &serde_json::to_vec(&index).unwrap(),
    );
    println!(
        "TIRITH_HISTORY {}",
        json!({"phase":"write","graph":probe.graph,"cli_sha256":probe.sha256,
        "records":hashes.len(), "decisions":paired})
    );
}

fn exchange(recover: bool) {
    let state = sandbox();
    let probe = Probe::new(&state);
    let source = graph("TIRITH_HISTORY_SOURCE");
    let original = index(&probe, source);
    let own = index(&probe, probe.graph);
    assert_eq!(
        own["cli_sha256"], probe.sha256,
        "reader differs from its paired writer"
    );
    assert_eq!(original["decisions"], own["decisions"]);
    let bundle = probe.root.join(source);
    let witness = sha256_hex(&read(&bundle.join("index.json")));
    let hold = probe.root.join(format!("{source}.recovery-required"));
    if recover {
        assert_eq!(source, probe.graph, "recover with the original reader");
        assert_ne!(source, "proposed");
        assert_eq!(read(&hold), witness.as_bytes());
    } else {
        assert_ne!(
            source, probe.graph,
            "a self round-trip is not historical evidence"
        );
        assert_ne!(original["cli_sha256"], probe.sha256);
    }
    let legacy = source != "proposed";
    let paths = records(&state, legacy);
    assert_eq!(original["records"].as_object().unwrap().len(), paths.len());
    // The older CLI is only ever given copies of common records. In
    // particular it must never see a format-5/6 shell receipt or a live home.
    let downgrade = contract(source) == 2 && contract(probe.graph) == 1;
    if downgrade {
        assert!(!SHELL_RECEIPT_READ_VERSIONS.contains(&5));
        assert!(!SHELL_RECEIPT_READ_VERSIONS.contains(&6));
    }
    for (&name, path) in &paths {
        let bytes = read(&bundle.join(name));
        assert_eq!(original["records"][name], sha256_hex(&bytes));
        let parent = path.parent().unwrap();
        if !parent.try_exists().unwrap() {
            mkdir(parent);
        }
        put(path, &bytes);
    }
    observe(&probe, &state, legacy);
    for (&name, path) in &paths {
        let bytes = read(&bundle.join(name));
        assert_eq!(original["records"][name], sha256_hex(&bytes));
        assert!(read(path) == bytes, "reader rewrote {name}");
    }
    let incompatible = legacy && probe.graph == "proposed";
    if incompatible {
        // Do not repair, rewrite or delete the old record. Make recovery a
        // separate, required observation against this exact snapshot.
        if hold.try_exists().unwrap() {
            assert_eq!(read(&hold), witness.as_bytes());
        } else {
            put(&hold, witness.as_bytes());
        }
    }
    println!(
        "TIRITH_HISTORY {}",
        json!({"phase":if recover {"recover"} else {"read"},
        "writer":source,"reader":probe.graph,"writer_sha256":original["cli_sha256"],"reader_sha256":probe.sha256,
        "records":paths.len(),"signed_lines":2,"replay":if cfg!(unix) {"replayed"} else {"blocked_native"},
        "legacy_deadlines":if incompatible {"recovery_required"} else if legacy {"preserved"} else {"not_written"},
        "live_downgrade":if downgrade {"refused_by_probe_contract_2"} else {"not_qualified"}})
    );
}

#[test]
#[ignore = "requires two independent writer bundles"]
fn historical_reader() {
    exchange(false);
}

#[test]
#[ignore = "requires a prior incompatible-reader observation on this bundle"]
fn historical_recovery() {
    exchange(true);
}
