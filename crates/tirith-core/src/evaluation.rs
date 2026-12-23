//! Immutable preview evidence and pure policy evaluation.
//!
//! Capture is an explicit read stage. It may inspect local files using the same
//! detectors as enforcement, but cannot consume receipts, record observations,
//! execute the proposed command, or fire canary callbacks. Evaluation reuses
//! only those captured observations and an explicit session and clock.

use crate::agent_origin::AgentOrigin;
use crate::engine::{AnalysisContext, ObservedAnalysis};
use crate::escalation::CallerContext;
use crate::policy::Policy;
use crate::session_warnings::SessionWarnings;
use crate::verdict::{Action, Evidence, Finding, RuleId, Severity, Verdict};
use jiff::Timestamp;
use serde::Serialize;

/// Session state must be supplied explicitly; missing evidence is never an
/// empty session. This object is private process memory, never an audit DTO.
#[derive(Clone)]
pub enum SessionEvidence {
    Captured(Box<SessionWarnings>),
    Unavailable,
}

/// Raw command bytes and detection evidence deliberately implement neither
/// Serialize nor Debug. The identity is random, not a command/secret hash.
#[derive(Clone)]
pub struct FrozenEvaluation {
    pub identity: String,
    pub captured_at: Timestamp,
    context: AnalysisContext,
    policy: Policy,
    observed: ObservedAnalysis,
    runtime_threat_findings: Vec<Finding>,
    runtime_threat_complete: bool,
    caller: CallerContext,
    origin: Option<AgentOrigin>,
    session: SessionEvidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Allowed,
    Advisory,
    AcknowledgementRequired,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGap {
    SessionUnavailable,
    DetectorPolicyChanged,
    RuntimeThreatEnrichmentNotCaptured,
    BaselineNotCaptured,
    AnalysisIncomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryKind {
    ReviewEvidence,
    ReviewTargetRuleException,
    AcknowledgeAtExecutionBoundary,
    RefreshEvidence,
}

#[derive(Debug, Clone, Serialize)]
pub struct Restriction {
    /// Stable within this evaluation, including multiple findings for one rule.
    pub finding_index: usize,
    pub rule_id: RuleId,
    pub severity: Severity,
    pub individually_blocks: bool,
    pub incomplete_analysis: bool,
}

/// Protocol-owned explanation fields contain no command, URL, path, or custom
/// rule text. Sensitive details are available through the normal redacted
/// verdict projection, never copied into this contract.
#[derive(Debug, Clone, Serialize)]
pub struct DecisionExplanation {
    pub schema_version: u32,
    pub decision: DecisionKind,
    pub preview_only: bool,
    pub execution_permitted: bool,
    pub evidence_complete: bool,
    pub restrictions: Vec<Restriction>,
    pub gaps: Vec<EvidenceGap>,
    pub recovery: Vec<RecoveryKind>,
    pub has_combined_or_external_blocker: bool,
}

pub struct EvaluationResult {
    pub verdict: Verdict,
    pub explanation: DecisionExplanation,
}

impl FrozenEvaluation {
    /// The caller resolves policy exactly once and explicitly supplies caller,
    /// shell, interaction, project, origin, and session facts. The separate
    /// policy snapshot can be revalidated before proposing a mutation.
    pub fn capture(
        context: AnalysisContext,
        policy: &crate::policy_snapshot::EffectivePolicySnapshot,
        caller: CallerContext,
        origin: Option<AgentOrigin>,
        session: SessionEvidence,
    ) -> Self {
        Self::capture_with_policy(context, &policy.policy, caller, origin, session)
    }

    pub(crate) fn capture_with_policy(
        context: AnalysisContext,
        policy: &Policy,
        caller: CallerContext,
        origin: Option<AgentOrigin>,
        session: SessionEvidence,
    ) -> Self {
        Self::capture_at(
            context,
            policy,
            caller,
            origin,
            session,
            Timestamp::now(),
            crate::engine::capture_observed,
        )
    }

    // Choose the instant before observation: cache freshness and session
    // windows must use the same clock, including on an independent cold walk.
    fn capture_at(
        context: AnalysisContext,
        policy: &Policy,
        caller: CallerContext,
        origin: Option<AgentOrigin>,
        session: SessionEvidence,
        captured_at: Timestamp,
        observe: impl FnOnce(&AnalysisContext, &Policy) -> ObservedAnalysis,
    ) -> Self {
        let observed = observe(&context, policy);
        let (mut runtime_threat_findings, mut runtime_threat_complete) =
            crate::threatdb_api::capture_cached_enrichment(
                &context.input,
                context.interactive_comments_reading().as_deref(),
                context.shell,
                &policy.threat_intel,
                captured_at,
            );
        // A preview reads an earlier skill inspection and never starts one.
        let skills = crate::skills::late_findings(
            &context.input,
            context.interactive_comments_reading().as_deref(),
            context.shell,
            policy,
            crate::threatdb_api::RuntimeThreatNetwork::CacheOnly,
            crate::skills::INSTALL_BUDGET,
        );
        runtime_threat_complete &= !skills
            .iter()
            .any(|finding| finding.rule_id == RuleId::SkillUnverified);
        runtime_threat_findings.extend(skills);
        Self {
            identity: uuid::Uuid::new_v4().to_string(),
            captured_at,
            context,
            policy: policy.clone(),
            observed,
            runtime_threat_findings,
            runtime_threat_complete,
            caller,
            origin,
            session,
        }
    }

    pub fn evaluate_current(&self) -> EvaluationResult {
        self.evaluate(&self.policy)
    }

    /// No filesystem, network, process, clock, session, receipt, or audit I/O.
    /// Post-detection policy changes can reuse evidence. A detector-setting
    /// change requires fresh observations and produces an explicit refusal,
    /// never an Allow computed from findings that are no longer applicable.
    pub fn evaluate(&self, proposed_policy: &Policy) -> EvaluationResult {
        // evaluate_current borrows the very same immutable policy. Avoid
        // projecting it twice, but never skip an approval's identity check.
        let compatible = (std::ptr::eq(&self.policy, proposed_policy)
            || detector_inputs(&self.policy) == detector_inputs(proposed_policy))
            && (!self.observed.approval_policy_bound()
                || self
                    .policy
                    .execution_identity_hash()
                    .ok()
                    .zip(proposed_policy.execution_identity_hash().ok())
                    .is_some_and(|(before, after)| before == after));
        let policy = if compatible {
            proposed_policy
        } else {
            &self.policy
        };
        let mut gaps = Vec::new();
        if !self.runtime_threat_complete {
            gaps.push(EvidenceGap::RuntimeThreatEnrichmentNotCaptured);
        }
        if policy.baseline_enabled {
            gaps.push(EvidenceGap::BaselineNotCaptured);
        }
        let mut raw = crate::engine::evaluate_observed(&self.context, policy, &self.observed);
        crate::escalation::merge_late_findings(
            &mut raw,
            self.runtime_threat_findings.clone(),
            policy,
        );
        raw.agent_origin = self.origin.clone();
        if !compatible {
            gaps.push(EvidenceGap::DetectorPolicyChanged);
            raw.findings.push(incomplete_finding());
            raw.action = Action::Block;
        }
        let mut verdict =
            crate::escalation::apply_stateless_policy_effects(&raw, policy, self.caller);
        match &self.session {
            SessionEvidence::Captured(session) => {
                crate::escalation::apply_read_only_session_effects(
                    &mut verdict,
                    policy,
                    self.caller,
                    session,
                    self.captured_at,
                    (
                        &self.context.input,
                        self.context.shell,
                        self.observed.extracted_urls(),
                    ),
                    |provisional_events| {
                        crate::event_buffer::correlate_with_history(
                            session.typed_events.iter(),
                            provisional_events,
                            self.captured_at,
                        )
                    },
                );
            }
            SessionEvidence::Unavailable => {
                gaps.push(EvidenceGap::SessionUnavailable);
                crate::escalation::normalize_approval_contract(&mut verdict, self.caller);
            }
        }
        // Strict warnings are an acknowledgement contract even though legacy
        // CLI integrations represent that contract as Warn plus exit code 3.
        let acknowledgement = verdict.action == Action::WarnAck
            || (verdict.action == Action::Warn
                && (policy.strict_warn || verdict.requires_approval == Some(true)));
        if !compatible {
            // A proposed severity/allowlist/paranoia setting must never suppress
            // the refusal to evaluate unsupported detector changes.
            verdict.action = Action::Block;
            if !verdict
                .findings
                .iter()
                .any(|finding| finding.title == INCOMPLETE_TITLE)
            {
                verdict.findings.push(incomplete_finding());
            }
        }
        if verdict.action == Action::Block {
            verdict.requires_approval = None;
            verdict.approval_timeout_secs = None;
            verdict.approval_fallback = None;
            verdict.approval_rule = None;
            verdict.approval_description = None;
        }
        let explanation = explain(&verdict, policy, acknowledgement, gaps);
        EvaluationResult {
            verdict,
            explanation,
        }
    }
}

/// A private comparison projection, never exposed as a digest. Only settings
/// consumed strictly after the observation boundary can change without a new
/// capture. New policy fields conservatively remain detector inputs.
fn detector_inputs(policy: &Policy) -> serde_json::Value {
    let mut value = serde_json::to_value(policy).expect("policy serialization is infallible");
    if let Some(object) = value.as_object_mut() {
        // The credential is omitted from policy serialization, but presence
        // enables an additional runtime detector. Compare only in private
        // process memory; never publish its value or a guessable digest.
        object.insert(
            "runtime_safe_browsing_key".into(),
            serde_json::to_value(&policy.threat_intel.google_safe_browsing_key).unwrap(),
        );
        // These runtime overlays are intentionally excluded from policy YAML,
        // but they determine detection and must participate in compatibility.
        object.insert(
            "context_labels".into(),
            serde_json::to_value(&policy.context_labels).unwrap(),
        );
        object.insert(
            "ssh_host_labels".into(),
            serde_json::to_value(&policy.ssh_host_labels).unwrap(),
        );
        for field in [
            "allowlist",
            "allowlist_rules",
            "blocklist",
            "severity_overrides",
            "action_overrides",
            "paranoia",
            "strict_warn",
            "escalation",
            "approval_rules",
            "agent_rules",
            "allow_bypass_env",
            "allow_bypass_env_noninteractive",
            "dlp_custom_patterns",
            "path",
            "scope",
            "protection_profile",
        ] {
            object.remove(field);
        }
    }
    value
}

const INCOMPLETE_TITLE: &str = "Preview requires fresh detection evidence";
fn incomplete_finding() -> Finding {
    Finding {
        rule_id: RuleId::AnalysisIncomplete, severity: Severity::High,
        title: INCOMPLETE_TITLE.to_string(),
        description: "The proposed policy changes detector inputs. Capture new evidence before comparing this policy; the current observations cannot establish its decision.".to_string(),
        evidence: vec![Evidence::Text { detail: "preview_detector_inputs_changed".to_string() }],
        human_view: None, agent_view: None, mitre_id: None, custom_rule_id: None,
    }
}

fn incomplete(rule: RuleId) -> bool {
    matches!(
        rule,
        RuleId::AnalysisIncomplete
            | RuleId::PackageLookupIncomplete
            | RuleId::SkillUnverified
            | RuleId::OutputAnalysisOverflow
            | RuleId::WrapperChainTooDeep
    )
}

fn explain(
    verdict: &Verdict,
    policy: &Policy,
    acknowledgement: bool,
    mut gaps: Vec<EvidenceGap>,
) -> DecisionExplanation {
    let restrictions = verdict
        .findings
        .iter()
        .enumerate()
        .map(|(finding_index, finding)| {
            let individually_blocks =
                crate::verdict::action_from_findings(std::slice::from_ref(finding))
                    == Action::Block
                    || crate::escalation::apply_action_overrides(
                        Action::Allow,
                        std::slice::from_ref(finding),
                        &policy.action_overrides,
                    )
                    .0 == Action::Block;
            Restriction {
                finding_index,
                rule_id: finding.rule_id,
                severity: finding.severity,
                individually_blocks,
                incomplete_analysis: incomplete(finding.rule_id),
            }
        })
        .collect::<Vec<_>>();
    if restrictions.iter().any(|r| r.incomplete_analysis) {
        gaps.push(EvidenceGap::AnalysisIncomplete);
    }
    let decision = match verdict.action {
        Action::Block => DecisionKind::Blocked,
        _ if acknowledgement => DecisionKind::AcknowledgementRequired,
        Action::Warn | Action::WarnAck => DecisionKind::Advisory,
        Action::Allow if !verdict.findings.is_empty() => DecisionKind::Advisory,
        Action::Allow => DecisionKind::Allowed,
    };
    let mut recovery = Vec::new();
    if !restrictions.is_empty() {
        recovery.push(RecoveryKind::ReviewEvidence);
    }
    if verdict
        .findings
        .iter()
        .any(|f| f.evidence.iter().any(|e| matches!(e, Evidence::Url { .. })))
    {
        recovery.push(RecoveryKind::ReviewTargetRuleException);
    }
    if acknowledgement && verdict.action != Action::Block {
        recovery.push(RecoveryKind::AcknowledgeAtExecutionBoundary);
    }
    if !gaps.is_empty() {
        recovery.push(RecoveryKind::RefreshEvidence);
    }
    DecisionExplanation {
        schema_version: 1,
        decision,
        preview_only: true,
        execution_permitted: false,
        evidence_complete: gaps.is_empty(),
        has_combined_or_external_blocker: verdict.action == Action::Block
            && (verdict.escalation_reason.is_some()
                || !restrictions.iter().any(|r| r.individually_blocks)),
        restrictions,
        gaps,
        recovery,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::extract::ScanContext;
    use crate::tokenize::ShellType;
    use crate::utc;
    use tirith_test_support::GlobalStateGuard;

    fn capture(command: &str, policy: &Policy) -> FrozenEvaluation {
        let state = GlobalStateGuard::new().unwrap();
        capture_in(&state, command, policy)
    }

    // Provider tests must capture under the same isolated roots as the live
    // request that populated the cache, without reacquiring the exclusive lock.
    pub(crate) fn capture_in(
        state: &GlobalStateGuard,
        command: &str,
        policy: &Policy,
    ) -> FrozenEvaluation {
        FrozenEvaluation::capture_with_policy(
            context_in(state, command),
            policy,
            CallerContext::Cli,
            None,
            SessionEvidence::Captured(Box::new(SessionWarnings::new("preview-test"))),
        )
    }

    fn context_in(state: &GlobalStateGuard, command: &str) -> AnalysisContext {
        AnalysisContext {
            input: command.to_string(),
            shell: ShellType::Posix,
            scan_context: ScanContext::Exec,
            raw_bytes: None,
            interactive: true,
            cwd: Some(state.roots().cwd.display().to_string()),
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: crate::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: false,
            cdpath_inherited: false,
            interactive_comments: true,
        }
    }

    fn assert_same_preview(expected: &EvaluationResult, actual: &EvaluationResult) {
        // Verdict serialization redacts evidence. Compare the original ordered
        // findings and provenance instead, omitting only elapsed time.
        let (a, b) = (&expected.verdict, &actual.verdict);
        ObservedAnalysis::assert_ordered_findings(&a.findings, &b.findings);
        assert_eq!(a.action, b.action);
        assert_eq!(a.tier_reached, b.tier_reached);
        assert_eq!(a.urls_extracted_count, b.urls_extracted_count);
        assert_eq!(a.interactive_detected, b.interactive_detected);
        assert_eq!(a.bypass_requested, b.bypass_requested);
        assert_eq!(a.bypass_honored, b.bypass_honored);
        assert_eq!(a.bypass_available, b.bypass_available);
        assert!(a.policy_path_used == b.policy_path_used);
        assert!(a.agent_origin == b.agent_origin);
        assert!(a.manifest_allowed_match == b.manifest_allowed_match);
        assert_eq!(a.requires_approval, b.requires_approval);
        assert_eq!(a.approval_timeout_secs, b.approval_timeout_secs);
        assert!(a.approval_fallback == b.approval_fallback);
        assert!(a.approval_rule == b.approval_rule);
        assert!(a.approval_description == b.approval_description);
        assert!(a.escalation_reason == b.escalation_reason);
        assert_eq!(expected.explanation.gaps, actual.explanation.gaps);
        assert_eq!(
            serde_json::to_value(&expected.explanation).unwrap(),
            serde_json::to_value(&actual.explanation).unwrap()
        );
        assert!(actual.explanation.preview_only && !actual.explanation.execution_permitted);
    }

    fn paired_preview(
        ctx: &AnalysisContext,
        policy: &Policy,
        session: &SessionWarnings,
        now: Timestamp,
    ) -> (FrozenEvaluation, EvaluationResult) {
        let capture = |observe: fn(&AnalysisContext, &Policy) -> ObservedAnalysis| {
            FrozenEvaluation::capture_at(
                ctx.clone(),
                policy,
                CallerContext::Cli,
                Some(AgentOrigin::Human { interactive: true }),
                SessionEvidence::Captured(Box::new(session.clone())),
                now,
                observe,
            )
        };
        let cold = capture(ObservedAnalysis::capture_eager);
        let warm = capture(crate::engine::capture_observed);
        let expected = cold.evaluate_current();
        assert_same_preview(&expected, &warm.evaluate_current());
        assert_same_preview(&expected, &warm.evaluate(policy));
        assert_eq!(cold.captured_at, now);
        assert_eq!(warm.captured_at, now);
        cold.observed.assert_same_evidence(&warm.observed);
        ObservedAnalysis::assert_ordered_findings(
            &cold.runtime_threat_findings,
            &warm.runtime_threat_findings,
        );
        assert_eq!(cold.runtime_threat_complete, warm.runtime_threat_complete);
        assert!(expected.verdict.agent_origin == Some(AgentOrigin::Human { interactive: true }));
        assert!(!expected.verdict.bypass_requested && !expected.verdict.bypass_honored);
        (warm, expected)
    }

    // Include directories as well as bytes: even creating an empty receipt,
    // session, audit, baseline or provider-cache directory is observable.
    fn preview_tree(
        root: &std::path::Path,
    ) -> std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>> {
        let mut tree = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            let bytes = if kind.is_dir() {
                tree.append(&mut preview_tree(&path));
                None
            } else {
                assert!(kind.is_file());
                Some(std::fs::read(&path).unwrap())
            };
            tree.insert(path, bytes);
        }
        tree
    }

    #[test]
    fn reuse_equivalence_matrix() {
        use crate::custom_rule_dsl::WhenClause;
        use crate::event_buffer::{EventKind, TypedEvent};
        use crate::policy::{CustomRule, ThreatIntelConfig};
        use crate::threatdb::{tests::isolated_global_state, tests::signed_fixture_db_path};
        use crate::threatdb::{ThreatDb, ThreatDbWriter, ThreatSource};
        use ed25519_dalek::SigningKey;
        use std::fs;

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Change {
            Identical,
            Policy,
            Executable,
            Session,
            Directory,
            Manifest,
            Feed,
        }

        fn detector(id: &str, when: WhenClause) -> CustomRule {
            CustomRule {
                id: id.into(),
                pattern: None,
                when: Some(when),
                context: vec!["exec".into()],
                severity: Severity::High,
                title: "Review this command".into(),
                description: String::new(),
                action: None,
            }
        }

        fn set_manifest(path: &std::path::Path, operand: &str) -> (u64, std::time::SystemTime) {
            use std::io::Write;
            let mut file = fs::File::create(path).unwrap();
            writeln!(
                file,
                "allowed:\n  - name: report\n    command: printf report\ndangerous:\n  - pattern: printf {operand}"
            )
            .unwrap();
            file.set_modified(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            )
            .unwrap();
            drop(file);
            let metadata = fs::metadata(path).unwrap();
            (metadata.len(), metadata.modified().unwrap())
        }

        fn replace_overlay(state: &GlobalStateGuard, host: &str, key: &SigningKey) {
            let mut writer = ThreatDbWriter::new(1_700_000_000, 1);
            writer.add_hostname(host, ThreatSource::Urlhaus);
            writer
                .write_to(&state.roots().threatdb_supplemental, key)
                .unwrap();
            ThreatDb::refresh_cache();
        }

        const HOST: &str = "example.test";
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let overlay_key = crate::threatdb::test_signing_key();
        let (mut total, mut equivalent, mut fresh_required, mut changed_input_refused) =
            (0, 0, 0, 0);
        for change in [
            Change::Identical,
            Change::Policy,
            Change::Executable,
            Change::Session,
            Change::Directory,
            Change::Manifest,
            Change::Feed,
        ] {
            let mut state = isolated_global_state();
            state.after_restore(crate::commands_manifest::invalidate_cache);
            for name in [
                "HTTP_PROXY",
                "http_proxy",
                "HTTPS_PROXY",
                "https_proxy",
                "ALL_PROXY",
                "all_proxy",
            ] {
                state.remove_env(name);
            }
            let cwd = &state.roots().cwd;
            fs::create_dir(cwd.join(".git")).unwrap();
            let watched = cwd.join("watched");
            let manifest = cwd.join(".tirith").join("commands.yaml");
            let bin = cwd.join("bin");
            let mut policy = Policy {
                paranoia: 4,
                threat_intel: ThreatIntelConfig {
                    osv_enabled: false,
                    deps_dev_enabled: false,
                    ..ThreatIntelConfig::default()
                },
                ..Policy::default()
            };
            let mut session = SessionWarnings::new("preview-reuse");
            session.session_start = utc::rfc3339(now - jiff::SignedDuration::from_secs(60));
            let mut manifest_stamp = None;
            let command = match change {
                Change::Identical => {
                    // Multiple ordered sources: a URL, an executable body and
                    // a late package gap. No actual command or baseline write.
                    policy.baseline_enabled = true;
                    policy.threat_intel.osv_enabled = true;
                    for rule in [RuleId::PlainHttpToSink, RuleId::PackageLookupIncomplete] {
                        policy
                            .severity_overrides
                            .insert(rule.to_string(), Severity::Medium);
                    }
                    "curl http://example.test/status; sh -c 'printf done > preview-marker'; pip install preview-sample"
                }
                Change::Executable => {
                    policy.exec_guard_enabled = true;
                    policy.strict_warn = true;
                    fs::create_dir(&bin).unwrap();
                    state.set_env("PATH", std::env::join_paths([&bin]).unwrap());
                    #[cfg(windows)]
                    state.set_env("PATHEXT", ".EXE");
                    "preview-reader"
                }
                Change::Directory => {
                    fs::create_dir(&watched).unwrap();
                    policy.custom_rules.push(detector(
                        "watched-directory",
                        WhenClause::CommandCwdIn(vec![watched
                            .to_str()
                            .unwrap()
                            .replace('\\', "/")]),
                    ));
                    "printf report"
                }
                Change::Manifest => {
                    fs::create_dir(manifest.parent().unwrap()).unwrap();
                    manifest_stamp = Some(set_manifest(&manifest, "stable"));
                    "printf report"
                }
                Change::Feed => {
                    fs::copy(signed_fixture_db_path(), &state.roots().threatdb).unwrap();
                    replace_overlay(&state, "archive.test", &overlay_key);
                    "curl https://example.test/status"
                }
                Change::Policy | Change::Session => "curl https://example.test/status",
            };
            let mut ctx = context_in(&state, command);
            let original_tree = preview_tree(&state.roots().root);
            let (frozen, before) = paired_preview(&ctx, &policy, &session, now);
            assert!(preview_tree(&state.roots().root) == original_tree);
            if change == Change::Identical {
                assert_eq!(before.explanation.decision, DecisionKind::Advisory);
                assert_eq!(
                    before.explanation.gaps,
                    [
                        EvidenceGap::RuntimeThreatEnrichmentNotCaptured,
                        EvidenceGap::BaselineNotCaptured,
                        EvidenceGap::AnalysisIncomplete,
                    ]
                );
                assert!(before
                    .verdict
                    .findings
                    .iter()
                    .any(|f| f.rule_id == RuleId::PlainHttpToSink));
                assert_eq!(
                    before.verdict.findings.last().unwrap().rule_id,
                    RuleId::PackageLookupIncomplete
                );
                equivalent += 1;
                total += 1;
                continue;
            }
            assert_eq!(
                before.explanation.decision,
                DecisionKind::Allowed,
                "{change:?}"
            );
            assert!(before.explanation.gaps.is_empty());
            assert!(before.verdict.findings.is_empty());

            // Change one input, not the clock, command, caller or other roots.
            let expected_rule = match change {
                Change::Identical => unreachable!(),
                Change::Policy => {
                    policy
                        .custom_rules
                        .push(detector("watched-host", WhenClause::UrlHost(HOST.into())));
                    RuleId::CustomRuleMatch
                }
                Change::Executable => {
                    let executable =
                        bin.join(format!("preview-reader{}", std::env::consts::EXE_SUFFIX));
                    fs::write(&executable, b"inert fixture").unwrap();
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700))
                            .unwrap();
                    }
                    RuleId::ExecInRepoBin
                }
                Change::Session => {
                    let mut event = TypedEvent::new(
                        &utc::rfc3339(now - jiff::SignedDuration::from_secs(5)),
                        EventKind::SecretWrite,
                        "history",
                    );
                    event.migrate_legacy_identity(&session.session_id, 1);
                    session.typed_events.push_back(event);
                    session.next_typed_event_sequence = 2;
                    RuleId::SecretWriteThenNetwork
                }
                Change::Directory => {
                    ctx.cwd = Some(watched.display().to_string());
                    RuleId::CustomRuleMatch
                }
                Change::Manifest => {
                    assert_eq!(
                        before.verdict.manifest_allowed_match.as_deref(),
                        Some("report")
                    );
                    assert_eq!(Some(set_manifest(&manifest, "report")), manifest_stamp);
                    RuleId::RepoCommandDangerousPattern
                }
                Change::Feed => {
                    let prior = ThreatDb::cached().unwrap();
                    prior.verify_signature().unwrap();
                    assert!(prior.check_hostname("archive.test").is_some());
                    assert!(prior.check_hostname(HOST).is_none());
                    replace_overlay(&state, HOST, &overlay_key);
                    let accepted = ThreatDb::cached().unwrap();
                    accepted.verify_signature().unwrap();
                    assert_eq!(accepted.build_sequence(), prior.build_sequence());
                    assert!(accepted.check_hostname("archive.test").is_none());
                    assert_eq!(
                        accepted.check_hostname(HOST).unwrap().source,
                        ThreatSource::Urlhaus
                    );
                    assert!(prior.check_hostname(HOST).is_none());
                    RuleId::ThreatMaliciousUrl
                }
            };

            let changed_tree = preview_tree(&state.roots().root);
            let (fresh, after) = paired_preview(&ctx, &policy, &session, now);
            assert_same_preview(&before, &frozen.evaluate_current());
            assert!(after.explanation.gaps.is_empty());
            let finding = after
                .verdict
                .findings
                .iter()
                .find(|f| f.rule_id == expected_rule)
                .unwrap_or_else(|| panic!("recapture missed {change:?}"));
            match change {
                Change::Policy => {
                    assert_eq!(finding.custom_rule_id.as_deref(), Some("watched-host"))
                }
                Change::Directory => {
                    assert_eq!(finding.custom_rule_id.as_deref(), Some("watched-directory"))
                }
                Change::Executable => {
                    let expected =
                        bin.join(format!("preview-reader{}", std::env::consts::EXE_SUFFIX));
                    let path = format!("resolved_path={}", expected.display());
                    assert!(
                        matches!(&finding.evidence[..], [Evidence::Text { detail }] if detail == &path)
                    );
                }
                Change::Session => frozen.observed.assert_same_evidence(&fresh.observed),
                Change::Manifest => {
                    assert_eq!(
                        after.verdict.manifest_allowed_match.as_deref(),
                        Some("report")
                    );
                    assert!(
                        matches!(&finding.evidence[..], [Evidence::CommandPattern { pattern, matched }]
                        if pattern == command && matched == command)
                    );
                }
                Change::Feed => {
                    assert!(
                        matches!(&finding.evidence[..], [Evidence::ThreatIntel { source, .. }]
                        if source == ThreatSource::Urlhaus.label())
                    );
                    assert!(
                        frozen.runtime_threat_findings.is_empty()
                            && fresh.runtime_threat_findings.is_empty()
                    );
                    assert!(!crate::policy::state_dir()
                        .unwrap()
                        .join("threatdb-api-cache")
                        .exists());
                }
                Change::Identical => unreachable!(),
            }
            if change == Change::Executable {
                assert_eq!(after.verdict.action, Action::Warn);
                assert_eq!(
                    after.explanation.decision,
                    DecisionKind::AcknowledgementRequired
                );
            } else {
                assert_eq!(after.verdict.action, Action::Block);
                assert_eq!(after.explanation.decision, DecisionKind::Blocked);
            }

            let candidate = frozen.evaluate(&policy);
            if change == Change::Policy {
                assert_eq!(candidate.verdict.action, Action::Block);
                assert_eq!(candidate.explanation.decision, DecisionKind::Blocked);
                assert!(
                    candidate.explanation.preview_only
                        && !candidate.explanation.execution_permitted
                );
                assert_eq!(
                    candidate.explanation.gaps,
                    [
                        EvidenceGap::DetectorPolicyChanged,
                        EvidenceGap::AnalysisIncomplete
                    ]
                );
                assert!(
                    matches!(&candidate.verdict.findings[..], [f] if f.rule_id == RuleId::AnalysisIncomplete)
                );
                changed_input_refused += 1;
            } else {
                assert_same_preview(&before, &candidate);
                fresh_required += 1;
            }
            assert_same_preview(&before, &frozen.evaluate_current());
            assert!(preview_tree(&state.roots().root) == changed_tree);
            total += 1;
        }
        assert_eq!(
            (total, equivalent, fresh_required, changed_input_refused),
            (7, 1, 5, 1)
        );
        println!("TIRITH_OBS reuse_equivalence cold_warm {total} {equivalent} {fresh_required} {changed_input_refused}");
    }

    /// The frozen preview shares the live/verification session pipeline: a
    /// correlation needs an event from THIS command, so history alone (a past
    /// secret write and network call still inside the window) must not turn
    /// eventless or unrelated commands into a correlation Block.
    #[test]
    fn session_history_alone_does_not_correlate_a_command_without_events() {
        use crate::event_buffer::{EventKind, TypedEvent};
        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let now = Timestamp::now();
        let mut session = SessionWarnings::new("preview-history");
        for (sequence, (offset, kind)) in [(-5, EventKind::SecretWrite), (-2, EventKind::Network)]
            .into_iter()
            .enumerate()
        {
            let mut event = TypedEvent::new(
                &utc::rfc3339(now + jiff::SignedDuration::from_secs(offset)),
                kind,
                "history",
            );
            event.sequence = sequence as u64 + 1;
            session.typed_events.push_back(event);
        }
        session.next_typed_event_sequence = 3;
        let policy = Policy::default();
        for (command, clock_offset, expected) in [
            ("printf hello", 0, false),
            ("rm one", 0, false),
            ("curl https://example.test/status", 0, true),
            // The pending retry has no sequence. A clock rollback cannot
            // erase its relationship to the sequenced write in the snapshot.
            ("curl https://example.test/status", -10, true),
        ] {
            let mut frozen = capture_in(&state, command, &policy);
            frozen.session = SessionEvidence::Captured(Box::new(session.clone()));
            frozen.captured_at = now + jiff::SignedDuration::from_secs(clock_offset);
            let verdict = frozen.evaluate_current().verdict;
            assert_eq!(
                verdict
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == RuleId::SecretWriteThenNetwork),
                expected,
                "{command}: {:?}",
                verdict.findings
            );
            assert_eq!(verdict.action == Action::Block, expected, "{command}");
        }
    }

    #[test]
    fn disabled_runtime_apis_do_not_claim_missing_enrichment() {
        let policy = Policy {
            threat_intel: crate::policy::ThreatIntelConfig {
                osv_enabled: false,
                deps_dev_enabled: false,
                google_safe_browsing_key: None,
                ..crate::policy::ThreatIntelConfig::default()
            },
            ..Policy::default()
        };
        let frozen = capture("printf hello", &policy);
        let result = frozen.evaluate_current();
        assert!(!result
            .explanation
            .gaps
            .contains(&EvidenceGap::RuntimeThreatEnrichmentNotCaptured));
        assert!(!result.explanation.execution_permitted);
    }

    #[test]
    fn cache_miss_and_safe_browsing_offline_keep_enrichment_gap() {
        for (command, config, gap_rule) in [
            (
                "pip install tirith-preview-no-cache==1.0.0",
                crate::policy::ThreatIntelConfig {
                    osv_enabled: true,
                    deps_dev_enabled: false,
                    google_safe_browsing_key: None,
                    ..crate::policy::ThreatIntelConfig::default()
                },
                RuleId::PackageLookupIncomplete,
            ),
            (
                "curl https://example.com/",
                crate::policy::ThreatIntelConfig {
                    osv_enabled: false,
                    deps_dev_enabled: false,
                    google_safe_browsing_key: Some("controlled-fixture".into()),
                    ..crate::policy::ThreatIntelConfig::default()
                },
                RuleId::AnalysisIncomplete,
            ),
        ] {
            let policy = Policy {
                threat_intel: config,
                ..Policy::default()
            };
            let frozen = capture(command, &policy);
            let result = frozen.evaluate_current();
            assert!(result
                .explanation
                .gaps
                .contains(&EvidenceGap::RuntimeThreatEnrichmentNotCaptured));
            assert!(result
                .verdict
                .findings
                .iter()
                .any(|finding| finding.rule_id == gap_rule));
            assert!(result
                .explanation
                .gaps
                .contains(&EvidenceGap::AnalysisIncomplete));
            assert!(!result.explanation.evidence_complete);
        }
    }

    #[test]
    fn repeated_evaluation_retains_identical_frozen_results() {
        let frozen = capture(
            "curl http://example.com/install.sh | bash",
            &Policy::default(),
        );
        let first = frozen.evaluate_current();
        for _ in 0..3 {
            let next = frozen.evaluate_current();
            assert_eq!(
                serde_json::to_value(&first.verdict).unwrap(),
                serde_json::to_value(&next.verdict).unwrap()
            );
            assert_eq!(
                serde_json::to_value(&first.explanation).unwrap(),
                serde_json::to_value(&next.explanation).unwrap()
            );
        }
        assert_eq!(first.verdict.action, Action::Block);
        assert!(!first.explanation.execution_permitted);
    }

    #[test]
    fn changing_one_rule_does_not_hide_other_blockers() {
        let mut policy = Policy::default();
        policy
            .blocklist
            .push("https://example.com/install.sh".into());
        let frozen = capture("curl https://example.com/install.sh | bash", &policy);
        let before = frozen.evaluate_current();
        let pipe = before
            .verdict
            .findings
            .iter()
            .find(|f| f.rule_id == RuleId::CurlPipeShell)
            .expect("pipe finding");
        let mut changed = policy.clone();
        changed
            .severity_overrides
            .insert(pipe.rule_id.to_string(), Severity::Info);
        changed.paranoia = 4;
        let after = frozen.evaluate(&changed);
        assert!(!after
            .explanation
            .gaps
            .contains(&EvidenceGap::DetectorPolicyChanged));
        assert_eq!(after.verdict.action, Action::Block);
        assert!(after
            .verdict
            .findings
            .iter()
            .any(|f| f.rule_id == RuleId::CurlPipeShell && f.severity == Severity::Info));
        assert!(after
            .explanation
            .restrictions
            .iter()
            .any(|f| f.rule_id == RuleId::PolicyBlocklisted && f.individually_blocks));
    }

    #[test]
    fn detector_change_cannot_reuse_observations_as_allow() {
        let policy = Policy::default();
        let frozen = capture("echo hello", &policy);
        let mut changed = policy;
        changed.context_guard_enabled = !changed.context_guard_enabled;
        changed.paranoia = 0;
        changed
            .severity_overrides
            .insert("analysis_incomplete".into(), Severity::Info);
        let result = frozen.evaluate(&changed);
        assert_eq!(result.verdict.action, Action::Block);
        assert!(result
            .explanation
            .gaps
            .contains(&EvidenceGap::DetectorPolicyChanged));
        assert!(result
            .verdict
            .findings
            .iter()
            .any(|f| f.title == INCOMPLETE_TITLE));
    }

    #[test]
    fn enabling_nonserialized_runtime_api_requires_new_capture() {
        let policy = Policy::default();
        let frozen = capture("curl https://example.com/", &policy);
        let mut changed = policy;
        changed.threat_intel.google_safe_browsing_key = Some("controlled-test-key".into());
        let result = frozen.evaluate(&changed);
        assert!(result
            .explanation
            .gaps
            .contains(&EvidenceGap::DetectorPolicyChanged));
        assert_eq!(result.verdict.action, Action::Block);
    }

    #[test]
    fn nonserialized_runtime_labels_require_fresh_observations() {
        let policy = Policy::default();
        let frozen = capture("echo hello", &policy);
        let mut context = policy.clone();
        context
            .context_labels
            .insert("kubernetes:production".into(), "production".into());
        let mut ssh = policy.clone();
        ssh.ssh_host_labels
            .insert("production".into(), "critical".into());
        for changed in [context, ssh] {
            let result = frozen.evaluate(&changed);
            assert_eq!(result.verdict.action, Action::Block);
            assert!(result
                .explanation
                .gaps
                .contains(&EvidenceGap::DetectorPolicyChanged));
        }
    }

    #[test]
    fn missing_session_and_baseline_are_explicit() {
        let policy = Policy {
            baseline_enabled: true,
            ..Policy::default()
        };
        let mut frozen = capture("curl http://example.com/install.sh | bash", &policy);
        frozen.session = SessionEvidence::Unavailable;
        let result = frozen.evaluate_current();
        assert!(result
            .explanation
            .gaps
            .contains(&EvidenceGap::BaselineNotCaptured));
        assert!(result
            .explanation
            .gaps
            .contains(&EvidenceGap::SessionUnavailable));
        assert!(!result.explanation.evidence_complete);
    }

    #[test]
    fn strict_warn_is_explained_as_acknowledgement() {
        let policy = Policy {
            strict_warn: true,
            ..Policy::default()
        };
        let frozen = capture("curl https://bit.ly/readme", &policy);
        let result = frozen.evaluate_current();
        if result.verdict.action == Action::Warn {
            assert_eq!(
                result.explanation.decision,
                DecisionKind::AcknowledgementRequired
            );
            assert!(result
                .explanation
                .recovery
                .contains(&RecoveryKind::AcknowledgeAtExecutionBoundary));
        } else {
            panic!("fixture must be a warning: {:?}", result.verdict.action);
        }
    }
}
