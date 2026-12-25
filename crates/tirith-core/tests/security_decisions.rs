//! Finite public decision contracts. Witnesses describe the cases checked here,
//! not the behavior of an interactive approval channel or a remote authority.

use std::collections::HashSet;
use std::fs;
use std::mem::discriminant;

use tirith_core::approval::{apply_approval, check_approval, ApprovalMetadata};
use tirith_core::clipboard::ClipboardSourceState;
use tirith_core::engine::{analyze_without_bypass_returning_policy, AnalysisContext};
use tirith_core::escalation::{
    merge_late_findings, post_process_verdict_for_verification, CallerContext,
};
use tirith_core::extract::ScanContext;
use tirith_core::policy::{ApprovalRule, FailMode, Policy, PolicyScope};
use tirith_core::tokenize::ShellType;
use tirith_core::verdict::Action::{Allow, Block, Warn, WarnAck};
use tirith_core::verdict::Severity::{Critical, High, Info, Low, Medium};
use tirith_core::verdict::{
    upgraded_action_from_findings, Action, Finding, RuleId, Severity, Timings, Verdict,
};
use tirith_test_support::GlobalStateGuard;

fn finding(rule_id: RuleId, severity: Severity) -> Finding {
    Finding {
        rule_id,
        severity,
        title: rule_id.to_string(),
        description: String::new(),
        evidence: vec![],
        human_view: None,
        agent_view: None,
        mitre_id: None,
        custom_rule_id: None,
    }
}

fn record_action(counts: &mut [usize; 4], observed: Action) {
    match observed {
        Allow => counts[0] += 1,
        Warn => counts[1] += 1,
        WarnAck => counts[2] += 1,
        Block => counts[3] += 1,
    }
}

// assert_eq! evaluates its message arguments only on mismatch. The mutation
// runner requires this stdout marker as well as the matching libtest panic.
fn mutation_failure(assertion: &str) -> &str {
    println!("TIRITH_MUTATION_FAILURE {assertion}");
    assertion
}

#[test]
fn verdict_matrix() {
    // Section 3: empty/Info only | Low or Medium, no higher | any High or Critical.
    let rows = [
        (Allow, [Allow, Warn, Block]),
        (Warn, [Warn, Warn, Block]),
        (WarnAck, [WarnAck, WarnAck, Block]),
        (Block, [Block, Block, Block]),
    ];
    let choices = [
        None,
        Some(Info),
        Some(Low),
        Some(Medium),
        Some(High),
        Some(Critical),
    ];
    let mut batch = [
        finding(RuleId::RawIpUrl, Info),
        finding(RuleId::ShortenedUrl, Info),
    ];
    let mut cases = HashSet::new();
    let mut outcomes = [0; 4];
    for (current, row) in rows {
        for first in choices {
            // No second slot after an empty first slot: one representation per input.
            let seconds = if first.is_none() {
                &choices[..1]
            } else {
                &choices[..]
            };
            for &second in seconds {
                let column = match (first, second) {
                    (Some(High | Critical), _) | (_, Some(High | Critical)) => 2,
                    (Some(Low | Medium), _) | (_, Some(Low | Medium)) => 1,
                    _ => 0,
                };
                let mut len = 0;
                for severity in [first, second].into_iter().flatten() {
                    batch[len].severity = severity;
                    len += 1;
                }
                let actual = upgraded_action_from_findings(&batch[..len], current);
                assert_eq!(
                    actual,
                    row[column],
                    "{} {current:?} + {first:?}, {second:?}",
                    mutation_failure("contract: verdict_matrix")
                );
                record_action(&mut outcomes, actual);
                assert!(
                    cases.insert((discriminant(&current), first, second)),
                    "contract: verdict_matrix duplicate input"
                );
            }
        }
    }
    let count = cases.len();
    assert_eq!(count, 124, "contract: verdict_matrix distinct inputs");
    assert_eq!(
        outcomes,
        [3, 23, 13, 85],
        "contract: verdict_matrix outcomes"
    );
    println!("TIRITH_WITNESS verdict_matrix {count}");
}

#[test]
fn approval_composition() {
    // The two obligations are independent: a stricter fallback need not be
    // the source of the longer wait. Zero means no timeout, not immediate use.
    let fallbacks = ["allow", "warn", "block"];
    let fallback_table = [
        ["allow", "warn", "block"],
        ["warn", "warn", "block"],
        ["block", "block", "block"],
    ];
    let waits = [0, 1, 30, u64::MAX];
    let wait_table = [
        [0; 4],
        [0, 1, 30, u64::MAX],
        [0, 30, 30, u64::MAX],
        [0, u64::MAX, u64::MAX, u64::MAX],
    ];
    let rule = |id: &str, fallback: &str, timeout_secs| ApprovalRule {
        rule_ids: vec![id.into()],
        fallback: fallback.into(),
        timeout_secs,
    };
    let mut cases = HashSet::new();
    let mut outcomes = HashSet::new();
    for (left, row) in fallbacks.into_iter().zip(fallback_table) {
        for (right, fallback) in fallbacks.into_iter().zip(row) {
            for (a, time_row) in waits.into_iter().zip(wait_table) {
                for (b, timeout) in waits.into_iter().zip(time_row) {
                    let case = ((left, a), (right, b));
                    let mut policy = Policy {
                        approval_rules: vec![
                            rule("raw_ip_url", left, a),
                            rule("shortened_url", right, b),
                        ],
                        ..Policy::default()
                    };
                    let mut verdict = Verdict::from_findings(
                        vec![finding(RuleId::RawIpUrl, Medium)],
                        3,
                        Timings::default(),
                    );
                    verdict.action = WarnAck;
                    let late = Verdict::from_findings(
                        vec![finding(RuleId::ShortenedUrl, Medium); 2],
                        3,
                        Timings::default(),
                    );
                    let prior = check_approval(&verdict, &policy).expect("initial approval");
                    let incoming = check_approval(&late, &policy).expect("late approval");

                    // Both rules now overlap on the same repeated finding. No
                    // existing approval can mask a missed match on this path.
                    policy.approval_rules[0]
                        .rule_ids
                        .push("shortened_url".into());
                    let combined = check_approval(&late, &policy).expect("overlapping approvals");
                    assert_eq!(
                        (
                            combined.requires_approval,
                            combined.fallback.as_str(),
                            combined.timeout_secs,
                        ),
                        (true, fallback, timeout),
                        "contract: approval_composition check {case:?}"
                    );

                    apply_approval(&mut verdict, &prior);
                    verdict.findings.extend(late.findings);
                    apply_approval(&mut verdict, &incoming);
                    // Equal fallbacks retain the existing approval's cause, even
                    // if the other requirement extends the wait.
                    let owner = if fallback == left {
                        "raw_ip_url"
                    } else {
                        "shortened_url"
                    };
                    assert_eq!(
                        (
                            verdict.action,
                            verdict.requires_approval,
                            verdict.approval_fallback.as_deref(),
                            verdict.approval_timeout_secs,
                            verdict.approval_rule.as_deref(),
                            verdict.approval_description.as_deref(),
                        ),
                        (
                            WarnAck,
                            Some(true),
                            Some(fallback),
                            Some(timeout),
                            Some(owner),
                            Some(owner)
                        ),
                        "{} {case:?}",
                        mutation_failure("contract: approval_composition apply")
                    );
                    assert!(
                        verdict.findings.iter().map(|f| f.rule_id).eq([
                            RuleId::RawIpUrl,
                            RuleId::ShortenedUrl,
                            RuleId::ShortenedUrl,
                        ]),
                        "contract: approval_composition evidence {case:?}"
                    );
                    outcomes.insert((combined.fallback, combined.timeout_secs));
                    assert!(
                        cases.insert(case),
                        "contract: approval_composition duplicate input"
                    );
                }
            }
        }
    }
    let count = cases.len();
    assert_eq!(count, 144, "contract: approval_composition distinct inputs");
    assert_eq!(
        outcomes.len(),
        12,
        "contract: approval_composition outcomes"
    );
    // An exact tie belongs to the first finding, independent of policy order.
    let mut redirect = finding(RuleId::ShortenedUrl, Medium);
    redirect.description = "Review redirect".into();
    let mut address = finding(RuleId::RawIpUrl, Medium);
    address.description = "Review numeric address".into();
    let tied = Verdict::from_findings(vec![redirect, address], 3, Timings::default());
    let mut policy = Policy {
        approval_rules: vec![
            rule("shortened_url", "block", 30),
            rule("raw_ip_url", "block", 30),
        ],
        ..Policy::default()
    };
    let assert_first_cause = |policy: &Policy| {
        let prompt = check_approval(&tied, policy).expect("tied approvals");
        assert_eq!(
            (prompt.rule_id.as_str(), prompt.description.as_str()),
            ("shortened_url", "Review redirect"),
            "contract: approval_composition tied prompt"
        );
    };
    assert_first_cause(&policy);
    policy.approval_rules.reverse();
    assert_first_cause(&policy);

    malformed_approval_metadata_never_relaxes_a_pending_gate();
    println!("TIRITH_WITNESS approval_composition {count}");
}

fn malformed_approval_metadata_never_relaxes_a_pending_gate() {
    let mut checked = 0;
    for invalid in ["ALLOW", " allow", "warn ", "WARN", "", "allow\n"] {
        for (left, right) in [
            (invalid, "allow"),
            ("warn", invalid),
            (invalid, "block"),
            ("block", invalid),
        ] {
            let mut verdict = Verdict::allow_fast(3, Timings::default());
            verdict.action = WarnAck;
            for (fallback, timeout_secs) in [(left, 30), (right, 0)] {
                apply_approval(
                    &mut verdict,
                    &ApprovalMetadata {
                        requires_approval: true,
                        timeout_secs,
                        fallback: fallback.into(),
                        rule_id: "raw_ip_url".into(),
                        description: "Review".into(),
                    },
                );
            }
            assert_eq!(
                (
                    verdict.action,
                    verdict.requires_approval,
                    verdict.approval_fallback.as_deref(),
                    verdict.approval_timeout_secs,
                ),
                (WarnAck, Some(true), Some("block"), Some(0)),
                "fallback pair ({left:?}, {right:?})"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 24, "malformed approval fallback pairs");
}

fn verification_keeps_denial_and_acknowledgement_after_late_enrichment() {
    let _state = GlobalStateGuard::new().unwrap();
    let mut checked = 0;
    let policy = Policy {
        paranoia: 2,
        ..Policy::default()
    };
    let rule = "web3_network_policy_violation";
    let description = "Review network policy";
    let assert_approval = |verdict: &Verdict, pending: bool| {
        assert_eq!(
            (
                verdict.requires_approval,
                verdict.approval_fallback.as_deref(),
                verdict.approval_timeout_secs,
                verdict.approval_rule.as_deref(),
                verdict.approval_description.as_deref(),
            ),
            (
                pending.then_some(true),
                pending.then_some("block"),
                pending.then_some(0),
                pending.then_some(rule),
                pending.then_some(description),
            ),
            "late enrichment approval on {:?}",
            verdict.action
        );
    };
    for (prior, late, merged, expected) in [
        (Allow, Low, Warn, Allow),
        (WarnAck, Low, WarnAck, WarnAck),
        (WarnAck, Medium, WarnAck, WarnAck),
        (WarnAck, High, Block, Block),
        (Block, Low, Block, Block),
        (Block, Medium, Block, Block),
    ] {
        let mut raw = Verdict::allow_fast(3, Timings::default());
        raw.action = prior;
        if prior == WarnAck {
            raw.requires_approval = Some(true);
            raw.approval_fallback = Some("block".into());
            raw.approval_timeout_secs = Some(0);
            raw.approval_rule = Some(rule.into());
            raw.approval_description = Some(description.into());
        }
        merge_late_findings(&mut raw, vec![finding(RuleId::RawIpUrl, late)], &policy);
        // Even a new Block must carry the obligation into policy processing.
        assert_eq!(raw.action, merged, "merge {prior:?} + {late:?}");
        assert_approval(&raw, prior == WarnAck);
        let effective = post_process_verdict_for_verification(
            &raw,
            &policy,
            "printf reviewed",
            "late-enrichment",
            CallerContext::Cli,
        );
        assert_eq!(effective.action, expected, "{prior:?} + {late:?}");
        assert_eq!(effective.findings.is_empty(), late == Low);
        assert_approval(&effective, expected == WarnAck);
        checked += 1;
    }
    assert_eq!(checked, 6, "late enrichment verification cases");
}

#[test]
fn repo_policy_tightening() {
    let mut global = GlobalStateGuard::new().expect("isolate policy discovery");
    global.remove_env("TIRITH_SERVER_URL");
    global.remove_env("TIRITH_API_KEY");
    let org = global.roots().policy.join(".tirith");
    let repo = &global.roots().cwd;
    fs::create_dir(&org).unwrap();
    fs::create_dir(repo.join(".git")).unwrap();
    fs::create_dir(repo.join(".tirith")).unwrap();
    let trusted_path = org.join("policy.yaml");
    let overlay_path = repo.join(".tirith/policy.yaml");
    let ctx = AnalysisContext {
        input: "curl https://overlap.example/check".into(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(repo.to_str().unwrap().into()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: ClipboardSourceState::Unread,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    };
    let gate = Verdict::from_findings(
        vec![finding(RuleId::ShortenedUrl, Medium)],
        3,
        Timings::default(),
    );
    let mut cases = HashSet::new();
    let mut outcomes = HashSet::new();
    for strict in [false, true] {
        for bypass in [false, true] {
            let trusted = format!(
                "strict_warn: {strict}
allow_bypass_env: {bypass}
fail_mode: closed
sudo_session_ttl: 123
allowlist: [overlap.example]
blocklist: [operator-deny.example]
severity_overrides:
  non_standard_port: high
approval_rules:
  - rule_ids: [shortened_url]
    fallback: warn
    timeout_secs: 30
"
            );
            fs::write(&trusted_path, &trusted).unwrap();
            for (warn_field, expected_strict) in [
                ("", strict),
                ("strict_warn: false", strict),
                ("strict_warn: true", true),
            ] {
                // Either explicit repository bypass declaration is sanitized
                // to off. Omission must not reset a trusted permission.
                for (bypass_field, expected_bypass) in [
                    ("", bypass),
                    ("allow_bypass_env: false", false),
                    ("allow_bypass_env: true", false),
                ] {
                    let case = (strict, bypass, warn_field, bypass_field);
                    let overlay = format!(
                        "{warn_field}
{bypass_field}
fail_mode: open
allowlist: [operator-deny.example]
blocklist: [overlap.example]
severity_overrides:
  non_standard_port: info
approval_rules:
  - rule_ids: [shortened_url]
    fallback: allow
    timeout_secs: 1
"
                    );
                    fs::write(&overlay_path, &overlay).unwrap();
                    let local = Policy::discover_local_only(ctx.cwd.as_deref());
                    let (verdict, effective) = analyze_without_bypass_returning_policy(&ctx);
                    for policy in [&local, &effective] {
                        assert_eq!(
                            (policy.strict_warn, policy.allow_bypass_env),
                            (expected_strict, expected_bypass),
                            "contract: repo_policy_tightening flags {case:?}"
                        );
                        assert_eq!(
                            (
                                policy.scope,
                                policy.path.as_deref(),
                                policy.fail_mode,
                                policy.sudo_session_ttl,
                            ),
                            (
                                PolicyScope::Org,
                                trusted_path.to_str(),
                                FailMode::Closed,
                                Some(123)
                            ),
                            "contract: repo_policy_tightening operator settings {case:?}"
                        );
                        assert_eq!(
                            policy.severity_override(&RuleId::NonStandardPort),
                            Some(High),
                            "contract: repo_policy_tightening operator severity {case:?}"
                        );
                        let denied = "https://operator-deny.example/check";
                        let overlap = "https://overlap.example/check";
                        assert!(
                            policy.is_blocklisted(denied)
                                && !policy.is_allowlisted(denied)
                                && policy.is_allowlisted(overlap)
                                && policy.is_blocklisted(overlap),
                            "contract: repo_policy_tightening list authority {case:?}"
                        );
                        let approval = check_approval(&gate, policy).expect("merged approval");
                        assert_eq!(
                            (
                                policy.approval_rules.len(),
                                approval.fallback.as_str(),
                                approval.timeout_secs,
                            ),
                            (2, "block", 30),
                            "contract: repo_policy_tightening approval {case:?}"
                        );
                    }
                    assert_eq!(
                        (verdict.action, verdict.bypass_available),
                        (Block, expected_bypass),
                        "contract: repo_policy_tightening effective decision {case:?}"
                    );
                    assert!(
                        verdict.findings.iter().any(|f| {
                            f.rule_id == RuleId::PolicyBlocklisted && f.severity == Critical
                        }),
                        "contract: repo_policy_tightening block wins overlap {case:?}"
                    );
                    assert_eq!(fs::read_to_string(&trusted_path).unwrap(), trusted);
                    assert_eq!(fs::read_to_string(&overlay_path).unwrap(), overlay);
                    outcomes.insert((effective.strict_warn, effective.allow_bypass_env));
                    assert!(
                        cases.insert(case),
                        "contract: repo_policy_tightening duplicate input"
                    );
                }
            }
        }
    }
    let count = cases.len();
    assert_eq!(
        count, 36,
        "contract: repo_policy_tightening distinct inputs"
    );
    assert_eq!(
        outcomes.len(),
        4,
        "contract: repo_policy_tightening outcomes"
    );
    println!("TIRITH_WITNESS repo_policy_tightening {count}");
}

#[test]
fn late_evidence_order() {
    let mut cases = HashSet::new();
    let mut outcomes = [0; 4];
    for (current, normal) in [
        (Allow, Warn),
        (Warn, Warn),
        (WarnAck, WarnAck),
        (Block, Block),
    ] {
        // Only Allow is normally produced by a bypass. The other three states
        // exercise the public merge guard, not the reachability of a caller.
        for (mode, raised, honored, expected) in [
            ("normal", false, false, normal),
            ("override", true, false, Block),
            ("bypass", true, true, current),
        ] {
            let mut policy = Policy {
                allow_bypass_env: honored,
                ..Policy::default()
            };
            if raised {
                policy
                    .severity_overrides
                    .insert("package_lookup_incomplete".into(), Critical);
            }
            let mut verdict = Verdict::allow_fast(3, Timings::default());
            verdict.action = current;
            verdict.interactive_detected = true;
            verdict.bypass_requested = mode != "normal";
            verdict.bypass_available = honored;
            verdict.bypass_honored = honored;
            verdict
                .findings
                .push(finding(RuleId::NonStandardPort, Info));
            merge_late_findings(
                &mut verdict,
                vec![
                    finding(RuleId::ShortenedUrl, Low),
                    finding(RuleId::PackageLookupIncomplete, Medium),
                ],
                &policy,
            );
            assert_eq!(
                (
                    verdict.action,
                    verdict.bypass_requested,
                    verdict.bypass_available,
                    verdict.bypass_honored,
                    verdict.interactive_detected,
                ),
                (expected, mode != "normal", honored, honored, true),
                "contract: late_evidence_order decision {current:?} {mode}"
            );
            assert_eq!(
                (
                    verdict.requires_approval,
                    verdict.approval_timeout_secs,
                    verdict.approval_fallback.as_deref(),
                    verdict.approval_rule.as_deref(),
                    verdict.approval_description.as_deref(),
                ),
                (None, None, None, None, None),
                "contract: late_evidence_order approval {current:?} {mode}"
            );
            let merged = [
                (RuleId::NonStandardPort, Info),
                (RuleId::ShortenedUrl, Low),
                (
                    RuleId::PackageLookupIncomplete,
                    if raised { Critical } else { Medium },
                ),
            ];
            let evidence = if honored { &merged[..1] } else { &merged[..] };
            assert!(
                verdict
                    .findings
                    .iter()
                    .map(|f| (f.rule_id, f.severity))
                    .eq(evidence.iter().copied()),
                "contract: late_evidence_order findings {current:?} {mode}: {:?}",
                verdict.findings
            );
            record_action(&mut outcomes, verdict.action);
            assert!(
                cases.insert((discriminant(&current), mode)),
                "contract: late_evidence_order duplicate input"
            );
        }
    }
    let count = cases.len();
    assert_eq!(count, 12, "contract: late_evidence_order cases");
    assert_eq!(
        outcomes,
        [1, 3, 2, 6],
        "contract: late_evidence_order outcomes"
    );
    verification_keeps_denial_and_acknowledgement_after_late_enrichment();
    println!("TIRITH_WITNESS late_evidence_order {count}");
}
