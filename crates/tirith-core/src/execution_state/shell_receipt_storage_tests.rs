// Included in tests::receipt_contracts to share its isolated native fixtures,
// model phases and ledger/receipt witnesses without exposing them to the crate.
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};

fn issue(session: &str) -> String {
    create(
        &allow_verdict(),
        &Policy::default(),
        COMMAND,
        session,
        false,
    )
}

fn consume(token: &str, session: &str) -> Result<PromotionOutcome, String> {
    consume_shell_execution_receipt(token, CHANNEL, COMMAND, fresh(session), TIMEOUT)
}

fn strict_warning_interaction(fallback: &str, outcome: ShellApprovalOutcome) {
    isolated_state(|_, session| {
        let mut verdict = warning_verdict(true, Some(fallback));
        verdict.approval_timeout_secs = Some(7);
        let policy = Policy {
            strict_warn: true,
            ..Policy::default()
        };
        let token = create(&verdict, &policy, COMMAND, session, true);
        let original = lock_receipt(&token).unwrap().receipt;
        assert!(original.requires_warn_ack && original.requires_approval);
        assert_eq!(original.approval_fallback.as_deref(), Some(fallback));
        let before = test_receipt_ledger(session);
        let arm = |ack| arm_shell_execution_receipt(&token, CHANNEL, Some(outcome), ack);
        assert!(arm(false).is_err());
        check_state(Prepared, &token, Some(&original), &before);
        let armed = arm(true);
        let attempt = || {
            consume_shell_execution_receipt(
                &token,
                CHANNEL,
                COMMAND,
                prepare(&verdict, &policy, COMMAND, session),
                TIMEOUT,
            )
        };
        if outcome == ShellApprovalOutcome::Rejected {
            assert!(
                armed.is_err(),
                "explicit rejection used {fallback} fallback"
            );
            assert!(shell_execution_receipt_context(&token, CHANNEL).is_err());
            assert!(attempt().is_err());
            assert!(!reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
            assert_eq!(test_receipt_ledger(session), before);
            discard_shell_execution_receipt(&token, CHANNEL).unwrap();
            check_state(
                Discarded,
                &token,
                Some(&original),
                &test_receipt_ledger(session),
            );
        } else {
            armed.unwrap();
            let ReceiptState::Armed {
                approval: Some(proof),
                warn_ack_proof_sha256: Some(_),
                ..
            } = lock_receipt(&token).unwrap().receipt.state
            else {
                panic!("missing approval or warning acknowledgement");
            };
            assert!(matches!(
                (outcome, fallback, proof),
                (
                    ShellApprovalOutcome::Granted,
                    _,
                    StoredApprovalResolution::Granted { .. }
                ) | (
                    ShellApprovalOutcome::TimedOut,
                    "allow",
                    StoredApprovalResolution::FallbackAllow { .. }
                ) | (
                    ShellApprovalOutcome::TimedOut,
                    "warn",
                    StoredApprovalResolution::FallbackWarn { .. }
                )
            ));
            assert_eq!(
                attempt().unwrap(),
                PromotionOutcome::Committed { generation: 1 }
            );
            assert!(attempt().is_err());
            check_state(
                Committed,
                &token,
                Some(&original),
                &test_receipt_ledger(session),
            );
        }
    });
}

#[test]
fn rejection_cannot_arm_with_allow_fallback_and_warning_ack() {
    strict_warning_interaction("allow", ShellApprovalOutcome::Rejected);
}

#[test]
fn rejection_cannot_arm_with_warn_fallback_and_warning_ack() {
    strict_warning_interaction("warn", ShellApprovalOutcome::Rejected);
}

#[test]
fn grant_and_timeout_with_warning_ack_can_each_authorize_once() {
    for fallback in ["allow", "warn"] {
        for outcome in [
            ShellApprovalOutcome::Granted,
            ShellApprovalOutcome::TimedOut,
        ] {
            strict_warning_interaction(fallback, outcome);
        }
    }
}

#[test]
fn timeout_requires_both_a_finite_wait_and_a_permissive_fallback() {
    for (wait, fallback) in [
        (None, Some("allow")),
        (Some(0), Some("warn")),
        (Some(7), None),
        (Some(7), Some("block")),
    ] {
        isolated_state(|_, session| {
            let mut verdict = warning_verdict(true, fallback);
            verdict.approval_timeout_secs = wait;
            let policy = Policy::default();
            let token = create(&verdict, &policy, COMMAND, session, false);
            let original = lock_receipt(&token).unwrap().receipt;
            let arm = |outcome| arm_shell_execution_receipt(&token, CHANNEL, Some(outcome), false);
            assert!(arm(ShellApprovalOutcome::TimedOut).is_err());
            assert!(arm(ShellApprovalOutcome::Rejected).is_err());
            check_state(
                Prepared,
                &token,
                Some(&original),
                &test_receipt_ledger(session),
            );
            arm(ShellApprovalOutcome::Granted).unwrap();
            let fresh = prepare(&verdict, &policy, COMMAND, session);
            assert_eq!(
                consume_shell_execution_receipt(&token, CHANNEL, COMMAND, fresh, TIMEOUT).unwrap(),
                PromotionOutcome::Committed { generation: 1 }
            );
        });
    }
}

#[test]
fn legacy_armed_fallback_cannot_authorize_an_indefinite_wait() {
    isolated_state(|_, session| {
        let verdict = warning_verdict(true, Some("allow"));
        let policy = Policy::default();
        let token = create(&verdict, &policy, COMMAND, session, false);
        // A previous writer copied the fallback even without a finite timer.
        let mut locked = lock_receipt(&token).unwrap();
        locked.receipt.approval_fallback = Some("allow".into());
        locked.receipt.state = ReceiptState::Armed {
            approval: Some(StoredApprovalResolution::FallbackAllow {
                proof_sha256: interaction_proof_sha256(&token, &locked.receipt, "fallback_allow"),
            }),
            warn_ack_proof_sha256: None,
            armed_unix_ms: unix_time_ms().unwrap(),
        };
        locked.publish().unwrap();
        drop(locked);
        let before = test_receipt_ledger(session);
        let fresh = prepare(&verdict, &policy, COMMAND, session);
        assert!(consume_shell_execution_receipt(&token, CHANNEL, COMMAND, fresh, TIMEOUT).is_err());
        discard_shell_execution_receipt(&token, CHANNEL).unwrap();
        acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
        assert!(!reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        assert_eq!(test_receipt_ledger(session), before);
    });
}

#[test]
fn receipt_correlation_applies_approval_and_block_overrides_before_arming() {
    isolated_state(|_, session| {
        // Inert analysis input only: the provisional delete event itself
        // crosses the correlation threshold, independent of wall-clock history.
        let command = "rm receipt-one receipt-two receipt-three receipt-four";
        let rule = RuleId::MassFileDeletion.to_string();
        let mut policy = Policy::default();
        policy
            .severity_overrides
            .insert(rule.clone(), Severity::Medium);
        let raw = allow_verdict();
        let baseline = prepare(&raw, &policy, command, session);
        assert_eq!(baseline.verdict().action, Action::Warn);
        assert!(baseline.verdict().findings.iter().any(|finding| {
            finding.rule_id == RuleId::MassFileDeletion && finding.severity == Severity::Medium
        }));

        policy.approval_rules.push(crate::policy::ApprovalRule {
            rule_ids: vec![rule.clone()],
            timeout_secs: 7,
            fallback: "block".into(),
        });
        let pending = prepare(&raw, &policy, command, session);
        assert_eq!(pending.verdict().requires_approval, Some(true));
        assert_eq!(
            pending.verdict().approval_rule.as_deref(),
            Some(rule.as_str())
        );
        let ttl = Duration::from_secs(60);
        let token = create_shell_execution_receipt(&pending, CHANNEL, true, false, ttl).unwrap();
        assert!(arm_shell_execution_receipt(&token, CHANNEL, None, false).is_err());
        arm_shell_execution_receipt(&token, CHANNEL, Some(ShellApprovalOutcome::Granted), false)
            .unwrap();

        let mut stricter = policy.clone();
        stricter.action_overrides.insert(rule, "block".into());
        let denied = prepare(&raw, &stricter, command, session);
        assert_eq!(denied.verdict().action, Action::Block);
        assert_eq!(denied.verdict().requires_approval, None);
        let blocked = create_shell_execution_receipt(&denied, CHANNEL, true, false, ttl).unwrap();
        assert!(arm_shell_execution_receipt(
            &blocked,
            CHANNEL,
            Some(ShellApprovalOutcome::Granted),
            false,
        )
        .is_err());
        assert!(
            consume_shell_execution_receipt(&token, CHANNEL, command, denied, TIMEOUT).is_err()
        );
        assert_eq!(strict_generation(session), 0);
        let fresh = prepare(&raw, &policy, command, session);
        assert_eq!(
            consume_shell_execution_receipt(&token, CHANNEL, command, fresh, TIMEOUT).unwrap(),
            PromotionOutcome::Committed { generation: 1 }
        );
    });
}

#[test]
fn escalation_without_a_correlation_hit_clears_pending_approval() {
    isolated_state(|_, session| {
        let mut raw = warning_verdict(true, Some("allow"));
        raw.approval_timeout_secs = Some(7);
        raw.approval_rule = Some(RuleId::NonAsciiHostname.to_string());
        raw.approval_description = Some("receipt warning".into());
        let pending = prepare(&raw, &Policy::default(), COMMAND, session);
        assert_eq!(pending.verdict().requires_approval, Some(true));
        let policy = Policy {
            escalation: vec![crate::escalation::EscalationRule::MultiMedium {
                min_findings: 1,
                action: crate::escalation::EscalationAction::Block,
            }],
            ..Policy::default()
        };
        let denied = prepare(&raw, &policy, COMMAND, session);
        let verdict = denied.verdict();
        assert_eq!(verdict.action, Action::Block);
        assert!(verdict.escalation_reason.is_some());
        assert_eq!(verdict.requires_approval, None);
        assert_eq!(verdict.approval_rule, None);
        assert_eq!(verdict.approval_timeout_secs, None);
        assert_eq!(verdict.approval_fallback, None);
        assert_eq!(verdict.approval_description, None);
        assert!(denied.into_authorizable_draft().is_err());
        assert_eq!(strict_generation(session), 0);
    });
}

fn assert_wire_mode(token: &str, schema: u32, offline: bool) {
    let mut wire: serde_json::Value =
        serde_json::from_slice(&fs::read(receipt_path(token)).unwrap()).unwrap();
    assert_eq!(wire["schema_version"], schema);
    if offline {
        assert_eq!(wire["offline"], true);
    } else {
        assert!(wire.get("offline").is_none());
    }
    // The old immutable seal covered every field except state and both
    // seals. No implicit `offline: false` may enter that historical identity.
    let fields = wire.as_object_mut().unwrap();
    let seal = fields.remove("immutable_seal_sha256").unwrap();
    fields.remove("state_seal_sha256").unwrap();
    fields.remove("state").unwrap();
    assert_eq!(
        seal,
        secret_seal(token, "tirith-shell-receipt-immutable-v1", &wire)
    );
}

#[test]
fn offline_scope_survives_issue_and_ack_without_weakening_physical_binding() {
    isolated_state(|_, session| {
        let prepared = fresh(session);
        let token = crate::policy::with_check_offline(true, || {
            create_shell_execution_receipt_with_comment_reading(
                &prepared,
                CHANNEL,
                true,
                false,
                false,
                Duration::from_secs(60),
            )
            .unwrap()
        });
        let original = lock_receipt(&token).unwrap().receipt;
        assert_wire_mode(&token, 5, true);
        arm_allow(&token);
        let context = shell_execution_receipt_context(&token, CHANNEL).unwrap();
        assert!(context.offline());
        assert!(!context.interactive_comments());
        assert_eq!(context.session_id(), session);
        assert_eq!(context.channel(), CHANNEL);
        // Session selection is process-wide. offline_effect_contract changes
        // only the session ID in fresh CLI children of one registered parent.
        let wrong_channel = ShellReceiptChannel::BashEnter;
        assert!(shell_execution_receipt_context(&token, wrong_channel).is_err());
        assert!(reconcile_shell_execution_receipt(&token, wrong_channel, TIMEOUT).is_err());

        // An online decision is not made offline by wrapping only consume.
        let online = fresh(session);
        let result = crate::policy::with_check_offline(true, || {
            consume_shell_execution_receipt(&token, CHANNEL, COMMAND, online, TIMEOUT)
        });
        assert!(result.is_err());
        check_state(
            Armed,
            &token,
            Some(&original),
            &test_receipt_ledger(session),
        );
        let refreshed = crate::policy::with_check_offline(context.offline(), || fresh(session));
        assert_eq!(
            consume_shell_execution_receipt(&token, CHANNEL, COMMAND, refreshed, TIMEOUT).unwrap(),
            PromotionOutcome::Committed { generation: 1 }
        );
        assert_wire_mode(&token, 5, true);
        acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
        assert_wire_mode(&token, 6, true);
        let ledger = test_receipt_ledger(session);
        check_state(AckCommit, &token, Some(&original), &ledger);
        assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        assert!(consume(&token, session).is_err());
        issue(session);
        check_state(Missing, &token, None, &ledger);
        assert_eq!(test_receipt_ledger(session), ledger);
    });
}

#[test]
fn default_receipt_keeps_legacy_seals_and_accepts_stricter_reanalysis() {
    isolated_state(|_, session| {
        let token = issue(session);
        arm_allow(&token);
        assert_wire_mode(&token, 3, false);
        let refreshed = crate::policy::with_check_offline(true, || {
            let context = shell_execution_receipt_context(&token, CHANNEL).unwrap();
            assert!(!context.offline());
            fresh(session)
        });
        assert_eq!(
            consume_shell_execution_receipt(&token, CHANNEL, COMMAND, refreshed, TIMEOUT).unwrap(),
            PromotionOutcome::Committed { generation: 1 }
        );
        acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
        assert_wire_mode(&token, 4, false);
        assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        assert!(consume(&token, session).is_err());
    });
}

#[test]
fn offline_drift_fails_both_the_immutable_seal_and_the_fresh_decision() {
    isolated_state(|_, session| {
        let prepared = crate::policy::with_check_offline(true, || fresh(session));
        let token = create_shell_execution_receipt(
            &prepared,
            CHANNEL,
            true,
            false,
            Duration::from_secs(60),
        )
        .unwrap();
        arm_allow(&token);
        let mut receipt = lock_receipt(&token).unwrap().receipt;
        assert!(receipt.offline);
        let before = test_receipt_ledger(session);
        receipt.offline = false;
        receipt.schema_version = RECEIPT_SCHEMA_VERSION;
        replace_receipt_bytes(&token, &serde_json::to_vec(&receipt).unwrap());
        assert!(shell_execution_receipt_context(&token, CHANNEL)
            .unwrap_err()
            .contains("immutable seal"));
        assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).is_err());
        // Even a valid seal over a different mode cannot substitute the
        // original check's decision, interaction proofs or evidence identity.
        refresh_receipt_seals(&mut receipt, &token).unwrap();
        replace_receipt_bytes(&token, &serde_json::to_vec(&receipt).unwrap());
        assert!(consume(&token, session)
            .unwrap_err()
            .contains("decision changed"));
        assert_eq!(test_receipt_ledger(session), before);
    });
}

#[test]
fn offline_mode_and_ack_must_match_the_stored_schema_even_with_valid_seals() {
    for offline in [false, true] {
        isolated_state(|_, session| {
            let token = crate::policy::with_check_offline(offline, || issue(session));
            arm_allow(&token);
            let ledger = test_receipt_ledger(session);
            for ack in [false, true] {
                if ack {
                    discard_shell_execution_receipt(&token, CHANNEL).unwrap();
                    acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
                }
                let original = lock_receipt(&token).unwrap().receipt;
                let bytes = fs::read(receipt_path(&token)).unwrap();
                let reject = |changed: &[u8]| {
                    replace_receipt_bytes(&token, changed);
                    assert!(shell_execution_receipt_context(&token, CHANNEL).is_err());
                    assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).is_err());
                    assert!(acknowledge_shell_execution_receipt(&token, CHANNEL).is_err());
                    assert!(
                        crate::policy::with_check_offline(true, || consume(&token, session))
                            .is_err()
                    );
                    test_io::scoped(&test_io::CLOCK, Ok(original.expires_unix_ms), || {
                        sweep(&receipt_directory().unwrap()).unwrap();
                    });
                    assert_eq!(fs::read(receipt_path(&token)).unwrap(), changed);
                    assert!(receipt_lock_path(&token).exists());
                };
                for schema in [3, 4, 5, 6] {
                    if schema != original.schema_version {
                        let mut drift = original.clone();
                        drift.schema_version = schema;
                        refresh_receipt_seals(&mut drift, &token).unwrap();
                        reject(&serde_json::to_vec(&drift).unwrap());
                    }
                }
                let mut wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                wire["offline"] = false.into();
                reject(&serde_json::to_vec(&wire).unwrap());
                if offline {
                    wire.as_object_mut().unwrap().remove("offline");
                    reject(&serde_json::to_vec(&wire).unwrap());
                    // A joint downgrade has a plausible online wire shape,
                    // but cannot inherit the offline seal, including on ACK.
                    wire["schema_version"] = if ack { 4 } else { 3 }.into();
                    replace_receipt_bytes(&token, &serde_json::to_vec(&wire).unwrap());
                    assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT)
                        .unwrap_err()
                        .contains("immutable seal"));
                }
                replace_receipt_bytes(&token, &bytes);
                assert!(!reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
                assert_eq!(test_receipt_ledger(session), ledger);
            }
        });
    }
}

#[test]
fn legacy_retirement_rejects_offline_and_acknowledged_records() {
    for version in [1, 2] {
        for offline in [false, true] {
            isolated_state(|_, session| {
                let token = crate::policy::with_check_offline(offline, || issue(session));
                if !offline {
                    discard_shell_execution_receipt(&token, CHANNEL).unwrap();
                    acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
                }
                if version == 1 {
                    rewrite_as_legacy_v1(&token, &sha256_hex(COMMAND.as_bytes()));
                } else {
                    rewrite_as_legacy_v2(&token);
                }
                let bytes = fs::read(receipt_path(&token)).unwrap();
                assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT)
                    .unwrap_err()
                    .contains("failed authentication"));
                assert_eq!(fs::read(receipt_path(&token)).unwrap(), bytes);
                assert!(receipt_lock_path(&token).exists());
                assert_eq!(strict_generation(session), 0);
            });
        }
    }
}

#[test]
fn offline_discard_releases_capacity_only_after_retention() {
    isolated_state(|_, session| {
        let token = crate::policy::with_check_offline(true, || issue(session));
        discard_shell_execution_receipt(&token, CHANNEL).unwrap();
        assert_wire_mode(&token, 5, true);
        let ReceiptState::Discarded { finished_unix_ms } =
            lock_receipt(&token).unwrap().receipt.state
        else {
            panic!("missing offline discard");
        };
        let directory = receipt_directory().unwrap();
        // Only the offline discard may free a slot; all other entries are
        // counted but not eligible for collection.
        for index in 1..MAX_RECEIPTS {
            fs::write(directory.join(format!("{index}.json")), b"{}").unwrap();
        }
        let end = finished_unix_ms + TERMINAL_RETENTION.as_millis() as u64;
        let full = test_io::scoped(&test_io::CLOCK, Ok(end - 1), || sweep(&directory));
        assert!(full.unwrap_err().contains("capacity is exhausted"));
        assert!(!reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        test_io::scoped(&test_io::CLOCK, Ok(end), || sweep(&directory)).unwrap();
        assert!(!receipt_path(&token).exists());
        assert!(!receipt_lock_path(&token).exists());
        let next = issue(session);
        assert_wire_mode(&next, 3, false);
        assert_eq!(receipt_artifact_count(&directory), MAX_RECEIPTS);
        assert_eq!(strict_generation(session), 0);
    });
}

const RETRY_EXPIRED: &str = "shell receipt consumption outcome is too old to retry safely";

#[test]
fn receipt_and_retry_deadlines_are_exclusive_in_storage() {
    for retry in [false, true] {
        for offset in [-1, 0, 1] {
            isolated_state(|_, session| {
                let token = issue(session);
                arm_allow(&token);
                if retry {
                    interrupt(&token, session, false);
                }
                let original = lock_receipt(&token).unwrap().receipt;
                let deadline = match original.state {
                    ReceiptState::Consuming {
                        consuming_unix_ms, ..
                    } => consuming_unix_ms + CONSUMING_RETRY_WINDOW.as_millis() as u64,
                    ReceiptState::Armed { .. } => original.expires_unix_ms,
                    _ => unreachable!(),
                };
                let now = deadline.checked_add_signed(offset).unwrap();
                let result = test_io::scoped(&test_io::CLOCK, Ok(now), || consume(&token, session));
                let phase = if offset < 0 {
                    assert_eq!(
                        result.unwrap(),
                        PromotionOutcome::Committed { generation: 1 }
                    );
                    Committed
                } else {
                    let error = result.unwrap_err();
                    if retry {
                        assert_eq!(error, RETRY_EXPIRED);
                    } else {
                        assert_eq!(error, "shell execution receipt expired");
                    }
                    Discarded
                };
                let ledger = test_receipt_ledger(session);
                check_state(phase, &token, Some(&original), &ledger);
                // No explicit cleanup between the expiry observation and
                // the rollback. Both clocks must remain one-shot.
                test_io::scoped(&test_io::CLOCK, Ok(deadline - 1), || {
                    let error = consume(&token, session).unwrap_err();
                    assert!(error.contains(if phase == Committed { "already consumed" } else { "discarded" }));
                    assert_eq!(
                        reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap(),
                        phase == Committed
                    );
                });
                assert!(consume(&token, session).is_err());
                assert_eq!(test_receipt_ledger(session), ledger);
            });
        }
    }
}

#[test]
fn observed_expiry_cannot_reopen_prepared_or_armed_receipts() {
    for armed in [false, true] {
        for lose_rename in [false, true] {
            isolated_state(|_, session| {
                let token = issue(session);
                if armed {
                    arm_allow(&token);
                }
                let before = test_receipt_ledger(session);
                let receipt = lock_receipt(&token).unwrap().receipt;
                let expiry = receipt.expires_unix_ms;
                test_io::scoped(&test_io::CLOCK, Ok(expiry), || {
                    let observe = || {
                        if armed {
                            shell_execution_receipt_context(&token, CHANNEL).unwrap_err()
                        } else {
                            arm_shell_execution_receipt(&token, CHANNEL, None, false).unwrap_err()
                        }
                    };
                    if lose_rename {
                        let error = test_io::scoped(&test_io::HOOK, remove_temp, observe);
                        assert!(error.contains("publish shell receipt"));
                        let locked = lock_receipt(&token).unwrap();
                        assert!(locked.retry_closed);
                        assert_eq!(locked.receipt.state, receipt.state);
                    } else {
                        assert_eq!(observe(), "shell execution receipt expired");
                        check_state(Discarded, &token, Some(&receipt), &before);
                    }
                });
                test_io::scoped(&test_io::CLOCK, Ok(expiry - 1), || {
                    assert!(arm_shell_execution_receipt(&token, CHANNEL, None, false).is_err());
                    assert!(shell_execution_receipt_context(&token, CHANNEL).is_err());
                    assert!(consume(&token, session).is_err());
                    assert!(!reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
                });
                assert_eq!(test_receipt_ledger(session), before);
            });
        }
    }
}

#[test]
fn expiry_reports_both_failed_discard_and_failed_retry_closure() {
    isolated_state(|_, session| {
        let token = issue(session);
        arm_allow(&token);
        let mut locked = lock_receipt(&token).unwrap();
        let expiry = locked.receipt.expires_unix_ms;
        let lock = receipt_lock_path(&token);
        let saved = lock.with_extension("unavailable");
        fs::rename(&lock, &saved).unwrap();
        let error = test_io::scoped(&test_io::CLOCK, Ok(expiry), || {
            test_io::scoped(&test_io::HOOK, remove_temp, || locked.ensure_live(CHANNEL).unwrap_err())
        });
        assert!(error.contains("shell execution receipt expired"));
        assert!(error.contains("publish shell receipt:"));
        assert!(error.contains("inspect shell receipt lock path identity"));
        assert!(!error.contains(&token) && !error.contains(&token_sha256(&token)));
        fs::rename(saved, lock).unwrap();
        drop(locked);
        // The closure reached the original inode before the identity check.
        test_io::scoped(&test_io::CLOCK, Ok(expiry - 1), || {
            assert!(consume(&token, session).unwrap_err().contains("retry closed"));
        });
        assert_eq!(reopened_ledger(session).generation, 0);
    });
}

#[test]
fn unavailable_at_expiry_closes_retry_without_losing_the_consuming_proof() {
    for durable in [false, true] {
        for retry_first in [false, true] {
            isolated_state(|_, session| {
                let start = unix_time_ms().unwrap() + 10_000;
                let window = CONSUMING_RETRY_WINDOW.as_millis() as u64;
                let ttl = if retry_first { window + 1 } else { window - 1 };
                let token = interrupted_at(session, start, ttl, durable);
                let before = test_receipt_ledger(session);
                let receipt = lock_receipt(&token).unwrap().receipt;
                let journal = fs::read(receipt_path(&token)).unwrap();
                let retry = fresh(session);
                let state = crate::session_warnings::session_state_path(session).unwrap();
                let path = strict_state_path(state.parent().unwrap(), session);
                let saved = path.with_extension("unavailable");
                fs::rename(&path, &saved).unwrap();
                let deadline = start + ttl.min(window);
                test_io::scoped(&test_io::CLOCK, Ok(deadline), || {
                    let refusal = consume_shell_execution_receipt(&token, CHANNEL, COMMAND, retry, TIMEOUT)
                        .unwrap_err();
                    assert!(refusal.contains(if retry_first { "state disappeared" } else { "receipt expired" }));
                    if retry_first {
                        assert!(refusal.contains(RETRY_EXPIRED));
                    }
                    assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).is_err());
                    assert_eq!(fs::read(receipt_path(&token)).unwrap(), journal);
                });
                fs::rename(saved, path).unwrap();
                test_io::scoped(&test_io::CLOCK, Ok(deadline - 1), || {
                    assert!(consume(&token, session).unwrap_err().contains("retry closed"));
                    assert_eq!(fs::read(receipt_path(&token)).unwrap(), journal);
                    assert_eq!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap(), durable);
                    check_state(if durable { Committed } else { Discarded }, &token, Some(&receipt), &before);
                    assert!(consume(&token, session).is_err());
                });
                assert_eq!(test_receipt_ledger(session), before);
                // Retry closure vetoes execution, not terminal cleanup. In
                // particular a lost ACK reply needs no new clock or mutation.
                test_io::scoped(&test_io::CLOCK_STEPS, (deadline, &[0, 1]), || {
                    acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
                });
                let retired = reopened_ledger(session);
                let ack = fs::read(receipt_path(&token)).unwrap();
                test_io::scoped(&test_io::CLOCK, Err(()), || {
                    acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
                    assert_eq!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap(), durable);
                });
                assert!(lock_receipt(&token).unwrap().retry_closed);
                assert!(fs::read(receipt_path(&token)).unwrap() == ack);
                assert!(reopened_ledger(session) == retired);
            });
        }
    }
}

#[test]
fn context_at_retry_deadline_preserves_the_journal_but_closes_permission() {
    for durable in [false, true] {
        isolated_state(|_, session| {
            let start = unix_time_ms().unwrap() + 10_000;
            let window = CONSUMING_RETRY_WINDOW.as_millis() as u64;
            let token = interrupted_at(session, start, 2 * window, durable);
            let proof = fs::read(receipt_path(&token)).unwrap();
            let prior = test_receipt_ledger(session);
            test_io::scoped(&test_io::CLOCK, Ok(start + window), || {
                assert_eq!(shell_execution_receipt_context(&token, CHANNEL).unwrap_err(), RETRY_EXPIRED);
            });
            test_io::scoped(&test_io::CLOCK, Ok(start + window - 1), || {
                assert!(consume(&token, session).unwrap_err().contains("retry closed"));
                assert_eq!(fs::read(receipt_path(&token)).unwrap(), proof);
                assert_eq!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap(), durable);
                assert!(consume(&token, session).is_err());
            });
            assert_eq!(test_receipt_ledger(session), prior);
        });
    }
}

#[test]
fn first_promotion_crossing_expiry_stays_discarded_after_clock_correction() {
    isolated_state(|_, session| {
        let token = issue(session);
        arm_allow(&token);
        let original = lock_receipt(&token).unwrap().receipt;
        let before = test_receipt_ledger(session);
        let live = original.expires_unix_ms - 1;
        assert_eq!(retry_at(&token, session, live, &[0, 1]).unwrap_err(), "shell execution receipt expired");
        check_state(Discarded, &token, Some(&original), &before);
        test_io::scoped(&test_io::CLOCK, Ok(live), || {
            assert!(consume(&token, session).unwrap_err().contains("discarded"));
        });
        assert_eq!(test_receipt_ledger(session), before);
    });
}

fn interrupted_at(session: &str, start: u64, ttl: u64, durable: bool) -> String {
    test_io::scoped(&test_io::CLOCK, Ok(start), || {
        let token = create_shell_execution_receipt(
            &fresh(session),
            CHANNEL,
            true,
            false,
            Duration::from_millis(ttl),
        )
        .unwrap();
        arm_allow(&token);
        interrupt(&token, session, durable);
        token
    })
}

fn retry_at(
    token: &str,
    session: &str,
    base: u64,
    offsets: &'static [u64],
) -> Result<PromotionOutcome, String> {
    test_io::scoped(&test_io::CLOCK_STEPS, (base, offsets), || {
        let result = consume(token, session);
        assert!(
            test_io::CLOCK_STEPS.get().unwrap().1.is_empty(),
            "retry stopped before reaching the clock boundary: {result:?}"
        );
        result
    })
}

#[test]
fn retry_crosses_both_deadlines() {
    let window = CONSUMING_RETRY_WINDOW.as_millis() as u64;
    // Entry, recovery, and (when still live) publication, relative to the
    // earlier deadline minus two milliseconds. Never retire a durable commit.
    let cases: &[(u64, bool, &'static [u64])] = &[
        (window - 1, false, &[1, 2]),
        (window, false, &[1, 3]),
        (window + 1, false, &[1, 2]),
        (window, false, &[0, 1, 2]),
        (window, true, &[1, 3]),
        (window, true, &[1, 0]),
    ];
    for &(ttl, durable, samples) in cases {
        isolated_state(|_, session| {
            let start = unix_time_ms().unwrap() + 10_000;
            let token = interrupted_at(session, start, ttl, durable);
            let original = lock_receipt(&token).unwrap().receipt;
            let ledger = test_receipt_ledger(session);
            let deadline = start + window.min(ttl);
            let error = retry_at(&token, session, deadline - 2, samples).unwrap_err();
            let state = lock_receipt(&token).unwrap().receipt.state;
            let finished_unix_ms = deadline - 2 + samples.iter().max().unwrap();
            let phase = if durable {
                assert!(error.contains("prior durable consumption"));
                assert!(matches!(
                    state,
                    ReceiptState::Committed { finished_unix_ms: at, .. } if at == finished_unix_ms
                ));
                Committed
            } else {
                if finished_unix_ms >= original.expires_unix_ms {
                    assert_eq!(error, "shell execution receipt expired");
                } else {
                    assert_eq!(error, RETRY_EXPIRED);
                }
                assert_eq!(state, ReceiptState::Discarded { finished_unix_ms });
                Discarded
            };
            check_state(phase, &token, Some(&original), &ledger);
            test_io::scoped(&test_io::CLOCK, Ok(deadline - 1), || {
                assert!(consume(&token, session).is_err());
                assert_eq!(
                    reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap(),
                    durable
                );
            });
            assert_eq!(test_receipt_ledger(session), ledger);
        });
    }
}

fn failed_delivery_survives_compaction(samples: &'static [u64], error: &str, finish: u64) {
    isolated_state(|_, session| {
        let token = issue(session);
        arm_allow(&token);
        let original = lock_receipt(&token).unwrap().receipt;
        let expiry = original.expires_unix_ms;
        let base = expiry - 2;
        let result = test_io::scoped(&test_io::CLOCK_STEPS, (base, samples), || {
            consume(&token, session)
        });
        assert_eq!(result.unwrap_err(), error);
        let committed = test_receipt_ledger(session);
        check_state(Committed, &token, Some(&original), &committed);
        assert!(matches!(
            lock_receipt(&token).unwrap().receipt.state,
            ReceiptState::Committed { finished_unix_ms, .. } if finished_unix_ms == base + finish
        ));

        // The ledger uses its own native clock. Age only this observation,
        // then let a real same-session promotion reclaim its slot at capacity.
        let delayed = committed.unresolved[0].retention_until_unix_ms + 1;
        seed_test_receipt_ledger_pressure(session);
        mutate_test_receipt_ledger(session, |ledger| {
            let record = &mut ledger.unresolved[0];
            let elapsed = delayed - record.committed_unix_ms;
            record.committed_unix_ms -= elapsed;
            record.evidence_history[0].observed_unix_ms = record.committed_unix_ms;
            record.retention_until_unix_ms -= elapsed;
            advance_ledger(ledger).unwrap();
        });
        let next = issue(session);
        commit_allow_receipt(&next, COMMAND, session);
        let compacted = test_receipt_ledger(session);
        assert_eq!(compacted.unresolved.len(), MAX_UNRESOLVED_EXECUTIONS);
        assert!(!compacted
            .unresolved
            .iter()
            .any(|record| record.execution_id == original.execution_id));
        test_io::scoped(&test_io::CLOCK, Ok(delayed), || {
            sweep(&receipt_directory().unwrap()).unwrap();
            assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
            assert_eq!(
                consume(&token, session).unwrap_err(),
                "shell execution receipt expired"
            );
        });
        // A clock correction must not reopen the consumed receipt either.
        test_io::scoped(&test_io::CLOCK, Ok(expiry - 1), || {
            assert_eq!(
                consume(&token, session).unwrap_err(),
                "shell execution receipt was already consumed"
            );
        });
        assert_eq!(test_receipt_ledger(session), compacted);
    });
}

#[test]
fn late_promotion_survives_ledger_compaction_without_authorizing_replay() {
    // Enter and promote while live; the ledger write finishes 1 ms late.
    failed_delivery_survives_compaction(&[0, 1, 3], "shell execution receipt expired", 3);
}

#[test]
fn rollback_after_promotion_survives_compaction_without_authorizing_replay() {
    // The terminal sample predates promotion. Retention starts at promotion.
    failed_delivery_survives_compaction(
        &[0, 1, 0],
        "shell execution receipt clock moved backwards",
        1,
    );
}

#[test]
fn retry_expiry_during_promotion_or_terminal_publication_refuses_delivery() {
    let window = CONSUMING_RETRY_WINDOW.as_millis() as u64;
    // Entry, recovery, promotion, finish, and (only if still live) reply.
    let cases: &[&'static [u64]] = &[&[0, 1, 2, 3], &[0, 1, 2, 2, 3]];
    for &samples in cases {
        isolated_state(|_, session| {
            let start = unix_time_ms().unwrap() + 10_000;
            let token = interrupted_at(session, start, 2 * window, false);
            let original = lock_receipt(&token).unwrap().receipt;
            let deadline = start + window;
            let error = retry_at(&token, session, deadline - 3, samples).unwrap_err();
            assert_eq!(error, RETRY_EXPIRED);
            let ledger = test_receipt_ledger(session);
            check_state(Committed, &token, Some(&original), &ledger);
            assert!(matches!(
                lock_receipt(&token).unwrap().receipt.state,
                ReceiptState::Committed { finished_unix_ms, .. }
                    if finished_unix_ms == deadline - 3 + samples[3]
            ));
            test_io::scoped(&test_io::CLOCK, Ok(deadline + 1), || {
                assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
                assert_eq!(
                    consume(&token, session).unwrap_err(),
                    "shell execution receipt was already consumed"
                );
            });
            assert_eq!(test_receipt_ledger(session), ledger);
        });
    }
}

#[test]
fn retry_clock_regresses_after_missing_recovery() {
    // Entry, recovery, promotion, terminal timestamp, permission reply.
    let cases: &[(&'static [u64], Phase)] = &[
        (&[10, 20, 15], Pending),
        (&[10, 20, 20, 15], Committed),
        (&[10, 20, 20, 20, 15], Committed),
    ];
    for &(samples, phase) in cases {
        isolated_state(|_, session| {
            let start = unix_time_ms().unwrap() + 10_000;
            let token = interrupted_at(session, start, 60_000, false);
            let original = lock_receipt(&token).unwrap().receipt;
            assert!(retry_at(&token, session, start, samples)
                .unwrap_err()
                .contains("clock moved backwards"));
            let ledger = test_receipt_ledger(session);
            check_state(phase, &token, Some(&original), &ledger);
            if phase == Pending {
                // Publishing the retry must not have refreshed its deadline.
                let deadline = start + CONSUMING_RETRY_WINDOW.as_millis() as u64;
                test_io::scoped(&test_io::CLOCK, Ok(deadline), || {
                    assert!(consume(&token, session).is_err());
                });
                check_state(Discarded, &token, Some(&original), &ledger);
            }
            test_io::scoped(&test_io::CLOCK, Ok(start + 21), || {
                assert_eq!(
                    reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap(),
                    phase != Pending
                );
                assert!(consume(&token, session).is_err());
            });
            assert_eq!(test_receipt_ledger(session), ledger);
        });
    }
}

const STRICT_CHANNELS: [(ShellReceiptChannel, &str, &str); 3] = [
    (ShellReceiptChannel::Zsh, "zsh", "zsh"),
    (ShellReceiptChannel::BashEnter, "bash_enter", "bash"),
    (ShellReceiptChannel::Fish, "fish", "fish"),
];

fn fresh_for(session: &str, channel: ShellReceiptChannel) -> PreparedExecution {
    prepare_execution(
        &allow_verdict(),
        &Policy::default(),
        COMMAND,
        session,
        CallerContext::Cli,
        channel.expected_shell(),
        Duration::from_secs(120),
        TIMEOUT,
    ).unwrap()
}

fn issue_for(session: &str, channel: ShellReceiptChannel) -> String {
    create_shell_execution_receipt(
        &fresh_for(session, channel), channel, true, false, Duration::from_secs(60),
    ).unwrap()
}

fn consume_for(token: &str, session: &str, channel: ShellReceiptChannel) -> Result<PromotionOutcome, String> {
    consume_shell_execution_receipt(token, channel, COMMAND, fresh_for(session, channel), TIMEOUT)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryStore {
    Matching,
    Conflicting,
    Unavailable,
    Stale,
}

fn lost_response_case(session: &str, channel: ShellReceiptChannel, durable: bool, store: RecoveryStore, offset: i64) -> (usize, usize) {
    use RecoveryStore::*;
    const OTHER_OBSERVATION: &str = "other-shell-observation";

    let token = issue_for(session, channel);
    arm_shell_execution_receipt(&token, channel, None, false).unwrap();
    let mut draft = fresh_for(session, channel);
    let proof = force_consuming(&token, &mut draft);
    let original = lock_receipt(&token).unwrap().receipt;
    let ReceiptState::Consuming {
        consuming_unix_ms, ..
    } = original.state
    else {
        panic!("missing consuming journal");
    };
    let deadline = consuming_unix_ms + CONSUMING_RETRY_WINDOW.as_millis() as u64;
    let now = deadline.checked_add_signed(offset).unwrap();
    assert!(now < original.expires_unix_ms);

    // Before the cut there is no permission reply. For a pre-commit
    // conflict, a different observation wins while the caller is away.
    let mut prior = test_receipt_ledger(session);
    check_state(Pending, &token, Some(&original), &prior);
    if durable || store == Conflicting {
        let gate =
            ExecutionGate::acquire(draft.into_authorizable_draft().unwrap(), TIMEOUT).unwrap();
        let observation = if durable { &proof } else { OTHER_OBSERVATION };
        assert_eq!(
            gate.promote_shell_unresolved(observation).unwrap(),
            PromotionOutcome::Committed { generation: 1 }
        );
        if durable {
            prior = test_receipt_ledger(session);
            check_state(Durable, &token, Some(&original), &prior);
        }
    }
    if store == Stale || (durable && store == Conflicting) {
        mutate_test_receipt_ledger(session, |ledger| {
            advance_ledger(ledger).unwrap();
            if store == Conflicting {
                let record = &mut ledger.unresolved[0];
                record.evidence_id = OTHER_OBSERVATION.into();
                record.evidence_history[0].evidence_id = OTHER_OBSERVATION.into();
            }
        });
    }

    // Prepare the replay while storage is healthy; it must be the consume
    // boundary, not a failed preflight, that refuses an unavailable ledger.
    let replay = fresh_for(session, channel);
    let state = crate::session_warnings::session_state_path(session).unwrap();
    let (mut file, current, active, path, _) =
        open_or_initialize_strict_state(state.parent().unwrap(), session, None, None).unwrap();
    let anchor = read_strict_anchor(&path).unwrap().unwrap();
    assert!(anchor_matches_ledger(&anchor, &current).unwrap());
    assert_eq!(
        current.generation,
        u64::from(durable) + u64::from(matches!(store, Conflicting | Stale))
    );
    let saved = path.with_extension("unavailable");
    match store {
        Matching => assert!(current == prior),
        Conflicting => {
            assert!(current.confirmed.is_empty());
            assert_eq!(current.unresolved.len(), 1);
            let record = &current.unresolved[0];
            assert!(record.execution_id == original.execution_id);
            assert!(record.evidence_id == OTHER_OBSERVATION && record.evidence_id != proof);
        }
        Unavailable => fs::rename(&path, &saved).unwrap(),
        Stale => {
            // Roll back the active slot, not the anchor. Both valid frames
            // are now exactly one generation behind the durable identity.
            write_slot_frame(&mut file, active, &prior).unwrap();
            file.sync_all().unwrap();
        }
    }
    drop(file);
    let slots = || {
        let source = if store == Unavailable {
            assert!(!path.exists());
            &saved
        } else {
            &path
        };
        let mut file = File::open(source).unwrap();
        [0, 1].map(|slot| read_slot_frame(&mut file, slot).unwrap().unwrap())
    };
    let before = slots();
    if store == Stale {
        assert!(before.iter().all(|frame| frame == &prior));
    }
    let unchanged = || {
        assert!(read_strict_anchor(&path).unwrap().as_ref() == Some(&anchor));
        assert!(slots() == before);
    };
    let journal = fs::read(receipt_path(&token)).unwrap();
    let (observed, work) = measure_work(|| test_io::scoped(&test_io::CLOCK, Ok(now), || {
        // A lookup is not a retry grant. Classify the *actual* response
        // independently of the fault that produced this fixture.
        let (observed, refusal) = match reconcile_shell_execution_receipt(&token, channel, TIMEOUT) {
            Ok(true) => (0, "already consumed"),
            Ok(false) => (1, "was discarded"),
            Err(error) if error.contains("different durable evidence") => (2, "different durable evidence"),
            Err(error) if error.contains("state disappeared after preparation") => (3, "state disappeared after preparation"),
            Err(error) if error.contains("no strict execution slot matches") => (4, "no strict execution slot matches"),
            Err(error) => panic!("unexpected recovery error: {error}"),
        };
        let expected = match (durable, store) {
            (true, Matching) => 0,
            (false, Matching) => 1,
            (_, Conflicting) => 2,
            (_, Unavailable) => 3,
            (_, Stale) => 4,
        };
        assert_eq!(observed, expected, "{channel:?} {durable} {store:?} {offset}");
        match observed {
            0 | 1 => {
                let phase = if observed == 0 { Committed } else { Discarded };
                check_state(phase, &token, Some(&original), &prior);
                let state = lock_receipt(&token).unwrap().receipt.state;
                assert!(matches!(state,
                    ReceiptState::Committed { finished_unix_ms, .. }
                    | ReceiptState::Discarded { finished_unix_ms } if finished_unix_ms == now
                ));
            }
            _ => assert_eq!(fs::read(receipt_path(&token)).unwrap(), journal),
        }
        unchanged();
        let terminal = fs::read(receipt_path(&token)).unwrap();
        let retry = consume_shell_execution_receipt(&token, channel, COMMAND, replay, TIMEOUT);
        assert!(retry.is_err_and(|error| error.contains(refusal)));
        assert_eq!(fs::read(receipt_path(&token)).unwrap(), terminal);
        unchanged();
        observed
    }));
    // Unavailable/conflicting stores may fail lookup before taking a
    // terminal timestamp. The actual replay probe must sample the clock.
    let sample = work.first_clock.expect("no receipt clock observation");
    assert_eq!(sample.checked_add_signed(-offset), Some(deadline));
    let clock_class = match sample.cmp(&deadline) {
        std::cmp::Ordering::Less => 0,
        std::cmp::Ordering::Equal => 1,
        std::cmp::Ordering::Greater => 2,
    };
    (observed, clock_class)
}

#[test]
fn lost_response_recovery_matrix() {
    use RecoveryStore::*;

    let results = STRICT_CHANNELS.map(|(channel, variant, family)| {
        let mut witnesses = [0usize; 5];
        let mut samples = [0usize; 3];
        let mut refused = 0;
        for durable in [false, true] {
            for store in [Matching, Conflicting, Unavailable, Stale] {
                for offset in [-1, 0, 1] {
                    isolated_unregistered_state_with_guard(|_, session, guard| {
                        let pid = unsafe { libc::getppid() } as u32;
                        let secret = register_shell_hook_instance(pid, channel.hook_family().unwrap(), session).unwrap();
                        guard.set_env("_TIRITH_RECEIPT_INSTANCE", secret);
                        guard.set_env("_TIRITH_RECEIPT_SHELL_PID", pid.to_string());
                        guard.set_env("_TIRITH_RECEIPT_FAMILY", family);
                        let (actual, clock) = lost_response_case(session, channel, durable, store, offset);
                        witnesses[actual] += 1;
                        samples[clock] += 1;
                        refused += 1;
                    });
                }
            }
        }
        assert_eq!(witnesses, [3, 3, 6, 6, 6]);
        assert_eq!(samples, [8, 8, 8]);
        assert_eq!(refused, 24);
        (variant, witnesses, samples, refused)
    });
    for (variant, witnesses, samples, refused) in results {
        let total: usize = witnesses.iter().sum();
        let [found, absent, conflict, missing, stale] = witnesses;
        let [before, at, after] = samples;
        println!("TIRITH_OBS reconciliation {variant} {total} {found} {missing} {conflict} {refused} {absent} {stale} {before} {at} {after}");
    }
}

#[test]
fn expired_consuming_reconciles_only_anchored_evidence_before_cleanup() {
    for durable in [false, true] {
        isolated_state(|_, session| {
            let token = issue(session);
            arm_allow(&token);
            interrupt(&token, session, durable);
            let original = lock_receipt(&token).unwrap().receipt;
            let ledger = test_receipt_ledger(session);
            let expiry = original.expires_unix_ms;
            let retention = TERMINAL_RETENTION.as_millis() as u64;
            let directory = receipt_directory().unwrap();
            // Even after the time cutoff, GC cannot decide whether a
            // Consuming publication reached the anchor. Only recovery can.
            for now in [expiry, expiry + 1, expiry + retention - 1, expiry + retention, expiry + retention + 1] {
                test_io::scoped(&test_io::CLOCK, Ok(now), || {
                    assert!(consume(&token, session).is_err());
                    sweep(&directory).unwrap();
                });
                assert_eq!(lock_receipt(&token).unwrap().receipt.state, original.state);
                assert_eq!(test_receipt_ledger(session), ledger);
            }
            let finish = expiry + retention - 1;
            test_io::scoped(&test_io::CLOCK, Ok(finish), || {
                assert_eq!(
                    reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap(),
                    durable
                );
            });
            let phase = if durable { Committed } else { Discarded };
            test_io::scoped(&test_io::CLOCK, Ok(finish + retention - 1), || {
                sweep(&directory).unwrap();
                check_state(phase, &token, Some(&original), &ledger);
            });
            for now in [finish + retention, finish + retention + 1] {
                test_io::scoped(&test_io::CLOCK, Ok(now), || sweep(&directory)).unwrap();
                check_state(Missing, &token, None, &ledger);
                assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).is_err());
                assert!(consume(&token, session).is_err());
                assert_eq!(test_receipt_ledger(session), ledger);
            }
        });
    }
}

#[test]
fn equal_creation_arm_and_consume_time_is_live() {
    isolated_state(|_, session| {
        let now = unix_time_ms().unwrap() + 10_000;
        test_io::scoped(&test_io::CLOCK, Ok(now), || {
            let token = issue(session);
            let original = lock_receipt(&token).unwrap().receipt;
            assert_eq!(original.created_unix_ms, now);
            arm_allow(&token);
            assert_eq!(
                consume(&token, session).unwrap(),
                PromotionOutcome::Committed { generation: 1 }
            );
            check_state(
                Committed,
                &token,
                Some(&original),
                &test_receipt_ledger(session),
            );
        });
    });
}

#[test]
fn invalid_clock_cannot_issue_arm_consume_or_end_retention() {
    isolated_state(|_, session| {
        let prepared = fresh(session);
        let directory = receipt_directory().unwrap();
        for time in [Err(()), Ok(u64::MAX)] {
            test_io::scoped(&test_io::CLOCK, time, || {
                let result =
                    create_shell_execution_receipt(&prepared, CHANNEL, true, false, TIMEOUT);
                assert!(result.is_err());
            });
            assert_eq!(receipt_artifact_count(&directory), 0);
        }
        let token = issue(session);
        let original = lock_receipt(&token).unwrap().receipt;
        test_io::scoped(&test_io::CLOCK, Err(()), || {
            assert!(arm_shell_execution_receipt(&token, CHANNEL, None, false).is_err());
        });
        let initial = test_receipt_ledger(session);
        check_state(Prepared, &token, Some(&original), &initial);
        arm_allow(&token);
        test_io::scoped(&test_io::CLOCK, Err(()), || {
            assert!(consume(&token, session).is_err());
        });
        check_state(Armed, &token, Some(&original), &initial);
        assert_eq!(test_receipt_ledger(session), initial);
        consume(&token, session).unwrap();
        let ledger = test_receipt_ledger(session);
        let committed = ledger.unresolved[0].committed_unix_ms;
        for time in [Err(()), Ok(committed - 1)] {
            test_io::scoped(&test_io::CLOCK, time, || {
                assert!(acknowledge_shell_execution_receipt(&token, CHANNEL).is_err());
                assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
            });
            check_state(Committed, &token, Some(&original), &ledger);
            assert_eq!(test_receipt_ledger(session), ledger);
        }
        acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
        check_state(
            AckCommit,
            &token,
            Some(&original),
            &test_receipt_ledger(session),
        );
    });
}

#[test]
fn clock_before_preflight_cannot_issue_a_receipt() {
    isolated_state(|_, session| {
        let prepared = fresh(session);
        let before = test_receipt_ledger(session);
        test_io::scoped(
            &test_io::CLOCK,
            Ok(prepared.draft.created_unix_ms - 1),
            || {
                let result =
                    create_shell_execution_receipt(&prepared, CHANNEL, true, false, TIMEOUT);
                assert!(result.is_err());
            },
        );
        test_io::scoped(&test_io::CLOCK, Ok(prepared.draft.expires_unix_ms), || {
            let result = create_shell_execution_receipt(&prepared, CHANNEL, true, false, TIMEOUT);
            assert_eq!(
                result.unwrap_err(),
                "execution decision expired before shell receipt creation"
            );
        });
        assert_eq!(receipt_artifact_count(&receipt_directory().unwrap()), 0);
        assert_eq!(test_receipt_ledger(session), before);
    });
}

fn rollback_after(phase: Phase) {
    isolated_state(|_, session| {
        let start = unix_time_ms().unwrap() + 10_000;
        let at = match phase {
            Prepared => start,
            Armed => start + 10,
            Pending | Durable => start + 20,
            _ => unreachable!(),
        };
        let token = test_io::scoped(&test_io::CLOCK, Ok(start), || issue(session));
        if phase != Prepared {
            test_io::scoped(&test_io::CLOCK, Ok(start + 10), || arm_allow(&token));
        }
        if matches!(phase, Pending | Durable) {
            test_io::scoped(&test_io::CLOCK, Ok(at), || {
                interrupt(&token, session, phase == Durable)
            });
        }
        let original = lock_receipt(&token).unwrap().receipt;
        let before = test_receipt_ledger(session);
        check_state(phase, &token, Some(&original), &before);
        test_io::scoped(&test_io::CLOCK, Ok(at - 1), || {
            assert!(shell_execution_receipt_context(&token, CHANNEL).is_err());
            if phase == Prepared {
                assert!(arm_shell_execution_receipt(&token, CHANNEL, None, false).is_err());
            } else {
                assert!(
                    consume(&token, session).is_err(),
                    "rollback after {phase:?}"
                );
            }
            if matches!(phase, Prepared | Armed) {
                discard_shell_execution_receipt(&token, CHANNEL).unwrap();
            }
            assert_eq!(
                reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap(),
                phase == Durable
            );
        });
        assert_eq!(test_receipt_ledger(session), before);
        let terminal = if phase == Durable {
            Committed
        } else {
            Discarded
        };
        check_state(terminal, &token, Some(&original), &before);
        test_io::scoped(&test_io::CLOCK, Ok(at + 1), || {
            assert!(consume(&token, session).is_err());
        });
        assert_eq!(test_receipt_ledger(session), before);
    });
}

#[test]
fn rollback_before_creation_cannot_arm() {
    rollback_after(Prepared);
}

#[test]
fn rollback_before_arm_cannot_consume() {
    rollback_after(Armed);
}

#[test]
fn rollback_before_consuming_cannot_reopen_a_retry() {
    rollback_after(Durable);
    rollback_after(Pending);
}

#[test]
fn rollback_during_publication_never_returns_permission_or_loses_a_commit() {
    fn rollback(state: &ReceiptState, temp: Option<&Path>) {
        if temp.is_some() {
            return;
        }
        let at = match state {
            ReceiptState::Consuming {
                consuming_unix_ms, ..
            } => *consuming_unix_ms,
            ReceiptState::Committed {
                finished_unix_ms, ..
            } => *finished_unix_ms,
            _ => return,
        };
        test_io::CLOCK.set(Some(Ok(at - 1)));
    }
    fn after_commit(state: &ReceiptState, temp: Option<&Path>) {
        if matches!(state, ReceiptState::Committed { .. }) {
            rollback(state, temp);
        }
    }
    for durable in [false, true] {
        isolated_state(|_, session| {
            let token = issue(session);
            arm_allow(&token);
            let original = lock_receipt(&token).unwrap().receipt;
            let now = original.created_unix_ms + 10_000;
            test_io::scoped(&test_io::CLOCK, Ok(now), || {
                let hook = if durable { after_commit } else { rollback };
                test_io::scoped(&test_io::HOOK, hook, || {
                    assert!(consume(&token, session).is_err());
                });
                assert_eq!(
                    reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap(),
                    durable
                );
            });
            let phase = if durable { Committed } else { Discarded };
            check_state(
                phase,
                &token,
                Some(&original),
                &test_receipt_ledger(session),
            );
            assert!(consume(&token, session).is_err());
        });
    }
}

#[test]
fn recovery_requires_every_immutable_ledger_binding_and_shell_grade() {
    for mismatch in ["draft", "command", "policy", "verdict", "grade"] {
        isolated_state(|_, session| {
            let token = issue(session);
            arm_allow(&token);
            interrupt(&token, session, true);
            let journal = fs::read(receipt_path(&token)).unwrap();
            mutate_test_receipt_ledger(session, |ledger| {
                advance_ledger(ledger).unwrap();
                let record = &mut ledger.unresolved[0];
                let other = sha256_hex(b"another immutable basis");
                match mismatch {
                    "draft" => record.draft_identity_sha256 = other,
                    "command" => record.command_sha256 = other,
                    "policy" => record.policy_basis_sha256 = other,
                    "verdict" => record.verdict_basis_sha256 = other,
                    "grade" => {
                        record.evidence_grade = ExecutionEvidenceGrade::GatewayForwardedUnresolved;
                        record.evidence_history[0].grade = record.evidence_grade;
                    }
                    _ => unreachable!(),
                }
            });
            let before = test_receipt_ledger(session);
            assert_eq!(before.generation, 2);
            assert!(
                reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).is_err(),
                "{mismatch}"
            );
            assert!(consume(&token, session).is_err(), "{mismatch}");
            assert!(acknowledge_shell_execution_receipt(&token, CHANNEL).is_err());
            assert!(discard_shell_execution_receipt(&token, CHANNEL).is_err());
            assert_eq!(fs::read(receipt_path(&token)).unwrap(), journal);
            assert_eq!(test_receipt_ledger(session), before);
        });
    }
}

#[test]
fn synced_but_unanchored_slot_is_not_a_commit() {
    isolated_state(|_, session| {
        let token = issue(session);
        arm_allow(&token);
        let original = lock_receipt(&token).unwrap().receipt;
        let before = test_receipt_ledger(session);
        let mut draft = fresh(session);
        let id = force_consuming(&token, &mut draft);
        let mut gate =
            ExecutionGate::acquire(draft.into_authorizable_draft().unwrap(), TIMEOUT).unwrap();
        let evidence = gate.draft.shell_boundary_evidence(id).unwrap();
        assert_eq!(
            promote_record(&mut gate.ledger, &gate.draft, &evidence).unwrap(),
            PromotionOutcome::Committed { generation: 1 }
        );
        let inactive = 1 - gate.active_slot;
        write_slot_frame(&mut gate.strict_file, inactive, &gate.ledger).unwrap();
        gate.strict_file.sync_all().unwrap();
        let synced = read_slot_frame(&mut gate.strict_file, inactive).unwrap();
        assert_eq!(synced.as_ref(), Some(&gate.ledger));
        drop(gate); // No atomic anchor replacement: the earlier generation still owns recovery.
        assert_eq!(test_receipt_ledger(session), before);
        assert!(!reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        check_state(Discarded, &token, Some(&original), &before);
        assert!(consume(&token, session).is_err());
        assert_eq!(test_receipt_ledger(session), before);
    });
}

fn remove_temp(_: &ReceiptState, temp: Option<&Path>) {
    if let Some(path) = temp {
        fs::remove_file(path).unwrap();
    }
}

fn lose_terminal(state: &ReceiptState, temp: Option<&Path>) {
    if matches!(state, ReceiptState::Committed { .. }) {
        remove_temp(state, temp);
    }
}

#[test]
fn rename_failure_before_and_after_ledger_commit_never_returns_permission() {
    isolated_state(|_, session| {
        let token = issue(session);
        arm_allow(&token);
        let original = lock_receipt(&token).unwrap().receipt;
        for (hook, phase) in [
            (remove_temp as fn(&ReceiptState, Option<&Path>), Armed),
            (lose_terminal, Durable),
        ] {
            test_io::scoped(&test_io::HOOK, hook, || {
                assert!(consume(&token, session).is_err())
            });
            check_state(
                phase,
                &token,
                Some(&original),
                &test_receipt_ledger(session),
            );
        }
        test_io::scoped(&test_io::HOOK, lose_terminal, || {
            let error = consume(&token, session).unwrap_err();
            assert!(error.contains("prior durable consumption"));
            assert!(error.contains("publish shell receipt:"));
        });
        check_state(Durable, &token, Some(&original), &reopened_ledger(session));
        assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        test_io::scoped(&test_io::HOOK, remove_temp, || {
            assert!(acknowledge_shell_execution_receipt(&token, CHANNEL).is_err());
        });
        let retired = test_receipt_ledger(session);
        check_state_at_generation(Committed, &token, Some(&original), &retired, 2);
        assert!(consume(&token, session).is_err());
        acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
        check_state(AckCommit, &token, Some(&original), &retired);
        assert_eq!(test_receipt_ledger(session), retired);
    });
}

#[test]
fn preparation_rechecks_replaced_or_removed_anchor_after_slot_selection() {
    const SESSION: &str = "prepare-anchor";
    const OTHER: &str = "other-anchor";

    fn lock(session: &str) -> PathBuf {
        crate::session_warnings::session_lock_path(session).unwrap()
    }

    fn replace(name: &'static str) {
        if name == "prepare-before-bind" {
            fs::copy(strict_anchor_path(&lock(OTHER)), strict_anchor_path(&lock(SESSION))).unwrap();
        }
    }

    fn remove(name: &'static str) {
        if name == "prepare-before-bind" {
            fs::remove_file(strict_anchor_path(&lock(SESSION))).unwrap();
        }
    }

    fn restore(name: &'static str) {
        if name == "prepare-before-bind" {
            let path = strict_anchor_path(&lock(SESSION));
            fs::rename(path.with_extension("pending"), path).unwrap();
        }
    }

    isolated_unregistered_state(|_, _| {
        let prepare = |session: &str| {
            prepare_execution(
                &allow_verdict(), &Policy::default(), COMMAND, session, CallerContext::Cli,
                ShellType::Posix, Duration::from_secs(30), TIMEOUT,
            )
        };
        let recheck = |hook: fn(&'static str)| {
            test_io::scoped(&test_io::BOUNDARY, hook, || prepare(SESSION))
        };
        prepare(SESSION).unwrap();
        prepare(OTHER).unwrap();
        let path = strict_anchor_path(&lock(SESSION));
        let original = fs::read(&path).unwrap();
        let ledger = test_receipt_ledger(SESSION);
        // Same schema, instance and generation, but a different ledger digest.
        let mut changed = ledger.clone();
        changed.next_sequence += 1;
        let alternate = active_anchor_for_ledger(&changed).unwrap();
        write_strict_anchor(&File::open(lock(OTHER)).unwrap(), &lock(OTHER), &alternate, Flush::Order).unwrap();
        let error = recheck(replace).unwrap_err();
        assert!(error.contains("does not match the stable lock anchor"), "{error}");
        assert_eq!(fs::read(&path).unwrap(), fs::read(strict_anchor_path(&lock(OTHER))).unwrap());

        fs::write(&path, &original).unwrap();
        fs::write(lock(SESSION), format!("{LEGACY_LOCK_ANCHOR_PREFIX}other-instance\n")).unwrap();
        let error = recheck(remove).unwrap_err();
        assert!(error.contains("does not match its legacy lock marker"), "{error}");
        assert!(!path.exists());

        // A matching anchor that appears on the independent read takes
        // precedence over the legacy marker and must not be republished.
        let pending = path.with_extension("pending");
        fs::write(&pending, &original).unwrap();
        fs::set_permissions(&pending, fs::Permissions::from_mode(0o600)).unwrap();
        let identity = path_identity(&pending, "pending anchor").unwrap();
        recheck(restore).unwrap();
        assert_eq!(path_identity(&path, "restored anchor").unwrap(), identity);

        fs::remove_file(&path).unwrap();
        fs::write(lock(SESSION), format!("{LEGACY_LOCK_ANCHOR_PREFIX}{}\n", ledger.instance_id)).unwrap();
        prepare(SESSION).unwrap();
        assert_eq!(fs::read(&path).unwrap(), original);
        recheck(remove).unwrap();
        assert_eq!(fs::read(&path).unwrap(), original);
        assert_eq!(test_receipt_ledger(SESSION), ledger);
    });
}

fn measure_work<T>(run: impl FnOnce() -> T) -> (T, test_io::Work) {
    test_io::scoped(&test_io::WORK, test_io::Work::default(), || {
        (run(), test_io::WORK.get().unwrap())
    })
}

#[test]
fn failed_ack_or_late_retirement_preserves_first_cutoff_across_rollback() {
    for late in [false, true] {
        isolated_state(|_, session| {
            let token = issue(session);
            arm_allow(&token);
            interrupt(&token, session, true);
            let before = test_receipt_ledger(session);
            let commit = before.unresolved[0].committed_unix_ms;
            test_io::scoped(&test_io::CLOCK, Ok(commit + 20), || {
                assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
            });
            let original = lock_receipt(&token).unwrap().receipt;
            let proof = fs::read(receipt_path(&token)).unwrap();
            let ack = || acknowledge_shell_execution_receipt(&token, CHANNEL);
            let (failed, first) = measure_work(|| {
                if late {
                    // The strict retirement has actually returned from its
                    // durable write when the shared deadline is found elapsed.
                    test_io::scoped(&test_io::CLOCK, Ok(commit + 20), || {
                        test_io::scoped(&test_io::ACK_WAIT_DEADLINE, Instant::now(), ack)
                    })
                } else {
                    test_io::scoped(&test_io::CLOCK_STEPS, (commit, &[20, 21]), || {
                        test_io::scoped(&test_io::HOOK, remove_temp, ack)
                    })
                }
            });
            assert!(failed.unwrap_err().contains(if late {
                "retention boundary did not elapse"
            } else {
                "publish shell receipt"
            }));
            assert_eq!((first.retirements, first.digests), (1, 2));
            let retired = test_receipt_ledger(session);
            check_state_at_generation(Committed, &token, Some(&original), &retired, 2);
            assert_eq!(retired.unresolved[0].retention_until_unix_ms, commit + 20);
            assert_eq!(fs::read(receipt_path(&token)).unwrap(), proof);
            test_io::scoped(&test_io::CLOCK, Ok(commit + 10), || {
                assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
                assert!(consume(&token, session).is_err());
            });
            let (result, retry) = measure_work(|| {
                test_io::scoped(&test_io::CLOCK_STEPS, (commit, &[10, 21]), ack)
            });
            result.unwrap();
            assert_eq!((retry.retirements, retry.digests), (0, 1));
            check_state(AckCommit, &token, Some(&original), &retired);
            let (duplicate, again) = measure_work(ack);
            duplicate.unwrap();
            assert_eq!((again.retirements, again.digests), (0, 0));
            assert!(consume(&token, session).is_err());
            assert_eq!(test_receipt_ledger(session), retired);
        });
    }
}

fn age_observation(record: &mut ExecutionLedgerRecord, now: u64) {
    let age = record.retention_until_unix_ms.saturating_sub(now) + 1;
    record.committed_unix_ms -= age;
    record.evidence_history[0].observed_unix_ms = record.committed_unix_ms;
    record.retention_until_unix_ms -= age;
    assert!(record.retention_until_unix_ms < now);
}

#[test]
fn interrupted_anchored_promotion_is_retained_at_pressure_until_reconciliation() {
    isolated_state(|_, session| {
        let token = issue(session);
        arm_allow(&token);
        test_io::scoped(&test_io::HOOK, lose_terminal, || {
            assert!(consume(&token, session).unwrap_err().contains("publish shell receipt"));
        });
        let original = lock_receipt(&token).unwrap().receipt;
        let journal = fs::read(receipt_path(&token)).unwrap();
        check_state(Durable, &token, Some(&original), &test_receipt_ledger(session));
        seed_test_receipt_ledger_pressure(session);
        let now = unix_time_ms().unwrap();
        mutate_test_receipt_ledger(session, |ledger| {
            age_observation(&mut ledger.unresolved[0], now);
            advance_ledger(ledger).unwrap();
        });
        let full = test_receipt_ledger(session);
        let target = &full.unresolved[0];
        assert_eq!(full.unresolved.len(), MAX_UNRESOLVED_EXECUTIONS);
        let next = issue(session);
        arm_allow(&next);
        let refusal = consume(&next, session).unwrap_err();
        assert!(refusal.contains("full of live security-bearing correlation evidence"));
        assert!(refusal.contains("pending shell consumptions require reconciliation"));
        assert_eq!(test_receipt_ledger(session), full);

        // An isolated malformed file cannot be a recoverable journal. Leave
        // it counted at admission, but still compact the expired sibling.
        let isolated = "e".repeat(64);
        replace_receipt_bytes(&isolated, b"{}");
        assert!(!receipt_lock_path(&isolated).try_exists().unwrap());
        mutate_test_receipt_ledger(session, |ledger| {
            age_observation(&mut ledger.unresolved[1], now);
            advance_ledger(ledger).unwrap();
        });
        let reclaimable = test_receipt_ledger(session);
        assert_eq!(consume(&next, session).unwrap(),
            PromotionOutcome::Committed { generation: reclaimable.generation + 1 });
        let after = test_receipt_ledger(session);
        assert_eq!(after.unresolved.len(), MAX_UNRESOLVED_EXECUTIONS);
        assert_eq!(&after.unresolved[0], target);
        assert!(!after.unresolved.iter().any(|record| record.execution_id == full.unresolved[1].execution_id));
        assert_eq!(fs::read(receipt_path(&token)).unwrap(), journal);
        assert_eq!(fs::read(receipt_path(&isolated)).unwrap(), b"{}");
        assert!(reconcile_shell_execution_receipt(&isolated, CHANNEL, TIMEOUT).is_err());
        assert!(consume(&isolated, session).is_err());
        test_io::scoped(&test_io::CLOCK, Ok(original.expires_unix_ms), || {
            assert!(consume(&token, session).unwrap_err().contains("expired"));
            assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        });
        test_io::scoped(&test_io::CLOCK, Ok(original.expires_unix_ms - 1), || {
            assert!(consume(&token, session).unwrap_err().contains("already consumed"));
        });
        assert_eq!(test_receipt_ledger(session), after);
    });
}

#[derive(Clone, Copy)]
enum InventoryFault {
    Busy,
    Malformed,
    Insecure,
    Missing,
}

fn pressure_with_uncertain_receipts(fault: InventoryFault) {
    isolated_state(|_, session| {
        let token = issue(session);
        arm_allow(&token);
        interrupt(&token, session, true);
        seed_test_receipt_ledger_pressure(session);
        let now = unix_time_ms().unwrap();
        mutate_test_receipt_ledger(session, |ledger| {
            age_observation(&mut ledger.unresolved[0], now);
            age_observation(&mut ledger.unresolved[1], now);
            advance_ledger(ledger).unwrap();
        });
        let full = reopened_ledger(session);
        let next = issue(session);
        arm_allow(&next);
        let directory = receipt_directory().unwrap();
        let path = receipt_path(&token);
        let saved = path.with_extension("unavailable");
        let journal = fs::read(&path).unwrap();
        let untrusted = sha256_hex(b"private receipt field");
        let mut registry = None;
        let reason = match fault {
            InventoryFault::Busy => {
                registry = Some(open_receipt_registry_lock(&directory).unwrap());
                "shell receipt lock is busy"
            }
            InventoryFault::Malformed => {
                replace_receipt_bytes(&token, format!(r#"{{"{untrusted}":0}}"#).as_bytes());
                "malformed pending shell receipt"
            }
            InventoryFault::Insecure => {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
                "pending shell receipt is unavailable"
            }
            InventoryFault::Missing => {
                fs::rename(&path, &saved).unwrap();
                "pending shell receipt is missing"
            }
        };
        // With only shell candidates, there is no safe eviction.
        let error = consume(&next, session).unwrap_err();
        assert!(error.contains("retaining uncertain shell observations"));
        assert!(error.contains(reason));
        for private in [&token, &token_sha256(&token), &untrusted, &directory.display().to_string()] {
            assert!(!error.contains(private));
        }
        assert!(reopened_ledger(session) == full);

        // Expiring an unrelated gateway transition must unblock exactly one
        // promotion without losing either of the uncertain shell identities.
        mutate_test_receipt_ledger(session, |ledger| {
            let sibling = &mut ledger.unresolved[2];
            sibling.evidence_grade = ExecutionEvidenceGrade::GatewayForwardedUnresolved;
            sibling.evidence_history[0].grade = sibling.evidence_grade;
            age_observation(sibling, now);
            advance_ledger(ledger).unwrap();
        });
        let generation = reopened_ledger(session).generation + 1;
        assert_eq!(consume(&next, session).unwrap(), PromotionOutcome::Committed { generation });
        let after = reopened_ledger(session);
        assert_eq!(after.unresolved.len(), MAX_UNRESOLVED_EXECUTIONS);
        assert!(after.unresolved[0] == full.unresolved[0]);
        assert!(after.unresolved[1] == full.unresolved[1]);
        assert!(!after.unresolved.iter().any(|r| r.execution_id == full.unresolved[2].execution_id));
        match fault {
            InventoryFault::Busy => drop(registry),
            InventoryFault::Malformed => replace_receipt_bytes(&token, &journal),
            InventoryFault::Insecure => fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap(),
            InventoryFault::Missing => fs::rename(saved, &path).unwrap(),
        }
        assert!(fs::read(&path).unwrap() == journal);
        assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        assert!(consume(&token, session).unwrap_err().contains("already consumed"));
        assert!(reopened_ledger(session) == after);
    });
}

#[test]
fn pressure_compaction_with_busy_registry_retains_shell_observations() {
    pressure_with_uncertain_receipts(InventoryFault::Busy);
}

#[test]
fn pressure_compaction_with_unreadable_hex_receipt_does_not_refuse_unrelated_eviction() {
    for fault in [InventoryFault::Malformed, InventoryFault::Insecure, InventoryFault::Missing] {
        pressure_with_uncertain_receipts(fault);
    }
}

#[test]
fn stale_session_collection_waits_for_interrupted_anchor_recovery() {
    isolated_state(|_, session| {
        let token = issue(session);
        arm_allow(&token);
        interrupt(&token, session, true);
        mutate_test_receipt_ledger(session, |ledger| {
            age_observation(&mut ledger.unresolved[0], unix_time_ms().unwrap());
            advance_ledger(ledger).unwrap();
        });
        let prior = reopened_ledger(session);
        let state = crate::session_warnings::session_state_path(session).unwrap();
        let lock_path = crate::session_warnings::session_lock_path(session).unwrap();
        let collect = || {
            let lock = ReceiptLock(open_and_lock_secure(&lock_path, Instant::now() + TIMEOUT).unwrap());
            gc_strict_session_locked(&lock, &lock_path, state.parent().unwrap(), session, &state)
        };
        // An unavailable registry cannot justify deleting the last proof.
        let registry = open_receipt_registry_lock(&receipt_directory().unwrap()).unwrap();
        assert!(collect().unwrap_err().contains("shell receipt lock is busy"));
        drop(registry);
        assert!(!collect().unwrap());
        assert_eq!(reopened_ledger(session), prior);
        assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        // Preparing inside consume() would silently initialize fresh state
        // after collection. Capture the attempted replay before deletion.
        let replay = fresh(session);
        let strict = strict_state_path(state.parent().unwrap(), session);
        let anchor = strict_anchor_path(&lock_path);
        let assert_collected = || {
            for path in [&strict, &anchor] {
                assert!(matches!(
                    fs::symlink_metadata(path),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound
                ));
            }
        };
        assert!(collect().unwrap());
        assert_collected();
        assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        assert!(consume_shell_execution_receipt(&token, CHANNEL, COMMAND, replay, TIMEOUT)
            .unwrap_err().contains("already consumed"));
        assert_collected();
        // Only an explicit new preparation may establish generation zero.
        drop(fresh(session));
        let initialized = reopened_ledger(session);
        assert_eq!(initialized.generation, 0);
        assert!(initialized.instance_id != prior.instance_id);
    });
}

#[test]
fn failed_acknowledgement_stays_recoverable_after_pressure_reclaims_the_record() {
    isolated_state(|_, session| {
        let token = issue(session);
        commit_allow_receipt(&token, COMMAND, session);
        seed_test_receipt_ledger_pressure(session);
        let full = test_receipt_ledger(session);
        let proof = fs::read(receipt_path(&token)).unwrap();
        let original = lock_receipt(&token).unwrap().receipt;
        test_io::scoped(&test_io::HOOK, remove_temp, || {
            assert!(acknowledge_shell_execution_receipt(&token, CHANNEL)
                .unwrap_err().contains("publish shell receipt"));
        });
        let retired = test_receipt_ledger(session);
        assert_eq!(retired.generation, full.generation + 1);
        assert_eq!(fs::read(receipt_path(&token)).unwrap(), proof);
        let next = issue(session);
        commit_allow_receipt(&next, COMMAND, session);
        let reclaimed = test_receipt_ledger(session);
        assert_eq!(reclaimed.generation, retired.generation + 1);
        assert_eq!(reclaimed.unresolved.len(), MAX_UNRESOLVED_EXECUTIONS);
        assert!(!reclaimed.unresolved.iter().any(|record| record.execution_id == original.execution_id));
        let rollback = retired.unresolved[0].committed_unix_ms;
        test_io::scoped(&test_io::CLOCK, Ok(rollback), || {
            assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
            acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
            assert!(consume(&token, session).is_err());
        });
        assert_eq!(test_receipt_ledger(session), reclaimed);
    });
}

 // Keep generated, per-fixture capabilities off argv, stdout, stderr and disk.
 // The test parent acts as the shell; each invocation is a fresh direct child.
 const HANDOFF_TIMEOUT: Duration = Duration::from_secs(10);
 
 fn handoff() -> UnixStream {
     let stream = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
     stream.set_read_timeout(Some(HANDOFF_TIMEOUT)).unwrap();
     stream.set_write_timeout(Some(HANDOFF_TIMEOUT)).unwrap();
     stream
 }
 
 fn start_child(command: &mut Command, mode: &str) -> (Child, UnixStream) {
     let (host, peer) = UnixStream::pair().unwrap();
     host.set_read_timeout(Some(HANDOFF_TIMEOUT)).unwrap();
     host.set_write_timeout(Some(HANDOFF_TIMEOUT)).unwrap();
    let child = command
        .env("TIRITH_CAPABILITY_PROCESS_HELPER", mode)
        .stdin(Stdio::from(OwnedFd::from(peer)))
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    command.stdin(Stdio::null());
    (child, host)
}

 // A failed handoff or assertion must not leave a peer running against a
 // fixture that is about to be removed. Join even when unwinding a pair.
 struct ReceiptPeer {
     child: Child,
     host: UnixStream,
 }
 
 impl ReceiptPeer {
     fn start(command: &mut Command, mode: &str) -> Self {
         let (child, host) = start_child(command, mode);
         Self { child, host }
     }
 
     fn wait_for_exit(&mut self) -> std::io::Result<std::process::ExitStatus> {
         let deadline = Instant::now() + HANDOFF_TIMEOUT;
         loop {
             if let Some(status) = self.child.try_wait()? {
                 return Ok(status);
             }
             if Instant::now() >= deadline {
                 return Err(std::io::Error::new(
                     std::io::ErrorKind::TimedOut,
                     "receipt peer did not exit",
                 ));
             }
             // The final reply (or kill) has already happened.
             std::thread::yield_now();
         }
     }
 
     fn finish(mut self) {
         let status = self.wait_for_exit().unwrap();
         assert!(status.success(), "receipt peer exited with {status}");
     }
 }
 
 impl Drop for ReceiptPeer {
     fn drop(&mut self) {
         if matches!(self.child.try_wait(), Ok(Some(_))) {
             return;
         }
         if let Err(error) = self.child.kill() {
             eprintln!("could not stop receipt peer: {error}");
         }
         if let Err(error) = self.wait_for_exit() {
             eprintln!("could not reap receipt peer: {error}");
         }
     }
 }
 
 fn receive_signal(stream: &mut UnixStream) -> u8 {
     let mut signal = [0];
     stream.read_exact(&mut signal).unwrap();
     signal[0]
 }
 
fn receive_bearer(host: &mut UnixStream) -> String {
    let mut bytes = [0; 64];
    host.read_exact(&mut bytes).unwrap();
    let token = std::str::from_utf8(&bytes).unwrap();
    validate_token(token).unwrap();
    token.to_owned()
}

 fn registered_client(guard: &GlobalStateGuard, session: &str) -> Command {
     registered_family_client(guard, session, "zsh")
 }
 
 fn registered_family_client(guard: &GlobalStateGuard, session: &str, family: &str) -> Command {
     let mut client = capability_process_command();
     guard
         .apply_to_command(&mut client)
         .env("TIRITH_SESSION_ID", session);
     bind_family(client, family)
 }

fn bind_client(client: Command) -> Command {
    bind_family(client, "zsh")
}

fn bind_family(mut client: Command, family: &str) -> Command {
    client.env("TIRITH_TEST_RECEIPT_FAMILY", family);
     let mut peer = ReceiptPeer::start(&mut client, "receipt-bind");
     let secret = receive_bearer(&mut peer.host);
     peer.finish();
    client
        .env("_TIRITH_RECEIPT_INSTANCE", secret)
        .env("_TIRITH_RECEIPT_SHELL_PID", std::process::id().to_string())
        .env("_TIRITH_RECEIPT_FAMILY", family);
    client
}

const INTERRUPTED: i32 = 86;
const WRITE_REFUSED: i32 = 87;

// Limit only the dedicated helper. The kernel rejects a real write to a
// newly created private temp file without consuming free space on the host.
// No other process inherits this limit and the helper exits at the fault.
fn exhaust_child_file_size() {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: limit is a writable rlimit, SIG_IGN is a valid disposition,
    // and we only reduce this child's soft per-file resource limit.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_FSIZE, &mut limit), 0);
        assert!(limit.rlim_cur > 1);
        limit.rlim_cur = 1;
        assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
    }
}

fn storage_boundary(name: &'static str) {
    let edge = std::env::var("TIRITH_TEST_RECEIPT_EDGE").unwrap();
    if name == edge {
        std::process::exit(INTERRUPTED);
    }
    if matches!((edge.as_str(), name),
        ("anchor-exhausted", "anchor-before")
        | ("committed-exhausted", "promoted")
        | ("ack-exhausted", "anchor-synced")
    ) {
        exhaust_child_file_size();
    }
}

fn stop_storage(session: &str, channel: ShellReceiptChannel) -> ! {
    let token = issue_for(session, channel);
    handoff().write_all(token.as_bytes()).unwrap();
    arm_shell_execution_receipt(&token, channel, None, false).unwrap();
    let stage = std::env::var("TIRITH_TEST_RECEIPT_STAGE").unwrap();
    let edge = std::env::var("TIRITH_TEST_RECEIPT_EDGE").unwrap();
    let error = if stage == "retire" {
        assert_eq!(consume_for(&token, session, channel).unwrap(), PromotionOutcome::Committed { generation: 1 });
        test_io::scoped(&test_io::BOUNDARY, storage_boundary, || {
            acknowledge_shell_execution_receipt(&token, channel).unwrap_err()
        })
    } else {
        assert_eq!(stage, "consume");
        let prepared = fresh_for(session, channel);
        if edge == "consuming-exhausted" {
            exhaust_child_file_size();
        }
        test_io::scoped(&test_io::BOUNDARY, storage_boundary, || {
            consume_shell_execution_receipt(&token, channel, COMMAND, prepared, TIMEOUT).unwrap_err()
        })
    };
    let site = match edge.as_str() {
        "anchor-exhausted" => "atomically publish execution anchor",
        "consuming-exhausted" | "committed-exhausted" | "ack-exhausted" => "write shell receipt temp file",
        _ => panic!("storage boundary not reached: {error}"),
    };
    assert!(error.contains(site), "{error}");
    assert!(error.contains(&std::io::Error::from_raw_os_error(libc::EFBIG).to_string()), "{error}");
    std::process::exit(WRITE_REFUSED);
}

fn stop_publication(state: &ReceiptState, temporary: Option<&Path>) {
    let stage = match state {
        ReceiptState::Prepared => "prepare",
        ReceiptState::Armed { .. } => "arm",
        ReceiptState::Consuming { .. } => "consuming",
        ReceiptState::Committed { .. } => "commit",
        ReceiptState::Discarded { .. } => "discard",
        ReceiptState::Acknowledged {
            outcome: AcknowledgedReceiptOutcome::Committed { .. },
        } => "ack",
        ReceiptState::Acknowledged {
            outcome: AcknowledgedReceiptOutcome::Discarded { .. },
        } => "discard-ack",
        ReceiptState::Conflict { .. } => unreachable!(),
    };
    if stage == std::env::var("TIRITH_TEST_RECEIPT_STAGE").unwrap()
        && temporary.is_some() == (std::env::var("TIRITH_TEST_RECEIPT_EDGE").unwrap() == "before")
    {
        // No Rust destructors: the OS must release the token and ledger locks.
        std::process::exit(INTERRUPTED);
    }
}

fn pause_consuming(state: &ReceiptState, temporary: Option<&Path>) {
    if matches!(state, ReceiptState::Consuming { .. }) && temporary.is_none() {
        let mut stream = handoff();
        stream.write_all(b"p").unwrap();
        let mut resume = [0];
        stream.read_exact(&mut resume).unwrap();
        assert_eq!(resume, *b"r");
    }
}

pub(super) fn native_receipt_helper(mode: &str) {
    let session = crate::session::resolve_session_id();
    let shell = unsafe { libc::getppid() } as u32;
    let channel = match std::env::var("TIRITH_TEST_RECEIPT_FAMILY").as_deref() {
        Ok("bash") => ShellReceiptChannel::BashEnter,
        Ok("fish") => ShellReceiptChannel::Fish,
        Ok("zsh") | Err(_) => ShellReceiptChannel::Zsh,
        _ => panic!("unexpected receipt fixture family"),
    };
    match mode {
        "receipt-storage" => stop_storage(&session, channel),
        "receipt-bind" => {
            let secret =
                register_shell_hook_instance(shell, channel.hook_family().unwrap(), &session).unwrap();
            handoff().write_all(secret.as_bytes()).unwrap();
        }
        "receipt-issue" => handoff().write_all(issue(&session).as_bytes()).unwrap(),
         "receipt-race-arm" => {
             let token = issue_for(&session, channel);
             arm_shell_execution_receipt(&token, channel, None, false).unwrap();
             handoff().write_all(token.as_bytes()).unwrap();
         }
         "receipt-race-consume" => {
             let mut stream = handoff();
             let token = receive_bearer(&mut stream);
             let context = shell_execution_receipt_context(&token, channel).unwrap();
             assert!(context.session_id() == session && context.channel() == channel);
             let prepared = fresh_for(&session, channel);
             stream.write_all(b"R").unwrap();
             assert!(receive_signal(&mut stream) == b'G');
             let delivered = match consume_shell_execution_receipt(
                 &token, channel, COMMAND, prepared, TIMEOUT,
             ) {
                 Ok(PromotionOutcome::Committed { generation: 1 }) => 1,
                 Err(error) if error == "shell execution receipt was already consumed" => 0,
                 _ => panic!("expected one committed delivery or a duplicate refusal"),
             };
             stream.write_all(&[delivered]).unwrap();
         }
        "receipt-owner-exit" => {
            // This process is the shell. Its client durably acknowledges a
            // receipt, then both processes exit before anybody sweeps it.
            let mut client = bind_client(capability_process_command());
            let token = lose_ack_reply(&mut client, "ack");
            handoff().write_all(token.as_bytes()).unwrap();
        }
        "receipt-stop" => test_io::scoped(&test_io::HOOK, stop_publication, || {
            let token = issue(&session);
            handoff().write_all(token.as_bytes()).unwrap();
            arm_allow(&token);
            if std::env::var("TIRITH_TEST_RECEIPT_STAGE")
                .unwrap()
                .starts_with("discard")
            {
                discard_shell_execution_receipt(&token, CHANNEL).unwrap();
            } else {
                consume(&token, &session).unwrap();
            }
            acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
            panic!("publication cut was not reached");
        }),
        "receipt-recover" => {
            let token = std::env::var("TIRITH_TEST_PARENT_RECEIPT").unwrap();
            let prior = test_receipt_ledger(&session);
            let found = reconcile_shell_execution_receipt(&token, channel, TIMEOUT).unwrap();
            if !found {
                discard_shell_execution_receipt(&token, channel).unwrap();
            }
            assert!(consume_for(&token, &session, channel).is_err());
            assert_eq!(test_receipt_ledger(&session), prior);
            for _ in 0..2 {
                acknowledge_shell_execution_receipt(&token, channel).unwrap();
                assert!(consume_for(&token, &session, channel).is_err());
                assert_eq!(
                    reconcile_shell_execution_receipt(&token, channel, TIMEOUT).unwrap(),
                    found
                );
            }
            handoff().write_all(&[u8::from(found)]).unwrap();
        }
        "receipt-overlap" => {
            let foreign = std::env::var("TIRITH_TEST_PARENT_RECEIPT").unwrap();
            assert!(consume(&foreign, &session).is_err());
            assert!(reconcile_shell_execution_receipt(&foreign, CHANNEL, TIMEOUT).is_err());
            assert!(register_shell_hook_instance(shell, ShellHookFamily::Zsh, &session).is_err());
            let token = issue(&session);
            handoff().write_all(token.as_bytes()).unwrap();
            arm_allow(&token);
            test_io::scoped(&test_io::HOOK, pause_consuming, || {
                let outcome = consume_shell_execution_receipt(
                    &token,
                    CHANNEL,
                    COMMAND,
                    fresh(&session),
                    Duration::from_secs(10),
                )
                .unwrap();
                assert_eq!(outcome, PromotionOutcome::Committed { generation: 1 });
            });
            assert!(consume(&token, &session).is_err());
        }
        _ => unreachable!(),
    }
}

fn sweep(directory: &Path) -> Result<(), String> {
    let _registry = open_receipt_registry_lock(directory)?;
    cleanup_receipts_locked(directory, None)
}

fn lose_ack_reply(client: &mut Command, stage: &str) -> String {
    client
        .env("TIRITH_TEST_RECEIPT_STAGE", stage)
        .env("TIRITH_TEST_RECEIPT_EDGE", "after");
    let (mut child, mut host) = start_child(client, "receipt-stop");
    let token = receive_bearer(&mut host);
    assert_eq!(child.wait().unwrap().code(), Some(INTERRUPTED));
    token
}

fn issue_from_owner(client: &mut Command) -> String {
    let (mut child, mut host) = start_child(client, "receipt-issue");
    let token = receive_bearer(&mut host);
    assert!(child.wait().unwrap().success());
    token
}

#[test]
fn lost_ack_reply_survives_foreign_issuance_and_capacity_pressure() {
    for (stage, phase) in [("ack", AckCommit), ("discard-ack", AckDiscard)] {
        isolated_state_with_guard(|_, session, guard| {
            // A distinct registration matters even if it shares a session ID.
            let foreign = crate::session::new_session_id();
            let owner = if phase == AckCommit {
                &foreign
            } else {
                session
            };
            let mut client = registered_client(guard, owner);
            let token = lose_ack_reply(&mut client, stage);
            let original = lock_receipt(&token).unwrap().receipt;
            let ledger = test_receipt_ledger(owner);
            check_state(phase, &token, Some(&original), &ledger);
            let sibling = issue(session);
            let other = lock_receipt(&sibling).unwrap().receipt;
            assert_ne!(original.hook_instance_sha256, other.hook_instance_sha256);
            assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).is_err());
            assert!(discard_shell_execution_receipt(&token, CHANNEL).is_err());
            check_state(phase, &token, Some(&original), &ledger);

            // A full registry must refuse another writer, not spend the
            // pending answer. The extra unreadable entry tests over-capacity.
            let directory = receipt_directory().unwrap();
            for index in 2..MAX_RECEIPTS {
                fs::write(directory.join(format!("{index}.json")), b"{}").unwrap();
            }
            let extra = directory.join("extra.json");
            for load in [MAX_RECEIPTS, MAX_RECEIPTS + 1] {
                if load > MAX_RECEIPTS {
                    fs::write(&extra, b"{}").unwrap();
                }
                let result = create_shell_execution_receipt(
                    &fresh(session),
                    CHANNEL,
                    true,
                    false,
                    MAX_RECEIPT_TTL,
                );
                assert!(result.unwrap_err().contains("capacity is exhausted"));
                assert_eq!(receipt_artifact_count(&directory), load);
                check_state(phase, &token, Some(&original), &ledger);
            }
            client.env("TIRITH_TEST_PARENT_RECEIPT", &token);
            let (mut retry, mut response) = start_child(&mut client, "receipt-recover");
            let mut found = [0];
            response.read_exact(&mut found).unwrap();
            assert!(retry.wait().unwrap().success());
            assert_eq!(found, [u8::from(phase == AckCommit)]);
            assert_eq!(test_receipt_ledger(owner), ledger);

            fs::remove_file(extra).unwrap();
            let next = issue_from_owner(&mut client);
            check_state(Missing, &token, None, &ledger);
            assert_eq!(receipt_artifact_count(&directory), MAX_RECEIPTS);
            assert_eq!(
                lock_receipt(&next).unwrap().receipt.state,
                ReceiptState::Prepared
            );
            assert_eq!(lock_receipt(&sibling).unwrap().receipt.state, other.state);
            assert_eq!(test_receipt_ledger(owner), ledger);
        });
    }
}

fn exited_owner_ack(guard: &GlobalStateGuard, session: &str) -> String {
    let mut owner = capability_process_command();
    guard
        .apply_to_command(&mut owner)
        .env("TIRITH_SESSION_ID", session);
    let (mut child, mut host) = start_child(&mut owner, "receipt-owner-exit");
    let token = receive_bearer(&mut host);
    assert!(child.wait().unwrap().success());
    token
}

#[test]
fn dead_hook_ack_is_reclaimable_without_the_owner_issuing_again() {
    isolated_state_with_guard(|_, session, guard| {
        let token = exited_owner_ack(guard, session);
        let original = lock_receipt(&token).unwrap().receipt;
        let ledger = test_receipt_ledger(session);
        check_state(AckCommit, &token, Some(&original), &ledger);
        issue(session);
        check_state(Missing, &token, None, &ledger);
        assert_eq!(test_receipt_ledger(session), ledger);
    });
}

#[test]
fn mixed_owner_pressure_reclaims_only_proven_stale_ack_with_partial_inventory() {
    isolated_state_with_guard(|_, session, guard| {
        let foreign = crate::session::new_session_id();
        let mut client = registered_client(guard, &foreign);
        let live = lose_ack_reply(&mut client, "discard-ack");
        let live_bytes = fs::read(receipt_path(&live)).unwrap();
        let dead = exited_owner_ack(guard, session);
        let ledger = reopened_ledger(session);
        let directory = receipt_directory().unwrap();
        let bad = directory.join(format!(".hook-{}.capability", "a".repeat(64)));
        fs::write(&bad, b"{}").unwrap();
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o600)).unwrap();

        // Registration runs the two maintenance passes separately. If the
        // first cannot unlink an ACK, the second must keep its stale proof.
        let held = lock_receipt(&dead).unwrap();
        sweep(&directory).unwrap();
        cleanup_hook_capabilities(&directory).unwrap();
        assert!(receipt_path(&dead).try_exists().unwrap());
        drop(held);
        for index in 2..MAX_RECEIPTS {
            fs::write(directory.join(format!("{index}.json")), b"{}").unwrap();
        }
        assert_eq!(receipt_artifact_count(&directory), MAX_RECEIPTS);
        let next = issue(session);
        assert_eq!(receipt_artifact_count(&directory), MAX_RECEIPTS);
        check_state(Missing, &dead, None, &ledger);
        assert!(fs::read(receipt_path(&live)).unwrap() == live_bytes);
        assert!(receipt_lock_path(&live).try_exists().unwrap());
        assert_eq!(fs::read(&bad).unwrap(), b"{}");
        assert_eq!(lock_receipt(&next).unwrap().receipt.state, ReceiptState::Prepared);
        assert!(reopened_ledger(session) == ledger);

        client.env("TIRITH_TEST_PARENT_RECEIPT", &live);
        let (mut retry, mut response) = start_child(&mut client, "receipt-recover");
        let mut found = [1];
        response.read_exact(&mut found).unwrap();
        assert!(retry.wait().unwrap().success());
        assert_eq!(found, [0]);
    });
}

#[test]
fn missing_or_unreadable_live_owner_cannot_spend_a_lost_ack_even_after_retention() {
    isolated_state(|_, session| {
        let token = issue(session);
        commit_allow_receipt(&token, COMMAND, session);
        acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
        let ledger = reopened_ledger(session);
        let receipt = lock_receipt(&token).unwrap().receipt;
        let ack = fs::read(receipt_path(&token)).unwrap();
        let directory = receipt_directory().unwrap();
        for index in 1..MAX_RECEIPTS {
            fs::write(directory.join(format!("{index}.json")), b"{}").unwrap();
        }
        let capability = active_capability_path();
        let saved = capability.with_extension("unavailable");
        fs::rename(&capability, &saved).unwrap();
        let later = receipt.expires_unix_ms + TERMINAL_RETENTION.as_millis() as u64 + 1;
        for malformed in [false, true] {
            if malformed {
                fs::write(&capability, b"{}").unwrap();
                fs::set_permissions(&capability, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let error = test_io::scoped(&test_io::CLOCK, Ok(later), || sweep(&directory)).unwrap_err();
            assert!(error.contains("capacity is exhausted"));
            assert!(error.contains("hook ownership could not be verified"));
            assert!(!error.contains(&receipt.hook_instance_sha256));
            assert!(!error.contains(&receipt.token_sha256));
            assert!(!error.contains(&directory.display().to_string()));
            assert!(fs::read(receipt_path(&token)).unwrap() == ack);
            assert!(receipt_lock_path(&token).try_exists().unwrap());
            assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).is_err());
            assert!(consume(&token, session).is_err());
        }
        // Restoring the same issued inode recovers the exact reply, not a
        // retry grant. Only this instance's next issuance can spend its ACK.
        fs::remove_file(&capability).unwrap();
        fs::rename(saved, capability).unwrap();
        assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).unwrap());
        acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
        assert!(consume(&token, session).unwrap_err().contains("acknowledged"));
        assert!(fs::read(receipt_path(&token)).unwrap() == ack);
        issue(session);
        check_state(Missing, &token, None, &ledger);
        assert_eq!(receipt_artifact_count(&directory), MAX_RECEIPTS);
        assert!(reopened_ledger(session) == ledger);
    });
}

#[test]
fn process_exit_at_receipt_publication_preserves_exact_recovery_and_ack() {
    // Before = synced temp, before rename. After = rename and directory sync,
    // before the API returns. In particular the two cuts around the ledger
    // commit have identical Consuming journals but opposite recovery answers.
    for (stage, before, after) in [
        ("arm", (Prepared, 0), (Armed, 0)),
        ("consuming", (Armed, 0), (Pending, 0)),
        ("commit", (Durable, 1), (Committed, 1)),
        ("ack", (Committed, 2), (AckCommit, 2)),
        ("discard", (Armed, 0), (Discarded, 0)),
        ("discard-ack", (Discarded, 0), (AckDiscard, 0)),
    ] {
        for (edge, (phase, generation)) in [("before", before), ("after", after)] {
            isolated_unregistered_state_with_guard(|_, session, guard| {
                let mut client = registered_client(guard, session);
                client
                    .env("TIRITH_TEST_RECEIPT_STAGE", stage)
                    .env("TIRITH_TEST_RECEIPT_EDGE", edge);
                let (mut child, mut host) = start_child(&mut client, "receipt-stop");
                let token = receive_bearer(&mut host);
                assert_eq!(
                    child.wait().unwrap().code(),
                    Some(INTERRUPTED),
                    "{edge} {stage}"
                );
                let original = lock_receipt(&token).unwrap().receipt;
                let before = test_receipt_ledger(session);
                check_state_at_generation(phase, &token, Some(&original), &before, generation);
                let found = generation != 0;
                client.env("TIRITH_TEST_PARENT_RECEIPT", &token);
                let (mut retry, mut response) = start_child(&mut client, "receipt-recover");
                let mut recovered = [0];
                response.read_exact(&mut recovered).unwrap();
                assert!(retry.wait().unwrap().success());
                assert_eq!(recovered, [u8::from(found)]);
                let ledger = test_receipt_ledger(session);
                let terminal = if found { AckCommit } else { AckDiscard };
                check_state(terminal, &token, Some(&original), &ledger);
                let mut expected = before;
                if generation == 1 {
                    let retained = ledger.unresolved[0].retention_until_unix_ms;
                    assert!(retained < expected.unresolved[0].retention_until_unix_ms);
                    expected.unresolved[0].retention_until_unix_ms = retained;
                    expected.generation += 1;
                    expected.next_sequence += 1;
                }
                assert_eq!(ledger, expected);
                issue_from_owner(&mut client);
                check_state(Missing, &token, None, &test_receipt_ledger(session));
                assert_eq!(test_receipt_ledger(session), ledger);
            });
        }
    }
}

fn reopened_ledger(session: &str) -> ExecutionLedger {
    let state = crate::session_warnings::session_state_path(session).unwrap();
    let path = crate::session_warnings::session_lock_path(session).unwrap();
    let lock = ReceiptLock(open_and_lock_secure(&path, Instant::now() + TIMEOUT).unwrap());
    let (_, ledger, _, _, _) =
        open_anchored_strict_state(state.parent().unwrap(), session, &lock, &path).unwrap();
    ledger
}

 fn process_storage_case(channel: ShellReceiptChannel, family: &str, stage: &str, edge: &str, phase: Phase, generation: u64) {
     isolated_unregistered_state_with_guard(|_, session, guard| {
         let mut client = registered_family_client(guard, session, family);
        client.env("TIRITH_TEST_RECEIPT_STAGE", stage)
            .env("TIRITH_TEST_RECEIPT_EDGE", edge);
        let (mut child, mut host) = start_child(&mut client, "receipt-storage");
        let token = receive_bearer(&mut host);
        let expected = if edge.ends_with("-exhausted") { WRITE_REFUSED } else { INTERRUPTED };
        assert_eq!(child.wait().unwrap().code(), Some(expected), "{channel:?} {stage} {edge}");
        let original = lock_receipt(&token).unwrap().receipt;
        assert_eq!(original.channel, channel);
        assert_eq!(original.shell, channel.expected_shell());
        let before = reopened_ledger(session);
         check_state_at_generation(phase, &token, Some(&original), &before, generation);
         check_process_recovery(&mut client, session, &token, &original, before);
     });
 }
 
 // A fresh client reconciles, attempts replay, and repeats ACK and replay.
 // Only the first ACK of an unretired clean commit may change the ledger.
 fn check_process_recovery(
     client: &mut Command,
     session: &str,
     token: &str,
     original: &ShellReceipt,
     mut expected: ExecutionLedger,
 ) {
     client.env("TIRITH_TEST_PARENT_RECEIPT", token);
     let mut retry = ReceiptPeer::start(client, "receipt-recover");
     let found = receive_signal(&mut retry.host);
     retry.finish();
     assert_eq!(found, u8::from(expected.generation != 0));
     let after = reopened_ledger(session);
     let terminal = if found == 1 { AckCommit } else { AckDiscard };
     check_state(terminal, token, Some(original), &after);
     if expected.generation == 1 {
         let retained = after.unresolved[0].retention_until_unix_ms;
         assert!(retained < expected.unresolved[0].retention_until_unix_ms);
         expected.unresolved[0].retention_until_unix_ms = retained;
         advance_ledger(&mut expected).unwrap();
     }
     assert_eq!(after, expected);
 }
 
 #[test]
 fn two_processes_consume_one_armed_receipt_exactly_once() {
     for (channel, _, family) in STRICT_CHANNELS {
         isolated_unregistered_state_with_guard(|_, session, guard| {
             let mut client = registered_family_client(guard, session, family);
             let mut issuer = ReceiptPeer::start(&mut client, "receipt-race-arm");
             let token = receive_bearer(&mut issuer.host);
             issuer.finish();
 
             let mut peers = [
                 ReceiptPeer::start(&mut client, "receipt-race-consume"),
                 ReceiptPeer::start(&mut client, "receipt-race-consume"),
             ];
             for peer in &mut peers {
                 peer.host.write_all(token.as_bytes()).unwrap();
             }
             // Both direct children must authenticate the armed context and
             // prepare independently against generation zero before either runs.
             for peer in &mut peers {
                 assert!(receive_signal(&mut peer.host) == b'R');
             }
             let original = lock_receipt(&token).unwrap().receipt;
             assert_eq!(original.channel, channel);
             assert_eq!(original.shell, channel.expected_shell());
             check_state(Armed, &token, Some(&original), &reopened_ledger(session));
             for peer in &mut peers {
                 peer.host.write_all(b"G").unwrap();
             }
             let mut deliveries = peers.map(|mut peer| {
                 let signal = receive_signal(&mut peer.host);
                 peer.finish();
                 signal
             });
             deliveries.sort_unstable();
             assert_eq!(deliveries, [0, 1], "{channel:?}");
 
             let committed = reopened_ledger(session);
             check_state(Committed, &token, Some(&original), &committed);
             check_process_recovery(&mut client, session, &token, &original, committed);
         });
     }
 }

#[test]
fn process_cuts_and_file_size_exhaustion_recover_only_anchored_transitions() {
    for (channel, _, family) in STRICT_CHANNELS {
        // The same physical operations publish both the observation and
        // its retirement. Before anchor replacement, even a complete and
        // synced inactive slot is not the selected generation.
        for (edge, anchored) in [
            ("slot-invalidated", false),
            ("slot-payload", false),
            ("slot-header", false),
            ("slot-marked", false),
            ("slot-synced", false),
            ("anchor-before", false),
            ("anchor-exhausted", false),
            ("anchor-replaced", true),
            ("anchor-synced", true),
        ] {
            let phase = if anchored { Durable } else { Pending };
            process_storage_case(channel, family, "consume", edge, phase, u64::from(anchored));
            process_storage_case(channel, family, "retire", edge, Committed, 1 + u64::from(anchored));
        }
        for (stage, edge, phase, generation) in [
            ("consume", "consuming-exhausted", Armed, 0),
            ("consume", "consuming-renamed", Pending, 0),
            ("consume", "promoted", Durable, 1),
            ("consume", "committed-exhausted", Durable, 1),
            ("consume", "committed-renamed", Committed, 1),
            ("retire", "ack-exhausted", Committed, 2),
            ("retire", "ack-renamed", AckCommit, 2),
        ] {
            process_storage_case(channel, family, stage, edge, phase, generation);
        }
    }
}

#[test]
fn interrupted_creation_reclaims_only_old_unreturned_artifacts() {
    for edge in ["before", "after"] {
        isolated_unregistered_state_with_guard(|_, session, guard| {
            let mut client = registered_client(guard, session);
            client
                .env("TIRITH_TEST_RECEIPT_STAGE", "prepare")
                .env("TIRITH_TEST_RECEIPT_EDGE", edge);
            let (mut child, mut host) = start_child(&mut client, "receipt-stop");
            assert_eq!(child.wait().unwrap().code(), Some(INTERRUPTED));
            assert_eq!(host.read(&mut [0]).unwrap(), 0, "no token was returned");
            let dir = receipt_directory().unwrap();
            let artifacts = || {
                let mut counts = [0; 3];
                for entry in fs::read_dir(&dir).unwrap() {
                    let name = entry.unwrap().file_name();
                    let name = name.to_str().unwrap();
                    if name.ends_with(".json") {
                        counts[0] += 1;
                    } else if name.starts_with(".receipt-") && name.ends_with(".tmp") {
                        counts[1] += 1;
                    } else if name.strip_suffix(".lock").is_some_and(digest_is_valid) {
                        counts[2] += 1;
                    }
                }
                counts
            };
            let expected = if edge == "before" {
                [0, 1, 1]
            } else {
                [1, 0, 1]
            };
            assert_eq!(artifacts(), expected);
            sweep(&dir).unwrap();
            assert_eq!(artifacts(), expected);
            let later = unix_time_ms().unwrap() + MAX_RECEIPT_TTL.as_millis() as u64;
            test_io::scoped(&test_io::CLOCK, Ok(later), || sweep(&dir)).unwrap();
            assert_eq!(artifacts(), [0, 0, 0]);
            let ledger = test_receipt_ledger(session);
            assert_eq!(ledger.generation, 0);
            assert!(ledger.confirmed.is_empty() && ledger.unresolved.is_empty());
        });
    }
}

#[test]
fn registered_sessions_overlap_while_cleanup_cannot_unlink_a_locked_consumer() {
    isolated_state_with_guard(|_, session, guard| {
        let parent = issue(session);
        arm_allow(&parent);
        let first = lock_receipt(&parent).unwrap().receipt;
        let foreign = crate::session::new_session_id();
        let mut client = registered_client(guard, &foreign);
        client.env("TIRITH_TEST_PARENT_RECEIPT", &parent);
        let (mut child, mut host) = start_child(&mut client, "receipt-overlap");
        let token = receive_bearer(&mut host);
        let mut paused = [0];
        host.read_exact(&mut paused).unwrap();
        assert_eq!(paused, *b"p");
        let path = receipt_path(&token);
        let lock = receipt_lock_path(&token);
        let (pending, identity) = read_receipt(&path).unwrap();
        validate_receipt(&pending, &token).unwrap();
        assert!(matches!(pending.state, ReceiptState::Consuming { .. }));
        assert_eq!(pending.session_id, foreign);
        assert_ne!(pending.hook_instance_sha256, first.hook_instance_sha256);
        assert!(open_receipt_lock(&lock, Duration::ZERO, false).is_err());
        check_state(Armed, &parent, Some(&first), &test_receipt_ledger(session));
        consume(&parent, session).unwrap();
        acknowledge_shell_execution_receipt(&parent, CHANNEL).unwrap();
        let ledger = test_receipt_ledger(session);
        check_state(AckCommit, &parent, Some(&first), &ledger);
        // The time cutoff does not resolve a Consuming journal. The child
        // still owns its lock and gate. Only the owner can reclaim its live ACK.
        let now = pending.expires_unix_ms + TERMINAL_RETENTION.as_millis() as u64;
        let directory = receipt_directory().unwrap();
        test_io::scoped(&test_io::CLOCK, Ok(now), || {
            sweep(&directory).unwrap();
            check_state(AckCommit, &parent, Some(&first), &ledger);
            let _registry = open_receipt_registry_lock(&directory).unwrap();
            cleanup_receipts_locked(&directory, Some(&first.hook_instance_sha256)).unwrap();
        });
        check_state(Missing, &parent, None, &ledger);
        assert_eq!(path_identity(&path, "pending receipt").unwrap(), identity);
        assert!(lock.exists());
        host.write_all(b"r").unwrap();
        assert!(child.wait().unwrap().success());
        let other = test_receipt_ledger(&foreign);
        check_state(Committed, &token, Some(&pending), &other);
        assert_ne!(ledger.instance_id, other.instance_id);
        assert_ne!(
            ledger.unresolved[0].evidence_id,
            other.unresolved[0].evidence_id
        );
        assert!(consume(&token, session).is_err());
        assert!(acknowledge_shell_execution_receipt(&token, CHANNEL).is_err());
        assert!(reconcile_shell_execution_receipt(&token, CHANNEL, TIMEOUT).is_err());
        assert_eq!(test_receipt_ledger(session), ledger);
        assert_eq!(test_receipt_ledger(&foreign), other);
        check_state(Committed, &token, Some(&pending), &other);
    });
}

fn move_pair(token: &str, from: &Path, to: &Path) {
    let stem = token_sha256(token);
    for suffix in ["json", "lock"] {
        let name = format!("{stem}.{suffix}");
        fs::rename(from.join(&name), to.join(&name)).unwrap();
    }
}

#[test]
fn mixed_acknowledgements_reclaim_only_unlocked_pairs_in_one_sweep() {
    isolated_state(|_, session| {
        let dir = receipt_directory().unwrap();
        let bank = tempfile::tempdir_in(&dir).unwrap();
        // Vary the wire length and keep each ACK out of the next issue's GC.
        let mut tokens = Vec::with_capacity(16);
        for index in 0..16 {
            let token = issue(session);
            if index % 2 == 0 {
                commit_allow_receipt(&token, COMMAND, session);
            } else {
                discard_shell_execution_receipt(&token, CHANNEL).unwrap();
            }
            acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
            move_pair(&token, &dir, bank.path());
            tokens.push(token);
        }
        for token in &tokens {
            move_pair(token, bank.path(), &dir);
        }
        let ledger = test_receipt_ledger(session);
        let held = lock_receipt(&tokens[0]).unwrap();
        issue(session);
        for (index, token) in tokens.iter().enumerate() {
            assert_eq!(receipt_path(token).exists(), index == 0);
            assert_eq!(receipt_lock_path(token).exists(), index == 0);
        }
        drop(held);
        assert!(reconcile_shell_execution_receipt(&tokens[0], CHANNEL, TIMEOUT).unwrap());
        issue(session);
        assert!(!receipt_path(&tokens[0]).exists());
        assert!(!receipt_lock_path(&tokens[0]).exists());
        assert_eq!(test_receipt_ledger(session), ledger);
    });
}

#[test]
fn checked_descriptor_work_tracks_real_readers_at_zero_and_full_load() {
    for load in [0, MAX_RECEIPTS - 1] {
        isolated_state(|_, session| {
            let directory = receipt_directory().unwrap();
            let bank = tempfile::tempdir_in(&directory).unwrap();
            let draft = fresh(session);
            let mut retained = Vec::with_capacity(load);
            for _ in 0..load {
                let token = create_shell_execution_receipt(&draft, CHANNEL, true, false, MAX_RECEIPT_TTL).unwrap();
                move_pair(&token, &directory, bank.path());
                retained.push(token);
            }
            for token in &retained {
                move_pair(token, bank.path(), &directory);
            }
            let (token, work) = measure_work(|| {
                let token = issue(session);
                arm_allow(&token);
                let context = shell_execution_receipt_context(&token, CHANNEL).unwrap();
                assert_eq!(context.session_id(), session);
                assert_eq!(consume(&token, session).unwrap(), PromotionOutcome::Committed { generation: 1 });
                if load == MAX_RECEIPTS - 1 {
                    let (result, over_cap) = measure_work(|| {
                        create_shell_execution_receipt(&fresh(session), CHANNEL, true, false, MAX_RECEIPT_TTL)
                    });
                    assert_eq!(result.unwrap_err(), "live shell receipt capacity is exhausted");
                    assert_eq!(over_cap.reads, [MAX_RECEIPTS, 1]);
                    assert_eq!(over_cap.stats, over_cap.reads);
                    assert_eq!(over_cap.anchor_stats, 2);
                    assert_eq!(strict_generation(session), 1);
                }
                acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
                token
            });
            // Issue, arm, context, consume and ACK each require a fresh
            // capability and both sides of the anchor lock acquisition.
            assert_eq!(work.reads, [load + 4, 5]);
            assert_eq!(work.stats, work.reads);
            assert_eq!(work.anchor_stats, 2 * work.reads[1]);
            assert_eq!(work.retirements, 1);
            let retired = test_receipt_ledger(session);
            assert_eq!(retired.generation, 2);
            assert!(consume(&token, session).unwrap_err().contains("acknowledged"));
            // The next issue has to read the ACK both as a hint and again
            // after acquiring its lock. The other live pairs remain intact.
            let (_, sweep_work) = measure_work(|| issue(session));
            assert_eq!(sweep_work.reads, [load + 2, 1]);
            assert_eq!(sweep_work.stats, sweep_work.reads);
            assert_eq!(sweep_work.anchor_stats, 2);
            assert_eq!(receipt_artifact_count(&directory), load + 1);
            assert!(!receipt_path(&token).exists());
            for live in retained {
                assert_eq!(lock_receipt(&live).unwrap().receipt.state, ReceiptState::Prepared);
            }
            assert_eq!(test_receipt_ledger(session), retired);
        });
    }
}

fn pressure_samples(profile: bool) {
    isolated_state(|_, session| {
        let dir = receipt_directory().unwrap();
        // Park complete, genuinely issued pairs outside the scan. This avoids
        // quadratic setup and lets us restore one more than admission permits.
        let bank = tempfile::tempdir_in(&dir).unwrap();
        let mut staged = Vec::with_capacity(MAX_RECEIPTS + 2);
        for _ in 0..MAX_RECEIPTS + 2 {
            let draft = fresh(session);
            let token =
                create_shell_execution_receipt(&draft, CHANNEL, true, false, MAX_RECEIPT_TTL)
                    .unwrap();
            move_pair(&token, &dir, bank.path());
            staged.push(token);
        }
        let mut active = Vec::with_capacity(MAX_RECEIPTS + 1);
        // A successful issue adds one live pair before consume. Include two
        // slots free so consumption is sampled with exactly one slot free too.
        for load in [
            0,
            16,
            MAX_RECEIPTS - 2,
            MAX_RECEIPTS - 1,
            MAX_RECEIPTS,
            MAX_RECEIPTS + 1,
        ] {
            while active.len() < load {
                let token = staged.pop().unwrap();
                move_pair(&token, bank.path(), &dir);
                active.push(token);
            }
            if load == 16 {
                commit_allow_receipt(&active[0], COMMAND, session); // unacknowledged sentinel
            }
            assert_eq!(receipt_artifact_count(&dir), load);
            let draft = fresh(session);
            let prior = test_receipt_ledger(session);
            let create_one =
                || create_shell_execution_receipt(&draft, CHANNEL, true, false, MAX_RECEIPT_TTL);
            let (admission, stages) = if profile {
                test_io::scoped(&test_io::PROFILE, [None; 4], || {
                    (create_one(), test_io::PROFILE.get())
                })
            } else {
                (create_one(), None)
            };
            let admitted = load < MAX_RECEIPTS;
            let token = if admitted {
                admission.unwrap()
            } else {
                assert!(admission.unwrap_err().contains("capacity is exhausted"));
                active.pop().unwrap() // time a real existing consumer even when issuance failed
            };
            let consume_load = load + usize::from(admitted);
            assert_eq!(receipt_artifact_count(&dir), consume_load);
            assert_eq!(test_receipt_ledger(session), prior);
            let original = lock_receipt(&token).unwrap().receipt;
            assert_eq!(original.state, ReceiptState::Prepared);
            arm_allow(&token);
            let prepared = fresh(session);
            let start = Instant::now();
            let outcome =
                consume_shell_execution_receipt(&token, CHANNEL, COMMAND, prepared, TIMEOUT)
                    .unwrap();
            let consume_ns = start.elapsed().as_nanos();
            let generation = prior.generation + 1;
            assert_eq!(outcome, PromotionOutcome::Committed { generation });
            let committed = test_receipt_ledger(session);
            assert_eq!(committed.generation, generation);
            assert!(committed.confirmed.is_empty());
            let record = committed.unresolved.back().unwrap();
            assert_eq!(record.execution_id, original.execution_id);
            assert_eq!(record.evidence_id, evidence_id(&original));
            assert_eq!(
                record.evidence_grade,
                ExecutionEvidenceGrade::ShellBoundaryUnresolved
            );
            let start = Instant::now();
            acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
            let ack_ns = start.elapsed().as_nanos();
            let retired = test_receipt_ledger(session);
            assert_eq!(retired.generation, generation + 1);
            let registry = open_receipt_registry_lock(&dir).unwrap();
            let start = Instant::now();
            let cleanup = cleanup_receipts_locked(&dir, Some(&original.hook_instance_sha256));
            let cleanup_ns = start.elapsed().as_nanos();
            drop(registry);
            if active.len() >= MAX_RECEIPTS {
                assert!(cleanup.unwrap_err().contains("capacity is exhausted"));
            } else {
                cleanup.unwrap();
            }
            assert_eq!(receipt_artifact_count(&dir), active.len());
            check_state(Missing, &token, None, &retired);
            assert!(consume(&token, session).is_err());
            assert_eq!(test_receipt_ledger(session), retired);
            for (index, retained) in active.iter().enumerate() {
                let receipt = lock_receipt(retained).unwrap().receipt;
                if index == 0 {
                    assert!(reconcile_shell_execution_receipt(retained, CHANNEL, TIMEOUT).unwrap());
                    let sentinel = prior
                        .unresolved
                        .iter()
                        .find(|r| r.execution_id == receipt.execution_id)
                        .unwrap();
                    assert!(retired.unresolved.contains(sentinel));
                } else {
                    assert_eq!(receipt.state, ReceiptState::Prepared);
                }
            }
            if let Some([lock, maintenance, capacity, publication]) = stages {
                assert_eq!(publication.is_some(), admitted);
                let lock_ns = lock.unwrap().as_nanos();
                let maintenance_ns = maintenance.unwrap().as_nanos();
                let capacity_ns = capacity.unwrap().as_nanos();
                let publication_ns = publication.unwrap_or_default().as_nanos();
                let published = usize::from(admitted);
                let refused = usize::from(!admitted);
                eprintln!(
                    "receipt_registry load={load} published={published} refused={refused} \
                     consume_load={consume_load} consumed=1 reclaimed=1 lock_ns={lock_ns} \
                     maintenance_ns={maintenance_ns} capacity_ns={capacity_ns} \
                     publication_ns={publication_ns} consume_ns={consume_ns} \
                     ack_ns={ack_ns} cleanup_ns={cleanup_ns}"
                );
            }
        }
    });
}

#[test]
fn receipt_capacity_preserves_live_pairs_and_unacknowledged_evidence() {
    pressure_samples(false);
}

#[test]
#[ignore = "diagnostic: one sample per registry load, not an end-to-end benchmark"]
fn receipt_registry_microprofile() {
    pressure_samples(true);
}
