use super::*;

#[test]
fn only_complete_exact_inert_commands_are_probe_commands() {
    let id = uuid::Uuid::new_v4().to_string();
    for kind in ["allowed", "blocked", "status"] {
        assert!(parse_probe(&format!("{HELPER} {id} {kind}")).is_some());
    }
    for value in [
        format!("{HELPER}  {id} allowed"),
        format!(" {HELPER} {id} blocked"),
        format!("{HELPER} {id} blocked "),
        format!("{HELPER} {id} blocked\n"),
        format!("command {HELPER} {id} blocked"),
        format!("{HELPER} {id} blocked; touch sentinel"),
        format!("{HELPER} {id} blocked && echo x"),
        format!("{HELPER} {id} blocked | sh"),
        format!("{HELPER} {id} blocked >out"),
        format!("{HELPER} {id} blocked#comment"),
        format!("{HELPER} {id} unknown"),
        format!("{HELPER} '{}' blocked", id),
        format!("{HELPER} {} blocked", id.replace('-', "")),
    ] {
        assert!(parse_probe(&value).is_none(), "{value}");
    }
}

#[cfg(unix)]
mod native {
    use super::*;
    use tirith_test_support::GlobalStateGuard;

    const LOADED: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const OTHER: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const CHANNEL: ShellReceiptChannel = ShellReceiptChannel::Zsh;

    fn registered(family: &str, test: impl FnOnce(&Path, &str, &str, &mut GlobalStateGuard)) {
        let mut guard = GlobalStateGuard::new().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        guard.set_env("HOME", &root);
        guard.set_env("XDG_CONFIG_HOME", root.join("config"));
        guard.set_env("XDG_STATE_HOME", root.join("state"));
        guard.remove_env("TIRITH_POLICY_ROOT");
        guard.set_cwd(&root).unwrap();
        std::fs::create_dir_all(root.join("config/tirith")).unwrap();
        let session = crate::session::resolve_session_id();
        let shell_pid = unsafe { libc::getppid() } as u32;
        let secret = register_shell_hook_instance(
            shell_pid,
            ShellHookFamily::parse(family).unwrap(),
            &session,
        )
        .unwrap();
        guard.set_env("_TIRITH_RECEIPT_INSTANCE", &secret);
        guard.set_env("_TIRITH_RECEIPT_SHELL_PID", shell_pid.to_string());
        guard.set_env("_TIRITH_RECEIPT_FAMILY", family);
        test(&root, &session, &secret, &mut guard);
    }

    fn fixture(test: impl FnOnce(&Path, &[PathBuf], &str, &mut GlobalStateGuard)) {
        registered("zsh", |root, _, secret, guard| {
            let config = root.join("hook.zsh");
            std::fs::write(&config, b"# inert owned hook fixture\n").unwrap();
            test(root, &[config], secret, guard);
        });
    }

    // The receipt clock is local to this thread. The execution gate, both
    // ledger slots and the atomic anchor always use their native I/O and time.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    mod receipt_drift {
        use super::*;

        const COMMAND: &str = "printf receipt-clock";
        const TIMEOUT: Duration = DEFAULT_GATE_LOCK_TIMEOUT;

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Delivery {
            Accepted,
            Expired,
            Regressed,
            Interrupted,
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Journal {
            Armed,
            Pending,        // Consuming without a promotion
            Durable,        // Consuming with a promotion but no terminal publication
            Discarded(u64), // finish offset from the clock base
            Committed(u64),
        }

        use Delivery::*;
        use Journal::*;
        type Case = (&'static [u64], Delivery, Journal);

        #[derive(Default)]
        struct Observed {
            cases: usize,
            accepted: usize,
            expired: usize,
            cleaned: usize,
            regressed: usize,
            interrupted: usize,
            retained: usize,
            replay_refused: usize,
        }

        fn slots(session: &str) -> [ExecutionLedger; 2] {
            let lock = crate::session_warnings::session_lock_path(session).unwrap();
            let mut file = File::open(strict_state_path(lock.parent().unwrap(), session)).unwrap();
            let mut frames = [0, 1].map(|slot| read_slot_frame(&mut file, slot).unwrap().unwrap());
            frames.sort_unstable_by_key(|ledger| ledger.generation);
            let anchor = read_strict_anchor(&lock).unwrap().unwrap();
            assert!(anchor_matches_ledger(&anchor, &frames[1]).unwrap());
            for ledger in &frames {
                validate_execution_ledger(ledger, session).unwrap();
            }
            frames
        }

        // Interrupt exactly one rename after the temporary file has synced.
        fn lose_publication(_: &ReceiptState, temporary: Option<&Path>) {
            if let Some(path) = temporary {
                fs::remove_file(path).unwrap();
            }
        }

        fn lose_terminal(state: &ReceiptState, temporary: Option<&Path>) {
            if matches!(state, ReceiptState::Committed { .. }) {
                lose_publication(state, temporary);
            }
        }

        fn exercise(cases: &[Case]) -> Observed {
            let mut observed = Observed::default();
            for (channel, family, observation) in [
                (ShellReceiptChannel::Zsh, "zsh", "zsh_accept_line"),
                (ShellReceiptChannel::BashEnter, "bash", "bash_enter_preexec"),
                (ShellReceiptChannel::Fish, "fish", "fish_accept_line"),
            ] {
                for &case in cases {
                    registered(family, |root, session, _, guard| {
                        fs::create_dir(root.join(".git")).unwrap();
                        guard.set_env("XDG_DATA_HOME", root.join("data"));
                        guard.set_env("TIRITH_SESSION_ID", session);
                        guard.set_env("TIRITH_OFFLINE", "1");
                        guard.remove_env("TIRITH");
                        crate::policy::with_check_offline(true, || {
                            attempt(root, session, channel, observation, case, &mut observed);
                        });
                    });
                }
            }
            observed
        }

        fn attempt(
            root: &Path,
            session: &str,
            channel: ShellReceiptChannel,
            observation: &str,
            (steps, expected, journal): Case,
            seen: &mut Observed,
        ) {
            let context = crate::engine::AnalysisContext {
                input: COMMAND.to_owned(),
                shell: channel.expected_shell(),
                scan_context: crate::extract::ScanContext::Exec,
                raw_bytes: None,
                interactive: true,
                cwd: Some(root.display().to_string()),
                file_path: None,
                repo_root: None,
                is_config_override: false,
                clipboard_html: None,
                card_ref: None,
                clipboard_source: crate::clipboard::ClipboardSourceState::Unread,
                python_inspect_inherited: crate::engine::python_inspect_env_active(),
                cdpath_inherited: crate::engine::cdpath_env_active(),
                interactive_comments: true,
            };
            let prepare = || {
                let (verdict, policy) =
                    crate::engine::analyze_force_full_returning_policy(&context);
                assert!(verdict.action == Action::Allow && !verdict.bypass_honored);
                prepare_execution(
                    &verdict,
                    &policy,
                    COMMAND,
                    session,
                    CallerContext::Cli,
                    context.shell,
                    DEFAULT_DRAFT_TTL,
                    TIMEOUT,
                )
                .unwrap()
            };
            let preflight = prepare();
            let start = preflight.draft.created_unix_ms;
            let token = test_io::scoped(&test_io::CLOCK, Ok(start), || {
                let token = create_shell_execution_receipt(
                    &preflight,
                    channel,
                    true,
                    false,
                    MAX_RECEIPT_TTL,
                )
                .unwrap();
                arm_shell_execution_receipt(&token, channel, None, false).unwrap();
                let opened = shell_execution_receipt_context(&token, channel).unwrap();
                assert!(opened.offline() && opened.shell() == context.shell);
                token
            });
            let armed = lock_receipt(&token).unwrap().receipt;
            assert!(
                matches!(armed.state, ReceiptState::Armed { armed_unix_ms, .. } if armed_unix_ms == start)
            );
            let initial = slots(session);
            assert!(initial[0] == initial[1] && initial[0].generation == 0);
            assert!(initial[0].confirmed.is_empty() && initial[0].unresolved.is_empty());
            let expiry = start + u64::try_from(MAX_RECEIPT_TTL.as_millis()).unwrap();
            assert_eq!(armed.created_unix_ms, start);
            assert_eq!(armed.expires_unix_ms, expiry);
            let base = expiry - 2;
            let entered = base + steps[0];
            let fresh = prepare();
            // An expired lookup must itself retire the Armed receipt. A live
            // lookup still cannot carry permission across the consume boundary.
            test_io::scoped(&test_io::CLOCK, Ok(entered), || {
                let opened = shell_execution_receipt_context(&token, channel);
                if entered >= expiry {
                    assert!(opened.is_err_and(|e| e == "shell execution receipt expired"));
                    assert_eq!(
                        lock_receipt(&token).unwrap().receipt.state,
                        ReceiptState::Discarded {
                            finished_unix_ms: entered
                        }
                    );
                } else {
                    assert!(opened.unwrap().session_id() == session);
                }
            });
            let result = test_io::scoped(&test_io::CLOCK_STEPS, (base, steps), || {
                let consume =
                    || consume_shell_execution_receipt(&token, channel, COMMAND, fresh, TIMEOUT);
                let result = match (expected, journal) {
                    (Interrupted, Armed) => {
                        test_io::scoped(&test_io::HOOK, lose_publication, consume)
                    }
                    (Interrupted, Durable) => {
                        test_io::scoped(&test_io::HOOK, lose_terminal, consume)
                    }
                    _ => consume(),
                };
                assert!(test_io::CLOCK_STEPS.get().unwrap().1.is_empty());
                result
            });
            let actual = match result {
                Ok(PromotionOutcome::Committed { generation: 1 }) => Accepted,
                Err(e) if e == "shell execution receipt expired" => Expired,
                Err(e) if e == "shell execution receipt clock moved backwards" => Regressed,
                Err(e) if e.starts_with("publish shell receipt:") => Interrupted,
                _ => panic!("unexpected delivery for {channel:?} at {steps:?}"),
            };
            assert_eq!(actual, expected, "{channel:?} at {steps:?}");

            let stored = lock_receipt(&token).unwrap().receipt;
            assert!(stored.immutable_seal_sha256 == armed.immutable_seal_sha256);
            let id = evidence_id(&armed);
            let retention = u64::try_from(TERMINAL_RETENTION.as_millis()).unwrap();
            let check_cleanup_at = |receipt: &ShellReceipt, at: u64| {
                assert!(!receipt_is_cleanup_eligible(receipt, at - 1, retention));
                assert!(receipt_is_cleanup_eligible(receipt, at, retention));
            };
            match (&stored.state, journal) {
                (ReceiptState::Armed { .. }, Armed) => {
                    assert!(stored.state == armed.state);
                    check_cleanup_at(&stored, expiry);
                }
                (
                    ReceiptState::Consuming {
                        consuming_unix_ms,
                        evidence_id,
                        observation: tag,
                        ..
                    },
                    Pending | Durable,
                ) => {
                    assert_eq!(*consuming_unix_ms, entered);
                    assert!(evidence_id == &id && tag == observation);
                    check_cleanup_at(&stored, expiry + retention);
                }
                (ReceiptState::Discarded { finished_unix_ms }, Discarded(offset))
                | (
                    ReceiptState::Committed {
                        finished_unix_ms, ..
                    },
                    Committed(offset),
                ) => {
                    assert_eq!(*finished_unix_ms, base + offset);
                }
                _ => panic!("unexpected journal for {channel:?} at {steps:?}"),
            }
            let after = slots(session);
            let ledger = &after[1];
            let durable = ledger.generation == 1;
            assert_eq!(durable, matches!(journal, Durable | Committed(_)));
            if durable {
                assert!(after[0] == initial[0] && ledger.instance_id == initial[0].instance_id);
                assert!(ledger.confirmed.is_empty() && ledger.next_sequence == 2);
                assert_eq!(ledger.unresolved.len(), 1);
                let row = &ledger.unresolved[0];
                assert!(row.execution_id == armed.execution_id && row.evidence_id == id);
                assert!(row.command_sha256 == armed.command_sha256);
                assert!(row.policy_basis_sha256 == armed.policy_basis_sha256);
                assert_eq!(
                    row.evidence_grade,
                    ExecutionEvidenceGrade::ShellBoundaryUnresolved
                );
                assert_eq!((row.generation, row.ledger_sequence), (1, 1));
                assert_eq!(row.evidence_history.len(), 1);
                let event = &row.evidence_history[0];
                assert!(event.evidence_id == id && event.grade == row.evidence_grade);
                assert_eq!((event.generation, event.ledger_sequence), (1, 1));
            } else {
                assert!(
                    after == initial,
                    "pre-promotion refusal changed a ledger slot"
                );
            }

            let refusal = if durable {
                "shell execution receipt was already consumed"
            } else {
                "shell execution receipt was discarded"
            };
            if actual == Expired {
                // No explicit recovery or discard may be needed to prevent a
                // corrected clock from reopening an observed terminal answer.
                test_io::scoped(&test_io::CLOCK, Ok(expiry - 1), || {
                    assert_eq!(
                        shell_execution_receipt_context(&token, channel).unwrap_err(),
                        refusal
                    );
                });
            }

            // Recovery after expiry grants no permission. It may retire a
            // known absence but never discard or republish an anchored effect.
            let recovered_at = expiry + 1;
            test_io::scoped(&test_io::CLOCK, Ok(recovered_at), || {
                assert_eq!(
                    reconcile_shell_execution_receipt(&token, channel, TIMEOUT).unwrap(),
                    durable
                );
                let discard = discard_shell_execution_receipt(&token, channel);
                if durable {
                    assert!(
                        discard.is_err_and(|e| e == "shell receipt was already durably consumed")
                    );
                } else {
                    discard.unwrap();
                }
            });
            let terminal = lock_receipt(&token).unwrap().receipt;
            assert!(terminal.immutable_seal_sha256 == armed.immutable_seal_sha256);
            let finished = match &terminal.state {
                ReceiptState::Committed {
                    evidence_id,
                    generation: 1,
                    observation: tag,
                    finished_unix_ms,
                } if durable => {
                    assert!(evidence_id == &id && tag == observation);
                    seen.retained += 1;
                    *finished_unix_ms
                }
                ReceiptState::Discarded { finished_unix_ms } if !durable => {
                    seen.cleaned += 1;
                    *finished_unix_ms
                }
                _ => panic!("unexpected recovery for {channel:?} at {steps:?}"),
            };
            match journal {
                Committed(_) | Discarded(_) => assert!(terminal.state == stored.state),
                Armed | Pending | Durable => assert_eq!(finished, recovered_at),
            }
            check_cleanup_at(&terminal, finished + retention);
            assert!(slots(session) == after);
            let replay = prepare();
            test_io::scoped(&test_io::CLOCK, Ok(expiry - 1), || {
                let error =
                    consume_shell_execution_receipt(&token, channel, COMMAND, replay, TIMEOUT)
                        .unwrap_err();
                assert_eq!(error, refusal);
            });
            assert!(lock_receipt(&token).unwrap().receipt.state == terminal.state);
            assert!(slots(session) == after);
            seen.replay_refused += 1;
            match actual {
                Accepted => seen.accepted += 1,
                Expired => seen.expired += 1,
                Regressed => seen.regressed += 1,
                Interrupted => seen.interrupted += 1,
            }
            seen.cases += 1;
        }

        #[test]
        fn expiry_is_exclusive_on_every_strict_channel() {
            let seen = exercise(&[
                (&[1, 1, 1, 1], Accepted, Committed(1)),
                (&[2], Expired, Discarded(2)),
                (&[3], Expired, Discarded(3)),
            ]);
            assert_eq!(
                (seen.cases, seen.accepted, seen.expired, seen.cleaned),
                (9, 3, 6, 6)
            );
            assert_eq!((seen.retained, seen.replay_refused), (3, 9));
            println!(
                "TIRITH_OBS authorization_drift deadline {} {} 0 {} {}",
                seen.cases, seen.accepted, seen.expired, seen.cleaned
            );
        }

        #[test]
        fn publication_failures_preserve_only_anchored_promotions() {
            // Entry, after Consuming, after promotion, after Committed.
            // Offsets are milliseconds relative to the deadline minus two.
            let seen = exercise(&[
                // The held gate proves absence before the first promotion.
                (&[0, 2], Expired, Discarded(2)),
                (&[0, 1, 2], Expired, Committed(2)),
                (&[0, 1, 1, 2], Expired, Committed(1)),
                (&[1, 0], Regressed, Pending),
                (&[0, 1, 0], Regressed, Committed(1)),
                (&[0, 1, 1, 0], Regressed, Committed(1)),
                (&[0], Interrupted, Armed),
                (&[0, 1, 1], Interrupted, Durable),
            ]);
            assert_eq!(
                (seen.cases, seen.accepted, seen.expired, seen.cleaned),
                (24, 0, 9, 9)
            );
            assert_eq!(
                (
                    seen.regressed,
                    seen.interrupted,
                    seen.retained,
                    seen.replay_refused
                ),
                (9, 6, 15, 24)
            );
            println!(
                "TIRITH_OBS authorization_drift publication {} {} 0 {} {} {} {} {} {}",
                seen.cases,
                seen.accepted,
                seen.expired,
                seen.cleaned,
                seen.regressed,
                seen.interrupted,
                seen.retained,
                seen.replay_refused
            );
        }
    }

    fn allowed(challenge: &ShellVerificationChallenge) {
        assert_eq!(
            observe_shell_verification_hook(&challenge.allowed_command, CHANNEL, Some(LOADED))
                .unwrap(),
            ShellVerificationHookDecision::ContinueProbe
        );
        let observation = execute_shell_verification_probe(
            &challenge.id,
            ShellVerificationProbe::Allowed,
            CHANNEL,
            LOADED,
        )
        .unwrap();
        assert_eq!(observation.status, ShellVerificationStatus::Pending);
    }

    fn completed_proof(
        configs: &[PathBuf],
    ) -> (ShellVerificationChallenge, ShellVerificationProof) {
        let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
        allowed(&challenge);
        assert_eq!(
            observe_shell_verification_hook(&challenge.blocked_command, CHANNEL, Some(LOADED))
                .unwrap(),
            ShellVerificationHookDecision::ForceDiagnosticBlock,
        );
        observe_shell_verification_hook(&challenge.status_command, CHANNEL, Some(LOADED)).unwrap();
        let proof =
            finish_shell_verification_authenticated(&challenge.id, CHANNEL, LOADED).unwrap();
        (challenge, proof)
    }

    #[test]
    fn canonical_projection_consumes_fresh_authority_without_renewing_observation() {
        fixture(|_, configs, _, _| {
            let (challenge, proof) = completed_proof(configs);
            let first = proof.into_current_observation();
            assert_eq!(first.status, ShellVerificationStatus::ObservedBlocking);
            observe_shell_verification_hook(&challenge.status_command, CHANNEL, Some(LOADED))
                .unwrap();
            let next = finish_shell_verification_authenticated(&challenge.id, CHANNEL, LOADED)
                .unwrap()
                .into_current_observation();
            assert_eq!(next.status, ShellVerificationStatus::ObservedBlocking);
            assert_eq!(next.observed_unix_ms, first.observed_unix_ms);
            assert_eq!(next.expires_unix_ms, first.expires_unix_ms);
            // The saved report cannot stand in for another native status event.
            let replay = finish_shell_verification_authenticated(&challenge.id, CHANNEL, LOADED)
                .unwrap()
                .into_current_observation();
            assert_eq!(replay.status, ShellVerificationStatus::Failed);
        });
    }

    #[test]
    fn projection_revalidates_policy_configuration_cwd_and_loaded_binding_after_capture() {
        for change in ["policy", "configuration", "cwd", "loaded", "record"] {
            fixture(|root, configs, _, guard| {
                let (_, mut proof) = completed_proof(configs);
                match change {
                    "policy" => std::fs::write(
                        root.join("config/tirith/policy.yaml"),
                        "strict_warn: true\n",
                    )
                    .unwrap(),
                    "configuration" => {
                        std::fs::write(&configs[0], "# changed during status capture\n").unwrap()
                    }
                    "cwd" => {
                        std::fs::create_dir(root.join("other-cwd")).unwrap();
                        guard.set_cwd(root.join("other-cwd")).unwrap();
                    }
                    // Core owns this binding; production callers cannot replace it.
                    "loaded" => proof.binding.loaded_hook_state = OTHER.into(),
                    "record" => {
                        start_shell_verification(CHANNEL, configs, LOADED).unwrap();
                    }
                    _ => unreachable!(),
                }
                assert_eq!(
                    proof.into_current_observation().status,
                    ShellVerificationStatus::Stale,
                    "{change}"
                );
            });
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn configuration_generation_drift_requires_a_new_authenticated_observation() {
        use std::os::unix::fs::MetadataExt as _;

        for change in ["replaced", "removed", "appeared"] {
            fixture(|root, configs, secret, guard| {
                guard.set_env("TIRITH_OFFLINE", "1");
                let hook = &configs[0];
                let optional = root.join("optional.zsh");
                let inputs = [hook.clone(), optional.clone()];
                let (challenge, proof) = completed_proof(&inputs);
                assert_eq!(
                    proof.observation.status,
                    ShellVerificationStatus::ObservedBlocking
                );
                let observed = proof.observation.observed_unix_ms.unwrap();
                let snapshot = || {
                    let store = VerificationStore::open(secret).unwrap();
                    let inode = std::fs::symlink_metadata(&store.path).unwrap().ino();
                    let bytes = store.file.read_capped(VERIFICATION_FILE_CAP).unwrap();
                    (inode, bytes)
                };
                let before = snapshot();
                match change {
                    "replaced" => {
                        // Same path, bytes and loaded helper, different file generation.
                        let old = std::fs::metadata(hook).unwrap().ino();
                        let copy = root.join("replacement.zsh");
                        std::fs::copy(hook, &copy).unwrap();
                        std::fs::rename(copy, hook).unwrap();
                        assert_ne!(std::fs::metadata(hook).unwrap().ino(), old);
                    }
                    "removed" => std::fs::remove_file(hook).unwrap(),
                    "appeared" => std::fs::write(optional, b"# inert\n").unwrap(),
                    _ => unreachable!(),
                }
                let report = proof.into_current_observation();
                assert_eq!(report.status, ShellVerificationStatus::Stale, "{change}");
                assert_eq!(report.observed_unix_ms, Some(observed));
                assert_eq!(report.expires_unix_ms, challenge.expires_unix_ms);
                assert!(observe_shell_verification_hook(
                    &challenge.status_command,
                    CHANNEL,
                    Some(LOADED)
                )
                .is_err_and(|error| error == "caller-shell verification context changed"));
                assert_eq!(
                    finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                        .unwrap()
                        .status,
                    ShellVerificationStatus::Stale
                );
                assert!(snapshot() == before, "stale evidence was rewritten");
                let (next, fresh) = completed_proof(&inputs);
                assert!(next.id != challenge.id);
                assert_eq!(
                    fresh.into_current_observation().status,
                    ShellVerificationStatus::ObservedBlocking
                );
            });
        }
    }

    #[test]
    fn projection_revalidates_live_capability_and_refuses_retained_or_foreign_process_proofs() {
        for change in ["secret", "parent", "family", "issuer", "elapsed"] {
            fixture(|_, configs, _, guard| {
                let (_, mut proof) = completed_proof(configs);
                match change {
                    "secret" => guard.set_env("_TIRITH_RECEIPT_INSTANCE", OTHER),
                    "parent" => {
                        guard.set_env("_TIRITH_RECEIPT_SHELL_PID", std::process::id().to_string())
                    }
                    "family" => guard.set_env("_TIRITH_RECEIPT_FAMILY", "fish"),
                    // These private-field changes exercise failure predicates
                    // without a fork or sleeping in the shared native test process.
                    "issuer" => proof.binding.issuer_pid = 0,
                    "elapsed" => {
                        proof.binding.issued_at = std::time::Instant::now() - PROJECTION_TTL
                    }
                    _ => unreachable!(),
                }
                assert_eq!(
                    proof.into_current_observation().status,
                    ShellVerificationStatus::Stale,
                    "{change}"
                );
            });
        }
    }

    #[test]
    fn expired_projection_never_renews_a_saved_success() {
        fixture(|_, configs, secret, _| {
            let (_, mut proof) = completed_proof(configs);
            let now = unix_time_ms().unwrap();
            {
                let store = VerificationStore::open(secret).unwrap();
                let mut record = store.load(secret, now).unwrap().unwrap();
                record.created_unix_ms = now - VERIFICATION_TTL_MS - 2;
                record.expires_unix_ms = now - 2;
                record.observed_unix_ms = Some(record.created_unix_ms + 1);
                store.publish(&mut record, secret).unwrap();
                proof.observation = record.observation(ShellVerificationStatus::ObservedBlocking);
                proof.binding.record_seal = record.seal;
            }
            let expired = proof.into_current_observation();
            assert_eq!(expired.status, ShellVerificationStatus::Expired);
            assert!(expired.expires_unix_ms < now);
        });
    }

    #[test]
    fn committed_receipt_and_ack_are_not_verification_body_events() {
        fixture(|_, configs, secret, _| {
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            let command = &challenge.allowed_command;
            let session = crate::session::resolve_session_id();
            let prepare = || {
                prepare_execution(
                    &Verdict::allow_fast(3, Default::default()),
                    &Policy::default(),
                    command,
                    &session,
                    CallerContext::Cli,
                    ShellType::Posix,
                    DEFAULT_DRAFT_TTL,
                    DEFAULT_GATE_LOCK_TIMEOUT,
                )
                .unwrap()
            };
            let record = || {
                VerificationStore::open(secret)
                    .unwrap()
                    .load(secret, unix_time_ms().unwrap())
                    .unwrap()
                    .unwrap()
            };
            let preflight = prepare();
            assert_eq!(preflight.verdict.action, Action::Allow);
            assert_eq!(record().phase, Phase::Challenged);
            assert_eq!(
                observe_shell_verification_hook(command, CHANNEL, Some(LOADED)).unwrap(),
                ShellVerificationHookDecision::ContinueProbe
            );
            let token =
                create_shell_execution_receipt(&preflight, CHANNEL, true, false, DEFAULT_DRAFT_TTL)
                    .unwrap();
            arm_shell_execution_receipt(&token, CHANNEL, None, false).unwrap();
            let before = record();
            assert_eq!(before.phase, Phase::AllowChecked);
            let outcome = consume_shell_execution_receipt(
                &token,
                CHANNEL,
                command,
                prepare(),
                DEFAULT_GATE_LOCK_TIMEOUT,
            )
            .unwrap();
            assert_eq!(outcome, PromotionOutcome::Committed { generation: 1 });
            acknowledge_shell_execution_receipt(&token, CHANNEL).unwrap();
            assert!(
                reconcile_shell_execution_receipt(&token, CHANNEL, DEFAULT_GATE_LOCK_TIMEOUT)
                    .unwrap()
            );
            let after = record();
            assert_eq!(after.seal, before.seal);
            assert_eq!(after.allowed_executions, 0);
            assert_eq!(after.observed_unix_ms, None);
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                    .unwrap()
                    .status,
                ShellVerificationStatus::Pending
            );

            execute_shell_verification_probe(
                &challenge.id,
                ShellVerificationProbe::Allowed,
                CHANNEL,
                LOADED,
            )
            .unwrap();
            assert_eq!(record().allowed_executions, 1);
            assert_eq!(
                observe_shell_verification_hook(&challenge.blocked_command, CHANNEL, Some(LOADED))
                    .unwrap(),
                ShellVerificationHookDecision::ForceDiagnosticBlock
            );
            observe_shell_verification_hook(&challenge.status_command, CHANNEL, Some(LOADED))
                .unwrap();
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                    .unwrap()
                    .status,
                ShellVerificationStatus::ObservedBlocking
            );
        });
    }

    #[test]
    fn projection_rejects_clock_rollback_and_invalid_time_without_renewing_the_proof() {
        use ShellVerificationStatus::{Expired, ObservedBlocking, Stale};

        fixture(|_, configs, secret, _| {
            for (case, expected) in [
                ("invalid", Stale),
                ("rollback", Stale),
                ("before", ObservedBlocking),
                ("equal", Expired),
                ("after", Expired),
            ] {
                let (challenge, proof) = completed_proof(configs);
                let observed = proof.observation.observed_unix_ms.unwrap();
                let seal = proof.binding.record_seal.clone();
                let expiry = challenge.expires_unix_ms;
                let time = match case {
                    "invalid" => Err(()),
                    "rollback" => Ok(observed - 1),
                    "before" => Ok(expiry - 1),
                    "equal" => Ok(expiry),
                    "after" => Ok(expiry + 1),
                    _ => unreachable!(),
                };
                let report =
                    test_io::scoped(&test_io::CLOCK, time, || proof.into_current_observation());
                assert_eq!(report.status, expected, "{case}");
                assert_eq!(report.observed_unix_ms, Some(observed));
                assert_eq!(report.expires_unix_ms, expiry);
                let record = VerificationStore::open(secret)
                    .unwrap()
                    .load(secret, unix_time_ms().unwrap())
                    .unwrap()
                    .unwrap();
                assert_eq!(record.seal, seal);
            }
        });
    }

    #[test]
    fn authenticated_sequence_requires_actual_body_then_later_status_observation() {
        fixture(|_, configs, _, _| {
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            allowed(&challenge);
            assert_eq!(
                observe_shell_verification_hook(&challenge.blocked_command, CHANNEL, Some(LOADED))
                    .unwrap(),
                ShellVerificationHookDecision::ForceDiagnosticBlock
            );
            // Merely asking core for status cannot manufacture a later hook.
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                    .unwrap()
                    .status,
                ShellVerificationStatus::Pending
            );
            observe_shell_verification_hook(&challenge.status_command, CHANNEL, Some(LOADED))
                .unwrap();
            let observed = finish_shell_verification(&challenge.id, CHANNEL, LOADED).unwrap();
            assert_eq!(observed.status, ShellVerificationStatus::ObservedBlocking);
            assert!(observed.observed_unix_ms.is_some());
            assert_eq!(observed.scope, "current_shell_only");
            let old_timestamp = observed.observed_unix_ms;
            observe_shell_verification_hook(&challenge.status_command, CHANNEL, Some(LOADED))
                .unwrap();
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                    .unwrap()
                    .observed_unix_ms,
                old_timestamp
            );
        });
    }

    #[test]
    fn repeated_status_requires_a_new_hook_even_with_unchanged_loaded_digest() {
        fixture(|_, configs, _, _| {
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            allowed(&challenge);
            observe_shell_verification_hook(&challenge.blocked_command, CHANNEL, Some(LOADED))
                .unwrap();
            observe_shell_verification_hook(&challenge.status_command, CHANNEL, Some(LOADED))
                .unwrap();
            let first = finish_shell_verification(&challenge.id, CHANNEL, LOADED).unwrap();
            assert_eq!(first.status, ShellVerificationStatus::ObservedBlocking);

            // A same-line hook removal can defeat a stale native trap sample.
            // The unchanged function digest is insufficient without another
            // actual status-hook event before the helper body.
            let repeated = finish_shell_verification(&challenge.id, CHANNEL, LOADED).unwrap();
            assert_eq!(repeated.status, ShellVerificationStatus::Failed);
            assert_eq!(repeated.observed_unix_ms, first.observed_unix_ms);
            observe_shell_verification_hook(&challenge.status_command, CHANNEL, Some(LOADED))
                .unwrap();
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                    .unwrap()
                    .status,
                ShellVerificationStatus::Failed
            );
        });
    }

    #[test]
    fn check_only_out_of_order_duplicate_and_executed_block_probes_never_attest() {
        fixture(|_, configs, _, _| {
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            observe_shell_verification_hook(&challenge.allowed_command, CHANNEL, Some(LOADED))
                .unwrap();
            assert_eq!(
                observe_shell_verification_hook(&challenge.blocked_command, CHANNEL, Some(LOADED))
                    .unwrap(),
                ShellVerificationHookDecision::ContinueProbe
            );
            observe_shell_verification_hook(&challenge.status_command, CHANNEL, Some(LOADED))
                .unwrap();
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                    .unwrap()
                    .status,
                ShellVerificationStatus::Failed
            );
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            allowed(&challenge);
            assert_eq!(
                execute_shell_verification_probe(
                    &challenge.id,
                    ShellVerificationProbe::Allowed,
                    CHANNEL,
                    LOADED
                )
                .unwrap()
                .status,
                ShellVerificationStatus::Failed
            );
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            allowed(&challenge);
            observe_shell_verification_hook(&challenge.blocked_command, CHANNEL, Some(LOADED))
                .unwrap();
            assert_eq!(
                execute_shell_verification_probe(
                    &challenge.id,
                    ShellVerificationProbe::Blocked,
                    CHANNEL,
                    LOADED
                )
                .unwrap()
                .status,
                ShellVerificationStatus::Failed
            );
            observe_shell_verification_hook(&challenge.status_command, CHANNEL, Some(LOADED))
                .unwrap();
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                    .unwrap()
                    .status,
                ShellVerificationStatus::Failed
            );
        });
    }

    #[test]
    fn policy_disk_hook_loaded_hook_and_cwd_drift_invalidate_observations() {
        fixture(|root, configs, secret, guard| {
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            allowed(&challenge);
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, OTHER)
                    .unwrap()
                    .status,
                ShellVerificationStatus::Stale
            );
            std::fs::write(&configs[0], "# changed hook\n").unwrap();
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                    .unwrap()
                    .status,
                ShellVerificationStatus::Stale
            );
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            std::fs::write(
                root.join("config/tirith/policy.yaml"),
                "strict_warn: true\n",
            )
            .unwrap();
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                    .unwrap()
                    .status,
                ShellVerificationStatus::Stale
            );
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            let record = VerificationStore::open(secret)
                .unwrap()
                .load(secret, unix_time_ms().unwrap())
                .unwrap()
                .unwrap();
            std::fs::create_dir(root.join("other-cwd")).unwrap();
            guard.set_cwd(root.join("other-cwd")).unwrap();
            // Prove the verification's own cwd witness independently of the
            // earlier capability gate. In a fixture without a shell-exported
            // session ID, the existing fallback session also changes with cwd.
            assert_eq!(
                context_status(&record, secret, Some(LOADED), unix_time_ms().unwrap()).unwrap(),
                Some(ShellVerificationStatus::Stale)
            );
            match finish_shell_verification(&challenge.id, CHANNEL, LOADED) {
                Ok(observation) => assert_eq!(observation.status, ShellVerificationStatus::Stale),
                Err(error) => assert_eq!(
                    error,
                    "shell hook capability belongs to a different session"
                ),
            }
        });
    }

    #[test]
    fn matched_hook_checks_require_the_actual_loaded_helper_fingerprint() {
        fixture(|_, configs, _, _| {
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            assert!(
                observe_shell_verification_hook(&challenge.allowed_command, CHANNEL, None).is_err()
            );
            allowed(&challenge);
            assert!(observe_shell_verification_hook(
                &challenge.blocked_command,
                CHANNEL,
                Some(OTHER)
            )
            .is_err());
            // A body/status fingerprint restored later cannot turn that failed
            // check into an observed diagnostic block.
            observe_shell_verification_hook(&challenge.status_command, CHANNEL, Some(LOADED))
                .unwrap();
            assert_eq!(
                finish_shell_verification(&challenge.id, CHANNEL, LOADED)
                    .unwrap()
                    .status,
                ShellVerificationStatus::Pending
            );
            assert_eq!(
                observe_shell_verification_hook("echo ordinary", CHANNEL, None).unwrap(),
                ShellVerificationHookDecision::NotProbe
            );
        });
    }

    #[test]
    fn inherited_marker_wrong_process_family_and_forged_persisted_state_refuse() {
        fixture(|_, configs, secret, guard| {
            guard.set_env("_TIRITH_RECEIPT_INSTANCE", OTHER);
            assert!(start_shell_verification(CHANNEL, configs, LOADED).is_err());
            guard.set_env("_TIRITH_RECEIPT_INSTANCE", secret);
            guard.set_env("_TIRITH_RECEIPT_SHELL_PID", std::process::id().to_string());
            assert!(start_shell_verification(CHANNEL, configs, LOADED).is_err());
            guard.set_env(
                "_TIRITH_RECEIPT_SHELL_PID",
                (unsafe { libc::getppid() } as u32).to_string(),
            );
            assert!(start_shell_verification(ShellReceiptChannel::Fish, configs, LOADED).is_err());
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            {
                let store = VerificationStore::open(secret).unwrap();
                let bytes = store.file.read_capped(VERIFICATION_FILE_CAP).unwrap();
                let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                value["phase"] = "verified".into();
                value["allowed_executions"] = 1.into();
                value["observed_unix_ms"] = unix_time_ms().unwrap().into();
                store
                    .file
                    .write_atomic_if_observed(&serde_json::to_vec(&value).unwrap(), true)
                    .unwrap();
            }
            assert!(finish_shell_verification(&challenge.id, CHANNEL, LOADED).is_err());
        });
    }

    #[test]
    fn expired_evidence_never_refreshes_and_private_bindings_do_not_enter_output() {
        fixture(|_, configs, secret, _| {
            let challenge = start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            {
                let store = VerificationStore::open(secret).unwrap();
                let now = unix_time_ms().unwrap();
                let mut record = store.load(secret, now).unwrap().unwrap();
                record.created_unix_ms = now - VERIFICATION_TTL_MS - 1;
                record.expires_unix_ms = now - 1;
                store.publish(&mut record, secret).unwrap();
            }
            let observation = finish_shell_verification(&challenge.id, CHANNEL, LOADED).unwrap();
            assert_eq!(observation.status, ShellVerificationStatus::Expired);
            let output = serde_json::to_string(&observation).unwrap();
            for private in [
                secret,
                LOADED,
                configs[0].to_str().unwrap(),
                "policy_guard",
                "cwd_binding",
                "hook_binding",
            ] {
                assert!(!output.contains(private));
            }
        });
    }

    #[test]
    fn linked_or_oversized_configuration_and_unsupported_channels_refuse() {
        fixture(|root, configs, _, _| {
            assert!(
                start_shell_verification(ShellReceiptChannel::PowerShell, configs, LOADED).is_err()
            );
            assert!(start_shell_verification(CHANNEL, &[], LOADED).is_err());
            let link = root.join("linked-hook");
            std::os::unix::fs::symlink(&configs[0], &link).unwrap();
            assert!(start_shell_verification(CHANNEL, &[link], LOADED).is_err());
            std::fs::write(&configs[0], vec![b'x'; MAX_CONFIG_BYTES as usize + 1]).unwrap();
            assert!(start_shell_verification(CHANNEL, configs, LOADED).is_err());
        });
    }

    #[test]
    fn manual_record_retains_legacy_seal_bytes() {
        fixture(|_, configs, secret, _| {
            start_shell_verification(CHANNEL, configs, LOADED).unwrap();
            let store = VerificationStore::open(secret).unwrap();
            let record = store
                .load(secret, unix_time_ms().unwrap())
                .unwrap()
                .unwrap();
            let mut value = serde_json::to_value(&record).unwrap();
            assert!(value.get("automatic").is_none());
            value["seal"] = serde_json::Value::Null;
            assert_eq!(
                record.seal,
                secret_seal(secret, "tirith-caller-shell-verification-v1", &value)
            );
        });
    }
}
