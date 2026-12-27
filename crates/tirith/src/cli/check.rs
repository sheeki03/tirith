use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::HashMap;
use std::io::{IsTerminal, Write as _};
use std::path::Path;
use std::time::Duration;

#[cfg(unix)]
use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::os::fd::{AsRawFd as _, FromRawFd as _, RawFd};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
#[cfg(unix)]
use std::sync::{Mutex, MutexGuard, OnceLock};
#[cfg(unix)]
use std::time::Instant;

use crate::cli::last_trigger;
use tirith_core::engine::{self, AnalysisContext};
use tirith_core::escalation::CallerContext;
use tirith_core::execution_state::{
    self, PreparedExecution, ShellApprovalOutcome, ShellReceiptChannel, ShellReceiptContext,
};
use tirith_core::extract::ScanContext;
use tirith_core::output;
use tirith_core::threatdb_api::{RuntimeThreatMode, RuntimeThreatNetwork};
use tirith_core::tokenize::ShellType;
use tirith_core::verdict::{action_from_findings, Action, Verdict};

fn finding_display_targets(
    finding: &tirith_core::verdict::Finding,
    urls: &[tirith_core::extract::ExtractedUrl],
) -> impl Iterator<Item = Option<String>> {
    let domains = tirith_core::session_warnings::extract_domains_from_evidence_with_urls(
        &finding.evidence,
        urls,
    );
    // A domainless warning still has a single rule-wide cooldown.
    let unscoped = domains.is_empty().then_some(None);
    domains.into_iter().map(Some).chain(unscoped)
}

/// W6: borrow the enforcement verdict for human output unless repeated warnings
/// actually need to be hidden. Only the human renderer sees the filtered copy;
/// decisions, interactions, JSON, audit and session accounting use `effective`.
///
/// Suppression NEVER touches a finding that drives a block: a finding is a
/// candidate only when, classified ALONE, it maps to [`Action::Warn`] /
/// [`Action::WarnAck`] (i.e. Medium / Low severity). High / Critical (Block) and
/// Info (Allow) findings are always kept. For each DISTINCT `(rule_id, target)`
/// pair among the candidates, [`tirith_core::session_warnings::suppress_check`] is
/// called EXACTLY once (it mutates session cooldown state and, on a suppressed
/// hit, emits the `finding_suppressed` audit rollup so a collapsed warning is
/// never dropped silently).
fn build_display_verdict<'a>(
    effective: &'a Verdict,
    session_id: &str,
    command: &str,
    shell: ShellType,
) -> (Cow<'a, Verdict>, usize) {
    // Even a block escalated from warnings must show everything and must
    // neither start nor consume a cooldown.
    if !matches!(effective.action, Action::Warn | Action::WarnAck) {
        return (Cow::Borrowed(effective), 0);
    }

    let urls = LazyCell::new(|| tirith_core::extract::extract_urls(command, shell));
    let mut checks = (effective.findings.len() > 1).then(HashMap::new);
    let mut hidden = Vec::new();
    for (index, finding) in effective.findings.iter().enumerate() {
        if !matches!(
            action_from_findings(std::slice::from_ref(finding)),
            Action::Warn | Action::WarnAck
        ) {
            continue;
        }
        // Each skill is a new question, and a question needs its reason.
        if tirith_core::skills::asks(finding) {
            continue;
        }

        // Only URL evidence needs the command's client-specific interpretations.
        let contextual_urls = if finding
            .evidence
            .iter()
            .any(|e| matches!(e, tirith_core::verdict::Evidence::Url { .. }))
        {
            urls.as_slice()
        } else {
            &[]
        };
        let rule = LazyCell::new(|| finding.rule_id.to_string());
        let check = |target: Option<&str>| {
            tirith_core::session_warnings::suppress_check(
                session_id,
                rule.as_str(),
                target,
                tirith_core::suppression::DEFAULT_COOLDOWN_SECS,
            )
        };
        // Never short-circuit: each distinct authority must be observed even
        // when a fresh one already makes this finding visible. Domains within
        // one finding are distinct, so a lone finding needs no lookup table.
        let mut suppressed = true;
        for target in finding_display_targets(finding, contextual_urls) {
            suppressed &= if let Some(checks) = &mut checks {
                *checks
                    .entry((finding.rule_id, target))
                    .or_insert_with_key(|(_, target)| check(target.as_deref()))
            } else {
                check(target.as_deref())
            };
        }
        if suppressed {
            hidden.push(index);
        }
    }

    if hidden.is_empty() {
        return (Cow::Borrowed(effective), 0);
    }
    let mut display = effective.clone();
    let mut omitted = hidden.iter().copied().peekable();
    let mut index = 0;
    display.findings.retain(|_| {
        let keep = omitted.next_if_eq(&index).is_none();
        index += 1;
        keep
    });
    (Cow::Owned(display), hidden.len())
}

/// Keep the policy acquisition boundary and provider mode in lockstep for
/// the whole synchronous operation, including preparation of a receipt.
fn with_check_network<T>(offline: bool, check: impl FnOnce(RuntimeThreatNetwork) -> T) -> T {
    let offline = offline || crate::cli::offline_env_active();
    let network = if offline {
        RuntimeThreatNetwork::CacheOnly
    } else {
        RuntimeThreatNetwork::Online
    };
    tirith_core::policy::with_check_offline(offline, || check(network))
}

pub(crate) struct Request {
    pub cmd: String,
    pub shell_type: ShellType,
    pub json_schema: Option<u8>,
    pub interactive: Option<bool>,
    pub interactive_comments: bool,
    pub approval_check: bool,
    pub execution_receipt: Option<ShellReceiptChannel>,
    pub strict_warn: bool,
    pub no_daemon: bool,
    pub warn_only: bool,
    pub defer: bool,
    pub offline: bool,
    pub suggest_safe_command: bool,
    pub card: Option<String>,
}

impl Request {
    /// Local preflight shared by `commands check` and native agent hooks.
    pub(super) fn local(cmd: String, shell_type: ShellType, json_schema: Option<u8>) -> Self {
        Self {
            cmd,
            shell_type,
            json_schema,
            interactive: None,
            interactive_comments: true,
            approval_check: false,
            execution_receipt: None,
            strict_warn: false,
            no_daemon: true,
            warn_only: false,
            defer: false,
            offline: false,
            suggest_safe_command: false,
            card: None,
        }
    }

    pub(crate) fn run(self) -> i32 {
        self.dispatch(None)
    }

    fn dispatch(self, hook: Option<AgentHook<'_>>) -> i32 {
        with_check_network(self.offline, |network| run_inner(self, network, hook))
    }
}

struct AgentHook<'a> {
    origin: tirith_core::agent_origin::AgentOrigin,
    response: &'a mut Vec<u8>,
    observe: &'a dyn Fn(&Verdict, bool),
}

/// The same non-interactive POSIX preflight as `check --json --no-daemon
/// --offline`. The host gets neither the command nor the checker's full JSON.
/// Publish obligations before session I/O, audit, presentation and deferral:
/// a timeout there must not turn an established refusal into an error fallback.
pub(super) fn agent_preflight(
    cmd: String,
    json_schema: u8,
    origin: tirith_core::agent_origin::AgentOrigin,
    observe: &dyn Fn(&Verdict, bool),
) -> (i32, Vec<u8>) {
    let request = Request {
        interactive: Some(false),
        offline: true,
        ..Request::local(cmd, ShellType::Posix, Some(json_schema))
    };
    let mut response = Vec::new();
    let status = request.dispatch(Some(AgentHook {
        origin,
        response: &mut response,
        observe,
    }));
    (status, response)
}

fn run_inner(request: Request, network: RuntimeThreatNetwork, hook: Option<AgentHook<'_>>) -> i32 {
    let Request {
        mut cmd,
        shell_type,
        json_schema,
        interactive,
        interactive_comments,
        approval_check,
        execution_receipt,
        strict_warn,
        no_daemon,
        warn_only,
        defer,
        suggest_safe_command,
        card,
        ..
    } = request;
    let _policy_diagnostic_capture = tirith_core::policy::PolicyDiagnosticCapture::start();
    let json = json_schema.is_some();
    let offline = network == RuntimeThreatNetwork::CacheOnly;
    // `--offline` covers the audit upload too: the entry is queued and a later
    // online run uploads it.
    tirith_core::audit_upload::set_offline(offline);
    // When clap left the positional empty and this is NOT the `--approval-check`
    // path (which has its own no-input contract below), accept the command from
    // piped stdin so `echo 'curl x | bash' | tirith check` works. Only read when
    // stdin is NOT a terminal, so an interactive `tirith check` with no argv still
    // returns silently rather than blocking on a TTY. Mirrors paste.rs's 1 MiB cap.
    if cmd.trim().is_empty() && !approval_check && !std::io::stdin().is_terminal() {
        match crate::cli::read_stdin_capped(1024 * 1024) {
            Ok(bytes) => {
                cmd = String::from_utf8(bytes)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
            }
            Err(e) => {
                // Fail CLOSED: an unreadable or OVER-LIMIT stream must never fall
                // through to a clean "no issues" verdict on a truncated command.
                eprintln!("tirith: cannot analyze piped input: {e}");
                return 1;
            }
        }
    }

    if cmd.trim().is_empty() {
        if approval_check && execution_receipt.is_none() {
            match tirith_core::approval::write_no_approval_file() {
                Ok(path) => {
                    println!("{}", path.display());
                    return 0;
                }
                Err(e) => {
                    eprintln!("tirith: failed to write approval file: {e}");
                    return 1;
                }
            }
        }
        if execution_receipt.is_some() {
            receipt_diagnostic(format_args!(
                "shell execution receipt command is empty; command blocked"
            ));
            return 1;
        }
        return 0;
    }

    if let Some(channel) = execution_receipt {
        match super::shell_verification::observe_check(&cmd, channel) {
            Ok(execution_state::ShellVerificationHookDecision::ForceDiagnosticBlock) => {
                receipt_diagnostic(format_args!(
                    "diagnostic command blocked; its inert body must not execute"
                ));
                return 1;
            }
            Ok(_) => {} // Allowed/status probes retain ordinary policy and receipts.
            Err(error) => {
                receipt_diagnostic(format_args!(
                    "shell verification check failed; command blocked: {error}"
                ));
                return 1;
            }
        }
    }

    let interactive = interactive.unwrap_or_else(|| match std::env::var("TIRITH_INTERACTIVE") {
        Ok(val) => val == "1",
        Err(_) => is_terminal::is_terminal(std::io::stderr()),
    });

    let cwd = shell_directory();

    // Check TIRITH=0 bypass early so it works regardless of daemon/local path.
    let bypass_requested = std::env::var("TIRITH")
        .ok()
        .map(|v| v == "0")
        .unwrap_or(false);

    // Must run before any early return so hooks calling `--approval-check` still
    // trigger updates. `--offline`/`TIRITH_OFFLINE` makes this a guaranteed no-op.
    crate::cli::threatdb_cmd::maybe_background_update(offline);
    // Same contract for an enrolled team policy cache: a detached, rate-limited
    // sync child; this command never waits for the team server.
    crate::cli::team_enrollment::maybe_background_refresh(offline);

    let agent = hook.is_some();
    let session_id =
        tirith_core::session::resolve_session_id_for_origin(hook.as_ref().map(|h| &h.origin));

    // M4 item 8: best-effort origin attribution, stamped on the verdict so
    // post-processing and audit agree. Consulted via `apply_agent_rules` against
    // `agent_rules.deny`. NOTE: the `TIRITH=0` bypass branch below skips
    // `post_process_verdict`, so `agent_rules.deny` does not enforce under bypass.
    let (origin, hook_response, observe) = match hook {
        Some(hook) => (hook.origin, Some(hook.response), Some(hook.observe)),
        None => (
            tirith_core::agent_origin::resolve_cli_origin(interactive),
            None,
            None,
        ),
    };

    // M11 ch1 — a `--card <path>` sidecar is daemon-unsupported (v1), so it forces
    // the local analysis path just like `--no-daemon`. Safe-command suggestions
    // also force local analysis: candidate verification must reuse the exact
    // policy snapshot returned with the original verdict, never combine a daemon
    // verdict with a separately discovered client policy.
    let delegated = if !approval_check && !no_daemon && card.is_none() && !suggest_safe_command {
        let shell_name = match shell_type {
            ShellType::Posix => "posix",
            ShellType::Fish => "fish",
            ShellType::PowerShell => "powershell",
            ShellType::Cmd => "cmd",
        };
        super::daemon::try_daemon_check(
            &cmd,
            shell_name,
            cwd.as_deref(),
            interactive,
            interactive_comments,
            offline,
        )
        // Older daemons ignore a non-default comment reading.
        .filter(|resp| interactive_comments || resp.interactive_comments_read)
        .and_then(|resp| {
            let Some(findings) = resp.raw_findings else {
                eprintln!(
                    "tirith: daemon does not support raw findings — falling back to local analysis"
                );
                return None;
            };
            Some(Verdict {
                action: resp
                    .raw_action
                    .as_deref()
                    .and_then(parse_action)
                    .unwrap_or(resp.action),
                findings,
                tier_reached: resp.tier_reached,
                bypass_requested,
                bypass_honored: resp.bypass_honored,
                bypass_available: resp.bypass_available,
                interactive_detected: interactive,
                policy_path_used: resp.policy_path_used,
                timings_ms: resp.timings_ms,
                urls_extracted_count: resp.urls_extracted_count,
                requires_approval: resp.requires_approval,
                approval_timeout_secs: resp.approval_timeout_secs,
                approval_fallback: resp.approval_fallback,
                approval_rule: resp.approval_rule,
                approval_description: resp.approval_description,
                escalation_reason: None,
                agent_origin: None,
                manifest_allowed_match: resp.manifest_allowed_match,
            })
        })
    } else {
        None
    };

    // Only local analysis needs a context. Keep it for enrichment and verified
    // suggestions, moving the input, cwd and card into it just once.
    let context;
    let (mut raw_verdict, mut policy);
    let (cmd, cwd, local) = if let Some(verdict) = delegated {
        raw_verdict = verdict;
        policy = tirith_core::policy::Policy::discover(cwd.as_deref());
        (cmd.as_str(), cwd.as_deref(), None)
    } else {
        context = AnalysisContext {
            input: cmd,
            shell: shell_type,
            scan_context: ScanContext::Exec,
            raw_bytes: None,
            interactive,
            cwd,
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: card,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::Unread,
            python_inspect_inherited: engine::python_inspect_env_active(),
            cdpath_inherited: engine::cdpath_env_active(),
            interactive_comments,
        };
        (raw_verdict, policy) = if execution_receipt.is_some() {
            // Receipts freeze every effective overlay even for a tier-1 Allow.
            engine::analyze_force_full_returning_policy(&context)
        } else {
            engine::analyze_returning_policy(&context)
        };
        (
            context.input.as_str(),
            context.cwd.as_deref(),
            Some(&context),
        )
    };

    let refused_delegation = local.is_none() && policy.effective_unavailable();
    // A daemon may have a different policy root. Retain its evidence and
    // attribution, but never persist a command under another authority's DLP.
    let withhold_delegated =
        local.is_none() && (refused_delegation || raw_verdict.policy_path_used != policy.path);
    let recorded_cmd = if agent {
        "[agent command withheld]"
    } else if withhold_delegated {
        "[command withheld]"
    } else {
        cmd
    };

    if refused_delegation {
        // The server may predate a migration refusal or lack the caller's
        // offline policy settings. Enforce the local all-input refusal rule
        // from this exact snapshot, without fetching or granting a bypass
        // on a second discovery. No stale server decision fields survive.
        let rules = tirith_core::rules::custom::compile_rules(&policy.custom_rules);
        let findings = tirith_core::rules::custom::check(cmd, ScanContext::Exec, &rules);
        raw_verdict = Verdict {
            action: Action::Block,
            bypass_requested,
            interactive_detected: interactive,
            policy_path_used: policy.path.clone(),
            ..Verdict::from_findings(findings, 3, Default::default())
        };
    }

    // Stamp the resolved origin so every later step sees it; `engine::analyze`
    // does not know the caller's identity by design, the CLI does.
    raw_verdict.agent_origin = Some(origin);
    tirith_core::policy::freeze_captured_policy_dlp_patterns(&policy.dlp_custom_patterns);
    // Invalid custom seed diagnostics are an unconditional policy-health
    // contract. Emit the indexed categorical warning before every honored
    // bypass return, without ever rendering the raw regex/compiler error.
    crate::cli::warn_bad_injection_seeds(&policy);

    let write_json = |verdict: &Verdict,
                      suggestions: Option<&[tirith_core::safe_command::SafeSuggestion]>,
                      recovery: Option<&tirith_core::recovery::RecoveryAdvice>,
                      warn_ack: bool| {
        let mut stdout;
        let writer: &mut dyn std::io::Write = match hook_response {
            Some(response) => response,
            None => {
                stdout = std::io::stdout().lock();
                &mut stdout
            }
        };
        output::write_json_with_recovery(
            verdict,
            &policy.dlp_custom_patterns,
            suggestions,
            recovery,
            warn_ack,
            writer,
        )
    };

    // Bypass path audits and returns without post-processing.
    if raw_verdict.bypass_honored && execution_receipt.is_none() {
        // Best-effort audit: a write failure must not change the exit code.
        let _ = tirith_core::audit::log_preflight_verdict(
            &raw_verdict,
            recorded_cmd,
            &session_id,
            &policy.dlp_custom_patterns,
            None,
        );
        // An honored bypass has no findings. The ordinary human renderer
        // still drains and sanitizes policy diagnostics on stderr, leaving
        // stdout exclusively for the legacy metadata path or JSON below.
        if (approval_check || !json)
            && output::write_human_auto_with_patterns(
                &raw_verdict,
                warn_only,
                &policy.dlp_custom_patterns,
            )
            .is_err()
        {
            eprintln!("tirith: failed to write policy diagnostics");
        }
        // Machine callers require the ordinary channel output for an honored
        // bypass. The approval-check channel (the zshenv guard, legacy shell
        // hooks) expects a no-approval metadata file path on stdout, exactly
        // as for any other non-approval verdict; without it the caller sees
        // missing metadata and blocks the command it was told to allow.
        if approval_check {
            match tirith_core::approval::write_no_approval_file() {
                Ok(path) => println!("{}", path.display()),
                Err(e) => {
                    eprintln!("tirith: failed to write approval file: {e}");
                    return 1;
                }
            }
            return 0;
        }
        // JSON callers (agent adapters, the Hermes plugin) require the
        // ordinary envelope; an honored bypass is `action: allow` with
        // `bypass_honored: true` and no approval requirement.
        if json {
            let empty: [tirith_core::safe_command::SafeSuggestion; 0] = [];
            let recovery = (json_schema == Some(4))
                .then(|| tirith_core::recovery::for_command(&raw_verdict, cmd, shell_type));
            if write_json(
                &raw_verdict,
                suggest_safe_command.then_some(empty.as_slice()),
                recovery.as_ref(),
                false,
            )
            .is_err()
            {
                eprintln!("tirith: failed to write JSON output");
            }
        }
        return 0;
    }

    crate::cli::warn_repo_policy_neutralized(&policy);

    // An honored bypass reaches here only on the receipt path. It skipped
    // analysis, so it also skips the runtime lookups (#284).
    if let Some(ctx) = local.filter(|_| !raw_verdict.bypass_honored) {
        let interactive_comments_reading = ctx.interactive_comments_reading();
        let runtime_findings = tirith_core::threatdb_api::enrich_command_for_policy(
            cmd,
            interactive_comments_reading.as_deref(),
            shell_type,
            &policy,
            RuntimeThreatMode::Inline,
            network,
        );
        if let Some(late) = tirith_core::threatdb_api::LateLookups::after(
            &runtime_findings,
            cmd,
            interactive_comments_reading.as_deref(),
            shell_type,
            &policy.threat_intel,
            network,
        ) {
            crate::cli::late_lookups::start(&late);
        }
        tirith_core::escalation::merge_late_findings(&mut raw_verdict, runtime_findings, &policy);
    }

    let strict = strict_warn || policy.strict_warn;
    let requires_strict_ack = |verdict: &Verdict| verdict.action == Action::Warn && strict;
    let prepared;
    let preflight;
    let (effective, receipt) = if let Some(channel) = execution_receipt {
        // This snapshot belongs to the receipt path. Freeze the effective
        // strictness here; bind the CLI override separately on publication.
        policy.strict_warn = strict;
        prepared = match execution_state::prepare_execution(
            &raw_verdict,
            &policy,
            cmd,
            &session_id,
            CallerContext::Cli,
            shell_type,
            execution_state::DEFAULT_DRAFT_TTL,
            execution_state::DEFAULT_GATE_LOCK_TIMEOUT,
        ) {
            Ok(prepared) => prepared,
            Err(error) => {
                receipt_diagnostic(format_args!(
                    "failed to prepare shell execution receipt: {error}"
                ));
                return 1;
            }
        };
        (prepared.verdict(), Some((channel, &prepared)))
    } else {
        preflight = tirith_core::escalation::post_process_cli_preflight(
            &raw_verdict,
            &policy,
            cmd,
            &session_id,
            shell_type,
            recorded_cmd,
            |verdict| {
                if let Some(observe) = observe {
                    observe(verdict, requires_strict_ack(verdict));
                }
            },
        );
        (&preflight, None)
    };
    // `tirith check` is a preflight/diagnostic boundary: a zero exit only permits
    // the shell or caller to execute later, and this process never observes that
    // outcome. Do not call `record_executed_verdict_events` here.
    let strict_ack = requires_strict_ack(effective);

    // Best-effort audit: a write failure must not change the exit code.
    let _ = tirith_core::audit::log_preflight_verdict(
        effective,
        recorded_cmd,
        &session_id,
        &policy.dlp_custom_patterns,
        Some(&raw_verdict),
    );

    let receipt_token = if let Some((channel, prepared)) = receipt {
        let approval_wait = effective.approval_timeout_secs.unwrap_or(0);
        // Zero means an indefinite approval prompt in the legacy metadata. The
        // durable receipt remains bounded: ten minutes for an indefinite/no
        // timeout interaction, otherwise the frozen timeout plus one minute,
        // capped at the core's one-hour limit.
        let ttl_secs = if approval_wait == 0 {
            10 * 60
        } else {
            approval_wait.saturating_add(60).clamp(5 * 60, 60 * 60)
        };
        match execution_state::create_shell_execution_receipt_with_comment_reading(
            prepared,
            channel,
            interactive,
            interactive_comments,
            strict_warn,
            Duration::from_secs(ttl_secs),
        ) {
            Ok(token) => Some((channel, token)),
            Err(error) => {
                receipt_diagnostic(format_args!(
                    "failed to create shell execution receipt: {error}"
                ));
                return 1;
            }
        }
    } else {
        None
    };

    // Reconstruct ApprovalMetadata from verdict fields set by apply_approval — do
    // NOT re-call check_approval on filtered findings (paranoia filtering may have
    // removed the causal finding).
    if approval_check && execution_receipt.is_none() {
        if effective.requires_approval == Some(true) {
            let meta = tirith_core::approval::ApprovalMetadata {
                requires_approval: true,
                timeout_secs: effective.approval_timeout_secs.unwrap_or(0),
                fallback: effective
                    .approval_fallback
                    .clone()
                    .unwrap_or_else(|| "block".to_string()),
                rule_id: effective
                    .approval_rule
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string()),
                description: effective.approval_description.clone().unwrap_or_default(),
            };
            match tirith_core::approval::write_approval_file(&meta) {
                Ok(path) => {
                    println!("{}", path.display());
                }
                Err(e) => {
                    eprintln!("tirith: failed to write approval file: {e}");
                    return 1;
                }
            }
        } else {
            match tirith_core::approval::write_no_approval_file() {
                Ok(path) => {
                    println!("{}", path.display());
                }
                Err(e) => {
                    eprintln!("tirith: failed to write approval file: {e}");
                    return 1;
                }
            }
        }
    }

    // Agent preflights do not own the CLI's trust target. A withheld CLI
    // trigger must still retire the previous target, even during a checkpoint.
    if !agent && effective.action != Action::Allow {
        if withhold_delegated {
            last_trigger::clear_last_trigger();
        } else {
            last_trigger::write_last_trigger(effective, cmd, &policy.dlp_custom_patterns);
        }
    }

    // Skip auto-checkpoint when non-interactive: checkpoint::create() synchronously
    // traverses the whole cwd (seconds on large dirs) and hooks need fast responses.
    if interactive
        && effective.action != Action::Block
        && (tirith_core::checkpoint::should_auto_checkpoint(cmd)
            || tirith_core::extract::posix_variable_command_literal_view(cmd, shell_type)
                .is_some_and(|view| tirith_core::checkpoint::should_auto_checkpoint(&view)))
    {
        if let Some(cwd_val) = cwd {
            let cwd_owned = cwd_val.to_owned();
            let cmd_owned = recorded_cmd.to_owned();
            // repo-0214: keep the handle — a detached snapshot is killed at
            // process exit, so a destructive command could run with NO usable
            // checkpoint. Joined (bounded) before the command returns.
            let handle = std::thread::spawn(move || {
                if let Err(e) =
                    tirith_core::checkpoint::create(&[cwd_owned.as_str()], Some(&cmd_owned))
                {
                    eprintln!("tirith: auto-checkpoint failed (non-fatal): {e}");
                } else {
                    // Purge old checkpoints to prevent unbounded disk growth.
                    let config = tirith_core::checkpoint::CheckpointConfig::default();
                    if let Err(e) = tirith_core::checkpoint::purge(&config) {
                        eprintln!("tirith: checkpoint purge failed (non-fatal): {e}");
                    }
                }
            });
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while !handle.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            if handle.is_finished() {
                let _ = handle.join();
            } else {
                eprintln!(
                    "tirith: auto-checkpoint did not finish within 60s; the destructive command may proceed without a complete snapshot"
                );
            }
        }
    }

    if should_dispatch_webhooks(offline, &policy.webhooks) {
        tirith_core::webhook::dispatch(
            effective,
            recorded_cmd,
            &policy.webhooks,
            &policy.dlp_custom_patterns,
        );
    }

    // Protocol v3 owns every approval / warning-ack interaction in this process.
    // The shell receives only an already-armed receipt token; it never reports a
    // human decision back to Tirith. Legacy --approval-check callers without an
    // execution receipt keep the temp-file stdout contract below unchanged.
    if let Some((channel, token)) = receipt_token {
        let recovery = tirith_core::recovery::for_command(effective, cmd, shell_type);
        let requires_warn_ack = effective.action == Action::WarnAck || strict_ack;
        return complete_owned_receipt_check(
            effective,
            &session_id,
            &token,
            channel,
            ReceiptCheckOptions {
                requires_warn_ack,
                warn_only,
                command: cmd,
                shell: shell_type,
            },
            &policy.dlp_custom_patterns,
            &recovery,
        );
    }

    if approval_check {
        let recovery = tirith_core::recovery::for_command(effective, cmd, shell_type);
        // W6: collapse repeated Warn/WarnAck findings in the DISPLAY only. The
        // full `effective` verdict above already drove the action, exit code,
        // audit log, ack file, last_trigger, and webhook; only this rendering is
        // filtered. No per-rule cooldown field exists on Policy, so all rules use
        // the default window.
        let (display, suppressed_count) =
            build_display_verdict(effective, &session_id, cmd, shell_type);
        let mut human = output::HumanInvocationWriter::new(
            std::io::stderr().lock(),
            tirith_core::style::use_color_for(tirith_core::style::Stream::Stderr),
        );
        let mut human_failed = output::write_human_to_invocation_with_patterns(
            &display,
            warn_only,
            &policy.dlp_custom_patterns,
            &mut human,
        )
        .is_err();
        // If every displayable warning was collapsed, surface one compact notice
        // (same stream `write_human` used here: stderr in approval-check mode).
        if display.findings.is_empty() && suppressed_count > 0 {
            human_failed |= writeln!(
                human,
                "tirith: {suppressed_count} repeated warning(s) suppressed this session (run `tirith warnings`)"
            )
            .is_err();
        }
        human_failed |= recovery.write_human(&mut human).is_err();
        human_failed |= human.finish().is_err();
        if human_failed {
            eprintln!("tirith: failed to write approval output");
        }

        // Mode B (hook-driven strict_warn): write warn-ack temp file and exit 3.
        // Old hooks without warn-ack support treat rc=3 as "unexpected" → fail open.
        if strict_ack {
            let max_sev = effective
                .findings
                .iter()
                .map(|f| f.severity)
                .max()
                .unwrap_or(tirith_core::verdict::Severity::Low);
            match tirith_core::approval::write_warn_ack_file(effective.findings.len(), &max_sev) {
                Ok(path) => {
                    // Warn-ack path goes on a NEW line after the approval path
                    // already printed; hooks read line 1 = approval, line 2 = warn-ack.
                    println!("{}", path.display());
                }
                Err(e) => {
                    eprintln!("tirith: failed to write warn-ack file: {e}");
                    return 1;
                }
            }
            return tirith_core::verdict::Action::WarnAck.exit_code();
        }

        return effective.action.exit_code();
    }

    // Safe-command suggestions are advisory only: computed when opted-in AND the
    // verdict flagged something; they never influence the action or exit code.
    let safe_suggestions = if let Some(ctx) =
        local.filter(|_| suggest_safe_command && effective.action != Action::Allow)
    {
        tirith_core::safe_command::suggest_verified_for_cli_inline_with_policy_session_and_network(
            ctx,
            &policy,
            &session_id,
            network,
        )
    } else {
        Vec::new()
    };

    if json {
        let suggestions_opt = suggest_safe_command.then_some(safe_suggestions.as_slice());
        let recovery = (json_schema == Some(4))
            .then(|| tirith_core::recovery::for_command(effective, cmd, shell_type));
        if write_json(effective, suggestions_opt, recovery.as_ref(), strict_ack).is_err() {
            eprintln!("tirith: failed to write JSON output");
        }
    } else {
        let recovery = tirith_core::recovery::for_command(effective, cmd, shell_type);
        // W6: collapse repeated Warn/WarnAck findings in the DISPLAY only; the
        // full `effective` verdict already drove every enforcement side effect
        // above. `write_human_auto` writes the human verdict to stderr.
        let (display, suppressed_count) =
            build_display_verdict(effective, &session_id, cmd, shell_type);
        let mut human = output::HumanInvocationWriter::new(
            std::io::stderr().lock(),
            tirith_core::style::use_color_for(tirith_core::style::Stream::Stderr),
        );
        let mut human_failed = output::write_human_to_invocation_with_patterns(
            &display,
            warn_only,
            &policy.dlp_custom_patterns,
            &mut human,
        )
        .is_err();
        // If every displayable warning was collapsed, surface one compact notice
        // on the same stream `write_human_auto` used (stderr).
        if display.findings.is_empty() && suppressed_count > 0 {
            human_failed |= writeln!(
                human,
                "tirith: {suppressed_count} repeated warning(s) suppressed this session (run `tirith warnings`)"
            )
            .is_err();
        }
        human_failed |= output::write_safe_suggestions(
            &safe_suggestions,
            &policy.dlp_custom_patterns,
            &mut human,
        )
        .is_err();
        human_failed |= recovery.write_human(&mut human).is_err();
        // On a clean human verdict from DIRECT CLI use, confirm nothing was found
        // (`write_human_auto` is silent on no findings). Gated OFF for hook
        // invocations — a per-keystroke "no issues" would be noise — detected via
        // the `_TIRITH_HOOK` / `_TIRITH_BASH_INTERNAL` markers the shell hooks set.
        // This now shares the invocation writer with the verdict, so preserve
        // the same process-global quiet gate that `note` previously provided.
        // Never emitted in the JSON branch.
        if effective.findings.is_empty()
            && !crate::cli::is_quiet()
            && std::env::var("_TIRITH_HOOK").is_err()
            && std::env::var("_TIRITH_BASH_INTERNAL").is_err()
        {
            human_failed |= writeln!(human, "tirith: no issues").is_err();
        }
        human_failed |= human.finish().is_err();
        if human_failed {
            eprintln!("tirith: failed to write human output");
        }
    }

    let exit_code = effective.action.exit_code();

    // W8 deferred outcome (opt-in via --defer or TIRITH_DEFER=1): in a no-TTY /
    // no-approval context, a NON-critical block is recorded in the pending
    // registry and returns exit 4 ("blocked, pending review") instead of a hard
    // exit-1 block. CRITICAL always hard-blocks. Default behavior is unchanged.
    let deferred_opt_in = defer || std::env::var("TIRITH_DEFER").ok().as_deref() == Some("1");
    if deferred_opt_in && !effective.interactive_detected && exit_code == Action::Block.exit_code()
    {
        let max_sev = effective.findings.iter().map(|f| f.severity).max();
        if max_sev != Some(tirith_core::verdict::Severity::Critical) {
            let decision = tirith_core::pending::PendingDecision {
                id: String::new(),
                created_at: tirith_core::utc::rfc3339(jiff::Timestamp::now()),
                source: tirith_core::pending::PendingSource::Deferred,
                rule_ids: effective
                    .findings
                    .iter()
                    .map(|f| f.rule_id.to_string())
                    .collect(),
                // Documented as a lowercase string (pending.rs); Severity::Display
                // renders UPPERCASE, so lowercase it here at the sole producer.
                severity: max_sev
                    .map(|s| s.to_string().to_lowercase())
                    .unwrap_or_default(),
                // SECURITY: this is persisted to state_dir()/pending.json and
                // later surfaced verbatim by `tirith pending list` / `export`, so
                // a raw truncation would leak any token/credential in the command.
                // Apply the SAME DLP redaction the audit log uses (built-in +
                // policy custom patterns) on the FULL command, THEN truncate, so a
                // secret straddling the 120-char boundary is still scrubbed.
                command_redacted: tirith_core::util::truncate_bytes(
                    &tirith_core::redact::redact_command_text(
                        recorded_cmd,
                        &policy.dlp_custom_patterns,
                    ),
                    120,
                ),
                status: tirith_core::pending::PendingStatus::Pending,
                resolved_at: None,
                resolved_by: None,
                reason: None,
                refs: std::collections::BTreeMap::new(),
            };
            // Fail CLOSED: only downgrade the hard block to a soft exit-4 pending
            // outcome when the pending entry actually persisted. If register fails
            // (no state dir, read-only FS, disk full, serialize error) the block
            // must STAND at exit 1, never a click-through exit 4 that points the
            // user at a pending entry that was never recorded.
            match tirith_core::pending::register(decision) {
                Ok(_) => {
                    tirith_core::audit::log_hook_event_for_session(
                        &session_id,
                        "check",
                        "defer",
                        "deferred_block",
                        None,
                        Some("exit=4"),
                    );
                    if !json {
                        eprintln!(
                            "tirith: blocked, pending review (deferred). Resolve with `tirith pending`."
                        );
                    }
                    return 4;
                }
                Err(e) => {
                    tirith_core::audit::log_hook_event_for_session(
                        &session_id,
                        "check",
                        "defer",
                        "deferred_block_failed",
                        None,
                        Some("exit=1"),
                    );
                    eprintln!("tirith: defer failed to record pending entry ({e}); hard-blocking.");
                    // Fall through to the normal block exit path below.
                }
            }
        }
    }

    // Mode A (direct CLI strict_warn): prompt interactively. In non-interactive
    // mode we fall through to exit code 2 for backward compatibility.
    if strict_ack && interactive {
        eprint!(
            "tirith: proceed with {} warning(s)? [y/N] ",
            effective.findings.len()
        );
        let mut input = String::new();
        std::io::stdin().read_line(&mut input).ok();
        if matches!(input.trim(), "y" | "Y" | "yes" | "Yes") {
            return 0;
        }
        return 1;
    }

    // repo-0208: wait (bounded) for in-flight webhook deliveries so a one-shot
    // `check` does not terminate them at process exit. Delivery remains
    // best-effort; the verdict exit code is unaffected.
    tirith_core::webhook::wait_for_pending_webhooks(std::time::Duration::from_secs(5));

    exit_code
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptAnswer {
    Accepted,
    Rejected,
    TimedOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApprovalFallback {
    Allow,
    Warn,
    Block,
}

impl ApprovalFallback {
    fn parse(value: Option<&str>) -> Self {
        match value {
            Some("allow") => Self::Allow,
            Some("warn") => Self::Warn,
            // Missing and malformed frozen metadata must fail closed. Receipt
            // creation independently rejects malformed values, but keeping this
            // boundary conservative prevents a future caller from widening it.
            _ => Self::Block,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }

    fn permits_execution(self) -> bool {
        matches!(self, Self::Allow | Self::Warn)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ApprovalPrompt<'a> {
    timeout: Option<Duration>,
    fallback: ApprovalFallback,
    rule: &'a str,
    description: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReceiptInteractionRequirements<'a> {
    approval: Option<ApprovalPrompt<'a>>,
    warn_ack_findings: Option<usize>,
}

impl ReceiptInteractionRequirements<'_> {
    fn is_empty(&self) -> bool {
        self.approval.is_none() && self.warn_ack_findings.is_none()
    }
}

fn channel_can_own_interactions(channel: ShellReceiptChannel) -> bool {
    channel != ShellReceiptChannel::BashPreexec
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnedInteractionResolution {
    Authorized {
        approval: Option<ShellApprovalOutcome>,
        warn_acknowledged: bool,
    },
    Blocked,
}

trait ReceiptInteractionIo {
    fn notify(&mut self, message: &str) -> Result<(), String>;
    fn prompt(&mut self, prompt: &str, timeout: Option<Duration>) -> Result<PromptAnswer, String>;
}

fn receipt_interaction_requirements(
    effective: &Verdict,
    requires_warn_ack: bool,
) -> ReceiptInteractionRequirements<'_> {
    let approval = (effective.requires_approval == Some(true)).then(|| ApprovalPrompt {
        timeout: effective
            .approval_timeout_secs
            .filter(|timeout| *timeout > 0)
            .map(Duration::from_secs),
        fallback: ApprovalFallback::parse(effective.approval_fallback.as_deref()),
        rule: effective.approval_rule.as_deref().unwrap_or("unknown"),
        description: effective
            .approval_description
            .as_deref()
            .unwrap_or_default(),
    });
    ReceiptInteractionRequirements {
        approval,
        warn_ack_findings: requires_warn_ack.then_some(effective.findings.len()),
    }
}

fn resolve_owned_interactions(
    requirements: &ReceiptInteractionRequirements<'_>,
    compiled: &tirith_core::redact::CompiledCustomPatterns,
    io: &mut impl ReceiptInteractionIo,
) -> Result<OwnedInteractionResolution, String> {
    let mut approval_outcome = None;
    if let Some(approval) = &requirements.approval {
        // Rule and description are policy-controlled strings captured into the
        // receipt interaction channel. DLP must run before terminal
        // neutralization, using the same frozen plan as the displayed verdict.
        let rule = tirith_core::output::sanitize_human_field_with_compiled(approval.rule, compiled);
        io.notify(&format!("tirith: approval required for {rule}"))?;
        if !approval.description.is_empty() {
            let description = tirith_core::output::sanitize_human_field_with_compiled(
                approval.description,
                compiled,
            );
            io.notify(&format!("  {description}"))?;
        }
        let prompt = approval
            .timeout
            .map(|timeout| format!("Approve? ({}s timeout) [y/N] ", timeout.as_secs()))
            .unwrap_or_else(|| "Approve? [y/N] ".to_string());
        let answer = io.prompt(&prompt, approval.timeout)?;
        match answer {
            PromptAnswer::Accepted => {
                approval_outcome = Some(ShellApprovalOutcome::Granted);
            }
            PromptAnswer::Rejected => {
                io.notify("tirith: approval rejected — command blocked")?;
                return Ok(OwnedInteractionResolution::Blocked);
            }
            PromptAnswer::TimedOut => {
                approval_outcome = Some(ShellApprovalOutcome::TimedOut);
                io.notify(&format!(
                    "tirith: approval timed out — fallback: {}",
                    approval.fallback.label()
                ))?;
                if !approval.fallback.permits_execution() {
                    return Ok(OwnedInteractionResolution::Blocked);
                }
            }
        }
    }

    let mut warn_acknowledged = false;
    if let Some(finding_count) = requirements.warn_ack_findings {
        let answer = io.prompt(
            &format!("tirith: proceed with {finding_count} warning(s)? [y/N] "),
            None,
        )?;
        if !matches!(answer, PromptAnswer::Accepted) {
            io.notify("tirith: warnings not acknowledged — command blocked")?;
            return Ok(OwnedInteractionResolution::Blocked);
        }
        warn_acknowledged = true;
    }

    Ok(OwnedInteractionResolution::Authorized {
        approval: approval_outcome,
        warn_acknowledged,
    })
}

fn render_receipt_display(
    effective: &Verdict,
    session_id: &str,
    warn_only: bool,
    compiled: &tirith_core::redact::CompiledCustomPatterns,
    writer: impl std::io::Write,
    command: &str,
    shell: ShellType,
) -> Result<(), String> {
    let (display, suppressed_count) = build_display_verdict(effective, session_id, command, shell);
    let mut writer = output::HumanInvocationWriter::new(
        writer,
        tirith_core::style::use_color_for(tirith_core::style::Stream::Stderr),
    );
    output::write_human_to_invocation_with_compiled(&display, warn_only, compiled, &mut writer)
        .map_err(|error| format!("write shell receipt verdict: {error}"))?;
    if display.findings.is_empty() && suppressed_count > 0 {
        writeln!(
            writer,
            "tirith: {suppressed_count} repeated warning(s) suppressed this session (run `tirith warnings`)"
        )
        .map_err(|error| format!("write shell receipt suppression notice: {error}"))?;
    }
    writer
        .finish()
        .map_err(|error| format!("flush shell receipt verdict: {error}"))
}

// Rust's standard stderr writer can treat EBADF as successful output. A
// read-only descriptor must instead fail the receipt display. Keep the normal
// stderr lock, but return the actual write result, including short writes.
#[cfg(unix)]
struct ReceiptStderr {
    lock: std::io::StderrLock<'static>,
    sigpipe: Option<SigpipePublicationGuard>,
}

#[cfg(unix)]
impl ReceiptStderr {
    fn restore_sigpipe(&mut self) -> std::io::Result<()> {
        if let Some(mut guard) = self.sigpipe.take() {
            guard.finish().map_err(std::io::Error::other)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for ReceiptStderr {
    fn drop(&mut self) {
        // A failed write can return before flush. Consume its pending SIGPIPE
        // before restoring the thread mask, including for best-effort diagnostics.
        let _ = self.restore_sigpipe();
    }
}

#[cfg(unix)]
impl std::io::Write for ReceiptStderr {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let fd = self.lock.as_raw_fd();
        // Start at the first write, not before build_display_verdict: even a
        // bad descriptor must not skip cooldown accounting or its audit rollup.
        if self.sigpipe.is_none() {
            self.sigpipe = Some(SigpipePublicationGuard::begin(fd).map_err(std::io::Error::other)?);
        }
        // SAFETY: the lock borrows stderr and the slice stays live for the call.
        let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if n < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.lock.flush().and(self.restore_sigpipe())
    }
}

fn receipt_stderr() -> impl std::io::Write {
    let lock = std::io::stderr().lock();
    #[cfg(unix)]
    let lock = ReceiptStderr {
        lock,
        sigpipe: None,
    };
    lock
}

fn receipt_diagnostic(message: std::fmt::Arguments<'_>) {
    // One write, so another process cannot put its text inside the line.
    let line = format!("tirith: {message}\n");
    let _ = receipt_stderr().write_all(line.as_bytes());
}

fn discard_receipt_best_effort(token: &str, channel: ShellReceiptChannel) -> bool {
    if let Err(error) = execution_state::discard_shell_execution_receipt(token, channel) {
        receipt_diagnostic(format_args!(
            "failed to discard shell execution receipt: {error}"
        ));
        return false;
    }
    true
}

fn armed_receipt_exit_code(
    effective: &Verdict,
    requires_warn_ack: bool,
    _approval: Option<ShellApprovalOutcome>,
) -> i32 {
    if effective.bypass_honored || requires_warn_ack {
        return 0;
    }
    // Approval is an additional gate; satisfying it does not erase an advisory
    // warning. Preserve exit 2 for an executable Warn decision so hooks can keep
    // their warning-specific behavior without owning the interaction.
    match effective.action {
        Action::Allow => 0,
        Action::Warn => 2,
        // WarnAck is represented by requires_warn_ack above. A non-bypassed
        // Block is rejected before arming. Keep impossible states fail closed.
        Action::Block | Action::WarnAck => 1,
    }
}

/// Whether this check may consume its own receipt, so that the hook does not
/// have to start Tirith again for it. Only for a plainly allowed command, and
/// only when the hook `asked` and the check stayed `silent`.
///
/// zsh and fish accept the line right after this check. Bash enter mode runs it
/// at the next prompt and compares the command and the directory again there.
/// Bash preexec writes straight to the terminal, so it keeps two starts.
fn commits_its_own_receipt(
    exit_code: i32,
    approval: Option<ShellApprovalOutcome>,
    warn_acknowledged: bool,
    channel: ShellReceiptChannel,
    asked: bool,
    silent: bool,
) -> bool {
    let line_follows = matches!(
        channel,
        ShellReceiptChannel::Zsh | ShellReceiptChannel::Fish | ShellReceiptChannel::BashEnter
    );
    exit_code == 0 && approval.is_none() && !warn_acknowledged && line_follows && asked && silent
}

/// Whether the hook captures stderr in a file and this check wrote nothing to
/// it. Then whatever the hook finds there later comes from the commit, and the
/// hook shows it. What happens to a check's own message stays the business of
/// the way with two starts.
fn captured_stderr_is_empty() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `fstat` fills the zeroed structure, which is plain data.
        unsafe {
            let mut stderr: libc::stat = std::mem::zeroed();
            libc::fstat(libc::STDERR_FILENO, &mut stderr) == 0
                && stderr.st_mode & libc::S_IFMT == libc::S_IFREG
                && stderr.st_size == 0
        }
    }
    #[cfg(not(unix))]
    false
}

fn publish_armed_receipt(
    effective: &Verdict,
    token: &str,
    channel: ShellReceiptChannel,
    command: &str,
    requires_warn_ack: bool,
    approval: Option<ShellApprovalOutcome>,
    warn_acknowledged: bool,
) -> i32 {
    let exit_code = armed_receipt_exit_code(effective, requires_warn_ack, approval);
    if !matches!(exit_code, 0 | 2) {
        discard_receipt_best_effort(token, channel);
        receipt_diagnostic(format_args!(
            "shell execution receipt reached an inconsistent executable decision"
        ));
        return 1;
    }
    if let Err(error) =
        execution_state::arm_shell_execution_receipt(token, channel, approval, warn_acknowledged)
    {
        discard_receipt_best_effort(token, channel);
        receipt_diagnostic(format_args!(
            "failed to arm shell execution receipt: {error}"
        ));
        return 1;
    }

    // The same consumption the hook would start next, with its fresh decision
    // and every durable step. If it fails, the hook gets the receipt as usual:
    // its own attempt then recovers, reports and refuses exactly as before.
    let asked =
        std::env::var_os("_TIRITH_RECEIPT_COMMIT").as_deref() == Some(std::ffi::OsStr::new("1"));
    let committed = commits_its_own_receipt(
        exit_code,
        approval,
        warn_acknowledged,
        channel,
        asked,
        captured_stderr_is_empty(),
    ) && commit_receipt(token, channel, command).is_ok();

    // Both frames have the same length, which the hooks check.
    let kind = if committed {
        "TIRITH_COMMITTED_RECEIPT"
    } else {
        "TIRITH_EXECUTION_RECEIPT"
    };
    if let Err(error) = write_stdout_line_with_rollback(&format!("{kind}={token}"), || {
        if committed {
            // Spent already. Without its frame the hook runs nothing.
            return Ok(());
        }
        execution_state::discard_shell_execution_receipt(token, channel)
    }) {
        // An armed bearer that the hook did not receive must not remain live.
        // The helper rolls it back while SIGPIPE is still blocked, before this
        // diagnostic can encounter the same closed output pipe.
        receipt_diagnostic(format_args!(
            "failed to publish armed shell execution receipt: {error}"
        ));
        return 1;
    }
    exit_code
}

struct ReceiptCheckOptions<'a> {
    requires_warn_ack: bool,
    warn_only: bool,
    command: &'a str,
    shell: ShellType,
}

fn complete_owned_receipt_check(
    effective: &Verdict,
    session_id: &str,
    token: &str,
    channel: ShellReceiptChannel,
    options: ReceiptCheckOptions<'_>,
    custom_patterns: &[String],
    recovery: &tirith_core::recovery::RecoveryAdvice,
) -> i32 {
    let ReceiptCheckOptions {
        requires_warn_ack,
        warn_only,
        command,
        shell,
    } = options;
    let interaction_dlp = tirith_core::redact::CompiledCustomPatterns::new_silent(custom_patterns);
    let blocked = effective.action == Action::Block && !effective.bypass_honored;
    let requirements = receipt_interaction_requirements(effective, requires_warn_ack);
    if blocked || requirements.is_empty() || !channel_can_own_interactions(channel) {
        // Move the writer into the renderer. Its SIGPIPE scope must end before
        // stdout publication or diagnostics can take Darwin's descriptor lock.
        let rendered = render_receipt_display(
            effective,
            session_id,
            warn_only,
            &interaction_dlp,
            receipt_stderr(),
            command,
            shell,
        );
        if rendered.is_ok() && !blocked && requirements.is_empty() {
            return publish_armed_receipt(effective, token, channel, command, false, None, false);
        }

        // The failed display and the diagnostic can share a broken sink.
        // Make the receipt terminal before trying to explain the refusal.
        let discarded = discard_receipt_best_effort(token, channel);
        let mut stderr = receipt_stderr();
        if let Err(error) = &rendered {
            let _ = writeln!(stderr, "tirith: {error}");
        }
        if blocked {
            let explained = recovery.write_human(stderr).is_ok();
            // An opted-in warn-only preexec hook must distinguish a completed
            // refusal from a preflight error without parsing human diagnostics.
            // Neither case publishes a token or grants execution.
            if warn_only
                && channel == ShellReceiptChannel::BashPreexec
                && rendered.is_ok()
                && discarded
                && explained
                && std::env::var_os("_TIRITH_WARN_ONLY_RESULT").as_deref() == Some("1".as_ref())
            {
                return 5;
            }
        } else if !requirements.is_empty() {
            let _ = writeln!(
                stderr,
                "tirith: Bash preexec cannot safely own approval or warning acknowledgement; command blocked"
            );
        }
        return 1;
    }

    #[cfg(unix)]
    let resolution = with_controlling_tty(|tty| {
        render_receipt_display(
            effective,
            session_id,
            warn_only,
            &interaction_dlp,
            &mut *tty,
            command,
            shell,
        )?;
        resolve_owned_interactions(&requirements, &interaction_dlp, tty)
    });

    #[cfg(not(unix))]
    let resolution: Result<OwnedInteractionResolution, String> =
        Err("controlling-terminal approval is unsupported on this platform".to_string());

    match resolution {
        Ok(OwnedInteractionResolution::Authorized {
            approval,
            warn_acknowledged,
        }) => publish_armed_receipt(
            effective,
            token,
            channel,
            command,
            requires_warn_ack,
            approval,
            warn_acknowledged,
        ),
        Ok(OwnedInteractionResolution::Blocked) => {
            discard_receipt_best_effort(token, channel);
            1
        }
        Err(error) => {
            discard_receipt_best_effort(token, channel);
            receipt_diagnostic(format_args!(
                "shell receipt interaction failed: {error}; command blocked"
            ));
            1
        }
    }
}

#[cfg(unix)]
const OWNED_PROMPT_SIGNALS: [libc::c_int; 5] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGTSTP,
];

#[cfg(unix)]
static OWNED_PROMPT_SIGNAL_SCOPE: Mutex<()> = Mutex::new(());

#[cfg(unix)]
static OWNED_PROMPT_SIGNAL_PIPE: OnceLock<Result<PromptSignalPipe, String>> = OnceLock::new();

// Set exactly once, before any owned-prompt handler is installed, and never
// changed or closed for the process lifetime. A permanent descriptor avoids a
// handler-vs-close race while process-wide dispositions are being restored.
#[cfg(unix)]
static mut OWNED_PROMPT_SIGNAL_WRITE_FD: libc::c_int = -1;

#[cfg(unix)]
fn prompt_signal_code(signal: libc::c_int) -> Option<u8> {
    match signal {
        libc::SIGINT => Some(1),
        libc::SIGTERM => Some(2),
        libc::SIGHUP => Some(3),
        libc::SIGQUIT => Some(4),
        libc::SIGTSTP => Some(5),
        _ => None,
    }
}

#[cfg(unix)]
fn prompt_signal_from_code(code: u8) -> Option<libc::c_int> {
    match code {
        1 => Some(libc::SIGINT),
        2 => Some(libc::SIGTERM),
        3 => Some(libc::SIGHUP),
        4 => Some(libc::SIGQUIT),
        5 => Some(libc::SIGTSTP),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", target_os = "dragonfly"))]
unsafe fn prompt_errno_location() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(any(target_os = "android", target_os = "openbsd", target_os = "netbsd"))]
unsafe fn prompt_errno_location() -> *mut libc::c_int {
    unsafe { libc::__errno() }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
unsafe fn prompt_errno_location() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

/// Async-signal-safe relay: encode one managed signal and write one byte to the
/// permanent nonblocking pipe. No allocation, formatting, locking, terminal I/O,
/// or other non-signal-safe work happens here.
#[cfg(unix)]
extern "C" fn owned_prompt_signal_handler(signal: libc::c_int) {
    let Some(code) = prompt_signal_code(signal) else {
        return;
    };
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    let saved_errno = unsafe { *prompt_errno_location() };
    let fd = unsafe { std::ptr::read_volatile(&raw const OWNED_PROMPT_SIGNAL_WRITE_FD) };
    if fd >= 0 {
        let _ = unsafe { libc::write(fd, (&raw const code).cast(), 1) };
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    unsafe {
        *prompt_errno_location() = saved_errno;
    }
}

#[cfg(unix)]
struct PromptSignalPipe {
    reader: File,
    // Kept open permanently. The handler uses the same descriptor number from
    // `OWNED_PROMPT_SIGNAL_WRITE_FD`; this owner prevents its reuse.
    _writer: File,
}

#[cfg(unix)]
impl PromptSignalPipe {
    fn create() -> Result<Self, String> {
        let mut descriptors = [-1; 2];
        if unsafe { libc::pipe(descriptors.as_mut_ptr()) } != 0 {
            return Err(format!(
                "create owned-prompt signal pipe: {}",
                std::io::Error::last_os_error()
            ));
        }
        let configure = |fd: RawFd| -> std::io::Result<()> {
            let descriptor_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if descriptor_flags < 0
                || unsafe { libc::fcntl(fd, libc::F_SETFD, descriptor_flags | libc::FD_CLOEXEC) }
                    < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let status_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if status_flags < 0
                || unsafe { libc::fcntl(fd, libc::F_SETFL, status_flags | libc::O_NONBLOCK) } < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };
        if let Err(error) = configure(descriptors[0]).and_then(|()| configure(descriptors[1])) {
            unsafe {
                libc::close(descriptors[0]);
                libc::close(descriptors[1]);
            }
            return Err(format!("configure owned-prompt signal pipe: {error}"));
        }
        let reader = unsafe { File::from_raw_fd(descriptors[0]) };
        let writer = unsafe { File::from_raw_fd(descriptors[1]) };
        unsafe {
            std::ptr::write_volatile(&raw mut OWNED_PROMPT_SIGNAL_WRITE_FD, writer.as_raw_fd());
        }
        Ok(Self {
            reader,
            _writer: writer,
        })
    }

    fn global() -> Result<&'static Self, String> {
        OWNED_PROMPT_SIGNAL_PIPE
            .get_or_init(Self::create)
            .as_ref()
            .map_err(Clone::clone)
    }

    fn reader_fd(&self) -> RawFd {
        self.reader.as_raw_fd()
    }

    fn drain(&self) -> Result<Option<libc::c_int>, String> {
        let mut first = None;
        let mut buffer = [0u8; 64];
        loop {
            let read = unsafe {
                libc::read(
                    self.reader.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if read > 0 {
                for code in &buffer[..read as usize] {
                    let signal = prompt_signal_from_code(*code).ok_or_else(|| {
                        "owned-prompt signal pipe contained an invalid frame".to_string()
                    })?;
                    first.get_or_insert(signal);
                }
                continue;
            }
            if read == 0 {
                return Err("owned-prompt signal pipe closed unexpectedly".to_string());
            }
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(first);
            }
            return Err(format!("read owned-prompt signal pipe: {error}"));
        }
    }
}

#[cfg(unix)]
struct ThreadSignalMask {
    previous: libc::sigset_t,
    active: bool,
}

#[cfg(unix)]
impl ThreadSignalMask {
    fn block(signals: &[libc::c_int]) -> Result<Self, String> {
        let mut blocked = unsafe { std::mem::zeroed::<libc::sigset_t>() };
        if unsafe { libc::sigemptyset(&mut blocked) } != 0 {
            return Err(format!(
                "initialize signal mask: {}",
                std::io::Error::last_os_error()
            ));
        }
        for signal in signals {
            if unsafe { libc::sigaddset(&mut blocked, *signal) } != 0 {
                return Err(format!(
                    "add signal to mask: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        let mut previous = unsafe { std::mem::zeroed::<libc::sigset_t>() };
        let result = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut previous) };
        if result != 0 {
            return Err(format!(
                "block owned-prompt signals: {}",
                std::io::Error::from_raw_os_error(result)
            ));
        }
        Ok(Self {
            previous,
            active: true,
        })
    }

    fn restore(&mut self) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }
        let result = unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, std::ptr::null_mut())
        };
        if result != 0 {
            return Err(format!(
                "restore signal mask: {}",
                std::io::Error::from_raw_os_error(result)
            ));
        }
        self.active = false;
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for ThreadSignalMask {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

#[cfg(all(unix, any(test, not(target_os = "macos"))))]
fn signal_is_pending(signal: libc::c_int) -> Result<bool, String> {
    let mut pending = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    if unsafe { libc::sigpending(&mut pending) } != 0 {
        return Err(format!(
            "inspect pending signals: {}",
            std::io::Error::last_os_error()
        ));
    }
    let member = unsafe { libc::sigismember(&pending, signal) };
    match member {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(format!(
            "inspect pending signal membership: {}",
            std::io::Error::last_os_error()
        )),
    }
}

/// Linux/Unix thread-local SIGPIPE suppression for one receipt output operation.
/// Blocking makes a closed pipe surface as EPIPE instead of terminating between
/// arming state and rollback. Darwin can deliver pipe SIGPIPE to another
/// unblocked thread, so macOS uses the descriptor-scoped guard below instead.
#[cfg(all(unix, not(target_os = "macos")))]
struct SigpipeDeliveryGuard {
    mask: ThreadSignalMask,
    pending_before: bool,
}

#[cfg(all(unix, not(target_os = "macos")))]
impl SigpipeDeliveryGuard {
    fn begin(_fd: RawFd) -> Result<Self, String> {
        let mask = ThreadSignalMask::block(&[libc::SIGPIPE])?;
        let pending_before = signal_is_pending(libc::SIGPIPE)?;
        Ok(Self {
            mask,
            pending_before,
        })
    }

    fn finish(&mut self) -> Result<(), String> {
        let pending_after = signal_is_pending(libc::SIGPIPE)?;
        if pending_after && !self.pending_before {
            let mut set = unsafe { std::mem::zeroed::<libc::sigset_t>() };
            if unsafe { libc::sigemptyset(&mut set) } != 0
                || unsafe { libc::sigaddset(&mut set, libc::SIGPIPE) } != 0
            {
                return Err(format!(
                    "prepare pending SIGPIPE consumption: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut received = 0;
            let waited = unsafe { libc::sigwait(&set, &mut received) };
            if waited != 0 || received != libc::SIGPIPE {
                return Err(if waited != 0 {
                    format!(
                        "consume delivery SIGPIPE: {}",
                        std::io::Error::from_raw_os_error(waited)
                    )
                } else {
                    format!("consume delivery SIGPIPE returned signal {received}")
                });
            }
        }
        self.mask.restore()
    }
}

// Darwin's F_SETNOSIGPIPE/F_GETNOSIGPIPE values from <sys/fcntl.h>. The libc
// crate does not currently expose them for Apple targets.
#[cfg(target_os = "macos")]
const DARWIN_F_SETNOSIGPIPE: libc::c_int = 73;
#[cfg(target_os = "macos")]
const DARWIN_F_GETNOSIGPIPE: libc::c_int = 74;

#[cfg(target_os = "macos")]
static SIGPIPE_DESCRIPTOR_SCOPE: Mutex<()> = Mutex::new(());

/// Descriptor-scoped SIGPIPE suppression for Darwin. Unlike a thread signal
/// mask, F_SETNOSIGPIPE prevents a failed write from generating a process-wide
/// signal that the kernel may deliver to another runtime/test thread.
#[cfg(target_os = "macos")]
struct SigpipeDescriptorGuard {
    fd: RawFd,
    previous: libc::c_int,
    active: bool,
    _scope: MutexGuard<'static, ()>,
}

#[cfg(target_os = "macos")]
impl SigpipeDescriptorGuard {
    fn begin(fd: RawFd) -> Result<Self, String> {
        if fd < 0 {
            return Err("SIGPIPE suppression descriptor is negative".to_string());
        }
        let scope = SIGPIPE_DESCRIPTOR_SCOPE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous = unsafe { libc::fcntl(fd, DARWIN_F_GETNOSIGPIPE) };
        if previous < 0 {
            return Err(format!(
                "inspect descriptor SIGPIPE policy: {}",
                std::io::Error::last_os_error()
            ));
        }
        if unsafe { libc::fcntl(fd, DARWIN_F_SETNOSIGPIPE, 1) } < 0 {
            return Err(format!(
                "suppress descriptor SIGPIPE: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self {
            fd,
            previous,
            active: true,
            _scope: scope,
        })
    }

    fn finish(&mut self) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }
        if unsafe { libc::fcntl(self.fd, DARWIN_F_SETNOSIGPIPE, self.previous) } < 0 {
            return Err(format!(
                "restore descriptor SIGPIPE policy: {}",
                std::io::Error::last_os_error()
            ));
        }
        self.active = false;
        Ok(())
    }
}

#[cfg(target_os = "macos")]
impl Drop for SigpipeDescriptorGuard {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
type SigpipePublicationGuard = SigpipeDeliveryGuard;
#[cfg(target_os = "macos")]
type SigpipePublicationGuard = SigpipeDescriptorGuard;

#[cfg(unix)]
fn write_stdout_line_sigpipe_safe(line: &str) -> Result<(), String> {
    let mut guard = SigpipePublicationGuard::begin(libc::STDOUT_FILENO)?;
    let write_result = {
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{line}").and_then(|()| stdout.flush())
    };
    let finish_result = guard.finish();
    match (write_result, finish_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(format!("publish stdout frame: {error}")),
        (Ok(()), Err(error)) => Err(error),
        (Err(error), Err(signal_error)) => {
            Err(format!("publish stdout frame: {error}; {signal_error}"))
        }
    }
}

#[cfg(not(unix))]
fn write_stdout_line_sigpipe_safe(line: &str) -> Result<(), String> {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{line}")
        .and_then(|()| stdout.flush())
        .map_err(|error| format!("publish stdout frame: {error}"))
}

#[cfg(unix)]
fn publish_with_sigpipe_rollback(
    fd: RawFd,
    publish: impl FnOnce() -> std::io::Result<()>,
    rollback: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let mut rollback = Some(rollback);
    let mut guard = match SigpipePublicationGuard::begin(fd) {
        Ok(guard) => guard,
        Err(mask_error) => {
            let rollback_result = rollback
                .take()
                .expect("stdout rollback is available before publication")(
            );
            return match rollback_result {
                Ok(()) => Err(mask_error),
                Err(rollback_error) => Err(format!("{mask_error}; rollback: {rollback_error}")),
            };
        }
    };
    let write_result = publish();
    let mut rollback_result = if write_result.is_err() {
        Some(rollback
            .take()
            .expect("stdout rollback is available after a write failure")(
        ))
    } else {
        None
    };
    // On EPIPE, rollback above runs while SIGPIPE is still blocked and before
    // any diagnostic is attempted. Only then consume this write's pending
    // SIGPIPE and restore the caller's exact mask.
    let finish_result = guard.finish();
    if finish_result.is_err() && rollback_result.is_none() {
        rollback_result = Some(rollback
            .take()
            .expect("stdout rollback is available after signal cleanup failure")(
        ));
    }
    match (write_result, rollback_result, finish_result) {
        (Ok(()), None, Ok(())) => Ok(()),
        (Err(write_error), Some(Ok(())), Ok(())) => {
            Err(format!("publish stdout frame: {write_error}"))
        }
        (Err(write_error), Some(Err(rollback_error)), Ok(())) => Err(format!(
            "publish stdout frame: {write_error}; rollback: {rollback_error}"
        )),
        (Ok(()), Some(Ok(())), Err(signal_error)) => Err(signal_error),
        (Ok(()), Some(Err(rollback_error)), Err(signal_error)) => {
            Err(format!("{signal_error}; rollback: {rollback_error}"))
        }
        (Err(write_error), Some(Ok(())), Err(signal_error)) => Err(format!(
            "publish stdout frame: {write_error}; {signal_error}"
        )),
        (Err(write_error), Some(Err(rollback_error)), Err(signal_error)) => Err(format!(
            "publish stdout frame: {write_error}; rollback: {rollback_error}; {signal_error}"
        )),
        _ => Err("stdout publication reached an invalid rollback state".to_string()),
    }
}

#[cfg(unix)]
fn write_stdout_line_with_rollback(
    line: &str,
    rollback: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    publish_with_sigpipe_rollback(
        libc::STDOUT_FILENO,
        || {
            let mut stdout = std::io::stdout().lock();
            writeln!(stdout, "{line}").and_then(|()| stdout.flush())
        },
        rollback,
    )
}

#[cfg(not(unix))]
fn write_stdout_line_with_rollback(
    line: &str,
    rollback: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    match write_stdout_line_sigpipe_safe(line) {
        Ok(()) => Ok(()),
        Err(error) => match rollback() {
            Ok(()) => Err(error),
            Err(rollback_error) => Err(format!("{error}; rollback: {rollback_error}")),
        },
    }
}

#[cfg(unix)]
struct ScopedPromptSignals {
    _scope: MutexGuard<'static, ()>,
    previous_actions: Vec<(libc::c_int, libc::sigaction)>,
    pending_signal: Option<libc::c_int>,
    active: bool,
}

#[cfg(unix)]
impl ScopedPromptSignals {
    fn install() -> Result<Self, String> {
        let scope = OWNED_PROMPT_SIGNAL_SCOPE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pipe = PromptSignalPipe::global()?;
        let mut masked = ThreadSignalMask::block(&OWNED_PROMPT_SIGNALS)?;
        let pending_signal = pipe.drain()?;

        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction = owned_prompt_signal_handler as *const () as usize;
        action.sa_flags = 0;
        if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0 {
            return Err(format!(
                "initialize owned-prompt handler mask: {}",
                std::io::Error::last_os_error()
            ));
        }
        for signal in OWNED_PROMPT_SIGNALS {
            if unsafe { libc::sigaddset(&mut action.sa_mask, signal) } != 0 {
                return Err(format!(
                    "populate owned-prompt handler mask: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }

        let mut previous_actions = Vec::with_capacity(OWNED_PROMPT_SIGNALS.len());
        for signal in OWNED_PROMPT_SIGNALS {
            let mut previous = unsafe { std::mem::zeroed::<libc::sigaction>() };
            if unsafe { libc::sigaction(signal, &action, &mut previous) } != 0 {
                let error = std::io::Error::last_os_error();
                for (installed, prior) in previous_actions.iter().rev() {
                    unsafe {
                        libc::sigaction(*installed, prior, std::ptr::null_mut());
                    }
                }
                return Err(format!("install owned-prompt signal handler: {error}"));
            }
            previous_actions.push((signal, previous));
        }
        if let Err(error) = masked.restore() {
            for (signal, previous) in previous_actions.iter().rev() {
                unsafe {
                    libc::sigaction(*signal, previous, std::ptr::null_mut());
                }
            }
            return Err(error);
        }
        Ok(Self {
            _scope: scope,
            previous_actions,
            pending_signal,
            active: true,
        })
    }

    fn reader_fd(&self) -> RawFd {
        PromptSignalPipe::global()
            .expect("installed prompt signal scope owns an initialized pipe")
            .reader_fd()
    }

    fn take_pending(&mut self) -> Result<Option<libc::c_int>, String> {
        let relayed = PromptSignalPipe::global()?.drain()?;
        Ok(self.pending_signal.take().or(relayed))
    }

    /// Restore every prior disposition while the current thread blocks the
    /// managed set. The caller restores termios before invoking this function.
    fn finish(&mut self) -> Result<Option<libc::c_int>, String> {
        if !self.active {
            return Ok(self.pending_signal.take());
        }
        let mut masked = ThreadSignalMask::block(&OWNED_PROMPT_SIGNALS)?;
        let pending = self.take_pending()?;
        let mut restore_error = None;
        for (signal, previous) in self.previous_actions.iter().rev() {
            if unsafe { libc::sigaction(*signal, previous, std::ptr::null_mut()) } != 0
                && restore_error.is_none()
            {
                restore_error = Some(format!(
                    "restore signal {signal} disposition: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        if restore_error.is_none() {
            self.active = false;
        }
        let mask_result = masked.restore();
        match (restore_error, mask_result) {
            (None, Ok(())) => Ok(pending),
            (Some(error), Ok(())) | (None, Err(error)) => Err(error),
            (Some(error), Err(mask_error)) => Err(format!("{error}; {mask_error}")),
        }
    }

    fn propagate<T>(signal: libc::c_int) -> Result<T, String> {
        // Deliver to this exact thread. Darwin's process-directed `raise`
        // implementation can select another runtime thread whose inherited
        // mask still blocks the signal, making propagation nondeterministic.
        // The prompt thread's original mask was restored immediately above.
        let delivered = unsafe { libc::pthread_kill(libc::pthread_self(), signal) };
        if delivered != 0 {
            return Err(format!(
                "re-raise signal {signal}: {}",
                std::io::Error::from_raw_os_error(delivered)
            ));
        }
        Err(format!(
            "controlling-terminal prompt interrupted by signal {signal}"
        ))
    }
}

#[cfg(unix)]
impl Drop for ScopedPromptSignals {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// Holds back Ctrl-C and the other terminal signals during a few durable
/// writes, then lets them act as usual. The mask keeps them away from this
/// thread. The handlers catch one that reaches another thread, and a child
/// started meanwhile does not inherit them.
#[cfg(unix)]
struct DeferredSignals {
    // Drop order: first the dispositions, then the mask.
    caught: ScopedPromptSignals,
    mask: ThreadSignalMask,
}

#[cfg(unix)]
impl DeferredSignals {
    fn begin() -> Result<Self, String> {
        Ok(Self {
            caught: ScopedPromptSignals::install()?,
            mask: ThreadSignalMask::block(&OWNED_PROMPT_SIGNALS)?,
        })
    }

    /// Does not return if a held signal ends the process.
    fn deliver(mut self) -> Result<(), String> {
        let caught = self.caught.finish()?;
        self.mask.restore()?;
        match caught {
            Some(signal) => ScopedPromptSignals::propagate(signal),
            None => Ok(()),
        }
    }
}

#[cfg(unix)]
struct TerminalModeGuard {
    fd: RawFd,
    original: libc::termios,
    active: bool,
}

#[cfg(unix)]
impl TerminalModeGuard {
    fn activate(fd: RawFd) -> Result<Self, String> {
        let original = tcgetattr_retry(fd)
            .map_err(|error| format!("read controlling-terminal mode: {error}"))?;
        let mut interactive = original;
        interactive.c_lflag |= libc::ICANON | libc::ECHO;
        // Readline turns this off, and Enter would then not end the answer.
        interactive.c_iflag |= libc::ICRNL;
        interactive.c_iflag &= !(libc::IGNCR | libc::INLCR);
        tcsetattr_retry(fd, &interactive)
            .map_err(|error| format!("set controlling-terminal interaction mode: {error}"))?;
        Ok(Self {
            fd,
            original,
            active: true,
        })
    }

    fn restore(&mut self) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }
        tcsetattr_retry(self.fd, &self.original)
            .map_err(|error| format!("restore controlling-terminal mode: {error}"))?;
        self.active = false;
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for TerminalModeGuard {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

#[cfg(unix)]
fn tcgetattr_retry(fd: RawFd) -> std::io::Result<libc::termios> {
    loop {
        let mut mode = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, mode.as_mut_ptr()) } == 0 {
            return Ok(unsafe { mode.assume_init() });
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(unix)]
fn tcsetattr_retry(fd: RawFd, mode: &libc::termios) -> std::io::Result<()> {
    loop {
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, mode) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(unix)]
struct ControllingTty {
    file: File,
    mode: TerminalModeGuard,
    signals: ScopedPromptSignals,
}

#[cfg(unix)]
impl ControllingTty {
    fn open() -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NOFOLLOW)
            .open("/dev/tty")
            .map_err(|error| format!("open controlling terminal: {error}"))?;
        let fd = file.as_raw_fd();
        if unsafe { libc::isatty(fd) } != 1 {
            return Err("controlling-terminal descriptor is not a terminal".to_string());
        }
        let foreground = tcgetpgrp_retry(fd).map_err(|error| {
            format!("read controlling-terminal foreground process group: {error}")
        })?;
        let process_group = unsafe { libc::getpgrp() };
        if foreground != process_group {
            return Err(
                "tirith is not in the controlling terminal foreground process group".into(),
            );
        }
        // Install the relay while the original terminal mode is still active.
        // A signal before this point follows the caller's original disposition;
        // a signal after it is relayed until `with_controlling_tty` has restored
        // the exact mode and prior dispositions.
        let signals = ScopedPromptSignals::install()?;
        let mode = TerminalModeGuard::activate(fd)?;
        Ok(Self {
            file,
            mode,
            signals,
        })
    }

    fn restore(&mut self) -> Result<(), String> {
        let flush = self
            .file
            .flush()
            .map_err(|error| format!("flush controlling terminal: {error}"));
        let restore = self.mode.restore();
        match (flush, restore) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(error), Err(restore_error)) => Err(format!("{error}; {restore_error}")),
        }
    }
}

#[cfg(unix)]
fn tcgetpgrp_retry(fd: RawFd) -> std::io::Result<libc::pid_t> {
    loop {
        let process_group = unsafe { libc::tcgetpgrp(fd) };
        if process_group >= 0 {
            return Ok(process_group);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(unix)]
impl std::io::Write for ControllingTty {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.file.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

#[cfg(unix)]
impl ReceiptInteractionIo for ControllingTty {
    fn notify(&mut self, message: &str) -> Result<(), String> {
        writeln!(self.file, "{message}")
            .and_then(|()| self.file.flush())
            .map_err(|error| format!("write controlling-terminal interaction: {error}"))
    }

    fn prompt(&mut self, prompt: &str, timeout: Option<Duration>) -> Result<PromptAnswer, String> {
        // Discard type-ahead immediately before every security decision. Without
        // this, bytes queued after the shell's Enter press could be mistaken for
        // an approval response that the user never gave to this prompt.
        flush_terminal_input(self.file.as_raw_fd())
            .map_err(|error| format!("flush queued controlling-terminal input: {error}"))?;
        write!(self.file, "{prompt}")
            .and_then(|()| self.file.flush())
            .map_err(|error| format!("write controlling-terminal prompt: {error}"))?;
        let answer = read_prompt_answer(self.file.as_raw_fd(), self.signals.reader_fd(), timeout)?;
        if answer == PromptAnswer::TimedOut {
            writeln!(self.file)
                .and_then(|()| self.file.flush())
                .map_err(|error| format!("finish timed-out terminal prompt: {error}"))?;
        }
        Ok(answer)
    }
}

#[cfg(unix)]
fn with_controlling_tty<T>(
    operation: impl FnOnce(&mut ControllingTty) -> Result<T, String>,
) -> Result<T, String> {
    let mut tty = ControllingTty::open()?;
    let result = operation(&mut tty);
    let restore = tty.restore();
    let signal = tty.signals.finish();
    let signal = match signal {
        Ok(signal) => signal,
        Err(signal_error) => {
            return match (result, restore) {
                (Err(error), Err(restore_error)) => Err(format!(
                    "{error}; additionally failed to {restore_error}; {signal_error}"
                )),
                (Err(error), Ok(())) => Err(format!("{error}; {signal_error}")),
                (Ok(_), Err(restore_error)) => Err(format!("{restore_error}; {signal_error}")),
                (Ok(_), Ok(())) => Err(signal_error),
            };
        }
    };
    if let Some(signal) = signal {
        // Termios and every prior sigaction/mask are restored before the
        // original signal is delivered again. Default SIGINT/TERM/HUP/QUIT now
        // terminates normally; default SIGTSTP stops and, after SIGCONT, this
        // path still returns an error so no receipt token can be emitted.
        return ScopedPromptSignals::propagate(signal);
    }
    match (result, restore) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(restore_error)) => Err(restore_error),
        (Err(error), Err(restore_error)) => {
            Err(format!("{error}; additionally failed to {restore_error}"))
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptWaitOutcome {
    Input,
    TimedOut,
    Signal,
}

#[cfg(unix)]
fn poll_timeout_ms(deadline: Option<Instant>) -> Option<i32> {
    let deadline = deadline?;
    let now = Instant::now();
    if now >= deadline {
        return Some(0);
    }
    let remaining = deadline.duration_since(now);
    let millis = remaining.as_millis();
    let rounded_up = millis.saturating_add(u128::from(remaining.subsec_nanos() % 1_000_000 != 0));
    Some(rounded_up.clamp(1, i32::MAX as u128) as i32)
}

#[cfg(unix)]
fn wait_for_prompt_input_with(
    deadline: Option<Instant>,
    mut poll_once: impl FnMut(i32) -> std::io::Result<PromptWaitOutcome>,
) -> std::io::Result<PromptWaitOutcome> {
    loop {
        let timeout_ms = poll_timeout_ms(deadline).unwrap_or(-1);
        if timeout_ms == 0 {
            return Ok(PromptWaitOutcome::TimedOut);
        }
        match poll_once(timeout_ms) {
            Ok(PromptWaitOutcome::Input) => return Ok(PromptWaitOutcome::Input),
            Ok(PromptWaitOutcome::Signal) => return Ok(PromptWaitOutcome::Signal),
            Ok(PromptWaitOutcome::TimedOut) => {
                // A deadline farther away than i32::MAX milliseconds is polled
                // in bounded chunks. Recompute against the original Instant;
                // never treat the end of one chunk as the policy timeout.
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    return Ok(PromptWaitOutcome::TimedOut);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

#[cfg(unix)]
fn wait_for_prompt_input(
    fd: RawFd,
    signal_fd: RawFd,
    deadline: Option<Instant>,
) -> std::io::Result<PromptWaitOutcome> {
    wait_for_prompt_input_with(deadline, |timeout_ms| {
        wait_for_prompt_input_once(fd, signal_fd, timeout_ms)
    })
}

/// One bounded wait for either a terminal byte or a relayed signal.
/// `timeout_ms` is -1 for no deadline. A ready signal descriptor wins over
/// terminal input, so a signal always aborts the prompt. Leave its byte
/// queued: `with_controlling_tty` drains it only after restoring termios,
/// then restores the prior disposition and raises the original signal.
#[cfg(all(unix, not(target_os = "macos")))]
fn wait_for_prompt_input_once(
    fd: RawFd,
    signal_fd: RawFd,
    timeout_ms: i32,
) -> std::io::Result<PromptWaitOutcome> {
    let mut descriptors = [
        libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: signal_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let result = unsafe { libc::poll(descriptors.as_mut_ptr(), 2, timeout_ms) };
    if result < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if result == 0 {
        return Ok(PromptWaitOutcome::TimedOut);
    }
    if descriptors[1].revents & libc::POLLNVAL != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "owned-prompt signal descriptor became invalid",
        ));
    }
    if descriptors[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
        return Ok(PromptWaitOutcome::Signal);
    }
    if descriptors[0].revents & libc::POLLNVAL != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "controlling-terminal descriptor became invalid",
        ));
    }
    if descriptors[0].revents & libc::POLLIN != 0 {
        return Ok(PromptWaitOutcome::Input);
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "controlling terminal closed before a response was entered",
    ))
}

/// Darwin's poll(2) does not support character devices: on a descriptor
/// opened from `/dev/tty` it reports POLLNVAL on every call, although the
/// descriptor is open and isatty succeeds (#283). select(2) supports them.
/// A hung-up terminal selects as readable, and the caller's read then
/// returns 0 and fails closed.
#[cfg(target_os = "macos")]
fn wait_for_prompt_input_once(
    fd: RawFd,
    signal_fd: RawFd,
    timeout_ms: i32,
) -> std::io::Result<PromptWaitOutcome> {
    // FD_SET indexes a fixed-size bitmap without a bounds check.
    let in_range = |descriptor: RawFd| {
        usize::try_from(descriptor).is_ok_and(|descriptor| descriptor < libc::FD_SETSIZE)
    };
    if !in_range(fd) || !in_range(signal_fd) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "prompt descriptor is outside the select(2) range",
        ));
    }
    let mut readable = unsafe { std::mem::zeroed::<libc::fd_set>() };
    unsafe {
        libc::FD_ZERO(&mut readable);
        libc::FD_SET(fd, &mut readable);
        libc::FD_SET(signal_fd, &mut readable);
    }
    let mut timeout = (timeout_ms >= 0).then(|| libc::timeval {
        tv_sec: libc::time_t::from(timeout_ms / 1000),
        tv_usec: (timeout_ms % 1000) * 1000,
    });
    let timeout_ptr = timeout.as_mut().map_or(std::ptr::null_mut(), |timeout| {
        timeout as *mut libc::timeval
    });
    let result = unsafe {
        libc::select(
            fd.max(signal_fd) + 1,
            &mut readable,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            timeout_ptr,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if result == 0 {
        return Ok(PromptWaitOutcome::TimedOut);
    }
    if unsafe { libc::FD_ISSET(signal_fd, &readable) } {
        return Ok(PromptWaitOutcome::Signal);
    }
    if unsafe { libc::FD_ISSET(fd, &readable) } {
        return Ok(PromptWaitOutcome::Input);
    }
    Err(std::io::Error::other(
        "select reported readiness for no prompt descriptor",
    ))
}

#[cfg(unix)]
fn flush_terminal_input(fd: RawFd) -> std::io::Result<()> {
    loop {
        if unsafe { libc::tcflush(fd, libc::TCIFLUSH) } == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(unix)]
fn classify_prompt_response(response: &[u8]) -> Result<PromptAnswer, String> {
    let response = std::str::from_utf8(response)
        .map_err(|_| "controlling-terminal response was not UTF-8".to_string())?;
    let response = response.trim_matches(|character: char| character.is_ascii_whitespace());
    if response.eq_ignore_ascii_case("y") || response.eq_ignore_ascii_case("yes") {
        Ok(PromptAnswer::Accepted)
    } else {
        Ok(PromptAnswer::Rejected)
    }
}

#[cfg(unix)]
fn read_prompt_answer(
    fd: RawFd,
    signal_fd: RawFd,
    timeout: Option<Duration>,
) -> Result<PromptAnswer, String> {
    const RESPONSE_CAP: usize = 64;
    let deadline = match timeout {
        Some(timeout) => Some(
            Instant::now()
                .checked_add(timeout)
                .ok_or_else(|| "controlling-terminal prompt deadline overflowed".to_string())?,
        ),
        None => None,
    };
    let mut response = Vec::with_capacity(8);
    loop {
        let ready = wait_for_prompt_input(fd, signal_fd, deadline)
            .map_err(|error| format!("wait for controlling-terminal response: {error}"))?;
        match ready {
            PromptWaitOutcome::TimedOut => {
                flush_terminal_input(fd)
                    .map_err(|error| format!("flush timed-out terminal response: {error}"))?;
                return Ok(PromptAnswer::TimedOut);
            }
            PromptWaitOutcome::Signal => {
                return Err("controlling-terminal prompt interrupted by a signal".to_string())
            }
            PromptWaitOutcome::Input => {}
        }
        let mut byte = [0_u8; 1];
        let read = loop {
            let read = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), byte.len()) };
            if read >= 0 {
                break read;
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(format!("read controlling-terminal response: {error}"));
            }
        };
        if read == 0 {
            return Err("controlling terminal closed before a response was entered".to_string());
        }
        if matches!(byte[0], b'\n' | b'\r') {
            break;
        }
        if response.len() == RESPONSE_CAP {
            let flush_error = flush_terminal_input(fd).err();
            if let Some(error) = flush_error {
                return Err(format!(
                    "controlling-terminal response exceeded 64 bytes and could not be flushed: {error}"
                ));
            }
            return Err("controlling-terminal response exceeded 64 bytes".to_string());
        }
        response.push(byte[0]);
    }
    classify_prompt_response(&response)
}

const RECEIPT_STDIN_CAP: u64 = 1024 * 1024;

fn read_receipt_stdin() -> Result<Vec<u8>, String> {
    crate::cli::read_stdin_capped(RECEIPT_STDIN_CAP)
        .map_err(|error| format!("read shell receipt frame: {error}"))
}

fn parse_receipt_token_frame(bytes: &[u8]) -> Result<&str, String> {
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if bytes.contains(&b'\n') || bytes.contains(&b'\r') {
        return Err("shell receipt token frame contains extra data".to_string());
    }
    std::str::from_utf8(bytes).map_err(|_| "shell receipt token is not UTF-8".to_string())
}

fn parse_receipt_consume_frame(bytes: &[u8]) -> Result<(&str, &str), String> {
    let separator = bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or_else(|| "shell receipt consume frame lacks its command separator".to_string())?;
    let token_bytes = bytes[..separator]
        .strip_suffix(b"\r")
        .unwrap_or(&bytes[..separator]);
    let token = std::str::from_utf8(token_bytes)
        .map_err(|_| "shell receipt token is not UTF-8".to_string())?;
    let command = std::str::from_utf8(&bytes[separator + 1..])
        .map_err(|_| "shell receipt command is not UTF-8".to_string())?;
    if command.is_empty() {
        return Err("shell receipt consume frame has an empty command".to_string());
    }
    Ok((token, command))
}

pub fn receipt_capability(new_session: bool) -> i32 {
    if cfg!(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos"
    )) {
        const PROTOCOL: &str = "TIRITH_EXECUTION_RECEIPT_PROTOCOL=3";
        if new_session {
            println!("{PROTOCOL} {}", tirith_core::session::new_session_id());
        } else {
            println!("{PROTOCOL}");
        }
        0
    } else {
        eprintln!("tirith: strict shell execution receipts are unsupported on this platform");
        1
    }
}

pub fn register_receipt_instance(shell_pid: u32, family: execution_state::ShellHookFamily) -> i32 {
    let session_id = tirith_core::session::resolve_session_id();
    match execution_state::register_shell_hook_instance_with_delivery(
        shell_pid,
        family,
        &session_id,
        write_stdout_line_sigpipe_safe,
    ) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("tirith: failed to register shell receipt hook: {error}");
            1
        }
    }
}

pub fn new_receipt_instance() -> i32 {
    // Protocol v1 minted an unregistered bearer here. Keep the hidden command
    // as a fail-closed compatibility tombstone: protocol v3 requires a live,
    // direct-parent registration and must never disclose an unbound secret.
    eprintln!(
        "tirith: unregistered shell receipt instances are disabled; use protocol-v3 registration"
    );
    1
}

pub fn arm_receipt(
    _channel: ShellReceiptChannel,
    _approval: Option<ShellApprovalOutcome>,
    _warn_acknowledged: bool,
) -> i32 {
    // Protocol v3 deliberately leaves this clap surface as a compatibility
    // tombstone. In particular, do not read stdin: a caller cannot even present
    // a bearer here, let alone attach caller-supplied interaction outcomes to it.
    eprintln!(
        "tirith: external shell receipt arming is disabled in protocol v3; use `tirith check`"
    );
    1
}

/// Run a receipt operation in the working directory its hook bound the receipt
/// to. `--cwd` replaces the hook's former `sh -c 'cd …; exec tirith …'` hop, so
/// Tirith stays the shell's direct child with one process launch. A directory
/// that cannot be entered fails exactly like that silenced `cd` did: exit 1
/// without a diagnostic. The receipt's sealed working-directory binding is
/// still checked against the directory actually entered.
fn enter_receipt_cwd(cwd: Option<&Path>) -> Result<(), i32> {
    match cwd {
        Some(cwd) => std::env::set_current_dir(cwd).map_err(|_| 1),
        None => Ok(()),
    }
}

/// The same for ending a receipt, which also accepts the name in `$PWD`. A
/// directory that was asked for replaces that name, as `cd` would.
fn enter_receipt_cwd_to_end(cwd: Option<&Path>) -> Result<(), i32> {
    enter_receipt_cwd(cwd)?;
    if let Some(cwd) = cwd.filter(|cwd| cwd.is_absolute()) {
        std::env::set_var("PWD", cwd);
    }
    Ok(())
}

/// Retire a receipt whose terminal outcome this process just observed. Hooks
/// used to send a separate `acknowledge` call after every successful consume,
/// discard or reconcile; doing it here saves that process launch. It stays best
/// effort: a failed retirement never changes the operation's own result, and an
/// unretired receipt still answers reconciliation and refuses replay.
fn retire_receipt_best_effort(token: &str, channel: ShellReceiptChannel) {
    let _ = execution_state::acknowledge_shell_execution_receipt(token, channel);
}

pub fn discard_receipt(channel: ShellReceiptChannel, cwd: Option<&Path>) -> i32 {
    if let Err(code) = enter_receipt_cwd_to_end(cwd) {
        return code;
    }
    let bytes = match read_receipt_stdin() {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("tirith: {error}");
            return 1;
        }
    };
    let token = match parse_receipt_token_frame(&bytes) {
        Ok(token) => token,
        Err(error) => {
            eprintln!("tirith: {error}");
            return 1;
        }
    };
    match execution_state::discard_shell_execution_receipt(token, channel) {
        Ok(()) => {
            retire_receipt_best_effort(token, channel);
            0
        }
        Err(error) => {
            eprintln!("tirith: failed to discard shell execution receipt: {error}");
            1
        }
    }
}

/// `__execution-receipt acknowledge` from a hook loaded before this binary
/// retired receipts itself. The preceding consume/discard/reconcile already did
/// the work, so succeed without reading or trusting anything. The token frame
/// is drained so an older hook's writer never sees a broken pipe.
pub fn acknowledge_receipt_compat() -> i32 {
    let _ = read_receipt_stdin();
    0
}

pub fn reconcile_receipt(channel: ShellReceiptChannel, cwd: Option<&Path>) -> i32 {
    if let Err(code) = enter_receipt_cwd_to_end(cwd) {
        return code;
    }
    let bytes = match read_receipt_stdin() {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("tirith: {error}");
            return 1;
        }
    };
    let token = match parse_receipt_token_frame(&bytes) {
        Ok(token) => token,
        Err(error) => {
            eprintln!("tirith: {error}");
            return 1;
        }
    };
    match execution_state::reconcile_shell_execution_receipt(
        token,
        channel,
        execution_state::DEFAULT_GATE_LOCK_TIMEOUT,
    ) {
        Ok(true) => {
            retire_receipt_best_effort(token, channel);
            0
        }
        Ok(false) => 1,
        Err(error) => {
            eprintln!("tirith: failed to reconcile shell execution receipt: {error}");
            1
        }
    }
}

/// An offline preflight cannot be relaxed by the consuming shell. Either
/// the current environment or the fixed-command route can tighten it.
pub(super) fn prepare_receipt_consumption_with_network(
    command: &str,
    context: &ShellReceiptContext,
    network: RuntimeThreatNetwork,
) -> Result<PreparedExecution, String> {
    let offline = context.offline() || network == RuntimeThreatNetwork::CacheOnly;
    with_check_network(offline, |network| {
        prepare_receipt_consumption(command, context, network)
    })
}

/// The path of the shell's directory. A deleted one has none, but the name that
/// the shell knows still leads to the project around it, and so to its policy.
pub(super) fn shell_directory() -> Option<String> {
    std::env::current_dir()
        .ok()
        .or_else(execution_state::directory_named_by_shell)
        .map(|path| path.display().to_string())
}

fn prepare_receipt_consumption(
    command: &str,
    context: &ShellReceiptContext,
    network: RuntimeThreatNetwork,
) -> Result<PreparedExecution, String> {
    let cwd = shell_directory();
    let analysis = AnalysisContext {
        input: command.to_string(),
        shell: context.shell(),
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: context.interactive(),
        cwd,
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::Unread,
        python_inspect_inherited: tirith_core::engine::python_inspect_env_active(),
        cdpath_inherited: tirith_core::engine::cdpath_env_active(),
        interactive_comments: context.interactive_comments(),
    };
    let (mut raw_verdict, mut policy) = engine::analyze_force_full_returning_policy(&analysis);
    raw_verdict.agent_origin = Some(tirith_core::agent_origin::resolve_cli_origin(true));
    // An honored bypass skipped analysis, so it skips the runtime lookups too.
    if !raw_verdict.bypass_honored {
        let runtime_findings = tirith_core::threatdb_api::enrich_command_for_policy(
            command,
            analysis.interactive_comments_reading().as_deref(),
            context.shell(),
            &policy,
            RuntimeThreatMode::Inline,
            network,
        );
        tirith_core::escalation::merge_late_findings(&mut raw_verdict, runtime_findings, &policy);
    }
    if context.strict_warn_override() {
        policy.strict_warn = true;
    }
    execution_state::prepare_execution(
        &raw_verdict,
        &policy,
        command,
        context.session_id(),
        CallerContext::Cli,
        context.shell(),
        execution_state::DEFAULT_DRAFT_TTL,
        execution_state::DEFAULT_GATE_LOCK_TIMEOUT,
    )
}

pub fn consume_receipt(channel: ShellReceiptChannel, cwd: Option<&Path>) -> i32 {
    if let Err(code) = enter_receipt_cwd(cwd) {
        return code;
    }
    let bytes = match read_receipt_stdin() {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("tirith: {error}");
            return 1;
        }
    };
    let (token, command) = match parse_receipt_consume_frame(&bytes) {
        Ok(frame) => frame,
        Err(error) => {
            eprintln!("tirith: {error}");
            return 1;
        }
    };
    match commit_receipt(token, channel, command) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("tirith: {error}");
            1
        }
    }
}

/// Decide about `command` again, consume its armed receipt and retire it.
fn commit_receipt(token: &str, channel: ShellReceiptChannel, command: &str) -> Result<(), String> {
    // In the check's own process, look again at what the first decision may
    // keep for a while. A separate process has nothing to forget.
    tirith_core::threatdb::ThreatDb::recheck_cache();
    tirith_core::context_detect::invalidate_cache();
    let context = execution_state::shell_execution_receipt_context(token, channel)
        .map_err(|error| format!("failed to open shell execution receipt: {error}"))?;
    let prepared =
        prepare_receipt_consumption_with_network(command, &context, RuntimeThreatNetwork::Online)
            .map_err(|error| format!("failed to refresh shell execution decision: {error}"))?;
    // Ctrl-C between two of these writes would leave a receipt that nobody can
    // finish: the hook may not even know its token yet.
    #[cfg(unix)]
    let signals = DeferredSignals::begin()?;
    let consumed = execution_state::consume_shell_execution_receipt(
        token,
        channel,
        command,
        prepared,
        execution_state::DEFAULT_GATE_LOCK_TIMEOUT,
    );
    if consumed.is_ok() {
        retire_receipt_best_effort(token, channel);
    }
    #[cfg(unix)]
    signals.deliver()?;
    consumed.map_err(|error| format!("failed to consume shell execution receipt: {error}"))?;
    Ok(())
}

/// Parse a debug-formatted Action string back into an Action.
fn parse_action(s: &str) -> Option<Action> {
    match s {
        "Allow" => Some(Action::Allow),
        "Warn" => Some(Action::Warn),
        "WarnAck" => Some(Action::WarnAck),
        "Block" => Some(Action::Block),
        _ => None,
    }
}

/// A webhook is an outbound request, so an offline check sends none. The audit
/// entry for the verdict is still written, and queued for upload when one is
/// configured.
fn should_dispatch_webhooks(
    offline: bool,
    webhooks: &[tirith_core::policy::WebhookConfig],
) -> bool {
    !offline && !webhooks.is_empty()
}

#[cfg(test)]
mod webhook_dispatch_tests {
    use super::*;

    #[test]
    fn offline_check_sends_no_webhook() {
        let webhooks: Vec<tirith_core::policy::WebhookConfig> =
            serde_yaml::from_str("- url: https://collector.invalid/hook\n")
                .expect("webhook config");
        assert!(should_dispatch_webhooks(false, &webhooks));
        assert!(!should_dispatch_webhooks(true, &webhooks));
        assert!(!should_dispatch_webhooks(false, &[]));
    }
}

#[cfg(test)]
mod receipt_interaction_tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn only_a_plainly_allowed_line_commits_its_own_receipt() {
        use ShellReceiptChannel::{BashEnter, BashPreexec, Fish, PowerShell, Zsh};
        for channel in [Zsh, Fish, BashEnter] {
            assert!(commits_its_own_receipt(0, None, false, channel, true, true));
            for exit_code in [1, 2, 3] {
                assert!(!commits_its_own_receipt(
                    exit_code, None, false, channel, true, true
                ));
            }
            for approval in [
                ShellApprovalOutcome::Granted,
                ShellApprovalOutcome::Rejected,
                ShellApprovalOutcome::TimedOut,
            ] {
                assert!(!commits_its_own_receipt(
                    0,
                    Some(approval),
                    false,
                    channel,
                    true,
                    true
                ));
            }
            assert!(!commits_its_own_receipt(0, None, true, channel, true, true));
            assert!(!commits_its_own_receipt(
                0, None, false, channel, false, true
            ));
            assert!(!commits_its_own_receipt(
                0, None, false, channel, true, false
            ));
        }
        for channel in [BashPreexec, PowerShell] {
            assert!(!commits_its_own_receipt(
                0, None, false, channel, true, true
            ));
        }
    }

    fn dlp(patterns: &[String]) -> tirith_core::redact::CompiledCustomPatterns {
        tirith_core::redact::CompiledCustomPatterns::new_silent(patterns)
    }

    #[derive(Default)]
    struct FakeInteractionIo {
        answers: VecDeque<Result<PromptAnswer, String>>,
        notifications: Vec<String>,
        prompts: Vec<(String, Option<Duration>)>,
    }

    impl FakeInteractionIo {
        fn answering(answers: impl IntoIterator<Item = Result<PromptAnswer, String>>) -> Self {
            Self {
                answers: answers.into_iter().collect(),
                ..Self::default()
            }
        }
    }

    impl ReceiptInteractionIo for FakeInteractionIo {
        fn notify(&mut self, message: &str) -> Result<(), String> {
            self.notifications.push(message.to_string());
            Ok(())
        }

        fn prompt(
            &mut self,
            prompt: &str,
            timeout: Option<Duration>,
        ) -> Result<PromptAnswer, String> {
            self.prompts.push((prompt.to_string(), timeout));
            self.answers
                .pop_front()
                .unwrap_or_else(|| Err("test prompt had no response".to_string()))
        }
    }

    fn approval_requirements(
        fallback: ApprovalFallback,
        timeout: Option<Duration>,
        warn_ack_findings: Option<usize>,
    ) -> ReceiptInteractionRequirements<'static> {
        ReceiptInteractionRequirements {
            approval: Some(ApprovalPrompt {
                timeout,
                fallback,
                rule: "curl_pipe_shell",
                description: "remote content reaches a shell",
            }),
            warn_ack_findings,
        }
    }

    #[test]
    fn owned_approval_and_acknowledgement_matrix() {
        use OwnedInteractionResolution::{Authorized, Blocked};
        use PromptAnswer::{Accepted, Rejected, TimedOut};

        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let compiled = dlp(&[]);
        let mut verdict = Verdict::from_findings(
            vec![super::contextual_display_tests::finding()],
            3,
            Default::default(),
        );
        verdict.requires_approval = Some(true);
        verdict.approval_rule = Some("plain_http_to_sink".into());

        // INV-04: 5 fallback encodings x (3 + 3 + 4) approval events x 5 ack cases.
        // Only a bounded wait can actually expire. The last column is the
        // independent permission/evidence expected on that event, not a grant.
        let expired = Some(ShellApprovalOutcome::TimedOut);
        let mut scripts = 0;
        let mut mandatory = [0; 5];
        let mut denials = [0; 3];
        for (raw, fallback, on_timeout) in [
            (None, ApprovalFallback::Block, None),
            (Some("unknown"), ApprovalFallback::Block, None),
            (Some("block"), ApprovalFallback::Block, None),
            (Some("allow"), ApprovalFallback::Allow, expired),
            (Some("warn"), ApprovalFallback::Warn, expired),
        ] {
            verdict.approval_fallback = raw.map(str::to_owned);
            for (seconds, wait) in [
                (None, None),
                (Some(0), None),
                (Some(7), Some(Duration::from_secs(7))),
            ] {
                verdict.approval_timeout_secs = seconds;
                for (answer, permission) in [
                    (Ok(Accepted), Some(ShellApprovalOutcome::Granted)),
                    (Ok(Rejected), None),
                    (Err("approval read failed"), None),
                    (Ok(TimedOut), on_timeout),
                ] {
                    if answer == Ok(TimedOut) && wait.is_none() {
                        continue;
                    }
                    for (required, ack) in [
                        (false, None),
                        (true, Some(Ok(Accepted))),
                        (true, Some(Ok(Rejected))),
                        (true, None),
                        (true, Some(Err("ack read failed"))),
                    ] {
                        let requirements = receipt_interaction_requirements(&verdict, required);
                        assert_eq!(requirements.approval.as_ref().unwrap().fallback, fallback);
                        let answers = std::iter::once(answer).chain(ack);
                        let mut io = FakeInteractionIo::answering(
                            answers.map(|result| result.map_err(str::to_owned)),
                        );
                        let actual = resolve_owned_interactions(&requirements, &compiled, &mut io);
                        let asks_ack = required && permission.is_some();
                        assert_eq!(io.prompts.len(), 1 + usize::from(asks_ack));
                        assert_eq!(io.answers.len(), usize::from(!asks_ack && ack.is_some()));
                        assert_eq!(
                            io.notifications
                                .iter()
                                .any(|line| line.contains("fallback:")),
                            answer == Ok(TimedOut)
                        );
                        assert!(io.prompts[0].0.starts_with("Approve?"));
                        assert_eq!(io.prompts[0].1, wait);
                        if asks_ack {
                            assert!(io.prompts[1].0.contains("1 warning(s)"));
                            assert_eq!(io.prompts[1].1, None);
                        }

                        scripts += 1;
                        // Strict ACK accepted/rejected/missing, explicit zero or finite wait.
                        // Count the observed resolutions, including missing-input errors.
                        if seconds.is_some() && required && !matches!(ack, Some(Err(_))) {
                            let witness = match &actual {
                                Ok(Authorized {
                                    approval: Some(ShellApprovalOutcome::Granted),
                                    warn_acknowledged: true,
                                }) => 0,
                                Ok(Authorized {
                                    approval: Some(ShellApprovalOutcome::TimedOut),
                                    warn_acknowledged: true,
                                }) => 1,
                                Ok(Blocked) => {
                                    let notice = io.notifications.last().unwrap();
                                    let cause = if notice.contains("approval rejected") {
                                        assert_eq!(answer, Ok(Rejected));
                                        0
                                    } else if notice.ends_with("fallback: block") {
                                        assert_eq!(answer, Ok(TimedOut));
                                        1
                                    } else {
                                        assert!(notice.contains("warnings not acknowledged"));
                                        assert_eq!(ack, Some(Ok(Rejected)));
                                        assert_eq!(io.prompts.len(), 2);
                                        2
                                    };
                                    denials[cause] += 1;
                                    2
                                }
                                Err(_) if asks_ack => 3,
                                Err(_) => 4,
                                _ => panic!("mandatory interaction lacks an independent proof"),
                            };
                            mandatory[witness] += 1;
                        }
                        let expected = match (answer, permission, ack) {
                            (Err(e), _, _) | (_, Some(_), Some(Err(e))) => Err(e.to_owned()),
                            (_, None, _) | (_, _, Some(Ok(Rejected))) => Ok(Blocked),
                            (_, Some(_), None) if required => {
                                Err("test prompt had no response".to_owned())
                            }
                            (_, Some(approval), _) => Ok(Authorized {
                                approval: Some(approval),
                                warn_acknowledged: required,
                            }),
                        };
                        assert_eq!(
                            actual, expected,
                            "{raw:?} {seconds:?} {answer:?} required={required} ack={ack:?}"
                        );
                    }
                }
            }
        }
        assert_eq!(scripts, 250);
        // 105 reachable scripts: grant + ACK, timeout + ACK, denial, missing
        // ACK, approval read error. The other 15 stop at the wait boundary.
        assert_eq!(mandatory, [10, 2, 51, 12, 30]);
        // Approval rejection, finite timeout denial, explicit ACK rejection.
        assert_eq!(denials, [30, 9, 12]);
        let [granted, timed_out, blocked, missing_ack, read_error] = mandatory;
        let exercised: i32 = mandatory.iter().sum();
        println!(
            "TIRITH_MATRIX mandatory_ack_scripts {exercised} {granted} {timed_out} {blocked} {missing_ack} {read_error}"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn indefinite_wait_cannot_arm_on_timeout_even_with_ack() {
        use execution_state::{arm_shell_execution_receipt, shell_execution_receipt_context};
        use PromptAnswer::{Accepted, Rejected};

        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let session = tirith_core::session::resolve_session_id();
        let pid = unsafe { libc::getppid() } as u32;
        let instance = execution_state::register_shell_hook_instance(
            pid,
            execution_state::ShellHookFamily::Zsh,
            &session,
        )
        .unwrap();
        state.set_env("_TIRITH_RECEIPT_INSTANCE", instance);
        state.set_env("_TIRITH_RECEIPT_SHELL_PID", pid.to_string());
        state.set_env("_TIRITH_RECEIPT_FAMILY", "zsh");
        let channel = ShellReceiptChannel::Zsh;
        let mut raw = Verdict::from_findings(
            vec![super::contextual_display_tests::finding()],
            3,
            Default::default(),
        );
        raw.action = Action::WarnAck;
        raw.requires_approval = Some(true);
        raw.approval_timeout_secs = Some(0);
        let compiled = dlp(&[]);
        let mut attempts = 0;
        let mut refused_arms = 0;
        let mut admission_refusals = 0;
        let mut grants = 0;
        for fallback in [
            None,
            Some("unknown"),
            Some("block"),
            Some("allow"),
            Some("warn"),
        ] {
            raw.approval_fallback = fallback.map(str::to_owned);
            let prepared = execution_state::prepare_execution(
                &raw,
                &Default::default(),
                "printf approval",
                &session,
                CallerContext::Cli,
                ShellType::Posix,
                execution_state::DEFAULT_DRAFT_TTL,
                execution_state::DEFAULT_GATE_LOCK_TIMEOUT,
            )
            .unwrap();
            let requirements =
                receipt_interaction_requirements(prepared.verdict(), prepared.requires_warn_ack());
            assert_eq!(requirements.warn_ack_findings, Some(1));
            let timeout = requirements.approval.as_ref().unwrap().timeout;
            assert_eq!(timeout, None);
            let receipt = execution_state::create_shell_execution_receipt(
                &prepared,
                channel,
                true,
                false,
                Duration::from_secs(60),
            );
            let token = match receipt {
                Err(error) if fallback == Some("unknown") => {
                    assert!(error.contains("approval fallback is invalid"));
                    admission_refusals += 1;
                    None
                }
                Ok(token) if fallback != Some("unknown") => Some(token),
                _ => panic!("unexpected receipt admission"),
            };
            for ack in [Some(Accepted), Some(Rejected), None] {
                // A spurious poll timeout must keep waiting. Close on the next
                // poll; no fallback or ACK suffix may turn that into a grant.
                let mut polls = 0;
                let deadline = timeout.map(|wait| Instant::now() + wait);
                let error = wait_for_prompt_input_with(deadline, |millis| {
                    assert_eq!(millis, -1);
                    polls += 1;
                    match polls {
                        1 => Ok(PromptWaitOutcome::TimedOut),
                        2 => Err(std::io::ErrorKind::BrokenPipe.into()),
                        _ => panic!("wait continued after terminal failure"),
                    }
                })
                .unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
                assert_eq!(polls, 2);
                let mut io = FakeInteractionIo::answering(
                    std::iter::once(Err(error.to_string())).chain(ack.map(Ok)),
                );
                assert_eq!(
                    resolve_owned_interactions(&requirements, &compiled, &mut io),
                    Err(error.to_string())
                );
                assert_eq!(io.prompts.len(), 1);
                assert_eq!(io.answers.len(), usize::from(ack.is_some()));
                assert!(!io
                    .notifications
                    .iter()
                    .any(|line| line.contains("fallback:")));
                attempts += 1;

                // Independently submit the impossible outcome to storage.
                if let Some(token) = &token {
                    let error = arm_shell_execution_receipt(
                        token,
                        channel,
                        Some(ShellApprovalOutcome::TimedOut),
                        ack == Some(Accepted),
                    )
                    .unwrap_err();
                    assert!(error.contains("approval fallback blocks"));
                    assert!(matches!(
                        shell_execution_receipt_context(token, channel),
                        Err(error) if error.contains("not armed")
                    ));
                    refused_arms += 1;
                }
            }
            if let Some(token) = token {
                let mut io = FakeInteractionIo::answering([Ok(Accepted), Ok(Accepted)]);
                let Ok(OwnedInteractionResolution::Authorized {
                    approval,
                    warn_acknowledged,
                }) = resolve_owned_interactions(&requirements, &compiled, &mut io)
                else {
                    panic!("explicit approval and ACK must still permit arming");
                };
                assert_eq!(approval, Some(ShellApprovalOutcome::Granted));
                assert!(warn_acknowledged);
                arm_shell_execution_receipt(&token, channel, approval, warn_acknowledged).unwrap();
                assert!(shell_execution_receipt_context(&token, channel).is_ok());
                execution_state::discard_shell_execution_receipt(&token, channel).unwrap();
                grants += 1;
            }
        }
        assert_eq!(
            (attempts, refused_arms, admission_refusals, grants),
            (15, 12, 1, 4)
        );
        // Schedules at the wait boundary, not additional timeout resolutions.
        println!(
            "TIRITH_OBS independent_ack indefinite_wait {attempts} {refused_arms} {admission_refusals} {grants}"
        );
    }

    #[test]
    fn owned_approval_grant_authorizes_without_inventing_warn_ack() {
        let requirements = approval_requirements(ApprovalFallback::Block, None, None);
        let mut io = FakeInteractionIo::answering([Ok(PromptAnswer::Accepted)]);

        let resolution = resolve_owned_interactions(&requirements, &dlp(&[]), &mut io).unwrap();

        assert_eq!(
            resolution,
            OwnedInteractionResolution::Authorized {
                approval: Some(ShellApprovalOutcome::Granted),
                warn_acknowledged: false,
            }
        );
        assert_eq!(io.prompts.len(), 1);
        assert_eq!(io.prompts[0].1, None);
    }

    #[test]
    fn owned_timeout_uses_frozen_warn_fallback_then_requires_warn_ack() {
        let timeout = Duration::from_secs(7);
        let requirements = approval_requirements(ApprovalFallback::Warn, Some(timeout), Some(2));
        let mut io =
            FakeInteractionIo::answering([Ok(PromptAnswer::TimedOut), Ok(PromptAnswer::Accepted)]);

        let resolution = resolve_owned_interactions(&requirements, &dlp(&[]), &mut io).unwrap();

        assert_eq!(
            resolution,
            OwnedInteractionResolution::Authorized {
                approval: Some(ShellApprovalOutcome::TimedOut),
                warn_acknowledged: true,
            }
        );
        assert_eq!(io.prompts.len(), 2);
        assert_eq!(io.prompts[0].1, Some(timeout));
        assert_eq!(io.prompts[1].1, None);
        assert!(io
            .notifications
            .iter()
            .any(|message| message.ends_with("fallback: warn")));
    }

    #[test]
    fn block_fallback_stops_before_warning_ack() {
        let requirements = approval_requirements(ApprovalFallback::Block, None, Some(3));
        let mut io = FakeInteractionIo::answering([Ok(PromptAnswer::TimedOut)]);

        let resolution = resolve_owned_interactions(&requirements, &dlp(&[]), &mut io).unwrap();

        assert_eq!(resolution, OwnedInteractionResolution::Blocked);
        assert_eq!(io.prompts.len(), 1, "warn acknowledgement must not run");
        assert!(io
            .notifications
            .iter()
            .any(|message| message.ends_with("fallback: block")));
    }

    #[test]
    fn explicit_approval_rejection_blocks_every_fallback_without_arming_metadata() {
        for fallback in [
            ApprovalFallback::Allow,
            ApprovalFallback::Warn,
            ApprovalFallback::Block,
        ] {
            let requirements = approval_requirements(fallback, Some(Duration::from_secs(7)), None);
            let mut io = FakeInteractionIo::answering([Ok(PromptAnswer::Rejected)]);

            let resolution = resolve_owned_interactions(&requirements, &dlp(&[]), &mut io).unwrap();

            assert_eq!(resolution, OwnedInteractionResolution::Blocked);
            assert_eq!(io.prompts.len(), 1);
            assert!(io
                .notifications
                .iter()
                .any(|message| message.ends_with("approval rejected — command blocked")));
            assert!(io
                .notifications
                .iter()
                .all(|message| !message.contains("fallback:")));
        }
    }

    #[test]
    fn prompt_error_never_activates_permissive_fallback() {
        let requirements = approval_requirements(ApprovalFallback::Allow, None, None);
        let mut io = FakeInteractionIo::answering([Err("tty read failed".to_string())]);

        let error = resolve_owned_interactions(&requirements, &dlp(&[]), &mut io).unwrap_err();

        assert_eq!(error, "tty read failed");
        assert!(io
            .notifications
            .iter()
            .all(|message| !message.contains("fallback:")));
    }

    #[test]
    fn warning_ack_rejection_blocks_without_approval_metadata() {
        let requirements = ReceiptInteractionRequirements {
            approval: None,
            warn_ack_findings: Some(1),
        };
        let mut io = FakeInteractionIo::answering([Ok(PromptAnswer::Rejected)]);

        let resolution = resolve_owned_interactions(&requirements, &dlp(&[]), &mut io).unwrap();

        assert_eq!(resolution, OwnedInteractionResolution::Blocked);
        assert_eq!(io.prompts.len(), 1);
        assert_eq!(
            io.notifications.last().map(String::as_str),
            Some("tirith: warnings not acknowledged — command blocked")
        );
    }

    #[test]
    fn captured_interaction_io_dlp_redacts_policy_canaries_before_terminal_sanitizing() {
        let canary = "C02_RECEIPT_INTERACTION_CANARY";
        let patterns = vec![regex::escape(canary)];
        let requirements = ReceiptInteractionRequirements {
            approval: Some(ApprovalPrompt {
                timeout: None,
                fallback: ApprovalFallback::Block,
                rule: "rule C02_RECEIPT_INTERACTION_CANARY\u{1b}[31m\nforged",
                description:
                    "description C02_RECEIPT_INTERACTION_CANARY\u{1b}]0;owned\u{07}\nforged",
            }),
            warn_ack_findings: None,
        };
        let mut io = FakeInteractionIo::answering([Ok(PromptAnswer::Accepted)]);

        let resolution =
            resolve_owned_interactions(&requirements, &dlp(&patterns), &mut io).unwrap();

        assert!(matches!(
            resolution,
            OwnedInteractionResolution::Authorized {
                approval: Some(ShellApprovalOutcome::Granted),
                warn_acknowledged: false,
            }
        ));
        let captured = io.notifications.join("\n");
        assert!(
            !captured.contains(canary),
            "captured IO leaked {captured:?}"
        );
        assert!(captured.contains("[REDACTED:custom]"));
        assert!(!captured.contains('\u{1b}'));
        assert!(!captured.contains("\nforged"));
        assert!(io.notifications.iter().all(|line| !line.contains('\n')));
    }

    #[test]
    fn bash_preexec_is_the_only_channel_that_cannot_prompt() {
        assert!(!channel_can_own_interactions(
            ShellReceiptChannel::BashPreexec
        ));
        for channel in [
            ShellReceiptChannel::Zsh,
            ShellReceiptChannel::Fish,
            ShellReceiptChannel::BashEnter,
            ShellReceiptChannel::PowerShell,
        ] {
            assert!(channel_can_own_interactions(channel));
        }
    }

    #[test]
    fn armed_exit_contract_has_no_protocol_v2_exit_three() {
        let mut verdict = Verdict::allow_fast(0, Default::default());
        assert_eq!(armed_receipt_exit_code(&verdict, false, None), 0);

        verdict.action = Action::Warn;
        assert_eq!(armed_receipt_exit_code(&verdict, false, None), 2);
        assert_eq!(
            armed_receipt_exit_code(&verdict, false, Some(ShellApprovalOutcome::Granted)),
            2,
            "approval does not erase an advisory warning"
        );
        assert_eq!(armed_receipt_exit_code(&verdict, true, None), 0);

        verdict.action = Action::WarnAck;
        assert_eq!(armed_receipt_exit_code(&verdict, true, None), 0);
        assert_eq!(armed_receipt_exit_code(&verdict, false, None), 1);

        verdict.action = Action::Block;
        assert_eq!(armed_receipt_exit_code(&verdict, false, None), 1);
        verdict.bypass_honored = true;
        assert_eq!(armed_receipt_exit_code(&verdict, false, None), 0);
    }

    #[cfg(unix)]
    #[test]
    fn poll_eintr_reuses_one_monotonic_deadline() {
        let deadline = Instant::now().checked_add(Duration::from_secs(1)).unwrap();
        let mut timeouts = Vec::new();

        let ready = wait_for_prompt_input_with(Some(deadline), |timeout_ms| {
            timeouts.push(timeout_ms);
            if timeouts.len() == 1 {
                Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
            } else {
                Ok(PromptWaitOutcome::Input)
            }
        })
        .unwrap();

        assert_eq!(ready, PromptWaitOutcome::Input);
        assert_eq!(timeouts.len(), 2);
        assert!(timeouts[1] <= timeouts[0], "EINTR must not reset timeout");
        assert!(timeouts.iter().all(|timeout| *timeout > 0));
    }

    #[cfg(unix)]
    #[test]
    fn poll_chunk_timeout_rechecks_the_original_deadline() {
        let deadline = Instant::now().checked_add(Duration::from_secs(1)).unwrap();
        let mut calls = 0;
        let ready = wait_for_prompt_input_with(Some(deadline), |_| {
            calls += 1;
            Ok(if calls > 1 {
                PromptWaitOutcome::Input
            } else {
                PromptWaitOutcome::TimedOut
            })
        })
        .unwrap();

        assert_eq!(ready, PromptWaitOutcome::Input);
        assert_eq!(calls, 2);
    }

    #[cfg(unix)]
    #[test]
    fn expired_prompt_deadline_never_polls() {
        let deadline = Instant::now();
        let ready = wait_for_prompt_input_with(Some(deadline), |_| {
            panic!("expired deadline must not invoke poll")
        })
        .unwrap();
        assert_eq!(ready, PromptWaitOutcome::TimedOut);
    }

    #[cfg(unix)]
    #[test]
    fn prompt_response_accepts_only_trimmed_y_or_yes() {
        for accepted in [b"y".as_slice(), b" Y ", b"yes", b"YeS"] {
            assert_eq!(
                classify_prompt_response(accepted).unwrap(),
                PromptAnswer::Accepted
            );
        }
        for rejected in [b"".as_slice(), b"n", b"yep", b"yes please"] {
            assert_eq!(
                classify_prompt_response(rejected).unwrap(),
                PromptAnswer::Rejected
            );
        }
        assert!(classify_prompt_response(&[0xff]).is_err());
    }

    #[cfg(unix)]
    fn assert_same_terminal_mode(actual: &libc::termios, expected: &libc::termios) {
        assert_eq!(actual.c_iflag, expected.c_iflag);
        assert_eq!(actual.c_oflag, expected.c_oflag);
        assert_eq!(actual.c_cflag, expected.c_cflag);
        assert_eq!(actual.c_lflag, expected.c_lflag);
        assert_eq!(actual.c_cc, expected.c_cc);
        assert_eq!(unsafe { libc::cfgetispeed(actual) }, unsafe {
            libc::cfgetispeed(expected)
        });
        assert_eq!(unsafe { libc::cfgetospeed(actual) }, unsafe {
            libc::cfgetospeed(expected)
        });
    }

    #[cfg(unix)]
    #[test]
    fn terminal_mode_guard_restores_full_mode_on_restore_and_unwind() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        use std::os::fd::FromRawFd as _;

        let mut master = -1;
        let mut slave = -1;
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(
            opened,
            0,
            "openpty failed: {}",
            std::io::Error::last_os_error()
        );
        let _master = unsafe { File::from_raw_fd(master) };
        let slave = unsafe { File::from_raw_fd(slave) };
        let fd = slave.as_raw_fd();

        let mut noncanonical = tcgetattr_retry(fd).unwrap();
        noncanonical.c_lflag &= !(libc::ICANON | libc::ECHO);
        noncanonical.c_iflag &= !libc::ICRNL;
        tcsetattr_retry(fd, &noncanonical).unwrap();
        let original = tcgetattr_retry(fd).unwrap();

        let mut guard = TerminalModeGuard::activate(fd).unwrap();
        let active = tcgetattr_retry(fd).unwrap();
        assert_ne!(active.c_iflag & libc::ICRNL, 0, "Enter ends the answer");
        assert_eq!(
            active.c_lflag & (libc::ICANON | libc::ECHO),
            libc::ICANON | libc::ECHO
        );
        guard.restore().unwrap();
        assert_same_terminal_mode(&tcgetattr_retry(fd).unwrap(), &original);

        let unwound = std::panic::catch_unwind(|| {
            let _guard = TerminalModeGuard::activate(fd).unwrap();
            panic!("exercise terminal-mode Drop during unwind");
        });
        assert!(unwound.is_err());
        assert_same_terminal_mode(&tcgetattr_retry(fd).unwrap(), &original);
    }

    #[cfg(unix)]
    fn reset_signal_to_default(signal: libc::c_int) -> Result<(), String> {
        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction = libc::SIG_DFL;
        if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0
            || unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0
        {
            return Err(format!(
                "reset signal {signal} disposition: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut set = unsafe { std::mem::zeroed::<libc::sigset_t>() };
        if unsafe { libc::sigemptyset(&mut set) } != 0
            || unsafe { libc::sigaddset(&mut set, signal) } != 0
        {
            return Err(format!(
                "prepare signal {signal} unmask: {}",
                std::io::Error::last_os_error()
            ));
        }
        let unmasked =
            unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) };
        if unmasked != 0 {
            return Err(format!(
                "unblock signal {signal}: {}",
                std::io::Error::from_raw_os_error(unmasked)
            ));
        }
        Ok(())
    }

    #[cfg(unix)]
    fn wait_for_child_exit(
        child: &mut std::process::Child,
        timeout: Duration,
    ) -> Result<std::process::ExitStatus, String> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| "child wait deadline overflowed".to_string())?;
        loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|error| format!("poll child status: {error}"))?
            {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(format!("child did not exit within {timeout:?}"));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(unix)]
    fn force_kill_and_reap_child(child: &mut std::process::Child) -> Result<(), String> {
        if child
            .try_wait()
            .map_err(|error| format!("poll child before forced cleanup: {error}"))?
            .is_some()
        {
            return Ok(());
        }
        if unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGKILL) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(format!("force-kill prompt child: {error}"));
            }
        }
        wait_for_child_exit(child, Duration::from_secs(5)).map(|_| ())
    }

    #[cfg(unix)]
    fn reap_after_pty_close_or_force(child: &mut std::process::Child) -> String {
        match wait_for_child_exit(child, Duration::from_millis(250)) {
            Ok(status) => format!("child exited after PTY close with {status}"),
            Err(wait_error) => {
                let cleanup = force_kill_and_reap_child(child);
                format!("{wait_error}; forced cleanup: {cleanup:?}")
            }
        }
    }

    #[cfg(unix)]
    fn take_child_stderr(child: &mut std::process::Child) -> String {
        use std::io::Read as _;

        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            if let Err(error) = pipe.read_to_string(&mut stderr) {
                return format!("<failed to read child stderr: {error}>");
            }
        }
        stderr
    }

    #[cfg(unix)]
    fn wait_for_terminal_flags(
        fd: RawFd,
        child: &mut std::process::Child,
        required: libc::tcflag_t,
        timeout: Duration,
    ) -> Result<libc::termios, String> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| "terminal-mode wait deadline overflowed".to_string())?;
        loop {
            let mode =
                tcgetattr_retry(fd).map_err(|error| format!("read PTY terminal mode: {error}"))?;
            if mode.c_lflag & required == required {
                return Ok(mode);
            }
            if let Some(status) = child
                .try_wait()
                .map_err(|error| format!("poll prompt child status: {error}"))?
            {
                return Err(format!(
                    "prompt child exited with {status} before terminal flags {required:#x} became active; last flags={:#x}",
                    mode.c_lflag
                ));
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "terminal flags {required:#x} did not become active within {timeout:?}; last flags={:#x}",
                    mode.c_lflag
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(unix)]
    fn wait_for_pty_marker(
        master: &mut File,
        child: &mut std::process::Child,
        marker: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        use std::io::Read as _;

        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| "PTY marker deadline overflowed".to_string())?;
        let mut transcript = Vec::new();
        loop {
            if transcript
                .windows(marker.len())
                .any(|window| window == marker)
            {
                return Ok(transcript);
            }
            if let Some(status) = child
                .try_wait()
                .map_err(|error| format!("poll prompt child status: {error}"))?
            {
                return Err(format!(
                    "prompt child exited before marker with {status}; PTY output: {}",
                    String::from_utf8_lossy(&transcript)
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format!(
                    "PTY marker was not observed within {timeout:?}; output: {}",
                    String::from_utf8_lossy(&transcript)
                ));
            }
            let remaining = deadline.duration_since(now);
            let timeout_ms = remaining.as_millis().clamp(1, 100) as libc::c_int;
            let mut descriptor = libc::pollfd {
                fd: master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let polled = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
            if polled < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("poll PTY master: {error}"));
            }
            if polled == 0 {
                continue;
            }
            if descriptor.revents & libc::POLLNVAL != 0 {
                return Err("PTY master descriptor became invalid".to_string());
            }
            if descriptor.revents & libc::POLLIN != 0 {
                let mut buffer = [0u8; 512];
                match master.read(&mut buffer) {
                    Ok(0) => return Err("PTY master closed before marker".to_string()),
                    Ok(read) => transcript.extend_from_slice(&buffer[..read]),
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(format!("read PTY master: {error}")),
                }
                continue;
            }
            if descriptor.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                return Err(format!(
                    "PTY master closed before marker; output: {}",
                    String::from_utf8_lossy(&transcript)
                ));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn signal_during_owned_prompt_restores_exact_terminal_mode_before_propagation() {
        const CHILD_ENV: &str = "TIRITH_TEST_OWNED_PROMPT_SIGNAL_CHILD";
        const READY_MARKER: &str = "TIRITH_SIGNAL_PROMPT_READY";
        const TEST_NAME: &str = "cli::check::receipt_interaction_tests::signal_during_owned_prompt_restores_exact_terminal_mode_before_propagation";

        if std::env::var_os(CHILD_ENV).is_some() {
            reset_signal_to_default(libc::SIGTERM).expect("prepare default SIGTERM disposition");
            let resolution = with_controlling_tty(|tty| {
                tty.prompt(&format!("{READY_MARKER} [y/N] "), None)
                    .map(|_| ())
            });
            if resolution.is_ok() {
                println!("TIRITH_EXECUTION_RECEIPT=must-not-be-emitted");
            }
            panic!("owned prompt returned instead of propagating SIGTERM: {resolution:?}");
        }

        use std::io::Read as _;
        use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
        use std::process::{Command, Stdio};

        let mut master_fd = -1;
        let mut slave_fd = -1;
        let opened = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(
            opened,
            0,
            "openpty failed: {}",
            std::io::Error::last_os_error()
        );
        let mut master = unsafe { File::from_raw_fd(master_fd) };
        let slave = unsafe { File::from_raw_fd(slave_fd) };
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(
                flags >= 0
                    && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
                "set PTY close-on-exec: {}",
                std::io::Error::last_os_error()
            );
        }

        let mut noncanonical = tcgetattr_retry(slave.as_raw_fd()).unwrap();
        noncanonical.c_lflag &= !(libc::ICANON | libc::ECHO);
        noncanonical.c_cc[libc::VMIN] = 3;
        noncanonical.c_cc[libc::VTIME] = 2;
        tcsetattr_retry(slave.as_raw_fd(), &noncanonical).unwrap();
        // The PTY attributes are shared, while Darwin may invalidate the
        // retained slave endpoint after its controlling session leader exits.
        // Sample and verify the durable master endpoint on both sides.
        let original = tcgetattr_retry(master.as_raw_fd()).unwrap();

        let child_stdin = slave.try_clone().expect("clone PTY slave for stdin");
        let mut command =
            Command::new(std::env::current_exe().expect("locate current unit-test executable"));
        command
            .args(["--exact", TEST_NAME, "--test-threads=1", "--nocapture"])
            .env(CHILD_ENV, "1")
            .stdin(Stdio::from(child_stdin))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // libc's ioctl request type varies: c_ulong on glibc/macOS,
                // c_int on musl. Infer the target ABI instead of forcing either
                // width, so both native and aarch64-musl test harnesses compile.
                if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::tcsetpgrp(libc::STDIN_FILENO, libc::getpgrp()) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().expect("spawn owned-prompt signal child");
        // The child owns the slave side after spawn. Keep only the master in
        // the parent so Darwin cannot observe a competing retained slave
        // endpoint while the child establishes and tears down its session.
        drop(slave);
        let transcript = match wait_for_pty_marker(
            &mut master,
            &mut child,
            READY_MARKER.as_bytes(),
            Duration::from_secs(5),
        ) {
            Ok(transcript) => transcript,
            Err(error) => {
                drop(master);
                let cleanup = reap_after_pty_close_or_force(&mut child);
                let stderr = take_child_stderr(&mut child);
                panic!("{error}; cleanup state: {cleanup}; child stderr: {stderr}");
            }
        };
        let active = match wait_for_terminal_flags(
            master.as_raw_fd(),
            &mut child,
            libc::ICANON | libc::ECHO,
            Duration::from_secs(1),
        ) {
            Ok(active) => active,
            Err(error) => {
                let trailing = wait_for_pty_marker(
                    &mut master,
                    &mut child,
                    b"TIRITH_UNREACHABLE_DIAGNOSTIC_MARKER",
                    Duration::from_millis(100),
                )
                .expect_err("diagnostic marker must remain absent");
                drop(master);
                let cleanup = reap_after_pty_close_or_force(&mut child);
                let stderr = take_child_stderr(&mut child);
                panic!(
                    "{error}; PTY output: {}; trailing state: {trailing}; cleanup state: {cleanup}; child stderr: {stderr}",
                    String::from_utf8_lossy(&transcript),
                );
            }
        };
        assert_eq!(
            active.c_lflag & (libc::ICANON | libc::ECHO),
            libc::ICANON | libc::ECHO
        );

        assert_eq!(
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
            0,
            "send SIGTERM to prompt child: {}",
            std::io::Error::last_os_error()
        );
        let status = match wait_for_child_exit(&mut child, Duration::from_secs(5)) {
            Ok(status) => status,
            Err(error) => {
                let mode = tcgetattr_retry(master.as_raw_fd())
                    .map(|mode| format!("{:#x}", mode.c_lflag))
                    .unwrap_or_else(|mode_error| format!("unavailable ({mode_error})"));
                let trailing = wait_for_pty_marker(
                    &mut master,
                    &mut child,
                    b"TIRITH_UNREACHABLE_DIAGNOSTIC_MARKER",
                    Duration::from_millis(100),
                )
                .expect_err("diagnostic marker must remain absent");
                drop(master);
                let cleanup = reap_after_pty_close_or_force(&mut child);
                let stderr = take_child_stderr(&mut child);
                panic!(
                    "{error}; terminal flags after SIGTERM={mode}; trailing state: {trailing}; cleanup state: {cleanup}; child stderr: {stderr}"
                );
            }
        };
        let mut stdout = String::new();
        child
            .stdout
            .take()
            .expect("prompt child stdout")
            .read_to_string(&mut stdout)
            .expect("read prompt child stdout");
        let stderr = take_child_stderr(&mut child);

        assert_eq!(
            status.signal(),
            Some(libc::SIGTERM),
            "child did not propagate SIGTERM; status={status}, stdout={stdout}, stderr={stderr}, PTY output={}",
            String::from_utf8_lossy(&transcript)
        );
        assert_same_terminal_mode(&tcgetattr_retry(master.as_raw_fd()).unwrap(), &original);
        assert!(
            !stdout.contains("TIRITH_EXECUTION_RECEIPT="),
            "signal path emitted a receipt token: {stdout}"
        );
    }

    /// Re-run `test_name` from this test binary as a child whose controlling
    /// terminal is a fresh PTY, as the shell hook runs `tirith check`. The
    /// parent keeps only the master side.
    #[cfg(unix)]
    fn spawn_controlling_tty_child(
        test_name: &str,
        child_env: &str,
        child_mode: &str,
    ) -> (File, std::process::Child) {
        use std::os::fd::FromRawFd as _;
        use std::os::unix::process::CommandExt as _;
        use std::process::{Command, Stdio};

        let mut master_fd = -1;
        let mut slave_fd = -1;
        let opened = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(
            opened,
            0,
            "openpty failed: {}",
            std::io::Error::last_os_error()
        );
        let master = unsafe { File::from_raw_fd(master_fd) };
        let slave = unsafe { File::from_raw_fd(slave_fd) };
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(
                flags >= 0
                    && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
                "set PTY close-on-exec: {}",
                std::io::Error::last_os_error()
            );
        }
        let mut command =
            Command::new(std::env::current_exe().expect("locate current unit-test executable"));
        command
            .args(["--exact", test_name, "--test-threads=1", "--nocapture"])
            .env(child_env, child_mode)
            .stdin(Stdio::from(
                slave.try_clone().expect("clone PTY slave for stdin"),
            ))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::tcsetpgrp(libc::STDIN_FILENO, libc::getpgrp()) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .expect("spawn controlling-terminal prompt child");
        drop(slave);
        (master, child)
    }

    /// The prompt must wait on `/dev/tty` itself. On Darwin, poll(2) reported
    /// POLLNVAL for that descriptor on every call, so every prompt failed
    /// closed about 32 ms after it appeared (#283).
    #[cfg(unix)]
    #[test]
    fn owned_prompt_waits_for_a_late_answer_and_for_its_deadline() {
        const CHILD_ENV: &str = "TIRITH_TEST_OWNED_PROMPT_WAIT_CHILD";
        const READY_MARKER: &str = "TIRITH_WAIT_PROMPT_READY";
        const TEST_NAME: &str = "cli::check::receipt_interaction_tests::owned_prompt_waits_for_a_late_answer_and_for_its_deadline";

        if let Some(mode) = std::env::var_os(CHILD_ENV) {
            let timeout = (mode == "deadline").then(|| Duration::from_millis(300));
            let resolution =
                with_controlling_tty(|tty| tty.prompt(&format!("{READY_MARKER} [y/N] "), timeout));
            println!("TIRITH_PROMPT_RESULT={resolution:?}");
            return;
        }

        use std::io::Read as _;

        for (mode, answer, expected) in [
            ("answer", Some(b"y\n".as_slice()), "Ok(Accepted)"),
            ("deadline", None, "Ok(TimedOut)"),
        ] {
            let (mut master, mut child) = spawn_controlling_tty_child(TEST_NAME, CHILD_ENV, mode);
            if let Err(error) = wait_for_pty_marker(
                &mut master,
                &mut child,
                READY_MARKER.as_bytes(),
                Duration::from_secs(5),
            ) {
                drop(master);
                let cleanup = reap_after_pty_close_or_force(&mut child);
                let stderr = take_child_stderr(&mut child);
                panic!("{mode}: {error}; cleanup state: {cleanup}; child stderr: {stderr}");
            }
            if let Some(answer) = answer {
                // Type well after the prompt began waiting, as a person does.
                std::thread::sleep(Duration::from_millis(250));
                if let Err(error) = master.write_all(answer) {
                    drop(master);
                    let cleanup = reap_after_pty_close_or_force(&mut child);
                    let mut stdout = String::new();
                    if let Some(mut pipe) = child.stdout.take() {
                        let _ = pipe.read_to_string(&mut stdout);
                    }
                    let stderr = take_child_stderr(&mut child);
                    panic!(
                        "{mode}: type the prompt answer: {error}; cleanup state: {cleanup}; child stdout: {stdout}; child stderr: {stderr}"
                    );
                }
            }
            // Keep draining the master as a terminal emulator does: restoring
            // the terminal mode waits for the echoed answer to be read.
            let drained = wait_for_pty_marker(
                &mut master,
                &mut child,
                b"TIRITH_UNREACHABLE_DIAGNOSTIC_MARKER",
                Duration::from_secs(5),
            )
            .expect_err("diagnostic marker must remain absent");
            // Draining ends when the child exits or its PTY side closes.
            assert!(
                !drained.starts_with("PTY marker was not observed"),
                "{mode}: {drained}"
            );
            let status = match wait_for_child_exit(&mut child, Duration::from_secs(5)) {
                Ok(status) => status,
                Err(error) => {
                    drop(master);
                    let cleanup = reap_after_pty_close_or_force(&mut child);
                    let stderr = take_child_stderr(&mut child);
                    panic!("{mode}: {error}; cleanup state: {cleanup}; child stderr: {stderr}");
                }
            };
            let mut stdout = String::new();
            child
                .stdout
                .take()
                .expect("prompt child stdout")
                .read_to_string(&mut stdout)
                .expect("read prompt child stdout");
            let stderr = take_child_stderr(&mut child);
            assert!(
                status.success(),
                "{mode}: prompt child failed with {status}; stdout={stdout}; stderr={stderr}"
            );
            assert!(
                stdout.contains(&format!("TIRITH_PROMPT_RESULT={expected}")),
                "{mode}: expected {expected}; stdout={stdout}; stderr={stderr}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn closed_stdout_rolls_back_without_default_sigpipe_termination() {
        const CHILD_ENV: &str = "TIRITH_TEST_RECEIPT_SIGPIPE_CHILD";
        const TEST_NAME: &str = "cli::check::receipt_interaction_tests::closed_stdout_rolls_back_without_default_sigpipe_termination";

        if std::env::var_os(CHILD_ENV).is_some() {
            reset_signal_to_default(libc::SIGPIPE).expect("prepare default SIGPIPE disposition");
            let mut pipe = [-1; 2];
            assert_eq!(
                unsafe { libc::pipe(pipe.as_mut_ptr()) },
                0,
                "create broken pipe"
            );
            unsafe {
                libc::close(pipe[0]);
            }
            let mut broken_pipe = unsafe { File::from_raw_fd(pipe[1]) };
            let broken_pipe_fd = broken_pipe.as_raw_fd();

            let mut rolled_back = false;
            let mut suppressed_during_rollback = false;
            let result = publish_with_sigpipe_rollback(
                broken_pipe_fd,
                || writeln!(broken_pipe, "receipt-bearer").and_then(|()| broken_pipe.flush()),
                || {
                    #[cfg(target_os = "macos")]
                    {
                        suppressed_during_rollback =
                            unsafe { libc::fcntl(broken_pipe_fd, DARWIN_F_GETNOSIGPIPE) } == 1;
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        let mut current = unsafe { std::mem::zeroed::<libc::sigset_t>() };
                        let inspected = unsafe {
                            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut current)
                        };
                        if inspected != 0 {
                            return Err(format!(
                                "inspect rollback signal mask: {}",
                                std::io::Error::from_raw_os_error(inspected)
                            ));
                        }
                        suppressed_during_rollback =
                            unsafe { libc::sigismember(&current, libc::SIGPIPE) } == 1;
                    }
                    rolled_back = true;
                    Ok(())
                },
            );
            assert!(result.is_err(), "broken stdout must fail publication");
            assert!(rolled_back, "publication failure did not invoke rollback");
            assert!(
                suppressed_during_rollback,
                "rollback ran without active SIGPIPE suppression"
            );
            assert!(
                !signal_is_pending(libc::SIGPIPE).expect("inspect final SIGPIPE state"),
                "publication left its generated SIGPIPE pending"
            );
            return;
        }

        use std::process::{Command, Stdio};

        let output =
            Command::new(std::env::current_exe().expect("locate current unit-test executable"))
                .args(["--exact", TEST_NAME, "--test-threads=1", "--nocapture"])
                .env(CHILD_ENV, "1")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .expect("spawn closed-stdout publication child");
        assert!(
            output.status.success(),
            "closed-stdout publication child failed with {}; stdout: {}; stderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(test)]
mod contextual_display_tests {
    use super::*;
    use tirith_core::verdict::{Evidence, Finding, RuleId, Severity};

    pub(super) fn finding() -> Finding {
        Finding {
            rule_id: RuleId::PlainHttpToSink,
            severity: Severity::Medium,
            title: "network warning".into(),
            description: "context fixture".into(),
            evidence: vec![Evidence::Url {
                raw: "http://0x7f.0x/path".into(),
            }],
            human_view: None,
            agent_view: None,
            mitre_id: None,
            custom_rule_id: None,
        }
    }

    #[test]
    fn receipt_display_waits_for_both_authorities_and_audits_each_pair_once() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.set_env("TIRITH_LOG", "1");
        // The audit writer resolves the process-cached session ID itself.
        let session = tirith_core::session::resolve_session_id();
        let mut verdict = Verdict::from_findings(vec![finding(), finding()], 3, Default::default());
        verdict.action = Action::WarnAck;
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[]);
        let curl = "curl http://0x7f.0x/path";
        let both = "curl http://0x7f.0x/path; wget http://0x7f.0x/path";

        // Duplicate findings must not cool one another. On the second call
        // one authority is old but the other is new, so both remain visible.
        for (command, hidden) in [(curl, false), (both, false), (both, true)] {
            let mut out = Vec::new();
            render_receipt_display(
                &verdict,
                &session,
                false,
                &compiled,
                &mut out,
                command,
                ShellType::Posix,
            )
            .unwrap();
            let text = String::from_utf8(out).unwrap();
            let visible = if hidden { 0 } else { 2 };
            assert_eq!(text.matches("network warning").count(), visible);
            assert_eq!(text.contains("2 repeated warning(s) suppressed"), hidden);
        }

        let log = std::fs::read_to_string(tirith_core::audit::audit_log_path().unwrap()).unwrap();
        // Zero cooled pairs, then one, then two. Not one rollup per duplicate.
        assert_eq!(log.lines().count(), 3);
        for line in log.lines() {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(row["session_id"], session);
            assert_eq!(row["event"], "finding_suppressed");
            assert_eq!(row["detail"], "rule_id=plain_http_to_sink");
        }
    }

    #[test]
    fn display_cooldown_preserves_decisions_and_independent_obligations() {
        use tirith_core::escalation::{
            post_process_verdict_for_shell, EscalationAction, EscalationRule,
        };
        use tirith_core::policy::{ApprovalRule, Policy};
        use tirith_core::session_warnings::load;

        const WARN: (Action, i32, &str) = (Action::Warn, 2, "WARNING");
        const ACK: (Action, i32, &str) = (Action::WarnAck, 3, "CONFIRMATION REQUIRED");
        const BLOCK: (Action, i32, &str) = (Action::Block, 1, "BLOCKED");
        let mut classes = 0;
        let mut first_visible = 0;
        let mut hidden = 0;
        let mut blocks = 0;
        let mut acks = 0;
        let mut approvals = 0;
        let mut rollups = 0;
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[]);
        for (command, authorities) in [
            ("curl http://0x7f.0x/path", 1),
            ("curl http://0x7f.0x/path; wget http://0x7f.0x/path", 2),
        ] {
            for approval in [false, true] {
                // The two ACK displays prime the cooldown AND the repeat
                // threshold. Both subsequent blocks must still show the cause.
                for stages in [&[WARN][..], &[ACK, BLOCK][..]] {
                    let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
                    state.set_env("TIRITH_LOG", "1");
                    let session = tirith_core::session::resolve_session_id();
                    let mut policy = Policy::default();
                    if approval {
                        policy.approval_rules.push(ApprovalRule {
                            rule_ids: vec!["plain_http_to_sink".into()],
                            timeout_secs: 7,
                            fallback: "warn".into(),
                        });
                    }
                    policy.escalation.push(EscalationRule::RepeatCount {
                        rule_ids: vec!["plain_http_to_sink".into()],
                        threshold: 3,
                        window_minutes: 60,
                        action: EscalationAction::Block,
                        domain_scoped: true,
                        cooldown_minutes: 0,
                    });
                    let mut raw = Verdict::from_findings(vec![finding()], 3, Default::default());
                    raw.action = stages[0].0;
                    for &(expected, exit, label) in stages {
                        let blocked = expected == Action::Block;
                        for repeat in [false, true] {
                            let effective = post_process_verdict_for_shell(
                                &raw,
                                &policy,
                                command,
                                &session,
                                CallerContext::Cli,
                                ShellType::Posix,
                            );
                            let before = load(&session);
                            let mut out = Vec::new();
                            render_receipt_display(
                                &effective,
                                &session,
                                false,
                                &compiled,
                                &mut out,
                                command,
                                ShellType::Posix,
                            )
                            .unwrap();
                            let text = std::str::from_utf8(&out).unwrap();
                            let collapsed = text.contains("1 repeated warning(s) suppressed");
                            assert_eq!(collapsed, repeat && !blocked);
                            assert_eq!(text.contains(label), !collapsed);
                            assert_eq!(text.contains("network warning"), !collapsed);
                            assert_eq!(text.contains("(escalated:"), blocked);
                            first_visible += usize::from(
                                !repeat && !blocked && text.contains("network warning"),
                            );
                            hidden += usize::from(collapsed);
                            blocks += usize::from(text.contains("BLOCKED"));

                            assert_eq!(effective.action, expected);
                            assert_eq!(effective.action.exit_code(), exit);
                            assert_eq!(effective.findings.len(), 1);
                            assert_eq!(effective.findings[0].severity, Severity::Medium);
                            let requirements = receipt_interaction_requirements(
                                &effective,
                                effective.action == Action::WarnAck,
                            );
                            assert_eq!(
                                requirements.approval,
                                (approval && !blocked).then_some(ApprovalPrompt {
                                    timeout: Some(Duration::from_secs(7)),
                                    fallback: ApprovalFallback::Warn,
                                    rule: "plain_http_to_sink",
                                    description: "context fixture",
                                })
                            );
                            assert_eq!(
                                requirements.warn_ack_findings,
                                (expected == Action::WarnAck).then_some(1)
                            );
                            acks += usize::from(requirements.warn_ack_findings.is_some());
                            approvals += usize::from(requirements.approval.is_some());

                            let after = load(&session);
                            assert_eq!(after.cooldowns.len(), authorities);
                            if repeat || blocked {
                                assert!(after.cooldowns == before.cooldowns);
                            } else {
                                assert!(before.cooldowns.is_empty());
                            }
                            let warnings = if blocked || repeat { 2 } else { 1 };
                            assert_eq!(after.total_warnings, warnings);
                            assert_eq!(after.events.len(), warnings as usize);
                            assert!(after.events == before.events);
                            assert!(after.events.iter().all(|event| {
                                event.rule_id == "plain_http_to_sink"
                                    && event.domains.len() == authorities
                            }));
                            assert_eq!(
                                after.escalation_events.len(),
                                if blocked { 1 + usize::from(repeat) } else { 0 }
                            );
                            assert!(after.typed_events.is_empty());
                        }
                        classes += 1;
                    }

                    // One suppressed warning per session, never a block rollup.
                    let log = tirith_core::audit::audit_log_path().unwrap();
                    let audit = std::fs::read_to_string(&log).unwrap();
                    assert!(tirith_core::audit::verify_audit_log(&log, None).ok);
                    assert_eq!(audit.lines().count(), authorities);
                    for line in audit.lines() {
                        let row: serde_json::Value = serde_json::from_str(line).unwrap();
                        assert!(row["session_id"] == session);
                        assert_eq!(row["event"], "finding_suppressed");
                        assert_eq!(row["detail"], "rule_id=plain_http_to_sink");
                        rollups += 1;
                    }
                }
            }
        }
        assert_eq!((classes, first_visible, hidden, blocks), (12, 8, 8, 8));
        assert_eq!((acks, approvals, rollups), (8, 8, 12));
        println!(
            "TIRITH_OBS suppression_is_display_only display {classes} {first_visible} {hidden} {blocks} {acks} {approvals} {rollups}"
        );
    }

    #[test]
    fn receipt_display_propagates_failed_warning_and_suppression_writes() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.set_env("TIRITH_LOG", "1");
        let session = tirith_core::session::resolve_session_id();
        let path = state.roots().cwd.join("read-only-sink");
        std::fs::write(&path, []).unwrap();
        let mut verdict = Verdict::from_findings(vec![finding()], 3, Default::default());
        verdict.action = Action::WarnAck;
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[]);
        let command = "curl http://0x7f.0x/path";
        for failure in [
            "write shell receipt verdict",
            "write shell receipt suppression notice",
        ] {
            let file = std::fs::File::open(&path).unwrap();
            let error = render_receipt_display(
                &verdict,
                &session,
                false,
                &compiled,
                file,
                command,
                ShellType::Posix,
            )
            .unwrap_err();
            assert!(error.starts_with(failure));
        }
        assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
        let history = tirith_core::session_warnings::load(&session);
        assert_eq!(history.cooldowns.len(), 1);
        let log = std::fs::read_to_string(tirith_core::audit::audit_log_path().unwrap()).unwrap();
        assert_eq!(log.lines().count(), 1);
        let row: serde_json::Value = serde_json::from_str(&log).unwrap();
        assert_eq!(row["event"], "finding_suppressed");
    }

    #[test]
    fn display_cooldown_requires_every_client_authority() {
        let _state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let session = "display-authorities";
        let command = "curl http://0x7f.0x/path; wget http://0x7f.0x/path";
        let urls = tirith_core::extract::extract_urls(command, ShellType::Posix);
        let finding = finding();
        let targets: Vec<_> = finding_display_targets(&finding, &urls).collect();
        assert_eq!(targets, [Some("0x7f.0x".into()), Some("127.0.0.0".into())]);

        let mut verdict = Verdict::from_findings(vec![finding], 3, Default::default());
        assert!(!tirith_core::session_warnings::suppress_check(
            session,
            "plain_http_to_sink",
            Some("127.0.0.0"),
            tirith_core::suppression::DEFAULT_COOLDOWN_SECS,
        ));
        let display = build_display_verdict(&verdict, session, command, ShellType::Posix);
        assert!(matches!(display, (Cow::Borrowed(_), 0)));
        let (display, count) = build_display_verdict(&verdict, session, command, ShellType::Posix);
        assert_eq!(count, 1);
        assert!(display.findings.is_empty());
        assert_eq!(verdict.findings.len(), 1);

        verdict.findings[0].rule_id = RuleId::AnalysisIncomplete;
        let other = build_display_verdict(&verdict, session, command, ShellType::Posix);
        assert!(matches!(other, (Cow::Borrowed(_), 0)));
        assert_eq!(
            tirith_core::session_warnings::load(session).cooldowns.len(),
            4
        );
    }

    #[test]
    fn unscoped_repeats_filter_only_warning_indices_and_keep_ack_count() {
        let _state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let session = "display-unscoped";
        let mut warning = finding();
        warning.evidence.clear();
        let mut verdict = Verdict::from_findings(vec![warning.clone()], 3, Default::default());
        for action in [Action::Allow, Action::Block, Action::Warn] {
            verdict.action = action;
            let display =
                build_display_verdict(&verdict, session, "printf ready", ShellType::Posix);
            assert!(matches!(display, (Cow::Borrowed(_), 0)));
        }

        let mut info = warning.clone();
        info.severity = Severity::Info;
        let mut high = warning.clone();
        high.severity = Severity::High;
        verdict.findings.extend([info, warning, high]);
        verdict.action = Action::WarnAck;
        let (display, count) =
            build_display_verdict(&verdict, session, "printf ready", ShellType::Posix);
        assert_eq!(count, 2);
        assert_eq!(display.findings.len(), 2);
        assert_eq!(display.findings[0].severity, Severity::Info);
        assert_eq!(display.findings[1].severity, Severity::High);
        let requirements = receipt_interaction_requirements(&verdict, true);
        assert_eq!(requirements.warn_ack_findings, Some(4));
    }

    #[test]
    fn clean_receipt_drains_frozen_diagnostics_and_propagates_writer_failures() {
        struct Broken;
        impl std::io::Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }

        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let dir = state.roots().policy.join(".tirith");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("policy.yaml"), "strict_warn: [\n").unwrap();
        let capture = tirith_core::policy::PolicyDiagnosticCapture::start();
        tirith_core::policy::Policy::discover_local_only(state.roots().cwd.to_str());
        tirith_core::policy::freeze_captured_policy_dlp_patterns(&["policy load failed".into()]);
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[]);
        let render = |verdict: &Verdict, writer: &mut dyn std::io::Write| {
            render_receipt_display(
                verdict,
                "display-writer",
                false,
                &compiled,
                writer,
                "printf ready",
                ShellType::Posix,
            )
        };
        let clean = Verdict::allow_fast(0, Default::default());
        let mut out = Vec::new();
        render(&clean, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("tirith: policy diagnostic:"), "{text}");
        assert!(text.contains("[REDACTED:custom]"), "{text}");
        assert!(!text.contains("policy load failed"));
        assert!(capture.drain().is_empty());

        let mut silent = Vec::new();
        render(&clean, &mut silent).unwrap();
        assert!(silent.is_empty());
        let error = render(&clean, &mut Broken).unwrap_err();
        assert!(error.starts_with("flush shell receipt verdict:"), "{error}");

        let warning = Verdict::from_findings(vec![finding()], 3, Default::default());
        let error = render(&warning, &mut Broken).unwrap_err();
        assert!(error.starts_with("write shell receipt verdict:"), "{error}");
        let error = render(&warning, &mut Broken).unwrap_err();
        assert!(
            error.starts_with("write shell receipt suppression notice:"),
            "{error}"
        );
    }
}
