use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use crate::policy::{ApprovalRule, Policy};
use crate::verdict::Verdict;

/// Approval/warn-ack temp files older than this are abandoned (e.g. an
/// `--approval-check` run with no hook reading it) and removed on the next
/// write. A live hook reads + deletes within seconds, so an hour won't race.
const STALE_APPROVAL_TTL: Duration = Duration::from_secs(3600);

/// Best-effort cleanup of leaked approval/warn-ack temp files in `$TEMP`, run
/// before each fresh write. Errors are ignored — housekeeping, not required.
fn cleanup_stale_temp_files() {
    let dir = std::env::temp_dir();
    let now = SystemTime::now();
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".env") {
            continue;
        }
        if !(name.starts_with("tirith-approval-") || name.starts_with("tirith-warnack-")) {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age > STALE_APPROVAL_TTL {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Approval metadata extracted from a verdict + policy.
#[derive(Debug, Clone)]
pub struct ApprovalMetadata {
    pub requires_approval: bool,
    pub timeout_secs: u64,
    pub fallback: String,
    pub rule_id: String,
    pub description: String,
}

/// `Some(ApprovalMetadata)` if a verdict triggers any policy approval rule.
/// This policy gate applies at every supported execution boundary. A caller
/// without an interactive approval channel must refuse pending approval.
///
/// Use the resolved policy and unfiltered findings. Each finding/rule pair
/// contributes at most once. Retain the strictest fallback and longest wait
/// independently (zero is indefinite); no match means no *additional* gate.
/// The prompt names the strictest fallback's longest-waiting cause, keeping
/// the first finding on an exact tie.
/// This is a read-only reduction, not a prompt, timer or grant. Only exact
/// policy tokens grant a permissive fallback; all other spellings mean block.
pub fn check_approval(verdict: &Verdict, policy: &Policy) -> Option<ApprovalMetadata> {
    if policy.approval_rules.is_empty() {
        return None;
    }

    // Keep the cause borrowed until the reduction is complete. Only the
    // selected finding needs a sanitized description for the prompt.
    let mut matches = matching_rules(verdict, policy);
    let (mut cause, first) = matches.next()?;
    let mut fallback = fallback_rank(&first.fallback);
    let mut cause_timeout = first.timeout_secs;
    let mut timeout_secs = cause_timeout;
    for (finding, rule) in matches {
        let candidate = fallback_rank(&rule.fallback);
        if candidate > fallback
            || (candidate == fallback && waits_longer(rule.timeout_secs, cause_timeout))
        {
            cause = finding;
            fallback = candidate;
            cause_timeout = rule.timeout_secs;
        }
        if waits_longer(rule.timeout_secs, timeout_secs) {
            timeout_secs = rule.timeout_secs;
        }
    }
    let description = if cause.description.is_empty() {
        &cause.title
    } else {
        &cause.description
    };
    Some(ApprovalMetadata {
        requires_approval: true,
        timeout_secs,
        fallback: fallback.as_str().into(),
        rule_id: cause.rule_id.to_string(),
        description: sanitize_description(description),
    })
}

fn waits_longer(candidate: u64, current: u64) -> bool {
    current != 0 && (candidate == 0 || candidate > current)
}

/// A denial only needs the first match, while a prompt must compose them all.
pub(crate) fn matching_rules<'a>(
    verdict: &'a Verdict,
    policy: &'a Policy,
) -> impl Iterator<Item = (&'a crate::verdict::Finding, &'a ApprovalRule)> {
    verdict.findings.iter().flat_map(move |finding| {
        let id = finding.rule_id.to_string();
        policy
            .approval_rules
            .iter()
            .filter(move |rule| rule.rule_ids.contains(&id))
            .map(move |rule| (finding, rule))
    })
}

/// Ordered from least to most restrictive. Classify and publish the same
/// exact tokens: never trim or case-fold a malformed value into permission.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fallback {
    Allow,
    Warn,
    Block,
}

fn fallback_rank(value: &str) -> Fallback {
    match value {
        "allow" => Fallback::Allow,
        "warn" => Fallback::Warn,
        _ => Fallback::Block,
    }
}

impl Fallback {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

/// Apply approval metadata to a verdict (mutates in place).
///
/// Approval contracts compose monotonically. In particular, a generic approval
/// rule must not replace an engine-native Web3 `fallback=block` contract with an
/// allow/warn fallback merely because its finding was encountered first.
///
/// Supply a requirement from [`check_approval`], not a user's response. Missing
/// fallback or timeout on a pending verdict compares as block or indefinite,
/// respectively. Only a stricter fallback changes the existing cause. Only
/// approval fields may change; action and acknowledgement remain independent.
pub fn apply_approval(verdict: &mut Verdict, metadata: &ApprovalMetadata) {
    if verdict.requires_approval == Some(true) {
        let existing_fallback = verdict.approval_fallback.as_deref().unwrap_or("block");
        let new_is_stricter = fallback_rank(&metadata.fallback) > fallback_rank(existing_fallback);
        let fallback = if new_is_stricter {
            verdict.approval_rule = Some(metadata.rule_id.clone());
            verdict.approval_description = Some(metadata.description.clone());
            fallback_rank(&metadata.fallback)
        } else {
            // Even a tie may retain malformed metadata from an earlier source.
            fallback_rank(existing_fallback)
        }
        .as_str();
        if existing_fallback != fallback {
            verdict.approval_fallback = Some(fallback.into());
        }

        // Zero is an unbounded wait and therefore never reaches a permissive
        // fallback. Otherwise, retaining the longer timeout is monotonic for an
        // approval gate: it cannot cause execution sooner without approval.
        let existing_timeout = verdict.approval_timeout_secs.unwrap_or(0);
        verdict.approval_timeout_secs =
            Some(if existing_timeout == 0 || metadata.timeout_secs == 0 {
                0
            } else {
                existing_timeout.max(metadata.timeout_secs)
            });
        return;
    }
    verdict.requires_approval = Some(metadata.requires_approval);
    verdict.approval_timeout_secs = Some(metadata.timeout_secs);
    verdict.approval_fallback = Some(fallback_rank(&metadata.fallback).as_str().into());
    verdict.approval_rule = Some(metadata.rule_id.clone());
    verdict.approval_description = Some(metadata.description.clone());
}

/// Write approval metadata to a secure temp file and return its path. The file
/// is persisted (not auto-deleted) so shell hooks can read it after tirith exits.
/// Per ADR-7: O_EXCL + O_CREAT, mode 0600 on Unix, `.keep()` before return.
/// This publishes a request, never proof of a response. The caller must
/// refuse on write/flush/persist failure; stale-file cleanup is best effort.
pub fn write_approval_file(metadata: &ApprovalMetadata) -> Result<PathBuf, std::io::Error> {
    cleanup_stale_temp_files();
    let mut tmp = tempfile::Builder::new()
        .prefix("tirith-approval-")
        .suffix(".env")
        .tempfile()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(tmp.path(), perms)?;
    }

    writeln!(
        tmp,
        "TIRITH_REQUIRES_APPROVAL={}",
        if metadata.requires_approval {
            "yes"
        } else {
            "no"
        }
    )?;
    writeln!(tmp, "TIRITH_APPROVAL_TIMEOUT={}", metadata.timeout_secs)?;
    writeln!(
        tmp,
        "TIRITH_APPROVAL_FALLBACK={}",
        fallback_rank(&metadata.fallback).as_str()
    )?;
    writeln!(
        tmp,
        "TIRITH_APPROVAL_RULE={}",
        sanitize_rule_id(&metadata.rule_id)
    )?;
    writeln!(
        tmp,
        "TIRITH_APPROVAL_DESCRIPTION={}",
        sanitize_description(&metadata.description)
    )?;

    tmp.flush()?;

    // `.keep()` prevents auto-delete so shell hooks can read it after exit.
    let (_, path) = tmp.keep().map_err(|e| e.error)?;
    Ok(path)
}

/// Write a "no approval required" temp file for the common case.
pub fn write_no_approval_file() -> Result<PathBuf, std::io::Error> {
    cleanup_stale_temp_files();
    let mut tmp = tempfile::Builder::new()
        .prefix("tirith-approval-")
        .suffix(".env")
        .tempfile()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(tmp.path(), perms)?;
    }

    writeln!(tmp, "TIRITH_REQUIRES_APPROVAL=no")?;
    tmp.flush()?;

    let (_, path) = tmp.keep().map_err(|e| e.error)?;
    Ok(path)
}

/// Write warn-ack metadata (count + max severity) to a secure temp file for
/// hook-driven strict_warn. Same security pattern as `write_approval_file()`:
/// O_EXCL + O_CREAT, mode 0600, `.keep()` before return.
pub fn write_warn_ack_file(
    finding_count: usize,
    max_severity: &crate::verdict::Severity,
) -> Result<PathBuf, std::io::Error> {
    cleanup_stale_temp_files();
    let mut tmp = tempfile::Builder::new()
        .prefix("tirith-warnack-")
        .suffix(".env")
        .tempfile()?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(tmp.path(), perms)?;
    }

    writeln!(tmp, "TIRITH_WARN_ACK_REQUIRED=yes")?;
    writeln!(tmp, "TIRITH_WARN_ACK_FINDINGS={finding_count}")?;
    writeln!(tmp, "TIRITH_WARN_ACK_MAX_SEVERITY={max_severity}")?;

    tmp.flush()?;

    let (_, path) = tmp.keep().map_err(|e| e.error)?;
    Ok(path)
}

/// Sanitize a description per ADR-7: allowlist `[A-Za-z0-9 .,_:/()\-']`,
/// collapse consecutive spaces, cap at 200 bytes (truncated with `...`).
pub fn sanitize_description(input: &str) -> String {
    let filtered: String = input
        .chars()
        .filter(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    ' ' | '.' | ',' | '_' | ':' | '/' | '(' | ')' | '-' | '\''
                )
        })
        .collect();

    // Collapse consecutive spaces.
    let mut result = String::with_capacity(filtered.len());
    let mut prev_space = false;
    for c in filtered.chars() {
        if c == ' ' {
            if !prev_space {
                result.push(c);
            }
            prev_space = true;
        } else {
            result.push(c);
            prev_space = false;
        }
    }

    if result.len() > 200 {
        // Truncate at a UTF-8 char boundary.
        let mut end = 197;
        while end > 0 && !result.is_char_boundary(end) {
            end -= 1;
        }
        result.truncate(end);
        result.push_str("...");
    }

    result
}

/// Sanitize a rule_id to `[a-z_]+`, max 64 chars.
fn sanitize_rule_id(input: &str) -> String {
    let filtered: String = input
        .chars()
        .filter(|c| c.is_ascii_lowercase() || *c == '_')
        .take(64)
        .collect();
    filtered
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::ApprovalRule;
    use crate::verdict::{Action, Evidence, Finding, RuleId, Severity, Timings, Verdict};

    fn make_verdict(rule_id: RuleId, severity: Severity) -> Verdict {
        Verdict {
            action: Action::Block,
            findings: vec![Finding {
                rule_id,
                severity,
                title: "Test finding".to_string(),
                description: "A test finding description".to_string(),
                evidence: vec![Evidence::Text {
                    detail: "test".to_string(),
                }],
                human_view: None,
                agent_view: None,
                mitre_id: None,
                custom_rule_id: None,
            }],
            tier_reached: 3,
            bypass_requested: false,
            bypass_honored: false,
            bypass_available: false,
            interactive_detected: false,
            policy_path_used: None,
            timings_ms: Timings::default(),
            urls_extracted_count: None,
            requires_approval: None,
            approval_timeout_secs: None,
            approval_fallback: None,
            approval_rule: None,
            approval_description: None,
            escalation_reason: None,
            agent_origin: None,
            manifest_allowed_match: None,
        }
    }

    fn make_policy_with_approval(rule_ids: &[&str]) -> Policy {
        let mut policy = Policy::default();
        policy.approval_rules.push(ApprovalRule {
            rule_ids: rule_ids.iter().map(|s| s.to_string()).collect(),
            timeout_secs: 30,
            fallback: "block".to_string(),
        });
        policy
    }

    #[test]
    fn test_check_approval_matches() {
        let verdict = make_verdict(RuleId::CurlPipeShell, Severity::High);
        let policy = make_policy_with_approval(&["curl_pipe_shell"]);

        let meta = check_approval(&verdict, &policy);
        assert!(meta.is_some());
        let meta = meta.unwrap();
        assert!(meta.requires_approval);
        assert_eq!(meta.timeout_secs, 30);
        assert_eq!(meta.fallback, "block");
        assert_eq!(meta.rule_id, "curl_pipe_shell");
    }

    #[test]
    fn test_check_approval_no_match() {
        let verdict = make_verdict(RuleId::NonAsciiHostname, Severity::Medium);
        let policy = make_policy_with_approval(&["curl_pipe_shell"]);

        let meta = check_approval(&verdict, &policy);
        assert!(meta.is_none());
    }

    #[test]
    fn test_check_approval_empty_rules() {
        let verdict = make_verdict(RuleId::CurlPipeShell, Severity::High);
        let policy = Policy::default();

        let meta = check_approval(&verdict, &policy);
        assert!(meta.is_none());
    }

    #[test]
    fn check_approval_composes_all_matches_monotonically() {
        let mut verdict = make_verdict(RuleId::CurlPipeShell, Severity::High);
        let mut second = make_verdict(RuleId::DataExfiltration, Severity::Critical);
        verdict.findings.push(second.findings.remove(0));
        let mut policy = Policy {
            approval_rules: vec![
                ApprovalRule {
                    rule_ids: vec!["curl_pipe_shell".to_string()],
                    timeout_secs: 1,
                    fallback: "allow".to_string(),
                },
                ApprovalRule {
                    rule_ids: vec!["data_exfiltration".to_string()],
                    timeout_secs: 0,
                    fallback: "block".to_string(),
                },
            ],
            ..Policy::default()
        };

        let metadata = check_approval(&verdict, &policy).expect("both rules match");
        assert_eq!(metadata.fallback, "block");
        assert_eq!(metadata.timeout_secs, 0);
        assert_eq!(metadata.rule_id, "data_exfiltration");

        verdict.findings.reverse();
        policy.approval_rules.reverse();
        let reordered = check_approval(&verdict, &policy).expect("both rules still match");
        assert_eq!(reordered.fallback, "block");
        assert_eq!(reordered.timeout_secs, 0);
        assert_eq!(reordered.rule_id, "data_exfiltration");
    }

    #[test]
    fn check_approval_composes_overlapping_rules_for_one_finding() {
        let verdict = make_verdict(RuleId::CurlPipeShell, Severity::High);
        let policy = Policy {
            approval_rules: vec![
                ApprovalRule {
                    rule_ids: vec!["curl_pipe_shell".to_string()],
                    timeout_secs: 15,
                    fallback: "warn".to_string(),
                },
                ApprovalRule {
                    rule_ids: vec!["curl_pipe_shell".to_string()],
                    timeout_secs: 30,
                    fallback: "block".to_string(),
                },
            ],
            ..Policy::default()
        };

        let metadata = check_approval(&verdict, &policy).expect("both rules match");
        assert_eq!(metadata.fallback, "block");
        assert_eq!(metadata.timeout_secs, 30);
    }

    #[test]
    fn test_sanitize_description_basic() {
        assert_eq!(
            sanitize_description("Normal text with (parens) and 123"),
            "Normal text with (parens) and 123"
        );
    }

    #[test]
    fn test_sanitize_description_strips_dangerous() {
        assert_eq!(
            sanitize_description("echo $HOME; rm -rf /; `whoami`"),
            "echo HOME rm -rf / whoami"
        );
    }

    #[test]
    fn test_sanitize_description_collapses_spaces() {
        assert_eq!(
            sanitize_description("too   many    spaces"),
            "too many spaces"
        );
    }

    #[test]
    fn test_sanitize_description_truncates() {
        let long = "a".repeat(300);
        let result = sanitize_description(&long);
        assert!(result.len() <= 200);
        assert!(result.ends_with("..."));
    }

    #[test]
    fn test_sanitize_rule_id() {
        assert_eq!(sanitize_rule_id("curl_pipe_shell"), "curl_pipe_shell");
        // Uppercase letters are stripped (only [a-z_] allowed)
        assert_eq!(sanitize_rule_id("CurlPipeShell"), "urlipehell");
        assert_eq!(sanitize_rule_id(&"a".repeat(100)), "a".repeat(64));
    }

    #[test]
    fn approval_cause_tracks_fallback_then_wait_in_finding_order() {
        let mut verdict = make_verdict(RuleId::RawIpUrl, Severity::Medium);
        let mut second = make_verdict(RuleId::ShortenedUrl, Severity::Medium);
        second.findings[0].description.clear();
        second.findings[0].title = "Review redirect".into();
        verdict.findings.extend(second.findings);
        let mut policy = make_policy_with_approval(&["raw_ip_url"]);
        policy.approval_rules.push(ApprovalRule {
            rule_ids: vec!["shortened_url".into()],
            timeout_secs: 0,
            fallback: "block".into(),
        });
        let longer = check_approval(&verdict, &policy).unwrap();
        assert_eq!(longer.rule_id, "shortened_url");
        assert_eq!(longer.description, "Review redirect");
        policy.approval_rules[0].timeout_secs = 0;
        let tied = check_approval(&verdict, &policy).unwrap();
        assert_eq!(tied.rule_id, "raw_ip_url");
        policy.approval_rules[0].fallback = "allow".into();
        policy.approval_rules[1].timeout_secs = 1;
        let stricter = check_approval(&verdict, &policy).unwrap();
        assert_eq!(stricter.rule_id, "shortened_url");
        assert_eq!(stricter.timeout_secs, 0);
        assert_eq!(stricter.fallback, "block");

        // The allow rule still supplies the overall wait, but only the two
        // block rules compete for the prompt.
        let mut third = make_verdict(RuleId::CurlPipeShell, Severity::High);
        third.findings[0].description = "Review script".into();
        verdict.findings.extend(third.findings);
        policy.approval_rules.push(ApprovalRule {
            rule_ids: vec!["curl_pipe_shell".into()],
            timeout_secs: 30,
            fallback: "block".into(),
        });
        for allow_wait in [0, 60] {
            policy.approval_rules[0].timeout_secs = allow_wait;
            let combined = check_approval(&verdict, &policy).unwrap();
            assert_eq!(combined.rule_id, "curl_pipe_shell");
            assert_eq!(combined.description, "Review script");
            assert_eq!(combined.fallback, "block");
            assert_eq!(combined.timeout_secs, allow_wait);
        }
    }

    #[test]
    fn policy_validation_and_approval_require_exact_fallbacks() {
        use crate::policy_validate::{validate, IssueLevel};

        let verdict = make_verdict(RuleId::RawIpUrl, Severity::Medium);
        for (token, expected) in [
            ("allow", Some("allow")),
            ("warn", Some("warn")),
            ("block", Some("block")),
            ("Allow", None),
            ("Warn", None),
            (" warn ", None),
        ] {
            let yaml = format!(
                "approval_rules:\n  - rule_ids: [raw_ip_url]\n    timeout_secs: 5\n    fallback: '{token}'\n"
            );
            let issues = validate(&yaml);
            assert_eq!(
                issues.iter().any(|issue| issue.level == IssueLevel::Error
                    && issue.field.as_deref() == Some("approval_rules[0].fallback")),
                expected.is_none(),
                "{token:?}: {issues:?}"
            );

            // The runtime still loads the rest of a policy with an invalid
            // fallback. It must keep the approval gate and block on timeout.
            let policy = Policy::try_parse_yaml(&yaml).unwrap();
            let metadata = check_approval(&verdict, &policy).unwrap();
            assert!(metadata.requires_approval);
            assert_eq!(metadata.timeout_secs, 5);
            assert_eq!(metadata.fallback, expected.unwrap_or("block"), "{token:?}");
        }
    }

    #[test]
    fn test_apply_approval() {
        let mut verdict = make_verdict(RuleId::CurlPipeShell, Severity::High);
        let meta = ApprovalMetadata {
            requires_approval: true,
            timeout_secs: 60,
            fallback: "warn".to_string(),
            rule_id: "curl_pipe_shell".to_string(),
            description: "Pipe to shell detected".to_string(),
        };
        apply_approval(&mut verdict, &meta);

        assert_eq!(verdict.requires_approval, Some(true));
        assert_eq!(verdict.approval_timeout_secs, Some(60));
        assert_eq!(verdict.approval_fallback.as_deref(), Some("warn"));
        assert_eq!(verdict.approval_rule.as_deref(), Some("curl_pipe_shell"));
    }

    #[test]
    fn generic_approval_cannot_weaken_engine_native_block_fallback() {
        let mut verdict = make_verdict(RuleId::Web3NetworkPolicyViolation, Severity::Medium);
        verdict.requires_approval = Some(true);
        verdict.approval_timeout_secs = Some(0);
        verdict.approval_fallback = Some("block".to_string());
        verdict.approval_rule = Some("web3_network_policy_violation".to_string());
        verdict.approval_description = Some("Web3 policy approval".to_string());

        apply_approval(
            &mut verdict,
            &ApprovalMetadata {
                requires_approval: true,
                timeout_secs: 1,
                fallback: "allow".to_string(),
                rule_id: "data_exfiltration".to_string(),
                description: "generic approval".to_string(),
            },
        );

        assert_eq!(verdict.approval_timeout_secs, Some(0));
        assert_eq!(verdict.approval_fallback.as_deref(), Some("block"));
        assert_eq!(
            verdict.approval_rule.as_deref(),
            Some("web3_network_policy_violation")
        );
        assert_eq!(
            verdict.approval_description.as_deref(),
            Some("Web3 policy approval")
        );
    }

    #[test]
    fn pending_approval_with_incomplete_metadata_stays_restrictive() {
        let mut policy = make_policy_with_approval(&["raw_ip_url"]);
        policy.approval_rules[0].fallback = "warn".into();
        for (fallback, wait, expected, seconds) in [
            (None, None, "block", 0),
            (None, Some(1), "block", 30),
            (Some("invalid"), Some(31), "block", 31),
            (Some("ALLOW"), Some(3), "block", 30),
            (Some(" warn "), Some(0), "block", 0),
            (Some("allow"), None, "warn", 0),
            (Some("allow"), Some(0), "warn", 0),
            (Some("allow"), Some(1), "warn", 30),
        ] {
            let mut verdict = make_verdict(RuleId::RawIpUrl, Severity::Medium);
            verdict.action = Action::WarnAck;
            verdict.requires_approval = Some(true);
            verdict.approval_fallback = fallback.map(str::to_owned);
            verdict.approval_timeout_secs = wait;
            let incoming = check_approval(&verdict, &policy).unwrap();
            apply_approval(&mut verdict, &incoming);

            let merged = verdict.approval_fallback.as_deref().unwrap_or("block");
            assert_eq!(
                (
                    verdict.action,
                    verdict.requires_approval,
                    merged,
                    verdict.approval_timeout_secs,
                ),
                (Action::WarnAck, Some(true), expected, Some(seconds)),
                "prior fallback={fallback:?} wait={wait:?}"
            );
        }
    }

    #[test]
    fn malformed_fallback_cannot_displace_block_in_approval_file() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let mut verdict = make_verdict(RuleId::RawIpUrl, Severity::Medium);
        verdict.action = Action::Warn;
        // Observe the hook protocol, not the in-memory spelling or rank.
        for (left, right, expected) in [
            ("allow", "allow", "allow"),
            ("allow", "warn", "warn"),
            ("block", "ALLOW", "block"),
            ("ALLOW", "block", "block"),
            (" warn ", "allow", "block"),
            ("warn", "allow\n", "block"),
        ] {
            let policy = Policy {
                approval_rules: [left, right]
                    .map(|fallback| ApprovalRule {
                        rule_ids: vec!["raw_ip_url".into()],
                        timeout_secs: 1,
                        fallback: fallback.into(),
                    })
                    .into(),
                ..Policy::default()
            };
            let combined = check_approval(&verdict, &policy).unwrap();
            assert_eq!(
                combined.fallback, expected,
                "fallback pair ({left}, {right})"
            );
            let path = write_approval_file(&combined).unwrap();
            let content = std::fs::read_to_string(&path);
            std::fs::remove_file(path).unwrap();
            let content = content.unwrap();
            assert!(content
                .lines()
                .any(|line| line == "TIRITH_REQUIRES_APPROVAL=yes"));
            assert!(
                content
                    .lines()
                    .filter_map(|line| line.strip_prefix("TIRITH_APPROVAL_FALLBACK="))
                    .eq([expected]),
                "fallback pair ({left}, {right}): {content}"
            );
        }
    }

    #[test]
    fn approval_writer_does_not_authorize_sanitized_metadata() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // The CLI can reconstruct this metadata from a verdict without
        // calling check_approval, so exercise the writer independently.
        for fallback in [
            "Allow",
            " warn ",
            "allow\n",
            "WARN",
            "",
            "invalid",
            "block\nINJECTED=yes",
            "allow\r\nTIRITH_REQUIRES_APPROVAL=no",
        ] {
            let metadata = ApprovalMetadata {
                requires_approval: true,
                timeout_secs: 7,
                fallback: fallback.into(),
                rule_id: "raw_ip_url".into(),
                description: "Review".into(),
            };
            let path = write_approval_file(&metadata).unwrap();
            let content = std::fs::read_to_string(&path);
            std::fs::remove_file(path).unwrap();
            let content = content.unwrap();
            assert!(content
                .lines()
                .filter_map(|line| line.strip_prefix("TIRITH_APPROVAL_FALLBACK="))
                .eq(["block"]));
            assert!(!content.contains("INJECTED="));
            assert!(content
                .lines()
                .filter_map(|line| line.strip_prefix("TIRITH_REQUIRES_APPROVAL="))
                .eq(["yes"]));
        }
    }

    #[cfg(unix)]
    #[test]
    fn runner_refuses_missing_acknowledgement_and_independent_pending_approval() {
        use crate::escalation::CallerContext;
        use crate::execution_state::prepare_execution;
        use crate::tokenize::ShellType;

        let _state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let mut raw = make_verdict(RuleId::RawIpUrl, Severity::Medium);
        raw.action = Action::Warn;
        for (approval, acknowledged, refusal) in [
            (false, false, Some("acknowledgement")),
            (false, true, None),
            (true, false, Some("acknowledgement")),
            (true, true, Some("approval")),
        ] {
            let mut policy = if approval {
                make_policy_with_approval(&["raw_ip_url"])
            } else {
                Policy::default()
            };
            policy.strict_warn = true;
            let prepared = prepare_execution(
                &raw,
                &policy,
                "printf reviewed",
                "approval_ack",
                CallerContext::Cli,
                ShellType::Posix,
                Duration::from_secs(30),
                Duration::from_secs(1),
            )
            .unwrap();
            assert!(prepared.requires_warn_ack());
            assert_eq!(
                prepared.verdict().requires_approval,
                approval.then_some(true)
            );
            let displayed = prepared.verdict().clone();
            let result = prepared.bind_runner_confirmation(&displayed, acknowledged);
            if let Some(reason) = refusal {
                let error = result.expect_err("missing independent interaction");
                assert!(error.contains(reason), "{error}");
            } else {
                let draft = result.unwrap().into_authorizable_draft().unwrap();
                assert!(draft.interaction_is_resolved());
            }
        }
    }

    #[test]
    fn test_write_approval_file() {
        let meta = ApprovalMetadata {
            requires_approval: true,
            timeout_secs: 30,
            fallback: "block".to_string(),
            rule_id: "curl_pipe_shell".to_string(),
            description: "Pipe to shell detected".to_string(),
        };

        let path = write_approval_file(&meta).expect("write should succeed");
        assert!(path.exists());

        let content = std::fs::read_to_string(&path).expect("read should succeed");
        assert!(content.contains("TIRITH_REQUIRES_APPROVAL=yes"));
        assert!(content.contains("TIRITH_APPROVAL_TIMEOUT=30"));
        assert!(content.contains("TIRITH_APPROVAL_FALLBACK=block"));
        assert!(content.contains("TIRITH_APPROVAL_RULE=curl_pipe_shell"));
        assert!(content.contains("TIRITH_APPROVAL_DESCRIPTION=Pipe to shell detected"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::metadata(&path).unwrap().permissions();
            assert_eq!(perms.mode() & 0o777, 0o600);
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_write_no_approval_file() {
        let path = write_no_approval_file().expect("write should succeed");
        assert!(path.exists());

        let content = std::fs::read_to_string(&path).expect("read should succeed");
        assert!(content.contains("TIRITH_REQUIRES_APPROVAL=no"));
        assert!(!content.contains("TIRITH_APPROVAL_TIMEOUT"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_write_warn_ack_file() {
        let path = write_warn_ack_file(3, &Severity::Medium).expect("write should succeed");
        assert!(path.exists());

        let content = std::fs::read_to_string(&path).expect("read should succeed");
        assert!(content.contains("TIRITH_WARN_ACK_REQUIRED=yes"));
        assert!(content.contains("TIRITH_WARN_ACK_FINDINGS=3"));
        assert!(content.contains("TIRITH_WARN_ACK_MAX_SEVERITY=MEDIUM"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::metadata(&path).unwrap().permissions();
            assert_eq!(perms.mode() & 0o777, 0o600);
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn write_approval_file_cleans_up_stale_leaks() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // Regression: leaked `tirith-approval-*.env` files older than the TTL
        // must be removed on the next write, but fresh files (a concurrent hook
        // may be reading them) and unrelated files must be left alone.
        use std::fs::File;
        use std::time::{Duration, SystemTime};

        let dir = std::env::temp_dir();

        // Unique-enough suffix so parallel runs of this suite don't interfere.
        let suffix = format!("{}-{}", std::process::id(), rand_token());
        let stale = dir.join(format!("tirith-approval-stale-{suffix}.env"));
        let fresh = dir.join(format!("tirith-approval-fresh-{suffix}.env"));
        let unrelated = dir.join(format!("tirith-other-{suffix}.env"));

        File::create(&stale).expect("stale create");
        File::create(&fresh).expect("fresh create");
        File::create(&unrelated).expect("unrelated create");

        // Backdate the stale file past the TTL.
        let two_hours_ago = SystemTime::now() - Duration::from_secs(7200);
        File::options()
            .write(true)
            .open(&stale)
            .and_then(|f| f.set_modified(two_hours_ago))
            .expect("backdate stale");

        let meta = ApprovalMetadata {
            requires_approval: true,
            timeout_secs: 0,
            fallback: "block".to_string(),
            rule_id: "test".to_string(),
            description: "test".to_string(),
        };
        let new_path = write_approval_file(&meta).expect("write should succeed");

        assert!(!stale.exists(), "stale leak should be cleaned up");
        assert!(fresh.exists(), "fresh file (within TTL) must be left alone");
        assert!(
            unrelated.exists(),
            "unrelated file (wrong prefix) must be left alone"
        );
        assert!(new_path.exists(), "new approval file must exist");

        let _ = std::fs::remove_file(&fresh);
        let _ = std::fs::remove_file(&unrelated);
        let _ = std::fs::remove_file(&new_path);
    }

    fn rand_token() -> String {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("{nanos:x}")
    }
}
