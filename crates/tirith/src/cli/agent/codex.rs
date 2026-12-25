//! One-shot Codex PreToolUse adapter. Only the supervisor writes host output.

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use tirith_core::agent_origin::AgentOrigin;
use tirith_core::verdict::{Action, RuleId, Severity, Verdict};

use crate::cli;

const INPUT_LIMIT: u64 = 1024 * 1024;
const INVALID_INPUT: &str = "tirith: invalid Codex hook input";
const CHECK_FAILED: &str = "tirith: Codex preflight failed";
const TIMED_OUT: &str = "tirith: Codex preflight timed out";
const APPROVAL: &str =
    "tirith: approval or acknowledgement required; use a protected interactive shell";
const WARNING: &str = "tirith: command check reported a warning; deferring to Codex permissions";

// Serde also accepts positional arrays for named structs. Require objects at
// all three boundaries without losing duplicate-key detection to Value maps.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct OnlyMap<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for OnlyMap<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        de.deserialize_map(OnlyMap(std::marker::PhantomData))
    }
}

#[derive(Deserialize)]
struct Event {
    hook_event_name: String,
    tool_name: String,
    tool_input: Object<Bash>,
    cwd: Option<PathBuf>,
}

// Envelope metadata can grow, but never check only part of an unfamiliar
// execution request (argv, a second command, a different shell or workdir).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bash {
    command: String,
    #[serde(rename = "description")]
    _description: Option<String>,
    #[serde(rename = "timeout")]
    _timeout: Option<u64>,
}

fn read_command() -> Option<String> {
    let bytes = cli::read_stdin_capped(INPUT_LIMIT).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let Object(event) = serde_json::from_str::<Object<Event>>(text).ok()?;
    if event.hook_event_name != "PreToolUse" || event.tool_name != "Bash" {
        return None;
    }
    // Never change directories or select policy based on an untrusted field.
    if let Some(cwd) = event.cwd {
        if cwd != std::env::current_dir().ok()? {
            return None;
        }
    }
    let command = event.tool_input.0.command;
    (!command.trim().is_empty() && !command.contains('\0')).then_some(command)
}

#[derive(Deserialize)]
struct CheckResponse {
    schema_version: u8,
    action: Action,
    requires_approval: bool,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
enum HookOutput<'a> {
    SystemMessage(&'static str),
    HookSpecificOutput {
        hook_event_name: &'static str,
        permission_decision: &'static str,
        permission_decision_reason: &'a str,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    Defer,
    Warning,
    FailOpen(&'static str),
    Deny(&'static str),
    Block(Option<RuleId>),
    Pending,
}

// One worker sends only irrevocable refusals (including upgrades) and a
// terminal response, in order. The supervisor never waits on a worker lock.
enum CheckMessage {
    Refusal(Decision),
    Complete(Decision),
}

impl Decision {
    fn observed_block(verdict: &Verdict) -> Self {
        // The loader owns this marker. A user-defined custom rule ID alone
        // cannot distinguish unavailable policy from an ordinary rule match.
        if verdict.policy_path_used.as_deref() == Some("fail-closed") {
            return Self::Deny("tirith: effective policy unavailable");
        }
        // Severity overrides are already reflected in the findings, and
        // action overrides can only upgrade to Block. A remaining High or
        // Critical finding therefore blocks independently. For a mixed set
        // of lesser findings the observer has no override or escalation ID.
        let cause = verdict
            .findings
            .iter()
            .max_by_key(|f| f.severity)
            .filter(|f| f.severity >= Severity::High || verdict.findings.len() == 1)
            .map(|f| f.rule_id);
        Self::Block(cause)
    }

    // Deferral of a block is a more specific refusal, not a host permission.
    fn with_refusal(self, observed: Option<Self>) -> Self {
        match self {
            Self::Pending => self,
            _ => observed.unwrap_or(self),
        }
    }

    fn publish(self) -> i32 {
        let reason = match self {
            Self::Defer => return 0,
            Self::Warning => {
                eprintln!("{WARNING}");
                return i32::from(!cli::write_json_stdout(
                    &HookOutput::SystemMessage(WARNING),
                    "tirith: cannot write Codex warning",
                ));
            }
            Self::FailOpen(message) => {
                eprintln!("{message}; deferring to Codex permissions");
                return 0;
            }
            Self::Deny(message) => message,
            Self::Pending => "tirith: blocked, pending review",
            Self::Block(None) => "tirith: blocked",
            Self::Block(Some(rule)) => return deny(&format!("tirith: blocked ({rule})")),
        };
        deny(reason)
    }
}

fn deny(reason: &str) -> i32 {
    let response = HookOutput::HookSpecificOutput {
        hook_event_name: "PreToolUse",
        permission_decision: "deny",
        permission_decision_reason: reason,
    };
    i32::from(!cli::write_json_stdout(
        &response,
        "tirith: cannot write Codex denial",
    ))
}

#[derive(Clone, Copy)]
struct Settings {
    fail_open: bool,
    warn: Decision,
}

impl Settings {
    fn from_env() -> Self {
        let warn = match std::env::var("TIRITH_HOOK_WARN_ACTION") {
            Err(std::env::VarError::NotPresent) => Decision::Warning,
            Ok(v) if v.is_empty() || v.eq_ignore_ascii_case("allow") => Decision::Warning,
            Ok(v) if v.eq_ignore_ascii_case("deny") => Decision::Deny("tirith: warning denied"),
            Ok(v) if v.eq_ignore_ascii_case("ask") => Decision::Deny(
                "tirith: TIRITH_HOOK_WARN_ACTION=ask is unsupported; use a protected interactive shell",
            ),
            _ => Decision::Deny(
                "tirith: invalid TIRITH_HOOK_WARN_ACTION; valid values: allow, ask, deny",
            ),
        };
        Self {
            fail_open: std::env::var("TIRITH_FAIL_OPEN").as_deref() == Ok("1"),
            warn,
        }
    }

    fn error(self, reason: &'static str) -> Decision {
        if self.fail_open {
            Decision::FailOpen(reason)
        } else {
            Decision::Deny(reason)
        }
    }

    fn verdict(self, action: Action, requires_approval: bool) -> Decision {
        match action {
            Action::Block => Decision::Block(None),
            Action::WarnAck => Decision::Deny(APPROVAL),
            _ if requires_approval => Decision::Deny(APPROVAL),
            Action::Allow => Decision::Defer,
            Action::Warn => self.warn,
        }
    }

    fn response(self, schema: u8, status: i32, bytes: &[u8]) -> Decision {
        match status {
            1 => return Decision::Block(None),
            3 => return Decision::Deny(APPROVAL),
            4 => return Decision::Pending,
            0 | 2 => {}
            _ => return self.error(CHECK_FAILED),
        }
        if let Ok(Object(reply)) = serde_json::from_slice::<Object<CheckResponse>>(bytes) {
            if reply.requires_approval
                || matches!(reply.action, Action::Block | Action::WarnAck)
                || (reply.schema_version == schema && reply.action.exit_code() == status)
            {
                return self.verdict(reply.action, reply.requires_approval);
            }
        }
        // Exit 2 alone can be a usage error. A damaged response is not a
        // warning, but it cannot relax a policy that already gates exit 2.
        if status == 2 && matches!(self.warn, Decision::Deny(_)) {
            Decision::Deny(CHECK_FAILED)
        } else {
            self.error(CHECK_FAILED)
        }
    }

    fn check(self, schema: u8, send: &mpsc::Sender<CheckMessage>) -> Decision {
        let Some(command) = read_command() else {
            return self.error(INVALID_INPUT);
        };
        let origin = AgentOrigin::agent("codex", None).expect("static agent name");
        let observe = |verdict: &Verdict, strict_ack| {
            let approval = verdict.requires_approval == Some(true) || strict_ack;
            let decision = match self.verdict(verdict.action, approval) {
                Decision::Block(_) => Decision::observed_block(verdict),
                deny @ Decision::Deny(_) => deny,
                _ => return,
            };
            let _ = send.send(CheckMessage::Refusal(decision));
        };
        let (status, response) = cli::check::agent_preflight(command, schema, origin, &observe);
        self.response(schema, status, &response)
    }
}

/// The deadline includes stdin. This entry point belongs only to the one-shot
/// CLI: main exits the process immediately after publication, including when
/// the worker is stuck in a read. There is no subprocess or resident worker.
pub(crate) fn run(schema: u8, timeout: Duration) -> i32 {
    let settings = Settings::from_env();
    let deadline = Instant::now() + timeout;
    let mut refusal = None;
    let (send, receive) = mpsc::channel();
    let worker = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let decision = settings.check(schema, &send);
            let _ = send.send(CheckMessage::Complete(decision));
        });
    let result = if worker.is_err() {
        settings.error(CHECK_FAILED)
    } else {
        loop {
            match receive.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(CheckMessage::Refusal(decision)) => {
                    // Correlation may add an unrelated warning to a previously
                    // unambiguous block. Keep its cause through that update.
                    if !matches!(
                        (refusal, decision),
                        (Some(Decision::Block(Some(_))), Decision::Block(None))
                    ) {
                        refusal = Some(decision);
                    }
                }
                Ok(CheckMessage::Complete(decision)) => break decision,
                Err(mpsc::RecvTimeoutError::Timeout) => break settings.error(TIMED_OUT),
                Err(mpsc::RecvTimeoutError::Disconnected) => break settings.error(CHECK_FAILED),
            }
        }
    };
    // A positive refusal is authoritative even if the response was then lost.
    result.with_refusal(refusal).publish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DENIED_WARNING: Decision = Decision::Deny("warning policy");

    #[test]
    fn check_obligations_outrank_error_and_warning_preferences() {
        for schema in [3, 4] {
            for fail_open in [false, true] {
                for warn in [Decision::Warning, DENIED_WARNING] {
                    let settings = Settings { fail_open, warn };
                    for (exit, action, approval, expected) in [
                        (0, "allow", false, Decision::Defer),
                        (0, "allow", true, Decision::Deny(APPROVAL)),
                        (2, "warn", false, warn),
                        (2, "warn", true, Decision::Deny(APPROVAL)),
                        (1, "block", false, Decision::Block(None)),
                        (3, "warn_ack", false, Decision::Deny(APPROVAL)),
                        (4, "block", false, Decision::Pending),
                    ] {
                        let bytes = serde_json::to_vec(&serde_json::json!({
                            "schema_version": schema, "action": action,
                            "requires_approval": approval, "findings": [],
                        }))
                        .unwrap();
                        assert_eq!(settings.response(schema, exit, &bytes), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn timeout_or_lost_json_after_a_decision_cannot_fail_open() {
        let settings = Settings {
            fail_open: true,
            warn: Decision::Warning,
        };
        for observed in [
            Decision::Block(Some(RuleId::PipeToInterpreter)),
            Decision::Deny(APPROVAL),
            DENIED_WARNING,
        ] {
            for error in [
                settings.error(TIMED_OUT),
                settings.response(3, 0, b""),
                settings.response(4, 2, b"{"),
            ] {
                assert!(matches!(error, Decision::FailOpen(_)));
                assert_eq!(error.with_refusal(Some(observed)), observed);
            }
        }
    }

    #[test]
    fn lost_or_invalid_responses_never_erase_known_refusals() {
        let invalid: &[&[u8]] = &[
            b"",
            b"{",
            b"\xff",
            br#"[3,"allow",false]"#,
            br#"{"schema_version":3,"action":"allow"}"#,
            br#"{"schema_version":3,"action":"warn","requires_approval":null}"#,
            br#"{"schema_version":3,"action":"allow","requires_approval":0}"#,
            br#"{"schema_version":3,"action":"warn","requires_approval":"false"}"#,
            br#"{"schema_version":3,"action":"allow","requires_approval":true,"requires_approval":false}"#,
            br#"{"schema_version":2,"action":"allow","requires_approval":false}"#,
            br#"{"schema_version":4,"action":"warn","requires_approval":false}"#,
            br#"{"schema_version":3,"action":"other","requires_approval":false}"#,
        ];
        for fail_open in [false, true] {
            for warn in [Decision::Warning, DENIED_WARNING] {
                let settings = Settings { fail_open, warn };
                let error = if fail_open {
                    Decision::FailOpen(CHECK_FAILED)
                } else {
                    Decision::Deny(CHECK_FAILED)
                };
                for bytes in invalid {
                    for (exit, expected) in [
                        (0, error),
                        (1, Decision::Block(None)),
                        (
                            2,
                            if warn == Decision::Warning {
                                error
                            } else {
                                Decision::Deny(CHECK_FAILED)
                            },
                        ),
                        (3, Decision::Deny(APPROVAL)),
                        (4, Decision::Pending),
                        (101, error),
                    ] {
                        assert_eq!(settings.response(3, exit, bytes), expected, "exit {exit}");
                    }
                }
            }
        }
    }
}
