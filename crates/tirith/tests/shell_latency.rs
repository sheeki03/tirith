//! Opt-in PTY observations, not percentiles or release qualification. Pin the
//! same driver for each binary and its own materialized hooks. The no-hook,
//! simultaneous-terminal and state-pressure cohorts are separate diagnostics.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod pty_support;

#[test]
#[ignore = "requires a pinned native binary, hooks, interactive shell and latency fixture"]
fn protected_shell_latency() {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    native::report(native::Cohort::Protected);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    panic!("protected shell latency requires native Linux or macOS receipt support");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[ignore = "advisory no-hook shell and signal baseline"]
fn unprotected_shell_latency() {
    native::report(native::Cohort::Unprotected);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[ignore = "advisory shared-registry run; set TIRITH_LATENCY_SESSIONS to 2, 4 or 8"]
fn concurrent_shell_latency() {
    native::report(native::Cohort::Concurrent);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
#[ignore = "advisory v3 registry pressure; stages a full registry of real refusals"]
fn receipt_registry_pressure() {
    native::report(native::Cohort::Pressure);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native {
    use super::pty_support::{
        damaged_inactive_ledger, embedded_hook, fish_bin, ledger_frames, modern_bash, tirith_bin,
        wait_for_marker, zsh_bin, IsolatedEnv, LedgerFrameError, PtySession, TimingExit,
    };
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::cell::Cell;
    use std::collections::{BTreeMap, HashSet};
    use std::env;
    use std::ffi::OsString;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Seek, SeekFrom};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
    use tirith_core::execution_state::ExecutionLedger;
    use tirith_core::policy::ThreatIntelConfig;
    use tirith_core::threatdb::ThreatDb;

    // Run the managed activation in the new shell, after spawned_at. Check
    // init's status separately: eval alone can succeed on empty output. The
    // installed hook, not the driver, must consume the binary's version.
    const POSIX_INIT: &str = r#"
_tl_init=$("$TL_BINARY" init --shell "$TL_SHELL") || exit 1
eval "$_tl_init" || exit 1
unset _tl_init
[[ "$_TIRITH_BIN" == "$TL_BINARY" && -z "${_TIRITH_INIT_VERSION+x}" ]] || exit 1
builtin printf '\nTL_INIT<%s:%s>\n' "$TIRITH_INTEGRATION_SHELL" "$TIRITH_INTEGRATION_VERSION"
"#;
    const FISH_INIT: &str = r#"
"$TL_BINARY" init --shell fish | source
set -l _tl_status $pipestatus
test "$_tl_status[1]" = 0; and test "$_tl_status[2]" = 0; or exit 1
test "$_TIRITH_BIN" = "$TL_BINARY"; or exit 1
set -q _TIRITH_INIT_VERSION; and exit 1
builtin printf '\nTL_INIT<%s:%s>\n' "$TIRITH_INTEGRATION_SHELL" "$TIRITH_INTEGRATION_VERSION"
"#;

    // Ctrl-X q reads the editor buffer, never accepts or changes it. Neither
    // terminal echo nor a prompt is a delivery signal.
    const BASH: &str = r#"
PS1='TL:${_TIRITH_RECEIPT_PROTOCOL}:${TIRITH_STATUS}:${TIRITH_BASH_EFFECTIVE_MODE}>'
_tl_buffer() { builtin printf '\nTL_BUFFER<%s>\n' "$READLINE_LINE"; }
bind -x '"\C-xq": _tl_buffer'
"#;
    const ZSH: &str = r#"
setopt prompt_subst
PROMPT='TL:${_TIRITH_RECEIPT_PROTOCOL}:${TIRITH_STATUS}>'
RPROMPT=''
_tl_buffer() { zle -I; builtin printf '\nTL_BUFFER<%s>\n' "$BUFFER"; }
zle -N _tl_buffer
bindkey '^Xq' _tl_buffer
"#;
    const FISH: &str = r#"
function fish_prompt
    builtin printf 'TL:%s:%s>' "$_TIRITH_RECEIPT_PROTOCOL" "$TIRITH_STATUS"
end
function _tl_buffer
    builtin printf '\nTL_BUFFER<%s>\n' (commandline -b)
end
bind \cxq _tl_buffer
"#;
    const CUSTOM: &str = "custom_rules:
  - id: latency-deny
    pattern: 'customdeny$'
    severity: high
    title: Inert latency refusal
    context: [exec]
";
    const ADVISORY: &str = "custom_rules:
  - id: latency-interaction
    pattern: 'decision[0-9]+$'
    severity: medium
    title: Inert latency advisory
    context: [exec]
";
    const APPROVAL: &str = "approval_rules:
  - rule_ids: [custom_rule_match]
    timeout_secs: 1
    fallback: block
";

    struct Database {
        path: PathBuf,
        sha256: String,
        sequence: u64,
    }

    fn install_db(env: &IsolatedEnv, offline: bool) -> Option<Database> {
        let Some(source) = env::var_os("TIRITH_LATENCY_DB").map(PathBuf::from) else {
            assert!(offline, "online profiles require TIRITH_LATENCY_DB");
            return None;
        };
        assert!(source.is_absolute() && source.is_file());
        let dir = env.data_home.join("tirith");
        fs::create_dir_all(&dir).unwrap();
        let mut path = dir.join("tirith-threatdb.dat");
        fs::copy(source, &path).expect("stage isolated database");
        let bytes = fs::read(&path).unwrap();
        let sha256 = format!("{:x}", Sha256::digest(&bytes));
        let db = ThreatDb::from_bytes(bytes, 0).expect("parse staged database");
        db.verify_signature().expect("verify staged database");
        if db.stats().format_version == 2 {
            let v2 = dir.join("tirith-threatdb-v2.dat");
            fs::rename(path, &v2).unwrap();
            path = v2;
        }
        if !offline {
            // Model a just-verified installation, not an update-due launch.
            // Keep the normal policy and the real next-check guard enabled.
            let state = env.state_home.join("tirith");
            fs::create_dir_all(&state).unwrap();
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let next = now.as_secs() + ThreatIntelConfig::default().auto_update_hours * 3600;
            fs::write(state.join("threatdb-next-check-at"), next.to_string()).unwrap();
        }
        Some(Database {
            path,
            sha256,
            sequence: db.build_sequence(),
        })
    }

    // Ask the actual subject, after measurement, not a developer installation.
    fn db_stale(env: &IsolatedEnv, db: Option<&Database>) -> Option<bool> {
        assert!(!env.state_home.join("tirith/threatdb-spawned-at").exists());
        let status = Command::new(tirith_bin())
            .args(["threat-db", "status", "--json"])
            .env_clear()
            .env("HOME", &env.home)
            .env("XDG_CONFIG_HOME", &env.config_home)
            .env("XDG_DATA_HOME", &env.data_home)
            .env("XDG_STATE_HOME", &env.state_home)
            .current_dir(&env.workdir)
            .output()
            .expect("query subject database status");
        assert!(status.status.success());
        let status: Value = serde_json::from_slice(&status.stdout).expect("database status JSON");
        assert!(status["installed"] == db.is_some());
        let db = db?;
        assert!(status["signature_valid"] == true && status["build_sequence"] == db.sequence);
        assert!(status["path"].as_str() == db.path.to_str());
        assert!(format!("{:x}", Sha256::digest(fs::read(&db.path).unwrap())) == db.sha256);
        Some(status["stale"].as_bool().expect("database freshness"))
    }

    #[derive(Clone, Copy, PartialEq)]
    pub(super) enum Cohort {
        Protected,
        Unprotected,
        Concurrent,
        Pressure,
    }

    // The runner also verifies the subject's init output before the cohorts.
    // Require live evidence in each new shell, including for unstamped bundles
    // where only the subject itself knows the matching embedded version.
    fn managed_handoff(startup: &str, shell: &str, version_frame: Option<&str>) -> bool {
        static VERSION: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+[-+a-zA-Z0-9.]*$").unwrap()
        });
        let mut markers = startup
            .lines()
            .filter_map(|line| line.strip_prefix("TL_INIT<"));
        let Some((family, version)) = markers
            .next()
            .and_then(|marker| marker.strip_suffix('>'))
            .and_then(|marker| marker.split_once(':'))
        else {
            return false;
        };
        markers.next().is_none()
            && family == shell
            && VERSION.is_match(version)
            && version_frame.is_none_or(|frame| frame.strip_suffix('\n') == Some(version))
    }

    #[test]
    fn managed_activation_rejects_missing_unknown_or_stale_handoffs() {
        let startup = "TL_INIT<zsh:1.2.3>\r\nTL:3:blocks:>";
        assert!(managed_handoff(startup, "zsh", Some("1.2.3\n")));
        assert!(!managed_handoff(startup, "zsh", Some("1.2.4\n")));
        assert!(!managed_handoff(startup, "fish", None));
        assert!(!managed_handoff("TL:3:blocks>", "zsh", None));
        assert!(!managed_handoff("TL_INIT<zsh:unknown>\n", "zsh", None));
        assert!(!managed_handoff(
            &format!("{startup}\n{startup}"),
            "zsh",
            None
        ));
    }

    // All terminals use one user, cwd, policy, database, audit log and registry.
    // Spawn one at a time to capture the registered shell's own identity before
    // the fixture observes another PID. No line is submitted during setup.
    fn start(env: &mut IsolatedEnv, shell: &str, protected: bool, count: usize) -> Vec<Session> {
        let install = match (protected, shell) {
            (false, _) => "",
            (true, "fish") => FISH_INIT,
            (true, _) => POSIX_INIT,
        };
        let fish_init;
        let fish_args;
        let (program, hook, args, prompt, channel, observation): (_, _, &[&str], _, _, _) =
            match shell {
                "bash" => {
                    env.set("INPUTRC", "/dev/null");
                    if protected {
                        env.set("TIRITH_BASH_MODE", "enter");
                    }
                    fs::write(env.home.join(".bashrc"), format!("{install}{BASH}")).unwrap();
                    (
                        modern_bash(),
                        "bash-hook.bash",
                        &["--noprofile", "-i"],
                        "TL:3:blocks:enter>",
                        "bash_enter",
                        "bash_enter_preexec",
                    )
                }
                "zsh" => {
                    fs::write(env.home.join(".zshrc"), format!("{install}{ZSH}")).unwrap();
                    (
                        zsh_bin(),
                        "zsh-hook.zsh",
                        &["-d", "-i"],
                        "TL:3:blocks>",
                        "zsh",
                        "zsh_accept_line",
                    )
                }
                "fish" => {
                    fish_init = format!("{install}{FISH}");
                    fish_args = ["--no-config", "-i", "-C", fish_init.as_str()];
                    (
                        fish_bin(),
                        "fish-hook.fish",
                        &fish_args,
                        "TL:3:blocks>",
                        "fish",
                        "fish_accept_line",
                    )
                }
                _ => panic!("TIRITH_LATENCY_SHELL must be bash, zsh or fish"),
            };
        let program = program.expect("required native shell unavailable");
        let mut version_frame = None;
        let prompt = if protected {
            let hook = embedded_hook(hook);
            let lib = hook.parent().unwrap();
            assert!(
                lib.ends_with("lib"),
                "init requires the selected lib directory"
            );
            let root = lib.parent().unwrap();
            let stamp = root.join(".hooks-version");
            if stamp.try_exists().unwrap() {
                version_frame = Some(fs::read_to_string(stamp).expect("materialized version"));
            }
            let binary = tirith_bin().canonicalize().expect("selected native binary");
            env.set("TL_BINARY", binary.to_str().unwrap())
                .set("TL_SHELL", shell)
                .set("TIRITH_SHELL_DIR", root.to_str().unwrap());
            prompt
        } else {
            // Same editor probe, but no source command, no inherited hook
            // settings and no Tirith invocations (not even a status check).
            env.unset("TIRITH_SESSION_ID")
                .unset("TIRITH_SHELL_DIR")
                .unset("TIRITH_OFFLINE");
            if shell == "bash" {
                "TL:::>"
            } else {
                "TL::>"
            }
        };
        let mut sessions: Vec<Session> = Vec::with_capacity(count);
        for _ in 0..count {
            stage("spawn");
            let pty = PtySession::spawn(env, &program, args);
            let mut session = Session::new(pty, prompt, channel, observation);
            let ready = session.until(prompt, "initial editor and protection state");
            session.startup_ns = ns(session.pty.spawned_at, ready);
            if protected {
                stage("registration");
                assert!(
                    managed_handoff(
                        &session.pty.output()[..session.cursor],
                        shell,
                        version_frame.as_deref(),
                    ),
                    "missing or incorrect managed shell integration"
                );
                session.session_id = env.session_id();
                session.ledger_path = env.strict_execution_ledger_path();
                assert!(
                    sessions.iter().all(|s| s.session_id != session.session_id),
                    "reused registration"
                );
                assert!(
                    !session.ledger_path.exists(),
                    "unexpected preflight before first line"
                );
            }
            sessions.push(session);
        }
        sessions
    }

    // An unmarked slot is unused. A damaged marked frame, even an inactive
    // one, disqualifies timing; don't silently fall back to an older generation.
    fn ledger(path: &Path) -> ExecutionLedger {
        ledger_frames(path, |_, _, payload| {
            serde_json::from_slice::<ExecutionLedger>(payload).unwrap()
        })
        .into_iter()
        .filter_map(|frame| match frame {
            Ok(ledger) => Some(ledger),
            Err(LedgerFrameError::Magic) => None,
            Err(error) => panic!("damaged ledger frame: {error:?}"),
        })
        .max_by_key(|slot| slot.generation)
        .expect("missing valid ledger generation")
    }

    #[test]
    #[should_panic(expected = "damaged ledger frame: Digest")]
    fn latency_rejects_torn_inactive_ledger_update() {
        ledger(damaged_inactive_ledger().path());
    }

    #[derive(Clone, Copy, Debug)]
    enum Case {
        Setup,
        First,
        Warm,
        Allow,
        Pipe,
        Custom,
        Warning,
        Suppressed,
        Approve,
        Reject,
        Timeout,
        Ack,
        GrantThenDecline,
        Error,
        Populate,
        Populated,
        OneLeft,
        AtCapacity,
        OverCapacity,
        Teardown,
    }
    use Case::*;

    impl Case {
        fn approval(self) -> bool {
            matches!(self, Approve | Reject | Timeout | GrantThenDecline)
        }

        fn ack(self) -> bool {
            matches!(self, Ack | GrantThenDecline | Error)
        }

        fn action(self) -> &'static str {
            match self {
                Pipe | Populate | Custom => "block",
                Warning | Suppressed | Approve | Reject | Timeout | Ack | GrantThenDecline
                | Error => "warn",
                _ => "allow",
            }
        }

        fn refusal(self) -> Option<&'static str> {
            match self {
                Pipe | Populate | Custom => Some("BLOCKED"),
                Reject => Some("approval rejected"),
                Timeout => Some("approval timed out"),
                GrantThenDecline => Some("warnings not acknowledged"),
                Error => Some("shell receipt interaction failed:"),
                AtCapacity | OverCapacity => Some("live shell receipt capacity is exhausted"),
                _ => None,
            }
        }
    }

    // A libtest thread drives all of its PTYs. Only fixed labels, never a
    // command, session identifier, path, token or transcript, can escape here.
    thread_local! {
        static PROGRESS: Cell<(Case, &'static str)> = const { Cell::new((Setup, "fixture")) };
    }

    fn stage(label: &'static str) {
        PROGRESS.set((PROGRESS.get().0, label));
    }

    struct Line {
        command: String,
        effect: String,
    }

    impl Line {
        fn new(id: &str, case: Case) -> Self {
            let command = if matches!(case, Pipe | Populate) {
                // Even a broken hook would run only a fixed, inert echo.
                format!("printf 'echo TL=%s.\\n' {id} | sh")
            } else {
                format!("printf 'TL=%s.\\n' {id}")
            };
            Self {
                command,
                effect: format!("TL={id}."),
            }
        }
    }

    struct Session {
        pty: PtySession,
        prompt: &'static str,
        channel: &'static str,
        observation: &'static str,
        session_id: String,
        ledger_path: PathBuf,
        cursor: usize,
        last_read: Instant,
        generation: u64,
        effects: Vec<String>,
        startup_ns: u64,
    }

    fn ns(start: Instant, end: Instant) -> u64 {
        let elapsed = end.duration_since(start).as_nanos();
        assert!(elapsed > 0, "missing ordered timing endpoint");
        elapsed.try_into().unwrap()
    }

    struct Timing {
        prompt: Option<u64>,
        outcome: u64,
    }

    enum Reply {
        Yes,
        No,
        Overlong,
    }

    impl Session {
        fn new(
            pty: PtySession,
            prompt: &'static str,
            channel: &'static str,
            observation: &'static str,
        ) -> Self {
            Self {
                last_read: pty.spawned_at,
                pty,
                prompt,
                channel,
                observation,
                session_id: String::new(),
                ledger_path: PathBuf::new(),
                cursor: 0,
                generation: 0,
                effects: Vec::new(),
                startup_ns: 0,
            }
        }

        // Consume in order even when multiple endpoints share one PTY read.
        // Never include the submitted line or the transcript in a diagnostic.
        fn until(&mut self, needle: &str, event: &'static str) -> Instant {
            stage(event);
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(index) = self.pty.output()[self.cursor..].find(needle) {
                    self.cursor += index + needle.len();
                    return self.last_read;
                }
                self.last_read = self
                    .pty
                    .read_event(deadline.saturating_duration_since(Instant::now()))
                    .unwrap_or_else(|| panic!("timeout or closed PTY awaiting {event}"));
            }
        }

        fn send(&mut self, bytes: &[u8]) -> Instant {
            let start = Instant::now();
            self.pty.send_raw(bytes);
            start
        }

        fn reply(&mut self, reply: Reply) -> Instant {
            stage("prompt terminal mode");
            let enter = self.pty.prompt_enter();
            stage("prompt response");
            match reply {
                Reply::Yes => self.send(&[b'y', enter]),
                Reply::No => self.send(&[b'n', enter]),
                Reply::Overlong => {
                    // Exceed the real 64-byte limit by one, then submit once.
                    let mut oversized = [b'n'; 66];
                    oversized[65] = enter;
                    self.send(&oversized)
                }
            }
        }

        fn prepare(&mut self, line: &Line) {
            self.pty.send_raw(line.command.as_bytes());
            self.pty.send_raw(b"\x18q");
            self.until(
                &format!("TL_BUFFER<{}>", line.command),
                "exact editor buffer",
            );
        }

        fn complete(&mut self, line: &Line, case: Case, entered: Instant, last: Instant) -> Timing {
            let mut start = entered;
            let mut prompt = None;
            if case.approval() {
                let at = self.until("Approve? (1s timeout) [y/N] ", "approval prompt");
                prompt = Some(ns(start, at));
                start = match case {
                    Timeout => at,
                    Reject => self.reply(Reply::No),
                    _ => self.reply(Reply::Yes),
                };
            }
            if case.ack() {
                let at = self.until("warning(s)? [y/N] ", "acknowledgement prompt");
                prompt = Some(ns(start, at));
                start = match case {
                    GrantThenDecline => self.reply(Reply::No),
                    Error => self.reply(Reply::Overlong),
                    _ => self.reply(Reply::Yes),
                };
            }
            let end = if let Some(message) = case.refusal() {
                let diagnostic = self.until(message, "refusal diagnostic");
                if matches!(case, Timeout) {
                    // A delayed prompt read can shorten prompt-to-outcome.
                    // Enter gives a conservative lower bound; a later redraw
                    // cannot legitimize an impossibly early diagnostic.
                    assert!(
                        diagnostic.duration_since(entered) >= Duration::from_secs(1),
                        "premature approval timeout"
                    );
                }
                self.until(self.prompt, "protected editor after refusal")
            } else {
                if matches!(case, Warning) {
                    self.until("WARNING", "first visible warning");
                } else if matches!(case, Suppressed) {
                    self.until("repeated warning(s) suppressed", "suppression notice");
                }
                let delivered = self.until(&line.effect, "execution-only signal");
                self.until(self.prompt, "editor after delivery");
                delivered
            };
            stage("overlapping delivery interval");
            assert!(
                end > last,
                "a terminal finished before all Enter submissions"
            );
            Timing {
                prompt,
                outcome: ns(start, end),
            }
        }

        fn check_audit(&self, rows: &[Value], command: &str, case: Case, custom: bool) {
            stage("audit identity");
            let mut entries = rows.iter().filter(|entry| {
                entry["entry_type"] == "verdict" && entry["session_id"] == self.session_id
            });
            let entry = entries.next().expect("new verdict required for each line");
            assert!(entries.next().is_none(), "duplicate audited check");
            // Short inert inputs stay inside the audit preview limit. Assignment
            // values can still be redacted; compare the exact digest below.
            assert!(
                entry["command_redacted"] == tirith_core::redact::redact_command_text(command, &[]),
                "audit command projection"
            );
            stage("audit action");
            assert!(entry["bypass_honored"] == false && entry["interactive"] == true);
            assert!(entry["action"]
                .as_str()
                .is_some_and(|value| value.eq_ignore_ascii_case(case.action())));
            stage("audit rule and tier");
            if custom {
                // Even the nonmatching samples must reach rule evaluation.
                assert!(entry["tier_reached"].as_u64().is_some_and(|tier| tier >= 3));
            }
            let rules = entry["rule_ids"].as_array().unwrap();
            match case {
                Pipe | Populate => assert!(rules.iter().any(|rule| rule == "pipe_to_interpreter")),
                _ if case.action() == "allow" => assert!(rules.is_empty()),
                _ => assert!(rules.iter().any(|rule| rule == "custom_rule_match")),
            }
            if matches!(case, Warning | Suppressed) {
                stage("suppression audit");
                let rollups = rows
                    .iter()
                    .filter(|row| {
                        row["session_id"] == self.session_id && row["event"] == "finding_suppressed"
                    })
                    .count();
                assert_eq!(rollups, if matches!(case, Suppressed) { 1 } else { 0 });
            }
        }

        fn check_state(&mut self, records: &[Value], command: &str, case: Case, concurrent: bool) {
            stage("ledger identity");
            let ledger = ledger(&self.ledger_path);
            assert!(ledger.session_id == self.session_id && ledger.confirmed.is_empty());
            let mut matching = records
                .iter()
                .filter(|r| r["session_id"] == self.session_id);
            let record = matching.next();
            assert!(matching.next().is_none(), "duplicate execution receipt");
            if matches!(case, AtCapacity | OverCapacity) {
                // The audited preflight allowed this line; publication did not.
                stage("refused publication");
                assert!(record.is_none() && ledger.generation == self.generation);
                return;
            }

            // These inert fixtures contain no secret-shaped data, so the v3
            // durable identity covers the entire input, not the audit preview.
            let digest = format!("{:x}", Sha256::digest(command.as_bytes()));
            if let Some(record) = record {
                stage("receipt channel and command");
                assert!(record["channel"] == self.channel && record["command_sha256"] == digest);
                stage("receipt action");
                assert!(record["action"] == case.action());
                assert!(record["interactive"] == true && record["bypass_honored"] == false);
                stage("receipt obligations");
                assert!(record["requires_approval"] == case.approval());
                assert!(record["requires_warn_ack"] == case.ack());
                if case.approval() {
                    assert!(record["approval_fallback"] == "block");
                }
            }

            if case.refusal().is_some() {
                // No token was handed to the hook. check discarded the record
                // itself; this isn't an acknowledged consume or hook discard.
                stage("discard without promotion");
                let record = record.expect("missing discarded receipt");
                assert!(record["state"]["status"] == "discarded");
                assert!(ledger.generation == self.generation);
                return;
            }

            stage("unresolved shell observation");
            let latest = ledger.unresolved.back().expect("no shell observation");
            assert!(latest.command_sha256() == digest && !latest.is_confirmed());
            let proof = serde_json::to_value(latest).unwrap();
            let generation = proof["generation"].as_u64().unwrap();
            assert!(generation > self.generation && ledger.generation >= generation);
            assert!(proof["evidence_grade"] == "shell_boundary_unresolved");
            let prefix = format!("shell-{}-", self.observation);
            assert!(proof["evidence_id"]
                .as_str()
                .is_some_and(|id| id.starts_with(&prefix)));
            stage("committed receipt acknowledgement");
            if let Some(record) = record {
                let state = &record["state"];
                let outcome = &state["outcome"];
                assert!(state["status"] == "acknowledged" && outcome["status"] == "committed");
                assert!(outcome["observation"] == self.observation);
                assert!(outcome["generation"] == generation);
                assert!(outcome["evidence_id"] == proof["evidence_id"]);
                assert!(record["execution_id"] == latest.execution_id());
            } else {
                // A later publisher in *this round* can reclaim an ACK before
                // all PTYs return. Require independent, exact channel evidence
                // and the extra clean-ACK retirement generation, followed by a
                // witnessed later publication. Never accept this for a single
                // session, negative control or interactive decision.
                stage("concurrent clean retirement");
                assert!(concurrent && matches!(case, First | Warm | Allow));
                assert!(ledger.generation == generation + 1);
                let retired = proof["retention_until_unix_ms"].as_u64().unwrap();
                assert!(retired >= proof["committed_unix_ms"].as_u64().unwrap());
                assert!(records.iter().any(|other| {
                    other["created_unix_ms"]
                        .as_u64()
                        .is_some_and(|created| created > retired)
                }));
            }
            self.generation = ledger.generation;
        }

        fn finish(&mut self) {
            assert!(
                self.pty.close_for_latency(Duration::from_secs(5)),
                "timing requires a timely natural shell exit and complete native cleanup: {:?}",
                self.pty.timing_exit
            );
            while self.pty.read_event(Duration::ZERO).is_some() {}
            let output = self.pty.output();
            let signals = regex::Regex::new(r"TL=[a-z0-9]+\.").unwrap();
            assert!(
                signals
                    .find_iter(output)
                    .map(|m| m.as_str())
                    .eq(self.effects.iter().map(String::as_str)),
                "missing, duplicate, out-of-order or refused effect through teardown"
            );
            for diagnostic in [
                "legacy mode",
                "degraded",
                "warn-only",
                "enter mode failed",
                "policy diagnostic:",
                "hooks disabled",
                "audit append failed",
            ] {
                assert!(
                    !output.contains(diagnostic),
                    "unexpected protection diagnostic"
                );
            }
        }
    }

    #[test]
    fn approval_timeout_requires_a_full_second_before_the_diagnostic() {
        let env = IsolatedEnv::for_latency();
        let script = r#"
            printf 'Approve? (1s timeout) [y/N] approval timed out\n'
            read -r redraw && printf 'EDITOR\n'
            read -r done && test "$done" = exit
        "#;
        let pty = PtySession::spawn(&env, Path::new("/bin/sh"), &["-c", script]);
        let mut session = Session::new(pty, "EDITOR", "zsh", "zsh_accept_line");
        let line = Line::new("decision5", Timeout);
        // Replay the same buffered prompt and diagnostic against two Enter
        // times. The real redraw is ordered after both by a separate input.
        let diagnostic = session.until("approval timed out", "refusal diagnostic");
        session.pty.send_line("redraw");
        let mut complete = |elapsed: Duration| {
            session.cursor = 0;
            let entered = diagnostic - elapsed;
            session.complete(&line, Timeout, entered, entered)
        };
        let early = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            complete(Duration::from_millis(100))
        }));
        assert!(early.is_err(), "accepted a premature timeout");
        let timely = complete(Duration::from_secs(1));
        assert_eq!(timely.outcome, ns(diagnostic, session.last_read));
        assert!(session.pty.close_for_latency(Duration::from_secs(5)));
    }

    #[test]
    fn latency_rejects_forced_exit_despite_complete_cleanup() {
        let env = IsolatedEnv::for_latency();
        let shell = Path::new("/bin/sh");
        let mut normal = PtySession::spawn(
            &env,
            shell,
            &[
                "-c",
                "printf 'READY\\n'; read -r line && test \"$line\" = exit",
            ],
        );
        normal.expect_within("READY", Duration::from_secs(5));
        let check_normal = normal.reader_release_check();
        assert!(normal.close_for_latency(Duration::from_secs(5)));
        assert_eq!(normal.timing_exit, TimingExit::Natural);
        check_normal(&normal);

        let mut failed = PtySession::spawn(
            &env,
            shell,
            &["-c", "printf 'READY\\n'; read -r line; exit 1"],
        );
        failed.expect_within("READY", Duration::from_secs(5));
        let check_failed = failed.reader_release_check();
        assert!(!failed.close_for_latency(Duration::from_secs(5)));
        assert_eq!(failed.timing_exit, TimingExit::Unproved);
        failed.close();
        check_failed(&failed);

        // Consume exit but remain blocked on the PTY with no helper process.
        // The ordinary owner must still drain EOF, observe and reap the group.
        let mut stalled = PtySession::spawn(
            &env,
            shell,
            &["-c", "printf 'READY\\n'; read -r line; read -r more"],
        );
        stalled.expect_within("READY", Duration::from_secs(5));
        let check_stalled = stalled.reader_release_check();
        assert!(!stalled.close_for_latency(Duration::from_millis(50)));
        stalled.close();
        check_stalled(&stalled);
    }

    #[test]
    fn latency_rejects_a_live_worker_after_leader_success_and_eof() {
        let env = IsolatedEnv::for_latency();
        // No job control: the finite worker stays in the original group. It
        // ignores the terminal hangup and signals readiness *after* redirecting
        // all PTY descriptors. Only the pinned owner may signal that group.
        let script = r#"
            trap '' HUP
            (exec </dev/null >/dev/null 2>&1; printf ready > worker; exec sleep 15) &
            printf '%s %s\n' "$$" "$!" > ids
            printf 'READY\n'
            read -r line && test "$line" = exit || exit 1
            printf 'LEADER_DONE\n'
            exit 0
        "#;
        let mut shell = PtySession::spawn(&env, Path::new("/bin/sh"), &["-c", script]);
        let timeout = Duration::from_secs(5);
        shell.expect_within("READY", timeout);
        assert!(wait_for_marker(&env.workdir.join("worker"), "ready", timeout) == "ready");
        let ids = fs::read_to_string(env.workdir.join("ids")).unwrap();
        let (leader, worker) = ids.trim().split_once(' ').unwrap();
        let leader = leader.parse::<i32>().unwrap();
        let worker = worker.parse::<i32>().unwrap();
        assert!(worker > 0 && leader > 0 && worker != leader);
        assert!(unsafe { libc::getpgid(worker) } == leader);
        assert!(unsafe { libc::getsid(worker) } == leader);
        let check_reader = shell.reader_release_check();
        assert!(!shell.close_for_latency(Duration::from_secs(1)));
        shell.close(); // EOF, native group/session observation and reap succeeded.
        check_reader(&shell);
        assert_eq!(shell.timing_exit, TimingExit::ForcedAfterLeaderAndEof);
        while shell.read_event(Duration::ZERO).is_some() {}
        assert!(shell.output().contains("LEADER_DONE"));
    }

    #[test]
    fn latency_rejects_a_worker_forked_during_exit_observation() {
        use super::pty_support::live_member;
        use std::io::Write;

        let env = IsolatedEnv::for_latency();
        // The first orphan blocks on a private FIFO. Its successor holds a
        // different FIFO open but no PTY descriptor. Neither can fake PTY EOF.
        let script = r#"
            trap '' HUP
            mkfifo fork lifetime || exit 1
            (
                exec </dev/null >/dev/null 2>&1
                read -r request < fork && test "$request" = fork || exit 1
                (printf x; exec /bin/sleep 15) > lifetime &
                printf '%s\n' "$!" > successor
                exit 0
            ) &
            printf '%s %s\n' "$$" "$!" > ids
            printf 'READY\n'
            read -r line && test "$line" = exit || exit 1
            exit 0
        "#;
        let mut shell = PtySession::spawn(&env, Path::new("/bin/sh"), &["-c", script]);
        let timeout = Duration::from_secs(5);
        assert!(shell.appears_within("READY", timeout));
        let ids = fs::read_to_string(env.workdir.join("ids")).unwrap();
        let (leader, worker) = ids.trim().split_once(' ').unwrap();
        let leader = leader.parse::<i32>().unwrap();
        let worker = worker.parse::<i32>().unwrap();
        assert!(leader > 0 && worker > 0 && worker != leader);
        assert!(unsafe { libc::getpgid(worker) } == leader);
        assert!(unsafe { libc::getsid(worker) } == leader);

        let until = Instant::now() + timeout;
        let mut gate = loop {
            match OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(env.workdir.join("fork"))
            {
                Ok(file) => break file,
                Err(error)
                    if error.raw_os_error() == Some(libc::ENXIO) && Instant::now() < until =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => panic!("worker did not open fork gate"),
            }
        };
        let mut lifetime = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(env.workdir.join("lifetime"))
            .unwrap();
        let mut successor = None;
        let check_reader = shell.reader_release_check();
        let grace = Duration::from_secs(1);
        let deadline = Instant::now() + grace;
        let mut fork_after_snapshot = |pids: &[i32]| -> io::Result<()> {
            if !pids.contains(&worker) || !live_member(worker, leader)? {
                return Err(io::Error::other("missing original worker"));
            }
            gate.write_all(b"fork\n")?;
            let marker = wait_for_marker(
                &env.workdir.join("successor"),
                "\n",
                deadline.saturating_duration_since(Instant::now()),
            );
            let next = marker.trim().parse::<i32>().map_err(io::Error::other)?;
            // Require the new worker's own handshake and its parent's actual
            // exit, not just the PID written by the forking worker.
            let mut ready = false;
            loop {
                if Instant::now() >= deadline {
                    return Err(io::Error::other("worker handoff incomplete"));
                }
                if !ready {
                    let mut byte = [0];
                    match lifetime.read(&mut byte) {
                        Ok(0) => {}
                        Ok(1) if byte[0] == b'x' => ready = true,
                        Ok(_) => return Err(io::Error::other("invalid worker handshake")),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                    }
                }
                if ready && !live_member(worker, leader)? {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if next <= 0
                || pids.contains(&next)
                || !live_member(next, leader)?
                || unsafe { libc::getpgid(next) } != leader
                || unsafe { libc::getsid(next) } != leader
            {
                return Err(io::Error::other("successor is not a new owned worker"));
            }
            successor = Some(next);
            Ok(())
        };
        assert!(!shell.close_observing_exit(grace, Some(&mut fork_after_snapshot)));
        let successor = successor.expect("worker must fork and exit during the native scan");
        assert_eq!(shell.timing_exit, TimingExit::ForcedAfterLeaderAndEof);
        shell.close();
        check_reader(&shell);
        assert!(!live_member(successor, leader).unwrap());
        assert_eq!(
            lifetime.read(&mut [0]).unwrap(),
            0,
            "successor retained a descriptor"
        );
    }

    // The subject bounds both audit heads and shell receipts to 64 KiB.
    // Inspect the same regular file whose bytes are used for evidence.
    fn read_evidence(path: &Path) -> io::Result<(Vec<u8>, (u64, u64))> {
        const CAP: u64 = 64 * 1024;
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > CAP {
            return Err(io::Error::other("expected a bounded regular evidence file"));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(CAP + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != meta.len() {
            return Err(io::Error::other("evidence changed during read"));
        }
        Ok((bytes, (meta.dev(), meta.ino())))
    }

    struct AuditCursor {
        path: PathBuf,
        notice: PathBuf,
        offset: u64,
        count: u64,
        tail: String,
    }

    impl AuditCursor {
        fn new(env: &IsolatedEnv) -> Self {
            Self {
                path: env.data_home.join("tirith/log.jsonl"),
                notice: env.state_home.join("tirith/audit-append-failure-v1.json"),
                offset: 0,
                count: 0,
                tail: String::new(),
            }
        }

        // A visible JSONL line can precede a failed sync or head publication.
        // Count all rows, including startup telemetry and suppression rollups.
        // Unlike crash recovery, measurement cannot accept a one-row-old head.
        fn appended(&mut self) -> io::Result<Vec<Value>> {
            stage("audit append");
            match fs::symlink_metadata(&self.notice) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
                Ok(_) => return Err(io::Error::other("audit failure notice present")),
            }
            let mut log = match File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&self.path)
            {
                Err(error) if self.offset == 0 && error.kind() == io::ErrorKind::NotFound => {
                    return Ok(Vec::new());
                }
                result => result?,
            };
            let meta = log.metadata()?;
            if !meta.is_file() || meta.len() < self.offset || meta.len() > 256 * 1024 * 1024 {
                return Err(io::Error::other("invalid audit log size or type"));
            }
            log.seek(SeekFrom::Start(self.offset))?;
            let mut appended = String::new();
            let len = meta.len() - self.offset;
            let read = log.take(len + 1).read_to_string(&mut appended)?;
            if read as u64 != len || (read != 0 && !appended.ends_with('\n')) {
                return Err(io::Error::other("incomplete audit append"));
            }
            let mut rows = appended
                .lines()
                .map(serde_json::from_str::<Value>)
                .collect::<Result<Vec<_>, _>>()?;
            if let Some(row) = rows.last_mut() {
                row.as_object_mut()
                    .ok_or_else(|| io::Error::other("expected audit object"))?
                    .remove("sig");
                let canonical = tirith_core::audit::canonical_json_for_hash(row);
                self.tail = format!("{:x}", Sha256::digest(canonical));
                self.count += rows.len() as u64;
                self.offset = meta.len();
            }
            if self.count != 0 {
                let (bytes, _) = read_evidence(&self.path.with_extension("jsonl.head"))?;
                let head: Value = serde_json::from_slice(&bytes)?;
                if head["count"] != self.count || head["head_hash"] != self.tail {
                    return Err(io::Error::other("audit head does not match the log"));
                }
            }
            Ok(rows)
        }
    }

    #[test]
    fn latency_rejects_visible_audit_append_without_current_head() {
        let env = IsolatedEnv::for_latency();
        fs::create_dir(env.workdir.join(".git")).unwrap();
        let mut audit = AuditCursor::new(&env);
        let check = |data: &Path| {
            Command::new(tirith_bin())
                .env_clear()
                .env("HOME", &env.home)
                .env("XDG_DATA_HOME", data)
                .env("XDG_STATE_HOME", &env.state_home)
                .env("XDG_CONFIG_HOME", &env.config_home)
                .env("TIRITH_AUDIT_DEBUG", "1")
                .current_dir(&env.workdir)
                .args([
                    "check",
                    "--offline",
                    "--no-daemon",
                    "--shell",
                    "posix",
                    "--json",
                    "--",
                    "printf inert",
                ])
                .output()
                .unwrap()
        };
        assert!(check(&env.data_home).status.success());
        let rows = audit.appended().unwrap();
        assert!(rows.iter().any(|row| row["entry_type"] == "verdict"));
        let head = audit.path.with_extension("jsonl.head");
        let saved_head = fs::read(&head).unwrap();
        for (field, value) in [("head_hash", json!("0".repeat(64))), ("count", json!(0))] {
            let mut altered: Value = serde_json::from_slice(&saved_head).unwrap();
            altered[field] = value;
            fs::write(&head, serde_json::to_vec(&altered).unwrap()).unwrap();
            assert!(
                audit.appended().is_err(),
                "ignored an incorrect audit {field}"
            );
        }
        fs::write(&head, &saved_head).unwrap();
        fs::create_dir_all(audit.notice.parent().unwrap()).unwrap();
        fs::write(&audit.notice, b"unreadable notice").unwrap();
        assert!(
            audit.appended().is_err(),
            "ignored a private failure notice"
        );
        fs::remove_file(&audit.notice).unwrap();

        // Same private files, but only the longer .head.tmp exceeds PATH_MAX.
        // This fails after the append even for root, without changing permissions.
        let mut data = env.data_home.canonicalize().unwrap().into_os_string();
        let remaining = libc::PATH_MAX as usize - data.len() - "/tirith/log.jsonl.head".len();
        data.push("/.".repeat((remaining - 1) / 2));
        let failed = check(Path::new(&data));
        assert!(
            failed.status.success(),
            "best-effort audit must preserve Allow"
        );
        let stderr = String::from_utf8_lossy(&failed.stderr);
        assert!(
            stderr.contains("head receipt write failed") && stderr.contains("audit append failed")
        );
        assert!(fs::metadata(&audit.path).unwrap().len() > audit.offset);
        assert!(fs::read(&head).unwrap() == saved_head);

        // A hook can hide the diagnostic and the best-effort notice may be
        // unavailable. The stale head alone must still disqualify the row.
        audit.notice = env.state_home.join("absent");
        assert!(audit.appended().is_err());
    }

    #[derive(PartialEq, Eq)]
    struct RetainedPair {
        receipt: (u64, u64),
        lock: (u64, u64),
        digest: [u8; 32],
        finished_ms: u64,
    }

    impl RetainedPair {
        fn read(path: &Path) -> io::Result<Self> {
            let (bytes, receipt) = read_evidence(path)?;
            let lock = fs::symlink_metadata(path.with_extension("lock"))?;
            let record: Value = serde_json::from_slice(&bytes)?;
            let state = &record["state"];
            if !lock.is_file() || state["status"] != "discarded" {
                return Err(io::Error::other("expected a retained discarded pair"));
            }
            Ok(Self {
                receipt,
                lock: (lock.dev(), lock.ino()),
                digest: Sha256::digest(bytes).into(),
                finished_ms: state["finished_unix_ms"]
                    .as_u64()
                    .ok_or_else(|| io::Error::other("missing discard time"))?,
            })
        }
    }

    #[test]
    fn pressure_preserves_both_file_identities_across_staging() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("receipt.json");
        let held = root.path().join("held.json");
        let lock = path.with_extension("lock");
        fs::write(
            &path,
            br#"{"state":{"status":"discarded","finished_unix_ms":1}}"#,
        )
        .unwrap();
        fs::write(&lock, b"").unwrap();
        let original = RetainedPair::read(&path).unwrap();
        move_pair(&path, &held);
        move_pair(&held, &path);
        assert!(RetainedPair::read(&path).unwrap() == original);
        for part in [&path, &lock] {
            let saved = part.with_extension("saved");
            fs::rename(part, &saved).unwrap();
            fs::copy(&saved, part).unwrap();
            assert!(RetainedPair::read(&path).unwrap() != original);
            fs::rename(saved, part).unwrap();
        }
        fs::rename(&lock, &held).unwrap();
        std::os::unix::fs::symlink(&held, &lock).unwrap();
        assert!(RetainedPair::read(&path).is_err());
    }

    // Discarded receipts become reclaimable ten minutes after the terminal
    // transition, not at the original authorization expiry. Check wall time
    // (as the publisher does) and bound the staging run even on clock rollback.
    fn within_retention(finished_ms: u64, now_ms: u64, elapsed: Duration) -> bool {
        const WINDOW: Duration = Duration::from_secs(10 * 60);
        elapsed < WINDOW
            && now_ms
                .checked_sub(finished_ms)
                .is_some_and(|age| Duration::from_millis(age) < WINDOW)
    }

    #[test]
    fn pressure_invalidates_samples_at_discard_retention_boundary() {
        let first = 1_000;
        assert!(within_retention(first, 600_999, Duration::from_secs(599)));
        assert!(!within_retention(first, 601_000, Duration::from_secs(599)));
        assert!(!within_retention(first, 600_999, Duration::from_secs(600)));
        assert!(!within_retention(first, first - 1, Duration::ZERO));
    }

    struct Driver {
        sessions: Vec<Session>,
        protected: bool,
        custom: bool,
        audit: AuditCursor,
        directory: PathBuf,
        seen: HashSet<OsString>,
        verdicts: usize,
        reclaimed: usize,
    }

    // Preserve the single-shell scalar protocol. Concurrent vectors always
    // have the same terminal order, with warm samples grouped by round.
    fn by_terminal(mut values: impl ExactSizeIterator<Item = u64>) -> Value {
        if values.len() == 1 {
            Value::from(values.next().unwrap())
        } else {
            Value::Array(values.map(Value::from).collect())
        }
    }

    impl Driver {
        // Synchronize every editor, then submit all Enters without waiting for
        // any reply. Each PTY has its own reader and timestamps on read, not
        // when this thread happens to drain it. Filesystem checks run only
        // after every terminal has reached its endpoint and returned to input.
        fn round(&mut self, id: &str, case: Case) -> Vec<Timing> {
            PROGRESS.set((case, "prepare"));
            let concurrent = self.sessions.len() > 1;
            let lines: Vec<_> = self
                .sessions
                .iter_mut()
                .enumerate()
                .map(|(index, session)| {
                    let line = if concurrent {
                        Line::new(&format!("s{index}{id}"), case)
                    } else {
                        Line::new(id, case)
                    };
                    session.prepare(&line);
                    line
                })
                .collect();
            stage("Enter");
            let starts: Vec<_> = self.sessions.iter_mut().map(|s| s.send(b"\r")).collect();
            let last = if concurrent {
                Instant::now()
            } else {
                starts[0]
            };
            let timings = self
                .sessions
                .iter_mut()
                .zip(&lines)
                .zip(starts)
                .map(|((session, line), start)| session.complete(line, case, start, last))
                .collect();
            if self.protected {
                let rows = self.audit.appended().expect("durable local audit append");
                let verdicts = rows.iter().filter(|v| v["entry_type"] == "verdict").count();
                assert!(
                    verdicts == lines.len(),
                    "wrong verdict count for this round"
                );
                self.verdicts += verdicts;
                stage("receipt publication");
                let mut records = Vec::new();
                for entry in fs::read_dir(&self.directory).unwrap() {
                    let entry = entry.unwrap();
                    let name = entry.file_name();
                    if Path::new(&name)
                        .extension()
                        .is_some_and(|ext| ext == "json")
                        && self.seen.insert(name)
                    {
                        let (bytes, _) = read_evidence(&entry.path()).unwrap();
                        let record: Value = serde_json::from_slice(&bytes).unwrap();
                        assert!(self
                            .sessions
                            .iter()
                            .any(|s| record["session_id"] == s.session_id));
                        records.push(record);
                    }
                }
                for (session, line) in self.sessions.iter_mut().zip(&lines) {
                    session.check_audit(&rows, &line.command, case, self.custom);
                    session.check_state(&records, &line.command, case, concurrent);
                }
                if concurrent {
                    self.reclaimed += lines.len() - records.len();
                }
            }
            if case.refusal().is_none() {
                for (session, line) in self.sessions.iter_mut().zip(lines) {
                    session.effects.push(line.effect);
                }
            }
            timings
        }

        fn line(&mut self, id: &str, case: Case) -> Timing {
            assert!(self.sessions.len() == 1);
            self.round(id, case).pop().unwrap()
        }

        fn times(&mut self, id: &str, case: Case) -> Value {
            by_terminal(self.round(id, case).into_iter().map(|t| t.outcome))
        }

        fn decisions(&mut self, policy: &Path) -> Value {
            fs::write(policy, ADVISORY).unwrap();
            let warning = self.line("decision1", Warning);
            let suppressed = self.line("decision2", Suppressed);
            fs::write(policy, format!("{ADVISORY}{APPROVAL}")).unwrap();
            let granted = self.line("decision3", Approve);
            let rejected = self.line("decision4", Reject);
            let timeout = self.line("decision5", Timeout);
            fs::write(policy, format!("{ADVISORY}strict_warn: true\n")).unwrap();
            let ack = self.line("decision6", Ack);
            let error = self.line("decision7", Error);
            self.line("recovery", Allow);
            fs::write(policy, format!("{ADVISORY}{APPROVAL}strict_warn: true\n")).unwrap();
            let declined = self.line("decision8", GrantThenDecline);
            self.line("afterdecline", Allow);
            json!({
                "warning": warning.outcome, "warning_suppressed": suppressed.outcome,
                "approval_prompt": granted.prompt, "approval_response": granted.outcome,
                "approval_reject": rejected.outcome, "approval_timeout": timeout.outcome,
                "ack_prompt": ack.prompt, "ack_response": ack.outcome,
                "ack_reject": declined.outcome, "error": error.outcome,
            })
        }

        // Pressure is real v3 work on the subject's private file backend. Keep
        // discarded, non-replayable receipts, not copies, forged JSON, or ACKs
        // that the next publication is explicitly allowed to reclaim.
        fn retained(&self, expected: usize) -> BTreeMap<PathBuf, RetainedPair> {
            stage("retained registry evidence");
            let mut files = BTreeMap::new();
            for entry in fs::read_dir(&self.directory).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().is_none_or(|ext| ext != "json") {
                    continue;
                }
                let pair = RetainedPair::read(&path).expect("retained receipt and lock");
                files.insert(path, pair);
            }
            assert!(files.len() == expected, "unexpected retained receipt count");
            files
        }

        fn pressure(&mut self, samples: usize) -> Value {
            // Protocol v3 admits 256 live records. The first line must run on
            // empty state. Stage once; reuse each pressure level across samples.
            const LIMIT: usize = 256;
            self.retained(0);
            let first = self.line("sample0", First).outcome;
            let started = Instant::now();
            self.line("reserve", Pipe);
            let (reserved, pair) = self.retained(1).pop_first().unwrap();
            let oldest = pair.finished_ms;
            let check_window = || {
                stage("retained registry evidence");
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                assert!(
                    within_retention(
                        oldest,
                        now.as_millis().try_into().unwrap(),
                        started.elapsed()
                    ),
                    "pressure fixture exceeded discarded receipt retention"
                );
            };
            let sample = |driver: &mut Self, prefix: &str, case| {
                let mut values = Vec::new();
                for n in 0..samples {
                    check_window();
                    let timing = driver.line(&format!("{prefix}{n}"), case);
                    check_window();
                    values.push(timing.outcome);
                }
                values
            };
            let staging = self.directory.with_extension("staging");
            fs::create_dir(&staging).unwrap();
            let held = staging.join("held.json");
            move_pair(&reserved, &held);
            self.line("afterdeny", Allow);

            let mut populated = Vec::new();
            for i in 1..LIMIT {
                check_window();
                self.line(&format!("fill{i}"), Populate);
                if i == LIMIT / 2 {
                    self.retained(i);
                    populated = sample(self, "half", Populated);
                }
            }
            check_window();
            let before = self.retained(LIMIT - 1);
            let one_left = sample(self, "last", OneLeft);
            // The last successful allow leaves a reclaimable ACK. A real block
            // occupies that slot through the ordinary terminal-retention window.
            self.line("occupy", Populate);
            let mut full = self.retained(LIMIT);
            assert!(before
                .iter()
                .all(|(path, pair)| full.get(path) == Some(pair)));
            let at = sample(self, "full", AtCapacity);
            assert!(
                self.retained(LIMIT) == full,
                "live evidence changed at limit"
            );

            // Publication cannot create a 257th entry. Restore our own earlier
            // intact pair between rounds, while the only shell is idle.
            move_pair(&held, &reserved);
            assert!(full.insert(reserved, pair).is_none());
            assert!(self.retained(LIMIT + 1) == full);
            let over = sample(self, "over", OverCapacity);
            assert!(
                self.retained(LIMIT + 1) == full,
                "live evidence changed over limit"
            );
            // Set aside three intact pairs to make room for a recovery allow,
            // the custom refusal, its subsequent allow and normal exit.
            for (index, path) in full.keys().take(3).enumerate() {
                move_pair(path, &held.with_file_name(format!("held{index}.json")));
            }
            self.line("recovered", Allow);
            json!({
                "limit": LIMIT, "empty_first_ns": first, "populated_count": LIMIT / 2,
                "populated_allow_ns": populated, "one_left_allow_ns": one_left,
                "at_capacity_refusal_ns": at, "over_capacity_refusal_ns": over,
                "retained_unchanged": true, "recovery": true,
            })
        }
    }

    fn move_pair(from: &Path, to: &Path) {
        stage("stage private receipt pair");
        for ext in ["json", "lock"] {
            let target = to.with_extension(ext);
            assert!(!target.try_exists().unwrap());
            fs::rename(from.with_extension(ext), target).unwrap();
        }
    }

    fn measure(cohort: Cohort) -> Value {
        let shell = env::var("TIRITH_LATENCY_SHELL").expect("TIRITH_LATENCY_SHELL");
        let protected = cohort != Cohort::Unprotected;
        let profile = if protected {
            let name = env::var("TIRITH_LATENCY_PROFILE").expect("TIRITH_LATENCY_PROFILE");
            assert!(matches!(name.as_str(), "default" | "offline" | "custom"));
            assert!(
                env::var_os("TIRITH_CERTIFY_BINARY").is_some()
                    && env::var_os("TIRITH_CERTIFY_HOOK_DIR").is_some(),
                "pin both certification overrides"
            );
            name
        } else {
            "unprotected".to_owned()
        };
        let count = if cohort == Cohort::Concurrent {
            let count = env::var("TIRITH_LATENCY_SESSIONS")
                .expect("TIRITH_LATENCY_SESSIONS")
                .parse::<usize>()
                .expect("session count");
            assert!(matches!(count, 2 | 4 | 8));
            count
        } else {
            1
        };
        let samples: usize = env::var("TIRITH_LATENCY_SAMPLES")
            .expect("TIRITH_LATENCY_SAMPLES")
            .parse()
            .expect("positive sample count");
        assert!(samples > 0, "at least one warm sample is required");
        assert!(env::var("TIRITH_CERTIFY_SHELLS")
            .expect("TIRITH_CERTIFY_SHELLS")
            .split(',')
            .any(|family| family == shell));
        let mut env = IsolatedEnv::for_latency();
        let offline = profile == "offline";
        if !offline {
            env.unset("TIRITH_OFFLINE");
        }
        fs::create_dir(env.workdir.join(".git")).unwrap();
        let policy = env.config_home.join("tirith/policy.yaml");
        fs::create_dir_all(policy.parent().unwrap()).unwrap();
        if profile == "custom" {
            fs::write(&policy, CUSTOM).unwrap();
        }
        let db = if protected {
            install_db(&env, offline)
        } else {
            None
        };
        let sessions = start(&mut env, &shell, protected, count);
        let mut audit = AuditCursor::new(&env);
        if protected {
            audit.appended().expect("initial audit state");
        }
        let mut driver = Driver {
            sessions,
            protected,
            custom: profile == "custom",
            audit,
            directory: env.state_home.join("tirith/sessions/execution-receipts"),
            seen: HashSet::new(),
            verdicts: 0,
            reclaimed: 0,
        };
        let mut data = if cohort == Cohort::Pressure {
            driver.pressure(samples)
        } else {
            let mut series = json!({});
            series["first_ns"] = driver.times("sample0", First);
            series["warm_ns"] = Value::Array(
                (1..=samples)
                    .map(|i| driver.times(&format!("sample{i}"), Warm))
                    .collect(),
            );
            series
        };
        if protected {
            if cohort != Cohort::Pressure {
                data["block_ns"] = driver.times("deny", Pipe);
                driver.round("afterdeny", Allow);
            }
            if !driver.custom {
                fs::write(&policy, CUSTOM).unwrap();
                driver.custom = true;
            }
            data["custom_block_ns"] = driver.times("customdeny", Custom);
            driver.round("aftercustom", Allow);
            if cohort == Cohort::Protected {
                data["decision_ns"] = driver.decisions(&policy);
            }
        }
        PROGRESS.set((Teardown, "ordered effects and cleanup"));
        for session in &mut driver.sessions {
            session.finish();
        }
        assert!(!env.bash_safe_mode_flag().exists());
        data["schema_version"] = json!(1);
        data["shell"] = json!(shell);
        data["profile"] = json!(profile);
        data["workload"] = json!("printf_builtin");
        data["startup_ns"] = by_terminal(driver.sessions.iter().map(|s| s.startup_ns));
        if cohort != Cohort::Protected {
            data["advisory_only"] = json!(true);
            let delivered: usize = driver.sessions.iter().map(|s| s.effects.len()).sum();
            data["counts"] = json!({
                "ordered_effects": delivered, "verdicts_before_exit": driver.verdicts,
                "same_round_reclaimed_acks": driver.reclaimed,
            });
            data["sessions"] = json!(count);
            data["samples_per_phase"] = json!(samples);
            data["cohort"] = json!(match cohort {
                Cohort::Unprotected => "unprotected",
                Cohort::Concurrent => "concurrent",
                Cohort::Pressure => "registry_pressure",
                Cohort::Protected => unreachable!(),
            });
        }
        if !protected {
            stage("no-hook isolation");
            assert!(
                !driver.audit.path.try_exists().unwrap() && !driver.directory.try_exists().unwrap()
            );
            data["ordered_effects"] = json!(true);
            return data;
        }
        driver.audit.appended().expect("final audit state");
        data["activation"] = json!("managed-init");
        stage("database identity");
        let stale = db_stale(&env, db.as_ref());
        let db_state = match (offline, db.is_some()) {
            (false, _) => "verified_not_due",
            (true, true) => "offline_hit",
            (true, false) => "offline_miss",
        };
        data["db_state"] = json!(db_state);
        data["db_stale"] = json!(stale);
        if cohort == Cohort::Protected {
            data["db_sha256"] = json!(db.as_ref().map(|db| &db.sha256));
            data["db_sequence"] = json!(db.as_ref().map(|db| db.sequence));
        }
        data["controls"] = json!({
            "allow": true, "block": true, "subsequent_allow": true,
            "custom": true, "audit": true, "receipt": true,
        });
        data
    }

    pub(super) fn report(cohort: Cohort) {
        let path =
            PathBuf::from(env::var_os("TIRITH_LATENCY_REPORT").expect("TIRITH_LATENCY_REPORT"));
        assert!(path.is_absolute() && path.extension().is_some_and(|ext| ext == "json"));
        let report = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .expect("latency report must be a new absolute JSON file");
        PROGRESS.set((Setup, "fixture"));
        match std::panic::catch_unwind(|| measure(cohort)) {
            Ok(value) => serde_json::to_writer(report, &value).expect("write latency report"),
            Err(error) => {
                // Keep failed attempts without publishing partial success, PTY
                // contents, receipt identities, local paths or panic details.
                let (case, stage) = PROGRESS.get();
                eprintln!("latency failure: case={case:?}; stage={stage}");
                let mut failure = json!({
                    "schema_version": 1, "status": "failed",
                    "case": format!("{case:?}"), "stage": stage,
                });
                if cohort != Cohort::Protected {
                    failure["advisory_only"] = json!(true);
                }
                serde_json::to_writer(report, &failure).unwrap();
                std::panic::resume_unwind(error);
            }
        }
    }
}
