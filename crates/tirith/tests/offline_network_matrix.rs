//! INV-07. Exercise the actual consumers, not the provider entry point. The
//! ordinary controls need no resolver, listener or namespace. Only the opt-in
//! Linux test credits network silence, after tracing every worker to exit.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Seek as _, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tirith_test_support::GlobalStateGuard;

// Identical pin and cache format to scripts/certify-offline-effects.py. The
// input is passed to the checker as data; the installer is never executed.
const PACKAGE: &str = "tirith-offline-cli-fixture";
const INSTALL: &str = "pip install tirith-offline-cli-fixture==9.9.9";
const ADVISORY: &str = "INV07-LOCAL-ONLY";
const SESSION: &str = "offline-matrix";
const SKIP: &str = "offline check skipped remote policy fetch";
const FETCH: &str = "remote policy fetch failed";
const GAP: &str = "package_lookup_incomplete";
const REVIEW: &str = "custom_rule_match";
const UPDATE_STAMPS: [&str; 2] = ["threatdb-spawned-at", "threatdb-next-check-at"];
const CERTIFY_BINARY: &str = "TIRITH_CERTIFY_BINARY";

// Match the PTY driver's candidate selection without relying on the build
// host's target directory or a PATH search in the disconnected container.
fn tirith_bin() -> PathBuf {
    let path = std::env::var_os(CERTIFY_BINARY)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_tirith")));
    assert!(
        path.is_absolute() && path.is_file(),
        "the Tirith binary must be an existing absolute file"
    );
    path
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Mode {
    Online,
    Flag,
    Env,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Cache {
    Hit,
    Miss,
    Advisory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Route {
    Cli,
    Daemon,
    Registered,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Case {
    route: Route,
    mode: Mode,
    cache: Cache,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Role {
    Check,
    Server,
    Register,
    Prepare,
    Drift,
    Consume,
    Replay,
}

#[derive(Serialize, Deserialize)]
struct Stage {
    role: Role,
    pid: u32,
    code: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LocalEffects {
    gaps: usize,
    queued: usize,
}

struct Record {
    line: String,
    effects: LocalEffects,
}

struct Owned(Child);

impl Owned {
    fn wait(&mut self, timeout: Duration) -> i32 {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(exit) = self.0.try_wait().unwrap() {
                return exit.code().expect("child terminated by a signal");
            }
            assert!(Instant::now() < deadline, "child deadline expired");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn captured(mut file: File) -> String {
    file.rewind().unwrap();
    let mut bytes = String::new();
    file.read_to_string(&mut bytes).unwrap();
    bytes
}

fn cache_file(dir: &Path, kind: &str, key: &str) -> PathBuf {
    let digest = format!("{:x}", Sha256::digest(format!("{kind}:{key}")));
    dir.join(format!("{kind}-{}.json", &digest[..32]))
}

fn envelope(value: Value) -> Vec<u8> {
    let fetched_at = tirith_core::utc::unix_seconds(jiff::Timestamp::now());
    serde_json::to_vec(&json!({"fetched_at": fetched_at, "value": value})).unwrap()
}

fn advisory() -> Vec<u8> {
    envelope(json!({"vulns": [{"id": ADVISORY}], "truncated": false, "has_more_pages": false}))
}

fn snapshot(dir: &Path) -> BTreeMap<OsString, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_file());
            (entry.file_name(), fs::read(entry.path()).unwrap())
        })
        .collect()
}

struct Fixture<'a> {
    env: &'a GlobalStateGuard,
    binary: PathBuf,
    case: Case,
    trace: Option<&'a Path>,
    state: PathBuf,
    policy: PathBuf,
    log: PathBuf,
    cache: PathBuf,
    osv: PathBuf,
    review: bool,
    stages: Vec<Stage>,
}

impl<'a> Fixture<'a> {
    fn new(env: &'a GlobalStateGuard, case: Case, trace: Option<&'a Path>) -> Self {
        let native = trace.is_some();
        assert!(native || case.mode != Mode::Online);
        let roots = env.roots();
        fs::create_dir(roots.cwd.join(".git")).unwrap();
        fs::create_dir(roots.root.join("empty-bin")).unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        let log = tirith_core::audit::audit_log_path().unwrap();
        assert!(config.starts_with(&roots.root) && log.starts_with(&roots.root));
        let state = tirith_core::policy::state_dir().unwrap();
        let cache = state.join("threatdb-api-cache");
        let mut directories = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            directories.mode(0o700);
        }
        directories.recursive(true).create(&cache).unwrap();
        let osv = cache_file(&cache, "osv", &format!("pypi:{PACKAGE}:9.9.9"));
        fs::write(cache_file(&cache, "kev", "active"), envelope(json!([]))).unwrap();
        match case.cache {
            Cache::Hit => fs::write(
                &osv,
                envelope(json!({
                    "vulns": [], "truncated": false, "has_more_pages": false
                })),
            )
            .unwrap(),
            Cache::Miss => assert!(!osv.try_exists().unwrap()),
            Cache::Advisory => fs::write(&osv, advisory()).unwrap(),
        }

        // Portable checks use a preflight-refused literal and a future refresh
        // stamp. Only an admitted namespace ever gets a due updater or a
        // globally classified address (unroutable there, as in the controller).
        let webhook = if native {
            "https://192.0.0.9:41302/event"
        } else {
            fs::write(state.join(UPDATE_STAMPS[1]), "99999999999").unwrap();
            "https://127.0.0.1:1/event"
        };
        let mut yaml = format!(
            "policy_fetch_fail_mode: open
threat_intel:
  auto_update_hours: 1
  osv_enabled: true
  deps_dev_enabled: false
dlp_custom_patterns: ['{PACKAGE}']
webhooks:
  - url: {webhook}
    min_severity: medium
"
        );
        fs::create_dir_all(&config).unwrap();
        let client = config.join("policy.yaml");
        let policy = if case.route == Route::Daemon {
            // A local fallback must not be able to earn the daemon's warning.
            fs::write(client, &yaml).unwrap();
            let server = roots.root.join("server/tirith");
            fs::create_dir_all(&server).unwrap();
            server.join("policy.yaml")
        } else {
            client
        };
        let review = native || case.route != Route::Cli;
        if review {
            yaml.push_str(
                "custom_rules:
  - id: offline-review
    pattern: '^pip install tirith-offline-cli-fixture==9[.]9[.]9$'
    title: Review required
    severity: medium
    context: [exec]
",
            );
        }
        fs::write(&policy, yaml).unwrap();
        Self {
            env,
            binary: tirith_bin(),
            case,
            trace,
            state,
            policy,
            log,
            cache,
            osv,
            review,
            stages: Vec::new(),
        }
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.binary);
        let server = if self.trace.is_some() {
            "https://192.0.0.9:41301"
        } else {
            "https://127.0.0.1:1"
        };
        self.env
            .apply_to_command(&mut cmd)
            .env_remove("TIRITH_POLICY_ROOT")
            .env("PATH", self.env.roots().root.join("empty-bin"))
            .env(
                "TIRITH_OFFLINE",
                if self.case.mode == Mode::Env {
                    "1"
                } else {
                    "0"
                },
            )
            .env("TIRITH_SERVER_URL", server)
            .env("TIRITH_API_KEY", "fixture-only")
            .env("TIRITH_LOG", "1")
            .env("TIRITH_SESSION_ID", SESSION)
            .env("TIRITH_AUDIT_DEBUG", "1")
            .env("NO_COLOR", "1")
            .env("RES_OPTIONS", "attempts:1 timeout:1")
            .stdin(Stdio::null());
        cmd
    }

    fn run(
        &mut self,
        mut cmd: Command,
        role: Role,
        token: Option<&str>,
        code: i32,
    ) -> (String, String) {
        let temp = &self.env.roots().temp;
        let out = tempfile::tempfile_in(temp).unwrap();
        let err = tempfile::tempfile_in(temp).unwrap();
        cmd.stdout(out.try_clone().unwrap())
            .stderr(err.try_clone().unwrap());
        if token.is_some() {
            cmd.stdin(Stdio::piped());
        }
        #[cfg(target_os = "linux")]
        let barrier = self
            .trace
            .filter(|_| {
                self.case.mode == Mode::Online && matches!(role, Role::Check | Role::Prepare)
            })
            .map(|dir| native::Publication::hold(&mut cmd, dir));
        let mut child = Owned(cmd.spawn().unwrap());
        drop(cmd);
        if let Some(token) = token {
            write!(child.0.stdin.take().unwrap(), "{token}\n{INSTALL}").unwrap();
        }
        #[cfg(target_os = "linux")]
        if let Some(barrier) = barrier {
            barrier.release(&mut child.0, &out);
        }
        let status = child.wait(Duration::from_secs(15));
        assert_eq!(status, code, "{role:?} {:?}", self.case);
        self.stages.push(Stage {
            role,
            pid: child.0.id(),
            code: status,
        });
        let stderr = captured(err);
        if self.case.mode != Mode::Online {
            assert!(
                !stderr.contains("tirith: audit-upload:") && !stderr.contains("tirith: webhook")
            );
        }
        (captured(out), stderr)
    }

    fn check(&self) -> Command {
        let mut cmd = self.command();
        cmd.args(["check", "--shell", "posix"]);
        if self.case.mode == Mode::Flag {
            cmd.arg("--offline");
        }
        // A single broken switch in an ordinary workspace run must not turn
        // a real cold OSV lookup into live egress. The traced corpus below
        // instead tests each switch alone, including on cold misses.
        if self.trace.is_none() && self.case.cache == Cache::Miss {
            cmd.env("TIRITH_OFFLINE", "1");
        }
        cmd
    }

    fn rules(&self) -> Vec<&'static str> {
        let mut rules = Vec::new();
        if self.review {
            rules.push(REVIEW);
        }
        match self.case.cache {
            Cache::Hit => {}
            Cache::Miss => rules.push(GAP),
            Cache::Advisory => rules.push("threat_osv_vulnerable"),
        }
        rules
    }

    fn decision(&self) -> (i32, &'static str) {
        match self.case.cache {
            Cache::Hit if !self.review => (0, "Allow"),
            Cache::Advisory if self.case.route != Route::Registered => (1, "Block"),
            _ => (2, "Warn"),
        }
    }

    fn policy_diagnostic(&self, text: &str) {
        assert_eq!(text.contains(SKIP), self.case.mode != Mode::Online);
        assert_eq!(text.contains(FETCH), self.case.mode == Mode::Online);
    }

    fn coverage(&self, text: &str) {
        let missing = self.case.cache == Cache::Miss;
        assert_eq!(
            text.contains("OSV lookup was skipped by offline mode"),
            missing && self.case.mode != Mode::Online
        );
        assert_eq!(
            text.contains("OSV lookup transport failed"),
            missing && self.case.mode == Mode::Online
        );
        assert!(!text.contains("OSV lookup deadline exhausted"));
        assert!(!text.contains("local cache deadline had elapsed"));
    }

    fn preflight_record(&self, rules: &[&str]) -> Record {
        let line = fs::read_to_string(&self.log).unwrap();
        let queue = fs::read_to_string(self.state.join("audit-queue.jsonl")).unwrap();
        let queued = queue.lines().count();
        assert!(line == queue && line.ends_with('\n') && queued == 1);
        let event: Value = serde_json::from_str(&line).unwrap();
        let decoded = event.to_string();
        assert!(!decoded.contains(PACKAGE) && !decoded.contains("fixture-only"));
        assert_eq!(event["entry_type"], "verdict");
        assert_eq!(event["session_id"], SESSION);
        assert_eq!(event["interactive"], self.case.route == Route::Registered);
        assert_eq!(event["policy_path"], self.policy.to_str().unwrap());
        assert_eq!(event["bypass_honored"], false);
        assert_eq!(event["action"], self.decision().1);
        assert_eq!(event["raw_action"], event["action"]);
        assert_eq!(event["raw_rule_ids"], event["rule_ids"]);
        assert_eq!(event["rule_ids"], json!(rules));
        let preview = event["command_redacted"].as_str().unwrap();
        if self.case.route == Route::Daemon {
            assert!(preview == "[command withheld]");
        } else {
            assert!(preview.starts_with("pip install ") && preview.contains("[REDACTED:custom]"));
        }
        let gaps = event["rule_ids"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|rule| rule.as_str() == Some(GAP))
            .count();
        Record {
            line,
            effects: LocalEffects { gaps, queued },
        }
    }

    fn retained(&self, record: &Record) {
        assert!(record.line == fs::read_to_string(&self.log).unwrap());
        assert!(record.line == fs::read_to_string(self.state.join("audit-queue.jsonl")).unwrap());
    }

    #[cfg(unix)]
    fn server(&self) -> Owned {
        let mut child = Owned(
            self.command()
                .env("XDG_CONFIG_HOME", self.env.roots().root.join("server"))
                .env(
                    "TIRITH_OFFLINE",
                    if self.case.mode == Mode::Online {
                        "1"
                    } else {
                        "0"
                    },
                )
                .args(["daemon", "start"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let socket = self.state.join("daemon.sock");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !socket.try_exists().unwrap() {
            assert!(
                child.0.try_wait().unwrap().is_none() && Instant::now() < deadline,
                "daemon not ready"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        child
    }

    fn checked_json(&mut self, rules: &[&str]) -> Value {
        #[cfg(unix)]
        let server = (self.case.route == Route::Daemon).then(|| self.server());
        let mut cmd = self.check();
        if self.case.route == Route::Cli {
            cmd.arg("--no-daemon");
        }
        let (code, action) = self.decision();
        cmd.args(["--non-interactive", "--json", "--", INSTALL]);
        let (out, err) = self.run(cmd, Role::Check, None, code);
        #[cfg(unix)]
        if let Some(mut server) = server {
            assert!(server.0.try_wait().unwrap().is_none());
            let pid = server.0.id();
            // SAFETY: this is our unreaped child, not a PID read from disk.
            assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) }, 0);
            let status = server.wait(Duration::from_secs(5));
            assert_eq!(status, 0);
            self.stages.push(Stage {
                role: Role::Server,
                pid,
                code: status,
            });
            assert!(!self.state.join("daemon.sock").try_exists().unwrap());
        }
        assert!(!err.contains("falling back to local analysis"));
        let verdict: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(verdict["action"], action.to_ascii_lowercase());
        assert_eq!(verdict["bypass_honored"], false);
        assert_eq!(verdict["requires_approval"], false);
        assert_eq!(verdict["policy_path_used"], self.policy.to_str().unwrap());
        self.policy_diagnostic(&verdict["policy_diagnostics"].to_string());
        assert!(verdict["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rule_id"].as_str().unwrap())
            .eq(rules.iter().copied()));
        verdict
    }

    fn ordinary(&mut self) -> Record {
        let rules = self.rules();
        let verdict = self.checked_json(&rules);
        let findings = verdict["findings"].as_array().unwrap();
        for finding in findings {
            if finding["rule_id"] == REVIEW {
                assert_eq!(finding["custom_rule_id"], "offline-review");
            } else if finding["rule_id"] == GAP {
                assert_eq!(finding["severity"], "MEDIUM");
                self.coverage(finding["description"].as_str().unwrap());
            } else {
                assert!(finding["description"].as_str().unwrap().contains(ADVISORY));
            }
        }
        self.preflight_record(&rules)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn registered<B: AsRef<[u8]>>(
        &mut self,
        rules: &[&str],
        drift_page: impl FnOnce() -> B,
    ) -> Record {
        use std::os::unix::process::CommandExt as _;

        fn frame<'a>(raw: &'a str, prefix: &str) -> &'a str {
            raw.strip_prefix(prefix)
                .and_then(|s| s.strip_suffix('\n'))
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .expect("invalid protocol-v3 frame")
        }

        let pid = std::process::id().to_string();
        let mut register = self.command();
        register.process_group(0).args([
            "__execution-receipt",
            "register",
            "--family",
            "zsh",
            "--shell-pid",
            &pid,
        ]);
        let (registration, err) = self.run(register, Role::Register, None, 0);
        let instance = frame(&registration, "");
        assert!(!err.contains(instance));
        let hook = |cmd: &mut Command| {
            cmd.process_group(0)
                .env("_TIRITH_RECEIPT_INSTANCE", instance)
                .env("_TIRITH_RECEIPT_SHELL_PID", &pid)
                .env("_TIRITH_RECEIPT_FAMILY", "zsh");
        };
        let mut prepare = self.check();
        hook(&mut prepare);
        prepare.env("_TIRITH_HOOK", "1").args([
            "--interactive",
            "--approval-check",
            "--execution-receipt",
            "zsh",
            "--",
            INSTALL,
        ]);
        let (out, err) = self.run(prepare, Role::Prepare, None, 2);
        let token = frame(&out, "TIRITH_EXECUTION_RECEIPT=");
        let private = |s: &str| assert!(!s.contains(instance) && !s.contains(token));
        private(&err);
        self.policy_diagnostic(&err);
        self.coverage(&err);
        assert_eq!(err.contains("ANALYSIS INCOMPLETE"), rules.contains(&GAP));
        let before = self.preflight_record(rules);
        private(&before.line);
        let consume = |fixture: &mut Self, role, code| {
            let mut cmd = fixture.command();
            hook(&mut cmd);
            // No consume --offline, and no ambient repair of a lost seal.
            cmd.env("TIRITH_OFFLINE", "0").args([
                "__execution-receipt",
                "consume",
                "--channel",
                "zsh",
            ]);
            let (out, err) = fixture.run(cmd, role, Some(token), code);
            assert!(out.is_empty());
            private(&err);
            fixture.retained(&before);
            err
        };
        if self.case.cache != Cache::Miss {
            let original = fs::read(&self.osv).unwrap();
            fs::write(&self.osv, drift_page()).unwrap();
            let changed = snapshot(&self.cache);
            let refused = consume(self, Role::Drift, 1);
            self.policy_diagnostic(&refused);
            assert!(refused.contains("fresh shell decision changed after receipt preparation"));
            assert!(snapshot(&self.cache) == changed);
            fs::write(&self.osv, original).unwrap();
        }
        let consumed = consume(self, Role::Consume, 0);
        self.policy_diagnostic(&consumed);
        let replay = consume(self, Role::Replay, 1);
        assert!(replay.contains("acknowledged and cannot authorize execution"));
        assert!(!replay.contains("remote policy"));
        before
    }

    fn exercise(&mut self) -> LocalEffects {
        let cache = snapshot(&self.cache);
        let before = fs::read(&self.policy).unwrap();
        let record = match self.case.route {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            Route::Registered => self.registered(&self.rules(), advisory),
            _ => self.ordinary(),
        };
        #[cfg(target_os = "linux")]
        if self.trace.is_some() {
            native::reap_workers(self.case.mode);
        }
        assert!(snapshot(&self.cache) == cache, "provider cache changed");
        assert!(fs::read(&self.policy).unwrap() == before);
        self.retained(&record);
        let chain = tirith_core::audit::verify_audit_log(&self.log, None);
        assert!(chain.ok && chain.total_lines == 1);
        for name in UPDATE_STAMPS {
            let stamp = self.state.join(name);
            if self.trace.is_none() && name == UPDATE_STAMPS[1] {
                assert_eq!(fs::read_to_string(stamp).unwrap(), "99999999999");
            } else if self.case.mode == Mode::Online {
                assert!(
                    fs::read_to_string(stamp)
                        .unwrap()
                        .trim()
                        .parse::<u64>()
                        .unwrap()
                        > 0
                );
            } else {
                assert!(!stamp.try_exists().unwrap(), "offline update stamp");
            }
        }
        record.effects
    }
}

#[test]
fn offline_cli_distinguishes_complete_negative_advisory_and_missing_evidence() {
    for (mode, cache) in [
        (Mode::Flag, Cache::Hit),
        (Mode::Env, Cache::Hit),
        (Mode::Flag, Cache::Advisory),
        (Mode::Env, Cache::Advisory),
        (Mode::Flag, Cache::Miss),
    ] {
        let env = GlobalStateGuard::new().unwrap();
        Fixture::new(
            &env,
            Case {
                route: Route::Cli,
                mode,
                cache,
            },
            None,
        )
        .exercise();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn offline_delegation_and_registered_consumption_refresh_the_pinned_cache() {
    for route in [Route::Daemon, Route::Registered] {
        for mode in [Mode::Flag, Mode::Env] {
            let mut env = GlobalStateGuard::new().unwrap();
            // Avoid exceeding sockaddr_un on platforms with long TMPDIRs.
            let short = tempfile::tempdir_in("/tmp").unwrap();
            env.set_env("XDG_STATE_HOME", short.path());
            Fixture::new(
                &env,
                Case {
                    route,
                    mode,
                    cache: Cache::Hit,
                },
                None,
            )
            .exercise();
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn offline_osv_limits_preserve_last_retained_hit_and_refuse_receipt_drift() {
    const LAST_HIT: &str = "CVE-2099-1001";
    for (count, legacy, reason) in [
        (4096, false, None),
        (4096, true, Some("may have been truncated")),
        (4097, false, Some("exceeded")),
    ] {
        let mut records = vec![json!({"id": ADVISORY}); count];
        records[4095] = json!({"id": LAST_HIT});
        let mut page = if legacy {
            json!({})
        } else {
            json!({"truncated": false, "has_more_pages": false})
        };
        page["vulns"] = Value::Array(records);
        let bytes = envelope(page);
        for (route, cache) in [
            (Route::Cli, Cache::Advisory),
            (Route::Daemon, Cache::Advisory),
            (Route::Registered, Cache::Hit),
            (Route::Registered, Cache::Advisory),
        ] {
            let mut env = GlobalStateGuard::new().unwrap();
            let short = tempfile::tempdir_in("/tmp").unwrap();
            env.set_env("XDG_STATE_HOME", short.path());
            let case = Case {
                route,
                mode: Mode::Flag,
                cache,
            };
            let mut fixture = Fixture::new(&env, case, None);
            let kev = cache_file(&fixture.cache, "kev", "active");
            fs::write(kev, envelope(json!([LAST_HIT]))).unwrap();
            let mut rules = fixture.rules();
            if cache == Cache::Hit {
                fixture.registered(&rules, || &bytes);
                continue;
            }
            fs::write(&fixture.osv, &bytes).unwrap();
            rules.push("threat_cisa_kev");
            if reason.is_some() {
                rules.push(GAP);
            }
            if route == Route::Registered {
                // Keep both decisions at Warn so a changed action alone cannot
                // explain rejection when the last retained KEV hit disappears.
                let mut policy = File::options().append(true).open(&fixture.policy).unwrap();
                writeln!(
                    policy,
                    "severity_overrides:\n  threat_osv_vulnerable: MEDIUM\n  threat_cisa_kev: MEDIUM"
                )
                .unwrap();
                drop(policy);
                fixture.registered(&rules, advisory);
                assert!(fs::read(&fixture.osv).unwrap() == bytes);
                continue;
            }
            let verdict = fixture.checked_json(&rules);
            let offset = usize::from(fixture.review);
            let description = |i: usize| {
                verdict["findings"][offset + i]["description"]
                    .as_str()
                    .unwrap()
            };
            assert!(description(0).contains("matched 4096 OSV"));
            assert!(description(1).contains(LAST_HIT));
            if let Some(reason) = reason {
                assert!(description(2).contains(reason) && description(2).contains("4096"));
                assert_eq!(description(2).contains("unknown pagination"), legacy);
            }
            fixture.preflight_record(&rules);
            assert!(fs::read(&fixture.osv).unwrap() == bytes);
        }
    }
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use std::collections::BTreeSet;
    use std::io::{self, ErrorKind};
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt as _;
    use std::sync::mpsc;

    const DRIVER: &str = "TIRITH_INV07_TRACE_CELL";
    const TEST: &str = "native::combined_offline_io";
    const TOOLS: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
    const ISOLATED: &str = "TIRITH_MATRIX_ISOLATED";

    fn isolated() -> bool {
        std::env::var_os(ISOLATED).as_deref() == Some(std::ffi::OsStr::new("1"))
    }

    // Reuse the controller's isolation admission, positive loopback exchanges
    // and terminal per-task decoder. No untraced or unsupported fallback.
    fn observer(bridge: &str) -> Command {
        // The disconnected image contains the same controller at the CI
        // mount point, not an entire checkout at Cargo's build-time path.
        let controller = if isolated() {
            "/scripts/certify-offline-effects.py"
        } else {
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../scripts/certify-offline-effects.py"
            )
        };
        let mut cmd = Command::new("python3");
        cmd.env_clear()
            .env("PATH", TOOLS)
            .env("LC_ALL", "C")
            .args(["-I", "-B", "-c", bridge, controller])
            .stdin(Stdio::null());
        cmd
    }

    fn isolation(probe: bool) -> u32 {
        let mut child = Owned(
            observer(
                "import runpy,sys
c=runpy.run_path(sys.argv[1])
c['require_isolation']()
if sys.argv[2]=='probe': c['loopback_control']()",
            )
            .arg(if probe { "probe" } else { "finish" })
            .spawn()
            .unwrap(),
        );
        assert_eq!(
            child.wait(Duration::from_secs(12)),
            0,
            "disconnected traced namespace required"
        );
        child.0.id()
    }

    fn traced_pids(dir: &Path) -> impl Iterator<Item = u32> {
        fs::read_dir(dir).unwrap().filter_map(|entry| {
            let name = entry.unwrap().file_name();
            name.to_str()?.strip_prefix("trace.")?.parse().ok()
        })
    }

    // The policy and audit clients intentionally share the same ambient
    // endpoint. A policy connection must never stand in for a drainer. Track
    // the named thread and its reqwest runtime, even before process exit.
    fn sinks_started(dir: &Path) -> bool {
        let mut tasks = BTreeMap::new();
        let mut audit = Vec::new();
        let mut webhook = false;
        for pid in traced_pids(dir) {
            let text = fs::read_to_string(dir.join(format!("trace.{pid}"))).unwrap();
            if text.contains("PR_SET_NAME, \"tirith-audit-dr") {
                audit.push(pid);
            }
            webhook |= text
                .lines()
                .any(|line| line.starts_with("connect(") && line.contains("htons(41302)"));
            tasks.insert(pid, text);
        }
        if !webhook {
            return false;
        }
        while let Some(pid) = audit.pop() {
            let Some(text) = tasks.remove(&pid) else {
                continue;
            };
            for line in text.lines() {
                if line.starts_with("connect(") && line.contains("htons(41301)") {
                    return true;
                }
                if line.starts_with("clone")
                    || line.starts_with("fork(")
                    || line.starts_with("vfork(")
                {
                    if let Some(child) = line
                        .rsplit_once("= ")
                        .and_then(|(_, n)| n.parse::<u32>().ok())
                    {
                        audit.push(child);
                    }
                }
            }
        }
        false
    }

    // `check` dispatches before publishing its answer. Apply backpressure
    // there, not a sleep: a one-shot receipt helper otherwise can exit before
    // either detached sink is scheduled. This only releases the writer; the
    // completed, attributed trace is still required to qualify each attempt.
    pub(super) struct Publication<'a> {
        receive: UnixStream,
        padding: u64,
        dir: &'a Path,
    }

    impl<'a> Publication<'a> {
        pub(super) fn hold(cmd: &mut Command, dir: &'a Path) -> Self {
            let (mut send, receive) = UnixStream::pair().unwrap();
            send.set_nonblocking(true).unwrap();
            let mut padding = 0;
            loop {
                match send.write(&[0; 8192]) {
                    Ok(0) => panic!("publication channel closed"),
                    Ok(n) => padding += n as u64,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => panic!("publication barrier: {e}"),
                }
            }
            send.set_nonblocking(false).unwrap();
            cmd.stdout(Stdio::from(OwnedFd::from(send)));
            Self {
                receive,
                padding,
                dir,
            }
        }

        pub(super) fn release(mut self, child: &mut Child, mut out: &File) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !sinks_started(self.dir) {
                assert!(
                    child.try_wait().unwrap().is_none() && Instant::now() < deadline,
                    "missing online webhook or audit worker attempt"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            self.receive
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let skipped =
                io::copy(&mut (&self.receive).take(self.padding), &mut io::sink()).unwrap();
            assert_eq!(skipped, self.padding);
            io::copy(&mut self.receive, &mut out).unwrap();
        }
    }

    #[derive(Serialize, Deserialize)]
    enum Query {
        Osv,
        Update,
    }

    // Resolve ownership while the request is outstanding, before sending the
    // answer. DNS counts alone cannot distinguish a daemon from local fallback
    // or the concurrent updater. Inspect only fds of traced tasks.
    fn dns_owner(dir: &Path, port: u16) -> u32 {
        let sockets = fs::read_to_string("/proc/net/udp").unwrap();
        let mut matches = sockets.lines().skip(1).filter_map(|line| {
            let mut columns = line.split_whitespace();
            let (_, raw_port) = columns.nth(1)?.split_once(':')?;
            if u16::from_str_radix(raw_port, 16).ok()? != port {
                return None;
            }
            columns.nth(7) // inode, column 9
        });
        let inode = matches.next().expect("unattributed DNS socket");
        assert!(matches.next().is_none(), "ambiguous DNS socket");
        let target = PathBuf::from(format!("socket:[{inode}]"));
        for pid in traced_pids(dir) {
            let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            if fds
                .flatten()
                .any(|fd| fs::read_link(fd.path()).is_ok_and(|link| link == target))
            {
                let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
                return status
                    .lines()
                    .find_map(|line| line.strip_prefix("Tgid:"))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
            }
        }
        panic!("DNS sender not in traced process tree");
    }

    fn respond(dir: &Path, socket: UdpSocket, stop: mpsc::Receiver<()>) -> Vec<(u32, Query)> {
        let mut observations = Vec::new();
        let mut bytes = [0_u8; 4096];
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        while matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
            let (length, peer) = match socket.recv_from(&mut bytes) {
                Ok(request) => request,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    continue
                }
                Err(e) => panic!("DNS observation failed: {e}"),
            };
            assert!(peer.ip().is_loopback() && length >= 17);
            let q = &mut bytes[..length];
            assert!(q[2] & 0xf8 == 0 && q[4..10] == [0, 1, 0, 0, 0, 0]);
            let end = 12 + q[12..].iter().position(|&b| b == 0).unwrap();
            assert!(end + 5 <= length && matches!(&q[end + 1..end + 5], [0, 1 | 28, 0, 1]));
            let name = &q[12..end];
            let query = if name.eq_ignore_ascii_case(b"\x03api\x03osv\x03dev") {
                Query::Osv
            } else if name.eq_ignore_ascii_case(b"\x03raw\x11githubusercontent\x03com")
                || name.eq_ignore_ascii_case(b"\x06github\x03com")
            {
                Query::Update
            } else {
                panic!("unexpected resolver question");
            };
            observations.push((dns_owner(dir, peer.port()), query));
            // NXDOMAIN, copying the ID and the original IN question only.
            q[2] = 0x80 | (q[2] & 1);
            q[3] = 0x83;
            q[6..12].fill(0);
            assert_eq!(socket.send_to(&q[..end + 5], peer).unwrap(), end + 5);
        }
        observations
    }

    pub(super) fn reap_workers(mode: Mode) {
        let mut updates = 0;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let mut status = 0;
            // SAFETY: the isolated driver is a dedicated child subreaper.
            // All its own direct children have already been waited for.
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if pid < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                assert_eq!(err.raw_os_error(), Some(libc::ECHILD));
                break;
            }
            if pid == 0 {
                assert!(Instant::now() < deadline, "worker teardown deadline");
                std::thread::sleep(Duration::from_millis(5));
            } else {
                assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 1);
                updates += 1;
            }
        }
        assert_eq!(updates, usize::from(mode == Mode::Online));
    }

    #[derive(Serialize, Deserialize)]
    struct Observation {
        driver: u32,
        probe: u32,
        finish: u32,
        stages: Vec<Stage>,
        questions: Vec<(u32, Query)>,
        effects: LocalEffects,
    }

    fn drive(case: Case) {
        let dir = std::env::current_dir().unwrap();
        let probe = isolation(true);
        let resolv = fs::read_to_string("/etc/resolv.conf").unwrap();
        let mut servers = resolv.lines().filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver")).then(|| words.next().unwrap())
        });
        assert!(servers.next() == Some("127.0.0.1") && servers.all(|s| s == "127.0.0.1"));
        // SAFETY: only this fresh single-case process adopts its descendants.
        assert_eq!(
            unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
            0
        );
        let env = GlobalStateGuard::new().unwrap();
        let mut fixture = Fixture::new(&env, case, Some(&dir));
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 53)).expect("private UDP 53 required");
        let (effects, questions) = std::thread::scope(|scope| {
            let (stop, rx) = mpsc::channel();
            let server = scope.spawn(|| respond(&dir, listener, rx));
            let effects = fixture.exercise();
            drop(stop);
            (effects, server.join().unwrap())
        });
        let finish = isolation(false);
        let observation = Observation {
            driver: std::process::id(),
            probe,
            finish,
            stages: fixture.stages,
            questions,
            effects,
        };
        fs::write(
            dir.join("observed.json"),
            serde_json::to_vec(&observation).unwrap(),
        )
        .unwrap();
    }

    type Counts = BTreeMap<String, usize>;
    type Tasks = BTreeMap<u32, (i32, Counts, Vec<u32>)>;

    fn count(io: &Counts, key: &str) -> usize {
        io.get(key).copied().unwrap_or_default()
    }

    fn merge(total: &mut Counts, counts: Counts) {
        for (name, n) in counts {
            *total.entry(name).or_default() += n;
        }
    }

    // Separate the libtest worker threads from direct children. The driver
    // owns exactly one UDP listener; only the observer owns the TCP probes.
    fn split_driver(tasks: &mut Tasks, pid: u32, requests: &mut BTreeSet<u32>, total: &mut Counts) {
        let (exit, counts, children) = tasks.remove(&pid).expect("missing driver trace");
        assert_eq!(exit, 0);
        merge(total, counts);
        for child in children {
            if count(&tasks[&child].1, "exec") == 0 {
                split_driver(tasks, child, requests, total);
            } else {
                assert!(requests.insert(child));
            }
        }
    }

    #[derive(Default)]
    struct Tree {
        request: Counts,
        audit: Counts,
        refresh: Counts,
    }

    #[derive(Clone, Copy)]
    enum Branch {
        Request,
        Audit,
        Refresh,
        Observer,
    }

    impl Tree {
        fn visit(&mut self, tasks: &mut Tasks, pid: u32, branch: Branch, root: bool) {
            let (exit, counts, children) = tasks.remove(&pid).expect("duplicate or missing task");
            let branch = if count(&counts, "audit_worker") != 0 {
                assert!(!root && matches!(branch, Branch::Request));
                Branch::Audit
            } else if !root && count(&counts, "exec") != 0 && !matches!(branch, Branch::Observer) {
                assert!(matches!(branch, Branch::Request));
                assert_eq!(exit, 1, "updater did not fail against disconnected DNS");
                Branch::Refresh
            } else {
                branch
            };
            let total = match branch {
                Branch::Observer | Branch::Request => &mut self.request,
                Branch::Audit => &mut self.audit,
                Branch::Refresh => &mut self.refresh,
            };
            merge(total, counts);
            for child in children {
                self.visit(tasks, child, branch, false);
            }
        }

        fn require_stage(&self, case: Case, role: Role) {
            let online = case.mode == Mode::Online;
            let issuing = matches!(role, Role::Check | Role::Prepare);
            let dispatch = online && issuing;
            let policy = online && !matches!(role, Role::Register | Role::Replay);
            let authority = role != Role::Check || case.route != Route::Daemon;
            let lookup = policy && authority && case.cache == Cache::Miss;
            assert_eq!(count(&self.request, "exec"), 1);
            assert_eq!(
                count(&self.request, "daemon_connect"),
                usize::from(role == Role::Check && !authority)
            );
            assert_eq!(count(&self.request, "policy_connect") > 0, policy);
            assert_eq!(count(&self.request, "webhook_connect") > 0, dispatch);
            assert_eq!(count(&self.request, "osv") > 0, lookup);
            assert_eq!(count(&self.request, "datagram") > 0, lookup);
            assert_eq!(count(&self.request, "update"), 0);
            assert_eq!(count(&self.audit, "audit_worker"), usize::from(dispatch));
            assert_eq!(count(&self.refresh, "exec"), usize::from(dispatch));
            if dispatch {
                // The same port as policy, but only the named drainer's
                // descendant request may earn the audit witness.
                assert!(count(&self.audit, "policy_connect") > 0);
                assert_eq!(count(&self.audit, "datagram"), 0);
                assert!(count(&self.refresh, "update") > 0 && count(&self.refresh, "datagram") > 0);
                assert_eq!(count(&self.refresh, "osv"), 0);
                assert_eq!(count(&self.refresh, "webhook_connect"), 0);
            } else {
                assert!(self.audit.is_empty() && self.refresh.is_empty());
            }
            if !policy {
                assert_eq!(
                    count(&self.request, "network_socket"),
                    0,
                    "{role:?} opened a socket"
                );
                assert_eq!(
                    count(&self.request, "network_connect"),
                    0,
                    "{role:?} attempted network I/O"
                );
            }
        }
    }

    fn qualify(dir: &Path, case: Case) -> LocalEffects {
        let observed: Observation =
            serde_json::from_slice(&fs::read(dir.join("observed.json")).unwrap()).unwrap();
        let parsed = observer(
            "import json,runpy,sys
from pathlib import Path
task=runpy.run_path(sys.argv[1])['task']
print(json.dumps({p.suffix[1:]:task(p.read_text(errors='replace')) for p in Path('.').glob('trace.*')}))",
        ).current_dir(dir).output().unwrap();
        assert!(
            parsed.status.success() && parsed.stderr.is_empty(),
            "incomplete task trace"
        );
        let mut tasks: Tasks = serde_json::from_slice(&parsed.stdout).unwrap();
        for (pid, question) in observed.questions {
            let key = match question {
                Query::Osv => "osv",
                Query::Update => "update",
            };
            *tasks
                .get_mut(&pid)
                .expect("DNS sender missing")
                .1
                .entry(key.into())
                .or_default() += 1;
        }
        let mut direct = BTreeSet::new();
        let mut driver = Counts::new();
        split_driver(&mut tasks, observed.driver, &mut direct, &mut driver);
        assert_eq!(count(&driver, "exec"), 1);
        assert_eq!(count(&driver, "dns_listener"), 1);
        assert_eq!(count(&driver, "network_socket"), 1);
        assert_eq!(count(&driver, "datagram"), 1);
        assert_eq!(count(&driver, "network_connect"), 0);
        for (pid, successes) in [(observed.probe, 2), (observed.finish, 0)] {
            assert!(direct.remove(&pid) && tasks[&pid].0 == 0);
            let mut probe = Tree::default();
            probe.visit(&mut tasks, pid, Branch::Observer, true);
            assert_eq!(count(&probe.request, "loopback_success"), successes);
            assert_eq!(count(&probe.request, "network_connect"), successes);
            assert_eq!(count(&probe.request, "network_socket"), successes * 2);
        }
        let expected: &[Role] = match case.route {
            Route::Cli => &[Role::Check],
            Route::Daemon => &[Role::Check, Role::Server],
            Route::Registered if case.cache == Cache::Hit => &[
                Role::Register,
                Role::Prepare,
                Role::Drift,
                Role::Consume,
                Role::Replay,
            ],
            Route::Registered => &[Role::Register, Role::Prepare, Role::Consume, Role::Replay],
        };
        assert!(observed
            .stages
            .iter()
            .map(|s| s.role)
            .eq(expected.iter().copied()));
        for stage in observed.stages {
            assert!(
                direct.remove(&stage.pid),
                "not the registered direct parent"
            );
            assert_eq!(tasks[&stage.pid].0, stage.code);
            let mut tree = Tree::default();
            tree.visit(&mut tasks, stage.pid, Branch::Request, true);
            tree.require_stage(case, stage.role);
        }
        assert!(tasks.is_empty() && direct.is_empty(), "unowned task trace");
        assert_eq!(
            observed.effects.gaps,
            usize::from(case.cache == Cache::Miss)
        );
        assert_eq!(observed.effects.queued, 1);
        observed.effects
    }

    const DRIVER_LINE: &str = "offline-matrix-line:";

    // Only accept a source line, never a panic payload or arbitrary tracer text.
    fn failure_line(bytes: &[u8]) -> Option<u32> {
        bytes.split_inclusive(|&b| b == b'\n').find_map(|line| {
            let number = line
                .strip_prefix(DRIVER_LINE.as_bytes())?
                .strip_suffix(b"\n")?;
            std::str::from_utf8(number).ok()?.parse().ok()
        })
    }

    fn trace(case: Case) -> LocalEffects {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let root = dir.path();
        // Same private mounts and capability drop as the existing controller.
        // Only adjust the unprivileged port threshold in a *new* netns.
        let isolated = isolated();
        let mut cmd = if isolated {
            Command::new("strace")
        } else {
            fs::write(root.join("resolv.conf"), "nameserver 127.0.0.1\n").unwrap();
            let mut outer = Command::new("unshare");
            outer.args(["--user", "--map-root-user", "--net", "--mount", "--propagation", "private",
                "--", "/bin/sh", "-ec",
                "ip link set dev lo up; mount --bind ./resolv.conf /etc/resolv.conf; \
                 read first < /proc/sys/net/ipv4/ip_unprivileged_port_start; \
                 if [ \"$first\" -gt 53 ]; then echo 53 > /proc/sys/net/ipv4/ip_unprivileged_port_start; fi; \
                 exec setpriv --no-new-privs --bounding-set=-all --inh-caps=-all --ambient-caps=-all -- \"$@\"",
                "offline-namespace", "strace"]);
            outer
        };
        let mut errors = tempfile::tempfile_in(root).unwrap();
        let mut child = Owned(
            cmd.current_dir(root)
                .env_clear()
                .env("PATH", TOOLS)
                .env("LC_ALL", "C")
                .env("HOME", root)
                .env("TMPDIR", root)
                // Carry only the selected inputs through the clean re-exec.
                // The CLI itself receives the guard's separate, isolated env.
                .env(CERTIFY_BINARY, tirith_bin())
                .env(ISOLATED, if isolated { "1" } else { "0" })
                .env(DRIVER, serde_json::to_string(&case).unwrap())
                .args([
                    "-ff",
                    "--kill-on-exit",
                    "-q",
                    "-s",
                    "160",
                    "-o",
                    "trace",
                    "-e",
                    "trace=%process,socket,connect,bind,prctl",
                    "-e",
                    "raw=execve,execveat",
                    "--",
                ])
                .arg(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", TEST, "--test-threads=1"])
                .process_group(0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(errors.try_clone().unwrap())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(45);
        let status = loop {
            if let Some(exit) = child.0.try_wait().unwrap() {
                break exit;
            }
            if Instant::now() >= deadline {
                // SAFETY: our unreaped group leader owns namespace setup and
                // strace. EXITKILL covers tracees in other process groups.
                unsafe {
                    libc::kill(-(child.0.id() as libc::pid_t), libc::SIGKILL);
                }
                panic!("trace deadline: {case:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        if !status.success() || errors.metadata().unwrap().len() != 0 {
            errors.rewind().unwrap();
            let mut prefix = [0; 512];
            let n = errors.read(&mut prefix).unwrap();
            let site = failure_line(&prefix[..n]);
            panic!(
                "isolation, tracing or consumer failed: {case:?}; {status}; driver line {site:?}"
            );
        }
        qualify(root, case)
    }

    #[test]
    fn nested_failure_reports_its_site_without_the_input() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;

        let site = |bad: &OsStr| {
            let output = Command::new(std::env::current_exe().unwrap())
                .env_clear()
                .env(DRIVER, bad)
                .args(["--ignored", "--exact", TEST, "--test-threads=1"])
                .output()
                .unwrap();
            assert!(!output.status.success());
            let line = failure_line(&output.stderr).unwrap();
            assert!(line > 0);
            assert_eq!(output.stderr, format!("{DRIVER_LINE}{line}\n").as_bytes());
            assert!(!String::from_utf8_lossy(&output.stdout).contains("private-fixture-label"));
            line
        };
        // Two independent failure sites; a constant hook location cannot pass.
        let bad = r#"{"route":"private-fixture-label","mode":"Flag","cache":"Hit"}"#;
        assert_ne!(site(OsStr::new(bad)), site(OsStr::from_bytes(b"\xff")));
        assert!(failure_line(b"offline-matrix-line:12").is_none());
        assert!(failure_line(b"offline-matrix-line:12 private text\n").is_none());
        assert_eq!(
            failure_line(b"\xff\noffline-matrix-line:23\noffline-matrix-line:31\n"),
            Some(23)
        );
    }

    #[test]
    #[ignore = "requires Linux user/network namespaces, iproute2, setpriv, Python 3 and strace --kill-on-exit"]
    fn combined_offline_io() {
        if let Some(cell) = std::env::var_os(DRIVER) {
            // This single-test re-exec discards libtest stdout. Preserve the
            // first failing assertion even if a worker panics before its join.
            std::panic::set_hook(Box::new(|info| {
                if let Some(site) = info.location().filter(|site| site.file() == file!()) {
                    let _ = writeln!(io::stderr().lock(), "{DRIVER_LINE}{}", site.line());
                }
            }));
            let text = cell.to_str().expect("expected a UTF-8 matrix cell");
            drive(serde_json::from_str(text).expect("invalid matrix cell"));
            return;
        }
        let mut totals = [0; 5];
        let mut cases = 0;
        for mode in [Mode::Online, Mode::Flag, Mode::Env] {
            for cache in [Cache::Hit, Cache::Miss] {
                // A cell counts once, only after *all* its route witnesses,
                // including both receipt decisions and teardown, have passed.
                let effects = trace(Case {
                    route: Route::Cli,
                    mode,
                    cache,
                });
                for route in [Route::Daemon, Route::Registered] {
                    assert_eq!(trace(Case { route, mode, cache }), effects);
                }
                match mode {
                    Mode::Online => totals[0] += 1,
                    Mode::Flag => totals[1] += 1,
                    Mode::Env => totals[2] += 1,
                }
                totals[3] += effects.gaps;
                totals[4] += effects.queued;
                cases += 1;
            }
        }
        assert_eq!(cases, 6);
        assert_eq!(totals, [2, 2, 2, 3, 6]);
        let [online, flag, env, gaps, queued] = totals;
        println!(
            "TIRITH_OBS offline_io linux_combined {cases} {online} {flag} {env} {gaps} {queued}"
        );
    }
}
