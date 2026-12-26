//! Diagnostic substitution: retain the live scheduler, cache, request builders,
//! parsers and verdicts. Replace HTTPS origins with scripted loopback HTTP
//! and make any requested candidate DNS classification deterministically fail.
//! Count a request only after the listener actually saw it, not at method entry.

use super::tests::package_config;
use super::*;
use crate::network::dns::{require_online, AsyncSystemResolver};
use crate::ssrf_guard::test_support::{http_response, ScriptedHttpServer};
use crate::verdict::{action_from_findings, Action};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use tirith_test_support::GlobalStateGuard;
use RuleId::{AnalysisIncomplete, PackageLookupIncomplete, ThreatCisaKev, ThreatOsvVulnerable};
use RuntimeThreatMode::{Daemon, Inline};
use RuntimeThreatNetwork::{CacheOnly, Online};

enum Reply {
    Body(&'static str),
    Json(Value),
    Unavailable,
    Redirect,
    DnsError,
    DnsStall,
    Stall,
}

type Script = fn(&str, usize) -> Reply;

enum Listener {
    Ready,
    Stalled(TcpListener),
}

impl Listener {
    fn receive(self, ready: &mut impl Iterator<Item = Vec<u8>>) -> Vec<u8> {
        match self {
            Self::Ready => ready.next().expect("missing HTTP request"),
            Self::Stalled(listener) => {
                // The TCP backlog holds the request unanswered until the real
                // client timeout. No sleep, synthetic clock or racing responder.
                listener.set_nonblocking(true).unwrap();
                let (stream, _) = listener.accept().expect("no connection before timeout");
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_millis(500)))
                    .unwrap();
                let mut line = Vec::new();
                BufReader::new(stream.take(1024))
                    .read_until(b'\n', &mut line)
                    .unwrap();
                assert!(line.ends_with(b" HTTP/1.1\r\n"));
                line
            }
        }
    }
}

struct Event {
    name: &'static str,
    at: Instant,
    deadline: Instant,
}

struct Trace {
    script: Script,
    url_extractions: usize,
    methods: Vec<Event>,
    clients: usize,
    attempts: usize,
    provider_dns: Vec<(&'static str, Instant)>,
    server: Option<ScriptedHttpServer>,
    pending: Vec<(Event, Listener)>,
}

thread_local! {
    static TRACE: RefCell<Option<Trace>> = const { RefCell::new(None) };
}

struct Scope;

impl Scope {
    fn begin(script: Script, network: RuntimeThreatNetwork) -> Self {
        TRACE.set(Some(Trace {
            script,
            url_extractions: 0,
            methods: Vec::new(),
            clients: 0,
            attempts: 0,
            provider_dns: Vec::new(),
            server: network.allows_network().then(ScriptedHttpServer::queued),
            pending: Vec::new(),
        }));
        Self
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        // Also discard listeners on unwind; the test harness can reuse threads.
        drop(TRACE.take());
    }
}

pub(super) fn url_extraction() {
    TRACE.with_borrow_mut(|trace| {
        if let Some(trace) = trace {
            trace.url_extractions += 1;
        }
    });
}

pub(super) fn method(name: &'static str, deadline: Instant) {
    TRACE.with_borrow_mut(|trace| {
        if let Some(trace) = trace {
            trace.methods.push(Event {
                name,
                at: Instant::now(),
                deadline,
            });
        }
    });
}

pub(super) fn unresolved_dns(deadline: Instant) -> bool {
    if TRACE.with_borrow(Option::is_some) {
        require_online().expect("candidate DNS denied by the resolver");
        method("dns", deadline);
        return true;
    }
    false
}

fn dns_event(event: &'static str) {
    TRACE.with_borrow_mut(|trace| {
        trace
            .as_mut()
            .expect("unscripted provider DNS")
            .provider_dns
            .push((event, Instant::now()));
    });
}

struct PendingDns;

impl Drop for PendingDns {
    fn drop(&mut self) {
        dns_event("cancelled");
    }
}

pub(super) fn local_client() -> AsyncSystemResolver {
    require_online().expect("provider DNS denied by the resolver");
    TRACE.with_borrow_mut(|trace| {
        trace.as_mut().expect("unscripted provider client").clients += 1;
    });
    // Replace only the DNS answer source. The real resolver guard, no-proxy
    // policy, redirect policy and send deadline remain in the path.
    AsyncSystemResolver::for_test(|name| {
        let stall = match name {
            "missing.example." => false,
            "unanswered.example." => true,
            _ => panic!("unexpected provider lookup"),
        };
        async move {
            if stall {
                dns_event("pending");
                let _query = PendingDns;
                std::future::pending().await
            } else {
                dns_event("error");
                Err(std::io::Error::other("no records"))
            }
        }
    })
}

pub(super) fn endpoint(original: impl AsRef<str>, deadline: Instant) -> String {
    let original = url::Url::parse(original.as_ref()).unwrap();
    let name = match &original[..url::Position::BeforePath] {
        "https://api.osv.dev" => "osv",
        "https://api.deps.dev" => "deps",
        "https://packages.ecosyste.ms" => "ecosystems",
        "https://www.cisa.gov" => "kev",
        "https://safebrowsing.googleapis.com" => "browsing",
        _ => panic!("unexpected provider origin"),
    };
    TRACE.with_borrow_mut(|trace| {
        let trace = trace.as_mut().expect("unscripted provider request");
        // No fixture needs more than one request per admitted package at
        // capacity. Multi-provider fixtures below have at most three packages.
        assert!(trace.pending.len() < MAX_ENRICH_PACKAGES);
        let reply = (trace.script)(name, trace.attempts);
        trace.attempts += 1;
        // The scheduler sends synchronously. Queue replies in that order,
        // keeping intentionally unanswered connections off the ready listener.
        let ready = |response| {
            let server = trace.server.as_ref().expect("HTTP in cache-only scope");
            server.queue_response(response);
            (server.address(), Listener::Ready)
        };
        let (address, listener) = match reply {
            Reply::DnsError => return "https://missing.example/".into(),
            Reply::DnsStall => return "https://unanswered.example/".into(),
            Reply::Redirect => ready(http_response(
                "307 Temporary Redirect",
                &[("Location", "https://missing.example/")],
                b"",
            )),
            Reply::Stall => {
                let socket = TcpListener::bind(("127.0.0.1", 0)).unwrap();
                (socket.local_addr().unwrap(), Listener::Stalled(socket))
            }
            Reply::Body(body) => ready(http_response("200 OK", &[], body.as_bytes())),
            Reply::Json(body) => ready(http_response(
                "200 OK",
                &[],
                &serde_json::to_vec(&body).unwrap(),
            )),
            Reply::Unavailable => ready(http_response("503 Unavailable", &[], b"{}")),
        };
        let event = Event {
            name,
            at: Instant::now(),
            deadline,
        };
        trace.pending.push((event, listener));
        format!("http://{address}{}", &original[url::Position::BeforePath..])
    })
}

struct Sample {
    mode: RuntimeThreatMode,
    network: RuntimeThreatNetwork,
    start: Instant,
    elapsed: Duration,
    url_extractions: usize,
    methods: Vec<Event>,
    clients: usize,
    attempts: usize,
    provider_dns: Vec<(&'static str, Instant)>,
    requests: Vec<(Event, Vec<u8>)>,
    findings: Vec<Finding>,
}

impl Sample {
    fn rules(&self) -> Vec<RuleId> {
        self.findings
            .iter()
            .map(|finding| finding.rule_id)
            .collect()
    }

    fn assert_no_http(&self) {
        assert_eq!(self.clients, 0);
        assert_eq!(self.attempts, 0);
        assert!(self.provider_dns.is_empty());
        assert!(self.requests.is_empty());
    }

    fn assert_requests(&self, expected: &[&str]) {
        assert_eq!(self.clients, usize::from(!expected.is_empty()));
        let actual: Vec<_> = self.requests.iter().map(|(event, _)| event.name).collect();
        assert_eq!(actual, expected);
    }

    fn report(&self, id: &str) {
        let event = |e: &Event| {
            json!({
                "name": e.name,
                "start_us": e.at.duration_since(self.start).as_micros(),
                "deadline_us": e.deadline.duration_since(self.start).as_micros(),
                "remaining_us": e.deadline.saturating_duration_since(e.at).as_micros(),
            })
        };
        // Never emit request bytes, command text, header values or cache paths.
        println!(
            "{}",
            json!({
                "case": id, "profile": "diagnostic-loopback-http",
                "mode": format!("{:?}", self.mode), "network": format!("{:?}", self.network),
                "budget_us": self.mode.timeout().as_micros(),
                "elapsed_us": self.elapsed.as_micros(), "client_builds": self.clients,
                "method_count": self.methods.len(), "request_count": self.requests.len(),
                "methods": self.methods.iter().map(event).collect::<Vec<_>>(),
                "requests": self.requests.iter().map(|(e, _)| event(e)).collect::<Vec<_>>(),
                "rules": self.rules(), "action": action_from_findings(&self.findings),
            })
        );
    }
}

fn measure(
    input: &str,
    config: &ThreatIntelConfig,
    mode: RuntimeThreatMode,
    network: RuntimeThreatNetwork,
    script: Script,
) -> Sample {
    let reading = crate::engine::interactive_comments_reading(
        input,
        ShellType::Posix,
        extract::ScanContext::Exec,
        true,
        false,
    );
    measure_invocation(mode, network, script, || {
        enrich_command_readings_with_network(
            input,
            reading.as_deref(),
            ShellType::Posix,
            config,
            mode,
            network,
        )
    })
}

fn measure_invocation(
    mode: RuntimeThreatMode,
    network: RuntimeThreatNetwork,
    script: Script,
    run: impl FnOnce() -> Vec<Finding>,
) -> Sample {
    let _scope = Scope::begin(script, network);
    let start = Instant::now();
    let findings = run();
    let elapsed = start.elapsed();
    let trace = TRACE.take().unwrap();
    let mut ready = trace
        .server
        .into_iter()
        .flat_map(ScriptedHttpServer::finish);
    let requests = trace
        .pending
        .into_iter()
        .map(|(event, listener)| (event, listener.receive(&mut ready)))
        .collect();
    assert!(ready.next().is_none(), "unexpected HTTP request");
    Sample {
        mode,
        network,
        start,
        elapsed,
        url_extractions: trace.url_extractions,
        methods: trace.methods,
        clients: trace.clients,
        attempts: trace.attempts,
        provider_dns: trace.provider_dns,
        requests,
        findings,
    }
}

fn body(request: &[u8]) -> Value {
    let (_, body) = std::str::from_utf8(request)
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap();
    serde_json::from_str(body).unwrap()
}

fn clean(_: &str, _: usize) -> Reply {
    Reply::Body("{}")
}

fn positive(provider: &str, _: usize) -> Reply {
    Reply::Body(match provider {
        "deps" => {
            r#"{"versions":[{"versionKey":{"version":"1.2.3"},
                "isDefault":true,"publishedAt":"2000-01-01T00:00:00Z"}]}"#
        }
        "ecosystems" => r#"{"maintainers":[{"login":"one"},{"login":"two"}]}"#,
        "osv" => r#"{"vulns":[{"id":"OSV-FIXTURE","aliases":["CVE-2099-1001"]}]}"#,
        "kev" => r#"{"vulnerabilities":[{"cveID":"CVE-2099-1001"}]}"#,
        "browsing" => {
            r#"{"matches":[{"threatType":"MALWARE",
                "threatEntry":{"url":"https://93.184.216.34/"}}]}"#
        }
        _ => panic!("unexpected provider"),
    })
}

type Query = (&'static str, &'static str, &'static str);
const ONE: Query = ("PyPI", "probe", "1");
const TWO: Query = ("PyPI", "probe", "2");
const NPM: Query = ("npm", "probe", "1.2.3");
const COMMANDS: &[(&str, &str, &[Query])] = &[
    ("single", "pip install probe==1", &[ONE]),
    ("duplicate", "pip install probe==1 probe==1.0.0", &[ONE]),
    ("versions", "pip install probe==1 probe==2", &[ONE, TWO]),
    (
        "multi",
        "pip install probe==1 second==2 third==3",
        &[ONE, ("PyPI", "second", "2"), ("PyPI", "third", "3")],
    ),
    (
        "mixed",
        "pip install probe==1; npm install probe@1.2.3",
        &[ONE, NPM],
    ),
    (
        "alias",
        "npm install alias@npm:probe@1.2.3 probe@1.2.3",
        &[NPM],
    ),
    (
        "alternate",
        "pip install probe==1; echo hi #; pip install probe==2",
        &[ONE, TWO],
    ),
];

#[test]
fn package_wire_identity_and_budget_follow_distinct_readings() {
    let config = package_config(true, false);
    for (mode, budget) in [(Inline, 500), (Daemon, 5000)] {
        for &(id, command, expected) in COMMANDS {
            let _guard = GlobalStateGuard::new().unwrap();
            let sample = measure(command, &config, mode, Online, clean);
            assert!(sample.findings.is_empty(), "{id}: {:?}", sample.findings);
            assert_eq!(sample.methods.len(), expected.len(), "{id}");
            assert_eq!(sample.clients, 1, "{id}");
            assert_eq!(sample.requests.len(), expected.len(), "{id}");
            let window = Duration::from_millis(budget);
            let earliest_end = sample.start + window;
            let latest_end = sample.methods[0].at + window;
            let min_slice = (earliest_end - sample.methods[0].at) / expected.len() as u32;
            let max_slice = window / expected.len() as u32;
            let mut before = sample.start;
            for (i, &(ecosystem, name, version)) in expected.iter().enumerate() {
                let call = &sample.methods[i];
                let (request, bytes) = &sample.requests[i];
                assert_eq!((call.name, request.name), ("osv", "osv"), "{id}");
                assert_eq!(call.deadline, request.deadline, "{id}");
                // Bound the scheduler's clock read by two observed events;
                // never assert that a socket finishes in a fixed wall time.
                assert!((before + min_slice..=call.at + max_slice).contains(&call.deadline));
                assert!(call.deadline <= latest_end);
                before = request.at;
                assert!(bytes.starts_with(b"POST /v1/query HTTP/1.1\r\n"));
                assert_eq!(
                    body(bytes),
                    json!({"package":{"name":name,"ecosystem":ecosystem},"version":version}),
                    "{id}"
                );
            }
        }
    }
}

#[test]
fn partly_spent_package_window() {
    for input in [PAIR, "pip install second==2 first==1"] {
        let mut state = GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_OFFLINE");
        let mut end = None;
        let sample = measure_invocation(Inline, Online, clean, || {
            let mut cache = CacheReadContext::new(unix_now(), Inline.timeout());
            // Charge 300 ms without sleeping or racing the listener.
            cache.budget.deadline -= Duration::from_millis(300);
            end = Some(cache.budget.deadline);
            enrich_command_with_cache(
                &[input],
                ShellType::Posix,
                &package_config(true, false),
                Online,
                cache,
            )
        });
        sample.assert_requests(&["osv", "osv"]);
        assert!(sample.findings.is_empty(), "{:?}", sample.findings);
        let first = &sample.methods[0];
        let second = &sample.methods[1];
        let end = end.unwrap();
        let midpoint = |at: Instant| at + (end - at) / 2;
        assert!((midpoint(sample.start)..=midpoint(first.at)).contains(&first.deadline));
        assert!(second.at < second.deadline && second.deadline <= end);
        assert!(second.deadline <= second.at + (end - sample.start) / 2);
    }
}

#[test]
fn full_reply_correlates_alias_and_cache_hits_do_not_build_clients() {
    let _guard = GlobalStateGuard::new().unwrap();
    let input = "pip install probe";
    let config = package_config(true, true);
    let cold = measure(input, &config, Inline, Online, positive);
    assert_eq!(cold.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
    assert!(cold.findings[0].title.contains("probe@1.2.3"));
    assert!(cold.findings[1].description.contains("CVE-2099-1001"));
    assert_eq!(action_from_findings(&cold.findings), Action::Block);
    let methods: Vec<_> = cold.methods.iter().map(|e| e.name).collect();
    assert_eq!(methods, ["resolve", "osv", "kev", "metadata"]);
    cold.assert_requests(&["deps", "osv", "kev", "ecosystems"]);
    let deadline = cold.methods[3].deadline;
    let window = cold.start + Inline.timeout()..=cold.methods[0].at + Inline.timeout();
    assert!(window.contains(&deadline));
    assert!(cold
        .methods
        .windows(2)
        .all(|pair| pair[0].deadline < pair[1].deadline));
    for (method, (request, bytes)) in cold.methods.iter().zip(&cold.requests) {
        assert_eq!(request.deadline, method.deadline);
        let route = match request.name {
            "deps" => "GET /v3/systems/pypi/packages/probe ",
            "ecosystems" => "GET /api/v1/registries/pypi.org/packages/probe ",
            "osv" => {
                assert_eq!(body(bytes)["version"], "1.2.3");
                "POST /v1/query "
            }
            "kev" => "GET /sites/default/files/feeds/known_exploited_vulnerabilities.json ",
            _ => panic!("unrelated request"),
        };
        assert!(bytes.starts_with(route.as_bytes()));
    }
    for network in [Online, CacheOnly] {
        let warm = measure(input, &config, Inline, network, clean);
        warm.assert_no_http();
        assert_eq!(
            serde_json::to_value(&warm.findings).unwrap(),
            serde_json::to_value(&cold.findings).unwrap()
        );
    }
    std::fs::remove_file(cache_path("kev", "active").unwrap()).unwrap();
    let partial = measure(input, &config, Daemon, CacheOnly, clean);
    partial.assert_no_http();
    assert_eq!(
        partial.rules(),
        [ThreatOsvVulnerable, PackageLookupIncomplete]
    );
    assert!(partial.findings[1].description.contains("CISA KEV"));
    assert_eq!(action_from_findings(&partial.findings), Action::Block);
}

const MIXED_INTENTS: &str = "pip install probe 'other>=2.0.0' pinned==3";

#[test]
fn mixed_intents_query_only_proven_versions_and_keep_partial_evidence() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = package_config(true, true);
    let sample = measure(MIXED_INTENTS, &config, Daemon, Online, positive);
    sample.assert_requests(&[
        "deps",
        "osv",
        "kev",
        "ecosystems",
        "deps",
        "ecosystems",
        "osv",
        "deps",
        "ecosystems",
    ]);
    let queries: Vec<_> = sample
        .requests
        .iter()
        .filter(|(e, _)| e.name == "osv")
        .map(|(_, bytes)| body(bytes))
        .collect();
    assert_eq!(
        queries,
        [
            json!({"package":{"name":"probe","ecosystem":"PyPI"},"version":"1.2.3"}),
            json!({"package":{"name":"pinned","ecosystem":"PyPI"},"version":"3"}),
        ]
    );
    assert_eq!(
        sample.rules(),
        [
            ThreatOsvVulnerable,
            ThreatCisaKev,
            PackageLookupIncomplete,
            ThreatOsvVulnerable,
            ThreatCisaKev,
        ]
    );
    let gap = &sample.findings[2].description;
    assert!(gap.contains("'other'") && gap.contains("does not satisfy constraint"));
    assert_eq!(action_from_findings(&sample.findings), Action::Block);
}

#[test]
fn distinct_intents_across_readings_share_observations_but_not_constraint_proofs() {
    for (input, requests) in [
        (
            "pip install probe; echo hi #; pip install probe==1.2.3 'probe>=1.0.0' 'probe>=2.0.0'",
            ["deps", "osv", "kev", "ecosystems"],
        ),
        (
            "pip install probe==1.2.3; echo hi #; pip install probe 'probe>=1.0.0' 'probe>=2.0.0'",
            ["osv", "kev", "deps", "ecosystems"],
        ),
    ] {
        let _guard = GlobalStateGuard::new().unwrap();
        let config = package_config(true, true);
        let cold = measure(input, &config, Inline, Online, positive);
        cold.assert_requests(&requests);
        // Four distinct intents share the observations made in the first
        // slice. Both orders reserve two independent providers after the first.
        let slice = Inline.timeout() / 4;
        let first = &cold.requests[0].0;
        assert!(first.deadline <= first.at + slice / 3);
        assert!(cold
            .requests
            .iter()
            .all(|(event, _)| { event.at < event.deadline && event.deadline <= first.at + slice }));
        let (_, query) = cold.requests.iter().find(|(e, _)| e.name == "osv").unwrap();
        assert_eq!(
            body(query),
            json!({"package":{"name":"probe","ecosystem":"PyPI"},"version":"1.2.3"})
        );
        assert_eq!(
            cold.rules(),
            [ThreatOsvVulnerable, ThreatCisaKev, PackageLookupIncomplete]
        );
        assert!(cold.findings[0].description.contains("OSV-FIXTURE"));
        assert!(cold.findings[1].description.contains("CVE-2099-1001"));
        assert!(cold.findings[2]
            .description
            .contains("does not satisfy constraint '>=2.0.0'"));
        for network in [Online, CacheOnly] {
            let warm = measure(input, &config, Inline, network, clean);
            warm.assert_no_http();
            assert_eq!(
                serde_json::to_value(&warm.findings).unwrap(),
                serde_json::to_value(&cold.findings).unwrap()
            );
        }
    }
}

#[test]
fn failed_resolution_is_shared_until_recapture_and_does_not_hide_a_pin() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = package_config(true, true);
    let input = "pip install probe; echo hi #; pip install 'probe>=1.0.0' probe==1.2.3";
    let failed = measure(input, &config, Daemon, Online, |provider, n| {
        if provider == "deps" {
            Reply::Unavailable
        } else {
            positive(provider, n)
        }
    });
    failed.assert_requests(&["deps", "ecosystems", "osv", "kev"]);
    assert_eq!(
        failed.rules(),
        [
            PackageLookupIncomplete,
            PackageLookupIncomplete,
            ThreatOsvVulnerable,
            ThreatCisaKev,
            PackageLookupIncomplete,
        ]
    );
    for (i, finding) in failed.findings.iter().enumerate() {
        if finding.rule_id == PackageLookupIncomplete {
            assert!(finding.description.contains("deps.dev metadata lookup"));
            assert_eq!(
                finding.description.contains("default-version resolution"),
                i < 2
            );
        }
    }

    let fresh = measure(input, &config, Inline, Online, positive);
    fresh.assert_requests(&["deps"]);
    assert_eq!(fresh.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
    // A later stage must read current evidence rather than a prior decision.
    std::fs::remove_file(cache_path("osv", "pypi:probe:1.2.3").unwrap()).unwrap();
    let changed = measure(input, &config, Inline, Online, clean);
    changed.assert_requests(&["osv"]);
    assert_eq!(action_from_findings(&changed.findings), Action::Allow);
}

#[test]
fn failed_concrete_version_is_not_retried_by_another_intent_until_recapture() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = package_config(true, true);
    let input = "pip install probe; echo hi #; pip install probe==1.2.3";
    let failed = measure(input, &config, Inline, Online, |provider, n| {
        if provider == "osv" {
            Reply::Unavailable
        } else {
            positive(provider, n)
        }
    });
    failed.assert_requests(&["deps", "osv", "ecosystems"]);
    assert_eq!(
        failed.rules(),
        [PackageLookupIncomplete, PackageLookupIncomplete]
    );
    assert!(failed.findings.iter().all(|f| f
        .description
        .contains("OSV lookup upstream returned an error status")));

    let fresh = measure(input, &config, Inline, Online, positive);
    fresh.assert_requests(&["osv", "kev"]);
    assert_eq!(fresh.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
    assert_eq!(action_from_findings(&fresh.findings), Action::Block);
}

fn release_one(provider: &str, n: usize) -> Reply {
    if provider == "deps" {
        Reply::Body(
            r#"{"versions":[{"versionKey":{"version":"1.0.0"},"isDefault":true,"publishedAt":"2000-01-01T00:00:00Z"}]}"#,
        )
    } else {
        positive(provider, n)
    }
}

#[test]
fn equivalent_default_and_pin_share_osv_failures_hits_and_cache_in_both_orders() {
    for (input, failed_requests, wire) in [
        (
            "pip install probe; echo hi #; pip install probe==1.0.0 'probe>=1'",
            ["deps", "osv", "ecosystems"],
            "1.0.0",
        ),
        (
            "pip install probe==1.0.0; echo hi #; pip install probe 'probe>=1'",
            ["osv", "deps", "ecosystems"],
            "1",
        ),
    ] {
        let _guard = GlobalStateGuard::new().unwrap();
        let config = package_config(true, true);
        let failed = measure(input, &config, Daemon, Online, |provider, n| {
            if provider == "osv" {
                Reply::Unavailable
            } else {
                release_one(provider, n)
            }
        });
        failed.assert_requests(&failed_requests);
        assert_eq!(failed.rules(), [PackageLookupIncomplete; 3]);
        assert!(failed.findings.iter().all(|f| f
            .description
            .contains("OSV lookup upstream returned an error status")));

        let fresh = measure(input, &config, Daemon, Online, release_one);
        fresh.assert_requests(&["osv", "kev"]);
        assert_eq!(body(&fresh.requests[0].1)["version"], wire);
        assert_eq!(fresh.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
        for command in ["pip install probe==1", "pip install probe"] {
            let warm = measure(command, &config, Inline, CacheOnly, clean);
            warm.assert_no_http();
            assert_eq!(warm.rules(), fresh.rules());
        }
    }
}

#[test]
fn equivalent_registry_spellings_share_only_proven_releases() {
    for (command, registry, default) in [
        (
            "gem install probe; gem install probe:1.0.0",
            "rubygems",
            "1.0.0",
        ),
        (
            "npm install probe; npm install probe@1.0.0",
            "npm",
            "v1.0.0",
        ),
        (
            "dotnet add package probe; dotnet add package probe --version 1.0.0",
            "nuget",
            "1.0.0.0",
        ),
    ] {
        let _guard = GlobalStateGuard::new().unwrap();
        store_cache(
            "deps-package",
            &format!("{registry}:probe"),
            &json!({"versions":[{"versionKey":{"version":default},"isDefault":true,"publishedAt":"2000-01-01T00:00:00Z"}]}),
        );
        let config = package_config(true, true);
        let sample = measure(command, &config, Daemon, Online, positive);
        sample.assert_requests(&["osv", "kev", "ecosystems"]);
        assert_eq!(body(&sample.requests[0].1)["version"], default);
        assert_eq!(sample.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
        let (_, pin) = command.split_once("; ").unwrap();
        let warm = measure(pin, &config, Inline, CacheOnly, clean);
        warm.assert_no_http();
        assert_eq!(warm.rules(), sample.rules());
    }
}

#[test]
fn npm_build_metadata_separates_resolved_and_pinned_advisory_queries() {
    let _guard = GlobalStateGuard::new().unwrap();
    store_cache(
        "deps-package",
        "npm:probe",
        &json!({"default_version":"v1.2.3+build.7"}),
    );
    let sample = measure(
        "npm install probe@1.2.3; npm install probe",
        &package_config(true, true),
        Daemon,
        Online,
        clean,
    );
    let versions: Vec<_> = sample
        .requests
        .iter()
        .filter(|(request, _)| request.name == "osv")
        .map(|(_, bytes)| body(bytes)["version"].take())
        .collect();
    assert_eq!(versions, [json!("1.2.3"), json!("v1.2.3+build.7")]);
}

#[test]
fn resolved_release_keeps_legacy_cache_hits_and_distinct_local_builds() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = package_config(true, true);
    store_cache(
        "osv",
        "pypi:probe:1.0.0",
        &json!({"vulns":[{"id":"LEGACY"}],"has_more_pages":false}),
    );
    let input = "pip install probe probe==1.0.0 probe==1.0+Vendor_01";
    let sample = measure(input, &config, Daemon, Online, release_one);
    sample.assert_requests(&["deps", "kev", "ecosystems", "osv"]);
    assert_eq!(body(&sample.requests[3].1)["version"], "1+vendor.1");
    assert_eq!(
        sample.rules(),
        [ThreatOsvVulnerable, ThreatOsvVulnerable, ThreatCisaKev]
    );
    assert!(sample.findings[0].description.contains("LEGACY"));
    for command in [
        input,
        "pip install probe==1.0.0 probe probe==1.0+Vendor_01",
        "pip install probe==1.0.0; echo hi #; pip install probe probe==1.0+Vendor_01",
        "pip install probe; echo hi #; pip install probe==1.0.0 probe==1.0+Vendor_01",
    ] {
        for network in [Online, CacheOnly] {
            let warm = measure(command, &config, Inline, network, clean);
            warm.assert_no_http();
            assert_eq!(warm.rules(), sample.rules(), "{command}");
            assert!(warm.findings[0].description.contains("LEGACY"));
            assert!(warm.findings[1].title.contains("1+vendor.1"));
        }
        let reading = crate::engine::interactive_comments_reading(
            command,
            ShellType::Posix,
            extract::ScanContext::Exec,
            true,
            false,
        );
        let (frozen, complete) = capture_cached_enrichment(
            command,
            reading.as_deref(),
            ShellType::Posix,
            &config,
            Timestamp::now(),
        );
        assert!(
            complete && frozen[0].description.contains("LEGACY"),
            "{frozen:?}"
        );
        assert_eq!(action_from_findings(&frozen), Action::Block);
    }
}

#[test]
fn newly_resolved_spelling_recovers_a_cached_advisory_without_retrying_osv() {
    let _guard = GlobalStateGuard::new().unwrap();
    store_cache(
        "osv",
        "pypi:probe:1.0.0",
        &json!({"vulns":[{"id":"LEGACY","aliases":["CVE-2099-1001"]}],"has_more_pages":false}),
    );
    let input = "pip install probe==1 probe 'probe>=1'";
    let config = package_config(true, true);
    let sample = measure(input, &config, Daemon, Online, |provider, n| {
        if provider == "osv" {
            clean(provider, n)
        } else {
            release_one(provider, n)
        }
    });
    sample.assert_requests(&["osv", "deps", "ecosystems", "kev"]);
    assert_eq!(body(&sample.requests[0].1)["version"], "1");
    assert_eq!(sample.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
    assert!(sample.findings[0].description.contains("LEGACY"));
    let cached = measure(input, &config, Inline, CacheOnly, clean);
    cached.assert_no_http();
    assert_eq!(cached.rules(), sample.rules());
}

fn seed_default(name: &str) {
    store_cache(
        "deps-package",
        &format!("pypi:{name}"),
        &json!({"versions":[{"versionKey":{"version":"1.0.0"},"isDefault":true,"publishedAt":"2000-01-01T00:00:00Z"}]}),
    );
    store_cache(
        "ecosystems-package",
        &format!("pypi.org:{name}"),
        &json!({"maintainers":[{"login":"one"},{"login":"two"}]}),
    );
}

#[test]
fn conflicting_osv_spellings_keep_fresh_positive_evidence() {
    let _guard = GlobalStateGuard::new().unwrap();
    seed_default("probe");
    store_cache("kev", "active", &["CVE-2099-1001"]);
    let config = package_config(true, true);
    let now = unix_now();
    let write = |version, age, id: Option<&str>| {
        let vulns = match id {
            None => json!([]),
            Some(id) => json!([{"id":id,"aliases":["CVE-2099-1001"]}]),
        };
        let response = json!({"vulns":vulns,"has_more_pages":false});
        let path = cache_path("osv", &format!("pypi:probe:{version}")).unwrap();
        let entry = json!({"fetched_at":now - age,"value":response});
        std::fs::write(path, entry.to_string()).unwrap();
    };
    for (current, age, legacy, prior_age, expected) in [
        (None, 20, Some("LEGACY"), 10, "LEGACY"),
        (None, 10, Some("LEGACY"), 10, "LEGACY"),
        (None, 10, Some("LEGACY"), 20, "LEGACY"),
        (Some("CURRENT"), 20, None, 10, "CURRENT"),
        (Some("CURRENT"), 10, Some("LEGACY"), 20, "CURRENT"),
        (Some("CURRENT"), 20, Some("LEGACY"), 10, "LEGACY"),
        (None, 10, Some("STALE"), CACHE_TTL_SECS + 1, ""),
    ] {
        write("1", age, current);
        write("1.0.0", prior_age, legacy);
        for network in [Online, CacheOnly] {
            for command in ["pip install probe", "pip install probe==1 probe"] {
                let sample = measure(command, &config, Daemon, network, clean);
                sample.assert_no_http();
                if expected.is_empty() {
                    assert!(sample.findings.is_empty(), "{:?}", sample.findings);
                } else {
                    assert_eq!(sample.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
                    assert!(sample.findings[0].description.contains(expected));
                    assert_eq!(action_from_findings(&sample.findings), Action::Block);
                }
            }
        }
    }
}

#[test]
fn metadata_only_retains_a_partial_signal_without_osv_or_kev() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = package_config(false, true);
    let sample = measure(
        "pip install probe==1",
        &config,
        Inline,
        Online,
        |name, _| match name {
            "deps" => Reply::Unavailable,
            "ecosystems" => Reply::Body(r#"{"maintainers":[{"login":"single"}]}"#),
            _ => panic!("disabled provider reached"),
        },
    );
    assert_eq!(sample.methods.len(), 1);
    assert_eq!(sample.methods[0].name, "metadata");
    assert_eq!(sample.requests.len(), 2);
    assert_eq!(
        sample.rules(),
        [RuleId::ThreatSuspiciousPackage, PackageLookupIncomplete]
    );
    assert!(sample.findings[1].description.contains("deps.dev"));
    assert_eq!(action_from_findings(&sample.findings), Action::Warn);
}

fn package_list(count: usize) -> String {
    let mut command = String::from("npm install");
    for i in 0..count {
        write!(command, " p{i}@1.2.3").unwrap();
    }
    command
}

#[test]
fn disabled_and_offline_admission_at_both_package_caps() {
    let _guard = GlobalStateGuard::new().unwrap();
    let disabled = measure(
        "pip install probe",
        &package_config(false, false),
        Inline,
        Online,
        clean,
    );
    disabled.assert_no_http();
    assert!(disabled.methods.is_empty() && disabled.findings.is_empty());
    for mode in [Inline, Daemon] {
        for count in [31, 32, 33, 256, 257] {
            let sample = measure(
                &package_list(count),
                &package_config(true, false),
                mode,
                CacheOnly,
                clean,
            );
            sample.assert_no_http();
            let admitted = count.min(32);
            assert_eq!(sample.methods.len(), admitted);
            let gaps = &sample.findings[usize::from(count > 32)..];
            assert_eq!(gaps.len(), admitted);
            for (index, gap) in gaps.iter().enumerate() {
                assert_eq!(gap.rule_id, PackageLookupIncomplete);
                assert!(gap.description.contains(&format!("'p{index}'")));
                assert!(gap.description.contains("offline mode"));
            }
            if count > 32 {
                let first = &sample.findings[0];
                assert_eq!(first.rule_id, AnalysisIncomplete);
                assert!(first.description.contains("distinct package/version"));
                assert!(first
                    .description
                    .contains("32 were admitted for package lookups"));
                assert_eq!(
                    first.description.contains("extraction stopped"),
                    count > 256
                );
                assert_eq!(action_from_findings(&sample.findings), Action::Block);
            } else {
                assert_eq!(action_from_findings(&sample.findings), Action::Warn);
            }
        }
    }
    assert!(!policy::state_dir()
        .unwrap()
        .join("threatdb-api-cache")
        .exists());
}

const FAILURES: &[(&str, Script, &str)] = &[
    ("unavailable", |_, _| Reply::Unavailable, "error status"),
    ("malformed", |_, _| Reply::Body("{"), "response was invalid"),
];

#[test]
fn failed_osv_reply_is_a_gap_and_not_a_negative_cache_entry() {
    let config = package_config(true, false);
    for &(_, script, reason) in FAILURES {
        let _guard = GlobalStateGuard::new().unwrap();
        let input = "pip install probe==1";
        let failed = measure(input, &config, Inline, Online, script);
        assert_eq!(failed.requests.len(), 1);
        assert_eq!(failed.rules(), [PackageLookupIncomplete]);
        assert!(failed.findings[0].description.contains(reason));
        assert_eq!(action_from_findings(&failed.findings), Action::Warn);
        assert!(!cache_path("osv", "pypi:probe:1").unwrap().exists());
        let retry = measure(input, &config, Inline, Online, clean);
        assert_eq!(retry.requests.len(), 1);
        assert!(retry.findings.is_empty());
        let offline = measure(input, &config, Inline, CacheOnly, positive);
        offline.assert_no_http();
        assert!(offline.findings.is_empty());
    }
}

#[test]
fn final_body_decode_crosses_slice() {
    // The first visitor advances an inert clock past the deadline. A small
    // body ends right there; on a large body we must stop before the tail.
    thread_local! {
        static VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    fn visit<'de, D: serde::Deserializer<'de>>(input: D) -> Result<(), D::Error> {
        <()>::deserialize(input)?;
        VISITS.set(VISITS.get() + 1);
        Ok(())
    }

    #[derive(Deserialize)]
    struct Body {
        #[serde(deserialize_with = "visit")]
        _first: (),
        #[serde(default, deserialize_with = "visit")]
        _last: (),
    }

    let long = format!(
        r#"{{"_first":null,"padding":"{}","_last":null}}"#,
        "a".repeat(DECODE_INTERVAL * 2)
    );
    for bytes in [br#"{"_first":null}"#.as_slice(), long.as_bytes()] {
        VISITS.set(0);
        let result = decode_provider_json::<Body>(bytes, || VISITS.get() != 0);
        assert!(matches!(result, Err(LookupFailure::Deadline)));
        assert_eq!(VISITS.get(), 1);
    }
    VISITS.set(0);
    decode_provider_json::<Body>(long.as_bytes(), || false).unwrap();
    assert_eq!(VISITS.get(), 2);
}

const SLOW: &[(&str, Script)] = &[
    ("slow-first", |provider, n| {
        if n == 0 {
            Reply::Stall
        } else {
            positive(provider, n)
        }
    }),
    ("slow-after-hit", |provider, n| {
        if n == 1 {
            Reply::Stall
        } else {
            positive(provider, n)
        }
    }),
];
const PAIR: &str = "pip install first==1 second==2";

#[test]
fn provider_dns_error_is_a_transport_gap_not_a_cached_negative() {
    for mode in [Inline, Daemon] {
        let _guard = GlobalStateGuard::new().unwrap();
        let input = "pip install probe==1";
        let config = package_config(true, false);
        let failed = measure(input, &config, mode, Online, |_, _| Reply::DnsError);
        assert_eq!(failed.clients, 1);
        assert!(matches!(failed.provider_dns.as_slice(), [("error", _)]));
        assert!(failed.requests.is_empty());
        assert_eq!(failed.rules(), [PackageLookupIncomplete]);
        assert!(failed.findings[0]
            .description
            .contains("OSV lookup transport failed"));
        assert!(!cache_path("osv", "pypi:probe:1").unwrap().exists());
        let retry = measure(input, &config, mode, Online, clean);
        retry.assert_requests(&["osv"]);
        assert!(retry.findings.is_empty());
        measure(input, &config, mode, Online, clean).assert_no_http();
    }
}

#[test]
fn provider_dns_stall_is_cancelled_before_the_next_package_slice() {
    let _guard = GlobalStateGuard::new().unwrap();
    let sample = measure(
        PAIR,
        &package_config(true, false),
        Inline,
        Online,
        |p, n| {
            if n == 0 {
                Reply::DnsStall
            } else {
                positive(p, n)
            }
        },
    );
    let [("pending", started), ("cancelled", dropped)] = sample.provider_dns.as_slice() else {
        panic!("unanswered DNS future must be polled and dropped");
    };
    sample.assert_requests(&["osv", "kev"]);
    assert!(*started < sample.methods[0].deadline);
    assert!(*dropped <= sample.requests[0].0.at);
    assert!(sample.methods[0].deadline < sample.requests[0].0.deadline);
    assert_eq!(
        sample.rules(),
        [PackageLookupIncomplete, ThreatOsvVulnerable, ThreatCisaKev]
    );
    assert!(sample.findings[0]
        .description
        .contains("OSV lookup deadline exhausted"));
    assert!(!cache_path("osv", "pypi:first:1").unwrap().exists());
    assert!(sample.findings[1].title.contains("second@2"));
    assert_eq!(action_from_findings(&sample.findings), Action::Block);
}

#[test]
fn provider_client_bypasses_ambient_proxy_and_refuses_redirects() {
    use crate::ssrf_guard::test_support::{EnvironmentRestore, ProxyTrap};

    let mut restore = EnvironmentRestore::new();
    let proxy = ProxyTrap::start();
    restore.install_ambient_proxy(&proxy.url());
    let sample = measure(
        "pip install probe==1",
        &package_config(true, false),
        Inline,
        Online,
        |_, _| Reply::Redirect,
    );
    sample.assert_requests(&["osv"]);
    assert!(!proxy.finish());
    assert!(sample.provider_dns.is_empty());
    assert_eq!(sample.rules(), [PackageLookupIncomplete]);
    assert!(sample.findings[0].description.contains("error status"));
    assert!(!cache_path("osv", "pypi:probe:1").unwrap().exists());
}

#[test]
fn timeouts_preserve_first_evidence_and_a_fresh_later_slice() {
    for (index, &(_, script)) in SLOW.iter().enumerate() {
        let _guard = GlobalStateGuard::new().unwrap();
        let sample = measure(PAIR, &package_config(true, false), Inline, Online, script);
        let expected: &[RuleId] = if index == 0 {
            &[PackageLookupIncomplete, ThreatOsvVulnerable, ThreatCisaKev]
        } else {
            assert!(sample.findings[0].title.contains("first@1"));
            // One shared catalog timed out. Both packages retain their OSV
            // evidence and disclose the same missing correlation, not a retry.
            assert!(sample.findings[3].description.contains("'second'"));
            assert!(sample.findings[3]
                .description
                .contains("CISA KEV correlation"));
            &[
                ThreatOsvVulnerable,
                PackageLookupIncomplete,
                ThreatOsvVulnerable,
                PackageLookupIncomplete,
            ]
        };
        assert_eq!(sample.rules(), expected);
        let gap = &sample.findings[index];
        assert!(
            gap.description.contains("'first'") && gap.description.contains("deadline exhausted")
        );
        assert!(sample.findings[index + 1].title.contains("second@2"));
        assert_eq!(action_from_findings(&sample.findings), Action::Block);
        let calls = &sample.methods;
        if index == 0 {
            sample.assert_requests(&["osv", "osv", "kev"]);
        } else {
            sample.assert_requests(&["osv", "kev", "osv"]);
        }
        assert_eq!(calls[index].deadline, calls[0].deadline);
        assert_eq!(calls[index + 1].name, "osv");
        let end = sample.start + Inline.timeout()..=calls[0].at + Inline.timeout();
        assert!(end.contains(&calls[index + 1].deadline));
        assert!(calls[index + 1].deadline > calls[0].deadline);
        assert_eq!(calls[index + 2].deadline, calls[index + 1].deadline);
    }
}

const PINNED: &str = "npm install probe@1.2.3";

fn late(
    sample: &Sample,
    config: &ThreatIntelConfig,
    network: RuntimeThreatNetwork,
) -> Option<LateLookups> {
    LateLookups::after(
        &sample.findings,
        PINNED,
        None,
        ShellType::Posix,
        config,
        network,
    )
}

#[test]
fn a_late_lookup_is_finished_for_the_next_check() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = package_config(true, true);
    let stalled: Script = |_, _| Reply::Stall;

    let first = measure(PINNED, &config, Inline, Online, stalled);
    assert_eq!(first.rules(), [PackageLookupIncomplete]);
    // An offline check can run out of time too, while it reads its cache.
    assert_eq!(late(&first, &config, CacheOnly), None);
    let request = serde_json::to_string(&late(&first, &config, Online).unwrap()).unwrap();
    let request: LateLookups = serde_json::from_str(&request).unwrap();

    let finish = |offline| {
        measure_invocation(Daemon, Online, positive, || {
            policy::with_check_offline(offline, || request.finish());
            Vec::new()
        })
    };
    finish(true).assert_no_http();
    finish(false).assert_requests(&["osv", "kev", "deps", "ecosystems"]);

    // Every answer is there now, even if the services never answer again.
    let next = measure(PINNED, &config, Inline, Online, stalled);
    next.assert_no_http();
    assert_eq!(next.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
    assert_eq!(late(&next, &config, Online), None);
}

#[test]
fn a_latest_tag_and_a_cargo_requirement_use_a_matching_registry_default() {
    for (input, resolved) in [
        ("npm install probe@latest", true),
        ("npm install probe@next", false),
        ("cargo add probe@1.2.0", true),
        ("cargo add probe@1.3.0", false),
    ] {
        let _guard = GlobalStateGuard::new().unwrap();
        let sample = measure(input, &package_config(true, true), Inline, Online, positive);
        let asked: Vec<_> = sample
            .requests
            .iter()
            .filter(|(event, _)| event.name == "osv")
            .map(|(_, request)| body(request)["version"].clone())
            .collect();
        assert_eq!(
            asked,
            vec![json!("1.2.3"); usize::from(resolved)],
            "{input}"
        );
        let gap = sample.rules().contains(&PackageLookupIncomplete);
        assert_eq!(gap, !resolved, "{input}");
    }
}

#[test]
fn only_a_lack_of_time_leaves_lookups_to_finish() {
    let config = package_config(true, true);
    for network in [CacheOnly, Online] {
        let _guard = GlobalStateGuard::new().unwrap();
        let sample = measure(PINNED, &config, Inline, network, |_, _| Reply::Unavailable);
        assert_eq!(sample.rules(), [PackageLookupIncomplete]);
        assert_eq!(late(&sample, &config, Online), None);
    }
}

fn browsing_config() -> ThreatIntelConfig {
    let mut config = package_config(false, false);
    config.google_safe_browsing_key = Some("fixture-only".into());
    config
}

// Numeric candidates require no external DNS. Only the test HTTP listener is
// contacted, never these candidate addresses.
const URL: &str = "curl https://93.184.216.34/one";
const URLS: &str = "curl https://93.184.216.34/one https://93.184.216.34:8443/two";

#[test]
fn absent_osv_aliases_do_not_spend_the_browsing_cache_read() {
    let _guard = GlobalStateGuard::new().unwrap();
    let mut config = browsing_config();
    config.osv_enabled = true;
    config.deps_dev_enabled = true;
    let mut command = String::from("pip install");
    for i in 0..MAX_ENRICH_PACKAGES {
        let name = format!("probe{i}");
        write!(command, " {name}").unwrap();
        seed_default(&name);
        store_cache(
            "osv",
            &format!("pypi:{name}:1.0.0"),
            &json!({"vulns":[],"has_more_pages":false}),
        );
    }
    write!(command, "; {URL}").unwrap();
    let origin = "https://93.184.216.34/";
    store_cache(
        "safe-browsing",
        origin,
        &json!({"matches":[{"threatType":"MALWARE","threatEntry":{"url":origin}}]}),
    );
    let sample = measure(&command, &config, Daemon, Online, clean);
    sample.assert_no_http();
    assert_eq!(sample.rules(), [RuleId::ThreatSafeBrowsing]);
    assert!(sample.findings[0].description.contains(origin));
}

#[test]
fn expired_package_slice_cannot_read_ahead_into_browsing() {
    let mut state = GlobalStateGuard::new().unwrap();
    state.remove_env("TIRITH_OFFLINE");
    seed_default("probe");
    store_cache(
        "osv",
        "pypi:probe:1",
        &json!({"vulns":[{"id":"CVE-2099-1001"}]}),
    );
    store_cache("kev", "active", &["CVE-2099-1001"]);
    let segments = crate::tokenize::tokenize("pip install probe==1 probe", ShellType::Posix);
    let packages = threatintel::extract_packages(&segments);
    let sample = measure_invocation(Daemon, Online, positive, || {
        let backend = LivePackageThreatBackend::new(
            Online,
            CacheReadContext::new(unix_now(), Daemon.timeout()),
        );
        let expired = EnrichmentBudget::new(Duration::ZERO);
        let (findings, cut) =
            enrich_packages_with_backend(packages, &package_config(true, true), expired, &backend);
        assert!(!cut);
        assert_eq!(
            kev_aliases(expired.deadline, &backend).gap,
            Some(LookupFailure::Deadline)
        );
        assert!(backend.cache.state.borrow().entries.is_empty());
        let origin = "https://93.184.216.34/";
        let mut hits = Vec::new();
        query_safe_browsing_batch(
            &[BrowsingCandidate::Public(origin.into())],
            "fixture-only",
            backend.cache.budget.deadline,
            &backend,
            &mut hits,
        )
        .unwrap();
        assert_eq!(hits, [(origin.to_owned(), "MALWARE".to_owned())]);
        findings
    });
    sample.assert_requests(&["browsing"]);
    assert_eq!(sample.rules(), [PackageLookupIncomplete; 2]);
    for source in ["OSV", "deps.dev metadata", "ecosyste.ms metadata"] {
        assert!(sample.findings[0]
            .description
            .contains(&format!("{source} lookup deadline exhausted")));
    }
}

#[test]
fn public_enrichment_obeys_ambient_and_nested_offline_before_dns_or_http() {
    let mut state = GlobalStateGuard::new().unwrap();
    state.remove_env("TIRITH_OFFLINE");
    let mut config = browsing_config();
    config.osv_enabled = true;
    let input = "pip install probe==1; curl https://probe.example/ https://93.184.216.34/one";
    let explicit = measure(input, &config, Inline, CacheOnly, clean);
    explicit.assert_no_http();
    assert_eq!(
        explicit.rules(),
        [AnalysisIncomplete, PackageLookupIncomplete]
    );
    assert!(explicit
        .findings
        .iter()
        .all(|f| f.description.contains("offline mode")));
    let check = |sample: Sample| {
        sample.assert_no_http();
        assert!(sample.methods.iter().all(|event| event.name == "osv"));
        assert_eq!(
            serde_json::to_value(sample.findings).unwrap(),
            serde_json::to_value(&explicit.findings).unwrap()
        );
    };
    let default_network = || {
        measure_invocation(Inline, CacheOnly, clean, || {
            enrich_command(input, ShellType::Posix, &config, Inline)
        })
    };
    policy::with_check_offline(true, || {
        policy::with_check_offline(false, || {
            check(default_network());
            check(measure(input, &config, Daemon, Online, clean));
        });
    });
    state.set_env("TIRITH_OFFLINE", "1");
    check(default_network());
    let daemon = measure(input, &config, Daemon, Online, clean);
    daemon.assert_requests(&["osv", "browsing"]);
    assert_eq!(daemon.rules(), [AnalysisIncomplete]);
    assert!(daemon.findings[0]
        .description
        .contains("DNS classification failed"));
}

#[test]
fn default_enrichment_inherits_online_client_only_until_its_scope_ends() {
    let mut state = GlobalStateGuard::new().unwrap();
    state.set_env("TIRITH_OFFLINE", "1");
    let config = package_config(true, false);
    let default_request = |input, network| {
        measure_invocation(Daemon, network, clean, || {
            enrich_command(input, ShellType::Posix, &config, Daemon)
        })
    };
    let offline_miss = |sample: Sample| {
        sample.assert_no_http();
        assert_eq!(sample.rules(), [PackageLookupIncomplete]);
        assert!(sample.findings[0].description.contains("offline mode"));
    };

    policy::with_check_offline(false, || {
        let first = "pip install first==1";
        offline_miss(measure(first, &config, Daemon, CacheOnly, clean));
        let client = default_request(first, Online);
        client.assert_requests(&["osv"]);
        assert!(client.findings.is_empty());
    });

    // Only the first package is warm. The process default must again guard
    // the second until the operator changes it.
    offline_miss(default_request(PAIR, CacheOnly));
    state.remove_env("TIRITH_OFFLINE");
    let ordinary = default_request(PAIR, Online);
    ordinary.assert_requests(&["osv"]);
    assert_eq!(body(&ordinary.requests[0].1)["package"]["name"], "second");
    assert!(ordinary.findings.is_empty());
}

#[test]
fn slow_provider_reserves_independent_metadata_and_browsing_within_one_window() {
    for package in ["probe", "probe==1"] {
        let _guard = GlobalStateGuard::new().unwrap();
        let mut config = browsing_config();
        config.osv_enabled = true;
        config.deps_dev_enabled = true;
        let input = format!("pip install {package}; {URL}");
        let sample = measure(&input, &config, Inline, Online, |provider, n| {
            if n == 0 {
                Reply::Stall
            } else if provider == "ecosystems" {
                Reply::Body(r#"{"maintainers":[{"login":"single"}]}"#)
            } else {
                positive(provider, n)
            }
        });
        if package == "probe" {
            sample.assert_requests(&["deps", "ecosystems", "browsing"]);
            assert!(sample.findings[1]
                .description
                .contains("default-version resolution"));
        } else {
            sample.assert_requests(&["osv", "deps", "ecosystems", "browsing"]);
            assert!(sample.findings[1].description.contains("OSV lookup"));
        }
        assert_eq!(
            sample.rules(),
            [
                RuleId::ThreatSuspiciousPackage,
                PackageLookupIncomplete,
                RuleId::ThreatSafeBrowsing
            ]
        );
        assert!(sample.findings[1]
            .description
            .contains("deadline exhausted"));
        let first = &sample.requests[0].0;
        let last = &sample.requests.last().unwrap().0;
        assert!(first.deadline < last.deadline);
        assert!(last.deadline <= first.at + Inline.timeout());
        assert!(last.deadline >= sample.start + Inline.timeout());
    }
}

#[test]
fn ineligible_origin_keeps_package_window() {
    let _guard = GlobalStateGuard::new().unwrap();
    let mut config = browsing_config();
    config.osv_enabled = true;
    let input = "pip install probe==1; curl http://127.0.0.1/ https://printer.local/status";
    let sample = measure(input, &config, Inline, Online, positive);
    sample.assert_requests(&["osv", "kev"]);
    assert_eq!(sample.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
    let [osv, kev] = sample.methods.as_slice() else {
        panic!("local origins must not require DNS or browsing");
    };
    let window = sample.start + Inline.timeout()..=osv.at + Inline.timeout();
    assert!(window.contains(&osv.deadline));
    assert_eq!(kev.deadline, osv.deadline);
}

#[test]
fn browsing_scrubs_and_batches_only_missing_public_origins() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = browsing_config();
    let input = "curl 'https://user:pass@93.184.216.34/path?ticket=one#part' \
                 https://93.184.216.34/other http://127.0.0.1/";
    let first = measure(input, &config, Inline, Online, positive);
    assert_eq!(first.rules(), [RuleId::ThreatSafeBrowsing]);
    assert_eq!(first.requests.len(), 1);
    let request = &first.requests[0].1;
    assert!(request.starts_with(b"POST /v4/threatMatches:find HTTP/1.1\r\n"));
    assert_eq!(
        body(request)["threatInfo"]["threatEntries"],
        json!([{"url":"https://93.184.216.34/"}])
    );
    let next = measure(URLS, &config, Inline, Online, clean);
    assert_eq!(next.rules(), first.rules());
    assert_eq!(next.requests.len(), 1);
    assert_eq!(
        body(&next.requests[0].1)["threatInfo"]["threatEntries"],
        json!([{"url":"https://93.184.216.34:8443/"}])
    );
    let cached = measure(URLS, &config, Inline, Online, positive);
    cached.assert_no_http();
    assert_eq!(cached.methods.len(), 1);
    assert_eq!(cached.methods[0].name, "browsing");
    assert_eq!(cached.rules(), first.rules());
    let offline = measure(URLS, &config, Inline, CacheOnly, clean);
    offline.assert_no_http();
    assert!(offline.methods.is_empty());
    assert_eq!(
        offline.rules(),
        [AnalysisIncomplete, RuleId::ThreatSafeBrowsing]
    );
    assert!(offline.findings[0]
        .description
        .contains("offline mode forbids DNS and HTTP"));
    assert_eq!(
        offline.findings[1].description,
        first.findings[0].description
    );
}

#[test]
fn offline_browsing_reports_only_eligible_origins() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = browsing_config();
    for (input, eligible) in [
        ("curl http://127.0.0.1:8080/health", false),
        ("curl https://demo.internal/health", false),
        ("curl https://10.0.0.1/test", false),
        ("curl https://public.example/health", true),
        ("curl http://localhost/ https://public.example/health", true),
    ] {
        let offline = measure(input, &config, Inline, CacheOnly, clean);
        offline.assert_no_http();
        assert!(offline.methods.is_empty());
        if eligible {
            assert_eq!(offline.rules(), [AnalysisIncomplete], "{input}");
            assert!(offline.findings[0].description.contains("offline mode"));
        } else {
            assert!(offline.findings.is_empty(), "{input}");
        }
    }
}

#[test]
fn browsing_origin_limit_cuts_the_batch_only_after_64_distinct_origins() {
    let config = browsing_config();
    for count in [63, 64, 65] {
        let _guard = GlobalStateGuard::new().unwrap();
        let mut input = String::from("curl https://93.184.216.34:8000/duplicate");
        for port in 8000..8000 + count {
            write!(input, " https://93.184.216.34:{port}/private").unwrap();
        }
        // Repeating an admitted origin after the cap is not a new candidate.
        input.push_str(" https://93.184.216.34:8000/repeated");
        if count > 64 {
            let offline = measure(&input, &config, Daemon, CacheOnly, clean);
            offline.assert_no_http();
            let failed = measure(&input, &config, Daemon, Online, |_, _| Reply::Unavailable);
            failed.assert_requests(&["browsing"]);
            for (sample, reason) in [(&offline, "offline mode"), (&failed, "error status")] {
                assert_eq!(sample.rules(), [AnalysisIncomplete]);
                let description = &sample.findings[0].description;
                assert!(description.contains("64 were admitted for Safe Browsing"));
                assert!(description.contains(reason));
                assert!(!description.contains("were checked"));
            }
        }
        let sample = measure(&input, &config, Daemon, Online, clean);
        sample.assert_requests(&["browsing"]);
        let payload = body(&sample.requests[0].1);
        let entries = payload["threatInfo"]["threatEntries"].as_array().unwrap();
        assert_eq!(entries.len(), count.min(64));
        for (i, entry) in entries.iter().enumerate() {
            assert_eq!(entry["url"], format!("https://93.184.216.34:{}/", 8000 + i));
        }
        if count > 64 {
            assert_eq!(sample.rules(), [AnalysisIncomplete]);
            assert!(sample.findings[0]
                .description
                .contains("distinct URL origins"));
        } else {
            assert!(sample.findings.is_empty());
        }
    }
}

#[test]
fn url_only_policy_does_not_require_a_package_version() {
    let _guard = GlobalStateGuard::new().unwrap();
    let capture = |input, config: &ThreatIntelConfig| {
        capture_cached_enrichment(
            input,
            None,
            ShellType::Posix,
            config,
            Timestamp::constant(100, 0),
        )
    };
    let input = "pip install probe";
    let (osv, complete) = capture(input, &package_config(true, false));
    assert!(!complete && osv.len() == 1 && osv[0].rule_id == PackageLookupIncomplete);
    let config = browsing_config();
    let (package, complete) = capture(input, &config);
    let (local, local_covered) = capture("curl http://127.0.0.1:8080/health", &config);
    assert!(local_covered && local.is_empty(), "{local:?}");
    let (both, covered) = capture("pip install probe; curl https://probe.example/", &config);
    assert!(complete && package.is_empty(), "{package:?}");
    assert!(!covered && both.len() == 1 && both[0].rule_id == AnalysisIncomplete);
    let mut long = String::from("npm install");
    for index in 0..257 {
        write!(long, " probe{index}").unwrap();
    }
    let over_package_cap = measure(&long, &config, Inline, CacheOnly, clean);
    over_package_cap.assert_no_http();
    assert!(over_package_cap.findings.is_empty());
    assert!(over_package_cap.methods.is_empty());
}

#[test]
fn browsing_extraction_guard_matches_full_extraction_per_reading() {
    use base64::Engine as _;
    let _guard = GlobalStateGuard::new().unwrap();
    let mut packages = String::from("npm install");
    for index in 0..257 {
        write!(packages, " probe{index}").unwrap();
    }
    // Exact pip pins also take the no-origin path, unlike npm's @version.
    let mut pinned = String::from("pip install");
    for index in 0..33 {
        write!(pinned, " probe{index}==1").unwrap();
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(
        URL.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    let encoded = format!("pwsh -EncodedCommand {encoded}");
    let config = browsing_config();
    for (input, alternate, calls) in [
        ("printf hello", None, 0),
        ("pip install probe==1", None, 0),
        (packages.as_str(), None, 0),
        (pinned.as_str(), None, 0),
        ("curl probe.example", None, 1),
        ("curl 0x5db8d822", None, 1),
        ("curl 'https://probe.example/'", None, 1),
        ("sh -c 'curl https://probe.example/'", None, 1),
        (encoded.as_str(), None, 1),
        ("printf hello", Some(URL), 1),
        (URL, Some("printf hello"), 1),
        (URL, Some("curl probe.example"), 2),
    ] {
        let inputs = readings(input, alternate);
        let full: Vec<_> = inputs
            .iter()
            .flat_map(|reading| extract::extract_urls(reading, ShellType::Posix))
            .filter_map(|url| browsing_origin(&url.parsed, &url.raw))
            .collect();
        if input == encoded {
            assert!(full
                .iter()
                .any(|origin| origin.url == "https://93.184.216.34/"));
        }
        let sample = measure_invocation(Inline, CacheOnly, clean, || {
            enrich_command_readings_with_network(
                input,
                alternate,
                ShellType::Posix,
                &config,
                Inline,
                CacheOnly,
            )
        });
        sample.assert_no_http();
        assert_eq!(sample.url_extractions, calls);
        assert!(sample.methods.is_empty());
        if full.is_empty() {
            assert!(sample.findings.is_empty());
        } else {
            assert_eq!(sample.rules(), [AnalysisIncomplete]);
            assert!(sample.findings[0].description.contains("offline mode"));
        }
    }

    let mut combined = config;
    combined.osv_enabled = true;
    let osv_only = package_config(true, false);
    let compare = |input: &str, osv_calls: usize| {
        let reference = measure(input, &osv_only, Inline, CacheOnly, clean);
        let guarded = measure(input, &combined, Inline, CacheOnly, clean);
        for sample in [&reference, &guarded] {
            sample.assert_no_http();
            assert_eq!(sample.url_extractions, 0);
            assert_eq!(sample.methods.len(), osv_calls);
            assert!(sample.methods.iter().all(|event| event.name == "osv"));
        }
        assert_eq!(
            serde_json::to_value(&guarded.findings).unwrap(),
            serde_json::to_value(reference.findings).unwrap()
        );
        guarded
    };
    assert!(compare("printf hello", 0).findings.is_empty());
    let single = compare("pip install probe==1", 1);
    assert_eq!(single.rules(), [PackageLookupIncomplete]);
    let offline = "OSV lookup was skipped by offline mode";
    assert!(single.findings[0].description.contains(offline));

    // Admission consumes the same 32 slots with or without a provable
    // release. Only concrete versions can reach OSV when deps.dev is off.
    let unresolved = "no concrete version was available and deps.dev resolution is disabled";
    for (input, osv_calls, reason, extraction_cut) in [
        (&packages, 0, unresolved, true),
        (&pinned, 32, offline, false),
    ] {
        let sample = compare(input, osv_calls);
        let (cut, gaps) = sample.findings.split_first().unwrap();
        assert_eq!(cut.rule_id, AnalysisIncomplete);
        assert!(cut
            .description
            .contains("32 were admitted for package lookups"));
        assert_eq!(
            cut.description.contains("extraction stopped"),
            extraction_cut
        );
        assert_eq!(action_from_findings(&sample.findings), Action::Block);
        assert_eq!(gaps.len(), 32);
        for (index, gap) in gaps.iter().enumerate() {
            assert_eq!(gap.rule_id, PackageLookupIncomplete);
            assert!(gap.description.contains(&format!("'probe{index}'")));
            assert!(gap.description.contains(reason));
        }
    }

    // With HTTP permitted, only the pin may create an actual request.
    let live = measure(
        "pip install probe probe==1",
        &combined,
        Inline,
        Online,
        clean,
    );
    live.assert_requests(&["osv"]);
    assert_eq!(live.attempts, 1);
    assert_eq!(live.url_extractions, 0);
    assert_eq!(live.methods.len(), 1);
    assert_eq!(live.methods[0].name, "osv");
    assert_eq!(
        body(&live.requests[0].1),
        json!({"package":{"name":"probe","ecosystem":"PyPI"},"version":"1"})
    );
    assert_eq!(live.rules(), [PackageLookupIncomplete]);
    assert!(live.findings[0].description.contains(unresolved));
}

#[test]
fn failed_browsing_batch_keeps_cached_hits_and_discloses_missing_coverage() {
    let config = browsing_config();
    for &(id, script, reason) in FAILURES {
        let _guard = GlobalStateGuard::new().unwrap();
        let cold = measure(URL, &config, Inline, Online, script);
        cold.assert_requests(&["browsing"]);
        assert_eq!(cold.rules(), [AnalysisIncomplete], "{id}");
        assert_eq!(action_from_findings(&cold.findings), Action::Block);
        assert!(cold.findings[0].description.contains(reason));
        assert!(cold.findings[0].description.contains("Safe Browsing"));
        assert!(!cold.findings[0].description.contains("offline"));
        let seeded = measure(URL, &config, Inline, Online, positive);
        assert_eq!(seeded.requests.len(), 1);
        assert_eq!(seeded.rules(), [RuleId::ThreatSafeBrowsing]);
        let failed = measure(URLS, &config, Inline, Online, script);
        failed.assert_requests(&["browsing"]);
        assert_eq!(
            failed.rules(),
            [AnalysisIncomplete, RuleId::ThreatSafeBrowsing],
            "{id}"
        );
        assert!(failed.findings[0].description.contains(reason));
        assert_eq!(
            failed.findings[1].description,
            seeded.findings[0].description
        );
        let offline = measure(URLS, &config, Inline, CacheOnly, clean);
        offline.assert_no_http();
        assert_eq!(offline.rules(), failed.rules());
        assert!(offline.findings[0]
            .description
            .contains("offline mode forbids DNS and HTTP"));
        assert_eq!(
            offline.findings[1].description,
            seeded.findings[0].description
        );
        let retry = measure(URLS, &config, Inline, Online, clean);
        assert_eq!(retry.requests.len(), 1);
        assert_eq!(retry.rules(), seeded.rules());
    }
}

#[test]
fn browsing_timeout_does_not_convert_a_missing_origin_to_a_negative() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = browsing_config();
    let seeded = measure(URL, &config, Inline, Online, positive);
    let failed = measure(URLS, &config, Inline, Online, |_, _| Reply::Stall);
    failed.assert_requests(&["browsing"]);
    assert_eq!(
        failed.rules(),
        [AnalysisIncomplete, RuleId::ThreatSafeBrowsing]
    );
    assert!(failed.findings[0]
        .description
        .contains("deadline exhausted"));
    assert_eq!(
        failed.findings[1].description,
        seeded.findings[0].description
    );
    let fresh = measure(URLS, &config, Inline, Online, clean);
    fresh.assert_requests(&["browsing"]);
    assert_eq!(fresh.rules(), seeded.rules());
}

#[test]
fn malformed_browsing_mapping_keeps_proven_hits_and_does_not_publish_clean_misses() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = browsing_config();
    let sample = measure(URLS, &config, Inline, Online, |_, _| {
        Reply::Body(
            r#"{"matches":[
                {"threatType":"MALWARE","threat":{"url":"https://93.184.216.34/"}},
                {"threatType":"MALWARE","threatEntry":{"url":"https://other.example/"}}
            ]}"#,
        )
    });
    sample.assert_requests(&["browsing"]);
    assert_eq!(
        sample.rules(),
        [AnalysisIncomplete, RuleId::ThreatSafeBrowsing]
    );
    assert!(sample.findings[0]
        .description
        .contains("response was invalid"));
    assert!(!cache_path("safe-browsing", "https://other.example/")
        .unwrap()
        .exists());
    let malformed: [Script; 3] = [
        |_, _| Reply::Body(r#"{"error":{"message":"no result"}}"#),
        |_, _| Reply::Body("[]"),
        |_, _| {
            Reply::Body(r#"{"matches":[{"threatEntry":{"url":"https://93.184.216.34:8443/"}}]}"#)
        },
    ];
    for script in malformed {
        let retry = measure(URLS, &config, Inline, Online, script);
        retry.assert_requests(&["browsing"]);
        assert_eq!(retry.rules(), sample.rules());
        assert_eq!(
            body(&retry.requests[0].1)["threatInfo"]["threatEntries"],
            json!([{"url":"https://93.184.216.34:8443/"}])
        );
    }
    let complete = measure(URLS, &config, Inline, Online, clean);
    complete.assert_requests(&["browsing"]);
    assert_eq!(complete.rules(), [RuleId::ThreatSafeBrowsing]);
}

#[test]
fn offline_dns_name_retains_cached_positive_and_frozen_gap_without_disclosure() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = browsing_config();
    let origin = "https://probe.example/";
    store_cache(
        "safe-browsing",
        origin,
        &json!({"matches": [{"threatType":"MALWARE","threatEntry":{"url":origin}}]}),
    );
    let input = "curl 'https://user:pass@probe.example/reset?private=one#token'";
    let offline = measure(input, &config, Inline, CacheOnly, clean);
    offline.assert_no_http();
    assert!(offline.methods.is_empty());
    assert_eq!(
        offline.rules(),
        [AnalysisIncomplete, RuleId::ThreatSafeBrowsing]
    );
    assert!(offline.findings[1].description.contains(origin));
    let (captured, complete) =
        capture_cached_enrichment(input, None, ShellType::Posix, &config, Timestamp::now());
    assert!(!complete);
    let encoded = serde_json::to_string(&captured).unwrap();
    assert_eq!(encoded, serde_json::to_string(&offline.findings).unwrap());
    for private in ["user:pass", "reset", "token"] {
        assert!(!encoded.contains(private));
    }

    // Online DNS failure retains the same evidence while an independent
    // classified origin still reaches the listener, once across both readings.
    let input = format!("{input}; echo hi #; {URL}; curl https://probe.example/again");
    let online = measure(&input, &config, Inline, Online, clean);
    online.assert_requests(&["browsing"]);
    assert_eq!(online.methods.iter().filter(|e| e.name == "dns").count(), 1);
    assert_eq!(online.rules(), offline.rules());
    assert!(online.findings[0]
        .description
        .contains("DNS classification failed"));
    assert_eq!(
        body(&online.requests[0].1)["threatInfo"]["threatEntries"],
        json!([{"url":"https://93.184.216.34/"}])
    );
}

#[test]
fn paginated_osv_retains_hits_and_gaps_across_intents_and_replays() {
    let _guard = GlobalStateGuard::new().unwrap();
    seed_default("probe");
    let config = package_config(true, true);
    let input = "pip install probe probe==1";
    let fresh = measure(input, &config, Daemon, Online, |provider, n| {
        if provider == "osv" {
            Reply::Json(json!({
                "vulns": vec![json!({"id":"CVE-2099-1001"}); 1000],
                "next_page_token": "opaque-fixture-cursor"
            }))
        } else {
            positive(provider, n)
        }
    });
    fresh.assert_requests(&["osv", "kev"]);
    assert_eq!(
        fresh.rules(),
        [
            ThreatOsvVulnerable,
            ThreatCisaKev,
            PackageLookupIncomplete,
            PackageLookupIncomplete,
        ]
    );
    assert_eq!(action_from_findings(&fresh.findings), Action::Block);
    for gap in &fresh.findings[2..] {
        assert!(gap.description.contains("continuation"));
        assert!(!gap.description.contains("exceeded"));
    }
    let expected = serde_json::to_string(&fresh.findings).unwrap();
    let cache = std::fs::read_to_string(cache_path("osv", "pypi:probe:1").unwrap()).unwrap();
    assert!(!expected.contains("opaque-fixture-cursor"));
    assert!(!cache.contains("opaque-fixture-cursor"));
    for network in [Online, CacheOnly] {
        let warm = measure(input, &config, Daemon, network, clean);
        warm.assert_no_http();
        assert_eq!(serde_json::to_string(&warm.findings).unwrap(), expected);
    }
    let (frozen, complete) =
        capture_cached_enrichment(input, None, ShellType::Posix, &config, Timestamp::now());
    assert!(!complete);
    assert_eq!(serde_json::to_string(&frozen).unwrap(), expected);
}

#[test]
fn unfinished_empty_osv_pages_never_suppress_an_online_retry() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = package_config(true, false);
    let input = "pip install probe==1";
    let key = "pypi:probe:1";
    let partial = measure(input, &config, Inline, Online, |_, _| {
        Reply::Body(r#"{"next_page_token":"more"}"#)
    });
    partial.assert_requests(&["osv"]);
    assert_eq!(partial.rules(), [PackageLookupIncomplete]);
    assert!(partial.findings[0].description.contains("continuation"));
    assert!(!cache_path("osv", key).unwrap().exists());

    for prior in [
        None,
        Some(json!({"vulns":[]})),
        Some(json!({"vulns":[],"truncated":false})),
        Some(json!({"vulns":[],"has_more_pages":true})),
    ] {
        if let Some(prior) = prior {
            store_cache("osv", key, &prior);
        }
        let offline = measure(input, &config, Inline, CacheOnly, clean);
        offline.assert_no_http();
        assert_eq!(offline.rules(), [PackageLookupIncomplete]);
        let retry = measure(input, &config, Inline, Online, |_, _| {
            Reply::Body(r#"{"next_page_token":""}"#)
        });
        retry.assert_requests(&["osv"]);
        assert!(retry.findings.is_empty());
        let complete = measure(input, &config, Inline, CacheOnly, positive);
        complete.assert_no_http();
        assert!(complete.findings.is_empty());
    }
}

#[test]
fn exact_osv_limit_is_complete_on_the_wire_and_after_cache_replay() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = package_config(true, false);
    let input = "pip install probe==1";
    let fresh = measure(input, &config, Daemon, Online, |provider, n| {
        if provider == "osv" {
            Reply::Json(json!({"vulns": vec![json!({"id": "CVE-2099-1001"}); MAX_DECODED_ITEMS]}))
        } else {
            positive(provider, n)
        }
    });
    fresh.assert_requests(&["osv", "kev"]);
    assert_eq!(fresh.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
    let cached = measure(input, &config, Daemon, CacheOnly, clean);
    cached.assert_no_http();
    assert_eq!(cached.rules(), fresh.rules());
}

#[test]
fn cached_osv_limit_distinguishes_legacy_uncertainty_from_proven_truncation() {
    let config = package_config(true, true);
    let input = "pip install probe";
    let cap = MAX_DECODED_ITEMS;
    for key in ["pypi:probe:1", "pypi:probe:1.0.0"] {
        let _guard = GlobalStateGuard::new().unwrap();
        seed_default("probe");
        store_cache("kev", "active", &["CVE-2099-1001"]);
        for (count, marker, more, reason) in [
            (1, None, None, None),
            (1000, Some(false), None, None),
            (cap - 1, None, Some(false), None),
            (cap, None, None, Some("may have been truncated")),
            (cap, Some(false), Some(false), None),
            (cap + 1, Some(false), Some(true), Some("exceeded")),
            (cap + 1, None, Some(false), Some("exceeded")),
        ] {
            let mut records = vec![json!({"id":"OSV-BOUND"}); count];
            records[count.min(cap) - 1] = json!({"id":"CVE-2099-1001"});
            let mut value = json!({"vulns":records});
            if let Some(truncated) = marker {
                value["truncated"] = json!(truncated);
            }
            if let Some(more) = more {
                value["has_more_pages"] = json!(more);
            }
            store_cache("osv", key, &value);
            let sample = measure(input, &config, Daemon, Online, clean);
            sample.assert_no_http();
            let (frozen, complete) =
                capture_cached_enrichment(input, None, ShellType::Posix, &config, Timestamp::now());
            assert_eq!(
                complete,
                reason.is_none() && more == Some(false),
                "{key}: {count} {marker:?} {more:?}"
            );
            assert_eq!(
                serde_json::to_value(frozen).unwrap(),
                serde_json::to_value(&sample.findings).unwrap()
            );
            assert!(sample.findings[0]
                .description
                .contains(&format!("matched {} OSV", count.min(cap))));
            assert_eq!(action_from_findings(&sample.findings), Action::Block);
            if complete {
                assert_eq!(sample.rules(), [ThreatOsvVulnerable, ThreatCisaKev]);
                continue;
            }
            assert_eq!(
                sample.rules(),
                [ThreatOsvVulnerable, ThreatCisaKev, PackageLookupIncomplete]
            );
            let gap = &sample.findings[2].description;
            assert_eq!(gap.contains("unknown pagination"), more.is_none());
            assert_eq!(gap.contains("continuation"), more == Some(true));
            assert_eq!(gap.contains("exceeded"), count > cap);
            if let Some(reason) = reason {
                assert!(gap.contains(reason) && gap.contains(&cap.to_string()));
            }
        }
    }
}

#[test]
fn truncated_provider_results_keep_hits_and_never_imply_full_coverage() {
    let _guard = GlobalStateGuard::new().unwrap();
    let config = package_config(true, false);
    let input = "pip install probe==1";
    let osv = measure(input, &config, Daemon, Online, |provider, n| {
        if provider == "osv" {
            Reply::Json(
                json!({"vulns": vec![json!({"id": "CVE-2099-1001"}); MAX_DECODED_ITEMS + 1]}),
            )
        } else {
            positive(provider, n)
        }
    });
    osv.assert_requests(&["osv", "kev"]);
    assert_eq!(
        osv.rules(),
        [ThreatOsvVulnerable, ThreatCisaKev, PackageLookupIncomplete]
    );
    assert!(osv.findings[2].description.contains("4096 records"));
    let warm = measure(input, &config, Daemon, CacheOnly, clean);
    warm.assert_no_http();
    assert_eq!(warm.rules(), osv.rules());

    let config = browsing_config();
    let browsing = measure(URLS, &config, Daemon, Online, |_, _| {
        let hit = json!({"threatType":"MALWARE","threatEntry":{"url":"https://93.184.216.34/"}});
        Reply::Json(json!({"matches": vec![hit; MAX_DECODED_ITEMS + 1]}))
    });
    browsing.assert_requests(&["browsing"]);
    assert_eq!(
        browsing.rules(),
        [AnalysisIncomplete, RuleId::ThreatSafeBrowsing]
    );
    let next = measure(URLS, &config, Daemon, Online, clean);
    next.assert_requests(&["browsing"]);
    assert_eq!(next.rules(), [RuleId::ThreatSafeBrowsing]);
    assert_eq!(
        body(&next.requests[0].1)["threatInfo"]["threatEntries"],
        json!([{"url":"https://93.184.216.34:8443/"}])
    );
}

mod coverage {
    use super::*;
    use crate::evaluation::{tests::capture_in, DecisionKind, EvidenceGap, RecoveryKind};
    use crate::policy::Policy;
    use DecisionKind::{Advisory, Allowed, Blocked};
    use RuleId::{RawIpUrl, ThreatSafeBrowsing, ThreatSuspiciousPackage};

    const PACKAGE: &str = "pip install probe==1";
    const BOTH: &str = "pip install probe==1; curl https://93.184.216.34/one";
    const WITHOUT_KEV: &[&str] = &["osv", "deps", "ecosystems", "browsing"];

    struct Fixture {
        state: GlobalStateGuard,
        policy: Policy,
    }

    impl Fixture {
        fn new() -> Self {
            let mut state = GlobalStateGuard::new().unwrap();
            // Show Low metadata signals without inheriting unrelated Low proxy warnings.
            for key in [
                "HTTP_PROXY",
                "http_proxy",
                "HTTPS_PROXY",
                "https_proxy",
                "ALL_PROXY",
                "all_proxy",
            ] {
                state.remove_env(key);
            }
            Self {
                state,
                policy: Policy {
                    paranoia: 3,
                    threat_intel: ThreatIntelConfig {
                        osv_enabled: true,
                        deps_dev_enabled: true,
                        ..browsing_config()
                    },
                    ..Policy::default()
                },
            }
        }

        fn inline(&self, input: &str, script: Script) -> Sample {
            measure(input, &self.policy.threat_intel, Inline, Online, script)
        }

        fn cached(
            &self,
            input: &str,
            static_rules: &[RuleId],
            runtime_rules: &[RuleId],
            (action, decision, complete): (Action, DecisionKind, bool),
        ) {
            let sample = measure(input, &self.policy.threat_intel, Inline, CacheOnly, clean);
            sample.assert_no_http();
            assert!(sample.methods.iter().all(|event| event.name != "dns"));
            assert_eq!(sample.rules(), runtime_rules);
            assert_eq!(action_from_findings(&sample.findings), action);

            let _scope = Scope::begin(clean, CacheOnly);
            let result = capture_in(&self.state, input, &self.policy).evaluate_current();
            let trace = TRACE.take().unwrap();
            assert_eq!((trace.clients, trace.attempts), (0, 0));
            assert!(trace.methods.iter().all(|event| event.name != "dns"));
            let explanation = result.explanation;
            assert_eq!(result.verdict.action, action);
            assert_eq!(result.verdict.requires_approval, None);
            assert_eq!(explanation.decision, decision);
            assert!(explanation.preview_only && !explanation.execution_permitted);
            assert_eq!(explanation.evidence_complete, complete);
            let gaps: &[EvidenceGap] = if complete {
                &[]
            } else {
                &[
                    EvidenceGap::RuntimeThreatEnrichmentNotCaptured,
                    EvidenceGap::AnalysisIncomplete,
                ]
            };
            assert_eq!(explanation.gaps, gaps);
            assert_eq!(
                explanation
                    .recovery
                    .contains(&RecoveryKind::RefreshEvidence),
                !complete
            );

            // The static raw-IP warning precedes provider evidence. It is
            // neither a provider hit nor a reason for a coverage gap.
            let count = static_rules.len() + runtime_rules.len();
            assert_eq!(result.verdict.findings.len(), count);
            assert_eq!(explanation.restrictions.len(), count);
            for (i, &rule) in static_rules.iter().chain(runtime_rules).enumerate() {
                let (severity, blocks, incomplete) = match rule {
                    RawIpUrl => (Severity::Medium, false, false),
                    ThreatSuspiciousPackage => (Severity::Low, false, false),
                    ThreatOsvVulnerable | ThreatCisaKev | ThreatSafeBrowsing => {
                        (Severity::High, true, false)
                    }
                    PackageLookupIncomplete => (Severity::Medium, false, true),
                    AnalysisIncomplete => (Severity::High, true, true),
                    _ => panic!("unspecified provider witness"),
                };
                let finding = &result.verdict.findings[i];
                assert_eq!((finding.rule_id, finding.severity), (rule, severity));
                if incomplete {
                    assert_eq!(
                        finding.description,
                        sample.findings[i - static_rules.len()].description
                    );
                }
                let restriction = &explanation.restrictions[i];
                assert_eq!(restriction.finding_index, i);
                assert_eq!(
                    (restriction.rule_id, restriction.severity),
                    (rule, severity)
                );
                assert_eq!(restriction.individually_blocks, blocks);
                assert_eq!(restriction.incomplete_analysis, incomplete);
            }
        }
    }

    const MIXED_ORIGINS: &str = "curl https://probe.example/ https://93.184.216.34/one";
    const METADATA: &[&str] = &["deps", "ecosystems"];
    const CORRELATION: &[&str] = &["osv", "kev"];
    const HITS: &[RuleId] = &[ThreatOsvVulnerable, ThreatCisaKev];
    const SINGLE: &str = r#"{"maintainers":[{"login":"single"}]}"#;

    fn nonmatch(provider: &str, n: usize) -> Reply {
        if provider == "kev" {
            Reply::Body(r#"{"vulnerabilities":[{"cveID":"CVE-2099-2002"}]}"#)
        } else {
            positive(provider, n)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Adapter {
        Osv,
        Kev,
        DepsDev,
        Ecosystems,
        SafeBrowsing,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Outcome {
        Disabled,
        NotApplicable,
        Negative,
        Positive,
        Partial,
        Failed,
    }

    use Adapter::{DepsDev, Ecosystems, Kev, Osv, SafeBrowsing};
    use Outcome::{Disabled, Failed, Negative, NotApplicable, Partial, Positive};

    // The selected provider's outcome, not the aggregate action: even a
    // completed KEV nonmatch follows a confirmed OSV advisory. The two
    // metadata adapters share one switch but fail independently.
    type Probe = (
        &'static str,
        Script,
        &'static [&'static str],
        &'static [RuleId],
    );

    fn probe(adapter: Adapter, outcome: Outcome) -> Probe {
        match (adapter, outcome) {
            (SafeBrowsing, Disabled) => ("curl https://probe.example/", positive, &[], &[]),
            (_, Disabled) => (PACKAGE, positive, &[], &[]),
            (Kev, NotApplicable) => (PACKAGE, clean, &["osv"], &[]),
            (_, NotApplicable) => ("printf hello", positive, &[], &[]),
            (Osv, Negative) => (PACKAGE, clean, &["osv"], &[]),
            (Osv, Positive) | (Kev, Negative) => {
                (PACKAGE, nonmatch, CORRELATION, &[ThreatOsvVulnerable])
            }
            (Osv, Partial) => (
                PACKAGE,
                |provider, n| match provider {
                    "osv" => {
                        Reply::Body(r#"{"vulns":[{"id":"OSV-FIXTURE"}],"nextPageToken":"more"}"#)
                    }
                    _ => nonmatch(provider, n),
                },
                CORRELATION,
                &[ThreatOsvVulnerable, PackageLookupIncomplete],
            ),
            (Osv, Failed) => (
                PACKAGE,
                |_, _| Reply::Body(r#"{"error":{"code":503}}"#),
                &["osv"],
                &[PackageLookupIncomplete],
            ),
            (Kev, Positive) => (PACKAGE, positive, CORRELATION, HITS),
            (Kev, Partial) => (
                PACKAGE,
                |provider, n| match provider {
                    "kev" => Reply::Body(r#"{"vulnerabilities":[{},{"cveID":"CVE-2099-1001"}]}"#),
                    _ => positive(provider, n),
                },
                CORRELATION,
                &[ThreatOsvVulnerable, ThreatCisaKev, PackageLookupIncomplete],
            ),
            (Kev, Failed) => (
                PACKAGE,
                |provider, n| match provider {
                    "kev" => Reply::Body(r#"{"error":"unavailable"}"#),
                    _ => positive(provider, n),
                },
                CORRELATION,
                &[ThreatOsvVulnerable, PackageLookupIncomplete],
            ),
            (DepsDev | Ecosystems, Negative) => (PACKAGE, positive, METADATA, &[]),
            (DepsDev, Positive) => (
                PACKAGE,
                |provider, n| match provider {
                    "deps" => Reply::Json(json!({"versions":[{
                        "versionKey":{"version":"1"}, "isDefault":true,
                        "publishedAt":crate::utc::rfc3339(Timestamp::now())
                    }]})),
                    _ => positive(provider, n),
                },
                METADATA,
                &[ThreatSuspiciousPackage],
            ),
            (DepsDev, Partial) => (
                "pip install probe",
                |provider, _| match provider {
                    // The known release is new, so the unreadable date matters.
                    "deps" => Reply::Json(json!({"versions":[
                        {"versionKey":{"version":"1"}, "isDefault":true,
                         "publishedAt":crate::utc::rfc3339(Timestamp::now())},
                        {"versionKey":{"version":"2"}, "publishedAt":"not-a-date"}
                    ]})),
                    "ecosystems" => Reply::Body(SINGLE),
                    _ => panic!("unexpected metadata provider"),
                },
                METADATA,
                &[ThreatSuspiciousPackage, PackageLookupIncomplete],
            ),
            (DepsDev, Failed) => (
                PACKAGE,
                |provider, n| match provider {
                    "deps" => Reply::Unavailable,
                    _ => positive(provider, n),
                },
                METADATA,
                &[PackageLookupIncomplete],
            ),
            (Ecosystems, Positive) => (
                PACKAGE,
                |provider, n| match provider {
                    "ecosystems" => Reply::Body(SINGLE),
                    _ => positive(provider, n),
                },
                METADATA,
                &[ThreatSuspiciousPackage],
            ),
            (Ecosystems, Partial) => (
                PAIR,
                |provider, n| match (provider, n) {
                    ("ecosystems", 1) => Reply::Body(SINGLE),
                    ("ecosystems", 3) => Reply::Unavailable,
                    _ => positive(provider, n),
                },
                &["deps", "ecosystems", "deps", "ecosystems"],
                &[ThreatSuspiciousPackage, PackageLookupIncomplete],
            ),
            (Ecosystems, Failed) => (
                PACKAGE,
                |provider, n| match provider {
                    "ecosystems" => Reply::Body(r#"{"error":"unavailable"}"#),
                    _ => positive(provider, n),
                },
                METADATA,
                &[PackageLookupIncomplete],
            ),
            (SafeBrowsing, Negative) => (URL, clean, &["browsing"], &[]),
            (SafeBrowsing, Positive) => (URL, positive, &["browsing"], &[ThreatSafeBrowsing]),
            (SafeBrowsing, Partial) => (
                MIXED_ORIGINS,
                |_, _| Reply::Unavailable,
                &["browsing"],
                &[AnalysisIncomplete, ThreatSafeBrowsing],
            ),
            (SafeBrowsing, Failed) => (
                URL,
                |_, _| Reply::Unavailable,
                &["browsing"],
                &[AnalysisIncomplete],
            ),
        }
    }

    fn provider_outcomes(adapter: Adapter) {
        let (variant, target, cache_kind, cache_key, source) = match adapter {
            Osv => ("osv", "osv", "osv", "pypi:probe:1", "OSV lookup"),
            Kev => ("kev", "kev", "kev", "active", "CISA KEV correlation"),
            DepsDev => (
                "deps_dev",
                "deps",
                "deps-package",
                "pypi:probe",
                "deps.dev metadata lookup",
            ),
            Ecosystems => (
                "ecosystems",
                "ecosystems",
                "ecosystems-package",
                "pypi.org:probe",
                "ecosyste.ms metadata lookup",
            ),
            SafeBrowsing => (
                "safe_browsing",
                "browsing",
                "safe-browsing",
                "https://93.184.216.34/",
                "Safe Browsing URL lookup",
            ),
        };
        let mut observed = [0usize; 5];
        let mut total = 0;
        for outcome in [Disabled, NotApplicable, Negative, Positive, Partial, Failed] {
            let mut fixture = Fixture::new();
            fixture.policy.threat_intel = match (adapter, outcome) {
                (_, Disabled) => package_config(false, false),
                (Osv | Kev, _) => package_config(true, false),
                (DepsDev | Ecosystems, _) => package_config(false, true),
                (SafeBrowsing, _) => browsing_config(),
            };
            if (adapter, outcome) == (SafeBrowsing, Partial) {
                store_cache(
                    "safe-browsing",
                    "https://probe.example/",
                    &json!({
                        "matches":[{"threatType":"MALWARE","threatEntry":{"url":"https://probe.example/"}}]
                    }),
                );
            }
            let (input, script, requests, rules) = probe(adapter, outcome);
            let live = fixture.inline(input, script);
            live.assert_requests(requests);
            assert!(live.provider_dns.is_empty());
            assert_eq!(live.rules(), rules);
            let applicable = live.requests.iter().any(|(event, _)| event.name == target);
            assert_eq!(applicable, !matches!(outcome, Disabled | NotApplicable));
            if !applicable {
                assert!(live.methods.iter().all(|event| event.name != target));
                if requests.is_empty() {
                    assert!(live.methods.is_empty());
                    live.assert_no_http();
                }
            }
            let gap = live.findings.iter().find(|finding| {
                matches!(
                    finding.rule_id,
                    AnalysisIncomplete | PackageLookupIncomplete
                )
            });
            assert_eq!(gap.is_some(), matches!(outcome, Partial | Failed));
            if let Some(gap) = gap {
                assert!(gap.description.contains(source));
            }
            match (adapter, outcome) {
                (Osv, Partial) => assert!(live.findings[1].description.contains("continuation")),
                (Osv | Kev, Failed) | (Kev, Partial) => {
                    assert!(gap.unwrap().description.contains("response was invalid"));
                }
                (DepsDev, Positive) => {
                    let signal = &live.findings[0].description;
                    assert!(signal.contains("first release") && signal.contains("2 maintainer(s)"));
                }
                (DepsDev, Partial) => {
                    let signal = &live.findings[0].description;
                    assert!(
                        signal.contains("1 maintainer(s)") && !signal.contains("first release")
                    );
                    let reason = &live.findings[1].description;
                    assert!(reason.contains("first publication date"));
                    assert!(!reason.contains("default-version resolution"));
                }
                (Ecosystems, Positive | Partial) => {
                    assert!(live.findings[0].description.contains("1 maintainer(s)"));
                    if outcome == Partial {
                        assert!(live.findings[0].description.contains("'first'"));
                        assert!(live.findings[1].description.contains("'second'"));
                    }
                }
                (SafeBrowsing, Partial) => {
                    assert!(live.findings[0].description.contains("error status"));
                    assert!(live.findings[1]
                        .description
                        .contains("https://probe.example/"));
                    assert_eq!(
                        body(&live.requests[0].1)["threatInfo"]["threatEntries"],
                        json!([{"url":"https://93.184.216.34/"}])
                    );
                }
                _ => {}
            }
            let live_action = match rules.first() {
                None => Action::Allow,
                Some(ThreatSuspiciousPackage | PackageLookupIncomplete) => Action::Warn,
                _ => Action::Block,
            };
            assert_eq!(action_from_findings(&live.findings), live_action);
            if adapter == SafeBrowsing && applicable {
                // DNS and HTTP are deliberately skipped on capture, even
                // when an earlier live check cached a complete negative.
                let replay: &[RuleId] = if matches!(outcome, Positive | Partial) {
                    &[AnalysisIncomplete, ThreatSafeBrowsing]
                } else {
                    &[AnalysisIncomplete]
                };
                fixture.cached(input, &[RawIpUrl], replay, (Action::Block, Blocked, false));
            } else {
                let decision = match live_action {
                    Action::Allow => Allowed,
                    Action::Warn => Advisory,
                    Action::Block => Blocked,
                    Action::WarnAck => unreachable!(),
                };
                fixture.cached(input, &[], rules, (live_action, decision, gap.is_none()));
            }
            match outcome {
                Disabled => observed[0] += 1,
                NotApplicable => observed[1] += 1,
                Negative | Positive => {
                    let warm = fixture.inline(input, |_, _| Reply::Unavailable);
                    warm.assert_no_http();
                    assert_eq!(warm.rules(), rules);
                    observed[2] += 1;
                }
                Partial => {
                    if adapter == Kev {
                        let retry = fixture.inline(input, |_, _| Reply::Unavailable);
                        retry.assert_requests(&["kev"]);
                        assert_eq!(retry.rules(), rules);
                        assert!(retry.findings[2].description.contains("error status"));
                    }
                    observed[3] += 1;
                }
                Failed => {
                    assert!(!cache_path(cache_kind, cache_key).unwrap().exists());
                    let retry = fixture.inline(input, |provider, n| match provider {
                        "osv" | "browsing" => clean(provider, n),
                        _ => positive(provider, n),
                    });
                    retry.assert_requests(&[target]);
                    if adapter == Kev {
                        assert_eq!(retry.rules(), HITS);
                    } else {
                        assert!(retry.findings.is_empty());
                    }
                    observed[4] += 1;
                }
            }
            total += 1;
        }
        assert_eq!(observed, [1, 1, 2, 1, 1]);
        let [disabled, inapplicable, complete, partial, failed] = observed;
        println!("TIRITH_OBS coverage_truth {variant} {total} {disabled} {inapplicable} {complete} {partial} {failed}");
    }

    #[test]
    fn osv_outcomes() {
        provider_outcomes(Osv);
    }

    #[test]
    fn kev_outcomes() {
        provider_outcomes(Kev);
    }

    #[test]
    fn deps_dev_outcomes() {
        provider_outcomes(DepsDev);
    }

    #[test]
    fn ecosystems_outcomes() {
        provider_outcomes(Ecosystems);
    }

    #[test]
    fn safe_browsing_outcomes() {
        provider_outcomes(SafeBrowsing);
    }

    fn assert_published(kind: &str, key: &str, since: u64, value: &Value) {
        let bytes = std::fs::read(cache_path(kind, key).unwrap()).unwrap();
        let row: Value = serde_json::from_slice(&bytes).unwrap();
        let fetched_at = row["fetched_at"].as_u64().unwrap();
        assert!((since..=unix_now()).contains(&fetched_at));
        assert_eq!(row, json!({"fetched_at":fetched_at,"value":value}));
    }

    #[test]
    fn missing_default_is_a_gap_only_for_osv_without_a_pin() {
        let input = "pip install probe";
        for osv in [false, true] {
            let mut fixture = Fixture::new();
            fixture.policy.threat_intel = package_config(osv, true);
            let since = unix_now();
            let sample = fixture.inline(input, |provider, n| match provider {
                "deps" => Reply::Body(
                    r#"{"versions":[{"versionKey":{"version":"1"},"publishedAt":"2000-01-01T00:00:00Z"}]}"#,
                ),
                "ecosystems" => positive(provider, n),
                _ => panic!("no concrete release for a provider query"),
            });
            sample.assert_requests(METADATA);
            assert_eq!(sample.attempts, METADATA.len());
            assert_published(
                "deps-package",
                "pypi:probe",
                since,
                &json!({"versions":[{"versionKey":{"version":"1"},
                    "isDefault":false,"publishedAt":"2000-01-01T00:00:00Z"}]}),
            );
            assert!(!cache_path("osv", "pypi:probe:1").unwrap().exists());
            if osv {
                assert_eq!(sample.rules(), [PackageLookupIncomplete]);
                assert!(sample.findings[0]
                    .description
                    .contains("the registry returned no default version"));
                fixture.cached(input, &[], &sample.rules(), (Action::Warn, Advisory, false));

                let pinned = fixture.inline(PACKAGE, clean);
                pinned.assert_requests(&["osv"]);
                assert_eq!(body(&pinned.requests[0].1)["version"], "1");
                assert!(pinned.findings.is_empty());
                assert_published(
                    "osv",
                    "pypi:probe:1",
                    since,
                    &json!({"vulns":[],"truncated":false,"has_more_pages":false}),
                );
                fixture.cached(PACKAGE, &[], &[], (Action::Allow, Allowed, true));
            } else {
                assert!(sample
                    .methods
                    .iter()
                    .map(|event| event.name)
                    .eq(["metadata"]));
                assert!(sample.findings.is_empty());
                fixture.cached(input, &[], &[], (Action::Allow, Allowed, true));

                store_cache(
                    "deps-package",
                    "pypi:probe",
                    &json!({"versions":[{"versionKey":{"version":"1"},"publishedAt":"not-a-date"}]}),
                );
                let partial = fixture.inline(input, clean);
                partial.assert_no_http();
                assert_eq!(partial.rules(), [PackageLookupIncomplete]);
                let reason = &partial.findings[0].description;
                assert!(reason.contains("first publication date") && !reason.contains("default"));
                fixture.cached(
                    input,
                    &[],
                    &partial.rules(),
                    (Action::Warn, Advisory, false),
                );
            }
        }
    }

    #[test]
    fn equal_clock_osv_coverage_closes_only_matching_advisories() {
        let mut fixture = Fixture::new();
        fixture.policy.threat_intel = package_config(true, true);
        seed_default("probe");
        store_cache("kev", "active", &["CVE-2099-1001"]);
        let input = "pip install probe";
        let current = "pypi:probe:1";
        let legacy = "pypi:probe:1.0.0";
        let now = unix_now();
        let cold = fixture.inline(input, positive);
        cold.assert_requests(&["osv"]);
        assert_eq!(body(&cold.requests[0].1)["version"], "1.0.0");
        assert_eq!(cold.rules(), HITS);
        let records = json!([{"id":"OSV-FIXTURE","aliases":["CVE-2099-1001"],
            "summary":null,"references":[]}]);
        let complete = json!({"vulns":records,"truncated":false,"has_more_pages":false});
        assert_published("osv", current, now, &complete);
        assert!(!cache_path("osv", legacy).unwrap().exists());

        let short = json!({"vulns":records,"has_more_pages":false});
        let cut = json!({"vulns":records,"truncated":true,"has_more_pages":false});
        let paged = json!({"vulns":records,"truncated":false,"has_more_pages":true});
        let unknown = json!({"vulns":records});
        let different = json!({"vulns":[{"id":"OTHER"}],"truncated":false,"has_more_pages":false});
        let no_alias =
            json!({"vulns":[{"id":"OSV-FIXTURE"}],"truncated":false,"has_more_pages":false});
        for (full, partial, full_age, partial_age, gap) in [
            (&complete, &cut, 0, 0, None),
            (&complete, &paged, 0, 0, None),
            (&short, &paged, 0, 0, None),
            (&complete, &unknown, 0, 0, None),
            (&different, &paged, 0, 0, Some("continuation")),
            (&no_alias, &cut, 0, 0, Some("exceeded")),
            (&complete, &paged, 1, 0, Some("continuation")),
            (&complete, &cut, 0, 1, None),
        ] {
            for (full_key, partial_key) in [(current, legacy), (legacy, current)] {
                store_cache_at("osv", full_key, full, now - full_age);
                store_cache_at("osv", partial_key, partial, now - partial_age);
                let sample = fixture.inline("pip install probe==1 probe", clean);
                sample.assert_no_http();
                assert!(sample.findings[0].description.contains("OSV-FIXTURE"));
                let rules: &[RuleId] = if let Some(reason) = gap {
                    assert_eq!(
                        sample.rules(),
                        [
                            ThreatOsvVulnerable,
                            ThreatCisaKev,
                            PackageLookupIncomplete,
                            PackageLookupIncomplete
                        ]
                    );
                    assert!(sample.findings[2..]
                        .iter()
                        .all(|f| f.description.contains(reason)));
                    &[ThreatOsvVulnerable, ThreatCisaKev, PackageLookupIncomplete]
                } else {
                    assert_eq!(sample.rules(), HITS);
                    HITS
                };
                fixture.cached(input, &[], rules, (Action::Block, Blocked, gap.is_none()));
            }
        }
    }

    #[test]
    fn partial_positive_outweighs_a_newer_negative_only_through_its_ttl() {
        let _guard = GlobalStateGuard::new().unwrap();
        let config = package_config(true, true);
        let fetched_at = unix_now() - 60;
        seed_default("probe");
        store_cache("kev", "active", &["CVE-2099-1001"]);
        store_cache_at(
            "osv",
            "pypi:probe:1",
            &json!({"vulns":[{"id":"CVE-2099-1001"}],"truncated":false,"has_more_pages":true}),
            fetched_at,
        );
        store_cache_at(
            "osv",
            "pypi:probe:1.0.0",
            &json!({"vulns":[],"truncated":false,"has_more_pages":false}),
            fetched_at + 1,
        );
        let capture = |age: u64, complete| {
            let at = Timestamp::from_second((fetched_at + age) as i64).unwrap();
            let sample = measure_invocation(Inline, CacheOnly, clean, || {
                let (findings, covered) = capture_cached_enrichment(
                    "pip install probe",
                    None,
                    ShellType::Posix,
                    &config,
                    at,
                );
                assert_eq!(covered, complete);
                findings
            });
            sample.assert_no_http();
            sample
        };
        let hit = capture(CACHE_TTL_SECS, false);
        assert_eq!(
            hit.rules(),
            [ThreatOsvVulnerable, ThreatCisaKev, PackageLookupIncomplete]
        );
        assert!(hit.findings[2].description.contains("continuation"));
        assert!(capture(CACHE_TTL_SECS + 1, true).findings.is_empty());
        let expired = capture(CACHE_TTL_SECS + 2, false);
        assert_eq!(expired.rules(), [PackageLookupIncomplete]);
        assert!(expired.findings[0]
            .description
            .contains("OSV lookup was skipped by offline mode"));
    }

    #[test]
    fn invalid_cached_osv_envelopes_require_fresh_coverage() {
        let mut fixture = Fixture::new();
        fixture.policy.threat_intel = package_config(true, false);
        for value in [
            json!({"error":{"code":500},"has_more_pages":false}),
            json!({"vulns":[],"error":"bad result","has_more_pages":false}),
            json!({"vulns":[],"nextPageToken":"more","has_more_pages":false}),
            json!({"vulns":[],"truncated":true,"has_more_pages":false}),
            json!({"vulns":[{"id":"OSV-FIXTURE"}],"truncated":null,"has_more_pages":false}),
            json!({"vulns":[],"truncated":false,"has_more_pages":"false"}),
            json!([[], false, false]),
        ] {
            store_cache("osv", "pypi:probe:1", &value);
            fixture.cached(
                PACKAGE,
                &[],
                &[PackageLookupIncomplete],
                (Action::Warn, Advisory, false),
            );
            let retry = fixture.inline(PACKAGE, clean);
            retry.assert_requests(&["osv"]);
            assert!(retry.findings.is_empty());
            fixture.cached(PACKAGE, &[], &[], (Action::Allow, Allowed, true));
        }
    }

    #[test]
    fn malformed_kev_entries_keep_only_confirmed_correlations_through_replay() {
        let mut fixture = Fixture::new();
        fixture.policy.threat_intel = package_config(true, false);
        let initial = fixture.inline(PACKAGE, positive);
        initial.assert_requests(CORRELATION);
        assert_eq!(initial.rules(), HITS);
        for (value, hit) in [
            (json!(["CVE-2099-1001", "", null]), true),
            (json!(["CVE-2099-1001", {"cveID":"CVE-2099-2002"}]), true),
            (json!(["OSV-FIXTURE", " ", "CVE-2099-2"]), false),
            (json!({"error":"not a catalog"}), false),
        ] {
            store_cache("kev", "active", &value);
            let rules: &[RuleId] = if hit {
                &[ThreatOsvVulnerable, ThreatCisaKev, PackageLookupIncomplete]
            } else {
                &[ThreatOsvVulnerable, PackageLookupIncomplete]
            };
            fixture.cached(PACKAGE, &[], rules, (Action::Block, Blocked, false));
            let retry = fixture.inline(PACKAGE, nonmatch);
            retry.assert_requests(&["kev"]);
            assert_eq!(retry.rules(), [ThreatOsvVulnerable]);
            fixture.cached(
                PACKAGE,
                &[],
                &[ThreatOsvVulnerable],
                (Action::Block, Blocked, true),
            );
        }
    }

    #[test]
    fn partial_kev_refresh_preserves_hits_without_renewing_their_ttl() {
        let mut fixture = Fixture::new();
        fixture.policy.threat_intel = package_config(true, false);
        let fetched_at = unix_now() - 60;
        store_cache_at("kev", "active", &json!(["CVE-2099-1001", null]), fetched_at);
        let sample = fixture.inline(PACKAGE, |provider, n| match provider {
            "kev" => Reply::Body(r#"{"vulnerabilities":[{"cveID":"CVE-2099-2002"},{}]}"#),
            _ => positive(provider, n),
        });
        sample.assert_requests(CORRELATION);
        let expected = [ThreatOsvVulnerable, ThreatCisaKev, PackageLookupIncomplete];
        assert_eq!(sample.rules(), expected);
        let bytes = std::fs::read(cache_path("kev", "active").unwrap()).unwrap();
        assert!(serde_json::from_slice::<CacheEnvelope<Vec<String>>>(&bytes).is_err());
        let cached: CacheEnvelope<Value> = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(cached.fetched_at, fetched_at);
        fixture.cached(PACKAGE, &[], &expected, (Action::Block, Blocked, false));

        store_cache(
            "osv",
            "pypi:probe:1",
            &json!({
                "vulns":[{"id":"CVE-2099-2002"}],"has_more_pages":false
            }),
        );
        fixture.cached(PACKAGE, &[], &expected, (Action::Block, Blocked, false));
    }

    #[test]
    fn malformed_kev_nonmatches_never_publish_a_clean_catalog() {
        let mut fixture = Fixture::new();
        fixture.policy.threat_intel = package_config(true, false);
        for reply in [
            (|_: &str, _| Reply::Body(r#"{"vulnerabilities":[{}]}"#)) as Script,
            |_, _| Reply::Body(r#"{"vulnerabilities":[{"cveID":"OSV-FIXTURE"}]}"#),
            |_, _| Reply::Body(r#"{"vulnerabilities":[{"cveID":null},42]}"#),
            |_, _| Reply::Body(r#"{"count":1,"vulnerabilities":[]}"#),
        ] {
            store_cache(
                "osv",
                "pypi:probe:1",
                &json!({
                    "vulns":[{"id":"OSV-FIXTURE"}],"has_more_pages":false
                }),
            );
            let sample = fixture.inline(PACKAGE, reply);
            sample.assert_requests(&["kev"]);
            assert_eq!(
                sample.rules(),
                [ThreatOsvVulnerable, PackageLookupIncomplete]
            );
            assert!(!cache_path("kev", "active").unwrap().exists());
            fixture.cached(
                PACKAGE,
                &[],
                &sample.rules(),
                (Action::Block, Blocked, false),
            );
        }
    }

    #[test]
    fn disabled_and_inapplicable_providers_need_no_recovery() {
        let check = |fixture: &Fixture, input: &str| {
            let sample = fixture.inline(input, positive);
            sample.assert_no_http();
            assert!(sample.methods.is_empty() && sample.findings.is_empty());
            assert_eq!(action_from_findings(&sample.findings), Action::Allow);
            fixture.cached(input, &[], &[], (Action::Allow, Allowed, true));
        };
        let mut fixture = Fixture::new();
        check(&fixture, "printf hello");
        fixture.policy.threat_intel = package_config(false, false);
        check(
            &fixture,
            "pip install probe==1; curl https://probe.example/",
        );
        assert!(!policy::state_dir()
            .unwrap()
            .join("threatdb-api-cache")
            .exists());
    }

    #[test]
    fn failed_and_negative_lookups_have_distinct_frozen_decisions() {
        let fixture = Fixture::new();
        let failed = fixture.inline(BOTH, |_, _| Reply::Unavailable);
        failed.assert_requests(WITHOUT_KEV);
        assert_eq!(
            failed.rules(),
            [AnalysisIncomplete, PackageLookupIncomplete]
        );
        assert_eq!(action_from_findings(&failed.findings), Action::Block);
        assert!(failed.findings[0].description.contains("error status"));
        for source in [
            "OSV lookup",
            "deps.dev metadata lookup",
            "ecosyste.ms metadata lookup",
        ] {
            assert!(failed.findings[1]
                .description
                .contains(&format!("{source} upstream returned an error status")));
        }
        fixture.cached(
            PACKAGE,
            &[],
            &[PackageLookupIncomplete],
            (Action::Warn, Advisory, false),
        );
        fixture.cached(
            BOTH,
            &[RawIpUrl],
            &[AnalysisIncomplete, PackageLookupIncomplete],
            (Action::Block, Blocked, false),
        );
        assert!(!policy::state_dir()
            .unwrap()
            .join("threatdb-api-cache")
            .exists());

        // A successful retry includes an old release and two maintainers.
        let negative = fixture.inline(BOTH, |provider, n| match provider {
            "osv" | "browsing" => clean(provider, n),
            _ => positive(provider, n),
        });
        negative.assert_requests(WITHOUT_KEV);
        assert!(negative.findings.is_empty());
        assert_eq!(action_from_findings(&negative.findings), Action::Allow);
        let warm = fixture.inline(BOTH, positive);
        warm.assert_no_http();
        assert!(warm.findings.is_empty());
        fixture.cached(PACKAGE, &[], &[], (Action::Allow, Allowed, true));
        // Even a cached clean origin does not establish offline URL coverage.
        fixture.cached(
            BOTH,
            &[RawIpUrl],
            &[AnalysisIncomplete],
            (Action::Block, Blocked, false),
        );
    }

    #[test]
    fn partial_and_positive_lookups_retain_independent_provider_evidence() {
        let fixture = Fixture::new();
        let partial = fixture.inline(BOTH, |provider, n| match provider {
            "kev" | "deps" | "browsing" => Reply::Unavailable,
            "ecosystems" => Reply::Body(r#"{"maintainers":[{"login":"single"}]}"#),
            _ => positive(provider, n),
        });
        partial.assert_requests(&["osv", "kev", "deps", "ecosystems", "browsing"]);
        let partial_rules = [
            AnalysisIncomplete,
            ThreatOsvVulnerable,
            ThreatSuspiciousPackage,
            PackageLookupIncomplete,
        ];
        assert_eq!(partial.rules(), partial_rules);
        assert_eq!(action_from_findings(&partial.findings), Action::Block);
        let gap = &partial.findings[3].description;
        assert!(gap.contains("CISA KEV correlation") && gap.contains("deps.dev metadata lookup"));
        fixture.cached(
            PACKAGE,
            &[],
            &partial_rules[1..],
            (Action::Block, Blocked, false),
        );
        fixture.cached(
            BOTH,
            &[RawIpUrl],
            &partial_rules,
            (Action::Block, Blocked, false),
        );

        let recovered = fixture.inline(BOTH, positive);
        recovered.assert_requests(&["kev", "deps", "browsing"]);
        let hits = [
            ThreatOsvVulnerable,
            ThreatCisaKev,
            ThreatSuspiciousPackage,
            ThreatSafeBrowsing,
        ];
        assert_eq!(recovered.rules(), hits);
        assert_eq!(action_from_findings(&recovered.findings), Action::Block);
        fixture.cached(PACKAGE, &[], &hits[..3], (Action::Block, Blocked, true));
        fixture.cached(
            BOTH,
            &[RawIpUrl],
            &[
                AnalysisIncomplete,
                ThreatOsvVulnerable,
                ThreatCisaKev,
                ThreatSuspiciousPackage,
                ThreatSafeBrowsing,
            ],
            (Action::Block, Blocked, false),
        );
    }
}

#[test]
#[ignore = "opt-in #289 diagnostic counts and timings, not release latency evidence"]
fn provider_request_diagnostics() {
    let osv = package_config(true, false);
    for &(id, input, _) in COMMANDS {
        let _guard = GlobalStateGuard::new().unwrap();
        measure(input, &osv, Inline, Online, clean).report(id);
    }
    for &(id, script) in SLOW {
        let _guard = GlobalStateGuard::new().unwrap();
        measure(PAIR, &osv, Inline, Online, script).report(id);
    }
    for &(id, script, _) in FAILURES {
        let _guard = GlobalStateGuard::new().unwrap();
        measure(PAIR, &osv, Inline, Online, script).report(id);
        let config = browsing_config();
        measure(URL, &config, Inline, Online, script).report(&format!("url-{id}-cold"));
        measure(URL, &config, Inline, Online, positive).report(&format!("url-{id}-seed"));
        measure(URLS, &config, Inline, Online, script).report(&format!("url-{id}"));
        measure(URLS, &config, Inline, Online, clean).report(&format!("url-{id}-recapture"));
    }
    let all = package_config(true, true);
    {
        let _guard = GlobalStateGuard::new().unwrap();
        measure(MIXED_INTENTS, &all, Inline, Online, positive).report("mixed-intents");
    }
    let _guard = GlobalStateGuard::new().unwrap();
    let input = "pip install probe";
    measure(input, &package_config(false, false), Inline, Online, clean).report("disabled");
    measure(input, &browsing_config(), Inline, CacheOnly, clean).report("url-only-unpinned");
    measure(input, &all, Inline, CacheOnly, clean).report("offline-miss");
    measure(input, &all, Inline, Online, positive).report("cold-complete");
    measure(input, &all, Inline, Online, positive).report("warm-complete");
    measure(input, &all, Inline, CacheOnly, clean).report("offline-hit");
    measure(&package_list(33), &osv, Daemon, Online, clean).report("daemon-over-limit");
}
