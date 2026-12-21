//! Connect-time DNS guard — SSRF backstop for DNS rebinding.
//!
//! The URL validators in [`crate::url_validate`] resolve a host and reject
//! non-public destinations *before* a request is dispatched. That check and the
//! socket connect are two separate DNS lookups, so a hostile resolver can
//! answer "public" at validation time and "127.0.0.1" at connect time (classic
//! DNS rebinding), and it does not cover the addresses reqwest picks for each
//! redirect hop.
//!
//! [`SsrfGuardResolver`] closes that gap: installed via
//! `ClientBuilder::dns_resolver`, it is the resolver reqwest actually connects
//! through, so every address that reaches `connect()` — initial request and
//! every redirect hop — is filtered through the same public/non-public
//! classifier the validators use ([`crate::url_validate::is_public_addr`]).
//!
//! Ordinary server and user-fetch clients use the system's synchronous lookup.
//! Runtime threat providers instead drive a cancellable DNS future inside the
//! request itself: a libc lookup can outlive a short request deadline even if
//! moved onto a blocking worker that the runtime must join at shutdown.

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// reqwest DNS resolver that validates the complete answer set with the same
/// classifier as URL preflight. A fetch resolver snapshots the operator's narrow
/// host/CIDR policy; a server resolver accepts globally reachable addresses only.
pub struct SsrfGuardResolver {
    mode: ResolverMode,
    lookup: Arc<LookupFn>,
}

type LookupFn = dyn Fn(&str) -> Result<Vec<SocketAddr>, String> + Send + Sync;

#[derive(Clone)]
enum ResolverMode {
    PublicOnly,
    Fetch(Result<crate::url_validate::PrivateFetchPolicy, String>),
    /// Unit-test-only transport mapping for loopback HTTP fixtures. Adversarial
    /// resolver tests use `PublicOnly` so the real connect-time policy is still
    /// exercised; this variant is absent from every non-test library build.
    #[cfg(test)]
    FixtureUnchecked,
}

impl Resolve for SsrfGuardResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        let mode = self.mode.clone();
        let lookup = Arc::clone(&self.lookup);
        Box::pin(async move {
            let resolved = lookup(&host).map_err(|reason| {
                Box::new(std::io::Error::other(reason)) as Box<dyn std::error::Error + Send + Sync>
            })?;
            let addresses: Vec<std::net::IpAddr> =
                resolved.iter().map(std::net::SocketAddr::ip).collect();
            validate_answer_set(&mode, &host, &addresses).map_err(denied)?;

            Ok(Box::new(resolved.into_iter()) as Addrs)
        })
    }
}

fn denied(reason: String) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!("ssrf_guard: {reason}"),
    )
}

struct ProviderResolver(crate::network::dns::AsyncSystemResolver);

impl Resolve for ProviderResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.0.clone();
        Box::pin(async move {
            let host = name.as_str();
            let addresses = resolver.lookup_ips(host).await?;
            validate_answer_set(&ResolverMode::PublicOnly, host, &addresses).map_err(denied)?;
            let sockets = addresses.into_iter().map(|ip| SocketAddr::new(ip, 0));
            Ok(Box::new(sockets) as Addrs)
        })
    }
}

/// These fixed HTTPS endpoints must answer directly. A redirect is not a
/// provider result; following it could also forward credentials to a new host.
pub(crate) fn provider_client_builder(
    resolver: crate::network::dns::AsyncSystemResolver,
) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(ProviderResolver(resolver)))
        .redirect(reqwest::redirect::Policy::none())
}

fn validate_answer_set(
    mode: &ResolverMode,
    host: &str,
    addresses: &[std::net::IpAddr],
) -> Result<(), String> {
    match mode {
        ResolverMode::PublicOnly => {
            crate::url_validate::validate_resolved_destination(host, addresses, None)
        }
        ResolverMode::Fetch(Ok(policy)) => {
            crate::url_validate::validate_resolved_destination(host, addresses, Some(policy))
        }
        ResolverMode::Fetch(Err(reason)) => Err(reason.clone()),
        #[cfg(test)]
        ResolverMode::FixtureUnchecked => Ok(()),
    }
}

/// Strict [`SsrfGuardResolver`] (public destinations only) for server clients,
/// installed via `ClientBuilder::dns_resolver`.
pub fn ssrf_guard_resolver() -> Arc<SsrfGuardResolver> {
    Arc::new(SsrfGuardResolver {
        mode: ResolverMode::PublicOnly,
        lookup: Arc::new(system_lookup),
    })
}

/// Resolver for user fetch paths. It snapshots `TIRITH_PRIVATE_FETCH_ALLOW` and
/// fails every lookup if that policy is invalid. The legacy broad
/// `TIRITH_ALLOW_PRIVATE_FETCH=1` flag grants no access.
pub fn fetch_resolver() -> Arc<SsrfGuardResolver> {
    Arc::new(SsrfGuardResolver {
        mode: ResolverMode::Fetch(crate::url_validate::private_fetch_policy_from_env()),
        lookup: Arc::new(system_lookup),
    })
}

fn system_lookup(host: &str) -> Result<Vec<SocketAddr>, String> {
    // Port 0 is fine: reqwest's connector replaces it with the request port; the
    // guard only needs the IP identities returned by DNS.
    (host, 0u16)
        .to_socket_addrs()
        .map(|addresses| addresses.collect())
        .map_err(|error| error.to_string())
}

/// Per-instance resolver seam for hermetic connect-time rebinding tests. It is
/// unavailable outside tests that explicitly enable `test-network-seams`, so
/// production callers cannot replace system DNS or weaken the policy.
#[cfg(any(test, feature = "test-network-seams"))]
#[doc(hidden)]
pub fn fetch_resolver_with_lookup_for_test<F>(lookup: F) -> Arc<SsrfGuardResolver>
where
    F: Fn(&str) -> Result<Vec<SocketAddr>, String> + Send + Sync + 'static,
{
    Arc::new(SsrfGuardResolver {
        mode: ResolverMode::Fetch(Ok(crate::url_validate::PrivateFetchPolicy::default())),
        lookup: Arc::new(lookup),
    })
}

/// Strict server-resolver seam for hermetic DNS-rebinding tests. Unlike the
/// fixture resolver below, this applies the production public-only policy to
/// the injected connect-time answer.
#[cfg(test)]
#[doc(hidden)]
pub fn ssrf_guard_resolver_with_lookup_for_test<F>(lookup: F) -> Arc<SsrfGuardResolver>
where
    F: Fn(&str) -> Result<Vec<SocketAddr>, String> + Send + Sync + 'static,
{
    Arc::new(SsrfGuardResolver {
        mode: ResolverMode::PublicOnly,
        lookup: Arc::new(lookup),
    })
}

/// Test-only DNS mapping used to connect a public-looking hostname to a local
/// scripted HTTP fixture. It proves request shape, redirect behavior, and proxy
/// bypass without granting production code a private-destination escape hatch.
#[cfg(test)]
#[doc(hidden)]
pub fn fixture_resolver_with_lookup_for_test<F>(lookup: F) -> Arc<SsrfGuardResolver>
where
    F: Fn(&str) -> Result<Vec<SocketAddr>, String> + Send + Sync + 'static,
{
    Arc::new(SsrfGuardResolver {
        mode: ResolverMode::FixtureUnchecked,
        lookup: Arc::new(lookup),
    })
}

fn blocking_client_builder_with_resolver(
    resolver: Arc<SsrfGuardResolver>,
) -> reqwest::blocking::ClientBuilder {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .dns_resolver(resolver)
}

/// Shared production builder for server clients. Keeping proxy disablement and
/// connect-time DNS enforcement in one constructor prevents individual sinks
/// from silently regressing to reqwest's ambient proxy behavior.
pub(crate) fn server_client_builder() -> reqwest::blocking::ClientBuilder {
    blocking_client_builder_with_resolver(ssrf_guard_resolver()).redirect(server_redirect_policy())
}

/// Shared production builder for user-fetch clients. Callers retain their own
/// purpose-specific redirect policy while inheriting no-proxy + guarded DNS.
pub(crate) fn fetch_client_builder() -> reqwest::blocking::ClientBuilder {
    blocking_client_builder_with_resolver(fetch_resolver())
}

#[cfg(test)]
pub(crate) fn server_client_builder_with_resolver_for_test(
    resolver: Arc<SsrfGuardResolver>,
) -> reqwest::blocking::ClientBuilder {
    blocking_client_builder_with_resolver(resolver).redirect(server_redirect_policy())
}

#[cfg(test)]
pub(crate) fn fetch_client_builder_with_resolver_for_test(
    resolver: Arc<SsrfGuardResolver>,
) -> reqwest::blocking::ClientBuilder {
    blocking_client_builder_with_resolver(resolver)
}

/// Maximum redirect hops the server clients will follow before giving up.
/// reqwest's implicit default would silently follow up to 10 hops into
/// anywhere; the server paths cap at 5 and re-validate every hop.
const SERVER_MAX_REDIRECTS: usize = 5;

/// Decide whether a server client should follow one redirect hop.
///
/// This is the testable core of [`server_redirect_policy`], shared by every
/// server client (policy fetch, audit upload, license refresh, webhook
/// delivery). It enforces two things on every hop:
///
/// 1. The hop count stays under [`SERVER_MAX_REDIRECTS`] — `prior_hops` is the
///    number of redirects already followed (reqwest's `attempt.previous().len()`).
/// 2. The redirect target re-passes [`crate::url_validate::validate_server_url`],
///    so an open redirect cannot bounce a request from a public host into a
///    private/loopback/metadata destination.
///
/// Returns `Ok(())` to follow the hop, or `Err(reason)` to abort the request.
pub fn server_redirect_decision(target_url: &str, prior_hops: usize) -> Result<(), String> {
    if prior_hops >= SERVER_MAX_REDIRECTS {
        return Err("too many redirects".to_string());
    }
    crate::url_validate::validate_server_url(target_url)
}

/// Shared redirect policy for the server clients: re-validate every redirect
/// target and cap the hop count. The decision lives in
/// [`server_redirect_decision`] so it can be unit-tested without driving a real
/// HTTP redirect; this just adapts that decision onto reqwest's `Attempt` API.
pub fn server_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        match server_redirect_decision(attempt.url().as_str(), attempt.previous().len()) {
            Ok(()) => attempt.follow(),
            Err(e) => attempt.error(e),
        }
    })
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::ffi::OsString;
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    const FIXTURE_DEADLINE: Duration = Duration::from_secs(3);

    pub(crate) struct EnvironmentRestore {
        previous: Vec<(&'static str, Option<OsString>)>,
        _global: tirith_test_support::GlobalStateGuard,
    }

    impl EnvironmentRestore {
        pub(crate) fn new() -> Self {
            Self {
                previous: Vec::new(),
                _global: tirith_test_support::GlobalStateGuard::new()
                    .expect("isolate process-global test state"),
            }
        }

        pub(crate) fn set(&mut self, name: &'static str, value: Option<&str>) {
            self.previous.push((name, std::env::var_os(name)));
            // SAFETY: `_global` owns the shared process-global lock for this
            // wrapper's full lifetime.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(name, value),
                    None => std::env::remove_var(name),
                }
            }
        }

        pub(crate) fn install_ambient_proxy(&mut self, proxy_url: &str) {
            for name in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ] {
                self.set(name, Some(proxy_url));
            }
            self.set("NO_PROXY", Some(""));
            self.set("no_proxy", Some(""));
        }
    }

    impl Drop for EnvironmentRestore {
        fn drop(&mut self) {
            for (name, value) in self.previous.drain(..).rev() {
                // SAFETY: `_global` is still alive while this Drop
                // implementation restores every wrapper-specific value.
                unsafe {
                    match value {
                        Some(value) => std::env::set_var(name, value),
                        None => std::env::remove_var(name),
                    }
                }
            }
        }
    }

    pub(crate) fn http_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        )
        .into_bytes();
        for (name, value) in headers {
            response.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        response.extend_from_slice(b"\r\n");
        response.extend_from_slice(body);
        response
    }

    fn request_is_complete(request: &[u8]) -> bool {
        let Some(header_end) = request.windows(4).position(|window| window == b"\r\n\r\n") else {
            return false;
        };
        let header_end = header_end + 4;
        let headers = String::from_utf8_lossy(&request[..header_end]);
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        request.len() >= header_end + content_length
    }

    type ScriptResult = Result<Vec<Vec<u8>>, String>;

    pub(crate) struct ScriptedHttpServer {
        address: SocketAddr,
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        worker: Option<thread::JoinHandle<ScriptResult>>,
        queue: Option<std::sync::mpsc::Sender<Vec<u8>>>,
    }

    impl ScriptedHttpServer {
        pub(crate) fn start(responses: Vec<Vec<u8>>) -> Self {
            Self::serve(responses.into_iter())
        }

        // The provider script learns the next route only as the scheduler
        // selects it. Bind and spawn once, before the measured invocation.
        pub(crate) fn queued() -> Self {
            let (sender, responses) = std::sync::mpsc::channel();
            let mut server = Self::serve(responses.into_iter());
            server.queue = Some(sender);
            server
        }

        pub(crate) fn queue_response(&self, response: Vec<u8>) {
            self.queue
                .as_ref()
                .expect("queued HTTP fixture")
                .send(response)
                .expect("HTTP fixture still serving");
        }

        fn serve(responses: impl Iterator<Item = Vec<u8>> + Send + 'static) -> Self {
            // Do not charge worker startup to the caller's first provider slice.
            let (ready, started) = std::sync::mpsc::sync_channel(0);
            let (stop, mut stopped) = tokio::sync::oneshot::channel();
            let worker = thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                    .map_err(|error| format!("start HTTP fixture runtime: {error}"))?;
                let listener = runtime
                    .block_on(tokio::net::TcpListener::bind((
                        std::net::Ipv4Addr::LOCALHOST,
                        0,
                    )))
                    .map_err(|error| format!("bind HTTP fixture: {error}"))?;
                let address = listener
                    .local_addr()
                    .map_err(|error| format!("read HTTP fixture address: {error}"))?;
                let deadline = Instant::now() + FIXTURE_DEADLINE;
                ready
                    .send(address)
                    .map_err(|_| "HTTP fixture startup cancelled")?;
                let mut requests = Vec::new();
                for (index, response) in responses.enumerate() {
                    // A queued reply normally precedes connect. Wait for socket
                    // readiness, not a polling sleep inside the client's deadline.
                    let accepted = runtime.block_on(async {
                        tokio::select! {
                            biased;
                            _ = &mut stopped => None,
                            result = tokio::time::timeout_at(deadline.into(), listener.accept()) => Some(result),
                        }
                    });
                    let (stream, _) = match accepted {
                        None => return Ok(requests),
                        Some(Ok(result)) if Instant::now() < deadline => {
                            result.map_err(|error| format!("accept HTTP fixture: {error}"))?
                        }
                        _ => {
                            return Err(format!(
                                "HTTP fixture did not receive request {} before deadline",
                                index + 1
                            ))
                        }
                    };
                    // Tokio sockets are nonblocking, including on Darwin. Read
                    // the complete request in blocking mode with a finite timeout.
                    let mut stream = stream
                        .into_std()
                        .map_err(|error| format!("detach HTTP fixture stream: {error}"))?;
                    stream.set_nonblocking(false).map_err(|error| {
                        format!("make accepted HTTP fixture stream blocking: {error}")
                    })?;
                    stream
                        .set_read_timeout(Some(Duration::from_millis(500)))
                        .map_err(|error| format!("set fixture read timeout: {error}"))?;
                    let mut request = Vec::new();
                    loop {
                        let mut chunk = [0u8; 4096];
                        match stream.read(&mut chunk) {
                            Ok(0) => {
                                return Err(format!(
                                    "HTTP fixture peer closed before a complete request (received {} bytes)",
                                    request.len()
                                ))
                            }
                            Ok(read) => {
                                request.extend_from_slice(&chunk[..read]);
                                if request_is_complete(&request) {
                                    break;
                                }
                            }
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                return Err(format!(
                                    "HTTP fixture timed out before a complete request (received {} bytes)",
                                    request.len()
                                ));
                            }
                            Err(error) => return Err(format!("read HTTP fixture: {error}")),
                        }
                    }
                    requests.push(request);
                    stream
                        .write_all(&response)
                        .map_err(|error| format!("write HTTP fixture: {error}"))?;
                    stream
                        .flush()
                        .map_err(|error| format!("flush HTTP fixture: {error}"))?;
                }
                Ok(requests)
            });
            let address = match started.recv_timeout(FIXTURE_DEADLINE) {
                Ok(address) => address,
                Err(error) => {
                    // Release a late rendezvous before joining the worker.
                    drop(started);
                    let failure = worker.join().expect("join HTTP fixture startup").err();
                    panic!("HTTP fixture startup failed ({error}): {failure:?}");
                }
            };
            Self {
                address,
                stop: Some(stop),
                worker: Some(worker),
                queue: None,
            }
        }

        pub(crate) fn address(&self) -> SocketAddr {
            self.address
        }

        pub(crate) fn finish(mut self) -> Vec<Vec<u8>> {
            // Close the script, not the listener: every queued response must
            // still correspond to a complete request before the join succeeds.
            drop(self.queue.take());
            self.worker
                .take()
                .expect("HTTP fixture worker")
                .join()
                .expect("join HTTP fixture")
                .expect("HTTP fixture completed")
        }
    }

    impl Drop for ScriptedHttpServer {
        fn drop(&mut self) {
            // Wake either pending accept or the blocking response iterator.
            drop(self.stop.take());
            drop(self.queue.take());
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }

    pub(crate) struct ProxyTrap {
        address: SocketAddr,
        hit: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
        worker: Option<thread::JoinHandle<()>>,
    }

    impl ProxyTrap {
        pub(crate) fn start() -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind proxy trap");
            listener
                .set_nonblocking(true)
                .expect("make proxy trap nonblocking");
            let address = listener.local_addr().expect("read proxy trap address");
            let hit = Arc::new(AtomicBool::new(false));
            let worker_hit = Arc::clone(&hit);
            let stop = Arc::new(AtomicBool::new(false));
            let worker_stop = Arc::clone(&stop);
            let worker = thread::spawn(move || {
                let deadline = Instant::now() + FIXTURE_DEADLINE;
                while !worker_stop.load(Ordering::Acquire) && Instant::now() < deadline {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            worker_hit.store(true, Ordering::Release);
                            let _ = stream.write_all(
                                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                address,
                hit,
                stop,
                worker: Some(worker),
            }
        }

        pub(crate) fn url(&self) -> String {
            format!("http://{}", self.address)
        }

        pub(crate) fn finish(mut self) -> bool {
            self.stop.store(true, Ordering::Release);
            if let Some(worker) = self.worker.take() {
                worker.join().expect("join proxy trap");
            }
            self.hit.load(Ordering::Acquire)
        }
    }

    impl Drop for ProxyTrap {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::url_validate::{is_cloud_metadata_addr, is_public_addr, PrivateFetchPolicy};
    use std::net::{IpAddr, SocketAddr};

    fn sock(ip: &str) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), 0)
    }

    fn ips(values: &[&str]) -> Vec<IpAddr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[test]
    fn environment_restore_wrapper_restores_custom_keys_with_shared_guard() {
        const KEY: &str = "TIRITH_SSRF_GUARD_RESTORE_TEST";
        let previous = std::env::var_os(KEY);
        {
            let mut restore = super::test_support::EnvironmentRestore::new();
            restore.set(KEY, Some("temporary-value"));
            assert_eq!(std::env::var(KEY).as_deref(), Ok("temporary-value"));
        }

        // Reacquire the same global lock before observing process state. The
        // shared guard does not manage this wrapper-specific key itself.
        let _verification = tirith_test_support::GlobalStateGuard::new()
            .expect("reacquire process-global test state");
        assert_eq!(std::env::var_os(KEY), previous);
    }

    #[cfg(unix)]
    #[test]
    fn guarded_client_builders_ignore_ambient_proxies_and_keep_direct_routes_working() {
        use super::test_support::{
            http_response, EnvironmentRestore, ProxyTrap, ScriptedHttpServer,
        };
        use std::time::Duration;

        // Acquire process-global environment ownership before starting either
        // deadline-bound listener. Under a parallel full-suite run, waiting for
        // this lock after binding could let the fixture's accept deadline expire
        // and turn the intended direct connection into a spurious refusal.
        let mut restore = EnvironmentRestore::new();
        let fixture = ScriptedHttpServer::start(vec![
            http_response("200 OK", &[], b"server-direct"),
            http_response("200 OK", &[], b"fetch-direct"),
        ]);
        let proxy = ProxyTrap::start();
        restore.install_ambient_proxy(&proxy.url());

        let address = fixture.address();
        let resolver = super::fixture_resolver_with_lookup_for_test(move |host| {
            if host != "guarded-direct.example.test" {
                return Err(format!("unexpected fixture host: {host}"));
            }
            Ok(vec![address])
        });
        let server_client = super::server_client_builder_with_resolver_for_test(resolver.clone())
            .timeout(Duration::from_secs(1))
            .build()
            .expect("build guarded server client");
        let fetch_client = super::fetch_client_builder_with_resolver_for_test(resolver)
            .timeout(Duration::from_secs(1))
            .build()
            .expect("build guarded fetch client");
        let base = format!(
            "http://guarded-direct.example.test:{}",
            fixture.address().port()
        );

        let server_body = server_client
            .get(format!("{base}/server"))
            .send()
            .expect("server client takes the direct route")
            .text()
            .expect("read server response");
        let fetch_body = fetch_client
            .get(format!("{base}/fetch"))
            .send()
            .expect("fetch client takes the direct route")
            .text()
            .expect("read fetch response");

        assert_eq!(server_body, "server-direct");
        assert_eq!(fetch_body, "fetch-direct");
        assert_eq!(fixture.finish().len(), 2);
        assert!(
            !proxy.finish(),
            "guarded clients must not delegate destination resolution to ambient proxies"
        );
    }

    #[test]
    fn test_guard_filter_rejects_loopback() {
        assert!(!is_public_addr(&sock("127.0.0.1")));
        assert!(!is_public_addr(&sock("::1")));
    }

    #[test]
    fn test_guard_filter_rejects_private() {
        assert!(!is_public_addr(&sock("10.0.0.1")));
        assert!(!is_public_addr(&sock("192.168.0.1")));
        assert!(!is_public_addr(&sock("172.16.0.1")));
    }

    #[test]
    fn test_guard_filter_rejects_link_local_and_metadata() {
        assert!(!is_public_addr(&sock("169.254.1.1")));
        assert!(!is_public_addr(&sock("169.254.169.254")));
        assert!(!is_public_addr(&sock("fe80::1")));
    }

    #[test]
    fn test_guard_filter_accepts_public() {
        assert!(is_public_addr(&sock("93.184.216.34")));
        assert!(is_public_addr(&sock("2607:f8b0:4004:800::200e")));
    }

    #[test]
    fn test_resolver_constructs() {
        let _r = super::ssrf_guard_resolver();
    }

    #[test]
    fn test_strict_resolver_rejects_mixed_public_private_answer_set() {
        let result = super::validate_answer_set(
            &super::ResolverMode::PublicOnly,
            "mixed.example",
            &ips(&["93.184.216.34", "10.0.0.8"]),
        );
        assert!(
            result.is_err(),
            "one private DNS answer must reject the set"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn provider_dns_rejects_mixed_or_oversize_answers_before_connect() {
        use crate::network::dns::AsyncSystemResolver;
        use reqwest::dns::Resolve;

        let resolver = super::ProviderResolver(AsyncSystemResolver::for_test(|host| {
            let public = "93.184.216.34".parse().unwrap();
            let answer = match host {
                "public.example." => vec![public; 32],
                "empty.example." => Vec::new(),
                "overflow.example." => vec![public; 33],
                "mixed.example." => vec![public, "::1".parse().unwrap()],
                "reversed.example." => ips(&["169.254.169.254", "2607:f8b0:4004:800::200e"]),
                _ => panic!("unexpected provider DNS name"),
            };
            std::future::ready(Ok(answer))
        }));
        let public = resolver
            .resolve("public.example".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(public.collect::<Vec<_>>(), vec![sock("93.184.216.34"); 32]);
        for host in [
            "empty.example",
            "overflow.example",
            "mixed.example",
            "reversed.example",
        ] {
            assert!(
                resolver.resolve(host.parse().unwrap()).await.is_err(),
                "{host}"
            );
        }
    }

    #[test]
    fn test_fetch_resolver_honors_exact_host_and_cidr_only() {
        let host_policy = PrivateFetchPolicy::parse("registry.internal").unwrap();
        let mode = super::ResolverMode::Fetch(Ok(host_policy));
        assert!(
            super::validate_answer_set(&mode, "registry.internal", &ips(&["10.42.0.8"])).is_ok()
        );
        assert!(
            super::validate_answer_set(&mode, "sibling.internal", &ips(&["10.42.0.8"])).is_err()
        );

        let cidr_policy = PrivateFetchPolicy::parse("10.42.0.0/24").unwrap();
        let mode = super::ResolverMode::Fetch(Ok(cidr_policy));
        assert!(super::validate_answer_set(&mode, "any.internal", &ips(&["10.42.0.8"])).is_ok());
        assert!(super::validate_answer_set(&mode, "any.internal", &ips(&["10.42.1.8"])).is_err());
    }

    #[test]
    fn test_fetch_resolver_rejects_immutable_ranges_even_for_approved_host() {
        let policy = PrivateFetchPolicy::parse("registry.internal").unwrap();
        let mode = super::ResolverMode::Fetch(Ok(policy));
        for address in [
            "169.254.1.1",
            "fe80::1",
            "169.254.170.2",
            "169.254.170.23",
            "168.63.129.16",
            "100.100.100.200",
            "fd00:ec2::254",
            "fd20:ce::254",
            "64:ff9b:1::a9fe:a9fe",
            "fec0::1",
        ] {
            assert!(
                super::validate_answer_set(&mode, "registry.internal", &ips(&[address])).is_err(),
                "{address} must remain denied"
            );
        }
    }

    #[test]
    fn test_fetch_resolver_rejects_public_plus_link_local_for_approved_host() {
        let policy = PrivateFetchPolicy::parse("registry.internal").unwrap();
        let mode = super::ResolverMode::Fetch(Ok(policy));
        let result = super::validate_answer_set(
            &mode,
            "registry.internal",
            &ips(&["93.184.216.34", "169.254.1.1"]),
        );
        assert!(
            result.is_err(),
            "a forbidden answer must reject the whole set"
        );
    }

    #[test]
    fn test_fetch_resolver_invalid_policy_fails_closed() {
        let mode = super::ResolverMode::Fetch(Err("invalid allowlist".to_string()));
        assert!(
            super::validate_answer_set(&mode, "example.com", &ips(&["93.184.216.34"])).is_err()
        );
    }

    #[test]
    fn test_metadata_adapter_matches_expanded_control_plane_set() {
        for address in [
            "169.254.169.254",
            "169.254.170.2",
            "169.254.170.23",
            "169.254.0.23",
            "100.100.100.200",
            "168.63.129.16",
            "fd00:ec2::254",
            "fd20:ce::254",
            "::ffff:168.63.129.16",
            "64:ff9b::169.254.170.2",
        ] {
            assert!(is_cloud_metadata_addr(&sock(address)), "{address}");
        }
    }

    // server_redirect_decision: the testable core of the shared server redirect
    // policy. Pins both the per-hop SSRF re-validation and the hop cap — neither
    // is reachable from the existing tests, which never drive a real redirect.

    #[test]
    fn test_server_redirect_rejects_private_target() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // An open redirect bouncing a public request into loopback must be
        // refused even on the first hop (prior_hops = 0).
        let result = super::server_redirect_decision("http://127.0.0.1/x", 0);
        assert!(result.is_err(), "redirect to loopback must be rejected");
    }

    #[test]
    fn test_server_redirect_rejects_over_hop_cap() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // A public target is fine on its own, but 5 prior hops trips the cap.
        let result = super::server_redirect_decision("https://8.8.8.8/api", 5);
        assert!(result.is_err(), "hop count at the cap must be rejected");
        assert!(result.unwrap_err().contains("too many redirects"));
    }

    #[test]
    fn test_server_redirect_allows_public_under_cap() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // HTTPS public target, hop count under the cap → follow.
        let result = super::server_redirect_decision("https://8.8.8.8/api", 4);
        assert!(
            result.is_ok(),
            "public target under the cap must be followed"
        );
    }
}
