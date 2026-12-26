use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::IpAddr;
#[cfg(test)]
use std::pin::Pin;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

#[cfg(any(all(unix, not(target_os = "android")), target_os = "windows", test))]
use hickory_resolver::{config::ResolveHosts, net::runtime::TokioRuntimeProvider, ResolverBuilder};
use hickory_resolver::{
    lookup::Lookup,
    lookup_ip::LookupIp,
    net::{DnsError, NetError},
    proto::{
        op::{Query, ResponseCode},
        rr::{Name, RecordType},
    },
    Hosts, TokioResolver,
};

/// Known DNS-based blocklists for threat intelligence.
const DNS_BLOCKLISTS: &[(&str, &str)] = &[
    ("zen.spamhaus.org", "Spamhaus ZEN"),
    ("bl.spamcop.net", "SpamCop"),
];

/// One daemon analysis shares this budget across every attacker-controlled host.
const MAX_DNSBL_SUBJECTS: usize = 16;
const MAX_DNSBL_QUERIES: usize = 32;
const MAX_DNSBL_ADDRESSES: usize = 8;
const MAX_DNSBL_BUDGET: Duration = Duration::from_secs(8);
const MAX_RESOLVED_ADDRESSES: usize = 32;

pub(crate) fn require_online() -> Result<(), String> {
    // Decide on the check thread, before handing work to either the provider
    // runtime or the DNS worker. Neither should consult the daemon's environment.
    if crate::policy::scoped_check_offline().unwrap_or_else(super::offline_env_active) {
        return Err("DNS resolution disabled in offline mode".to_string());
    }
    Ok(())
}

fn absolute_name(name: &str) -> String {
    // Prevent search-suffix expansion of attacker-controlled names.
    format!("{}.", name.trim_end_matches('.'))
}

fn address_prefix(ips: impl Iterator<Item = IpAddr>) -> io::Result<Vec<IpAddr>> {
    let addresses: Vec<_> = ips.take(MAX_RESOLVED_ADDRESSES).collect();
    if addresses.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "empty DNS answer"));
    }
    Ok(addresses)
}

/// A prefix cannot establish that a destination is public: the first omitted
/// record could be private. Check the combined answer, not a cap per family.
fn complete_answer(mut ips: impl Iterator<Item = IpAddr>) -> io::Result<Vec<IpAddr>> {
    let addresses = address_prefix(ips.by_ref())?;
    if ips.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS answer exceeds the address limit",
        ));
    }
    Ok(addresses)
}

/// Only a completed NODATA response permits a single-stack destination.
/// A referral, NXDOMAIN inconsistent with the other answer, or a transport
/// failure cannot establish that the missing family has no private records.
fn family_answer(result: Result<Lookup, NetError>) -> io::Result<Option<LookupIp>> {
    match result {
        Err(NetError::Dns(DnsError::NoRecordsFound(missing)))
            if missing.response_code == ResponseCode::NoError && missing.soa.is_some() =>
        {
            Ok(None)
        }
        Err(error) => Err(io::Error::other(error)),
        Ok(answer) if answer.message().truncation => Err(io::Error::other(NetError::Truncated)),
        Ok(answer) => {
            if answer.message().response_code != ResponseCode::NoError
                || !answer
                    .answers()
                    .iter()
                    .any(|record| record.record_type() == answer.query().query_type())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incomplete DNS answer",
                ));
            }
            Ok(Some(answer.into()))
        }
    }
}

#[derive(Debug)]
enum LookupAnswer {
    Addresses(Vec<IpAddr>),
    // A single real address can exclude an origin, never authorize it.
    NonPublic(IpAddr),
}

fn non_public(answer: &LookupIp) -> Option<IpAddr> {
    use crate::url_validate::{classify_ip, AddressScope};

    answer
        .iter()
        .take(MAX_RESOLVED_ADDRESSES)
        .find(|ip| classify_ip(ip) != AddressScope::Global)
}

// Only non-public evidence can cancel the other family. Keep a transport or
// protocol failure inside the join: its sibling may still prove exclusion.
async fn checked_family(
    lookup: impl Future<Output = Result<Lookup, NetError>>,
) -> Result<io::Result<Option<LookupIp>>, IpAddr> {
    let result = family_answer(lookup.await);
    if let Ok(Some(answer)) = &result {
        if let Some(ip) = non_public(answer) {
            return Err(ip);
        }
    }
    Ok(result)
}

async fn classification_answer<F>(
    hosts: &Hosts,
    fqdn: &str,
    lookup: impl Fn(Name, RecordType) -> F,
) -> io::Result<LookupAnswer>
where
    F: Future<Output = Result<Lookup, NetError>>,
{
    let name = Name::from_utf8(fqdn).map_err(io::Error::other)?;
    let mut query = Query::query(name, RecordType::A);
    let mut v4 = hosts.lookup_static_host(&query).map(LookupIp::from);
    query.set_query_type(RecordType::AAAA);
    let mut v6 = hosts.lookup_static_host(&query).map(LookupIp::from);

    match (&v4, &v6) {
        (Some(_), Some(_)) => {}
        (Some(local), None) | (None, Some(local)) => {
            // Check both Hosts keys before disclosing this name to DNS.
            if let Some(ip) = non_public(local) {
                return Ok(LookupAnswer::NonPublic(ip));
            }
            if v4.is_none() {
                v4 = family_answer(lookup(query.name, RecordType::A).await)?;
            } else {
                v6 = family_answer(lookup(query.name, RecordType::AAAA).await)?;
            }
        }
        (None, None) => {
            // Hickory's lookup_ip accepts either successful family even when
            // the other failed. Both typed lookups share caller cancellation.
            match tokio::try_join!(
                checked_family(lookup(query.name.clone(), RecordType::A)),
                checked_family(lookup(query.name, RecordType::AAAA))
            ) {
                Ok((a, aaaa)) => {
                    v4 = a?;
                    v6 = aaaa?;
                }
                Err(ip) => return Ok(LookupAnswer::NonPublic(ip)),
            }
        }
    }
    complete_answer(v4.iter().chain(&v6).flat_map(LookupIp::iter)).map(LookupAnswer::Addresses)
}

#[cfg(any(
    all(unix, not(any(target_os = "android", target_os = "macos"))),
    target_os = "windows"
))]
fn system_builder() -> Result<ResolverBuilder<TokioRuntimeProvider>, NetError> {
    TokioResolver::builder_tokio()
}

/// What `builder_tokio` does, without linking the libraries it reads the
/// settings with.
#[cfg(target_os = "macos")]
fn system_builder() -> Result<ResolverBuilder<TokioRuntimeProvider>, String> {
    use hickory_resolver::config::{NameServerConfig, ResolverConfig};

    let settings = crate::macos::dns_settings()?;
    let servers = settings
        .servers
        .into_iter()
        .map(|address| {
            let mut server = NameServerConfig::udp_and_tcp(address);
            if let Some(port) = settings.port {
                for connection in &mut server.connections {
                    connection.port = port;
                }
            }
            server
        })
        .collect();
    let search = settings
        .search
        .iter()
        .map(|domain| domain.parse::<Name>().map_err(|error| error.to_string()))
        .collect::<Result<_, _>>()?;
    Ok(TokioResolver::builder_with_config(
        ResolverConfig::from_parts(None, search, servers),
        TokioRuntimeProvider::default(),
    ))
}

struct SystemLookup {
    resolver: TokioResolver,
    // DNSBL uses Hickory's own hosts handling and bounded prefix semantics.
    classification_hosts: Option<Hosts>,
}

impl SystemLookup {
    // On Android, Hickory reads DNS settings through a Java context that a
    // command-line process never has, and panics without one.
    #[cfg(any(all(unix, not(target_os = "android")), target_os = "windows"))]
    fn from_system(dual_stack: bool) -> Result<Self, String> {
        let builder = system_builder()
            .map_err(|error| format!("failed to load system DNS config: {error}"))?;
        Self::build(builder, dual_stack)
    }

    #[cfg(not(any(all(unix, not(target_os = "android")), target_os = "windows")))]
    fn from_system(_dual_stack: bool) -> Result<Self, String> {
        Err("system DNS configuration is unsupported on this platform".to_string())
    }

    #[cfg(any(all(unix, not(target_os = "android")), target_os = "windows", test))]
    fn build(
        mut builder: ResolverBuilder<TokioRuntimeProvider>,
        dual_stack: bool,
    ) -> Result<Self, String> {
        // Own the single Hosts snapshot for classification so both families
        // can be inspected before either network future starts. Match Hickory's
        // host-file modes and fallback, without reading the file twice.
        let classification_hosts = dual_stack.then(|| {
            let mode = std::mem::replace(
                &mut builder.options_mut().use_hosts_file,
                ResolveHosts::Never,
            );
            match mode {
                ResolveHosts::Never => Hosts::default(),
                ResolveHosts::Always | ResolveHosts::Auto => {
                    Hosts::from_system().unwrap_or_default()
                }
            }
        });
        let resolver = builder
            .build()
            .map_err(|error| format!("failed to build DNS resolver: {error}"))?;
        Ok(Self {
            resolver,
            classification_hosts,
        })
    }

    async fn lookup_fqdn(&self, fqdn: &str) -> io::Result<LookupAnswer> {
        // These are hostnames, not DNS presentation syntax. An escape can
        // alias a different Hosts entry or consume the final root separator.
        if fqdn.contains('\\') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS hostname contains an escape",
            ));
        }
        if let Some(hosts) = &self.classification_hosts {
            return classification_answer(hosts, fqdn, |name, kind| {
                self.resolver.lookup(name, kind)
            })
            .await;
        }

        // DNSBL searches for positive evidence in a bounded sample. A
        // larger answer must not discard a listing in the prefix.
        let lookup = self
            .resolver
            .lookup_ip(fqdn)
            .await
            .map_err(io::Error::other)?;
        address_prefix(lookup.iter()).map(LookupAnswer::Addresses)
    }
}

#[cfg(test)]
type LookupFuture = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>>;
#[cfg(test)]
type FixtureLookup = dyn Fn(&str) -> LookupFuture + Send + Sync;

#[derive(Clone)]
enum LookupSource {
    System(Arc<SystemLookup>),
    #[cfg(test)]
    Fixture(Arc<FixtureLookup>),
}

/// Socket-only provider lookup driven by the HTTP request's own deadline.
#[derive(Clone)]
pub(crate) struct AsyncSystemResolver(LookupSource);

impl AsyncSystemResolver {
    pub(crate) fn for_classification() -> Result<Self, String> {
        require_online()?;
        let lookup = SystemLookup::from_system(true)?;
        Ok(Self(LookupSource::System(Arc::new(lookup))))
    }

    #[cfg(test)]
    pub(crate) fn for_test<F, Fut>(lookup: F) -> Self
    where
        F: Fn(&str) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static,
    {
        Self(LookupSource::Fixture(Arc::new(move |host| {
            Box::pin(lookup(host))
        })))
    }

    pub(crate) async fn lookup_ips(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let fqdn = absolute_name(name);
        match &self.0 {
            LookupSource::System(lookup) => match lookup.lookup_fqdn(&fqdn).await? {
                LookupAnswer::Addresses(addresses) => Ok(addresses),
                LookupAnswer::NonPublic(_) => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to connect to non-public address",
                )),
            },
            #[cfg(test)]
            LookupSource::Fixture(lookup) => complete_answer(lookup(&fqdn).await?.into_iter()),
        }
    }
}

/// A resolver whose lookup is cancelled at `deadline`.
///
/// Implementations must not leave target DNS work running after returning. The
/// production implementation drives Hickory's async socket resolver behind a
/// fixed worker and drops the lookup future at the supplied deadline; it never
/// calls the non-interruptible libc resolver.
pub trait DnsResolver {
    fn lookup_ips(&self, name: &str, deadline: Instant) -> Option<Vec<IpAddr>>;
}

struct LookupRequest {
    fqdn: String,
    deadline: Instant,
    reply: mpsc::SyncSender<Option<Vec<IpAddr>>>,
}

/// System-configured, cancellable DNS resolver.
///
/// A single worker owns the Tokio runtime and Hickory resolver. This keeps the
/// public API synchronous for the core engine without nesting a runtime in a
/// caller that may itself be async. Each request carries its absolute deadline;
/// `tokio::time::timeout_at` cancels the socket lookup when that deadline wins.
pub struct SystemDnsResolver {
    requests: Option<mpsc::SyncSender<LookupRequest>>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl SystemDnsResolver {
    /// Build a DNSBL resolver. Answers may be prefixes, not proof that every
    /// address for a destination is public.
    pub fn new() -> Result<Self, String> {
        require_online()?;
        Self::spawn(|| SystemLookup::from_system(false))
    }

    pub(crate) fn for_classification() -> Result<Self, String> {
        require_online()?;
        Self::spawn(|| SystemLookup::from_system(true))
    }

    fn spawn(
        configure: impl FnOnce() -> Result<SystemLookup, String> + Send + 'static,
    ) -> Result<Self, String> {
        let (requests, receiver) = mpsc::sync_channel::<LookupRequest>(1);
        let (initialized_tx, initialized_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let worker = std::thread::Builder::new()
            .name("tirith-dns-resolver".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = initialized_tx
                            .send(Err(format!("failed to create DNS runtime: {error}")));
                        return;
                    }
                };
                // Enter the worker's runtime for both system configuration and build.
                let created = {
                    let _entered = runtime.enter();
                    configure()
                };
                let resolver = match created {
                    Ok(resolver) => resolver,
                    Err(error) => {
                        let _ = initialized_tx.send(Err(error));
                        return;
                    }
                };
                if initialized_tx.send(Ok(())).is_err() {
                    return;
                }

                while let Ok(request) = receiver.recv() {
                    // A queued request may already have expired. Don't even poll
                    // the lookup in that case: timeout_at polls its future first.
                    let result = if Instant::now() >= request.deadline {
                        None
                    } else {
                        runtime.block_on(Self::bounded_lookup(
                            request.deadline,
                            resolver.lookup_fqdn(&request.fqdn),
                        ))
                    };
                    let _ = request.reply.send(result);
                }
            })
            .map_err(|error| format!("failed to spawn DNS resolver: {error}"))?;

        match initialized_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                requests: Some(requests),
                worker: Some(worker),
            }),
            Ok(Err(error)) => {
                let _ = worker.join();
                Err(error)
            }
            Err(_) => {
                let _ = worker.join();
                Err("DNS resolver exited during initialization".to_string())
            }
        }
    }

    async fn bounded_lookup(
        deadline: Instant,
        lookup: impl Future<Output = io::Result<LookupAnswer>>,
    ) -> Option<Vec<IpAddr>> {
        match tokio::time::timeout_at(deadline.into(), lookup)
            .await
            .ok()?
            .ok()?
        {
            LookupAnswer::Addresses(addresses) => Some(addresses),
            // BrowsingOrigin rejects this witness. None would instead admit
            // the unverified origin for a cache read and report a DNS gap.
            LookupAnswer::NonPublic(ip) => Some(vec![ip]),
        }
    }
}

impl DnsResolver for SystemDnsResolver {
    fn lookup_ips(&self, name: &str, deadline: Instant) -> Option<Vec<IpAddr>> {
        // A retained resolver can outlive the check that created it. Only
        // the caller, not the worker, sees this check's offline scope.
        if crate::policy::check_offline() || Instant::now() >= deadline {
            return None;
        }
        let (reply, response) = mpsc::sync_channel(1);
        self.requests
            .as_ref()?
            .try_send(LookupRequest {
                fqdn: absolute_name(name),
                deadline,
                reply,
            })
            .ok()?;
        let remaining = deadline.checked_duration_since(Instant::now())?;
        response
            .recv_timeout(remaining)
            .ok()?
            .filter(|_| Instant::now() < deadline)
    }
}

impl Drop for SystemDnsResolver {
    fn drop(&mut self) {
        // Disconnecting the bounded channel lets the worker finish without a
        // sentinel. No lookup can remain in flight past its absolute deadline.
        self.requests.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Request-wide DNS accounting. Subject hosts and actual DNS queries have
/// separate caps: generated DNSBL names consume query budget but cannot consume
/// the allowance for attacker-controlled subjects.
pub struct DnsRequestBudget {
    deadline: Instant,
    max_subjects: usize,
    max_queries: usize,
    subjects: HashSet<String>,
    queries: usize,
    cache: HashMap<String, Option<Vec<IpAddr>>>,
}

impl DnsRequestBudget {
    /// Standard daemon DNSBL budget shared across the complete request.
    pub fn dnsbl() -> Self {
        Self::new(
            Instant::now() + MAX_DNSBL_BUDGET,
            MAX_DNSBL_SUBJECTS,
            MAX_DNSBL_QUERIES,
        )
    }

    /// Build a request budget with an existing deadline. Zero limits disable DNS.
    pub fn new(deadline: Instant, max_subjects: usize, max_queries: usize) -> Self {
        Self {
            deadline,
            max_subjects,
            max_queries,
            subjects: HashSet::new(),
            queries: 0,
            cache: HashMap::new(),
        }
    }

    /// Resolve one attacker-controlled subject under the shared request budget.
    /// Repeated subjects use the cached result and do not consume another query.
    pub fn resolve_subject(
        &mut self,
        resolver: &dyn DnsResolver,
        subject: &str,
    ) -> Option<Vec<IpAddr>> {
        let normalized = normalize_dns_name(subject)?;
        if !self.subjects.contains(&normalized) {
            if self.subjects.len() >= self.max_subjects {
                return None;
            }
            self.subjects.insert(normalized.clone());
        }
        self.resolve_query(resolver, &normalized)
    }

    fn resolve_query(&mut self, resolver: &dyn DnsResolver, name: &str) -> Option<Vec<IpAddr>> {
        let normalized = normalize_dns_name(name)?;
        if let Some(cached) = self.cache.get(&normalized) {
            return cached.clone();
        }
        if self.queries >= self.max_queries || Instant::now() >= self.deadline {
            return None;
        }
        self.queries += 1;
        let result = resolver.lookup_ips(&normalized, self.deadline);
        self.cache.insert(normalized, result.clone());
        result
    }
}

fn normalize_dns_name(name: &str) -> Option<String> {
    let normalized = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Backwards-compatible per-call entry point.
pub fn check_dns_blocklist(domain: &str) -> Vec<String> {
    let Ok(resolver) = SystemDnsResolver::new() else {
        return Vec::new();
    };
    let mut budget = DnsRequestBudget::dnsbl();
    check_dns_blocklist_with(domain, &resolver, &mut budget)
}

/// Check one domain while retaining a caller-owned resolver and request budget.
pub fn check_dns_blocklist_with(
    domain: &str,
    resolver: &dyn DnsResolver,
    budget: &mut DnsRequestBudget,
) -> Vec<String> {
    let mut ips: Vec<_> = match budget.resolve_subject(resolver, domain) {
        Some(ips) => ips
            .into_iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .collect(),
        None => return Vec::new(),
    };
    ips.sort();
    ips.dedup();

    let mut matches = Vec::new();
    for ip in ips.iter().take(MAX_DNSBL_ADDRESSES) {
        let reversed = reverse_ipv4(*ip);
        for &(zone, display_name) in DNS_BLOCKLISTS {
            let query = format!("{reversed}.{zone}");
            if budget
                .resolve_query(resolver, &query)
                .is_some_and(|addresses| addresses.iter().any(is_dnsbl_listing))
                && !matches.iter().any(|present| present == display_name)
            {
                matches.push(display_name.to_string());
            }
        }
    }
    matches
}

/// A DNSBL reports a listing with a `127.0.0.0/8` answer, but the zones also
/// answer in band with `127.255.255.0/24` for a query they refused: Spamhaus
/// returns that range for a blocked or rate-limited querier, which is the
/// normal response when the lookup comes from a public resolver. Treating any
/// non-empty answer as a listing turns "we declined your query" into a
/// High-severity blocklist finding against an innocent host.
fn is_dnsbl_listing(address: &IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 127 && !(octets[1] == 255 && octets[2] == 255)
        }
        // No zone in DNS_BLOCKLISTS publishes AAAA listings; an answer outside
        // the documented response space is not evidence of one.
        IpAddr::V6(_) => false,
    }
}

fn reverse_ipv4(ip: std::net::Ipv4Addr) -> String {
    let octets = ip.octets();
    format!("{}.{}.{}.{}", octets[3], octets[2], octets[1], octets[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeResolver {
        answers: HashMap<String, Option<Vec<IpAddr>>>,
        calls: Mutex<Vec<(String, Instant)>>,
    }

    impl FakeResolver {
        fn with_answer(mut self, name: &str, answers: Vec<IpAddr>) -> Self {
            self.answers.insert(name.to_string(), Some(answers));
            self
        }

        fn calls(&self) -> Vec<(String, Instant)> {
            self.calls.lock().expect("calls lock").clone()
        }
    }

    impl DnsResolver for FakeResolver {
        fn lookup_ips(&self, name: &str, deadline: Instant) -> Option<Vec<IpAddr>> {
            self.calls
                .lock()
                .expect("calls lock")
                .push((name.to_string(), deadline));
            self.answers.get(name).cloned().flatten()
        }
    }

    // Never consult the machine's hosts file or upstream servers, even if an
    // unexpected name is requested. A search suffix makes relative queries visible.
    fn no_upstream_lookup(dual_stack: bool) -> Result<SystemLookup, String> {
        use hickory_resolver::config::ResolverConfig;

        let search = vec!["search.test.".parse().unwrap()];
        let config = ResolverConfig::from_parts(None, search, vec![]);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        builder.options_mut().use_hosts_file = ResolveHosts::Never;
        SystemLookup::build(builder, dual_stack)
    }

    fn hosts_lookup(
        data: &str,
        dual_stack: bool,
    ) -> impl FnOnce() -> Result<SystemLookup, String> + Send + 'static {
        let mut hosts = Hosts::default();
        hosts.read_hosts_conf(data.as_bytes()).unwrap();
        move || {
            let mut lookup = no_upstream_lookup(dual_stack)?;
            if dual_stack {
                lookup.classification_hosts = Some(hosts);
            } else {
                lookup.resolver.set_hosts(Arc::new(hosts));
            }
            Ok(lookup)
        }
    }

    fn classification_resolvers(data: &str) -> (AsyncSystemResolver, SystemDnsResolver) {
        let lookup = hosts_lookup(data, true)().unwrap();
        let provider = AsyncSystemResolver(LookupSource::System(Arc::new(lookup)));
        let worker = SystemDnsResolver::spawn(hosts_lookup(data, true)).unwrap();
        (provider, worker)
    }

    fn hosts_resolver(data: &str) -> SystemDnsResolver {
        SystemDnsResolver::spawn(hosts_lookup(data, false)).unwrap()
    }

    fn assert_system_dns_disabled() {
        assert!(matches!(SystemDnsResolver::new(), Err(error) if error.contains("offline")));
        assert!(
            matches!(SystemDnsResolver::for_classification(), Err(error) if error.contains("offline"))
        );
        assert!(
            matches!(AsyncSystemResolver::for_classification(), Err(error) if error.contains("offline"))
        );
    }

    #[test]
    fn offline_mode_refuses_system_dns() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.set_env("TIRITH_OFFLINE", " yes ");
        assert_system_dns_disabled();
    }

    #[test]
    fn online_check_overrides_offline_daemon_only_for_its_scope() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.set_env("TIRITH_OFFLINE", "1");
        crate::policy::with_check_offline(false, || {
            require_online().unwrap();
            let resolver = hosts_resolver("192.0.2.10 host.example\n");
            let lookup =
                || resolver.lookup_ips("host.example", Instant::now() + Duration::from_secs(5));
            let expected = ["192.0.2.10".parse::<IpAddr>().unwrap()];
            assert_eq!(lookup().unwrap(), expected);
            // A concurrent unscoped caller must still observe the process default.
            std::thread::spawn(assert_system_dns_disabled)
                .join()
                .unwrap();
            crate::policy::with_check_offline(true, || {
                assert_system_dns_disabled();
                assert!(lookup().is_none());
            });
            require_online().unwrap();
            assert_eq!(lookup().unwrap(), expected);
        });
        assert_system_dns_disabled();
    }

    #[test]
    fn offline_check_blocks_dns_on_online_daemon_and_restores_default() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_OFFLINE");
        require_online().unwrap();
        crate::policy::with_check_offline(true, || {
            assert_system_dns_disabled();
            crate::policy::with_check_offline(false, assert_system_dns_disabled);
        });
        require_online().unwrap();
    }

    #[test]
    fn retained_resolver_refuses_dispatch_only_inside_offline_check() {
        let mut resolver = hosts_resolver(
            "192.0.2.10 host.example\n\
             127.0.0.2 10.2.0.192.zen.spamhaus.org\n",
        );
        let check = |dns: &SystemDnsResolver| {
            check_dns_blocklist_with("host.example", dns, &mut DnsRequestBudget::dnsbl())
        };
        assert_eq!(check(&resolver), ["Spamhaus ZEN"]);
        crate::policy::with_check_offline(true, || {
            // Observe the queue itself: dropping a reply after dispatch
            // would also return no listings, but would leak the query.
            let (probe, requests) = mpsc::sync_channel(1);
            let online = resolver.requests.replace(probe).unwrap();
            let mut budget = DnsRequestBudget::new(Instant::now() + Duration::from_secs(1), 1, 4);
            assert!(check_dns_blocklist_with("host.example", &resolver, &mut budget).is_empty());
            assert!(matches!(
                requests.try_recv(),
                Err(mpsc::TryRecvError::Empty)
            ));
            resolver.requests = Some(online);
        });
        assert_eq!(check(&resolver), ["Spamhaus ZEN"]);
    }

    #[tokio::test]
    async fn worker_uses_absolute_names_and_preserves_mixed_answers() {
        let resolver = hosts_resolver(
            "93.184.216.34 host mixed.test\n\
             2001:abcd::1 host private.test\n\
             10.0.0.7 host.search.test private.test\n\
             ::1 host.search.test mixed.test\n",
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let public = resolver.lookup_ips("host", deadline).unwrap();
        assert!(crate::url_validate::validate_resolved_destination("host", &public, None).is_ok());

        for (host, local) in [("mixed.test.", "::1"), ("private.test", "10.0.0.7")] {
            let ips = resolver.lookup_ips(host, deadline).unwrap();
            assert_eq!(ips.len(), 2);
            assert!(ips.contains(&local.parse().unwrap()));
            assert!(crate::url_validate::validate_resolved_destination(host, &ips, None).is_err());
        }
    }

    #[test]
    fn dnsbl_large_answer_retains_first_listing() {
        use std::fmt::Write;

        // Put .8 last in the 32-address prefix and .0 just outside it. Only
        // sorting after staging and sampling exactly eight reaches .8 but
        // neither .0 nor .9. The refusal on .1 must not count as a listing.
        let mut addresses = String::new();
        for n in (1..=32).filter(|&n| n != 8) {
            writeln!(addresses, "192.0.2.{n} large.test").unwrap();
        }
        addresses.push_str("192.0.2.8 large.test\n192.0.2.0 large.test\n");
        for (listings, expected) in [
            (
                "127.0.0.2 1.2.0.192.zen.spamhaus.org\n\
                 127.0.0.2 8.2.0.192.bl.spamcop.net\n",
                &["Spamhaus ZEN", "SpamCop"][..],
            ),
            (
                "127.0.0.2 8.2.0.192.zen.spamhaus.org\n\
                 127.0.0.2 0.2.0.192.bl.spamcop.net 9.2.0.192.bl.spamcop.net\n\
                 127.255.255.254 1.2.0.192.bl.spamcop.net\n",
                &["Spamhaus ZEN"][..],
            ),
        ] {
            let resolver = hosts_resolver(&format!("{addresses}{listings}"));
            let mut budget = DnsRequestBudget::dnsbl();
            assert_eq!(
                check_dns_blocklist_with("large.test", &resolver, &mut budget),
                expected
            );
        }
    }

    #[tokio::test]
    async fn oversized_answer_never_exposes_a_public_prefix() {
        use std::fmt::Write;

        let names = "full.test overflow.test overflow-v6.test";
        let mut hosts = format!("2001:abcd::1 {names}\n");
        for n in 1..MAX_RESOLVED_ADDRESSES {
            writeln!(hosts, "93.184.216.{n} {names}").unwrap();
        }
        // Classification reads A then AAAA. The rooted private AAAA must not
        // disappear just beyond a full public prefix from undotted entries.
        hosts.push_str("127.0.0.1 overflow.test\n::1 overflow-v6.test.\n");
        let deadline = Instant::now() + Duration::from_secs(5);
        let (provider, worker) = classification_resolvers(&hosts);
        let full = provider.lookup_ips("full.test.").await.unwrap();
        assert_eq!(full.len(), MAX_RESOLVED_ADDRESSES);
        assert_eq!(worker.lookup_ips("full.test", deadline).unwrap(), full);
        for name in ["overflow.test", "overflow-v6.test."] {
            assert_eq!(
                provider.lookup_ips(name).await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert!(worker.lookup_ips(name, deadline).is_none());
        }
    }

    #[tokio::test]
    async fn classification_respects_disabled_hosts_and_rejects_search_aliases() {
        let disabled = no_upstream_lookup(true).unwrap();
        assert_eq!(
            disabled.resolver.options().use_hosts_file,
            hickory_resolver::config::ResolveHosts::Never
        );
        assert!(disabled.lookup_fqdn("host.").await.is_err());

        let (provider, worker) = classification_resolvers(
            "93.184.216.34 host\n\
             2001:abcd::1 host\n\
             10.0.0.7 host.search.test alias.search.test\n\
             ::1 host.search.test alias.search.test\n",
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let expected: [IpAddr; 2] = ["93.184.216.34", "2001:abcd::1"].map(|ip| ip.parse().unwrap());
        for name in ["host", "host."] {
            assert_eq!(provider.lookup_ips(name).await.unwrap(), expected);
            assert_eq!(worker.lookup_ips(name, deadline).unwrap(), expected);
        }
        for name in ["alias", r"h\ost", "host\\"] {
            assert!(provider.lookup_ips(name).await.is_err());
            assert!(worker.lookup_ips(name, deadline).is_none());
        }
    }

    #[tokio::test]
    async fn classification_keeps_both_families_and_refuses_partial_success() {
        let data = "93.184.216.34 public.test mixed.test v4-only.test rooted.test.\n\
                    2001:abcd::1 public.test v6-only.test rooted.test.\n\
                    ::1 mixed.test\n\
                    93.184.216.34 conflict.test.\n\
                    2001:abcd::1 conflict.test.\n\
                    10.0.0.7 conflict.test\n";
        let (provider, worker) = classification_resolvers(data);
        let deadline = Instant::now() + Duration::from_secs(5);
        for (name, v6, allowed) in [
            ("public.test", "2001:abcd::1", true),
            ("rooted.test", "2001:abcd::1", true),
            ("rooted.test.", "2001:abcd::1", true),
            ("mixed.test.", "::1", false),
        ] {
            let expected: [IpAddr; 2] = ["93.184.216.34".parse().unwrap(), v6.parse().unwrap()];
            let ips = provider.lookup_ips(name).await.unwrap();
            assert_eq!(ips, expected);
            assert_eq!(worker.lookup_ips(name, deadline).unwrap(), expected);
            assert_eq!(
                crate::url_validate::validate_resolved_destination(name, &ips, None).is_ok(),
                allowed
            );
        }
        // Both spellings feed one RRset. A public rooted entry cannot shadow
        // a private address under the undotted spelling of the same name.
        let expected: [IpAddr; 3] =
            ["93.184.216.34", "10.0.0.7", "2001:abcd::1"].map(|ip| ip.parse().unwrap());
        for name in ["conflict.test", "conflict.test."] {
            let ips = provider.lookup_ips(name).await.unwrap();
            assert_eq!(ips, expected);
            assert_eq!(worker.lookup_ips(name, deadline).unwrap(), expected);
            assert!(crate::url_validate::validate_resolved_destination(name, &ips, None).is_err());
        }
        // With no upstreams, a missing hosts entry is a lookup failure, not
        // authoritative evidence of an absent address family.
        for name in ["v4-only.test", "v6-only.test"] {
            assert!(provider.lookup_ips(name).await.is_err());
            assert!(worker.lookup_ips(name, deadline).is_none());
        }
    }

    #[tokio::test]
    async fn single_non_public_hosts_family_excludes_without_dns() {
        let data = "10.0.0.7 private-v4.test\n::1 private-v6.test.\n";
        let (provider, worker) = classification_resolvers(data);
        let mut hosts = Hosts::default();
        hosts.read_hosts_conf(data.as_bytes()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        for (name, address) in [
            ("private-v4.test.", "10.0.0.7"),
            ("private-v6.test.", "::1"),
        ] {
            let address: IpAddr = address.parse().unwrap();
            let answer = classification_answer(&hosts, name, |_, _| async {
                panic!("a private hosts entry must not trigger an upstream query")
            })
            .await
            .unwrap();
            assert!(matches!(answer, LookupAnswer::NonPublic(ip) if ip == address));
            assert_eq!(worker.lookup_ips(name, deadline).unwrap(), [address]);
            assert_eq!(
                provider.lookup_ips(name).await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[tokio::test]
    async fn failed_or_pending_family_cannot_erase_non_public_evidence() {
        use hickory_resolver::net::NoRecords;

        let hosts = Hosts::default();
        for (kind, address) in [(RecordType::A, "10.0.0.7"), (RecordType::AAAA, "::1")] {
            let address: IpAddr = address.parse().unwrap();
            for pending in [false, true] {
                let lookup = |name, family| async move {
                    let query = Query::query(name, family);
                    if family == kind {
                        tokio::task::yield_now().await;
                        Ok(Lookup::from_rdata(query, address.into()))
                    } else if pending {
                        std::future::pending().await
                    } else {
                        Err(NoRecords::new(query, ResponseCode::NXDomain).into())
                    }
                };
                let answer = tokio::time::timeout(
                    Duration::from_secs(1),
                    classification_answer(&hosts, "private.test.", lookup),
                )
                .await
                .expect("classification waited on an irrelevant family")
                .unwrap();
                assert!(matches!(answer, LookupAnswer::NonPublic(ip) if ip == address));
            }
        }

        let public: IpAddr = "93.184.216.34".parse().unwrap();
        let answer = classification_answer(&hosts, "public.test.", |name, kind| async move {
            if kind == RecordType::A {
                Ok(Lookup::from_rdata(Query::query(name, kind), public.into()))
            } else {
                Err(NetError::Timeout)
            }
        })
        .await;
        assert!(
            answer.is_err(),
            "partial public evidence must stay incomplete"
        );
    }

    #[test]
    fn classification_accepts_nodata_but_not_incomplete_family_errors() {
        use hickory_resolver::net::{ForwardNSData, NoRecords};
        use hickory_resolver::proto::rr::{
            rdata::{NS, SOA},
            RData, Record,
        };

        let name = Name::from_ascii("provider.test.").unwrap();
        let empty = |code, soa: bool, ns: bool| -> NetError {
            let mut missing = NoRecords::new(Query::query(name.clone(), RecordType::AAAA), code);
            missing.soa = soa.then(|| {
                let soa = SOA::new(name.clone(), name.clone(), 1, 60, 60, 60, 60);
                Box::new(Record::from_rdata(name.clone(), 60, soa))
            });
            missing.ns = ns.then(|| {
                Arc::from([ForwardNSData {
                    ns: Record::from_rdata(name.clone(), 60, RData::NS(NS(name.clone()))),
                    glue: Arc::from([]),
                }])
            });
            missing.into()
        };
        for ns in [false, true] {
            let nodata = empty(ResponseCode::NoError, true, ns);
            assert!(family_answer(Err(nodata)).unwrap().is_none());
        }
        // An empty answer without an SOA proves nothing: a forwarder may have
        // dropped the records, and a referral only names another server.
        for error in [
            empty(ResponseCode::NoError, false, false),
            empty(ResponseCode::NoError, false, true),
            empty(ResponseCode::NXDomain, true, false),
            empty(ResponseCode::Refused, false, false),
            NetError::Truncated,
            NetError::Timeout,
        ] {
            let shown = error.to_string();
            assert!(family_answer(Err(error)).is_err(), "{shown}");
        }
        // A reply that holds only another record type is not an address answer.
        let other = Lookup::from_rdata(
            Query::query(name.clone(), RecordType::AAAA),
            RData::NS(NS(name.clone())),
        );
        assert!(family_answer(Ok(other)).is_err());
    }

    #[tokio::test]
    async fn deadline_drops_pending_lookup() {
        let mut hosts = Hosts::default();
        hosts
            .read_hosts_conf("93.184.216.34 pending.test\n".as_bytes())
            .unwrap();
        let (sender, receiver) = mpsc::channel::<()>();
        let lookup = classification_answer(&hosts, "pending.test.", move |_, kind| {
            assert_eq!(kind, RecordType::AAAA);
            let pending = sender.clone();
            async move {
                let _in_flight = pending;
                std::future::pending().await
            }
        });
        let deadline = Instant::now() + Duration::from_millis(5);
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            SystemDnsResolver::bounded_lookup(deadline, lookup),
        )
        .await
        .expect("lookup outlived its deadline");
        assert!(
            result.is_none(),
            "a timeout cannot certify the public A record"
        );
        assert_eq!(receiver.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    }

    #[test]
    fn reverse_ipv4_is_typed_and_infallible() {
        assert_eq!(
            reverse_ipv4(std::net::Ipv4Addr::new(192, 168, 1, 100)),
            "100.1.168.192"
        );
    }

    #[test]
    fn expired_budget_performs_zero_resolver_calls() {
        let resolver = FakeResolver::default();
        let mut budget = DnsRequestBudget::new(Instant::now(), 4, 4);
        assert!(budget
            .resolve_subject(&resolver, "attacker.example")
            .is_none());
        assert!(resolver.calls().is_empty());
    }

    #[test]
    fn a_reserved_dnsbl_answer_is_not_read_as_a_listing() {
        // Spamhaus answers `127.255.255.x` when it refuses the query — a blocked
        // or rate-limited querier, which is the normal reply when the lookup
        // comes from a public resolver. That must not become a blocklist hit.
        let deadline = Instant::now() + Duration::from_secs(1);
        let refused = FakeResolver::default()
            .with_answer("host.example", vec!["192.0.2.10".parse().unwrap()])
            .with_answer(
                "10.2.0.192.zen.spamhaus.org",
                vec!["127.255.255.254".parse().unwrap()],
            );
        let mut budget = DnsRequestBudget::new(deadline, 4, 8);
        assert!(
            check_dns_blocklist_with("host.example", &refused, &mut budget).is_empty(),
            "an in-band refusal code is not evidence that the host is listed"
        );

        // A real listing code inside 127.0.0.0/8 still reports.
        let listed = FakeResolver::default()
            .with_answer("host.example", vec!["192.0.2.10".parse().unwrap()])
            .with_answer(
                "10.2.0.192.zen.spamhaus.org",
                vec!["127.0.0.2".parse().unwrap()],
            );
        let mut budget = DnsRequestBudget::new(deadline, 4, 8);
        assert_eq!(
            check_dns_blocklist_with("host.example", &listed, &mut budget),
            vec!["Spamhaus ZEN".to_string()]
        );
    }

    #[test]
    fn shared_budget_caps_subjects_and_total_queries() {
        let resolver = FakeResolver::default()
            .with_answer("one.example", vec!["192.0.2.1".parse().unwrap()])
            .with_answer("two.example", vec!["192.0.2.2".parse().unwrap()])
            .with_answer("three.example", vec!["192.0.2.3".parse().unwrap()]);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut budget = DnsRequestBudget::new(deadline, 2, 3);

        let _ = check_dns_blocklist_with("one.example", &resolver, &mut budget);
        let _ = check_dns_blocklist_with("two.example", &resolver, &mut budget);
        let _ = check_dns_blocklist_with("three.example", &resolver, &mut budget);

        let calls = resolver.calls();
        assert_eq!(calls.len(), 3, "one subject plus two DNSBL queries");
        assert!(calls
            .iter()
            .all(|(_, call_deadline)| *call_deadline == deadline));
        assert!(!calls.iter().any(|(name, _)| name == "two.example"));
        assert!(!calls.iter().any(|(name, _)| name == "three.example"));
    }

    #[test]
    fn repeated_subject_uses_cached_dns_result() {
        let resolver = FakeResolver::default()
            .with_answer("repeat.example", vec!["192.0.2.1".parse().unwrap()]);
        let mut budget = DnsRequestBudget::new(Instant::now() + Duration::from_secs(1), 1, 4);

        assert!(budget
            .resolve_subject(&resolver, "REPEAT.example.")
            .is_some());
        assert!(budget
            .resolve_subject(&resolver, "repeat.example")
            .is_some());
        assert_eq!(resolver.calls().len(), 1);
    }
}
