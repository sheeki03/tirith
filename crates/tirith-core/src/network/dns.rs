use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::IpAddr;
#[cfg(test)]
use std::pin::Pin;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

#[cfg(any(unix, target_os = "windows", test))]
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::{
    caching_client::CachingClient,
    config::LookupIpStrategy,
    error::{ResolveError, ResolveErrorKind},
    lookup::Lookup,
    lookup_ip::{LookupIp, LookupIpFuture},
    name_server::{NameServerPool, TokioConnectionProvider},
    proto::{
        error::ProtoError,
        op::{Message, MessageType, OpCode, Query, ResponseCode},
        rr::{Name, RecordType},
        xfer::{
            DnsHandle, DnsRequest, DnsRequestOptions, DnsResponse, DnsResponseStream, FirstAnswer,
            RetryDnsHandle,
        },
    },
    Hosts, IntoName, TokioAsyncResolver,
};

/// Known DNS-based blocklists for threat intelligence.
const DNS_BLOCKLISTS: &[(&str, &str)] = &[
    ("zen.spamhaus.org", "Spamhaus ZEN"),
    ("bl.spamcop.net", "SpamCop"),
    ("dnsbl.sorbs.net", "SORBS"),
];

/// One daemon analysis shares this budget across every attacker-controlled host.
const MAX_DNSBL_SUBJECTS: usize = 16;
const MAX_DNSBL_QUERIES: usize = 32;
const MAX_DNSBL_RESULTS: usize = 32;
const MAX_DNSBL_ADDRESSES: usize = 8;
const MAX_DNSBL_BUDGET: Duration = Duration::from_secs(8);
const MAX_RESOLVED_ADDRESSES: usize = 32;

fn require_online() -> Result<(), &'static str> {
    if crate::policy::check_offline() {
        Err("DNS lookup disabled by offline mode")
    } else {
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum LookupEvidence {
    Addresses(Vec<IpAddr>),
    // A single address can rule out a destination, never authorize it.
    NonPublic(IpAddr),
}

/// A prefix of an answer is never sufficient for a public-address decision:
/// the first omitted record could be a private address.
fn complete_answer(mut ips: impl Iterator<Item = IpAddr>) -> io::Result<LookupEvidence> {
    let addresses = ips.by_ref().take(MAX_RESOLVED_ADDRESSES).collect();
    if ips.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS answer exceeds the address limit",
        ));
    }
    Ok(LookupEvidence::Addresses(addresses))
}

/// Hickory 0.24 can return the truncated UDP response if TCP fallback fails.
/// Check it *before* the cache strips the header, including on CNAME lookups.
#[derive(Clone)]
struct CompleteResponses(RetryDnsHandle<NameServerPool<TokioConnectionProvider>>);

impl DnsHandle for CompleteResponses {
    type Response = DnsResponseStream;
    type Error = ProtoError;

    fn send<R: Into<DnsRequest>>(&self, request: R) -> Self::Response {
        let request = request.into();
        let Some(query) = request.query().cloned() else {
            return ProtoError::from("missing DNS question").into();
        };
        let response = self.0.send(request).first_answer();
        Box::pin(async move { complete_response(query, response.await) }).into()
    }
}

fn complete_response(
    query: Query,
    result: Result<DnsResponse, ResolveError>,
) -> Result<DnsResponse, ProtoError> {
    let response = match result {
        Ok(response) => response,
        Err(error) => {
            // The pool converts negatives to ResolveError, whereas the protocol
            // stream carries ProtoError. Retain the actual question, RCODE and
            // SOA for Hickory's negative cache. Without an SOA, 0.24 cannot
            // distinguish empty NODATA from a referral: fail the lookup.
            if let ResolveErrorKind::NoRecordsFound {
                query: answered,
                response_code,
                soa: Some(soa),
                negative_ttl: Some(_),
                ..
            } = error.kind()
            {
                if answered.as_ref() == &query
                    && soa.dns_class() == query.query_class()
                    && soa.name().zone_of(query.name())
                {
                    let mut negative = Message::new();
                    negative
                        .set_message_type(MessageType::Response)
                        .set_response_code(*response_code)
                        .add_query(query)
                        .add_name_server(soa.as_ref().clone().into_record_of_rdata());
                    return DnsResponse::from_message(negative);
                }
            }
            return Err(io::Error::from(error).into());
        }
    };

    if response.truncated()
        || response.message_type() != MessageType::Response
        || response.op_code() != OpCode::Query
        || response.response_code() != ResponseCode::NoError
        || response.queries() != std::slice::from_ref(&query)
        || !response.answers().iter().any(|record| {
            record.name() == query.name()
                && record.dns_class() == query.query_class()
                && (record.record_type() == query.query_type()
                    || record.record_type() == RecordType::CNAME)
        })
        || response.answers().iter().any(|record| {
            record.data().is_none()
                || (record.record_type().is_ip_addr()
                    && (record.record_type() != query.query_type()
                        || record.dns_class() != query.query_class()))
        })
    {
        return Err("incomplete DNS response".into());
    }
    Ok(response)
}

// In Hickory 0.24, Name equality ignores the root dot but Hash includes it.
// A single Hosts map can therefore merge two spellings on insertion, before
// we can compare their answers. Partition *aliases*, not lines: a hosts row
// may contain both forms. DNSBL continues to use the system resolver as-is.
#[derive(Default)]
struct ClassificationHosts {
    bare: Hosts,
    rooted: Hosts,
}

#[cfg(any(unix, windows, test))]
impl ClassificationHosts {
    fn from_system() -> Self {
        #[cfg(unix)]
        let file = std::fs::File::open("/etc/hosts");
        #[cfg(windows)]
        let file = {
            let Some(root) = std::env::var_os("SystemRoot") else {
                return Self::default();
            };
            std::fs::File::open(std::path::PathBuf::from(root).join(r"System32\drivers\etc\hosts"))
        };
        #[cfg(not(any(unix, windows)))]
        let file = Ok(io::empty());

        file.and_then(Self::read).unwrap_or_default()
    }

    fn read(input: impl io::Read) -> io::Result<Self> {
        use hickory_resolver::proto::rr::domain::TryParseIp;
        use std::io::BufRead;

        let mut hosts = Self::default();
        for line in io::BufReader::new(input).lines() {
            let line = line?;
            let mut fields = line
                .split('#')
                .next()
                .unwrap_or_default()
                .split_whitespace();
            let Some(address) = fields.next().and_then(|value| value.try_parse_ip()) else {
                continue;
            };
            let kind = address.record_type();
            for alias in fields {
                let Ok(name) = alias.to_lowercase().parse::<Name>() else {
                    continue;
                };
                let map = if name.is_fqdn() {
                    &mut hosts.rooted
                } else {
                    &mut hosts.bare
                };
                let query = Query::query(name.clone(), kind);
                // Retain one excess row so oversized answers still fail, but
                // stop repeatedly copying an already oversized RRset.
                if map
                    .lookup_static_host(&query)
                    .is_some_and(|answer| answer.records().len() > MAX_RESOLVED_ADDRESSES)
                {
                    continue;
                }
                map.insert(name, kind, Lookup::from_rdata(query, address.clone()));
            }
        }
        Ok(hosts)
    }
}

struct ClassificationLookup {
    client: CachingClient<CompleteResponses, ProtoError>,
    options: DnsRequestOptions,
    hosts: Option<ClassificationHosts>,
}

impl ClassificationLookup {
    #[cfg(any(unix, target_os = "windows", test))]
    fn new(config: ResolverConfig, options: ResolverOpts) -> Self {
        let pool = NameServerPool::from_config(
            config.name_servers().to_vec().into(),
            options.clone(),
            TokioConnectionProvider::default(),
        );
        let transport = CompleteResponses(RetryDnsHandle::new(pool, options.attempts));
        let mut request = DnsRequestOptions::default();
        request.recursion_desired = options.recursion_desired;
        request.use_edns = options.edns0;
        Self {
            client: CachingClient::new(
                options.cache_size,
                transport,
                options.preserve_intermediates,
            ),
            options: request,
            hosts: options
                .use_hosts_file
                .then(ClassificationHosts::from_system),
        }
    }

    fn static_answers(&self, name: &Name) -> io::Result<(Option<LookupIp>, Option<LookupIp>)> {
        fn same_addresses(a: &Lookup, b: &Lookup) -> bool {
            // Bound both spellings before comparing. Check both directions:
            // repeated rows must not mask an extra address on either side.
            let subset = |left: &Lookup, right: &Lookup| {
                left.iter().all(|ip| right.iter().any(|other| ip == other))
            };
            a.records().len() <= MAX_RESOLVED_ADDRESSES
                && b.records().len() <= MAX_RESOLVED_ADDRESSES
                && subset(a, b)
                && subset(b, a)
        }

        let Some(hosts) = &self.hosts else {
            return Ok((None, None));
        };

        // The undotted spelling is never handed to the network resolver.
        let mut relative = name.clone();
        relative.set_fqdn(false);
        let mut bare = Query::query(relative, RecordType::A);
        let mut dotted = Query::query(name.clone(), RecordType::A);
        let mut family = |kind| {
            let a = hosts.bare.lookup_static_host(bare.set_query_type(kind));
            let b = hosts.rooted.lookup_static_host(dotted.set_query_type(kind));
            match (a, b) {
                // Count equivalent mappings once, in the bare entry's connect order.
                (Some(a), Some(b)) if !same_addresses(&a, &b) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "conflicting hosts file addresses",
                )),
                (a, b) => Ok(a.or(b).map(LookupIp::from)),
            }
        };
        Ok((family(RecordType::A)?, family(RecordType::AAAA)?))
    }

    async fn lookup_fqdn(&self, fqdn: &str) -> io::Result<LookupEvidence> {
        let mut name = fqdn.into_name().map_err(io::Error::other)?;
        name.set_fqdn(true);
        let local = self.static_answers(&name)?;
        // A hosts miss is not proof of NODATA. Query only the absolute
        // name, with no second hosts lookup or search candidates.
        let lookup = |name, strategy| async move {
            LookupIpFuture::lookup(
                vec![name],
                strategy,
                self.client.clone(),
                self.options,
                None,
                None,
            )
            .await
        };
        classification_answer(
            local,
            lookup(name.clone(), LookupIpStrategy::Ipv4Only),
            lookup(name, LookupIpStrategy::Ipv6Only),
        )
        .await
    }
}

async fn classification_answer(
    (v4, v6): (Option<LookupIp>, Option<LookupIp>),
    lookup_v4: impl Future<Output = Result<LookupIp, ResolveError>>,
    lookup_v6: impl Future<Output = Result<LookupIp, ResolveError>>,
) -> io::Result<LookupEvidence> {
    fn non_public(answer: &LookupIp) -> Option<IpAddr> {
        answer.iter().take(MAX_RESOLVED_ADDRESSES).find(|ip| {
            crate::url_validate::classify_ip(ip) != crate::url_validate::AddressScope::Global
        })
    }

    // Preserve a complete local answer. If only one family is present,
    // exclude known private origins before polling either network future.
    if let (Some(a), Some(b)) = (&v4, &v6) {
        return complete_answer(a.iter().chain(b.iter()));
    }
    if let Some(ip) = v4.as_ref().or(v6.as_ref()).and_then(non_public) {
        return Ok(LookupEvidence::NonPublic(ip));
    }

    enum Family {
        Addresses(LookupIp),
        NoData,
        Incomplete(io::Error),
    }
    use Family::{Addresses, Incomplete, NoData};

    // A transport failure must wait for the other family: it may still veto
    // the origin. Only a non-public address can cancel the sibling lookup.
    async fn family(
        local: Option<LookupIp>,
        lookup: impl Future<Output = Result<LookupIp, ResolveError>>,
        kind: RecordType,
    ) -> Result<Family, IpAddr> {
        if let Some(answer) = local {
            return Ok(Addresses(answer));
        }
        let answer = match lookup.await {
            Ok(answer) => answer,
            Err(error) => {
                if let ResolveErrorKind::NoRecordsFound {
                    response_code: ResponseCode::NoError,
                    soa: Some(_),
                    negative_ttl: Some(_),
                    ..
                } = error.kind()
                {
                    return Ok(NoData);
                }
                return Ok(Incomplete(io::Error::other(error)));
            }
        };
        let records = answer.as_lookup().records();
        if records.iter().any(|record| record.data().is_none())
            || !records.iter().any(|record| record.record_type() == kind)
        {
            return Ok(Incomplete(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing DNS address record",
            )));
        }
        if let Some(ip) = non_public(&answer) {
            return Err(ip);
        }
        Ok(Addresses(answer))
    }

    match tokio::try_join!(
        family(v4, lookup_v4, RecordType::A),
        family(v6, lookup_v6, RecordType::AAAA),
    ) {
        Err(ip) => Ok(LookupEvidence::NonPublic(ip)),
        Ok((Incomplete(error), _) | (_, Incomplete(error))) => Err(error),
        Ok((NoData, NoData)) => Err(io::Error::new(io::ErrorKind::NotFound, "empty DNS answer")),
        Ok((Addresses(a), Addresses(b))) => complete_answer(a.iter().chain(b.iter())),
        Ok((Addresses(a), NoData) | (NoData, Addresses(a))) => complete_answer(a.iter()),
    }
}

#[cfg(test)]
type LookupFuture = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>>;
#[cfg(test)]
type FixtureLookup = dyn Fn(&str) -> LookupFuture + Send + Sync;

#[derive(Clone)]
enum LookupSource {
    System(Arc<TokioAsyncResolver>),
    Classification(Arc<ClassificationLookup>),
    #[cfg(test)]
    Fixture(Arc<FixtureLookup>),
}

/// Socket-only lookup driven by the caller's runtime and deadline. Neither the
/// HTTP connector nor the synchronous worker needs a blocking libc DNS task.
#[derive(Clone)]
pub(crate) struct AsyncSystemResolver(LookupSource);

impl AsyncSystemResolver {
    #[cfg(any(unix, target_os = "windows"))]
    fn from_system(dual_stack: bool) -> Result<Self, String> {
        let (config, options) = hickory_resolver::system_conf::read_system_conf()
            .map_err(|error| format!("failed to load system DNS config: {error}"))?;
        Ok(Self::from_config(config, options, dual_stack))
    }

    #[cfg(any(unix, target_os = "windows", test))]
    fn from_config(config: ResolverConfig, options: ResolverOpts, dual_stack: bool) -> Self {
        Self(if dual_stack {
            LookupSource::Classification(Arc::new(ClassificationLookup::new(config, options)))
        } else {
            LookupSource::System(Arc::new(TokioAsyncResolver::tokio(config, options)))
        })
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    fn from_system(_dual_stack: bool) -> Result<Self, String> {
        Err("system DNS configuration is unsupported on this platform".to_string())
    }

    pub(crate) fn for_classification() -> Result<Self, String> {
        require_online()?;
        Self::from_system(true)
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
        match self.lookup(name).await? {
            LookupEvidence::Addresses(ips) => Ok(ips),
            LookupEvidence::NonPublic(_) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to connect to a non-public DNS address",
            )),
        }
    }

    async fn lookup(&self, name: &str) -> io::Result<LookupEvidence> {
        require_online()
            .map_err(|reason| io::Error::new(io::ErrorKind::PermissionDenied, reason))?;
        // Suppress search-suffix expansion on every path.
        let fqdn = format!("{}.", name.trim_end_matches('.'));
        match &self.0 {
            LookupSource::System(resolver) => {
                let lookup = resolver
                    .lookup_ip(fqdn.as_str())
                    .await
                    .map_err(io::Error::other)?;
                // DNSBL samples a bounded prefix; it never authorizes a connection.
                Ok(LookupEvidence::Addresses(
                    lookup.iter().take(MAX_DNSBL_RESULTS).collect(),
                ))
            }
            LookupSource::Classification(resolver) => resolver.lookup_fqdn(&fqdn).await,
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
    name: String,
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
    pub fn new() -> Result<Self, String> {
        // Preserve the system lookup strategy for DNSBL queries.
        Self::start(|| AsyncSystemResolver::from_system(false))
    }

    pub(crate) fn for_classification() -> Result<Self, String> {
        Self::start(AsyncSystemResolver::for_classification)
    }

    fn start(create: fn() -> Result<AsyncSystemResolver, String>) -> Result<Self, String> {
        require_online()?;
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
                let created = {
                    let _entered = runtime.enter();
                    create()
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
                    if request.deadline <= Instant::now() {
                        let _ = request.reply.send(None);
                        continue;
                    }
                    let result = runtime.block_on(async {
                        let evidence = tokio::time::timeout_at(
                            request.deadline.into(),
                            resolver.lookup(&request.name),
                        )
                        .await
                        .ok()?
                        .ok()?;
                        // The browsing classifier excludes any non-public
                        // answer. Pass the real veto, never a public prefix.
                        Some(match evidence {
                            LookupEvidence::Addresses(ips) => ips,
                            LookupEvidence::NonPublic(ip) => vec![ip],
                        })
                    });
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
}

impl DnsResolver for SystemDnsResolver {
    fn lookup_ips(&self, name: &str, deadline: Instant) -> Option<Vec<IpAddr>> {
        // The worker does not inherit the caller's thread-local check scope.
        require_online().ok()?;
        let remaining = deadline.checked_duration_since(Instant::now())?;
        if remaining.is_zero() {
            return None;
        }
        let (reply, response) = mpsc::sync_channel(1);
        self.requests
            .as_ref()?
            .try_send(LookupRequest {
                name: name.to_string(),
                deadline,
                reply,
            })
            .ok()?;
        response.recv_timeout(remaining).ok().flatten()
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
            require_online().ok()?;
            if self.subjects.len() >= self.max_subjects {
                return None;
            }
            self.subjects.insert(normalized.clone());
        }
        self.resolve_query(resolver, normalized)
    }

    fn resolve_query(
        &mut self,
        resolver: &dyn DnsResolver,
        normalized: String,
    ) -> Option<Vec<IpAddr>> {
        if let Some(cached) = self.cache.get(&normalized) {
            return cached.clone();
        }
        require_online().ok()?;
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
    if super::offline_env_active() {
        return Vec::new();
    }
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
                .resolve_query(resolver, query)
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

    #[test]
    fn dnsbl_large_answer_retains_first_listing() {
        use std::fmt::Write;

        let resolver = SystemDnsResolver::start(|| {
            let config = ResolverConfig::from_parts(None, vec![], vec![]);
            let mut options = ResolverOpts::default();
            options.use_hosts_file = false;
            options.ip_strategy = LookupIpStrategy::Ipv4Only;
            let mut resolver = AsyncSystemResolver::from_config(config, options, false);
            let LookupSource::System(system) = &mut resolver.0 else {
                unreachable!()
            };

            // The 33rd result sorts first if retained. It and the ninth IPv4
            // address have distinct listings outside the two sampling bounds.
            let mut data = String::new();
            for n in 1..=32 {
                writeln!(data, "192.0.2.{n} large.test.").unwrap();
            }
            data.push_str(
                "192.0.2.0 large.test.\n\
                 127.0.0.2 1.2.0.192.zen.spamhaus.org.\n\
                 127.0.0.2 0.2.0.192.bl.spamcop.net.\n\
                 127.0.0.2 9.2.0.192.dnsbl.sorbs.net.\n",
            );
            let hosts = Hosts::default().read_hosts_conf(data.as_bytes()).unwrap();
            Arc::get_mut(system).unwrap().set_hosts(Some(hosts));
            Ok(resolver)
        })
        .unwrap();
        let mut budget = DnsRequestBudget::dnsbl();
        assert_eq!(
            check_dns_blocklist_with("large.test", &resolver, &mut budget),
            ["Spamhaus ZEN"]
        );
        let retained = budget.resolve_subject(&resolver, "large.test").unwrap();
        assert_eq!(retained.len(), 32);
        assert_eq!(budget.queries, 1 + 8 * DNS_BLOCKLISTS.len());
    }

    #[tokio::test]
    async fn classification_requires_both_families_but_dnsbl_keeps_system_strategy() {
        use std::fmt::Write;

        // No upstream servers and no machine hosts file. A missing family
        // therefore fails immediately, rather than returning NODATA.
        let search = vec!["suffix.test.".parse().unwrap()];
        let config = ResolverConfig::from_parts(None, search, vec![]);
        let mut options = ResolverOpts::default();
        options.use_hosts_file = false;
        options.ip_strategy = LookupIpStrategy::Ipv6Only;
        let dnsbl = AsyncSystemResolver::from_config(config.clone(), options.clone(), false);
        assert_eq!(
            dnsbl.lookup_ips("localhost").await.unwrap(),
            ["::1".parse::<IpAddr>().unwrap()]
        );

        let mut resolver = AsyncSystemResolver::from_config(config, options, true);
        let LookupSource::Classification(lookup) = &mut resolver.0 else {
            unreachable!()
        };
        let mut data = String::from(
            "93.184.216.34 mixed.test only-v4.test overflow.test\n\
             ::1 mixed.test only-v6.test only-v4.test.suffix.test overflow.test\n\
             2001:abcd::1 full.test\n",
        );
        for n in 1..MAX_RESOLVED_ADDRESSES {
            writeln!(data, "93.184.216.{n} full.test overflow.test").unwrap();
        }
        let hosts = ClassificationHosts::read(data.as_bytes()).unwrap();
        Arc::get_mut(lookup).unwrap().hosts = Some(hosts);
        let ips = resolver.lookup_ips("mixed.test.").await.unwrap();
        let expected: [IpAddr; 2] = ["93.184.216.34".parse().unwrap(), "::1".parse().unwrap()];
        assert_eq!(ips, expected);
        assert!(
            crate::url_validate::validate_resolved_destination("mixed.test", &ips, None).is_err()
        );
        let full = resolver.lookup_ips("full.test").await.unwrap();
        assert_eq!(full.len(), MAX_RESOLVED_ADDRESSES);
        assert!(full.contains(&"2001:abcd::1".parse().unwrap()));
        for host in ["only-v4.test", "only-v6.test", "overflow.test"] {
            assert!(resolver.lookup_ips(host).await.is_err());
        }
    }

    #[test]
    fn browsing_excludes_private_hosts_but_keeps_partial_public_unverified() {
        let resolver = SystemDnsResolver::start(|| {
            let config = ResolverConfig::from_parts(None, vec![], vec![]);
            let mut options = ResolverOpts::default();
            options.use_hosts_file = false;
            let mut lookup = ClassificationLookup::new(config, options);
            let data = b"10.0.0.1 private.test.\n::1 local.test\n93.184.216.34 public.test.\n";
            lookup.hosts = Some(ClassificationHosts::read(&data[..]).unwrap());
            Ok(AsyncSystemResolver(LookupSource::Classification(Arc::new(
                lookup,
            ))))
        })
        .unwrap();
        let mut budget = DnsRequestBudget::new(Instant::now() + Duration::from_secs(2), 3, 3);
        for (host, ip) in [("private.test", "10.0.0.1"), ("local.test.", "::1")] {
            assert_eq!(
                budget.resolve_subject(&resolver, host),
                Some(vec![ip.parse::<IpAddr>().unwrap()])
            );
        }
        assert_eq!(budget.resolve_subject(&resolver, "public.test"), None);
    }

    #[tokio::test]
    async fn classification_checks_both_hosts_spellings_per_family() {
        let config = ResolverConfig::from_parts(None, vec![], vec![]);
        let mut options = ResolverOpts::default();
        options.use_hosts_file = false;
        let mut lookup = ClassificationLookup::new(config, options);
        assert!(lookup.hosts.is_none());

        let mut data = String::from(
            "93.184.216.34 Bare.test Dot.test. split.test reverse.test. same.test same.test.\n\
             2001:abcd::1 bare.test dot.test. split.test. reverse.test same.test same.test.\n\
             93.184.216.35 ordered.test\n\
             93.184.216.34 ordered.test ordered.test. over.test\n\
             93.184.216.35 ordered.test.\n\
             2001:abcd::1 ordered.test ordered.test. over.test over.test.\n\
             93.184.216.34 v4.test v4.test. v6.test\n\
             2001:abcd::1 v4.test. v6.test v6.test.\n\
             10.0.0.1 V4.test\n\
             ::1 V6.test.\n\
             93.184.216.34 Duplicate.test. duplicate.test # not-an-alias.test\n\
             10.0.0.1 duplicate.test.\n\
             93.184.216.34 duplicate.test\n\
             2001:abcd::1 duplicate.test.\n",
        );
        for _ in 0..=MAX_RESOLVED_ADDRESSES {
            data.push_str("93.184.216.34 over.test.\n");
        }
        lookup.hosts = Some(ClassificationHosts::read(data.as_bytes()).unwrap());
        assert!(matches!(
            lookup.static_answers(&Name::from_ascii("not-an-alias.test.").unwrap()),
            Ok((None, None))
        ));
        let resolver = AsyncSystemResolver(LookupSource::Classification(Arc::new(lookup)));
        let expected: [IpAddr; 2] = [
            "93.184.216.34".parse().unwrap(),
            "2001:abcd::1".parse().unwrap(),
        ];
        for host in [
            "BARE.test.",
            "dot.TEST",
            "Split.test",
            "reverse.test.",
            "same.test",
        ] {
            assert_eq!(resolver.lookup_ips(host).await.unwrap(), expected, "{host}");
        }
        assert_eq!(
            resolver.lookup_ips("ordered.test.").await.unwrap(),
            [IpAddr::from([93, 184, 216, 35]), expected[0], expected[1]]
        );
        for host in [
            "v4.test.",
            "v6.test",
            "over.test",
            "duplicate.test",
            "DUPLICATE.test.",
        ] {
            let result = resolver.lookup_ips(host).await;
            assert_eq!(
                result.as_ref().err().map(io::Error::kind),
                Some(io::ErrorKind::InvalidData),
                "{host}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn static_answers_only_query_missing_public_families() {
        use std::future::ready;

        let mut options = ResolverOpts::default();
        options.use_hosts_file = false;
        let mut lookup =
            ClassificationLookup::new(ResolverConfig::from_parts(None, vec![], vec![]), options);
        lookup.hosts = Some(
            ClassificationHosts::read(&b"93.184.216.34 host.test\n2001:abcd::1 host.test.\n"[..])
                .unwrap(),
        );
        let (v4, v6) = lookup
            .static_answers(&Name::from_ascii("host.test.").unwrap())
            .unwrap();
        let expected = LookupEvidence::Addresses(vec![
            "93.184.216.34".parse().unwrap(),
            "2001:abcd::1".parse().unwrap(),
        ]);
        let no_query = || async { panic!("queried a family already supplied by the hosts file") };
        assert_eq!(
            classification_answer((v4.clone(), v6.clone()), no_query(), no_query())
                .await
                .unwrap(),
            expected
        );
        let (v4, v6) = (v4.unwrap(), v6.unwrap());
        assert_eq!(
            classification_answer((Some(v4.clone()), None), no_query(), ready(Ok(v6.clone())))
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            classification_answer((None, Some(v6)), ready(Ok(v4)), no_query())
                .await
                .unwrap(),
            expected
        );
    }

    #[tokio::test]
    async fn classification_accepts_soa_nodata_but_not_partial_failure_or_referral() {
        use hickory_resolver::proto::rr::{
            rdata::{A, NS, SOA},
            Name, RData, Record,
        };
        use std::future::ready;

        let name = Name::from_ascii("provider.test.").unwrap();
        let v4 = LookupIp::from(Lookup::from_rdata(
            Query::query(name.clone(), RecordType::A),
            RData::A(A::new(93, 184, 216, 34)),
        ));
        let v6 = Query::query(name.clone(), RecordType::AAAA);
        let negative = |code, authority: Option<RData>| {
            let mut message = Message::new();
            message
                .set_message_type(MessageType::Response)
                .add_query(v6.clone())
                .set_response_code(code);
            if let Some(data) = authority {
                message.add_name_server(Record::from_rdata(name.clone(), 60, data));
            }
            let reply = DnsResponse::from_message(message).unwrap();
            let pool = ResolveError::from_response(reply, false);
            complete_response(v6.clone(), pool)
                .map_err(ResolveError::from)
                .and_then(|reply| ResolveError::from_response(reply, false))
                .unwrap_err()
        };
        let private = LookupIp::from(Lookup::from_rdata(
            Query::query(name.clone(), RecordType::A),
            RData::A(A::new(10, 0, 0, 1)),
        ));
        let classify = |a, b| classification_answer((None, None), ready(a), ready(b));
        let soa = RData::SOA(SOA::new(name.clone(), name.clone(), 1, 60, 60, 60, 60));
        let nodata = negative(ResponseCode::NoError, Some(soa.clone()));
        assert_eq!(
            classify(Ok(v4.clone()), Err(nodata.clone())).await.unwrap(),
            LookupEvidence::Addresses(vec![IpAddr::from([93, 184, 216, 34])])
        );
        assert_eq!(
            classify(Err(nodata.clone()), Err(nodata))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        for error in [
            negative(ResponseCode::NoError, None),
            negative(ResponseCode::NoError, Some(RData::NS(NS(name.clone())))),
            negative(ResponseCode::NXDomain, Some(soa)),
            negative(ResponseCode::Refused, None),
            ResolveErrorKind::Timeout.into(),
        ] {
            let err = classify(Ok(v4.clone()), Err(error.clone()))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Other);
            assert_eq!(
                classify(Ok(private.clone()), Err(error)).await.unwrap(),
                LookupEvidence::NonPublic(IpAddr::from([10, 0, 0, 1]))
            );
        }
    }

    #[tokio::test]
    async fn private_ipv6_vetoes_before_or_during_an_unanswered_ipv4_lookup() {
        use hickory_resolver::proto::rr::{rdata::AAAA, RData};
        use std::future::{pending, ready};

        let ip = std::net::Ipv6Addr::LOCALHOST;
        let private = LookupIp::from(Lookup::from_rdata(
            Query::query(Name::from_ascii("private.test.").unwrap(), RecordType::AAAA),
            RData::AAAA(AAAA(ip)),
        ));
        let veto = LookupEvidence::NonPublic(IpAddr::V6(ip));
        let local = classification_answer(
            (None, Some(private.clone())),
            async { panic!("a private hosts entry must not trigger an A query") },
            async { panic!("a static AAAA answer is already available") },
        );
        assert_eq!(local.await.unwrap(), veto);

        let remote = classification_answer((None, None), pending(), ready(Ok(private)));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), remote)
                .await
                .expect("a private AAAA answer should cancel the pending A lookup")
                .unwrap(),
            veto
        );
    }

    #[test]
    fn classification_rejects_truncated_or_missing_address_data_before_caching() {
        use hickory_resolver::proto::rr::{rdata::A, Name, RData, Record};

        let name = Name::from_ascii("provider.test.").unwrap();
        let query = Query::query(name.clone(), RecordType::A);
        let address = RData::A(A::new(93, 184, 216, 34));
        let mut message = Message::new();
        message
            .set_message_type(MessageType::Response)
            .add_query(query.clone())
            .add_answer(Record::from_rdata(name.clone(), 60, address));
        let check = |message| {
            let response = DnsResponse::from_message(message).unwrap();
            complete_response(query.clone(), Ok(response))
        };
        assert!(check(message.clone()).is_ok());
        message.set_truncated(true);
        assert!(check(message.clone()).is_err());
        message
            .set_truncated(false)
            .add_answer(Record::with(name, RecordType::A, 60));
        assert!(check(message).is_err());
    }

    #[test]
    fn reverse_ipv4_is_typed_and_infallible() {
        assert_eq!(
            reverse_ipv4(std::net::Ipv4Addr::new(192, 168, 1, 100)),
            "100.1.168.192"
        );
    }

    #[test]
    fn retained_resolver_does_not_dispatch_or_spend_budget_in_an_offline_scope() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let resolver = SystemDnsResolver::start(|| {
            Ok(AsyncSystemResolver::for_test(|host| {
                CALLS.fetch_add(1, Ordering::Relaxed);
                let answers = match host {
                    "host.example." => vec![IpAddr::from([192, 0, 2, 10])],
                    "10.2.0.192.zen.spamhaus.org." => vec![IpAddr::from([127, 0, 0, 2])],
                    _ => Vec::new(),
                };
                std::future::ready(Ok(answers))
            }))
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut budget = DnsRequestBudget::new(deadline, 1, 4);
        crate::policy::with_check_offline(true, || {
            assert!(resolver.lookup_ips("host.example", deadline).is_none());
            assert!(check_dns_blocklist_with("other.example", &resolver, &mut budget).is_empty());
            assert_eq!(CALLS.load(Ordering::Relaxed), 0);
        });
        assert_eq!(
            check_dns_blocklist_with("host.example", &resolver, &mut budget),
            ["Spamhaus ZEN"]
        );
        assert_eq!(CALLS.load(Ordering::Relaxed), 4);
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
