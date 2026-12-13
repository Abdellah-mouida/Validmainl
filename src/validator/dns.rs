use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use hickory_resolver::config::ResolverConfig;
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use hickory_resolver::{Resolver, TokioResolver};

use crate::utils::ValidMailError;
use crate::validator::MxHost;

const MAX_CACHE_ENTRIES: usize = 10_000;
const DEFAULT_POSITIVE_TTL: Duration = Duration::from_secs(300);
const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(60);

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Outcome of an MX DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MxLookupOutcome {
    Records(Vec<MxHost>),
    NoRecords,
    NxDomain,
    TemporaryError(String),
}

/// Outcome of an A/AAAA IP DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpLookupOutcome {
    Found(Vec<IpAddr>),
    NoRecords,
    NxDomain,
    TemporaryError(String),
}

/// Async DNS lookup abstraction allowing real `hickory-resolver` and deterministic mocks.
pub trait DnsLookup: Send + Sync {
    fn lookup_mx<'a>(&'a self, domain: &'a str)
    -> BoxFuture<'a, (MxLookupOutcome, Duration, bool)>;
    fn lookup_ips<'a>(&'a self, host: &'a str) -> BoxFuture<'a, (IpLookupOutcome, Duration, bool)>;
}

/// Production asynchronous DNS resolver backed by `hickory-resolver`.
pub struct HickoryDnsLookup {
    resolver: TokioResolver,
}

impl HickoryDnsLookup {
    /// Initializes a Tokio DNS resolver from system config, falling back to default resolvers.
    pub fn new(timeout: Duration) -> Result<Self, ValidMailError> {
        let mut builder = match Resolver::builder_tokio() {
            Ok(b) => b,
            Err(_) => Resolver::builder_with_config(
                ResolverConfig::default(),
                TokioRuntimeProvider::default(),
            ),
        };
        let opts = builder.options_mut();
        opts.timeout = timeout;
        opts.attempts = 2;
        opts.use_hosts_file = hickory_resolver::config::ResolveHosts::Never;

        let resolver = builder
            .build()
            .map_err(|err| ValidMailError::DnsInit(err.to_string()))?;

        Ok(Self { resolver })
    }
}

fn ensure_fqdn(name: &str) -> String {
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

fn classify_net_error_mx(err: &NetError) -> MxLookupOutcome {
    if err.is_nx_domain() {
        MxLookupOutcome::NxDomain
    } else if err.is_no_records_found() {
        MxLookupOutcome::NoRecords
    } else {
        MxLookupOutcome::TemporaryError(err.to_string())
    }
}

fn classify_net_error_ip(err: &NetError) -> IpLookupOutcome {
    if err.is_nx_domain() {
        IpLookupOutcome::NxDomain
    } else if err.is_no_records_found() {
        IpLookupOutcome::NoRecords
    } else {
        IpLookupOutcome::TemporaryError(err.to_string())
    }
}

impl DnsLookup for HickoryDnsLookup {
    fn lookup_mx<'a>(
        &'a self,
        domain: &'a str,
    ) -> BoxFuture<'a, (MxLookupOutcome, Duration, bool)> {
        Box::pin(async move {
            let fqdn = ensure_fqdn(domain);
            match self.resolver.mx_lookup(fqdn).await {
                Ok(lookup) => {
                    let ttl = lookup
                        .valid_until()
                        .saturating_duration_since(Instant::now())
                        .clamp(Duration::from_secs(30), Duration::from_secs(3600));
                    let mut hosts = Vec::new();
                    for rdata in lookup.answers().iter().map(|r| &r.data) {
                        if let RData::MX(mx) = rdata {
                            let exchange = if mx.exchange.is_root() {
                                ".".to_string()
                            } else {
                                mx.exchange
                                    .to_utf8()
                                    .trim_end_matches('.')
                                    .to_ascii_lowercase()
                            };
                            hosts.push(MxHost {
                                priority: mx.preference,
                                exchange,
                            });
                        }
                    }
                    if hosts.is_empty() {
                        (MxLookupOutcome::NoRecords, DEFAULT_NEGATIVE_TTL, false)
                    } else {
                        (MxLookupOutcome::Records(hosts), ttl, false)
                    }
                }
                Err(err) => {
                    let outcome = classify_net_error_mx(&err);
                    (outcome, DEFAULT_NEGATIVE_TTL, false)
                }
            }
        })
    }

    fn lookup_ips<'a>(&'a self, host: &'a str) -> BoxFuture<'a, (IpLookupOutcome, Duration, bool)> {
        Box::pin(async move {
            let fqdn = ensure_fqdn(host);
            match self.resolver.lookup_ip(fqdn).await {
                Ok(lookup) => {
                    let ttl = lookup
                        .valid_until()
                        .saturating_duration_since(Instant::now())
                        .clamp(Duration::from_secs(30), Duration::from_secs(3600));
                    let ips: Vec<IpAddr> = lookup.iter().collect();
                    if ips.is_empty() {
                        (IpLookupOutcome::NoRecords, DEFAULT_NEGATIVE_TTL, false)
                    } else {
                        (IpLookupOutcome::Found(ips), ttl, false)
                    }
                }
                Err(err) => {
                    let outcome = classify_net_error_ip(&err);
                    (outcome, DEFAULT_NEGATIVE_TTL, false)
                }
            }
        })
    }
}

#[derive(Clone)]
struct CacheEntry<T> {
    value: T,
    expires_at: Instant,
}

/// Bounded TTL cache around any `DnsLookup` implementation.
pub struct CachedDnsLookup {
    inner: Arc<dyn DnsLookup>,
    mx_cache: RwLock<HashMap<String, CacheEntry<MxLookupOutcome>>>,
    ip_cache: RwLock<HashMap<String, CacheEntry<IpLookupOutcome>>>,
    max_entries: usize,
}

impl CachedDnsLookup {
    pub fn new(inner: Arc<dyn DnsLookup>) -> Self {
        Self::with_capacity(inner, MAX_CACHE_ENTRIES)
    }

    pub fn with_capacity(inner: Arc<dyn DnsLookup>, max_entries: usize) -> Self {
        Self {
            inner,
            mx_cache: RwLock::new(HashMap::new()),
            ip_cache: RwLock::new(HashMap::new()),
            max_entries: max_entries.max(16),
        }
    }

    fn get_cached<T: Clone>(
        cache: &RwLock<HashMap<String, CacheEntry<T>>>,
        key: &str,
    ) -> Option<T> {
        let now = Instant::now();
        let guard = cache.read().ok()?;
        guard.get(key).and_then(|entry| {
            if entry.expires_at > now {
                Some(entry.value.clone())
            } else {
                None
            }
        })
    }

    fn put_cached<T>(
        cache: &RwLock<HashMap<String, CacheEntry<T>>>,
        key: String,
        value: T,
        ttl: Duration,
        max_entries: usize,
    ) {
        if ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let Ok(mut guard) = cache.write() else {
            return;
        };
        if guard.len() >= max_entries {
            guard.retain(|_, entry| entry.expires_at > now);
            if guard.len() >= max_entries {
                // Evict ~10% arbitrarily when still full to keep memory strictly bounded.
                let to_remove = (max_entries / 10).max(1);
                let keys: Vec<String> = guard.keys().take(to_remove).cloned().collect();
                for k in keys {
                    guard.remove(&k);
                }
            }
        }
        guard.insert(
            key,
            CacheEntry {
                value,
                expires_at: now + ttl,
            },
        );
    }
}

impl DnsLookup for CachedDnsLookup {
    fn lookup_mx<'a>(
        &'a self,
        domain: &'a str,
    ) -> BoxFuture<'a, (MxLookupOutcome, Duration, bool)> {
        Box::pin(async move {
            let key = domain.to_ascii_lowercase();
            if let Some(cached) = Self::get_cached(&self.mx_cache, &key) {
                return (cached, DEFAULT_POSITIVE_TTL, true);
            }
            let (outcome, ttl, _) = self.inner.lookup_mx(&key).await;
            // Do not cache transient network/DNS timeouts.
            if !matches!(outcome, MxLookupOutcome::TemporaryError(_)) {
                Self::put_cached(&self.mx_cache, key, outcome.clone(), ttl, self.max_entries);
            }
            (outcome, ttl, false)
        })
    }

    fn lookup_ips<'a>(&'a self, host: &'a str) -> BoxFuture<'a, (IpLookupOutcome, Duration, bool)> {
        Box::pin(async move {
            let key = host.to_ascii_lowercase();
            if let Some(cached) = Self::get_cached(&self.ip_cache, &key) {
                return (cached, DEFAULT_POSITIVE_TTL, true);
            }
            let (outcome, ttl, _) = self.inner.lookup_ips(&key).await;
            if !matches!(outcome, IpLookupOutcome::TemporaryError(_)) {
                Self::put_cached(&self.ip_cache, key, outcome.clone(), ttl, self.max_entries);
            }
            (outcome, ttl, false)
        })
    }
}

/// Deterministic in-memory DNS mock for tests and benchmarks.
#[derive(Default)]
pub struct MockDnsLookup {
    mx_records: RwLock<HashMap<String, MxLookupOutcome>>,
    ip_records: RwLock<HashMap<String, IpLookupOutcome>>,
    mx_queries: std::sync::atomic::AtomicUsize,
}

impl MockDnsLookup {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_mx(&self, domain: &str, outcome: MxLookupOutcome) {
        if let Ok(mut guard) = self.mx_records.write() {
            guard.insert(domain.to_ascii_lowercase(), outcome);
        }
    }

    pub fn insert_ips(&self, host: &str, outcome: IpLookupOutcome) {
        if let Ok(mut guard) = self.ip_records.write() {
            guard.insert(host.to_ascii_lowercase(), outcome);
        }
    }

    pub fn mx_query_count(&self) -> usize {
        self.mx_queries.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl DnsLookup for MockDnsLookup {
    fn lookup_mx<'a>(
        &'a self,
        domain: &'a str,
    ) -> BoxFuture<'a, (MxLookupOutcome, Duration, bool)> {
        Box::pin(async move {
            self.mx_queries
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let outcome = self
                .mx_records
                .read()
                .ok()
                .and_then(|g| g.get(&domain.to_ascii_lowercase()).cloned())
                .unwrap_or(MxLookupOutcome::NxDomain);
            (outcome, DEFAULT_POSITIVE_TTL, false)
        })
    }

    fn lookup_ips<'a>(&'a self, host: &'a str) -> BoxFuture<'a, (IpLookupOutcome, Duration, bool)> {
        Box::pin(async move {
            let outcome = self
                .ip_records
                .read()
                .ok()
                .and_then(|g| g.get(&host.to_ascii_lowercase()).cloned())
                .unwrap_or(IpLookupOutcome::NoRecords);
            (outcome, DEFAULT_POSITIVE_TTL, false)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[tokio::test]
    async fn cached_dns_avoids_duplicate_lookups_and_skips_temp_errors() {
        let mock = Arc::new(MockDnsLookup::new());
        mock.insert_mx(
            "gmail.com",
            MxLookupOutcome::Records(vec![MxHost {
                priority: 5,
                exchange: "gmail-smtp-in.l.google.com".to_string(),
            }]),
        );
        mock.insert_mx(
            "flaky.example",
            MxLookupOutcome::TemporaryError("timeout".to_string()),
        );
        mock.insert_ips(
            "gmail-smtp-in.l.google.com",
            IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::new(142, 250, 1, 26))]),
        );

        let cached = CachedDnsLookup::new(mock.clone());

        let (_, _, hit1) = cached.lookup_mx("gmail.com").await;
        let (_, _, hit2) = cached.lookup_mx("GMAIL.COM").await;
        assert!(!hit1);
        assert!(hit2);
        assert_eq!(mock.mx_query_count(), 1);

        // Temporary errors must not be cached.
        let (_, _, hit_temp1) = cached.lookup_mx("flaky.example").await;
        let (_, _, hit_temp2) = cached.lookup_mx("flaky.example").await;
        assert!(!hit_temp1);
        assert!(!hit_temp2);
        assert_eq!(mock.mx_query_count(), 3);
    }
}
