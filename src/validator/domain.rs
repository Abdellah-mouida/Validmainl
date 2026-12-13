use std::time::Duration;

use crate::validator::dns::{DnsLookup, IpLookupOutcome, MxLookupOutcome};
use crate::validator::{DomainReport, DomainStatus, MxHost};

/// Verifies domain existence, MX records (sorted by priority), Null MX, and IP reachability.
pub async fn verify_domain(
    ascii_domain: &str,
    dns: &dyn DnsLookup,
    timeout: Duration,
) -> DomainReport {
    let mx_lookup = tokio::time::timeout(timeout, dns.lookup_mx(ascii_domain)).await;

    let (outcome, from_cache) = match mx_lookup {
        Ok((outcome, _ttl, cached)) => (outcome, cached),
        Err(_) => {
            return DomainReport {
                status: DomainStatus::TemporaryError,
                mx_hosts: Vec::new(),
                resolved_ips: 0,
                from_cache: false,
                detail: "DNS MX query timed out".to_string(),
            };
        }
    };

    match outcome {
        MxLookupOutcome::NxDomain => DomainReport {
            status: DomainStatus::Nonexistent,
            mx_hosts: Vec::new(),
            resolved_ips: 0,
            from_cache,
            detail: "Domain does not exist (NXDOMAIN)".to_string(),
        },
        MxLookupOutcome::TemporaryError(err) => DomainReport {
            status: DomainStatus::TemporaryError,
            mx_hosts: Vec::new(),
            resolved_ips: 0,
            from_cache,
            detail: format!("Temporary DNS failure during MX lookup: {err}"),
        },
        MxLookupOutcome::NoRecords => {
            verify_implicit_mx(ascii_domain, dns, timeout, from_cache).await
        }
        MxLookupOutcome::Records(mut hosts) => {
            // RFC 7505 Null MX: single record with priority 0 and "." exchange.
            let is_null_mx = hosts
                .iter()
                .all(|h| h.priority == 0 && (h.exchange == "." || h.exchange.is_empty()));
            if is_null_mx && !hosts.is_empty() {
                return DomainReport {
                    status: DomainStatus::NullMx,
                    mx_hosts: hosts,
                    resolved_ips: 0,
                    from_cache,
                    detail: "Domain publishes a Null MX record (RFC 7505: accepts no mail)"
                        .to_string(),
                };
            }

            hosts.retain(|h| !h.exchange.is_empty() && h.exchange != ".");
            hosts.sort_by_key(|h| h.priority);

            if hosts.is_empty() {
                return DomainReport {
                    status: DomainStatus::NoMailInfrastructure,
                    mx_hosts: Vec::new(),
                    resolved_ips: 0,
                    from_cache,
                    detail: "MX records contained no usable mail exchangers".to_string(),
                };
            }

            // Confirm at least one top MX exchange resolves to an IP address.
            let mut resolved_ips = 0usize;
            let mut saw_temp_error = false;
            for mx in hosts.iter().take(2) {
                match tokio::time::timeout(timeout, dns.lookup_ips(&mx.exchange)).await {
                    Ok((IpLookupOutcome::Found(ips), _, _)) => {
                        resolved_ips += ips.len();
                        break;
                    }
                    Ok((IpLookupOutcome::TemporaryError(_), _, _)) | Err(_) => {
                        saw_temp_error = true;
                    }
                    Ok((IpLookupOutcome::NoRecords | IpLookupOutcome::NxDomain, _, _)) => {}
                }
            }

            if resolved_ips == 0 {
                if saw_temp_error {
                    return DomainReport {
                        status: DomainStatus::TemporaryError,
                        mx_hosts: hosts,
                        resolved_ips: 0,
                        from_cache,
                        detail: "MX records found, but resolving MX host IP timed out or failed transiently"
                            .to_string(),
                    };
                }
                return DomainReport {
                    status: DomainStatus::NoMailInfrastructure,
                    mx_hosts: hosts,
                    resolved_ips: 0,
                    from_cache,
                    detail: "MX hostnames did not resolve to any A/AAAA addresses".to_string(),
                };
            }

            let primary = &hosts[0];
            DomainReport {
                status: DomainStatus::MxFound,
                detail: format!(
                    "Resolved {} MX record(s); primary {} (prio {})",
                    hosts.len(),
                    primary.exchange,
                    primary.priority
                ),
                mx_hosts: hosts,
                resolved_ips,
                from_cache,
            }
        }
    }
}

async fn verify_implicit_mx(
    ascii_domain: &str,
    dns: &dyn DnsLookup,
    timeout: Duration,
    mx_from_cache: bool,
) -> DomainReport {
    match tokio::time::timeout(timeout, dns.lookup_ips(ascii_domain)).await {
        Ok((IpLookupOutcome::Found(ips), _, ip_cached)) => DomainReport {
            status: DomainStatus::ImplicitMxFallback,
            mx_hosts: vec![MxHost {
                priority: 0,
                exchange: ascii_domain.to_string(),
            }],
            resolved_ips: ips.len(),
            from_cache: mx_from_cache && ip_cached,
            detail: format!(
                "No MX records; domain resolves via A/AAAA fallback ({} IP(s))",
                ips.len()
            ),
        },
        Ok((IpLookupOutcome::NxDomain, _, ip_cached)) => DomainReport {
            status: DomainStatus::Nonexistent,
            mx_hosts: Vec::new(),
            resolved_ips: 0,
            from_cache: mx_from_cache && ip_cached,
            detail: "Domain does not exist (NXDOMAIN)".to_string(),
        },
        Ok((IpLookupOutcome::NoRecords, _, ip_cached)) => DomainReport {
            status: DomainStatus::NoMailInfrastructure,
            mx_hosts: Vec::new(),
            resolved_ips: 0,
            from_cache: mx_from_cache && ip_cached,
            detail: "Domain exists but has no MX, A, or AAAA mail records".to_string(),
        },
        Ok((IpLookupOutcome::TemporaryError(err), _, _)) => DomainReport {
            status: DomainStatus::TemporaryError,
            mx_hosts: Vec::new(),
            resolved_ips: 0,
            from_cache: false,
            detail: format!("Temporary DNS failure during A/AAAA lookup: {err}"),
        },
        Err(_) => DomainReport {
            status: DomainStatus::TemporaryError,
            mx_hosts: Vec::new(),
            resolved_ips: 0,
            from_cache: false,
            detail: "DNS A/AAAA fallback query timed out".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::validator::dns::MockDnsLookup;

    #[tokio::test]
    async fn sorts_mx_records_by_priority() {
        let dns = MockDnsLookup::new();
        dns.insert_mx(
            "example.com",
            MxLookupOutcome::Records(vec![
                MxHost {
                    priority: 20,
                    exchange: "mx2.example.com".to_string(),
                },
                MxHost {
                    priority: 5,
                    exchange: "mx1.example.com".to_string(),
                },
            ]),
        );
        dns.insert_ips(
            "mx1.example.com",
            IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
        );

        let report = verify_domain("example.com", &dns, Duration::from_secs(2)).await;
        assert_eq!(report.status, DomainStatus::MxFound);
        assert_eq!(report.mx_hosts[0].exchange, "mx1.example.com");
        assert_eq!(report.mx_hosts[0].priority, 5);
        assert_eq!(report.resolved_ips, 1);
    }

    #[tokio::test]
    async fn detects_null_mx() {
        let dns = MockDnsLookup::new();
        dns.insert_mx(
            "nomail.org",
            MxLookupOutcome::Records(vec![MxHost {
                priority: 0,
                exchange: ".".to_string(),
            }]),
        );

        let report = verify_domain("nomail.org", &dns, Duration::from_secs(2)).await;
        assert_eq!(report.status, DomainStatus::NullMx);
    }

    #[tokio::test]
    async fn handles_implicit_mx_fallback_and_missing_mail_infra() {
        let dns = MockDnsLookup::new();
        dns.insert_mx("fallback.org", MxLookupOutcome::NoRecords);
        dns.insert_ips(
            "fallback.org",
            IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]),
        );
        dns.insert_mx("txt-only.org", MxLookupOutcome::NoRecords);
        dns.insert_ips("txt-only.org", IpLookupOutcome::NoRecords);

        let fallback = verify_domain("fallback.org", &dns, Duration::from_secs(2)).await;
        assert_eq!(fallback.status, DomainStatus::ImplicitMxFallback);

        let no_infra = verify_domain("txt-only.org", &dns, Duration::from_secs(2)).await;
        assert_eq!(no_infra.status, DomainStatus::NoMailInfrastructure);
    }
}
