use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use validmail::validator::DomainStatus;
use validmail::validator::dns::{
    CachedDnsLookup, IpLookupOutcome, MockDnsLookup, MxLookupOutcome,
};
use validmail::validator::domain::verify_domain;
use validmail::validator::MxHost;

#[tokio::test]
async fn verifies_mx_ordering_null_mx_no_infra_and_temp_dns_failures() {
    let mock = Arc::new(MockDnsLookup::new());
    mock.insert_mx(
        "ordered.com",
        MxLookupOutcome::Records(vec![
            MxHost {
                priority: 30,
                exchange: "mx3.ordered.com".to_string(),
            },
            MxHost {
                priority: 10,
                exchange: "mx1.ordered.com".to_string(),
            },
        ]),
    );
    mock.insert_ips(
        "mx1.ordered.com",
        IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]),
    );
    mock.insert_mx(
        "nullmx.org",
        MxLookupOutcome::Records(vec![MxHost {
            priority: 0,
            exchange: ".".to_string(),
        }]),
    );
    mock.insert_mx("nx.invalid", MxLookupOutcome::NxDomain);
    mock.insert_mx("nomail.org", MxLookupOutcome::NoRecords);
    mock.insert_ips("nomail.org", IpLookupOutcome::NoRecords);
    mock.insert_mx(
        "tempfail.org",
        MxLookupOutcome::TemporaryError("DNS query timed out".to_string()),
    );

    let cached = CachedDnsLookup::new(mock.clone());

    let ordered = verify_domain("ordered.com", &cached, Duration::from_secs(2)).await;
    assert_eq!(ordered.status, DomainStatus::MxFound);
    assert_eq!(ordered.mx_hosts[0].exchange, "mx1.ordered.com");
    assert_eq!(ordered.mx_hosts[0].priority, 10);

    let null_mx = verify_domain("nullmx.org", &cached, Duration::from_secs(2)).await;
    assert_eq!(null_mx.status, DomainStatus::NullMx);

    let nx = verify_domain("nx.invalid", &cached, Duration::from_secs(2)).await;
    assert_eq!(nx.status, DomainStatus::Nonexistent);

    let nomail = verify_domain("nomail.org", &cached, Duration::from_secs(2)).await;
    assert_eq!(nomail.status, DomainStatus::NoMailInfrastructure);

    let temp = verify_domain("tempfail.org", &cached, Duration::from_secs(2)).await;
    assert_eq!(temp.status, DomainStatus::TemporaryError);
}
