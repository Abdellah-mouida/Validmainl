use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use tokio_util::sync::CancellationToken;

use validmail::validator::MxHost;
use validmail::validator::deliverability::EmailValidator;
use validmail::validator::dns::{CachedDnsLookup, IpLookupOutcome, MockDnsLookup, MxLookupOutcome};
use validmail::validator::smtp::MockSmtpProber;
use validmail::validator::syntax::parse_and_validate_syntax;

fn bench_syntax(c: &mut Criterion) {
    let samples = [
        "alice@gmail.com",
        "alice.smith+work@gmail.com",
        "bad@@example.com",
        "user@sub.domain.co.uk",
        "info@bücher.de",
    ];
    let mut group = c.benchmark_group("syntax");
    group.throughput(Throughput::Elements(samples.len() as u64));
    group.bench_function("parse_and_validate_syntax", |b| {
        b.iter(|| {
            for email in &samples {
                black_box(parse_and_validate_syntax(black_box(email)));
            }
        });
    });
    group.finish();
}

fn bench_pipeline_cached_mock(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");

    let raw_dns = Arc::new(MockDnsLookup::new());
    raw_dns.insert_mx(
        "gmail.com",
        MxLookupOutcome::Records(vec![MxHost {
            priority: 5,
            exchange: "gmail-smtp-in.l.google.com".to_string(),
        }]),
    );
    raw_dns.insert_ips(
        "gmail-smtp-in.l.google.com",
        IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::new(142, 250, 1, 26))]),
    );
    let dns = Arc::new(CachedDnsLookup::new(raw_dns));
    let smtp = Arc::new(MockSmtpProber::new());
    let validator = Arc::new(EmailValidator::new(dns, smtp, Duration::from_secs(2)));

    let mut group = c.benchmark_group("pipeline");
    group.throughput(Throughput::Elements(100));
    group.bench_function("validate_100_cached_concurrent", |b| {
        b.iter(|| {
            rt.block_on(async {
                let mut set = tokio::task::JoinSet::new();
                for i in 0..100 {
                    let v = Arc::clone(&validator);
                    set.spawn(async move {
                        let email = format!("user{i}@gmail.com");
                        v.validate(black_box(&email), CancellationToken::new())
                            .await
                    });
                }
                while let Some(res) = set.join_next().await {
                    let _ = black_box(res);
                }
            });
        });
    });
    group.finish();
}

criterion_group!(benches, bench_syntax, bench_pipeline_cached_mock);
criterion_main!(benches);
