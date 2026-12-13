use std::hint::black_box;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use tempfile::NamedTempFile;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use validmail::engine::{EngineEvent, ScanStats, run_bulk_engine};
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

fn bench_bulk_streaming_5000(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");

    let mut tmp = NamedTempFile::new().expect("temp");
    for i in 0..5_000u64 {
        match i % 10 {
            0 => writeln!(tmp, "bad@@syntax-{i}").expect("write"),
            5 => writeln!(tmp, "missing-domain@nx.invalid").expect("write"),
            _ => writeln!(tmp, "user{}@gmail.com", i % 250).expect("write"),
        }
    }
    let path = tmp.path().to_path_buf();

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
    raw_dns.insert_mx("nx.invalid", MxLookupOutcome::NxDomain);

    let dns = Arc::new(CachedDnsLookup::new(raw_dns));
    let smtp = Arc::new(MockSmtpProber::new());
    let validator = Arc::new(EmailValidator::new(dns, smtp, Duration::from_secs(2)));

    let mut group = c.benchmark_group("bulk_streaming");
    group.sample_size(20);
    group.throughput(Throughput::Elements(5_000));
    group.bench_function("one_pass_5000_emails_32_workers", |b| {
        b.iter(|| {
            rt.block_on(async {
                let stats = Arc::new(ScanStats::streaming());
                let (tx, mut rx) = mpsc::channel::<EngineEvent>(128);
                let drain = tokio::spawn(async move {
                    let mut n = 0u64;
                    while let Some(evt) = rx.recv().await {
                        if matches!(evt, EngineEvent::Result(_)) {
                            n += 1;
                        }
                    }
                    n
                });
                let snap = run_bulk_engine(
                    path.clone(),
                    32,
                    Arc::clone(&validator),
                    stats,
                    tx,
                    CancellationToken::new(),
                )
                .await
                .expect("engine");
                let drained = drain.await.expect("drain");
                black_box((snap.completed, drained))
            });
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_syntax,
    bench_pipeline_cached_mock,
    bench_bulk_streaming_5000
);
criterion_main!(benches);
