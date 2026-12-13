use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tempfile::{NamedTempFile, tempdir};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use validmail::config::{OutputFormat, RunConfig, RunMode};
use validmail::engine::queue::count_non_empty_lines;
use validmail::engine::{EngineEvent, ScanStats, run_bulk_engine};
use validmail::run_with_cancellation;
use validmail::utils::ValidMailError;
use validmail::validator::deliverability::EmailValidator;
use validmail::validator::dns::{CachedDnsLookup, IpLookupOutcome, MockDnsLookup, MxLookupOutcome};
use validmail::validator::smtp::MockSmtpProber;
use validmail::validator::{MxHost, SmtpOutcome, SmtpReport};

fn mock_backends() -> (Arc<CachedDnsLookup>, Arc<MockSmtpProber>) {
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

    let smtp = Arc::new(MockSmtpProber::new());
    smtp.insert(
        "unknown@gmail.com",
        SmtpReport {
            outcome: SmtpOutcome::TemporaryFailure,
            host_tried: Some("gmail-smtp-in.l.google.com".to_string()),
            tls_upgraded: false,
            status_code: Some(450),
            enhanced_code: Some("4.2.1".to_string()),
            banner: None,
            capabilities: Vec::new(),
            raw_reply: Some("4.2.1 Try again later".to_string()),
            detail: "Temporary failure".to_string(),
        },
    );

    (Arc::new(CachedDnsLookup::new(raw_dns)), smtp)
}

#[tokio::test]
async fn bulk_engine_processes_large_file_with_duplicates_and_accurate_stats() {
    let mut input = NamedTempFile::new().expect("temp");
    for i in 0..1_000 {
        writeln!(input, "user{}@gmail.com", i % 250).expect("write");
        if i % 10 == 0 {
            writeln!(input, "bad@@syntax").expect("write");
        }
        if i % 20 == 0 {
            writeln!(input, "   \r").expect("write");
            writeln!(input, "unknown@gmail.com").expect("write");
        }
        if i % 25 == 0 {
            writeln!(input, "nobody@nx.invalid").expect("write");
        }
    }

    let total = count_non_empty_lines(input.path()).await.expect("count");
    assert_eq!(total, 1_000 + 100 + 50 + 40);

    let (dns, smtp) = mock_backends();
    let validator = Arc::new(EmailValidator::new(dns, smtp, Duration::from_secs(2)));
    let stats = Arc::new(ScanStats::new(total));
    let (tx, mut rx) = mpsc::channel::<EngineEvent>(128);

    let drain = tokio::spawn(async move {
        let mut count = 0usize;
        while let Some(evt) = rx.recv().await {
            if matches!(evt, EngineEvent::Result(_)) {
                count += 1;
            }
        }
        count
    });

    let snap = run_bulk_engine(
        input.path().to_path_buf(),
        16,
        validator,
        stats,
        tx,
        CancellationToken::new(),
    )
    .await
    .expect("engine");

    let event_count = drain.await.expect("drain");
    assert_eq!(event_count as u64, total);
    assert_eq!(snap.completed, total);
    assert_eq!(snap.valid, 1_000);
    assert_eq!(snap.invalid, 140);
    assert_eq!(snap.unknown, 50);
    assert_eq!(snap.skipped_lines, 50);
}

#[tokio::test]
async fn handles_empty_file_and_missing_file_gracefully() {
    let empty = NamedTempFile::new().expect("empty");
    let total = count_non_empty_lines(empty.path()).await.expect("count");
    assert_eq!(total, 0);

    let (dns, smtp) = mock_backends();
    let cfg_empty = RunConfig {
        mode: RunMode::Bulk(empty.path().to_path_buf()),
        output_path: None,
        output_format: None,
        workers: 4,
        timeout: Duration::from_secs(1),
        no_color: true,
        json: true,
    };
    run_with_cancellation(
        cfg_empty,
        dns.clone(),
        smtp.clone(),
        CancellationToken::new(),
    )
    .await
    .expect("empty bulk succeeds cleanly");

    let cfg_missing = RunConfig {
        mode: RunMode::Bulk(PathBuf::from(
            "/tmp/definitely_missing_validmail_input_12345.txt",
        )),
        output_path: None,
        output_format: None,
        workers: 4,
        timeout: Duration::from_secs(1),
        no_color: true,
        json: true,
    };
    let err = run_with_cancellation(cfg_missing, dns, smtp, CancellationToken::new()).await;
    assert!(matches!(err, Err(ValidMailError::InputOpen { .. })));
}

#[tokio::test]
async fn cancellation_stops_bulk_scan_cleanly_and_exports_partial_results() {
    let dir = tempdir().expect("dir");
    let input_path = dir.path().join("emails.txt");
    let export_path = dir.path().join("out.jsonl");

    let mut content = String::new();
    for i in 0..500 {
        content.push_str(&format!("user{i}@gmail.com\n"));
    }
    std::fs::write(&input_path, content).expect("write");

    let (dns, smtp) = mock_backends();
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(5)).await;
        cancel_trigger.cancel();
    });

    let cfg = RunConfig {
        mode: RunMode::Bulk(input_path),
        output_path: Some(export_path.clone()),
        output_format: Some(OutputFormat::Jsonl),
        workers: 4,
        timeout: Duration::from_secs(1),
        no_color: true,
        json: true,
    };

    run_with_cancellation(cfg, dns, smtp, cancel)
        .await
        .expect("cancelled scan exits cleanly");
    assert!(export_path.exists());
}
