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
async fn bulk_engine_processes_large_file_in_one_pass_streaming_mode() {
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

    let expected_total = 1_000 + 100 + 50 + 40;
    let (dns, smtp) = mock_backends();
    let validator = Arc::new(EmailValidator::new(dns, smtp, Duration::from_secs(2)));
    // Streaming mode: unknown total up front (no pre-counting pass).
    let stats = Arc::new(ScanStats::streaming());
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
    assert_eq!(event_count as u64, expected_total);
    assert_eq!(snap.completed, expected_total);
    assert_eq!(snap.total_target, Some(expected_total));
    assert!(snap.reader_finished);
    assert_eq!(snap.valid, 1_000);
    assert_eq!(snap.invalid, 140);
    assert_eq!(snap.unknown, 50);
    assert_eq!(snap.skipped_lines, 50);
}

#[tokio::test]
async fn handles_empty_file_and_missing_file_gracefully_without_empty_export() {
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
        count_first: false,
    };
    run_with_cancellation(
        cfg_empty,
        dns.clone(),
        smtp.clone(),
        CancellationToken::new(),
    )
    .await
    .expect("empty bulk succeeds cleanly");

    let dir = tempdir().expect("dir");
    let export_on_missing = dir.path().join("should_not_exist.csv");
    let cfg_missing = RunConfig {
        mode: RunMode::Bulk(PathBuf::from(
            "/tmp/definitely_missing_validmail_input_12345.txt",
        )),
        output_path: Some(export_on_missing.clone()),
        output_format: Some(OutputFormat::Csv),
        workers: 4,
        timeout: Duration::from_secs(1),
        no_color: true,
        json: true,
        count_first: false,
    };
    let err = run_with_cancellation(cfg_missing, dns, smtp, CancellationToken::new()).await;
    assert!(matches!(err, Err(ValidMailError::InputOpen { .. })));
    assert!(!export_on_missing.exists());
}

#[tokio::test]
async fn cancellation_stops_bulk_scan_cleanly_and_exports_partial_results() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use validmail::validator::dns::BoxFuture;
    use validmail::validator::smtp::SmtpProber;

    struct CountingSlowSmtp {
        completed: AtomicUsize,
        cancel: CancellationToken,
    }

    impl SmtpProber for CountingSlowSmtp {
        fn probe<'a>(
            &'a self,
            _target_email: &'a str,
            _domain: &'a str,
            mx_hosts: &'a [MxHost],
            _timeout: Duration,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, SmtpReport> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(2)).await;
                let n = self.completed.fetch_add(1, Ordering::Relaxed) + 1;
                if n >= 20 {
                    self.cancel.cancel();
                }
                SmtpReport {
                    outcome: SmtpOutcome::Accepted,
                    host_tried: mx_hosts.first().map(|m| m.exchange.clone()),
                    tls_upgraded: true,
                    status_code: Some(250),
                    enhanced_code: Some("2.1.5".to_string()),
                    banner: Some("mock-smtp ESMTP".to_string()),
                    capabilities: vec!["STARTTLS".to_string()],
                    raw_reply: Some("2.1.5 OK".to_string()),
                    detail: "SMTP RCPT accepted (250)".to_string(),
                }
            })
        }
    }

    let dir = tempdir().expect("dir");
    let input_path = dir.path().join("emails.txt");
    let export_path = dir.path().join("out.jsonl");

    let mut content = String::new();
    for i in 0..500 {
        content.push_str(&format!("user{i}@gmail.com\n"));
    }
    std::fs::write(&input_path, content).expect("write");

    let (dns, _) = mock_backends();
    let cancel = CancellationToken::new();
    let smtp = Arc::new(CountingSlowSmtp {
        completed: AtomicUsize::new(0),
        cancel: cancel.clone(),
    });

    let cfg = RunConfig {
        mode: RunMode::Bulk(input_path),
        output_path: Some(export_path.clone()),
        output_format: Some(OutputFormat::Jsonl),
        workers: 4,
        timeout: Duration::from_secs(1),
        no_color: true,
        json: true,
        count_first: false,
    };

    run_with_cancellation(cfg, dns, smtp, cancel)
        .await
        .expect("cancelled scan exits cleanly");
    assert!(export_path.exists());

    let exported = std::fs::read_to_string(&export_path).expect("read export");
    let lines: Vec<&str> = exported.lines().collect();
    assert!(
        !lines.is_empty() && lines.len() < 500,
        "expected partial export between 1 and 499 lines, got {}",
        lines.len()
    );
    for line in lines {
        let v: serde_json::Value = serde_json::from_str(line).expect("valid jsonl line");
        assert!(v.get("email").is_some());
    }
}

#[tokio::test]
async fn count_first_flag_works_in_bulk_mode() {
    let dir = tempdir().expect("dir");
    let input_path = dir.path().join("emails.txt");
    let export_path = dir.path().join("out.csv");
    std::fs::write(&input_path, "a@gmail.com\nb@nx.invalid\n").expect("write");

    let (dns, smtp) = mock_backends();
    let cfg = RunConfig {
        mode: RunMode::Bulk(input_path),
        output_path: Some(export_path.clone()),
        output_format: Some(OutputFormat::Csv),
        workers: 2,
        timeout: Duration::from_secs(1),
        no_color: true,
        json: true,
        count_first: true,
    };

    run_with_cancellation(cfg, dns, smtp, CancellationToken::new())
        .await
        .expect("count_first bulk succeeds");
    let csv = std::fs::read_to_string(&export_path).expect("csv");
    assert_eq!(csv.lines().count(), 3); // header + 2 rows
}
