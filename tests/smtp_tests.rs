use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use validmail::validator::deliverability::EmailValidator;
use validmail::validator::dns::{IpLookupOutcome, MockDnsLookup, MxLookupOutcome};
use validmail::validator::smtp::{MockSmtpProber, TcpSmtpProber};
use validmail::validator::{
    Confidence, MailboxVerdict, MxHost, SmtpOutcome, SmtpReport, ValidationStatus,
};

#[tokio::test]
async fn live_tcp_smtp_handles_connection_refused_timeout_and_ambiguous_replies() {
    // 1. Connection refused on an unbound ephemeral port.
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let closed_port = probe_listener.local_addr().expect("addr").port();
    drop(probe_listener);

    let dns = Arc::new(MockDnsLookup::new());
    dns.insert_mx(
        "refused.test",
        MxLookupOutcome::Records(vec![MxHost {
            priority: 10,
            exchange: "127.0.0.1".to_string(),
        }]),
    );
    dns.insert_ips(
        "127.0.0.1",
        IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    );

    let smtp = Arc::new(TcpSmtpProber::with_port(closed_port));
    let validator = EmailValidator::new(dns.clone(), smtp, Duration::from_millis(500));
    let refused_res = validator
        .validate("user@refused.test", CancellationToken::new())
        .await;
    assert_eq!(refused_res.status, ValidationStatus::Unknown);
    assert!(refused_res.reason.contains("Refused"));

    // 2. Slow server causing SMTP timeout.
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let slow_port = slow_listener.local_addr().expect("addr").port();
    let slow_task = tokio::spawn(async move {
        if let Ok((_socket, _)) = slow_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let smtp_slow = Arc::new(TcpSmtpProber::with_port(slow_port));
    let validator_slow = EmailValidator::new(dns.clone(), smtp_slow, Duration::from_millis(120));
    let timeout_res = validator_slow
        .validate("user@refused.test", CancellationToken::new())
        .await;
    assert_eq!(timeout_res.status, ValidationStatus::Unknown);
    assert!(timeout_res.reason.contains("Timed out"));
    slow_task.abort();

    // 3. Rate-limited server (421) triggers cooldown and UNKNOWN status.
    let rl_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let rl_port = rl_listener.local_addr().expect("addr").port();
    let rl_task = tokio::spawn(async move {
        if let Ok((stream, _)) = rl_listener.accept().await {
            let mut r = BufReader::new(stream);
            let _ = r.get_mut().write_all(b"220 rl.local ESMTP\r\n").await;
            let mut line = String::new();
            while r.read_line(&mut line).await.unwrap_or(0) > 0 {
                let u = line.to_ascii_uppercase();
                if u.starts_with("EHLO") || u.starts_with("MAIL FROM") {
                    let _ = r.get_mut().write_all(b"250 OK\r\n").await;
                } else if u.starts_with("RCPT TO") {
                    let _ = r
                        .get_mut()
                        .write_all(b"421 4.7.0 Too many requests, try again later\r\n")
                        .await;
                } else if u.starts_with("QUIT") {
                    let _ = r.get_mut().write_all(b"221 Bye\r\n").await;
                    break;
                }
                line.clear();
            }
        }
    });

    let smtp_rl = Arc::new(TcpSmtpProber::with_port(rl_port));
    let validator_rl = EmailValidator::new(dns, smtp_rl, Duration::from_secs(2));
    let rl_res = validator_rl
        .validate("user@refused.test", CancellationToken::new())
        .await;
    assert_eq!(rl_res.status, ValidationStatus::Unknown);
    assert_eq!(rl_res.smtp.label, "Rate limited");
    let _ = rl_task.await;
}

#[tokio::test]
async fn gmail_accept_and_reject_are_classified_conservatively() {
    let dns = Arc::new(MockDnsLookup::new());
    dns.insert_mx(
        "gmail.com",
        MxLookupOutcome::Records(vec![MxHost {
            priority: 5,
            exchange: "gmail-smtp-in.l.google.com".to_string(),
        }]),
    );
    dns.insert_ips(
        "gmail-smtp-in.l.google.com",
        IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::new(142, 250, 1, 26))]),
    );

    let smtp = Arc::new(MockSmtpProber::new());
    smtp.insert(
        "missing@gmail.com",
        SmtpReport {
            outcome: SmtpOutcome::RejectedPermanent,
            host_tried: Some("gmail-smtp-in.l.google.com".to_string()),
            status_code: Some(550),
            enhanced_code: Some("5.1.1".to_string()),
            banner: Some("mx.google.com ESMTP".to_string()),
            capabilities: vec!["STARTTLS".to_string()],
            raw_reply: Some(
                "5.1.1 The email account that you tried to reach does not exist.".to_string(),
            ),
            detail: "SMTP RCPT permanently rejected (550)".to_string(),
        },
    );

    let validator = EmailValidator::new(dns, smtp, Duration::from_secs(2));

    let valid_gmail = validator
        .validate("real@gmail.com", CancellationToken::new())
        .await;
    assert_eq!(valid_gmail.status, ValidationStatus::Valid);
    assert_eq!(valid_gmail.confidence, Confidence::Medium);
    assert_eq!(
        valid_gmail.mailbox_verdict,
        MailboxVerdict::UnconfirmedAntiEnumeration
    );

    let rejected_gmail = validator
        .validate("missing@gmail.com", CancellationToken::new())
        .await;
    assert_eq!(rejected_gmail.status, ValidationStatus::Invalid);
    assert_eq!(rejected_gmail.confidence, Confidence::High);
    assert_eq!(
        rejected_gmail.mailbox_verdict,
        MailboxVerdict::ConfirmedRejected
    );
}
