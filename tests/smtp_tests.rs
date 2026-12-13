use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

use validmail::validator::deliverability::EmailValidator;
use validmail::validator::dns::{IpLookupOutcome, MockDnsLookup, MxLookupOutcome};
use validmail::validator::smtp::{MockSmtpProber, TcpSmtpProber, build_default_tls_config};
use validmail::validator::{
    Confidence, MailboxVerdict, MxHost, SmtpOutcome, SmtpReport, ValidationStatus,
};

struct TestPki {
    ca_cert_der: CertificateDer<'static>,
    leaf_cert_der: CertificateDer<'static>,
    leaf_key_der: PrivateKeyDer<'static>,
}

fn generate_test_pki(san_dns: &str) -> TestPki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("ca self sign");
    let issuer = Issuer::new(ca_params, ca_key);

    let leaf_params = CertificateParams::new(vec![san_dns.to_string()]).expect("leaf params");
    let leaf_key = KeyPair::generate().expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf");

    TestPki {
        ca_cert_der: ca_cert.der().clone(),
        leaf_cert_der: leaf_cert.der().clone(),
        leaf_key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    }
}

fn client_config_trusting(ca_der: CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    #[expect(
        deprecated,
        reason = "ring provider matches library TLS config in test PKI"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(ca_der).expect("add ca");
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

fn server_acceptor(pki: &TestPki) -> TlsAcceptor {
    #[expect(
        deprecated,
        reason = "ring provider matches library TLS config in test PKI"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![pki.leaf_cert_der.clone()],
            pki.leaf_key_der.clone_key(),
        )
        .expect("server config");
    TlsAcceptor::from(Arc::new(cfg))
}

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
async fn starttls_succeeds_with_sni_cert_verification_and_post_tls_ehlo() {
    let pki = generate_test_pki("mx.tls-test.local");
    let acceptor = server_acceptor(&pki);
    let client_cfg = client_config_trusting(pki.ca_cert_der.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let saw_post_tls_ehlo = Arc::new(AtomicBool::new(false));
    let saw_flag = Arc::clone(&saw_post_tls_ehlo);

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut r = BufReader::new(stream);
        r.get_mut()
            .write_all(b"220 mx.tls-test.local ESMTP Ready\r\n")
            .await
            .expect("banner");

        let mut line = String::new();
        loop {
            line.clear();
            if r.read_line(&mut line).await.expect("read") == 0 {
                return;
            }
            let u = line.to_ascii_uppercase();
            if u.starts_with("EHLO") {
                r.get_mut()
                    .write_all(b"250-mx.tls-test.local\r\n250-STARTTLS\r\n250 SIZE 1024\r\n")
                    .await
                    .expect("ehlo");
            } else if u.starts_with("STARTTLS") {
                r.get_mut()
                    .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                    .await
                    .expect("220");
                let tcp = r.into_inner();
                let tls = acceptor.accept(tcp).await.expect("tls accept");
                let mut tls_r = BufReader::new(tls);
                loop {
                    line.clear();
                    if tls_r.read_line(&mut line).await.expect("tls read") == 0 {
                        return;
                    }
                    let tu = line.to_ascii_uppercase();
                    if tu.starts_with("EHLO") {
                        saw_flag.store(true, Ordering::SeqCst);
                        tls_r
                            .get_mut()
                            .write_all(
                                b"250-mx.tls-test.local\r\n250-PIPELINING\r\n250 8BITMIME\r\n",
                            )
                            .await
                            .expect("post tls ehlo");
                    } else if tu.starts_with("MAIL FROM") {
                        assert!(
                            saw_flag.load(Ordering::SeqCst),
                            "post-TLS EHLO must happen before MAIL FROM"
                        );
                        tls_r
                            .get_mut()
                            .write_all(b"250 2.1.0 OK\r\n")
                            .await
                            .expect("mail");
                    } else if tu.starts_with("RCPT TO") {
                        tls_r
                            .get_mut()
                            .write_all(b"250 2.1.5 Recipient OK\r\n")
                            .await
                            .expect("rcpt");
                    } else if tu.starts_with("QUIT") {
                        tls_r
                            .get_mut()
                            .write_all(b"221 2.0.0 Bye\r\n")
                            .await
                            .expect("quit");
                        return;
                    }
                }
            } else {
                panic!("unexpected plaintext command before STARTTLS: {line}");
            }
        }
    });

    let dns = Arc::new(MockDnsLookup::new());
    dns.insert_mx(
        "tls-test.local",
        MxLookupOutcome::Records(vec![MxHost {
            priority: 10,
            exchange: "mx.tls-test.local".to_string(),
        }]),
    );
    dns.insert_ips(
        "mx.tls-test.local",
        IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    );

    let smtp = Arc::new(
        TcpSmtpProber::with_port_and_tls(addr.port(), client_cfg).with_connect_override(addr),
    );
    let validator = EmailValidator::new(dns, smtp, Duration::from_secs(3));
    let res = validator
        .validate("alice@tls-test.local", CancellationToken::new())
        .await;

    server.await.expect("server join");
    assert!(saw_post_tls_ehlo.load(Ordering::SeqCst));
    assert_eq!(res.status, ValidationStatus::Valid);
    assert_eq!(res.confidence, Confidence::High);
    let smtp_rep = res.smtp_report.expect("smtp report");
    assert!(smtp_rep.tls_upgraded);
    assert_eq!(smtp_rep.outcome, SmtpOutcome::Accepted);
    assert!(smtp_rep.capabilities.contains(&"8BITMIME".to_string()));
    assert!(smtp_rep.detail.contains("[STARTTLS]"));
}

#[tokio::test]
async fn starttls_failures_never_fallback_to_plaintext_or_mark_mailbox_invalid() {
    let pki = generate_test_pki("mx.tls-test.local");
    let acceptor = server_acceptor(&pki);

    // Case A: SNI / hostname mismatch (cert is for mx.tls-test.local, MX is wrong-host.tls-test.local).
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let saw_plaintext_after_fail = Arc::new(AtomicBool::new(false));
        let saw_plain = Arc::clone(&saw_plaintext_after_fail);
        let acc = acceptor.clone();

        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let mut r = BufReader::new(stream);
                let _ = r
                    .get_mut()
                    .write_all(b"220 mx.tls-test.local ESMTP\r\n")
                    .await;
                let mut line = String::new();
                while r.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let u = line.to_ascii_uppercase();
                    if u.starts_with("EHLO") {
                        let _ = r
                            .get_mut()
                            .write_all(b"250-mx.tls-test.local\r\n250 STARTTLS\r\n")
                            .await;
                    } else if u.starts_with("STARTTLS") {
                        let _ = r.get_mut().write_all(b"220 Ready\r\n").await;
                        let _ = acc.accept(r.into_inner()).await;
                        break;
                    } else if u.starts_with("MAIL FROM") || u.starts_with("RCPT TO") {
                        saw_plain.store(true, Ordering::SeqCst);
                        break;
                    }
                    line.clear();
                }
            }
        });

        let dns = Arc::new(MockDnsLookup::new());
        dns.insert_mx(
            "wrong.local",
            MxLookupOutcome::Records(vec![MxHost {
                priority: 10,
                exchange: "wrong-host.tls-test.local".to_string(),
            }]),
        );
        dns.insert_ips(
            "wrong-host.tls-test.local",
            IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );

        let client_cfg = client_config_trusting(pki.ca_cert_der.clone());
        let smtp = Arc::new(
            TcpSmtpProber::with_port_and_tls(addr.port(), client_cfg).with_connect_override(addr),
        );
        let validator = EmailValidator::new(dns, smtp, Duration::from_secs(2));
        let res = validator
            .validate("user@wrong.local", CancellationToken::new())
            .await;
        let _ = server.await;

        assert!(!saw_plaintext_after_fail.load(Ordering::SeqCst));
        assert_eq!(res.status, ValidationStatus::Unknown);
        assert_eq!(res.smtp.label, "TLS failed");
        let rep = res.smtp_report.expect("smtp");
        assert_eq!(rep.outcome, SmtpOutcome::TlsFailed);
        assert!(!rep.tls_upgraded);
    }

    // Case B: Untrusted CA certificate using default Mozilla root store.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let acc = acceptor.clone();

        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let mut r = BufReader::new(stream);
                let _ = r
                    .get_mut()
                    .write_all(b"220 mx.tls-test.local ESMTP\r\n")
                    .await;
                let mut line = String::new();
                while r.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let u = line.to_ascii_uppercase();
                    if u.starts_with("EHLO") {
                        let _ = r
                            .get_mut()
                            .write_all(b"250-mx.tls-test.local\r\n250 STARTTLS\r\n")
                            .await;
                    } else if u.starts_with("STARTTLS") {
                        let _ = r.get_mut().write_all(b"220 Ready\r\n").await;
                        let _ = acc.accept(r.into_inner()).await;
                        break;
                    }
                    line.clear();
                }
            }
        });

        let dns = Arc::new(MockDnsLookup::new());
        dns.insert_mx(
            "tls-test.local",
            MxLookupOutcome::Records(vec![MxHost {
                priority: 10,
                exchange: "mx.tls-test.local".to_string(),
            }]),
        );
        dns.insert_ips(
            "mx.tls-test.local",
            IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );

        let smtp = Arc::new(
            TcpSmtpProber::with_port_and_tls(addr.port(), build_default_tls_config())
                .with_connect_override(addr),
        );
        let validator = EmailValidator::new(dns, smtp, Duration::from_secs(2));
        let res = validator
            .validate("user@tls-test.local", CancellationToken::new())
            .await;
        let _ = server.await;

        assert_eq!(res.status, ValidationStatus::Unknown);
        let rep = res.smtp_report.expect("smtp");
        assert_eq!(rep.outcome, SmtpOutcome::TlsFailed);
        assert!(!rep.tls_upgraded);
    }

    // Case C: Server advertises STARTTLS then rejects STARTTLS command with 454 (no plaintext fallback).
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let saw_plaintext_after_reject = Arc::new(AtomicBool::new(false));
        let saw_plain = Arc::clone(&saw_plaintext_after_reject);

        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let mut r = BufReader::new(stream);
                let _ = r
                    .get_mut()
                    .write_all(b"220 mx.tls-test.local ESMTP\r\n")
                    .await;
                let mut line = String::new();
                while r.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let u = line.to_ascii_uppercase();
                    if u.starts_with("EHLO") {
                        let _ = r
                            .get_mut()
                            .write_all(b"250-mx.tls-test.local\r\n250 STARTTLS\r\n")
                            .await;
                    } else if u.starts_with("STARTTLS") {
                        let _ = r
                            .get_mut()
                            .write_all(b"454 4.7.0 TLS not available due to temporary reason\r\n")
                            .await;
                    } else if u.starts_with("MAIL FROM") || u.starts_with("RCPT TO") {
                        saw_plain.store(true, Ordering::SeqCst);
                        break;
                    } else if u.starts_with("QUIT") {
                        let _ = r.get_mut().write_all(b"221 Bye\r\n").await;
                        break;
                    }
                    line.clear();
                }
            }
        });

        let dns = Arc::new(MockDnsLookup::new());
        dns.insert_mx(
            "tls-test.local",
            MxLookupOutcome::Records(vec![MxHost {
                priority: 10,
                exchange: "mx.tls-test.local".to_string(),
            }]),
        );
        dns.insert_ips(
            "mx.tls-test.local",
            IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );

        let client_cfg = client_config_trusting(pki.ca_cert_der.clone());
        let smtp = Arc::new(
            TcpSmtpProber::with_port_and_tls(addr.port(), client_cfg).with_connect_override(addr),
        );
        let validator = EmailValidator::new(dns, smtp, Duration::from_secs(2));
        let res = validator
            .validate("user@tls-test.local", CancellationToken::new())
            .await;
        let _ = server.await;

        assert!(!saw_plaintext_after_reject.load(Ordering::SeqCst));
        assert_eq!(res.status, ValidationStatus::Unknown);
        let rep = res.smtp_report.expect("smtp");
        assert_eq!(rep.outcome, SmtpOutcome::TlsFailed);
        assert!(!rep.tls_upgraded);
        assert_eq!(rep.status_code, Some(454));
    }

    // Case D: TLS handshake timeout.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let mut r = BufReader::new(stream);
                let _ = r
                    .get_mut()
                    .write_all(b"220 mx.tls-test.local ESMTP\r\n")
                    .await;
                let mut line = String::new();
                while r.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let u = line.to_ascii_uppercase();
                    if u.starts_with("EHLO") {
                        let _ = r
                            .get_mut()
                            .write_all(b"250-mx.tls-test.local\r\n250 STARTTLS\r\n")
                            .await;
                    } else if u.starts_with("STARTTLS") {
                        let _ = r.get_mut().write_all(b"220 Ready\r\n").await;
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        break;
                    }
                    line.clear();
                }
            }
        });

        let dns = Arc::new(MockDnsLookup::new());
        dns.insert_mx(
            "tls-test.local",
            MxLookupOutcome::Records(vec![MxHost {
                priority: 10,
                exchange: "mx.tls-test.local".to_string(),
            }]),
        );
        dns.insert_ips(
            "mx.tls-test.local",
            IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );

        let client_cfg = client_config_trusting(pki.ca_cert_der.clone());
        let smtp = Arc::new(
            TcpSmtpProber::with_port_and_tls(addr.port(), client_cfg).with_connect_override(addr),
        );
        let validator = EmailValidator::new(dns, smtp, Duration::from_millis(150));
        let res = validator
            .validate("user@tls-test.local", CancellationToken::new())
            .await;
        server.abort();

        assert_eq!(res.status, ValidationStatus::Unknown);
        let rep = res.smtp_report.expect("smtp");
        assert_eq!(rep.outcome, SmtpOutcome::TlsFailed);
        assert!(!rep.tls_upgraded);
        assert!(rep.detail.contains("timed out"));
    }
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
            tls_upgraded: true,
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
