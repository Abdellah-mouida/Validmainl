use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::validator::dns::BoxFuture;
use crate::validator::{MxHost, SmtpOutcome, SmtpReport};

const MAX_DOMAIN_LIMITERS: usize = 4_096;
const MAX_CONCURRENT_PER_DOMAIN: usize = 4;
const RATE_LIMIT_COOLDOWN: Duration = Duration::from_secs(30);
const EHLO_DOMAIN: &str = "validmail.local";
const MAIL_FROM_ADDR: &str = "probe@validmail.local";
const MAX_SMTP_LINE_BYTES: usize = 4_096;
const MAX_SMTP_REPLY_LINES: usize = 128;

/// Async SMTP verification abstraction allowing real TCP/STARTTLS probing and deterministic mocks.
pub trait SmtpProber: Send + Sync {
    fn probe<'a>(
        &'a self,
        target_email: &'a str,
        domain: &'a str,
        mx_hosts: &'a [MxHost],
        timeout: Duration,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, SmtpReport>;
}

/// Builds the default `rustls` client configuration using Mozilla root CAs (`webpki-roots`).
pub fn build_default_tls_config() -> Arc<rustls::ClientConfig> {
    #[expect(
        deprecated,
        reason = "ring provider chosen intentionally to avoid heavy aws-lc-sys C++ build on low-RAM hosts"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring crypto provider supports default TLS 1.2/1.3 versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Arc::new(config)
}

/// Non-intrusive async SMTP probe with genuine STARTTLS (`EHLO` -> `STARTTLS` -> post-TLS `EHLO` -> `MAIL FROM` -> `RCPT TO` -> `QUIT`).
pub struct TcpSmtpProber {
    port: u16,
    tls_config: Arc<rustls::ClientConfig>,
    connect_override: Option<SocketAddr>,
    domain_semaphores: RwLock<HashMap<String, Arc<Semaphore>>>,
    cooldowns: RwLock<HashMap<String, Instant>>,
}

impl Default for TcpSmtpProber {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpSmtpProber {
    pub fn new() -> Self {
        Self::with_port(25)
    }

    /// Creates a prober targeting a custom TCP port with default Mozilla root CAs.
    pub fn with_port(port: u16) -> Self {
        Self::with_port_and_tls(port, build_default_tls_config())
    }

    /// Creates a prober with custom port and explicit `rustls::ClientConfig`.
    pub fn with_port_and_tls(port: u16, tls_config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            port,
            tls_config,
            connect_override: None,
            domain_semaphores: RwLock::new(HashMap::new()),
            cooldowns: RwLock::new(HashMap::new()),
        }
    }

    /// Overrides the TCP socket destination while keeping `mx.exchange` for TLS SNI/hostname verification.
    #[must_use]
    pub fn with_connect_override(mut self, addr: SocketAddr) -> Self {
        self.connect_override = Some(addr);
        self.port = addr.port();
        self
    }

    fn get_domain_semaphore(&self, domain: &str) -> Arc<Semaphore> {
        let key = domain.to_ascii_lowercase();
        if let Ok(guard) = self.domain_semaphores.read()
            && let Some(sem) = guard.get(&key)
        {
            return Arc::clone(sem);
        }
        if let Ok(mut guard) = self.domain_semaphores.write() {
            if let Some(sem) = guard.get(&key) {
                return Arc::clone(sem);
            }
            if guard.len() >= MAX_DOMAIN_LIMITERS {
                guard.clear();
            }
            let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PER_DOMAIN));
            guard.insert(key, Arc::clone(&sem));
            return sem;
        }
        Arc::new(Semaphore::new(MAX_CONCURRENT_PER_DOMAIN))
    }

    fn is_in_cooldown(&self, domain: &str) -> bool {
        let key = domain.to_ascii_lowercase();
        let now = Instant::now();
        if let Ok(guard) = self.cooldowns.read()
            && let Some(&until) = guard.get(&key)
        {
            return until > now;
        }
        false
    }

    fn record_cooldown(&self, domain: &str) {
        let key = domain.to_ascii_lowercase();
        let now = Instant::now();
        if let Ok(mut guard) = self.cooldowns.write() {
            if guard.len() >= MAX_DOMAIN_LIMITERS {
                guard.retain(|_, &mut until| until > now);
            }
            guard.insert(key, now + RATE_LIMIT_COOLDOWN);
        }
    }

    async fn probe_single_host(
        &self,
        host: &str,
        target_email: &str,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> SmtpReport {
        if cancel.is_cancelled() {
            return skipped_report("Validation cancelled before SMTP connect");
        }

        let stream = match self.connect_tcp(host, timeout, cancel).await {
            Ok(s) => s,
            Err(report) => return *report,
        };

        let mut reader = BufReader::new(stream);

        // 1. Read server banner (220).
        let banner_reply = match read_smtp_reply(&mut reader, timeout, cancel).await {
            Ok(r) => r,
            Err(report) => return with_host(*report, host, false),
        };
        if banner_reply.code != 220 {
            send_quit(&mut reader).await;
            return SmtpReport {
                outcome: classify_non_2xx(banner_reply.code, &banner_reply.text),
                host_tried: Some(host.to_string()),
                tls_upgraded: false,
                status_code: Some(banner_reply.code),
                enhanced_code: extract_enhanced_code(&banner_reply.text),
                banner: Some(banner_reply.first_line),
                capabilities: Vec::new(),
                raw_reply: Some(banner_reply.text),
                detail: format!(
                    "SMTP server refused session at banner ({})",
                    banner_reply.code
                ),
            };
        }
        let banner = Some(banner_reply.first_line.clone());

        // 2. Initial EHLO (fallback to HELO only if 500/502).
        let mut capabilities = Vec::new();
        let ehlo_cmd = format!("EHLO {EHLO_DOMAIN}\r\n");
        let ehlo_reply = match send_and_read(&mut reader, &ehlo_cmd, timeout, cancel).await {
            Ok(r) => r,
            Err(mut report) => {
                report.banner = banner;
                return with_host(*report, host, false);
            }
        };

        if ehlo_reply.code == 250 {
            capabilities = parse_ehlo_capabilities(&ehlo_reply.lines);
        } else if matches!(ehlo_reply.code, 500 | 502) {
            let helo_cmd = format!("HELO {EHLO_DOMAIN}\r\n");
            let helo_reply = match send_and_read(&mut reader, &helo_cmd, timeout, cancel).await {
                Ok(r) => r,
                Err(mut report) => {
                    report.banner = banner;
                    return with_host(*report, host, false);
                }
            };
            if helo_reply.code != 250 {
                send_quit(&mut reader).await;
                return SmtpReport {
                    outcome: classify_non_2xx(helo_reply.code, &helo_reply.text),
                    host_tried: Some(host.to_string()),
                    tls_upgraded: false,
                    status_code: Some(helo_reply.code),
                    enhanced_code: extract_enhanced_code(&helo_reply.text),
                    banner,
                    capabilities,
                    raw_reply: Some(helo_reply.text),
                    detail: format!("HELO rejected with code {}", helo_reply.code),
                };
            }
        } else {
            send_quit(&mut reader).await;
            return SmtpReport {
                outcome: classify_non_2xx(ehlo_reply.code, &ehlo_reply.text),
                host_tried: Some(host.to_string()),
                tls_upgraded: false,
                status_code: Some(ehlo_reply.code),
                enhanced_code: extract_enhanced_code(&ehlo_reply.text),
                banner,
                capabilities,
                raw_reply: Some(ehlo_reply.text),
                detail: format!("EHLO rejected with code {}", ehlo_reply.code),
            };
        }

        // 3. Negotiate STARTTLS when advertised; never fall back to plaintext on TLS failure.
        let offers_starttls = capabilities.iter().any(|cap| cap == "STARTTLS");
        if offers_starttls {
            let starttls_reply =
                match send_and_read(&mut reader, "STARTTLS\r\n", timeout, cancel).await {
                    Ok(r) => r,
                    Err(mut report) => {
                        report.banner = banner;
                        report.capabilities = capabilities;
                        return with_host(*report, host, false);
                    }
                };

            if starttls_reply.code != 220 {
                send_quit(&mut reader).await;
                return SmtpReport {
                    outcome: SmtpOutcome::TlsFailed,
                    host_tried: Some(host.to_string()),
                    tls_upgraded: false,
                    status_code: Some(starttls_reply.code),
                    enhanced_code: extract_enhanced_code(&starttls_reply.text),
                    banner,
                    capabilities,
                    raw_reply: Some(starttls_reply.text),
                    detail: format!(
                        "STARTTLS advertised but server rejected upgrade ({}); refusing plaintext fallback",
                        starttls_reply.code
                    ),
                };
            }

            if !reader.buffer().is_empty() {
                return SmtpReport {
                    outcome: SmtpOutcome::TlsFailed,
                    host_tried: Some(host.to_string()),
                    tls_upgraded: false,
                    status_code: None,
                    enhanced_code: None,
                    banner,
                    capabilities,
                    raw_reply: None,
                    detail: "Server sent unexpected buffered plaintext bytes before TLS handshake"
                        .to_string(),
                };
            }

            let server_name = match ServerName::try_from(host.to_string()) {
                Ok(name) => name,
                Err(_) => {
                    return SmtpReport {
                        outcome: SmtpOutcome::TlsFailed,
                        host_tried: Some(host.to_string()),
                        tls_upgraded: false,
                        status_code: None,
                        enhanced_code: None,
                        banner,
                        capabilities,
                        raw_reply: None,
                        detail: format!("Invalid TLS server name for host '{host}'"),
                    };
                }
            };

            let tcp_stream = reader.into_inner();
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_stream = tokio::select! {
                _ = cancel.cancelled() => return skipped_report("Cancelled during STARTTLS handshake"),
                res = tokio::time::timeout(timeout, connector.connect(server_name, tcp_stream)) => match res {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(err)) => {
                        return SmtpReport {
                            outcome: SmtpOutcome::TlsFailed,
                            host_tried: Some(host.to_string()),
                            tls_upgraded: false,
                            status_code: None,
                            enhanced_code: None,
                            banner,
                            capabilities,
                            raw_reply: None,
                            detail: format!("STARTTLS handshake/certificate verification failed for {host}: {err}"),
                        };
                    }
                    Err(_) => {
                        return SmtpReport {
                            outcome: SmtpOutcome::TlsFailed,
                            host_tried: Some(host.to_string()),
                            tls_upgraded: false,
                            status_code: None,
                            enhanced_code: None,
                            banner,
                            capabilities,
                            raw_reply: None,
                            detail: format!("STARTTLS handshake timed out for {host}"),
                        };
                    }
                }
            };

            let mut tls_reader = BufReader::new(tls_stream);

            // RFC 3207 §4.2: issue a fresh EHLO after TLS upgrade and replace capabilities.
            let post_ehlo = match send_and_read(&mut tls_reader, &ehlo_cmd, timeout, cancel).await {
                Ok(r) => r,
                Err(mut report) => {
                    report.banner = banner;
                    report.capabilities = capabilities;
                    return with_host(*report, host, true);
                }
            };
            if post_ehlo.code != 250 {
                send_quit(&mut tls_reader).await;
                return SmtpReport {
                    outcome: classify_non_2xx(post_ehlo.code, &post_ehlo.text),
                    host_tried: Some(host.to_string()),
                    tls_upgraded: true,
                    status_code: Some(post_ehlo.code),
                    enhanced_code: extract_enhanced_code(&post_ehlo.text),
                    banner,
                    capabilities,
                    raw_reply: Some(post_ehlo.text),
                    detail: format!("Post-TLS EHLO rejected with code {}", post_ehlo.code),
                };
            }
            let tls_capabilities = parse_ehlo_capabilities(&post_ehlo.lines);

            return run_mail_rcpt_session(
                &mut tls_reader,
                host,
                target_email,
                banner,
                tls_capabilities,
                true,
                timeout,
                cancel,
            )
            .await;
        }

        run_mail_rcpt_session(
            &mut reader,
            host,
            target_email,
            banner,
            capabilities,
            false,
            timeout,
            cancel,
        )
        .await
    }

    async fn connect_tcp(
        &self,
        host: &str,
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> Result<TcpStream, Box<SmtpReport>> {
        let target_label = if let Some(addr) = self.connect_override {
            format!("{host} ({addr})")
        } else {
            format!("{host}:{}", self.port)
        };

        let connect_fut = async {
            match self.connect_override {
                Some(addr) => TcpStream::connect(addr).await,
                None => TcpStream::connect((host, self.port)).await,
            }
        };

        tokio::select! {
            _ = cancel.cancelled() => Err(Box::new(skipped_report("Cancelled during SMTP connect"))),
            res = tokio::time::timeout(timeout, connect_fut) => match res {
                Ok(Ok(s)) => Ok(s),
                Ok(Err(err)) => {
                    let outcome = if err.kind() == std::io::ErrorKind::ConnectionRefused {
                        SmtpOutcome::ConnectionRefused
                    } else if err.kind() == std::io::ErrorKind::TimedOut {
                        SmtpOutcome::Timeout
                    } else {
                        SmtpOutcome::ProtocolError
                    };
                    Err(Box::new(SmtpReport {
                        outcome,
                        host_tried: Some(host.to_string()),
                        tls_upgraded: false,
                        status_code: None,
                        enhanced_code: None,
                        banner: None,
                        capabilities: Vec::new(),
                        raw_reply: None,
                        detail: format!("TCP connect to {target_label} failed: {err}"),
                    }))
                }
                Err(_) => Err(Box::new(SmtpReport {
                    outcome: SmtpOutcome::Timeout,
                    host_tried: Some(host.to_string()),
                    tls_upgraded: false,
                    status_code: None,
                    enhanced_code: None,
                    banner: None,
                    capabilities: Vec::new(),
                    raw_reply: None,
                    detail: format!("SMTP connection to {target_label} timed out"),
                })),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mail_rcpt_session<S>(
    reader: &mut BufReader<S>,
    host: &str,
    target_email: &str,
    banner: Option<String>,
    capabilities: Vec<String>,
    tls_upgraded: bool,
    timeout: Duration,
    cancel: &CancellationToken,
) -> SmtpReport
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mail_cmd = format!("MAIL FROM:<{MAIL_FROM_ADDR}>\r\n");
    let mail_reply = match send_and_read(reader, &mail_cmd, timeout, cancel).await {
        Ok(r) => r,
        Err(mut report) => {
            report.banner = banner;
            report.capabilities = capabilities;
            return with_host(*report, host, tls_upgraded);
        }
    };
    if !(200..300).contains(&mail_reply.code) {
        send_quit(reader).await;
        return SmtpReport {
            outcome: classify_non_2xx(mail_reply.code, &mail_reply.text),
            host_tried: Some(host.to_string()),
            tls_upgraded,
            status_code: Some(mail_reply.code),
            enhanced_code: extract_enhanced_code(&mail_reply.text),
            banner,
            capabilities,
            raw_reply: Some(mail_reply.text),
            detail: format!("MAIL FROM rejected with code {}", mail_reply.code),
        };
    }

    let rcpt_cmd = format!("RCPT TO:<{target_email}>\r\n");
    let rcpt_reply = match send_and_read(reader, &rcpt_cmd, timeout, cancel).await {
        Ok(r) => r,
        Err(mut report) => {
            report.banner = banner;
            report.capabilities = capabilities;
            return with_host(*report, host, tls_upgraded);
        }
    };

    send_quit(reader).await;

    let enhanced = extract_enhanced_code(&rcpt_reply.text);
    let outcome = classify_rcpt_reply(rcpt_reply.code, enhanced.as_deref(), &rcpt_reply.text);
    let tls_note = if tls_upgraded { " [STARTTLS]" } else { "" };
    let detail = match outcome {
        SmtpOutcome::Accepted => format!("SMTP RCPT accepted ({}){tls_note}", rcpt_reply.code),
        SmtpOutcome::RejectedPermanent => {
            format!(
                "SMTP RCPT permanently rejected ({}){tls_note}",
                rcpt_reply.code
            )
        }
        SmtpOutcome::RateLimited => {
            format!(
                "SMTP server throttled/rate-limited ({}){tls_note}",
                rcpt_reply.code
            )
        }
        SmtpOutcome::TemporaryFailure => {
            format!(
                "SMTP temporary rejection / greylisting ({}){tls_note}",
                rcpt_reply.code
            )
        }
        SmtpOutcome::ProtocolError => {
            format!(
                "SMTP policy or protocol response ({}){tls_note}",
                rcpt_reply.code
            )
        }
        _ => format!("SMTP response {}{tls_note}", rcpt_reply.code),
    };

    SmtpReport {
        outcome,
        host_tried: Some(host.to_string()),
        tls_upgraded,
        status_code: Some(rcpt_reply.code),
        enhanced_code: enhanced,
        banner,
        capabilities,
        raw_reply: Some(rcpt_reply.text),
        detail,
    }
}

impl SmtpProber for TcpSmtpProber {
    fn probe<'a>(
        &'a self,
        target_email: &'a str,
        domain: &'a str,
        mx_hosts: &'a [MxHost],
        timeout: Duration,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, SmtpReport> {
        Box::pin(async move {
            if mx_hosts.is_empty() {
                return skipped_report("No MX hosts available for SMTP probing");
            }
            if self.is_in_cooldown(domain) {
                return SmtpReport {
                    outcome: SmtpOutcome::RateLimited,
                    host_tried: mx_hosts.first().map(|m| m.exchange.clone()),
                    tls_upgraded: false,
                    status_code: None,
                    enhanced_code: None,
                    banner: None,
                    capabilities: Vec::new(),
                    raw_reply: None,
                    detail: "Skipped probe: MX domain is in temporary rate-limit cooldown"
                        .to_string(),
                };
            }

            let sem = self.get_domain_semaphore(domain);
            let _permit = tokio::select! {
                _ = cancel.cancelled() => return skipped_report("Cancelled waiting for domain slot"),
                res = sem.acquire_owned() => match res {
                    Ok(p) => p,
                    Err(_) => return skipped_report("Domain semaphore closed"),
                }
            };

            let mut last_report: Option<SmtpReport> = None;
            for mx in mx_hosts.iter().take(2) {
                if cancel.is_cancelled() {
                    return skipped_report("Cancelled during SMTP probe");
                }
                let report = self
                    .probe_single_host(&mx.exchange, target_email, timeout, &cancel)
                    .await;
                if matches!(report.outcome, SmtpOutcome::RateLimited) {
                    self.record_cooldown(domain);
                    return report;
                }
                if matches!(
                    report.outcome,
                    SmtpOutcome::Accepted
                        | SmtpOutcome::RejectedPermanent
                        | SmtpOutcome::TemporaryFailure
                ) {
                    return report;
                }
                last_report = Some(report);
            }

            last_report.unwrap_or_else(|| skipped_report("No MX hosts could be probed"))
        })
    }
}

#[derive(Debug)]
struct SmtpReply {
    code: u16,
    first_line: String,
    lines: Vec<String>,
    text: String,
}

async fn send_and_read<S>(
    reader: &mut BufReader<S>,
    command: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<SmtpReply, Box<SmtpReport>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let write_fut = async {
        reader.get_mut().write_all(command.as_bytes()).await?;
        reader.get_mut().flush().await
    };

    tokio::select! {
        _ = cancel.cancelled() => return Err(Box::new(skipped_report("Cancelled during SMTP write"))),
        res = tokio::time::timeout(timeout, write_fut) => match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return Err(Box::new(SmtpReport {
                    outcome: SmtpOutcome::ProtocolError,
                    host_tried: None,
                    tls_upgraded: false,
                    status_code: None,
                    enhanced_code: None,
                    banner: None,
                    capabilities: Vec::new(),
                    raw_reply: None,
                    detail: format!("SMTP write error: {err}"),
                }));
            }
            Err(_) => {
                return Err(Box::new(SmtpReport {
                    outcome: SmtpOutcome::Timeout,
                    host_tried: None,
                    tls_upgraded: false,
                    status_code: None,
                    enhanced_code: None,
                    banner: None,
                    capabilities: Vec::new(),
                    raw_reply: None,
                    detail: "SMTP write timed out".to_string(),
                }));
            }
        }
    }

    read_smtp_reply(reader, timeout, cancel).await
}

async fn read_bounded_line<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    buf: &mut Vec<u8>,
) -> std::io::Result<usize> {
    buf.clear();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > MAX_SMTP_LINE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "SMTP reply line exceeded maximum length",
                ));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = available.len();
        if total + len > MAX_SMTP_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "SMTP reply line exceeded maximum length",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
        total += len;
    }
}

async fn read_smtp_reply<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<SmtpReply, Box<SmtpReport>> {
    let mut lines = Vec::new();
    let mut expected_code: Option<u16> = None;
    let mut raw_buf = Vec::with_capacity(256);

    let read_fut = async {
        loop {
            if lines.len() >= MAX_SMTP_REPLY_LINES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "SMTP multiline reply exceeded maximum line count",
                ));
            }
            let n = read_bounded_line(reader, &mut raw_buf).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "server closed connection",
                ));
            }
            let raw_str = String::from_utf8_lossy(&raw_buf);
            let trimmed = raw_str.trim_end_matches(['\r', '\n']);
            if trimmed.len() < 3 || !trimmed.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("malformed SMTP reply: {trimmed}"),
                ));
            }
            let parsed_code: u16 = trimmed[..3].parse().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid SMTP status code: {trimmed}"),
                )
            })?;
            if let Some(first_code) = expected_code {
                if parsed_code != first_code {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "inconsistent multiline SMTP code: expected {first_code}, got {parsed_code}"
                        ),
                    ));
                }
            } else {
                expected_code = Some(parsed_code);
            }

            let sep = trimmed.as_bytes().get(3).copied();
            if !matches!(sep, None | Some(b' ') | Some(b'-')) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid SMTP reply separator: {trimmed}"),
                ));
            }

            let body = if trimmed.len() > 4 {
                trimmed[4..].to_string()
            } else {
                String::new()
            };
            lines.push(body);
            if sep != Some(b'-') {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };

    tokio::select! {
        _ = cancel.cancelled() => return Err(Box::new(skipped_report("Cancelled during SMTP read"))),
        res = tokio::time::timeout(timeout, read_fut) => match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return Err(Box::new(SmtpReport {
                    outcome: SmtpOutcome::ProtocolError,
                    host_tried: None,
                    tls_upgraded: false,
                    status_code: None,
                    enhanced_code: None,
                    banner: None,
                    capabilities: Vec::new(),
                    raw_reply: None,
                    detail: format!("SMTP read error: {err}"),
                }));
            }
            Err(_) => {
                return Err(Box::new(SmtpReport {
                    outcome: SmtpOutcome::Timeout,
                    host_tried: None,
                    tls_upgraded: false,
                    status_code: None,
                    enhanced_code: None,
                    banner: None,
                    capabilities: Vec::new(),
                    raw_reply: None,
                    detail: "SMTP read timed out".to_string(),
                }));
            }
        }
    }

    let first_line = lines.first().cloned().unwrap_or_default();
    let text = lines.join(" | ");
    Ok(SmtpReply {
        code: expected_code.unwrap_or(0),
        first_line,
        lines,
        text,
    })
}

async fn send_quit<S: AsyncRead + AsyncWrite + Unpin>(reader: &mut BufReader<S>) {
    let _ = tokio::time::timeout(Duration::from_millis(400), async {
        let _ = reader.get_mut().write_all(b"QUIT\r\n").await;
        let _ = reader.get_mut().flush().await;
    })
    .await;
}

fn parse_ehlo_capabilities(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .skip(1)
        .filter_map(|line| {
            let cap = line.split_whitespace().next()?.trim();
            if cap.is_empty() {
                None
            } else {
                Some(cap.to_ascii_uppercase())
            }
        })
        .collect()
}

fn extract_enhanced_code(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let clean = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        let mut parts = clean.split('.');
        if let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && matches!(a, "2" | "4" | "5")
            && !b.is_empty()
            && !c.is_empty()
            && b.bytes().all(|x| x.is_ascii_digit())
            && c.bytes().all(|x| x.is_ascii_digit())
        {
            return Some(format!("{a}.{b}.{c}"));
        }
    }
    None
}

fn is_rate_limit_text(lower: &str) -> bool {
    lower.contains("rate")
        || lower.contains("too many")
        || lower.contains("throttl")
        || lower.contains("try again later")
        || lower.contains("concurrent")
}

fn is_policy_or_blocklist_text(lower: &str) -> bool {
    lower.contains("blocked")
        || lower.contains("blacklist")
        || lower.contains("spamhaus")
        || lower.contains("rbl")
        || lower.contains("relay access denied")
        || lower.contains("relaying denied")
        || lower.contains("client host")
        || lower.contains("service unavailable")
        || lower.contains("reputation")
}

fn classify_non_2xx(code: u16, text: &str) -> SmtpOutcome {
    let lower = text.to_ascii_lowercase();
    if code == 421 || is_rate_limit_text(&lower) {
        SmtpOutcome::RateLimited
    } else if (400..500).contains(&code) {
        SmtpOutcome::TemporaryFailure
    } else {
        SmtpOutcome::ProtocolError
    }
}

fn classify_rcpt_reply(code: u16, enhanced: Option<&str>, text: &str) -> SmtpOutcome {
    let lower = text.to_ascii_lowercase();
    if (200..300).contains(&code) {
        return SmtpOutcome::Accepted;
    }
    if code == 421 || enhanced.is_some_and(|e| e.starts_with("4.7.")) || is_rate_limit_text(&lower)
    {
        return SmtpOutcome::RateLimited;
    }
    if (400..500).contains(&code) {
        return SmtpOutcome::TemporaryFailure;
    }
    // 550/551/553 recipient-level permanent rejections vs sender/IP policy rejections.
    if matches!(code, 550 | 551 | 553) {
        if enhanced.is_some_and(|e| e.starts_with("5.7.")) || is_policy_or_blocklist_text(&lower) {
            return SmtpOutcome::ProtocolError;
        }
        return SmtpOutcome::RejectedPermanent;
    }
    if enhanced.is_some_and(|e| e == "5.1.1" || e == "5.1.10" || e == "5.1.2") {
        return SmtpOutcome::RejectedPermanent;
    }
    SmtpOutcome::ProtocolError
}

fn with_host(mut report: SmtpReport, host: &str, tls_upgraded: bool) -> SmtpReport {
    report.host_tried = Some(host.to_string());
    report.tls_upgraded = tls_upgraded;
    report
}

fn skipped_report(reason: &str) -> SmtpReport {
    SmtpReport {
        outcome: SmtpOutcome::Skipped,
        host_tried: None,
        tls_upgraded: false,
        status_code: None,
        enhanced_code: None,
        banner: None,
        capabilities: Vec::new(),
        raw_reply: None,
        detail: reason.to_string(),
    }
}

/// Deterministic mock SMTP prober for unit and integration tests.
#[derive(Default)]
pub struct MockSmtpProber {
    responses: RwLock<HashMap<String, SmtpReport>>,
    default_report: RwLock<Option<SmtpReport>>,
}

impl MockSmtpProber {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, email: &str, report: SmtpReport) {
        if let Ok(mut guard) = self.responses.write() {
            guard.insert(email.to_ascii_lowercase(), report);
        }
    }

    pub fn set_default(&self, report: SmtpReport) {
        if let Ok(mut guard) = self.default_report.write() {
            *guard = Some(report);
        }
    }
}

impl SmtpProber for MockSmtpProber {
    fn probe<'a>(
        &'a self,
        target_email: &'a str,
        _domain: &'a str,
        mx_hosts: &'a [MxHost],
        _timeout: Duration,
        _cancel: CancellationToken,
    ) -> BoxFuture<'a, SmtpReport> {
        Box::pin(async move {
            let key = target_email.to_ascii_lowercase();
            if let Ok(guard) = self.responses.read()
                && let Some(report) = guard.get(&key)
            {
                return report.clone();
            }
            if let Ok(guard) = self.default_report.read()
                && let Some(report) = &*guard
            {
                return report.clone();
            }
            SmtpReport {
                outcome: SmtpOutcome::Accepted,
                host_tried: mx_hosts.first().map(|m| m.exchange.clone()),
                tls_upgraded: false,
                status_code: Some(250),
                enhanced_code: Some("2.1.5".to_string()),
                banner: Some("mock-smtp ESMTP".to_string()),
                capabilities: vec!["8BITMIME".to_string()],
                raw_reply: Some("2.1.5 OK".to_string()),
                detail: "SMTP RCPT accepted (250)".to_string(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    async fn spawn_plain_mock_smtp_server(
        rcpt_reply: &'static str,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let mut reader = BufReader::new(stream);
                let _ = reader
                    .get_mut()
                    .write_all(b"220 mock.local ESMTP ValidMailTest\r\n")
                    .await;
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let upper = line.to_ascii_uppercase();
                    if upper.starts_with("EHLO") {
                        let _ = reader
                            .get_mut()
                            .write_all(b"250-mock.local\r\n250 8BITMIME\r\n")
                            .await;
                    } else if upper.starts_with("MAIL FROM") {
                        let _ = reader.get_mut().write_all(b"250 2.1.0 OK\r\n").await;
                    } else if upper.starts_with("RCPT TO") {
                        let _ = reader
                            .get_mut()
                            .write_all(format!("{rcpt_reply}\r\n").as_bytes())
                            .await;
                    } else if upper.starts_with("QUIT") {
                        let _ = reader.get_mut().write_all(b"221 2.0.0 Bye\r\n").await;
                        break;
                    } else {
                        let _ = reader.get_mut().write_all(b"500 Unknown\r\n").await;
                    }
                    line.clear();
                }
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn tcp_smtp_prober_handles_accept_reject_and_greylist() {
        let (port_ok, h1) = spawn_plain_mock_smtp_server("250 2.1.5 Recipient OK").await;
        let prober_ok = TcpSmtpProber::with_port(port_ok);
        let mx = vec![MxHost {
            priority: 10,
            exchange: "127.0.0.1".to_string(),
        }];
        let res_ok = prober_ok
            .probe(
                "alice@example.com",
                "example.com",
                &mx,
                Duration::from_secs(2),
                CancellationToken::new(),
            )
            .await;
        assert_eq!(res_ok.outcome, SmtpOutcome::Accepted);
        assert!(!res_ok.tls_upgraded);
        assert_eq!(res_ok.status_code, Some(250));
        assert_eq!(res_ok.enhanced_code.as_deref(), Some("2.1.5"));
        assert!(res_ok.capabilities.contains(&"8BITMIME".to_string()));
        let _ = h1.await;

        let (port_rej, h2) = spawn_plain_mock_smtp_server("550 5.1.1 User unknown").await;
        let prober_rej = TcpSmtpProber::with_port(port_rej);
        let res_rej = prober_rej
            .probe(
                "nobody@example.com",
                "example.com",
                &mx,
                Duration::from_secs(2),
                CancellationToken::new(),
            )
            .await;
        assert_eq!(res_rej.outcome, SmtpOutcome::RejectedPermanent);
        assert_eq!(res_rej.enhanced_code.as_deref(), Some("5.1.1"));
        let _ = h2.await;

        let (port_tmp, h3) = spawn_plain_mock_smtp_server("450 4.2.0 Greylisted, try again").await;
        let prober_tmp = TcpSmtpProber::with_port(port_tmp);
        let res_tmp = prober_tmp
            .probe(
                "grey@example.com",
                "example.com",
                &mx,
                Duration::from_secs(2),
                CancellationToken::new(),
            )
            .await;
        assert_eq!(res_tmp.outcome, SmtpOutcome::TemporaryFailure);
        let _ = h3.await;
    }

    #[tokio::test]
    async fn rejects_inconsistent_multiline_reply_code() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let h = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream
                    .write_all(b"220-first line\r\n250 mismatched final code\r\n")
                    .await;
            }
        });
        let prober = TcpSmtpProber::with_port(port);
        let mx = vec![MxHost {
            priority: 10,
            exchange: "127.0.0.1".to_string(),
        }];
        let res = prober
            .probe(
                "a@example.com",
                "example.com",
                &mx,
                Duration::from_secs(2),
                CancellationToken::new(),
            )
            .await;
        assert_eq!(res.outcome, SmtpOutcome::ProtocolError);
        assert!(res.detail.contains("inconsistent multiline SMTP code"));
        let _ = h.await;
    }

    #[test]
    fn policy_blocklist_550_is_not_misclassified_as_permanent_user_rejection() {
        let outcome = classify_rcpt_reply(
            550,
            Some("5.7.1"),
            "5.7.1 Service unavailable; Client host blocked using Spamhaus",
        );
        assert_eq!(outcome, SmtpOutcome::ProtocolError);
    }
}
