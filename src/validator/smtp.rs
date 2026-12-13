use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::validator::dns::BoxFuture;
use crate::validator::{MxHost, SmtpOutcome, SmtpReport};

const MAX_DOMAIN_LIMITERS: usize = 4_096;
const MAX_CONCURRENT_PER_DOMAIN: usize = 4;
const RATE_LIMIT_COOLDOWN: Duration = Duration::from_secs(30);
const EHLO_DOMAIN: &str = "validmail.local";
const MAIL_FROM_ADDR: &str = "probe@validmail.local";

/// Async SMTP verification abstraction allowing real TCP probing and deterministic mocks.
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

/// Non-intrusive async SMTP probe over TCP (`EHLO` -> `MAIL FROM` -> `RCPT TO` -> `QUIT`).
pub struct TcpSmtpProber {
    port: u16,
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

    /// Creates a prober targeting a custom TCP port (useful for local mock SMTP server tests).
    pub fn with_port(port: u16) -> Self {
        Self {
            port,
            domain_semaphores: RwLock::new(HashMap::new()),
            cooldowns: RwLock::new(HashMap::new()),
        }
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

        let connect_fut = TcpStream::connect((host, self.port));
        let stream = tokio::select! {
            _ = cancel.cancelled() => return skipped_report("Cancelled during SMTP connect"),
            res = tokio::time::timeout(timeout, connect_fut) => match res {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => {
                    let outcome = if err.kind() == std::io::ErrorKind::ConnectionRefused {
                        SmtpOutcome::ConnectionRefused
                    } else if err.kind() == std::io::ErrorKind::TimedOut {
                        SmtpOutcome::Timeout
                    } else {
                        SmtpOutcome::ProtocolError
                    };
                    return SmtpReport {
                        outcome,
                        host_tried: Some(host.to_string()),
                        status_code: None,
                        enhanced_code: None,
                        banner: None,
                        capabilities: Vec::new(),
                        raw_reply: None,
                        detail: format!("TCP connect to {host}:{} failed: {err}", self.port),
                    };
                }
                Err(_) => {
                    return SmtpReport {
                        outcome: SmtpOutcome::Timeout,
                        host_tried: Some(host.to_string()),
                        status_code: None,
                        enhanced_code: None,
                        banner: None,
                        capabilities: Vec::new(),
                        raw_reply: None,
                        detail: format!("SMTP connection to {host}:{} timed out", self.port),
                    };
                }
            }
        };

        let mut reader = BufReader::new(stream);

        // 1. Read server banner (220).
        let banner_reply = match read_smtp_reply(&mut reader, timeout, cancel).await {
            Ok(r) => r,
            Err(report) => return with_host(*report, host),
        };
        if banner_reply.code != 220 {
            send_quit(&mut reader).await;
            return SmtpReport {
                outcome: classify_non_2xx(banner_reply.code, &banner_reply.text),
                host_tried: Some(host.to_string()),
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

        // 2. EHLO (fallback to HELO if 500/502).
        let mut capabilities = Vec::new();
        let ehlo_cmd = format!("EHLO {EHLO_DOMAIN}\r\n");
        let ehlo_reply = match send_and_read(&mut reader, &ehlo_cmd, timeout, cancel).await {
            Ok(r) => r,
            Err(mut report) => {
                report.banner = banner;
                return with_host(*report, host);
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
                    return with_host(*report, host);
                }
            };
            if helo_reply.code != 250 {
                send_quit(&mut reader).await;
                return SmtpReport {
                    outcome: classify_non_2xx(helo_reply.code, &helo_reply.text),
                    host_tried: Some(host.to_string()),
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
                status_code: Some(ehlo_reply.code),
                enhanced_code: extract_enhanced_code(&ehlo_reply.text),
                banner,
                capabilities,
                raw_reply: Some(ehlo_reply.text),
                detail: format!("EHLO rejected with code {}", ehlo_reply.code),
            };
        }

        // 3. MAIL FROM:<> (RFC 5321 null reverse-path probe).
        let mail_cmd = format!("MAIL FROM:<{MAIL_FROM_ADDR}>\r\n");
        let mail_reply = match send_and_read(&mut reader, &mail_cmd, timeout, cancel).await {
            Ok(r) => r,
            Err(mut report) => {
                report.banner = banner;
                report.capabilities = capabilities;
                return with_host(*report, host);
            }
        };
        if !(200..300).contains(&mail_reply.code) {
            send_quit(&mut reader).await;
            return SmtpReport {
                outcome: classify_non_2xx(mail_reply.code, &mail_reply.text),
                host_tried: Some(host.to_string()),
                status_code: Some(mail_reply.code),
                enhanced_code: extract_enhanced_code(&mail_reply.text),
                banner,
                capabilities,
                raw_reply: Some(mail_reply.text),
                detail: format!("MAIL FROM rejected with code {}", mail_reply.code),
            };
        }

        // 4. RCPT TO:<target_email>
        let rcpt_cmd = format!("RCPT TO:<{target_email}>\r\n");
        let rcpt_reply = match send_and_read(&mut reader, &rcpt_cmd, timeout, cancel).await {
            Ok(r) => r,
            Err(mut report) => {
                report.banner = banner;
                report.capabilities = capabilities;
                return with_host(*report, host);
            }
        };

        // Always close cleanly with QUIT.
        send_quit(&mut reader).await;

        let enhanced = extract_enhanced_code(&rcpt_reply.text);
        let outcome = classify_rcpt_reply(rcpt_reply.code, enhanced.as_deref(), &rcpt_reply.text);
        let detail = match outcome {
            SmtpOutcome::Accepted => format!("SMTP RCPT accepted ({})", rcpt_reply.code),
            SmtpOutcome::RejectedPermanent => {
                format!("SMTP RCPT permanently rejected ({})", rcpt_reply.code)
            }
            SmtpOutcome::RateLimited => {
                format!("SMTP server throttled/rate-limited ({})", rcpt_reply.code)
            }
            SmtpOutcome::TemporaryFailure => {
                format!(
                    "SMTP temporary rejection / greylisting ({})",
                    rcpt_reply.code
                )
            }
            SmtpOutcome::ProtocolError => {
                format!("SMTP policy or protocol response ({})", rcpt_reply.code)
            }
            _ => format!("SMTP response {}", rcpt_reply.code),
        };

        SmtpReport {
            outcome,
            host_tried: Some(host.to_string()),
            status_code: Some(rcpt_reply.code),
            enhanced_code: enhanced,
            banner,
            capabilities,
            raw_reply: Some(rcpt_reply.text),
            detail,
        }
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

async fn send_and_read(
    reader: &mut BufReader<TcpStream>,
    command: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<SmtpReply, Box<SmtpReport>> {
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

async fn read_smtp_reply(
    reader: &mut BufReader<TcpStream>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<SmtpReply, Box<SmtpReport>> {
    let mut lines = Vec::new();
    let mut code: Option<u16> = None;

    let read_fut = async {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "server closed connection",
                ));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
            if trimmed.len() < 3 {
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
            code = Some(parsed_code);
            let sep = trimmed.as_bytes().get(3).copied();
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
        code: code.unwrap_or(0),
        first_line,
        lines,
        text,
    })
}

async fn send_quit(reader: &mut BufReader<TcpStream>) {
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

fn with_host(mut report: SmtpReport, host: &str) -> SmtpReport {
    report.host_tried = Some(host.to_string());
    report
}

fn skipped_report(reason: &str) -> SmtpReport {
    SmtpReport {
        outcome: SmtpOutcome::Skipped,
        host_tried: None,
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
                status_code: Some(250),
                enhanced_code: Some("2.1.5".to_string()),
                banner: Some("mock-smtp ESMTP".to_string()),
                capabilities: vec!["STARTTLS".to_string(), "8BITMIME".to_string()],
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

    async fn spawn_mock_smtp_server(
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
                            .write_all(b"250-mock.local\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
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
        let (port_ok, h1) = spawn_mock_smtp_server("250 2.1.5 Recipient OK").await;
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
        assert_eq!(res_ok.status_code, Some(250));
        assert_eq!(res_ok.enhanced_code.as_deref(), Some("2.1.5"));
        assert!(res_ok.capabilities.contains(&"STARTTLS".to_string()));
        let _ = h1.await;

        let (port_rej, h2) = spawn_mock_smtp_server("550 5.1.1 User unknown").await;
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

        let (port_tmp, h3) = spawn_mock_smtp_server("450 4.2.0 Greylisted, try again").await;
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
