use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::validator::dns::DnsLookup;
use crate::validator::domain::verify_domain;
use crate::validator::smtp::SmtpProber;
use crate::validator::syntax::parse_and_validate_syntax;
use crate::validator::{
    Confidence, DomainReport, DomainStatus, MailboxVerdict, MxHost, SmtpOutcome, SmtpReport,
    StageState, StageSummary, SyntaxReport, ValidationResult, ValidationStatus,
};

/// Real-time verification stage emitted during single or verbose validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationStage {
    SyntaxChecked,
    DnsResolving,
    DnsResolved,
    SmtpProbing,
    Completed,
}

/// Multi-stage email validation orchestrator combining syntax, DNS, SMTP, and deliverability logic.
pub struct EmailValidator {
    dns: Arc<dyn DnsLookup>,
    smtp: Arc<dyn SmtpProber>,
    timeout: Duration,
    catch_all_probe: bool,
}

impl EmailValidator {
    pub fn new(dns: Arc<dyn DnsLookup>, smtp: Arc<dyn SmtpProber>, timeout: Duration) -> Self {
        Self {
            dns,
            smtp,
            timeout,
            catch_all_probe: false,
        }
    }

    /// Enables a single lightweight random-address catch-all check on non-anti-enumeration domains.
    #[must_use]
    pub fn with_catch_all_probe(mut self, enabled: bool) -> Self {
        self.catch_all_probe = enabled;
        self
    }

    /// Runs all applicable verification stages for one email address.
    pub async fn validate(&self, raw_email: &str, cancel: CancellationToken) -> ValidationResult {
        self.validate_with_progress(raw_email, cancel, |_| {}).await
    }

    /// Runs all applicable verification stages, invoking `on_stage` on transitions.
    pub async fn validate_with_progress<F>(
        &self,
        raw_email: &str,
        cancel: CancellationToken,
        mut on_stage: F,
    ) -> ValidationResult
    where
        F: FnMut(ValidationStage),
    {
        let start = Instant::now();
        let display_email = raw_email.trim().to_string();

        // Stage 1: Syntax
        let syntax_report = parse_and_validate_syntax(&display_email);
        on_stage(ValidationStage::SyntaxChecked);

        if !syntax_report.valid {
            return build_syntax_failure(&display_email, syntax_report, start.elapsed());
        }

        let ascii_domain = syntax_report.ascii_domain.clone().unwrap_or_default();
        let normalized_email = syntax_report
            .local_part
            .as_deref()
            .map(|local| format!("{local}@{ascii_domain}"));
        let probe_email = normalized_email.as_deref().unwrap_or(&display_email);

        if cancel.is_cancelled() {
            return build_cancelled(
                &display_email,
                normalized_email,
                syntax_report,
                start.elapsed(),
            );
        }

        // Stage 2: Domain & MX DNS Verification
        on_stage(ValidationStage::DnsResolving);
        let domain_report = verify_domain(&ascii_domain, self.dns.as_ref(), self.timeout).await;
        on_stage(ValidationStage::DnsResolved);

        let provider_hint = detect_provider(&ascii_domain, &domain_report.mx_hosts);

        if !matches!(
            domain_report.status,
            DomainStatus::MxFound | DomainStatus::ImplicitMxFallback
        ) {
            return build_domain_terminal(
                &display_email,
                normalized_email,
                provider_hint,
                syntax_report,
                domain_report,
                start.elapsed(),
            );
        }

        if cancel.is_cancelled() {
            return build_cancelled(
                &display_email,
                normalized_email,
                syntax_report,
                start.elapsed(),
            );
        }

        // Stage 3: Mail server SMTP verification
        on_stage(ValidationStage::SmtpProbing);
        let smtp_report = self
            .smtp
            .probe(
                probe_email,
                &ascii_domain,
                &domain_report.mx_hosts,
                self.timeout,
                cancel.clone(),
            )
            .await;

        // Optional Stage 4 catch-all probe (only on accepted generic domains when enabled).
        let is_catch_all = if self.catch_all_probe
            && smtp_report.outcome == SmtpOutcome::Accepted
            && !is_anti_enumeration_provider(provider_hint.as_deref())
            && !cancel.is_cancelled()
        {
            let synthetic = format!("validmail-catchall-check-9f3k8a2z@{ascii_domain}");
            let probe = self
                .smtp
                .probe(
                    &synthetic,
                    &ascii_domain,
                    &domain_report.mx_hosts,
                    self.timeout,
                    cancel,
                )
                .await;
            probe.outcome == SmtpOutcome::Accepted
        } else {
            false
        };

        on_stage(ValidationStage::Completed);

        classify_deliverability(
            display_email,
            normalized_email,
            provider_hint,
            syntax_report,
            domain_report,
            smtp_report,
            is_catch_all,
            start.elapsed(),
        )
    }
}

fn detect_provider(ascii_domain: &str, mx_hosts: &[MxHost]) -> Option<String> {
    if matches!(ascii_domain, "gmail.com" | "googlemail.com") {
        return Some("Google / Gmail".to_string());
    }
    if mx_hosts.iter().any(|m| {
        m.exchange.ends_with(".google.com")
            || m.exchange.ends_with(".googlemail.com")
            || m.exchange == "aspmx.l.google.com"
    }) {
        return Some("Google Workspace / Gmail".to_string());
    }
    if matches!(
        ascii_domain,
        "outlook.com" | "hotmail.com" | "live.com" | "msn.com"
    ) || mx_hosts
        .iter()
        .any(|m| m.exchange.ends_with(".protection.outlook.com"))
    {
        return Some("Microsoft 365 / Outlook".to_string());
    }
    if matches!(ascii_domain, "yahoo.com" | "ymail.com" | "rocketmail.com")
        || mx_hosts
            .iter()
            .any(|m| m.exchange.ends_with(".yahoodns.net"))
    {
        return Some("Yahoo Mail".to_string());
    }
    None
}

fn is_anti_enumeration_provider(provider_hint: Option<&str>) -> bool {
    provider_hint
        .is_some_and(|p| p.contains("Google") || p.contains("Microsoft") || p.contains("Yahoo"))
}

fn is_consumer_gmail_address(email: &str) -> bool {
    email.rsplit_once('@').is_some_and(|(_, domain)| {
        matches!(
            domain.to_ascii_lowercase().as_str(),
            "gmail.com" | "googlemail.com"
        )
    })
}

fn is_definitive_gmail_nonexistent_rejection(report: &SmtpReport) -> bool {
    report.status_code == Some(550) && report.enhanced_code.as_deref() == Some("5.1.1")
}

fn build_syntax_failure(
    email: &str,
    syntax_report: SyntaxReport,
    elapsed: Duration,
) -> ValidationResult {
    let detail = syntax_report.detail.clone();
    ValidationResult {
        email: email.to_string(),
        normalized_email: None,
        status: ValidationStatus::Invalid,
        confidence: Confidence::High,
        reason: format!("Invalid email syntax: {detail}"),
        duration_ms: elapsed.as_millis() as u64,
        provider_hint: None,
        syntax: StageSummary {
            state: StageState::Failed,
            label: "Invalid".to_string(),
            detail,
        },
        domain: StageSummary {
            state: StageState::Skipped,
            label: "Skipped".to_string(),
            detail: "Skipped due to invalid syntax".to_string(),
        },
        mx: StageSummary {
            state: StageState::Skipped,
            label: "Skipped".to_string(),
            detail: "Skipped due to invalid syntax".to_string(),
        },
        smtp: StageSummary {
            state: StageState::Skipped,
            label: "Skipped".to_string(),
            detail: "Skipped due to invalid syntax".to_string(),
        },
        mailbox: StageSummary {
            state: StageState::Skipped,
            label: "Skipped".to_string(),
            detail: "Skipped due to invalid syntax".to_string(),
        },
        syntax_report,
        domain_report: None,
        smtp_report: None,
        mailbox_verdict: MailboxVerdict::NotApplicable,
    }
}

fn build_cancelled(
    email: &str,
    normalized_email: Option<String>,
    syntax_report: SyntaxReport,
    elapsed: Duration,
) -> ValidationResult {
    ValidationResult {
        email: email.to_string(),
        normalized_email,
        status: ValidationStatus::Unknown,
        confidence: Confidence::Low,
        reason: "Validation cancelled before completion".to_string(),
        duration_ms: elapsed.as_millis() as u64,
        provider_hint: None,
        syntax: StageSummary {
            state: if syntax_report.valid {
                StageState::Passed
            } else {
                StageState::Failed
            },
            label: if syntax_report.valid {
                "Valid".to_string()
            } else {
                "Invalid".to_string()
            },
            detail: syntax_report.detail.clone(),
        },
        domain: StageSummary {
            state: StageState::Skipped,
            label: "Cancelled".to_string(),
            detail: "Cancelled".to_string(),
        },
        mx: StageSummary {
            state: StageState::Skipped,
            label: "Cancelled".to_string(),
            detail: "Cancelled".to_string(),
        },
        smtp: StageSummary {
            state: StageState::Skipped,
            label: "Cancelled".to_string(),
            detail: "Cancelled".to_string(),
        },
        mailbox: StageSummary {
            state: StageState::Uncertain,
            label: "Cancelled".to_string(),
            detail: "Validation interrupted".to_string(),
        },
        syntax_report,
        domain_report: None,
        smtp_report: None,
        mailbox_verdict: MailboxVerdict::Inconclusive,
    }
}

fn build_domain_terminal(
    email: &str,
    normalized_email: Option<String>,
    provider_hint: Option<String>,
    syntax_report: SyntaxReport,
    domain_report: DomainReport,
    elapsed: Duration,
) -> ValidationResult {
    let (status, confidence, domain_summary, mx_summary, reason) = match domain_report.status {
        DomainStatus::Nonexistent => (
            ValidationStatus::Invalid,
            Confidence::High,
            StageSummary {
                state: StageState::Failed,
                label: "Not found".to_string(),
                detail: domain_report.detail.clone(),
            },
            StageSummary {
                state: StageState::Failed,
                label: "None".to_string(),
                detail: "Domain does not exist".to_string(),
            },
            domain_report.detail.clone(),
        ),
        DomainStatus::NullMx => (
            ValidationStatus::Invalid,
            Confidence::High,
            StageSummary {
                state: StageState::Passed,
                label: "Resolved".to_string(),
                detail: "Domain exists in DNS".to_string(),
            },
            StageSummary {
                state: StageState::Failed,
                label: "Null MX".to_string(),
                detail: domain_report.detail.clone(),
            },
            domain_report.detail.clone(),
        ),
        DomainStatus::NoMailInfrastructure => (
            ValidationStatus::Invalid,
            Confidence::High,
            StageSummary {
                state: StageState::Passed,
                label: "Resolved".to_string(),
                detail: "Domain exists in DNS".to_string(),
            },
            StageSummary {
                state: StageState::Failed,
                label: "Missing".to_string(),
                detail: domain_report.detail.clone(),
            },
            domain_report.detail.clone(),
        ),
        DomainStatus::TemporaryError => (
            ValidationStatus::Unknown,
            Confidence::Low,
            StageSummary {
                state: StageState::Uncertain,
                label: "DNS error".to_string(),
                detail: domain_report.detail.clone(),
            },
            StageSummary {
                state: StageState::Uncertain,
                label: "Unresolved".to_string(),
                detail: "Could not confirm MX records due to temporary DNS error".to_string(),
            },
            domain_report.detail.clone(),
        ),
        DomainStatus::MxFound | DomainStatus::ImplicitMxFallback => unreachable!(),
    };

    ValidationResult {
        email: email.to_string(),
        normalized_email,
        status,
        confidence,
        reason,
        duration_ms: elapsed.as_millis() as u64,
        provider_hint,
        syntax: StageSummary {
            state: StageState::Passed,
            label: "Valid".to_string(),
            detail: syntax_report.detail.clone(),
        },
        domain: domain_summary,
        mx: mx_summary,
        smtp: StageSummary {
            state: StageState::Skipped,
            label: "Skipped".to_string(),
            detail: "No reachable mail infrastructure to probe".to_string(),
        },
        mailbox: StageSummary {
            state: if status == ValidationStatus::Invalid {
                StageState::Failed
            } else {
                StageState::Uncertain
            },
            label: if status == ValidationStatus::Invalid {
                "Undeliverable".to_string()
            } else {
                "Inconclusive".to_string()
            },
            detail: "Mail server probing skipped".to_string(),
        },
        syntax_report,
        domain_report: Some(domain_report),
        smtp_report: None,
        mailbox_verdict: if status == ValidationStatus::Invalid {
            MailboxVerdict::ConfirmedRejected
        } else {
            MailboxVerdict::Inconclusive
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_deliverability(
    email: String,
    normalized_email: Option<String>,
    provider_hint: Option<String>,
    syntax_report: SyntaxReport,
    domain_report: DomainReport,
    smtp_report: SmtpReport,
    is_catch_all: bool,
    elapsed: Duration,
) -> ValidationResult {
    let syntax_summary = StageSummary {
        state: StageState::Passed,
        label: "Valid".to_string(),
        detail: syntax_report.detail.clone(),
    };
    let domain_summary = StageSummary {
        state: StageState::Passed,
        label: "Resolved".to_string(),
        detail: format!("Resolved ({} IP)", domain_report.resolved_ips),
    };
    let mx_summary = StageSummary {
        state: StageState::Passed,
        label: if domain_report.status == DomainStatus::ImplicitMxFallback {
            "Implicit A/AAAA".to_string()
        } else {
            format!("Found ({})", domain_report.mx_hosts.len())
        },
        detail: domain_report.detail.clone(),
    };

    let anti_enum = is_anti_enumeration_provider(provider_hint.as_deref());
    let is_gmail = provider_hint
        .as_deref()
        .is_some_and(|p| p.contains("Google") || p.contains("Gmail"));

    let (status, confidence, smtp_summary, mailbox_summary, mailbox_verdict, reason) =
        match smtp_report.outcome {
            SmtpOutcome::Accepted => {
                let smtp_sum = StageSummary {
                    state: StageState::Passed,
                    label: "Reachable".to_string(),
                    detail: smtp_report.detail.clone(),
                };
                if anti_enum {
                    let msg = if is_gmail {
                        "Syntax valid, Gmail MX resolved, and SMTP accepted RCPT; mailbox existence cannot be guaranteed due to Google anti-enumeration policies".to_string()
                    } else {
                        "Syntax valid, MX resolved, and SMTP accepted RCPT; provider may obscure mailbox existence".to_string()
                    };
                    (
                        ValidationStatus::Valid,
                        Confidence::Medium,
                        smtp_sum,
                        StageSummary {
                            state: StageState::Uncertain,
                            label: "Not confirmed".to_string(),
                            detail: msg.clone(),
                        },
                        MailboxVerdict::UnconfirmedAntiEnumeration,
                        msg,
                    )
                } else if is_catch_all {
                    let msg = "Syntax valid and mail server accepts RCPT, but domain is configured as catch-all".to_string();
                    (
                        ValidationStatus::Valid,
                        Confidence::Medium,
                        smtp_sum,
                        StageSummary {
                            state: StageState::Uncertain,
                            label: "Catch-all".to_string(),
                            detail: msg.clone(),
                        },
                        MailboxVerdict::CatchAllDetected,
                        msg,
                    )
                } else {
                    let msg = "Syntax valid, MX resolved, and mail server accepted RCPT TO probe"
                        .to_string();
                    (
                        ValidationStatus::Valid,
                        Confidence::High,
                        smtp_sum,
                        StageSummary {
                            state: StageState::Passed,
                            label: "Accepted".to_string(),
                            detail: msg.clone(),
                        },
                        MailboxVerdict::ConfirmedAccepted,
                        msg,
                    )
                }
            }
            SmtpOutcome::RejectedPermanent => {
                let raw = smtp_report.raw_reply.as_deref().unwrap_or("");
                let msg = if raw.is_empty() {
                    "Mail server permanently rejected recipient address".to_string()
                } else {
                    format!("Mail server permanently rejected recipient: {raw}")
                };

                // Gmail's generic 5xx responses are not enough to prove that a
                // mailbox is missing. Only its specific 550 5.1.1 response is
                // treated as a definitive nonexistent-recipient signal.
                if is_consumer_gmail_address(&email)
                    && !is_definitive_gmail_nonexistent_rejection(&smtp_report)
                {
                    let cautious_msg = format!(
                        "Gmail returned a permanent SMTP rejection, but code {} / {} does not conclusively identify a nonexistent mailbox; mailbox status is unknown",
                        smtp_report
                            .status_code
                            .map_or_else(|| "unknown".to_string(), |code| code.to_string()),
                        smtp_report
                            .enhanced_code
                            .as_deref()
                            .unwrap_or("no enhanced status code")
                    );
                    (
                        ValidationStatus::Unknown,
                        Confidence::Low,
                        StageSummary {
                            state: StageState::Uncertain,
                            label: "Inconclusive".to_string(),
                            detail: smtp_report.detail.clone(),
                        },
                        StageSummary {
                            state: StageState::Uncertain,
                            label: "Not confirmed".to_string(),
                            detail: cautious_msg.clone(),
                        },
                        MailboxVerdict::Inconclusive,
                        cautious_msg,
                    )
                } else {
                    (
                        ValidationStatus::Invalid,
                        Confidence::High,
                        StageSummary {
                            state: StageState::Passed,
                            label: "Reachable".to_string(),
                            detail: smtp_report.detail.clone(),
                        },
                        StageSummary {
                            state: StageState::Failed,
                            label: "Rejected".to_string(),
                            detail: msg.clone(),
                        },
                        MailboxVerdict::ConfirmedRejected,
                        msg,
                    )
                }
            }
            SmtpOutcome::RateLimited => {
                let msg = format!(
                    "Syntax and MX verified, but SMTP verification was throttled/rate-limited: {}",
                    smtp_report.detail
                );
                (
                    ValidationStatus::Unknown,
                    Confidence::Medium,
                    StageSummary {
                        state: StageState::Uncertain,
                        label: "Rate limited".to_string(),
                        detail: smtp_report.detail.clone(),
                    },
                    StageSummary {
                        state: StageState::Uncertain,
                        label: "Not confirmed".to_string(),
                        detail: "Throttled by destination server".to_string(),
                    },
                    MailboxVerdict::Inconclusive,
                    msg,
                )
            }
            SmtpOutcome::TemporaryFailure => {
                let msg = format!(
                    "Syntax and MX verified, but SMTP returned temporary rejection/greylisting: {}",
                    smtp_report.detail
                );
                (
                    ValidationStatus::Unknown,
                    Confidence::Medium,
                    StageSummary {
                        state: StageState::Uncertain,
                        label: "Temporary fail".to_string(),
                        detail: smtp_report.detail.clone(),
                    },
                    StageSummary {
                        state: StageState::Uncertain,
                        label: "Not confirmed".to_string(),
                        detail: "Greylisted or temporarily deferred".to_string(),
                    },
                    MailboxVerdict::Inconclusive,
                    msg,
                )
            }
            SmtpOutcome::Timeout | SmtpOutcome::ConnectionRefused => {
                let label = if smtp_report.outcome == SmtpOutcome::Timeout {
                    "Timed out"
                } else {
                    "Refused"
                };
                let msg = format!(
                    "Syntax and MX verified, but SMTP port 25 unreachable ({label}): {}",
                    smtp_report.detail
                );
                (
                    ValidationStatus::Unknown,
                    Confidence::Medium,
                    StageSummary {
                        state: StageState::Uncertain,
                        label: label.to_string(),
                        detail: smtp_report.detail.clone(),
                    },
                    StageSummary {
                        state: StageState::Uncertain,
                        label: "Not confirmed".to_string(),
                        detail: "Mail server did not complete SMTP handshake".to_string(),
                    },
                    MailboxVerdict::Inconclusive,
                    msg,
                )
            }
            SmtpOutcome::TlsFailed => {
                let msg = format!(
                    "Syntax and MX verified, but SMTP STARTTLS negotiation failed (plaintext fallback refused): {}",
                    smtp_report.detail
                );
                (
                    ValidationStatus::Unknown,
                    Confidence::Medium,
                    StageSummary {
                        state: StageState::Uncertain,
                        label: "TLS failed".to_string(),
                        detail: smtp_report.detail.clone(),
                    },
                    StageSummary {
                        state: StageState::Uncertain,
                        label: "Not confirmed".to_string(),
                        detail:
                            "STARTTLS handshake/verification failed; plaintext fallback refused"
                                .to_string(),
                    },
                    MailboxVerdict::Inconclusive,
                    msg,
                )
            }
            SmtpOutcome::ProtocolError | SmtpOutcome::Skipped => {
                let msg = format!(
                    "Syntax and MX verified, but SMTP mailbox check was inconclusive: {}",
                    smtp_report.detail
                );
                (
                    ValidationStatus::Unknown,
                    Confidence::Medium,
                    StageSummary {
                        state: StageState::Uncertain,
                        label: "Inconclusive".to_string(),
                        detail: smtp_report.detail.clone(),
                    },
                    StageSummary {
                        state: StageState::Uncertain,
                        label: "Not confirmed".to_string(),
                        detail: "SMTP policy or protocol blocked verification".to_string(),
                    },
                    MailboxVerdict::Inconclusive,
                    msg,
                )
            }
        };

    ValidationResult {
        email,
        normalized_email,
        status,
        confidence,
        reason,
        duration_ms: elapsed.as_millis() as u64,
        provider_hint,
        syntax: syntax_summary,
        domain: domain_summary,
        mx: mx_summary,
        smtp: smtp_summary,
        mailbox: mailbox_summary,
        syntax_report,
        domain_report: Some(domain_report),
        smtp_report: Some(smtp_report),
        mailbox_verdict,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::validator::dns::{IpLookupOutcome, MockDnsLookup, MxLookupOutcome};
    use crate::validator::smtp::MockSmtpProber;

    fn setup_validator() -> (Arc<MockDnsLookup>, Arc<MockSmtpProber>, EmailValidator) {
        let dns = Arc::new(MockDnsLookup::new());
        let smtp = Arc::new(MockSmtpProber::new());
        let validator = EmailValidator::new(dns.clone(), smtp.clone(), Duration::from_secs(2));
        (dns, smtp, validator)
    }

    #[tokio::test]
    async fn gmail_accept_marks_valid_with_unconfirmed_mailbox_warning() {
        let (dns, _smtp, validator) = setup_validator();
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

        let result = validator
            .validate("alice@gmail.com", CancellationToken::new())
            .await;

        assert_eq!(result.status, ValidationStatus::Valid);
        assert_eq!(result.confidence, Confidence::Medium);
        assert_eq!(
            result.mailbox_verdict,
            MailboxVerdict::UnconfirmedAntiEnumeration
        );
        assert_eq!(result.mailbox.state, StageState::Uncertain);
        assert!(result.reason.contains("anti-enumeration"));
    }

    #[tokio::test]
    async fn gmail_specific_550_5_1_1_is_classified_as_nonexistent() {
        let (dns, smtp, validator) = setup_validator();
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
        smtp.insert(
            "missing@gmail.com",
            SmtpReport {
                outcome: SmtpOutcome::RejectedPermanent,
                host_tried: Some("gmail-smtp-in.l.google.com".to_string()),
                tls_upgraded: true,
                status_code: Some(550),
                enhanced_code: Some("5.1.1".to_string()),
                banner: None,
                capabilities: Vec::new(),
                raw_reply: Some(
                    "550 5.1.1 The email account that you tried to reach does not exist"
                        .to_string(),
                ),
                detail: "SMTP RCPT permanently rejected (550)".to_string(),
            },
        );

        let result = validator
            .validate("missing@gmail.com", CancellationToken::new())
            .await;

        assert_eq!(result.status, ValidationStatus::Invalid);
        assert_eq!(result.confidence, Confidence::High);
        assert_eq!(result.mailbox_verdict, MailboxVerdict::ConfirmedRejected);
    }

    #[tokio::test]
    async fn ambiguous_gmail_permanent_rejection_remains_unknown() {
        let (dns, smtp, validator) = setup_validator();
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
        smtp.insert(
            "maybe@gmail.com",
            SmtpReport {
                outcome: SmtpOutcome::RejectedPermanent,
                host_tried: Some("gmail-smtp-in.l.google.com".to_string()),
                tls_upgraded: true,
                status_code: Some(550),
                enhanced_code: Some("5.7.1".to_string()),
                banner: None,
                capabilities: Vec::new(),
                raw_reply: Some("550 5.7.1 Service unavailable".to_string()),
                detail: "SMTP policy rejection (550)".to_string(),
            },
        );

        let result = validator
            .validate("maybe@gmail.com", CancellationToken::new())
            .await;

        assert_eq!(result.status, ValidationStatus::Unknown);
        assert_eq!(result.confidence, Confidence::Low);
        assert_eq!(result.mailbox_verdict, MailboxVerdict::Inconclusive);
    }

    #[tokio::test]
    async fn smtp_timeout_after_valid_mx_preserves_evidence_as_unknown() {
        let (dns, smtp, validator) = setup_validator();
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
        smtp.insert(
            "blocked@gmail.com",
            SmtpReport {
                outcome: SmtpOutcome::Timeout,
                host_tried: Some("gmail-smtp-in.l.google.com".to_string()),
                tls_upgraded: false,
                status_code: None,
                enhanced_code: None,
                banner: None,
                capabilities: Vec::new(),
                raw_reply: None,
                detail: "SMTP connection timed out".to_string(),
            },
        );

        let result = validator
            .validate("blocked@gmail.com", CancellationToken::new())
            .await;

        assert_eq!(result.status, ValidationStatus::Unknown);
        assert_eq!(result.syntax.state, StageState::Passed);
        assert_eq!(result.domain.state, StageState::Passed);
        assert_eq!(result.mx.state, StageState::Passed);
        assert_eq!(result.smtp.state, StageState::Uncertain);
    }

    #[tokio::test]
    async fn detects_catch_all_when_enabled() {
        let dns = Arc::new(MockDnsLookup::new());
        let smtp = Arc::new(MockSmtpProber::new());
        dns.insert_mx(
            "catchall.org",
            MxLookupOutcome::Records(vec![MxHost {
                priority: 10,
                exchange: "mail.catchall.org".to_string(),
            }]),
        );
        dns.insert_ips(
            "mail.catchall.org",
            IpLookupOutcome::Found(vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
        );
        let validator =
            EmailValidator::new(dns, smtp, Duration::from_secs(2)).with_catch_all_probe(true);

        let result = validator
            .validate("user@catchall.org", CancellationToken::new())
            .await;
        assert_eq!(result.status, ValidationStatus::Valid);
        assert_eq!(result.mailbox_verdict, MailboxVerdict::CatchAllDetected);
        assert_eq!(result.confidence, Confidence::Medium);
    }
}
