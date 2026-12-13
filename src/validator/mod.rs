pub mod deliverability;
pub mod dns;
pub mod domain;
pub mod smtp;
pub mod syntax;

use serde::{Deserialize, Serialize};

/// Final classification of an email validation run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ValidationStatus {
    Valid,
    Invalid,
    Unknown,
}

impl ValidationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "VALID",
            Self::Invalid => "INVALID",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// Confidence level associated with the final verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
        }
    }
}

/// Visual state of an individual verification stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageState {
    Passed,
    Failed,
    Uncertain,
    Skipped,
}

/// Summary of a single pipeline stage for structured display and export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageSummary {
    pub state: StageState,
    pub label: String,
    pub detail: String,
}

/// Stage 1 output: parsed email syntax and normalized ASCII domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxReport {
    pub valid: bool,
    pub local_part: Option<String>,
    pub domain: Option<String>,
    pub ascii_domain: Option<String>,
    pub is_idn: bool,
    pub detail: String,
}

/// An MX host returned from DNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MxHost {
    pub priority: u16,
    pub exchange: String,
}

/// Domain/DNS classification from Stage 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStatus {
    MxFound,
    ImplicitMxFallback,
    NullMx,
    Nonexistent,
    NoMailInfrastructure,
    TemporaryError,
}

/// Stage 2 output: domain existence, MX records, and DNS health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainReport {
    pub status: DomainStatus,
    pub mx_hosts: Vec<MxHost>,
    pub resolved_ips: usize,
    pub from_cache: bool,
    pub detail: String,
}

/// SMTP RCPT verification outcome from Stage 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpOutcome {
    Accepted,
    RejectedPermanent,
    TemporaryFailure,
    RateLimited,
    ConnectionRefused,
    Timeout,
    TlsFailed,
    ProtocolError,
    Skipped,
}

/// Stage 3 output: SMTP reachability, capabilities, and response metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpReport {
    pub outcome: SmtpOutcome,
    pub host_tried: Option<String>,
    pub tls_upgraded: bool,
    pub status_code: Option<u16>,
    pub enhanced_code: Option<String>,
    pub banner: Option<String>,
    pub capabilities: Vec<String>,
    pub raw_reply: Option<String>,
    pub detail: String,
}

/// Stage 4 mailbox-level assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxVerdict {
    ConfirmedAccepted,
    ConfirmedRejected,
    UnconfirmedAntiEnumeration,
    CatchAllDetected,
    Inconclusive,
    NotApplicable,
}

impl MailboxVerdict {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ConfirmedAccepted => "Accepted",
            Self::ConfirmedRejected => "Rejected",
            Self::UnconfirmedAntiEnumeration => "Not confirmed",
            Self::CatchAllDetected => "Catch-all",
            Self::Inconclusive => "Inconclusive",
            Self::NotApplicable => "Skipped",
        }
    }
}

/// Complete structured validation report for one email address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationResult {
    pub email: String,
    pub normalized_email: Option<String>,
    pub status: ValidationStatus,
    pub confidence: Confidence,
    pub reason: String,
    pub duration_ms: u64,
    pub provider_hint: Option<String>,
    pub syntax: StageSummary,
    pub domain: StageSummary,
    pub mx: StageSummary,
    pub smtp: StageSummary,
    pub mailbox: StageSummary,
    pub syntax_report: SyntaxReport,
    pub domain_report: Option<DomainReport>,
    pub smtp_report: Option<SmtpReport>,
    pub mailbox_verdict: MailboxVerdict,
}
