use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::validator::{ValidationResult, ValidationStatus};

/// Thread-safe, lock-free progress and outcome counters for bulk scans.
pub struct ScanStats {
    has_known_total: AtomicBool,
    total_target: AtomicU64,
    queued: AtomicU64,
    completed: AtomicU64,
    valid: AtomicU64,
    invalid: AtomicU64,
    unknown: AtomicU64,
    skipped_lines: AtomicU64,
    reader_finished: AtomicBool,
    started_at: Instant,
}

impl ScanStats {
    /// Creates counters with a known pre-counted total target.
    pub fn new(total_target: u64) -> Self {
        Self {
            has_known_total: AtomicBool::new(true),
            total_target: AtomicU64::new(total_target),
            queued: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            valid: AtomicU64::new(0),
            invalid: AtomicU64::new(0),
            unknown: AtomicU64::new(0),
            skipped_lines: AtomicU64::new(0),
            reader_finished: AtomicBool::new(false),
            started_at: Instant::now(),
        }
    }

    /// Creates counters for one-pass streaming where total targets are discovered on the fly.
    pub fn streaming() -> Self {
        Self {
            has_known_total: AtomicBool::new(false),
            total_target: AtomicU64::new(0),
            queued: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            valid: AtomicU64::new(0),
            invalid: AtomicU64::new(0),
            unknown: AtomicU64::new(0),
            skipped_lines: AtomicU64::new(0),
            reader_finished: AtomicBool::new(false),
            started_at: Instant::now(),
        }
    }

    pub fn set_total_target(&self, total: u64) {
        self.total_target.store(total, Ordering::Relaxed);
        self.has_known_total.store(true, Ordering::Relaxed);
    }

    pub fn record_queued(&self) {
        self.queued.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_skipped(&self) {
        self.skipped_lines.fetch_add(1, Ordering::Relaxed);
    }

    pub fn mark_reader_finished(&self) {
        self.reader_finished.store(true, Ordering::Relaxed);
    }

    pub fn record_result(&self, result: &ValidationResult) {
        self.record_status(result.status);
    }

    pub fn record_status(&self, status: ValidationStatus) {
        match status {
            ValidationStatus::Valid => {
                self.valid.fetch_add(1, Ordering::Relaxed);
            }
            ValidationStatus::Invalid => {
                self.invalid.fetch_add(1, Ordering::Relaxed);
            }
            ValidationStatus::Unknown => {
                self.unknown.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.completed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let has_known_total = self.has_known_total.load(Ordering::Relaxed);
        let total_target_raw = self.total_target.load(Ordering::Relaxed);
        let queued = self.queued.load(Ordering::Relaxed);
        let completed = self.completed.load(Ordering::Relaxed);
        let valid = self.valid.load(Ordering::Relaxed);
        let invalid = self.invalid.load(Ordering::Relaxed);
        let unknown = self.unknown.load(Ordering::Relaxed);
        let skipped_lines = self.skipped_lines.load(Ordering::Relaxed);
        let reader_finished = self.reader_finished.load(Ordering::Relaxed);

        let total_target = if reader_finished {
            Some(queued)
        } else if has_known_total {
            Some(total_target_raw.max(queued))
        } else {
            None
        };
        let remaining = total_target.unwrap_or(queued).saturating_sub(completed);

        StatsSnapshot {
            total_target,
            queued,
            completed,
            valid,
            invalid,
            unknown,
            skipped_lines,
            remaining,
            reader_finished,
            elapsed: self.started_at.elapsed(),
        }
    }
}

/// Point-in-time immutable summary of scan metrics.
#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub total_target: Option<u64>,
    pub queued: u64,
    pub completed: u64,
    pub valid: u64,
    pub invalid: u64,
    pub unknown: u64,
    pub skipped_lines: u64,
    pub remaining: u64,
    pub reader_finished: bool,
    #[serde(skip)]
    pub elapsed: Duration,
}

impl StatsSnapshot {
    pub fn elapsed_secs(&self) -> f64 {
        self.elapsed.as_secs_f64()
    }

    pub fn emails_per_sec(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64();
        if secs <= 0.001 {
            self.completed as f64
        } else {
            self.completed as f64 / secs
        }
    }

    pub fn progress_ratio(&self) -> Option<f64> {
        let total = self.total_target?;
        if total == 0 {
            Some(if self.reader_finished { 1.0 } else { 0.0 })
        } else {
            Some((self.completed as f64 / total as f64).clamp(0.0, 1.0))
        }
    }

    pub fn valid_rate_pct(&self) -> f64 {
        if self.completed == 0 {
            0.0
        } else {
            (self.valid as f64 / self.completed as f64) * 100.0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validator::{Confidence, MailboxVerdict, StageState, StageSummary, SyntaxReport};

    fn fake_result(status: ValidationStatus) -> ValidationResult {
        let s = StageSummary {
            state: StageState::Passed,
            label: "Ok".to_string(),
            detail: String::new(),
        };
        ValidationResult {
            email: "a@b.com".to_string(),
            normalized_email: Some("a@b.com".to_string()),
            status,
            confidence: Confidence::High,
            reason: String::new(),
            duration_ms: 1,
            provider_hint: None,
            syntax: s.clone(),
            domain: s.clone(),
            mx: s.clone(),
            smtp: s.clone(),
            mailbox: s,
            syntax_report: SyntaxReport {
                valid: true,
                local_part: Some("a".to_string()),
                domain: Some("b.com".to_string()),
                ascii_domain: Some("b.com".to_string()),
                is_idn: false,
                detail: String::new(),
            },
            domain_report: None,
            smtp_report: None,
            mailbox_verdict: MailboxVerdict::ConfirmedAccepted,
        }
    }

    #[test]
    fn skipped_lines_do_not_count_as_checked_emails() {
        let stats = ScanStats::new(3);
        stats.record_skipped();
        stats.record_skipped();
        stats.record_queued();
        stats.record_queued();
        stats.record_queued();
        stats.record_result(&fake_result(ValidationStatus::Valid));
        stats.record_result(&fake_result(ValidationStatus::Invalid));
        stats.record_result(&fake_result(ValidationStatus::Unknown));
        stats.mark_reader_finished();

        let snap = stats.snapshot();
        assert_eq!(snap.total_target, Some(3));
        assert_eq!(snap.completed, 3);
        assert_eq!(snap.valid, 1);
        assert_eq!(snap.invalid, 1);
        assert_eq!(snap.unknown, 1);
        assert_eq!(snap.skipped_lines, 2);
        assert_eq!(snap.remaining, 0);
        assert!((snap.valid_rate_pct() - 33.3333).abs() < 0.01);
    }

    #[test]
    fn streaming_stats_start_unknown_and_finalize_at_eof() {
        let stats = ScanStats::streaming();
        stats.record_queued();
        stats.record_queued();
        stats.record_result(&fake_result(ValidationStatus::Valid));

        let mid = stats.snapshot();
        assert_eq!(mid.total_target, None);
        assert_eq!(mid.remaining, 1);
        assert_eq!(mid.progress_ratio(), None);

        stats.mark_reader_finished();
        let done = stats.snapshot();
        assert_eq!(done.total_target, Some(2));
        assert_eq!(done.remaining, 1);
        assert_eq!(done.progress_ratio(), Some(0.5));
    }
}
