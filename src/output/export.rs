use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;

use serde::Serialize;

use crate::config::OutputFormat;
use crate::utils::ValidMailError;
use crate::validator::ValidationResult;

#[derive(Serialize)]
struct CsvRow<'a> {
    email: &'a str,
    normalized_email: &'a str,
    status: &'static str,
    confidence: &'static str,
    syntax: &'a str,
    domain: &'a str,
    mx: &'a str,
    smtp: &'a str,
    mailbox: &'a str,
    mailbox_verdict: &'static str,
    provider: &'a str,
    duration_ms: u64,
    reason: &'a str,
}

enum ExporterInner {
    Csv(Box<csv::Writer<BufWriter<File>>>),
    Jsonl(BufWriter<File>),
}

/// Streaming exporter for CSV and JSONL result files with overwrite protection.
pub struct ResultExporter {
    inner: ExporterInner,
}

impl ResultExporter {
    /// Creates a new output file, refusing to overwrite if it already exists.
    pub fn create_new(path: &Path, format: OutputFormat) -> Result<Self, ValidMailError> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|source| {
                if source.kind() == std::io::ErrorKind::AlreadyExists {
                    ValidMailError::OutputAlreadyExists {
                        path: path.to_path_buf(),
                    }
                } else {
                    ValidMailError::OutputCreate {
                        path: path.to_path_buf(),
                        source,
                    }
                }
            })?;

        let buffered = BufWriter::with_capacity(32 * 1024, file);
        let inner = match format {
            OutputFormat::Csv => ExporterInner::Csv(Box::new(csv::Writer::from_writer(buffered))),
            OutputFormat::Jsonl => ExporterInner::Jsonl(buffered),
        };
        Ok(Self { inner })
    }

    pub fn write_result(&mut self, res: &ValidationResult) -> Result<(), ValidMailError> {
        match &mut self.inner {
            ExporterInner::Csv(writer) => {
                let row = CsvRow {
                    email: &res.email,
                    normalized_email: res.normalized_email.as_deref().unwrap_or(""),
                    status: res.status.as_str(),
                    confidence: res.confidence.as_str(),
                    syntax: &res.syntax.label,
                    domain: &res.domain.label,
                    mx: &res.mx.label,
                    smtp: &res.smtp.label,
                    mailbox: &res.mailbox.label,
                    mailbox_verdict: res.mailbox_verdict.label(),
                    provider: res.provider_hint.as_deref().unwrap_or(""),
                    duration_ms: res.duration_ms,
                    reason: &res.reason,
                };
                writer.serialize(row)?;
            }
            ExporterInner::Jsonl(writer) => {
                serde_json::to_writer(&mut *writer, res)?;
                writer
                    .write_all(b"\n")
                    .map_err(ValidMailError::OutputWrite)?;
            }
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), ValidMailError> {
        match &mut self.inner {
            ExporterInner::Csv(writer) => writer.flush().map_err(ValidMailError::OutputWrite),
            ExporterInner::Jsonl(writer) => writer.flush().map_err(ValidMailError::OutputWrite),
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::validator::{
        Confidence, MailboxVerdict, StageState, StageSummary, SyntaxReport, ValidationStatus,
    };

    fn sample_result() -> ValidationResult {
        let s = StageSummary {
            state: StageState::Passed,
            label: "Valid".to_string(),
            detail: "ok".to_string(),
        };
        ValidationResult {
            email: "alice@gmail.com".to_string(),
            normalized_email: Some("alice@gmail.com".to_string()),
            status: ValidationStatus::Valid,
            confidence: Confidence::Medium,
            reason: "Syntax valid; Gmail anti-enumeration".to_string(),
            duration_ms: 12,
            provider_hint: Some("Google / Gmail".to_string()),
            syntax: s.clone(),
            domain: s.clone(),
            mx: s.clone(),
            smtp: s.clone(),
            mailbox: StageSummary {
                state: StageState::Uncertain,
                label: "Not confirmed".to_string(),
                detail: "anti-enum".to_string(),
            },
            syntax_report: SyntaxReport {
                valid: true,
                local_part: Some("alice".to_string()),
                domain: Some("gmail.com".to_string()),
                ascii_domain: Some("gmail.com".to_string()),
                is_idn: false,
                detail: "Valid".to_string(),
            },
            domain_report: None,
            smtp_report: None,
            mailbox_verdict: MailboxVerdict::UnconfirmedAntiEnumeration,
        }
    }

    #[test]
    fn refuses_to_overwrite_existing_file() {
        let dir = tempdir().expect("dir");
        let path = dir.path().join("results.csv");
        std::fs::write(&path, "existing").expect("seed");

        let err = ResultExporter::create_new(&path, OutputFormat::Csv);
        assert!(matches!(
            err,
            Err(ValidMailError::OutputAlreadyExists { .. })
        ));
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "existing");
    }

    #[test]
    fn streams_csv_and_jsonl_records() {
        let dir = tempdir().expect("dir");
        let csv_path = dir.path().join("out.csv");
        let jsonl_path = dir.path().join("out.jsonl");

        let mut csv_exp = ResultExporter::create_new(&csv_path, OutputFormat::Csv).expect("csv");
        csv_exp.write_result(&sample_result()).expect("write");
        csv_exp.flush().expect("flush");

        let csv_text = std::fs::read_to_string(&csv_path).expect("read csv");
        assert!(csv_text.contains("alice@gmail.com"));
        assert!(csv_text.contains("VALID"));

        let mut jsonl_exp =
            ResultExporter::create_new(&jsonl_path, OutputFormat::Jsonl).expect("jsonl");
        jsonl_exp.write_result(&sample_result()).expect("write");
        jsonl_exp.flush().expect("flush");

        let jsonl_text = std::fs::read_to_string(&jsonl_path).expect("read jsonl");
        let parsed: serde_json::Value =
            serde_json::from_str(jsonl_text.trim()).expect("valid json line");
        assert_eq!(parsed["email"], "alice@gmail.com");
        assert_eq!(parsed["status"], "VALID");
    }
}
