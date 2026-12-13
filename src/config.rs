use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cli::CliArgs;
use crate::utils::ValidMailError;

/// Execution mode selected by CLI inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunMode {
    Single(String),
    Bulk(PathBuf),
}

/// Supported file export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Csv,
    Jsonl,
}

impl OutputFormat {
    /// Infers export format from a file path extension.
    pub fn from_path(path: &Path) -> Result<Self, ValidMailError> {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("csv") => Ok(Self::Csv),
            Some("jsonl" | "ndjson") => Ok(Self::Jsonl),
            _ => Err(ValidMailError::UnsupportedOutputFormat {
                path: path.to_path_buf(),
            }),
        }
    }
}

/// Validated runtime configuration.
#[derive(Debug, Clone)]
pub struct RunConfig {
    pub mode: RunMode,
    pub output_path: Option<PathBuf>,
    pub output_format: Option<OutputFormat>,
    pub workers: usize,
    pub timeout: Duration,
    pub no_color: bool,
    pub json: bool,
    pub count_first: bool,
}

impl RunConfig {
    /// Validates and constructs runtime configuration from parsed CLI arguments.
    pub fn from_cli(args: CliArgs) -> Result<Self, ValidMailError> {
        let mode = match (args.email, args.file) {
            (Some(email), None) => RunMode::Single(email),
            (None, Some(file)) => RunMode::Bulk(file),
            (Some(_), Some(_)) => return Err(ValidMailError::ConflictingInputs),
            (None, None) => return Err(ValidMailError::MissingInput),
        };

        if args.workers == 0 {
            return Err(ValidMailError::InvalidWorkerCount);
        }
        if args.timeout == 0 {
            return Err(ValidMailError::InvalidTimeout);
        }

        let output_format = match &args.output {
            Some(path) => Some(OutputFormat::from_path(path)?),
            None => None,
        };

        let env_no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());

        Ok(Self {
            mode,
            output_path: args.output,
            output_format,
            workers: args.workers,
            timeout: Duration::from_secs(args.timeout),
            no_color: args.no_color || env_no_color,
            json: args.json,
            count_first: args.count_first,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> CliArgs {
        CliArgs {
            email: Some("test@gmail.com".to_string()),
            file: None,
            output: None,
            workers: 20,
            timeout: 10,
            no_color: true,
            json: false,
            count_first: false,
        }
    }

    #[test]
    fn rejects_zero_workers() {
        let mut args = base_args();
        args.workers = 0;
        assert!(matches!(
            RunConfig::from_cli(args),
            Err(ValidMailError::InvalidWorkerCount)
        ));
    }

    #[test]
    fn rejects_zero_timeout() {
        let mut args = base_args();
        args.timeout = 0;
        assert!(matches!(
            RunConfig::from_cli(args),
            Err(ValidMailError::InvalidTimeout)
        ));
    }

    #[test]
    fn rejects_missing_input() {
        let mut args = base_args();
        args.email = None;
        assert!(matches!(
            RunConfig::from_cli(args),
            Err(ValidMailError::MissingInput)
        ));
    }

    #[test]
    fn detects_csv_and_jsonl_formats() {
        assert_eq!(
            OutputFormat::from_path(Path::new("results.CSV")).expect("csv"),
            OutputFormat::Csv
        );
        assert_eq!(
            OutputFormat::from_path(Path::new("results.jsonl")).expect("jsonl"),
            OutputFormat::Jsonl
        );
        assert!(matches!(
            OutputFormat::from_path(Path::new("results.txt")),
            Err(ValidMailError::UnsupportedOutputFormat { .. })
        ));
    }
}
