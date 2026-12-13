use std::path::PathBuf;

use clap::Parser;

/// ValidMail — High-performance multi-stage email validation CLI.
#[derive(Parser, Debug, Clone)]
#[command(
    name = "validmail",
    version,
    about = "High-performance multi-stage email validator",
    long_about = "ValidMail performs multi-stage email verification: RFC/IDNA syntax parsing, \
                  async DNS/MX resolution, cautious SMTP probing, and evidence-based \
                  deliverability classification."
)]
pub struct CliArgs {
    /// Single email address to validate
    #[arg(value_name = "EMAIL", conflicts_with = "file")]
    pub email: Option<String>,

    /// Path to a newline-delimited email list file for bulk validation
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    pub file: Option<PathBuf>,

    /// Write structured results to a file (.csv or .jsonl) without overwriting existing files
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: Option<PathBuf>,

    /// Number of concurrent validation workers
    #[arg(long = "workers", default_value_t = 20, value_name = "N")]
    pub workers: usize,

    /// Per-stage network timeout in seconds
    #[arg(long = "timeout", default_value_t = 10, value_name = "SECONDS")]
    pub timeout: u64,

    /// Disable terminal colors and animations
    #[arg(long = "no-color")]
    pub no_color: bool,

    /// Emit machine-readable JSON on stdout (progress/UI routed to stderr)
    #[arg(long = "json")]
    pub json: bool,

    /// Pre-count input lines before scanning (two-pass read) to show exact % from start
    #[arg(long = "count-first")]
    pub count_first: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_email() {
        let args = CliArgs::try_parse_from(["validmail", "user@example.com"]).expect("parse");
        assert_eq!(args.email.as_deref(), Some("user@example.com"));
        assert!(args.file.is_none());
        assert_eq!(args.workers, 20);
        assert_eq!(args.timeout, 10);
    }

    #[test]
    fn parses_bulk_flags() {
        let args = CliArgs::try_parse_from([
            "validmail",
            "-f",
            "emails.txt",
            "--workers",
            "40",
            "--timeout",
            "5",
            "--no-color",
            "--json",
            "-o",
            "out.jsonl",
        ])
        .expect("parse");
        assert_eq!(args.file, Some(PathBuf::from("emails.txt")));
        assert_eq!(args.output, Some(PathBuf::from("out.jsonl")));
        assert_eq!(args.workers, 40);
        assert_eq!(args.timeout, 5);
        assert!(args.no_color);
        assert!(args.json);
    }

    #[test]
    fn rejects_email_and_file_together() {
        let res = CliArgs::try_parse_from(["validmail", "a@b.com", "-f", "list.txt"]);
        assert!(res.is_err());
    }
}
