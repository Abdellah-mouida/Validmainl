use std::path::PathBuf;
use thiserror::Error;

/// Top-level typed error for ValidMail library operations.
#[derive(Error, Debug)]
pub enum ValidMailError {
    #[error("missing input: provide an email address or -f <file>")]
    MissingInput,

    #[error("conflicting inputs: specify either a single email or -f <file>, not both")]
    ConflictingInputs,

    #[error("workers must be at least 1")]
    InvalidWorkerCount,

    #[error("timeout must be at least 1 second")]
    InvalidTimeout,

    #[error("unsupported output extension for '{path}': use .csv or .jsonl")]
    UnsupportedOutputFormat { path: PathBuf },

    #[error("output file already exists: '{path}' (refusing to overwrite)")]
    OutputAlreadyExists { path: PathBuf },

    #[error("failed to open input file '{path}'")]
    InputOpen {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to create output file '{path}'")]
    OutputCreate {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to write output record")]
    OutputWrite(#[source] std::io::Error),

    #[error("failed to serialize CSV record")]
    CsvSerialize(#[from] csv::Error),

    #[error("failed to serialize JSON record")]
    JsonSerialize(#[from] serde_json::Error),

    #[error("failed to initialize DNS resolver")]
    DnsInit(String),

    #[error("scan interrupted by user")]
    Interrupted,
}
