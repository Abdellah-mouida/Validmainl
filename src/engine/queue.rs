use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::engine::stats::ScanStats;
use crate::utils::ValidMailError;

const IO_BUFFER_CAPACITY: usize = 64 * 1024;

/// A single queued email item read from the input stream.
#[derive(Debug, Clone)]
pub struct EmailJob {
    pub line_number: u64,
    pub raw_email: String,
}

/// Counts non-empty trimmed lines in a streaming pass and rewinds the file back to offset 0.
pub async fn count_non_empty_lines_on_file(
    file: &mut File,
    path: &Path,
) -> Result<u64, ValidMailError> {
    file.seek(std::io::SeekFrom::Start(0))
        .await
        .map_err(|source| ValidMailError::InputOpen {
            path: path.to_path_buf(),
            source,
        })?;
    let mut reader = BufReader::with_capacity(IO_BUFFER_CAPACITY, file);
    let mut buf = Vec::with_capacity(512);
    let mut count = 0u64;

    loop {
        buf.clear();
        let read = reader.read_until(b'\n', &mut buf).await.map_err(|source| {
            ValidMailError::InputOpen {
                path: path.to_path_buf(),
                source,
            }
        })?;
        if read == 0 {
            break;
        }
        let has_non_ws = buf
            .iter()
            .any(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
        if has_non_ws {
            count += 1;
        }
    }

    let inner = reader.into_inner();
    inner
        .seek(std::io::SeekFrom::Start(0))
        .await
        .map_err(|source| ValidMailError::InputOpen {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(count)
}

/// Counts non-empty trimmed lines in a streaming pass without loading the file into RAM.
pub async fn count_non_empty_lines(path: &Path) -> Result<u64, ValidMailError> {
    let mut file = File::open(path)
        .await
        .map_err(|source| ValidMailError::InputOpen {
            path: path.to_path_buf(),
            source,
        })?;
    count_non_empty_lines_on_file(&mut file, path).await
}

/// Streams email addresses line-by-line from an already-opened file into a bounded channel.
pub async fn stream_email_lines_from_file(
    file: File,
    path: PathBuf,
    tx: mpsc::Sender<EmailJob>,
    stats: Arc<ScanStats>,
    cancel: CancellationToken,
) -> Result<(), ValidMailError> {
    let mut reader = BufReader::with_capacity(IO_BUFFER_CAPACITY, file);
    let mut buf = Vec::with_capacity(512);
    let mut line_number = 0u64;

    loop {
        if cancel.is_cancelled() {
            break;
        }

        buf.clear();
        let read = tokio::select! {
            _ = cancel.cancelled() => break,
            res = reader.read_until(b'\n', &mut buf) => {
                res.map_err(|source| ValidMailError::InputOpen {
                    path: path.clone(),
                    source,
                })?
            }
        };
        if read == 0 {
            break;
        }
        line_number += 1;

        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            stats.record_skipped();
            continue;
        }

        let job = EmailJob {
            line_number,
            raw_email: trimmed.to_string(),
        };

        // Reserve a bounded channel slot BEFORE incrementing queued so queued reflects
        // jobs actually accepted into the pipeline when cancelled mid-stream.
        let permit = tokio::select! {
            _ = cancel.cancelled() => break,
            res = tx.reserve() => match res {
                Ok(p) => p,
                Err(_) => break,
            }
        };
        stats.record_queued();
        permit.send(job);
    }

    stats.mark_reader_finished();
    Ok(())
}

/// Streams email addresses line-by-line into a bounded channel with backpressure.
pub async fn stream_email_lines(
    path: &Path,
    tx: mpsc::Sender<EmailJob>,
    stats: Arc<ScanStats>,
    cancel: CancellationToken,
) -> Result<(), ValidMailError> {
    let file = File::open(path)
        .await
        .map_err(|source| ValidMailError::InputOpen {
            path: path.to_path_buf(),
            source,
        })?;
    stream_email_lines_from_file(file, path.to_path_buf(), tx, stats, cancel).await
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::NamedTempFile;

    use super::*;

    #[tokio::test]
    async fn streams_crlf_and_skips_empty_lines_with_bounded_queue() {
        let mut tmp = NamedTempFile::new().expect("temp");
        write!(
            tmp,
            "  first@gmail.com  \r\n\r\n   \t  \nsecond@gmail.com\nbad line\n"
        )
        .expect("write");

        let count = count_non_empty_lines(tmp.path()).await.expect("count");
        assert_eq!(count, 3);

        let stats = Arc::new(ScanStats::new(count));
        let (tx, mut rx) = mpsc::channel(2);
        let path = tmp.path().to_path_buf();
        let stats_reader = Arc::clone(&stats);

        let reader_task = tokio::spawn(async move {
            stream_email_lines(&path, tx, stats_reader, CancellationToken::new()).await
        });

        let mut collected = Vec::new();
        while let Some(job) = rx.recv().await {
            collected.push(job.raw_email);
        }
        reader_task.await.expect("join").expect("stream");

        assert_eq!(
            collected,
            vec!["first@gmail.com", "second@gmail.com", "bad line"]
        );
        let snap = stats.snapshot();
        assert_eq!(snap.queued, 3);
        assert_eq!(snap.skipped_lines, 2);
    }
}
