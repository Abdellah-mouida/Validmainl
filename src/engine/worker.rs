use std::path::PathBuf;
use std::sync::Arc;

use tokio::fs::File;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::engine::queue::{EmailJob, stream_email_lines_from_file};
use crate::engine::stats::{ScanStats, StatsSnapshot};
use crate::utils::ValidMailError;
use crate::validator::ValidationResult;
use crate::validator::deliverability::{EmailValidator, ValidationStage};

/// Events emitted by the bulk validation engine to the UI and export coordinator.
#[derive(Debug, Clone)]
pub enum EngineEvent {
    Stage {
        email: String,
        stage: ValidationStage,
    },
    Result(Box<ValidationResult>),
    ReaderError(String),
}

/// Runs streaming bulk validation from an already-opened input file (single-pass I/O).
pub async fn run_bulk_engine_from_file(
    input_file: File,
    input_path: PathBuf,
    workers: usize,
    validator: Arc<EmailValidator>,
    stats: Arc<ScanStats>,
    event_tx: mpsc::Sender<EngineEvent>,
    cancel: CancellationToken,
) -> Result<StatsSnapshot, ValidMailError> {
    let queue_cap = (workers * 2).max(16);
    let (job_tx, mut job_rx) = mpsc::channel::<EmailJob>(queue_cap);

    let reader_stats = Arc::clone(&stats);
    let reader_cancel = cancel.clone();
    let reader_event_tx = event_tx.clone();
    let reader_handle = tokio::spawn(async move {
        if let Err(err) = stream_email_lines_from_file(
            input_file,
            input_path,
            job_tx,
            reader_stats,
            reader_cancel,
        )
        .await
        {
            let _ = reader_event_tx
                .send(EngineEvent::ReaderError(err.to_string()))
                .await;
            return Err(err);
        }
        Ok(())
    });

    let mut active = JoinSet::new();
    let mut input_closed = false;

    loop {
        if cancel.is_cancelled() {
            active.abort_all();
            break;
        }

        tokio::select! {
            _ = cancel.cancelled() => {
                active.abort_all();
                break;
            }
            maybe_job = job_rx.recv(), if !input_closed && active.len() < workers => {
                match maybe_job {
                    Some(job) => {
                        let v = Arc::clone(&validator);
                        let s = Arc::clone(&stats);
                        let tx = event_tx.clone();
                        let task_cancel = cancel.child_token();
                        active.spawn(async move {
                            let email_label = job.raw_email.clone();
                            let result = v
                                .validate_with_progress(&job.raw_email, task_cancel, |stage| {
                                    let _ = tx.try_send(EngineEvent::Stage {
                                        email: email_label.clone(),
                                        stage,
                                    });
                                })
                                .await;
                            // Reserve event capacity before mutating stats so completed counts
                            // and emitted/exported results cannot diverge if aborted mid-await.
                            let status = result.status;
                            if let Ok(permit) = tx.reserve().await {
                                s.record_status(status);
                                permit.send(EngineEvent::Result(Box::new(result)));
                            }
                        });
                    }
                    None => {
                        input_closed = true;
                        if active.is_empty() {
                            break;
                        }
                    }
                }
            }
            Some(_) = active.join_next(), if !active.is_empty() => {
                if input_closed && active.is_empty() {
                    break;
                }
            }
        }
    }

    // Drain any aborted/finished worker tasks cleanly so no task holds `event_tx` or sockets.
    while active.join_next().await.is_some() {}

    match reader_handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err),
        Err(_) => {}
    }

    Ok(stats.snapshot())
}

/// Opens `input_path` and runs streaming bulk validation with bounded queues and concurrency.
pub async fn run_bulk_engine(
    input_path: PathBuf,
    workers: usize,
    validator: Arc<EmailValidator>,
    stats: Arc<ScanStats>,
    event_tx: mpsc::Sender<EngineEvent>,
    cancel: CancellationToken,
) -> Result<StatsSnapshot, ValidMailError> {
    let file = File::open(&input_path)
        .await
        .map_err(|source| ValidMailError::InputOpen {
            path: input_path.clone(),
            source,
        })?;
    run_bulk_engine_from_file(
        file, input_path, workers, validator, stats, event_tx, cancel,
    )
    .await
}
