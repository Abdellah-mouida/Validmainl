use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::engine::queue::{EmailJob, stream_email_lines};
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

/// Runs streaming bulk validation with bounded queues and bounded worker concurrency.
pub async fn run_bulk_engine(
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
        if let Err(err) =
            stream_email_lines(&input_path, job_tx, reader_stats, reader_cancel).await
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
                            s.record_result(&result);
                            let _ = tx.send(EngineEvent::Result(Box::new(result))).await;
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

    // Drain any aborted/finished tasks cleanly.
    while active.join_next().await.is_some() {}

    match reader_handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err),
        Err(_) => {}
    }

    Ok(stats.snapshot())
}
