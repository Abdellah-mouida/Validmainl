pub mod banner;
pub mod cli;
pub mod config;
pub mod engine;
pub mod output;
pub mod utils;
pub mod validator;

use std::io::{self, BufWriter, Write};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::banner::render_startup_banner;
use crate::config::{RunConfig, RunMode};
use crate::engine::queue::count_non_empty_lines_on_file;
use crate::engine::{EngineEvent, ScanStats, run_bulk_engine_from_file};
use crate::output::colors::Theme;
use crate::output::export::ResultExporter;
use crate::output::progress::{BulkLiveRenderer, SingleProgressView, render_single_result};
use crate::output::summary::render_bulk_summary;
use crate::utils::ValidMailError;
use crate::validator::deliverability::EmailValidator;
use crate::validator::dns::{CachedDnsLookup, DnsLookup, HickoryDnsLookup};
use crate::validator::smtp::{SmtpProber, TcpSmtpProber};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Executes ValidMail in either single-email or streaming bulk mode.
pub async fn run(config: RunConfig) -> Result<(), ValidMailError> {
    let dns = Arc::new(CachedDnsLookup::new(Arc::new(HickoryDnsLookup::new(
        config.timeout,
    )?)));
    let smtp = Arc::new(TcpSmtpProber::new());
    run_with_backends(config, dns, smtp).await
}

/// Executes ValidMail using injected DNS and SMTP backends (useful for integration tests).
pub async fn run_with_backends(
    config: RunConfig,
    dns: Arc<dyn DnsLookup>,
    smtp: Arc<dyn SmtpProber>,
) -> Result<(), ValidMailError> {
    let cancel = CancellationToken::new();
    let signal_cancel = cancel.clone();
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_cancel.cancel();
        }
    });
    let res = run_with_cancellation(config, dns, smtp, cancel).await;
    signal_task.abort();
    res
}

/// Executes ValidMail with injected backends and an explicit cancellation token.
pub async fn run_with_cancellation(
    config: RunConfig,
    dns: Arc<dyn DnsLookup>,
    smtp: Arc<dyn SmtpProber>,
    cancel: CancellationToken,
) -> Result<(), ValidMailError> {
    // Route progress/banner to stderr when `--json` is enabled so stdout stays pure JSON.
    let progress_theme = if config.json {
        Theme::for_stderr(config.no_color)
    } else {
        Theme::for_stdout(config.no_color)
    };

    match config.mode {
        RunMode::Single(ref email) => {
            let mut exporter = match (&config.output_path, config.output_format) {
                (Some(path), Some(fmt)) => Some(ResultExporter::create_new(path, fmt)?),
                _ => None,
            };

            if config.json {
                let mut err = BufWriter::new(io::stderr().lock());
                render_startup_banner(&mut err, &progress_theme).await;
            } else {
                let mut out = BufWriter::new(io::stdout().lock());
                render_startup_banner(&mut out, &progress_theme).await;
            }

            let validator =
                EmailValidator::new(dns, smtp, config.timeout).with_catch_all_probe(true);
            let mut progress = SingleProgressView::new(email, progress_theme);
            let result = validator
                .validate_with_progress(email, cancel.clone(), |stage| {
                    if config.json {
                        let mut err = io::stderr().lock();
                        progress.update(&mut err, stage);
                    } else {
                        let mut out = io::stdout().lock();
                        progress.update(&mut out, stage);
                    }
                })
                .await;

            if config.json {
                {
                    let mut err = io::stderr().lock();
                    progress.clear(&mut err);
                }
                let mut out = BufWriter::new(io::stdout().lock());
                serde_json::to_writer_pretty(&mut out, &result)?;
                out.write_all(b"\n").map_err(ValidMailError::OutputWrite)?;
                out.flush().map_err(ValidMailError::OutputWrite)?;
            } else {
                let mut out = BufWriter::new(io::stdout().lock());
                progress.clear(&mut out);
                render_single_result(&mut out, &result, &progress_theme);
            }

            if let Some(exp) = exporter.as_mut() {
                exp.write_result(&result)?;
                exp.flush()?;
            }
        }
        RunMode::Bulk(ref file) => {
            // Open input BEFORE creating any output file or rendering the banner so missing/unreadable
            // inputs fail cleanly without leaving empty export files or partial headers behind.
            let mut input_file =
                tokio::fs::File::open(file)
                    .await
                    .map_err(|source| ValidMailError::InputOpen {
                        path: file.to_path_buf(),
                        source,
                    })?;

            let mut exporter = match (&config.output_path, config.output_format) {
                (Some(path), Some(fmt)) => Some(ResultExporter::create_new(path, fmt)?),
                _ => None,
            };

            let (known_total, stats) = if config.count_first {
                let total = count_non_empty_lines_on_file(&mut input_file, file).await?;
                (Some(total), Arc::new(ScanStats::new(total)))
            } else {
                (None, Arc::new(ScanStats::streaming()))
            };

            if config.json {
                let mut err = BufWriter::new(io::stderr().lock());
                render_startup_banner(&mut err, &progress_theme).await;
            } else {
                let mut out = BufWriter::new(io::stdout().lock());
                render_startup_banner(&mut out, &progress_theme).await;
            }

            let validator = Arc::new(EmailValidator::new(dns, smtp, config.timeout));
            let (event_tx, mut event_rx) =
                mpsc::channel::<EngineEvent>((config.workers * 4).max(32));
            let engine_stats = Arc::clone(&stats);
            let engine_cancel = cancel.clone();
            let input_path = file.clone();
            let workers = config.workers;

            let engine_handle = tokio::spawn(async move {
                run_bulk_engine_from_file(
                    input_file,
                    input_path,
                    workers,
                    validator,
                    engine_stats,
                    event_tx,
                    engine_cancel,
                )
                .await
            });

            let mut ui = BulkLiveRenderer::new(progress_theme);
            if config.json {
                let mut err = BufWriter::new(io::stderr().lock());
                ui.print_header(&mut err, known_total, config.workers);
            } else {
                let mut out = BufWriter::new(io::stdout().lock());
                ui.print_header(&mut out, known_total, config.workers);
            }

            let mut ticker = tokio::time::interval(Duration::from_millis(90));
            let mut stdout_json = BufWriter::new(io::stdout().lock());

            loop {
                tokio::select! {
                    maybe_evt = event_rx.recv() => {
                        match maybe_evt {
                            Some(EngineEvent::Stage { email, stage }) => {
                                ui.on_stage(&email, stage);
                            }
                            Some(EngineEvent::Result(res)) => {
                                if let Some(exp) = exporter.as_mut() {
                                    exp.write_result(&res)?;
                                }
                                if config.json {
                                    serde_json::to_writer(&mut stdout_json, &*res)?;
                                    stdout_json.write_all(b"\n").map_err(ValidMailError::OutputWrite)?;
                                } else {
                                    let mut out = io::stdout().lock();
                                    ui.on_result(&mut out, &res);
                                }
                            }
                            Some(EngineEvent::ReaderError(_)) => {}
                            None => break,
                        }
                    }
                    _ = ticker.tick() => {
                        let snap = stats.snapshot();
                        if config.json {
                            let mut err = io::stderr().lock();
                            ui.tick_render(&mut err, &snap);
                        } else {
                            let mut out = io::stdout().lock();
                            ui.tick_render(&mut out, &snap);
                        }
                    }
                }
            }

            stdout_json.flush().map_err(ValidMailError::OutputWrite)?;
            drop(stdout_json);

            let engine_res = engine_handle.await;
            if let Some(exp) = exporter.as_mut() {
                exp.flush()?;
            }

            // Propagate unexpected I/O reader failures without emitting a bogus completion card.
            if let Ok(Err(err)) = engine_res {
                return Err(err);
            }

            let final_snap = stats.snapshot();
            let was_cancelled = cancel.is_cancelled();

            if config.json {
                let mut err = BufWriter::new(io::stderr().lock());
                ui.finish(&mut err, &final_snap, was_cancelled);
                render_bulk_summary(
                    &mut err,
                    &final_snap,
                    was_cancelled,
                    config.output_path.as_deref(),
                    &progress_theme,
                );
            } else {
                let mut out = BufWriter::new(io::stdout().lock());
                ui.finish(&mut out, &final_snap, was_cancelled);
                render_bulk_summary(
                    &mut out,
                    &final_snap,
                    was_cancelled,
                    config.output_path.as_deref(),
                    &progress_theme,
                );
            }
        }
    }

    Ok(())
}
