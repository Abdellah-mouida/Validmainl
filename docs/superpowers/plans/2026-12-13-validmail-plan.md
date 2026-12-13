# ValidMail Implementation Plan

> **For agentic workers:** Executing inline in this session following `writing-plans`, `rust-skills`, and `test-driven-development`.

**Goal:** Build `validmail`, a production-quality, memory-bounded async Rust CLI email validator with 4-stage verification, inline true-color terminal UI, streaming bulk mode, and CSV/JSONL exports.

**Architecture:** Thin `src/main.rs` over modular `src/lib.rs` (`cli`, `config`, `banner`, `validator`, `engine`, `output`, `utils`). Trait-abstracted DNS and SMTP stages enable deterministic mock testing alongside live `hickory-resolver` + `tokio::net::TcpStream` execution. Bounded `mpsc` + `JoinSet` pipeline streams input lines without loading files into RAM.

**Tech Stack:** Rust 2024, `tokio`, `tokio-util`, `clap`, `hickory-resolver`, `email_address`, `idna`, `crossterm`, `serde`, `serde_json`, `csv`, `thiserror`, `anyhow`, `criterion`.

**Spec:** `docs/superpowers/specs/2026-12-13-validmail-design.md`

---

## Global Constraints
- Binary named `validmail`; `cargo build --release` produces `target/release/validmail`.
- Supports `validmail "email"` and `validmail -f email.txt`, plus `--help`, `--version`, `--no-color`, `--workers`, `--timeout`, `--json`, `-o/--output`.
- Zero `.unwrap()` in production code paths; typed `thiserror` in library, `anyhow` in CLI.
- No lock guards held across `.await`.
- `--json` writes machine-readable JSON on `stdout`; progress/banner go to `stderr`.
- `-o/--output` never silently overwrites existing files.
- Gmail anti-enumeration: SMTP acceptance alone must not claim confirmed mailbox existence.

## Review Focus
1. Empty / whitespace-only / CRLF / malformed lines in bulk files must not crash or skew checked counts.
2. Port 25 blocked or SMTP timeout after valid DNS/MX must produce `UNKNOWN` with Syntax/Domain/MX evidence preserved, never `INVALID`.
3. Existing output file passed to `-o` must fail cleanly before scan starts without truncating or overwriting.
4. `Ctrl+C` during bulk scan must cancel in-flight network operations promptly, flush completed results, and exit cleanly.
5. Non-TTY stdout/stderr or `--no-color` must emit clean output without broken ANSI cursor artifacts.

---

### Task 1: Cargo Project Scaffold & Lints
- Create `Cargo.toml` (edition 2024, clippy lint groups, optimized `[profile.release]` with `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`), `.gitignore`, `LICENSE` (MIT), and minimal `src/lib.rs` / `src/main.rs`.
- Verify `cargo check` passes.

### Task 2: Core Domain Types, Errors, CLI & Config
- `src/utils/errors.rs`: `ValidMailError` (`thiserror`).
- `src/cli.rs`: `CliArgs` (`clap` derive) supporting positional email, `-f/--file`, `-o/--output`, `--workers`, `--timeout`, `--no-color`, `--json`.
- `src/config.rs`: `RunConfig`, `OutputFormat`, validation bounds (`workers >= 1`, `timeout >= 1`).
- `src/validator/mod.rs`: `ValidationResult`, `ValidationStatus` (`Valid`, `Invalid`, `Unknown`), `Confidence` (`High`, `Medium`, `Low`), `StageCheck`, `StageState`, `SyntaxReport`, `DomainReport`, `SmtpReport`, `MailboxAssessment`.

### Task 3: Stage 1 — Syntax Validator (TDD)
- `src/validator/syntax.rs`: `parse_and_validate_syntax(raw: &str) -> SyntaxReport` using `email_address` + `idna` + RFC length/dot/character checks.
- Tests for valid addresses, Gmail tags, IDN domains, missing/multiple `@`, invalid dots, overlong local/domain.

### Task 4: Stage 2 — DNS & Domain Verification with Bounded TTL Cache (TDD)
- `src/validator/dns.rs`: `DnsLookup` trait, `MxRecord`, `DnsResult`, `CachedDnsResolver` with TTL and capacity cap (10k), `HickoryDnsResolver` implementation, and `MockDnsLookup` for tests.
- `src/validator/domain.rs`: `verify_domain(domain: &str, dns: &dyn DnsLookup, timeout: Duration)` handling MX sorting, Null MX (RFC 7505), A/AAAA fallback, NXDOMAIN vs temporary DNS errors.

### Task 5: Stage 3 & 4 — SMTP Prober & Deliverability Classifier (TDD)
- `src/validator/smtp.rs`: `SmtpProber` trait, `SmtpProbeResult`, `SmtpOutcome`, `TcpSmtpProber` (`tokio::net::TcpStream`, `EHLO`/`HELO`, `MAIL FROM:<>`, `RCPT TO:<target>`, `QUIT`), per-domain rate/concurrency guard, `MockSmtpProber`.
- `src/validator/deliverability.rs`: `classify(...)` + `EmailValidator` orchestrating Stages 1–4 with cancellation & per-stage timeouts, Gmail anti-enumeration logic, and catch-all awareness.
- Tests using both `MockSmtpProber` and real local `tokio::net::TcpListener` mock SMTP servers.

### Task 6: Streaming Engine, Bounded Queue, Stats & Exporters (TDD)
- `src/engine/stats.rs`: Lock-free atomic `ScanStats` + `ScanSnapshot`.
- `src/engine/queue.rs`: Streaming async line reader (`tokio::io::BufReader`) with bounded `mpsc` channel, CRLF/LF trimming, empty-line skipping, line counter.
- `src/engine/worker.rs`: `JoinSet` bounded worker pool with `CancellationToken` + `ProgressEvent` channel.
- `src/output/export.rs`: Streaming CSV and JSONL writers with `OpenOptions::create_new(true)` overwrite protection.

### Task 7: Terminal UI, Branding, Animations & Main Entrypoint
- `src/output/colors.rs`: `#000000`..`#3D8BFF` true-color palette, `--no-color` / `NO_COLOR` / TTY fallback, Unicode vs ASCII icon set.
- `src/banner.rs`: Immediate ValidMail ASCII logo + subtle quick startup shimmer (skippable on non-TTY / `--no-color` / `--json`).
- `src/output/animation.rs`, `src/output/progress.rs`, `src/output/summary.rs`: Single-email card, live bulk scrolling output with pinned inline progress/stats footer, final summary card, and streaming `--json` stdout mode.
- `src/main.rs`: Signal handler (`Ctrl+C`), mode dispatch, clean exit codes.

### Task 8: Integration Tests & Benchmarks
- `tests/syntax_tests.rs`, `tests/dns_tests.rs`, `tests/smtp_tests.rs`, `tests/integration_tests.rs`.
- `benches/performance.rs` using `criterion` (syntax parsing + concurrent bulk mock pipeline).

### Task 9: Verification, Release Build, Docs & Install
- `cargo fmt --all`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test`, `cargo build --release`, `cargo bench`.
- Write `README.md`.
- Install `~/.local/bin/validmail`, verify CLI execution and measure peak RSS + throughput.
