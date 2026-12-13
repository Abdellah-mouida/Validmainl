# ValidMail Architecture & Design Specification

**Date:** 2026-12-13  
**Project:** ValidMail (`validmail`)  
**Language / Edition:** Rust (Edition 2024, MSRV 1.88+)  
**Target Platform:** Linux (Kali Linux primary, generic POSIX TTY & pipe-safe)

---

## 1. Purpose & Product Scope

ValidMail is a high-performance, memory-bounded, multi-stage CLI email validation engine built in Rust. Unlike regex-only validators, it performs structured verification across four stages—RFC/IDNA syntax parsing, asynchronous DNS/MX resolution with Null MX handling, non-intrusive SMTP server probing, and evidence-based deliverability classification—while respecting anti-enumeration, greylisting, rate limits, and Gmail's mailbox-verification limitations.

### Primary CLI Modes
- **Single-email validation:** `validmail "example@gmail.com"`
- **Bulk streaming validation:** `validmail -f email.txt`
- **Additional flags:**
  - `--workers <N>` (default: `20`, bounded worker concurrency)
  - `--timeout <SECS>` (default: `10`, per-stage network timeout budget)
  - `--no-color` (disables ANSI colors/styles; also respects `NO_COLOR` env var)
  - `--json` (machine-readable JSON on `stdout`; all progress/UI/banner sent to `stderr`)
  - `-o, --output <PATH>` (streaming CSV or JSONL export inferred from `.csv` / `.jsonl` / `.json`, with overwrite protection via `create_new(true)`)
  - `--help`, `--version`

---

## 2. Architectural Decisions & Trade-Offs

### 2.1 Terminal UI: Inline `crossterm` Renderer vs. Full-Screen `ratatui` TUI
- **Decision:** Inline ANSI/`crossterm` streaming renderer (`src/output/`) with synchronized `BufWriter` updates.
- **Trade-off:** Full-screen `ratatui` alternate-screen mode captures the whole viewport, hides scrollback history, and breaks simple shell piping/copy-paste workflows. Inline `crossterm` rendering preserves terminal scrollback, prints completed email rows immediately above a compact live status footer (progress bar, active stage, live counters, speed, elapsed time), degrades gracefully on non-TTY pipes / `--no-color` / `--json`, and avoids heavy UI state buffers so RAM stays flat on 100k+ line files.

### 2.2 Library / Binary Split (`src/lib.rs` + `src/main.rs`)
- **Decision:** Keep `src/main.rs` thin (CLI parsing, runtime bootstrap, exit code handling) and house all validation, engine, and rendering logic in `src/lib.rs` modules.
- **Trade-off:** Enables direct integration testing against library APIs and Criterion benchmarking without spawning subprocesses for every test case.

### 2.3 Validation Engine: Trait-Abstracted Stages vs. Monolithic Pipeline
- **Decision:** Abstract network I/O behind async traits (`DnsResolver` and `SmtpProber`) with production implementations (`HickoryDnsResolver`, `TcpSmtpProber`) and deterministic mock/in-memory implementations for unit/integration tests.
- **Trade-off:** Adds small trait definitions (`async fn` in traits, native since Rust 1.75) in exchange for 100% deterministic, offline-capable testing of NXDOMAIN, Null MX, DNS timeouts, SMTP 250/421/450/451/550 responses, greylisting, and Gmail anti-enumeration behavior.

### 2.4 SMTP Probing: Raw Async `tokio::net::TcpStream` vs. Heavy Mailer Crates
- **Decision:** Minimal, purpose-built async SMTP state machine (`EHLO` → optional capabilities inspection → `MAIL FROM:<>` → `RCPT TO:<target>` → `QUIT`) over `tokio::net::TcpStream` + `BufReader`.
- **Trade-off:** Mailer crates (`lettre`, etc.) are built to construct/send MIME emails and carry TLS/auth machinery we explicitly do not want (no auth, no login, no brute force). A focused ~200-line SMTP probe gives exact access to raw SMTP status codes, enhanced status codes (`5.1.1`, `4.2.1`, etc.), multi-line replies, ESMTP capabilities, connection errors, and strict per-phase timeouts.

### 2.5 DNS Resolution & Caching: `hickory-resolver` + Bounded TTL Cache
- **Decision:** Shared `hickory-resolver` (`TokioResolver` built from `/etc/resolv.conf`) wrapped with a bounded, TTL-respecting concurrent domain cache (`RwLock<HashMap<String, CachedDomainDns>>` capped at 10,000 entries with lazy/capacity eviction and coalescing via in-flight deduplication).
- **Trade-off:** Avoids redundant DNS queries when bulk lists share popular domains (e.g., `gmail.com`, `outlook.com`, `yahoo.com`) while bounding cache memory strictly to a few megabytes regardless of input file size.

---

## 3. Dependency Choices

| Crate | Version | Purpose & Justification |
|---|---|---|
| `tokio` | `1.54` (`rt-multi-thread`, `macros`, `net`, `io-util`, `fs`, `sync`, `time`, `signal`) | Async runtime, bounded channels, `JoinSet`, `BufReader`, `TcpStream`, `ctrl_c` |
| `tokio-util` | `0.7` (`rt` / `sync`) | `CancellationToken` for clean hierarchical `Ctrl+C` shutdown |
| `clap` | `4.6` (`derive`) | Ergonomic CLI parsing (`-f`, `-o`, `--workers`, `--timeout`, `--no-color`, `--json`, `--version`, `--help`) |
| `hickory-resolver` | `0.26` | Non-blocking async DNS MX / A / AAAA lookup using system resolver config |
| `email_address` | `0.2` | Mature RFC 5321/5322 email syntax validation without overly restrictive regexes |
| `idna` | `1.1` | IDNA2008 / Punycode ASCII normalization (`UTS #46`) for internationalized domains |
| `crossterm` | `0.29` | True-color RGB styling, TTY detection, inline cursor movement/clearing |
| `serde` / `serde_json` | `1.0` | Structured result serialization (`--json` and JSONL export) |
| `csv` | `1.4` | Streaming RFC 4180 CSV export (`-o out.csv`) |
| `thiserror` | `2.0` | Typed library error enums (`ValidMailError`, `ExportError`, etc.) |
| `anyhow` | `1.0` | Application-level error context chaining in CLI entrypoint |
| `criterion` *(dev)* | `0.8` | Statistical microbenchmarks for syntax parsing, classification, and pipeline throughput |

No unneeded dependencies (no `ratatui`, no regex engines, no heavy HTTP/TLS mailers, no unbounded caches).

---

## 4. Validation Engine & Classification Rules

### Stage 1 — Syntax (`src/validator/syntax.rs`)
- Reject empty input, whitespace inside address, missing `@`, multiple `@`, missing local/domain parts.
- Enforce RFC 5321 length limits: local-part ≤ 64 bytes, domain ≤ 253 bytes (after Punycode), total ≤ 254 bytes (or 320 max envelope), label ≤ 63 bytes.
- Normalize Unicode domains via `idna::domain_to_ascii_strict` (supporting IDNs while rejecting invalid Punycode/labels).
- Validate local-part and domain structure with `email_address::EmailAddress` plus explicit checks for consecutive dots, leading/trailing dots in unquoted local-parts, and valid TLD/hostname rules.
- Failure here produces `Status::Invalid` (`Confidence::High`) immediately—no wasted DNS/SMTP traffic.

### Stage 2 — Domain & DNS (`src/validator/dns.rs`, `src/validator/domain.rs`)
- Query MX records first via `DnsResolver::lookup_mx(ascii_domain)`.
- **Null MX (RFC 7505):** MX record with priority `0` and exchange `.` (empty target) → domain explicitly does not accept mail → `Status::Invalid` (`Confidence::High`).
- **MX found:** Sort by lowest priority value (RFC 5321 preference); filter unresolvable exchanges if A/AAAA needed.
- **No MX records:** Fallback check for `A` / `AAAA` records (RFC 5321 implicit MX). If neither MX nor A/AAAA exists (`NXDOMAIN` / `NoRecordsFound` across both) → `Status::Invalid` (`Confidence::High`).
- **DNS Timeout / SERVFAIL / Refused:** Classified as temporary DNS failure (`DnsOutcome::TemporaryError`), preserving reason; produces `Status::Unknown` (`Confidence::Low`) rather than falsely marking invalid.

### Stage 3 — Mail Server Verification (`src/validator/smtp.rs`)
- Connect over TCP port `25` to top MX host(s) (trying up to 2 highest-priority hosts if the first refuses/times out, respecting overall timeout budget and `CancellationToken`).
- Read banner (`220`), send `EHLO validmail.local` (fall back to `HELO` on `500`/`502`), record ESMTP capabilities (e.g., `STARTTLS`, `SIZE`, `8BITMIME`, `SMTPUTF8`).
- Send `MAIL FROM:<probe@validmail.local>`, then `RCPT TO:<target>`. Always send `QUIT` cleanly on drop/completion.
- **Never** send `AUTH`, `VRFY` brute-force loops, `DATA`, or passwords.
- **Anti-abuse & Rate-limit protection:**
  - Per-domain SMTP semaphore / concurrency cap (e.g., max 2–4 concurrent connections per MX domain) and short cooldown when a host returns `421` / `451` / `4.7.x` throttling so we never hammer providers.
  - Distinguish permanent `550 5.1.1` / `551` / `553` (`Rejected`) from temporary `421`/`450`/`451`/`452` (`TemporaryFailure` / greylisting), connection refused (`Unreachable`), port-25 timeout (`Timeout`), and `250`/`251` (`Accepted`).

### Stage 4 — Deliverability & Provider Intelligence (`src/validator/deliverability.rs`)
Evidence-based synthesis of Stages 1–3:
- **Gmail / Google Workspace (`gmail.com`, `googlemail.com`, `*.google.com` MX):**
  - Google frequently restricts/obscures mailbox existence or throttles residential/cloud port-25 probes and does not reliably expose mailbox existence to unauthenticated `RCPT TO` probes across all networks.
  - If Syntax + MX valid + SMTP reachable and `RCPT TO` returns explicit permanent `550 5.1.1` ("The email account that you tried to reach does not exist") → `Status::Invalid` (`Confidence::High`, noting Google permanent rejection).
  - If Syntax + MX valid + SMTP reachable and `RCPT TO` returns `250` → `Status::Valid` (`Confidence::Medium`, `MailboxStatus::UnconfirmedAntiEnumeration` — clearly stating infrastructure & server acceptance confirmed, mailbox existence not guaranteed due to Gmail anti-enumeration).
  - If Syntax + MX valid, but port 25 is blocked/timed out/throttled (`421`/`450`) → `Status::Unknown` (`Confidence::Medium` for domain/MX, explaining SMTP unconfirmed/blocked/throttled while retaining `Syntax: Valid`, `Domain: Resolved`, `MX: Found`).
- **Generic Domains:**
  - Explicit permanent rejection (`550`/`551`/`553`) → `Status::Invalid` (`Confidence::High`).
  - Optional catch-all probe: NOT sent aggressively on every address by default unless single-email mode or lightweight domain cache check? Actually, to avoid unnecessary traffic and anti-abuse flags on bulk scans, catch-all detection can be run once per non-provider domain on a random local-part only when `RCPT TO` accepts (`250`) in single-email mode (or cached per domain), marking `MailboxStatus::CatchAll` (`Confidence::Medium`) if the random address is also accepted! That keeps bulk scans respectful and fast while giving rich accuracy in single mode.
  - `250` acceptance (non-catch-all, non-anti-enumeration) → `Status::Valid` (`Confidence::High`).
  - Temporary SMTP error / timeout / connection refused after valid MX → `Status::Unknown` with exact stage evidence retained.

---

## 5. Concurrency, Streaming & Memory Model

```text
[File BufReader] --(bounded mpsc: 2*workers)--> [JoinSet Workers (N = --workers)]
                                                         |
                                            (bounded mpsc: 2*workers)
                                                         v
                                          [Output & Export Coordinator]
                                          ├─ Live TTY / stderr renderer
                                          ├─ JSON / stdout emitter
                                          └─ Streaming CSV / JSONL writer
```

- **Streaming Input:** `tokio::io::BufReader` reads one line at a time (`read_line` reusing a single `String` buffer), trims whitespace, skips empty lines, tracks line numbers, and sends jobs into a bounded `mpsc::channel` (capacity `workers * 2`). Memory stays O(workers), independent of input file size (10 lines or 1,000,000 lines).
- **Bounded Workers:** `JoinSet` spawns up to `--workers` (default 20) worker tasks pulling from a shared receiver (or `Semaphore`-gated `JoinSet` spawning up to `workers` active tasks). Backpressure naturally pauses file reading when workers are busy.
- **No Lock Across `.await`:** Statistics (`AtomicU64` counters for checked, valid, invalid, unknown, skipped/malformed) are lock-free atomics. DNS cache releases `RwLock` immediately before any async DNS lookup.
- **Cancellation:** `tokio::signal::ctrl_c()` triggers a root `CancellationToken`. Every network read/connect/wait selects on `token.cancelled()`. On `Ctrl+C`, workers stop pulling new items, close active sockets cleanly, flush partial export files, and print a clean interrupted summary.

---

## 6. Error Handling & Output Guarantees

- Library errors use `thiserror` (`ValidMailError`); CLI boundary uses `anyhow::Result` with contextual messages.
- Zero `.unwrap()` / `.expect()` on user input, file I/O, or network responses.
- Output files (`-o`): opened with `OpenOptions::new().write(true).create_new(true)` so existing files are **never** silently overwritten; clear error returned if the file already exists.
- `--json` mode: stdout receives strictly valid JSON (single object in single mode; JSON array or NDJSON/JSON summary—specifically a clean JSON object for single mode, and JSONL lines or JSON summary? Wait: in bulk `--json`, emitting newline-delimited JSON objects or a structured JSON report without breaking streaming: emitting one JSON line per result or a valid JSON stream—actually, JSONL per completed item on stdout OR a single JSON object `{ "results": [...], "summary": {...} }`? Wait: if 100k lines are processed without loading all into RAM, streaming JSONL or a streaming JSON writer `{"results":[...],"summary":{...}}` writes one item at a time to `BufWriter<Stdout>` so stdout is 100% valid single JSON document *and* O(1) memory! Even better: single mode outputs one pretty JSON `ValidationResult`; bulk `--json` streams valid JSON `{"results":[...],"summary":{...}}` incrementally with `BufWriter`!).

---

## 7. Testing Strategy

1. **Unit Tests (`src/**`):**
   - Syntax validator: valid Gmail/IDN/plus-tags/quoted locals vs malformed `@`, double dots, overlong local/domain, control chars.
   - DNS parser & cache: MX priority sorting, Null MX detection, A/AAAA fallback, NXDOMAIN vs TempFail, TTL expiration.
   - SMTP protocol parser: multi-line SMTP greetings/replies, 250/421/450/550 parsing, `EHLO` fallback to `HELO`, connection timeout, mock `TcpListener` SMTP server tests.
   - Deliverability classifier: Gmail anti-enumeration rules, catch-all detection, evidence preservation on partial failures.
2. **Integration Tests (`tests/`):**
   - Bulk streaming pipeline with mock DNS/SMTP backends: empty files, malformed lines, CRLF/LF, duplicate emails, 10,000+ line synthetic file verifying bounded memory/accuracy, stats totals, CSV/JSONL export, overwrite protection (`AlreadyExists` error), and `CancellationToken` graceful interruption.
3. **Benchmarks (`benches/performance.rs`):**
   - Criterion benchmarks for syntax validation throughput and concurrent mock pipeline throughput.
4. **CLI & Resource Verification:**
   - `cargo fmt --all`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test`, `cargo build --release`.
   - Measure binary size, throughput, and peak RSS (`/usr/bin/time -v`) on bulk inputs.
