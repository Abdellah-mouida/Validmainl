# ValidMail

**ValidMail** (`validmail`) is a high-performance, memory-efficient, multi-stage asynchronous email validation CLI written in Rust for Linux (including Kali Linux). It goes far beyond regex checks by running RFC syntax parsing, async DNS/MX resolution with TTL caching, cautious non-intrusive SMTP probing, and evidence-based deliverability classification—wrapped in a dark-navy and full-black terminal interface.

## Features

- **4-Stage Verification Engine**
  1. **Syntax Validation:** RFC 5321/5322 parsing via `email_address` + IDNA/Punycode normalization via `idna`, checking length limits (64-byte local-part, 255-byte domain, 254-byte total), dot placement, and internationalized domains.
  2. **Domain & MX Verification:** Async DNS resolution via `hickory-resolver` with bounded TTL caching (`5m` positive, `60s` negative), MX priority sorting, RFC 7505 Null MX detection (`0 .`), implicit A/AAAA fallback, and separation of permanent NXDOMAIN from temporary resolver timeouts.
  3. **SMTP Server Verification (with STARTTLS):** Non-intrusive async probe (`EHLO` / `HELO` fallback -> `STARTTLS` via `tokio-rustls` + `webpki-roots` when advertised -> post-TLS `EHLO` -> `MAIL FROM` -> `RCPT TO` -> `QUIT`) with strict SNI & X.509 certificate verification, handshake timeouts, no insecure plaintext fallback after a failed TLS upgrade, bounded multiline response parsing, per-domain concurrency limits, `421` rate-limit cooldowns, and policy/blocklist detection. Never performs logins, brute-forcing, or exploitation.
  4. **Evidence-Based Deliverability Classification:** Distinguishes definitive rejections (`INVALID`), confirmed or infrastructure-verified acceptance (`VALID`), catch-all domains, anti-enumeration providers (such as Gmail / Google Workspace), and transient, TLS-failed, or blocked checks (`UNKNOWN` with detailed reason).
- **One-Pass Streaming Bulk Engine:** Single-pass line-by-line `BufReader` streaming with bounded `mpsc` backpressure and a bounded `JoinSet` worker pool (`--workers`), keeping RAM flat even on hundreds of thousands of lines without pre-counting the file (optional `--count-first` enables two-pass upfront line counting).
- **Polished Inline Terminal UI:** Immediate gradient ASCII branding, `#000000`/`#080D1A`/`#173B70`/`#3D8BFF` true-color palette, live progress bar, active stage display, live statistics, and final `SCAN COMPLETED` summary—with automatic `--no-color`, non-TTY, and ASCII icon fallbacks.
- **Machine-Readable & Export Modes:** `--json` emits clean JSON / NDJSON on `stdout` while routing progress to `stderr`; `-o, --output` streams results to `.csv` or `.jsonl` with `O_CREAT | O_EXCL` overwrite protection.
- **Graceful Cancellation:** Handles `Ctrl+C` (`SIGINT`) via `CancellationToken`, draining cleanly and flushing partial exports and summary statistics.

## Installation

### Prerequisites

- Rust toolchain (`rustc >= 1.88`, `cargo`)
- Linux / Kali Linux (Zsh or Bash)

### Build from source

```zsh
cargo build --release
```

The optimized binary is written to `target/release/validmail`.

### Install for current user

```zsh
mkdir -p ~/.local/bin
cp target/release/validmail ~/.local/bin/validmail
```

If `~/.local/bin` is not already in your `PATH`, add this line to `~/.zshrc` and reload your shell:

```zsh
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

Verify installation:

```zsh
validmail --version
validmail --help
```

## Usage

### Single-email validation

```zsh
validmail "example@gmail.com"
```

### Bulk validation from file

Input file format (one email per line; empty/whitespace lines are skipped, CRLF and LF supported):

```text
first@gmail.com
second@gmail.com
third@gmail.com
```

Run bulk scan:

```zsh
validmail -f email.txt
```

### CLI Options

| Flag | Description | Default |
|---|---|---|
| `<EMAIL>` | Single email address to validate | — |
| `-f, --file <PATH>` | Path to newline-delimited email list | — |
| `-o, --output <PATH>` | Export results to `.csv` or `.jsonl` (refuses to overwrite existing files) | — |
| `--workers <N>` | Maximum concurrent validation workers | `20` |
| `--timeout <SECONDS>` | Per-stage DNS/SMTP/TLS timeout in seconds | `10` |
| `--count-first` | Pre-count lines in an upfront pass for upfront `%` progress in bulk mode | `false` |
| `--no-color` | Disable ANSI colors and animations | `false` |
| `--json` | Emit machine-readable JSON/NDJSON on `stdout` (progress sent to `stderr`) | `false` |
| `-h, --help` | Show help information | — |
| `-V, --version` | Show version information | — |

### Examples

```zsh
# High-concurrency bulk scan with CSV export
validmail -f leads.txt --workers 40 --timeout 8 -o results.csv

# Machine-readable JSON output piped to jq
validmail "user@gmail.com" --json | jq '.status, .mailbox_verdict, .reason'

# Bulk scan streaming NDJSON to stdout and exporting to JSONL
validmail -f emails.txt --json -o scan.jsonl > live.ndjson

# Plain output for CI logs or monochrome terminals
validmail -f emails.txt --no-color
```

## Verification Stages & Status Definitions

### Statuses

- **`✓ VALID`:** Syntax and mail infrastructure are valid, and either the SMTP server accepted `RCPT TO` or the provider explicitly accepts mail for valid domains.
- **`✗ INVALID`:** Definitive failure—malformed syntax, nonexistent domain (`NXDOMAIN`), Null MX (`0 .`), missing mail infrastructure, or a provider-specific definitive recipient rejection. For consumer Gmail, only an SMTP `550 5.1.1` response is treated as evidence that the recipient does not exist.
- **`? UNKNOWN`:** Verification could not be completed definitively—DNS timeout/SERVFAIL, TCP port 25 timeout/refused, STARTTLS negotiation or certificate verification failure, greylisting (`450`/`451`), rate limiting (`421`), or IP/policy blocks (`550 5.7.1`). All completed stage evidence is preserved alongside the reason.

### Gmail & Anti-Enumeration Limitations

No external unauthenticated tool can guarantee mailbox existence for `@gmail.com` or Google Workspace addresses: Google may obscure recipient status, rate-limit probes, or reject a probe for reasons unrelated to whether the inbox exists.

ValidMail now applies a conservative Gmail-specific rejection rule:

- **`550 5.1.1` from a Gmail MX:** classified as `INVALID` with high confidence and a rejected-mailbox verdict. This is Google's specific permanent unknown-recipient response.
- **Other permanent Gmail rejections (including policy/status codes such as `5.7.1`):** classified as `UNKNOWN`, not as a nonexistent inbox. The SMTP response is retained as evidence.
- **Gmail `RCPT TO` acceptance:** classified as `VALID` with medium confidence, while the mailbox verdict remains `Not confirmed`. Acceptance alone is not proof that the inbox exists.
- **Temporary failures, throttling, connection failures, and ambiguous responses:** remain `UNKNOWN`.

This special-case rule applies to `gmail.com` and `googlemail.com`; it does not assume that every Google Workspace domain has the same recipient-response semantics. A verification email that the recipient opens remains the reliable way to prove inbox control. Even with this improvement, SMTP probing cannot guarantee a complete list of existing and nonexistent Gmail inboxes.

## Architecture & Performance

- **One-Pass Streaming I/O:** Uses `tokio::io::BufReader` with a single reused line buffer (`64 KiB` reader buffer) and a bounded `tokio::sync::mpsc` queue (`workers * 2`), keeping heap footprint flat regardless of file size without pre-reading the file (use `--count-first` only when upfront total line counts are desired).
- **Bounded Concurrency:** `tokio::task::JoinSet` enforces a hard cap of `--workers` concurrent validations, while `TcpSmtpProber` further limits concurrent SMTP connections per destination domain (`4`) and applies a `30s` cooldown on `421` rate-limit responses.
- **DNS TTL Cache:** `CachedDnsLookup` caches MX and A/AAAA lookups in-memory (bounded to 16,384 domains) so bulk lists sharing domains (e.g., `gmail.com`) avoid redundant DNS traffic.

## Testing & Benchmarks

On memory-constrained systems, pass `-j 1` to Cargo:

```zsh
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo bench
```

Tests cover RFC/IDNA syntax validation, DNS/MX/Null-MX handling, real local TLS (`rcgen` + `tokio-rustls`) STARTTLS negotiation & failure modes, streaming/cancellation integration, and real Linux pseudo-terminal (`openpty`) rendering, resize, `Ctrl+C`, and `--json` separation.

## Troubleshooting

- **Many `UNKNOWN` results with `Refused` or `Timed out` on port 25:** Many residential ISPs, VPNs, and cloud providers block outbound TCP port `25`. Stage 1 (syntax) and Stage 2 (DNS/MX) still execute accurately, and ValidMail marks blocked SMTP probes as `UNKNOWN` rather than falsely failing them.
- **Output file error (`output file already exists`):** ValidMail uses atomic create-new file creation to prevent accidental data loss. Choose a new `-o` filename or remove the existing file explicitly.
- **Garbled icons in older terminals:** ValidMail checks `LC_ALL`/`LC_CTYPE`/`LANG` for UTF-8 and automatically falls back to ASCII (`+`, `x`, `?`, `*`).

## License

MIT — see [LICENSE](LICENSE).
