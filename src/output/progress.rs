use std::collections::VecDeque;
use std::io::Write;

use crossterm::cursor;
use crossterm::execute;
use crossterm::terminal::{self, Clear, ClearType};

use crate::engine::StatsSnapshot;
use crate::output::animation::{format_elapsed, format_number, format_progress_bar, spinner_frame};
use crate::output::colors::{Theme, palette};
use crate::validator::deliverability::ValidationStage;
use crate::validator::{StageState, StageSummary, ValidationResult, ValidationStatus};

fn terminal_cols() -> usize {
    terminal::size()
        .map(|(cols, _)| (cols as usize).max(32))
        .unwrap_or(80)
}

/// Truncates a plain (non-ANSI) string cleanly to `max_chars` with `...` if needed.
fn clamp_plain(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let char_count = s.chars().count();
    if char_count <= max_chars {
        s.to_string()
    } else if max_chars <= 3 {
        s.chars().take(max_chars).collect()
    } else {
        let mut out: String = s.chars().take(max_chars - 3).collect();
        out.push_str("...");
        out
    }
}

/// Renders single-email live stage updates when running on an interactive TTY.
pub struct SingleProgressView {
    theme: Theme,
    email: String,
    syntax: String,
    dns: String,
    mx: String,
    smtp: String,
    drawn_lines: u16,
    tick: usize,
}

impl SingleProgressView {
    pub fn new(email: &str, theme: Theme) -> Self {
        Self {
            theme,
            email: email.to_string(),
            syntax: "Pending".to_string(),
            dns: "Pending".to_string(),
            mx: "Pending".to_string(),
            smtp: "Pending".to_string(),
            drawn_lines: 0,
            tick: 0,
        }
    }

    pub fn update<W: Write>(&mut self, writer: &mut W, stage: ValidationStage) {
        if !self.theme.animated {
            return;
        }
        self.tick = self.tick.wrapping_add(1);
        match stage {
            ValidationStage::SyntaxChecked => {
                self.syntax = "Checked".to_string();
                self.dns = "Queued".to_string();
            }
            ValidationStage::DnsResolving => {
                self.syntax = "Valid".to_string();
                self.dns = "Resolving...".to_string();
                self.mx = "Waiting...".to_string();
            }
            ValidationStage::DnsResolved => {
                self.dns = "Resolved".to_string();
                self.mx = "Checked".to_string();
                self.smtp = "Connecting...".to_string();
            }
            ValidationStage::SmtpProbing => {
                self.smtp = "Probing MX...".to_string();
            }
            ValidationStage::Completed => {
                self.smtp = "Done".to_string();
            }
        }
        self.redraw(writer);
    }

    fn redraw<W: Write>(&mut self, writer: &mut W) {
        if self.drawn_lines > 0 {
            let _ = execute!(
                writer,
                cursor::MoveUp(self.drawn_lines),
                Clear(ClearType::FromCursorDown)
            );
        }
        let cols = terminal_cols();
        let spin = spinner_frame(self.tick, self.theme.icons.unicode);
        let max_email = cols.saturating_sub(15).max(12);
        let head = format!(
            "  {} {} {}",
            self.theme.paint(spin, palette::ACCENT_BLUE, None),
            self.theme.paint("Checking:", palette::TEXT_SECONDARY, None),
            self.theme.paint_bold(
                &clamp_plain(&self.email, max_email),
                palette::TEXT_MAIN,
                None
            )
        );
        let l1 = format!(
            "    ├─ Syntax: {}",
            self.theme.paint(&self.syntax, palette::TEXT_MAIN, None)
        );
        let l2 = format!(
            "    ├─ DNS:    {}",
            self.theme.paint(&self.dns, palette::TEXT_MAIN, None)
        );
        let l3 = format!(
            "    ├─ MX:     {}",
            self.theme.paint(&self.mx, palette::TEXT_MAIN, None)
        );
        let l4 = format!(
            "    └─ SMTP:   {}",
            self.theme.paint(&self.smtp, palette::TEXT_MAIN, None)
        );

        let _ = writeln!(writer, "{head}");
        let _ = writeln!(writer, "{l1}");
        let _ = writeln!(writer, "{l2}");
        let _ = writeln!(writer, "{l3}");
        let _ = writeln!(writer, "{l4}");
        let _ = writer.flush();
        self.drawn_lines = 5;
    }

    pub fn clear<W: Write>(&mut self, writer: &mut W) {
        if self.drawn_lines > 0 && self.theme.animated {
            let _ = execute!(
                writer,
                cursor::MoveUp(self.drawn_lines),
                Clear(ClearType::FromCursorDown)
            );
            let _ = writer.flush();
            self.drawn_lines = 0;
        }
    }
}

/// Renders the detailed single-email validation card.
pub fn render_single_result<W: Write>(writer: &mut W, res: &ValidationResult, theme: &Theme) {
    let cols = terminal_cols();
    let rule_w = cols.saturating_sub(4).clamp(24, 66);
    let border = theme.paint(
        &format!("  {}", "─".repeat(rule_w)),
        palette::BORDER_BLUE,
        Some(palette::BG_PRIMARY),
    );
    let _ = writeln!(
        writer,
        "  {} {}",
        theme.paint("Email:", palette::TEXT_SECONDARY, None),
        theme.paint_bold(&res.email, palette::TEXT_MAIN, None)
    );
    if let Some(norm) = &res.normalized_email
        && norm != &res.email
    {
        let _ = writeln!(
            writer,
            "  {} {}",
            theme.paint("Normalized:", palette::TEXT_SECONDARY, None),
            theme.paint(norm, palette::ACCENT_BLUE, None)
        );
    }
    if let Some(provider) = &res.provider_hint {
        let _ = writeln!(
            writer,
            "  {} {}",
            theme.paint("Provider:", palette::TEXT_SECONDARY, None),
            theme.paint(provider, palette::ACCENT_BLUE, None)
        );
    }
    let _ = writeln!(writer, "{border}");

    print_stage_row(writer, "Syntax", &res.syntax, theme);
    print_stage_row(writer, "Domain", &res.domain, theme);
    print_stage_row(writer, "MX Records", &res.mx, theme);
    if let Some(dom) = &res.domain_report
        && !dom.mx_hosts.is_empty()
    {
        for mx in dom.mx_hosts.iter().take(3) {
            let _ = writeln!(
                writer,
                "               {}",
                theme.paint(
                    &format!("pri={}  {}", mx.priority, mx.exchange),
                    palette::TEXT_SECONDARY,
                    None
                )
            );
        }
    }
    print_stage_row(writer, "SMTP", &res.smtp, theme);
    if let Some(smtp) = &res.smtp_report
        && (smtp.status_code.is_some() || smtp.tls_upgraded)
    {
        let enh = smtp.enhanced_code.as_deref().unwrap_or("-");
        let host = smtp.host_tried.as_deref().unwrap_or("-");
        let code_str = smtp
            .status_code
            .map_or_else(|| "-".to_string(), |c| c.to_string());
        let tls_label = if smtp.tls_upgraded {
            "STARTTLS=ok"
        } else {
            "STARTTLS=off"
        };
        let _ = writeln!(
            writer,
            "               {}",
            theme.paint(
                &format!("host={host}  code={code_str} ({enh})  {tls_label}"),
                palette::TEXT_SECONDARY,
                None
            )
        );
    }
    print_stage_row(writer, "Mailbox", &res.mailbox, theme);

    let _ = writeln!(writer, "{border}");
    let (status_glyph, status_color) = status_style(res.status, theme);
    let _ = writeln!(
        writer,
        "  {} {}  {}",
        theme.paint("Final Status:", palette::TEXT_SECONDARY, None),
        theme.paint_bold(status_glyph, status_color, None),
        theme.paint_bold(res.status.as_str(), status_color, None),
    );
    let _ = writeln!(
        writer,
        "  {} {}",
        theme.paint("Confidence:  ", palette::TEXT_SECONDARY, None),
        theme.paint_bold(res.confidence.as_str(), palette::TEXT_MAIN, None),
    );
    let _ = writeln!(
        writer,
        "  {} {}",
        theme.paint("Reason:      ", palette::TEXT_SECONDARY, None),
        theme.paint(&res.reason, palette::TEXT_MAIN, None),
    );
    let _ = writeln!(
        writer,
        "  {} {}ms",
        theme.paint("Duration:    ", palette::TEXT_SECONDARY, None),
        res.duration_ms,
    );
    let _ = writeln!(writer);
    let _ = writer.flush();
}

fn print_stage_row<W: Write>(writer: &mut W, name: &str, summary: &StageSummary, theme: &Theme) {
    let (glyph, color) = match summary.state {
        StageState::Passed => (theme.icons.valid, palette::VALID_GREEN),
        StageState::Failed => (theme.icons.invalid, palette::INVALID_RED),
        StageState::Uncertain => (theme.icons.unknown, palette::UNKNOWN_YELLOW),
        StageState::Skipped => ("-", palette::TEXT_SECONDARY),
    };
    let _ = writeln!(
        writer,
        "  {:<12} {} {}",
        theme.paint(name, palette::TEXT_SECONDARY, None),
        theme.paint_bold(glyph, color, None),
        theme.paint(&summary.label, color, None),
    );
}

fn status_style(
    status: ValidationStatus,
    theme: &Theme,
) -> (&'static str, crossterm::style::Color) {
    match status {
        ValidationStatus::Valid => (theme.icons.valid, palette::VALID_GREEN),
        ValidationStatus::Invalid => (theme.icons.invalid, palette::INVALID_RED),
        ValidationStatus::Unknown => (theme.icons.unknown, palette::UNKNOWN_YELLOW),
    }
}

/// Live inline terminal renderer for bulk validation without corrupting concurrent output.
pub struct BulkLiveRenderer {
    theme: Theme,
    footer_lines: u16,
    tick: usize,
    active_stage_text: String,
    pending_lines: VecDeque<String>,
}

impl BulkLiveRenderer {
    pub fn new(theme: Theme) -> Self {
        Self {
            theme,
            footer_lines: 0,
            tick: 0,
            active_stage_text: "Initializing workers...".to_string(),
            pending_lines: VecDeque::with_capacity(64),
        }
    }

    pub fn print_header<W: Write>(&self, writer: &mut W, total: Option<u64>, workers: usize) {
        let cols = terminal_cols();
        let inner_w = cols.saturating_sub(4).clamp(32, 64);
        let top = format!("  ┌{}┐", "─".repeat(inner_w));
        let bot = format!("  └{}┘", "─".repeat(inner_w));
        let title_raw = "VALIDMAIL ENGINE";
        let pad_l = inner_w.saturating_sub(title_raw.len()) / 2;
        let pad_r = inner_w.saturating_sub(title_raw.len() + pad_l);
        let title_line = format!(
            "  │{}{}{}│",
            " ".repeat(pad_l),
            title_raw,
            " ".repeat(pad_r)
        );

        let targets_label = total.map_or_else(|| "Streaming".to_string(), format_number);
        let meta_plain = clamp_plain(
            &format!("  Targets: {targets_label}   Workers: {workers}   Streaming I/O"),
            inner_w,
        );
        let meta_pad = inner_w.saturating_sub(meta_plain.chars().count());
        let meta_line = format!("  │{meta_plain}{}│", " ".repeat(meta_pad));

        let _ = writeln!(
            writer,
            "{}",
            self.theme
                .paint(&top, palette::BORDER_BLUE, Some(palette::BG_SECONDARY))
        );
        let _ = writeln!(
            writer,
            "{}",
            self.theme.paint_bold(
                &title_line,
                palette::ACCENT_BLUE,
                Some(palette::PANEL_DARK_BLUE),
            )
        );
        let _ = writeln!(
            writer,
            "{}",
            self.theme
                .paint(&meta_line, palette::TEXT_MAIN, Some(palette::BG_SECONDARY))
        );
        let _ = writeln!(
            writer,
            "{}",
            self.theme
                .paint(&bot, palette::BORDER_BLUE, Some(palette::BG_SECONDARY))
        );

        if let Some(n) = total {
            let _ = writeln!(
                writer,
                "  {} Loaded {} email addresses.",
                self.theme
                    .paint(self.theme.icons.valid, palette::VALID_GREEN, None),
                self.theme
                    .paint_bold(&format_number(n), palette::TEXT_MAIN, None)
            );
        } else {
            let _ = writeln!(
                writer,
                "  {} Streaming email addresses in single pass...",
                self.theme
                    .paint(self.theme.icons.running, palette::ACCENT_BLUE, None),
            );
        }
        let _ = writeln!(writer);
        let _ = writer.flush();
    }

    pub fn on_stage(&mut self, email: &str, stage: ValidationStage) {
        let stage_label = match stage {
            ValidationStage::SyntaxChecked => "Syntax -> DNS",
            ValidationStage::DnsResolving => "DNS Resolving...",
            ValidationStage::DnsResolved => "MX Checked -> SMTP",
            ValidationStage::SmtpProbing => "SMTP Probing...",
            ValidationStage::Completed => "Classifying...",
        };
        let truncated = clamp_plain(email, 32);
        self.active_stage_text = format!("{truncated} ({stage_label})");
    }

    pub fn on_result<W: Write>(&mut self, writer: &mut W, res: &ValidationResult) {
        let cols = terminal_cols();
        let email_col = cols.saturating_sub(24).clamp(16, 36);
        let (glyph, color) = status_style(res.status, &self.theme);
        let email_padded = format!("{:<w$}", clamp_plain(&res.email, email_col), w = email_col);
        let line = format!(
            "  {} {} {}  {}",
            self.theme.paint_bold(glyph, color, None),
            self.theme.paint(&email_padded, palette::TEXT_MAIN, None),
            self.theme
                .paint_bold(&format!("{:<7}", res.status.as_str()), color, None),
            self.theme.paint(
                &format!("[{}ms]", res.duration_ms),
                palette::TEXT_SECONDARY,
                None
            ),
        );

        if self.theme.animated {
            self.pending_lines.push_back(line);
        } else {
            let _ = writeln!(writer, "{line}");
            let _ = writer.flush();
        }
    }

    pub fn tick_render<W: Write>(&mut self, writer: &mut W, snap: &StatsSnapshot) {
        if !self.theme.animated {
            return;
        }
        self.tick = self.tick.wrapping_add(1);
        self.clear_footer(writer);

        while let Some(line) = self.pending_lines.pop_front() {
            let _ = writeln!(writer, "{line}");
        }

        self.draw_footer(writer, snap);
    }

    pub fn finish<W: Write>(&mut self, writer: &mut W, snap: &StatsSnapshot, cancelled: bool) {
        if self.theme.animated {
            if cancelled {
                // Move to start of current line in case Ctrl+C echoed `^C` without newline.
                let _ = write!(writer, "\r");
            }
            self.clear_footer(writer);
            while let Some(line) = self.pending_lines.pop_front() {
                let _ = writeln!(writer, "{line}");
            }
            let _ = writeln!(writer);
            let _ = writer.flush();
        }
        let _ = snap;
    }

    fn clear_footer<W: Write>(&mut self, writer: &mut W) {
        if self.footer_lines > 0 {
            let _ = execute!(
                writer,
                cursor::MoveUp(self.footer_lines),
                Clear(ClearType::FromCursorDown)
            );
            self.footer_lines = 0;
        }
    }

    fn draw_footer<W: Write>(&mut self, writer: &mut W, snap: &StatsSnapshot) {
        let cols = terminal_cols();
        let spin = spinner_frame(self.tick, self.theme.icons.unicode);
        let bar_w = if cols < 52 { 12 } else { 22 };
        let progress = format_progress_bar(
            snap.completed,
            snap.total_target,
            snap.queued,
            bar_w,
            self.tick,
            &self.theme,
        );
        let rule_w = cols.saturating_sub(4).clamp(20, 64);
        let rule = self.theme.paint(
            &format!("  {}", "─".repeat(rule_w)),
            palette::BORDER_BLUE,
            None,
        );
        let active_plain = clamp_plain(&self.active_stage_text, cols.saturating_sub(16).max(12));
        let active_line = format!(
            "  {} {} {}",
            self.theme.paint(spin, palette::ACCENT_BLUE, None),
            self.theme.paint("Checking:", palette::TEXT_SECONDARY, None),
            self.theme.paint(&active_plain, palette::TEXT_MAIN, None)
        );
        let stats_hdr = format!(
            "  {} {}",
            self.theme
                .paint(self.theme.icons.stats, palette::ACCENT_BLUE, None),
            self.theme
                .paint_bold("LIVE STATISTICS", palette::TEXT_MAIN, None)
        );
        let row1 = if cols < 56 {
            format!(
                "  {} {}  {} {}  {} {}",
                self.theme
                    .paint(self.theme.icons.valid, palette::VALID_GREEN, None),
                self.theme
                    .paint_bold(&format_number(snap.valid), palette::VALID_GREEN, None),
                self.theme
                    .paint(self.theme.icons.invalid, palette::INVALID_RED, None),
                self.theme
                    .paint_bold(&format_number(snap.invalid), palette::INVALID_RED, None),
                self.theme
                    .paint(self.theme.icons.unknown, palette::UNKNOWN_YELLOW, None),
                self.theme
                    .paint_bold(&format_number(snap.unknown), palette::UNKNOWN_YELLOW, None),
            )
        } else {
            format!(
                "  {} Valid: {:<8} {} Invalid: {:<8} {} Unknown: {:<8}",
                self.theme
                    .paint(self.theme.icons.valid, palette::VALID_GREEN, None),
                self.theme
                    .paint_bold(&format_number(snap.valid), palette::VALID_GREEN, None),
                self.theme
                    .paint(self.theme.icons.invalid, palette::INVALID_RED, None),
                self.theme
                    .paint_bold(&format_number(snap.invalid), palette::INVALID_RED, None),
                self.theme
                    .paint(self.theme.icons.unknown, palette::UNKNOWN_YELLOW, None),
                self.theme
                    .paint_bold(&format_number(snap.unknown), palette::UNKNOWN_YELLOW, None),
            )
        };
        let row2 = if cols < 56 {
            format!(
                "  {} {}  {} {:.1}/s  {} {}",
                self.theme
                    .paint(self.theme.icons.running, palette::ACCENT_BLUE, None),
                self.theme
                    .paint(&format_number(snap.remaining), palette::TEXT_MAIN, None),
                self.theme
                    .paint(self.theme.icons.speed, palette::ACCENT_BLUE, None),
                snap.emails_per_sec(),
                self.theme
                    .paint(self.theme.icons.timer, palette::TEXT_SECONDARY, None),
                format_elapsed(snap.elapsed),
            )
        } else {
            format!(
                "  {} Remaining: {:<6} {} Speed: {:.1}/s  {} Elapsed: {}",
                self.theme
                    .paint(self.theme.icons.running, palette::ACCENT_BLUE, None),
                self.theme
                    .paint(&format_number(snap.remaining), palette::TEXT_MAIN, None),
                self.theme
                    .paint(self.theme.icons.speed, palette::ACCENT_BLUE, None),
                snap.emails_per_sec(),
                self.theme
                    .paint(self.theme.icons.timer, palette::TEXT_SECONDARY, None),
                format_elapsed(snap.elapsed),
            )
        };

        let _ = writeln!(writer);
        let _ = writeln!(writer, "  {progress}");
        let _ = writeln!(writer, "{active_line}");
        let _ = writeln!(writer, "{rule}");
        let _ = writeln!(writer, "{stats_hdr}");
        let _ = writeln!(writer, "{row1}");
        let _ = writeln!(writer, "{row2}");
        let _ = writer.flush();
        self.footer_lines = 7;
    }
}
