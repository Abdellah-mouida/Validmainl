use std::collections::VecDeque;
use std::io::Write;

use crossterm::cursor;
use crossterm::execute;
use crossterm::terminal::{Clear, ClearType};

use crate::engine::StatsSnapshot;
use crate::output::animation::{format_elapsed, format_number, format_progress_bar, spinner_frame};
use crate::output::colors::{Theme, palette};
use crate::validator::deliverability::ValidationStage;
use crate::validator::{StageState, StageSummary, ValidationResult, ValidationStatus};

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
        let spin = spinner_frame(self.tick, self.theme.icons.unicode);
        let head = format!(
            "  {} {} {}",
            self.theme.paint(spin, palette::ACCENT_BLUE, None),
            self.theme.paint("Checking:", palette::TEXT_SECONDARY, None),
            self.theme.paint_bold(&self.email, palette::TEXT_MAIN, None)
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
    let border = theme.paint(
        "  ──────────────────────────────────────────────────────────────────",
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

    pub fn print_header<W: Write>(&self, writer: &mut W, total: u64, workers: usize) {
        let _ = writeln!(
            writer,
            "{}",
            self.theme.paint(
                "  ┌────────────────────────────────────────────────────────────────┐",
                palette::BORDER_BLUE,
                Some(palette::BG_SECONDARY),
            )
        );
        let _ = writeln!(
            writer,
            "{}",
            self.theme.paint_bold(
                "  │                      VALIDMAIL ENGINE                          │",
                palette::ACCENT_BLUE,
                Some(palette::PANEL_DARK_BLUE),
            )
        );
        let _ = writeln!(
            writer,
            "{}",
            self.theme.paint(
                &format!(
                    "  │   Targets: {:<12}   Workers: {:<8}   Streaming I/O   │",
                    format_number(total),
                    workers
                ),
                palette::TEXT_MAIN,
                Some(palette::BG_SECONDARY),
            )
        );
        let _ = writeln!(
            writer,
            "{}",
            self.theme.paint(
                "  └────────────────────────────────────────────────────────────────┘",
                palette::BORDER_BLUE,
                Some(palette::BG_SECONDARY),
            )
        );
        let _ = writeln!(
            writer,
            "  {} Loaded {} email addresses.",
            self.theme
                .paint(self.theme.icons.valid, palette::VALID_GREEN, None),
            self.theme
                .paint_bold(&format_number(total), palette::TEXT_MAIN, None)
        );
        let _ = writeln!(writer);
        let _ = writer.flush();
    }

    pub fn on_stage(&mut self, email: &str, stage: ValidationStage) {
        let stage_label = match stage {
            ValidationStage::SyntaxChecked => "Syntax: Valid -> DNS: Queued",
            ValidationStage::DnsResolving => "Syntax: Valid -> DNS: Resolving...",
            ValidationStage::DnsResolved => "DNS: Resolved -> MX: Checked",
            ValidationStage::SmtpProbing => "MX: Found -> SMTP: Probing...",
            ValidationStage::Completed => "Finalizing classification...",
        };
        let truncated = if email.len() > 34 {
            format!("{}...", &email[..31])
        } else {
            email.to_string()
        };
        self.active_stage_text = format!("{truncated}  ({stage_label})");
    }

    pub fn on_result<W: Write>(&mut self, writer: &mut W, res: &ValidationResult) {
        let (glyph, color) = status_style(res.status, &self.theme);
        let line = format!(
            "  {} {:<36} {}  {}",
            self.theme.paint_bold(glyph, color, None),
            self.theme
                .paint(&truncate_pad(&res.email, 36), palette::TEXT_MAIN, None),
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

    pub fn finish<W: Write>(&mut self, writer: &mut W, snap: &StatsSnapshot) {
        if self.theme.animated {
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
        let spin = spinner_frame(self.tick, self.theme.icons.unicode);
        let progress = format_progress_bar(snap.completed, snap.total_target, 24, &self.theme);
        let rule = self.theme.paint(
            "  ────────────────────────────────────────────────────────────────",
            palette::BORDER_BLUE,
            None,
        );
        let active_line = format!(
            "  {} {} {}",
            self.theme.paint(spin, palette::ACCENT_BLUE, None),
            self.theme.paint("Checking:", palette::TEXT_SECONDARY, None),
            self.theme
                .paint(&self.active_stage_text, palette::TEXT_MAIN, None)
        );
        let stats_hdr = format!(
            "  {} {}",
            self.theme
                .paint(self.theme.icons.stats, palette::ACCENT_BLUE, None),
            self.theme
                .paint_bold("LIVE STATISTICS", palette::TEXT_MAIN, None)
        );
        let row1 = format!(
            "  {} Valid: {:<10} {} Invalid: {:<10} {} Unknown: {:<10}",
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
        );
        let row2 = format!(
            "  {} Remaining: {:<8} {} Speed: {:.1} emails/sec   {} Elapsed: {}",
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
        );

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

fn truncate_pad(s: &str, max_chars: usize) -> String {
    let char_count = s.chars().count();
    if char_count <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}
