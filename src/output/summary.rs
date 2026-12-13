use std::io::Write;
use std::path::Path;

use crossterm::terminal;

use crate::engine::StatsSnapshot;
use crate::output::animation::{format_elapsed, format_number};
use crate::output::colors::{Theme, palette};

fn center_box_line(text: &str, inner_w: usize) -> String {
    let char_len = text.chars().count();
    if char_len >= inner_w {
        let clipped: String = text.chars().take(inner_w).collect();
        return format!("  ║{clipped}║");
    }
    let left = (inner_w - char_len) / 2;
    let right = inner_w - char_len - left;
    format!("  ║{}{}{}║", " ".repeat(left), text, " ".repeat(right))
}

/// Renders the final scan completion card for bulk mode.
pub fn render_bulk_summary<W: Write>(
    writer: &mut W,
    snap: &StatsSnapshot,
    cancelled: bool,
    export_path: Option<&Path>,
    theme: &Theme,
) {
    let cols = terminal::size()
        .map(|(c, _)| c as usize)
        .unwrap_or(80)
        .max(32);
    let inner_w = cols.saturating_sub(4).clamp(28, 64);

    let title_text = if cancelled {
        "SCAN INTERRUPTED (CTRL+C)"
    } else {
        "SCAN COMPLETED"
    };

    let _ = writeln!(
        writer,
        "{}",
        theme.paint(
            &format!("  ╔{}╗", "═".repeat(inner_w)),
            palette::BORDER_BLUE,
            Some(palette::BG_SECONDARY),
        )
    );
    let _ = writeln!(
        writer,
        "{}",
        theme.paint_bold(
            &center_box_line(title_text, inner_w),
            palette::ACCENT_BLUE,
            Some(palette::PANEL_DARK_BLUE)
        )
    );
    let _ = writeln!(
        writer,
        "{}",
        theme.paint(
            &format!("  ╚{}╝", "═".repeat(inner_w)),
            palette::BORDER_BLUE,
            Some(palette::BG_SECONDARY),
        )
    );
    let _ = writeln!(writer);

    let _ = writeln!(
        writer,
        "  {:<22} {}",
        theme.paint("TOTAL CHECKED", palette::TEXT_SECONDARY, None),
        theme.paint_bold(&format_number(snap.completed), palette::TEXT_MAIN, None)
    );
    if snap.skipped_lines > 0 {
        let _ = writeln!(
            writer,
            "  {:<22} {}",
            theme.paint("SKIPPED EMPTY LINES", palette::TEXT_SECONDARY, None),
            theme.paint(
                &format_number(snap.skipped_lines),
                palette::TEXT_SECONDARY,
                None
            )
        );
    }
    let _ = writeln!(writer);

    let _ = writeln!(
        writer,
        "  {} {:<18} {}",
        theme.paint_bold(theme.icons.valid, palette::VALID_GREEN, None),
        theme.paint("VALID", palette::VALID_GREEN, None),
        theme.paint_bold(&format_number(snap.valid), palette::VALID_GREEN, None)
    );
    let _ = writeln!(
        writer,
        "  {} {:<18} {}",
        theme.paint_bold(theme.icons.invalid, palette::INVALID_RED, None),
        theme.paint("INVALID", palette::INVALID_RED, None),
        theme.paint_bold(&format_number(snap.invalid), palette::INVALID_RED, None)
    );
    let _ = writeln!(
        writer,
        "  {} {:<18} {}",
        theme.paint_bold(theme.icons.unknown, palette::UNKNOWN_YELLOW, None),
        theme.paint("UNKNOWN", palette::UNKNOWN_YELLOW, None),
        theme.paint_bold(&format_number(snap.unknown), palette::UNKNOWN_YELLOW, None)
    );

    let _ = writeln!(
        writer,
        "{}",
        theme.paint(
            &format!("  {}", "─".repeat(inner_w)),
            palette::BORDER_BLUE,
            None,
        )
    );
    let _ = writeln!(
        writer,
        "  {} {:<20} {:.1} emails/sec",
        theme.paint(theme.icons.speed, palette::ACCENT_BLUE, None),
        theme.paint("Average Speed", palette::TEXT_SECONDARY, None),
        snap.emails_per_sec()
    );
    let _ = writeln!(
        writer,
        "  {} {:<20} {}",
        theme.paint(theme.icons.timer, palette::ACCENT_BLUE, None),
        theme.paint("Total Duration", palette::TEXT_SECONDARY, None),
        format_elapsed(snap.elapsed)
    );
    let _ = writeln!(
        writer,
        "  {} {:<20} {:.1}%",
        theme.paint(theme.icons.stats, palette::ACCENT_BLUE, None),
        theme.paint("Valid Rate", palette::TEXT_SECONDARY, None),
        snap.valid_rate_pct()
    );

    if let Some(path) = export_path {
        let _ = writeln!(
            writer,
            "  {} {:<20} {}",
            theme.paint(theme.icons.completed, palette::ACCENT_BLUE, None),
            theme.paint("Exported To", palette::TEXT_SECONDARY, None),
            path.display()
        );
    }

    let _ = writeln!(writer);
    if cancelled {
        let _ = writeln!(
            writer,
            "  {} Partial scan summary written before exit.",
            theme.paint_bold(theme.icons.unknown, palette::UNKNOWN_YELLOW, None)
        );
    } else {
        let _ = writeln!(
            writer,
            "  {} All checks completed.",
            theme.paint_bold(theme.icons.valid, palette::VALID_GREEN, None)
        );
    }
    let _ = writeln!(writer);
    let _ = writer.flush();
}
