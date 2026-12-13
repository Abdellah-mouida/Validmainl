use std::fmt::Write as _;
use std::time::Duration;

use crate::output::colors::{Theme, palette};

const UNICODE_SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const ASCII_SPINNER: [&str; 4] = ["|", "/", "-", "\\"];

/// Returns the spinner glyph for the current animation frame.
pub fn spinner_frame(tick: usize, unicode: bool) -> &'static str {
    if unicode {
        UNICODE_SPINNER[tick % UNICODE_SPINNER.len()]
    } else {
        ASCII_SPINNER[tick % ASCII_SPINNER.len()]
    }
}

/// Renders an aligned progress bar for either a known total or one-pass streaming mode.
pub fn format_progress_bar(
    completed: u64,
    total: Option<u64>,
    queued: u64,
    bar_width: usize,
    tick: usize,
    theme: &Theme,
) -> String {
    let (fill_ch, empty_ch) = if theme.icons.unicode {
        ("█", "░")
    } else {
        ("#", "-")
    };

    if let Some(total_count) = total {
        let ratio = if total_count == 0 {
            0.0
        } else {
            (completed as f64 / total_count as f64).clamp(0.0, 1.0)
        };
        let filled = ((ratio * bar_width as f64).round() as usize).min(bar_width);
        let empty = bar_width.saturating_sub(filled);
        let pct = (ratio * 100.0).round() as u64;

        let filled_str = fill_ch.repeat(filled);
        let empty_str = empty_ch.repeat(empty);

        let bar_colored = format!(
            "{}{}{}{}",
            theme.paint("[", palette::BORDER_BLUE, None),
            theme.paint(&filled_str, palette::ACCENT_BLUE, None),
            theme.paint(&empty_str, palette::BORDER_BLUE, None),
            theme.paint("]", palette::BORDER_BLUE, None),
        );

        let pct_str = theme.paint_bold(&format!("{pct:>3}%"), palette::TEXT_MAIN, None);
        let count_str = theme.paint(
            &format!(
                "{} / {}",
                format_number(completed),
                format_number(total_count)
            ),
            palette::TEXT_SECONDARY,
            None,
        );

        format!("{bar_colored}  {pct_str}  {count_str}")
    } else {
        // Streaming pulse indicator when total is not pre-counted.
        let pulse_len = (bar_width / 4).max(2).min(bar_width);
        let travel = bar_width.saturating_sub(pulse_len).max(1);
        let offset = (tick % (travel * 2)).min(travel * 2 - (tick % (travel * 2)));
        let left = offset.min(bar_width.saturating_sub(pulse_len));
        let right = bar_width.saturating_sub(left + pulse_len);

        let bar_colored = format!(
            "{}{}{}{}{}",
            theme.paint("[", palette::BORDER_BLUE, None),
            theme.paint(&empty_ch.repeat(left), palette::BORDER_BLUE, None),
            theme.paint(&fill_ch.repeat(pulse_len), palette::ACCENT_BLUE, None),
            theme.paint(&empty_ch.repeat(right), palette::BORDER_BLUE, None),
            theme.paint("]", palette::BORDER_BLUE, None),
        );

        let tag = theme.paint_bold("STREAM", palette::ACCENT_BLUE, None);
        let count_str = theme.paint(
            &format!(
                "{} checked ({} queued)",
                format_number(completed),
                format_number(queued)
            ),
            palette::TEXT_SECONDARY,
            None,
        );

        format!("{bar_colored}  {tag}  {count_str}")
    }
}

/// Formats an integer with thousands separators (`1250` -> `1,250`).
pub fn format_number(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

/// Formats elapsed duration as `MM:SS` (or `HH:MM:SS` if >= 1 hour).
pub fn format_elapsed(d: Duration) -> String {
    let total_secs = d.as_secs();
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    let mut buf = String::with_capacity(8);
    if hours > 0 {
        let _ = write!(buf, "{hours:02}:{mins:02}:{secs:02}");
    } else {
        let _ = write!(buf, "{mins:02}:{secs:02}");
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::colors::IconSet;

    #[test]
    fn formats_numbers_and_elapsed_cleanly() {
        assert_eq!(format_number(0), "0");
        assert_eq!(format_number(999), "999");
        assert_eq!(format_number(1250), "1,250");
        assert_eq!(format_number(1_000_000), "1,000,000");

        assert_eq!(format_elapsed(Duration::from_secs(9)), "00:09");
        assert_eq!(format_elapsed(Duration::from_secs(125)), "02:05");
        assert_eq!(format_elapsed(Duration::from_secs(3661)), "01:01:01");
    }

    #[test]
    fn streaming_progress_bar_renders_without_known_total() {
        let theme = Theme {
            color: false,
            animated: false,
            icons: IconSet::detect(),
        };
        let bar = format_progress_bar(42, None, 60, 16, 3, &theme);
        assert!(bar.contains("STREAM"));
        assert!(bar.contains("42 checked (60 queued)"));
    }
}
