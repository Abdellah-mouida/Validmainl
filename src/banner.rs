use std::io::Write;
use std::time::Duration;

use crossterm::terminal;

use crate::VERSION;
use crate::output::colors::{Theme, palette};

const LOGO_LINES: [&str; 6] = [
    "██╗   ██╗ █████╗ ██╗     ██╗██████╗ ███╗   ███╗ █████╗ ██╗██╗     ",
    "██║   ██║██╔══██╗██║     ██║██╔══██╗████╗ ████║██╔══██╗██║██║     ",
    "██║   ██║███████║██║     ██║██║  ██║██╔████╔██║███████║██║██║     ",
    "╚██╗ ██╔╝██╔══██║██║     ██║██║  ██║██║╚██╔╝██║██╔══██║██║██║     ",
    " ╚████╔╝ ██║  ██║███████╗██║██████╔╝██║ ╚═╝ ██║██║  ██║██║███████╗",
    "  ╚═══╝  ╚═╝  ╚═╝╚══════╝╚═╝╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝╚══════╝",
];

const ASCII_LOGO_LINES: [&str; 5] = [
    "__     __    _ _     _ __  __       _ _ ",
    "\\ \\   / /_ _| (_) __| |  \\/  | __ _(_) |",
    " \\ \\ / / _` | | |/ _` | |\\/| |/ _` | | |",
    "  \\ V / (_| | | | (_| | |  | | (_| | | |",
    "   \\_/ \\__,_|_|_|\\__,_|_|  |_|\\__,_|_|_|",
];

fn center_in_width(text: &str, width: usize) -> String {
    let text_len = text.chars().count();
    if text_len >= width {
        return text.chars().take(width).collect();
    }
    let left = (width - text_len) / 2;
    format!("{}{}", " ".repeat(left), text)
}

/// Renders the ValidMail startup branding immediately on launch with a brief optional pulse.
pub async fn render_startup_banner<W: Write>(writer: &mut W, theme: &Theme) {
    let cols = terminal::size()
        .map(|(c, _)| c as usize)
        .unwrap_or(80)
        .max(32);

    let lines: &[&str] = if theme.icons.unicode && cols >= 70 {
        &LOGO_LINES
    } else if cols >= 44 {
        &ASCII_LOGO_LINES
    } else {
        &["VALIDMAIL"]
    };

    let gradient = [
        crossterm::style::Color::Rgb {
            r: 61,
            g: 139,
            b: 255,
        },
        crossterm::style::Color::Rgb {
            r: 49,
            g: 118,
            b: 235,
        },
        crossterm::style::Color::Rgb {
            r: 38,
            g: 98,
            b: 210,
        },
        crossterm::style::Color::Rgb {
            r: 29,
            g: 79,
            b: 180,
        },
        crossterm::style::Color::Rgb {
            r: 23,
            g: 59,
            b: 145,
        },
        crossterm::style::Color::Rgb {
            r: 19,
            g: 47,
            b: 112,
        },
    ];

    let _ = writeln!(writer);
    for (idx, line) in lines.iter().enumerate() {
        let fg = gradient[idx % gradient.len()];
        let styled = theme.paint_bold(&format!("  {line}"), fg, Some(palette::BG_PRIMARY));
        let _ = writeln!(writer, "{styled}");
        let _ = writer.flush();
        if theme.animated {
            tokio::time::sleep(Duration::from_millis(18)).await;
        }
    }

    let banner_w = cols.saturating_sub(4).clamp(24, 66);
    let subtitle = theme.paint_bold(
        &format!("  {}", center_in_width("EMAIL VALIDATION ENGINE", banner_w)),
        palette::TEXT_MAIN,
        Some(palette::BG_PRIMARY),
    );
    let ver_line = theme.paint(
        &format!(
            "  {}",
            center_in_width(&format!("Version {VERSION}"), banner_w)
        ),
        palette::TEXT_SECONDARY,
        Some(palette::BG_PRIMARY),
    );
    let rule = theme.paint(
        &format!("  {}", "─".repeat(banner_w)),
        palette::BORDER_BLUE,
        Some(palette::BG_PRIMARY),
    );

    let _ = writeln!(writer, "{subtitle}");
    let _ = writeln!(writer, "{ver_line}");
    let _ = writeln!(writer, "{rule}");
    let _ = writeln!(writer);
    let _ = writer.flush();
}
