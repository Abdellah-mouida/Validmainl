use std::fmt::Write as _;
use std::io::IsTerminal;

use crossterm::style::{Color, ResetColor, SetBackgroundColor, SetForegroundColor};

/// ValidMail dark-hacker color palette from the design specification.
pub mod palette {
    use crossterm::style::Color;

    pub const BG_PRIMARY: Color = Color::Rgb { r: 0, g: 0, b: 0 };
    pub const BG_SECONDARY: Color = Color::Rgb { r: 8, g: 13, b: 26 };
    pub const PANEL_DARK_BLUE: Color = Color::Rgb {
        r: 16,
        g: 27,
        b: 53,
    };
    pub const BORDER_BLUE: Color = Color::Rgb {
        r: 23,
        g: 59,
        b: 112,
    };
    pub const ACCENT_BLUE: Color = Color::Rgb {
        r: 61,
        g: 139,
        b: 255,
    };
    pub const VALID_GREEN: Color = Color::Rgb {
        r: 34,
        g: 197,
        b: 94,
    };
    pub const INVALID_RED: Color = Color::Rgb {
        r: 239,
        g: 68,
        b: 68,
    };
    pub const UNKNOWN_YELLOW: Color = Color::Rgb {
        r: 234,
        g: 179,
        b: 8,
    };
    pub const TEXT_SECONDARY: Color = Color::Rgb {
        r: 136,
        g: 146,
        b: 166,
    };
    pub const TEXT_MAIN: Color = Color::Rgb {
        r: 230,
        g: 237,
        b: 247,
    };
}

/// Consistent status and telemetry glyphs with ASCII fallbacks.
#[derive(Debug, Clone, Copy)]
pub struct IconSet {
    pub valid: &'static str,
    pub invalid: &'static str,
    pub unknown: &'static str,
    pub running: &'static str,
    pub retrying: &'static str,
    pub speed: &'static str,
    pub stats: &'static str,
    pub completed: &'static str,
    pub timer: &'static str,
    pub unicode: bool,
}

impl IconSet {
    pub fn detect() -> Self {
        let unicode = supports_unicode();
        if unicode {
            Self {
                valid: "✓",
                invalid: "✗",
                unknown: "?",
                running: "◈",
                retrying: "↻",
                speed: "⚡",
                stats: "◆",
                completed: "●",
                timer: "⏱",
                unicode: true,
            }
        } else {
            Self {
                valid: "+",
                invalid: "x",
                unknown: "?",
                running: "*",
                retrying: "~",
                speed: ">",
                stats: "#",
                completed: "*",
                timer: "T",
                unicode: false,
            }
        }
    }
}

fn supports_unicode() -> bool {
    for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            let lower = val.to_ascii_lowercase();
            if lower.contains("utf-8") || lower.contains("utf8") {
                return true;
            }
            if lower == "c" || lower == "posix" {
                return false;
            }
        }
    }
    true
}

/// Terminal styling capabilities derived from CLI flags and TTY detection.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub color: bool,
    pub animated: bool,
    pub icons: IconSet,
}

impl Theme {
    pub fn for_stderr(no_color: bool) -> Self {
        Self::build(no_color, std::io::stderr().is_terminal())
    }

    pub fn for_stdout(no_color: bool) -> Self {
        Self::build(no_color, std::io::stdout().is_terminal())
    }

    fn build(no_color: bool, is_tty: bool) -> Self {
        let env_no_color = std::env::var_os("NO_COLOR").is_some();
        let color = !no_color && !env_no_color && is_tty;
        let term_dumb = std::env::var("TERM")
            .map(|t| t.eq_ignore_ascii_case("dumb"))
            .unwrap_or(false);
        let animated = is_tty && !term_dumb && !no_color;
        Self {
            color,
            animated,
            icons: IconSet::detect(),
        }
    }

    /// Formats `text` with foreground color and optional background color on dark terminals.
    pub fn paint(&self, text: &str, fg: Color, bg: Option<Color>) -> String {
        if !self.color {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len() + 32);
        if let Some(b) = bg {
            let _ = write!(out, "{}", SetBackgroundColor(b));
        }
        let _ = write!(out, "{}{text}{}", SetForegroundColor(fg), ResetColor);
        out
    }

    pub fn paint_bold(&self, text: &str, fg: Color, bg: Option<Color>) -> String {
        if !self.color {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len() + 40);
        if let Some(b) = bg {
            let _ = write!(out, "{}", SetBackgroundColor(b));
        }
        let _ = write!(out, "\x1b[1m{}{text}{}", SetForegroundColor(fg), ResetColor);
        out
    }

    /// Pads a full line with `#000000` or `#080D1A` background for consistent dark panels.
    pub fn panel_line(&self, content: &str, width: usize, bg: Color) -> String {
        if !self.color {
            return content.to_string();
        }
        let visible = visible_char_len(content);
        let pad = width.saturating_sub(visible);
        let mut out = String::with_capacity(content.len() + pad + 24);
        let _ = write!(
            out,
            "{}{content}{}{}",
            SetBackgroundColor(bg),
            " ".repeat(pad),
            ResetColor
        );
        out
    }
}

/// Counts printable terminal characters ignoring ANSI CSI escape sequences.
pub fn visible_char_len(s: &str) -> usize {
    let mut len = 0usize;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for esc in chars.by_ref() {
                if esc == 'm' || esc.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            len += 1;
        }
    }
    len
}
