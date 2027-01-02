//! Colors of what the benches print.

use std::io::IsTerminal;

pub(crate) const GREEN: u8 = 32;
pub(crate) const RED: u8 = 31;
pub(crate) const YELLOW: u8 = 33;

/// `text` in a color, if it goes to a terminal or `CLICOLOR_FORCE` is set.
pub(crate) fn paint(color: u8, text: &str) -> String {
    if std::io::stdout().is_terminal() || std::env::var_os("CLICOLOR_FORCE").is_some() {
        format!("\x1b[{color}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}
