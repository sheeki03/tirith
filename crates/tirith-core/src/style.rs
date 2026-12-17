use crate::verdict::Severity;
use owo_colors::OwoColorize;

/// The output stream color decisions are based on (commands route human output
/// to stdout vs stderr, so color is evaluated per-stream).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

/// Whether color should be used for `stream`. `NO_COLOR`
/// (https://no-color.org/ — presence alone disables, even if empty) always
/// wins. `CLICOLOR_FORCE` set to anything but empty or `0`
/// (https://bixense.com/clicolors/) enables color on a non-TTY stream: shell
/// hooks capture the checker's output and replay it on the user's terminal.
/// Otherwise color follows whether the stream is a TTY.
pub fn use_color_for(stream: Stream) -> bool {
    let is_tty = || match stream {
        Stream::Stderr => is_terminal::is_terminal(std::io::stderr()),
        Stream::Stdout => is_terminal::is_terminal(std::io::stdout()),
    };
    color_decision(
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var_os("CLICOLOR_FORCE").as_deref(),
        is_tty,
    )
}

fn color_decision(
    no_color: Option<&std::ffi::OsStr>,
    clicolor_force: Option<&std::ffi::OsStr>,
    is_tty: impl FnOnce() -> bool,
) -> bool {
    if no_color.is_some() {
        return false;
    }
    if clicolor_force.is_some_and(|value| !value.is_empty() && value != "0") {
        return true;
    }
    is_tty()
}

/// A bracketed severity label like `[CRITICAL]`, ANSI-colored when `stream`
/// supports color, else plain.
pub fn severity_label(severity: &Severity, stream: Stream) -> String {
    severity_color(&format!("[{}]", severity), severity, stream)
}

/// `text` in the color of `severity` when `stream` supports color, else plain.
pub fn severity_color(text: &str, severity: &Severity, stream: Stream) -> String {
    if !use_color_for(stream) {
        return text.to_string();
    }
    match severity {
        Severity::Critical => text.bright_red().to_string(),
        Severity::High => text.red().to_string(),
        Severity::Medium => text.yellow().to_string(),
        Severity::Low => text.cyan().to_string(),
        Severity::Info => text.dimmed().to_string(),
    }
}

/// Format text as bold if color is enabled for the stream.
pub fn bold(text: &str, stream: Stream) -> String {
    if use_color_for(stream) {
        text.bold().to_string()
    } else {
        text.to_string()
    }
}

/// Format text as bold + red if color is enabled. Falls back to plain text.
pub fn bold_red(text: &str, stream: Stream) -> String {
    if use_color_for(stream) {
        text.bold().red().to_string()
    } else {
        text.to_string()
    }
}

/// Format text as bold + yellow if color is enabled. Falls back to plain text.
pub fn bold_yellow(text: &str, stream: Stream) -> String {
    if use_color_for(stream) {
        text.bold().yellow().to_string()
    } else {
        text.to_string()
    }
}

/// Format text as green if color is enabled.
pub fn green(text: &str, stream: Stream) -> String {
    if use_color_for(stream) {
        text.green().to_string()
    } else {
        text.to_string()
    }
}

/// Format text as red if color is enabled.
pub fn red(text: &str, stream: Stream) -> String {
    if use_color_for(stream) {
        text.red().to_string()
    } else {
        text.to_string()
    }
}

/// Format text as yellow if color is enabled.
pub fn yellow(text: &str, stream: Stream) -> String {
    if use_color_for(stream) {
        text.yellow().to_string()
    } else {
        text.to_string()
    }
}

/// Format text as dimmed if color is enabled for the stream.
pub fn dim(text: &str, stream: Stream) -> String {
    if use_color_for(stream) {
        text.dimmed().to_string()
    } else {
        text.to_string()
    }
}

/// Format a pass/success marker (green checkmark or `[ok]`).
pub fn pass_mark(stream: Stream) -> String {
    if use_color_for(stream) {
        "\u{2713}".green().to_string()
    } else {
        "[ok]".to_string()
    }
}

/// Format a fail marker (red X or `[!!]`).
pub fn fail_mark(stream: Stream) -> String {
    if use_color_for(stream) {
        "\u{2717}".red().to_string()
    } else {
        "[!!]".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::color_decision;
    use std::ffi::OsStr;

    #[test]
    fn no_color_beats_clicolor_force_and_tty() {
        assert!(!color_decision(
            Some(OsStr::new("")),
            Some(OsStr::new("1")),
            || true
        ));
    }

    #[test]
    fn clicolor_force_enables_color_without_a_tty() {
        assert!(color_decision(None, Some(OsStr::new("1")), || false));
    }

    #[test]
    fn clicolor_force_empty_or_zero_falls_back_to_tty() {
        for value in ["", "0"] {
            assert!(!color_decision(None, Some(OsStr::new(value)), || false));
            assert!(color_decision(None, Some(OsStr::new(value)), || true));
        }
    }

    #[test]
    fn default_follows_tty() {
        assert!(color_decision(None, None, || true));
        assert!(!color_decision(None, None, || false));
    }
}
