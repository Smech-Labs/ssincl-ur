//! Raw mode and the handful of escape sequences the console draws with.
//!
//! No terminal toolkit. This binary runs as root against key material, so
//! its dependency graph stays inside the workspace; a list, a status line
//! and a confirm dialog do not justify pulling one in. Revisit when the log
//! view lands and needs real scrollback.

use std::io::{Read, Write};
use std::mem::MaybeUninit;

pub const CLEAR: &str = "\x1b[2J\x1b[H";
pub const HIDE_CURSOR: &str = "\x1b[?25l";
pub const SHOW_CURSOR: &str = "\x1b[?25h";
pub const ALT_SCREEN: &str = "\x1b[?1049h";
pub const MAIN_SCREEN: &str = "\x1b[?1049l";
pub const RESET: &str = "\x1b[0m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";
pub const REVERSE: &str = "\x1b[7m";
pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const CYAN: &str = "\x1b[36m";
pub const GREY: &str = "\x1b[90m";

/// Background fills. Blocks are delineated by bands of colour rather than
/// by drawn borders, so the console reads as panels instead of ASCII art.
/// The vocabulary is four fills and nothing else:
///
/// - [`ON_BAR`]    a block boundary: section headings, inactive tabs
/// - [`ON_SEL`]    where you are: the active tab, the selected row
/// - [`ON_WARN`]   a decision waiting on you: the confirm heading
/// - [`ON_DANGER`] armed to do something irreversible
pub const ON_BAR: &str = "\x1b[100m\x1b[97m";
pub const ON_SEL: &str = "\x1b[44m\x1b[97m";
pub const ON_WARN: &str = "\x1b[43m\x1b[30m";
pub const ON_DANGER: &str = "\x1b[41m\x1b[97m";
/// A keycap. Light, so a key reads as a thing to press next to the darker
/// bands that are only scenery.
pub const ON_KEY: &str = "\x1b[47m\x1b[30m";

/// Restores the terminal on drop, including on a panic unwind -- a console
/// that leaves the tty in raw mode after a crash is worse than one that
/// never started.
pub struct Raw {
    original: libc::termios,
    fd: i32,
}

impl Raw {
    pub fn enter() -> std::io::Result<Raw> {
        let fd = libc::STDIN_FILENO;
        let mut original = MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, original.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let original = unsafe { original.assume_init() };
        let mut raw = original;
        // ISIG stays ON deliberately, so Ctrl-C always kills this. The cost
        // is a terminal left in raw mode on the alt screen, recoverable with
        // `reset`; the alternative costs the operator their only way out of
        // a wedged input loop, on a tool that holds a confirm dialog over
        // live key material.
        raw.c_lflag &= !(libc::ICANON | libc::ECHO);
        raw.c_iflag &= !(libc::IXON | libc::ICRNL);
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut out = std::io::stdout();
        let _ = write!(out, "{ALT_SCREEN}{HIDE_CURSOR}");
        let _ = out.flush();
        Ok(Raw { original, fd })
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        let mut out = std::io::stdout();
        let _ = write!(out, "{SHOW_CURSOR}{MAIN_SCREEN}{RESET}");
        let _ = out.flush();
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.original) };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    Char(char),
    Enter,
    Esc,
}

/// One keypress. Arrow keys arrive as a three-byte CSI sequence; an
/// unrecognised sequence is swallowed rather than delivered as its
/// component characters, so a stray escape cannot answer a confirm dialog.
pub fn read_key() -> std::io::Result<Option<Key>> {
    let mut stdin = std::io::stdin();
    let mut b = [0u8; 1];
    if stdin.read(&mut b)? == 0 {
        return Ok(None);
    }
    Ok(Some(match b[0] {
        b'\r' | b'\n' => Key::Enter,
        0x1b => {
            let mut seq = [0u8; 2];
            if stdin.read(&mut seq[..1])? == 0 {
                return Ok(Some(Key::Esc));
            }
            if seq[0] != b'[' {
                return Ok(Some(Key::Esc));
            }
            if stdin.read(&mut seq[1..])? == 0 {
                return Ok(Some(Key::Esc));
            }
            match seq[1] {
                b'A' => Key::Up,
                b'B' => Key::Down,
                _ => return Ok(None),
            }
        }
        c => Key::Char(c as char),
    }))
}

/// Terminal size, defaulting to something sane when stdout is not a tty.
pub fn size() -> (u16, u16) {
    let mut ws = MaybeUninit::<libc::winsize>::uninit();
    let ok = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, ws.as_mut_ptr()) } == 0;
    if !ok {
        return (80, 24);
    }
    let ws = unsafe { ws.assume_init() };
    let cols = if ws.ws_col == 0 { 80 } else { ws.ws_col };
    let rows = if ws.ws_row == 0 { 24 } else { ws.ws_row };
    (cols, rows)
}

/// One keypress, or `None` if `timeout_ms` elapsed first.
///
/// The blocking [`read_key`] is right when the console is idle. During a
/// verification sweep it is not: the run happens on another thread and the
/// draw loop has to keep servicing it, so input has to be pollable or the
/// console freezes for the length of the sweep with no way out.
pub fn wait_key(timeout_ms: i32) -> std::io::Result<Option<Key>> {
    let mut fds = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    let n = unsafe { libc::poll(&mut fds, 1, timeout_ms) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        // A resized window interrupts poll; that is not a failure.
        if e.kind() == std::io::ErrorKind::Interrupted {
            return Ok(None);
        }
        return Err(e);
    }
    if n == 0 {
        return Ok(None);
    }
    read_key()
}

/// Printable width, ignoring SGR escapes. Every box helper needs it: a line
/// carrying colour is longer than it looks, and padding on `str::len` puts
/// the right-hand border in a different column on every row.
pub fn visible_len(s: &str) -> usize {
    let mut n = 0;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            n += 1;
            continue;
        }
        for c2 in chars.by_ref() {
            if c2.is_ascii_alphabetic() {
                break;
            }
        }
    }
    n
}

/// The first `n` printable characters, escapes preserved. Truncating a
/// coloured string by bytes would cut an escape in half and leave the rest
/// of the screen painted.
pub fn take_visible(s: &str, n: usize) -> String {
    let mut out = String::new();
    let mut seen = 0;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            out.push(c);
            for c2 in chars.by_ref() {
                out.push(c2);
                if c2.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        if seen == n {
            break;
        }
        out.push(c);
        seen += 1;
    }
    out
}

/// Word-wrap plain text to `width`. A word longer than the width overflows
/// its own line rather than being split; the pane truncates it, which is the
/// right answer for a path.
///
/// Refusals in this tool are long on purpose -- they name the remedy -- so
/// truncating them mid-word throws away the half that says what to do.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return vec![text.to_string()];
    }
    let mut out = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if line.is_empty() {
            line = word.to_string();
        } else if line.chars().count() + 1 + word.chars().count() <= width {
            line.push(' ');
            line.push_str(word);
        } else {
            out.push(std::mem::take(&mut line));
            line = word.to_string();
        }
    }
    if !line.is_empty() {
        out.push(line);
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

/// Columns of indent on unpainted content, so text lines up under the
/// bands above it.
pub const MARGIN: usize = 2;

/// A full-width line painted with `style`, ending in a newline.
///
/// The content is padded out to the terminal width so the fill reaches the
/// right edge: a band that stops at the end of its text reads as a
/// highlight on the words, not as a boundary across the pane.
///
/// `inner` must not contain a RESET -- one would end the fill mid-line and
/// leave the rest unpainted. Callers that colour their own content pass it
/// plain and let the fill carry the colour.
pub fn fill(inner: &str, cols: usize, style: &str) -> String {
    let room = cols.saturating_sub(MARGIN * 2);
    let body = take_visible(inner, room);
    let pad = room - visible_len(&body);
    format!(
        "{style}{m}{body}{}{m}{RESET}\r\n",
        " ".repeat(pad),
        m = " ".repeat(MARGIN)
    )
}

/// A block heading: the title, upper-cased, in a band across the pane.
pub fn section(title: &str, cols: usize, style: &str) -> String {
    fill(&title.to_uppercase(), cols, style)
}

/// An unpainted content line, indented to the margin and clipped to the
/// terminal. Unlike [`fill`] this one may carry colour of its own.
pub fn line(inner: &str, cols: usize) -> String {
    format!(
        "{}{}{RESET}\r\n",
        " ".repeat(MARGIN),
        take_visible(inner, cols.saturating_sub(MARGIN * 2))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visible_len_ignores_colour() {
        assert_eq!(visible_len("abc"), 3);
        assert_eq!(visible_len(&format!("{BOLD}abc{RESET}")), 3);
        assert_eq!(visible_len(&format!("{ON_SEL} 1 signing {RESET}")), 11);
    }

    #[test]
    fn take_visible_keeps_escapes_and_counts_only_printables() {
        let s = format!("{RED}abcdef{RESET}");
        let t = take_visible(&s, 3);
        assert_eq!(visible_len(&t), 3);
        assert!(t.starts_with(RED), "the colour must survive: {t:?}");
    }

    /// A band has to reach the right edge whatever it contains. One that
    /// stops early reads as a highlight on the text rather than as the
    /// boundary of a block, which is the whole job these do.
    #[test]
    fn a_fill_always_spans_the_terminal() {
        for w in [20usize, 40, 80, 200] {
            for inner in ["", "topology", &"x".repeat(500)] {
                let f = fill(inner, w, ON_BAR);
                assert_eq!(
                    visible_len(f.trim_end_matches("\r\n")),
                    w,
                    "band does not span {w}: {f:?}"
                );
            }
        }
    }

    #[test]
    fn a_section_heading_is_upper_case() {
        assert!(section("topology", 40, ON_BAR).contains("TOPOLOGY"));
    }

    #[test]
    fn an_unpainted_line_stays_inside_the_terminal() {
        let l = line(&format!("{GREEN}{}{RESET}", "x".repeat(500)), 40);
        assert!(visible_len(l.trim_end_matches("\r\n")) <= 40);
    }

    #[test]
    fn wrap_breaks_on_words_and_keeps_every_one() {
        let text = "the daemon refuses to delete a live floor and override does not bypass it";
        let lines = wrap(text, 20);
        assert!(lines.len() > 1);
        for l in &lines {
            assert!(l.chars().count() <= 20, "{l:?}");
        }
        assert_eq!(lines.join(" "), text, "wrapping must not lose a word");
    }

    #[test]
    fn wrap_of_empty_text_is_one_empty_line() {
        assert_eq!(wrap("", 10), vec![String::new()]);
    }

    #[test]
    fn a_word_longer_than_the_width_gets_its_own_line() {
        let lines = wrap("a /very/long/path/that/does/not/fit b", 10);
        assert!(
            lines.iter().any(|l| l.contains("/very/long/path")),
            "{lines:?}"
        );
    }

    #[test]
    fn narrow_widths_do_not_panic_or_overflow() {
        for w in 0..6 {
            let _ = fill("content", w, ON_BAR);
            let _ = section("t", w, ON_BAR);
            let _ = line("content", w);
        }
    }
}
