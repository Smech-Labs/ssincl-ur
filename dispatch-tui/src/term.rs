//! Raw mode and the handful of escape sequences the console draws with.
//!
//! No terminal toolkit. This binary runs as root against key material, so
//! its dependency graph stays inside the workspace; a list, a status line
//! and a confirm dialog do not justify pulling one in. Revisit when the log
//! view lands and needs real scrollback.

use std::io::Write;
use std::mem::MaybeUninit;

pub const CLEAR: &str = "\x1b[2J\x1b[H";
pub const HIDE_CURSOR: &str = "\x1b[?25l";
pub const SHOW_CURSOR: &str = "\x1b[?25h";
pub const ALT_SCREEN: &str = "\x1b[?1049h";
pub const MAIN_SCREEN: &str = "\x1b[?1049l";

pub use crate::style::{
    BOLD, CYAN, DIM, GREEN, GREY, MARGIN, ON_BAR, ON_DANGER, ON_KEY, ON_SEL, ON_WARN, RED,
    RESET, REVERSE, YELLOW, plain, take_visible, visible_len, wrap,
};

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

/// Turns the terminal's signal keys (Ctrl-C, Ctrl-\\, Ctrl-Z) off until
/// dropped, for a write that must not be cut in half. Best-effort: with no
/// tty it does nothing.
pub struct NoSignals {
    saved: Option<libc::termios>,
}

impl NoSignals {
    pub fn enter() -> NoSignals {
        let fd = libc::STDIN_FILENO;
        let mut t = MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, t.as_mut_ptr()) } != 0 {
            return NoSignals { saved: None };
        }
        let saved = unsafe { t.assume_init() };
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ISIG;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
            return NoSignals { saved: None };
        }
        NoSignals { saved: Some(saved) }
    }
}

impl Drop for NoSignals {
    fn drop(&mut self) {
        if let Some(saved) = &self.saved {
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, saved) };
        }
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

/// Bytes read from fd 0 and not yet decoded. Owned here rather than by
/// `std::io::stdin()`, whose hidden buffer poll(2) cannot see.
static INPUT: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

/// How long a lone ESC waits for the rest of a sequence before it is a key.
const ESC_WAIT_MS: i32 = 50;

/// Decode one key from the front of `buf`: `None` when more bytes are
/// needed, else the key (or `None` for a swallowed sequence) and the bytes
/// it used. An unrecognised escape sequence is swallowed whole so a stray
/// one cannot answer a confirm dialog.
pub fn decode(buf: &[u8]) -> Option<(Option<Key>, usize)> {
    let first = *buf.first()?;
    match first {
        b'\r' | b'\n' => Some((Some(Key::Enter), 1)),
        0x1b => match buf.get(1)? {
            b'[' => {
                let mut i = 2;
                while let Some(&b) = buf.get(i) {
                    match b {
                        0x20..=0x3f => i += 1,
                        0x40..=0x7e => {
                            let key = match (i, b) {
                                (2, b'A') => Some(Key::Up),
                                (2, b'B') => Some(Key::Down),
                                _ => None,
                            };
                            return Some((key, i + 1));
                        }
                        _ => return Some((None, i)),
                    }
                }
                None
            }
            b'O' => match buf.get(2)? {
                b'A' => Some((Some(Key::Up), 3)),
                b'B' => Some((Some(Key::Down), 3)),
                _ => Some((None, 3)),
            },
            _ => Some((Some(Key::Esc), 1)),
        },
        c if c < 0x80 => Some((Some(Key::Char(c as char)), 1)),
        c => {
            let len = match c {
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => return Some((None, 1)),
            };
            if buf.len() < len {
                return None;
            }
            match std::str::from_utf8(&buf[..len]).ok().and_then(|s| s.chars().next()) {
                Some(ch) => Some((Some(Key::Char(ch)), len)),
                None => Some((None, 1)),
            }
        }
    }
}

/// Wait up to `timeout_ms` (-1 forever) for fd 0, then read what is there.
/// `Ok(false)` on a timeout or an interrupting signal such as a resize.
fn read_input(buf: &mut Vec<u8>, timeout_ms: i32) -> std::io::Result<bool> {
    let mut fds = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    let n = unsafe { libc::poll(&mut fds, 1, timeout_ms) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(e);
    }
    if n == 0 {
        return Ok(false);
    }
    let mut chunk = [0u8; 256];
    let got = unsafe { libc::read(libc::STDIN_FILENO, chunk.as_mut_ptr().cast(), chunk.len()) };
    if got < 0 {
        let e = std::io::Error::last_os_error();
        if e.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(e);
    }
    if got == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the terminal closed",
        ));
    }
    buf.extend_from_slice(&chunk[..got as usize]);
    Ok(true)
}

fn next_key(timeout_ms: i32) -> std::io::Result<Option<Key>> {
    let mut buf = INPUT.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if let Some((key, used)) = decode(&buf) {
            buf.drain(..used);
            return Ok(key);
        }
        if buf.is_empty() {
            if !read_input(&mut buf, timeout_ms)? {
                return Ok(None);
            }
            continue;
        }
        if !read_input(&mut buf, ESC_WAIT_MS)? {
            if buf[0] == 0x1b {
                buf.drain(..1);
                return Ok(Some(Key::Esc));
            }
            buf.clear();
            return Ok(None);
        }
    }
}

/// One keypress, blocking. `None` for a swallowed sequence or a signal.
pub fn read_key() -> std::io::Result<Option<Key>> {
    next_key(-1)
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
    next_key(timeout_ms)
}

/// [`crate::style::fill`], ending the line.
pub fn fill(inner: &str, cols: usize, style: &str) -> String {
    format!("{}\r\n", crate::style::fill(inner, cols, style))
}

/// [`crate::style::section`], ending the line.
pub fn section(title: &str, cols: usize, style: &str) -> String {
    format!("{}\r\n", crate::style::section(title, cols, style))
}

/// [`crate::style::line`], ending the line.
pub fn line(inner: &str, cols: usize) -> String {
    format!("{}\r\n", crate::style::line(inner, cols))
}

#[cfg(test)]
mod tests {
    use super::{decode, Key};

    fn keys(mut b: &[u8]) -> Vec<Option<Key>> {
        let mut out = Vec::new();
        while let Some((k, n)) = decode(b) {
            out.push(k);
            b = &b[n..];
        }
        assert!(b.is_empty() || b[0] == 0x1b || b[0] >= 0x80, "stuck on {b:?}");
        out
    }

    #[test]
    fn arrows_and_plain_keys_decode() {
        assert_eq!(keys(b"\x1b[A"), [Some(Key::Up)]);
        assert_eq!(keys(b"\x1bOB"), [Some(Key::Down)]);
        assert_eq!(keys(b"\r"), [Some(Key::Enter)]);
        assert_eq!(keys(b"yn"), [Some(Key::Char('y')), Some(Key::Char('n'))]);
    }

    #[test]
    fn a_lone_esc_waits_for_more_rather_than_eating_the_next_key() {
        assert_eq!(decode(b"\x1b"), None);
        assert_eq!(keys(b"\x1bn"), [Some(Key::Esc), Some(Key::Char('n'))]);
    }

    #[test]
    fn an_unknown_csi_sequence_leaks_no_characters() {
        assert_eq!(keys(b"\x1b[3~"), [None]);
        assert_eq!(keys(b"\x1b[1;5A"), [None]);
        assert_eq!(keys(b"\x1b[1;5Ay"), [None, Some(Key::Char('y'))]);
        assert_eq!(decode(b"\x1b[1;5"), None);
    }

    #[test]
    fn utf8_input_is_one_character() {
        assert_eq!(keys("\u{e9}".as_bytes()), [Some(Key::Char('\u{e9}'))]);
        assert_eq!(decode(&[0xc3]), None);
        assert_eq!(keys(&[0xff, b'a']), [None, Some(Key::Char('a'))]);
        assert_eq!(keys(&[0xc3, b'a']), [None, Some(Key::Char('a'))]);
    }
}
