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

pub use crate::style::{
    BOLD, CYAN, DIM, GREEN, GREY, MARGIN, ON_BAR, ON_DANGER, ON_KEY, ON_SEL, ON_WARN, RED,
    RESET, REVERSE, YELLOW, take_visible, visible_len, wrap,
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
