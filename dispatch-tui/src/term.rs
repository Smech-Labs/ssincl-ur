//! Raw mode and escape sequences; no terminal toolkit, because this runs as root against key material.

use rustix::termios::{
    InputModes, LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use std::io::Write;
use std::os::fd::{AsFd, BorrowedFd};

pub const CLEAR: &str = "\x1b[2J\x1b[H";
pub const HIDE_CURSOR: &str = "\x1b[?25l";
pub const SHOW_CURSOR: &str = "\x1b[?25h";
pub const ALT_SCREEN: &str = "\x1b[?1049h";
pub const MAIN_SCREEN: &str = "\x1b[?1049l";

pub use crate::style::{
    BOLD, CYAN, DIM, GREEN, GREY, MARGIN, MARGINS, ON_BAR, ON_DANGER, ON_KEY, ON_SEL, ON_WARN, RED,
    RESET, REVERSE, YELLOW, plain, take_visible, visible_len, wrap,
};

/// Restores the terminal on drop, including on a panic unwind -- a console
/// that leaves the tty in raw mode after a crash is worse than one that
/// never started.
pub struct Raw {
    original: Termios,
}

impl Raw {
    pub fn enter() -> std::io::Result<Raw> {
        let original = tcgetattr(std::io::stdin())?;
        let mut raw = original.clone();
        // ISIG stays on so Ctrl-C always gets out; a raw terminal is recoverable with `reset`.
        raw.local_modes.remove(LocalModes::ICANON);
        raw.local_modes.remove(LocalModes::ECHO);
        raw.input_modes.remove(InputModes::IXON);
        raw.input_modes.remove(InputModes::ICRNL);
        raw.special_codes[SpecialCodeIndex::VMIN] = 1;
        raw.special_codes[SpecialCodeIndex::VTIME] = 0;
        tcsetattr(std::io::stdin(), OptionalActions::Now, &raw)?;
        let mut out = std::io::stdout();
        let _ = write!(out, "{ALT_SCREEN}{HIDE_CURSOR}");
        let _ = out.flush();
        Ok(Raw { original })
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        let mut out = std::io::stdout();
        let _ = write!(out, "{SHOW_CURSOR}{MAIN_SCREEN}{RESET}");
        let _ = out.flush();
        let _ = tcsetattr(std::io::stdin(), OptionalActions::Now, &self.original);
    }
}

/// Turns the terminal's signal keys (Ctrl-C, Ctrl-\\, Ctrl-Z) off until
/// dropped, for a write that must not be cut in half. Best-effort: with no
/// tty it does nothing.
pub struct NoSignals {
    saved: Option<Termios>,
}

impl NoSignals {
    pub fn enter() -> NoSignals {
        let Ok(saved) = tcgetattr(std::io::stdin()) else {
            return NoSignals { saved: None };
        };
        let mut quiet = saved.clone();
        quiet.local_modes.remove(LocalModes::ISIG);
        if tcsetattr(std::io::stdin(), OptionalActions::Now, &quiet).is_err() {
            return NoSignals { saved: None };
        }
        NoSignals { saved: Some(saved) }
    }
}

impl Drop for NoSignals {
    fn drop(&mut self) {
        if let Some(saved) = &self.saved {
            let _ = tcsetattr(std::io::stdin(), OptionalActions::Now, saved);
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

/// Decode one key from `buf`; an unknown escape is swallowed whole so it cannot answer a dialog.
pub fn decode(buf: &[u8]) -> Option<(Option<Key>, usize)> {
    let first = *buf.first()?;
    match first {
        b'\r' | b'\n' => Some((Some(Key::Enter), 1)),
        0x1b => match buf.get(1)? {
            b'[' => {
                for (i, &b) in buf.iter().enumerate().skip(2) {
                    match b {
                        0x20..=0x3f => {}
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

/// The poll(2) timeout for `timeout_ms`; a negative one waits forever.
fn poll_timeout(timeout_ms: i32) -> Option<rustix::event::Timespec> {
    (timeout_ms >= 0).then(|| rustix::event::Timespec {
        tv_sec: i64::from(timeout_ms / 1000),
        tv_nsec: i64::from(timeout_ms % 1000) * 1_000_000,
    })
}

/// Wait up to `timeout_ms` (-1 forever) for `fd`, then read what is there.
/// `Ok(false)` on a timeout or an interrupting signal such as a resize.
fn read_input(fd: BorrowedFd<'_>, buf: &mut Vec<u8>, timeout_ms: i32) -> std::io::Result<bool> {
    use rustix::event::{PollFd, PollFlags, poll};
    let mut fds = [PollFd::new(&fd, PollFlags::IN)];
    match poll(&mut fds, poll_timeout(timeout_ms).as_ref()) {
        Ok(0) | Err(rustix::io::Errno::INTR) => return Ok(false),
        Ok(_) => {}
        Err(e) => return Err(e.into()),
    }
    let mut chunk = [0u8; 256];
    let got = match rustix::io::read(fd, &mut chunk) {
        Ok(n) => n,
        Err(rustix::io::Errno::INTR) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if got == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the terminal closed",
        ));
    }
    buf.extend_from_slice(&chunk[..got]);
    Ok(true)
}

/// Reads one escape sequence may take before what is held is flushed.
const SEQ_READS: usize = 32;

fn next_key_from(
    fd: BorrowedFd<'_>,
    buf: &mut Vec<u8>,
    timeout_ms: i32,
) -> std::io::Result<Option<Key>> {
    if buf.is_empty() && !read_input(fd, buf, timeout_ms)? {
        return Ok(None);
    }
    for _ in 0..SEQ_READS {
        if let Some((key, used)) = decode(buf) {
            buf.drain(..used);
            return Ok(key);
        }
        if !read_input(fd, buf, ESC_WAIT_MS)? {
            break;
        }
    }
    if buf[0] == 0x1b {
        buf.drain(..1);
        return Ok(Some(Key::Esc));
    }
    buf.clear();
    Ok(None)
}

fn next_key(timeout_ms: i32) -> std::io::Result<Option<Key>> {
    let mut buf = INPUT.lock().unwrap_or_else(|e| e.into_inner());
    let stdin = std::io::stdin();
    next_key_from(stdin.as_fd(), &mut buf, timeout_ms)
}

/// One keypress, blocking. `None` for a swallowed sequence or a signal.
pub fn read_key() -> std::io::Result<Option<Key>> {
    next_key(-1)
}

/// Terminal size, defaulting to something sane when stdout is not a tty.
pub fn size() -> (u16, u16) {
    let Ok(ws) = rustix::termios::tcgetwinsize(std::io::stdout()) else {
        return (80, 24);
    };
    or_default(ws.ws_col, ws.ws_row)
}

/// A zero dimension, as a serial console reports, is the 80x24 default.
fn or_default(cols: u16, rows: u16) -> (u16, u16) {
    (
        if cols == 0 { 80 } else { cols },
        if rows == 0 { 24 } else { rows },
    )
}

/// One keypress or a timeout, so the draw loop keeps servicing a running sweep.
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
    use super::*;
    use std::os::unix::net::UnixStream;

    fn keys(mut b: &[u8]) -> Vec<Option<Key>> {
        let mut out = Vec::new();
        while let Some((k, n)) = decode(b) {
            assert!(n > 0, "no progress on {b:?}");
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

    #[test]
    fn every_arrow_form_and_every_utf8_length_decodes() {
        assert_eq!(keys(b"\x1b[B"), [Some(Key::Down)]);
        assert_eq!(keys(b"\x1bOA"), [Some(Key::Up)]);
        assert_eq!(keys(b"\x1bOx"), [None]);
        assert_eq!(decode(b"\x1b["), None);
        assert_eq!(decode(b"\x1b[1\x01"), Some((None, 3)));
        assert_eq!(decode(&[0x80]), Some((None, 1)));
        assert_eq!(decode("\u{20ac}".as_bytes()), Some((Some(Key::Char('\u{20ac}')), 3)));
        assert_eq!(decode("\u{1f600}".as_bytes()), Some((Some(Key::Char('\u{1f600}')), 4)));
    }

    #[test]
    fn the_poll_timeout_splits_milliseconds_and_waits_forever_below_zero() {
        assert_eq!(poll_timeout(-1), None);
        assert_eq!(poll_timeout(0), Some(rustix::event::Timespec { tv_sec: 0, tv_nsec: 0 }));
        assert_eq!(
            poll_timeout(2500),
            Some(rustix::event::Timespec { tv_sec: 2, tv_nsec: 500_000_000 })
        );
    }

    #[test]
    fn a_zero_dimension_takes_the_default() {
        assert_eq!(or_default(0, 0), (80, 24));
        assert_eq!(or_default(0, 50), (80, 50));
        assert_eq!(or_default(100, 0), (100, 24));
        assert_eq!(or_default(100, 50), (100, 50));
    }

    fn fed(bytes: &[u8]) -> UnixStream {
        let (r, mut w) = UnixStream::pair().unwrap();
        w.write_all(bytes).unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(2));
            drop(w);
        });
        r
    }

    fn next(r: &UnixStream, buf: &mut Vec<u8>, timeout_ms: i32) -> std::io::Result<Option<Key>> {
        next_key_from(r.as_fd(), buf, timeout_ms)
    }

    #[test]
    fn a_held_key_is_answered_without_reading() {
        let r = fed(b"");
        let mut buf = b"yn".to_vec();
        assert_eq!(next(&r, &mut buf, 0).unwrap(), Some(Key::Char('y')));
        assert_eq!(buf, b"n");
    }

    #[test]
    fn a_key_on_the_fd_is_read_and_decoded() {
        let r = fed(b"q\x1b[A");
        let mut buf = Vec::new();
        assert_eq!(next(&r, &mut buf, 1000).unwrap(), Some(Key::Char('q')));
        assert_eq!(next(&r, &mut buf, 1000).unwrap(), Some(Key::Up));
        assert!(buf.is_empty());
        assert_eq!(next(&r, &mut buf, 0).unwrap(), None);
    }

    #[test]
    fn a_split_sequence_reads_its_tail() {
        let r = fed(b"Bx");
        let mut buf = b"\x1b[".to_vec();
        assert_eq!(next(&r, &mut buf, 0).unwrap(), Some(Key::Down));
        assert_eq!(buf, b"x");
    }

    #[test]
    fn a_lone_esc_is_a_key_once_the_wait_runs_out() {
        let r = fed(b"\x1b");
        let mut buf = Vec::new();
        assert_eq!(next(&r, &mut buf, 1000).unwrap(), Some(Key::Esc));
        assert!(buf.is_empty());
    }

    #[test]
    fn a_cut_character_is_dropped_once_the_wait_runs_out() {
        let r = fed(&[0xc3]);
        let mut buf = Vec::new();
        assert_eq!(next(&r, &mut buf, 1000).unwrap(), None);
        assert!(buf.is_empty());
    }

    #[test]
    fn a_closed_terminal_is_an_error() {
        let (r, w) = UnixStream::pair().unwrap();
        drop(w);
        let err = next(&r, &mut Vec::new(), 1000).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn the_line_helpers_end_the_line() {
        assert_eq!(fill("x", 8, ON_BAR), format!("{}\r\n", crate::style::fill("x", 8, ON_BAR)));
        assert_eq!(section("x", 8, ON_BAR), format!("{}\r\n", crate::style::section("x", 8, ON_BAR)));
        assert_eq!(line("x", 8), format!("{}\r\n", crate::style::line("x", 8)));
    }

    const CHILD: &str = "DISPATCH_TUI_TERM_CHILD";

    fn child(test: &str, stdin: std::process::Stdio) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .stdin(stdin)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    }

    #[test]
    fn stdin_keys_and_a_pipe_size() {
        use std::io::{BufRead, BufReader};
        if std::env::var_os(CHILD).is_some() {
            println!("size={:?}", size());
            println!("waited={:?}", wait_key(5000));
            println!("read={:?}", read_key());
            return;
        }
        let mut c = child("term::tests::stdin_keys_and_a_pipe_size", std::process::Stdio::piped());
        let mut input = c.stdin.take().unwrap();
        input.write_all(b"z").unwrap();
        let mut out = BufReader::new(c.stdout.take().unwrap());
        let mut lines = Vec::new();
        let mut l = String::new();
        while out.read_line(&mut l).unwrap() > 0 {
            if l.starts_with("waited=") {
                std::thread::sleep(std::time::Duration::from_millis(200));
                input.write_all(b"y").unwrap();
            }
            lines.push(std::mem::take(&mut l));
        }
        assert!(c.wait().unwrap().success());
        let lines = lines.concat();
        assert!(lines.contains("size=(80, 24)\n"), "{lines}");
        assert!(lines.contains("waited=Ok(Some(Char('z')))\n"), "{lines}");
        assert!(lines.contains("read=Ok(Some(Char('y')))\n"), "{lines}");
    }

    fn modes() -> String {
        let t = tcgetattr(std::io::stdin()).unwrap();
        format!(
            "{} {} {} {}",
            t.local_modes.bits(),
            t.input_modes.bits(),
            t.special_codes[SpecialCodeIndex::VMIN],
            t.special_codes[SpecialCodeIndex::VTIME]
        )
    }

    #[test]
    fn raw_mode_and_quiet_signals_restore_the_terminal() {
        use rustix::pty::{OpenptFlags, grantpt, ioctl_tiocgptpeer, openpt, unlockpt};
        if std::env::var_os(CHILD).is_some() {
            println!("\nbefore {}", modes());
            {
                let _raw = Raw::enter().unwrap();
                println!("\nraw {}", modes());
            }
            println!("\nafter {}", modes());
            {
                let _quiet = NoSignals::enter();
                println!("quiet {}", modes());
            }
            println!("restored {}", modes());
            return;
        }
        let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
        let Ok(master) = openpt(flags) else {
            eprintln!("no pty here; skipped");
            return;
        };
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let slave = ioctl_tiocgptpeer(&master, flags).unwrap();
        let c = child("term::tests::raw_mode_and_quiet_signals_restore_the_terminal", slave.into());
        let out = c.wait_with_output().unwrap();
        drop(master);
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(&format!("{ALT_SCREEN}{HIDE_CURSOR}\n")), "{text:?}");
        assert!(text.contains(&format!("{SHOW_CURSOR}{MAIN_SCREEN}{RESET}\n")), "{text:?}");
        let get = |tag: &str| -> Vec<u32> {
            let l = text.lines().find_map(|l| l.strip_prefix(&format!("{tag} "))).unwrap();
            l.split(' ').map(|n| n.parse().unwrap()).collect()
        };
        let before = get("before");
        let canon = (LocalModes::ICANON | LocalModes::ECHO).bits();
        let flow = (InputModes::IXON | InputModes::ICRNL).bits();
        let isig = LocalModes::ISIG.bits();
        assert_eq!(before[0] & (canon | isig), canon | isig, "{text}");
        assert_eq!(before[1] & flow, flow, "{text}");
        assert_eq!(get("raw"), [before[0] & !canon, before[1] & !flow, 1, 0]);
        assert_eq!(get("after"), before);
        assert_eq!(get("quiet"), [before[0] & !isig, before[1], before[2], before[3]]);
        assert_eq!(get("restored"), before);
    }
}
