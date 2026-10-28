//! Where prompts go and answers come from: the controlling terminal, or a
//! script on stdin when there is no terminal (tests, and nothing else).

use std::fs::File;
use std::io::{BufRead, Read, Write};
use std::os::fd::AsRawFd;

use zeroize::Zeroizing;

use crate::Error;

pub trait Term {
    fn say(&mut self, text: &str) -> Result<(), Error>;
    fn ask(&mut self, prompt: &str) -> Result<Zeroizing<String>, Error>;
    fn ask_secret(&mut self, prompt: &str) -> Result<Zeroizing<String>, Error>;
    /// Clears the screen and its scrollback, so a share does not linger.
    fn clear(&mut self) -> Result<(), Error>;
    /// Whether a bad answer can be asked again; a script cannot retype.
    fn interactive(&self) -> bool;
}

pub struct Script<R, W> {
    input: R,
    output: W,
}

impl<R: BufRead, W: Write> Script<R, W> {
    pub fn new(input: R, output: W) -> Script<R, W> {
        Script { input, output }
    }

    pub fn into_output(self) -> W {
        self.output
    }
}

impl<R: BufRead, W: Write> Term for Script<R, W> {
    fn say(&mut self, text: &str) -> Result<(), Error> {
        writeln!(self.output, "{text}").map_err(Error::Term)
    }

    fn ask(&mut self, prompt: &str) -> Result<Zeroizing<String>, Error> {
        write!(self.output, "{prompt}").map_err(Error::Term)?;
        let mut line = Zeroizing::new(String::new());
        if self.input.read_line(&mut line).map_err(Error::Term)? == 0 {
            return Err(Error::Usage(format!("input ended at the prompt {:?}", prompt.trim())));
        }
        let trimmed = line.trim_end_matches(['\n', '\r']).len();
        line.truncate(trimmed);
        writeln!(self.output).map_err(Error::Term)?;
        Ok(line)
    }

    fn ask_secret(&mut self, prompt: &str) -> Result<Zeroizing<String>, Error> {
        self.ask(prompt)
    }

    fn clear(&mut self) -> Result<(), Error> {
        Ok(())
    }

    fn interactive(&self) -> bool {
        false
    }
}

pub struct Tty {
    tty: File,
}

impl Tty {
    pub fn open() -> Result<Tty, Error> {
        let tty = File::options()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(Error::Term)?;
        Ok(Tty::from_file(tty))
    }

    pub fn from_file(tty: File) -> Tty {
        Tty { tty }
    }

    fn read_line(&mut self) -> Result<Zeroizing<String>, Error> {
        read_line(&mut self.tty)
    }
}

/// Byte at a time, so nothing typed sits in a buffer this module does not zero.
#[allow(clippy::unbuffered_bytes)]
fn read_line(input: impl Read) -> Result<Zeroizing<String>, Error> {
    let mut line = Zeroizing::new(Vec::new());
    for byte in input.bytes() {
        match byte.map_err(Error::Term)? {
            b'\n' => {
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                let text = std::str::from_utf8(&line)
                    .map_err(|_| Error::Usage("input is not UTF-8".into()))?;
                return Ok(Zeroizing::new(text.to_string()));
            }
            b => line.push(b),
        }
    }
    Err(Error::Usage("terminal closed".into()))
}

/// Echo off for as long as it lives, restored on drop.
struct NoEcho {
    fd: i32,
    saved: libc::termios,
}

#[allow(unsafe_code)]
impl NoEcho {
    fn new(fd: i32) -> Result<NoEcho, Error> {
        // SAFETY: termios is plain data, fully written by tcgetattr on success.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: fd is the open /dev/tty and saved is a valid termios.
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(Error::Term(std::io::Error::last_os_error()));
        }
        let mut quiet = saved;
        quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
        // SAFETY: as above.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) } != 0 {
            return Err(Error::Term(std::io::Error::last_os_error()));
        }
        Ok(NoEcho { fd, saved })
    }
}

#[allow(unsafe_code)]
impl Drop for NoEcho {
    fn drop(&mut self) {
        // SAFETY: restores the attributes read in new() on the same fd.
        unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.saved) };
    }
}

impl Term for Tty {
    fn say(&mut self, text: &str) -> Result<(), Error> {
        writeln!(self.tty, "{text}").map_err(Error::Term)
    }

    fn ask(&mut self, prompt: &str) -> Result<Zeroizing<String>, Error> {
        write!(self.tty, "{prompt}").map_err(Error::Term)?;
        self.tty.flush().map_err(Error::Term)?;
        self.read_line()
    }

    fn ask_secret(&mut self, prompt: &str) -> Result<Zeroizing<String>, Error> {
        write!(self.tty, "{prompt}").map_err(Error::Term)?;
        self.tty.flush().map_err(Error::Term)?;
        let line = {
            let _quiet = NoEcho::new(self.tty.as_raw_fd())?;
            self.read_line()
        };
        writeln!(self.tty).map_err(Error::Term)?;
        line
    }

    fn clear(&mut self) -> Result<(), Error> {
        write!(self.tty, "\x1b[H\x1b[2J\x1b[3J").map_err(Error::Term)?;
        self.tty.flush().map_err(Error::Term)
    }

    fn interactive(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Seek;

    #[test]
    fn a_script_answers_prompts_in_order_and_records_them() {
        let mut t = Script::new(&b"one\r\ntwo\n"[..], Vec::new());
        assert_eq!(t.ask("first? ").unwrap().as_str(), "one");
        assert_eq!(t.ask_secret("second? ").unwrap().as_str(), "two");
        t.say("done").unwrap();
        t.clear().unwrap();
        assert!(!t.interactive());
        let e = t.ask("third? ").unwrap_err().to_string();
        assert!(e.contains("input ended at the prompt \"third?\""), "{e}");
        let out = String::from_utf8(t.into_output()).unwrap();
        assert_eq!(out, "first? \nsecond? \ndone\nthird? ");
    }

    #[allow(unsafe_code)]
    fn pty() -> (File, File) {
        use std::os::fd::FromRawFd;
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty writes two fds on success; the rest may be null.
        let rc = unsafe {
            libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), std::ptr::null())
        };
        assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
        // SAFETY: both fds were just opened and are owned here alone.
        unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) }
    }

    #[allow(unsafe_code)]
    fn echo_on(fd: &File) -> bool {
        // SAFETY: termios is plain data and fd is an open pty.
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        assert_eq!(unsafe { libc::tcgetattr(fd.as_raw_fd(), &mut t) }, 0);
        t.c_lflag & libc::ECHO != 0
    }

    /// The human at the other end: waits for each prompt and the echo state
    /// it expects, then types; reads the screen until the terminal closes.
    fn typist(
        mut master: File,
        script: &'static [(&'static str, bool, &'static [u8])],
    ) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut buf = [0u8; 256];
            for (prompt, echo, answer) in script {
                while !String::from_utf8_lossy(&seen).ends_with(prompt) {
                    let n = master.read(&mut buf).unwrap();
                    seen.extend_from_slice(&buf[..n]);
                }
                // TCSAFLUSH drops what is typed before echo goes off.
                for _ in 0..5000 {
                    if echo_on(&master) == *echo {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                master.write_all(answer).unwrap();
            }
            while let Ok(n @ 1..) = master.read(&mut buf) {
                seen.extend_from_slice(&buf[..n]);
            }
            String::from_utf8_lossy(&seen).into_owned()
        })
    }

    #[test]
    fn a_secret_is_not_echoed_and_echo_comes_back() {
        let (master, slave) = pty();
        let human = typist(master, &[("Passphrase: ", false, b"hunter2 secret\r\n"), ("Name: ", true, b"visible\n")]);
        let mut t = Tty::from_file(slave);
        assert!(t.interactive());
        assert_eq!(t.ask_secret("Passphrase: ").unwrap().as_str(), "hunter2 secret");
        assert_eq!(t.ask("Name: ").unwrap().as_str(), "visible");
        t.say("hello").unwrap();
        t.clear().unwrap();
        drop(t);
        let screen = human.join().unwrap();
        assert!(!screen.contains("hunter2"), "secret echoed: {screen:?}");
        assert!(screen.contains("visible"), "echo not restored: {screen:?}");
        assert!(screen.contains("hello"), "{screen:?}");
        assert!(screen.ends_with("\x1b[H\x1b[2J\x1b[3J"), "{screen:?}");
    }

    #[test]
    fn a_line_is_read_up_to_its_newline_and_no_further() {
        let mut input = &b"one\r\ntwo\nthree"[..];
        assert_eq!(read_line(&mut input).unwrap().as_str(), "one");
        assert_eq!(read_line(&mut input).unwrap().as_str(), "two");
        assert_eq!(input, b"three");
        let e = read_line(&mut input).unwrap_err().to_string();
        assert!(e.contains("terminal closed"), "{e}");
        assert_eq!(read_line(&b"a\rb\r\r\n"[..]).unwrap().as_str(), "a\rb\r");
        assert_eq!(read_line(&b"\n"[..]).unwrap().as_str(), "");
    }

    #[test]
    fn clear_wipes_the_screen_and_its_scrollback() {
        let mut f = tempfile::tempfile().unwrap();
        let mut t = Tty::from_file(f.try_clone().unwrap());
        t.clear().unwrap();
        let mut written = String::new();
        f.rewind().unwrap();
        f.read_to_string(&mut written).unwrap();
        assert_eq!(written, "\x1b[H\x1b[2J\x1b[3J");
    }

    #[test]
    fn a_closed_terminal_and_bad_bytes_are_errors() {
        let (mut master, slave) = pty();
        let mut t = Tty::from_file(slave);
        master.write_all(&[0xff, 0xfe, b'\n']).unwrap();
        assert!(t.ask("x: ").unwrap_err().to_string().contains("not UTF-8"));
        drop(master);
        assert!(t.ask("y: ").is_err());
        assert!(t.ask_secret("z: ").is_err());
    }

    #[test]
    fn echo_off_on_a_non_terminal_is_an_error() {
        let f = tempfile::tempfile().unwrap();
        let mut t = Tty::from_file(f);
        assert!(matches!(t.ask_secret("p: "), Err(Error::Term(_))));
    }
}
