//! The passphrase of an encrypted install, read once from stdin.
//!
//! Contract: `docs/components/pkg-cli.md`, "Encrypted installs".

use std::io::{IsTerminal, Read};

use compose_disk::{Passphrase, PASSPHRASE_MAX};
use zeroize::Zeroizing;

use crate::cmd::Error;

/// Read stdin to EOF as the passphrase, then point fd 0 at `/dev/null`.
pub fn read_from_stdin() -> Result<Passphrase, Error> {
    // Before the read, so no core dump of this process can carry it.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|e| Error::InvalidArg(format!("cannot mark the process undumpable: {e}")))?;
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(Error::InvalidArg(
            "[disk].encrypt_root reads the volume passphrase from stdin, which is a terminal; \
             pipe it in (pkg never prompts for it)"
                .into(),
        ));
    }
    let read = read_bounded(stdin.lock());
    let devnull = std::fs::File::open("/dev/null").map_err(|source| Error::Io { path: "/dev/null".into(), source })?;
    rustix::stdio::dup2_stdin(&devnull)
        .map_err(|e| Error::InvalidArg(format!("cannot reopen stdin on /dev/null: {e}")))?;
    let buf = read?;
    Passphrase::new(&buf).map_err(|e| Error::InvalidArg(e.to_string()))
}

/// Up to one byte past the limit, into a buffer that never reallocates, so
/// no copy of the passphrase is left behind unwiped.
fn read_bounded(mut r: impl Read) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut buf = Zeroizing::new(vec![0u8; PASSPHRASE_MAX + 1]);
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(source) => return Err(Error::Io { path: "stdin".into(), source }),
        }
    }
    buf.truncate(n);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_is_read_whole_and_one_byte_past_the_limit_at_most() {
        assert_eq!(&*read_bounded(&b"correct horse"[..]).unwrap(), b"correct horse");
        let long = vec![b'a'; 4 * PASSPHRASE_MAX];
        assert_eq!(read_bounded(&long[..]).unwrap().len(), PASSPHRASE_MAX + 1);
        assert!(read_bounded(&b""[..]).unwrap().is_empty());
    }

    #[test]
    fn what_compose_disk_refuses_is_refused_here_by_its_reason() {
        for (input, why) in [
            (&b""[..], "empty"),
            (b"pass\n", "newline"),
        ] {
            let buf = read_bounded(input).unwrap();
            let e = Passphrase::new(&buf).map_err(|e| Error::InvalidArg(e.to_string())).unwrap_err();
            assert!(e.to_string().contains(why), "{e}");
        }
        let long = vec![b'a'; 4 * PASSPHRASE_MAX];
        let buf = read_bounded(&long[..]).unwrap();
        assert!(Passphrase::new(&buf).unwrap_err().to_string().contains("513 bytes"));
    }
}
