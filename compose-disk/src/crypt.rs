//! LUKS2 around an installed root.
//!
//! The passphrase reaches cryptsetup on a pipe as `--key-file=-` and nowhere
//! else: never in argv, the environment or a file. See
//! `docs/components/compose-disk.md`, "An encrypted root is for an install
//! only".

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zeroize::Zeroize;

use crate::error::Error;
use crate::gpt::spawn_err;

/// The longest passphrase accepted, cryptsetup's own interactive limit.
pub const PASSPHRASE_MAX: usize = 512;

/// A volume passphrase, held in memory that is wiped on drop.
///
/// No `Clone`, `Display` or serde, and `Debug` prints nothing of it.
pub struct Passphrase {
    buf: Box<[u8; PASSPHRASE_MAX]>,
    len: usize,
}

impl Passphrase {
    /// Copy `bytes` in, refusing what no one could type at the boot prompt.
    ///
    /// A trailing newline is refused rather than stripped: `--key-file=-`
    /// keeps it, and a volume keyed with it never unlocks from a prompt.
    pub fn new(bytes: &[u8]) -> Result<Passphrase, Error> {
        if bytes.is_empty() {
            return Err(Error::Passphrase("it is empty".into()));
        }
        if bytes.len() > PASSPHRASE_MAX {
            return Err(Error::Passphrase(format!(
                "it is {} bytes, and at most {PASSPHRASE_MAX} are accepted",
                bytes.len()
            )));
        }
        if let Some(b) = bytes.iter().find(|b| matches!(b, b'\0' | b'\r' | b'\n')) {
            let what = match b {
                b'\0' => "a NUL",
                b'\r' => "a carriage return",
                _ => "a newline",
            };
            return Err(Error::Passphrase(format!(
                "it contains {what}, which cannot be typed at the boot prompt"
            )));
        }
        // Fixed size, so no reallocation leaves a copy behind to wipe.
        let mut buf = Box::new([0u8; PASSPHRASE_MAX]);
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Passphrase {
            buf,
            len: bytes.len(),
        })
    }

    fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Drop for Passphrase {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase(..)")
    }
}

/// LUKS2 around the root partition of an install.
#[derive(Debug)]
pub struct RootEncryption {
    pub passphrase: Passphrase,
}

/// The device-mapper name systemd-cryptsetup-generator gives `rd.luks.uuid=`.
pub fn mapper_name(luks_uuid: &str) -> String {
    format!("luks-{luks_uuid}")
}

/// The node the unlocked root appears as, at compose time and at boot alike.
pub fn mapper_node(luks_uuid: &str) -> PathBuf {
    Path::new("/dev/mapper").join(mapper_name(luks_uuid))
}

/// The cmdline tokens that unlock the volume and mount the root inside it.
pub(crate) fn root_tokens(luks_uuid: &str) -> String {
    format!(
        "rd.luks.uuid={luks_uuid} root={}",
        mapper_node(luks_uuid).display()
    )
}

/// An open mapping, closed on drop.
#[derive(Debug)]
pub(crate) struct Mapping {
    name: String,
    node: PathBuf,
    open: bool,
}

impl Mapping {
    pub(crate) fn node(&self) -> &Path {
        &self.node
    }

    /// Close it, reporting a failure. Its filesystems must be unmounted.
    pub(crate) fn close(mut self) -> Result<(), Error> {
        self.open = false;
        crate::gpt::run("cryptsetup", &["close", self.name.as_str()])
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        if self.open {
            let _ = Command::new("cryptsetup")
                .args(["close", self.name.as_str()])
                .output();
        }
    }
}

/// The argv of each step. The key file is always stdin.
pub(crate) fn format_argv(node: &Path, luks_uuid: &str) -> Vec<String> {
    [
        "luksFormat",
        "--type",
        "luks2",
        "--batch-mode",
        "--uuid",
        luks_uuid,
        "--key-file=-",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain([node.display().to_string()])
    .collect()
}

pub(crate) fn open_argv(node: &Path, luks_uuid: &str) -> Vec<String> {
    vec![
        "open".into(),
        "--type".into(),
        "luks2".into(),
        "--key-file=-".into(),
        node.display().to_string(),
        mapper_name(luks_uuid),
    ]
}

/// Format `node` as LUKS2 under `luks_uuid` and open it.
pub(crate) fn format_and_open(
    node: &Path,
    luks_uuid: &str,
    enc: &RootEncryption,
) -> Result<Mapping, Error> {
    run_keyed(&format_argv(node, luks_uuid), &enc.passphrase)?;
    run_keyed(&open_argv(node, luks_uuid), &enc.passphrase)?;
    Ok(Mapping {
        name: mapper_name(luks_uuid),
        node: mapper_node(luks_uuid),
        open: true,
    })
}

/// Run cryptsetup with the passphrase as its whole stdin.
fn run_keyed(args: &[String], pass: &Passphrase) -> Result<(), Error> {
    run_with_stdin("cryptsetup", args, pass.bytes())
}

pub(crate) fn run_with_stdin(tool: &str, args: &[String], input: &[u8]) -> Result<(), Error> {
    let mut child = Command::new(tool)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| spawn_err(tool, e))?;
    // Dropped right after the write, so the tool reads EOF. A tool that
    // exits before reading leaves a broken pipe; its status says why.
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    let out = child.wait_with_output().map_err(|e| Error::io(tool, e))?;
    if !out.status.success() {
        return Err(Error::Tool {
            tool: tool.to_string(),
            code: compose_core::exit_code(&out.status),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_passphrase_no_one_can_type_is_refused() {
        for (bad, why) in [
            (&b""[..], "empty"),
            (b"secret\n", "newline"),
            (b"sec\rret", "carriage return"),
            (b"sec\0ret", "NUL"),
        ] {
            let e = Passphrase::new(bad).unwrap_err();
            assert!(e.to_string().contains(why), "{e}");
        }
        let long = vec![b'a'; PASSPHRASE_MAX + 1];
        assert!(Passphrase::new(&long).unwrap_err().to_string().contains("513 bytes"));
        assert_eq!(Passphrase::new(&long[1..]).unwrap().bytes().len(), PASSPHRASE_MAX);
    }

    #[test]
    fn a_passphrase_never_reaches_debug_or_an_error() {
        let p = Passphrase::new(b"hunter2 hunter2").unwrap();
        assert_eq!(format!("{p:?}"), "Passphrase(..)");
        let enc = RootEncryption { passphrase: p };
        assert!(!format!("{enc:?}").contains("hunter2"));
        let e = Passphrase::new(b"hunter2\n").unwrap_err();
        assert!(!e.to_string().contains("hunter2"), "{e}");
    }

    #[test]
    fn the_key_file_is_stdin_and_never_an_argument() {
        let node = Path::new("/dev/loop0p3");
        let u = "8a1c2c0e-6d1b-4f43-9a2e-0d7b1c3e5f60";
        for argv in [format_argv(node, u), open_argv(node, u)] {
            assert!(argv.contains(&"--key-file=-".to_string()), "{argv:?}");
            assert!(argv.contains(&"luks2".to_string()), "{argv:?}");
        }
        assert!(format_argv(node, u).windows(2).any(|w| w == ["--uuid", u]));
        assert_eq!(open_argv(node, u).last().unwrap(), &format!("luks-{u}"));
    }

    #[test]
    fn the_root_is_named_as_the_generator_names_its_mapping() {
        let u = "8a1c2c0e-6d1b-4f43-9a2e-0d7b1c3e5f60";
        assert_eq!(
            root_tokens(u),
            format!("rd.luks.uuid={u} root=/dev/mapper/luks-{u}")
        );
    }

    #[test]
    fn stdin_is_the_whole_input_and_a_failure_carries_stderr() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("got");
        let script = format!("cat > {}", out.display());
        run_with_stdin("sh", &["-c".into(), script], b"exactly these bytes").unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"exactly these bytes");

        let e = run_with_stdin("sh", &["-c".into(), "echo nope >&2; exit 3".into()], b"x")
            .unwrap_err();
        assert!(matches!(&e, Error::Tool { code, stderr, .. } if *code == 3 && stderr == "nope"), "{e:?}");
        assert!(matches!(
            run_with_stdin("no-such-tool-here", &[], b"x"),
            Err(Error::ToolMissing(_))
        ));
    }
}
