use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::error::Error;
use crate::qemu::{Accel, Arch, QemuLaunch};
use crate::qemu_proc::{ConnectPolicy, QemuProcess};
use crate::qmp_conn::QmpConn;

/// Handle to a running qemu VM. `base_image` and `snapshot_name`
/// are public per the spec; the private `inner` holds the qemu
/// process, the QMP connection, and the scratch directory that
/// backs the unix socket (RAII: drops with the Vm).
pub struct Vm {
    pub base_image: PathBuf,
    pub snapshot_name: String,
    inner: VmInner,
}

struct VmInner {
    proc: QemuProcess,
    qmp: QmpConn<BufReader<UnixStream>, UnixStream>,
    _runtime: tempfile::TempDir,
}

/// Result of a single command run inside the VM via [`Vm::exec`].
/// Byte-oriented because some guest commands emit non-UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Boot a qemu VM from `base_image` and return once QMP is up.
/// Note: this returns when the qemu monitor is reachable, not
/// when the guest has finished booting. exec/copy_to/copy_from
/// (which depend on a live sshd inside the guest) are still
/// scaffolded and return `NotImplemented`.
pub fn boot(base_image: &Path) -> Result<Vm, Error> {
    let abs = base_image.to_path_buf();
    if !abs.exists() {
        return Err(Error::BaseImageMissing(abs));
    }

    let runtime = tempfile::tempdir().map_err(|source| Error::Setup {
        stage: "scratch dir",
        source,
    })?;
    let qmp_socket = runtime.path().join("qmp.sock");
    let ssh_port = pick_free_port().map_err(|source| Error::Setup {
        stage: "ssh port",
        source,
    })?;

    let launch = QemuLaunch {
        arch: Arch::X86_64,
        base_image: abs.clone(),
        memory_mib: 1024,
        smp: 2,
        qmp_socket,
        ssh_port,
        accel: Accel::KvmOrTcg,
        firmware: None,
    };

    let mut proc = QemuProcess::spawn(&launch)?;
    let writer = proc.wait_for_qmp(ConnectPolicy::default())?;
    let reader = BufReader::new(writer.try_clone().map_err(|source| Error::Setup {
        stage: "clone QMP stream",
        source,
    })?);
    let mut qmp = QmpConn::new(reader, writer);
    qmp.handshake()?;

    Ok(Vm {
        base_image: abs,
        snapshot_name: String::new(),
        inner: VmInner {
            proc,
            qmp,
            _runtime: runtime,
        },
    })
}

impl Vm {
    /// Save VM state under `name` via QMP's HMP wrapper around
    /// `savevm`. Subsequent calls to `restore(name)` roll back
    /// to this point.
    pub fn snapshot(&mut self, name: &str) -> Result<(), Error> {
        hmp(&mut self.inner.qmp, &format!("savevm {name}"))?;
        self.snapshot_name = name.to_string();
        Ok(())
    }

    /// Restore VM state from the named snapshot via HMP `loadvm`.
    /// `snapshot_name` is updated to reflect the current state.
    pub fn restore(&mut self, name: &str) -> Result<(), Error> {
        hmp(&mut self.inner.qmp, &format!("loadvm {name}"))?;
        self.snapshot_name = name.to_string();
        Ok(())
    }

    pub fn exec(&mut self, _cmd: &str) -> Result<ExecResult, Error> {
        Err(Error::NotImplemented("exec"))
    }

    pub fn copy_to(&mut self, _src: &Path, _dest: &Path) -> Result<(), Error> {
        Err(Error::NotImplemented("copy_to"))
    }

    pub fn copy_from(&mut self, _src: &Path, _dest: &Path) -> Result<(), Error> {
        Err(Error::NotImplemented("copy_from"))
    }

    /// Send QMP `quit` and wait for the qemu process to exit. The
    /// scratch directory (containing the qmp socket) is cleaned up
    /// when `self` drops at the end of the function. If `quit`
    /// fails, the Drop impl on `QemuProcess` still kills + reaps
    /// the child so a half-shut-down qemu does not leak.
    pub fn shutdown(mut self) -> Result<(), Error> {
        let quit = self.inner.qmp.execute("quit", None);
        let _ = self.inner.proc.wait();
        quit.map(|_| ()).map_err(Error::from)
    }
}

/// Wrap an HMP command in `human-monitor-command`. QMP returns the
/// raw monitor output as a string; HMP signals failure inside that
/// string (the JSON layer always says `return: "..."`), so we
/// inspect the prefix to map common failures back into our own
/// error type.
fn hmp<R: BufRead, W: Write>(qmp: &mut QmpConn<R, W>, cmd: &str) -> Result<(), Error> {
    let args = json!({ "command-line": cmd });
    let resp = qmp.execute("human-monitor-command", Some(args))?;
    if let Some(s) = resp.as_str() {
        let trimmed = s.trim();
        if !trimmed.is_empty() && trimmed.to_lowercase().starts_with("error") {
            return Err(Error::QmpHmp(trimmed.to_string()));
        }
    }
    Ok(())
}

fn pick_free_port() -> std::io::Result<u16> {
    // Bind to port 0 lets the kernel pick. There is a small race
    // between dropping the listener and qemu binding the same port,
    // but the harness owns the lifetime end-to-end so the window is
    // tight in practice.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor};

    type MockConn = QmpConn<BufReader<Cursor<Vec<u8>>>, Vec<u8>>;

    fn mock_conn(server: &str) -> MockConn {
        let r = BufReader::new(Cursor::new(server.as_bytes().to_vec()));
        QmpConn::new(r, Vec::new())
    }

    const GREETING_PLUS_CAPS: &str =
        "{\"QMP\":{\"version\":{},\"capabilities\":[]}}\n{\"return\":{}}\n";

    #[test]
    fn boot_rejects_missing_base_image() {
        let result = boot(&PathBuf::from("/definitely/does/not/exist.qcow2"));
        assert!(matches!(result, Err(Error::BaseImageMissing(_))));
    }

    #[test]
    fn pick_free_port_returns_a_usable_port() {
        let port = pick_free_port().unwrap();
        assert!(port > 1023, "port {port} is privileged");
        let bound = TcpListener::bind(("127.0.0.1", port)).unwrap();
        drop(bound);
    }

    #[test]
    fn hmp_success_returns_ok() {
        let server = format!("{GREETING_PLUS_CAPS}{{\"return\":\"\",\"id\":1}}\n");
        let mut c = mock_conn(&server);
        c.handshake().unwrap();
        hmp(&mut c, "savevm test").unwrap();
    }

    #[test]
    fn hmp_error_response_surfaces_as_qmp_hmp_variant() {
        let server = format!(
            "{GREETING_PLUS_CAPS}{{\"return\":\"Error: no such snapshot\",\"id\":1}}\n"
        );
        let mut c = mock_conn(&server);
        c.handshake().unwrap();
        let err = hmp(&mut c, "loadvm missing").unwrap_err();
        match err {
            Error::QmpHmp(s) => assert!(s.contains("no such snapshot")),
            other => panic!("expected QmpHmp, got {other:?}"),
        }
    }

    #[test]
    fn hmp_is_case_insensitive_on_error_prefix() {
        let server = format!("{GREETING_PLUS_CAPS}{{\"return\":\"error: bad command\",\"id\":1}}\n");
        let mut c = mock_conn(&server);
        c.handshake().unwrap();
        let err = hmp(&mut c, "bogus").unwrap_err();
        assert!(matches!(err, Error::QmpHmp(_)));
    }
}
