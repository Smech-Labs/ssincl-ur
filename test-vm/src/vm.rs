use std::ffi::OsString;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::error::Error;
use crate::qemu::{Accel, Arch, DirectKernel, DiskFormat, QemuLaunch, Serial};
use crate::qemu_proc::{ConnectPolicy, QemuProcess};
use crate::qmp_conn::QmpConn;
use crate::ssh::{SCP_BIN, SSH_BIN, SshTarget};

const SSH_READY_TIMEOUT: Duration = Duration::from_secs(60);
const SSH_READY_SLEEP: Duration = Duration::from_millis(500);
const CONSOLE_POLL_SLEEP: Duration = Duration::from_millis(250);

/// Handle to a running qemu VM. `base_image` and `snapshot_name`
/// are public per the spec; the private `inner` holds the qemu
/// process, the QMP connection, the ssh target for guest commands,
/// and the scratch directory that backs the unix socket.
pub struct Vm {
    pub base_image: PathBuf,
    pub snapshot_name: String,
    inner: VmInner,
}

struct VmInner {
    proc: QemuProcess,
    qmp: QmpConn<BufReader<UnixStream>, UnixStream>,
    ssh: SshTarget,
    /// Captured serial console, when the boot path asked for one. `None` on
    /// the plain [`boot`] path, which discards it.
    serial_log: Option<PathBuf>,
    _runtime: tempfile::TempDir,
}

/// Result of a single command run inside the VM via [`Vm::exec`].
/// Byte-oriented because some guest commands emit non-UTF-8.
/// `exit_code` of 255 typically means ssh-level failure (the guest
/// command never ran); other codes come from the guest itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Boot a qemu VM from `base_image` and return once both QMP and
/// sshd inside the guest are reachable. The base image must have
/// sshd running and the public half of the harness key in
/// `~/<ssh_user>/.ssh/authorized_keys`. The private key is taken
/// from `$TEST_VM_SSH_KEY` if set, else from
/// `~/.ssh/test-vm-id_ed25519`.
pub fn boot(base_image: &Path) -> Result<Vm, Error> {
    let abs = base_image.to_path_buf();
    if !abs.exists() {
        return Err(Error::BaseImageMissing(abs));
    }

    let arch = resolve_arch()?;
    let firmware = resolve_firmware(arch)?;
    let ssh_key = resolve_ssh_key()?;
    let ssh_user = resolve_ssh_user();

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
        arch,
        base_image: abs.clone(),
        disk_format: DiskFormat::Qcow2,
        memory_mib: 1024,
        smp: 2,
        qmp_socket,
        ssh_port,
        accel: Accel::KvmOrTcg,
        firmware,
        serial: Serial::Null,
        direct_kernel: None,
        cdrom: None,
    };

    let mut proc = QemuProcess::spawn(&launch)?;
    let writer = proc.wait_for_qmp(ConnectPolicy::default())?;
    let reader = BufReader::new(writer.try_clone().map_err(|source| Error::Setup {
        stage: "clone QMP stream",
        source,
    })?);
    let mut qmp = QmpConn::new(reader, writer);
    qmp.handshake()?;

    let ssh = SshTarget {
        user: ssh_user,
        host: "127.0.0.1".to_string(),
        port: ssh_port,
        key_path: ssh_key,
    };

    wait_for_ssh_ready(
        || try_ssh_ready(&ssh),
        Instant::now() + SSH_READY_TIMEOUT,
        SSH_READY_SLEEP,
    )?;

    Ok(Vm {
        base_image: abs,
        snapshot_name: String::new(),
        inner: VmInner {
            proc,
            qmp,
            ssh,
            serial_log: None,
            _runtime: runtime,
        },
    })
}

/// Specification for booting a composed disk image through its **own**
/// bootloader, with a cloud-config seed attached.
///
/// The difference from [`boot`] is what is being tested. `boot` assumes a
/// fixture image that already has sshd and the harness key baked in; this path
/// assumes neither. A `pkg compose` image has a locked root and no authorized
/// keys at all -- the administrator arrives from `seed_iso` at first boot, so
/// ssh coming up *is* the assertion that instance-setup and openssh worked
/// together. When it does not come up there is no way in, which is why the
/// console is captured here and travels with the timeout error.
pub struct ImageBoot<'a> {
    /// qcow2 as `pkg compose` emits it. Booted with `snapshot=on`, so a run
    /// never mutates the image under test.
    pub disk_image: &'a Path,
    /// The seed volume, attached as a read-only CD-ROM.
    pub seed_iso: Option<&'a Path>,
    /// UEFI firmware. Required in practice on x86_64: these images boot
    /// themselves through systemd-boot, which SeaBIOS cannot load. Falls back
    /// to `TEST_VM_FIRMWARE` when `None`.
    pub firmware: Option<&'a Path>,
    /// The account the seed creates. Falls back to `TEST_VM_SSH_USER`, then
    /// root -- but root is exactly what a seeded image locks, so a caller
    /// normally names the seeded user here.
    pub ssh_user: Option<&'a str>,
    /// Private half of the key the seed hands the guest. Falls back to
    /// `TEST_VM_SSH_KEY`, then `~/.ssh/test-vm-id_ed25519`.
    pub ssh_key: Option<&'a Path>,
    /// How long to wait for the guest to provision itself and open sshd.
    /// First boot does real work (sysusers, userdb, sshd-keygen), so this is
    /// longer than [`boot`]'s fixture-image budget when left `None`.
    pub ssh_timeout: Option<Duration>,
}

const IMAGE_SSH_READY_TIMEOUT: Duration = Duration::from_secs(180);

/// Boot a composed qcow2 through its own bootloader with `spec.seed_iso`
/// attached, returning once sshd answers as the seeded user.
pub fn boot_image(spec: ImageBoot) -> Result<Vm, Error> {
    let abs = spec.disk_image.to_path_buf();
    if !abs.exists() {
        return Err(Error::BaseImageMissing(abs));
    }
    if let Some(iso) = spec.seed_iso {
        if !iso.exists() {
            return Err(Error::SeedMissing(iso.to_path_buf()));
        }
    }

    let arch = resolve_arch()?;
    let firmware = match spec.firmware {
        Some(fw) if !fw.exists() => return Err(Error::FirmwareNotFound(fw.to_path_buf())),
        Some(fw) => Some(fw.to_path_buf()),
        None => resolve_firmware(arch)?,
    };
    let ssh_key = match spec.ssh_key {
        Some(k) if !k.exists() => return Err(Error::SshKeyMissing(k.to_path_buf())),
        Some(k) => k.to_path_buf(),
        None => resolve_ssh_key()?,
    };
    let ssh_user = spec.ssh_user.map(str::to_string).unwrap_or_else(resolve_ssh_user);

    let runtime = tempfile::tempdir().map_err(|source| Error::Setup {
        stage: "scratch dir",
        source,
    })?;
    let qmp_socket = runtime.path().join("qmp.sock");
    let serial_log = runtime.path().join("serial.log");
    let ssh_port = pick_free_port().map_err(|source| Error::Setup {
        stage: "ssh port",
        source,
    })?;

    let launch = QemuLaunch {
        arch,
        base_image: abs.clone(),
        disk_format: DiskFormat::Qcow2,
        memory_mib: 2048,
        smp: 2,
        qmp_socket,
        ssh_port,
        accel: Accel::KvmOrTcg,
        firmware,
        serial: Serial::File(serial_log.clone()),
        direct_kernel: None,
        cdrom: spec.seed_iso.map(Path::to_path_buf),
    };

    let mut proc = QemuProcess::spawn(&launch)?;
    let writer = proc.wait_for_qmp(ConnectPolicy::default())?;
    let reader = BufReader::new(writer.try_clone().map_err(|source| Error::Setup {
        stage: "clone QMP stream",
        source,
    })?);
    let mut qmp = QmpConn::new(reader, writer);
    qmp.handshake()?;

    let ssh = SshTarget {
        user: ssh_user,
        host: "127.0.0.1".to_string(),
        port: ssh_port,
        key_path: ssh_key,
    };

    let timeout = spec.ssh_timeout.unwrap_or(IMAGE_SSH_READY_TIMEOUT);
    if let Err(e) = wait_for_ssh_ready(
        || try_ssh_ready(&ssh),
        Instant::now() + timeout,
        SSH_READY_SLEEP,
    ) {
        // Re-shaped rather than propagated: SshNotReady says only that nothing
        // answered, which on an image with no other door is not a diagnosis.
        let elapsed_ms = match e {
            Error::SshNotReady { elapsed_ms } => elapsed_ms,
            other => return Err(other),
        };
        return Err(Error::ImageNotReady {
            elapsed_ms,
            console_tail: console_tail(&serial_log, CONSOLE_TAIL_LINES),
        });
    }

    Ok(Vm {
        base_image: abs,
        snapshot_name: String::new(),
        inner: VmInner {
            proc,
            qmp,
            ssh,
            serial_log: Some(serial_log),
            _runtime: runtime,
        },
    })
}

/// How much console to carry in a timeout error. Enough to show the failing
/// unit and what it said, short enough to read in a test failure.
const CONSOLE_TAIL_LINES: usize = 60;

fn console_tail(path: &Path, lines: usize) -> String {
    let text = std::fs::read(path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    if text.is_empty() {
        return "(no console output; the guest never reached the serial port)".to_string();
    }
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

/// Specification for a direct-kernel console boot (no bootloader, no
/// SSH). Used by the Milestone A bring-up: qemu boots `kernel` against
/// the raw `disk_image` with `cmdline`, and the guest serial console is
/// captured so the caller can wait for a login prompt / marker.
pub struct DirectBoot<'a> {
    pub disk_image: &'a Path,
    pub kernel: &'a Path,
    pub initrd: Option<&'a Path>,
    pub cmdline: &'a str,
}

/// Handle to a VM booted via [`boot_console`]. Unlike [`Vm`], guest
/// interaction is read-only over the captured serial console -- the
/// spike image has no sshd.
pub struct ConsoleVm {
    proc: QemuProcess,
    qmp: QmpConn<BufReader<UnixStream>, UnixStream>,
    serial_log: PathBuf,
    _runtime: tempfile::TempDir,
}

/// Boot a raw disk image via direct-kernel boot, capturing the guest
/// serial console to a log file. Returns once QMP is reachable; use
/// [`ConsoleVm::wait_for_console`] to block on a console marker. Arch
/// and (for aarch64) firmware come from the same env knobs as [`boot`].
pub fn boot_console(spec: DirectBoot) -> Result<ConsoleVm, Error> {
    if !spec.disk_image.exists() {
        return Err(Error::BaseImageMissing(spec.disk_image.to_path_buf()));
    }
    if !spec.kernel.exists() {
        return Err(Error::KernelMissing(spec.kernel.to_path_buf()));
    }

    let arch = resolve_arch()?;
    let firmware = resolve_firmware(arch)?;

    let runtime = tempfile::tempdir().map_err(|source| Error::Setup {
        stage: "scratch dir",
        source,
    })?;
    let qmp_socket = runtime.path().join("qmp.sock");
    let serial_log = runtime.path().join("serial.log");
    let ssh_port = pick_free_port().map_err(|source| Error::Setup {
        stage: "ssh port",
        source,
    })?;

    let launch = QemuLaunch {
        arch,
        base_image: spec.disk_image.to_path_buf(),
        disk_format: DiskFormat::Raw,
        memory_mib: 1024,
        smp: 2,
        qmp_socket,
        ssh_port,
        accel: Accel::KvmOrTcg,
        firmware,
        serial: Serial::File(serial_log.clone()),
        cdrom: None,
        direct_kernel: Some(DirectKernel {
            kernel: spec.kernel.to_path_buf(),
            initrd: spec.initrd.map(Path::to_path_buf),
            append: Some(spec.cmdline.to_string()),
        }),
    };

    let mut proc = QemuProcess::spawn(&launch)?;
    let writer = proc.wait_for_qmp(ConnectPolicy::default())?;
    let reader = BufReader::new(writer.try_clone().map_err(|source| Error::Setup {
        stage: "clone QMP stream",
        source,
    })?);
    let mut qmp = QmpConn::new(reader, writer);
    qmp.handshake()?;

    Ok(ConsoleVm {
        proc,
        qmp,
        serial_log,
        _runtime: runtime,
    })
}

impl ConsoleVm {
    /// Current captured console text (lossy UTF-8); empty until the
    /// guest writes to the serial port.
    pub fn console_text(&self) -> String {
        std::fs::read(&self.serial_log)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    }

    /// Block until `marker` (a plain substring, e.g. a login banner)
    /// appears in the captured console or `timeout` elapses.
    pub fn wait_for_console(&mut self, marker: &str, timeout: Duration) -> Result<(), Error> {
        let serial_log = self.serial_log.clone();
        wait_for_console_marker(
            || file_contains(&serial_log, marker),
            marker,
            Instant::now() + timeout,
            CONSOLE_POLL_SLEEP,
        )
    }

    /// Send QMP `quit` and reap qemu. The `QemuProcess` Drop kills +
    /// reaps as a backstop if `quit` never lands.
    pub fn shutdown(mut self) -> Result<(), Error> {
        let quit = self.qmp.execute("quit", None);
        let _ = self.proc.wait();
        quit.map(|_| ()).map_err(Error::from)
    }
}

fn file_contains(path: &Path, needle: &str) -> bool {
    std::fs::read(path)
        .map(|b| String::from_utf8_lossy(&b).contains(needle))
        .unwrap_or(false)
}

/// Loop a probe until it succeeds or the deadline passes. Mirrors
/// `wait_for_ssh_ready` so the policy is testable without a guest.
fn wait_for_console_marker<F>(
    mut probe: F,
    marker: &str,
    deadline: Instant,
    sleep: Duration,
) -> Result<(), Error>
where
    F: FnMut() -> bool,
{
    let started = Instant::now();
    loop {
        if probe() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::ConsoleNotReady {
                marker: marker.to_string(),
                elapsed_ms: started.elapsed().as_millis(),
            });
        }
        std::thread::sleep(sleep);
    }
}

impl Vm {
    /// Captured serial console so far, when the boot path asked for one.
    /// Empty on the plain [`boot`] path, which discards it.
    ///
    /// The console is where a provisioned guest reports on its own
    /// provisioning: instance-setup's units are `StandardOutput=journal+console`
    /// precisely so a failed seed is visible without a way in.
    pub fn console_text(&self) -> String {
        self.inner
            .serial_log
            .as_ref()
            .and_then(|p| std::fs::read(p).ok())
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default()
    }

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

    /// Run `cmd` inside the guest via ssh, returning the captured
    /// exit code, stdout, and stderr. ssh-level failures show up
    /// as `exit_code = 255` with the diagnostic on `stderr`;
    /// guest-level failures carry the command's own exit code.
    pub fn exec(&mut self, cmd: &str) -> Result<ExecResult, Error> {
        let output = Command::new(SSH_BIN)
            .args(self.inner.ssh.ssh_argv(cmd))
            .stdin(Stdio::null())
            .output()
            .map_err(|source| Error::Exec {
                binary: SSH_BIN.to_string(),
                source,
            })?;
        Ok(ExecResult {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }

    /// Copy a host file to the guest via scp.
    pub fn copy_to(&mut self, src: &Path, dest: &Path) -> Result<(), Error> {
        run_scp(self.inner.ssh.scp_to_argv(src, dest), "to")
    }

    /// Copy a guest file to the host via scp.
    pub fn copy_from(&mut self, src: &Path, dest: &Path) -> Result<(), Error> {
        run_scp(self.inner.ssh.scp_from_argv(src, dest), "from")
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
/// string, so we inspect the prefix to map common failures back
/// into our own error type.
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

fn run_scp(argv: Vec<OsString>, direction: &'static str) -> Result<(), Error> {
    let status = Command::new(SCP_BIN)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|source| Error::Exec {
            binary: SCP_BIN.to_string(),
            source,
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::CopyFailed {
            direction,
            exit_code: status.code(),
        })
    }
}

fn pick_free_port() -> std::io::Result<u16> {
    // Bind to port 0 lets the kernel pick. There is a small race
    // between dropping the listener and qemu binding the same port,
    // but the harness owns the lifetime end-to-end so the window
    // is tight in practice.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

fn resolve_ssh_key() -> Result<PathBuf, Error> {
    let env = std::env::var_os("TEST_VM_SSH_KEY");
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));
    let fallback = home.join(".ssh").join("test-vm-id_ed25519");
    resolve_ssh_key_with(env, fallback)
}

fn resolve_ssh_key_with(env: Option<OsString>, fallback: PathBuf) -> Result<PathBuf, Error> {
    if let Some(p) = env {
        let p = PathBuf::from(p);
        if !p.exists() {
            return Err(Error::SshKeyMissing(p));
        }
        return Ok(p);
    }
    if !fallback.exists() {
        return Err(Error::SshKeyMissing(fallback));
    }
    Ok(fallback)
}

fn resolve_ssh_user() -> String {
    resolve_ssh_user_from(std::env::var_os("TEST_VM_SSH_USER"))
}

fn resolve_ssh_user_from(env: Option<OsString>) -> String {
    env.and_then(|s| s.into_string().ok())
        .unwrap_or_else(|| "root".to_string())
}

fn resolve_arch() -> Result<Arch, Error> {
    resolve_arch_from(std::env::var("TEST_VM_ARCH").ok())
}

fn resolve_arch_from(env: Option<String>) -> Result<Arch, Error> {
    match env.as_deref() {
        None | Some("x86_64") => Ok(Arch::X86_64),
        Some("aarch64") => Ok(Arch::Aarch64),
        Some(other) => Err(Error::UnsupportedArch(other.to_string())),
    }
}

fn resolve_firmware(arch: Arch) -> Result<Option<PathBuf>, Error> {
    resolve_firmware_from(arch, std::env::var_os("TEST_VM_FIRMWARE"))
}

/// x86_64 boots the built-in SeaBIOS unless told otherwise, so firmware is
/// optional there -- but it is no longer ignored: an image that boots *itself*
/// through systemd-boot needs UEFI, which on x86_64 means pointing this at an
/// OVMF blob. aarch64 still has no built-in firmware, so there it is required.
fn resolve_firmware_from(arch: Arch, env: Option<OsString>) -> Result<Option<PathBuf>, Error> {
    match arch {
        Arch::X86_64 => match env {
            None => Ok(None),
            Some(p) => {
                let path = PathBuf::from(p);
                if !path.exists() {
                    return Err(Error::FirmwareNotFound(path));
                }
                Ok(Some(path))
            }
        },
        Arch::Aarch64 => {
            let path = env.map(PathBuf::from).ok_or(Error::FirmwareMissing)?;
            if !path.exists() {
                return Err(Error::FirmwareNotFound(path));
            }
            Ok(Some(path))
        }
    }
}

fn try_ssh_ready(ssh: &SshTarget) -> bool {
    Command::new(SSH_BIN)
        .args(ssh.ssh_argv("true"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Loop a probe until it succeeds, the deadline passes, or the
/// system clock catches up. Factored out so the policy is
/// testable without running ssh against anything.
fn wait_for_ssh_ready<F>(mut probe: F, deadline: Instant, sleep: Duration) -> Result<(), Error>
where
    F: FnMut() -> bool,
{
    let started = Instant::now();
    loop {
        if probe() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::SshNotReady {
                elapsed_ms: started.elapsed().as_millis(),
            });
        }
        std::thread::sleep(sleep);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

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
    fn hmp_non_empty_non_error_output_is_ok() {
        // A non-empty monitor response that does not start with "error"
        // is success. Guards the `!empty && error-prefixed` against `||`.
        let server =
            format!("{GREETING_PLUS_CAPS}{{\"return\":\"Snapshot saved\",\"id\":1}}\n");
        let mut c = mock_conn(&server);
        c.handshake().unwrap();
        hmp(&mut c, "savevm s1").unwrap();
    }

    #[test]
    fn hmp_is_case_insensitive_on_error_prefix() {
        let server =
            format!("{GREETING_PLUS_CAPS}{{\"return\":\"error: bad command\",\"id\":1}}\n");
        let mut c = mock_conn(&server);
        c.handshake().unwrap();
        let err = hmp(&mut c, "bogus").unwrap_err();
        assert!(matches!(err, Error::QmpHmp(_)));
    }

    #[test]
    fn resolve_ssh_key_uses_env_path_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("k");
        std::fs::write(&key, "x").unwrap();
        let result = resolve_ssh_key_with(
            Some(OsString::from(key.clone())),
            PathBuf::from("/never"),
        );
        assert_eq!(result.unwrap(), key);
    }

    #[test]
    fn resolve_ssh_key_errors_when_env_path_missing() {
        let result = resolve_ssh_key_with(
            Some(OsString::from("/definitely/not/here")),
            PathBuf::from("/never"),
        );
        assert!(matches!(result, Err(Error::SshKeyMissing(_))));
    }

    #[test]
    fn resolve_ssh_key_falls_back_when_env_unset() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("fallback");
        std::fs::write(&key, "x").unwrap();
        let result = resolve_ssh_key_with(None, key.clone());
        assert_eq!(result.unwrap(), key);
    }

    #[test]
    fn resolve_ssh_key_errors_when_both_missing() {
        let result = resolve_ssh_key_with(None, PathBuf::from("/definitely/not/here"));
        assert!(matches!(result, Err(Error::SshKeyMissing(_))));
    }

    #[test]
    fn resolve_ssh_user_defaults_to_root() {
        assert_eq!(resolve_ssh_user_from(None), "root");
    }

    #[test]
    fn resolve_ssh_user_honours_env_override() {
        assert_eq!(
            resolve_ssh_user_from(Some(OsString::from("ci"))),
            "ci"
        );
    }

    #[test]
    fn resolve_arch_defaults_to_x86_64_when_env_unset() {
        assert_eq!(resolve_arch_from(None).unwrap(), Arch::X86_64);
    }

    #[test]
    fn resolve_arch_accepts_x86_64_explicitly() {
        assert_eq!(
            resolve_arch_from(Some("x86_64".to_string())).unwrap(),
            Arch::X86_64
        );
    }

    #[test]
    fn resolve_arch_accepts_aarch64() {
        assert_eq!(
            resolve_arch_from(Some("aarch64".to_string())).unwrap(),
            Arch::Aarch64
        );
    }

    #[test]
    fn resolve_arch_rejects_unknown() {
        let r = resolve_arch_from(Some("riscv64".to_string()));
        assert!(matches!(r, Err(Error::UnsupportedArch(_))));
    }

    #[test]
    fn resolve_firmware_x86_64_defaults_to_seabios() {
        assert_eq!(resolve_firmware_from(Arch::X86_64, None).unwrap(), None);
    }

    #[test]
    fn resolve_firmware_x86_64_takes_ovmf_when_named() {
        let dir = tempfile::tempdir().unwrap();
        let fw = dir.path().join("OVMF_CODE.fd");
        std::fs::write(&fw, []).unwrap();
        let r = resolve_firmware_from(Arch::X86_64, Some(OsString::from(fw.clone())));
        assert_eq!(r.unwrap(), Some(fw));
    }

    #[test]
    fn resolve_firmware_x86_64_errors_when_path_missing() {
        let r = resolve_firmware_from(Arch::X86_64, Some(OsString::from("/never/ovmf.fd")));
        assert!(matches!(r, Err(Error::FirmwareNotFound(_))));
    }

    #[test]
    fn resolve_firmware_aarch64_returns_path_when_present() {
        let dir = tempfile::tempdir().unwrap();
        let fw = dir.path().join("QEMU_EFI.fd");
        std::fs::write(&fw, []).unwrap();
        let r = resolve_firmware_from(Arch::Aarch64, Some(OsString::from(fw.clone())));
        assert_eq!(r.unwrap(), Some(fw));
    }

    #[test]
    fn resolve_firmware_aarch64_errors_when_env_unset() {
        let r = resolve_firmware_from(Arch::Aarch64, None);
        assert!(matches!(r, Err(Error::FirmwareMissing)));
    }

    #[test]
    fn resolve_firmware_aarch64_errors_when_path_missing() {
        let r = resolve_firmware_from(
            Arch::Aarch64,
            Some(OsString::from("/definitely/not/here.fd")),
        );
        assert!(matches!(r, Err(Error::FirmwareNotFound(_))));
    }

    #[test]
    fn wait_for_ssh_ready_returns_immediately_on_first_success() {
        let mut calls = 0;
        let r = wait_for_ssh_ready(
            || {
                calls += 1;
                true
            },
            Instant::now() + Duration::from_secs(1),
            Duration::from_millis(1),
        );
        assert!(r.is_ok());
        assert_eq!(calls, 1);
    }

    #[test]
    fn wait_for_ssh_ready_succeeds_after_n_retries() {
        let mut calls = 0;
        let r = wait_for_ssh_ready(
            || {
                calls += 1;
                calls >= 3
            },
            Instant::now() + Duration::from_secs(1),
            Duration::from_millis(1),
        );
        assert!(r.is_ok());
        assert_eq!(calls, 3);
    }

    #[test]
    fn file_contains_matches_substring_and_handles_missing() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("serial.log");
        assert!(!file_contains(&log, "login:"), "missing file is not a match");
        std::fs::write(&log, b"ur-cloud login: ").unwrap();
        assert!(file_contains(&log, "login:"));
        assert!(!file_contains(&log, "kernel panic"));
    }

    #[test]
    fn wait_for_console_marker_returns_on_first_success() {
        let mut calls = 0;
        let r = wait_for_console_marker(
            || {
                calls += 1;
                true
            },
            "login:",
            Instant::now() + Duration::from_secs(1),
            Duration::from_millis(1),
        );
        assert!(r.is_ok());
        assert_eq!(calls, 1);
    }

    #[test]
    fn wait_for_console_marker_times_out_with_marker_and_elapsed() {
        let r = wait_for_console_marker(
            || false,
            "login:",
            Instant::now() + Duration::from_millis(40),
            Duration::from_millis(5),
        );
        match r {
            Err(Error::ConsoleNotReady { marker, elapsed_ms }) => {
                assert_eq!(marker, "login:");
                assert!(elapsed_ms >= 40, "elapsed_ms = {elapsed_ms}");
            }
            other => panic!("expected ConsoleNotReady, got {other:?}"),
        }
    }

    #[test]
    fn wait_for_ssh_ready_times_out_with_elapsed_payload() {
        let r = wait_for_ssh_ready(
            || false,
            Instant::now() + Duration::from_millis(40),
            Duration::from_millis(5),
        );
        match r {
            Err(Error::SshNotReady { elapsed_ms }) => {
                assert!(elapsed_ms >= 40, "elapsed_ms = {elapsed_ms}");
            }
            other => panic!("expected SshNotReady, got {other:?}"),
        }
    }

    #[test]
    fn console_tail_keeps_the_last_lines() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("serial.log");
        let body: String = (1..=100).map(|i| format!("line {i}\n")).collect();
        std::fs::write(&log, body).unwrap();
        let tail = console_tail(&log, 3);
        assert_eq!(tail, "line 98\nline 99\nline 100");
    }

    #[test]
    fn console_tail_keeps_everything_when_shorter_than_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("serial.log");
        std::fs::write(&log, "a\nb\n").unwrap();
        assert_eq!(console_tail(&log, 60), "a\nb");
    }

    /// A silent console is itself the diagnosis -- it says the guest never got
    /// as far as the serial port -- so it must not come back as empty text.
    #[test]
    fn console_tail_says_so_when_nothing_was_captured() {
        let dir = tempfile::tempdir().unwrap();
        let tail = console_tail(&dir.path().join("absent.log"), 60);
        assert!(tail.contains("no console output"), "{tail}");
    }

    #[test]
    fn boot_image_rejects_a_missing_seed_before_spawning_qemu() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("image.qcow2");
        std::fs::write(&disk, []).unwrap();
        let r = boot_image(ImageBoot {
            disk_image: &disk,
            seed_iso: Some(&dir.path().join("absent.iso")),
            firmware: None,
            ssh_user: None,
            ssh_key: None,
            ssh_timeout: None,
        });
        let Err(e) = r else {
            panic!("expected an error, got a booted VM");
        };
        assert!(matches!(e, Error::SeedMissing(_)), "{e:?}");
    }

    #[test]
    fn boot_image_rejects_a_missing_disk_image() {
        let dir = tempfile::tempdir().unwrap();
        let r = boot_image(ImageBoot {
            disk_image: &dir.path().join("absent.qcow2"),
            seed_iso: None,
            firmware: None,
            ssh_user: None,
            ssh_key: None,
            ssh_timeout: None,
        });
        let Err(e) = r else {
            panic!("expected an error, got a booted VM");
        };
        assert!(matches!(e, Error::BaseImageMissing(_)), "{e:?}");
    }

    #[test]
    fn boot_image_rejects_firmware_that_is_not_there() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("image.qcow2");
        std::fs::write(&disk, []).unwrap();
        let r = boot_image(ImageBoot {
            disk_image: &disk,
            seed_iso: None,
            firmware: Some(&dir.path().join("absent.fd")),
            ssh_user: None,
            ssh_key: None,
            ssh_timeout: None,
        });
        let Err(e) = r else {
            panic!("expected an error, got a booted VM");
        };
        assert!(matches!(e, Error::FirmwareNotFound(_)), "{e:?}");
    }
}
