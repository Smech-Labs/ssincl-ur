use std::path::{Path, PathBuf};

use crate::error::Error;

/// Handle to a running qemu VM. The fields mirror the spec at
/// `docs/components/test-vm.md` so test harnesses (and the eventual
/// snapshot/restore machinery) can inspect them directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vm {
    pub base_image: PathBuf,
    pub snapshot_name: String,
}

/// Result of a single command run inside the VM via [`Vm::exec`].
/// `exit_code` is the guest-side exit status; stdout/stderr are the
/// raw byte streams the harness captured (callers decide how to
/// decode -- some commands emit non-UTF-8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Boot a qemu VM from `base_image` and return a handle once the
/// guest is reachable. Not yet wired in this scaffold -- returns
/// [`Error::NotImplemented`] until qemu / qmp / ssh land.
pub fn boot(_base_image: &Path) -> Result<Vm, Error> {
    Err(Error::NotImplemented("boot"))
}

impl Vm {
    /// Snapshot the live VM under `name`. Sub-second restore is the
    /// performance bar (see `docs/components/test-vm.md`); the qmp
    /// `savevm` path is what the wiring will use.
    pub fn snapshot(&mut self, _name: &str) -> Result<(), Error> {
        Err(Error::NotImplemented("snapshot"))
    }

    /// Restore the VM from the named snapshot. Test isolation depends
    /// on this being deterministic and fast.
    pub fn restore(&mut self, _name: &str) -> Result<(), Error> {
        Err(Error::NotImplemented("restore"))
    }

    /// Run `cmd` inside the guest and capture its exit code, stdout,
    /// and stderr into [`ExecResult`].
    pub fn exec(&mut self, _cmd: &str) -> Result<ExecResult, Error> {
        Err(Error::NotImplemented("exec"))
    }

    /// Copy a file from host `src` to guest `dest`.
    pub fn copy_to(&mut self, _src: &Path, _dest: &Path) -> Result<(), Error> {
        Err(Error::NotImplemented("copy_to"))
    }

    /// Copy a file from guest `src` to host `dest`.
    pub fn copy_from(&mut self, _src: &Path, _dest: &Path) -> Result<(), Error> {
        Err(Error::NotImplemented("copy_from"))
    }

    /// Cleanly power off the guest and reap the qemu process. Consumes
    /// `self` because the handle is no longer usable afterwards.
    pub fn shutdown(self) -> Result<(), Error> {
        Err(Error::NotImplemented("shutdown"))
    }
}
