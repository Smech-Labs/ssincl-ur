//! Writable-root ext4 image path (Milestone A spike).
//!
//! Materializes a closure into a single writable ext4 root image for a
//! direct-kernel-boot bring-up (qemu `-kernel ... root=/dev/vda`). This
//! is NOT the spec disk layout (GPT + ESP + signed erofs /usr + writable
//! /etc,/var); it is the minimal "prove the OS boots" shape from
//! PATH-TO-BOOTABLE-VM.md Milestone A. The spec layout lands separately
//! on [`crate::DiskImageComposer`].
//!
//! The pipeline mirrors compose-slice: extract the closure into a staged
//! tree, drop a serial autologin override so the spike can log in, prebake
//! triggers (ldconfig et al.) so the booted system has its caches, then
//! finalize. Only finalize differs -- `mke2fs -d` instead of `mkfs.erofs`.
//!
//! Ownership caveat: `mke2fs -d` has no `--all-root` equivalent, so files
//! land owned by whoever ran the extraction. For a root-owned image, run
//! the composition under `fakeroot` or as root; a uid-nonzero /usr still
//! boots to the autologin root shell (exec bits are world-readable),
//! which is sufficient for the Milestone A "does it boot" check.

use std::path::{Path, PathBuf};
use std::process::Command;

use compose_core::{Closure, Composer, CompositionOutput, TriggerMode, TriggerResults};

use crate::error::Error;

pub use pkg_install::PayloadStore;
pub use pkg_resolve::RepoIndex;

/// Default image size when the caller does not pin one: 2 GiB, ample for
/// the Milestone A base set with room for first-boot /etc and /var.
pub const DEFAULT_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Serial console the autologin override targets. The kernel is booted
/// with `console=ttyS0`; systemd-getty-generator instantiates
/// serial-getty@ttyS0 from that, and this drop-in turns it into an
/// unauthenticated root login so the spike can verify the boot.
const SERIAL_CONSOLE: &str = "ttyS0";

/// Composer for the Milestone A writable-root ext4 image. Lifetimes
/// mirror the borrowed repo (`'r`) and payload store (`'s`), as in
/// `pkg_install::Engine`.
pub struct WritableRootComposer<'r, 's> {
    /// The staged tree payloads extract into and triggers run against.
    pub staging_dir: PathBuf,
    /// Size of the produced ext4 image in bytes.
    pub size_bytes: u64,
    /// Where `finalize` writes the ext4 image: a sibling of
    /// `staging_dir` named `<name>.ext4`, so it is never nested inside
    /// the directory being imaged.
    output: PathBuf,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
}

/// Construct a writable-root composer.
///
/// `staging_dir` must have a parent and a final component; the image is
/// written to `<parent>/<name>.ext4`. `repo` + `store` are the payload
/// seam (same divergence compose-fhs/compose-slice took -- a closure
/// carries only manifest refs, not payload bytes).
pub fn open_writable_root<'r, 's>(
    staging_dir: &Path,
    size_bytes: u64,
    repo: &'r RepoIndex,
    store: &'s dyn PayloadStore,
) -> Result<WritableRootComposer<'r, 's>, Error> {
    let output = ext4_output_path(staging_dir).ok_or_else(|| {
        Error::io(
            staging_dir,
            std::io::Error::other("staging_dir needs a parent and a final component"),
        )
    })?;
    Ok(WritableRootComposer {
        staging_dir: staging_dir.to_path_buf(),
        size_bytes,
        output,
        repo,
        store,
    })
}

impl<'r, 's> WritableRootComposer<'r, 's> {
    /// The path `finalize` will write the ext4 image to.
    pub fn output_path(&self) -> &Path {
        &self.output
    }

    fn extract(&self, closure: &Closure) -> Result<(), Error> {
        let mut install: Vec<&pkg_resolve::Selected> = closure.install.iter().collect();
        install.extend(closure.upgrade.iter().map(|(_, new)| new));
        for sel in install {
            // Same resolution compose-core's verify step uses, so the
            // bytes extracted are exactly the bytes whose signature the
            // pipeline already trusted.
            let manifest = self
                .repo
                .candidates(&sel.id)
                .iter()
                .find(|m| m.package.version == sel.version)
                .ok_or_else(|| Error::RepoMiss(sel.to_string()))?;
            let reader = self
                .store
                .open(&manifest.payload.sha256)
                .map_err(|source| Error::Store {
                    sha256: manifest.payload.sha256.clone(),
                    source,
                })?;
            pkg_payload::open(reader, manifest)
                .extract_to(&self.staging_dir)
                .map_err(Error::Payload)?;
        }
        Ok(())
    }

    fn prebake(&self) -> Result<TriggerResults, Error> {
        let changed = collect_changed(&self.staging_dir)?;
        let ruleset = triggers_core::default_ruleset();
        let affected: Vec<&triggers_core::TriggerRule> = ruleset
            .iter()
            .filter(|rule| changed.iter().any(|p| rule.matches_path(p)))
            .collect();
        let mut runner =
            triggers_runner::open(triggers_runner::RunMode::Prebake, &self.staging_dir);
        let results = runner.run_with_changes(&affected, &changed);
        Ok(TriggerResults { results })
    }
}

impl<'r, 's> Composer for WritableRootComposer<'r, 's> {
    fn write_files(&mut self, closure: &Closure) -> Result<(), compose_core::Error> {
        self.extract(closure).map_err(Error::into_compose_core)
    }

    fn apply_drops(&mut self, _closure: &Closure) -> Result<(), compose_core::Error> {
        write_autologin_drop(&self.staging_dir)
            .map(|_| ())
            .map_err(Error::into_compose_core)
    }

    fn run_triggers(
        &mut self,
        mode: TriggerMode,
    ) -> Result<TriggerResults, compose_core::Error> {
        // Disk images are offline; the caller passes Prebake. Be
        // defensive: an Online request has nothing to do on the staged
        // tree (the live-system run is pkg-install's path).
        if mode != TriggerMode::Prebake {
            return Ok(TriggerResults::default());
        }
        self.prebake().map_err(Error::into_compose_core)
    }

    fn finalize(self) -> Result<CompositionOutput, compose_core::Error> {
        build_ext4(&self.staging_dir, &self.output, self.size_bytes)
            .map_err(Error::into_compose_core)?;
        Ok(CompositionOutput {
            artifact: self.output,
            triggers: TriggerResults::default(),
        })
    }
}

/// Derive the image output path (`<parent>/<name>.ext4`) for a staging
/// dir, or `None` if it lacks a parent or final component. Pure, so the
/// derivation is unit-testable without a repo/store.
fn ext4_output_path(staging_dir: &Path) -> Option<PathBuf> {
    let name = staging_dir.file_name()?;
    let parent = staging_dir.parent()?;
    let mut out_name = name.to_os_string();
    out_name.push(".ext4");
    Some(parent.join(out_name))
}

fn autologin_dropin_dir(staging: &Path) -> PathBuf {
    staging
        .join("usr/lib/systemd/system")
        .join(format!("serial-getty@{SERIAL_CONSOLE}.service.d"))
}

fn autologin_unit_body() -> &'static str {
    "[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --noclear %I 115200,38400,9600 $TERM\n"
}

/// Drop a systemd override that makes serial-getty@ttyS0 an
/// unauthenticated root login. Returns the written path.
fn write_autologin_drop(staging: &Path) -> Result<PathBuf, Error> {
    let dir = autologin_dropin_dir(staging);
    std::fs::create_dir_all(&dir).map_err(|e| Error::io(&dir, e))?;
    let path = dir.join("autologin.conf");
    std::fs::write(&path, autologin_unit_body()).map_err(|e| Error::io(&path, e))?;
    Ok(path)
}

/// Walk `root` and return every regular file and symlink as a
/// `/`-rooted logical path (trigger rules match on FHS paths;
/// triggers-runner roots execution at the staging dir in Prebake mode).
fn collect_changed(root: &Path) -> Result<Vec<PathBuf>, Error> {
    fn rec(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), Error> {
        for ent in std::fs::read_dir(dir).map_err(|e| Error::io(dir, e))? {
            let ent = ent.map_err(|e| Error::io(dir, e))?;
            let path = ent.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| Error::io(&path, e))?;
            if meta.is_dir() && !meta.file_type().is_symlink() {
                rec(root, &path, out)?;
            } else {
                let rel = path.strip_prefix(root).unwrap();
                out.push(Path::new("/").join(rel));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    rec(root, root, &mut out)?;
    Ok(out)
}

/// Build an ext4 image of `staging_dir` at `output`, sized `size_bytes`.
///
/// A fixed label and UUID are set for stable diagnostics; full byte
/// reproducibility is a Milestone B concern (the spec layout), not this
/// spike. `mke2fs -d` populates the filesystem from the directory
/// without needing a loopback mount or root.
pub fn build_ext4(staging_dir: &Path, output: &Path, size_bytes: u64) -> Result<(), Error> {
    which_mke2fs()?;
    if output.exists() {
        std::fs::remove_file(output).map_err(|e| Error::io(output, e))?;
    }
    let f = std::fs::File::create(output).map_err(|e| Error::io(output, e))?;
    f.set_len(size_bytes).map_err(|e| Error::io(output, e))?;
    drop(f);

    let out = Command::new("mke2fs")
        .arg("-q")
        .arg("-F")
        .arg("-t")
        .arg("ext4")
        .arg("-L")
        .arg("urlinux-root")
        .arg("-U")
        .arg("00000000-0000-0000-0000-000000000000")
        .arg("-d")
        .arg(staging_dir)
        .arg(output)
        .output()
        .map_err(|e| spawn_err("mke2fs", e))?;
    if !out.status.success() {
        return Err(Error::Mke2fs {
            code: exit_code(&out.status),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

fn which_mke2fs() -> Result<(), Error> {
    match Command::new("mke2fs").arg("-V").output() {
        Ok(_) => Ok(()),
        Err(e) => Err(spawn_err("mke2fs", e)),
    }
}

/// Classify a process-spawn `io::Error`: a missing binary becomes the
/// distinct [`Error::Mke2fsMissing`]; anything else is a generic io
/// error tagged with the tool name. Pure, so the NotFound-vs-other split
/// is unit-testable without removing e2fsprogs from PATH.
fn spawn_err(tool: &str, e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::NotFound {
        Error::Mke2fsMissing
    } else {
        Error::io(tool, e)
    }
}

/// Process exit code, normalizing signal death (no numeric code) to
/// `-1`. Pure, so the signal-death default is unit-testable.
fn exit_code(status: &std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_path_is_sibling_with_ext4_suffix() {
        assert_eq!(
            ext4_output_path(Path::new("/work/rootfs")),
            Some(PathBuf::from("/work/rootfs.ext4"))
        );
    }

    #[test]
    fn output_path_none_without_final_component() {
        assert_eq!(ext4_output_path(Path::new("/")), None);
    }

    #[test]
    fn autologin_drop_lands_under_serial_getty_dropin_dir() {
        let staging = tempfile::tempdir().unwrap();
        let path = write_autologin_drop(staging.path()).unwrap();
        assert_eq!(
            path,
            staging
                .path()
                .join("usr/lib/systemd/system/serial-getty@ttyS0.service.d/autologin.conf")
        );
        let body = std::fs::read_to_string(&path).unwrap();
        // The empty ExecStart= reset is mandatory: without it systemd
        // appends a second ExecStart and refuses to start the unit.
        assert!(body.contains("ExecStart=\nExecStart=-/sbin/agetty --autologin root"));
    }

    #[test]
    fn collect_changed_returns_root_rooted_paths_for_files_and_symlinks() {
        let staging = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(staging.path().join("usr/bin")).unwrap();
        std::fs::write(staging.path().join("usr/bin/sh"), b"x").unwrap();
        let changed = collect_changed(staging.path()).unwrap();
        assert!(changed.contains(&PathBuf::from("/usr/bin/sh")));
    }

    #[test]
    fn spawn_err_maps_notfound_to_mke2fs_missing() {
        let e = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert!(matches!(spawn_err("mke2fs", e), Error::Mke2fsMissing));
    }

    #[test]
    fn spawn_err_maps_other_kinds_to_generic_io() {
        let e = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(matches!(spawn_err("mke2fs", e), Error::Io { .. }));
    }

    #[test]
    fn exit_code_returns_real_code_on_normal_exit() {
        let status = Command::new("sh").arg("-c").arg("exit 3").status().unwrap();
        assert_eq!(exit_code(&status), 3);
    }

    #[test]
    fn exit_code_defaults_to_minus_one_on_signal_death() {
        let status = Command::new("sh")
            .arg("-c")
            .arg("kill -TERM $$")
            .status()
            .unwrap();
        assert!(status.code().is_none(), "expected signal death, got {status:?}");
        assert_eq!(exit_code(&status), -1);
    }
}
