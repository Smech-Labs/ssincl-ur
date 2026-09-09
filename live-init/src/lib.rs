#![forbid(unsafe_op_in_unsafe_fn)]

//! Module-free initramfs init for Ur Project live images.
//!
//! The problem it exists for: a compressed erofs root is read-only, and a
//! live image needs to be written to. The fix is an overlay -- erofs as the
//! lower, a partition on the same stick as the upper -- and an overlay on
//! `/` can only be established before the real init starts, which means an
//! initramfs. systemd's own `systemd.volatile=overlay` is close but backs the
//! upper with a tmpfs, so nothing survives a reboot; persistence is the whole
//! point here.
//!
//! Deliberately module-free. Everything the mount path needs -- erofs,
//! overlayfs, ext4, devtmpfs, USB storage, xHCI -- is builtin in the kernel
//! these images ship, so this init loads nothing and carries no module tree.
//! That is also what lets it run at compose time, where boot-manager refuses
//! any initrd tier that would read modules (the compose pass extracts only
//! vmlinuz, so a generator would find an empty module tree).
//!
//! Boot sequence:
//!
//! 1. mount `/proc`, `/sys`, `/dev` -- devtmpfs is what makes block device
//!    nodes exist at all with no udev.
//! 2. resolve `root=PARTUUID=` by reading each disk's GPT ourselves, waiting
//!    for it, because USB enumeration is asynchronous.
//! 3. mount the erofs lower read-only.
//! 4. mount the persistence partition, or fall back to tmpfs.
//! 5. overlay the two.
//! 6. move the lower and the persistence mount into the new root so they stay
//!    reachable, then `switch_root`.
//!
//! Every failure that has a working weaker outcome takes it: a persistence
//! partition that will not mount degrades to a volatile boot rather than to
//! no boot. Only a missing or unmountable lower is fatal, because there is
//! nothing to run without it.

pub mod cmdline;
pub mod gpt;
pub mod mount;
pub mod resolve;

use std::path::{Path, PathBuf};

/// Where the pieces are assembled inside the initramfs.
pub const LOWER: &str = "/lower";
pub const PERSIST: &str = "/persist";
pub const NEWROOT: &str = "/newroot";

/// Where the lower and the persistence mount are moved to in the new root, so
/// a booted system can still see what it is running from. Under `/run`
/// because they are runtime state and their mount points cost nothing in a
/// read-only image.
///
/// That only works because this init mounts `/run` itself -- see [`RUN`].
pub const RUN_LOWER: &str = "run/live/lower";
pub const RUN_PERSIST: &str = "run/live/persist";

/// `/run` in the new root, which this init mounts before moving anything into
/// it.
///
/// Load-bearing and easy to get backwards. systemd mounts a fresh tmpfs on
/// `/run` during early boot *unless* one is already mounted there, and a fresh
/// one shadows everything moved in beforehand -- the mounts stay alive and
/// become unreachable, so `/run/live/persist` simply is not there and nothing
/// says why. Mounting it here means systemd finds `/run` already a tmpfs and
/// adopts it.
pub const RUN: &str = "run";

/// What systemd would have mounted `/run` with, matched so that adopting ours
/// is indistinguishable from mounting its own.
pub const RUN_OPTIONS: &str = "mode=0755,size=20%,nr_inodes=800k";

/// The disk the root and persistence partitions were found on, recorded for
/// the booted system.
///
/// systemd-repart resolves its target from the block device backing the root
/// filesystem, and an overlay has none -- it exits 76, "cannot find the root
/// block device", which its unit counts as success. So the partition never
/// grows and the failure is silent. This init is the one component that knows
/// the answer, having read the GPT to find the partitions in the first place.
pub const RUN_DISK: &str = "run/live/disk";

/// The real init, exec'd after the switch.
pub const REAL_INIT: &str = "/usr/lib/systemd/systemd";

/// Subdirectories of the persistence partition that back the overlay.
pub const UPPER_DIR: &str = "upper";
pub const WORK_DIR: &str = "work";

/// What went wrong, in terms a console message can be written from.
#[derive(Debug)]
pub enum Error {
    /// No `root=PARTUUID=` on the command line.
    NoRoot,
    /// The root partition never appeared.
    RootNotFound(String),
    Io(String, std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoRoot => write!(
                f,
                "no root=PARTUUID= on the kernel command line; this init resolves \
                 the root by partition GUID and has no other way to find it"
            ),
            Error::RootNotFound(uuid) => write!(
                f,
                "no partition with PARTUUID={uuid} appeared; the medium may be \
                 slower than ur.rootwait allows, or absent"
            ),
            Error::Io(what, e) => write!(f, "{what}: {e}"),
        }
    }
}

/// Whether the upper is a real partition or a tmpfs, and why.
///
/// Reported so the console line after a degraded boot says which of the two
/// happened -- "changes will not survive a reboot" is a very different fact
/// depending on whether the operator asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Upper {
    Persistent(PathBuf),
    /// `ur.volatile` was on the command line.
    VolatileByRequest,
    /// No `ur.persist=` was given.
    VolatileUnconfigured,
    /// A partition was named but could not be used.
    VolatileFallback(String),
}

impl Upper {
    pub fn is_persistent(&self) -> bool {
        matches!(self, Upper::Persistent(_))
    }
}

/// Decide what the overlay's upper should be, given the command line and the
/// result of trying to find and mount the named partition.
///
/// Split out from the mounting so the policy -- which is the part with the
/// interesting cases -- is testable without root or block devices.
pub fn choose_upper(
    params: &cmdline::Params,
    found: Option<PathBuf>,
    mount_failed: Option<String>,
) -> Upper {
    if params.volatile {
        return Upper::VolatileByRequest;
    }
    let Some(uuid) = params.persist_partuuid.as_deref() else {
        return Upper::VolatileUnconfigured;
    };
    if let Some(reason) = mount_failed {
        return Upper::VolatileFallback(reason);
    }
    match found {
        Some(node) => Upper::Persistent(node),
        None => Upper::VolatileFallback(format!("no partition with PARTUUID={uuid} appeared")),
    }
}

/// Bring up the API filesystems, assemble the overlay, and switch into it.
///
/// Returns only on failure; on success it has exec'd the real init.
pub fn run(sys_block: &Path, dev: &Path) -> Result<std::convert::Infallible, Error> {
    mount::mount_api_filesystems(Path::new("/")).map_err(|e| Error::Io("api filesystems".into(), e))?;

    let raw = std::fs::read_to_string("/proc/cmdline")
        .map_err(|e| Error::Io("read /proc/cmdline".into(), e))?;
    let params = cmdline::parse(&raw);

    let root_uuid = params.root_partuuid.clone().ok_or(Error::NoRoot)?;
    let root_node = resolve::wait_for(sys_block, dev, &root_uuid, params.rootwait())
        .map_err(|e| Error::Io("scan for root partition".into(), e))?
        .ok_or_else(|| Error::RootNotFound(root_uuid.clone()))?;

    let lower = Path::new(LOWER);
    std::fs::create_dir_all(lower).map_err(|e| Error::Io(format!("mkdir {LOWER}"), e))?;
    mount::mount(
        &root_node.to_string_lossy(),
        lower,
        params.root_fstype(),
        libc::MS_RDONLY,
        "",
    )
    .map_err(|e| Error::Io(format!("mount {} on {LOWER}", root_node.display()), e))?;

    let upper = mount_upper(&params, sys_block, dev);
    let (upper_dir, work_dir) = prepare_upper(&upper)?;

    let newroot = Path::new(NEWROOT);
    std::fs::create_dir_all(newroot).map_err(|e| Error::Io(format!("mkdir {NEWROOT}"), e))?;
    mount::overlay(newroot, lower, &upper_dir, &work_dir)
        .map_err(|e| Error::Io("mount overlay".into(), e))?;

    carry_mounts_into(
        newroot,
        upper.is_persistent(),
        gpt::disk_of(&root_node).as_deref(),
    )?;

    Err(Error::Io(
        "switch_root".into(),
        mount::switch_root(newroot, REAL_INIT),
    ))
}

/// Try to mount the persistence partition, degrading to a reason string.
fn mount_upper(params: &cmdline::Params, sys_block: &Path, dev: &Path) -> Upper {
    if !params.wants_persistence() {
        return choose_upper(params, None, None);
    }
    let uuid = params.persist_partuuid.as_deref().unwrap_or_default();
    let found = match resolve::wait_for(sys_block, dev, uuid, params.rootwait()) {
        Ok(f) => f,
        Err(e) => return choose_upper(params, None, Some(format!("scan failed: {e}"))),
    };
    let Some(node) = found else {
        return choose_upper(params, None, None);
    };
    let target = Path::new(PERSIST);
    if let Err(e) = std::fs::create_dir_all(target) {
        return choose_upper(params, None, Some(format!("mkdir {PERSIST}: {e}")));
    }
    match mount::mount(
        &node.to_string_lossy(),
        target,
        params.persist_fstype(),
        0,
        "",
    ) {
        Ok(()) => choose_upper(params, Some(node), None),
        Err(e) => choose_upper(params, Some(node), Some(format!("mount: {e}"))),
    }
}

/// The upper and work directories the overlay is given, creating them.
///
/// overlayfs requires the two to be siblings on the same filesystem and
/// refuses a workdir that is not empty, so both are always ours to make.
fn prepare_upper(upper: &Upper) -> Result<(PathBuf, PathBuf), Error> {
    let base = if upper.is_persistent() {
        PathBuf::from(PERSIST)
    } else {
        let t = PathBuf::from(PERSIST);
        std::fs::create_dir_all(&t).map_err(|e| Error::Io(format!("mkdir {PERSIST}"), e))?;
        mount::tmpfs(&t).map_err(|e| Error::Io("mount tmpfs upper".into(), e))?;
        t
    };
    let upper_dir = base.join(UPPER_DIR);
    let work_dir = base.join(WORK_DIR);
    std::fs::create_dir_all(&upper_dir)
        .map_err(|e| Error::Io(format!("mkdir {}", upper_dir.display()), e))?;
    // A workdir left behind by an unclean shutdown makes overlayfs refuse the
    // mount. It holds nothing durable, so clearing it is always safe.
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir)
        .map_err(|e| Error::Io(format!("mkdir {}", work_dir.display()), e))?;
    Ok((upper_dir, work_dir))
}

/// Move the lower and the persistence mount into the new root, on a `/run`
/// this init mounts so that systemd adopts it rather than shadowing it.
fn carry_mounts_into(newroot: &Path, persistent: bool, disk: Option<&Path>) -> Result<(), Error> {
    let run = newroot.join(RUN);
    std::fs::create_dir_all(&run).map_err(|e| Error::Io(format!("mkdir {}", run.display()), e))?;
    mount::mount("tmpfs", &run, "tmpfs", 0, RUN_OPTIONS)
        .map_err(|e| Error::Io(format!("mount tmpfs on {}", run.display()), e))?;

    let mut moves = vec![(PathBuf::from(LOWER), newroot.join(RUN_LOWER))];
    if persistent {
        moves.push((PathBuf::from(PERSIST), newroot.join(RUN_PERSIST)));
    }
    for (from, to) in moves {
        std::fs::create_dir_all(&to).map_err(|e| Error::Io(format!("mkdir {}", to.display()), e))?;
        mount::move_mount(&from, &to)
            .map_err(|e| Error::Io(format!("move {} to {}", from.display(), to.display()), e))?;
    }

    // Best effort: a system that cannot grow its persistence partition still
    // boots and still persists, it just does not get the rest of the medium.
    if let Some(disk) = disk {
        let path = newroot.join(RUN_DISK);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&path, format!("{}\n", disk.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(s: &str) -> cmdline::Params {
        cmdline::parse(s)
    }

    #[test]
    fn an_explicit_volatile_request_wins_over_a_named_partition() {
        let p = params("root=PARTUUID=a ur.persist=PARTUUID=b ur.volatile");
        assert_eq!(
            choose_upper(&p, Some(PathBuf::from("/dev/sda4")), None),
            Upper::VolatileByRequest
        );
    }

    #[test]
    fn no_persist_argument_is_volatile_but_not_a_failure() {
        let p = params("root=PARTUUID=a");
        assert_eq!(choose_upper(&p, None, None), Upper::VolatileUnconfigured);
    }

    #[test]
    fn a_named_partition_that_is_found_and_mounts_is_persistent() {
        let p = params("root=PARTUUID=a ur.persist=PARTUUID=b");
        let node = PathBuf::from("/dev/sda4");
        assert_eq!(
            choose_upper(&p, Some(node.clone()), None),
            Upper::Persistent(node)
        );
    }

    /// The case the fallback exists for: the stick is there, the partition is
    /// there, and its filesystem is corrupt. Booting forgetfully beats not
    /// booting.
    #[test]
    fn a_partition_that_fails_to_mount_degrades_to_volatile() {
        let p = params("root=PARTUUID=a ur.persist=PARTUUID=b");
        let up = choose_upper(
            &p,
            Some(PathBuf::from("/dev/sda4")),
            Some("mount: bad superblock".into()),
        );
        assert!(matches!(up, Upper::VolatileFallback(r) if r.contains("bad superblock")));
    }

    #[test]
    fn a_named_partition_that_never_appears_degrades_and_says_which_one() {
        let p = params("root=PARTUUID=a ur.persist=PARTUUID=deadbeef");
        let up = choose_upper(&p, None, None);
        assert!(matches!(up, Upper::VolatileFallback(r) if r.contains("deadbeef")));
    }

    #[test]
    fn only_a_real_partition_counts_as_persistent() {
        assert!(Upper::Persistent(PathBuf::from("/dev/sda4")).is_persistent());
        for u in [
            Upper::VolatileByRequest,
            Upper::VolatileUnconfigured,
            Upper::VolatileFallback("x".into()),
        ] {
            assert!(!u.is_persistent(), "{u:?} must not read as persistent");
        }
    }

    #[test]
    fn a_missing_root_argument_names_the_reason_in_the_message() {
        let msg = Error::NoRoot.to_string();
        assert!(msg.contains("root=PARTUUID="), "{msg}");
    }

    #[test]
    fn a_root_that_never_appeared_names_the_uuid_and_the_wait_knob() {
        let msg = Error::RootNotFound("abc-123".into()).to_string();
        assert!(msg.contains("abc-123"), "{msg}");
        assert!(msg.contains("ur.rootwait"), "{msg}");
    }
}
