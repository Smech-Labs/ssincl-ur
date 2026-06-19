//! End-to-end materialization of a live closure into a writable ext4
//! root (PATH-TO-BOOTABLE-VM.md Milestone A, thread 1).
//!
//! Gated: this test does nothing unless `COMPOSE_DISK_LIVE_REPO` points
//! at a published stage-repo (e.g. /data/repo/stage-dev) and
//! `COMPOSE_DISK_TRUST_KEY` at the repo signing pubkey hex
//! (e.g. /data/keys/stage-dev.pub.hex). It is therefore inert in CI and
//! for other agents -- it only runs where real artifacts exist.
//!
//! Set `COMPOSE_DISK_OUT` to a directory to keep the produced image
//! (otherwise it lands in a tempdir and is reaped). The image is built
//! with `mke2fs -d`; without fakeroot/root the files are owned by the
//! invoking user, which still boots to the serial autologin shell.

use std::io::Read;
use std::path::{Path, PathBuf};

use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, Resolver};

/// Top-level Milestone A selection (subpkg chosen per the live repo's
/// split); the resolver expands the link closure (glibc, ncurses,
/// readline, libcap, libxcrypt, ...) from these.
const SELECTION: &[(&str, &str)] = &[
    ("filesystem", "data"),
    ("os-release", "data"),
    ("sysusers", "data"),
    ("systemd", "bin"),
    ("util-linux", "bin"),
    ("shadow", "bin"),
    ("linux-pam", "bin"),
    ("bash", "bin"),
    ("coreutils", "bin"),
    ("kmod", "bin"),
    // glibc/bin carries ldconfig (+ getent/locale/ldd). The soname dep on
    // libc.so.6 only pulls glibc/lib, so without this ldconfig.service fails
    // 203/EXEC and the prebake emits no /etc/ld.so.cache.
    ("glibc", "bin"),
    // tzdata/data ships /usr/share/zoneinfo so timezone/date work and
    // systemd-firstboot has a DB to point /etc/localtime at.
    ("tzdata", "data"),
    // System bus = dbus-broker (not the reference dbus-daemon). systemd-logind
    // needs the bus. Two dbus-lane recipe gaps must close before logind comes
    // up (both being handled in the dbus recipe lane):
    //   1. dbus.socket: logind Wants= it and dbus-broker.service Requires= it,
    //      but no package ships it (the dbus recipe omits its systemd units).
    //   2. config dep: dbus-broker-launch reads /usr/share/dbus-1/system.conf,
    //      which only dbus/data ships, yet dbus-broker/bin deps only
    //      dbus-broker/data -- so a broker-only image has no bus config until
    //      dbus-broker declares that dependency (or ships its own config).
    ("dbus-broker", "bin"),
    ("dbus-broker", "data"),
];

struct FsStore {
    dir: PathBuf,
}

impl PayloadStore for FsStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        let path = repo_layout::data_path(&self.dir, sha256)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        Ok(Box::new(std::fs::File::open(path)?))
    }
}

fn load_repo(repo_dir: &Path) -> RepoIndex {
    let mut idx = RepoIndex::new();
    let mut stack = vec![repo_dir.join("pkgs")];
    while let Some(dir) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in rd {
            let entry = entry.unwrap();
            let path = entry.path();
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|s| s.to_str()) == Some("pkg-meta") {
                let bytes = std::fs::read(&path).unwrap();
                idx.insert(pkg_format::parse(&bytes).unwrap());
            }
        }
    }
    idx
}

#[test]
fn materializes_live_closure_into_ext4() {
    let repo_dir = match std::env::var_os("COMPOSE_DISK_LIVE_REPO") {
        Some(v) => PathBuf::from(v),
        None => {
            eprintln!("skip: set COMPOSE_DISK_LIVE_REPO=/data/repo/stage-dev to run");
            return;
        }
    };
    let trust_path = match std::env::var_os("COMPOSE_DISK_TRUST_KEY") {
        Some(v) => PathBuf::from(v),
        None => {
            eprintln!("skip: set COMPOSE_DISK_TRUST_KEY=/data/keys/stage-dev.pub.hex to run");
            return;
        }
    };

    let repo = load_repo(&repo_dir);
    let store = FsStore { dir: repo_dir.clone() };
    let trust_hex = std::fs::read_to_string(&trust_path).unwrap();
    let pk = pkg_sign::decode_pubkey(trust_hex.trim()).expect("decode trust key");

    let goals: Vec<Goal> = SELECTION
        .iter()
        .map(|(name, sub)| Goal::Install(PackageSpec::any(PackageId::new(*name, *sub))))
        .collect();
    let closure = Resolver::from_repo(&repo)
        .resolve(&goals)
        .expect("resolve Milestone A closure");
    eprintln!(
        "resolved closure: {} install, {} upgrade",
        closure.install.len(),
        closure.upgrade.len()
    );
    assert!(
        closure.install.len() > SELECTION.len(),
        "closure should pull a transitive link closure, got {}",
        closure.install.len()
    );

    let out_dir = match std::env::var_os("COMPOSE_DISK_OUT") {
        Some(v) => {
            let p = PathBuf::from(v);
            std::fs::create_dir_all(&p).unwrap();
            TempOr::Persistent(p)
        }
        None => TempOr::Temp(tempfile::tempdir().unwrap()),
    };
    let staging_dir = out_dir.path().join("rootfs");
    // Start clean: extraction layers onto the tree, so a stale dir from a
    // previous run (e.g. an old package set) would leave orphan files behind.
    let _ = std::fs::remove_dir_all(&staging_dir);
    std::fs::create_dir_all(&staging_dir).unwrap();

    let composer = compose_disk::open_writable_root(
        &staging_dir,
        compose_disk::DEFAULT_SIZE_BYTES,
        &repo,
        &store,
    )
    .unwrap();
    let image_path = composer.output_path().to_path_buf();

    let out = compose_core::compose(
        composer,
        closure,
        compose_core::TriggerMode::Prebake,
        &repo,
        &[pk],
    )
    .expect("compose pipeline");
    assert_eq!(out.artifact, image_path);
    eprintln!("wrote image: {}", image_path.display());

    let meta = std::fs::metadata(&image_path).unwrap();
    assert_eq!(meta.len(), compose_disk::DEFAULT_SIZE_BYTES);
    assert!(is_ext4(&image_path), "output must carry the ext4 superblock magic");

    // The autologin drop must be in the staged tree (so it bakes into
    // the image): without it the serial console has no usable login.
    assert!(staging_dir
        .join("usr/lib/systemd/system/serial-getty@ttyS0.service.d/autologin.conf")
        .exists());
}

/// ext2/3/4 superblock magic 0xEF53 lives little-endian at byte offset
/// 1080 (block 0, s_magic). Cheap "is this really a filesystem image"
/// check without mounting (which would need root).
fn is_ext4(path: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path).unwrap();
    f.seek(SeekFrom::Start(1080)).unwrap();
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic).unwrap();
    magic == [0x53, 0xEF]
}

enum TempOr {
    Temp(tempfile::TempDir),
    Persistent(PathBuf),
}

impl TempOr {
    fn path(&self) -> &Path {
        match self {
            TempOr::Temp(t) => t.path(),
            TempOr::Persistent(p) => p,
        }
    }
}
