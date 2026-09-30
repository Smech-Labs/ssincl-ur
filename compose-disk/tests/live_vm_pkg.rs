//! Build a bootable ext4 VM root that carries the `pkg` tool and a known
//! root password, for a maintainer-driven qemu bring-up (PATH-TO-BOOTABLE-VM.md
//! Milestone A shape: writable ext4 + direct-kernel-boot, NOT the spec layout).
//!
//! Inert unless COMPOSE_DISK_LIVE_REPO is set.
//! Here that variable is a `:`-separated list of stage repos so the closure can
//! span Base (core) + Common (pkg), e.g.
//!   COMPOSE_DISK_LIVE_REPO=/data/repo/Base:/data/repo/Common
//!   COMPOSE_DISK_TRUST_KEY=/data/keys/stage-dev.pub.hex
//!   COMPOSE_DISK_OUT=/var/tmp/ur-vm
//! Run under fakeroot so the tree is root-owned (setuid `su`/`login` work):
//!   fakeroot cargo test -p compose-disk --test live_vm_pkg -- --nocapture

use std::io::Read;
use std::path::{Path, PathBuf};

use compose_core::{run_prebake_triggers, Composer};
use compose_fhs::FhsComposer;
use pkg_install::PayloadStore;
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, Resolver};

/// Top-level selection: the Milestone A bootable base + the `pkg` tool.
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
    ("glibc", "bin"),
    ("tzdata", "data"),
    ("dbus-broker", "bin"),
    ("dbus-broker", "data"),
    // The requested payload: the pkg tool.
    ("pkg", "bin"),
    // Real packaged kernel (7.1.3) instead of a stashed vmlinuz:
    //   boot -> /usr/lib/kernels/<kver>.{erofs,meta} + default-<type>
    //           (boot-manager's KERNEL-PACKAGE-CONTRACT source dir),
    //   data -> /boot/vmlinuz-<kver> (+config,System.map) for direct-kernel-boot,
    //   mod  -> loose /usr/lib/modules/<kver> so the booted kernel has modules
    //           (contract-violating, but boot-manager's runtime module mount
    //           unit is not built yet; pragmatic for the direct-boot spike).
    ("linux-kernel-stable", "boot"),
    ("linux-kernel-stable", "data"),
    ("linux-kernel-stable", "mod"),
    // Kernel/boot custody tool, driven by hand inside the guest for now.
    ("boot-manager", "bin"),
    // Basics for a usable dogfooding shell (ps/top/free, text tools).
    ("procps-ng", "bin"),
    ("grep", "bin"),
    ("sed", "bin"),
    ("gawk", "bin"),
    ("findutils", "bin"),
    ("which", "bin"),
    ("less", "bin"),
];

/// crypt(5) SHA-512 hash of the password `pass` (fixed salt so the image
/// is reproducible). Console login: user root, password pass.
const ROOT_PW_HASH: &str =
    "$6$urvmsalt$fDiptFrcmzP9d8Vx89ciAOmiu891cNyJNVzhvs6qQCctgsqpqC7m5alecIzVfs5zF6hcWcIspKX2IbqN6Y0bS0";

/// Payload store that resolves a blob across several repo data dirs (the
/// closure spans Base + Common).
struct MultiStore {
    dirs: Vec<PathBuf>,
}

impl PayloadStore for MultiStore {
    fn open(&self, sha256: &str) -> std::io::Result<Box<dyn Read + '_>> {
        for dir in &self.dirs {
            if let Ok(path) = repo_layout::data_path(dir, sha256) {
                if let Ok(f) = std::fs::File::open(&path) {
                    return Ok(Box::new(f));
                }
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("blob {sha256} not found in any repo"),
        ))
    }
}

fn load_repos(dirs: &[PathBuf]) -> RepoIndex {
    let mut idx = RepoIndex::new();
    for dir in dirs {
        let mut stack = vec![dir.join("pkgs")];
        while let Some(d) = stack.pop() {
            let rd = match std::fs::read_dir(&d) {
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
                    match pkg_format::parse(&bytes) {
                        Ok(m) => idx.insert(m),
                        Err(e) => eprintln!("skip unparseable {}: {e}", path.display()),
                    }
                }
            }
        }
    }
    idx
}

#[test]
fn build_vm_with_pkg() {
    let repo_spec = match std::env::var_os("COMPOSE_DISK_LIVE_REPO") {
        Some(v) => v,
        None => {
            eprintln!("skip: set COMPOSE_DISK_LIVE_REPO=/data/repo/Base:/data/repo/Common");
            return;
        }
    };
    let dirs: Vec<PathBuf> = repo_spec
        .to_string_lossy()
        .split(':')
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect();
    let trust_path = match std::env::var_os("COMPOSE_DISK_TRUST_KEY") {
        Some(v) => PathBuf::from(v),
        None => {
            eprintln!("skip: set COMPOSE_DISK_TRUST_KEY=/data/keys/stage-dev.pub.hex");
            return;
        }
    };

    let repo = load_repos(&dirs);
    let store = MultiStore { dirs: dirs.clone() };
    let trust_hex = std::fs::read_to_string(&trust_path).unwrap();
    let _pk = pkg_sign::decode_pubkey(trust_hex.trim()).expect("decode trust key");

    let goals: Vec<Goal> = SELECTION
        .iter()
        .map(|(name, sub)| Goal::Install(PackageSpec::any(PackageId::new(*name, *sub))))
        .collect();
    let closure = Resolver::from_repo(&repo)
        .resolve(&goals)
        .expect("resolve VM closure");
    eprintln!(
        "resolved closure: {} install, {} upgrade",
        closure.install.len(),
        closure.upgrade.len()
    );
    assert!(closure.install.iter().any(|s| s.id.name == "pkg"), "pkg must be in the closure");

    let out_dir = std::env::var_os("COMPOSE_DISK_OUT")
        .map(PathBuf::from)
        .expect("set COMPOSE_DISK_OUT to keep the image");
    std::fs::create_dir_all(&out_dir).unwrap();
    let staging_dir = out_dir.join("rootfs");
    let _ = std::fs::remove_dir_all(&staging_dir);
    std::fs::create_dir_all(&staging_dir).unwrap();

    // Materialize the FHS root exactly as `pkg install` would: the
    // engine extracts payloads AND commits /var/lib/pkg, so the booted
    // VM is a real pkg-managed system that can `pkg update` later. This
    // is the whole reason we go through compose-fhs rather than the
    // compose-disk writable-root spike (which laid down files only).
    // Canonical runtime state root: the booted `pkg` defaults --state-root
    // to /var/lib/pkg (pkg-cli/src/cli.rs), so the DB must live there
    // for bare `pkg query`/`upgrade` to see the installed set.
    let state_root = staging_dir.join("var/lib/pkg");
    std::fs::create_dir_all(&state_root).unwrap();
    let mut composer =
        FhsComposer::open_at(&state_root, &staging_dir, &repo, &store).expect("open FhsComposer");
    composer.write_files(&closure).expect("buffer closure");
    composer.apply_drops(&closure).expect("apply drops");
    composer.finalize().expect("engine apply: files + /var/lib/pkg");

    // compose-fhs skips triggers for an offline tree (they run online at
    // first boot). We have no first-boot trigger runner yet, so prebake
    // the boot-critical ones (ld.so.cache, depmod) into the tree.
    let changed = collect_changed(&staging_dir);
    let _ = run_prebake_triggers(&staging_dir, &changed);

    // VM conveniences: serial autologin + a known root password.
    write_autologin_drop(&staging_dir);
    set_root_password(&staging_dir);

    // Dogfooding: DHCP networking + the repo TUF root, so the guest can
    // `pkg --repo-url http://10.0.2.2:8082/Common --tuf-root
    // /etc/pkg/1.root.json update` against this host's nginx repo.
    bake_dhcp_network(&staging_dir);
    bake_tuf_root(&staging_dir, &dirs);

    // A bare `mke2fs -d` image of the tree, not the compose-disk disk layout.
    let image_path = out_dir.join("rootfs.ext4");
    build_ext4(&staging_dir, &image_path);

    // The manifest is the point of the FHS path: assert it got written.
    let installed = state_root.join("installed");
    let records = std::fs::read_dir(&installed).map(|rd| rd.count()).unwrap_or(0);
    assert!(records > 0, "/var/lib/pkg/installed must record installed packages");
    eprintln!(
        "wrote image: {} ({} pkg-state records under /var/lib/pkg)",
        image_path.display(),
        records
    );
}

/// Every file under `root`, as `/`-rooted paths, for the prebake trigger
/// matcher (trigger rules match on FHS paths; the runner roots execution
/// at the staging dir).
fn build_ext4(staging: &Path, image: &Path) {
    let _ = std::fs::remove_file(image);
    let f = std::fs::File::create(image).expect("image");
    f.set_len(2 * 1024 * 1024 * 1024).expect("size");
    drop(f);
    let st = std::process::Command::new("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-L", "ur-root"])
        .args(["-U", "00000000-0000-0000-0000-000000000000", "-d"])
        .arg(staging)
        .arg(image)
        .status()
        .expect("spawn mke2fs");
    assert!(st.success(), "mke2fs image");
}

fn collect_changed(root: &Path) -> Vec<PathBuf> {
    fn rec(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
        let rd = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(_) => return,
        };
        for ent in rd.flatten() {
            let path = ent.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.is_dir() && !meta.file_type().is_symlink() {
                rec(root, &path, out);
            } else {
                out.push(Path::new("/").join(path.strip_prefix(root).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    rec(root, root, &mut out);
    out
}

/// DHCP on any ethernet NIC + enable systemd-networkd, so a qemu
/// user-net guest reaches the host at 10.0.2.2.
fn bake_dhcp_network(staging: &Path) {
    let netdir = staging.join("etc/systemd/network");
    std::fs::create_dir_all(&netdir).unwrap();
    std::fs::write(
        netdir.join("20-dhcp.network"),
        "[Match]\nName=en* eth*\n\n[Network]\nDHCP=yes\n",
    )
    .unwrap();

    let enable = |target: &str, unit: &str| {
        let dir = staging.join("etc/systemd/system").join(target);
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join(unit);
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(
            format!("/usr/lib/systemd/system/{unit}"),
            &link,
        )
        .unwrap();
    };
    enable("multi-user.target.wants", "systemd-networkd.service");
    enable("sockets.target.wants", "systemd-networkd.socket");
}

/// Copy each repo's TUF root into the guest at /etc/pkg/<repo>.root.json so
/// the guest can point one `--tuf-root` per `--repo-url` (multi-repo), e.g.
///   pkg --repo-url .../Base   --tuf-root /etc/pkg/base.root.json \
///       --repo-url .../Common --tuf-root /etc/pkg/common.root.json upgrade
/// resolving across the same repo set the image was composed from.
fn bake_tuf_root(staging: &Path, repo_dirs: &[PathBuf]) {
    let dst_dir = staging.join("etc/pkg");
    std::fs::create_dir_all(&dst_dir).unwrap();
    let mut baked = 0;
    for d in repo_dirs {
        let name = d
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("repo")
            .to_lowercase();
        let src = d.join("metadata/1.root.json");
        match std::fs::read(&src) {
            Ok(bytes) => {
                std::fs::write(dst_dir.join(format!("{name}.root.json")), bytes).unwrap();
                eprintln!("baked TUF root {name}.root.json from {}", src.display());
                baked += 1;
            }
            Err(e) => eprintln!("warn: TUF root {} unreadable: {e}", src.display()),
        }
    }
    if baked == 0 {
        eprintln!("warn: no TUF roots baked; guest pkg --tuf-root will be absent");
    }
}

/// Serial autologin so the qemu console drops straight to a root shell.
fn write_autologin_drop(staging: &Path) {
    let dir = staging.join("usr/lib/systemd/system/serial-getty@ttyS0.service.d");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("autologin.conf"),
        "[Service]\nExecStart=\nExecStart=-/sbin/agetty --autologin root --noclear %I 115200,38400,9600 $TERM\n",
    )
    .unwrap();
}

/// Give root a usable login: password `pass`, home /root, shell /bin/bash.
/// sysusers has (usually) already emitted /etc/passwd + /etc/shadow in the
/// prebake; rewrite the root lines, creating the files if absent.
fn set_root_password(staging: &Path) {
    let etc = staging.join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(staging.join("root")).unwrap();

    rewrite_line(
        &etc.join("passwd"),
        "root",
        "root:x:0:0:root:/root:/bin/bash",
    );
    rewrite_line(
        &etc.join("shadow"),
        "root",
        &format!("root:{ROOT_PW_HASH}:20000:0:99999:7:::"),
    );
    if !etc.join("group").exists() {
        std::fs::write(etc.join("group"), "root:x:0:\n").unwrap();
    }
}

/// Replace the `key:`-prefixed line in a colon-delimited db file with
/// `newline`, or append it if no such line exists (creating the file).
fn rewrite_line(path: &Path, key: &str, newline: &str) {
    let prefix = format!("{key}:");
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let mut out = String::new();
    let mut replaced = false;
    for line in existing.lines() {
        if line.starts_with(&prefix) {
            out.push_str(newline);
            out.push('\n');
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        out.push_str(newline);
        out.push('\n');
    }
    std::fs::write(path, out).unwrap();
}
