//! Build a bootable **GPT disk** for the dogfood VM: FAT32 ESP + FHS ext4
//! root, emitted as a 20 GiB qcow2 for libvirt.
//!
//! This is the successor to `live_vm_pkg.rs` (bare ext4, no partition table,
//! host-side kernel). What changes, and why:
//!
//! - **A real ESP.** boot-manager's whole job is custody of `$BOOT`: it copies
//!   kept kernels out of `/usr/lib/kernels/<kver>.erofs` into `/var`, then
//!   mirrors them onto the ESP as systemd-boot BLS entries. With no ESP there
//!   is nothing to test. Partition 1 is EF00, mounted at `/boot`.
//! - **No `linux-kernel-stable/data`.** That subpackage installs
//!   `/boot/vmlinuz-*`, which the kernel-package contract forbids
//!   (boot-manager/docs/KERNEL-PACKAGE-CONTRACT.md section 1) and which would
//!   sit under the ESP mount point anyway. The kernel arrives only as
//!   `boot` (the erofs + .meta + default-stable tip) and, transitionally,
//!   `mod` (loose `/usr/lib/modules/<kver>`, still contract-violating, kept
//!   until boot-manager's runtime module-mount unit exists).
//! - **Everything the guest needs to run `boot-manager update` unattended**:
//!   `/etc/boot-manager.toml`, `/etc/kernel/cmdline`, `/etc/machine-id`,
//!   `/etc/fstab`.
//!
//! Until systemd ships a bootloader (the recipe still sets
//! `-Dbootloader=disabled`), the VM boots transitionally by direct kernel boot.
//! The vmlinuz for that is extracted from the packaged erofs -- *not* from a
//! stashed host file -- so even the interim path runs the kernel the image
//! actually carries. It lands in `<out>/boot/vmlinuz-<kver>`.
//!
//! Gated: inert unless `COMPOSE_DISK_LIVE_REPO` is set. Run inside a user
//! namespace -- **not** under fakeroot:
//!
//! ```text
//! COMPOSE_DISK_LIVE_REPO=/data/repo/Base:/data/repo/Common \
//! COMPOSE_DISK_TRUST_KEY=/data/keys/stage-dev.pub.hex \
//! COMPOSE_DISK_OUT=/var/tmp/urlinux-disk \
//! unshare -Ur cargo test -p compose-disk --test live_vm_disk -- --nocapture
//! ```
//!
//! fakeroot -- which `live_vm_pkg.rs` documents -- cannot work here. It makes
//! `getuid()` report 0, so `unshare(CLONE_NEWUSER)` then writes an identity
//! `0 0 1` uid_map, which the kernel refuses for a genuinely unprivileged
//! caller: every prebake trigger dies at spawn with EPERM. (`live_vm_pkg.rs`
//! never noticed because it discarded the trigger results.) A real user
//! namespace gives real uid 0 semantics instead: `chown(...,0,0)` and the
//! setuid bits during extraction take effect for real, `mke2fs -d` reads them
//! back as root-owned, and `pkg-sandbox` can still nest its own namespace
//! inside ours.
//!
//! `COMPOSE_DISK_SIZE_GIB` overrides the 20 GiB default.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use compose_core::{run_prebake_triggers, Composer, TriggerResult};
use compose_disk::GptLayout;
use compose_fhs::FhsComposer;
use pkg_install::PayloadStore;
use std::collections::BTreeSet;

use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, Resolver};

/// Top-level selection, in the same grammar an operator would type at
/// `pkg install`: `+set`, a bare name, or an explicit `name/subpkg`.
///
/// `+sys` is the boot-critical floor -- init, identity, the bootloader, the
/// runtime nothing else starts without. It is defined once in the Base
/// registry and published in `metadata/sets.json`, so pulling it in by
/// reference means this image tracks that definition instead of drifting from
/// a hand-copied list.
const SELECTION: &[&str] = &[
    "+sys",
    // The kernel, per the boot-manager contract: the erofs image + .meta +
    // default-stable tip. `mod` rides along transitionally so the *running*
    // kernel has modules before boot-manager owns that mount. Named by subpkg
    // because a bare name would also drag in the unpacked `data` tree.
    "linux-kernel-stable/boot",
    "linux-kernel-stable/mod",
    // The package manager, so the VM can update itself.
    "pkg",
    // Enough shell to debug in. shell-defaults supplies /etc/profile,
    // /etc/bashrc, /etc/inputrc and /etc/skel as factory content, which the
    // tmpfiles trigger copies into /etc; without it a login shell gets no
    // prompt and `useradd -m` creates an empty home.
    "shell-defaults",
    "procps-ng",
    "grep",
    "sed",
    "gawk",
    "findutils",
    "which",
    "less",
    // An editor. Named by subpkg because `minimal` and `enhanced` are
    // alternative builds of the same binary, and a bare `vim` would take
    // both -- the same reason the `console` set spells it this way.
    "vim/minimal",
    // Administration. `openssh/server` is spelled out because a bare name
    // deliberately withholds `server` subpkgs -- installing openssh for `ssh`
    // must not also start listening. Here we do want sshd.
    "sudo",
    "openssh/server",
];

/// crypt(5) SHA-512 hash of the password `pass`, fixed salt for reproducibility.
/// Console login: user root, password pass.
const ROOT_PW_HASH: &str =
    "$6$urlinuxvmsalt$F5spGJwtRRoJYVCETjl/dfze.3tWjV2cHdXZq6Z4yypnTcY3gwHOcsYkMNSvKZ4cF25Shc./nZGPax3u.Rqk61";

/// Fixed machine-id: it is boot-manager's default entry token, so pinning it
/// keeps BLS entry names stable across rebuilds of the image.
const MACHINE_ID: &str = "0ec1a5d4b7f24c0e9a3b6d8f10245c37";

const ROOT_LABEL: &str = "urlinux-root";
const ESP_LABEL: &str = "URLINUXESP";

/// What the guest boots with, once it boots itself, and what boot-manager
/// stamps into each BLS entry.
///
/// `PARTUUID`, not `LABEL`: there is no initramfs, and a bare kernel cannot
/// resolve a filesystem label (that needs udev) -- it can resolve a partition
/// UUID. `systemd.firstboot=off` keeps the interactive timezone prompt from
/// blocking an unattended boot.
///
/// No `nomodeset`. It belonged to the SeaBIOS era, where it stopped bochs-drm
/// from displacing a working vgacon text mode; under UEFI there is no text mode
/// to protect and it only removes the DRM drivers that could render a console
/// at all. Wants linux-kernel-stable 7.1.5-2 or newer, which is the first with
/// a framebuffer console configured.
///
/// `audit=0` is what keeps the guest out of `degraded`. The kernel is built
/// CONFIG_AUDIT=y, so its audit netlink accepts user messages -- and rejects
/// systemd-update-utmp's with EINVAL, because that message's body is empty and
/// the kernel refuses a user record with under two characters of text. systemd
/// tolerates EPERM from that call and nothing else, so it logs an error and
/// exits 1 having *already written the utmp record*: `who -b` and `last` are
/// correct, one unit is failed, and the whole system reports degraded.
///
/// Turning the subsystem off makes the kernel accept-and-drop user messages
/// instead, which is the honest state here: we ship no auditd, so nothing
/// consumes audit records and the subsystem has no reader. Measured both ways
/// on this image -- with it, one failed unit and `degraded`; without it, zero
/// failed units and `running`, utmp unaffected.
///
/// This is a workaround, not the fix. The fix is upstream-shaped: systemd
/// should treat EINVAL from that send like EPERM. Revisit if we ever ship
/// auditd, since then the subsystem needs to be on and the failure returns.
fn cmdline() -> String {
    format!(
        "root=PARTUUID={} rw console=ttyS0,115200 console=tty0 systemd.firstboot=off audit=0",
        compose_disk::ROOT_PARTUUID
    )
}

const GIB: u64 = 1024 * 1024 * 1024;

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

/// One repo's *current set*: the artifacts its signed pointer names, nothing
/// else.
struct ChainRepo {
    name: String,
    index: RepoIndex,
}

/// Index exactly the `pkg-meta` targets `metadata/targets.json` names.
///
/// This is a pointer read, not a search. The repo's `pkgs/` tree holds every
/// artifact ever published; the pointer names the current one, so reading it
/// is the only way to learn what the repo *offers* as opposed to what it still
/// *stores*. Mirrors `pkg-cli`'s `common::repo::load_pointer`, which is the
/// authority, and inherits its loudness: a target naming a pkg-meta that is
/// missing from disk is a repo inconsistency and fails here rather than
/// quietly shrinking the closure.
///
/// The pointer carries at most one N-V-R per package id, so nothing downstream
/// compares versions.
fn load_pinned(dir: &Path) -> RepoIndex {
    #[derive(serde::Deserialize)]
    struct Envelope {
        signed: pkg_tuf::Targets,
    }
    let path = dir.join("metadata/targets.json");
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("read {} ({e}): not a published repo?", path.display()));
    let env: Envelope = serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));

    let mut idx = RepoIndex::new();
    for key in env.signed.targets.keys() {
        if !(key.starts_with("pkgs/") && key.ends_with("/pkg-meta")) {
            continue;
        }
        let meta = dir.join(key);
        let bytes = std::fs::read(&meta)
            .unwrap_or_else(|e| panic!("{} names {key}, which is not on disk: {e}", path.display()));
        idx.insert(
            pkg_format::parse(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", meta.display())),
        );
    }
    idx
}

/// Hold the pointer we composed from to the pin file the *guest* will resolve
/// against, and fail if they disagree.
///
/// They answer the same question through different files. `pkg upgrade` walks
/// a tier order (`pins.json`, then `provisional_pins.json`, then
/// `targets.json` -- `pkg-cli`'s `load_current_tiered`), so a guest built from
/// the pointer but updating from a pin file that has moved on would reconcile
/// against a set it was never composed from, and the first `pkg update` would
/// churn. Checking it here turns that into a build failure instead of an image
/// that misbehaves once it is running.
///
/// Name-level, because that is what a pin is: one N-V-R per package name,
/// covering every subpkg of it.
fn check_pins_agree(dir: &Path, repo: &str, index: &RepoIndex) {
    #[derive(serde::Deserialize)]
    struct PinFile {
        pins: std::collections::BTreeMap<String, PinEntry>,
    }
    #[derive(serde::Deserialize)]
    struct PinEntry {
        version: String,
        release: u32,
    }
    let Some((path, bytes)) = ["pins.json", "provisional_pins.json"]
        .iter()
        .map(|f| dir.join("metadata").join(f))
        .find_map(|p| std::fs::read(&p).ok().map(|b| (p, b)))
    else {
        eprintln!("note: {repo} publishes no pin file; the guest will resolve by targets.json too");
        return;
    };
    let pf: PinFile = serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));

    let mut disagree = Vec::new();
    for m in index.manifests() {
        let Some(pin) = pf.pins.get(&m.package.name) else {
            disagree.push(format!(
                "{}: pointer has {}-{}, pin file names it not at all",
                m.package.name, m.package.version, m.package.release
            ));
            continue;
        };
        if (&m.package.version, m.package.release) != (&pin.version, pin.release) {
            disagree.push(format!(
                "{}: pointer has {}-{}, pin file names {}-{}",
                m.package.name, m.package.version, m.package.release, pin.version, pin.release
            ));
        }
    }
    disagree.sort();
    disagree.dedup();
    assert!(
        disagree.is_empty(),
        "{repo}: {} disagrees with metadata/targets.json, so the image and the \
         guest would not resolve the same current set:\n  {}",
        path.file_name().unwrap().to_string_lossy(),
        disagree.join("\n  ")
    );
}

/// The chain's visible index, highest-precedence repo first.
///
/// Shadowing is **name-level**: every subpkg of a name comes from the one repo
/// that wins that name, never assembled from two at once. Common ships
/// `expect/debugsrc` where Base does not, and their `expect/bin` payloads
/// differ at an identical N-V-R, so falling through per-subpkg would build a
/// package out of two different builds. `pkg-cli`'s `common::chain` is the
/// authority for this rule; this is the same rule over pointer-loaded indexes,
/// where "carries the name" and "pins the name" are the same thing.
fn chain_index(repos: &[ChainRepo]) -> RepoIndex {
    let mut out = RepoIndex::new();
    let mut winner: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for repo in repos {
        for m in repo.index.manifests() {
            winner.entry(m.package.name.as_str()).or_insert(&repo.name);
        }
    }
    let mut shadowed = 0usize;
    for repo in repos {
        for m in repo.index.manifests() {
            if winner.get(m.package.name.as_str()) == Some(&repo.name.as_str()) {
                out.insert(m.clone());
            } else {
                shadowed += 1;
            }
        }
    }
    eprintln!(
        "index: {} ids current across the chain, {shadowed} shadowed by a higher repo",
        out.ids().count()
    );
    out
}

/// Load the repo chain from `COMPOSE_DISK_LIVE_REPO`, which is written
/// lowest-precedence first (`Base:Common`) to match the `consumes` edges baked
/// into the guest's `/etc/pkg/repos.d`. The chain itself runs highest first.
fn load_chain(dirs: &[PathBuf]) -> RepoIndex {
    let repos: Vec<ChainRepo> = dirs
        .iter()
        .rev()
        .map(|d| {
            let name = d
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("repo")
                .to_string();
            let index = load_pinned(d);
            check_pins_agree(d, &name, &index);
            eprintln!("{name}: {} current package(s)", index.ids().count());
            ChainRepo { name, index }
        })
        .collect();
    chain_index(&repos)
}

#[test]
fn build_bootable_disk() {
    let Some(dirs) = repo_dirs() else { return };
    let Some(trust_path) = env_path("COMPOSE_DISK_TRUST_KEY") else {
        eprintln!("skip: set COMPOSE_DISK_TRUST_KEY=/data/keys/stage-dev.pub.hex");
        return;
    };
    let out_dir = env_path("COMPOSE_DISK_OUT").expect("set COMPOSE_DISK_OUT to keep the image");
    let size_gib: u64 = std::env::var("COMPOSE_DISK_SIZE_GIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);

    let repo = load_chain(&dirs);
    let store = MultiStore { dirs: dirs.clone() };
    let trust_hex = std::fs::read_to_string(&trust_path).unwrap();
    let _pk = pkg_sign::decode_pubkey(trust_hex.trim()).expect("decode trust key");

    // --- resolve ------------------------------------------------------------
    let sets = load_sets(&dirs);
    let ids = expand_selection(SELECTION, &sets, &repo);
    eprintln!("selection expands to {} package(s)", ids.len());
    let goals: Vec<Goal> = ids
        .into_iter()
        .map(|id| Goal::Install(PackageSpec::any(id)))
        .collect();
    let closure = Resolver::from_repo(&repo)
        .resolve(&goals)
        .expect("resolve VM closure");
    eprintln!("resolved closure: {} packages", closure.install.len());
    for want in ["pkg", "boot-manager", "linux-kernel-stable"] {
        assert!(
            closure.install.iter().any(|s| s.id.name == want),
            "{want} must be in the closure"
        );
    }
    assert!(
        !closure
            .install
            .iter()
            .any(|s| s.id.name == "linux-kernel-stable" && s.id.subpkg == "data"),
        "the kernel `data` subpkg installs /boot/vmlinuz-*, which the ESP mount \
         shadows and the kernel-package contract forbids"
    );

    // --- materialize --------------------------------------------------------
    std::fs::create_dir_all(&out_dir).unwrap();
    let staging = out_dir.join("rootfs");
    // Extraction is the slow half (minutes). COMPOSE_DISK_REUSE_STAGING keeps
    // an already-materialized tree so the trigger and imaging stages can be
    // iterated on; anything that changes the closure needs a fresh run.
    let reuse = std::env::var_os("COMPOSE_DISK_REUSE_STAGING").is_some() && staging.exists();
    if reuse {
        eprintln!("reusing staged tree at {}", staging.display());
    } else {
        let _ = std::fs::remove_dir_all(&staging);
        std::fs::create_dir_all(&staging).unwrap();

        // The real `pkg install` engine, so the image carries a queryable
        // /var/lib/urlinux manifest and can `pkg upgrade` later.
        let state_root = staging.join("var/lib/urlinux");
        std::fs::create_dir_all(&state_root).unwrap();
        let mut composer =
            FhsComposer::open_at(&state_root, &staging, &repo, &store).expect("open FhsComposer");
        composer.write_files(&closure).expect("buffer closure");
        composer.apply_drops(&closure).expect("apply drops");
        composer.finalize().expect("engine apply: files + manifest");
    }

    // --- factory triggers ---------------------------------------------------
    // compose-fhs skips triggers for an offline tree. Run the full prebake
    // ruleset here and hold it to account: a silently-failed trigger is a
    // broken image (no ld.so.cache, no preset enablement, no depmod).
    let changed = collect_changed(&staging);
    let results = run_prebake_triggers(&staging, &changed);
    report_triggers(&results.results);
    let failed: Vec<&TriggerResult> = results
        .results
        .iter()
        .filter(|r| r.status.is_failure())
        .collect();
    assert!(
        failed.is_empty(),
        "prebake triggers failed: {:?}",
        failed.iter().map(|r| &r.rule_name).collect::<Vec<_>>()
    );

    // --- guest configuration ------------------------------------------------
    let kver = kernel_version(&staging);
    eprintln!("packaged kernel: {kver}");
    write_autologin_drop(&staging);
    set_root_password(&staging);
    bake_dhcp_network(&staging);
    bake_tuf_root(&staging, &dirs);
    bake_boot_config(&staging);
    std::fs::create_dir_all(staging.join("boot")).unwrap();

    validate_triggers(&staging, &kver);
    validate_boot_manager_inputs(&staging, &kver);
    let seeded = seed_boot_entries(&staging, &out_dir);

    // --- assemble the disk --------------------------------------------------
    let layout = GptLayout::new(size_gib * GIB, GptLayout::DEFAULT_ESP_BYTES)
        .expect("disk layout");
    let raw = out_dir.join("disk.raw");
    refuse_to_clobber(&out_dir.join("urlinux.qcow2"));
    compose_disk::create_raw(&raw, &layout).expect("create raw image");
    compose_disk::partition(&raw, &layout).expect("write GPT");
    compose_disk::format_esp(&raw, &layout, ESP_LABEL).expect("format ESP");
    // The directories systemd-boot and boot-manager expect to find; boot-manager
    // writes loader.conf and the per-kernel entries into them at runtime.
    compose_disk::esp_mkdir(&raw, &layout, &["/EFI", "/EFI/BOOT", "/loader", "/loader/entries"])
        .expect("seed ESP directories");
    install_bootloader(&raw, &layout, &staging);
    if seeded {
        copy_boot_to_esp(&raw, &layout, &staging);
        validate_boot_menu(&raw, &layout, &kver);
    }
    compose_disk::build_root_ext4(&raw, &layout, &staging, ROOT_LABEL).expect("build root ext4");
    eprintln!("ESP:\n{}", compose_disk::esp_list(&raw, &layout).unwrap());

    let qcow2 = out_dir.join("urlinux.qcow2");
    compose_disk::to_qcow2(&raw, &qcow2).expect("convert to qcow2");

    // --- transitional direct-boot kernel ------------------------------------
    let vmlinuz = extract_vmlinuz(&staging, &out_dir, &kver);

    eprintln!(
        "\nwrote {} ({} GiB, ESP {} MiB)\n  raw     {}\n  vmlinuz {}\n  cmdline {}",
        qcow2.display(),
        size_gib,
        layout.esp_len() / (1024 * 1024),
        raw.display(),
        vmlinuz.display(),
        cmdline(),
    );
    assert!(qcow2.exists());
}

fn repo_dirs() -> Option<Vec<PathBuf>> {
    let spec = match std::env::var_os("COMPOSE_DISK_LIVE_REPO") {
        Some(v) => v,
        None => {
            eprintln!("skip: set COMPOSE_DISK_LIVE_REPO=/data/repo/Base:/data/repo/Common");
            return None;
        }
    };
    Some(
        spec.to_string_lossy()
            .split(':')
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect(),
    )
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from)
}

/// The `<kver>` the packaged kernel erofs is keyed by -- read from the file
/// name, which is the contract's source of truth (never parsed from a version
/// string).
fn kernel_version(staging: &Path) -> String {
    let dir = staging.join("usr/lib/kernels");
    let mut found = Vec::new();
    for ent in std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("no {} ({e}): is linux-kernel-stable/boot installed?", dir.display()))
        .flatten()
    {
        let name = ent.file_name().to_string_lossy().to_string();
        if let Some(kver) = name.strip_suffix(".erofs") {
            if !kver.ends_with(".devel") {
                found.push(kver.to_string());
            }
        }
    }
    assert_eq!(found.len(), 1, "expected exactly one kernel erofs, got {found:?}");
    found.pop().unwrap()
}

fn report_triggers(results: &[TriggerResult]) {
    eprintln!("\nprebake triggers:");
    for r in results {
        eprintln!("  {:<28} {:?} ({:?})", r.rule_name, r.status, r.duration);
        if r.status.is_failure() {
            eprintln!("    stderr: {}", String::from_utf8_lossy(&r.stderr).trim());
        }
    }
}

/// The outputs a booting image cannot do without. A trigger that "succeeded"
/// but produced nothing is the failure mode this catches.
fn validate_triggers(staging: &Path, kver: &str) {
    let must_exist = [
        staging.join("etc/ld.so.cache"),
        staging.join("usr/lib/modules").join(kver).join("modules.dep"),
    ];
    for path in must_exist {
        assert!(
            path.exists(),
            "prebake trigger produced no {}",
            path.display()
        );
    }
    // systemctl-preset writes enablement symlinks into /etc/systemd/system.
    let wants = staging.join("etc/systemd/system");
    let enabled = std::fs::read_dir(&wants)
        .map(|rd| rd.flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".wants")).count())
        .unwrap_or(0);
    assert!(
        enabled > 0,
        "systemctl-preset enabled nothing under {}",
        wants.display()
    );
}

/// Everything `boot-manager update` reads must be in the image before we boot
/// it -- otherwise the first run in the guest fails on config, not on logic.
fn validate_boot_manager_inputs(staging: &Path, kver: &str) {
    let kernels = staging.join("usr/lib/kernels");
    for path in [
        kernels.join(format!("{kver}.erofs")),
        kernels.join(format!("{kver}.meta")),
        kernels.join("default-stable"),
        staging.join("etc/boot-manager.toml"),
        staging.join("etc/machine-id"),
        staging.join("etc/kernel/cmdline"),
        staging.join("usr/bin/boot-manager"),
    ] {
        assert!(
            path.symlink_metadata().is_ok(),
            "boot-manager input missing: {}",
            path.display()
        );
    }
    let meta = std::fs::read_to_string(kernels.join(format!("{kver}.meta"))).unwrap();
    assert!(meta.contains("type ="), "{kver}.meta has no type: {meta}");
}

/// Every file under `root`, as `/`-rooted paths, for the prebake trigger
/// matcher (rules match FHS paths; the runner roots execution at the staging
/// dir).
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

/// fstab, machine-id, the kernel cmdline and boot-manager's own config: the
/// four files that turn a materialized tree into a system that can take
/// custody of its own boot.
fn bake_boot_config(staging: &Path) {
    let etc = staging.join("etc");
    std::fs::create_dir_all(etc.join("kernel")).unwrap();

    // The root entry matches the kernel's `root=` exactly, so the fstab
    // generator's `-.mount` describes the filesystem already mounted rather
    // than a second name for it.
    std::fs::write(
        etc.join("fstab"),
        format!(
            "PARTUUID={}\t/\text4\tdefaults\t0 1\n\
             LABEL={ESP_LABEL}\t/boot\tvfat\tumask=0077,shortname=winnt\t0 2\n",
            compose_disk::ROOT_PARTUUID
        ),
    )
    .unwrap();

    // boot-manager's default entry token; pinned so entry names are stable.
    std::fs::write(etc.join("machine-id"), format!("{MACHINE_ID}\n")).unwrap();

    // What boot-manager stamps into each BLS entry's `options` line.
    std::fs::write(etc.join("kernel/cmdline"), format!("{}\n", cmdline())).unwrap();

    // tier = "none": no initrd. The kernel has virtio, ext4, vfat and erofs
    // builtin, so it reaches this root without one.
    std::fs::write(
        etc.join("boot-manager.toml"),
        "boot_root = \"/boot\"\n\
         timeout = 5\n\
         extra = 3\n\
         \n\
         [initrd]\n\
         tier = \"none\"\n",
    )
    .unwrap();
}

/// DHCP on any ethernet NIC + enable systemd-networkd, so the guest reaches
/// the host repo over the libvirt NAT net.
fn bake_dhcp_network(staging: &Path) {
    let netdir = staging.join("etc/systemd/network");
    std::fs::create_dir_all(&netdir).unwrap();
    std::fs::write(
        netdir.join("20-dhcp.network"),
        "[Match]\nName=en* eth*\n\n[Network]\nDHCP=yes\n",
    )
    .unwrap();

    for (target, unit) in [
        ("multi-user.target.wants", "systemd-networkd.service"),
        ("sockets.target.wants", "systemd-networkd.socket"),
    ] {
        let dir = staging.join("etc/systemd/system").join(target);
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join(unit);
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(format!("/usr/lib/systemd/system/{unit}"), &link).unwrap();
    }
}

/// Copy each repo's TUF root into the guest at /etc/pkg/<repo>.root.json so it
/// can point one `--tuf-root` per `--repo-url`.
fn bake_tuf_root(staging: &Path, repo_dirs: &[PathBuf]) {
    let dst_dir = staging.join("etc/pkg");
    let repos_d = dst_dir.join("repos.d");
    std::fs::create_dir_all(&repos_d).unwrap();
    // Where the guest reaches this host's repo server. On the libvirt default
    // NAT net the gateway is 192.168.124.1; nginx binds 0.0.0.0:8082.
    let base_url = std::env::var("COMPOSE_DISK_REPO_BASE_URL")
        .unwrap_or_else(|_| "http://192.168.124.1:8082".to_string());

    let mut baked = 0;
    let mut prev: Option<String> = None;
    for (i, d) in repo_dirs.iter().enumerate() {
        let name = d.file_name().and_then(|s| s.to_str()).unwrap_or("repo");
        let lower = name.to_lowercase();
        let src = d.join("metadata/1.root.json");
        let Ok(bytes) = std::fs::read(&src) else {
            eprintln!("warn: TUF root {} unreadable; skipping repo", src.display());
            continue;
        };
        let root_json = format!("/etc/pkg/{lower}.root.json");
        std::fs::write(dst_dir.join(format!("{lower}.root.json")), bytes).unwrap();

        // The chain is a precedence order, not a version comparison: the
        // first repo that pins a name answers for it. COMPOSE_DISK_LIVE_REPO
        // is written lowest-first (Base:Common), which is also the order the
        // consume edges describe, so each repo consumes its predecessor.
        let consumes = match &prev {
            Some(p) => format!("consumes = [\"{p}\"]\n"),
            None => String::new(),
        };
        std::fs::write(
            repos_d.join(format!("{:02}-{lower}.toml", (i + 1) * 10)),
            format!(
                "name = \"{name}\"\n\
                 url = \"{base_url}/{name}\"\n\
                 tuf_root = \"{root_json}\"\n\
                 priority = {}\n\
                 {consumes}",
                (i + 1) * 10
            ),
        )
        .unwrap();
        prev = Some(name.to_string());
        baked += 1;
    }
    if baked == 0 {
        eprintln!("warn: no repos configured; guest `pkg upgrade` will have nothing to talk to");
    } else {
        eprintln!("configured {baked} repos under /etc/pkg/repos.d against {base_url}");
    }
}

/// Serial autologin so the console drops straight to a root shell.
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
fn set_root_password(staging: &Path) {
    let etc = staging.join("etc");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(staging.join("root")).unwrap();

    rewrite_line(&etc.join("passwd"), "root", "root:x:0:0:root:/root:/bin/bash");
    rewrite_line(
        &etc.join("shadow"),
        "root",
        &format!("root:{ROOT_PW_HASH}:20000:0:99999:7:::"),
    );
    if !etc.join("group").exists() {
        std::fs::write(etc.join("group"), "root:x:0:\n").unwrap();
    }
}

/// Replace the `key:`-prefixed line in a colon-delimited db file, or append it.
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

/// Put sd-boot on the ESP at the removable-media fallback path, which UEFI
/// firmware boots with no NVRAM entry to arrange. boot-manager writes the BLS
/// entries sd-boot then reads; it never installs the loader itself (that is
/// the composition's job, per its ownership table).
///
/// Warns rather than fails while the systemd recipe still builds with
/// `-Dbootloader=disabled`: the image is still useful, it just has to be
/// handed a kernel from outside instead of booting itself.
/// The union of every repo's published `metadata/sets.json`, lowest repo
/// first -- the same chain order the client uses.
fn load_sets(dirs: &[PathBuf]) -> pkg_set::MergedSets {
    let chain: Vec<pkg_set::SetsJson> = dirs
        .iter()
        .filter_map(|d| std::fs::read_to_string(d.join("metadata/sets.json")).ok())
        .map(|s| pkg_set::SetsJson::from_json(&s).expect("parse sets.json"))
        .collect();
    assert!(!chain.is_empty(), "no repo in the chain publishes metadata/sets.json");
    pkg_set::MergedSets::union_chain(&chain)
}

/// Subpkg classes a bare name never expands to.
///
/// NOTE: this mirrors `pkg-cli`'s `NON_RUNTIME`, which is the authority. The
/// duplication is deliberate and temporary -- pkg-cli is a binary crate and
/// this is a test, so there is nothing shared to depend on yet. The grammar
/// already lives in pkg-set (`split_package_member`); the runtime-class rule
/// belongs beside it, and this copy should go when it moves.
const NON_RUNTIME: &[&str] = &[
    "debug", "debugsrc", "source", "man", "doc", "info", "lang", "dev", "staticdev", "server",
];

fn is_runtime(subpkg: &str) -> bool {
    !NON_RUNTIME.contains(&subpkg.split('/').next().unwrap_or(subpkg))
}

/// Turn the selection into concrete package ids: `+set` expands through
/// pkg-set, `name/subpkg` is taken as written, and a bare `name` takes every
/// runtime subpkg the repo carries for it.
///
/// Every spec must resolve to at least one package. A selection entry that
/// silently expands to nothing is how this image came to ship without
/// /etc/skel for weeks.
fn expand_selection(
    selection: &[&str],
    sets: &pkg_set::MergedSets,
    repo: &RepoIndex,
) -> Vec<PackageId> {
    let mut out: Vec<PackageId> = Vec::new();
    let mut specs: Vec<String> = Vec::new();
    for spec in selection {
        match pkg_set::set_ref_name(spec) {
            Some(name) => specs.extend(
                sets.expand(name)
                    .unwrap_or_else(|e| panic!("expand +{name}: {e}")),
            ),
            None => specs.push((*spec).to_string()),
        }
    }
    for spec in &specs {
        let (name, subpkg) = pkg_set::split_package_member(spec);
        let present: BTreeSet<&str> = repo
            .ids()
            .filter(|id| id.name == name)
            .map(|id| id.subpkg.as_str())
            .collect();
        assert!(!present.is_empty(), "no package named {name} in the repo chain");
        let chosen: Vec<&str> = match subpkg {
            Some(s) => {
                assert!(
                    present.contains(s),
                    "{name} has no subpackage {s}; it ships {}",
                    present.iter().copied().collect::<Vec<_>>().join(", ")
                );
                vec![s]
            }
            None => present.iter().copied().filter(|s| is_runtime(s)).collect(),
        };
        assert!(
            !chosen.is_empty(),
            "{name} expands to no runtime subpackage (ships {})",
            present.iter().copied().collect::<Vec<_>>().join(", ")
        );
        for s in chosen {
            let id = PackageId::new(name, s);
            if !out.contains(&id) {
                out.push(id);
            }
        }
    }
    out
}

/// Stop before destroying an image someone is using.
///
/// A rebuild is not an update: `create_raw` unlinks the disk and lays down a
/// fresh one, so everything done inside the guest -- an account added, a
/// package installed, a config edited while debugging -- is gone with no
/// warning and no way back. `COMPOSE_DISK_REUSE_STAGING` does not help; it
/// only skips package extraction.
///
/// That is exactly what happened on 2026-08-01: a rebuild run to pick up
/// unrelated fixes silently discarded a guest that had been configured by
/// hand over an afternoon, while its domain was still running.
///
/// So an existing image now has to be given up deliberately. Snapshot it
/// (`virsh snapshot-create-as`), move it aside, or set `COMPOSE_DISK_CLOBBER=1`
/// to say the contents are known to be disposable.
fn refuse_to_clobber(qcow2: &Path) {
    if !qcow2.exists() || std::env::var_os("COMPOSE_DISK_CLOBBER").is_some() {
        return;
    }
    panic!(
        "{} already exists, and rebuilding replaces it wholesale -- every change \
         made inside that guest would be lost.\n\
         \n\
         Keep it:      virsh -c qemu:///system snapshot-create-as urlinux-disk pre-rebuild\n\
         Or move it:   mv {0} {0}.bak\n\
         Or discard:   COMPOSE_DISK_CLOBBER=1 <the same command again>\n\
         \n\
         Shut the domain down first either way; overwriting a disk an active \
         qemu has open corrupts it.",
        qcow2.display()
    );
}

/// Seed the boot menu at compose time, so the image boots itself the *first*
/// time rather than needing a kernel handed to it.
///
/// The gap this closes: sd-boot on the ESP finds entries under
/// `/loader/entries`, and only a running `boot-manager update` writes them --
/// but nothing runs boot-manager at compose time, so a freshly built image had
/// an empty menu and firmware fell through to "no bootable option". Every boot
/// until now was seeded by handing qemu a `-kernel`, which proves the kernel
/// works and proves nothing about the image's own custody of it.
///
/// So run the real `boot-manager update` here, in its `--offline` mode: no
/// running kernel (ensure the keep-set, reap nothing), and the kernel read out
/// of its erofs with `fsck.erofs` instead of loop-mounted, which is what makes
/// it work unprivileged inside our user namespace. It writes into
/// `<staging>/boot`, which [`copy_boot_to_esp`] then mirrors onto the real ESP.
///
/// Returns false, with a warning, when the packaged boot-manager predates
/// `--offline` -- the image is still useful, it just has to be handed a kernel.
/// Any *other* failure is fatal: a silently unseeded menu is exactly the bug
/// being fixed. Same rule `install_bootloader` follows for the missing sd-boot.
fn seed_boot_entries(staging: &Path, out_dir: &Path) -> bool {
    // The packaged binary is what the guest will run, so it is what we run --
    // but it lags this flag until the recipe catches up, hence the override.
    let bin = std::env::var_os("BOOT_MANAGER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| staging.join("usr/bin/boot-manager"));

    // A config of its own: the guest's /etc/boot-manager.toml points boot_root
    // at /boot (correct in the guest, meaningless here), and --offline refuses
    // to fall back to the host's machine-id and cmdline.
    let cfg = out_dir.join("boot-manager.offline.toml");
    std::fs::write(
        &cfg,
        format!(
            "boot_root   = \"{}\"\n\
             entry_token = \"{MACHINE_ID}\"\n\
             cmdline     = \"{}\"\n\
             timeout     = 5\n\
             extra       = 3\n\
             \n\
             [initrd]\n\
             tier = \"none\"\n",
            staging.join("boot").display(),
            cmdline(),
        ),
    )
    .unwrap();

    let out = Command::new(&bin)
        .arg("update")
        .arg("--offline")
        .arg("--usr")
        .arg(staging.join("usr/lib/kernels"))
        .arg("--state")
        .arg(staging.join("var/lib/boot-manager"))
        .arg("--config")
        .arg(&cfg)
        .output();

    let out = match out {
        Ok(o) => o,
        Err(e) => {
            eprintln!("warn: cannot run {} ({e}); boot menu not seeded", bin.display());
            return false;
        }
    };
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        assert!(
            stderr.contains("unknown flag"),
            "boot-manager update --offline failed: {}\n{stderr}",
            out.status
        );
        eprintln!(
            "warn: packaged boot-manager predates --offline; boot menu not seeded, \
             so this image still needs a kernel handed to it"
        );
        return false;
    }
    eprint!("{}", String::from_utf8_lossy(&out.stdout));
    true
}

/// Mirror the seeded `<staging>/boot` onto the real ESP, then clear it.
///
/// Two filesystems, one directory tree: boot-manager wrote to an ordinary
/// directory, and the ESP is a FAT filesystem inside the raw image reachable
/// only through mtools. Clearing the staging copy afterwards matters -- the ESP
/// mounts over `/boot`, so anything left behind is baked into the ext4 root
/// where it is permanently shadowed, unreachable and 16 MiB of it a kernel.
fn copy_boot_to_esp(raw: &Path, layout: &GptLayout, staging: &Path) {
    let boot = staging.join("boot");
    let mut dirs: Vec<String> = Vec::new();
    let mut files: Vec<(PathBuf, String)> = Vec::new();
    walk_boot(&boot, &boot, &mut dirs, &mut files);

    // Parents before children: mtools' mmd does not create intermediates.
    dirs.sort();
    for d in &dirs {
        // /EFI and /loader already exist from the initial seeding.
        let _ = compose_disk::esp_mkdir(raw, layout, &[d.as_str()]);
    }
    files.sort();
    for (src, dest) in &files {
        compose_disk::esp_copy(raw, layout, src, dest)
            .unwrap_or_else(|e| panic!("copy {} to ESP:{dest}: {e}", src.display()));
    }
    eprintln!("seeded ESP with {} boot file(s)", files.len());

    std::fs::remove_dir_all(&boot).unwrap();
    std::fs::create_dir(&boot).unwrap();
}

/// What sd-boot needs to find on the ESP to offer a menu at all: `loader.conf`,
/// one BLS entry, and the kernel that entry's `linux` line points at.
///
/// Asserting on the ESP itself rather than on the staging tree is the point --
/// the staging copy has been cleared by now, and every previous "it boots" was
/// really "qemu was handed a kernel". This is the check that distinguishes the
/// two.
fn validate_boot_menu(raw: &Path, layout: &GptLayout, kver: &str) {
    let listing = compose_disk::esp_list(raw, layout).expect("list ESP");
    for want in [
        "loader.conf".to_string(),
        format!("{MACHINE_ID}-{kver}.conf"),
        // mdir renders the kernel copy in 8.3 form; the directory it sits in is
        // the stable thing to look for.
        kver.to_string(),
    ] {
        assert!(
            listing.contains(&want),
            "the seeded ESP has no {want}; sd-boot would find no entry to boot:\n{listing}"
        );
    }
}

fn walk_boot(root: &Path, dir: &Path, dirs: &mut Vec<String>, files: &mut Vec<(PathBuf, String)>) {
    for ent in std::fs::read_dir(dir).unwrap().flatten() {
        let path = ent.path();
        let rel = format!("/{}", path.strip_prefix(root).unwrap().display());
        if ent.file_type().unwrap().is_dir() {
            dirs.push(rel);
            walk_boot(root, &path, dirs, files);
        } else {
            files.push((path, rel));
        }
    }
}

fn install_bootloader(raw: &Path, layout: &GptLayout, staging: &Path) {
    let src = staging.join("usr/lib/systemd/boot/efi/systemd-bootx64.efi");
    if !src.exists() {
        eprintln!(
            "warn: no {} -- the ESP has no bootloader, so the VM needs a kernel \
             handed to it (systemd is still built with -Dbootloader=disabled)",
            src.display()
        );
        return;
    }
    compose_disk::esp_copy(raw, layout, &src, "/EFI/BOOT/BOOTX64.EFI").expect("install sd-boot");
    eprintln!("installed sd-boot at ESP:/EFI/BOOT/BOOTX64.EFI");
}

/// Pull `/vmlinuz` out of the packaged kernel erofs for the transitional
/// direct-kernel boot. Sourcing it from the image (rather than a host copy)
/// means the interim boot still runs exactly the kernel the package ships.
fn extract_vmlinuz(staging: &Path, out_dir: &Path, kver: &str) -> PathBuf {
    let image = staging.join("usr/lib/kernels").join(format!("{kver}.erofs"));
    let boot = out_dir.join("boot");
    std::fs::create_dir_all(&boot).unwrap();
    let dest = boot.join(format!("vmlinuz-{kver}"));

    // With --path naming a single file, --extract is the output *file*, not a
    // directory to unpack into.
    let out = Command::new("fsck.erofs")
        .arg(format!("--extract={}", dest.display()))
        .arg("--path=/vmlinuz")
        .arg("--overwrite")
        .arg("--no-preserve-owner")
        .arg(&image)
        .output()
        .expect("run fsck.erofs (erofs-utils)");
    assert!(
        out.status.success(),
        "fsck.erofs --extract failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        dest.exists(),
        "fsck.erofs extracted no {}",
        dest.display()
    );
    // libvirt's qemu runs as a different user; the direct-boot kernel must be
    // world-readable for it.
    let _ = Command::new("chmod").arg("0644").arg(&dest).status();
    dest
}
