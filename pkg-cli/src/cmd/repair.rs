use std::path::Path;

use pkg_format::Manifest;

use crate::cli::RepairArgs;
use crate::cmd::{Ctx, Error};
use crate::common::payload_store_for;
use crate::common::subpkg::expand_installed;
use crate::common::verbose;

use super::verify::{check, rooted};

/// One drifted subpkg: its `name/subpkg`, manifest, and the paths that failed
/// verification (the ones laid back).
struct Drifted {
    label: String,
    manifest: Manifest,
    failing: Vec<String>,
}

pub fn run(ctx: &Ctx, args: RepairArgs) -> Result<(), Error> {
    let state = pkg_state::open(&ctx.state_root).map_err(Error::from)?;
    let installed = crate::common::subpkg::installed_ids(&state);
    let wanted = expand_installed(&installed, &args.name).map_err(Error::Repair)?;

    let mut drifted = Vec::new();
    let mut kept: Vec<String> = Vec::new();
    let p = verbose::phase(format!("scan {} subpkg(s) for drift", wanted.len()));
    for (id, m) in state.list() {
        if !wanted.iter().any(|w| w.name == id.name && w.subpkg == id.subpkg) {
            continue;
        }
        let mut failing: Vec<String> = Vec::new();
        for f in &m.files {
            let l = check(&args.root, f);
            if l.ok {
                continue;
            }
            if l.io {
                eprintln!("warning: cannot read {}; not repaired", l.path);
            } else if l.kept {
                kept.push(l.path);
            } else {
                failing.push(l.path);
            }
        }
        for f in &failing {
            verbose::log(3, format!("drifted {}/{}: {f}", id.name, id.subpkg));
        }
        if !failing.is_empty() {
            verbose::log(
                2,
                format!("{}/{}: {} drifted file(s)", id.name, id.subpkg, failing.len()),
            );
            drifted.push(Drifted {
                label: format!("{}/{}", id.name, id.subpkg),
                manifest: m.clone(),
                failing,
            });
        }
    }
    p.done_with(format!(
        "{} subpkg(s) drifted, {} file(s)",
        drifted.len(),
        drifted.iter().map(|d| d.failing.len()).sum::<usize>()
    ));
    for p in &kept {
        eprintln!("warning: {p} is edited and differs from the package; it is kept");
    }

    if drifted.is_empty() {
        if ctx.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true, "repaired": [], "restored": 0, "kept": kept,
                }))
                .unwrap()
            );
        } else {
            println!("{} verifies clean; nothing to repair", args.name);
        }
        return Ok(());
    }

    if args.dry_run {
        report(ctx, &drifted, &kept, true);
        return Ok(());
    }

    use crate::common::confirm;
    confirm::gate(ctx, confirm::Op::Repair, false, true)?;
    // After the prompt, so an idle prompt never holds up an apply.
    let _rootfs = lock_rootfs(&args.root)?;
    unchanged_since_scan(&ctx.state_root, &drifted)?;

    // Extract each drifted subpkg into staging, which verifies every file's
    // sha against the manifest, then lay only the failing paths from there.
    // Re-laying the whole payload would also overwrite the kept configs.
    let store = payload_store_for(ctx)?;
    let staging = args.root.join(".pkg-repair-staging");
    let _staging_guard = StagingGuard(staging.clone());
    let mut restored = 0usize;
    let p = verbose::phase(format!("restore {} subpkg(s)", drifted.len()));
    for d in &drifted {
        verbose::log(2, format!("restore {}: {} drifted file(s)", d.label, d.failing.len()));
        let reader = store.open(&d.manifest.payload.sha256).map_err(|e| {
            Error::Repair(format!("{}: fetch payload {}: {e}", d.label, d.manifest.payload.sha256))
        })?;
        let fresh = |e: std::io::Error| Error::Repair(format!("{}: staging: {e}", d.label));
        match std::fs::remove_dir_all(&staging) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(fresh(e)),
            _ => {}
        }
        pkg_payload::open(reader, &d.manifest)
            .extract_to_with(&staging, pkg_payload::Fsync::Skip)
            .map_err(|e| Error::Repair(format!("{}: restore: {e}", d.label)))?;
        // Sorted, so a missing directory is laid before what goes in it.
        let mut failing = d.failing.clone();
        failing.sort();
        for path in &failing {
            lay(&staging, &args.root, path)
                .map_err(|e| Error::Repair(format!("{}: restore {path}: {e}", d.label)))?;
        }
        // Re-verify the previously-failing files: extract_to already hashed
        // them, so a survivor here means a read-only or otherwise unwritable
        // path, which must surface rather than be reported repaired.
        let still: Vec<String> = d
            .manifest
            .files
            .iter()
            .filter(|f| d.failing.iter().any(|p| p == f.path()))
            .map(|f| check(&args.root, f))
            .filter(|l| !l.ok)
            .map(|l| l.path.clone())
            .collect();
        if !still.is_empty() {
            return Err(Error::Repair(format!(
                "{}: {} file(s) still failing after restore ({})",
                d.label,
                still.len(),
                still.join(", ")
            )));
        }
        restored += d.failing.len();
    }
    p.done_with(format!("{restored} file(s) restored"));

    report(ctx, &drifted, &kept, false);
    Ok(())
}

/// Lay one manifest path from the extracted `staging` tree over `root`. A
/// file or symlink is written beside its destination and renamed over it, so
/// it never shows half-written, and the copy works across a mount boundary.
/// Every directory on the way is opened from its parent without following a
/// symlink: a parent the manifest does not declare may have been swapped for
/// one, and the writes go through those descriptors, not paths.
fn lay(staging: &Path, root: &Path, path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, symlinkat, unlinkat};
    let src = rooted(staging, path);
    let md = std::fs::symlink_metadata(&src)?;
    let mut mode = md.permissions().mode() & 0o7777;
    let rel = Path::new(path.trim_start_matches('/'));
    let names: Vec<&std::ffi::OsStr> = rel
        .components()
        .map(|c| match c {
            std::path::Component::Normal(n) => Ok(n),
            _ => Err(std::io::Error::other("not a plain path")),
        })
        .collect::<std::io::Result<_>>()?;
    let Some((last, parents)) = names.split_last() else {
        return Err(std::io::Error::other("no parent directory"));
    };
    let mut dir = std::fs::File::from(openat(rustix::fs::CWD, root, OFlags::DIRECTORY | OFlags::RDONLY, Mode::empty())?);
    for name in parents {
        dir = open_dir_beneath(&dir, name)?;
    }

    if md.is_dir() {
        let fd = match open_dir_beneath(&dir, last) {
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) => {
                return Err(std::io::Error::other("not a directory; replace it by hand"));
            }
            other => other?,
        };
        // chown clears the set-id bits, so it comes first.
        if std::os::unix::fs::fchown(&fd, Some(md.uid()), Some(md.gid())).is_err() {
            mode &= !0o6000;
        }
        return fd.set_permissions(std::fs::Permissions::from_mode(mode));
    }

    let tmp = format!(".pkg-repair.{}.tmp", last.to_string_lossy());
    let _ = unlinkat(&dir, tmp.as_str(), AtFlags::empty());
    let written = if md.file_type().is_symlink() {
        symlinkat(std::fs::read_link(&src)?, &dir, tmp.as_str()).map_err(std::io::Error::from)
    } else {
        (|| {
            // O_EXCL: a symlink planted at the tmp name after the unlink above
            // is refused, not written through.
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let mut to = std::fs::File::from(openat(&dir, tmp.as_str(), flags, Mode::from_raw_mode(0o600))?);
            std::io::copy(&mut std::fs::File::open(&src)?, &mut to)?;
            if std::os::unix::fs::fchown(&to, Some(md.uid()), Some(md.gid())).is_err() {
                mode &= !0o6000;
            }
            to.set_permissions(std::fs::Permissions::from_mode(mode))?;
            to.sync_all()
        })()
    };
    if let Err(e) = written.and_then(|()| renameat(&dir, tmp.as_str(), &dir, *last).map_err(std::io::Error::from)) {
        let _ = unlinkat(&dir, tmp.as_str(), AtFlags::empty());
        return Err(e);
    }
    Ok(())
}

/// Open directory `name` in `dir` without following a symlink, creating it
/// 0755 when missing (an undeclared parent gets no later chmod).
fn open_dir_beneath(dir: &std::fs::File, name: &std::ffi::OsStr) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::PermissionsExt;
    use rustix::fs::{Mode, OFlags, mkdirat, openat};
    let flags = OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::CLOEXEC;
    match openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => Ok(fd.into()),
        Err(rustix::io::Errno::NOENT) => {
            let created = match mkdirat(dir, name, Mode::from_raw_mode(0o755)) {
                Ok(()) => true,
                Err(rustix::io::Errno::EXIST) => false,
                Err(e) => return Err(e.into()),
            };
            let made = std::fs::File::from(openat(dir, name, flags, Mode::empty())?);
            if created {
                made.set_permissions(std::fs::Permissions::from_mode(0o755))?;
            }
            Ok(made)
        }
        Err(e) => Err(e.into()),
    }
}

/// Removes the staging tree on drop, so an early return leaves nothing behind.
struct StagingGuard(std::path::PathBuf);

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The exclusive flock on the rootfs directory that pkg-install takes around
/// every apply; holding it keeps a re-lay from landing over a concurrent one.
fn lock_rootfs(root: &std::path::Path) -> Result<std::fs::File, Error> {
    let at = |e: std::io::Error| Error::Repair(format!("lock {}: {e}", root.display()));
    let dir = std::fs::File::open(root).map_err(at)?;
    rustix::fs::flock(&dir, rustix::fs::FlockOperation::LockExclusive).map_err(|e| at(e.into()))?;
    Ok(dir)
}

/// Refuse when a transaction replaced a drifted subpkg between the scan and
/// the lock: its old payload laid over the new build would be the drift.
fn unchanged_since_scan(state_root: &std::path::Path, drifted: &[Drifted]) -> Result<(), Error> {
    let state = pkg_state::open_readonly(state_root).map_err(Error::from)?;
    for d in drifted {
        let (name, subpkg) = (&d.manifest.package.name, &d.manifest.package.subpkg);
        let same = state.list().any(|(id, m)| {
            &id.name == name
                && &id.subpkg == subpkg
                && m.payload.sha256 == d.manifest.payload.sha256
        });
        if !same {
            return Err(Error::Repair(format!(
                "{}: changed by another transaction since the scan; nothing restored, re-run",
                d.label
            )));
        }
    }
    Ok(())
}

/// What was restored, or under `--dry-run` what would be.
fn report(ctx: &Ctx, drifted: &[Drifted], kept: &[String], dry_run: bool) {
    let total: usize = drifted.iter().map(|d| d.failing.len()).sum();
    if ctx.json {
        let repaired: Vec<_> = drifted
            .iter()
            .map(|d| serde_json::json!({ "package": d.label, "files": d.failing }))
            .collect();
        let v = if dry_run {
            serde_json::json!({
                "ok": true, "dry_run": true, "would_restore": total, "repaired": repaired,
                "kept": kept,
            })
        } else {
            serde_json::json!({ "ok": true, "restored": total, "repaired": repaired, "kept": kept })
        };
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return;
    }
    let verb = if dry_run { "would restore" } else { "restored" };
    for d in drifted {
        println!("{}: {verb} {} file(s)", d.label, d.failing.len());
        for p in &d.failing {
            println!("  {p}");
        }
    }
    if dry_run {
        println!("would repair {total} file(s) (dry run; nothing written)");
    } else {
        println!("repaired {total} file(s)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trees() -> (tempfile::TempDir, tempfile::TempDir) {
        let (staging, root) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        std::fs::create_dir_all(staging.path().join("d")).unwrap();
        std::fs::set_permissions(staging.path().join("d"), std::os::unix::fs::PermissionsExt::from_mode(0o750)).unwrap();
        std::fs::write(staging.path().join("d/f"), b"x").unwrap();
        (staging, root)
    }

    /// T2 (review 2026-10-27): a file where a directory belongs is refused,
    /// not replaced.
    #[test]
    fn a_file_in_place_of_a_directory_is_left_for_a_human() {
        let (staging, root) = trees();
        std::fs::write(root.path().join("d"), b"mine").unwrap();
        let e = lay(staging.path(), root.path(), "/d").unwrap_err();
        assert!(e.to_string().contains("not a directory"), "{e}");
        assert_eq!(std::fs::read(root.path().join("d")).unwrap(), b"mine");
    }

    #[test]
    fn a_drifted_directory_mode_is_reset() {
        use std::os::unix::fs::PermissionsExt;
        let (staging, root) = trees();
        std::fs::create_dir(root.path().join("d")).unwrap();
        std::fs::set_permissions(root.path().join("d"), std::fs::Permissions::from_mode(0o700)).unwrap();
        lay(staging.path(), root.path(), "/d").unwrap();
        assert_eq!(std::fs::metadata(root.path().join("d")).unwrap().permissions().mode() & 0o7777, 0o750);
    }

    /// A rename that fails (a directory where the file belongs) leaves no
    /// tmp file beside it.
    #[test]
    fn a_failed_rename_leaves_no_tmp_behind() {
        let (staging, root) = trees();
        std::fs::create_dir_all(root.path().join("d/f/inside")).unwrap();
        assert!(lay(staging.path(), root.path(), "/d/f").is_err());
        let names: Vec<_> = std::fs::read_dir(root.path().join("d")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["f"]);
    }

    #[test]
    fn a_path_with_no_name_is_refused() {
        let (staging, root) = trees();
        assert!(lay(staging.path(), root.path(), "/").is_err());
        assert!(lay(staging.path(), root.path(), "/d/../d/f").is_err());
    }

    fn manifest(sha: &str) -> Manifest {
        use pkg_format::*;
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: "foo".into(),
                subpkg: "bin".into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: sha.repeat(32), size: 0 },
            deps: Deps::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License { spdx: "MIT".into(), files: Vec::new() },
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn drifted(m: Manifest) -> Drifted {
        Drifted { label: "foo/bin".into(), manifest: m, failing: vec!["/usr/bin/foo".into()] }
    }

    #[test]
    fn a_subpkg_replaced_after_the_scan_is_not_relaid() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = pkg_state::open(tmp.path()).unwrap();
        let mut tx = state.begin_transaction().unwrap();
        tx.add(manifest("bb")).unwrap();
        tx.commit().unwrap();
        drop(state);

        assert!(unchanged_since_scan(tmp.path(), &[drifted(manifest("bb"))]).is_ok());
        let e = unchanged_since_scan(tmp.path(), &[drifted(manifest("aa"))]).unwrap_err();
        assert!(e.to_string().contains("changed by another transaction"), "{e}");
    }

    #[test]
    fn the_rootfs_lock_is_the_one_an_apply_takes() {
        let tmp = tempfile::tempdir().unwrap();
        let _held = lock_rootfs(tmp.path()).unwrap();
        let other = std::fs::File::open(tmp.path()).unwrap();
        let busy = rustix::fs::flock(&other, rustix::fs::FlockOperation::NonBlockingLockExclusive);
        assert!(busy.is_err(), "a second exclusive flock on the rootfs dir must wait");
    }
}
