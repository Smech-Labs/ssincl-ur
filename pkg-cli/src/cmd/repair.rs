use pkg_format::Manifest;

use crate::cli::RepairArgs;
use crate::cmd::{Ctx, Error};
use crate::common::payload_store_for;
use crate::common::subpkg::expand_installed;
use crate::common::verbose;

use super::verify::check;

/// One drifted subpkg: its `name/subpkg`, manifest, and the paths that failed
/// verification (drove the re-lay).
struct Drifted {
    label: String,
    manifest: Manifest,
    failing: Vec<String>,
}

pub fn run(ctx: &Ctx, args: RepairArgs) -> Result<(), Error> {
    let state = pkg_state::open(&ctx.state_root).map_err(|e| Error::State(e.to_string()))?;
    let installed = crate::common::subpkg::installed_ids(&state);
    let wanted = expand_installed(&installed, &args.name).map_err(Error::Repair)?;

    let mut drifted = Vec::new();
    let p = verbose::phase(format!("scan {} subpkg(s) for drift", wanted.len()));
    for (id, m) in state.list() {
        if !wanted.iter().any(|w| w.name == id.name && w.subpkg == id.subpkg) {
            continue;
        }
        let mut failing: Vec<String> = Vec::new();
        for l in m.files.iter().map(|f| check(&args.root, f)).filter(|l| !l.ok) {
            if l.io {
                eprintln!("warning: cannot read {}; not repaired", l.path);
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

    if drifted.is_empty() {
        if ctx.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "ok": true, "repaired": [], "restored": 0,
                }))
                .unwrap()
            );
        } else {
            println!("{} verifies clean; nothing to repair", args.name);
        }
        return Ok(());
    }

    if args.dry_run {
        report(ctx, &drifted, true);
        return Ok(());
    }

    use crate::common::confirm;
    confirm::gate(ctx, confirm::Op::Repair, false, true)?;
    // After the prompt, so an idle prompt never holds up an apply.
    let _rootfs = lock_rootfs(&args.root)?;
    unchanged_since_scan(&ctx.state_root, &drifted)?;

    // Re-lay the whole payload of each drifted subpkg: extract_to verifies every
    // file's sha against the manifest before atomically renaming it into place,
    // so a successful extract leaves every file matching the manifest -- the
    // drifted ones restored, the clean ones rewritten identically.
    let store = payload_store_for(ctx)?;
    let mut restored = 0usize;
    let p = verbose::phase(format!("restore {} subpkg(s)", drifted.len()));
    for d in &drifted {
        verbose::log(2, format!("restore {}: {} drifted file(s)", d.label, d.failing.len()));
        let reader = store.open(&d.manifest.payload.sha256).map_err(|e| {
            Error::Repair(format!("{}: fetch payload {}: {e}", d.label, d.manifest.payload.sha256))
        })?;
        pkg_payload::open(reader, &d.manifest)
            .extract_to(&args.root)
            .map_err(|e| Error::Repair(format!("{}: restore: {e}", d.label)))?;
        // Re-verify the previously-failing files: extract_to already hashes on
        // write, so a survivor here means a read-only or otherwise unwritable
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

    report(ctx, &drifted, false);
    Ok(())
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
    let state = pkg_state::open_readonly(state_root).map_err(|e| Error::State(e.to_string()))?;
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
fn report(ctx: &Ctx, drifted: &[Drifted], dry_run: bool) {
    let total: usize = drifted.iter().map(|d| d.failing.len()).sum();
    if ctx.json {
        let repaired: Vec<_> = drifted
            .iter()
            .map(|d| serde_json::json!({ "package": d.label, "files": d.failing }))
            .collect();
        let v = if dry_run {
            serde_json::json!({
                "ok": true, "dry_run": true, "would_restore": total, "repaired": repaired,
            })
        } else {
            serde_json::json!({ "ok": true, "restored": total, "repaired": repaired })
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
