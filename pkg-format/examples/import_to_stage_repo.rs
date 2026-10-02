//! Import a flat `<name>-<version>-<release>.<arch>.{manifest,tar.zst}`
//! directory (the layout bootstrap-assets/out/ produces) into a
//! stage repo's content-addressed + name-addressed layout:
//!
//!   <repo>/data/<sha[0:2]>/<sha[2:4]>/<sha>
//!   <repo>/pkgs/<name>/<subpkg>/<version>/<release>/<arch>/pkg-meta
//!
//! Usage:
//!   cargo run --example import_to_stage_repo -p pkg-format \
//!     -- <src-dir> <stage-repo-root> [--hardlink]
//!
//! With `--hardlink`, payloads are linked rather than copied -- safe
//! when src and dst share a filesystem and saves a couple hundred MB
//! of disk on the fc43-derived stage0 set.
//!
//! Payloads are content-addressed, so the path is idempotent (same
//! bytes -> same path) and an existing blob is left as-is. pkg-meta
//! is name-addressed against an identity tuple; when an entry already
//! exists at the same (name, subpkg, version, release, arch) it is
//! overwritten iff the incoming manifest differs byte-for-byte --
//! a rebuilt payload at the same NVRA (e.g. a stage0 fixup that
//! changed the payload sha) re-pins the entry, while a byte-identical
//! re-import is a no-op. The orphaned prior payload blob is left for
//! the repo GC to reap.

use std::ffi::OsStr;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(src), Some(dst)) = (args.next().map(PathBuf::from), args.next().map(PathBuf::from))
    else {
        eprintln!("usage: import_to_stage_repo <src-dir> <stage-repo-root> [--hardlink]");
        return ExitCode::from(2);
    };
    let hardlink = args.any(|a| a == "--hardlink");

    if !src.is_dir() {
        eprintln!("not a directory: {}", src.display());
        return ExitCode::FAILURE;
    }
    let data_dir = dst.join("data");
    let pkgs_dir = dst.join("pkgs");
    if let Err(e) = fs::create_dir_all(&data_dir).and_then(|()| fs::create_dir_all(&pkgs_dir)) {
        eprintln!("mkdir {dst:?}: {e}");
        return ExitCode::FAILURE;
    }

    let mut entries: Vec<PathBuf> = match fs::read_dir(&src) {
        Ok(rd) => rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension() == Some(OsStr::new("manifest")))
            .collect(),
        Err(e) => {
            eprintln!("read_dir {src:?}: {e}");
            return ExitCode::FAILURE;
        }
    };
    entries.sort();

    let mut imported = 0;
    let mut skipped_existing = 0;
    let mut updated = 0;
    let mut errors: Vec<String> = Vec::new();

    for manifest_path in &entries {
        let name = manifest_path.file_name().unwrap().to_string_lossy().to_string();
        let bytes = match fs::read(manifest_path) {
            Ok(b) => b,
            Err(e) => {
                errors.push(format!("{name}: read: {e}"));
                continue;
            }
        };
        let m = match pkg_format::parse(&bytes) {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!("{name}: parse: {e}"));
                continue;
            }
        };

        let stem = manifest_path.file_stem().unwrap().to_string_lossy().to_string();
        let payload_src = manifest_path.with_file_name(format!("{stem}.tar.zst"));
        if !payload_src.is_file() {
            errors.push(format!("{name}: payload {} missing", payload_src.display()));
            continue;
        }

        let payload_dst = match repo_layout::data_path(&dst, &m.payload.sha256) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("{name}: {e}"));
                continue;
            }
        };
        let pkg_meta_dst = match repo_layout::pkgs_path(
            &dst,
            &m.package.name,
            &m.package.subpkg,
            &m.package.version,
            u64::from(m.package.release),
            &m.package.arch,
        ) {
            Ok(p) => p,
            Err(e) => {
                errors.push(format!("{name}: {e}"));
                continue;
            }
        };

        if let Err(e) = fs::create_dir_all(payload_dst.parent().unwrap()) {
            errors.push(format!("{name}: mkdir data shard: {e}"));
            continue;
        }
        if let Err(e) = fs::create_dir_all(pkg_meta_dst.parent().unwrap()) {
            errors.push(format!("{name}: mkdir pkgs/...: {e}"));
            continue;
        }

        // Payload: skip if a same-sha file already exists (idempotent).
        if !payload_dst.is_file() {
            let res = if hardlink {
                fs::hard_link(&payload_src, &payload_dst).or_else(|_| {
                    // Cross-fs or hardlink unsupported -- fall back to copy.
                    fs::copy(&payload_src, &payload_dst).map(|_| ())
                })
            } else {
                fs::copy(&payload_src, &payload_dst).map(|_| ())
            };
            if let Err(e) = res {
                errors.push(format!("{name}: place payload {payload_dst:?}: {e}"));
                continue;
            }
        }

        // pkg-meta: write if absent, overwrite if the incoming
        // manifest differs (rebuilt payload at the same NVRA), skip
        // if byte-identical (idempotent re-import).
        let existing = if pkg_meta_dst.is_file() {
            match fs::read(&pkg_meta_dst) {
                Ok(b) => Some(b),
                Err(e) => {
                    errors.push(format!("{name}: read existing pkg-meta {pkg_meta_dst:?}: {e}"));
                    continue;
                }
            }
        } else {
            None
        };
        if existing.as_ref() == Some(&bytes) {
            skipped_existing += 1;
        } else {
            if let Err(e) = fs::write(&pkg_meta_dst, &bytes) {
                errors.push(format!("{name}: write pkg-meta {pkg_meta_dst:?}: {e}"));
                continue;
            }
            if existing.is_some() {
                updated += 1;
            }
        }

        imported += 1;
    }

    println!("manifests found:           {}", entries.len());
    println!("imported (or already there): {imported}");
    println!("pkg-meta unchanged:        {skipped_existing}");
    println!("pkg-meta overwritten:      {updated}");
    println!("errors:                    {}", errors.len());
    for e in errors.iter().take(20) {
        println!("  {e}");
    }
    if errors.len() > 20 {
        println!("  ... ({} more)", errors.len() - 20);
    }
    if errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
