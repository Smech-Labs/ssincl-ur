use std::path::Path;

use pkg_format::Manifest;

use crate::cli::InfoArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{current_repo, refuse_ambiguous, repo};

pub fn run(ctx: &Ctx, args: InfoArgs) -> Result<(), Error> {
    let m = resolve_manifest(ctx, &args.target)?;
    if ctx.json {
        let v = serde_json::json!({
            "ok": true,
            "name":    m.package.name,
            "subpkg":  m.package.subpkg,
            "version": m.package.version,
            "release": m.package.release,
            "arch":    m.package.arch,
            "payload": {
                "algorithm": m.payload.algorithm,
                "sha256":    m.payload.sha256,
                "size":      m.payload.size,
            },
            "license":     m.license.spdx,
            "file_count":  m.files.len(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    println!(
        "{}/{} {}-{} {}",
        m.package.name, m.package.subpkg, m.package.version, m.package.release, m.package.arch
    );
    println!("payload:  {} ({} bytes, {})", m.payload.sha256, m.payload.size, m.payload.algorithm);
    println!("license:  {}", m.license.spdx);
    println!("files:    {}", m.files.len());
    Ok(())
}

/// Resolve `target` to a manifest. If the string names an existing
/// file, parse it directly. Otherwise treat it as a `name` or
/// `name/subpkg` spec and look up its current build from the configured
/// repo -- the named pointer (`metadata/targets.json` / TUF current set),
/// never a max over the on-disk tree. A pointerless repo holding the name
/// at several N-V-Rs refuses loudly rather than guessing.
fn resolve_manifest(ctx: &Ctx, target: &str) -> Result<Manifest, Error> {
    let as_path = Path::new(target);
    if as_path.is_file() {
        return repo::read_manifest(as_path);
    }
    let (name, subpkg) = match target.split_once('/') {
        Some((n, s)) => (n.to_string(), s.to_string()),
        None => (target.to_string(), "bin".to_string()),
    };
    let cr = current_repo(ctx)?;
    let id = pkg_resolve::PackageId::new(name.clone(), subpkg.clone());
    refuse_ambiguous(&cr, &id)?;
    let candidates = cr.index.candidates(&id);
    if candidates.is_empty() {
        return Err(Error::InvalidArg(format!(
            "no package {name}/{subpkg} in repo (and {target:?} is not an existing file)"
        )));
    }
    // The index is current-only (one N-V-R per id), so this picks that
    // single build; the canonical comparator only matters for a
    // multi-installable id whose current set names several builds.
    let pick = candidates
        .iter()
        .max_by(|a, b| {
            pkg_resolve::cmp_nvr(
                &a.package.version,
                a.package.release.into(),
                &b.package.version,
                b.package.release.into(),
            )
        })
        .expect("non-empty checked above");
    Ok(pick.clone())
}
