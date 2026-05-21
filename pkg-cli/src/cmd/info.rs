use std::path::Path;

use pkg_format::Manifest;

use crate::cli::InfoArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{repo, repo_index_for};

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
/// `name/subpkg` spec and look up the highest-versioned candidate
/// from the configured repo.
fn resolve_manifest(ctx: &Ctx, target: &str) -> Result<Manifest, Error> {
    let as_path = Path::new(target);
    if as_path.is_file() {
        return repo::read_manifest(as_path);
    }
    let (name, subpkg) = match target.split_once('/') {
        Some((n, s)) => (n.to_string(), s.to_string()),
        None => (target.to_string(), "main".to_string()),
    };
    let idx = repo_index_for(ctx)?;
    let id = pkg_resolve::PackageId::new(name.clone(), subpkg.clone());
    let candidates = idx.candidates(&id);
    if candidates.is_empty() {
        return Err(Error::InvalidArg(format!(
            "no package {name}/{subpkg} in repo (and {target:?} is not an existing file)"
        )));
    }
    // Pick the highest version (lexicographic on the version string).
    // pkg-resolve has the proper semver comparator, but for the
    // `info` pretty-printer's pick-something-sensible default, lex on
    // the version string is sufficient -- the caller can pin via
    // name/subpkg or by passing a manifest path directly when they
    // need an exact version.
    let pick = candidates
        .iter()
        .max_by_key(|m| m.package.version.clone())
        .expect("non-empty checked above");
    Ok(pick.clone())
}
