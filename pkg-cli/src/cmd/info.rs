use std::path::Path;

use pkg_format::Manifest;

use crate::cli::InfoArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{current_repo, refuse_ambiguous, repo};

pub fn run(ctx: &Ctx, args: InfoArgs) -> Result<(), Error> {
    let m = resolve_manifest(ctx, &args.target)?;
    crate::common::verbose::log(
        1,
        format!("info {}/{}: {} file(s)", m.package.name, m.package.subpkg, m.files.len()),
    );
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
    // Heads, not the whole chain at Full. `info` renders ONE manifest, and
    // Facet::Full declines the published one-target resolve index -- so
    // asking for it here walked every pkg-meta in the chain, one GET each, to
    // print a handful of fields about a single package.
    //
    // Only `files.len()` below actually needs a whole manifest; everything
    // else is in the head. So select from heads and fetch that one manifest
    // whole, which is what `compose` does with its closure.
    let cr = current_repo(ctx, repo::Facet::Resolve)?;
    // info renders one manifest, so a bare name has to land on exactly one
    // runtime subpkg. When several qualify, name them rather than pick one.
    let ids = crate::common::subpkg::expand_repo(&cr.index, target, &crate::common::repo_labels(ctx), &[])
        .map_err(|e| {
        // The target doubles as a path, so a typo'd filename lands here too.
        Error::InvalidArg(format!("{e} (and {target:?} is not an existing file)"))
    })?;
    let id = match ids.as_slice() {
        [only] => only.clone(),
        several => {
            return Err(Error::InvalidArg(format!(
                "{target} is {} runtime subpackages; name one ({})",
                several.len(),
                several.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ")
            )));
        }
    };
    let (name, subpkg) = (id.name.clone(), id.subpkg.clone());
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
    whole_manifest(ctx, &cr.index, pick)
}

/// The head's whole manifest, through the same cached path `install` uses.
///
/// A resolve-facet head carries only the file entries resolution reads, so
/// the `files:` count would be an undercount rather than an answer. Refuses
/// rather than printing a wrong number if no configured repo can produce it.
fn whole_manifest(
    ctx: &Ctx,
    heads: &pkg_resolve::RepoIndex,
    head: &Manifest,
) -> Result<Manifest, Error> {
    use pkg_install::ManifestSource;
    let src = crate::common::full_manifests::FullManifests::new(ctx, heads)?;
    let selected = pkg_resolve::Selected::from_manifest(head);
    match src.full(&selected) {
        Some(m) => Ok(m.into_owned()),
        None => Err(Error::InvalidArg(format!(
            "no whole manifest for {}/{} {}-{} in any configured repo",
            head.package.name,
            head.package.subpkg,
            head.package.version,
            head.package.release
        ))),
    }
}
