use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Read};
use std::path::Path;

use pkg_resolve::{Goal, Resolver};
use pkg_tar::{Closure, Sha256, TufSnapshot};
use repo_layout::PkgsTarget;

use crate::cli::{BundleCreateArgs, BundleInstallArgs};
use crate::cmd::{Ctx, Error};
use crate::common::sets::expand_set_specs;
use crate::common::subpkg::expand_goals;
use crate::common::verbose;

pub fn create(ctx: &Ctx, args: BundleCreateArgs) -> Result<(), Error> {
    // Current-only, not the full-history walk. A bundle is an offline
    // artifact someone unpacks and then updates, so it must carry the set the
    // pointer names -- the walk also sees every superseded subpkg still in the
    // store, and bundling those ships corpses that the first update removes.
    // BundleCreateArgs has no version-pinning flag, so nothing here wants
    // history.
    // Read first, so a wrong --tuf-dir fails before a whole chain resolve.
    let snapshot = read_tuf(&args.tuf_dir)?;
    let roots = if args.closure.is_empty() {
        repo_roots(&snapshot.targets, &args.tuf_dir)?
    } else {
        Vec::new()
    };
    let specs: Vec<String> = if args.closure.is_empty() {
        roots
            .iter()
            .map(|t| format!("{}/{}", t.name, t.subpkg))
            .collect()
    } else {
        args.closure.clone()
    };
    let p = verbose::phase(format!("repo local {} (current)", ctx.repo_dir.display()));
    let repo_idx = crate::common::current_index(ctx, crate::common::repo::Facet::Full)?;
    p.done_with(format!("{} ids", repo_idx.ids().count()));
    // Expand `+name` set references. An offline bundle must be complete, so a
    // held member (no repo pins it) is fatal, as for compose.
    let expansion = expand_set_specs(ctx, &specs)?;
    if !expansion.held.is_empty() {
        return Err(Error::Bundle(format!(
            "set member(s) no repo in the chain pins: {}",
            expansion.held.join(", ")
        )));
    }
    // After set expansion, so a pin hiding inside a set member is caught too.
    crate::common::reject_version_pins(&expansion.specs)?;
    let p = verbose::phase(format!("expand {} spec(s)", expansion.specs.len()));
    let goals: Vec<Goal> = expand_goals(&repo_idx, &expansion.specs, &crate::common::repo_labels(ctx), &[])?;
    p.done_with(format!("{} goal(s)", goals.len()));
    let p = verbose::phase("resolve closure");
    let resolved = Resolver::from_repo(&repo_idx)
        .resolve(&goals)
        .map_err(|e| Error::Resolve(e.to_string()))?;
    p.done_with(format!("{} package(s)", resolved.install.len()));
    check_roots(&roots, &resolved, &args.tuf_dir)?;

    // The same store `install` fetches through: a closure resolved across a
    // chain has payloads in every repo of it, local or remote, and the bare
    // --payload-dir holds none of a configured chain's.
    let store = crate::common::payload_store_for(ctx)?;
    let mut manifests = Vec::with_capacity(resolved.install.len());
    let mut data_blobs: HashMap<Sha256, Vec<u8>> = HashMap::new();
    let p = verbose::phase(format!("collect {} payload(s)", resolved.install.len()));
    for selected in &resolved.install {
        verbose::log(3, format!("bundle + {}/{} {}", selected.id.name, selected.id.subpkg, selected.nvr()));
        let mset = repo_idx.candidates(&selected.id);
        // Version *and* release: two builds of one version can coexist in a
        // store, and matching on version alone picks whichever the index
        // happens to yield first -- putting the wrong build's payload in the
        // bundle. The current-only index above makes this near-unambiguous,
        // but the resolver selected an exact N-V-R and this should honour it.
        let m = mset
            .iter()
            .find(|m| m.package.version == selected.version && m.package.release == selected.release)
            .ok_or_else(|| {
                Error::Resolve(format!(
                    "selected {}/{} {} missing from repo index",
                    selected.id.name, selected.id.subpkg, selected.version
                ))
            })?;
        let mut sha = [0u8; 32];
        let raw = hex::decode(&m.payload.sha256)
            .map_err(|e| Error::Bundle(format!("decode payload sha256: {}", e)))?;
        if raw.len() != 32 {
            return Err(Error::Bundle("payload sha256 not 32 bytes".into()));
        }
        sha.copy_from_slice(&raw);
        let mut reader = store.open(&m.payload.sha256).map_err(|e| Error::Io {
            path: ctx.payload_dir.clone(),
            source: e,
        })?;
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).map_err(|e| Error::Io {
            path: ctx.payload_dir.clone(),
            source: e,
        })?;
        data_blobs.insert(sha, bytes);
        manifests.push(m.clone());
    }

    p.done_with(format!("{} payload(s)", data_blobs.len()));
    let closure = Closure { manifests, data_blobs };

    let out = File::create(&args.output).map_err(|e| Error::Io {
        path: args.output.clone(),
        source: e,
    })?;
    pkg_tar::write_bundle(&closure, &snapshot, BufWriter::new(out))
        .map_err(|e| Error::Bundle(e.to_string()))?;
    if !ctx.json {
        println!("wrote bundle: {}", args.output.display());
    }
    Ok(())
}

pub fn install(ctx: &Ctx, args: BundleInstallArgs) -> Result<(), Error> {
    let f = File::open(&args.bundle).map_err(|e| Error::Io {
        path: args.bundle.clone(),
        source: e,
    })?;
    let mut reader = pkg_tar::read_bundle(f).map_err(|e| Error::Bundle(e.to_string()))?;
    let p = verbose::phase(format!("extract bundle into {}", ctx.repo_dir.display()));
    reader
        .extract_to_repo(&ctx.repo_dir)
        .map_err(|e| Error::Bundle(e.to_string()))?;
    p.done();
    if !ctx.json {
        println!(
            "extracted bundle: {} -> {}",
            args.bundle.display(),
            ctx.repo_dir.display()
        );
    }
    Ok(())
}

/// With no --closure the roots are everything the bundled repo ships now: each
/// pkg-meta its signed targets.json lists. That file carries only the current
/// set -- history is archive.json -- so a superseded build is never a root.
fn repo_roots(targets: &[u8], tuf_dir: &Path) -> Result<Vec<PkgsTarget>, Error> {
    let path = tuf_dir.join("targets.json");
    let signed = pkg_tuf::Signed::<pkg_tuf::Targets>::parse(targets)
        .map_err(|e| Error::Bundle(format!("{}: {e}", path.display())))?;
    let roots: Vec<PkgsTarget> = signed
        .signed
        .targets
        .keys()
        .filter_map(|k| repo_layout::parse_pkgs_target_key(k))
        .collect();
    if roots.is_empty() {
        return Err(Error::Bundle(format!(
            "{} lists no packages, so there is nothing to bundle; name what to \
             bundle with --closure",
            path.display()
        )));
    }
    Ok(roots)
}

/// A root from targets.json names a build, not just a package, so the chain
/// must resolve it to exactly that N-V-R. When it does not, the repo is not in
/// the chain or a higher repo shadows the name, and the bundle would carry
/// somebody else's build under this repo's metadata.
fn check_roots(
    roots: &[PkgsTarget],
    resolved: &pkg_resolve::Closure,
    tuf_dir: &Path,
) -> Result<(), Error> {
    let off: Vec<String> = roots
        .iter()
        .filter_map(|t| {
            let want = format!("{}/{} {}-{}", t.name, t.subpkg, t.version, t.release);
            let got = resolved
                .install
                .iter()
                .find(|s| s.id.name == t.name && s.id.subpkg == t.subpkg);
            match got {
                Some(s) if s.version == t.version && s.release.to_string() == t.release => None,
                Some(s) => Some(format!("{want} (the chain resolves {})", s.nvr())),
                None => Some(format!("{want} (not in the resolved closure)")),
            }
        })
        .collect();
    if off.is_empty() {
        return Ok(());
    }
    Err(Error::Bundle(format!(
        "the chain does not resolve the packages {} lists to those builds -- \
         configure that repo in repos.d, above the repos it builds on: {}",
        tuf_dir.display(),
        off.join(", ")
    )))
}

pub(crate) fn read_tuf(dir: &Path) -> Result<TufSnapshot, Error> {
    let one = |name: &str| {
        let p = dir.join(name);
        std::fs::read(&p).map_err(|e| Error::Io {
            path: p.clone(),
            source: e,
        })
    };
    Ok(TufSnapshot {
        targets: one("targets.json")?,
        snapshot: one("snapshot.json")?,
        timestamp: one("timestamp.json")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkg_resolve::{PackageId, Selected};

    fn targets_json(keys: &[&str]) -> Vec<u8> {
        let mut t = pkg_tuf::Targets::new(1, "2099-01-01T00:00:00Z".to_string());
        for k in keys {
            t.targets.insert(
                (*k).to_string(),
                pkg_tuf::TargetFile {
                    length: 0,
                    hashes: Default::default(),
                    custom: None,
                },
            );
        }
        pkg_tuf::Signed {
            signed: t,
            signatures: Vec::new(),
        }
        .to_json_bytes()
        .unwrap()
    }

    fn root(name: &str, subpkg: &str, version: &str, release: &str) -> PkgsTarget {
        PkgsTarget {
            name: name.into(),
            subpkg: subpkg.into(),
            version: version.into(),
            release: release.into(),
            arch: "x86_64".into(),
        }
    }

    fn closure(selected: &[(&str, &str, &str, u32)]) -> pkg_resolve::Closure {
        pkg_resolve::Closure {
            install: selected
                .iter()
                .map(|(n, s, v, r)| Selected::new(PackageId::new(*n, *s), *v, *r, "00"))
                .collect(),
            remove: Vec::new(),
            upgrade: Vec::new(),
        }
    }

    #[test]
    fn the_roots_are_every_pkg_meta_targets_json_lists() {
        let bytes = targets_json(&[
            "pkgs/which/bin/2.25/9/x86_64/pkg-meta",
            "pkgs/which/lang/de/2.25/9/noarch/pkg-meta",
            "metadata/provisional_pins.json",
            "archive.json",
        ]);
        let roots = repo_roots(&bytes, Path::new("/r/metadata")).unwrap();
        let ids: Vec<String> = roots
            .iter()
            .map(|t| format!("{}/{}", t.name, t.subpkg))
            .collect();
        assert_eq!(ids, ["which/bin", "which/lang/de"]);
    }

    #[test]
    fn a_repo_that_ships_nothing_says_to_name_a_closure() {
        let bytes = targets_json(&["metadata/provisional_pins.json"]);
        let e = repo_roots(&bytes, Path::new("/r/metadata"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("--closure"), "{e}");
    }

    #[test]
    fn a_root_must_resolve_to_the_build_the_repo_lists() {
        let roots = [root("which", "bin", "2.25", "9")];
        assert!(
            check_roots(
                &roots,
                &closure(&[("which", "bin", "2.25", 9)]),
                Path::new("/r")
            )
            .is_ok()
        );

        let shadowed = check_roots(
            &roots,
            &closure(&[("which", "bin", "2.25", 8)]),
            Path::new("/r"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            shadowed.contains("2.25-9") && shadowed.contains("2.25-8"),
            "{shadowed}"
        );

        let missing = check_roots(&roots, &closure(&[]), Path::new("/r"))
            .unwrap_err()
            .to_string();
        assert!(missing.contains("not in the resolved closure"), "{missing}");
    }

    #[test]
    fn an_explicit_closure_has_no_roots_to_check() {
        assert!(check_roots(&[], &closure(&[("zlib", "lib", "1", 1)]), Path::new("/r")).is_ok());
    }
}
