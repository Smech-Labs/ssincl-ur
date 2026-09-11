use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, Read};
use std::path::Path;

use pkg_resolve::{Goal, Resolver};
use pkg_tar::{Closure, Sha256, TufSnapshot};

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
    let p = verbose::phase(format!("repo local {} (current)", ctx.repo_dir.display()));
    let repo_idx = crate::common::current_index(ctx, crate::common::repo::Facet::Full)?;
    p.done_with(format!("{} ids", repo_idx.ids().count()));
    // Expand `+name` set references. An offline bundle must be complete, so a
    // held member (no repo pins it) is fatal, as for compose.
    let expansion = expand_set_specs(ctx, &args.closure)?;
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

    let snapshot = read_tuf(&args.tuf_dir)?;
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
