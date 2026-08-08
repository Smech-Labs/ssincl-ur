use std::path::Path;

use pkg_resolve::{Goal, Resolver};
use pkg_sign::PublicKey;

use crate::cli::{ComposeImageArgs, ComposeOciArgs, ComposeRootArgs, ComposeSliceArgs};
use crate::cmd::{Ctx, Error};
use crate::common::{
    payload_store_for, repo, repo_index_for, sets::expand_set_specs, store::FilesystemStore,
    subpkg::expand_goals, verbose,
};

/// The repo's *current* index, honoring the named-pointer discipline.
///
/// Every `pkg compose` backend builds an artifact that someone will then run
/// and update, so it must be composed from the same set the guest will resolve
/// against -- `pins.json`, then `provisional_pins.json`, then the
/// `targets.json` pointer, then sole-or-refuse
/// (`common::repo::load_current_tiered`, per `docs/design/repo.md`).
///
/// The tree walk this replaces indexed every artifact the repo has ever
/// published, not the set it currently offers. Observed composing
/// `coreutils/lib 9.7` beside `coreutils/bin 9.11` -- an obsolete subpkg the
/// store still holds and no pointer names -- which then produces an image
/// whose first `pkg update` removes packages nobody asked it to touch.
///
/// A repo with no pointer that holds one id at several coexisting N-V-Rs is
/// refused by name rather than resolved by comparison: picking a maximum is
/// the very thing the pointer discipline exists to prevent.
fn current_index(ctx: &Ctx) -> Result<pkg_resolve::RepoIndex, Error> {
    let loaded = repo::load_current_tiered(&ctx.repo_dir, false)?;
    if !loaded.ambiguous.is_empty() {
        let detail = loaded
            .ambiguous
            .iter()
            .map(|(id, nvrs)| format!("{}/{} at {}", id.name, id.subpkg, nvrs.join(", ")))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(Error::Compose(format!(
            "{} publishes no current pointer and holds several builds of: {detail}. \
             Compose from a repo with metadata/pins.json or metadata/targets.json, \
             or remove the stale builds -- picking one by version is what the \
             pointer discipline forbids.",
            ctx.repo_dir.display()
        )));
    }
    Ok(loaded.index)
}

fn parse_keys(hex_keys: &[String]) -> Result<Vec<PublicKey>, Error> {
    hex_keys
        .iter()
        .map(|s| pkg_sign::decode_pubkey(s).map_err(|e| Error::Compose(format!("trust key: {}", e))))
        .collect()
}

fn resolve_closure(
    ctx: &Ctx,
    repo_idx: &pkg_resolve::RepoIndex,
    specs: &[String],
    repos: &[String],
) -> Result<pkg_resolve::Closure, Error> {
    // Expand `+name` set references to their members first. Compose demands a
    // deterministic image, so a held member (no repo in the chain pins it) is
    // fatal here -- unlike interactive install, which proceeds with the rest.
    let expansion = expand_set_specs(ctx, specs)?;
    if !expansion.held.is_empty() {
        return Err(Error::Compose(format!(
            "set member(s) no repo in the chain pins: {}",
            expansion.held.join(", ")
        )));
    }
    let p = verbose::phase(format!("expand {} spec(s)", expansion.specs.len()));
    let goals: Vec<Goal> = expand_goals(repo_idx, &expansion.specs, repos, &[])?;
    p.done_with(format!("{} goal(s)", goals.len()));
    for g in &goals {
        verbose::log(3, format!("goal: {}", super::install::goal_label(g)));
    }
    let resolver = Resolver::from_repo(repo_idx);
    let p = verbose::phase("resolve closure");
    let closure = resolver.resolve(&goals).map_err(|e| Error::Resolve(e.to_string()))?;
    p.done_with(format!("{} package(s)", closure.install.len()));
    for s in &closure.install {
        verbose::log(3, format!("closure + {}/{} {}", s.id.name, s.id.subpkg, s.nvr()));
    }
    Ok(closure)
}

pub fn root(ctx: &Ctx, args: ComposeRootArgs) -> Result<(), Error> {
    let repo_idx = repo_index_for(ctx)?;
    let trusted = parse_keys(&args.trust_key)?;
    let closure = resolve_closure(ctx, &repo_idx, &args.closure, &crate::common::repo_labels(ctx))?;
    print_closure(&closure, ctx.json, &args.output);
    if args.dry_run {
        return Ok(());
    }
    // Default the pkg-state DB inside the target root so the produced
    // tree is self-contained (chroot/tar/boot all carry their own
    // package database at the canonical /var/lib/pkg).
    let state_root = args
        .state_dir
        .clone()
        .unwrap_or_else(|| args.output.join("var/lib/pkg"));
    for dir in [&args.output, &state_root] {
        std::fs::create_dir_all(dir).map_err(|e| Error::Io {
            path: dir.clone(),
            source: e,
        })?;
    }
    let store = payload_store_for(ctx)?;
    let composer = compose_fhs::FhsComposer::open_at(&state_root, &args.output, &repo_idx, &*store)
        .map_err(|e| Error::Compose(e.to_string()))?;
    let p = verbose::phase("materialize");
    let out = compose_core::compose(
        composer,
        closure,
        compose_fhs::DEFAULT_MODE,
        &repo_idx,
        &trusted,
    )
    .map_err(|e| Error::Compose(e.to_string()))?;
    p.done_with(out.artifact.display().to_string());
    if !ctx.json {
        println!("composed target root: {}", out.artifact.display());
        println!("  pkg-state: {}", state_root.display());
    }
    Ok(())
}

pub fn slice(ctx: &Ctx, args: ComposeSliceArgs) -> Result<(), Error> {
    let repo_idx = current_index(ctx)?;
    let trusted = parse_keys(&args.trust_key)?;
    let closure = resolve_closure(ctx, &repo_idx, &args.closure, &crate::common::repo_labels(ctx))?;
    print_closure(&closure, ctx.json, &args.output);
    if args.dry_run {
        return Ok(());
    }
    let store = FilesystemStore { dir: ctx.payload_dir.clone() };
    let composer = compose_slice::open(
        &args.output,
        compose_slice::SliceMode::Base,
        &repo_idx,
        &store,
    )
    .map_err(|e| Error::Compose(e.to_string()))?;
    let p = verbose::phase("materialize");
    let _out = compose_core::compose(
        composer,
        closure,
        compose_core::TriggerMode::Prebake,
        &repo_idx,
        &trusted,
    )
    .map_err(|e| Error::Compose(e.to_string()))?;
    p.done_with(args.output.display().to_string());
    if !ctx.json {
        println!("composed slice: {}", args.output.display());
    }
    Ok(())
}

pub fn oci(ctx: &Ctx, args: ComposeOciArgs) -> Result<(), Error> {
    let repo_idx = current_index(ctx)?;
    let trusted = parse_keys(&args.trust_key)?;
    let closure = resolve_closure(ctx, &repo_idx, &args.closure, &crate::common::repo_labels(ctx))?;
    print_closure(&closure, ctx.json, &args.output);
    if args.dry_run {
        return Ok(());
    }
    let layout = match args.layout.as_str() {
        "merged" => compose_oci::OciLayout::Merged,
        "per-slice" | "perslice" => compose_oci::OciLayout::PerSlice,
        other => return Err(Error::InvalidArg(format!("unknown oci layout '{}'", other))),
    };
    let composer = compose_oci::open(layout);
    let p = verbose::phase("materialize");
    let _out = compose_core::compose(
        composer,
        closure,
        compose_core::TriggerMode::Prebake,
        &repo_idx,
        &trusted,
    )
    .map_err(|e| Error::Compose(e.to_string()))?;
    p.done_with(args.output.display().to_string());
    Ok(())
}

pub fn image(ctx: &Ctx, args: ComposeImageArgs) -> Result<(), Error> {
    let repo_idx = current_index(ctx)?;
    let trusted = parse_keys(&args.trust_key)?;
    let closure = resolve_closure(ctx, &repo_idx, &args.closure, &crate::common::repo_labels(ctx))?;
    print_closure(&closure, ctx.json, &args.output);
    if args.dry_run {
        return Ok(());
    }
    // A pinned default size, not DiskSize::Smallest: sizing an image to its
    // content needs a measured staging tree, and compose-disk refuses Smallest
    // by name rather than guessing. The rest of the spec (ESP size, labels)
    // comes from the same default.
    let spec = compose_disk::DiskImageSpec::default();
    // The staging tree the closure materializes into, alongside the image the
    // backend will build from it.
    let staging = args.output.with_extension("staging");
    std::fs::create_dir_all(&staging).map_err(|e| Error::Compose(e.to_string()))?;
    let store = FilesystemStore { dir: ctx.payload_dir.clone() };
    let composer = compose_disk::open(spec, &staging, &repo_idx, &store);
    let p = verbose::phase("materialize");
    let out = compose_core::compose(
        composer,
        closure,
        compose_core::TriggerMode::Prebake,
        &repo_idx,
        &trusted,
    )
    .map_err(|e| Error::Compose(e.to_string()))?;
    p.done_with(out.artifact.display().to_string());

    // finalize writes the raw image beside the staging tree, that being the
    // one place guaranteed not to be inside the tree it is imaging. It is an
    // intermediate: convert it to qcow2 at the path the operator actually
    // asked for, which --output previously did not name at all. Driving this
    // through compose_core rather than calling compose_disk::write_image
    // directly is deliberate -- compose() is what verifies the signatures.
    let p = verbose::phase("qcow2");
    compose_disk::to_qcow2(&out.artifact, &args.output)
        .map_err(|e| Error::Compose(e.to_string()))?;
    p.done_with(args.output.display().to_string());
    if !ctx.json {
        println!("composed disk image: {}", args.output.display());
        println!("  raw intermediate: {}", out.artifact.display());
    }
    Ok(())
}

fn print_closure(c: &pkg_resolve::Closure, json: bool, output: &Path) {
    if json {
        let v = serde_json::json!({
            "ok": true,
            "kind": "compose-plan",
            "output": output.display().to_string(),
            "install": c.install.iter().map(|s| serde_json::json!({
                "name": s.id.name, "subpkg": s.id.subpkg, "version": s.version,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return;
    }
    println!("compose closure ({} package(s)) -> {}", c.install.len(), output.display());
    for s in &c.install {
        println!("  + {}/{} {}", s.id.name, s.id.subpkg, s.version);
    }
}
