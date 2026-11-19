use std::path::Path;

use pkg_resolve::{Goal, Resolver};
use pkg_sign::PublicKey;

use crate::cli::{
    ArtifactReports, ComposeImageArgs, ComposeInputs, ComposeOciArgs, ComposeRootArgs,
    ComposeSliceArgs, ComposeSquashfsArgs,
};
use crate::cmd::{Ctx, Error};
use crate::common::{
    collapse, payload_store_for, sets::expand_set_specs,
    subpkg::expand_goals, verbose,
};

fn parse_keys(hex_keys: &[String]) -> Result<Vec<PublicKey>, Error> {
    crate::common::signers::decode_keys(hex_keys, Error::Compose)
}

fn resolve_closure(
    ctx: &Ctx,
    repo_idx: &pkg_resolve::RepoIndex,
    specs: &[String],
    include: &[String],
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
    // After set expansion, so a pin hiding inside a set member is caught too.
    crate::common::reject_version_pins(&expansion.specs)?;
    let p = verbose::phase(format!("expand {} spec(s)", expansion.specs.len()));
    let goals: Vec<Goal> = expand_goals(repo_idx, &expansion.specs, repos, include)?;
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

/// Whole manifests for the closure, and nothing else.
///
/// Materializing needs file lists -- they are what gets laid down -- but only
/// for what is being composed. A compose used to ask for the whole chain at
/// `Facet::Full`, which is 21,775 manifests and declines the published
/// one-target resolve index, so it fell back to a GET per manifest: about
/// 1.8/sec against the public repo, three hours for Common, on an installer
/// that had not started installing yet.
///
/// So resolve against cheap heads (one 3.1 MiB target for the whole chain),
/// then fetch whole manifests for the closure alone -- the same shape
/// `install` has always used via [`FullManifests`](crate::common::full_manifests::FullManifests), and through the same
/// content-addressed target cache.
///
/// Safe because the composer only ever looks a closure member up:
/// `compose_core`'s two index reads are both `candidates(&sel.id)` for a
/// `Selected` that came out of this closure.
///
/// `trusted` (hex) are keys the caller already trusts for this run, beyond
/// each repo's chain: a compose's own and its descriptor's.
pub(crate) fn closure_index(
    ctx: &Ctx,
    heads: &pkg_resolve::RepoIndex,
    closure: &pkg_resolve::Closure,
    trusted: &[String],
) -> Result<pkg_resolve::RepoIndex, Error> {
    use pkg_install::ManifestSource;
    let p = verbose::phase("whole manifests for the closure");
    let src = crate::common::full_manifests::FullManifests::new(ctx, heads)?.trusting_keys(trusted)?;
    let mut idx = pkg_resolve::RepoIndex::new();
    let mut n = 0usize;
    for sel in &closure.install {
        let m = src.full(sel).ok_or_else(|| {
            Error::Resolve(format!(
                "no whole manifest for {}/{} {} in any configured repo",
                sel.id.name,
                sel.id.subpkg,
                sel.nvr()
            ))
        })?;
        idx.insert(m.into_owned());
        n += 1;
    }
    p.done_with(format!("{n} manifest(s)"));
    Ok(idx)
}

/// What every backend starts from: the verified keys, the resolved closure,
/// its index, and the manifests the sidecars describe.
struct Prepared {
    trusted: Vec<PublicKey>,
    closure: pkg_resolve::Closure,
    repo_idx: pkg_resolve::RepoIndex,
    sbom: Vec<(pkg_resolve::PackageId, pkg_format::Manifest)>,
}

/// Resolve `specs` and print the plan for `named`. `None` under `dry_run`,
/// which stops before any payload is looked at.
fn prepare(ctx: &Ctx, inputs: &ComposeInputs, named: &Path) -> Result<Option<Prepared>, Error> {
    let heads = crate::common::current_index(ctx, crate::common::repo::Facet::Resolve)?;
    let trusted = parse_keys(&inputs.trust_key)?;
    let closure = resolve_closure(ctx, &heads, &inputs.closure, &inputs.include_subpkgs, &crate::common::repo_labels(ctx))?;
    print_closure(&closure, ctx, named)?;
    if inputs.dry_run {
        return Ok(None);
    }
    let repo_idx = closure_index(ctx, &heads, &closure, &inputs.trust_key)?;
    // Before compose(), which takes the closure by value; written after it,
    // so no sidecar describes an artifact that was never produced.
    let sbom = crate::cmd::sbom::collect_closure(&closure, &repo_idx)?;
    Ok(Some(Prepared { trusted, closure, repo_idx, sbom }))
}

/// The payload store a backend materializes from, with the closure's fetches
/// registered. Through the shared seam, not a bare FilesystemStore: that is
/// what spans every repo in a chain (a closure resolved across Base+Common
/// has payloads in both) and what consults the staged-blob cache.
fn closure_store(
    ctx: &Ctx,
    prep: &Prepared,
) -> Result<Box<dyn pkg_install::PayloadStore + Sync>, Error> {
    use super::stage_update::is_staged;
    use crate::common::{cache, progress};
    let payloads = progress::closure_payloads(&prep.repo_idx, prep.closure.install.iter());
    let dir = cache::blobs_dir(&ctx.state_root);
    if progress::enabled() {
        progress::expect_payloads(payloads.iter().filter(|p| !is_staged(&dir, &p.0)).cloned());
    }
    prefetch_closure(&*crate::common::payload_store_uncached(ctx)?, &dir, &payloads);
    // Built after the prefetch: the staged layer is added only when its
    // directory exists.
    payload_store_for(ctx)
}

/// Pull the closure's payloads into the state root's blob cache, several at
/// a time, and leave them there. Unlike an upgrade, nothing reclaims them
/// afterwards: a compose onto a device that fails late (dracut, the
/// bootloader) is retried, and the retry must not download the closure a
/// second time. `stage-update --prune` bounds the cache.
///
/// Never fatal, as in upgrade: whatever is not staged is streamed by
/// materialize as before. A cache this process cannot create -- a user
/// composing against root's state root -- is skipped, said only at -vv.
fn prefetch_closure(
    store: &(dyn pkg_install::PayloadStore + Sync),
    dir: &Path,
    payloads: &[(String, String, u64)],
) {
    use super::stage_update::{is_staged, stage_all, FETCH_STREAMS};
    let missing: Vec<(String, u64)> = payloads
        .iter()
        .filter(|(sha, _, _)| !is_staged(dir, sha))
        .map(|(sha, _, size)| (sha.clone(), *size))
        .collect();
    if missing.is_empty() {
        return;
    }
    if let Err(e) = std::fs::create_dir_all(dir) {
        verbose::log(2, format!("not prefetching: {}: {e}", dir.display()));
        return;
    }
    let p = verbose::phase(format!(
        "prefetch {} payload(s), {} stream(s)",
        missing.len(),
        FETCH_STREAMS
    ));
    match stage_all(store, dir, &missing) {
        Ok((n, bytes)) => {
            p.done_with(format!("{n} package(s), {}", crate::common::units::bytes(bytes)))
        }
        Err(e) => p.done_with(format!("incomplete: {e}; materialize will fetch the rest")),
    }
}

pub fn root(ctx: &Ctx, args: ComposeRootArgs) -> Result<(), Error> {
    let Some(prep) = prepare(ctx, &args.inputs, &args.output)? else {
        return Ok(());
    };
    // Default the pkg-state DB inside the target root so the produced tree is
    // self-contained (chroot/tar/boot all carry their own package database).
    //
    // `var/lib/pkg` is the state root everywhere -- a live system's and a
    // composed tree's are the same path, so booting a composed root does not
    // change where its own `pkg` looks. That was not always true: the two
    // diverged until 2026-08-11, and a composed root carried a database its own
    // client would never read.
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
    let store = closure_store(ctx, &prep)?;
    let Prepared { trusted, closure, repo_idx, sbom } = prep;
    let installed = closure.install.clone();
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
    crate::cmd::sbom::emit_sidecars(ctx, &args.reports, "fhs", &out.artifact, &sbom)?;
    print_result(ctx, &installed, &args.output);
    Ok(())
}

/// A `type = "pins"` composition: the closure written as a pins file, and
/// nothing materialized. See docs/design/images.md, "`pins`".
fn pins(
    ctx: &Ctx,
    name: &str,
    output: std::path::PathBuf,
    inputs: &ComposeInputs,
    reports: &ArtifactReports,
) -> Result<(), Error> {
    use crate::common::offline_pins::{composed_epoch, sanitize, PinsFile};
    let Some(Prepared { trusted, sbom, closure, .. }) = prepare(ctx, inputs, &output)? else {
        return Ok(());
    };
    // Nothing is extracted, so this is the only place a signature is checked.
    // A digest list from manifests nobody verified would vouch for bytes an
    // image of the same closure would have refused.
    let manifests: Vec<pkg_format::Manifest> = sbom.iter().map(|(_, m)| m.clone()).collect();
    super::offline::verify_manifests(&manifests, &trusted)?;
    let repos = ctx.configured.iter().map(|r| r.name.clone()).collect();
    let pins = PinsFile::from_installed(sanitize(name), repos, composed_epoch(), &manifests);
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|source| Error::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    std::fs::write(&output, pins.to_toml()?).map_err(|source| Error::Io {
        path: output.clone(),
        source,
    })?;
    if !ctx.json {
        println!("composed pins: {} ({} subpkg(s))", output.display(), pins.installed.len());
    }
    crate::cmd::sbom::emit_sidecars(ctx, reports, "pins", &output, &sbom)?;
    print_result(ctx, &closure.install, &output);
    Ok(())
}

pub fn slice(ctx: &Ctx, mut args: ComposeSliceArgs) -> Result<(), Error> {
    args.output = absolute(&args.output)?;
    let Some(prep) = prepare(ctx, &args.inputs, &args.output)? else {
        return Ok(());
    };
    let store = closure_store(ctx, &prep)?;
    let Prepared { trusted, closure, repo_idx, sbom } = prep;
    let installed = closure.install.clone();
    let staging = staging_beside(&args.output)?;
    let composer = compose_slice::open_at(
        &staging,
        &args.output,
        compose_slice::SliceMode::Base,
        &repo_idx,
        &*store,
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
    crate::cmd::sbom::emit_sidecars(ctx, &args.reports, "slice", &args.output, &sbom)?;
    print_result(ctx, &installed, &args.output);
    Ok(())
}

pub fn oci(ctx: &Ctx, args: ComposeOciArgs) -> Result<(), Error> {
    oci_with(ctx, args, compose_oci::ImageSpec::default())
}

/// The OCI backend with an explicit image spec, so a composition.toml's
/// `[oci]` table reaches compose-oci instead of every knob being a built-in
/// default. Same split as [`image_with_format`] for the disk backend.
pub fn oci_with(ctx: &Ctx, args: ComposeOciArgs, spec: compose_oci::ImageSpec) -> Result<(), Error> {
    oci_shaped(ctx, args, spec, compose_oci::OciArtifact::ImageLayout)
}

/// A WSL distribution: the OCI merged layer as one gzip tar. No image spec,
/// since WSL starts the tree itself.
pub fn wsl(ctx: &Ctx, args: ComposeOciArgs) -> Result<(), Error> {
    oci_shaped(
        ctx,
        args,
        compose_oci::ImageSpec::default(),
        compose_oci::OciArtifact::RootfsTarGz,
    )
}

fn oci_shaped(
    ctx: &Ctx,
    mut args: ComposeOciArgs,
    spec: compose_oci::ImageSpec,
    artifact: compose_oci::OciArtifact,
) -> Result<(), Error> {
    args.output = absolute(&args.output)?;
    let Some(prep) = prepare(ctx, &args.inputs, &args.output)? else {
        return Ok(());
    };
    let layout = match args.layout {
        crate::cli::OciLayout::Merged => compose_oci::OciLayout::Merged,
        crate::cli::OciLayout::PerSlice => compose_oci::OciLayout::PerSlice,
    };
    let store = closure_store(ctx, &prep)?;
    let Prepared { trusted, closure, repo_idx, sbom } = prep;
    let installed = closure.install.clone();
    // The layout directory is the artifact, so the tree it is built from
    // cannot be the output path -- the same split the disk backend makes.
    let staging = staging_beside(&args.output)?;
    let mut composer = compose_oci::open_at(&staging, &args.output, layout, &repo_idx, &*store)
        .map_err(|e| Error::Compose(e.to_string()))?;
    composer.spec = spec;
    composer.artifact = artifact;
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
    let (what, kind) = match artifact {
        compose_oci::OciArtifact::ImageLayout => ("oci image", "oci"),
        compose_oci::OciArtifact::RootfsTarGz => ("wsl rootfs", "wsl"),
    };
    if !ctx.json {
        println!("composed {what}: {}", args.output.display());
    }
    crate::cmd::sbom::emit_sidecars(ctx, &args.reports, kind, &args.output, &sbom)?;
    print_result(ctx, &installed, &args.output);
    Ok(())
}

pub fn squashfs(ctx: &Ctx, args: ComposeSquashfsArgs) -> Result<(), Error> {
    use crate::common::composition_toml::squashfs_options;
    let opts = squashfs_options(args.compression.as_deref(), args.level, args.block_size_kib)
        .map_err(|(key, msg)| Error::InvalidArg(format!("{} {msg}", key.flag())))?;
    squashfs_with(ctx, args, opts)
}

/// The squashfs backend with options already checked, so a composition.toml's
/// `[squashfs]` table and the subcommand's flags reach compose-squashfs alike.
pub fn squashfs_with(
    ctx: &Ctx,
    mut args: ComposeSquashfsArgs,
    opts: compose_squashfs::SquashfsOptions,
) -> Result<(), Error> {
    args.output = absolute(&args.output)?;
    let Some(prep) = prepare(ctx, &args.inputs, &args.output)? else {
        return Ok(());
    };
    let store = closure_store(ctx, &prep)?;
    let Prepared {
        trusted,
        closure,
        repo_idx,
        sbom,
    } = prep;
    let installed = closure.install.clone();
    let staging = staging_beside(&args.output)?;
    let composer = compose_squashfs::open(&staging, &args.output, opts, &repo_idx, &*store)
        .map_err(|e| Error::Compose(e.to_string()))?;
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
    if !ctx.json {
        println!("composed squashfs: {}", out.artifact.display());
    }
    crate::cmd::sbom::emit_sidecars(ctx, &args.reports, "squashfs", &out.artifact, &sbom)?;
    print_result(ctx, &installed, &args.output);
    Ok(())
}

/// A fresh, empty staging tree for an image backend whose `output` is the
/// artifact itself: `output` with its extension replaced by `.staging`.
fn staging_beside(output: &Path) -> Result<std::path::PathBuf, Error> {
    let staging = output.with_extension("staging");
    clear_staging(&staging)?;
    std::fs::create_dir_all(&staging).map_err(|source| Error::Io {
        path: staging.clone(),
        source,
    })?;
    Ok(staging)
}

/// The staging tree sits beside the output, and the prebake sandbox refuses a
/// relative sysroot. It refuses per trigger, not per compose, so a relative
/// `--output` used to write an image with no /etc/passwd and no ld.so.cache.
fn absolute(p: &Path) -> Result<std::path::PathBuf, Error> {
    std::path::absolute(p).map_err(|source| Error::Io { path: p.to_path_buf(), source })
}

pub fn image(ctx: &Ctx, args: ComposeImageArgs) -> Result<(), Error> {
    image_with_format(ctx, args, Default::default(), compose_disk::ImageFormat::Qcow2)
}

/// The disk backend with an explicit spec, so a composition.toml's `[disk]`
/// table reaches compose-disk instead of every knob being a built-in default,
/// in the caller's choice of output format.
///
/// Separate rather than a fifth field on `ComposeImageArgs`: the format is a
/// property of what the operator is going to do with the file, not of the
/// image being built, and every subcommand path wants qcow2.
pub fn image_with_format(
    ctx: &Ctx,
    mut args: ComposeImageArgs,
    mut spec: compose_disk::DiskImageSpec,
    format: compose_disk::ImageFormat,
) -> Result<(), Error> {
    args.output = args.output.as_deref().map(absolute).transpose()?;
    // What the plan says it produces: the device when there is one, since a
    // device target publishes no file at all.
    let named = args
        .target
        .clone()
        .or_else(|| args.output.clone())
        .unwrap_or_default();
    // Before anything is written, and before the device is touched: a
    // multi-minute compose that fails at the end over a flag combination is
    // the worst place to learn about it.
    if args.target.is_some() {
        crate::cmd::sbom::refuse_device_target(&args.reports)?;
    }
    // A dry run returns before the device is even looked at: it is the
    // installer's network pre-flight and its size floor, and it runs while the
    // operator is still choosing a disk.
    let Some(prep) = prepare(ctx, &args.inputs, &named)? else {
        return Ok(());
    };

    // The device check lives in compose-disk, next to the write; this only
    // reports what it decided. Overrides are named unconditionally -- not at
    // a verbosity level -- because an override nobody is told about is the
    // one install.md forbids.
    let device = match &args.target {
        None => None,
        Some(dev) => {
            let p = verbose::phase(format!("check {}", dev.display()));
            let t = compose_disk::open_target(dev, args.force)
                .map_err(|e| Error::Compose(e.to_string()))?;
            p.done_with(crate::common::units::bytes(t.bytes));
            for r in &t.overridden {
                eprintln!("pkg: --force overrides on {}: {r}", dev.display());
            }
            spec.target = compose_disk::ImageTarget::Device(dev.clone());
            Some(t)
        }
    };
    // --force never implies --yes: at confirm = dangerous and the default
    // destructive, passing it is itself what raises the prompt.
    crate::common::confirm::gate(
        ctx,
        crate::common::confirm::Op::Compose,
        args.force,
        device.is_some(),
    )?;

    // The staging tree the closure materializes into, alongside the image the
    // backend will build from it. A writable root on a device is not staged at
    // all: compose-disk mounts the target there and installs straight onto it,
    // so the path is only a mountpoint. A read-only root on a device still
    // stages, under /var/tmp -- large, and deliberately not the tmpfs /tmp.
    let staging = match (&args.target, &args.output) {
        (Some(dev), _) if spec.installs_in_place() => install_root_for_device(dev),
        (Some(dev), _) => staging_for_device(dev),
        (None, Some(out)) => out.with_extension("staging"),
        (None, None) => return Err(Error::InvalidArg("compose image needs --output or --target".into())),
    };
    // The in-place mountpoint holds no tree of its own; anything else is a
    // previous compose's closure, which extraction would only add to.
    if !(args.target.is_some() && spec.installs_in_place()) {
        clear_staging(&staging)?;
    }
    std::fs::create_dir_all(&staging).map_err(|source| Error::Io { path: staging.clone(), source })?;
    let store = closure_store(ctx, &prep)?;
    let Prepared { trusted, closure, repo_idx, sbom } = prep;
    let installed = closure.install.clone();
    let composer = compose_disk::open(spec, &staging, &repo_idx, &*store);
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
    if device.is_some() {
        // The mountpoint or the staging tree's own directory, now empty.
        let _ = std::fs::remove_dir(&staging);
    }

    // A device target has already been written in place: to_raw/to_qcow2
    // exist to publish an intermediate at an operator's path, and there is no
    // intermediate. Copying a whole disk to a second file is not what
    // --target asked for.
    if let Some(dev) = &device {
        if !ctx.json {
            println!("composed onto {}", dev.path.display());
            println!("  {} written in place", crate::common::units::bytes(dev.bytes));
            for r in &dev.overridden {
                println!("  overridden: {r}");
            }
        }
        print_result(ctx, &installed, &dev.path);
        return Ok(());
    }
    let output = args
        .output
        .clone()
        .expect("a file target has an output path");

    // finalize writes the raw image beside the staging tree, that being the
    // one place guaranteed not to be inside the tree it is imaging. It is an
    // intermediate: publish it at the path the operator actually asked for,
    // in the shape they are going to use it in -- qcow2 for a VM, raw for a
    // medium that is written byte for byte. The intermediate stays put either
    // way; it is what mtools and debugfs inspect at an offset. Driving this
    // through compose_core rather than calling compose_disk::write_image
    // directly is deliberate -- compose() is what verifies the signatures.
    let label = match format {
        compose_disk::ImageFormat::Qcow2 => "qcow2",
        compose_disk::ImageFormat::Raw => "raw",
        compose_disk::ImageFormat::Iso => "iso",
    };
    let p = verbose::phase(label);
    match format {
        compose_disk::ImageFormat::Qcow2 => compose_disk::to_qcow2(&out.artifact, &output),
        compose_disk::ImageFormat::Raw | compose_disk::ImageFormat::Iso => {
            compose_disk::to_raw(&out.artifact, &output)
        }
    }
    .map_err(|e| Error::Compose(e.to_string()))?;
    p.done_with(output.display().to_string());
    if !ctx.json {
        println!("composed disk image: {}", output.display());
        println!("  raw intermediate: {}", out.artifact.display());
    }
    // Beside the published image, not the raw intermediate: the intermediate
    // is scratch, and the pair that travels together is image + document.
    crate::cmd::sbom::emit_sidecars(ctx, &args.reports, "image", &output, &sbom)?;
    print_result(ctx, &installed, &output);
    Ok(())
}

/// Remove a leftover staging tree and compose-disk's `<staging>.work`
/// sibling. Refused while anything is mounted under either: removal would
/// descend into the mount.
fn clear_staging(staging: &Path) -> Result<(), Error> {
    let work = staging.with_file_name(format!(
        "{}.work",
        staging.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()
    ));
    for dir in [staging, work.as_path()] {
        let Ok(abs) = std::fs::canonicalize(dir) else {
            continue;
        };
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|source| Error::Io { path: "/proc/self/mountinfo".into(), source })?;
        if let Some(m) = mounts_under(&mountinfo, &abs).first() {
            return Err(Error::Compose(format!(
                "{} is left from an earlier compose and still has {} mounted under it; \
                 unmount it and remove the tree",
                dir.display(),
                m.display()
            )));
        }
        crate::cmd::build::remove_tree(dir).map_err(|source| Error::Io { path: dir.to_path_buf(), source })?;
    }
    Ok(())
}

/// Mount points in `/proc/self/mountinfo` text at or below `dir`.
fn mounts_under(mountinfo: &str, dir: &Path) -> Vec<std::path::PathBuf> {
    mountinfo
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(|m| std::path::PathBuf::from(m.replace("\\040", " ").replace("\\011", "\t")))
        .filter(|m| m.starts_with(dir))
        .collect()
}

/// The layout and image spec a `type = "oci"` descriptor asks for, in its
/// own words: [oci].labels once parsed and then dropped, which is the
/// silent ignore the schema validator exists to prevent.
fn oci_spec(
    doc: &crate::common::composition_toml::CompositionToml,
) -> (crate::cli::OciLayout, compose_oci::ImageSpec) {
    // Validated at parse time: empty, merged or per-slice.
    let layout = match doc.oci.as_ref().map(|o| o.layer_strategy.as_str()) {
        Some("per-slice") => crate::cli::OciLayout::PerSlice,
        _ => crate::cli::OciLayout::Merged,
    };
    let mut spec = compose_oci::ImageSpec::default();
    if let Some(arch) = doc.meta.arch.as_deref() {
        spec.architecture = compose_oci::oci_arch(arch).to_string();
    }
    if let Some(o) = doc.oci.as_ref() {
        spec.labels = o.labels.clone();
    }
    // The tag a runtime shows; "latest" is only the fallback.
    if let Some(v) = doc.meta.version.as_deref() {
        spec.ref_name = v.to_string();
    }
    (layout, spec)
}

/// Where a device install mounts the target's root while installing onto it.
///
/// Under /run: it only ever holds a mountpoint. Named after the device, as
/// [`staging_for_device`] is, so two installs onto different disks cannot
/// collide.
fn install_root_for_device(dev: &Path) -> std::path::PathBuf {
    std::path::PathBuf::from("/run").join(format!("pkg-compose-{}.root", device_name(dev)))
}

fn device_name(dev: &Path) -> String {
    dev.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "disk".to_string())
}

/// Where a device target's closure is materialized before it is imaged.
///
/// `/var/tmp`, not `/tmp`: the staging tree is the whole closure uncompressed
/// -- call it 2.5 GiB for a desktop -- and `/tmp` is tmpfs. Named after the
/// device so two concurrent installs onto different disks cannot collide.
fn staging_for_device(dev: &Path) -> std::path::PathBuf {
    std::env::var_os("PKG_COMPOSE_SCRATCH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/var/tmp"))
        .join(format!("pkg-compose-{}.staging", device_name(dev)))
}

/// A baked seed runs the target's instance-setup against a mounted root, so
/// it needs `--target`. Refused here, before the closure is resolved, rather
/// than by compose-disk after it; a dry run writes nothing and is let through,
/// being how the installer sizes a disk before one is chosen.
/// The passphrase of an encrypted install, read from stdin before anything is
/// fetched or written. A dry run writes nothing, so it reads nothing.
fn root_encryption(
    doc: &crate::common::composition_toml::CompositionToml,
    descriptor: &Path,
    has_target: bool,
    dry_run: bool,
) -> Result<Option<compose_disk::RootEncryption>, Error> {
    use crate::common::composition_toml::Kind;
    let encrypted = doc.meta.kind == Kind::Disk
        && doc.disk.as_ref().is_some_and(|d| d.encrypt_root.is_some());
    if !encrypted {
        return Ok(None);
    }
    if !has_target {
        return Err(Error::InvalidArg(format!(
            "{}: [disk].encrypt_root is for an install onto a device and needs --target; \
             every copy of an image file would share its key",
            descriptor.display()
        )));
    }
    if dry_run {
        return Ok(None);
    }
    let passphrase = crate::common::root_passphrase::read_from_stdin()?;
    Ok(Some(compose_disk::RootEncryption { passphrase }))
}

fn check_baked_target(
    doc: &crate::common::composition_toml::CompositionToml,
    descriptor: &Path,
    has_target: bool,
    dry_run: bool,
) -> Result<(), Error> {
    if !doc.is_baked() || has_target || dry_run {
        return Ok(());
    }
    Err(Error::InvalidArg(format!(
        "{}: [seed] layout = \"baked\" writes the account into a root installed onto a device, \
         and needs --target. An image file is a published artifact, where a baked account is a \
         shared credential; use layout = \"nocloud\" with [disk].seed_mib for one.",
        descriptor.display()
    )))
}

/// Read the `[seed]` documents off disk into the spec compose-disk writes.
///
/// `user-data` is required and the other two are optional, which is what
/// instance-setup itself treats as legitimate. A missing `user-data` is an
/// error rather than an empty seed: a seed partition with nothing on it boots
/// to a machine with no account, and the failure surfaces at a login screen
/// hours later rather than here.
fn load_seed(
    doc: &crate::common::composition_toml::CompositionToml,
    descriptor: &Path,
    disk: &crate::common::composition_toml::DiskTable,
) -> Result<Option<compose_disk::SeedSpec>, Error> {
    let Some(dir) = doc.seed_dir(descriptor)? else {
        return Ok(None);
    };
    let table = doc.seed.as_ref().expect("seed_dir returned Some");
    let read = |name: &str, required: bool| -> Result<Option<String>, Error> {
        let p = dir.join(name);
        match std::fs::read_to_string(&p) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => Ok(None),
            Err(e) => Err(Error::Io { path: p, source: e }),
        }
    };
    let layout = if doc.is_baked() {
        compose_disk::SeedLayout::Baked
    } else {
        compose_disk::SeedLayout::NoCloud
    };
    Ok(Some(compose_disk::SeedSpec {
        layout,
        bytes: disk.seed_mib * 1024 * 1024,
        label: match layout {
            compose_disk::SeedLayout::Baked => String::new(),
            compose_disk::SeedLayout::NoCloud => table
                .label
                .clone()
                .unwrap_or_else(|| compose_disk::NOCLOUD_LABEL.to_string()),
        },
        meta_data: read("meta-data", false)?,
        user_data: read("user-data", true)?,
        network_config: read("network-config", false)?,
    }))
}

/// The `[guest]` table as compose-disk's config, with the `[disk]` settings
/// that shape it. `[guest]` absent means compose the packages and nothing
/// else. For a disk that is rarely what anyone wants, but it is a real shape
/// (an image someone configures later), so it is not forced.
fn guest_config(
    doc: &crate::common::composition_toml::CompositionToml,
    d: &crate::common::composition_toml::DiskTable,
    root: compose_disk::RootShape,
    iso: bool,
) -> Option<compose_disk::GuestConfig> {
    doc.guest.as_ref().map(|g| {
        let mut gc = compose_disk::GuestConfig {
            esp_label: d.esp_label.clone(),
            root_shell: g.root_shell.clone(),
            dhcp: g.dhcp,
            boot_timeout: g.boot_timeout,
            boot_extra: g.boot_extra,
            seed_boot_entries: g.seed_boot_entries,
            root_password_hash: g.root_password_hash.clone(),
            autologin_console: g.autologin_console.clone(),
            graphical_autologin: g.graphical_autologin.clone(),
            // for_root, not default(): the root shape settles the
            // cmdline as much as it settles the fstab, and a btrfs
            // image whose cmdline does not name the @ subvolume is
            // refused rather than composed unbootable.
            ..compose_disk::GuestConfig::for_root(root)
        };
        if let Some(id) = &g.machine_id {
            gc.machine_id = id.clone();
        }
        gc.initrd = match d.initrd.as_str() {
            "dracut" => compose_disk::Initrd::Dracut,
            // Validated at parse time, so anything else cannot reach here.
            _ => compose_disk::Initrd::None,
        };
        // An ISO's default names its own volume id, which is the
        // descriptor's root_label rather than a pinned constant.
        if iso {
            gc.cmdline = compose_disk::iso_cmdline(&d.root_label);
        }
        // [disk].cmdline and [guest].cmdline mean the same thing;
        // the guest table wins because that is where boot policy is.
        if let Some(c) = g.cmdline.clone().or_else(|| d.cmdline.clone()) {
            gc.cmdline = c;
        }
        gc
    })
}

fn closure_document(kind: &str, install: &[pkg_resolve::Selected], output: &Path) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "kind": kind,
        "output": output.display().to_string(),
        // release and digest are here for the benefit of a caller
        // fingerprinting the plan to decide whether anything moved.
        // Without them a rebuild at the same version -- which is what a
        // release bump produces, and the common case -- looks identical
        // to no change at all. The digest is the payload sha256, so it
        // moves on any rebuild whatsoever.
        "install": install.iter().map(|s| serde_json::json!({
            "name": s.id.name,
            "subpkg": s.id.subpkg,
            "version": s.version,
            "release": s.release,
            "digest": s.digest,
        })).collect::<Vec<_>>(),
    })
}

/// The closure the artifact at `output` was composed from, so a caller
/// records what was installed rather than resolving a second time.
fn print_result(ctx: &Ctx, installed: &[pkg_resolve::Selected], output: &Path) {
    if ctx.json {
        let v = closure_document("compose-result", installed, output);
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    }
}

fn print_closure(c: &pkg_resolve::Closure, ctx: &Ctx, output: &Path) -> Result<(), Error> {
    if ctx.json {
        let v = closure_document("compose-plan", &c.install, output);
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    // Counted in subpackages, which is what the closure is and what the
    // apply will fetch -- the collapse below is presentation, and a count
    // that moved with it would make two --collapse levels disagree about how
    // big the same image is.
    println!("compose closure ({} package(s)) -> {}", c.install.len(), output.display());
    for line in super::install::selected_lines(&c.install, collapse::package_level(ctx.collapse)?) {
        println!("  + {line}");
    }
    Ok(())
}

/// Compose from a `composition.toml` rather than from argv.
///
/// The descriptor names its own backend in `[composition].type`, so this
/// dispatches rather than requiring a subcommand. The point is repeatability:
/// the same file produces the same artifact, reviewable in git, instead of a
/// command line someone has to retype correctly.
pub fn from_composition(ctx: &Ctx, mut args: crate::cli::ComposeArgs) -> Result<(), Error> {
    use crate::common::composition_toml::{default_output, CompositionToml, Kind};

    let Some(path) = args.composition.as_deref() else {
        return Err(Error::InvalidArg(
            "compose needs either --composition=<file.toml> or a backend subcommand \
             (root | slice | oci | image | squashfs); see `pkg compose --help`"
                .into(),
        ));
    };
    let doc = CompositionToml::load(path)?;
    let name = doc.meta.name.clone();
    let mut encryption = root_encryption(&doc, path, args.target.is_some(), args.dry_run)?;

    // Repos named by the descriptor replace whatever the command line
    // configured, so a composition is reproducible from the file alone rather
    // than depending on the invoking shell's --repo. An empty [[repos]] keeps
    // the command-line behaviour, so existing invocations are unaffected.
    let resolved = doc.resolve_repos(path, &ctx.configured, &ctx.repos_dir)?;
    // Keys the descriptor names, those of the command line, and for every
    // repo with no named key, the targets keys its own root chain enrolled.
    let mut trust_key = doc.trust_keys(path)?;
    trust_key.extend(args.trust_key.iter().cloned());
    let walked: Vec<&crate::common::repos::RepoConfig> = if resolved.is_empty() {
        ctx.configured.iter().collect()
    } else {
        resolved.iter().filter(|r| r.walk_chain).map(|r| &r.config).collect()
    };
    for cfg in walked {
        trust_key.extend(crate::common::chain_keys::targets_keys(cfg)?);
    }
    trust_key.sort();
    trust_key.dedup();
    if trust_key.is_empty() {
        return Err(Error::InvalidArg(format!(
            "{}: no trust keys; name the repos in the descriptor, give an entry \
             a trust_key or trust_key_file, or pass --trust-key",
            path.display()
        )));
    }
    let repo_cfgs: Vec<crate::common::repos::RepoConfig> =
        resolved.into_iter().map(|r| r.config).collect();
    let owned_ctx;
    let ctx = if repo_cfgs.is_empty() {
        ctx
    } else {
        let mut c = ctx.clone();
        if let Some(first) = repo_cfgs.iter().find_map(|r| r.path.clone()) {
            // Keep the single-dir fields coherent for anything that still
            // reads them; the chain is what actually resolves.
            c.repo_dir = first.clone();
            c.payload_dir = first;
        }
        c.configured = repo_cfgs;
        // A descriptor's repos are the whole answer: leave the URL/tuf pair
        // empty so build_chain takes the configured path rather than a
        // half-inherited remote one.
        c.repo_url.clear();
        c.tuf_root.clear();
        owned_ctx = c;
        &owned_ctx
    };
    let closure = doc.packages.needed.clone();

    if !doc.packages.excluded.is_empty() {
        // Named rather than ignored: a descriptor that lists exclusions and
        // gets none applied is worse than one that refuses.
        return Err(Error::InvalidArg(format!(
            "{}: [packages].excluded is not implemented yet ({} entry/entries)",
            path.display(),
            doc.packages.excluded.len()
        )));
    }

    let ext = match doc.meta.kind {
        Kind::Disk if doc.disk_or_default().format == "iso" => "iso",
        Kind::Disk => "qcow2",
        Kind::Oci => "oci",
        Kind::Wsl => "wsl",
        Kind::Slice => "erofs",
        Kind::Fhs => "root",
        Kind::Pkgtar => "pkgtar",
        Kind::Pins => "pins.toml",
        Kind::Squashfs => "squashfs",
    };
    // A device target publishes no file, so it takes the place of the output
    // path entirely rather than defaulting one beside the descriptor -- which
    // on the live medium is a read-only /usr in any case.
    if args.target.is_some() && doc.meta.kind != Kind::Disk {
        return Err(Error::InvalidArg(format!(
            "{}: --target composes onto a block device, which only type = \"disk\" produces \
             ({} here)",
            path.display(),
            doc.meta.kind.as_str()
        )));
    }
    check_baked_target(&doc, path, args.target.is_some(), args.dry_run)?;
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| default_output(path, &name, ext));
    let named = args.target.clone().unwrap_or_else(|| output.clone());

    if !ctx.json {
        println!(
            "composition {} ({}) -> {}",
            name,
            doc.meta.kind.as_str(),
            named.display()
        );
    }

    args.reports.sbom_subject = doc.meta.sbom_subject();
    let inputs = ComposeInputs {
        closure,
        include_subpkgs: doc.packages.include_subpkgs.clone(),
        trust_key,
        dry_run: args.dry_run,
    };
    match doc.meta.kind {
        Kind::Disk => {
            let d = doc.disk_or_default();
            // Validated at parse time, so anything else cannot reach here.
            let iso = d.format == "iso";
            let root = match d.filesystem_root.as_str() {
                _ if iso => compose_disk::RootShape::LiveIso,
                "xfs" => compose_disk::RootShape::WritableXfs,
                "btrfs" => compose_disk::RootShape::WritableBtrfs,
                "erofs" => compose_disk::RootShape::ReadOnlyErofs,
                _ => compose_disk::RootShape::WritableExt4,
            };
            let guest = guest_config(&doc, &d, root, iso);
            let seed = load_seed(&doc, path, &d)?;
            let format = match d.format.as_str() {
                "raw" => compose_disk::ImageFormat::Raw,
                "iso" => compose_disk::ImageFormat::Iso,
                // Validated at parse time, so anything else cannot reach here.
                _ => compose_disk::ImageFormat::Qcow2,
            };
            let spec = compose_disk::DiskImageSpec {
                // Zero means "as small as the closure allows", which only the
                // read-only shape can answer: its root is built before the
                // partitions are cut. Validated at parse time, so a writable
                // root cannot reach here with 0.
                size: match d.size_mib {
                    0 => compose_disk::DiskSize::Smallest,
                    mib => compose_disk::DiskSize::Bytes(mib * 1024 * 1024),
                },
                esp_bytes: d.esp_mib * 1024 * 1024,
                esp_label: d.esp_label.clone(),
                root_label: d.root_label.clone(),
                guest,
                seed,
                root,
                // Validated at parse time: hybrid only reaches here for an ISO.
                firmware: match d.firmware.as_str() {
                    "hybrid" => compose_disk::Firmware::Hybrid,
                    _ => compose_disk::Firmware::Uefi,
                },
                roots: crate::common::roots::roots_of(&inputs.closure),
                encryption: encryption.take(),
                ..compose_disk::DiskImageSpec::default()
            };
            image_with_format(
                ctx,
                crate::cli::ComposeImageArgs {
                    output: args.target.is_none().then_some(output),
                    target: args.target.clone(),
                    inputs,
                    force: args.force,
                    reports: args.reports.clone(),
                },
                spec,
                format,
            )
        }
        Kind::Slice => slice(
            ctx,
            crate::cli::ComposeSliceArgs {
                output,
                inputs,
                reports: args.reports.clone(),
            },
        ),
        Kind::Oci => {
            let (layout, spec) = oci_spec(&doc);
            oci_with(
                ctx,
                crate::cli::ComposeOciArgs {
                    output,
                    inputs,
                    layout,
                    reports: args.reports.clone(),
                },
                spec,
            )
        }
        Kind::Wsl => wsl(
            ctx,
            crate::cli::ComposeOciArgs {
                output,
                inputs,
                layout: crate::cli::OciLayout::Merged,
                reports: args.reports.clone(),
            },
        ),
        Kind::Fhs => root(
            ctx,
            crate::cli::ComposeRootArgs {
                output,
                inputs,
                state_dir: None,
                reports: args.reports.clone(),
            },
        ),
        Kind::Pins => pins(ctx, &name, output, &inputs, &args.reports),
        Kind::Squashfs => squashfs_with(
            ctx,
            ComposeSquashfsArgs {
                output,
                inputs,
                compression: None,
                level: None,
                block_size_kib: None,
                reports: args.reports.clone(),
            },
            doc.squashfs_options(),
        ),
        // pkgtar is `pkg bundle create`, which needs a --tuf-dir this
        // descriptor has no field for. Refused by name rather than composed
        // into something else.
        Kind::Pkgtar => Err(Error::InvalidArg(format!(
            "{}: type = \"pkgtar\" is produced by `pkg bundle create`, which needs a \
             --tuf-dir; it is not composable from a descriptor yet",
            path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::composition_toml::CompositionToml;

    fn disk_doc(disk: &str, guest: &str) -> CompositionToml {
        CompositionToml::parse(
            &format!(
                "[composition]\nname = \"t\"\ntype = \"disk\"\n\
                 [packages]\nneeded = [\"+sys\"]\n[disk]\n{disk}\n{guest}"
            ),
            Path::new("t.toml"),
        )
        .expect("parse")
    }

    #[test]
    fn an_encrypted_root_needs_a_target_and_a_dry_run_reads_no_passphrase() {
        let plain = disk_doc("initrd = \"dracut\"", "[guest]");
        assert!(root_encryption(&plain, Path::new("t.toml"), false, false).unwrap().is_none());
        assert!(root_encryption(&plain, Path::new("t.toml"), true, false).unwrap().is_none());

        let enc = disk_doc("initrd = \"dracut\"\nencrypt_root = \"luks2\"", "[guest]");
        let e = root_encryption(&enc, Path::new("t.toml"), false, false).unwrap_err().to_string();
        assert!(e.contains("--target") && e.contains("share its key"), "{e}");
        let e = root_encryption(&enc, Path::new("t.toml"), false, true).unwrap_err().to_string();
        assert!(e.contains("--target"), "an image file is refused in a dry run too: {e}");
        assert!(root_encryption(&enc, Path::new("t.toml"), true, true).unwrap().is_none());
    }

    #[test]
    fn mounts_under_matches_the_dir_and_below_only() {
        let info = "22 1 0:21 / /proc rw - proc proc rw\n\
                    40 22 8:1 / /srv/img.staging/boot rw - ext4 /dev/sda1 rw\n\
                    41 22 8:2 / /srv/img.staging2 rw - ext4 /dev/sda2 rw\n\
                    42 22 8:3 / /srv/with\\040space rw - ext4 /dev/sda3 rw\n";
        assert_eq!(
            mounts_under(info, Path::new("/srv/img.staging")),
            [Path::new("/srv/img.staging/boot")]
        );
        assert_eq!(mounts_under(info, Path::new("/srv/with space")), [Path::new("/srv/with space")]);
    }

    #[test]
    fn clear_staging_removes_a_read_only_tree_and_its_work_sibling() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join("img.staging");
        let ro = staging.join("usr/share");
        std::fs::create_dir_all(&ro).unwrap();
        std::fs::write(ro.join("f"), b"x").unwrap();
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        std::fs::create_dir_all(tmp.path().join("img.staging.work/iso-tree")).unwrap();
        std::fs::write(tmp.path().join("img.qcow2"), b"keep").unwrap();

        clear_staging(&staging).unwrap();
        assert!(!staging.exists());
        assert!(!tmp.path().join("img.staging.work").exists());
        assert!(tmp.path().join("img.qcow2").exists());
        clear_staging(&staging).unwrap();
    }

    #[test]
    fn an_oci_descriptor_reaches_the_image_spec_in_its_own_words() {
        let doc = CompositionToml::parse(
            "[composition]\nname = \"t\"\ntype = \"oci\"\narch = \"x86_64\"\nversion = \"2026.09\"\n\
             [packages]\nneeded = [\"+sys\"]\n\
             [oci]\nlayer_strategy = \"per-slice\"\nlabels = { \"org.opencontainers.image.title\" = \"t\" }",
            Path::new("t.toml"),
        )
        .expect("parse");
        let (layout, spec) = oci_spec(&doc);
        assert_eq!(layout, crate::cli::OciLayout::PerSlice);
        assert_eq!(spec.architecture, compose_oci::oci_arch("x86_64"));
        assert_eq!(spec.ref_name, "2026.09");
        assert_eq!(spec.labels.get("org.opencontainers.image.title").map(String::as_str), Some("t"));

        let bare = CompositionToml::parse(
            "[composition]\nname = \"t\"\ntype = \"oci\"\n[packages]\nneeded = [\"+sys\"]",
            Path::new("t.toml"),
        )
        .expect("parse");
        let (layout, spec) = oci_spec(&bare);
        assert_eq!(layout, crate::cli::OciLayout::Merged);
        assert_eq!(spec.ref_name, compose_oci::ImageSpec::default().ref_name);
    }

    fn initrd_of(doc: &CompositionToml) -> Option<compose_disk::Initrd> {
        let d = doc.disk_or_default();
        guest_config(doc, &d, compose_disk::RootShape::WritableExt4, false).map(|g| g.initrd)
    }

    #[test]
    fn disk_initrd_reaches_the_guest_config() {
        let doc = disk_doc("initrd = \"dracut\"", "[guest]");
        assert_eq!(initrd_of(&doc), Some(compose_disk::Initrd::Dracut));
        let doc = disk_doc("initrd = \"none\"", "[guest]");
        assert_eq!(initrd_of(&doc), Some(compose_disk::Initrd::None));
        let doc = disk_doc("", "[guest]");
        assert_eq!(initrd_of(&doc), Some(compose_disk::Initrd::None));
    }

    #[test]
    fn no_guest_table_means_no_guest_config() {
        assert_eq!(initrd_of(&disk_doc("", "")), None);
    }
}
