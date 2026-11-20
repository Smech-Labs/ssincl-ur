//! `pkg build`: build a recipe directory into a signed local repo.
//!
//! The contributor build. The sysroot resolves from the configured chain --
//! the published `+build` floor, `+build-<probe>` for the winning probe, and
//! the recipe's own `[build_deps]` -- closed under runtime requires and
//! composed with compose-fhs. The output is published through repo-server,
//! signed with the `pkg keygen` key. This is not the verifying replay; that
//! is `pkg provenance rebuild`. See docs/components/pkg-cli.md, "Local
//! builds".

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use autobuilder_core::{
    BuildDeps, BuildResult, PackageIdentity, RunConfig, SeccompDenyAction, StripPolicy,
    UpstreamTree,
};
use pkg_format::Manifest;
use pkg_resolve::{Closure, Goal, PackageId, PackageSpec, RepoIndex, ResolveMode, Resolver};
use pkg_sign::{PrivateKey, PublicKey};
use repo_server::{PinSet, PublishItem, PublishOutcome};

use crate::cli::BuildArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{
    build_chain, cache, payload_store_for_build, repo::Facet, subpkg::split_subpkg, verbose,
};

const FLOOR_SET: &str = "build";
/// The dispatcher stages this into every stripping build; eu-strip lives in it.
const STRIP_TOOLCHAIN: &str = "elfutils";

/// Which subpkgs a bare name stages -- the dispatcher's two rules, so the
/// published floor means the same thing to it and to us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Executed by the build (the floor, probe tools): never `dev`.
    Host,
    /// Compiled against (`[build_deps]`, `--with`): `dev` included.
    Build,
}

impl Kind {
    fn admits(self, subpkg: &str) -> bool {
        match self {
            Kind::Host => matches!(subpkg, "bin" | "data" | "lib" | "main"),
            Kind::Build => {
                let class = subpkg.split('/').next().unwrap_or(subpkg);
                !matches!(
                    class,
                    "debug" | "debugsrc" | "source" | "mod" | "man" | "info" | "doc" | "lang"
                )
            }
        }
    }

    fn label(self) -> &'static str {
        match self {
            Kind::Host => "host (bin/data/lib)",
            Kind::Build => "build-relevant",
        }
    }
}

/// One subpackage published into `--out`.
#[derive(Debug)]
struct Artifact {
    name: String,
    subpkg: String,
    version: String,
    release: u32,
    arch: String,
    sha256: String,
}

pub fn run(ctx: &Ctx, args: BuildArgs) -> Result<(), Error> {
    let args = absolute_paths(args)?;
    let (key_path, key) = super::keygen::load_build_key()?;
    let public_key = pkg_sign::encode_pubkey(&key.public_key());
    let tree = UpstreamTree::load(&args.recipe)
        .map_err(|e| Error::Build(format!("load recipe {}: {e}", args.recipe.display())))?;
    let rh = &tree.recipe.recipe;
    let nvr = format!("{}-{}-{}", rh.name, rh.version, rh.release);
    let work = args
        .work
        .clone()
        .unwrap_or_else(|| crate::common::cache::base().join("build").join(&nvr));
    verbose::log(
        1,
        format!(
            "build {nvr}: key {}, scratch {}",
            key_path.display(),
            work.display()
        ),
    );
    if args.work.is_some() {
        claim_work_dir(&work)?;
    }

    let result = build_in(ctx, &args, &tree, key, &work);
    keep_downloads_in_budget(&tree, args.cache_size);
    if work.exists() {
        match scratch_fate(result.is_ok(), args.keep) {
            Scratch::Remove => {
                if let Err(e) = remove_tree(&work) {
                    eprintln!(
                        "build: could not remove scratch tree {}: {e}",
                        work.display()
                    );
                }
            }
            Scratch::Kept => eprintln!("build: kept scratch tree at {}", work.display()),
            Scratch::KeptFailed => eprintln!("build: failed; scratch tree kept at {}", work.display()),
        }
    }
    let published = result?;
    print!("{}", report(ctx.json, &args.out, &published, &public_key));
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Scratch {
    Remove,
    Kept,
    KeptFailed,
}

/// A failed build's tree is always kept for inspection, whatever `--keep` says.
fn scratch_fate(ok: bool, keep: bool) -> Scratch {
    match (ok, keep) {
        (true, false) => Scratch::Remove,
        (true, true) => Scratch::Kept,
        (false, _) => Scratch::KeptFailed,
    }
}

/// `--cache-size 0` keeps nothing, so payloads are not written through at all.
fn build_blob_cache(cache_size: u64) -> Option<PathBuf> {
    (cache_size > 0).then(cache::build_blobs_dir)
}

fn build_in(
    ctx: &Ctx,
    args: &BuildArgs,
    tree: &UpstreamTree,
    key: PrivateKey,
    work: &Path,
) -> Result<Vec<Artifact>, Error> {
    let io = |p: &Path| {
        let p = p.to_path_buf();
        move |source| Error::Io { path: p, source }
    };
    let rh = &tree.recipe.recipe;
    let detect_root = work.join("detect");
    let sysroot = work.join("sysroot");
    let sysroot_state = work.join("sysroot-state");
    let build_root = work.join("build");
    let cache_root = cache::sources_dir();
    for d in [&detect_root, &sysroot, &sysroot_state, &build_root] {
        remove_tree(d).map_err(io(d))?;
    }
    for d in [&sysroot, &sysroot_state, &build_root, &cache_root] {
        std::fs::create_dir_all(d).map_err(io(d))?;
    }
    // Before fetching: a concurrent build's trim then takes older entries first.
    mark_sources_used(&cache_root, tree.recipe.sources.sources.iter().map(|s| s.sha256.as_str()));
    let probes = autobuilder_probes::default_probes();

    let p = verbose::phase("detect probe");
    let winners = autobuilder_core::detect(
        tree,
        &probes,
        &RunConfig {
            work_root: detect_root.clone(),
            cache_root: cache_root.clone(),
            scratch_base: None,
            sysroot: None,
            identity_hint: None,
            closure_manifests: Vec::new(),
            strip: StripPolicy::Off,
            seccomp: SeccompDenyAction::SoftGap,
            license_reference_dir: None,
            cve_journal_path: None,
        },
    )
    .map_err(|e| Error::Build(format!("detect probe for {}: {e}", rh.name)))?;
    let _ = remove_tree(&detect_root);
    if winners.is_empty() {
        return Err(Error::Build(format!(
            "no build probe applies to {}'s source tree -- it needs a build-system marker \
             one of the probes recognizes (configure, CMakeLists.txt, meson.build, \
             Cargo.toml, Makefile, ...)",
            rh.name
        )));
    }
    p.done_with(winners.join(", "));

    let p = verbose::phase("resolve buildroot");
    let chain = build_chain(ctx, false, Facet::Resolve)?;
    let heads = chain.shadowed_index();
    let specs = buildroot_specs(
        &chain.merged_sets(),
        &winners,
        &tree.recipe.build_deps,
        &args.with,
    )?;
    let mut goals = buildroot_goals(&heads, &specs)?;
    let mut closure = resolve_buildroot(&heads, &goals)?;
    let pc = pkgconfig_goals(
        &heads,
        || chain.shadowed_index(),
        &closure,
        &tree.recipe.build_deps,
        &args.with,
    )?;
    if !pc.is_empty() {
        goals.extend(pc);
        closure = resolve_buildroot(&heads, &goals)?;
    }
    for s in &closure.install {
        verbose::log(
            3,
            format!("buildroot + {}/{} {}", s.id.name, s.id.subpkg, s.nvr()),
        );
    }
    let idx = super::compose::closure_index(ctx, &heads, &closure, &[])?;
    let closure_manifests: Vec<Manifest> = closure
        .install
        .iter()
        .filter_map(|s| idx.exact(s).cloned())
        .collect();
    p.done_with(format!(
        "{} goal(s), {} package(s)",
        goals.len(),
        closure.install.len()
    ));

    let p = verbose::phase(format!("compose sysroot {}", sysroot.display()));
    let own = pkg_sign::encode_pubkey(&key.public_key());
    let trusted = trusted_keys(ctx, &own, &args.trust_key)?;
    let blob_cache = build_blob_cache(args.cache_size);
    let store = payload_store_for_build(ctx, blob_cache)?;
    crate::common::progress::expect_closure(&idx, closure.install.iter());
    let composer = compose_fhs::FhsComposer::open_at(&sysroot_state, &sysroot, &idx, &*store)
        .map_err(|e| Error::Compose(e.to_string()))?;
    compose_core::compose(composer, closure, compose_fhs::DEFAULT_MODE, &idx, &trusted)
        .map_err(|e| Error::Compose(e.to_string()))?;
    pkg_build::build_users(&sysroot).map_err(|e| Error::Build(e.to_string()))?;
    p.done();
    require_shell(&sysroot)?;

    let strip = if sysroot.join("usr/bin/eu-strip").exists() {
        StripPolicy::SeparateRequired
    } else {
        StripPolicy::Separate
    };
    let config = RunConfig {
        work_root: build_root,
        cache_root,
        scratch_base: None,
        sysroot: Some(sysroot),
        identity_hint: Some(PackageIdentity {
            name: rh.name.clone(),
            version: rh.version.clone(),
            release: rh.release,
            arch: rh
                .arch
                .clone()
                .unwrap_or_else(|| std::env::consts::ARCH.to_string()),
        }),
        closure_manifests,
        strip,
        seccomp: SeccompDenyAction::SoftGap,
        license_reference_dir: None,
        cve_journal_path: None,
    };
    eprintln!("build: building {} in sandbox", rh.name);
    let built = autobuilder_core::run(tree, &probes, &config, Some(&key))
        .map_err(|e| Error::Build(format!("{}: {e}", rh.name)))?;
    for w in &built.warnings {
        eprintln!("build: warning [{}]: {}", w.kind, w.message);
    }
    if built.manifests.is_empty() {
        return Err(Error::Build(format!(
            "{} built but produced no subpackages",
            rh.name
        )));
    }

    let p = verbose::phase(format!("publish into {}", args.out.display()));
    let out = publish(&args.out, key, &built, args.replace)?;
    p.done_with(format!("{} subpackage(s)", out.len()));
    Ok(out)
}

/// Mark this recipe's sources used, then trim both download caches to
/// `budget`; best-effort, a cache that cannot be trimmed costs disk, never the build.
fn keep_downloads_in_budget(tree: &UpstreamTree, budget: u64) {
    let sources = cache::sources_dir();
    mark_sources_used(&sources, tree.recipe.sources.sources.iter().map(|s| s.sha256.as_str()));
    let blobs = cache::build_blobs_dir();
    let (n, freed) = cache::trim_to_budget(&[&blobs, &sources], budget);
    if n > 0 {
        verbose::log(
            1,
            format!(
                "download cache: dropped {n} entr{} ({})",
                if n == 1 { "y" } else { "ies" },
                crate::common::units::human_bytes(freed)
            ),
        );
    }
}

fn mark_sources_used<'a>(dir: &Path, shas: impl IntoIterator<Item = &'a str>) {
    for sha in shas {
        let Ok(p) = autobuilder_core::cache_path(dir, sha) else {
            continue;
        };
        if let Some(f) = cache::open_entry(&p) {
            cache::mark_used(&f);
        }
    }
}

/// Absolute, since the sandbox pivots and pkg-build refuses a relative staging path.
fn absolute_paths(mut args: BuildArgs) -> Result<BuildArgs, Error> {
    let cwd = std::env::current_dir().map_err(|source| Error::Io {
        path: PathBuf::from("."),
        source,
    })?;
    let absolute = |p: &Path| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            cwd.join(p)
        }
    };
    args.recipe = absolute(&args.recipe);
    args.out = absolute(&args.out);
    args.work = args.work.as_deref().map(absolute);
    Ok(args)
}

fn resolve_buildroot(heads: &RepoIndex, goals: &[Goal]) -> Result<Closure, Error> {
    let resolver = Resolver::from_repo(heads).with_mode(ResolveMode::Build);
    resolver
        .resolve(goals)
        .map_err(|e| Error::Resolve(resolver.explain_failure(&e)))
}

/// The farm worker's pkg-config pass: explicit `pkgconfig:` deps plus the
/// `.pc` Requires of the declared deps, as extra install goals. Empty in the
/// common case, so the buildroot resolves once.
fn pkgconfig_goals(
    heads: &RepoIndex,
    fresh_index: impl FnOnce() -> RepoIndex,
    closure: &Closure,
    deps: &BuildDeps,
    with: &[String],
) -> Result<Vec<Goal>, Error> {
    let staged: Vec<Manifest> = closure
        .install
        .iter()
        .filter_map(|s| heads.exact(s).cloned())
        .collect();
    let all = deps.needed.iter().chain(&deps.host_only).chain(with);
    let (explicit, named): (Vec<&String>, Vec<&String>) =
        all.partition(|d| pkg_sysroot::is_pkgconfig_dep(d));
    let declared_ids: BTreeSet<PackageId> = named
        .iter()
        .filter_map(|d| expand(heads, d, Kind::Build).ok())
        .flatten()
        .collect();
    let declared: Vec<Manifest> = staged
        .iter()
        .filter(|m| declared_ids.contains(&PackageId::from_manifest(m)))
        .cloned()
        .collect();
    let mut reqs: Vec<String> = explicit.into_iter().cloned().collect();
    reqs.extend(pkg_sysroot::inherited_pkgconfig_reqs(&declared, &staged));
    reqs.sort();
    reqs.dedup();
    if reqs.is_empty() {
        return Ok(Vec::new());
    }
    let ids = pkg_sysroot::pkgconfig_closure(fresh_index(), &staged, &reqs)
        .map_err(|e| Error::Resolve(e.to_string()))?;
    verbose::log(1, format!("buildroot: pkg-config closure adds {} package(s) for {}", ids.len(), reqs.join(", ")));
    Ok(ids
        .into_iter()
        .map(|id| Goal::Install(PackageSpec::any(id)))
        .collect())
}

/// Every spec the buildroot is made of, each with the rule its bare names
/// follow. The floor is required; a probe with no `+build-<probe>` set simply
/// needs nothing past the floor.
fn buildroot_specs(
    sets: &pkg_set::MergedSets,
    probes: &[String],
    deps: &BuildDeps,
    with: &[String],
) -> Result<Vec<(String, Kind)>, Error> {
    if !sets.contains(FLOOR_SET) {
        return Err(Error::Build(format!(
            "no repo in the chain publishes +{FLOOR_SET}, the build floor every recipe \
             is staged onto; configure one that does"
        )));
    }
    let members = |set: &str| sets.expand(set).map_err(|e| Error::Set(e.to_string()));
    let mut specs: Vec<(String, Kind)> = Vec::new();
    specs.extend(members(FLOOR_SET)?.into_iter().map(|m| (m, Kind::Host)));
    for probe in probes {
        let set = format!("{FLOOR_SET}-{probe}");
        if sets.contains(&set) {
            specs.extend(members(&set)?.into_iter().map(|m| (m, Kind::Host)));
        }
    }
    let declared = deps
        .needed
        .iter()
        .chain(&deps.host_only)
        .chain(with)
        .filter(|d| !pkg_sysroot::is_pkgconfig_dep(d));
    specs.extend(declared.map(|d| (d.clone(), Kind::Build)));
    specs.push((STRIP_TOOLCHAIN.to_string(), Kind::Build));
    Ok(specs)
}

/// Install goals for every spec, deduped. Every miss is collected and
/// reported at once: a buildroot short three packages should say so in one
/// run, not three.
fn buildroot_goals(idx: &RepoIndex, specs: &[(String, Kind)]) -> Result<Vec<Goal>, Error> {
    let mut ids: BTreeSet<PackageId> = BTreeSet::new();
    let mut misses: Vec<String> = Vec::new();
    for (spec, kind) in specs {
        match expand(idx, spec, *kind) {
            Ok(found) => ids.extend(found),
            Err(e) => {
                if !misses.contains(&e) {
                    misses.push(e);
                }
            }
        }
    }
    if !misses.is_empty() {
        return Err(Error::Build(format!(
            "the chain cannot supply the buildroot:\n  {}",
            misses.join("\n  ")
        )));
    }
    Ok(ids
        .into_iter()
        .map(|id| Goal::Install(PackageSpec::any(id)))
        .collect())
}

fn expand(idx: &RepoIndex, spec: &str, kind: Kind) -> Result<Vec<PackageId>, String> {
    let (name, subpkg) = split_subpkg(spec);
    let present: BTreeSet<&str> = idx
        .ids()
        .filter(|id| id.name == name)
        .map(|id| id.subpkg.as_str())
        .collect();
    if present.is_empty() {
        return Err(format!("{spec}: no repo in the chain pins {name}"));
    }
    match subpkg {
        Some(s) if present.contains(s) => Ok(vec![PackageId::new(name, s)]),
        Some(s) => Err(format!("{spec}: {name} has no subpackage {s}")),
        None => {
            let ids: Vec<PackageId> = present
                .iter()
                .filter(|s| kind.admits(s))
                .map(|s| PackageId::new(name, *s))
                .collect();
            if ids.is_empty() {
                return Err(format!(
                    "{spec}: none of {name}'s subpackages ({}) is {} content",
                    present.iter().copied().collect::<Vec<_>>().join(", "),
                    kind.label()
                ));
            }
            Ok(ids)
        }
    }
}

/// The keys that signed this system's installed packages, this contributor's
/// own build key, and any given: one flat set, any key for any name. A local
/// build chains what earlier local builds, bundles and path repos produced,
/// so a key is not scoped to the names it signed here, unlike `pkg offline`.
fn trusted_keys(ctx: &Ctx, own: &str, extra: &[String]) -> Result<Vec<PublicKey>, Error> {
    let from_state =
        crate::common::signers::learned(crate::common::signers::installed_signers(ctx), true, Error::Build)?;
    let learned = from_state.len();
    let mut hex: BTreeSet<String> = from_state;
    hex.insert(own.to_string());
    hex.extend(extra.iter().cloned());
    verbose::log(
        1,
        format!(
            "trust: {} key(s) -- {learned} from installed state, the build key, {} given",
            hex.len(),
            extra.len()
        ),
    );
    crate::common::signers::decode_keys(&hex, Error::Build)
}

fn publish(
    out: &Path,
    key: PrivateKey,
    built: &BuildResult,
    replace: bool,
) -> Result<Vec<Artifact>, Error> {
    std::fs::create_dir_all(out).map_err(|source| Error::Io {
        path: out.to_path_buf(),
        source,
    })?;
    let repo = repo_server::Repo::open(out)
        .map_err(|e| Error::Build(format!("open {}: {e}", out.display())))?;
    let signer = pkg_tuf::Signer::new(key).map_err(|e| Error::Build(format!("TUF signer: {e}")))?;
    let head = &built.manifests[0].package;
    if replace {
        let arches: BTreeSet<&str> = built
            .manifests
            .iter()
            .map(|m| m.package.arch.as_str())
            .collect();
        for arch in arches {
            match repo.retract_package_nvra(
                &signer,
                &head.name,
                &head.version,
                head.release as u64,
                arch,
            ) {
                Ok(r) => verbose::log(
                    1,
                    format!(
                        "replace: retracted {} pkg-meta",
                        r.removed_target_keys.len()
                    ),
                ),
                Err(repo_server::Error::RetractNoMatch { .. })
                | Err(repo_server::Error::TufMetadataMissing { .. }) => {}
                Err(e) => return Err(Error::Build(format!("retract before replace: {e}"))),
            }
        }
    }
    let items: Vec<PublishItem> = built
        .manifests
        .iter()
        .zip(&built.payloads)
        .map(|(m, (_, payload))| PublishItem {
            name: m.package.name.clone(),
            subpkg: m.package.subpkg.clone(),
            version: m.package.version.clone(),
            release: m.package.release as u64,
            arch: m.package.arch.clone(),
            claimed_sha256: m.payload.sha256.clone(),
            manifest_bytes: pkg_format::canonical_bytes(m),
            payload_path: payload.clone(),
        })
        .collect();
    let pins_path = out.join(repo_server::PROVISIONAL_PINS_FILE);
    let existing = match std::fs::read(&pins_path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => return Err(Error::Io { path: pins_path, source }),
    };
    let pins = pins_with(existing.as_deref(), &head.name, &head.version, head.release)
        .map_err(|e| {
            Error::Build(format!(
                "{}: {e}; refusing to replace it, which would drop every other package's pin",
                pins_path.display()
            ))
        })?;
    match repo.publish_layer(&items, Some(&pins), Some(&signer)) {
        Ok(PublishOutcome::Committed { .. }) | Ok(PublishOutcome::NoOp) => {}
        Ok(PublishOutcome::Rejected { reason }) => {
            return Err(Error::Build(format!(
                "{reason}; bump [recipe].release, or pass --replace to retract the build \
                 already in {}",
                out.display()
            )));
        }
        Err(e) => return Err(Error::Build(format!("publish into {}: {e}", out.display()))),
    }
    Ok(built
        .manifests
        .iter()
        .map(|m| Artifact {
            name: m.package.name.clone(),
            subpkg: m.package.subpkg.clone(),
            version: m.package.version.clone(),
            release: m.package.release,
            arch: m.package.arch.clone(),
            sha256: m.payload.sha256.clone(),
        })
        .collect())
}

/// The repo's pins with this build's N-V-R set. An explicit pin map replaces
/// the published one wholesale, so everything else built into the repo
/// earlier has to be carried over or it drops out of the current set.
fn pins_with(
    existing: Option<&[u8]>,
    name: &str,
    version: &str,
    release: u32,
) -> Result<PinSet, String> {
    let mut pins = match existing {
        Some(bytes) => crate::common::chain::parse_pins_strict(bytes)?,
        None => Default::default(),
    };
    pins.insert(name.to_string(), (version.to_string(), release));
    Ok(PinSet {
        current: pins
            .into_iter()
            .map(|(n, (version, release))| {
                (
                    n,
                    repo_server::Nvr {
                        version,
                        release: u64::from(release),
                    },
                )
            })
            .collect(),
        ..Default::default()
    })
}

// Every phase is spawned as `/bin/sh -c`; without it the sandbox fails with a
// bare ENOENT that names neither the shell nor the floor.
fn require_shell(sysroot: &Path) -> Result<(), Error> {
    if sysroot.join("bin/sh").exists() {
        return Ok(());
    }
    Err(Error::Build(format!(
        "the buildroot has no /bin/sh, so no build phase can start: the chain's \
         +{FLOOR_SET} set lacks the FHS skeleton (`filesystem`) or a shell. Stage \
         them with --with until the set carries them."
    )))
}

fn report(json: bool, out: &Path, arts: &[Artifact], public_key: &str) -> String {
    let root_json = out.join("metadata/1.root.json");
    if json {
        let packages: Vec<serde_json::Value> = arts
            .iter()
            .map(|a| {
                serde_json::json!({
                    "name": a.name,
                    "subpkg": a.subpkg,
                    "version": a.version,
                    "release": a.release,
                    "arch": a.arch,
                    "payload_sha256": a.sha256,
                })
            })
            .collect();
        let v = serde_json::json!({
            "ok": true,
            "out": out.display().to_string(),
            "root_json": root_json.display().to_string(),
            "public_key": public_key,
            "packages": packages,
        });
        return format!("{}\n", serde_json::to_string_pretty(&v).unwrap());
    }
    let mut s = format!("published {} subpackage(s) into {}\n", arts.len(), out.display());
    for a in arts {
        s += &format!("  {}/{} {}-{}.{}\n", a.name, a.subpkg, a.version, a.release, a.arch);
    }
    s + &format!("trust anchor {} (key {public_key})\n", root_json.display())
}

const WORK_MARKER: &str = ".pkg-work";

/// A `--work` the operator names is removed whole after a successful run, so
/// it has to be pkg's: new, empty, or marked by an earlier run.
pub(crate) fn claim_work_dir(work: &Path) -> Result<(), Error> {
    let io = |source| Error::Io { path: work.to_path_buf(), source };
    match std::fs::read_dir(work) {
        Ok(mut entries) => {
            if entries.next().is_some() && !work.join(WORK_MARKER).is_file() {
                return Err(Error::InvalidArg(format!(
                    "--work {} is not empty and was not made by pkg; it is removed after a \
                     successful run, so name a new or empty directory",
                    work.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    std::fs::create_dir_all(work).map_err(io)?;
    std::fs::write(work.join(WORK_MARKER), b"").map_err(io)
}

/// Remove a scratch tree. A composed sysroot carries 0555 dirs
/// (`/usr/include`) whose entries an unprivileged owner cannot unlink, so
/// every dir is opened up first.
pub(crate) fn remove_tree(dir: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => {
            make_writable(dir)?;
            std::fs::remove_dir_all(dir)
        }
        Ok(_) => std::fs::remove_file(dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn make_writable(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::symlink_metadata(dir)?.permissions().mode();
    if mode & 0o700 != 0o700 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode | 0o700))?;
    }
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            make_writable(&entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One built subpkg, its payload written under `dir`, the way
    /// autobuilder_core hands a build back.
    fn built_one(dir: &Path, name: &str, release: u32, content: &[u8]) -> BuildResult {
        use pkg_format::*;
        use sha2::Digest;
        let staging = dir.join(format!("staging-{name}-{release}"));
        std::fs::create_dir_all(staging.join("usr/bin")).unwrap();
        std::fs::write(staging.join("usr/bin").join(name), content).unwrap();
        let mut m = Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "bin".into(),
                version: "1.0".into(),
                release,
                arch: "x86_64".into(),
            },
            payload: PayloadRef { algorithm: "tar.zst".into(), sha256: String::new(), size: 0 },
            deps: Default::default(),
            multi_installable: MultiInstallable { enabled: false },
            drops: Default::default(),
            license: License { spdx: "MIT".into(), files: Vec::new() },
            files: vec![FileEntry::Regular(RegularFile {
                path: format!("/usr/bin/{name}"),
                mode: 0o755,
                sha256: hex::encode(sha2::Sha256::digest(content)),
                size: content.len() as u64,
                uid: 0,
                gid: 0,
                build_id: None,
            })],
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        };
        let mut bytes = Vec::new();
        pkg_payload::write_payload(&staging, &m, &mut bytes).unwrap();
        m.payload.size = bytes.len() as u64;
        m.payload.sha256 = hex::encode(sha2::Sha256::digest(&bytes));
        let payload = dir.join(format!("{name}-{release}.pkg-data"));
        std::fs::write(&payload, &bytes).unwrap();
        BuildResult {
            manifests: vec![m],
            payloads: vec![(staging, payload)],
            warnings: Vec::new(),
            license_refs: Vec::new(),
            check: None,
        }
    }

    #[test]
    fn publish_refuses_a_rebuild_unless_replacing_and_keeps_earlier_pins() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("repo");
        let (_, key) = pkg_sign::generate();

        publish(&out, key.clone(), &built_one(tmp.path(), "which", 9, b"one"), false).unwrap();
        assert!(out.join("metadata/1.root.json").is_file());
        assert!(out.join("pkgs/which/bin/1.0/9/x86_64/pkg-meta").is_file());

        let again = built_one(tmp.path(), "which", 9, b"rebuilt differently");
        let e = publish(&out, key.clone(), &again, false).unwrap_err().to_string();
        assert!(e.contains("--replace"), "{e}");
        publish(&out, key.clone(), &again, true).unwrap();

        publish(&out, key, &built_one(tmp.path(), "m4", 2, b"m4"), false).unwrap();
        let pins = crate::common::chain::parse_pins_strict(
            &std::fs::read(out.join(repo_server::PROVISIONAL_PINS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(pins.get("which"), Some(&("1.0".to_string(), 9)), "{pins:?}");
        assert_eq!(pins.get("m4"), Some(&("1.0".to_string(), 2)), "{pins:?}");
    }

    #[test]
    fn the_build_key_vouches_for_earlier_local_builds_and_a_bad_key_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx::for_test(&tmp.path().join("state"));
        let own = pkg_sign::encode_pubkey(&pkg_sign::generate().0);
        let keys = trusted_keys(&ctx, &own, &[]).unwrap();
        assert_eq!(keys.iter().map(pkg_sign::encode_pubkey).collect::<Vec<_>>(), std::slice::from_ref(&own));
        let e = trusted_keys(&ctx, &own, &["zz".into()]).unwrap_err().to_string();
        assert!(e.contains("trust key zz"), "{e}");
        let other = pkg_sign::encode_pubkey(&pkg_sign::generate().0);
        assert_eq!(trusted_keys(&ctx, &own, &[other, own.clone()]).unwrap().len(), 2);
    }

    #[test]
    fn a_named_work_dir_must_be_new_empty_or_pkgs() {
        let tmp = tempfile::tempdir().unwrap();
        let fresh = tmp.path().join("fresh");
        claim_work_dir(&fresh).unwrap();
        assert!(fresh.join(WORK_MARKER).is_file());
        claim_work_dir(&fresh).unwrap();

        let project = tmp.path().join("proj");
        std::fs::create_dir_all(project.join("build")).unwrap();
        std::fs::write(project.join("recipe.toml"), b"keep").unwrap();
        let err = claim_work_dir(&project).unwrap_err().to_string();
        assert!(err.contains("not made by pkg"), "{err}");
        assert!(project.join("build").is_dir() && !project.join(WORK_MARKER).exists());

        let empty = tmp.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        claim_work_dir(&empty).unwrap();
    }

    #[test]
    fn a_work_dir_that_cannot_be_listed_is_refused_not_claimed() {
        use std::os::unix::fs::PermissionsExt;
        // Root, even in a user namespace, reads through the permission bits.
        if rustix::process::geteuid().is_root() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let blind = tmp.path().join("blind");
        std::fs::create_dir_all(&blind).unwrap();
        std::fs::write(blind.join("recipe.toml"), b"keep").unwrap();
        std::fs::set_permissions(&blind, std::fs::Permissions::from_mode(0o300)).unwrap();
        let r = claim_work_dir(&blind);
        std::fs::set_permissions(&blind, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(r, Err(Error::Io { .. })), "{r:?}");
        assert!(!blind.join(WORK_MARKER).exists());
    }

    #[test]
    fn an_unreadable_pins_file_is_refused_not_replaced() {
        use std::os::unix::fs::PermissionsExt;
        // Root, even in a user namespace, reads through the permission bits.
        if rustix::process::geteuid().is_root() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("repo");
        let (_, key) = pkg_sign::generate();
        publish(&out, key.clone(), &built_one(tmp.path(), "which", 9, b"one"), false).unwrap();
        let pins = out.join(repo_server::PROVISIONAL_PINS_FILE);
        std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = publish(&out, key, &built_one(tmp.path(), "m4", 2, b"m4"), false);
        std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(&r, Err(Error::Io { path, .. }) if *path == pins), "{r:?}");
    }

    #[test]
    fn a_buildroot_without_a_shell_is_refused_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        let e = require_shell(tmp.path()).unwrap_err().to_string();
        assert!(e.contains("no /bin/sh") && e.contains(FLOOR_SET), "{e}");
        std::fs::create_dir_all(tmp.path().join("bin")).unwrap();
        std::fs::write(tmp.path().join("bin/sh"), b"").unwrap();
        require_shell(tmp.path()).unwrap();
    }

    #[test]
    fn the_report_names_every_package_and_the_trust_anchor() {
        let arts = [Artifact {
            name: "which".into(),
            subpkg: "bin".into(),
            version: "2.25".into(),
            release: 9,
            arch: "x86_64".into(),
            sha256: "ab".into(),
        }];
        let out = Path::new("/r");
        let text = report(false, out, &arts, "KEY");
        assert_eq!(
            text,
            "published 1 subpackage(s) into /r\n  which/bin 2.25-9.x86_64\n\
             trust anchor /r/metadata/1.root.json (key KEY)\n"
        );
        let v: serde_json::Value = serde_json::from_str(&report(true, out, &arts, "KEY")).unwrap();
        assert_eq!(v["public_key"], "KEY");
        assert_eq!(v["root_json"], "/r/metadata/1.root.json");
        assert_eq!(v["packages"][0]["payload_sha256"], "ab");
        assert_eq!(v["packages"][0]["release"], 9);
    }
    use pkg_format::{
        Deps, Drops, License, MultiInstallable, PackageHeader, PayloadRef, Signature,
    };
    use std::collections::BTreeMap;

    fn index(pkgs: &[(&str, &[&str])]) -> RepoIndex {
        let mut idx = RepoIndex::new();
        for (name, subpkgs) in pkgs {
            for s in *subpkgs {
                idx.insert(pc_manifest(name, s, &[], &[]));
            }
        }
        idx
    }

    fn pc_manifest(name: &str, subpkg: &str, requires: &[&str], provides: &[&str]) -> Manifest {
        let pc = |m: &&str| pkg_format::Capability::pkgconfig(*m);
        caps_manifest(
            name,
            subpkg,
            &requires.iter().map(pc).collect::<Vec<_>>(),
            &provides.iter().map(pc).collect::<Vec<_>>(),
        )
    }

    fn caps_manifest(
        name: &str,
        subpkg: &str,
        requires: &[pkg_format::Capability],
        provides: &[pkg_format::Capability],
    ) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: subpkg.into(),
                version: "1.0".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "00".repeat(32),
                size: 0,
            },
            deps: Deps {
                requires: requires.iter().map(|c| (c.clone(), String::new())).collect(),
                provides: provides.iter().map(|c| (c.clone(), Default::default())).collect(),
                conflicts: Default::default(),
            },
            multi_installable: MultiInstallable { enabled: false },
            drops: Drops::default(),
            license: License {
                spdx: "MIT".into(),
                files: Vec::new(),
            },
            files: Vec::new(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "00".repeat(32),
                value: "00".repeat(64),
            },
        }
    }

    fn copy_index(idx: &RepoIndex) -> RepoIndex {
        let mut i = RepoIndex::new();
        for m in idx.manifests() {
            i.insert(m.clone());
        }
        i
    }

    // The buildroot as build_in makes it: floor + declared + strip toolchain,
    // one Build resolve, then the pkg-config goals.
    fn try_pc_goals(
        idx: &RepoIndex,
        floor: &[&str],
        deps: &BuildDeps,
        with: &[String],
    ) -> (Closure, Result<Vec<Goal>, Error>) {
        let specs = buildroot_specs(&sets(&[("build", floor)]), &[], deps, with).unwrap();
        let goals = buildroot_goals(idx, &specs).unwrap();
        let closure = resolve_buildroot(idx, &goals).unwrap();
        let got = pkgconfig_goals(idx, || copy_index(idx), &closure, deps, with);
        (closure, got)
    }

    fn pc_goals(idx: &RepoIndex, deps: &BuildDeps, with: &[String]) -> Vec<String> {
        ids(&try_pc_goals(idx, &[], deps, with).1.unwrap())
    }

    fn pc_chain() -> RepoIndex {
        let mut idx = RepoIndex::new();
        idx.insert(pc_manifest("curl", "dev", &["libidn2"], &["libcurl"]));
        idx.insert(pc_manifest("curl", "lib", &[], &[]));
        idx.insert(pc_manifest("libidn2", "dev", &["libunistring"], &["libidn2"]));
        idx.insert(pc_manifest("libunistring", "dev", &[], &["libunistring"]));
        idx.insert(pc_manifest("elfutils", "dev", &["liblzma"], &["libelf"]));
        idx.insert(pc_manifest("xz", "dev", &[], &["liblzma"]));
        idx.insert(pc_manifest("glibc", "dev", &["libidn2"], &[]));
        idx
    }

    #[test]
    fn a_declared_deps_pc_requires_are_staged_transitively() {
        let got = pc_goals(&pc_chain(), &deps(&["curl"], &[]), &[]);
        assert_eq!(got, ["libidn2/dev", "libunistring/dev"]);
    }

    #[test]
    fn nothing_is_added_when_the_recipe_already_names_the_chain() {
        let d = deps(&["curl", "libidn2", "libunistring"], &[]);
        assert!(pc_goals(&pc_chain(), &d, &[]).is_empty());
    }

    #[test]
    fn host_only_and_with_specs_seed_the_closure_too() {
        assert_eq!(
            pc_goals(&pc_chain(), &deps(&[], &["curl"]), &[]),
            ["libidn2/dev", "libunistring/dev"]
        );
        assert_eq!(
            pc_goals(&pc_chain(), &deps(&[], &[]), &["curl".to_string()]),
            ["libidn2/dev", "libunistring/dev"]
        );
    }

    #[test]
    fn a_coordinate_seeds_only_the_subpackage_it_names() {
        assert!(pc_goals(&pc_chain(), &deps(&["curl/lib"], &[]), &[]).is_empty());
        assert_eq!(
            pc_goals(&pc_chain(), &deps(&["curl/dev"], &[]), &[]),
            ["libidn2/dev", "libunistring/dev"]
        );
    }

    #[test]
    fn the_injected_strip_toolchains_pc_requires_are_not_followed() {
        assert!(pc_goals(&pc_chain(), &deps(&[], &[]), &[]).is_empty());
        assert_eq!(pc_goals(&pc_chain(), &deps(&["elfutils"], &[]), &[]), ["xz/dev"]);
    }

    #[test]
    fn a_floor_members_pc_requires_are_not_seeds() {
        let (closure, got) = try_pc_goals(&pc_chain(), &["glibc/dev"], &deps(&[], &[]), &[]);
        assert!(closure.install.iter().any(|s| s.id.name == "glibc"));
        assert!(got.unwrap().is_empty());
    }

    #[test]
    fn explicit_pkgconfig_deps_resolve_through_the_pc_chain() {
        let got = pc_goals(&pc_chain(), &deps(&["pkgconfig:libidn2"], &[]), &[]);
        assert_eq!(got, ["libidn2/dev", "libunistring/dev"]);
        let got = pc_goals(&pc_chain(), &deps(&[], &["pkgconfig:libidn2"]), &[]);
        assert_eq!(got, ["libidn2/dev", "libunistring/dev"]);
        let with = ["pkgconfig:liblzma".to_string()];
        assert_eq!(pc_goals(&pc_chain(), &deps(&[], &[]), &with), ["xz/dev"]);
    }

    #[test]
    fn an_unprovided_module_fails_the_build_and_names_it() {
        let mut idx = pc_chain();
        idx.insert(pc_manifest("gtk3", "dev", &["atk"], &["gtk+-3.0"]));
        let (_, got) = try_pc_goals(&idx, &[], &deps(&["gtk3"], &[]), &[]);
        let e = got.unwrap_err();
        assert!(matches!(e, Error::Resolve(_)), "{e:?}");
        assert!(e.to_string().contains("atk"), "{e}");
        let (_, got) = try_pc_goals(&pc_chain(), &[], &deps(&["pkgconfig:nope"], &[]), &[]);
        assert!(got.unwrap_err().to_string().contains("nope"));
    }

    #[test]
    fn the_chain_index_is_only_built_when_something_is_missing() {
        let idx = pc_chain();
        let d = deps(&["curl", "libidn2", "libunistring"], &[]);
        let specs = buildroot_specs(&sets(&[("build", &[])]), &[], &d, &[]).unwrap();
        let closure = resolve_buildroot(&idx, &buildroot_goals(&idx, &specs).unwrap()).unwrap();
        let got = pkgconfig_goals(&idx, || panic!("index built for nothing"), &closure, &d, &[]);
        assert!(got.unwrap().is_empty());
    }

    #[test]
    fn the_final_buildroot_carries_the_providers_and_their_runtime_deps() {
        use pkg_format::Capability;
        let mut idx = RepoIndex::new();
        idx.insert(pc_manifest("curl", "dev", &["libidn2"], &["libcurl"]));
        idx.insert(pc_manifest("libunistring", "dev", &[], &["libunistring"]));
        idx.insert(pc_manifest("elfutils", "dev", &[], &[]));
        idx.insert(caps_manifest(
            "libidn2",
            "dev",
            &[Capability::pkgconfig("libunistring"), Capability::package("libidn2/lib")],
            &[Capability::pkgconfig("libidn2")],
        ));
        idx.insert(caps_manifest("libidn2", "lib", &[], &[]));
        let d = deps(&["curl"], &[]);
        let specs = buildroot_specs(&sets(&[("build", &[])]), &[], &d, &[]).unwrap();
        let mut goals = buildroot_goals(&idx, &specs).unwrap();
        let closure = resolve_buildroot(&idx, &goals).unwrap();
        goals.extend(pkgconfig_goals(&idx, || copy_index(&idx), &closure, &d, &[]).unwrap());
        let fin = resolve_buildroot(&idx, &goals).unwrap();
        let got: BTreeSet<String> =
            fin.install.iter().map(|s| format!("{}/{}", s.id.name, s.id.subpkg)).collect();
        for want in ["curl/dev", "libidn2/dev", "libidn2/lib", "libunistring/dev"] {
            assert!(got.contains(want), "{want} missing from {got:?}");
        }
    }

    #[test]
    fn pkgconfig_deps_are_not_expanded_as_package_names() {
        let s = sets(&[("build", &["gcc"])]);
        let with = ["pkgconfig:libbar".to_string(), "xz".to_string()];
        let got = buildroot_specs(&s, &[], &deps(&["pkgconfig:libfoo", "zlib"], &["pkgconfig:baz"]), &with)
            .unwrap();
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["gcc", "zlib", "xz", "elfutils"]);
    }

    fn sets(defs: &[(&str, &[&str])]) -> pkg_set::MergedSets {
        let json = pkg_set::SetsJson {
            sets: defs
                .iter()
                .map(|(n, m)| {
                    (
                        (*n).to_string(),
                        pkg_set::SetEntry {
                            description: None,
                            members: m.iter().map(|s| s.to_string()).collect(),
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>(),
        };
        pkg_set::MergedSets::union_chain(&[json])
    }

    fn deps(needed: &[&str], host_only: &[&str]) -> BuildDeps {
        BuildDeps {
            needed: needed.iter().map(|s| s.to_string()).collect(),
            host_only: host_only.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn ids(goals: &[Goal]) -> Vec<String> {
        goals
            .iter()
            .map(|g| match g {
                Goal::Install(spec) => format!("{}/{}", spec.id.name, spec.id.subpkg),
                other => panic!("unexpected goal {other:?}"),
            })
            .collect()
    }

    fn args(recipe: &str, out: &str, work: Option<&str>) -> BuildArgs {
        BuildArgs {
            recipe: recipe.into(),
            out: out.into(),
            with: Vec::new(),
            trust_key: Vec::new(),
            work: work.map(Into::into),
            keep: false,
            replace: false,
            cache_size: 0,
        }
    }

    #[test]
    fn only_a_successful_unkept_build_removes_its_scratch_tree() {
        assert_eq!(scratch_fate(true, false), Scratch::Remove);
        assert_eq!(scratch_fate(true, true), Scratch::Kept);
        assert_eq!(scratch_fate(false, false), Scratch::KeptFailed);
        assert_eq!(scratch_fate(false, true), Scratch::KeptFailed);
    }

    #[test]
    fn a_zero_cache_size_writes_no_blob_cache() {
        assert_eq!(build_blob_cache(0), None);
        assert_eq!(build_blob_cache(1), Some(cache::build_blobs_dir()));
    }

    #[test]
    fn marking_sources_used_bumps_cached_entries_and_skips_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let sha = "ab".repeat(32);
        let p = autobuilder_core::cache_path(dir.path(), &sha).unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"src").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(7 * 24 * 3600);
        std::fs::File::options().write(true).open(&p).unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(old)).unwrap();
        mark_sources_used(dir.path(), [sha.as_str(), "not-a-sha", &"cd".repeat(32)]);
        let m = std::fs::metadata(&p).unwrap().modified().unwrap();
        assert!(m.duration_since(old).unwrap() > std::time::Duration::from_secs(3600));
    }

    #[test]
    fn relative_paths_resolve_against_the_current_directory() {
        let cwd = std::env::current_dir().unwrap();
        let got = absolute_paths(args("hello", "out", Some("w"))).unwrap();
        assert_eq!(got.recipe, cwd.join("hello"));
        assert_eq!(got.out, cwd.join("out"));
        assert_eq!(got.work, Some(cwd.join("w")));
    }

    #[test]
    fn absolute_paths_are_left_alone_and_no_work_stays_none() {
        let got = absolute_paths(args("/a/recipe", "/a/out", Some("/a/work"))).unwrap();
        assert_eq!(got.recipe, PathBuf::from("/a/recipe"));
        assert_eq!(got.out, PathBuf::from("/a/out"));
        assert_eq!(got.work, Some(PathBuf::from("/a/work")));
        assert_eq!(
            absolute_paths(args("/a/r", "/a/o", None)).unwrap().work,
            None
        );
    }

    #[test]
    fn host_content_never_takes_dev() {
        for s in ["bin", "data", "lib", "main"] {
            assert!(Kind::Host.admits(s), "{s}");
        }
        for s in ["dev", "staticdev", "locales", "debug", "man"] {
            assert!(!Kind::Host.admits(s), "{s}");
        }
    }

    #[test]
    fn build_content_takes_dev_but_not_derived_output() {
        for s in ["bin", "lib", "dev", "staticdev", "data"] {
            assert!(Kind::Build.admits(s), "{s}");
        }
        for s in [
            "debug", "debugsrc", "source", "mod", "man", "info", "doc", "lang", "lang/af",
        ] {
            assert!(!Kind::Build.admits(s), "{s}");
        }
    }

    #[test]
    fn a_coordinate_is_taken_verbatim_whatever_the_rule() {
        let idx = index(&[("glibc", &["bin", "dev", "lib"])]);
        let got = expand(&idx, "glibc/dev", Kind::Host).unwrap();
        assert_eq!(got, vec![PackageId::new("glibc", "dev")]);
    }

    #[test]
    fn a_bare_floor_name_takes_host_content_and_a_build_dep_takes_dev() {
        let idx = index(&[("zlib", &["debug", "dev", "lib", "man"])]);
        assert_eq!(
            expand(&idx, "zlib", Kind::Host).unwrap(),
            vec![PackageId::new("zlib", "lib")]
        );
        assert_eq!(
            expand(&idx, "zlib", Kind::Build).unwrap(),
            vec![PackageId::new("zlib", "dev"), PackageId::new("zlib", "lib")]
        );
    }

    #[test]
    fn misses_name_what_is_missing() {
        let idx = index(&[("zlib", &["dev"])]);
        assert!(
            expand(&idx, "ghost", Kind::Host)
                .unwrap_err()
                .contains("pins ghost")
        );
        assert!(
            expand(&idx, "zlib/lib", Kind::Host)
                .unwrap_err()
                .contains("no subpackage lib")
        );
        let e = expand(&idx, "zlib", Kind::Host).unwrap_err();
        assert!(e.contains("host") && e.contains("dev"), "{e}");
    }

    #[test]
    fn a_chain_without_the_floor_set_is_refused() {
        let e = buildroot_specs(&sets(&[]), &[], &deps(&[], &[]), &[])
            .unwrap_err()
            .to_string();
        assert!(e.contains("+build"), "{e}");
    }

    #[test]
    fn specs_are_floor_then_probe_tools_then_declared_deps_then_strip_toolchain() {
        let s = sets(&[
            ("build", &["gcc", "glibc/dev"]),
            ("build-cmake", &["cmake"]),
        ]);
        let got = buildroot_specs(
            &s,
            &["cmake".to_string(), "make".to_string()],
            &deps(&["zlib"], &["dejagnu"]),
            &["xz".to_string()],
        )
        .unwrap();
        let want = [
            ("gcc", Kind::Host),
            ("glibc/dev", Kind::Host),
            ("cmake", Kind::Host),
            ("zlib", Kind::Build),
            ("dejagnu", Kind::Build),
            ("xz", Kind::Build),
            ("elfutils", Kind::Build),
        ];
        let want: Vec<(String, Kind)> = want.iter().map(|(n, k)| (n.to_string(), *k)).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn goals_are_deduped_and_every_miss_is_reported_at_once() {
        let idx = index(&[("gcc", &["bin", "lib", "dev"]), ("zlib", &["lib", "dev"])]);
        let specs = vec![
            ("gcc".to_string(), Kind::Host),
            ("gcc".to_string(), Kind::Build),
            ("zlib".to_string(), Kind::Build),
        ];
        assert_eq!(
            ids(&buildroot_goals(&idx, &specs).unwrap()),
            ["gcc/bin", "gcc/dev", "gcc/lib", "zlib/dev", "zlib/lib"]
        );
        let bad = vec![
            ("ghost".to_string(), Kind::Host),
            ("phantom".to_string(), Kind::Build),
        ];
        let e = buildroot_goals(&idx, &bad).unwrap_err().to_string();
        assert!(e.contains("ghost") && e.contains("phantom"), "{e}");
    }

    #[test]
    fn pins_carry_earlier_builds_over_and_move_this_one() {
        let existing = br#"{"pins":{"m4":{"version":"1.4","release":2},"which":{"version":"2.25","release":8}}}"#;
        let p = pins_with(Some(existing), "which", "2.25", 9).unwrap();
        assert_eq!(p.current.len(), 2);
        assert_eq!(
            p.current["m4"],
            repo_server::Nvr {
                version: "1.4".into(),
                release: 2
            }
        );
        assert_eq!(
            p.current["which"],
            repo_server::Nvr {
                version: "2.25".into(),
                release: 9
            }
        );
        let fresh = pins_with(None, "which", "2.25", 9).unwrap();
        assert_eq!(fresh.current.len(), 1);
        assert!(fresh.consumes.is_none());
    }

    #[test]
    fn existing_pins_that_do_not_parse_are_refused_not_dropped() {
        for bad in [
            &b"garbage"[..],
            br#"{"pins":{"m4":{"version":"1.4"}}}"#,
            br#"{"pins":{"m4":{"version":"1.4","release":4294967297}}}"#,
            br#"{"schema":1}"#,
        ] {
            assert!(pins_with(Some(bad), "which", "2.25", 9).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn a_read_only_tree_is_removed() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sysroot");
        let inc = root.join("usr/include");
        std::fs::create_dir_all(&inc).unwrap();
        std::fs::write(inc.join("a.h"), b"x").unwrap();
        std::fs::set_permissions(&inc, std::fs::Permissions::from_mode(0o555)).unwrap();
        remove_tree(&root).unwrap();
        assert!(!root.exists());
        remove_tree(&root).unwrap();
    }

    #[test]
    fn a_plain_file_is_removed_and_a_bad_path_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("leftover");
        std::fs::write(&file, b"x").unwrap();
        remove_tree(&file).unwrap();
        assert!(!file.exists());
        std::fs::write(&file, b"x").unwrap();
        let err = remove_tree(&file.join("below")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotADirectory);
        assert!(file.exists());
    }

    #[test]
    fn an_owner_writable_dir_is_not_chmodded() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        std::fs::create_dir(&dir).unwrap();
        let ctime = |p: &Path| {
            let m = std::fs::symlink_metadata(p).unwrap();
            (m.ctime(), m.ctime_nsec())
        };
        let before = ctime(&dir);
        std::thread::sleep(std::time::Duration::from_millis(20));
        make_writable(&dir).unwrap();
        assert_eq!(ctime(&dir), before);
    }
}
