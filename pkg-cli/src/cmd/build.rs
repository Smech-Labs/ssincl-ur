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
use pkg_resolve::{Goal, PackageId, PackageSpec, RepoIndex, ResolveMode, Resolver};
use pkg_sign::{PrivateKey, PublicKey};
use repo_server::{PinSet, PublishItem, PublishOutcome};

use crate::cli::BuildArgs;
use crate::cmd::{Ctx, Error};
use crate::common::{build_chain, payload_store_for, repo::Facet, subpkg::split_subpkg, verbose};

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
    refuse_pkgconfig(&tree.recipe.build_deps)?;
    let rh = &tree.recipe.recipe;
    let nvr = format!("{}-{}-{}", rh.name, rh.version, rh.release);
    let work = args
        .work
        .clone()
        .unwrap_or_else(|| super::provenance::pkg_cache_base().join("build").join(&nvr));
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
    if work.exists() {
        match (&result, args.keep) {
            (Ok(_), false) => {
                if let Err(e) = remove_tree(&work) {
                    eprintln!(
                        "build: could not remove scratch tree {}: {e}",
                        work.display()
                    );
                }
            }
            (Ok(_), true) => eprintln!("build: kept scratch tree at {}", work.display()),
            (Err(_), _) => eprintln!("build: failed; scratch tree kept at {}", work.display()),
        }
    }
    let published = result?;
    report(ctx, &args.out, &published, &public_key);
    Ok(())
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
    let cache_root = work.join("cache");
    // A kept or failed earlier run leaves these behind; the source cache
    // alone is worth reusing.
    for d in [&detect_root, &sysroot, &sysroot_state, &build_root] {
        remove_tree(d).map_err(io(d))?;
    }
    for d in [&sysroot, &sysroot_state, &build_root, &cache_root] {
        std::fs::create_dir_all(d).map_err(io(d))?;
    }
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
    let goals = buildroot_goals(&heads, &specs)?;
    let resolver = Resolver::from_repo(&heads).with_mode(ResolveMode::Build);
    let closure = resolver
        .resolve(&goals)
        .map_err(|e| Error::Resolve(resolver.explain_failure(&e)))?;
    for s in &closure.install {
        verbose::log(
            3,
            format!("buildroot + {}/{} {}", s.id.name, s.id.subpkg, s.nvr()),
        );
    }
    let idx = super::compose::closure_index(ctx, &heads, &closure)?;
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
    let trusted = trusted_keys(ctx, &args.trust_key)?;
    let store = payload_store_for(ctx)?;
    crate::common::progress::expect_closure(&idx, closure.install.iter());
    let composer = compose_fhs::FhsComposer::open_at(&sysroot_state, &sysroot, &idx, &*store)
        .map_err(|e| Error::Compose(e.to_string()))?;
    compose_core::compose(composer, closure, compose_fhs::DEFAULT_MODE, &idx, &trusted)
        .map_err(|e| Error::Compose(e.to_string()))?;
    materialize_sysusers(&sysroot)?;
    p.done();
    // Every phase is spawned as `/bin/sh -c`; without it the sandbox fails
    // with a bare ENOENT that names neither the shell nor the floor.
    if !sysroot.join("bin/sh").exists() {
        return Err(Error::Build(format!(
            "the buildroot has no /bin/sh, so no build phase can start: the chain's \
             +{FLOOR_SET} set lacks the FHS skeleton (`filesystem`) or a shell. Stage \
             them with --with until the set carries them."
        )));
    }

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

/// Resolve the paths a build reads and writes against the current directory.
///
/// pkg-build requires an absolute staging path, and staging is derived from
/// `--work`: a relative one failed inside sandbox setup ("staging must be an
/// absolute path") rather than where the path was given. The sandbox also
/// pivots, so a path relative to the caller's cwd means nothing once inside.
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

/// `pkgconfig:<module>` deps drive the dispatcher's separate `-sys` crate
/// sysroot pass, which this does not have yet. Refusing beats a sysroot that
/// silently lacks the `.pc` chain the build then probes for.
fn refuse_pkgconfig(deps: &BuildDeps) -> Result<(), Error> {
    let pc: Vec<&str> = deps
        .needed
        .iter()
        .chain(&deps.host_only)
        .filter(|d| d.starts_with("pkgconfig:"))
        .map(String::as_str)
        .collect();
    if pc.is_empty() {
        return Ok(());
    }
    Err(Error::Build(format!(
        "pkgconfig: build deps are not supported by pkg build yet: {}",
        pc.join(", ")
    )))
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
    let declared = deps.needed.iter().chain(&deps.host_only).chain(with);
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

/// The keys that signed this system's installed packages, plus any given --
/// the trust rule of `pkg offline upgrade`.
fn trusted_keys(ctx: &Ctx, extra: &[String]) -> Result<Vec<PublicKey>, Error> {
    let from_state = match pkg_state::open_readonly(&ctx.state_root) {
        Ok(state) => crate::common::offline_pins::PinsFile::keys_of(state.list().map(|(_, m)| m)),
        Err(e) => {
            verbose::log(
                1,
                format!(
                    "trust: no installed state at {}: {e}",
                    ctx.state_root.display()
                ),
            );
            BTreeSet::new()
        }
    };
    let learned = from_state.len();
    let mut hex: BTreeSet<String> = from_state;
    hex.extend(extra.iter().cloned());
    if hex.is_empty() {
        return Err(Error::Build(
            "nothing to verify the buildroot against: this system has no installed \
             packages to learn a signing key from, so pass --trust-key <hex>"
                .into(),
        ));
    }
    verbose::log(
        1,
        format!(
            "trust: {} key(s) -- {learned} from installed state, {} given",
            hex.len(),
            extra.len()
        ),
    );
    hex.iter()
        .map(|s| {
            pkg_sign::decode_pubkey(s).map_err(|e| Error::Build(format!("trust key {s}: {e}")))
        })
        .collect()
}

/// Generate `/etc/{passwd,group}` from the sysroot's own `sysusers.d`, as the
/// dispatcher's worker does: the sandbox binds `<sysroot>/etc` over `/etc`, so
/// without them any name-based install step (`chgrp tty`) fails. The host tool
/// is used because the floor need not ship systemd. The user namespace is
/// what lets it open the floor's 0000 `shadow`.
fn materialize_sysusers(sysroot: &Path) -> Result<(), Error> {
    if !sysroot.join("usr/lib/sysusers.d").is_dir() {
        return Ok(());
    }
    let bin = std::env::var("UR_SYSUSERS_BIN").unwrap_or_else(|_| "systemd-sysusers".into());
    let root_arg = format!("--root={}", sysroot.display());
    let out = std::process::Command::new("unshare")
        .arg("--map-root-user")
        .arg(&bin)
        .arg(&root_arg)
        .output()
        .map_err(|e| {
            Error::Build(format!(
                "unshare --map-root-user {bin} {root_arg}: {e} (pkg build needs util-linux \
                 unshare and systemd-sysusers on the host)"
            ))
        })?;
    if !out.status.success() {
        return Err(Error::Build(format!(
            "unshare --map-root-user {bin} {root_arg} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    // The sandbox maps the invoking user in; give it a name to resolve to.
    let (uid, gid) = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
    append_row_if_id_absent(
        &sysroot.join("etc/passwd"),
        uid,
        &format!("build-operator:x:{uid}:{gid}:build sandbox operator:/build:/bin/false\n"),
    )?;
    append_row_if_id_absent(
        &sysroot.join("etc/group"),
        gid,
        &format!("build-operator:x:{gid}:\n"),
    )
}

fn append_row_if_id_absent(path: &Path, id: u32, row: &str) -> Result<(), Error> {
    use std::io::Write;
    let io = |source| Error::Io {
        path: path.to_path_buf(),
        source,
    };
    let existing = std::fs::read_to_string(path).map_err(io)?;
    let id = id.to_string();
    if existing
        .lines()
        .any(|l| l.split(':').nth(2) == Some(id.as_str()))
    {
        return Ok(());
    }
    std::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(row.as_bytes()))
        .map_err(io)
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

fn report(ctx: &Ctx, out: &Path, arts: &[Artifact], public_key: &str) {
    let root_json = out.join("metadata/1.root.json");
    if ctx.json {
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
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return;
    }
    println!(
        "published {} subpackage(s) into {}",
        arts.len(),
        out.display()
    );
    for a in arts {
        println!(
            "  {}/{} {}-{}.{}",
            a.name, a.subpkg, a.version, a.release, a.arch
        );
    }
    println!("trust anchor {} (key {public_key})", root_json.display());
}

/// Remove a scratch tree. A composed sysroot carries 0555 dirs
/// (`/usr/include`) whose entries an unprivileged owner cannot unlink, so
/// every dir is opened up first.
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
    fn trusted_keys_needs_a_key_from_somewhere_and_names_a_bad_one() {
        let tmp = tempfile::tempdir().unwrap();
        let ctx = Ctx {
            state_root: tmp.path().join("state"),
            repo_dir: tmp.path().to_path_buf(),
            payload_dir: tmp.path().to_path_buf(),
            repo_url: Vec::new(),
            tuf_root: Vec::new(),
            repos_dir: PathBuf::new(),
            configured: Vec::new(),
            include_subpkgs: Vec::new(),
            confirm: Default::default(),
            license: Default::default(),
            assume_yes: false,
            collapse: None,
            json: false,
        };
        let e = trusted_keys(&ctx, &[]).unwrap_err().to_string();
        assert!(e.contains("pass --trust-key"), "{e}");
        let e = trusted_keys(&ctx, &["zz".into()]).unwrap_err().to_string();
        assert!(e.contains("trust key zz"), "{e}");
        let (pk, _) = pkg_sign::generate();
        assert_eq!(trusted_keys(&ctx, &[pkg_sign::encode_pubkey(&pk)]).unwrap().len(), 1);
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
    use pkg_format::{
        Deps, Drops, License, MultiInstallable, PackageHeader, PayloadRef, Signature,
    };
    use std::collections::BTreeMap;

    fn index(pkgs: &[(&str, &[&str])]) -> RepoIndex {
        let mut idx = RepoIndex::new();
        for (name, subpkgs) in pkgs {
            for s in *subpkgs {
                idx.insert(Manifest {
                    meta: Default::default(),
                    package: PackageHeader {
                        name: (*name).into(),
                        subpkg: (*s).into(),
                        version: "1.0".into(),
                        release: 1,
                        arch: "x86_64".into(),
                    },
                    payload: PayloadRef {
                        algorithm: "tar.zst".into(),
                        sha256: "00".repeat(32),
                        size: 0,
                    },
                    deps: Deps::default(),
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
                });
            }
        }
        idx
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
        }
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
    fn pkgconfig_deps_are_refused_by_name() {
        assert!(refuse_pkgconfig(&deps(&["zlib"], &["m4"])).is_ok());
        let e = refuse_pkgconfig(&deps(&["pkgconfig:libfoo"], &[]))
            .unwrap_err()
            .to_string();
        assert!(e.contains("pkgconfig:libfoo"), "{e}");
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
    fn operator_rows_are_appended_once() {
        let tmp = tempfile::tempdir().unwrap();
        let passwd = tmp.path().join("passwd");
        std::fs::write(&passwd, "root:x:0:0::/root:/bin/sh\n").unwrap();
        append_row_if_id_absent(&passwd, 1000, "op:x:1000:1000::/build:/bin/false\n").unwrap();
        append_row_if_id_absent(&passwd, 1000, "op:x:1000:1000::/build:/bin/false\n").unwrap();
        append_row_if_id_absent(&passwd, 0, "dup:x:0:0::/:/bin/false\n").unwrap();
        let text = std::fs::read_to_string(&passwd).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
    }
}
