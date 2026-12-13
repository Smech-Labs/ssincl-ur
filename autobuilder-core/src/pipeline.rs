use std::fs;
use std::path::PathBuf;

use autobuilder_patch::{PatchStage, apply_stage};

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use autobuilder_classify::{
    arch_neutral_from_overrides, arch_specific_from_overrides, default_arch_neutral,
    default_classifier, from_overrides,
    ArchNeutral, ArchSpecific, ClassifyOverrides,
};
use autobuilder_cve::CveGroup;
use autobuilder_license::{LicenseReport, builtin_store, detect_with_store_filtered, is_bundled};
use pkg_build::{BuildOutput, Phase, SeccompDenyAction, StripPolicy};
use pkg_format::{
    Capability, Deps, Drops, FileEntry, License, LicenseFileEntry, Manifest, Meta,
    MultiInstallable, PackageHeader, PayloadRef, ProvideAttrs, Signature,
};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Instant;

use crate::recipe::{RecipeHeader, RustCrateType};
use crate::result::Warning;

use crate::dispatch::{
    ProbePlan, detect_applying, filter_disabled, filter_lib_recipe, force_applying, select_winner,
};
use crate::probe_policy::ProbePolicy;
use crate::error::Error;
use crate::fetch::fetch;
use crate::probe::{BuildEnv, Probe};
use crate::result::{BuildResult, CheckPlanned, UsedLicenseRef};
use crate::sources::SourceOrigin;
use crate::tree::UpstreamTree;
use crate::unpack::unpack;

pub use pkg_sign::PrivateKey;

/// Canonical in-sandbox path the autobuilder pipeline asks
/// `pkg-sandbox` to surface the per-job host work directory at.
/// Constant by convention: every host the fleet builds on agrees
/// on this value, so any string a build embeds in a delivered
/// file (CFLAGS `-fmacro-prefix-map` argument text, libtool `.la`
/// paths, pkg-config `.pc` paths, `getcwd()` captures, DWARF
/// `__FILE__` macros) ends up host-invariant. Zero host setup:
/// pkg-sandbox creates a tmpfs root inside the userns child and
/// pivots into it.
pub const BUILD_NS_ROOT: &str = "/build";

/// The host directory the build actually targets: the unpacked source root,
/// or a `[build] subdir` beneath it (a workspace-member crate). Probe
/// selection, the crate root baked into build commands, and license
/// discovery all key off this; the sandbox mount, staging, and DESTDIR stay
/// anchored at the source root (`work_root` -> `/build`).
fn build_target_root(work_root: &Path, tree: &UpstreamTree) -> PathBuf {
    match &tree.overrides.build.subdir {
        Some(sub) => work_root.join(sub),
        None => work_root.to_path_buf(),
    }
}

/// Pipeline-level paths the caller supplies.
///
/// `work_root` is where sources are unpacked, patches are applied,
/// and the build phase runs. `cache_root` is the content-addressed
/// archive cache (see `fetch::cache_path` for the layout).
///
/// Both are explicit parameters rather than XDG-resolved defaults:
/// the autobuilder is a library and should not impose user-cache
/// policy on its callers (CLI, dispatcher, tests).
/// Additional pipeline-level config (sandbox tuning, output dir for
/// emitted manifests) will be folded onto this struct as it lands.
#[derive(Debug, Clone)]
pub struct RunConfig {
    pub work_root: PathBuf,
    pub cache_root: PathBuf,
    /// Host directory the sandbox pivot scratch mountpoint is created
    /// under, threaded to `pkg_sandbox::SandboxSpec::scratch_base`.
    ///
    /// `None` leaves it on `std::env::temp_dir()`, which on a build host
    /// is a tmpfs with a fixed inode cap: exhaust it and every concurrent
    /// sandbox launch fails with ENOSPC while the volume still reports
    /// free bytes. A continuously-building caller names a directory on a
    /// filesystem it controls. It must not be a directory something else
    /// enumerates and reaps -- a live mountpoint can be swept out from
    /// under a running build -- so a job work root is the wrong choice.
    pub scratch_base: Option<PathBuf>,
    /// Optional pre-assembled sysroot for this build. Threaded
    /// through to every probe's `BuildEnv` and ultimately to the
    /// sandbox's bind-mount setup. `None` keeps the host-toolchain
    /// behaviour.
    pub sysroot: Option<PathBuf>,
    /// Caller-supplied package identity, e.g. parsed from the Ur Project's
    /// `recipe.toml`. When present, this is the top-precedence
    /// source for name / version / release / arch -- the resolver
    /// returns it as-is. Otherwise identity is taken from the
    /// recipe's own `[recipe]` block, which is required.
    pub identity_hint: Option<PackageIdentity>,
    /// Build-closure manifests: feed the FHS skeleton prune and its usrmerge
    /// symlinks, the rust toolchain version and the soname abi floors.
    pub closure_manifests: Vec<pkg_format::Manifest>,
    /// Whether the build strips ELF and emits a separate debug tree.
    /// Sysroot-assembled production builds pass `StripPolicy::SeparateRequired`
    /// (a missing eu-strip hard-fails, since the dispatcher provisions
    /// elfutils into the closure); host-toolchain builds pass `Separate`
    /// (best-effort). Tests pass `StripPolicy::Off` to stay independent of
    /// whether the host happens to ship eu-strip. See
    /// `docs/design/debuginfo.md`.
    pub strip: StripPolicy,
    /// Fleet-default seccomp deny action (the dispatch.toml global). A
    /// recipe's `[build] seccomp` overrides this per-package; when the
    /// recipe is silent, every phase and the check run use this value.
    /// Defaults to `Fatal` (SIGSYS + coredump) -- callers dial it to
    /// `SoftGap` / `Errno` to stop the coredump churn. See
    /// `SeccompDenyAction`.
    pub seccomp: SeccompDenyAction,
    /// Optional directory of SPDX reference texts (`<id>.txt`,
    /// operator-seeded via `make license-corpus` -- the same set
    /// license-api loads) that extends the bundled license-template
    /// corpus for license discovery. `None` scans with the bundled
    /// corpus only.
    pub license_reference_dir: Option<PathBuf>,
    /// Optional path to the CVE journal (`data/cve/journal.sqlite`,
    /// populated by `cve-watcher`). When set, the post-build CVE scan
    /// queries the local OSV index for the package's (name, version) and
    /// records any hit as a `NeedsReview` group, surfacing a warning.
    /// `None` skips the scan entirely (the dispatcher's
    /// `autobuilder_cve::promotion_gate()` then blocks promotion as
    /// `NoScan` until a scan runs). The block itself is the dispatcher's
    /// job; the scan here is informational, like the license cross-check.
    pub cve_journal_path: Option<PathBuf>,
}

/// Per-phase wall-clock for `run()`. `mark` records the span since the
/// previous boundary and emits it as it goes (to the out-of-band perf sink
/// via deploy_env::perf_log, never stderr), so a phase that fails the run
/// still leaves its timing behind. Never folded into manifests or payloads,
/// so it does not perturb the deterministic output invariant.
struct PhaseLog {
    last: Instant,
    marks: Vec<(&'static str, u128)>,
}

impl PhaseLog {
    fn new() -> Self {
        Self { last: Instant::now(), marks: Vec::new() }
    }

    fn mark(&mut self, name: &'static str) {
        let ms = self.last.elapsed().as_millis();
        deploy_env::perf_log(&format!("autobuilder-core: [phase] {name} {ms} ms"));
        self.marks.push((name, ms));
        self.last = Instant::now();
    }

    fn summary(&self) -> String {
        self.marks
            .iter()
            .map(|(n, ms)| format!("{n}={ms}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Fetch + unpack every source, apply pre-probe patches, and resolve the
/// winning probe under best-probe-wins. The shared prologue of [`run`]
/// and [`detect`]: keeping it in one place guarantees a probe detected
/// ahead of the build (e.g. by the dispatcher, to provision the build
/// system's tool into the sysroot before assembly) can never disagree
/// with the probe the build then runs. Returns the selected probe (empty
/// when none applies).
fn materialize_and_select<'p>(
    tree: &UpstreamTree,
    probes: &'p [Box<dyn Probe>],
    config: &RunConfig,
    phases: &mut PhaseLog,
) -> Result<Vec<&'p dyn Probe>, Error> {
    fs::create_dir_all(&config.work_root).map_err(|source| Error::Io {
        op: "create",
        path: config.work_root.clone(),
        source,
    })?;

    eprintln!(
        "autobuilder-core: materializing {} source(s):",
        tree.sources.sources.len()
    );
    for source in &tree.sources.sources {
        let dest = config.work_root.join(&source.unpack_to);
        match &source.origin {
            SourceOrigin::Remote { url } => {
                let archive = fetch(source, &config.cache_root)?;
                let prefix = unpack(&archive, &dest)?;
                eprintln!(
                    "  + {} {} sha256={} -> {}{}",
                    source.name,
                    url,
                    source.sha256,
                    dest.display(),
                    prefix
                        .as_deref()
                        .map(|p| format!(" (stripped prefix {p}/)"))
                        .unwrap_or_default()
                );
            }
            SourceOrigin::Rolling { .. } => {
                let (pinned, archive, caps) = crate::rolling::resolve_and_fetch(source, &config.cache_root)?;
                let version = caps.last().cloned().unwrap_or_default();
                let prefix = unpack(&archive, &dest)?;
                eprintln!(
                    "  + {} (rolling, newest {}) {} sha256={} -> {}{}",
                    pinned.name,
                    version,
                    pinned.remote_url().unwrap_or_default(),
                    pinned.sha256,
                    dest.display(),
                    prefix
                        .as_deref()
                        .map(|p| format!(" (stripped prefix {p}/)"))
                        .unwrap_or_default()
                );
                eprintln!(
                    "    to pin this release: pin = [{}], sha256 = \"{}\"",
                    caps.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(", "),
                    pinned.sha256
                );
            }
            SourceOrigin::InTree { path } => {
                let src_dir = tree.root.join(path);
                copy_tree(&src_dir, &dest)?;
                eprintln!(
                    "  + {} (in-tree {}) digest={} -> {}",
                    source.name,
                    src_dir.display(),
                    source.sha256,
                    dest.display()
                );
            }
        }
    }

    phases.mark("fetch-unpack");

    if let Some(banner) = patch_stage_banner(&tree.patches, PatchStage::PreProbe, "pre-probe") {
        eprintln!("{banner}");
    }
    apply_stage(&tree.patches, PatchStage::PreProbe, &config.work_root)?;
    phases.mark("patch-preprobe");

    let applying = detect_applying(probes, &build_target_root(&config.work_root, tree))?;
    let applying = filter_disabled(applying, &tree.overrides.disabled_probes);
    // A `[rust] crate_type = "lib"` recipe is the rustlib-only sibling of a
    // lib+bin crate: keep the bin-building cargo probe off it (the executable
    // is a separate `<name>/bin` recipe), so rustcrate wins the lib build.
    let applying =
        filter_lib_recipe(applying, tree.overrides.rust_crate_type == Some(RustCrateType::Lib));
    // `[build] makefile` forces the make probe to run with a custom
    // makefile (`make -f <name>`), even when an in-tree build-system
    // marker would otherwise make it back off. It also implies
    // `preferred = "make"` so the forced probe wins selection.
    let force_make = tree.overrides.build.makefile.is_some();
    let applying = if force_make {
        force_applying(applying, probes, "make")
    } else {
        applying
    };
    let applying_names = applying.iter().map(|p| p.name()).collect::<Vec<_>>().join(", ");

    // best-probe-wins: one probe runs, picked by ProbePolicy precedence
    // (or `[probes].preferred`).
    let preferred = if force_make {
        Some("make")
    } else {
        tree.overrides.preferred_probe.as_deref()
    };
    let selected: Vec<&dyn Probe> =
        select_winner(&applying, ProbePolicy::active().probe_order(), preferred)?
            .into_iter()
            .collect();

    if selected.is_empty() {
        eprintln!("autobuilder-core: no probes apply to source tree");
    } else {
        eprintln!(
            "autobuilder-core: probe selected: {} (applying: {applying_names})",
            selected[0].name()
        );
    }

    phases.mark("probe-select");

    Ok(selected)
}

/// Fetch, unpack, and run probe selection WITHOUT building -- return the
/// name of the probe that would run. For callers that must know the
/// build system before the build itself: the dispatcher detects it to
/// provision the matching build-system tool (cmake, meson, ...) into the
/// sysroot up front, so the floor need not carry every build system.
/// Reuses the exact selection path [`run`] takes, so the answer matches
/// what the build runs. Materializes into `config.work_root` (the caller
/// passes a throwaway root and discards it). Empty when no probe applies.
pub fn detect(
    tree: &UpstreamTree,
    probes: &[Box<dyn Probe>],
    config: &RunConfig,
) -> Result<Vec<String>, Error> {
    let mut phases = PhaseLog::new();
    let selected = materialize_and_select(tree, probes, config, &mut phases)?;
    Ok(selected.iter().map(|p| p.name().to_string()).collect())
}

/// `probes` is caller-supplied, not a registry: owning the `Probe` trait,
/// this crate cannot depend on the probe crates without a cycle.
pub fn run(
    tree: &UpstreamTree,
    probes: &[Box<dyn Probe>],
    config: &RunConfig,
    signing_key: Option<&PrivateKey>,
) -> Result<BuildResult, Error> {
    run_with_progress(tree, probes, config, signing_key, None)
}

type PhaseCb<'a> = &'a dyn Fn(&str, pkg_build::PhaseBoundary);
type PayloadPair = (PathBuf, PathBuf);

/// Like [`run`], but invokes `on_phase` around each configure/build/
/// install phase the winning probe executes, so a caller (the worker)
/// can emit fine-grained progress events. The phase name is the probe's
/// own (configure/build/install).
pub fn run_with_progress(
    tree: &UpstreamTree,
    probes: &[Box<dyn Probe>],
    config: &RunConfig,
    signing_key: Option<&PrivateKey>,
    on_phase: Option<PhaseCb<'_>>,
) -> Result<BuildResult, Error> {
    let mut phases = PhaseLog::new();
    let selected = materialize_and_select(tree, probes, config, &mut phases)?;

    if let Some(banner) = patch_stage_banner(&tree.patches, PatchStage::Build, "build") {
        eprintln!("{banner}");
    }
    apply_stage(&tree.patches, PatchStage::Build, &config.work_root)?;
    phases.mark("patch-build");

    // Snapshot the pristine source file set before any build plan runs.
    // License discovery (post-build, on the same tree) is confined to it,
    // so a build that replicates license files into an in-tree build
    // directory or a staging install tree cannot flood the manifest.
    // The build target: the source root, or a `[build] subdir` member crate
    // beneath it. The source snapshot + license discovery are confined to it
    // so a workspace tarball attributes only the member's own files.
    let target_root = build_target_root(&config.work_root, tree);
    let pristine_files = snapshot_source_files(&target_root)?;
    phases.mark("snapshot-source");

    // Resolve identity up front: its N-V-R derives the per-package
    // SOURCE_DATE_EPOCH the build plans carry. Reused for the manifest
    // emit below -- no second resolve.
    let identity = resolve_package_identity(&tree.recipe.recipe, config.identity_hint.as_ref());
    let source_date_epoch = pkg_build::canonical_source_date_epoch(
        &identity.name,
        &identity.version,
        &identity.release.to_string(),
    );
    // Which staged rustlib artifact each declared build-dep package owns: the
    // build plan binds its `--extern`s to these, and the rustlib autodep below
    // records the requires from the same decision.
    let rust_declared_deps =
        declared_rustlib_deps(&tree.recipe.build_deps, &config.closure_manifests);
    let mut plans = collect_build_plans(
        &selected,
        tree,
        &config.work_root,
        config.sysroot.as_deref(),
        source_date_epoch,
        &identity,
        rust_toolchain_version(&config.closure_manifests),
        &rust_declared_deps,
    );
    append_post_install_phases(&mut plans, &tree.overrides.build.post_install);

    eprintln!("autobuilder-core: executing {} build plan(s):", plans.len());
    for pp in &plans {
        eprintln!("  + probe {}:", pp.probe);
        for phase in &pp.plan.phases {
            eprintln!("      {}: {}", phase.name(), render_phase_cmd(phase));
        }
    }
    let phase_timeout = tree
        .overrides
        .build
        .timeout_secs
        .map(std::time::Duration::from_secs);
    // Canonical per-package build hostname from the recipe-declared
    // identity (deterministic, so it never perturbs a build but stamps
    // reproducible provenance into anything reading uname/gethostname,
    // e.g. perl's Config cf_email). None when no identity hint is given.
    let build_hostname = config.identity_hint.as_ref().map(|id| {
        pkg_build::canonical_build_hostname(&id.name, &id.version, &id.release.to_string())
    });
    // Capture the post-gate check SEED (best-probe-wins -> at most one plan
    // carries a command) BEFORE execute consumes `plans`: the winning probe
    // and its default check command. The runner is resolved AFTER the build,
    // once the built tree exists (gtest detection needs the binaries). It is
    // rendered here but run by the worker after the reproducibility gate.
    // See docs/design/package-testing.md.
    let check_seed = plans.iter().find_map(|pp| {
        pp.check_command.as_ref().map(|cmd| {
            (
                pp.probe.clone(),
                pkg_build::CheckPlan {
                    source_tree: pp.plan.source_tree.clone(),
                    command: cmd.clone(),
                    env: pp.plan.env.clone(),
                    // Inert: pkg-build resolves a Check phase to
                    // NetMode::Loopback regardless of what is set here.
                    net: pkg_build::NetMode::None,
                    sysroot: pp.plan.sysroot.clone(),
                    work_dir: pp.plan.work_dir.clone(),
                    hostname: build_hostname.clone(),
                    scratch_base: config.scratch_base.clone(),
                },
            )
        })
    });
    // Resolve the seccomp deny action: a recipe `[build] seccomp` wins,
    // else the dispatch.toml fleet default carried on `config.seccomp`.
    // The build phases and the (later) check run share the same value.
    let seccomp = tree.overrides.build.seccomp.unwrap_or(config.seccomp);
    // debugsrc runs whenever strip does; there is no switch, so a replay never
    // has to guess. See docs/design/debuginfo.md.
    let debugsrc = debugsrc_request(&identity, config.strip);
    let strip_exclude = StripExclude::new(&tree.overrides.build.strip_exclude);
    let strip_exempt = |path: &str| strip_exclude.matches(path);
    let outputs = execute_build_plans(
        plans,
        &config.work_root,
        phase_timeout,
        build_hostname,
        config.strip,
        seccomp,
        debugsrc,
        on_phase,
        config.scratch_base.as_deref(),
        (!strip_exclude.is_empty()).then_some(&strip_exempt as &dyn Fn(&str) -> bool),
    )?;
    if config.strip.is_on() {
        if let Some(pattern) = strip_exclude.first_unmatched() {
            return Err(Error::StripExcludeUnmatched { pattern });
        }
    }
    // Post-build runner resolution: a `[check].runner` force-pick wins, else
    // auto-detect (gtest binaries in the built tree), else the build probe's
    // default. `gtest` swaps the command to run the detected binaries; an
    // explicit `[check].command` is always respected.
    let check = check_seed.map(|(probe, mut plan)| {
        let (runner, swapped) = crate::check_detect::resolve(
            tree.overrides.check.runner.as_deref(),
            tree.overrides.check.command.is_some(),
            &config.work_root,
            &probe,
        );
        if let Some(cmd) = swapped {
            plan.command = cmd;
        }
        CheckPlanned {
            probe,
            runner,
            plan,
            seccomp,
        }
    });
    eprintln!(
        "autobuilder-core: build complete, {} probe(s) produced output:",
        outputs.len()
    );
    for (probe, out) in &outputs {
        eprintln!(
            "  + {}: {} file(s) -> {}",
            probe,
            out.files.len(),
            out.staging.display()
        );
    }

    phases.mark("build");

    // Did the install phase actually install anything? Run this
    // before `inject_license_install` adds /usr/share/pkg-licenses/
    // entries -- otherwise a degenerate recipe whose make-install
    // is a no-op produces a "package" consisting solely of
    // auto-installed license boilerplate, and the failure goes
    // unnoticed. Surfaces as EmptyInstall -> JobFailureKind::Compile
    // so designer's runner files it as a novel_failure block the
    // recipe author can iterate on.
    check_install_nonempty(&outputs)?;

    if let Some(banner) = patch_stage_banner(&tree.patches, PatchStage::PostBuild, "post-build") {
        eprintln!("{banner}");
    }
    apply_stage(&tree.patches, PatchStage::PostBuild, &config.work_root)?;
    phases.mark("patch-postbuild");

    let mut subpackages = classify_outputs(&outputs, &tree.overrides.classify)?;
    eprintln!(
        "autobuilder-core: classified into {} subpackage(s): {}",
        subpackages.len(),
        subpackages.keys().cloned().collect::<Vec<_>>().join(", ")
    );
    phases.mark("classify");

    // Classify-time overrides.lua: an optional second pass that can
    // reclaim specific files out of the glob classifier's buckets into
    // Lua-named subpackages (docs/design/build.md's "classify pass...
    // emit_package"). Distinct from pkg_build::Phase::Lua -- this runs
    // after every probe's build has finished, against the merged file
    // pool across all of them, with the HostApi surface installed. A
    // script that never calls emit_package (or a recipe with no
    // overrides.lua at all) leaves `subpackages` untouched.
    let mut overrides_for_manifest = tree.overrides.clone();
    let mut lua_warnings: Vec<Warning> = Vec::new();
    if let Some(script) = &tree.lua {
        let (all_files, _arch_objects) =
            merge_output_files(&outputs, &arch_neutral_for(&tree.overrides.classify));
        let detected: Vec<String> = outputs.iter().map(|(name, _)| name.clone()).collect();
        let lua_result = crate::lua_classify::run_lua_classify(script, &all_files, &detected)?;
        if let Some(moved) = reclassify_lua_packages(&mut subpackages, lua_result.packages) {
            eprintln!(
                "autobuilder-core: {} reclassified {} file(s) into {} subpackage(s): {}",
                script.name,
                moved,
                subpackages.len(),
                subpackages.keys().cloned().collect::<Vec<_>>().join(", ")
            );
        }
        for (subpkg, reqs) in lua_result.subpackage_requires {
            overrides_for_manifest
                .subpackage_requires
                .entry(subpkg)
                .or_default()
                .extend(reqs);
        }
        lua_warnings.extend(
            lua_result
                .warnings
                .into_iter()
                .map(|m| Warning::new("lua-classify", m)),
        );
        phases.mark("lua-classify");
    }

    let scan_allow =
        exclude_license_scan_paths(&pristine_files, &tree.recipe.build.license_scan_exclude);
    let scan_excluded = pristine_files.len() - scan_allow.len();
    if scan_excluded > 0 {
        eprintln!(
            "autobuilder-core: license scan excluded {} path(s) via [build] license_scan_exclude",
            scan_excluded
        );
    }
    let licenses = discover_licenses(
        &target_root,
        config.license_reference_dir.as_deref(),
        &scan_allow,
    )?;
    eprintln!(
        "autobuilder-core: license aggregate {} ({} file(s))",
        licenses.aggregate.as_str(),
        licenses.per_file.len()
    );
    let license_refs = collect_used_license_refs(&licenses, config.license_reference_dir.as_deref());
    if !license_refs.is_empty() {
        eprintln!(
            "autobuilder-core: pinned {} operator license-ref(s): {}",
            license_refs.len(),
            license_refs.iter().map(|r| r.spdx.as_str()).collect::<Vec<_>>().join(", ")
        );
    }
    phases.mark("license-discover");

    let (merged_root, _merged_files) = merge_staging(&config.work_root, &outputs)?;
    phases.mark("merge");

    eprintln!(
        "autobuilder-core: package identity {}-{}-{}.{}",
        identity.name, identity.version, identity.release, identity.arch
    );

    // Drop install turds (built-in) and recipe `[package] exclude` globs,
    // plus any directory they leave empty -- removes them from both the
    // manifest file table and the payload. The skeleton package is exempt:
    // its entire payload is the intentionally-empty FHS frame, which a
    // prune must never collapse.
    let pruned = prune_unless_skeleton(&identity.name, &mut subpackages, &tree.overrides.exclude);
    if !pruned.is_empty() {
        eprintln!(
            "autobuilder-core: pruned {} path(s): {}",
            pruned.len(),
            pruned.join(", ")
        );
    }

    // Force recipe-declared setuid/setgid bits onto the classified files
    // (the %attr analogue). In-memory only: the manifest and the payload
    // tar header both take their mode from this FileEntry, so an on-disk
    // chmod is both unnecessary and harmful -- a mode that drops owner-read
    // (e.g. 4111 for sudo) would make the file unreadable to the following
    // soname scan and the payload's content read. Runs after prune so a
    // path that no longer ships is reported as unmatched.
    apply_permission_overrides(&mut subpackages, &tree.overrides.permissions)?;

    // Repair DESTDIR-leak symlink targets (/build/staging/<probe>/X -> /X)
    // and hard-fail any other /build target -- the sandbox build root
    // never exists on an installed system. Rewrites are mirrored onto
    // the merged tree so the soname scan (which follows links on disk)
    // and the payload agree with the manifest.
    let (link_rewrites, link_leaks) = crate::manifest_lint::fix_symlink_targets(&mut subpackages);
    if !link_leaks.is_empty() {
        return Err(Error::ManifestPolicy {
            package: identity.name.clone(),
            count: link_leaks.len(),
            paths: link_leaks
                .iter()
                .map(|v| format!("[{}] {}", v.code, v.path))
                .collect::<Vec<_>>()
                .join("; "),
        });
    }
    apply_symlink_rewrites(&merged_root, &link_rewrites)?;
    for rw in &link_rewrites {
        eprintln!(
            "autobuilder-core: rewrote staging-leak symlink {} -> {} (was {})",
            rw.path, rw.to, rw.from
        );
    }

    // Gzip man and info pages in place (brp-compress analogue): rewrites
    // both the merged tree and the manifest entries (path/sha256/size,
    // symlink .gz suffix) so emit, payload and the on-disk tree stay in
    // lockstep.
    let compressed = crate::manifest_lint::compress_docs(&mut subpackages, &merged_root)
        .map_err(|source| Error::Read {
            path: merged_root.clone(),
            source,
        })?;
    if !compressed.is_empty() {
        eprintln!(
            "autobuilder-core: compressed {} doc page(s)",
            compressed.len()
        );
    }

    let skeleton = effective_skeleton(&identity.name, &config.closure_manifests);

    // Materialize discovered license files into `data` (see
    // license_install) as actual installable artifacts under
    // /usr/share/pkg-licenses/<pkgname>/. Without this step the
    // manifest's [license].files carries bare source-tree paths
    // (e.g. "COPYING") and pkg-format::parse later rejects them
    // as non-absolute.
    // Read the discovered license files back from the SAME root
    // discover_licenses scanned (`target_root`), not the unpack root: for a
    // `[build] subdir` crate the two differ (work_root/<subdir> vs work_root),
    // and per_file paths are relative to the scanned root. Using work_root here
    // sends a subdir crate's license read to a nonexistent path.
    let license_remap = crate::license_install::inject_license_install(
        &merged_root,
        &target_root,
        &identity.name,
        &licenses,
        &mut subpackages,
    )?;

    check_usrmerge(
        &identity.name,
        &subpackages,
        &skeleton_symlinks(&config.closure_manifests),
    )?;
    check_manifest_policy(&identity.name, &subpackages)?;
    phases.mark("lint-install");
    let license_hint = tree.recipe.recipe.license_hint.trim();
    // Uniform replication: every subpackage of this source build carries
    // the identical [meta] verbatim from the recipe header. Class-specific
    // wording is pkg-cli's display-time concern, never baked in here.
    let meta = Meta {
        description: tree.recipe.recipe.description.clone(),
        homepage: tree.recipe.recipe.homepage.clone(),
        summary: tree.recipe.recipe.summary.clone(),
    };
    let (mut manifests, payloads) = emit_manifests(
        &identity,
        &subpackages,
        &licenses,
        &license_remap,
        &merged_root,
        &overrides_for_manifest,
        &skeleton,
        license_hint,
        &meta,
        &config.closure_manifests,
        config.sysroot.as_deref(),
    )?;
    // rustlib autodep: stamp rustlib: provides/requires onto crate-package
    // manifests (the soname-autodep analogue for compiled Rust crates). A
    // no-op unless the build produced /usr/lib/rustlib artifacts. See
    // docs/design/rustlib-capability.md.
    crate::rustlib_autodep::apply_rustlib_autodep(
        &mut manifests,
        &target_root,
        config.sysroot.as_deref(),
        &identity.arch,
        &tree.recipe.rust.features,
        tree.recipe.rust.default_features,
        &rust_declared_deps,
    );

    // pkgconfig autodep: stamp pkgconfig: provides/requires onto whichever
    // subpackage ships each `<module>.pc`, so a `-sys` crate build can require
    // the module and the build closure stages its provider (the transitive
    // `.pc` Requires chain resolves the way soname autodep chains .so). A
    // no-op unless the build staged pkgconfig files. See SYS-SYSTEMDEPS.
    crate::pkgconfig_autodep::apply_pkgconfig_autodep(&mut manifests, &merged_root);

    // gem autodep: each installed gemspec provides gem:<name> and requires
    // its runtime dependencies. See docs/design/autobuilder.md "Ruby gems".
    crate::gem_autodep::apply_gem_autodep(&mut manifests, &merged_root);

    // Naming gate: a rustlib-only crate library package (a `rustlib` subpackage
    // and no `bin`) must carry the `rust-` prefix so compiled crate packages are
    // namespaced away from non-Rust ones (rust-libc the crate vs a libc C
    // library). A tool that ships a binary (ca-trust) is exempt. The crate's own
    // name -- and thus its rustlib: capability and .rlib -- is unaffected; only
    // the package name is prefixed. See docs/design/rust-packaging.md.
    if is_rustlib_only(&manifests) && !identity.name.starts_with("rust-") {
        return Err(Error::RustlibPackageNaming { name: identity.name.clone() });
    }

    eprintln!("autobuilder-core: emitted {} manifest(s):", manifests.len());
    for m in &manifests {
        let p = &m.package;
        eprintln!(
            "  + {}/{}-{}-{}.{}",
            p.name, p.subpkg, p.version, p.release, p.arch
        );
    }

    phases.mark("emit");

    let mut warnings = lua_warnings;
    if let Some(key) = signing_key {
        let pubkey_hex = pkg_sign::encode_pubkey(&key.public_key());
        for manifest in manifests.iter_mut() {
            manifest.signature.algorithm = "ed25519".to_string();
            manifest.signature.public_key = pubkey_hex.clone();
            let sig = pkg_sign::sign(key, manifest);
            manifest.signature.value = hex::encode(sig.as_bytes());
        }
    } else {
        warnings.push(Warning::new(
            "unsigned",
            "no signing_key supplied; manifests carry a placeholder ed25519 signature and must be re-signed before publication.",
        ));
    }
    phases.mark("sign");

    // Cross-check the authoritative `license_hint` against askalono's
    // independent read. A hint that is not valid SPDX still ships (the author's
    // declaration is what we carry) but is flagged. A non-NOASSERTION askalono
    // aggregate that differs from the hint means the scan saw a license the
    // recipe does not mention -- the hint may be incomplete.
    warnings.extend(license_warnings(license_hint, &licenses));

    // CVE scan against the local OSV index, when a journal is configured.
    // Like the license cross-check this is informational at build time and
    // records the hit (`NeedsReview`) in the journal; designer's promotion
    // check calls `autobuilder_cve::promotion_gate()` for a version change.
    if let Some(cve_path) = &config.cve_journal_path {
        let patch_files: Vec<&str> =
            tree.patches.patches.iter().filter_map(|p| p.file.file_name().and_then(|f| f.to_str())).collect();
        match cve_scan(cve_path, &identity, &patch_files) {
            Ok(Some(group)) => warnings.push(Warning::new(
                "cve-needs-review",
                format!(
                    "{}-{} matches {} CVE(s) (max severity {}); promoting a new version is blocked until reviewed via cve-mcp",
                    identity.name,
                    identity.version,
                    group.cve_ids.len(),
                    group.max_severity.as_str(),
                ),
            )),
            Ok(None) => {}
            Err(e) => warnings.push(Warning::new(
                "cve-scan-failed",
                format!("CVE scan against {}: {e}", cve_path.display()),
            )),
        }
    }
    phases.mark("cve-scan");

    deploy_env::perf_log(&format!("autobuilder-core: [phase] summary {}", phases.summary()));

    Ok(BuildResult {
        manifests,
        payloads,
        warnings,
        check,
        license_refs,
    })
}

/// Run a pre-rendered package check (from [`BuildResult::check`]) and
/// classify its output into a [`CheckResult`].
///
/// The worker calls this once after the reproducibility gate, against the
/// retained build tree. It never fails the build: a non-zero, hung, or
/// crashed suite is recorded in the returned `CheckResult`; the only
/// `Err` is a sandbox-launch failure (the suite never started). See
/// docs/design/package-testing.md.
pub fn run_check(
    planned: &CheckPlanned,
    timeout: Option<std::time::Duration>,
) -> Result<crate::check_parse::CheckResult, Error> {
    let run = pkg_build::run_check(&planned.plan, timeout, planned.seccomp).map_err(|e| {
        Error::BuildFailed {
            probe: planned.probe.clone(),
            message: format!("check launch failed: {e}"),
        }
    })?;
    Ok(crate::check_parse::classify(
        &planned.runner,
        &run.stdout,
        &run.stderr,
        run.success,
        run.timed_out,
    ))
}

/// Final package coordinate (name / version / release / arch) used
/// to populate every subpackage's `PackageHeader` and to compose
/// each payload's repository path. Public so callers (the
/// dispatcher in particular) can construct one from the Ur Project's
/// `recipe.toml` and pass it as `RunConfig.identity_hint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageIdentity {
    pub name: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
}

/// Recursively copy an in-tree source directory into the work tree.
///
/// Files keep their permission bits (so a script's exec bit survives)
/// but get their mtime normalized to the epoch, mirroring the
/// deterministic-tar unpack path so an in-tree build is as
/// reproducible as a tarball one. Symlinks are recreated verbatim.
fn copy_tree(src: &Path, dest: &Path) -> Result<(), Error> {
    fs::create_dir_all(dest).map_err(|source| Error::Io {
        op: "create",
        path: dest.to_path_buf(),
        source,
    })?;
    let read = fs::read_dir(src).map_err(|source| Error::Read {
        path: src.to_path_buf(),
        source,
    })?;
    for entry in read {
        let entry = entry.map_err(|source| Error::Read {
            path: src.to_path_buf(),
            source,
        })?;
        let from = entry.path();
        let to = dest.join(entry.file_name());
        let ft = entry.file_type().map_err(|source| Error::Read {
            path: from.clone(),
            source,
        })?;
        if ft.is_dir() {
            copy_tree(&from, &to)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&from).map_err(|source| Error::Read {
                path: from.clone(),
                source,
            })?;
            std::os::unix::fs::symlink(&target, &to).map_err(|source| Error::Io {
                op: "symlink",
                path: to.clone(),
                source,
            })?;
        } else {
            fs::copy(&from, &to).map_err(|source| Error::Read {
                path: from.clone(),
                source,
            })?;
            let f = fs::File::open(&to).map_err(|source| Error::Read {
                path: to.clone(),
                source,
            })?;
            f.set_modified(std::time::SystemTime::UNIX_EPOCH)
                .map_err(|source| Error::Read {
                    path: to.clone(),
                    source,
                })?;
        }
    }
    Ok(())
}

/// The caller's `identity_hint` wins as-is; otherwise the recipe's required
/// `[recipe]` block, with `arch` defaulting to `"x86_64"`.
fn resolve_package_identity(
    recipe: &RecipeHeader,
    identity_hint: Option<&PackageIdentity>,
) -> PackageIdentity {
    if let Some(hint) = identity_hint {
        return hint.clone();
    }
    PackageIdentity {
        name: recipe.name.clone(),
        version: recipe.version.clone(),
        release: recipe.release,
        arch: recipe.arch.clone().unwrap_or_else(|| "x86_64".to_string()),
    }
}

/// True for a filename that names a shared object (`libfoo.so`,
/// `libfoo.so.1.2.3`, `libexpect5.45.4.so`). Gates the sonameless-object
/// basename provide so neither a PIE executable (ET_DYN, no soname, no
/// `.so` in its name) nor a separated debug companion (`libtcl8.6.so.debug`)
/// self-provides a bogus capability. A version tail after `.so` must be
/// numeric -- `.so.6` counts, `.so.debug` does not.
fn is_shared_object_basename(name: &str) -> bool {
    let mut stem = name;
    while let Some((head, tail)) = stem.rsplit_once('.') {
        if tail.is_empty() || !tail.chars().all(|c| c.is_ascii_digit()) {
            break;
        }
        stem = head;
    }
    stem.ends_with(".so")
}

/// Scan a subpackage's shipped files for ELF soname deps. Returns
/// `(provided, needed)`: the set of `DT_SONAME`s these files declare and
/// the set of `DT_NEEDED`s they link. Both sorted (BTreeSet) for
/// deterministic emit.
///
/// Regular ELF objects contribute provides (their `DT_SONAME`) and needs
/// (their `DT_NEEDED`). A symlink contributes the `DT_SONAME` of the
/// shared object it resolves to in the merged tree as a *need*: a `dev`
/// subpackage's `libfoo.so -> libfoo.so.1` is a link-time declaration of a
/// runtime soname, and that soname is provided by the `lib` subpackage --
/// this is the only edge that ties `dev` to `lib`. The caller subtracts
/// self-provided sonames, so a `lib` versioned compat symlink resolving to
/// its own object drops out. Non-ELF files and dangling links contribute
/// nothing. Linker scripts (e.g. glibc's text `libc.so`) are not ELF and so
/// are not resolved here; an explicit `extra_requires` covers those.
///
/// A `DT_SONAME` counts, as a provide or as a dev symlink's need, only when
/// `build_paths` holds a path of exactly that name resolving to the object
/// (see [`soname_is_shipped`]).
fn scan_sonames(
    files: &[FileEntry],
    merged_root: &Path,
    build_paths: &BuildPathIndex,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut provided = BTreeSet::new();
    let mut needed = BTreeSet::new();
    for entry in files {
        // Rust crate artifacts under the rustlib tree (a proc-macro `.so`, an
        // `.rlib`) are NOT system shared libraries: their ABI is the `rustlib:`
        // capability (metadata hash), emitted by the rustlib autodep. Skip them
        // here so a proc-macro `.so` never emits a spurious `soname:` provide or
        // pulls host `soname:` requires (libc/libgcc_s/...).
        if entry.path().starts_with("/usr/lib/rustlib/") {
            continue;
        }
        match entry {
            FileEntry::Regular(r) => {
                let Some(on_disk) = resolve_in_root(merged_root, &r.path) else {
                    continue;
                };
                let Some(deps) = crate::elf::read_elf_deps(&on_disk) else {
                    continue;
                };
                match deps.soname {
                    Some(soname) => {
                        if soname_is_shipped(&soname, &on_disk, merged_root, build_paths) {
                            provided.insert(soname);
                        }
                    }
                    None => {
                        // A shared object with no DT_SONAME is linked (DT_NEEDED)
                        // by its on-disk filename -- the linker records the path
                        // basename when there is no soname (Tcl/expect libs,
                        // autosetup sqlite). Provide that basename so a consumer's
                        // filename-DT_NEEDED resolves. Guard on a `.so` name: a PIE
                        // executable is also ET_DYN and sonameless, and must never
                        // self-provide.
                        let base = r.path.rsplit('/').next().unwrap_or(&r.path);
                        if is_shared_object_basename(base) {
                            provided.insert(base.to_string());
                        }
                    }
                }
                needed.extend(deps.needed);
            }
            FileEntry::Symlink(s) => {
                let Some(on_disk) = resolve_symlink(&s.path, merged_root) else {
                    continue;
                };
                if let Some(soname) = crate::elf::read_elf_deps(&on_disk).and_then(|d| d.soname)
                    && soname_is_shipped(&soname, &on_disk, merged_root, build_paths)
                {
                    needed.insert(soname);
                }
            }
            FileEntry::Directory(_) => {}
        }
    }
    (provided, needed)
}

/// Every regular file and symlink path of a build, keyed by basename.
type BuildPathIndex = BTreeMap<String, Vec<String>>;

fn build_path_index<'a>(subpackages: impl IntoIterator<Item = &'a Vec<FileEntry>>) -> BuildPathIndex {
    let mut index = BuildPathIndex::new();
    for entry in subpackages.into_iter().flatten() {
        let path = match entry {
            FileEntry::Regular(r) => &r.path,
            FileEntry::Symlink(s) => &s.path,
            FileEntry::Directory(_) => continue,
        };
        let base = path.rsplit('/').next().unwrap_or(path);
        index.entry(base.to_string()).or_default().push(path.clone());
    }
    index
}

/// Tests stage a whole build on disk; index every file and symlink under it.
#[cfg(test)]
fn build_path_index_on_disk(root: &Path) -> BuildPathIndex {
    fn walk(root: &Path, dir: &Path, index: &mut BuildPathIndex) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for e in entries.flatten() {
            let p = e.path();
            let Ok(meta) = fs::symlink_metadata(&p) else { continue };
            if meta.is_dir() {
                walk(root, &p, index);
                continue;
            }
            let logical = format!("/{}", p.strip_prefix(root).unwrap().display());
            let base = e.file_name().to_string_lossy().into_owned();
            index.entry(base).or_default().push(logical);
        }
    }
    let mut index = BuildPathIndex::new();
    walk(root, root, &mut index);
    index
}

/// Whether the build ships a path named `soname` that resolves to the same
/// file as `object` -- the only way ld.so can ever load it by that name.
/// rr's librrpage.so carries `linux-vdso.so.1`, krb5's `otp.so` carries
/// `otp.so.0`, samba's Python modules carry a soname with a slash: none
/// is a loadable name, and a package must never provide one.
fn soname_is_shipped(
    soname: &str,
    object: &Path,
    merged_root: &Path,
    build_paths: &BuildPathIndex,
) -> bool {
    use std::os::unix::fs::MetadataExt;
    if soname.contains('/') {
        return false;
    }
    let Ok(obj) = fs::metadata(object) else {
        return false;
    };
    build_paths.get(soname).into_iter().flatten().any(|p| {
        resolve_in_root(merged_root, p)
            .and_then(|d| fs::metadata(d).ok())
            .is_some_and(|m| m.dev() == obj.dev() && m.ino() == obj.ino())
    })
}

/// The candidate sonames of every `required`/`recommended` FDO dlopen-note
/// entry in this subpackage's ELF objects. Detached debug files keep their
/// note sections, so they are skipped like rustlib artifacts.
fn scan_dlopen(files: &[FileEntry], merged_root: &Path) -> BTreeSet<Vec<String>> {
    let mut groups = BTreeSet::new();
    for entry in files {
        let FileEntry::Regular(r) = entry else {
            continue;
        };
        if r.path.starts_with("/usr/lib/rustlib/") || r.path.starts_with("/usr/lib/debug/") {
            continue;
        }
        let Some(on_disk) = resolve_in_root(merged_root, &r.path) else {
            continue;
        };
        for json in crate::elf::read_dlopen_notes(&on_disk) {
            match crate::dlopen_autodep::hard_groups(&json) {
                Ok(found) => groups.extend(found),
                Err(e) => eprintln!(
                    "autobuilder-core: dlopen-scan: {}: unparseable note: {e}",
                    r.path
                ),
            }
        }
    }
    groups
}

/// Whether the build closure carries `soname`: a closure manifest provides
/// it, or the sysroot has it as a file (or a link to one) under a library dir.
fn soname_in_closure(soname: &str, closure_manifests: &[Manifest], sysroot: Option<&Path>) -> bool {
    let cap = Capability::soname(soname);
    if closure_manifests.iter().any(|m| m.deps.provides.contains_key(&cap)) {
        return true;
    }
    sysroot.is_some_and(|root| {
        ["usr/lib64", "usr/lib"].iter().any(|dir| {
            resolve_in_root(root, &format!("/{dir}/{soname}")).is_some_and(|p| p.is_file())
        })
    })
}

/// The on-disk realname basename for a provided soname, found within this
/// subpackage's own files. Primary: the regular ELF object whose `DT_SONAME`
/// is `soname` but whose basename differs -- the versioned realname (e.g.
/// `libgpg-error.so.0.42.1` for soname `libgpg-error.so.0`). Fallback: a
/// symlink named exactly `soname` whose target extends it. `None` when the
/// realname equals the soname (no libtool interface suffix).
fn realname_for_soname(soname: &str, files: &[FileEntry], merged_root: &Path) -> Option<String> {
    let basename = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    for entry in files {
        if let FileEntry::Regular(r) = entry {
            let base = basename(&r.path);
            if base == soname {
                continue;
            }
            let Some(on_disk) = resolve_in_root(merged_root, &r.path) else {
                continue;
            };
            if crate::elf::read_elf_deps(&on_disk)
                .and_then(|d| d.soname)
                .as_deref()
                == Some(soname)
            {
                return Some(base);
            }
        }
    }
    for entry in files {
        if let FileEntry::Symlink(s) = entry {
            if basename(&s.path) != soname {
                continue;
            }
            let tgt = basename(&s.target);
            if tgt.starts_with(&format!("{soname}.")) {
                return Some(tgt);
            }
        }
    }
    None
}

/// The libtool interface token of a provided soname: the realname suffix
/// beyond `"<soname>."`. `libgpg-error.so.0.42.1` providing
/// `libgpg-error.so.0` yields `42.1`; `None` when the realname equals the
/// soname (no token). Pure in the file list + on-disk ELF bytes.
fn abi_token(soname: &str, files: &[FileEntry], merged_root: &Path) -> Option<String> {
    let realname = realname_for_soname(soname, files, merged_root)?;
    realname
        .strip_prefix(&format!("{soname}."))
        .map(str::to_string)
}

/// The interface floor a consumer must record for a needed soname: the abi
/// token of the library that satisfied it. Primary source is the build
/// closure's own provides (`ProvideAttrs.abi`, the provider's declared
/// token, so floor and advertise can never disagree by derivation); the
/// sysroot readlink is a fallback for closure members built before abi
/// tokens existed. `None` (today's exact-soname behaviour) when no token is
/// found.
///
/// A closure can carry two providers of one soname (a floor copy and the
/// declared dep's rebuild staged over it); the one on disk is what linked.
fn abi_floor_for(
    soname: &str,
    closure_manifests: &[Manifest],
    sysroot: Option<&Path>,
) -> Option<String> {
    let cap = Capability::soname(soname);
    let declared: Vec<&String> = closure_manifests
        .iter()
        .filter_map(|m| m.deps.provides.get(&cap).and_then(|a| a.abi.as_ref()))
        .collect();
    let on_disk = sysroot.and_then(|s| sysroot_abi_token(soname, s));
    if let Some(t) = &on_disk {
        if declared.contains(&t) {
            return on_disk;
        }
    }
    declared.last().map(|t| (*t).clone()).or(on_disk)
}

fn sysroot_abi_token(soname: &str, sysroot: &Path) -> Option<String> {
    for dir in ["usr/lib64", "usr/lib"] {
        let link = format!("/{dir}/{soname}");
        if let Some(real) = resolve_symlink(&link, sysroot) {
            if let Some(name) = real.file_name().and_then(|n| n.to_str()) {
                if let Some(rest) = name.strip_prefix(&format!("{soname}.")) {
                    return Some(rest.to_string());
                }
            }
        }
    }
    None
}

/// Re-point merged-tree symlinks whose manifest entry
/// [`crate::manifest_lint::fix_symlink_targets`] rewrote, so on-disk
/// state matches the manifest before the soname scan resolves links.
fn apply_symlink_rewrites(
    merged_root: &Path,
    rewrites: &[crate::manifest_lint::SymlinkRewrite],
) -> Result<(), Error> {
    for rw in rewrites {
        let (parent, name) = rw.path.rsplit_once('/').unwrap_or(("", &rw.path));
        let on_disk = match resolve_in_root(merged_root, parent) {
            Some(dir) if !matches!(name, "" | "." | "..") => dir.join(name),
            _ => {
                return Err(Error::Io {
                    op: "resolve",
                    path: merged_root.join(rw.path.trim_start_matches('/')),
                    source: std::io::Error::from(std::io::ErrorKind::NotFound),
                });
            }
        };
        std::fs::remove_file(&on_disk).map_err(|source| Error::Io {
            op: "remove",
            path: on_disk.clone(),
            source,
        })?;
        std::os::unix::fs::symlink(&rw.to, &on_disk).map_err(|source| Error::Io {
            op: "symlink",
            path: on_disk.clone(),
            source,
        })?;
    }
    Ok(())
}

/// Follow a symlink chain to the real file it names, staying inside
/// `merged_root` (the package's view of `/`). Returns the on-disk path of
/// the terminal non-symlink, or `None` if the chain dangles or loops.
/// Delegates to [`resolve_in_root`], so intermediate components are
/// confined too -- `std::fs::canonicalize` is deliberately not used.
fn resolve_symlink(link_path: &str, merged_root: &Path) -> Option<PathBuf> {
    resolve_in_root(merged_root, link_path)
}

/// Symlink hops [`resolve_in_root`] follows before giving up, the kernel's
/// `MAXSYMLINKS` (ELOOP).
const MAX_SYMLINK_HOPS: usize = 40;

/// Resolve `logical` (a package path, leading slash optional) to an on-disk
/// path under `merged_root` with chroot semantics, one component at a time:
/// each prefix is `symlink_metadata`'d and a symlink has its target spliced
/// in place (an absolute target restarts at `merged_root`, a relative one
/// continues from the link's parent). `..` never climbs above
/// `merged_root`. Every component of the returned path has been checked to
/// be a non-symlink, so the kernel opening it follows nothing on the host.
/// `None` when a component is missing, a non-final component is not a
/// directory, a target is not UTF-8, or more than [`MAX_SYMLINK_HOPS`]
/// links are followed.
pub(crate) fn resolve_in_root(merged_root: &Path, logical: &str) -> Option<PathBuf> {
    let mut pending: VecDeque<String> = logical.split('/').map(str::to_string).collect();
    let mut resolved: Vec<String> = Vec::new();
    let mut hops_left = MAX_SYMLINK_HOPS;
    while let Some(seg) = pending.pop_front() {
        match seg.as_str() {
            "" | "." => continue,
            ".." => {
                resolved.pop();
                continue;
            }
            _ => {}
        }
        resolved.push(seg);
        let on_disk = merged_root.join(resolved.join("/"));
        let meta = std::fs::symlink_metadata(&on_disk).ok()?;
        if meta.file_type().is_symlink() {
            hops_left = hops_left.checked_sub(1)?;
            let target = std::fs::read_link(&on_disk).ok()?;
            let target = target.to_str()?;
            resolved.pop();
            if target.starts_with('/') {
                resolved.clear();
            }
            let mut spliced: VecDeque<String> = target.split('/').map(str::to_string).collect();
            spliced.extend(pending);
            pending = spliced;
        } else if !meta.is_dir() && !pending.is_empty() {
            return None;
        }
    }
    Some(merged_root.join(resolved.join("/")))
}

/// Largest shebang line the kernel honors: Linux reads the first
/// `BINPRM_BUF_SIZE` bytes of an executable, and an interpreter past it
/// is never execed -- so a dep derived from it would be a lie. 256 on
/// current kernels.
const BINPRM_BUF_SIZE: usize = 256;

/// Collapse a path through the `filesystem`-owned merge-dir symlinks
/// (`/bin`, `/sbin`, `/lib`, `/lib64` -> `/usr/...`). A shebang's
/// `/bin/sh` and a manifest's `/usr/bin/sh` must canonicalize to one
/// capability or provide and require never meet.
fn canonicalize_usrmerge(path: &str) -> String {
    for prefix in ["/bin/", "/sbin/", "/lib64/", "/lib/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            return format!("/usr{prefix}{rest}");
        }
    }
    path.to_string()
}

/// Read the first `BINPRM_BUF_SIZE` bytes of a file and return its
/// shebang line body (everything after `#!`, up to the first newline) if
/// it has one. Non-files, unreadable paths, non-shebang and non-UTF-8
/// content all yield `None`.
fn read_shebang_line(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut buf = Vec::with_capacity(BINPRM_BUF_SIZE);
    std::fs::File::open(path)
        .ok()?
        .take(BINPRM_BUF_SIZE as u64)
        .read_to_end(&mut buf)
        .ok()?;
    let rest = buf.strip_prefix(b"#!")?;
    let end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
    std::str::from_utf8(&rest[..end]).ok().map(str::to_string)
}

/// How `env` treats one token of its argument list.
enum EnvOpt<'a> {
    /// Consumes nothing beyond itself (`-i`, `--unset=NAME`, `-S`).
    Flag,
    /// Takes the following token as its value (`-u NAME`, `-C DIR`).
    TakesNext,
    /// Carries the start of the command line in the same token
    /// (`-Sperl`, `--split-string=perl`).
    Inline(&'a str),
}

/// GNU env's long options and whether each takes a mandatory value; the
/// signal options take theirs only attached (`--block-signal=PIPE`).
const ENV_LONG: &[(&str, bool)] = &[
    ("argv0", true),
    ("block-signal", false),
    ("chdir", true),
    ("debug", false),
    ("default-signal", false),
    ("env0-from", true),
    ("help", false),
    ("ignore-environment", false),
    ("ignore-signal", false),
    ("list-signal-handling", false),
    ("null", false),
    ("split-string", true),
    ("unset", true),
    ("version", false),
];

/// The long option `name` names: exact, else a unique prefix, as
/// getopt_long accepts `--arg` for `--argv0`.
fn env_long(name: &str) -> Option<(&'static str, bool)> {
    if let Some(&hit) = ENV_LONG.iter().find(|(n, _)| *n == name) {
        return Some(hit);
    }
    let mut hits = ENV_LONG.iter().filter(|(n, _)| n.starts_with(name));
    match (hits.next(), hits.next()) {
        (Some(&hit), None) if !name.is_empty() => Some(hit),
        _ => None,
    }
}

fn env_option(tok: &str) -> EnvOpt<'_> {
    if let Some(long) = tok.strip_prefix("--") {
        let (name, attached) = match long.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (long, None),
        };
        return match (env_long(name), attached) {
            (Some(("split-string", _)), Some(rest)) => EnvOpt::Inline(rest),
            (Some((_, true)), None) => EnvOpt::TakesNext,
            _ => EnvOpt::Flag,
        };
    }
    // A short cluster (`-iu NAME`) is scanned char by char: the first
    // value-taking letter ends it, either attached or from the next token.
    let short = &tok[1..];
    for (i, c) in short.char_indices() {
        let rest = &short[i + c.len_utf8()..];
        match c {
            'S' if !rest.is_empty() => return EnvOpt::Inline(rest),
            'u' | 'C' | 'a' if rest.is_empty() => return EnvOpt::TakesNext,
            'u' | 'C' | 'a' => return EnvOpt::Flag,
            _ => {}
        }
    }
    EnvOpt::Flag
}

/// A `VAR=value` assignment, which `env` consumes before the program name.
fn is_env_assignment(tok: &str) -> bool {
    tok.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
    })
}

/// The interpreter word in an `env` argument list: the first token `env`
/// itself does not consume. Taking the first non-`-` token instead is wrong
/// twice over -- `env -u FOO python3` would mint a capability named `FOO`
/// and lose `python3`, and `env PYTHONPATH=/x python3` would mint
/// `PYTHONPATH=/x`. Nothing can ever provide such a key, so the package
/// lands uninstallable.
///
/// A multi-token list only reaches the interpreter under `-S`: without it
/// the kernel hands `env` the whole remainder as one argv. Parsing both the
/// same way costs nothing and keeps a `-S`-less script's intent visible.
fn env_interpreter(arg: &str) -> Option<&str> {
    let mut toks = arg.split_whitespace();
    let mut inline: Option<&str> = None;
    // env's getopt string starts with `+`: options end at the first
    // non-option, so a `-x` after `VAR=1` is the command.
    let mut tok = loop {
        let tok = inline.take().or_else(|| toks.next())?;
        if tok == "--" {
            break toks.next()?;
        }
        if tok.len() < 2 || !tok.starts_with('-') {
            break tok;
        }
        match env_option(tok) {
            EnvOpt::Flag => {}
            EnvOpt::TakesNext => {
                toks.next();
            }
            // Reconsider the inline remainder in place; it is strictly
            // shorter than the token it replaces, so this terminates.
            EnvOpt::Inline(rest) => inline = Some(rest),
        }
    };
    // A lone `-` right after the options means `-i`.
    if tok == "-" {
        tok = toks.next()?;
    }
    while is_env_assignment(tok) {
        tok = toks.next()?;
    }
    Some(tok)
}


/// Parse a shebang line body into the interpreter capability keys it
/// requires, mirroring kernel `binfmt_script`: leading blanks stripped,
/// a single optional argument. An absolute interpreter path becomes a
/// path key; `#!/usr/bin/env perl` becomes two -- `/usr/bin/env` (a real
/// dep) plus the bare `perl`, which resolves by basename because env
/// searches `PATH` and no absolute path exists at emit time.
fn shebang_requires(line: &str) -> Vec<String> {
    let line = line.trim_start_matches([' ', '\t']);
    let mut parts = line.splitn(2, [' ', '\t']);
    let interp = match parts.next() {
        Some(s) if !s.is_empty() && s.starts_with('/') => canonicalize_usrmerge(s),
        // The kernel only execs an absolute interpreter path; anything
        // else is not a dep it would honor.
        _ => return Vec::new(),
    };
    let arg = parts.next().unwrap_or("").trim();
    if Path::new(&interp).file_name().and_then(|n| n.to_str()) == Some("env") {
        let mut out = vec![interp];
        // `env /bin/perl` names a path, not a PATH lookup: it has to
        // collapse through the merge dirs like any other path key or it
        // meets nothing.
        out.extend(env_interpreter(arg).map(|word| match word.starts_with('/') {
            true => canonicalize_usrmerge(word),
            false => word.to_string(),
        }));
        return out;
    }
    vec![interp]
}

/// Scan a subpackage's shipped files for script-interpreter deps,
/// returning the interpreter capability keys its scripts shebang. This is
/// the script-world DT_NEEDED and is requires-only: resolution matches
/// each key against shipped file manifests at closure time, so there is
/// no provide half (see docs/design/autobuilder.md). A regular file
/// contributes only when it carries an exec bit and its first
/// `BINPRM_BUF_SIZE` bytes begin with `#!`.
fn scan_shebangs(files: &[FileEntry], merged_root: &Path) -> BTreeSet<String> {
    let mut needed = BTreeSet::new();
    for entry in files {
        let FileEntry::Regular(r) = entry else {
            continue;
        };
        if r.mode & 0o111 == 0 {
            continue;
        }
        let Some(on_disk) = resolve_in_root(merged_root, &r.path) else {
            continue;
        };
        if let Some(line) = read_shebang_line(&on_disk) {
            needed.extend(shebang_requires(&line));
        }
    }
    needed
}

/// Which perl module tree a shipped path lands in, and the interpreter
/// version scoping it.
enum PerlTree<'a> {
    /// `<libdir>/perl5/<V>/...` -- the core tree, shipped by perl itself.
    Core(&'a str),
    /// `<libdir>/perl5/{site_perl,vendor_perl}/<V>/...` -- where modules go.
    Site(&'a str),
}

/// Classify a shipped path against perl's version-scoped `@INC` layout.
/// The libdir component is either `lib` or `lib64` so a libdir flip cannot
/// silently stop minting the capability, but the match is ANCHORED at
/// `/usr/<libdir>/perl5`: the debug subpackage mirrors the whole tree under
/// `/usr/lib/debug/usr/lib/perl5/...`, and debuginfo is not a module tree.
fn perl_tree(path: &str) -> Option<PerlTree<'_>> {
    let c: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if c.first() != Some(&"usr") || !matches!(c.get(1), Some(&("lib" | "lib64"))) {
        return None;
    }
    if c.get(2) != Some(&"perl5") {
        return None;
    }
    match *c.get(3)? {
        "site_perl" | "vendor_perl" => {
            let v = *c.get(4)?;
            is_perl_version(v).then_some(PerlTree::Site(v))
        }
        v => is_perl_version(v).then_some(PerlTree::Core(v)),
    }
}

/// A perl version directory: dot-separated, at least two parts, all digits.
/// Rejects the sibling names that appear at the same depth (`site_perl`,
/// `x86_64-linux-thread-multi`, `auto`).
fn is_perl_version(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn last_component(path: &str) -> &str {
    path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("")
}

/// Interpreter-module-ABI autodep: `(provides, requires)` in the `perlapi`
/// namespace, derived purely from where files landed. This is the only
/// evidence a pure-perl module leaves -- no ELF, no shebang -- and without
/// it a perl bump strands every installed module invisibly. See
/// docs/design/abi-rebuild.md.
///
/// The provide is minted only by the subpackage shipping the version
/// directory itself, which is the one that owns the core tree (`perl/data`).
/// Perl's XS objects live under that same tree in `perl/lib`, so keying on
/// "any path below it" would mint a second, redundant provider.
///
/// A require needs a real module: the interpreter ships empty `site_perl/<V>`
/// stubs, and a bare directory is not an installed module.
fn scan_perlapi(files: &[FileEntry]) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut provides = BTreeSet::new();
    let mut requires = BTreeSet::new();
    for entry in files {
        let path = entry.path();
        let is_dir = matches!(entry, FileEntry::Directory(_));
        match perl_tree(path) {
            Some(PerlTree::Core(v)) if is_dir && last_component(path) == v => {
                provides.insert(v.to_string());
            }
            Some(PerlTree::Site(v)) if !is_dir => {
                requires.insert(v.to_string());
            }
            _ => {}
        }
    }
    (provides, requires)
}

/// The module a shipped `.pm` defines, as perl names it, or `None` for a
/// path that is not a module in a module tree.
///
/// The name is the path below the tree root with `/` -> `::` and the `.pm`
/// dropped, so `<tree>/XML/Parser/Expat.pm` is `XML::Parser::Expat` -- the
/// exact string a consumer writes in `use`, which is the point: the
/// capability has to be spelled the way the language spells it, not the way
/// the filesystem does.
///
/// An XS module's tree carries an arch directory
/// (`<V>/x86_64-linux-thread-multi/XML/Parser/Expat.pm`) that is not part of
/// the module name. It is recognized by the hyphen: a perl package name
/// cannot contain one, so a first component with a `-` is the archname.
fn perl_module_name(path: &str) -> Option<String> {
    let c: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if c.first() != Some(&"usr") || !matches!(c.get(1), Some(&("lib" | "lib64"))) {
        return None;
    }
    if c.get(2) != Some(&"perl5") {
        return None;
    }
    let rest = match *c.get(3)? {
        "site_perl" | "vendor_perl" => {
            if !is_perl_version(c.get(4)?) {
                return None;
            }
            &c[5..]
        }
        v if is_perl_version(v) => &c[4..],
        _ => return None,
    };
    // The arch dir is a layout detail, not a namespace level.
    let rest = match rest.first() {
        Some(first) if first.contains('-') => &rest[1..],
        _ => rest,
    };
    if rest.is_empty() {
        return None;
    }
    // `auto/` holds compiled objects and autosplit fragments, never a
    // loadable module by that name.
    if rest[0] == "auto" {
        return None;
    }
    let last = rest.last()?.strip_suffix(".pm")?;
    let mut parts: Vec<&str> = rest[..rest.len() - 1].to_vec();
    parts.push(last);
    if parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    Some(parts.join("::"))
}

/// Modules a perl source file loads at compile time.
///
/// Deliberately narrow: only `use`, never a bare `require`. `use` is
/// unconditional -- perl runs it at compile time no matter what block it
/// sits in -- whereas `require` is the runtime, conditional form, and its
/// dominant idiom is exactly the optional dependency (`eval { require
/// Foo::Optional }`). Emitting a hard require from that would make a
/// package uninstallable over a feature it degrades without. Missing a
/// top-level `require` costs an edge we do not have today; inventing one
/// from an eval costs a broken closure, so the asymmetry decides it.
///
/// Pragmas are skipped by perl's own convention -- an all-lowercase name is
/// a pragma (`strict`, `warnings`, `utf8`), not a distributed module -- with
/// `parent` and `base` as the two that carry a real module in their
/// arguments. POD blocks and everything after `__END__` are not code.
fn perl_use_targets(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_pod = false;
    for raw in text.lines() {
        if raw.starts_with('=') {
            // A POD directive at column 0 opens a block; =cut closes it.
            in_pod = !raw.starts_with("=cut");
            continue;
        }
        if in_pod {
            continue;
        }
        if raw.starts_with("__END__") || raw.starts_with("__DATA__") {
            break;
        }
        let code = raw.split('#').next().unwrap_or(raw);
        let Some(rest) = code.trim_start().strip_prefix("use ") else {
            continue;
        };
        let rest = rest.trim_start();
        let token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
            .collect();
        if token.is_empty() {
            continue;
        }
        if token == "parent" || token == "base" {
            out.extend(inherited_modules(rest));
            continue;
        }
        // `use 5.010;` / `use v5.10;` -- a version floor on perl itself.
        if token.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        // Pragma, by perl's own naming convention.
        if token.starts_with(|c: char| c.is_ascii_lowercase()) {
            continue;
        }
        if is_module_name(&token) && !is_foreign_platform_module(&token) {
            out.insert(token);
        }
    }
    out
}

/// The module names in a `use parent` / `use base` argument list. Both
/// pragmas establish inheritance, which is a load of the named module --
/// except under `-norequire`, whose entire purpose is to declare the
/// relationship without loading anything.
fn inherited_modules(rest: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if rest.contains("-norequire") {
        return out;
    }
    let args = rest.strip_prefix("parent").or_else(|| rest.strip_prefix("base")).unwrap_or(rest);
    let mut current = String::new();
    for ch in args.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == ':' {
            current.push(ch);
            continue;
        }
        if !current.is_empty() {
            if is_module_name(&current) && current.starts_with(|c: char| c.is_ascii_uppercase()) {
                out.insert(current.clone());
            }
            current.clear();
        }
        if ch == ';' {
            break;
        }
    }
    if is_module_name(&current) && current.starts_with(|c: char| c.is_ascii_uppercase()) {
        out.insert(current);
    }
    out
}

/// Top-level namespaces belonging to operating systems we do not build for.
/// A module under one of these can never be installed here, so a `use` of it
/// is not an edge -- it is a branch of perl's own portability that this
/// platform never takes.
///
/// This is not a guess. perl ships every platform's variant of a module in
/// one tarball, and the first real build showed exactly two such requires
/// out of 764 core modules: `VMS::Filespec`, and `Mac::InternetConfig` --
/// the latter inside `Net::Config`'s `$^O eq 'MacOS' and eval <<HEREDOC`,
/// where the `use` line is heredoc text rather than code. Both would have
/// demanded a capability that cannot exist on Linux.
///
/// Note the residual the second case implies: the scanner does not track
/// heredocs, so a `use` inside one reads as code. Every instance found so
/// far is platform-guarded and therefore caught here, but a heredoc'd `use`
/// of a portable module would still leak.
const FOREIGN_PLATFORM_NAMESPACES: &[&str] = &[
    "Amiga", "BeOS", "Cygwin", "EPOC", "Mac", "MacPerl", "MSDOS", "NetWare", "OS2", "RISCOS",
    "Symbian", "VMS", "VOS", "Win32", "Win32API",
];

fn is_foreign_platform_module(name: &str) -> bool {
    let head = name.split("::").next().unwrap_or(name);
    FOREIGN_PLATFORM_NAMESPACES.contains(&head)
}

/// A syntactically well-formed perl module name: `::`-separated segments,
/// each starting with a letter or underscore. Rejects the leftovers of a
/// sloppy parse (`Foo::`, `::Bar`, an empty token).
fn is_module_name(s: &str) -> bool {
    let segs: Vec<&str> = s.split("::").collect();
    !segs.iter().any(|seg| {
        seg.is_empty()
            || seg.starts_with(|c: char| c.is_ascii_digit())
            || !seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Cap on a single source file read for the `use` scan. Well past any real
/// `.pm` (perl's own largest core module is ~1 MB) and small enough that a
/// pathological shipped file cannot blow up the build.
const PERL_SCAN_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Perl module autodep: `(provides, requires)` in the `perl` namespace.
///
/// The provide comes from where a `.pm` landed; the require comes from what
/// the shipped source says it loads. Both halves are needed for either to be
/// useful -- and the interpreter package supplies the base of the graph for
/// free, since its own core tree is 700-odd `.pm` files that provide
/// `perl:Carp`, `perl:Exporter` and the rest. That is why there is no
/// core-module list here: `use Carp` resolves to whoever ships `Carp.pm`,
/// which is perl, by the same rule as everything else.
///
/// Scanned: shipped `.pm` files in a module tree, and any executable whose
/// shebang names perl (a script is source too -- `yapp` does
/// `use Parse::Yapp`, an edge nothing else in the pipeline can see).
fn scan_perl_modules(
    files: &[FileEntry],
    merged_root: &Path,
    self_shipped: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut provides = BTreeSet::new();
    let mut requires = BTreeSet::new();
    for entry in files {
        let FileEntry::Regular(r) = entry else {
            continue;
        };
        let is_module = match perl_module_name(&r.path) {
            Some(name) => {
                provides.insert(name);
                true
            }
            None => false,
        };
        let Some(on_disk) = resolve_in_root(merged_root, &r.path) else {
            continue;
        };
        let scan = is_module
            || (r.mode & 0o111 != 0
                && read_shebang_line(&on_disk)
                    .map(|line| shebang_is_perl(&line))
                    .unwrap_or(false));
        if !scan {
            continue;
        }
        if std::fs::metadata(&on_disk).map(|m| m.len()).unwrap_or(u64::MAX) > PERL_SCAN_MAX_BYTES {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&on_disk) {
            requires.extend(
                perl_use_targets(&text)
                    .into_iter()
                    .filter(|m| !self_shipped.contains(m)),
            );
        }
    }
    (provides, requires)
}

/// Every module name the package's own files could satisfy, however the
/// package chose to lay them out.
///
/// Computed across ALL subpackages, never one alone. How a package's files
/// are split into subpackages is our decision, not upstream's: git keeps its
/// scripts in `bin` and `Git.pm` in `data`, texinfo the same, so a
/// per-subpackage set would let `bin` require a private module `data` ships
/// and no one provides. The real edge there is the implicit `bin` -> `data`
/// one, which the manifest already carries.
///
/// The published provide is deliberately narrow -- only a `.pm` in a real
/// `@INC` tree is a capability other packages may rely on. But plenty of
/// packages ship a PRIVATE perl tree outside `@INC` and reach it with `use
/// lib`: automake keeps `Automake/Config.pm` under
/// `/usr/share/automake-1.18/`, and `aclocal` says `use Automake::Config`.
/// That is not an edge out of the package, and emitting it as one would
/// make automake uninstallable against a capability nothing can ever
/// provide.
///
/// So a require is dropped when some shipped `.pm` path ENDS with the
/// module's own path form. The rule over-elides slightly -- a package
/// shipping `.../Config.pm` privately also silences a require on core
/// `Config` -- and that is the right bias: a missing edge is the behaviour
/// we have today, an invented one breaks a closure.
fn shipped_module_names(files: &[FileEntry]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for entry in files {
        let FileEntry::Regular(r) = entry else {
            continue;
        };
        let c: Vec<&str> = r.path.split('/').filter(|s| !s.is_empty()).collect();
        let Some(last) = c.last().and_then(|l| l.strip_suffix(".pm")) else {
            continue;
        };
        // Every trailing run of components that spells a legal module name:
        // `.../Automake/Config.pm` yields `Automake::Config` and `Config`.
        for start in 0..c.len() {
            let mut parts: Vec<&str> = c[start..c.len() - 1].to_vec();
            parts.push(last);
            let name = parts.join("::");
            if is_module_name(&name) {
                out.insert(name);
            }
        }
    }
    out
}

/// Whether a shebang line names the perl interpreter, including through the
/// `env` indirection. Basename match: `/usr/bin/perl`, `/bin/perl` and
/// `/usr/bin/env perl` are the same interpreter.
fn shebang_is_perl(line: &str) -> bool {
    shebang_requires(line)
        .iter()
        .any(|i| i.rsplit('/').next().unwrap_or(i) == "perl")
}

/// The recipe that hard-owns the FHS skeleton. Its declared directories
/// (`/usr`, `/usr/lib64`, `/usr/share`, ...) are an exclusive claim, not
/// co-owned: every other package's file list is pruned of those paths at
/// emit so a shipped `/usr/lib64/libfoo.so` does not re-list `/usr`,
/// `/usr/lib`, `/usr/lib64` in every manifest. See
/// docs/design/autobuilder.md "Directory co-ownership and runtime requires".
const SKELETON_PACKAGE: &str = "filesystem";

/// Directory paths the skeleton package hard-owns, collected from the
/// `filesystem` manifest(s) in the build closure. Empty when the closure
/// carries no `filesystem` (the skeleton's own build, or a closure-less
/// test run) -- in which case nothing is pruned.
/// The skeleton-dir set to prune from this package's output. Empty for
/// the skeleton package itself: once `filesystem` exists in stage-dev it
/// is laid into every build sysroot -- including its own rebuild -- so
/// `closure_manifests` carries a prior `filesystem`, and a plain
/// `skeleton_dirs` would strip the very dirs this build is meant to ship
/// (the first build survived only because stage-dev had no filesystem
/// yet). Mirrors the check_usrmerge / prune self-exemptions.
fn effective_skeleton(package: &str, closure: &[Manifest]) -> BTreeSet<String> {
    if package == SKELETON_PACKAGE {
        BTreeSet::new()
    } else {
        skeleton_dirs(closure)
    }
}

/// [`crate::manifest_lint::prune`], except for the skeleton package, whose
/// entire payload is the intentionally-empty FHS frame a prune would collapse.
fn prune_unless_skeleton(
    package: &str,
    subpackages: &mut BTreeMap<String, Vec<FileEntry>>,
    excludes: &[String],
) -> Vec<String> {
    if package == SKELETON_PACKAGE {
        Vec::new()
    } else {
        crate::manifest_lint::prune(subpackages, excludes)
    }
}

fn skeleton_dirs(closure: &[Manifest]) -> BTreeSet<String> {
    closure
        .iter()
        .filter(|m| m.package.name == SKELETON_PACKAGE)
        .flat_map(|m| m.files.iter())
        .filter_map(|fe| match fe {
            FileEntry::Directory(d) => Some(d.path.clone()),
            _ => None,
        })
        .collect()
}

/// Merge-dir symlinks the skeleton package owns: `/bin -> usr/bin`,
/// `/sbin -> usr/sbin`, `/lib`, `/lib64`. The Ur Project is /usr-native, so
/// nothing but `filesystem` may put a file on or under these paths --
/// doing so collides with the symlink at install time. Empty when the
/// closure carries no `filesystem` (its own build, or a closure-less
/// test run), in which case no violation can be detected.
fn skeleton_symlinks(closure: &[Manifest]) -> BTreeSet<String> {
    closure
        .iter()
        .filter(|m| m.package.name == SKELETON_PACKAGE)
        .flat_map(|m| m.files.iter())
        .filter_map(|fe| match fe {
            FileEntry::Symlink(s) => Some(s.path.clone()),
            _ => None,
        })
        .collect()
}

/// Hard-error if `package` ships any entry on or under a filesystem-owned
/// merge-dir symlink (see [`skeleton_symlinks`]). The skeleton package
/// itself is exempt -- it legitimately declares the symlinks.
fn check_usrmerge(
    package: &str,
    subpackages: &BTreeMap<String, Vec<FileEntry>>,
    symlinks: &BTreeSet<String>,
) -> Result<(), Error> {
    if package == SKELETON_PACKAGE {
        return Ok(());
    }
    for files in subpackages.values() {
        for fe in files {
            let path = fe.path();
            for sym in symlinks {
                if path == sym || path.starts_with(&format!("{sym}/")) {
                    return Err(Error::UsrMergeViolation {
                        package: package.to_string(),
                        path: path.to_string(),
                        symlink: sym.clone(),
                    });
                }
            }
        }
    }
    Ok(())
}

fn check_manifest_policy(
    package: &str,
    subpackages: &BTreeMap<String, Vec<FileEntry>>,
) -> Result<(), Error> {
    // The skeleton package legitimately owns the FHS frame, including
    // the empty /usr/local and /opt directories FHS mandates exist.
    if package == SKELETON_PACKAGE {
        return Ok(());
    }
    let denied: Vec<String> = crate::manifest_lint::lint(subpackages)
        .into_iter()
        .map(|v| format!("[{}] {}", v.code, v.path))
        .collect();
    if !denied.is_empty() {
        return Err(Error::ManifestPolicy {
            package: package.to_string(),
            count: denied.len(),
            paths: denied.join("; "),
        });
    }
    Ok(())
}

#[cfg(test)]
mod check_manifest_policy_tests {
    use super::*;
    use pkg_format::{DirectoryEntry, RegularFile};

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.into(),
            ..Default::default()
        })
    }

    fn subs(files: Vec<FileEntry>) -> BTreeMap<String, Vec<FileEntry>> {
        BTreeMap::from([("data".to_string(), files)])
    }

    #[test]
    fn deny_rule_hard_fails_with_count_and_paths() {
        let err = check_manifest_policy("foo", &subs(vec![reg("/usr/local/bin/foo")]))
            .unwrap_err();
        match err {
            Error::ManifestPolicy { package, count, paths } => {
                assert_eq!(package, "foo");
                assert_eq!(count, 1);
                assert!(paths.contains("usr-local"));
                assert!(paths.contains("/usr/local/bin/foo"));
            }
            other => panic!("expected ManifestPolicy, got {other:?}"),
        }
    }

    #[test]
    fn skeleton_package_is_exempt() {
        // filesystem legitimately ships the empty /usr/local + /opt frame.
        let files = vec![
            FileEntry::Directory(DirectoryEntry { path: "/usr/local".into(), ..Default::default() }),
            FileEntry::Directory(DirectoryEntry { path: "/opt".into(), ..Default::default() }),
        ];
        check_manifest_policy(SKELETON_PACKAGE, &subs(files)).unwrap();
    }

    #[test]
    fn clean_package_has_no_findings() {
        check_manifest_policy("foo", &subs(vec![reg("/usr/bin/foo")])).unwrap();
    }
}

#[cfg(test)]
mod apply_symlink_rewrites_tests {
    use super::*;
    use crate::manifest_lint::SymlinkRewrite;

    #[test]
    fn repoints_the_on_disk_link() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("usr/lib64");
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(
            "/build/staging/auto/usr/lib64/libfoo.so.1",
            dir.join("libfoo.so"),
        )
        .unwrap();
        let rw = SymlinkRewrite {
            path: "/usr/lib64/libfoo.so".to_string(),
            from: "/build/staging/auto/usr/lib64/libfoo.so.1".to_string(),
            to: "/usr/lib64/libfoo.so.1".to_string(),
        };
        apply_symlink_rewrites(root.path(), &[rw]).unwrap();
        let target = std::fs::read_link(dir.join("libfoo.so")).unwrap();
        assert_eq!(target, Path::new("/usr/lib64/libfoo.so.1"));
    }

    #[test]
    fn missing_link_is_an_error() {
        let root = tempfile::tempdir().unwrap();
        let rw = SymlinkRewrite {
            path: "/usr/lib64/gone.so".to_string(),
            from: "/build/x".to_string(),
            to: "/x".to_string(),
        };
        assert!(apply_symlink_rewrites(root.path(), &[rw]).is_err());
    }

    #[test]
    fn empty_rewrite_list_is_a_no_op() {
        let root = tempfile::tempdir().unwrap();
        apply_symlink_rewrites(root.path(), &[]).unwrap();
    }

    #[test]
    fn rewrite_under_an_absolute_dir_link_stays_in_root() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path().join("victim"), outside.path().join("lnk"))
            .unwrap();
        std::fs::create_dir_all(root.path().join("usr")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("usr/lib64")).unwrap();
        let rw = SymlinkRewrite {
            path: "/usr/lib64/lnk".to_string(),
            from: "/build/x".to_string(),
            to: "/x".to_string(),
        };
        assert!(apply_symlink_rewrites(root.path(), &[rw]).is_err());
        let target = std::fs::read_link(outside.path().join("lnk")).unwrap();
        assert_eq!(target, outside.path().join("victim"));
    }

    #[test]
    fn rewrite_with_a_dot_dot_name_is_refused() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("usr/lib")).unwrap();
        let rw = SymlinkRewrite {
            path: "/usr/lib/..".to_string(),
            from: "/build/x".to_string(),
            to: "/x".to_string(),
        };
        let err = apply_symlink_rewrites(root.path(), &[rw]).unwrap_err();
        assert!(matches!(err, Error::Io { op: "resolve", .. }), "{err:?}");
    }
}

/// A `Write` adapter that streams bytes through to an inner writer
/// while accumulating their sha256 and byte count -- lets emit hash and
/// size a payload as it is written, without buffering it in memory.
struct HashingWriter<W: std::io::Write> {
    inner: W,
    hasher: Sha256,
    len: u64,
}

impl<W: std::io::Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        HashingWriter {
            inner,
            hasher: Sha256::new(),
            len: 0,
        }
    }

    fn finish(mut self) -> std::io::Result<(String, u64)> {
        self.inner.flush()?;
        Ok((format!("{:064x}", self.hasher.finalize()), self.len))
    }
}

impl<W: std::io::Write> std::io::Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Whether a subpackage should mint shebang-interpreter requires. Interp
/// deps are program-payload semantics: only buckets carrying executable
/// program content should pull their script interpreters. The
/// documentation/metadata buckets ship example scripts and generated text
/// whose shebangs are illustrative, not runtime edges -- deriving an
/// interp require there forces an interpreter (e.g. tcsh) onto anything
/// installing docs. `data` is kept in: it is the catch-all and can hold a
/// real helper script a `bin` execs.
fn interp_requires_apply(subpkg: &str) -> bool {
    !matches!(subpkg, "doc" | "man" | "license" | "source" | "debug") && !is_lang(subpkg)
}

/// Translation buckets are `lang/<L>`, never a bare `lang`.
fn is_lang(subpkg: &str) -> bool {
    subpkg == "lang" || subpkg.starts_with("lang/")
}

/// Whether a subpackage inherits the recipe-wide `[deps].extra_requires`.
/// Those are runtime edges of the program; a translation, documentation,
/// debug, development or source bucket installed alone must not drag the
/// daemons and data the program talks to. Unknown (recipe-defined) buckets
/// keep them. `[deps.subpackage_requires]` targets any bucket explicitly.
fn extra_requires_apply(subpkg: &str) -> bool {
    !matches!(
        subpkg,
        "doc"
            | "man"
            | "info"
            | "license"
            | "source"
            | "debug"
            | "debugsrc"
            | "dev"
            | "staticdev"
    ) && !is_lang(subpkg)
}

/// Build one Manifest + one payload blob per subpackage.
#[allow(clippy::too_many_arguments)]
fn emit_manifests(
    identity: &PackageIdentity,
    subpackages: &BTreeMap<String, Vec<FileEntry>>,
    licenses: &LicenseReport,
    license_remap: &std::collections::HashMap<std::path::PathBuf, String>,
    merged_root: &Path,
    overrides: &crate::overrides::OverridesToml,
    skeleton: &BTreeSet<String>,
    license_hint: &str,
    meta: &Meta,
    closure_manifests: &[Manifest],
    sysroot: Option<&Path>,
) -> Result<(Vec<Manifest>, Vec<PayloadPair>), Error> {
    let mut manifests = Vec::with_capacity(subpackages.len());
    let mut payloads = Vec::with_capacity(subpackages.len());
    let arch_neutral = arch_neutral_for(&overrides.classify);
    let arch_specific = arch_specific_for(&overrides.classify);

    // Payloads stream to temp files here (sibling of the merged tree)
    // rather than into memory: a full-tree RelWithDebInfo debug payload
    // can be tens of GB, and the dispatcher holds two build results at
    // once during the reproducibility gate.
    let payload_root = merged_root
        .parent()
        .ok_or_else(|| Error::EmitPayload {
            path: merged_root.display().to_string(),
            message: "merged root has no parent for payload staging".to_string(),
        })?
        .join("_payloads");
    fs::create_dir_all(&payload_root).map_err(|e| Error::EmitPayload {
        path: payload_root.display().to_string(),
        message: e.to_string(),
    })?;

    // Whether `data` will survive the skeleton prune below: the implicit
    // bin/lib -> data edge must only be declared when a data subpackage
    // actually ships (a skeleton-only `data` is dropped at emit).
    let data_survives = subpackages.get("data").is_some_and(|files| {
        files
            .iter()
            .any(|fe| !matches!(fe, FileEntry::Directory(d) if skeleton.contains(&d.path)))
    });

    // Borrow the build job's -j budget for payload compression: one
    // payload compresses at a time (this loop is serial), each fanned
    // across up to `workers` zstd threads. Peak concurrency stays the
    // same core budget the compile ran under, never subpackages x jobs.
    let workers = ProbePolicy::active().jobs().max(1);

    // Perl self-shipped elision spans the whole package (see
    // `shipped_module_names`), so it is computed once, before the per-
    // subpackage loop consumes the map.
    let perl_self_shipped: BTreeSet<String> = subpackages
        .values()
        .flat_map(|files| shipped_module_names(files))
        .collect();

    // Scanned up front so a dlopen entry can resolve against a sibling
    // subpackage's provide, which the build closure does not yet carry.
    let build_paths = build_path_index(subpackages.values());
    let mut soname_scans: BTreeMap<&str, (BTreeSet<String>, BTreeSet<String>)> = subpackages
        .iter()
        .map(|(subpkg, files)| (subpkg.as_str(), scan_sonames(files, merged_root, &build_paths)))
        .collect();
    let package_sonames: BTreeSet<String> = soname_scans
        .values()
        .flat_map(|(provided, _)| provided.iter().cloned())
        .collect();

    for (subpkg, files) in subpackages {
        // Soname autodep (see docs/design/autobuilder.md "Directory
        // co-ownership and runtime requires"). Each shipped ELF object's
        // DT_SONAME becomes a `soname` provide; each DT_NEEDED becomes a
        // `soname` require, minus the sonames this subpackage provides
        // itself. Non-ELF files contribute nothing.
        let (provided_sonames, needed_sonames) =
            soname_scans.remove(subpkg.as_str()).unwrap_or_default();
        let dlopen_groups = scan_dlopen(files, merged_root);
        // libtool interface token per provided soname (the realname suffix),
        // derived from the original file list before the skeleton prune.
        let provided_abi: BTreeMap<String, Option<String>> = provided_sonames
            .iter()
            .map(|s| (s.clone(), abi_token(s, files, merged_root)))
            .collect();
        // Shebang autodep: each shipped executable script requires its
        // interpreter (`interp` namespace, requires-only). Scanned off the
        // original list, before the skeleton prune touches `files`.
        let needed_interps = scan_shebangs(files, merged_root);
        // Interpreter module ABI: perl scopes `@INC` by its own version, so a
        // module under site_perl/<V> is bound to that one perl and nothing
        // else in the manifest records it. Scanned off the original list for
        // the same reason as the two above.
        let (perlapi_provides, perlapi_requires) = scan_perlapi(files);
        // Perl module graph: what this subpackage's .pm files define, and
        // what its shipped source loads. Same reason as the two above --
        // scanned off the original list, before the skeleton prune.
        let (perlmod_provides, perlmod_requires) =
            scan_perl_modules(files, merged_root, &perl_self_shipped);
        // Prune the FHS skeleton the `filesystem` recipe hard-owns: a
        // package shipping into `/usr/lib64` does not re-claim `/usr`,
        // `/usr/lib`, `/usr/lib64`. Co-owned dirs below the skeleton (those
        // `filesystem` does not itself declare) stay. Drops from both the
        // pkg-meta and the payload, which is built from this same list.
        let files: Vec<FileEntry> = files
            .iter()
            .filter(|fe| !matches!(fe, FileEntry::Directory(d) if skeleton.contains(&d.path)))
            .cloned()
            .collect();
        // Drop a subpackage that carries nothing after the prune. A pure
        // library's `data` bucket catches only skeleton dirs (the .so, headers
        // and docs route to lib/dev/doc); once pruned it is empty and must
        // not ship as a hollow package. The whole-install non-empty check ran
        // earlier (check_install_nonempty), so this only suppresses an empty
        // *subpackage*, never an empty build.
        if files.is_empty() {
            eprintln!("autobuilder-core: dropping empty subpackage {subpkg:?}");
            continue;
        }
        let header = PackageHeader {
            name: identity.name.clone(),
            subpkg: subpkg.clone(),
            version: identity.version.clone(),
            release: identity.release,
            arch: crate::arch_detect::subpackage_arch(
                &files,
                merged_root,
                &identity.arch,
                &arch_neutral,
                &arch_specific,
            ),
        };

        let license = License {
            // The recipe's `license_hint` is the authoritative aggregate: the
            // author (or a scaffold-time license-mcp scan) declared it, and it
            // survives non-canonical license docs that askalono cannot match
            // (e.g. libbsd's DEP-5 `COPYING`). askalono's per-file matches stay
            // below as corroborating evidence; run() cross-checks the two.
            spdx: license_hint.to_string(),
            files: {
                // Source-relative paths come out of askalono; the
                // license_install pass produced a remap to the
                // absolute /usr/share/pkg-licenses/<pkg>/ form.
                // Fall back to source-relative only if the remap
                // is missing the key (shouldn't happen in
                // practice; treat as defensive).
                let mut entries: Vec<LicenseFileEntry> = licenses
                    .per_file
                    .iter()
                    .map(|(p, spdx)| {
                        let install = license_remap
                            .get(p)
                            .cloned()
                            .unwrap_or_else(|| p.to_string_lossy().into_owned());
                        LicenseFileEntry {
                            path: install,
                            spdx: spdx.as_str().to_string(),
                        }
                    })
                    .collect();
                entries.sort_by(|a, b| a.path.cmp(&b.path));
                entries
            },
        };

        let mut manifest = Manifest {
            meta: meta.clone(),
            package: header,
            payload: PayloadRef {
                algorithm: "tar.zst".to_string(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps {
                requires: {
                    // Operator-declared requires (package namespace), plus
                    // the soname requires from DT_NEEDED -- excluding any
                    // soname this subpackage provides itself.
                    let mut requires: BTreeMap<Capability, String> =
                        if extra_requires_apply(subpkg) {
                            overrides
                                .extra_requires
                                .iter()
                                .map(|r| (Capability::package(r.clone()), String::new()))
                                .collect()
                        } else {
                            BTreeMap::new()
                        };
                    // Per-subpackage operator-declared requires. A bare
                    // token targets a sibling subpackage of this recipe
                    // (version-pinned, like the bin -> data edge below); a
                    // token with a `/` is a literal external capability.
                    if let Some(extra) = overrides.subpackage_requires.get(subpkg) {
                        for tok in extra {
                            if tok.contains('/') {
                                requires
                                    .insert(Capability::package(tok.clone()), String::new());
                            } else {
                                requires.insert(
                                    Capability::package(format!(
                                        "{}/{}",
                                        identity.name, tok
                                    )),
                                    format!("={}", identity.version),
                                );
                            }
                        }
                    }
                    for soname in &needed_sonames {
                        if provided_sonames.contains(soname) {
                            continue;
                        }
                        // Floor the require at the interface the consumer
                        // linked, so a future `dev` carrying an older library
                        // (same soname, lower interface) fails resolution.
                        // No token -> empty constraint (exact-soname, as before).
                        requires
                            .entry(Capability::soname(soname.clone()))
                            .or_insert_with(|| {
                                abi_floor_for(soname, closure_manifests, sysroot)
                                    .map(|a| format!(">={a}"))
                                    .unwrap_or_default()
                            });
                    }
                    for group in &dlopen_groups {
                        use crate::dlopen_autodep::{Choice, choose};
                        match choose(group, &provided_sonames, |s| {
                            package_sonames.contains(s)
                                || soname_in_closure(s, closure_manifests, sysroot)
                        }) {
                            Choice::SelfProvided => {}
                            Choice::Require(soname) => {
                                requires.entry(Capability::soname(soname)).or_insert_with(|| {
                                    abi_floor_for(soname, closure_manifests, sysroot)
                                        .map(|a| format!(">={a}"))
                                        .unwrap_or_default()
                                });
                            }
                            Choice::Unresolved => eprintln!(
                                "autobuilder-core: dlopen-scan: {}/{subpkg}: no build-closure or own-package provider for any of {group:?}; not required",
                                identity.name
                            ),
                        }
                    }
                    // Shebang interpreter requires. No self-provide
                    // elision: a package shebanging an interpreter it ships
                    // is satisfied by its own manifest entry at closure
                    // time, like any other path. Skipped for doc-class
                    // subpackages, whose shebangs are illustrative.
                    if interp_requires_apply(subpkg) {
                        for interp in &needed_interps {
                            requires
                                .entry(Capability::interp(interp.clone()))
                                .or_default();
                        }
                    }
                    // Perl module-ABI requires. Elided when this subpackage
                    // provides the same version -- perl's own core tree is
                    // not a consumer of itself.
                    for v in &perlapi_requires {
                        if perlapi_provides.contains(v) {
                            continue;
                        }
                        requires.entry(Capability::perlapi(v.clone())).or_default();
                    }
                    for m in &perlmod_requires {
                        requires.entry(Capability::perl(m.clone())).or_default();
                    }
                    // Implicit bin/lib -> data edge: the non-code payload
                    // (the `data` catch-all) and the package's license
                    // texts install with either. Nothing scannable ties
                    // them together, so the edge is declared here.
                    // Operator-declared constraints win.
                    if (subpkg == "bin" || subpkg == "lib") && data_survives {
                        requires
                            .entry(Capability::package(format!(
                                "{}/data",
                                identity.name
                            )))
                            .or_insert_with(|| format!("={}", identity.version));
                    }
                    requires
                },
                provides: provided_sonames
                    .iter()
                    .map(|s| {
                        let abi = provided_abi.get(s).cloned().flatten();
                        (Capability::soname(s.clone()), ProvideAttrs { abi })
                    })
                    .chain(perlapi_provides.iter().map(|v| {
                        (Capability::perlapi(v.clone()), ProvideAttrs { abi: None })
                    }))
                    .chain(
                        perlmod_provides
                            .iter()
                            .map(|m| (Capability::perl(m.clone()), ProvideAttrs { abi: None })),
                    )
                    .collect(),
                conflicts: overrides
                    .extra_conflicts
                    .iter()
                    .map(|c| (Capability::package(c.clone()), String::new()))
                    .collect(),
            },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license,
            files: files.clone(),
            signature: placeholder_signature(),
        };

        let rel = format!(
            "{}/{}/{}/{}/{}/pkg-data",
            manifest.package.name,
            manifest.package.subpkg,
            manifest.package.version,
            manifest.package.release,
            manifest.package.arch
        );
        let emit_err = |e: String| Error::EmitPayload {
            path: rel.clone(),
            message: e,
        };

        // Stream the tar.zst payload to a temp file, hashing and sizing
        // it on the fly -- the bytes never accumulate in memory.
        //
        // The temp name MUST stay deterministic across builds and is
        // derived from the subpkg on purpose: the reproducibility gate
        // (worker_pipeline) builds twice through a repointed `build`
        // symlink, then the publisher reads the *first* build's
        // recorded payload path through that symlink -- which now
        // points at the *second* build. Both builds must therefore
        // emit the identical filename at the identical relative path,
        // so a random/mktemp name breaks publish with ENOENT. A
        // `lang/*` subpkg embeds a '/', so create payload_root/<dir>
        // before File::create (it does not create parent dirs).
        if !Path::new(&manifest.package.subpkg)
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return Err(emit_err("subpackage name would escape the payload root".into()));
        }
        let temp_path = payload_root.join(format!("{}.pkg-data", manifest.package.subpkg));
        if let Some(parent) = temp_path.parent() {
            fs::create_dir_all(parent).map_err(|e| emit_err(e.to_string()))?;
        }
        let file = fs::File::create(&temp_path).map_err(|e| emit_err(e.to_string()))?;
        let mut sink = HashingWriter::new(std::io::BufWriter::new(file));
        // Per-subpackage progress: compressing a multi-GB debug payload
        // is the long pole and used to be silent. Announce it before and
        // report size/elapsed after, so a tail of the build log shows
        // which subpackage is in flight rather than one 30-minute gap.
        let staged: u64 = files
            .iter()
            .map(|fe| match fe {
                FileEntry::Regular(r) => r.size,
                _ => 0,
            })
            .sum();
        eprintln!(
            "autobuilder-core: packing {}: {} file(s), {:.1} MiB staged, {} worker(s)...",
            manifest.package.subpkg,
            files.len(),
            staged as f64 / (1024.0 * 1024.0),
            workers,
        );
        let started = Instant::now();
        pkg_payload::write_payload_with(
            merged_root,
            &manifest,
            &mut sink,
            pkg_payload::PayloadOpts { workers },
        )
        .map_err(|e| emit_err(e.to_string()))?;
        let (payload_sha, payload_size) = sink.finish().map_err(|e| emit_err(e.to_string()))?;
        eprintln!(
            "autobuilder-core: packed  {}: {:.1} MiB tar.zst in {:.1}s",
            manifest.package.subpkg,
            payload_size as f64 / (1024.0 * 1024.0),
            started.elapsed().as_secs_f64(),
        );

        manifest.payload = PayloadRef {
            algorithm: "tar.zst".to_string(),
            sha256: payload_sha,
            size: payload_size,
        };

        manifests.push(manifest);
        payloads.push((std::path::PathBuf::from(rel), temp_path));
    }

    Ok((manifests, payloads))
}

/// A zero-byte ed25519-shaped placeholder. pkg-format's parse-time
/// signature shape check accepts 64-char lowercase-hex public_key
/// and 128-char lowercase-hex value with algorithm = "ed25519";
/// this passes that check without committing to a real key. Real
/// signing comes when pkg-sign exposes its private-key type.
fn placeholder_signature() -> Signature {
    Signature {
        algorithm: "ed25519".to_string(),
        public_key: "0".repeat(64),
        value: "0".repeat(128),
    }
}

/// Materialize the winning probe's installed files at the same
/// relative path inside `work_root/staging/_merged`, returning the
/// merged directory and the `FileEntry` list.
///
/// Regular files are hardlinked when possible (falls back to a
/// byte-copy on cross-device or other ENOTSUP errors). Symlinks
/// are recreated by re-symlink-ing the same target. Directories
/// are created with their declared mode.
fn merge_staging(
    work_root: &Path,
    outputs: &[(String, BuildOutput)],
) -> Result<(PathBuf, Vec<FileEntry>), Error> {
    let merged = work_root.join("staging").join("_merged");
    std::fs::create_dir_all(&merged).map_err(|source| Error::Io {
        op: "create",
        path: merged.clone(),
        source,
    })?;

    let mut files: Vec<FileEntry> = Vec::new();
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    for (_probe, output) in outputs {
        for fe in &output.files {
            let rel = strip_leading_slash(fe.path());
            let dst = merged.join(&rel);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent).map_err(|source| Error::Io {
                    op: "create",
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            match fe {
                FileEntry::Directory(d) => {
                    std::fs::create_dir_all(&dst).map_err(|source| Error::Io {
                        op: "create",
                        path: dst.clone(),
                        source,
                    })?;
                    dir_modes.push((dst.clone(), d.mode));
                }
                FileEntry::Regular(_) => {
                    let src = output.staging.join(&rel);
                    if std::fs::hard_link(&src, &dst).is_err() {
                        std::fs::copy(&src, &dst).map_err(|source| Error::Read {
                            path: dst.clone(),
                            source,
                        })?;
                    }
                }
                FileEntry::Symlink(s) => {
                    std::os::unix::fs::symlink(&s.target, &dst).map_err(|source| {
                        Error::Io {
                            op: "symlink",
                            path: dst.clone(),
                            source,
                        }
                    })?;
                }
            }
            files.push(fe.clone());
        }
    }
    // Deepest first, after every child exists: a 0555 dir must not refuse its own contents.
    dir_modes.sort_by(|a, b| b.0.cmp(&a.0));
    for (dst, mode) in dir_modes {
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(mode)).map_err(|source| {
            Error::Io {
                op: "chmod",
                path: dst.clone(),
                source,
            }
        })?;
    }
    Ok((merged, files))
}

fn strip_leading_slash(p: &str) -> String {
    p.strip_prefix('/').unwrap_or(p).to_string()
}

/// Drop source-tree-relative paths matching any `[build] license_scan_exclude`
/// glob from the license-discovery allow set. Globs use the
/// autobuilder-classify `Pattern` alphabet (`*`, `**`); an empty list returns
/// the input unchanged. Deterministic: sorted set in, sorted set out. Excluded
/// files are neither matched by askalono nor installed under pkg-licenses --
/// the escape hatch for a crate that vendors a license-text corpus (e.g. spdx's
/// `src/text/licenses/`) that is not its own license.
fn exclude_license_scan_paths(
    pristine: &BTreeSet<PathBuf>,
    globs: &[String],
) -> BTreeSet<PathBuf> {
    if globs.is_empty() {
        return pristine.clone();
    }
    let patterns: Vec<autobuilder_classify::Pattern> =
        globs.iter().map(|g| autobuilder_classify::Pattern::compile(g)).collect();
    pristine
        .iter()
        .filter(|p| {
            let s = p.to_string_lossy();
            !patterns.iter().any(|pat| pat.matches(&s).is_some())
        })
        .cloned()
        .collect()
}

/// Walk the source tree for LICENSE-style files and produce a
/// `LicenseReport` (aggregate SPDX, per-file matches, conflicts,
/// low-confidence list). Mapped to `Error::LicenseDiscovery` on
/// failure, including a configured `reference_dir` that is unreadable or
/// loads no text; an empty source tree yields a `NOASSERTION` aggregate
/// without erroring.
///
/// `pristine` is the set of source-relative paths that existed before
/// the build ran (see [`snapshot_source_files`]). The scan is confined
/// to it, so license files a build system replicates into an in-tree
/// build directory or a staging install tree never reach the manifest.
fn discover_licenses(
    source_tree: &Path,
    reference_dir: Option<&Path>,
    pristine: &BTreeSet<PathBuf>,
) -> Result<LicenseReport, Error> {
    let mut store = builtin_store();
    if let Some(dir) = reference_dir {
        let loaded = match store.extend_from_reference_dir(dir) {
            Ok(0) => Err(format!(
                "configured license reference dir {} is empty",
                dir.display()
            )),
            Ok(n) => Ok(n),
            Err(e) => Err(format!(
                "configured license reference dir {} is unreadable: {e}",
                dir.display()
            )),
        }
        .map_err(|message| Error::LicenseDiscovery { message })?;
        eprintln!(
            "autobuilder-core: license corpus extended with {loaded} \
             reference texts from {}",
            dir.display()
        );
    }
    detect_with_store_filtered(source_tree, &store, Some(pristine)).map_err(|e| {
        Error::LicenseDiscovery {
            message: e.to_string(),
        }
    })
}

/// The operator reference texts this build used to identify its licenses --
/// the used-subset pinned in the buildroot record's `[[license_ref]]`. For
/// each distinct SPDX id in `report.per_file` that is NOT bundled into the
/// binary (bundled ids are already covered by `env_fingerprint`), read
/// `<id>.txt` from the reference dir and capture its bytes + sha256. Sorted
/// by spdx and de-duplicated for deterministic output. Empty when no
/// reference dir was supplied or every discovered license was bundled. A
/// non-bundled id whose `<id>.txt` is absent from the operator dir cannot
/// have been identified from there, so it is skipped.
fn collect_used_license_refs(
    report: &LicenseReport,
    reference_dir: Option<&Path>,
) -> Vec<UsedLicenseRef> {
    let Some(dir) = reference_dir else {
        return Vec::new();
    };
    let mut ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for spdx in report.per_file.values() {
        let id = spdx.as_str();
        if !is_bundled(id) {
            ids.insert(id.to_string());
        }
    }
    let mut out = Vec::new();
    for id in ids {
        let path = dir.join(format!("{id}.txt"));
        if let Ok(text) = fs::read(&path) {
            let sha256 = format!("{:x}", Sha256::digest(&text));
            out.push(UsedLicenseRef { spdx: id, sha256, text });
        }
    }
    out
}

/// Record every regular file under `source_tree` as a source-relative
/// path. Taken at the pristine point in the pipeline -- after unpack and
/// every patch stage, before any build plan executes -- so the set names
/// exactly the upstream-shipped (and patch-added) files and nothing the
/// build generates. License discovery intersects against it.
fn snapshot_source_files(source_tree: &Path) -> Result<BTreeSet<PathBuf>, Error> {
    let mut out = BTreeSet::new();
    snapshot_into(source_tree, source_tree, &mut out)?;
    Ok(out)
}

fn snapshot_into(
    root: &Path,
    dir: &Path,
    out: &mut BTreeSet<PathBuf>,
) -> Result<(), Error> {
    let read = fs::read_dir(dir).map_err(|source| Error::Read {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in read {
        let entry = entry.map_err(|source| Error::Read {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        let ft = entry.file_type().map_err(|source| Error::Read {
            path: path.clone(),
            source,
        })?;
        if ft.is_dir() {
            snapshot_into(root, &path, out)?;
        } else if ft.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                out.insert(rel.to_path_buf());
            }
        }
    }
    Ok(())
}

/// Concatenate `FileEntry`s from every probe's `BuildOutput`, minus
/// trigger-owned ghost paths (see `triggers_core::ghost_paths`) --
/// those are generated at install time by a trigger and must not
/// appear in any package manifest or in the `overrides.lua`
/// `source_tree()` view. Shared by the glob classifier
/// (`classify_outputs`) and the Lua classify pass
/// (`run_lua_classify`), so both see the identical file pool.
/// `arch_neutral` paths are staged and manifested like any other file but
/// never enter the arch-object set: an arch object by magic, payload by
/// intent (see docs/design/arch.md). Subtracting here rather than at each
/// consumer keeps the `[elf]` routing rules and the per-subpackage `noarch`
/// stamp reading the same set.
fn merge_output_files(
    outputs: &[(String, BuildOutput)],
    arch_neutral: &ArchNeutral,
) -> (Vec<FileEntry>, HashSet<String>) {
    let ghosts = triggers_core::ghost_paths();
    let mut files: Vec<FileEntry> = Vec::new();
    let mut arch_objects: HashSet<String> = HashSet::new();
    for (_probe, output) in outputs {
        for f in &output.files {
            if ghosts.iter().any(|g| *g == f.path()) {
                continue;
            }
            if let FileEntry::Regular(r) = f {
                if !arch_neutral.matches(&r.path)
                    && resolve_in_root(&output.staging, &r.path)
                        .is_some_and(|on_disk| crate::elf::is_arch_object(&on_disk))
                {
                    arch_objects.insert(r.path.clone());
                }
            }
            files.push(f.clone());
        }
    }
    (files, arch_objects)
}

/// Report every arch-neutral pattern in effect and how many staged regular
/// files it covers, and reject a recipe pattern that covers none. Same
/// policy as `[[permissions]]` and `overrides.lua`'s `emit_package`: a
/// mistyped path is a build error, never a silent no-op. Only the recipe's
/// own patterns are checked -- the defaults legitimately match nothing in
/// almost every package.
fn report_arch_neutral(
    overrides: &ClassifyOverrides,
    arch_neutral: &ArchNeutral,
    files: &[FileEntry],
) -> Result<(), Error> {
    for pattern in &arch_neutral.patterns {
        let hits = files
            .iter()
            .filter(|f| matches!(f, FileEntry::Regular(r) if pattern.matches(&r.path).is_some()))
            .count();
        let from_recipe = overrides.arch_neutral.contains(pattern);
        if hits == 0 {
            if from_recipe {
                return Err(Error::ArchNeutralUnmatched {
                    pattern: pattern.source().to_string(),
                });
            }
            continue;
        }
        let origin = if from_recipe { "[classify].arch_neutral" } else { "default" };
        eprintln!(
            "autobuilder-core: arch-neutral: {origin} {:?} excludes {hits} file(s) from arch detection",
            pattern.source()
        );
    }
    Ok(())
}

/// Same loudness for `[classify].arch_specific`: a pattern that matches
/// no staged regular file is a mistyped path, and a silent no-op there
/// ships a kernel from a noarch slot. Every entry is recipe-declared --
/// there is no default set -- so unlike `report_arch_neutral` this has
/// no origin to distinguish.
fn report_arch_specific(arch_specific: &ArchSpecific, files: &[FileEntry]) -> Result<(), Error> {
    for pattern in &arch_specific.patterns {
        let hits = files
            .iter()
            .filter(|f| matches!(f, FileEntry::Regular(r) if pattern.matches(&r.path).is_some()))
            .count();
        if hits == 0 {
            return Err(Error::ArchSpecificUnmatched {
                pattern: pattern.source().to_string(),
            });
        }
        eprintln!(
            "autobuilder-core: arch-specific: [classify].arch_specific {:?} binds {hits} file(s) to the target arch",
            pattern.source()
        );
    }
    Ok(())
}

/// Route the merged file pool through the path-glob classifier.
///
/// The classifier is built from `autobuilder_classify::default_classifier()`
/// layered with per-package `ClassifyOverrides` (from
/// recipe.toml `[classify]`). The result is keyed by subpackage name
/// (`"lib"`, `"dev"`, `"lang/de_DE"`, ...); the package name
/// is folded in at the manifest-emit stage, not here.
fn classify_outputs(
    outputs: &[(String, BuildOutput)],
    overrides: &ClassifyOverrides,
) -> Result<BTreeMap<String, Vec<FileEntry>>, Error> {
    let classifier = from_overrides(&default_classifier(), overrides);
    let arch_neutral = arch_neutral_for(overrides);
    let (files, arch_objects) = merge_output_files(outputs, &arch_neutral);
    report_arch_neutral(overrides, &arch_neutral, &files)?;
    report_arch_specific(&arch_specific_for(overrides), &files)?;
    Ok(classifier.with_arch_objects(arch_objects).classify(&files))
}

/// The default arch-neutral set plus whatever `[classify].arch_neutral`
/// adds. Cheap enough (a handful of compiled globs) to rebuild at each use
/// rather than thread through every signature.
fn arch_neutral_for(overrides: &ClassifyOverrides) -> ArchNeutral {
    arch_neutral_from_overrides(&default_arch_neutral(), overrides)
}

/// Whatever `[classify].arch_specific` declares, and nothing else --
/// there is no default set. Same rebuild-at-each-use bargain as
/// `arch_neutral_for`.
fn arch_specific_for(overrides: &ClassifyOverrides) -> ArchSpecific {
    arch_specific_from_overrides(overrides)
}

/// Move each file a classify-time `overrides.lua` `emit_package` call
/// claimed out of whichever bucket the glob classifier put it in, and
/// into the Lua-named bucket instead. Returns the number of files
/// moved.
///
/// A Lua package name that collides with an existing default bucket
/// name just extends that bucket rather than erroring -- unusual (none
/// of "bin"/"lib"/"dev"/"data"/"debug"/"staticdev"/... are likely
/// component-library names) but not unsafe, since every file still
/// ends up in exactly one bucket either way. Buckets the move leaves
/// empty are dropped, matching `Classifier::classify`'s own
/// empty-buckets-are-not-emitted invariant.
fn reclassify_lua_packages(
    subpackages: &mut BTreeMap<String, Vec<FileEntry>>,
    lua_packages: BTreeMap<String, Vec<FileEntry>>,
) -> Option<usize> {
    if lua_packages.is_empty() {
        return None;
    }
    let mut moved = 0;
    for (name, files) in lua_packages {
        for file in files {
            let path = file.path().to_string();
            for bucket in subpackages.values_mut() {
                if let Some(pos) = bucket.iter().position(|f| f.path() == path) {
                    bucket.remove(pos);
                    break;
                }
            }
            subpackages.entry(name.clone()).or_default().push(file);
            moved += 1;
        }
    }
    subpackages.retain(|_, files| !files.is_empty());
    Some(moved)
}

/// Apply `[[permissions]]` mode overrides onto the classified staged
/// files. This is the setuid/setgid `%attr` analogue: the recipe
/// declares the intended mode and it wins over whatever the install
/// step produced, so privileged bits do not depend on an install
/// target that behaves differently in the hermetic sandbox. A path
/// that matches no staged regular file is a recipe error (a typo, or
/// the file was excluded / never installed) and fails the build loudly.
fn apply_permission_overrides(
    subpackages: &mut BTreeMap<String, Vec<FileEntry>>,
    perms: &[crate::recipe::Permission],
) -> Result<(), Error> {
    if !perms.is_empty() {
        eprintln!(
            "autobuilder-core: applying {} [[permissions]] mode override(s)",
            perms.len()
        );
    }
    for p in perms {
        let mut matched = false;
        for files in subpackages.values_mut() {
            for f in files.iter_mut() {
                if let FileEntry::Regular(r) = f {
                    if r.path == p.path {
                        r.mode = p.mode;
                        matched = true;
                    }
                }
            }
        }
        if !matched {
            return Err(Error::PermissionPathNotStaged {
                path: p.path.clone(),
            });
        }
        eprintln!("autobuilder-core:   {} -> {:o}", p.path, p.mode);
    }
    Ok(())
}

/// Recipe `[build] strip_exclude` globs, remembering which ones the strip
/// pass matched so a glob that hit nothing fails the build instead of
/// silently letting the file be stripped (a typo, an upstream rename).
struct StripExclude {
    patterns: Vec<autobuilder_classify::Pattern>,
    hit: Vec<std::cell::Cell<bool>>,
}

impl StripExclude {
    fn new(globs: &[String]) -> Self {
        Self {
            patterns: globs.iter().map(|g| autobuilder_classify::Pattern::compile(g)).collect(),
            hit: globs.iter().map(|_| std::cell::Cell::new(false)).collect(),
        }
    }

    fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    fn matches(&self, install_path: &str) -> bool {
        let mut any = false;
        for (p, hit) in self.patterns.iter().zip(&self.hit) {
            if p.matches(install_path).is_some() {
                hit.set(true);
                any = true;
            }
        }
        any
    }

    fn first_unmatched(&self) -> Option<String> {
        self.patterns
            .iter()
            .zip(&self.hit)
            .find(|(_, hit)| !hit.get())
            .map(|(p, _)| format!("/{}", p.source()))
    }
}

/// Build a `debugsrc` request from the resolved identity whenever strip is on
/// (debugsrc mines the `.debug` files strip separates). Always best-effort
/// (`required: false`): a missing debugedit warns and ships no debug sources
/// rather than failing the package build -- the same soft-skip the floor
/// assembly applies to an absent floor tool. (Unlike eu-strip, debugedit is
/// not yet a guaranteed floor package everywhere.)
fn debugsrc_request(identity: &PackageIdentity, strip: StripPolicy) -> Option<pkg_build::DebugsrcRequest> {
    if !strip.is_on() {
        return None;
    }
    Some(pkg_build::DebugsrcRequest {
        name: identity.name.clone(),
        version: identity.version.clone(),
        required: false,
    })
}

/// Staging directories live under `work_root/staging/<probe-name>`
/// (matching `collect_build_plans`). They are created here right
/// before `pkg_build::run` runs, because pkg-build expects the
/// directory to exist when it walks staging afterwards.
#[allow(clippy::too_many_arguments)]
fn execute_build_plans(
    plans: Vec<ProbePlan>,
    work_root: &Path,
    phase_timeout: Option<std::time::Duration>,
    hostname: Option<String>,
    strip: StripPolicy,
    seccomp: SeccompDenyAction,
    debugsrc: Option<pkg_build::DebugsrcRequest>,
    on_phase: Option<PhaseCb<'_>>,
    scratch_base: Option<&Path>,
    strip_exempt: Option<&dyn Fn(&str) -> bool>,
) -> Result<Vec<(String, BuildOutput)>, Error> {
    let staging_root = work_root.join("staging");
    let mut outputs = Vec::with_capacity(plans.len());
    for ProbePlan { probe, plan, .. } in plans {
        let staging = staging_root.join(&probe);
        std::fs::create_dir_all(&staging).map_err(|source| Error::Io {
            op: "create",
            path: staging.clone(),
            source,
        })?;
        // pkg_build streams each phase's stdout+stderr to the
        // worker's stderr live (see pkg-build/src/run.rs TeeSink),
        // so the worker log file already carries every byte by the
        // time the call returns. Just mark the probe boundary so
        // operators reading the log can see which probe owned the
        // phases that just ran.
        // fs_root always widens the landlock RW grant to the full
        // in-sandbox source root, never to plan.source_tree specifically
        // -- a no-op for every non-[build]-subdir recipe (source_tree
        // already equals BUILD_NS_ROOT there) and the fix for a subdir
        // build (perf/tools-perf class: kbuild's shared tools/build/
        // fixdep infrastructure lives outside the member subdir) without
        // needing to know here whether this recipe used subdir at all.
        let output = pkg_build::run_with_strip_cb(
            plan,
            &staging,
            phase_timeout,
            hostname.clone(),
            strip,
            seccomp,
            debugsrc.clone(),
            on_phase,
            Some(Path::new(BUILD_NS_ROOT)),
            scratch_base,
            strip_exempt,
        )
        .map_err(|e| {
            if let pkg_build::Error::PhaseFailed { phase, status, .. } = &e {
                eprintln!(
                    "---- autobuilder-core: probe {probe:?} phase {phase:?} FAILED ({status:?}) ----"
                );
            }
            Error::BuildFailed {
                probe: probe.clone(),
                message: e.to_string(),
            }
        })?;
        eprintln!("---- autobuilder-core: probe {probe:?} done ----");
        outputs.push((probe, output));
    }
    Ok(outputs)
}

/// Reject a build whose install phase ran to completion but
/// produced no actual content. Counts regular files and symlinks
/// across every probe's `BuildOutput.files`; directories alone
/// don't count (an empty `/usr` is not a package). Runs *before*
/// `inject_license_install` would add `/usr/share/pkg-licenses/
/// <pkg>/...` entries, so the check sees only what the recipe
/// itself installed -- the auto-licenses can't mask a no-op
/// `make install`.
///
/// `outputs` empty (no probe applied) is *also* an EmptyInstall:
/// for a recipe we were asked to build, "no build-system probe
/// matched the source tree" is a failure, not a no-op. Letting it
/// through is exactly how the glibc / kernel-headers builds shipped
/// license-only packages -- classification yielded nothing, then
/// `inject_license_install` fabricated a `data` subpackage out of
/// the discovered COPYING files and `emit_manifests` published it.
/// Failing here, before license injection, keeps that phantom
/// package from ever existing.
fn check_install_nonempty(outputs: &[(String, BuildOutput)]) -> Result<(), Error> {
    let installed: usize = outputs
        .iter()
        .map(|(_, o)| {
            o.files
                .iter()
                .filter(|f| !matches!(f, FileEntry::Directory(_)))
                .count()
        })
        .sum();
    if installed == 0 {
        return Err(Error::EmptyInstall {
            probes: outputs.iter().map(|(n, _)| n.clone()).collect(),
        });
    }
    Ok(())
}

/// Cross-check the authoritative `license_hint` against askalono's
/// independent read and surface the divergences as warnings. The hint is
/// always carried verbatim; these only flag it for review. An invalid
/// SPDX hint, a non-NOASSERTION aggregate that differs from the hint,
/// low-confidence matches, and known-conflict pairs each warn.
fn license_warnings(license_hint: &str, licenses: &LicenseReport) -> Vec<Warning> {
    let mut warnings = Vec::new();
    if autobuilder_license::SpdxExpression::parse(license_hint).is_err() {
        warnings.push(Warning::new(
            "license-hint-invalid-spdx",
            format!("recipe license_hint {license_hint:?} is not a valid SPDX expression; shipped verbatim as the manifest aggregate"),
        ));
    }
    let detected = licenses.aggregate.as_str();
    if detected != "NOASSERTION" && detected != license_hint {
        warnings.push(Warning::new(
            "license-aggregate-divergence",
            format!("askalono detected {detected:?} but recipe license_hint is {license_hint:?}; the hint is authoritative -- reconcile if the scan is right"),
        ));
    }
    if !licenses.low_confidence.is_empty() {
        warnings.push(Warning::new(
            "license-low-confidence",
            format!(
                "{} file(s) matched license templates below the high-confidence threshold; see autobuilder-license output for the list",
                licenses.low_confidence.len()
            ),
        ));
    }
    if !licenses.conflicts.is_empty() {
        warnings.push(Warning::new(
            "license-conflict",
            format!(
                "{} known license conflict pair(s) detected; review aggregate SPDX expression",
                licenses.conflicts.len()
            ),
        ));
    }
    warnings
}

/// Scan the built package against the local OSV index and persist the
/// result in the CVE journal (a hit becomes a `NeedsReview` group). The
/// purl follows the journal's convention
/// (`pkg:rpm/ur/<name>@<version>-<release>`). Returns the open group
/// on a hit, `None` when clean. Informational at build time -- the hard
/// block is the dispatcher's `autobuilder_cve::promotion_gate()`.
/// Records the recipe's patch file names first: a patch named for a CVE
/// fixes it in this build (docs/design/vulnerability-data.md).
fn cve_scan(
    journal_path: &Path,
    identity: &PackageIdentity,
    patch_files: &[&str],
) -> Result<Option<CveGroup>, autobuilder_cve::Error> {
    let conn = autobuilder_cve::open_or_init(journal_path)?;
    autobuilder_cve::record_local_patches(&conn, &identity.name, &identity.version, &identity.release.to_string(), patch_files)?;
    let purl = format!(
        "pkg:rpm/ur/{}@{}-{}",
        identity.name, identity.version, identity.release
    );
    let result = autobuilder_cve::scan(&conn, &identity.name, &identity.version, &purl)?;
    Ok(result.group)
}

#[cfg(test)]
mod cve_scan_tests {
    use super::*;
    use rusqlite::params;

    fn seed_osv(path: &Path) {
        let conn = autobuilder_cve::open_or_init(path).unwrap();
        conn.execute(
            "INSERT INTO osv_vuln
             (osv_id, cve_aliases, pkg_name, ecosystem, introduced, fixed, severity,
              cvss_score, summary, \"references\", refreshed_at)
             VALUES ('OSV-1','CVE-2026-0001','openssl','Debian','3.0.0','3.0.8','CVSS:3.1',
                     9.8,'rce','[]','2026-06-15T00:00:00.000Z')",
            params![],
        )
        .unwrap();
    }

    fn identity(name: &str, version: &str) -> PackageIdentity {
        PackageIdentity {
            name: name.to_string(),
            version: version.to_string(),
            release: 1,
            arch: "x86_64".to_string(),
        }
    }

    #[test]
    fn debugsrc_is_requested_exactly_when_strip_is_on() {
        let id = identity("bc", "1.08.2");
        assert!(debugsrc_request(&id, StripPolicy::Off).is_none());
        assert!(debugsrc_request(&id, StripPolicy::Separate).is_some());
    }

    #[test]
    fn debugsrc_request_is_always_best_effort() {
        let id = identity("bc", "1.08.2");
        // debugsrc never hard-fails a build on a missing debugedit, regardless
        // of strip policy.
        for policy in [StripPolicy::SeparateRequired, StripPolicy::Separate] {
            let req = debugsrc_request(&id, policy).unwrap();
            assert_eq!(req.name, "bc");
            assert_eq!(req.version, "1.08.2");
            assert!(!req.required, "debugsrc is best-effort for {policy:?}");
        }
    }

    #[test]
    fn reports_hit_and_persists_needsreview_group() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        seed_osv(&path);

        let group = cve_scan(&path, &identity("openssl", "3.0.7"), &[])
            .unwrap()
            .expect("in-range version is a hit");
        assert_eq!(group.cve_ids, vec!["CVE-2026-0001"]);
        assert_eq!(group.max_severity, autobuilder_cve::Severity::Critical);
        assert_eq!(group.purl, "pkg:rpm/ur/openssl@3.0.7-1");

        // The scan persisted the group, so the dispatcher's gate blocks.
        let conn = autobuilder_cve::open_or_init(&path).unwrap();
        assert!(autobuilder_cve::promotion_gate(&conn, "openssl", "3.0.7").is_err());
    }

    #[test]
    fn records_the_cves_its_patches_name() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        seed_osv(&path);
        cve_scan(&path, &identity("zip", "3.0"), &["0001-CVE-2014-8139.patch", "0002-man.patch"]).unwrap();
        let conn = autobuilder_cve::open_or_init(&path).unwrap();
        let p = autobuilder_cve::local_patches_for(&conn, "zip", "3.0").unwrap();
        assert_eq!((p.len(), p[0].vuln_id.as_str(), p[0].release.as_str()), (1, "CVE-2014-8139", "1"));
    }

    #[test]
    fn clean_when_out_of_range_or_unknown_package() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        seed_osv(&path);
        // 3.0.8 is the fixed (exclusive) bound -> not affected.
        assert!(cve_scan(&path, &identity("openssl", "3.0.8"), &[]).unwrap().is_none());
        // No index entry for zlib.
        assert!(cve_scan(&path, &identity("zlib", "1.3"), &[]).unwrap().is_none());
    }

    #[test]
    fn empty_index_is_clean() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.sqlite");
        let _ = autobuilder_cve::open_or_init(&path).unwrap(); // schema, no rows
        assert!(cve_scan(&path, &identity("anything", "1.0"), &[]).unwrap().is_none());
    }
}

/// Render a phase's command line for the build-plan log: program
/// followed by space-joined args, or the script name for a Lua phase.
fn render_phase_cmd(phase: &Phase) -> String {
    match phase {
        Phase::Configure(c) | Phase::Build(c) | Phase::Check(c) | Phase::Install(c) => {
            let mut s = c.program.display().to_string();
            for arg in &c.args {
                s.push(' ');
                s.push_str(arg);
            }
            s
        }
        Phase::Lua(script) => format!("lua script {}", script.name),
    }
}

/// The one-line banner for a patch stage, or `None` when no patch in the
/// series targets it, so quiet recipes stay quiet.
fn patch_stage_banner(
    series: &autobuilder_patch::PatchSeries,
    stage: PatchStage,
    label: &str,
) -> Option<String> {
    let n = series.patches.iter().filter(|p| p.stage == stage).count();
    (n > 0).then(|| format!("autobuilder-core: applying {n} {label} patch(es)"))
}

/// A probe's `[probe_args]`, with the `[build] makefile` selection flag
/// (`-f <name>`) prepended for the make probe. Prepended (not appended)
/// so it precedes any recipe-supplied make args; the install phase
/// re-extracts it via `$probe_args_files`.
fn make_probe_args(tree: &UpstreamTree, probe: &str) -> Vec<String> {
    let mut args = tree
        .overrides
        .probe_args
        .get(probe)
        .cloned()
        .unwrap_or_default();
    if probe == "make" {
        if let Some(mk) = &tree.overrides.build.makefile {
            let mut prefixed = vec!["-f".to_string(), mk.clone()];
            prefixed.append(&mut args);
            args = prefixed;
        }
    }
    args
}

/// Whether the built package is a rustlib-only crate library: it ships a
/// `rustlib` subpackage and no `bin`. Such a package is a compiled dependency
/// crate (or proc-macro), never a user-facing tool, so the naming gate requires
/// the `rust-` prefix. A package that also produces a `bin` (a Rust tool like
/// ca-trust) is exempt.
fn is_rustlib_only(manifests: &[Manifest]) -> bool {
    let has_rustlib = manifests.iter().any(|m| m.package.subpkg == "rustlib");
    let has_bin = manifests.iter().any(|m| m.package.subpkg == "bin");
    has_rustlib && !has_bin
}

/// The staged Rust toolchain's identity, folded into every crate's metadata
/// token so a `rust` recipe bump (a rustc "epoch") flips every crate's ABI --
/// see docs/design/rustlib-capability.md. Deterministic: it is the pinned
/// `rust` package `version-release` from the closure, not a runtime probe.
/// Empty when no `rust` package is staged (host-toolchain builds).
fn rust_toolchain_version(closure_manifests: &[Manifest]) -> String {
    closure_manifests
        .iter()
        .find(|m| m.package.name == "rust")
        .map(|m| format!("{}-{}", m.package.version, m.package.release))
        .unwrap_or_default()
}

/// The rustlib artifact each `[build_deps]`-declared package provides, keyed
/// by crate ident: the recipe's own answer to which semver line of a crate a
/// `--extern` must bind.
///
/// Two lines of one crate coexist in a sysroot whenever a staged consumer was
/// compiled against the older one (rust-mozim declares nix 0.30, while
/// rtnetlink's `rustlib:nix` require drags in nix 0.29), and the artifact
/// filename carries only the ident and the ABI token -- so the scan alone
/// cannot tell the lines apart and bound whichever filename sorted first. The
/// declared package's `rustlib:` provide names its token exactly.
///
/// Two rules keep the map to things it can actually decide. A subpackage
/// providing more than one `rustlib:` ident is not a crate package but a
/// toolchain shipping its own private std-build copies (the `rust` package's
/// libc, object, memchr stubs), so it names nothing; and an ident two declared
/// packages both provide is left out, there being nothing to decide between
/// them. Either way binding falls back to the artifact ranking, which already
/// prefers a linkable artifact over a stub.
fn declared_rustlib_deps(
    build_deps: &crate::recipe::BuildDeps,
    closure_manifests: &[Manifest],
) -> BTreeMap<String, autobuilder_crate::DeclaredDep> {
    let declared: BTreeSet<&str> = build_deps
        .needed
        .iter()
        .chain(build_deps.host_only.iter())
        .map(|n| n.split('/').next().unwrap_or(n))
        .collect();
    let mut found: BTreeMap<String, Vec<autobuilder_crate::DeclaredDep>> = BTreeMap::new();
    for m in closure_manifests {
        if !declared.contains(m.package.name.as_str()) {
            continue;
        }
        let mut provides = m
            .deps
            .provides
            .iter()
            .filter(|(cap, _)| cap.namespace == pkg_format::Namespace::rustlib());
        let (Some((cap, attrs)), None) = (provides.next(), provides.next()) else {
            continue;
        };
        let Some(token) = attrs.abi.clone() else {
            continue;
        };
        found
            .entry(cap.name.clone())
            .or_default()
            .push(autobuilder_crate::DeclaredDep {
                token,
                package: m.package.name.clone(),
                version: m.package.version.clone(),
            });
    }
    found
        .into_iter()
        .filter_map(|(ident, mut cands)| {
            cands.sort_by(|a, b| a.token.cmp(&b.token));
            cands.dedup_by(|a, b| a.token == b.token);
            match cands.len() {
                1 => Some((ident, cands.remove(0))),
                _ => None,
            }
        })
        .collect()
}

/// Append recipe `[build] post_install` snippets to the winning probe's
/// plan as extra `Phase::Install` steps. Each runs `sh -c <snippet>` at the
/// source root with `DESTDIR` set, letting a recipe orchestrate a second
/// tool to populate the package without any probe learning about it.
fn append_post_install_phases(plans: &mut [ProbePlan], snippets: &[String]) {
    if snippets.is_empty() {
        return;
    }
    let Some(pp) = plans.last_mut() else {
        return;
    };
    for snippet in snippets {
        pp.plan.phases.push(Phase::Install(
            pkg_build::Command::new("/bin/sh").arg("-c").arg(snippet),
        ));
    }
}

/// Build a `ProbePlan` for each applying probe.
///
/// Each probe gets a fresh `BuildEnv` whose `staging` points at
/// `work_root/staging/<probe-name>` -- a probe-private directory
/// where its install phase will land files.
///
/// `extra_env` is taken verbatim from `tree.overrides.extra_env`.
/// `source_date_epoch` is derived from the resolved package N-V-R by
/// the caller (`pkg_build::canonical_source_date_epoch`) and threaded
/// in -- a non-zero, host-invariant, NVR-recoverable value; see
/// `docs/design/build.md`. `arch` still uses the `"x86_64"` placeholder
/// (arch selection -- RunConfig field or host detection -- is punted).
#[allow(clippy::too_many_arguments)]
fn collect_build_plans(
    applying: &[&dyn Probe],
    tree: &UpstreamTree,
    work_root: &Path,
    sysroot: Option<&Path>,
    source_date_epoch: u64,
    pkg: &PackageIdentity,
    rustc_version: String,
    rust_declared_deps: &BTreeMap<String, autobuilder_crate::DeclaredDep>,
) -> Vec<ProbePlan> {
    // pkg-sandbox surfaces `work_root` (host) at `/build` inside
    // the sandbox via pivot_root. Every probe-visible path is
    // therefore composed in the in-sandbox view -- source_tree
    // is `/build`, env.staging is `/build/staging/<probe>` --
    // so any flag text or DESTDIR the probe bakes into build
    // commands is byte-identical across hosts.
    // `[build] subdir` targets a member crate: the in-sandbox source tree
    // (and the host tree the probe reads Cargo.toml from) become
    // `/build/<subdir>` and `work_root/<subdir>`. Staging and DESTDIR stay
    // anchored at `/build` regardless -- they are output locations, not the
    // crate root -- so decouple them from source_tree.
    let subdir = tree.overrides.build.subdir.as_deref();
    let build_ns_root = PathBuf::from(BUILD_NS_ROOT);
    let source_tree_in_sandbox = match subdir {
        Some(s) => build_ns_root.join(s),
        None => build_ns_root.clone(),
    };
    let host_source_tree = match subdir {
        Some(s) => work_root.join(s),
        None => work_root.to_path_buf(),
    };
    let staging_root_in_sandbox = build_ns_root.join("staging");
    // Detect once per pipeline run: the sysroot is the same for
    // every probe, and the layout (which dir is real, which is a
    // symlink) doesn't change between probes.
    let libdir = crate::probe::detect_libdir(sysroot);
    applying
        .iter()
        .map(|p| {
            let env = BuildEnv {
                extra_env: tree.overrides.extra_env.clone(),
                env_ops: tree.overrides.env_ops.clone(),
                source_date_epoch,
                pkg_name: pkg.name.clone(),
                pkg_version: pkg.version.clone(),
                pkg_release: pkg.release.to_string(),
                arch: "x86_64".to_string(),
                staging: staging_root_in_sandbox.join(p.name()),
                sysroot: sysroot.map(Path::to_path_buf),
                probe_args: make_probe_args(tree, p.name()),
                libdir: libdir.clone(),
                serial: tree.overrides.build.serial,
                hardening: tree.overrides.build.hardening,
                lto: tree.overrides.build.lto,
                host_source_tree: Some(host_source_tree.clone()),
                rust_features: tree.recipe.rust.features.clone(),
                rust_no_default_features: !tree.recipe.rust.default_features,
                rustc_version: rustc_version.clone(),
                rust_crate_type: tree.recipe.rust.crate_type,
                rust_cdylib: tree.recipe.rust.cdylib.clone(),
                rust_dep_externs: tree.recipe.rust.dep_externs.clone(),
                rust_declared_deps: rust_declared_deps.clone(),
            };
            // Probes default to `work_dir: None`; the pipeline
            // owns the mapping (work_root host -> /build in-ns),
            // not the probe.
            let mut plan = p.build_plan(&source_tree_in_sandbox, &env);
            plan.work_dir = Some(work_root.to_path_buf());
            // Render the package-check command (run post-gate, never in
            // the plan above). Disabled -> None; a recipe `[check].command`
            // overrides the probe default wholesale.
            let check_command = if tree.overrides.check.enabled {
                match &tree.overrides.check.command {
                    Some(cmd) => Some(ProbePolicy::active().render_check_override(
                        p.name(),
                        cmd,
                        &tree.overrides.check.args,
                        tree.overrides.check.cwd.as_deref(),
                        &source_tree_in_sandbox,
                        &env,
                    )),
                    None => ProbePolicy::active()
                        .check_phase_for(p.name(), &source_tree_in_sandbox, &env)
                        // Fall back to a probe-provided dynamic check (rustcrate's
                        // `rustc --test`) when no config check exists.
                        .or_else(|| p.check_command(&source_tree_in_sandbox, &env)),
                }
            } else {
                None
            };
            ProbePlan {
                probe: p.name().to_string(),
                plan,
                check_command,
            }
        })
        .collect()
}

#[cfg(test)]
mod merge_staging_tests {
    use super::*;
    use pkg_build::EnvHash;
    use pkg_format::{DirectoryEntry, RegularFile, SymlinkEntry};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_read_only_directory_still_receives_its_children() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join("stage");
        std::fs::create_dir_all(staging.join("usr/share/ro")).unwrap();
        std::fs::write(staging.join("usr/share/ro/f"), b"x").unwrap();
        let files = vec![
            FileEntry::Directory(DirectoryEntry {
                path: "/usr/share/ro".into(),
                mode: 0o555,
                ..Default::default()
            }),
            FileEntry::Regular(RegularFile {
                path: "/usr/share/ro/f".into(),
                mode: 0o644,
                ..Default::default()
            }),
            FileEntry::Symlink(SymlinkEntry {
                path: "/usr/share/ro/l".into(),
                target: "f".into(),
                uid: 0,
                gid: 0,
            }),
        ];
        let output = BuildOutput {
            staging,
            files,
            log: Vec::new(),
            env_hash: EnvHash([0; 32]),
        };
        let work = tmp.path().join("work");
        let (merged, out) = merge_staging(&work, &[("make".into(), output)]).unwrap();
        let ro = merged.join("usr/share/ro");
        assert_eq!(std::fs::metadata(&ro).unwrap().permissions().mode() & 0o777, 0o555);
        assert_eq!(std::fs::read(ro.join("f")).unwrap(), b"x");
        assert!(std::fs::symlink_metadata(ro.join("l")).unwrap().file_type().is_symlink());
        assert_eq!(out.len(), 3);
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[cfg(test)]
mod copy_tree_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn copies_files_dirs_and_symlinks_with_normalized_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("source");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("Makefile"), b"all:\n").unwrap();
        let script = src.join("sub/gen.sh");
        std::fs::write(&script, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("Makefile", src.join("link")).unwrap();

        let dest = tmp.path().join("work");
        copy_tree(&src, &dest).unwrap();

        assert_eq!(std::fs::read(dest.join("Makefile")).unwrap(), b"all:\n");
        assert_eq!(std::fs::read(dest.join("sub/gen.sh")).unwrap(), b"#!/bin/sh\n");
        // Exec bit survives the copy.
        let mode = std::fs::metadata(dest.join("sub/gen.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0);
        // Symlink recreated as a symlink pointing at the same target.
        let meta = std::fs::symlink_metadata(dest.join("link")).unwrap();
        assert!(meta.file_type().is_symlink());
        assert_eq!(
            std::fs::read_link(dest.join("link")).unwrap(),
            std::path::PathBuf::from("Makefile")
        );
        // mtime normalized to the epoch for determinism.
        let mtime = std::fs::metadata(dest.join("Makefile"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(mtime, std::time::SystemTime::UNIX_EPOCH);
    }

    #[test]
    fn missing_source_dir_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let res = copy_tree(&tmp.path().join("nope"), &tmp.path().join("work"));
        assert!(matches!(res, Err(Error::Read { .. })));
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    fn hdr(name: &str, version: &str, release: u32, arch: Option<&str>) -> RecipeHeader {
        RecipeHeader {
            name: name.to_string(),
            version: version.to_string(),
            release,
            description: String::new(),
            homepage: String::new(),
            license_hint: "MIT".to_string(),
            summary: String::new(),
            arch: arch.map(String::from),
        }
    }

    #[test]
    fn resolve_identity_hint_wins_over_recipe() {
        let hint = PackageIdentity {
            name: "libxcrypt".into(),
            version: "4.5.2".into(),
            release: 2,
            arch: "x86_64".into(),
        };
        let header = hdr("decoy", "9.9.9", 1, None);
        let got = resolve_package_identity(&header, Some(&hint));
        assert_eq!(got, hint);
    }

    #[test]
    fn resolve_identity_uses_recipe_when_no_hint() {
        let header = hdr("gcc", "14.2.0", 3, None);
        let got = resolve_package_identity(&header, None);
        assert_eq!(got.name, "gcc");
        assert_eq!(got.version, "14.2.0");
        assert_eq!(got.release, 3);
        assert_eq!(got.arch, "x86_64");
    }

    #[test]
    fn resolve_identity_honours_arch_override_in_recipe() {
        let header = hdr("kernel", "6.6", 1, Some("aarch64"));
        let got = resolve_package_identity(&header, None);
        assert_eq!(got.arch, "aarch64");
    }
}

#[cfg(test)]
mod classify_outputs_tests {
    use super::*;
    use pkg_build::EnvHash;
    use pkg_format::{DirectoryEntry, RegularFile};

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.into(),
            mode: 0o644,
            sha256: "0".repeat(64),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    fn dir(path: &str) -> FileEntry {
        FileEntry::Directory(DirectoryEntry {
            path: path.into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        })
    }

    fn output(files: Vec<FileEntry>) -> (String, BuildOutput) {
        (
            "probe".to_string(),
            BuildOutput {
                staging: std::path::PathBuf::from("/dev/null"),
                files,
                log: Vec::new(),
                env_hash: EnvHash([0u8; 32]),
            },
        )
    }

    fn mode_of(files: &[FileEntry], path: &str) -> Option<u32> {
        files.iter().find_map(|f| match f {
            FileEntry::Regular(r) if r.path == path => Some(r.mode),
            _ => None,
        })
    }

    #[test]
    fn permission_override_sets_mode_on_matching_path_only() {
        let mut sp = BTreeMap::new();
        sp.insert("bin".to_string(), vec![reg("/usr/bin/sudo"), reg("/usr/bin/visudo")]);
        let perms = vec![crate::recipe::Permission {
            path: "/usr/bin/sudo".into(),
            mode: 0o4111,
        }];
        apply_permission_overrides(&mut sp, &perms).unwrap();
        // Both the manifest and the payload tar header take their mode from
        // this FileEntry; the override is in-memory only, never chmods disk.
        assert_eq!(mode_of(&sp["bin"], "/usr/bin/sudo"), Some(0o4111));
        assert_eq!(mode_of(&sp["bin"], "/usr/bin/visudo"), Some(0o644));
    }

    #[test]
    fn permission_override_unmatched_path_fails_loudly() {
        let mut sp = BTreeMap::new();
        sp.insert("bin".to_string(), vec![reg("/usr/bin/sudo")]);
        let perms = vec![crate::recipe::Permission {
            path: "/usr/bin/nope".into(),
            mode: 0o4755,
        }];
        assert!(matches!(
            apply_permission_overrides(&mut sp, &perms),
            Err(Error::PermissionPathNotStaged { .. })
        ));
    }

    #[test]
    fn ghost_paths_are_dropped_before_classification() {
        let outputs = vec![output(vec![
            reg("/usr/bin/tar"),
            reg("/usr/share/info/tar.info"),
            reg("/usr/share/info/dir"),
            reg("/etc/ld.so.cache"),
        ])];
        let overrides = autobuilder_classify::ClassifyOverrides::default();
        let buckets = classify_outputs(&outputs, &overrides).unwrap();

        let all_paths: Vec<&str> = buckets
            .values()
            .flat_map(|v| v.iter().map(|f| f.path()))
            .collect();
        assert!(!all_paths.contains(&"/usr/share/info/dir"));
        assert!(!all_paths.contains(&"/etc/ld.so.cache"));
        assert!(all_paths.contains(&"/usr/bin/tar"));
        assert!(all_paths.contains(&"/usr/share/info/tar.info"));
    }

    #[test]
    fn reclassify_lua_packages_moves_claimed_files_out_of_their_glob_bucket() {
        let mut sp = BTreeMap::new();
        sp.insert(
            "lib".to_string(),
            vec![
                reg("/usr/lib/libboost_system.so.1.90.0"),
                reg("/usr/lib/libboost_thread.so.1.90.0"),
                reg("/usr/lib/libunrelated.so.1"),
            ],
        );
        let mut lua_packages = BTreeMap::new();
        lua_packages.insert(
            "system".to_string(),
            vec![reg("/usr/lib/libboost_system.so.1.90.0")],
        );
        lua_packages.insert(
            "thread".to_string(),
            vec![reg("/usr/lib/libboost_thread.so.1.90.0")],
        );

        let moved = reclassify_lua_packages(&mut sp, lua_packages);

        assert_eq!(moved, Some(2));
        assert_eq!(sp["lib"].len(), 1);
        assert_eq!(sp["lib"][0].path(), "/usr/lib/libunrelated.so.1");
        assert_eq!(sp["system"][0].path(), "/usr/lib/libboost_system.so.1.90.0");
        assert_eq!(sp["thread"][0].path(), "/usr/lib/libboost_thread.so.1.90.0");
    }

    #[test]
    fn reclassify_lua_packages_drops_a_bucket_left_empty() {
        let mut sp = BTreeMap::new();
        sp.insert("lib".to_string(), vec![reg("/usr/lib/libboost_system.so")]);
        let mut lua_packages = BTreeMap::new();
        lua_packages.insert("system".to_string(), vec![reg("/usr/lib/libboost_system.so")]);

        reclassify_lua_packages(&mut sp, lua_packages);

        assert!(!sp.contains_key("lib"));
        assert_eq!(sp["system"].len(), 1);
    }

    #[test]
    fn reclassify_lua_packages_without_claims_touches_nothing() {
        let mut sp = BTreeMap::new();
        sp.insert("lib".to_string(), vec![reg("/usr/lib/libx.so.1")]);
        sp.insert("empty".to_string(), Vec::new());
        let before = sp.clone();
        assert_eq!(reclassify_lua_packages(&mut sp, BTreeMap::new()), None);
        assert_eq!(sp, before);
    }

    #[test]
    fn only_the_skeleton_package_is_exempt_from_prune() {
        let tree = || {
            let mut sp = BTreeMap::new();
            sp.insert("data".to_string(), vec![reg("/usr/share/info/dir"), reg("/usr/share/info/tar.info")]);
            sp
        };
        let mut skeleton = tree();
        assert!(prune_unless_skeleton(SKELETON_PACKAGE, &mut skeleton, &[]).is_empty());
        assert_eq!(skeleton, tree());
        let mut other = tree();
        assert_eq!(prune_unless_skeleton("tar", &mut other, &[]), vec!["/usr/share/info/dir"]);
        assert_eq!(other["data"], vec![reg("/usr/share/info/tar.info")]);
    }

    fn write_file(staging: &std::path::Path, install: &str, bytes: &[u8]) {
        let on_disk = staging.join(install.trim_start_matches('/'));
        std::fs::create_dir_all(on_disk.parent().unwrap()).unwrap();
        std::fs::write(&on_disk, bytes).unwrap();
    }

    #[test]
    fn arch_objects_routed_by_content_not_build_id() {
        // gcc's private tree: build-id-less crt object, build-id-less plugin
        // soname, an a.out-looking blob, and a plain header -- all nested too
        // deep for the shallow name rules. The content backstop keeps every
        // arch object out of `data`; a.out is not one (docs/design/arch.md).
        let staging = tempfile::tempdir().unwrap();
        let g = "/usr/lib64/gcc/x86_64-pc-linux-gnu/15.2.0";
        let crt = format!("{g}/crtbegin.o");
        let plugin = format!("{g}/plugin/libcc1plugin.so.0.0.0");
        let aout = format!("{g}/legacy.bin");
        let header = format!("{g}/include/stddef.h");
        write_file(staging.path(), &crt, b"\x7fELF\x01\x01\x01\x00");
        write_file(staging.path(), &plugin, b"\x7fELF\x02\x01\x01\x00");
        write_file(staging.path(), &aout, &[0x0b, 0x01, 0x00, 0x00]); // a.out ZMAGIC
        write_file(staging.path(), &header, b"#define NULL ((void*)0)\n");

        let outputs = vec![(
            "probe".to_string(),
            BuildOutput {
                staging: staging.path().to_path_buf(),
                files: vec![reg(&crt), reg(&plugin), reg(&aout), reg(&header)],
                log: Vec::new(),
                env_hash: EnvHash([0u8; 32]),
            },
        )];
        let overrides = autobuilder_classify::ClassifyOverrides::default();
        let buckets = classify_outputs(&outputs, &overrides).unwrap();

        let bucket_of = |path: &str| -> Option<String> {
            buckets
                .iter()
                .find(|(_, v)| v.iter().any(|f| f.path() == path))
                .map(|(k, _)| k.clone())
        };
        assert_eq!(bucket_of(&crt).as_deref(), Some("dev"));
        assert_eq!(bucket_of(&plugin).as_deref(), Some("lib"));
        assert_eq!(bucket_of(&aout).as_deref(), Some("data"));
        assert_eq!(bucket_of(&header).as_deref(), Some("data"));
    }

    #[test]
    fn arch_object_sniff_never_follows_a_staging_symlink_to_the_host() {
        let staging = tempfile::tempdir().unwrap();
        let host = tempfile::tempdir().unwrap();
        std::fs::write(host.path().join("blob"), b"\x7fELF\x02\x01\x01\x00").unwrap();
        std::fs::create_dir_all(staging.path().join("usr/share")).unwrap();
        std::os::unix::fs::symlink(host.path(), staging.path().join("usr/share/foo")).unwrap();
        let outputs = vec![(
            "probe".to_string(),
            BuildOutput {
                staging: staging.path().to_path_buf(),
                files: vec![reg("/usr/share/foo/blob")],
                log: Vec::new(),
                env_hash: EnvHash([0u8; 32]),
            },
        )];
        let (_, arch_objects) = merge_output_files(&outputs, &ArchNeutral::default());
        assert!(arch_objects.is_empty());
    }

    /// A firmware tree staged with no recipe overrides at all: the default
    /// arch-neutral glob has to keep the ELF blob out of the arch-object
    /// set, or the `/usr/lib*/** [elf]` net splits one firmware tree in two
    /// by file format.
    #[test]
    fn default_arch_neutral_keeps_firmware_elf_in_data() {
        let staging = tempfile::tempdir().unwrap();
        let hexagon = "/usr/lib/firmware/qcom/sm8550/adsp.mbn";
        let blob = "/usr/lib/firmware/ath11k/board-2.bin";
        write_file(staging.path(), hexagon, b"\x7fELF\x01\x01\x01\x00");
        write_file(staging.path(), blob, b"QCOM-board\x00");

        let outputs = vec![(
            "probe".to_string(),
            BuildOutput {
                staging: staging.path().to_path_buf(),
                files: vec![reg(hexagon), reg(blob)],
                log: Vec::new(),
                env_hash: EnvHash([0u8; 32]),
            },
        )];
        let overrides = ClassifyOverrides::default();
        let buckets = classify_outputs(&outputs, &overrides).unwrap();

        assert_eq!(buckets.keys().collect::<Vec<_>>(), vec!["data"]);
        assert_eq!(buckets["data"].len(), 2);
        assert_eq!(
            crate::arch_detect::subpackage_arch(
                &buckets["data"],
                staging.path(),
                "x86_64",
                &arch_neutral_for(&overrides),
                &arch_specific_for(&overrides),
            ),
            "noarch"
        );
    }

    /// The gettext case: one prebuilt PE the tarball ships as an autoconf
    /// probe helper, sitting in an otherwise byte-identical doc tree.
    #[test]
    fn recipe_arch_neutral_keeps_a_sample_binary_from_stamping_doc() {
        let staging = tempfile::tempdir().unwrap();
        let sample = "/usr/share/doc/gettext/examples/build-aux/csharpexec-test.exe";
        let readme = "/usr/share/doc/gettext/examples/README";
        let mut pe = vec![0u8; 0x44];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        write_file(staging.path(), sample, &pe);
        write_file(staging.path(), readme, b"examples\n");

        let files = vec![reg(sample), reg(readme)];
        let plain = ClassifyOverrides::default();
        assert_eq!(
            crate::arch_detect::subpackage_arch(
                &files,
                staging.path(),
                "x86_64",
                &arch_neutral_for(&plain),
                &arch_specific_for(&plain),
            ),
            "x86_64"
        );

        let declared = ClassifyOverrides {
            arch_neutral: vec![autobuilder_classify::Pattern::compile(sample)],
            ..Default::default()
        };
        assert_eq!(
            crate::arch_detect::subpackage_arch(
                &files,
                staging.path(),
                "x86_64",
                &arch_neutral_for(&declared),
                &arch_specific_for(&declared),
            ),
            "noarch"
        );
    }

    #[test]
    fn recipe_arch_neutral_pattern_matching_nothing_fails_loudly() {
        let outputs = vec![output(vec![reg("/usr/share/doc/foo/README")])];
        let overrides = ClassifyOverrides {
            arch_neutral: vec![autobuilder_classify::Pattern::compile(
                "/usr/share/doc/foo/typo.exe",
            )],
            ..Default::default()
        };
        assert!(matches!(
            classify_outputs(&outputs, &overrides),
            Err(Error::ArchNeutralUnmatched { ref pattern })
                if pattern == "usr/share/doc/foo/typo.exe"
        ));
    }

    #[test]
    fn recipe_arch_specific_pattern_matching_nothing_fails_loudly() {
        // Same policy as arch_neutral, and it matters more here: a typo
        // that silently does nothing ships a kernel from a noarch slot,
        // which nothing downstream flags.
        let outputs = vec![output(vec![reg("/usr/lib/kernels/7.1.5-stable.erofs")])];
        let overrides = ClassifyOverrides {
            arch_specific: vec![autobuilder_classify::Pattern::compile(
                "/usr/lib/kernel/*.erofs",
            )],
            ..Default::default()
        };
        assert!(matches!(
            classify_outputs(&outputs, &overrides),
            Err(Error::ArchSpecificUnmatched { ref pattern })
                if pattern == "usr/lib/kernel/*.erofs"
        ));
    }

    #[test]
    fn recipe_arch_specific_does_not_reroute_what_it_binds() {
        // The whole point of the asymmetry with arch_neutral: declaring a
        // file arch-binding must not put it in front of the `[elf]` rules
        // and pull it into `lib`. It routes by path, exactly as before.
        let outputs = vec![output(vec![reg("/usr/lib/kernels/7.1.5-stable.erofs")])];
        let declared = ClassifyOverrides {
            arch_specific: vec![autobuilder_classify::Pattern::compile(
                "/usr/lib/kernels/*.erofs",
            )],
            ..Default::default()
        };
        let with = classify_outputs(&outputs, &declared).unwrap();
        let without = classify_outputs(&outputs, &ClassifyOverrides::default()).unwrap();
        assert_eq!(
            with.keys().collect::<Vec<_>>(),
            without.keys().collect::<Vec<_>>(),
            "arch_specific changed routing; it must only feed arch detection"
        );
    }

    /// The defaults are inert in the overwhelming majority of packages, so
    /// only a recipe's own patterns are held to the must-match rule.
    #[test]
    fn default_arch_neutral_matching_nothing_is_not_an_error() {
        let outputs = vec![output(vec![reg("/usr/share/doc/foo/README")])];
        let overrides = ClassifyOverrides::default();
        assert!(classify_outputs(&outputs, &overrides).is_ok());
    }

    #[test]
    fn ghost_filter_does_not_swallow_directory_entries_in_ghosted_trees() {
        // /usr/share/info itself (the directory) is not in the ghost list;
        // only the specific generated `dir` file is. The directory entry
        // must still be packaged so the trigger has a place to write `dir`.
        let outputs = vec![output(vec![
            dir("/usr/share/info"),
            reg("/usr/share/info/dir"),
        ])];
        let overrides = autobuilder_classify::ClassifyOverrides::default();
        let buckets = classify_outputs(&outputs, &overrides).unwrap();

        let all_paths: Vec<&str> = buckets
            .values()
            .flat_map(|v| v.iter().map(|f| f.path()))
            .collect();
        assert!(all_paths.contains(&"/usr/share/info"));
        assert!(!all_paths.contains(&"/usr/share/info/dir"));
    }
}

#[cfg(test)]
mod check_install_nonempty_tests {
    use super::*;
    use pkg_build::EnvHash;
    use pkg_format::{DirectoryEntry, RegularFile, SymlinkEntry};

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.into(),
            mode: 0o644,
            sha256: "0".repeat(64),
            size: 0,
            uid: 0,
            gid: 0,
            build_id: None,
        })
    }

    fn dir(path: &str) -> FileEntry {
        FileEntry::Directory(DirectoryEntry {
            path: path.into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        })
    }

    fn sym(path: &str, target: &str) -> FileEntry {
        FileEntry::Symlink(SymlinkEntry {
            path: path.into(),
            target: target.into(),
            uid: 0,
            gid: 0,
        })
    }

    fn out(name: &str, files: Vec<FileEntry>) -> (String, BuildOutput) {
        (
            name.to_string(),
            BuildOutput {
                staging: std::path::PathBuf::from("/dev/null"),
                files,
                log: Vec::new(),
                env_hash: EnvHash([0u8; 32]),
            },
        )
    }

    #[test]
    fn no_probes_applied_is_empty_install() {
        // outputs.is_empty() means no build-system probe matched
        // the source tree. For a recipe we were asked to build,
        // that is a failure: nothing got installed, so the only
        // thing a manifest could carry is auto-injected licenses.
        // The empty `probes` vec tells the reader no probe ran.
        let err = check_install_nonempty(&[]).unwrap_err();
        match err {
            Error::EmptyInstall { probes } => assert!(probes.is_empty()),
            other => panic!("expected EmptyInstall, got {other:?}"),
        }
    }

    #[test]
    fn directories_only_is_empty_install() {
        // A make install that only ran `install -d /usr` and
        // installed nothing under it. This is the bug we exist
        // to catch: without this check the pkg-licenses pass
        // would later make the package look populated.
        let outputs = vec![out("make", vec![dir("/usr"), dir("/usr/share")])];
        let err = check_install_nonempty(&outputs).unwrap_err();
        match err {
            Error::EmptyInstall { probes } => assert_eq!(probes, vec!["make".to_string()]),
            other => panic!("expected EmptyInstall, got {other:?}"),
        }
    }

    #[test]
    fn single_regular_file_passes() {
        let outputs = vec![out("make", vec![dir("/usr/bin"), reg("/usr/bin/hello")])];
        check_install_nonempty(&outputs).unwrap();
    }

    #[test]
    fn symlink_alone_passes() {
        // A package whose only artifact is a symlink (e.g. an
        // alternatives-style compat shim) is still a real package.
        let outputs = vec![out("make", vec![sym("/usr/bin/awk", "gawk")])];
        check_install_nonempty(&outputs).unwrap();
    }

    #[test]
    fn empty_across_multiple_probes_is_empty_install() {
        // Two probes both produced only directory entries.
        // The aggregate decides; per-probe emptiness doesn't.
        let outputs = vec![
            out("cargo", vec![dir("/usr")]),
            out("make", vec![dir("/usr/share")]),
        ];
        let err = check_install_nonempty(&outputs).unwrap_err();
        match err {
            Error::EmptyInstall { probes } => {
                assert_eq!(probes, vec!["cargo".to_string(), "make".to_string()]);
            }
            other => panic!("expected EmptyInstall, got {other:?}"),
        }
    }

    #[test]
    fn nonempty_in_one_probe_is_enough() {
        // One probe installs nothing, another installs a file --
        // the aggregate is non-empty so the build proceeds.
        let outputs = vec![
            out("cargo", vec![dir("/usr")]),
            out("make", vec![reg("/usr/bin/hello")]),
        ];
        check_install_nonempty(&outputs).unwrap();
    }
}

#[cfg(test)]
mod soname_autodep_tests {
    use super::*;
    use pkg_format::{RegularFile, SymlinkEntry};

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            ..Default::default()
        })
    }

    fn place(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    /// Create a symlink on disk under `root` and return the matching
    /// manifest `FileEntry`. `link_rel` is tree-relative (no leading slash);
    /// `target` is the raw link body (relative or absolute).
    fn symlink(root: &Path, link_rel: &str, target: &str) -> FileEntry {
        let p = root.join(link_rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, &p).unwrap();
        FileEntry::Symlink(SymlinkEntry {
            path: format!("/{link_rel}"),
            target: target.to_string(),
            ..Default::default()
        })
    }

    /// Bare on-disk symlink with no manifest entry -- an intermediate hop in
    /// a chain that lives in another subpackage's file list.
    fn place_symlink(root: &Path, link_rel: &str, target: &str) {
        let p = root.join(link_rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, &p).unwrap();
    }

    fn lib(soname: &str, needed: &[&str]) -> Vec<u8> {
        elf_read::fixtures::build_elf64(Some(soname), needed)
    }

    /// A provides-only manifest carrying one soname provide with `abi`.
    fn provider_with_abi(name: &str, soname: &str, abi: Option<&str>) -> Manifest {
        let mut provides = BTreeMap::new();
        provides.insert(
            Capability::soname(soname),
            ProvideAttrs {
                abi: abi.map(str::to_string),
            },
        );
        Manifest {
            meta: Meta::default(),
            package: PackageHeader {
                name: name.to_string(),
                subpkg: "lib".to_string(),
                version: "1.61".to_string(),
                release: 1,
                arch: "x86_64".to_string(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".to_string(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps {
                requires: BTreeMap::new(),
                provides,
                conflicts: BTreeMap::new(),
            },
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "MIT".to_string(),
                files: vec![],
            },
            files: vec![],
            signature: placeholder_signature(),
        }
    }

    #[test]
    fn dev_so_symlink_requires_target_soname() {
        // The core edge: a dev-only file list (just the unversioned `.so`)
        // requires the soname of the object it points at, which `lib` owns.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/lib64/libfoo.so.1.2.3", &lib("libfoo.so.1", &["libc.so.6"]));
        place_symlink(root, "usr/lib64/libfoo.so.1", "libfoo.so.1.2.3");
        let dev = vec![symlink(root, "usr/lib64/libfoo.so", "libfoo.so.1.2.3")];

        let (provided, needed) = scan_sonames(&dev, root, &build_path_index_on_disk(root));
        assert!(provided.is_empty(), "a symlink provides nothing");
        // The target's own DT_NEEDED (libc) is lib's concern, not dev's.
        assert_eq!(needed.into_iter().collect::<Vec<_>>(), vec!["libfoo.so.1"]);
    }

    #[test]
    fn soname_with_no_shipped_path_is_not_provided() {
        // rr's librrpage.so carries DT_SONAME linux-vdso.so.1; krb5 ships
        // otp.so carrying otp.so.0. Nothing can load either by that name.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/lib/rr/librrpage.so", &lib("linux-vdso.so.1", &[]));
        place(root, "usr/lib/krb5/plugins/preauth/otp.so", &lib("otp.so.0", &["libc.so.6"]));
        let files = vec![reg("/usr/lib/rr/librrpage.so"), reg("/usr/lib/krb5/plugins/preauth/otp.so")];

        let (provided, needed) = scan_sonames(&files, root, &build_path_index_on_disk(root));
        assert!(provided.is_empty(), "{provided:?}");
        assert!(needed.contains("libc.so.6"), "DT_NEEDED is unaffected: {needed:?}");
    }

    #[test]
    fn soname_with_a_slash_is_not_provided() {
        // samba's Python modules carry DT_SONAME "samba/_glue.cpython-...so".
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let rel = "usr/lib/python3.15/site-packages/samba/_glue.so";
        place(root, rel, &lib("samba/_glue.so", &[]));

        let (provided, _) = scan_sonames(&[reg(&format!("/{rel}"))], root, &build_path_index_on_disk(root));
        assert!(provided.is_empty(), "{provided:?}");
    }

    #[test]
    fn dev_symlink_to_an_unshipped_soname_requires_nothing() {
        // lvm2: dev's libdevmapper-event-lvm2mirror.so points at a plugin whose
        // DT_SONAME (.so.2.03) is never shipped. Dropping only lib's provide
        // would leave dev requiring a soname nothing satisfies.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(
            root,
            "usr/lib/device-mapper/libdevmapper-event-lvm2mirror.so",
            &lib("libdevmapper-event-lvm2mirror.so.2.03", &[]),
        );
        let dev = vec![symlink(
            root,
            "usr/lib/libdevmapper-event-lvm2mirror.so",
            "device-mapper/libdevmapper-event-lvm2mirror.so",
        )];

        let (provided, needed) = scan_sonames(&dev, root, &build_path_index_on_disk(root));
        assert!(provided.is_empty());
        assert!(needed.is_empty(), "{needed:?}");
    }

    #[test]
    fn soname_path_must_resolve_to_the_object_itself() {
        // A file merely named like the soname, but a different object, does
        // not make the soname loadable as this object.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/lib/libfoo.so.1.2.3", &lib("libfoo.so.1", &[]));
        place(root, "usr/lib/libfoo.so.1", &lib("libother.so.7", &[]));

        let (provided, _) =
            scan_sonames(&[reg("/usr/lib/libfoo.so.1.2.3")], root, &build_path_index_on_disk(root));
        assert!(!provided.contains("libfoo.so.1"), "{provided:?}");
    }

    #[test]
    fn soname_link_in_a_sibling_subpackage_still_counts() {
        // The soname link may ship in another subpackage (mutter's
        // /usr/lib/mutter-51 links land in data); the build is what counts.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/lib/mutter-51/libmutter-mtk-51.so.0.0.0", &lib("libmutter-mtk-51.so.0", &[]));
        place_symlink(root, "usr/lib/mutter-51/libmutter-mtk-51.so.0", "libmutter-mtk-51.so.0.0.0");
        let lib_files = vec![reg("/usr/lib/mutter-51/libmutter-mtk-51.so.0.0.0")];

        let (provided, _) = scan_sonames(&lib_files, root, &build_path_index_on_disk(root));
        assert!(provided.contains("libmutter-mtk-51.so.0"), "{provided:?}");
    }

    #[test]
    fn build_path_index_keys_files_and_links_by_basename() {
        let files = vec![
            FileEntry::Regular(RegularFile { path: "/usr/lib/libfoo.so.1.2.3".into(), ..Default::default() }),
            FileEntry::Symlink(SymlinkEntry {
                path: "/usr/lib/libfoo.so.1".into(),
                target: "libfoo.so.1.2.3".into(),
                ..Default::default()
            }),
        ];
        let index = build_path_index([&files]);
        assert_eq!(index.get("libfoo.so.1"), Some(&vec!["/usr/lib/libfoo.so.1".to_string()]));
        assert_eq!(index.len(), 2);
    }

    #[test]
    fn sonameless_shared_object_provides_its_basename() {
        // The expect/sqlite case: a shared object with no DT_SONAME. The
        // linker records the filename in a consumer's DT_NEEDED, so the
        // object must provide that filename or the edge is unsatisfiable in
        // the closure even though ld.so resolves it by path at runtime.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let rel = "usr/lib/expect5.45.4/libexpect5.45.4.so";
        place(root, rel, &elf_read::fixtures::build_elf64(None, &["libc.so.6"]));

        let (provided, needed) = scan_sonames(&[reg(&format!("/{rel}"))], root, &build_path_index_on_disk(root));
        assert!(
            provided.contains("libexpect5.45.4.so"),
            "sonameless .so must self-provide its basename: {provided:?}"
        );
        assert!(needed.contains("libc.so.6"), "{needed:?}");
    }

    #[test]
    fn sonameless_non_so_binary_does_not_self_provide() {
        // A PIE executable is also ET_DYN and sonameless; the `.so` gate
        // keeps it from providing a bogus `soname:expect` capability.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/bin/expect", &elf_read::fixtures::build_elf64(None, &["libtcl8.6.so"]));

        let (provided, needed) = scan_sonames(&[reg("/usr/bin/expect")], root, &build_path_index_on_disk(root));
        assert!(provided.is_empty(), "a sonameless non-.so binary must not self-provide: {provided:?}");
        assert!(needed.contains("libtcl8.6.so"), "{needed:?}");
    }

    #[test]
    fn is_shared_object_basename_matches_so_names_only() {
        assert!(is_shared_object_basename("libexpect5.45.4.so"));
        assert!(is_shared_object_basename("libc.so.6"));
        assert!(is_shared_object_basename("libfoo.so.1.2.3"));
        assert!(is_shared_object_basename("ld-linux-x86-64.so.2"));
        assert!(!is_shared_object_basename("expect"));
        assert!(!is_shared_object_basename("foo.solder"));
        // Separated debug companions must NOT self-provide: the version tail
        // after `.so` has to be numeric, and `debug` is not.
        assert!(!is_shared_object_basename("libtcl8.6.so.debug"));
        assert!(!is_shared_object_basename("libfoo.so.1.2.3.debug"));
    }

    #[test]
    fn debug_companion_does_not_self_provide() {
        // A .debug file is ELF and sonameless; the numeric-tail gate keeps
        // the debug subpackage from providing soname:lib....so.debug.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let rel = "usr/lib/debug/usr/lib/libtcl8.6.so.debug";
        place(root, rel, &elf_read::fixtures::build_elf64(None, &[]));
        let (provided, _needed) = scan_sonames(&[reg(&format!("/{rel}"))], root, &build_path_index_on_disk(root));
        assert!(provided.is_empty(), "debug companion must not self-provide: {provided:?}");
    }

    #[test]
    fn dev_symlink_chain_resolves_to_real_object() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/lib64/libfoo.so.1.2.3", &lib("libfoo.so.1", &[]));
        place_symlink(root, "usr/lib64/libfoo.so.1", "libfoo.so.1.2.3");
        let dev = vec![symlink(root, "usr/lib64/libfoo.so", "libfoo.so.1")];

        let (_provided, needed) = scan_sonames(&dev, root, &build_path_index_on_disk(root));
        assert!(needed.contains("libfoo.so.1"));
    }

    #[test]
    fn absolute_target_roots_at_merged_tree_not_host() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/lib64/libfoo.so.1.2.3", &lib("libfoo.so.1", &[]));
        place_symlink(root, "usr/lib64/libfoo.so.1", "libfoo.so.1.2.3");
        let dev = vec![symlink(root, "usr/lib64/libfoo.so", "/usr/lib64/libfoo.so.1.2.3")];

        let (_provided, needed) = scan_sonames(&dev, root, &build_path_index_on_disk(root));
        assert!(needed.contains("libfoo.so.1"));
    }

    #[test]
    fn lib_versioned_symlink_self_elides() {
        // lib ships the real object plus its `.so.1 -> .so.1.2.3` compat
        // link. The link resolves to lib's own soname, so the emit rule
        // (needed - provided) drops it; the foreign libc need survives.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/lib64/libfoo.so.1.2.3", &lib("libfoo.so.1", &["libc.so.6"]));
        let lib = vec![
            reg("/usr/lib64/libfoo.so.1.2.3"),
            symlink(root, "usr/lib64/libfoo.so.1", "libfoo.so.1.2.3"),
        ];

        let (provided, needed) = scan_sonames(&lib, root, &build_path_index_on_disk(root));
        let requires: Vec<&String> = needed.iter().filter(|s| !provided.contains(*s)).collect();
        assert!(provided.contains("libfoo.so.1"));
        assert_eq!(requires, vec![&"libc.so.6".to_string()]);
    }

    #[test]
    fn dangling_symlink_contributes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let dev = vec![symlink(root, "usr/lib64/libbar.so", "libbar.so.9")];
        let (provided, needed) = scan_sonames(&dev, root, &build_path_index_on_disk(root));
        assert!(provided.is_empty());
        assert!(needed.is_empty());
    }

    #[test]
    fn symlink_to_object_without_soname_contributes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/bin/tool", &elf_read::fixtures::build_elf64(None, &["libc.so.6"]));
        let files = vec![symlink(root, "usr/bin/tool-link", "tool")];
        let (_provided, needed) = scan_sonames(&files, root, &build_path_index_on_disk(root));
        assert!(needed.is_empty());
    }

    #[test]
    fn escaping_target_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let files = vec![symlink(root, "usr/lib64/x.so", "../../../../etc/hostname")];
        let (_provided, needed) = scan_sonames(&files, root, &build_path_index_on_disk(root));
        assert!(needed.is_empty());
    }

    #[test]
    fn symlink_cycle_terminates() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place_symlink(root, "usr/lib64/a.so", "b.so");
        let files = vec![symlink(root, "usr/lib64/b.so", "a.so")];
        let (_provided, needed) = scan_sonames(&files, root, &build_path_index_on_disk(root));
        assert!(needed.is_empty());
    }

    #[test]
    fn intermediate_absolute_dir_link_resolves_inside_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "opt/real/libz.so.1", &lib("libz.so.1", &[]));
        place_symlink(root, "usr/lib/foo", "/opt/real");
        let got = resolve_in_root(root, "/usr/lib/foo/libz.so.1").unwrap();
        assert_eq!(got, root.join("opt/real/libz.so.1"));
        let files = vec![reg("/usr/lib/foo/libz.so.1")];
        let (provided, _needed) = scan_sonames(&files, root, &build_path_index_on_disk(root));
        assert!(provided.contains("libz.so.1"));
    }

    #[test]
    fn dot_dot_clamps_at_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "etc/hostname", b"in-root");
        place_symlink(root, "usr/lib64/x.so", "../../../../../etc/hostname");
        assert_eq!(
            resolve_in_root(root, "/usr/lib64/x.so").unwrap(),
            root.join("etc/hostname")
        );
        assert_eq!(resolve_in_root(root, "/../../etc/hostname").unwrap(), root.join("etc/hostname"));
        assert_eq!(resolve_in_root(root, "/").unwrap(), root.to_path_buf());
    }

    #[test]
    fn dot_dot_after_a_dir_link_walks_the_target() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "a/b/f", b"x");
        place(root, "a/g", b"y");
        place_symlink(root, "l", "a/b");
        assert_eq!(resolve_in_root(root, "l/../g").unwrap(), root.join("a/g"));
        assert_eq!(resolve_in_root(root, "./l/./f").unwrap(), root.join("a/b/f"));
    }

    #[test]
    fn symlink_loop_hits_the_hop_limit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place_symlink(root, "usr/lib/a", "b");
        place_symlink(root, "usr/lib/b", "a");
        assert_eq!(resolve_in_root(root, "usr/lib/a"), None);
        place_symlink(root, "d", "d/x");
        assert_eq!(resolve_in_root(root, "d"), None);
    }

    #[test]
    fn hop_limit_is_inclusive() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "f", b"x");
        let chain = |n: usize| {
            for i in 0..n {
                let next = if i + 1 == n { "f".to_string() } else { format!("l{}", i + 1) };
                let _ = std::fs::remove_file(root.join(format!("l{i}")));
                place_symlink(root, &format!("l{i}"), &next);
            }
        };
        chain(MAX_SYMLINK_HOPS);
        assert_eq!(resolve_in_root(root, "l0").unwrap(), root.join("f"));
        chain(MAX_SYMLINK_HOPS + 1);
        assert_eq!(resolve_in_root(root, "l0"), None);
    }

    #[test]
    fn host_file_behind_an_absolute_link_is_never_opened() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let outside = tempfile::tempdir().unwrap();
        place(outside.path(), "libhost.so.7", &lib("libhost.so.7", &["libleak.so.1"]));
        let host = outside.path().to_str().unwrap();
        let files = vec![
            symlink(root, "usr/lib/foo", "/etc/passwd"),
            symlink(root, "usr/lib/bar.so", &format!("{host}/libhost.so.7")),
            reg("/usr/lib/hostdir/libhost.so.7"),
        ];
        place_symlink(root, "usr/lib/hostdir", host);
        assert_eq!(resolve_in_root(root, "/usr/lib/foo"), None);
        assert!(!root.join("etc/passwd").exists());
        assert_eq!(resolve_in_root(root, "/usr/lib/hostdir/libhost.so.7"), None);
        let (provided, needed) = scan_sonames(&files, root, &build_path_index_on_disk(root));
        assert!(provided.is_empty(), "{provided:?}");
        assert!(needed.is_empty(), "{needed:?}");
    }

    #[test]
    fn file_used_as_a_directory_does_not_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/lib/plain", b"x");
        assert_eq!(resolve_in_root(root, "usr/lib/plain/child"), None);
        assert_eq!(resolve_in_root(root, "usr/lib/plain/."), None);
        assert_eq!(resolve_in_root(root, "usr/lib/plain"), Some(root.join("usr/lib/plain")));
    }

    #[test]
    fn scan_sonames_reads_provides_and_needs_from_elf_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(
            root,
            "usr/lib64/libfoo.so.1",
            &elf_read::fixtures::build_elf64(Some("libfoo.so.1"), &["libc.so.6"]),
        );
        // non-ELF file contributes nothing
        place(root, "usr/share/doc/README", b"hello\n");
        let files = vec![reg("/usr/lib64/libfoo.so.1"), reg("/usr/share/doc/README")];

        let (provided, needed) = scan_sonames(&files, root, &build_path_index_on_disk(root));
        assert_eq!(provided.iter().cloned().collect::<Vec<_>>(), vec!["libfoo.so.1"]);
        assert_eq!(needed.iter().cloned().collect::<Vec<_>>(), vec!["libc.so.6"]);
    }

    #[test]
    fn emit_excludes_self_provided_soname_from_requires() {
        // A lib whose DT_NEEDED lists its own soname must not end up
        // requiring itself; it must still require the foreign soname.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(
            root,
            "usr/lib64/libfoo.so.1",
            &elf_read::fixtures::build_elf64(Some("libfoo.so.1"), &["libc.so.6", "libfoo.so.1"]),
        );
        let files = vec![reg("/usr/lib64/libfoo.so.1")];
        let (provided, needed) = scan_sonames(&files, root, &build_path_index_on_disk(root));

        // Mirror the emit rule: requires = needed - provided.
        let requires: Vec<&String> = needed.iter().filter(|s| !provided.contains(*s)).collect();
        assert!(provided.contains("libfoo.so.1"));
        assert_eq!(requires, vec![&"libc.so.6".to_string()]);
    }

    #[test]
    fn abi_token_from_versioned_realname() {
        // lib ships the real object libgpg-error.so.0.42.1 (DT_SONAME
        // libgpg-error.so.0); the token is the suffix beyond the soname.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(
            root,
            "usr/lib64/libgpg-error.so.0.42.1",
            &lib("libgpg-error.so.0", &["libc.so.6"]),
        );
        let files = vec![reg("/usr/lib64/libgpg-error.so.0.42.1")];
        assert_eq!(
            realname_for_soname("libgpg-error.so.0", &files, root).as_deref(),
            Some("libgpg-error.so.0.42.1")
        );
        assert_eq!(
            abi_token("libgpg-error.so.0", &files, root).as_deref(),
            Some("42.1")
        );
    }

    #[test]
    fn abi_token_none_when_realname_equals_soname() {
        // A library installed at its bare soname carries no interface suffix.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/lib64/libfoo.so.1", &lib("libfoo.so.1", &[]));
        let files = vec![reg("/usr/lib64/libfoo.so.1")];
        assert_eq!(abi_token("libfoo.so.1", &files, root), None);
    }

    #[test]
    fn abi_token_from_symlink_fallback() {
        // No realname-bearing regular file in this list, but a soname symlink
        // points at the versioned realname (sibling-subpackage object on disk).
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/lib64/libfoo.so.1.2.3", &lib("libfoo.so.1", &[]));
        let files = vec![symlink(root, "usr/lib64/libfoo.so.1", "libfoo.so.1.2.3")];
        // Token is the suffix beyond `<soname>.` -- here age.revision.
        assert_eq!(
            abi_token("libfoo.so.1", &files, root).as_deref(),
            Some("2.3")
        );
    }

    #[test]
    fn abi_floor_prefers_closure_manifest_token() {
        // The provider manifest in the closure declares abi 42.1 -> floor 42.1,
        // independent of any on-disk sysroot.
        let provider = provider_with_abi("libgpg-error", "libgpg-error.so.0", Some("42.1"));
        assert_eq!(
            abi_floor_for("libgpg-error.so.0", std::slice::from_ref(&provider), None).as_deref(),
            Some("42.1")
        );
    }

    #[test]
    fn abi_floor_takes_the_provider_that_linked_over_a_floor_copy() {
        // expat 2.8.4 (12.4) from the floor, 2.9.0 (13.0) from the declared
        // dep staged over it: the consumer linked 13.0 and must say so.
        let floor = provider_with_abi("expat", "libexpat.so.1", Some("12.4"));
        let declared = provider_with_abi("expat", "libexpat.so.1", Some("13.0"));
        let both = [floor.clone(), declared.clone()];
        assert_eq!(abi_floor_for("libexpat.so.1", &both, None).as_deref(), Some("13.0"));
        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path();
        place(sysroot, "usr/lib/libexpat.so.1.12.4", &lib("libexpat.so.1", &[]));
        place_symlink(sysroot, "usr/lib/libexpat.so.1", "libexpat.so.1.12.4");
        let reversed = [declared, floor];
        assert_eq!(
            abi_floor_for("libexpat.so.1", &reversed, Some(sysroot)).as_deref(),
            Some("12.4")
        );
    }

    #[test]
    fn abi_floor_sysroot_readlink_fallback() {
        // No closure manifest carries the token; recover it by following the
        // soname symlink in the assembled sysroot to the versioned realname.
        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path();
        place(
            sysroot,
            "usr/lib64/libgpg-error.so.0.42.1",
            &lib("libgpg-error.so.0", &[]),
        );
        place_symlink(sysroot, "usr/lib64/libgpg-error.so.0", "libgpg-error.so.0.42.1");
        assert_eq!(
            abi_floor_for("libgpg-error.so.0", &[], Some(sysroot)).as_deref(),
            Some("42.1")
        );
    }

    #[test]
    fn abi_floor_none_when_unknown() {
        // No closure token and no sysroot -> no floor (exact-soname behaviour).
        assert_eq!(abi_floor_for("libgpg-error.so.0", &[], None), None);
    }

    #[test]
    fn abi_floor_skips_a_tokenless_provider_and_an_unversioned_realname() {
        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path();
        let tokenless = provider_with_abi("libz", "libz.so.1", None);
        place(sysroot, "usr/lib/libz.so.1", &lib("libz.so.1", &[]));
        assert_eq!(abi_floor_for("libz.so.1", std::slice::from_ref(&tokenless), Some(sysroot)), None);
        place(sysroot, "usr/lib64/libz-real.so", &lib("libz.so.1", &[]));
        place_symlink(sysroot, "usr/lib64/libz.so.1", "libz-real.so");
        assert_eq!(abi_floor_for("libz.so.1", &[tokenless], Some(sysroot)), None);
        place(sysroot, "usr/lib/libq.so.2.7", &lib("libq.so.2", &[]));
        place_symlink(sysroot, "usr/lib/libq.so.2", "libq.so.2.7");
        assert_eq!(abi_floor_for("libq.so.2", &[], Some(sysroot)).as_deref(), Some("7"));
    }
}

#[cfg(test)]
mod dlopen_autodep_tests {
    use super::*;
    use elf_read::fixtures::build_elf64_dlopen;
    use pkg_format::RegularFile;

    const NOTE: &str = r#"[
        {"feature":"crypto","priority":"recommended","soname":["libcrypto.so.4","libcrypto.so.3"]},
        {"feature":"tls","priority":"suggested","soname":["libgnutls.so.30"]},
        {"feature":"self","priority":"required","soname":["libown.so.1"]},
        {"feature":"gone","priority":"required","soname":["libgone.so.9"]}
    ]"#;

    fn reg(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            ..Default::default()
        })
    }

    fn place(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn provider(name: &str, soname: &str, abi: Option<&str>) -> Manifest {
        let mut m = Manifest {
            meta: Meta::default(),
            package: PackageHeader {
                name: name.to_string(),
                subpkg: "lib".to_string(),
                version: "1".to_string(),
                release: 1,
                arch: "x86_64".to_string(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".to_string(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "MIT".to_string(),
                files: vec![],
            },
            files: vec![],
            signature: placeholder_signature(),
        };
        m.deps.provides.insert(
            Capability::soname(soname),
            ProvideAttrs {
                abi: abi.map(str::to_string),
            },
        );
        m
    }

    #[test]
    fn scan_collects_hard_groups_and_skips_debug_rustlib_and_non_elf() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let elf = build_elf64_dlopen(&[NOTE, "not json"]);
        place(root, "usr/bin/tool", &elf);
        place(root, "usr/lib/debug/usr/bin/tool.debug", &build_elf64_dlopen(&[r#"[{"soname":["libdbg.so.1"]}]"#]));
        place(root, "usr/lib/rustlib/x/libm.so", &build_elf64_dlopen(&[r#"[{"soname":["librs.so.1"]}]"#]));
        place(root, "usr/share/doc/README", b"hello");
        let files = vec![
            reg("/usr/bin/tool"),
            reg("/usr/lib/debug/usr/bin/tool.debug"),
            reg("/usr/lib/rustlib/x/libm.so"),
            reg("/usr/share/doc/README"),
            reg("/usr/bin/missing"),
        ];
        let groups: Vec<Vec<String>> = scan_dlopen(&files, root).into_iter().collect();
        assert_eq!(
            groups,
            vec![
                vec!["libcrypto.so.4".to_string(), "libcrypto.so.3".to_string()],
                vec!["libgone.so.9".to_string()],
                vec!["libown.so.1".to_string()],
            ]
        );
    }

    #[test]
    fn closure_lookup_reads_manifests_then_sysroot() {
        let dir = tempfile::tempdir().unwrap();
        let sysroot = dir.path();
        place(sysroot, "usr/lib64/libz.so.1", b"");
        let closure = [provider("openssl", "libcrypto.so.3", None)];
        assert!(soname_in_closure("libcrypto.so.3", &closure, None));
        assert!(soname_in_closure("libz.so.1", &[], Some(sysroot)));
        assert!(!soname_in_closure("libz.so.1", &[], None));
        assert!(!soname_in_closure("libcrypto.so.4", &closure, Some(sysroot)));
        std::fs::create_dir_all(sysroot.join("usr/lib64/systemd")).unwrap();
        for name in ["", ".", "..", "systemd"] {
            assert!(!soname_in_closure(name, &[], Some(sysroot)), "{name:?}");
        }
    }

    #[test]
    fn a_group_two_binaries_share_is_scanned_once() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let note = r#"[{"soname":["libz.so.1"]}]"#;
        place(root, "usr/bin/a", &build_elf64_dlopen(&[note]));
        place(root, "usr/bin/b", &build_elf64_dlopen(&[note]));
        let groups: Vec<Vec<String>> =
            scan_dlopen(&[reg("/usr/bin/a"), reg("/usr/bin/b")], root).into_iter().collect();
        assert_eq!(groups, vec![vec!["libz.so.1".to_string()]]);
    }

    #[test]
    fn emit_requires_the_closure_candidate_and_never_suggested_or_self() {
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        place(root, "usr/bin/tool", &build_elf64_dlopen(&[NOTE]));
        place(root, "usr/lib/libown.so.1", &elf_read::fixtures::build_elf64(Some("libown.so.1"), &[]));
        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        let sized = |path: &str| {
            let size = std::fs::metadata(root.join(&path[1..])).unwrap().len();
            FileEntry::Regular(RegularFile {
                path: path.to_string(),
                size,
                ..Default::default()
            })
        };
        subpackages.insert("bin".into(), vec![sized("/usr/bin/tool"), sized("/usr/lib/libown.so.1")]);
        let identity = PackageIdentity {
            name: "tool".into(),
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let closure = [
            provider("openssl", "libcrypto.so.3", Some("3.5")),
            provider("gnutls", "libgnutls.so.30", None),
        ];
        let (manifests, _) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &std::collections::HashMap::new(),
            root,
            &crate::overrides::OverridesToml::default(),
            &BTreeSet::new(),
            "MIT",
            &Meta::default(),
            &closure,
            None,
        )
        .unwrap();
        let sonames: Vec<(String, String)> = manifests[0]
            .deps
            .requires
            .iter()
            .filter(|(c, _)| **c == Capability::soname(c.name.clone()))
            .map(|(c, v)| (c.name.clone(), v.clone()))
            .collect();
        assert_eq!(sonames, vec![("libcrypto.so.3".to_string(), ">=3.5".to_string())]);
    }

    #[test]
    fn emit_requires_a_candidate_only_a_sibling_subpackage_ships() {
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        let note = r#"[{"priority":"required","soname":["libplug.so.2","libplug.so.1"]}]"#;
        place(root, "usr/bin/tool", &build_elf64_dlopen(&[note]));
        place(root, "usr/lib64/libplug.so.1", &elf_read::fixtures::build_elf64(Some("libplug.so.1"), &[]));
        let sized = |path: &str| {
            let size = std::fs::metadata(root.join(&path[1..])).unwrap().len();
            FileEntry::Regular(RegularFile {
                path: path.to_string(),
                size,
                ..Default::default()
            })
        };
        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subpackages.insert("bin".into(), vec![sized("/usr/bin/tool")]);
        subpackages.insert("lib".into(), vec![sized("/usr/lib64/libplug.so.1")]);
        let identity = PackageIdentity {
            name: "tool".into(),
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let (manifests, _) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &std::collections::HashMap::new(),
            root,
            &crate::overrides::OverridesToml::default(),
            &BTreeSet::new(),
            "MIT",
            &Meta::default(),
            &[],
            None,
        )
        .unwrap();
        let soname_requires = |subpkg: &str| -> Vec<(String, String)> {
            manifests
                .iter()
                .find(|m| m.package.subpkg == subpkg)
                .unwrap()
                .deps
                .requires
                .iter()
                .filter(|(c, _)| **c == Capability::soname(c.name.clone()))
                .map(|(c, v)| (c.name.clone(), v.clone()))
                .collect()
        };
        assert_eq!(soname_requires("bin"), vec![("libplug.so.1".to_string(), String::new())]);
        assert!(soname_requires("lib").is_empty());
    }
}

#[cfg(test)]
mod shebang_autodep_tests {
    use super::*;
    use pkg_format::RegularFile;

    fn exec(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            mode: 0o755,
            ..Default::default()
        })
    }

    fn nonexec(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            mode: 0o644,
            ..Default::default()
        })
    }

    fn place(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn v(set: BTreeSet<String>) -> Vec<String> {
        set.into_iter().collect()
    }

    #[test]
    fn absolute_interpreter_becomes_a_path_require() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/bin/aclocal", b"#!/usr/bin/perl\nuse strict;\n");
        let needed = scan_shebangs(&[exec("/usr/bin/aclocal")], root);
        assert_eq!(v(needed), vec!["/usr/bin/perl"]);
    }

    #[test]
    fn env_indirection_emits_env_path_plus_bare_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/bin/tool", b"#!/usr/bin/env python3\n");
        let needed = scan_shebangs(&[exec("/usr/bin/tool")], root);
        assert_eq!(v(needed), vec!["/usr/bin/env", "python3"]);
    }

    #[test]
    fn env_dash_s_skips_flags_to_the_interpreter() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/bin/tool", b"#!/usr/bin/env -S perl -w\n");
        let needed = scan_shebangs(&[exec("/usr/bin/tool")], root);
        assert_eq!(v(needed), vec!["/usr/bin/env", "perl"]);
    }

    #[test]
    fn env_option_values_are_not_mistaken_for_the_interpreter() {
        // `-u NAME` and `-C DIR` take the next token. Reading it as the
        // program mints a capability nothing can provide and loses the
        // real interpreter.
        for line in [
            "/usr/bin/env -S -u FOO python3",
            "/usr/bin/env -S --unset FOO python3",
            "/usr/bin/env -S -C /tmp python3",
            "/usr/bin/env -S -iu FOO python3",
        ] {
            assert_eq!(shebang_requires(line), vec!["/usr/bin/env", "python3"], "{line}");
        }
    }

    #[test]
    fn env_parses_its_arguments_the_way_gnu_env_does() {
        for line in [
            "/usr/bin/env -S - python3",
            "/usr/bin/env -S -i - python3",
            "/usr/bin/env -S -- - python3",
            "/usr/bin/env -S - A=1 python3",
            "/usr/bin/env -S -a name python3",
            "/usr/bin/env -S -ia name python3",
            "/usr/bin/env -S -aname python3",
            "/usr/bin/env -S --argv0 name python3",
            "/usr/bin/env -S --argv0=name python3",
            "/usr/bin/env -S --arg name python3",
            "/usr/bin/env -S --uns FOO python3",
            "/usr/bin/env -S --env0-from FILE python3",
            "/usr/bin/env -S --block-signal python3",
            "/usr/bin/env -S --block-signal=PIPE python3",
            "/usr/bin/env -S --split-string=python3",
        ] {
            assert_eq!(shebang_requires(line), vec!["/usr/bin/env", "python3"], "{line}");
        }
        // Options end at the first non-option: what follows is the command.
        assert_eq!(shebang_requires("/usr/bin/env -S A=1 -x"), vec!["/usr/bin/env", "-x"]);
        // An ambiguous abbreviation is an unknown flag, not a value-taker.
        assert_eq!(shebang_requires("/usr/bin/env -S --d python3"), vec!["/usr/bin/env", "python3"]);
        assert_eq!(shebang_requires("/usr/bin/env -S -"), vec!["/usr/bin/env"]);
    }

    #[test]
    fn env_attached_option_values_leave_the_interpreter_visible() {
        for line in [
            "/usr/bin/env -S -uFOO python3",
            "/usr/bin/env -S --unset=FOO python3",
            "/usr/bin/env -S --chdir=/tmp python3",
            "/usr/bin/env -S -i python3",
            "/usr/bin/env -S -- python3",
        ] {
            assert_eq!(shebang_requires(line), vec!["/usr/bin/env", "python3"], "{line}");
        }
    }

    #[test]
    fn env_assignments_are_consumed_not_required() {
        for line in [
            "/usr/bin/env -S PYTHONPATH=/x python3",
            "/usr/bin/env -S A=1 B=2 python3",
            "/usr/bin/env PERL5LIB=inc perl",
        ] {
            let want = line.rsplit(' ').next().unwrap().to_string();
            assert_eq!(shebang_requires(line), vec!["/usr/bin/env".to_string(), want], "{line}");
        }
    }

    #[test]
    fn env_attached_value_letters_are_not_reread_as_options() {
        for line in ["/usr/bin/env -S -uSOMEVAR python3", "/usr/bin/env -S -CSRC python3"] {
            assert_eq!(shebang_requires(line), vec!["/usr/bin/env", "python3"], "{line}");
        }
    }

    #[test]
    fn env_assignment_names_are_shell_identifiers() {
        assert!(is_env_assignment("_A1=x"));
        assert!(is_env_assignment("A="));
        assert!(!is_env_assignment("=x"));
        assert!(!is_env_assignment("1A=x"));
        assert!(!is_env_assignment("A-B=x"));
        assert!(!is_env_assignment("A"));
    }

    #[test]
    fn env_double_dash_ends_option_parsing() {
        assert_eq!(env_interpreter("-- -x"), Some("-x"));
        assert_eq!(env_interpreter("-i -- -u python3"), Some("-u"));
    }

    #[test]
    fn env_split_string_carries_the_interpreter_in_its_own_token() {
        for line in [
            "/usr/bin/env -Sperl -w",
            "/usr/bin/env --split-string=perl -w",
            "/usr/bin/env -S-uFOO perl",
        ] {
            assert_eq!(shebang_requires(line), vec!["/usr/bin/env", "perl"], "{line}");
        }
    }

    #[test]
    fn env_without_a_program_requires_only_env() {
        for line in ["/usr/bin/env", "/usr/bin/env -i", "/usr/bin/env -S -u FOO"] {
            assert_eq!(shebang_requires(line), vec!["/usr/bin/env"], "{line}");
        }
    }

    #[test]
    fn env_naming_an_absolute_interpreter_canonicalizes_it() {
        assert_eq!(
            shebang_requires("/usr/bin/env -S /bin/perl -w"),
            vec!["/usr/bin/env", "/usr/bin/perl"]
        );
    }

    #[test]
    fn env_with_a_nonsense_program_is_still_recorded() {
        // The kernel's own samples/check-exec/*.inc really do carry
        // `#!/usr/bin/env inc`. Junk in, junk out -- the generator reports
        // what the script names, it does not second-guess it.
        assert_eq!(shebang_requires("/usr/bin/env inc"), vec!["/usr/bin/env", "inc"]);
    }

    #[test]
    fn usrmerge_paths_canonicalize_into_usr() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/bin/wrapper", b"#!/bin/sh\necho hi\n");
        let needed = scan_shebangs(&[exec("/usr/bin/wrapper")], root);
        // /bin/sh and /usr/bin/sh must collapse to one capability.
        assert_eq!(v(needed), vec!["/usr/bin/sh"]);
    }

    #[test]
    fn non_executable_script_contributes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/share/foo/snippet", b"#!/usr/bin/perl\n");
        let needed = scan_shebangs(&[nonexec("/usr/share/foo/snippet")], root);
        assert!(needed.is_empty());
    }

    #[test]
    fn executable_without_shebang_contributes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        place(root, "usr/bin/data", b"not a script\n");
        let needed = scan_shebangs(&[exec("/usr/bin/data")], root);
        assert!(needed.is_empty());
    }

    #[test]
    fn leading_blanks_and_argument_handled_like_the_kernel() {
        // `#!` may be followed by spaces; a single argument follows the
        // interpreter. A plain (non-env) interpreter ignores the arg.
        assert_eq!(shebang_requires("  /usr/bin/awk -f"), vec!["/usr/bin/awk"]);
    }

    #[test]
    fn relative_interpreter_is_not_a_dep() {
        // The kernel only execs an absolute interpreter path.
        assert!(shebang_requires("perl").is_empty());
        assert!(shebang_requires("").is_empty());
    }

    #[test]
    fn shebang_past_binprm_buf_size_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let mut body = vec![b' '; BINPRM_BUF_SIZE];
        body[0] = b'#';
        body[1] = b'!';
        // The `#!` is real but the file's first BINPRM_BUF_SIZE bytes are
        // all blanks -- no interpreter token the kernel would see.
        place(root, "usr/bin/padded", &body);
        let needed = scan_shebangs(&[exec("/usr/bin/padded")], root);
        assert!(needed.is_empty());
    }

    #[test]
    fn interp_requires_skipped_for_documentation_subpackages() {
        // A tcsh example shipped as doc/man/lang/license/source/debug must
        // not mint an interp:/usr/bin/tcsh runtime require.
        for sp in ["doc", "man", "lang/de", "lang/zh_TW", "license", "source", "debug"] {
            assert!(
                !interp_requires_apply(sp),
                "{sp} is documentation/metadata; must not mint interp requires"
            );
        }
    }

    #[test]
    fn interp_requires_kept_for_program_payload_subpackages() {
        for sp in ["bin", "lib", "dev", "data"] {
            assert!(
                interp_requires_apply(sp),
                "{sp} carries executable payload; must mint interp requires"
            );
        }
    }
}

#[cfg(test)]
mod skeleton_prune_tests {
    use super::*;
    use pkg_format::{
        Deps, DirectoryEntry, Drops, License, MultiInstallable, PackageHeader, PayloadRef,
        RegularFile, Signature, SymlinkEntry,
    };

    fn dir(path: &str) -> FileEntry {
        FileEntry::Directory(DirectoryEntry {
            path: path.into(),
            mode: 0o755,
            uid: 0,
            gid: 0,
        })
    }

    fn sym(path: &str, target: &str) -> FileEntry {
        FileEntry::Symlink(SymlinkEntry {
            path: path.into(),
            target: target.into(),
            uid: 0,
            gid: 0,
        })
    }

    fn fs_manifest(files: Vec<FileEntry>) -> Manifest {
        let mut m = closure_manifest("filesystem", &[]);
        m.files = files;
        m
    }

    fn closure_manifest(name: &str, dirs: &[&str]) -> Manifest {
        Manifest {
            meta: Default::default(),
            package: PackageHeader {
                name: name.into(),
                subpkg: "data".into(),
                version: "1".into(),
                release: 1,
                arch: "x86_64".into(),
            },
            payload: PayloadRef {
                algorithm: "tar.zst".into(),
                sha256: "0".repeat(64),
                size: 0,
            },
            deps: Deps::default(),
            multi_installable: MultiInstallable::default(),
            drops: Drops::default(),
            license: License {
                spdx: "NOASSERTION".into(),
                files: Vec::new(),
            },
            files: dirs.iter().map(|d| dir(d)).collect(),
            signature: Signature {
                algorithm: "ed25519".into(),
                public_key: "0".repeat(64),
                value: "0".repeat(128),
            },
        }
    }

    #[test]
    fn is_rustlib_only_flags_libraries_not_tools() {
        let mut lib = closure_manifest("sha2", &[]);
        lib.package.subpkg = "rustlib".into();
        // A rustlib subpkg with no bin -> rustlib-only (needs rust- prefix).
        assert!(is_rustlib_only(&[lib.clone()]));

        // A rustlib alongside a bin (a tool) is exempt.
        let mut bin = closure_manifest("ca-trust", &[]);
        bin.package.subpkg = "bin".into();
        assert!(!is_rustlib_only(&[lib.clone(), bin.clone()]));
        assert!(!is_rustlib_only(&[bin]));

        // No rustlib at all -> not a crate package.
        let mut data = closure_manifest("thing", &[]);
        data.package.subpkg = "data".into();
        assert!(!is_rustlib_only(&[data]));
    }

    #[test]
    fn rust_toolchain_version_reads_the_staged_rust_nvr() {
        // No rust staged -> empty (host-toolchain build).
        assert_eq!(rust_toolchain_version(&[closure_manifest("gcc", &[])]), "");
        // rust staged -> its version-release, the token's epoch ingredient.
        let mut rust = closure_manifest("rust", &[]);
        rust.package.version = "1.96.1".into();
        rust.package.release = 3;
        assert_eq!(rust_toolchain_version(&[rust]), "1.96.1-3");
    }

    #[test]
    fn declared_rustlib_deps_picks_the_declared_line_and_decides_nothing_else() {
        let rustlib = |name: &str, version: &str, provides: &[(&str, &str)]| {
            let mut m = closure_manifest(name, &[]);
            m.package.subpkg = "rustlib".into();
            m.package.version = version.into();
            for (ident, token) in provides {
                m.deps.provides.insert(
                    Capability::rustlib(*ident),
                    ProvideAttrs { abi: Some((*token).into()) },
                );
            }
            m
        };
        let deps = crate::recipe::BuildDeps {
            needed: Vec::new(),
            host_only: vec![
                "rust-nix-0_30".into(),
                "rust".into(),
                "rust-rtnetlink".into(),
                "rust-bitflags".into(),
                "rust-bitflags-1_3".into(),
            ],
        };
        let closure = vec![
            rustlib("rust-nix-0_30", "0.30.1", &[("nix", "b7e0f5c1a2d34e60")]),
            // The 0.29 line is staged, but nothing declares it -- it rides in
            // on rtnetlink's rustlib require.
            rustlib("rust-nix", "0.29.0", &[("nix", "209876a8bc3ae8fe")]),
            // The toolchain stages its own std-build copies of several crates;
            // being several, they name nothing.
            rustlib(
                "rust",
                "1.99.0",
                &[("libc", "f477184450659c12"), ("object", "110445ef6c41ac6e")],
            ),
            // Two declared packages, one ident: contested, so undecided.
            rustlib("rust-bitflags", "2.11.1", &[("bitflags", "aaaa1111aaaa1111")]),
            rustlib("rust-bitflags-1_3", "1.3.2", &[("bitflags", "bbbb2222bbbb2222")]),
        ];
        let got = declared_rustlib_deps(&deps, &closure);
        assert_eq!(
            got.keys().collect::<Vec<_>>(),
            vec!["nix"],
            "only an ident one declared crate package owns: {got:?}"
        );
        assert_eq!(got["nix"].token, "b7e0f5c1a2d34e60");
        assert_eq!(got["nix"].package, "rust-nix-0_30");
        assert_eq!(got["nix"].version, "0.30.1");
        // An undeclared package never constrains, however it was staged.
        assert!(declared_rustlib_deps(&crate::recipe::BuildDeps::default(), &closure).is_empty());
    }

    #[test]
    fn skeleton_dirs_collects_only_filesystem_directories() {
        let closure = vec![
            closure_manifest("filesystem", &["/usr", "/usr/lib64", "/usr/share"]),
            closure_manifest("libmd", &["/usr/lib64/private"]),
        ];
        let set = skeleton_dirs(&closure);
        assert!(set.contains("/usr"));
        assert!(set.contains("/usr/lib64"));
        assert!(set.contains("/usr/share"));
        // A non-skeleton package's own dirs are never treated as skeleton.
        assert!(!set.contains("/usr/lib64/private"));
    }

    #[test]
    fn skeleton_dirs_empty_without_filesystem_in_closure() {
        // No filesystem manifest (its own build, or a closure-less run):
        // nothing is pruned.
        let closure = vec![closure_manifest("libmd", &["/usr/lib64/x"])];
        assert!(skeleton_dirs(&closure).is_empty());
        assert!(skeleton_dirs(&[]).is_empty());
    }

    #[test]
    fn effective_skeleton_exempts_skeleton_package_from_self_prune() {
        // filesystem rebuilds find a prior filesystem in their own
        // closure; effective_skeleton must return empty so the build
        // keeps its own FHS dirs instead of stripping 42 down to a stub.
        let closure = vec![fs_manifest(vec![dir("/usr/local"), dir("/opt"), dir("/etc")])];
        assert!(
            effective_skeleton(SKELETON_PACKAGE, &closure).is_empty(),
            "filesystem must not prune its own skeleton dirs"
        );
        // A normal package still gets the closure's filesystem dirs pruned.
        let other = effective_skeleton("libmd", &closure);
        assert!(other.contains("/usr/local") && other.contains("/opt") && other.contains("/etc"));
    }

    #[test]
    fn skeleton_symlinks_collects_only_filesystem_symlinks() {
        let closure = vec![
            fs_manifest(vec![
                sym("/bin", "usr/bin"),
                sym("/sbin", "usr/sbin"),
                dir("/usr"),
            ]),
            closure_manifest("libmd", &["/usr/lib64/private"]),
        ];
        let set = skeleton_symlinks(&closure);
        assert!(set.contains("/bin"));
        assert!(set.contains("/sbin"));
        // Directory entries are not symlinks.
        assert!(!set.contains("/usr"));
    }

    fn subpkg_with(files: Vec<FileEntry>) -> BTreeMap<String, Vec<FileEntry>> {
        let mut m = BTreeMap::new();
        m.insert("data".to_string(), files);
        m
    }

    #[test]
    fn check_usrmerge_rejects_file_under_merge_symlink() {
        let syms: BTreeSet<String> = ["/bin".to_string(), "/sbin".to_string()].into();
        let subs = subpkg_with(vec![
            FileEntry::Regular(RegularFile {
                path: "/bin/mount".into(),
                ..Default::default()
            }),
            dir("/usr/bin"),
        ]);
        match check_usrmerge("util-linux", &subs, &syms) {
            Err(Error::UsrMergeViolation { package, path, symlink }) => {
                assert_eq!(package, "util-linux");
                assert_eq!(path, "/bin/mount");
                assert_eq!(symlink, "/bin");
            }
            other => panic!("expected UsrMergeViolation, got {other:?}"),
        }
    }

    #[test]
    fn check_usrmerge_rejects_bare_dir_at_merge_point() {
        // util-linux also ships a real `/bin` directory entry, which would
        // shadow the symlink. The exact-match arm catches it.
        let syms: BTreeSet<String> = ["/bin".to_string()].into();
        let subs = subpkg_with(vec![dir("/bin")]);
        assert!(matches!(
            check_usrmerge("util-linux", &subs, &syms),
            Err(Error::UsrMergeViolation { .. })
        ));
    }

    #[test]
    fn check_usrmerge_allows_usr_paths() {
        let syms: BTreeSet<String> = ["/bin".to_string(), "/sbin".to_string()].into();
        let subs = subpkg_with(vec![
            FileEntry::Regular(RegularFile {
                path: "/usr/bin/mount".into(),
                ..Default::default()
            }),
            // A path that merely shares the symlink's name as a prefix
            // component is not under it.
            dir("/usr/sbindir"),
        ]);
        assert!(check_usrmerge("util-linux", &subs, &syms).is_ok());
    }

    #[test]
    fn check_usrmerge_exempts_skeleton_package() {
        // filesystem legitimately declares the symlinks themselves.
        let syms: BTreeSet<String> = ["/bin".to_string()].into();
        let subs = subpkg_with(vec![sym("/bin", "usr/bin")]);
        assert!(check_usrmerge(SKELETON_PACKAGE, &subs, &syms).is_ok());
    }

    #[test]
    fn check_usrmerge_noop_without_skeleton_symlinks() {
        let syms: BTreeSet<String> = BTreeSet::new();
        let subs = subpkg_with(vec![FileEntry::Regular(RegularFile {
            path: "/bin/mount".into(),
            ..Default::default()
        })]);
        assert!(check_usrmerge("util-linux", &subs, &syms).is_ok());
    }

    #[test]
    fn discover_licenses_fails_on_a_missing_or_empty_reference_dir() {
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let missing = src.path().join("no-such-reference");
        let err = discover_licenses(src.path(), Some(&missing), &snap).unwrap_err();
        let Error::LicenseDiscovery { message } = err else {
            panic!("expected LicenseDiscovery, got {err:?}");
        };
        assert!(message.contains("unreadable"), "{message}");
        assert!(message.contains("no-such-reference"), "{message}");

        let empty = tempfile::tempdir().unwrap();
        let err = discover_licenses(src.path(), Some(empty.path()), &snap).unwrap_err();
        let Error::LicenseDiscovery { message } = err else {
            panic!("expected LicenseDiscovery, got {err:?}");
        };
        assert!(message.contains("is empty"), "{message}");

        std::fs::write(
            empty.path().join("CC0-1.0.txt"),
            "Unique reference license body for the discover test.\n",
        )
        .unwrap();
        discover_licenses(src.path(), Some(empty.path()), &snap).unwrap();
    }

    #[test]
    fn emit_prunes_skeleton_dirs_keeps_coowned_and_files() {
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        let lib_rel = "usr/lib64/libbsd.so.0";
        let on_disk = root.join(lib_rel);
        std::fs::create_dir_all(on_disk.parent().unwrap()).unwrap();
        std::fs::write(&on_disk, b"").unwrap();

        let files = vec![
            dir("/usr"),
            dir("/usr/lib"),
            dir("/usr/lib64"),
            dir("/usr/share"),
            // Below the skeleton, filesystem does not declare this -> co-owned, kept.
            dir("/usr/share/licenses"),
            FileEntry::Regular(RegularFile {
                path: format!("/{lib_rel}"),
                ..Default::default()
            }),
        ];
        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subpackages.insert("data".into(), files);

        let identity = PackageIdentity {
            name: "libbsd".into(),
            version: "0.12.2".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let remap = std::collections::HashMap::new();
        let overrides = crate::overrides::OverridesToml::default();
        let skeleton: BTreeSet<String> = ["/usr", "/usr/lib", "/usr/lib64", "/usr/share"]
            .iter()
            .map(|s| s.to_string())
            .collect();

        let (manifests, payloads) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &remap,
            root,
            &overrides,
            &skeleton,
            "BSD-3-Clause",
            &Meta::default(),
            &[],
            None,
        )
        .unwrap();

        let paths: Vec<&str> = manifests[0].files.iter().map(|f| f.path()).collect();
        for skel in ["/usr", "/usr/lib", "/usr/lib64", "/usr/share"] {
            assert!(!paths.contains(&skel), "{skel} should be pruned");
        }
        assert!(paths.contains(&"/usr/share/licenses"));
        assert!(paths.contains(&"/usr/lib64/libbsd.so.0"));
        // Payload is built from the pruned list -- it must round-trip.
        assert_eq!(payloads.len(), 1);
    }

    #[test]
    fn emit_threads_abi_provide_and_require_floor() {
        // lib ships the versioned realname libgpg-error.so.0.42.1 -> provides
        // soname libgpg-error.so.0 at abi 42.1. bin links that soname; the
        // floor is recovered from the assembled sysroot's symlink chain.
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        // Write ELF bytes to disk and return a manifest entry with the
        // matching size+sha256 (the emit payload streamer validates both).
        let place_obj = |rel: &str, bytes: &[u8]| -> FileEntry {
            let on_disk = root.join(rel);
            std::fs::create_dir_all(on_disk.parent().unwrap()).unwrap();
            std::fs::write(&on_disk, bytes).unwrap();
            FileEntry::Regular(RegularFile {
                path: format!("/{rel}"),
                mode: 0o755,
                sha256: format!("{:x}", Sha256::digest(bytes)),
                size: bytes.len() as u64,
                uid: 0,
                gid: 0,
                build_id: None,
            })
        };
        let lib_entry = place_obj(
            "usr/lib64/libgpg-error.so.0.42.1",
            &elf_read::fixtures::build_elf64(Some("libgpg-error.so.0"), &["libc.so.6"]),
        );
        let bin_entry = place_obj(
            "usr/bin/gpg",
            &elf_read::fixtures::build_elf64(None, &["libgpg-error.so.0", "libc.so.6"]),
        );

        std::os::unix::fs::symlink("libgpg-error.so.0.42.1", root.join("usr/lib64/libgpg-error.so.0"))
            .unwrap();
        let soname_link = FileEntry::Symlink(pkg_format::SymlinkEntry {
            path: "/usr/lib64/libgpg-error.so.0".into(),
            target: "libgpg-error.so.0.42.1".into(),
            ..Default::default()
        });

        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subpackages.insert("lib".into(), vec![lib_entry, soname_link]);
        subpackages.insert("bin".into(), vec![bin_entry]);

        // Assembled sysroot the floor falls back to: soname -> realname.
        let sysroot = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(sysroot.path().join("usr/lib64")).unwrap();
        std::fs::write(
            sysroot.path().join("usr/lib64/libgpg-error.so.0.42.1"),
            elf_read::fixtures::build_elf64(Some("libgpg-error.so.0"), &[]),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "libgpg-error.so.0.42.1",
            sysroot.path().join("usr/lib64/libgpg-error.so.0"),
        )
        .unwrap();

        let identity = PackageIdentity {
            name: "gnupg".into(),
            version: "2.5.20".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let remap = std::collections::HashMap::new();
        let overrides = crate::overrides::OverridesToml::default();
        let skeleton: BTreeSet<String> = BTreeSet::new();

        let (manifests, _payloads) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &remap,
            root,
            &overrides,
            &skeleton,
            "GPL-3.0-or-later",
            &Meta::default(),
            &[],
            Some(sysroot.path()),
        )
        .unwrap();

        let by_sub = |sub: &str| manifests.iter().find(|m| m.package.subpkg == sub).unwrap();
        // Provider side: lib advertises the interface token.
        let lib_m = by_sub("lib");
        assert_eq!(
            lib_m
                .deps
                .provides
                .get(&Capability::soname("libgpg-error.so.0"))
                .and_then(|a| a.abi.clone())
                .as_deref(),
            Some("42.1")
        );
        // Consumer side: bin floors its require at the linked interface.
        let bin_m = by_sub("bin");
        assert_eq!(
            bin_m
                .deps
                .requires
                .get(&Capability::soname("libgpg-error.so.0"))
                .map(String::as_str),
            Some(">=42.1")
        );
        // libc has no provider/token here -> stays an unfloored require.
        assert_eq!(
            bin_m
                .deps
                .requires
                .get(&Capability::soname("libc.so.6"))
                .map(String::as_str),
            Some("")
        );
    }

    #[test]
    fn emit_payload_refuses_a_subpkg_name_that_escapes_the_payload_root() {
        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("merged");
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        std::fs::write(root.join("usr/bin/x"), b"").unwrap();
        let identity = PackageIdentity {
            name: "x".into(),
            version: "1".into(),
            release: 1,
            arch: "noarch".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        for bad in ["../../evil", "/abs/evil", "a/../../evil"] {
            let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
            subpackages.insert(
                bad.into(),
                vec![FileEntry::Regular(RegularFile {
                    path: "/usr/bin/x".into(),
                    ..Default::default()
                })],
            );
            let err = emit_manifests(
                &identity,
                &subpackages,
                &licenses,
                &std::collections::HashMap::new(),
                &root,
                &crate::overrides::OverridesToml::default(),
                &BTreeSet::new(),
                "MIT",
                &Meta::default(),
                &[],
                None,
            )
            .unwrap_err();
            assert!(matches!(err, Error::EmitPayload { .. }), "{bad}: {err:?}");
        }
        let mut names: Vec<_> = std::fs::read_dir(base.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.retain(|n| n != "merged" && n != "_payloads");
        assert!(names.is_empty(), "nothing written beside the merged root: {names:?}");
    }

    #[test]
    fn emit_payload_handles_slash_bearing_subpkg_name() {
        // Regression (1c6589b): a `lang/*` subpkg name embeds a '/'.
        // The streamed payload temp file must NOT derive its name from
        // the subpkg, or it lands under a not-yet-created nested dir
        // (payload_root/lang/) and File::create fails with ENOENT.
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        let mo_rel = "usr/share/locale/af/LC_MESSAGES/bash.mo";
        let on_disk = root.join(mo_rel);
        std::fs::create_dir_all(on_disk.parent().unwrap()).unwrap();
        std::fs::write(&on_disk, b"").unwrap();

        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subpackages.insert(
            "lang/af".into(),
            vec![FileEntry::Regular(RegularFile {
                path: format!("/{mo_rel}"),
                ..Default::default()
            })],
        );

        let identity = PackageIdentity {
            name: "bash".into(),
            version: "5.3".into(),
            release: 4,
            arch: "noarch".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let remap = std::collections::HashMap::new();
        let overrides = crate::overrides::OverridesToml::default();
        let skeleton: BTreeSet<String> = BTreeSet::new();

        let (manifests, payloads) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &remap,
            root,
            &overrides,
            &skeleton,
            "GPL-3.0-or-later",
            &Meta::default(),
            &[],
            None,
        )
        .unwrap();

        assert_eq!(manifests[0].package.subpkg, "lang/af");
        assert_eq!(payloads.len(), 1);
        assert!(
            payloads[0]
                .0
                .to_str()
                .unwrap()
                .starts_with("bash/lang/af/5.3/4/"),
            "canonical rel path keeps the slash: {:?}",
            payloads[0].0
        );
        assert!(
            payloads[0].1.exists(),
            "streamed payload temp file must exist post-emit for the publisher to copy"
        );
    }

    #[test]
    fn emit_uses_license_hint_as_authoritative_aggregate() {
        // askalono found nothing (NOASSERTION, empty per_file) -- the manifest
        // aggregate must still be the recipe's license_hint, verbatim.
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        let rel = "usr/lib64/libbsd.so.0";
        let on_disk = root.join(rel);
        std::fs::create_dir_all(on_disk.parent().unwrap()).unwrap();
        std::fs::write(&on_disk, b"").unwrap();

        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subpackages.insert(
            "lib".into(),
            vec![FileEntry::Regular(RegularFile {
                path: format!("/{rel}"),
                ..Default::default()
            })],
        );

        let identity = PackageIdentity {
            name: "libbsd".into(),
            version: "0.12.2".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        assert_eq!(licenses.aggregate.as_str(), "NOASSERTION");
        let remap = std::collections::HashMap::new();
        let overrides = crate::overrides::OverridesToml::default();
        let hint = "BSD-3-Clause AND ISC AND MIT";

        let (manifests, _) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &remap,
            root,
            &overrides,
            &BTreeSet::new(),
            hint,
            &Meta::default(),
            &[],
            None,
        )
        .unwrap();
        assert_eq!(manifests[0].license.spdx, hint);
    }

    #[test]
    fn emit_drops_empty_subpackage_keeps_nonempty() {
        // `data` holds only skeleton dirs (pruned to empty) -> dropped.
        // `lib` ships a real file -> kept.
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        let rel = "usr/lib64/libbsd.so.0";
        let on_disk = root.join(rel);
        std::fs::create_dir_all(on_disk.parent().unwrap()).unwrap();
        std::fs::write(&on_disk, b"").unwrap();

        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subpackages.insert("data".into(), vec![dir("/usr"), dir("/usr/lib64")]);
        subpackages.insert(
            "lib".into(),
            vec![FileEntry::Regular(RegularFile {
                path: format!("/{rel}"),
                ..Default::default()
            })],
        );

        let identity = PackageIdentity {
            name: "libbsd".into(),
            version: "0.12.2".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let remap = std::collections::HashMap::new();
        let overrides = crate::overrides::OverridesToml::default();
        let skeleton: BTreeSet<String> =
            ["/usr", "/usr/lib64"].iter().map(|s| s.to_string()).collect();

        let (manifests, _) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &remap,
            root,
            &overrides,
            &skeleton,
            "BSD-3-Clause",
            &Meta::default(),
            &[],
            None,
        )
        .unwrap();

        let subpkgs: Vec<&str> = manifests.iter().map(|m| m.package.subpkg.as_str()).collect();
        assert_eq!(subpkgs, vec!["lib"], "empty data must be dropped");
    }

    #[test]
    fn emit_replicates_meta_identically_across_all_subpackages() {
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        for rel in ["usr/bin/bsdcat", "usr/lib64/libbsd.so.0", "usr/share/doc/libbsd/README"] {
            let on_disk = root.join(rel);
            std::fs::create_dir_all(on_disk.parent().unwrap()).unwrap();
            std::fs::write(&on_disk, b"").unwrap();
        }

        let reg = |path: &str| {
            FileEntry::Regular(RegularFile {
                path: path.into(),
                ..Default::default()
            })
        };
        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subpackages.insert("bin".into(), vec![reg("/usr/bin/bsdcat")]);
        subpackages.insert("lib".into(), vec![reg("/usr/lib64/libbsd.so.0")]);
        subpackages.insert("doc".into(), vec![reg("/usr/share/doc/libbsd/README")]);

        let identity = PackageIdentity {
            name: "libbsd".into(),
            version: "0.12.2".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let remap = std::collections::HashMap::new();
        let overrides = crate::overrides::OverridesToml::default();
        let meta = Meta {
            description: "Utility functions from BSD systems".into(),
            homepage: "https://libbsd.freedesktop.org/".into(),
            summary: "libbsd provides useful functions commonly found on BSD\nsystems.\n".into(),
        };

        let (manifests, _) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &remap,
            root,
            &overrides,
            &BTreeSet::new(),
            "BSD-3-Clause",
            &meta,
            &[],
            None,
        )
        .unwrap();

        assert_eq!(manifests.len(), 3, "bin/lib/doc all ship");
        for m in &manifests {
            assert_eq!(
                m.meta, meta,
                "subpkg {} must carry the recipe meta verbatim",
                m.package.subpkg
            );
        }
    }

    #[test]
    fn subpackage_requires_targets_one_subpackage_only() {
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        for rel in ["usr/include/foo.h", "usr/src/foo/foo.c"] {
            let on_disk = root.join(rel);
            std::fs::create_dir_all(on_disk.parent().unwrap()).unwrap();
            std::fs::write(&on_disk, b"").unwrap();
        }

        let reg = |path: &str| {
            FileEntry::Regular(RegularFile {
                path: path.into(),
                ..Default::default()
            })
        };
        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subpackages.insert("dev".into(), vec![reg("/usr/include/foo.h")]);
        subpackages.insert("source".into(), vec![reg("/usr/src/foo/foo.c")]);

        let identity = PackageIdentity {
            name: "foo".into(),
            version: "1.2.3".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let remap = std::collections::HashMap::new();
        let mut overrides = crate::overrides::OverridesToml::default();
        // -source overlays -dev (sibling, version-pinned) and pulls an
        // external capability; -dev must get neither.
        overrides.subpackage_requires.insert(
            "source".into(),
            vec!["dev".into(), "other/lib".into()],
        );

        let (manifests, _) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &remap,
            root,
            &overrides,
            &BTreeSet::new(),
            "MIT",
            &Meta::default(),
            &[],
            None,
        )
        .unwrap();

        let source = manifests
            .iter()
            .find(|m| m.package.subpkg == "source")
            .unwrap();
        assert_eq!(
            source.deps.requires.get(&Capability::package("foo/dev")),
            Some(&"=1.2.3".to_string()),
            "bare sibling token expands to <name>/<token> with version pin"
        );
        assert_eq!(
            source.deps.requires.get(&Capability::package("other/lib")),
            Some(&String::new()),
            "slash-bearing token is a literal external capability, unpinned"
        );

        let dev = manifests
            .iter()
            .find(|m| m.package.subpkg == "dev")
            .unwrap();
        assert!(
            dev.deps.requires.is_empty(),
            "per-subpackage requires must not leak to other subpackages: {:?}",
            dev.deps.requires
        );
    }

    #[test]
    fn extra_requires_skip_translation_doc_debug_and_dev_subpackages() {
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        let buckets = [
            ("bin", "usr/bin/foo"),
            ("data", "usr/share/foo/x"),
            ("gui", "usr/libexec/foo-gui"),
            ("lang/de", "usr/share/locale/de/LC_MESSAGES/foo.mo"),
            ("doc", "usr/share/doc/foo/README"),
            ("man", "usr/share/man/man1/foo.1"),
            ("info", "usr/share/info/foo.info"),
            ("debug", "usr/lib/debug/usr/bin/foo.debug"),
            ("debugsrc", "usr/src/debug/foo/foo.c"),
            ("dev", "usr/include/foo.h"),
            ("staticdev", "usr/lib64/libfoo.a"),
            ("source", "usr/src/foo/foo.c"),
        ];
        let reg = |path: &str| {
            FileEntry::Regular(RegularFile {
                path: path.into(),
                ..Default::default()
            })
        };
        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        for (sp, rel) in buckets {
            let on_disk = root.join(rel);
            std::fs::create_dir_all(on_disk.parent().unwrap()).unwrap();
            std::fs::write(&on_disk, b"").unwrap();
            subpackages.insert(sp.into(), vec![reg(&format!("/{rel}"))]);
        }
        let identity = PackageIdentity {
            name: "foo".into(),
            version: "1.2.3".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let remap = std::collections::HashMap::new();
        let mut overrides = crate::overrides::OverridesToml {
            extra_requires: vec!["daemon/bin".into()],
            ..Default::default()
        };
        overrides
            .subpackage_requires
            .insert("dev".into(), vec!["headers/dev".into()]);

        let (manifests, _) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &remap,
            root,
            &overrides,
            &BTreeSet::new(),
            "MIT",
            &Meta::default(),
            &[],
            None,
        )
        .unwrap();

        let daemon = Capability::package("daemon/bin");
        let has = |sp: &str| {
            manifests
                .iter()
                .find(|m| m.package.subpkg == sp)
                .unwrap_or_else(|| panic!("no {sp} manifest"))
                .deps
                .requires
                .contains_key(&daemon)
        };
        for sp in ["bin", "data", "gui"] {
            assert!(has(sp), "{sp} is runtime payload; must inherit extra_requires");
        }
        for sp in [
            "lang/de", "doc", "man", "info", "debug", "debugsrc", "dev", "staticdev", "source",
        ] {
            assert!(!has(sp), "{sp} must not inherit extra_requires");
        }
        let dev = manifests.iter().find(|m| m.package.subpkg == "dev").unwrap();
        assert!(
            dev.deps.requires.contains_key(&Capability::package("headers/dev")),
            "subpackage_requires still reaches an excluded bucket"
        );
    }
}

#[cfg(test)]
mod mutant_coverage_tests {
    use super::*;
    use pkg_build::Command;
    use pkg_format::RegularFile;

    #[test]
    fn phase_log_summary_records_each_mark() {
        let mut p = PhaseLog::new();
        p.mark("fetch");
        p.mark("build");
        let s = p.summary();
        assert!(s.contains("fetch="), "summary missing fetch: {s:?}");
        assert!(s.contains("build="), "summary missing build: {s:?}");
    }

    #[test]
    fn license_scan_exclude_drops_matching_and_keeps_root_license() {
        let mut set = BTreeSet::new();
        set.insert(PathBuf::from("LICENSE-APACHE"));
        set.insert(PathBuf::from("src/text/licenses/MIT"));
        set.insert(PathBuf::from("src/text/licenses/Aspell-RU"));
        let globs = vec!["src/text/licenses/**".to_string()];
        let out = exclude_license_scan_paths(&set, &globs);
        assert!(out.contains(&PathBuf::from("LICENSE-APACHE")));
        assert!(!out.iter().any(|p| p.starts_with("src/text/licenses")));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn license_scan_exclude_empty_globs_is_identity() {
        let mut set = BTreeSet::new();
        set.insert(PathBuf::from("LICENSE"));
        set.insert(PathBuf::from("COPYING"));
        assert_eq!(exclude_license_scan_paths(&set, &[]), set);
    }

    #[test]
    fn render_phase_cmd_joins_program_and_args() {
        let phase = Phase::Build(Command::new("/usr/bin/make").arg("-j4").arg("V=1"));
        assert_eq!(render_phase_cmd(&phase), "/usr/bin/make -j4 V=1");
    }

    fn probe_plan_with_build() -> ProbePlan {
        ProbePlan {
            probe: "rustcrate".to_string(),
            plan: pkg_build::BuildPlan {
                source_tree: PathBuf::from("/build"),
                phases: vec![Phase::Build(Command::new("/usr/bin/rustc"))],
                env: Vec::new(),
                net: pkg_build::NetMode::None,
                sysroot: None,
                work_dir: Some(PathBuf::from("/build")),
            },
            check_command: None,
        }
    }

    #[test]
    fn append_post_install_adds_sh_install_phases_to_last_plan() {
        let mut plans = vec![probe_plan_with_build()];
        append_post_install_phases(
            &mut plans,
            &["meson setup _b".to_string(), "install -Dm644 a b".to_string()],
        );
        let phases = &plans[0].plan.phases;
        assert_eq!(phases.len(), 3, "build phase + two appended installs");
        for (phase, snippet) in phases[1..].iter().zip(["meson setup _b", "install -Dm644 a b"]) {
            let Phase::Install(c) = phase else {
                panic!("expected Install phase, got {}", phase.name());
            };
            assert_eq!(c.program, PathBuf::from("/bin/sh"));
            assert_eq!(c.args, vec!["-c".to_string(), snippet.to_string()]);
        }
    }

    #[test]
    fn append_post_install_empty_is_noop() {
        let mut plans = vec![probe_plan_with_build()];
        append_post_install_phases(&mut plans, &[]);
        assert_eq!(plans[0].plan.phases.len(), 1);
    }

    #[test]
    fn append_post_install_targets_last_plan_only() {
        let mut plans = vec![probe_plan_with_build(), probe_plan_with_build()];
        append_post_install_phases(&mut plans, &["gen".to_string()]);
        assert_eq!(plans[0].plan.phases.len(), 1, "first plan untouched");
        assert_eq!(plans[1].plan.phases.len(), 2, "snippet appended to last plan");
    }

    #[test]
    fn snapshot_source_files_lists_regular_files_relative() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("README"), b"x").unwrap();
        std::fs::write(root.join("sub/a.c"), b"x").unwrap();
        let set = snapshot_source_files(root).unwrap();
        assert!(set.contains(&PathBuf::from("README")));
        assert!(set.contains(&PathBuf::from("sub/a.c")));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn hashing_writer_flush_propagates_to_inner() {
        use std::cell::Cell;
        use std::rc::Rc;
        struct Flagged(Rc<Cell<bool>>);
        impl std::io::Write for Flagged {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.set(true);
                Ok(())
            }
        }
        let flag = Rc::new(Cell::new(false));
        let mut hw = HashingWriter::new(Flagged(flag.clone()));
        std::io::Write::flush(&mut hw).unwrap();
        assert!(flag.get(), "flush must reach the inner writer");
    }

    #[test]
    fn license_warnings_flags_divergence_low_conf_and_conflicts() {
        use autobuilder_license::{Conflict, LicenseReport, SpdxExpression};
        let mk = |aggregate: &str, low: Vec<PathBuf>, conflicts: Vec<Conflict>| LicenseReport {
            aggregate: SpdxExpression::parse(aggregate).unwrap(),
            per_file: BTreeMap::new(),
            conflicts,
            low_confidence: low,
        };
        let has = |ws: &[Warning], kind: &str| ws.iter().any(|w| w.kind == kind);

        // Hint matches the detected aggregate, nothing low/conflicting.
        assert!(license_warnings("MIT", &mk("MIT", vec![], vec![])).is_empty());

        let invalid = license_warnings("MIT AND (", &mk("NOASSERTION", vec![], vec![]));
        assert!(has(&invalid, "license-hint-invalid-spdx"));
        assert!(!has(&license_warnings("MIT", &mk("NOASSERTION", vec![], vec![])), "license-hint-invalid-spdx"));

        // Detected differs from the hint (and is not NOASSERTION).
        let diverge = license_warnings("MIT", &mk("GPL-3.0-only", vec![], vec![]));
        assert!(has(&diverge, "license-aggregate-divergence"));

        // NOASSERTION never diverges (first != guard).
        let noassert = license_warnings("MIT", &mk("NOASSERTION", vec![], vec![]));
        assert!(!has(&noassert, "license-aggregate-divergence"));

        // A matching detected aggregate must not warn (the && guard, not ||).
        let matching = license_warnings("GPL-3.0-only", &mk("GPL-3.0-only", vec![], vec![]));
        assert!(!has(&matching, "license-aggregate-divergence"));

        // Low-confidence files warn.
        let lowconf = license_warnings("MIT", &mk("MIT", vec![PathBuf::from("a")], vec![]));
        assert!(has(&lowconf, "license-low-confidence"));

        // Known conflicts warn.
        let conflict = Conflict {
            a: SpdxExpression::parse("MIT").unwrap(),
            b: SpdxExpression::parse("GPL-3.0-only").unwrap(),
            reason: "incompatible".into(),
        };
        let conf = license_warnings("MIT", &mk("MIT", vec![], vec![conflict]));
        assert!(has(&conf, "license-conflict"));
    }

    #[test]
    fn bin_and_lib_require_data_but_dev_does_not() {
        // emit_manifests adds an implicit bin/lib -> <name>/data edge gated
        // on data_survives. Any other subpackage must never gain it.
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        for rel in [
            "usr/bin/foo",
            "usr/lib64/libfoo.so.1",
            "usr/include/foo.h",
            "usr/share/foo/d.txt",
        ] {
            let on_disk = root.join(rel);
            std::fs::create_dir_all(on_disk.parent().unwrap()).unwrap();
            std::fs::write(&on_disk, b"").unwrap();
        }
        let reg = |p: &str| {
            FileEntry::Regular(RegularFile {
                path: p.into(),
                ..Default::default()
            })
        };
        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subpackages.insert("bin".into(), vec![reg("/usr/bin/foo")]);
        subpackages.insert("lib".into(), vec![reg("/usr/lib64/libfoo.so.1")]);
        subpackages.insert("dev".into(), vec![reg("/usr/include/foo.h")]);
        subpackages.insert("data".into(), vec![reg("/usr/share/foo/d.txt")]);

        let identity = PackageIdentity {
            name: "foo".into(),
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let remap = std::collections::HashMap::new();
        let overrides = crate::overrides::OverridesToml::default();
        let (manifests, _) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &remap,
            root,
            &overrides,
            &BTreeSet::new(),
            "MIT",
            &Meta::default(),
            &[],
            None,
        )
        .unwrap();

        let sub = |s: &str| manifests.iter().find(|m| m.package.subpkg == s).unwrap();
        for s in ["bin", "lib"] {
            assert_eq!(
                sub(s).deps.requires.get(&Capability::package("foo/data")),
                Some(&"=1.0".to_string()),
                "{s} must pull in its data sibling"
            );
        }
        assert!(
            !sub("dev").deps.requires.contains_key(&Capability::package("foo/data")),
            "dev must not gain the data edge: {:?}",
            sub("dev").deps.requires
        );
    }

    #[test]
    fn collect_used_license_refs_pins_operator_texts_only() {
        use autobuilder_license::SpdxExpression;
        use std::collections::BTreeMap;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        fs::write(dir.join("curl.txt"), b"CURL LICENSE TEXT").unwrap();
        // A bundled id's operator copy must be ignored even if present.
        fs::write(dir.join("MIT.txt"), b"ignored -- MIT is bundled").unwrap();

        let mut per_file = BTreeMap::new();
        per_file.insert(PathBuf::from("COPYING"), SpdxExpression::parse("curl").unwrap());
        per_file.insert(PathBuf::from("src/x.c"), SpdxExpression::parse("MIT").unwrap());
        let report = LicenseReport {
            aggregate: SpdxExpression::parse("curl").unwrap(),
            per_file,
            conflicts: vec![],
            low_confidence: vec![],
        };

        let refs = collect_used_license_refs(&report, Some(dir));
        assert_eq!(refs.len(), 1, "only the operator (curl) text is pinned");
        assert_eq!(refs[0].spdx, "curl");
        assert_eq!(refs[0].text, b"CURL LICENSE TEXT");
        assert_eq!(refs[0].sha256, format!("{:x}", Sha256::digest(b"CURL LICENSE TEXT")));

        // No reference dir -> nothing pinned.
        assert!(collect_used_license_refs(&report, None).is_empty());
    }
}

#[cfg(test)]
mod perlapi_autodep_tests {
    use super::*;
    use pkg_format::{DirectoryEntry, RegularFile, SymlinkEntry};

    fn file(path: &str) -> FileEntry {
        FileEntry::Regular(RegularFile { path: path.to_string(), ..Default::default() })
    }

    fn dir(path: &str) -> FileEntry {
        FileEntry::Directory(DirectoryEntry { path: path.to_string(), ..Default::default() })
    }

    fn link(path: &str) -> FileEntry {
        FileEntry::Symlink(SymlinkEntry { path: path.to_string(), ..Default::default() })
    }

    fn v(set: BTreeSet<String>) -> Vec<String> {
        set.into_iter().collect()
    }

    #[test]
    fn core_tree_directory_provides_the_version() {
        // perl/data owns /usr/lib/perl5/<V> and is the sole provider.
        let (p, r) = scan_perlapi(&[
            dir("/usr/lib/perl5"),
            dir("/usr/lib/perl5/5.44.0"),
            file("/usr/lib/perl5/5.44.0/Carp.pm"),
        ]);
        assert_eq!(v(p), vec!["5.44.0"]);
        assert!(r.is_empty());
    }

    #[test]
    fn core_tree_files_alone_provide_nothing() {
        // perl/lib ships XS objects under the core tree but does not own the
        // version directory; keying on "any path below it" would mint a
        // second, redundant provider of the same capability.
        let (p, r) = scan_perlapi(&[file(
            "/usr/lib/perl5/5.44.0/x86_64-linux-thread-multi/auto/POSIX/POSIX.so",
        )]);
        assert!(p.is_empty());
        assert!(r.is_empty());
    }

    #[test]
    fn site_perl_module_requires_the_version() {
        let (p, r) = scan_perlapi(&[
            dir("/usr/lib/perl5/site_perl/5.44.0"),
            file("/usr/lib/perl5/site_perl/5.44.0/XML/Parser.pm"),
        ]);
        assert!(p.is_empty());
        assert_eq!(v(r), vec!["5.44.0"]);
    }

    #[test]
    fn vendor_perl_counts_too() {
        let (_, r) = scan_perlapi(&[file("/usr/lib/perl5/vendor_perl/5.44.0/Foo.pm")]);
        assert_eq!(v(r), vec!["5.44.0"]);
    }

    #[test]
    fn xs_object_under_site_perl_requires_the_version() {
        // The XS case has soname edges too (libexpat), but they point at the
        // C library, never at perl -- this is the only edge that does.
        let (_, r) = scan_perlapi(&[file(
            "/usr/lib/perl5/site_perl/5.44.0/x86_64-linux-thread-multi/auto/XML/Parser/Expat/Expat.so",
        )]);
        assert_eq!(v(r), vec!["5.44.0"]);
    }

    #[test]
    fn symlink_under_site_perl_requires_the_version() {
        let (_, r) = scan_perlapi(&[link("/usr/lib/perl5/site_perl/5.44.0/Foo.pm")]);
        assert_eq!(v(r), vec!["5.44.0"]);
    }

    #[test]
    fn empty_site_perl_stub_is_not_a_module() {
        // perl/data ships empty site_perl/<V> directories. A bare directory
        // must not make the interpreter require itself.
        let (p, r) = scan_perlapi(&[
            dir("/usr/lib/perl5/5.44.0"),
            dir("/usr/lib/perl5/site_perl"),
            dir("/usr/lib/perl5/site_perl/5.44.0"),
            dir("/usr/lib/perl5/site_perl/5.44.0/x86_64-linux-thread-multi"),
        ]);
        assert_eq!(v(p), vec!["5.44.0"]);
        assert!(r.is_empty(), "a directory stub is not an installed module");
    }

    #[test]
    fn lib64_libdir_is_matched_structurally() {
        let (p, r) = scan_perlapi(&[
            dir("/usr/lib64/perl5/5.44.0"),
            file("/usr/lib64/perl5/site_perl/5.44.0/Foo.pm"),
        ]);
        assert_eq!(v(p), vec!["5.44.0"]);
        assert_eq!(v(r), vec!["5.44.0"]);
    }

    #[test]
    fn a_stale_module_reports_its_own_version() {
        // perl-Parse-Yapp as published: built against 5.42.2, still installed
        // under the dead tree after perl went to 5.44.0.
        let (_, r) = scan_perlapi(&[file("/usr/lib/perl5/site_perl/5.42.2/Parse/Yapp.pm")]);
        assert_eq!(v(r), vec!["5.42.2"]);
    }

    #[test]
    fn unrelated_paths_contribute_nothing() {
        let (p, r) = scan_perlapi(&[
            file("/usr/bin/perl"),
            file("/usr/share/perl5/something"),
            file("/usr/lib/perl5/site_perl/x86_64-linux-thread-multi/Foo.pm"),
            dir("/usr/lib/perl5"),
            dir("/usr/lib/perl5/site_perl"),
        ]);
        assert!(p.is_empty());
        assert!(r.is_empty());
    }

    #[test]
    fn the_debug_tree_is_not_a_module_tree() {
        // Every debug subpackage mirrors the install tree under
        // /usr/lib/debug/usr/..., which an unanchored libdir match reads as a
        // second perl5 root: perl/debug would provide the capability and every
        // module's debug subpackage would require it. Caught on the real
        // published manifests, not in theory.
        let (p, r) = scan_perlapi(&[
            dir("/usr/lib/debug/usr/lib/perl5"),
            dir("/usr/lib/debug/usr/lib/perl5/5.44.0"),
            dir("/usr/lib/debug/usr/lib/perl5/site_perl/5.44.0"),
            file("/usr/lib/debug/usr/lib/perl5/site_perl/5.44.0/Foo.pm.debug"),
            file("/usr/lib/debug/usr/bin/perl5.44.0.debug"),
        ]);
        assert!(p.is_empty(), "debuginfo does not provide the perl API");
        assert!(r.is_empty(), "nor does it consume it");
    }

    #[test]
    fn emit_wires_interp_and_perl_edges_with_self_elision() {
        let merged = tempfile::tempdir().unwrap();
        let root = merged.path();
        let put = |rel: &str, body: &[u8]| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        put("usr/bin/tool", b"#!/usr/bin/perl\nuse Other::Mod;\nuse Own::Mod;\n");
        put("usr/share/doc/foo/example", b"#!/usr/bin/python3\n");
        put("usr/lib/perl5/vendor_perl/5.40/Own/Mod.pm", b"package Own::Mod;\n1;\n");
        put("usr/lib/perl5/site_perl/5.40/Core/Thing.pm", b"package Core::Thing;\n1;\n");
        std::fs::create_dir_all(root.join("usr/lib/perl5/5.40")).unwrap();
        let staged = |path: &str, mode: u32| {
            let size = std::fs::metadata(root.join(&path[1..])).unwrap().len();
            FileEntry::Regular(RegularFile { path: path.to_string(), mode, size, ..Default::default() })
        };
        let mut subpackages: BTreeMap<String, Vec<FileEntry>> = BTreeMap::new();
        subpackages.insert("bin".into(), vec![staged("/usr/bin/tool", 0o755)]);
        subpackages.insert("doc".into(), vec![staged("/usr/share/doc/foo/example", 0o755)]);
        subpackages.insert(
            "data".into(),
            vec![staged("/usr/lib/perl5/vendor_perl/5.40/Own/Mod.pm", 0o644)],
        );
        subpackages.insert(
            "perlcore".into(),
            vec![
                dir("/usr/lib/perl5/5.40"),
                staged("/usr/lib/perl5/site_perl/5.40/Core/Thing.pm", 0o644),
            ],
        );
        let identity = PackageIdentity {
            name: "foo".into(),
            version: "1.0".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        let src = tempfile::tempdir().unwrap();
        let snap = snapshot_source_files(src.path()).unwrap();
        let licenses = discover_licenses(src.path(), None, &snap).unwrap();
        let (manifests, _) = emit_manifests(
            &identity,
            &subpackages,
            &licenses,
            &std::collections::HashMap::new(),
            root,
            &crate::overrides::OverridesToml::default(),
            &BTreeSet::new(),
            "MIT",
            &Meta::default(),
            &[],
            None,
        )
        .unwrap();
        let sub = |s: &str| manifests.iter().find(|m| m.package.subpkg == s).unwrap();

        let bin = &sub("bin").deps.requires;
        assert!(bin.contains_key(&Capability::interp("/usr/bin/perl")), "{bin:?}");
        assert!(bin.contains_key(&Capability::perl("Other::Mod")), "{bin:?}");
        assert!(!bin.contains_key(&Capability::perl("Own::Mod")), "{bin:?}");

        let doc = &sub("doc").deps.requires;
        assert!(!doc.contains_key(&Capability::interp("/usr/bin/python3")), "{doc:?}");

        let data = &sub("data").deps;
        assert!(data.requires.contains_key(&Capability::perlapi("5.40")), "{:?}", data.requires);
        assert!(data.provides.contains_key(&Capability::perl("Own::Mod")));

        let core = &sub("perlcore").deps;
        assert!(core.provides.contains_key(&Capability::perlapi("5.40")), "{:?}", core.provides);
        assert!(!core.requires.contains_key(&Capability::perlapi("5.40")), "{:?}", core.requires);
    }

    #[test]
    fn version_shape_rejects_sibling_directory_names() {
        assert!(is_perl_version("5.44.0"));
        assert!(is_perl_version("5.44"));
        assert!(!is_perl_version("site_perl"));
        assert!(!is_perl_version("x86_64-linux-thread-multi"));
        assert!(!is_perl_version("auto"));
        assert!(!is_perl_version("5"));
        assert!(!is_perl_version("5."));
        assert!(!is_perl_version(""));
    }
}

#[cfg(test)]
mod perl_module_autodep_tests {
    use super::*;
    use pkg_format::RegularFile;
    use std::os::unix::fs::PermissionsExt;

    fn v(set: BTreeSet<String>) -> Vec<String> {
        set.into_iter().collect()
    }

    // ---- provides: the module a .pm defines ----

    #[test]
    fn module_name_is_the_path_below_the_tree_with_colons() {
        assert_eq!(
            perl_module_name("/usr/lib/perl5/vendor_perl/5.44.0/Class/Inspector.pm").as_deref(),
            Some("Class::Inspector")
        );
        assert_eq!(
            perl_module_name("/usr/lib/perl5/5.44.0/Carp.pm").as_deref(),
            Some("Carp")
        );
        assert_eq!(
            perl_module_name("/usr/lib/perl5/site_perl/5.44.0/File/ShareDir/Install.pm").as_deref(),
            Some("File::ShareDir::Install")
        );
        assert_eq!(
            perl_module_name("/usr/lib64/perl5/5.44.0/Carp.pm").as_deref(),
            Some("Carp")
        );
    }

    #[test]
    fn the_arch_directory_is_not_a_namespace_level() {
        // An XS module installs under <V>/<archname>/; the archname is
        // layout, not part of what `use` spells.
        assert_eq!(
            perl_module_name(
                "/usr/lib/perl5/vendor_perl/5.44.0/x86_64-linux-thread-multi/XML/Parser/Expat.pm"
            )
            .as_deref(),
            Some("XML::Parser::Expat")
        );
        assert_eq!(
            perl_module_name("/usr/lib/perl5/5.44.0/x86_64-linux-thread-multi/POSIX.pm").as_deref(),
            Some("POSIX")
        );
    }

    #[test]
    fn non_modules_provide_nothing() {
        // auto/ is compiled objects and autosplit fragments.
        assert_eq!(
            perl_module_name("/usr/lib/perl5/5.44.0/auto/POSIX/POSIX.so"),
            None
        );
        assert_eq!(
            perl_module_name(
                "/usr/lib/perl5/vendor_perl/5.44.0/x86_64-linux-thread-multi/auto/XML/Parser/Expat/Expat.so"
            ),
            None
        );
        // Not a .pm.
        assert_eq!(perl_module_name("/usr/lib/perl5/5.44.0/Carp.pod"), None);
        // Debug mirror of the whole tree -- not a module tree.
        assert_eq!(
            perl_module_name("/usr/lib/debug/usr/lib/perl5/5.44.0/Carp.pm"),
            None
        );
        // Outside perl5 entirely.
        assert_eq!(perl_module_name("/usr/share/perl5/Foo.pm"), None);
        // The version dir itself.
        assert_eq!(perl_module_name("/usr/lib/perl5/5.44.0"), None);
        // A version that is not one.
        assert_eq!(perl_module_name("/usr/lib/perl5/notaversion/Carp.pm"), None);
    }

    // ---- requires: what the shipped source loads ----

    #[test]
    fn use_of_a_module_is_an_edge() {
        let text = "package Foo;\nuse XML::Parser::Expat;\nuse POSIX ();\nuse File::ShareDir 'dist_dir';\n1;\n";
        assert_eq!(
            v(perl_use_targets(text)),
            vec!["File::ShareDir", "POSIX", "XML::Parser::Expat"]
        );
    }

    #[test]
    fn pragmas_are_not_modules() {
        let text = "use strict;\nuse warnings;\nuse utf8;\nuse vars qw($VERSION);\nuse constant PI => 3;\nuse overload '+' => \\&add;\nuse lib '.';\n";
        assert!(perl_use_targets(text).is_empty(), "{:?}", perl_use_targets(text));
    }

    #[test]
    fn a_version_floor_is_not_a_module() {
        let text = "use 5.010;\nuse v5.10;\nuse 5.006_001;\n";
        assert!(perl_use_targets(text).is_empty(), "{:?}", perl_use_targets(text));
    }

    #[test]
    fn parent_and_base_carry_the_real_module() {
        assert_eq!(
            v(perl_use_targets("use parent 'Exporter';\n")),
            vec!["Exporter"]
        );
        assert_eq!(
            v(perl_use_targets("use base qw(Exporter Foo::Bar);\n")),
            vec!["Exporter", "Foo::Bar"]
        );
        // -norequire declares inheritance WITHOUT loading; no edge.
        assert!(perl_use_targets("use parent -norequire, 'Foo::Bar';\n").is_empty());
    }

    #[test]
    fn unresolvable_regular_entries_are_skipped_by_every_scan() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::os::unix::fs::symlink("/nonexistent-host-dir", root.join("usr")).unwrap();
        let files = vec![FileEntry::Regular(RegularFile {
            path: "/usr/lib/perl5/5.44.0/Gone.pm".into(),
            mode: 0o755,
            ..Default::default()
        })];
        assert!(scan_shebangs(&files, root).is_empty());
        let (p, r) = scan_perl_modules(&files, root, &BTreeSet::new());
        assert_eq!(v(p), vec!["Gone"]);
        assert!(r.is_empty());
        assert_eq!(scan_sonames(&files, root, &build_path_index_on_disk(root)), (BTreeSet::new(), BTreeSet::new()));
        assert_eq!(realname_for_soname("libx.so.1", &files, root), None);
    }

    #[test]
    fn edge_shapes_parse_without_inventing_names() {
        assert!(perl_use_targets("use $dynamic;\nuse ;\n").is_empty());
        assert_eq!(v(perl_use_targets("use parent 'Foo::Bar'")), vec!["Foo::Bar"]);
        assert_eq!(perl_module_name("/usr/lib/perl5/site_perl/notaversion/Foo.pm"), None);
        assert_eq!(perl_module_name("/usr/lib/perl5/5.44.0/x86_64-linux-thread-multi"), None);
    }

    /// `require` is the conditional, runtime form; its dominant idiom is
    /// the optional dependency. A hard edge from one would make a package
    /// uninstallable over a feature it degrades without.
    #[test]
    fn a_bare_require_is_not_an_edge() {
        let text = "eval { require Foo::Optional; 1 } or return;\nrequire Bar::Runtime;\n";
        assert!(perl_use_targets(text).is_empty(), "{:?}", perl_use_targets(text));
    }

    #[test]
    fn pod_and_trailing_sections_are_not_code() {
        let text = "use Real::Module;\n\
                    =head1 SYNOPSIS\n\n\
                    use Documented::Example;\n\n\
                    =cut\n\
                    use After::Pod;\n\
                    __END__\n\
                    use Never::Loaded;\n";
        assert_eq!(v(perl_use_targets(text)), vec!["After::Pod", "Real::Module"]);
    }

    #[test]
    fn a_commented_use_is_not_an_edge() {
        let text = "# use Commented::Out;\nuse Real::One;   # use Trailing::Comment;\n";
        assert_eq!(v(perl_use_targets(text)), vec!["Real::One"]);
    }

    #[test]
    fn malformed_names_are_rejected() {
        assert!(!is_module_name(""));
        assert!(!is_module_name("Foo::"));
        assert!(!is_module_name("::Bar"));
        assert!(!is_module_name("Foo:::Bar"));
        assert!(!is_module_name("9Lives"));
        assert!(is_module_name("Foo::Bar_2"));
        assert!(is_module_name("POSIX"));
    }

    // ---- the two halves together, over a staged tree ----

    fn stage(root: &Path, path: &str, body: &str, exec: bool) {
        let full = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(&full, body).unwrap();
        if exec {
            let mut p = std::fs::metadata(&full).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&full, p).unwrap();
        }
    }

    fn regular(path: &str, exec: bool) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            mode: if exec { 0o755 } else { 0o644 },
            ..Default::default()
        })
    }

    /// One subpackage that is the whole package -- the elision set is its
    /// own files.
    fn scan_one(files: &[FileEntry], root: &Path) -> (BTreeSet<String>, BTreeSet<String>) {
        scan_perl_modules(files, root, &shipped_module_names(files))
    }

    #[test]
    fn perl_trees_are_anchored_at_usr_and_a_libdir() {
        assert!(perl_tree("/usr/share/perl5/5.44.0").is_none());
        assert!(perl_tree("/opt/lib/perl5/5.44.0").is_none());
        assert!(matches!(perl_tree("/usr/lib64/perl5/5.44.0"), Some(PerlTree::Core("5.44.0"))));
        assert_eq!(perl_module_name("/usr/share/perl5/5.44.0/Carp.pm"), None);
        assert_eq!(perl_module_name("/opt/lib/perl5/5.44.0/Carp.pm"), None);
    }

    #[test]
    fn a_directory_below_the_core_version_provides_nothing() {
        let (p, r) = scan_perlapi(&[FileEntry::Directory(pkg_format::DirectoryEntry {
            path: "/usr/lib/perl5/5.44.0/x86_64-linux-thread-multi".into(),
            ..Default::default()
        })]);
        assert!(p.is_empty() && r.is_empty());
    }

    #[test]
    fn an_unterminated_parent_list_keeps_only_package_names() {
        assert!(inherited_modules("parent foo").is_empty());
        assert_eq!(v(inherited_modules("parent Foo::Bar")), vec!["Foo::Bar"]);
    }

    #[test]
    fn only_an_executable_perl_script_is_scanned() {
        let td = tempfile::TempDir::new().unwrap();
        let root = td.path();
        stage(root, "/usr/bin/plain", "#!/usr/bin/perl\nuse Foo::Plain;\n", false);
        stage(root, "/usr/bin/shell", "#!/bin/sh\nuse Foo::Shell;\n", true);
        stage(root, "/usr/bin/tool", "#!/usr/bin/perl\nuse Foo::Tool;\n", true);
        let files = [
            regular("/usr/bin/plain", false),
            regular("/usr/bin/shell", true),
            regular("/usr/bin/tool", true),
        ];
        let (p, r) = scan_perl_modules(&files, root, &BTreeSet::new());
        assert!(p.is_empty());
        assert_eq!(v(r), vec!["Foo::Tool"]);
    }

    #[test]
    fn the_use_scan_reads_a_file_of_exactly_the_cap() {
        let td = tempfile::TempDir::new().unwrap();
        let root = td.path();
        let padded = |module: &str, len: u64| {
            let mut body = format!("use {module};\n");
            body.push_str(&"#".repeat(len as usize - body.len()));
            body
        };
        const AT: &str = "/usr/lib/perl5/vendor_perl/5.44.0/At.pm";
        const OVER: &str = "/usr/lib/perl5/vendor_perl/5.44.0/Over.pm";
        stage(root, AT, &padded("Foo::At", PERL_SCAN_MAX_BYTES), false);
        stage(root, OVER, &padded("Foo::Over", PERL_SCAN_MAX_BYTES + 1), false);
        let (_, r) = scan_perl_modules(&[regular(AT, false), regular(OVER, false)], root, &BTreeSet::new());
        assert_eq!(v(r), vec!["Foo::At"]);
        assert_eq!(PERL_SCAN_MAX_BYTES, 8_388_608);
    }

    #[test]
    fn scan_pairs_the_provide_with_what_the_source_loads() {
        let td = tempfile::TempDir::new().unwrap();
        let root = td.path();
        const PM: &str = "/usr/lib/perl5/vendor_perl/5.44.0/File/ShareDir.pm";
        stage(root, PM, "package File::ShareDir;\nuse Class::Inspector;\nuse Carp;\n1;\n", false);
        let (p, r) = scan_one(&[regular(PM, false)], root);
        assert_eq!(v(p), vec!["File::ShareDir"]);
        // Carp is not special-cased: it resolves to whoever ships Carp.pm,
        // which is perl's own core tree.
        assert_eq!(v(r), vec!["Carp", "Class::Inspector"]);
    }

    /// A script is source too. `yapp` does `use Parse::Yapp` and leaves no
    /// ELF and no module of its own -- an edge no other generator can see.
    #[test]
    fn a_perl_script_contributes_requires_without_providing() {
        let td = tempfile::TempDir::new().unwrap();
        let root = td.path();
        stage(root, "/usr/bin/yapp", "#!/usr/bin/perl\nuse Parse::Yapp;\n", true);
        let (p, r) = scan_one(&[regular("/usr/bin/yapp", true)], root);
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(v(r), vec!["Parse::Yapp"]);
    }

    #[test]
    fn a_non_perl_script_is_not_scanned() {
        let td = tempfile::TempDir::new().unwrap();
        let root = td.path();
        stage(root, "/usr/bin/sh-tool", "#!/bin/sh\n# use Not::Perl;\n", true);
        let (p, r) = scan_one(&[regular("/usr/bin/sh-tool", true)], root);
        assert!(p.is_empty());
        assert!(r.is_empty(), "{r:?}");
    }

    #[test]
    fn env_perl_scripts_are_scanned_too() {
        let td = tempfile::TempDir::new().unwrap();
        let root = td.path();
        stage(root, "/usr/bin/t", "#!/usr/bin/env perl\nuse Getopt::Long;\n", true);
        let (_, r) = scan_one(&[regular("/usr/bin/t", true)], root);
        assert_eq!(v(r), vec!["Getopt::Long"]);
    }

    #[test]
    fn a_missing_or_binary_file_is_skipped_not_fatal() {
        let td = tempfile::TempDir::new().unwrap();
        let root = td.path();
        const PM: &str = "/usr/lib/perl5/5.44.0/Gone.pm";
        // Declared in the manifest, absent on disk: still provides (the
        // path is the evidence), contributes no requires.
        let (p, r) = scan_one(&[regular(PM, false)], root);
        assert_eq!(v(p), vec!["Gone"]);
        assert!(r.is_empty());
    }
}

#[cfg(test)]
mod perl_corpus_tests {
    use super::*;

    /// Calibration against a real perl installation. Not a gate -- it needs
    /// a perl tree on the host -- but the way to check the `use` parser
    /// against thousands of files written by thousands of authors rather
    /// than against the handful of shapes a unit test imagines.
    ///
    ///     cargo test -p autobuilder-core -- --ignored perl_corpus --nocapture
    #[test]
    #[ignore = "reads the host's perl installation"]
    fn perl_corpus_parse_is_clean() {
        let roots = ["/usr/share/perl5", "/usr/lib64/perl5", "/usr/lib/perl5"];
        let mut files = 0usize;
        let mut targets = 0usize;
        let mut suspect: Vec<(String, String)> = Vec::new();
        for root in roots {
            let mut stack = vec![PathBuf::from(root)];
            while let Some(dir) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&dir) else { continue };
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.extension().and_then(|s| s.to_str()) == Some("pm") {
                        let Ok(text) = std::fs::read_to_string(&p) else { continue };
                        files += 1;
                        for t in perl_use_targets(&text) {
                            targets += 1;
                            // Every emitted target must be a well-formed
                            // module name that is not a pragma. Anything
                            // else is the parser leaking.
                            if !is_module_name(&t) || t.starts_with(|c: char| c.is_ascii_lowercase())
                            {
                                suspect.push((p.display().to_string(), t));
                            }
                        }
                    }
                }
            }
        }
        eprintln!("perl corpus: {files} .pm files, {targets} use-targets, {} suspect", suspect.len());
        for (f, t) in suspect.iter().take(20) {
            eprintln!("  suspect {t:?} in {f}");
        }
        assert!(files > 100, "no perl corpus on this host ({files} files)");
        assert!(suspect.is_empty(), "{} malformed targets", suspect.len());
    }
}

#[cfg(test)]
mod perl_private_tree_tests {
    use super::*;
    use pkg_format::RegularFile;
    use std::os::unix::fs::PermissionsExt;

    fn regular(path: &str, exec: bool) -> FileEntry {
        FileEntry::Regular(RegularFile {
            path: path.to_string(),
            mode: if exec { 0o755 } else { 0o644 },
            ..Default::default()
        })
    }

    fn stage(root: &Path, path: &str, body: &str, exec: bool) {
        let full = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(&full, body).unwrap();
        if exec {
            let mut p = std::fs::metadata(&full).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&full, p).unwrap();
        }
    }

    #[test]
    fn shipped_module_names_spells_every_trailing_run() {
        let names = shipped_module_names(&[regular(
            "/usr/share/automake-1.18/Automake/Config.pm",
            false,
        )]);
        assert!(names.contains("Automake::Config"), "{names:?}");
        assert!(names.contains("Config"), "{names:?}");
        // `automake-1.18` cannot be a package name, so no run through it.
        assert!(!names.iter().any(|n| n.contains("automake")), "{names:?}");
    }

    /// automake is the real shape: a private module tree outside @INC,
    /// reached with `use lib`. Its scripts' `use` lines are internal, and
    /// emitting them as capabilities would demand a provide nothing mints.
    #[test]
    fn a_private_module_tree_produces_no_external_edge() {
        let td = tempfile::TempDir::new().unwrap();
        let root = td.path();
        stage(
            root,
            "/usr/bin/aclocal",
            "#!/usr/bin/perl\nuse lib '/usr/share/automake-1.18';\nuse Automake::Config;\nuse Automake::General;\nuse File::Basename;\n",
            true,
        );
        stage(root, "/usr/share/automake-1.18/Automake/Config.pm", "package Automake::Config;\n1;\n", false);
        stage(root, "/usr/share/automake-1.18/Automake/General.pm", "package Automake::General;\n1;\n", false);
        let files = vec![
            regular("/usr/bin/aclocal", true),
            regular("/usr/share/automake-1.18/Automake/Config.pm", false),
            regular("/usr/share/automake-1.18/Automake/General.pm", false),
        ];
        let (p, r) = scan_perl_modules(&files, root, &shipped_module_names(&files));
        // A private tree is not an @INC tree: nothing is published.
        assert!(p.is_empty(), "{p:?}");
        // The Automake::* uses are self-satisfied; only the real external
        // edge survives.
        assert_eq!(r.into_iter().collect::<Vec<_>>(), vec!["File::Basename"]);
    }

    /// The same private tree, split the way we split packages: scripts in
    /// `bin`, modules in `data`. The elision set is the package's, so the
    /// script's `use` of a sibling subpackage's module is still internal --
    /// the edge that carries it is the implicit `bin` -> `data` one. git and
    /// texinfo are both this shape.
    #[test]
    fn a_private_module_tree_split_across_subpackages_produces_no_external_edge() {
        let td = tempfile::TempDir::new().unwrap();
        let root = td.path();
        stage(
            root,
            "/usr/libexec/git-core/git-send-email",
            "#!/usr/bin/perl\nuse lib '/usr/share/perl5';\nuse Git;\nuse Git::I18N;\nuse File::Spec;\n",
            true,
        );
        stage(root, "/usr/share/perl5/Git.pm", "package Git;\n1;\n", false);
        stage(root, "/usr/share/perl5/Git/I18N.pm", "package Git::I18N;\n1;\n", false);
        let bin = vec![regular("/usr/libexec/git-core/git-send-email", true)];
        let data = vec![
            regular("/usr/share/perl5/Git.pm", false),
            regular("/usr/share/perl5/Git/I18N.pm", false),
        ];
        let package: BTreeSet<String> = [&bin, &data]
            .into_iter()
            .flat_map(|f| shipped_module_names(f))
            .collect();
        let (p, r) = scan_perl_modules(&bin, root, &package);
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(r.into_iter().collect::<Vec<_>>(), vec!["File::Spec"]);
        // Scanned per-subpackage the same script demands Git and Git::I18N,
        // which no @INC tree provides -- the bug this guards.
        let (_, alone) = scan_perl_modules(&bin, root, &shipped_module_names(&bin));
        assert!(alone.contains("Git"), "{alone:?}");
    }
}

#[cfg(test)]
mod perl_platform_tests {
    use super::*;

    /// Both of these came out of the first real perl build: 764 core
    /// modules, two requires, both for operating systems we do not build.
    #[test]
    fn other_platforms_modules_are_not_edges() {
        assert!(perl_use_targets("use VMS::Filespec;\n").is_empty());
        assert!(perl_use_targets("use Mac::InternetConfig;\n").is_empty());
        assert!(perl_use_targets("use Win32::Registry;\n").is_empty());
        assert!(perl_use_targets("use OS2::Process;\n").is_empty());
    }

    #[test]
    fn a_portable_module_with_a_similar_name_still_counts() {
        // The match is on the whole first segment, not a prefix: a real
        // distribution called Macro::Foo or Winner::Bar is not a platform.
        assert_eq!(
            perl_use_targets("use Macro::Expand;\n").into_iter().collect::<Vec<_>>(),
            vec!["Macro::Expand"]
        );
        assert_eq!(
            perl_use_targets("use Winner;\n").into_iter().collect::<Vec<_>>(),
            vec!["Winner"]
        );
    }

    #[test]
    fn foreign_platform_check_reads_the_first_segment() {
        assert!(is_foreign_platform_module("VMS"));
        assert!(is_foreign_platform_module("VMS::Filespec"));
        assert!(!is_foreign_platform_module("VMSish::Thing"));
        assert!(!is_foreign_platform_module("Foo::VMS"));
    }
}

#[cfg(test)]
mod build_plan_env_tests {
    use super::*;
    use pkg_build::{BuildPlan, NetMode};
    use std::sync::Mutex;

    struct EnvProbe(Mutex<Vec<bool>>);

    impl Probe for EnvProbe {
        fn name(&self) -> &str {
            "env-probe"
        }
        fn applies(&self, _: &Path) -> bool {
            true
        }
        fn build_plan(&self, source_tree: &Path, env: &BuildEnv) -> BuildPlan {
            self.0.lock().unwrap().push(env.rust_no_default_features);
            BuildPlan {
                source_tree: source_tree.to_path_buf(),
                phases: Vec::new(),
                env: Vec::new(),
                net: NetMode::None,
                sysroot: None,
                work_dir: None,
            }
        }
    }

    fn no_default_features_seen(rust_table: &str) -> Vec<bool> {
        let td = tempfile::tempdir().unwrap();
        std::fs::write(
            td.path().join("recipe.toml"),
            format!(
                "[recipe]\nname = \"demo\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"MIT\"\n\n\
                 [[source]]\nname = \"main\"\nurl = \"https://example.invalid/x.tar.gz\"\n\
                 sha256 = \"{}\"\n{rust_table}",
                "0".repeat(64)
            ),
        )
        .unwrap();
        let tree = UpstreamTree::load(td.path()).unwrap();
        let probe = EnvProbe(Mutex::new(Vec::new()));
        let identity = PackageIdentity {
            name: "demo".into(),
            version: "1".into(),
            release: 1,
            arch: "x86_64".into(),
        };
        collect_build_plans(&[&probe], &tree, td.path(), None, 1, &identity, String::new(), &BTreeMap::new());
        probe.0.into_inner().unwrap()
    }

    #[test]
    fn rust_default_features_reach_the_probe_inverted() {
        assert_eq!(no_default_features_seen(""), vec![false]);
        assert_eq!(no_default_features_seen("\n[rust]\ndefault_features = false\n"), vec![true]);
    }
}

#[cfg(test)]
mod patch_banner_tests {
    use super::*;

    #[test]
    fn a_patch_stage_banner_counts_only_its_own_stage() {
        let entry = |stage| autobuilder_patch::PatchEntry { file: PathBuf::from("p.patch"), stage, strip: 1 };
        let series = autobuilder_patch::PatchSeries {
            patches: vec![entry(PatchStage::Build), entry(PatchStage::Build), entry(PatchStage::PreProbe)],
        };
        assert_eq!(
            patch_stage_banner(&series, PatchStage::Build, "build").as_deref(),
            Some("autobuilder-core: applying 2 build patch(es)")
        );
        assert_eq!(patch_stage_banner(&series, PatchStage::PostBuild, "post-build"), None);
    }
}

#[cfg(test)]
mod strip_exclude_tests {
    use super::StripExclude;

    #[test]
    fn records_which_globs_matched() {
        let ex = StripExclude::new(&["/usr/lib/rr/librrpage.so".into(), "usr/lib/rr/*.so".into(), "/usr/lib/nope/**".into()]);
        assert!(!ex.is_empty());
        assert!(ex.matches("/usr/lib/rr/librrpage.so"));
        assert!(ex.matches("/usr/lib/rr/librrpreload.so"));
        assert!(!ex.matches("/usr/bin/rr"));
        assert_eq!(ex.first_unmatched().as_deref(), Some("/usr/lib/nope/**"));
        assert!(ex.matches("/usr/lib/nope/a/b.so"));
        assert_eq!(ex.first_unmatched(), None);
    }

    #[test]
    fn empty_list_matches_nothing_and_has_nothing_unmatched() {
        let ex = StripExclude::new(&[]);
        assert!(ex.is_empty());
        assert!(!ex.matches("/usr/lib/rr/librrpage.so"));
        assert_eq!(ex.first_unmatched(), None);
    }
}
