use std::fs;
use std::path::PathBuf;

use autobuilder_patch::{PatchStage, apply_stage};

use std::collections::BTreeMap;

use autobuilder_classify::{default_classifier, from_overrides};
use autobuilder_license::{LicenseReport, detect as detect_license};
use pkg_build::BuildOutput;
use pkg_format::FileEntry;
use std::os::unix::fs::PermissionsExt;

use crate::dispatch::{ProbePlan, detect_applying};
use crate::error::Error;
use crate::fetch::fetch_all;
use crate::probe::{BuildEnv, Probe};
use crate::result::BuildResult;
use crate::tree::UpstreamTree;
use crate::unpack::unpack;

/// Opaque private-key handle for signing emitted manifests.
///
/// Scaffold placeholder. Once `pkg-sign` exposes its private-key
/// type, this becomes a re-export and `run()` learns to dispatch the
/// signature step through it. Until then, `run()` only accepts
/// `None` and returns `Error::NotImplemented` at the signing stage.
#[derive(Debug)]
pub struct PrivateKey;

/// Pipeline-level paths the caller supplies.
///
/// `work_root` is where sources are unpacked, patches are applied,
/// and the build phase runs. `cache_root` is the content-addressed
/// archive cache (see `fetch::cache_path` for the layout).
///
/// Both are explicit parameters rather than XDG-resolved defaults:
/// the autobuilder is a library and should not impose user-cache
/// policy on its callers (CLI, pr-autobuilder-runner, tests).
/// Additional pipeline-level config (sandbox tuning, output dir for
/// emitted manifests) will be folded onto this struct as it lands.
#[derive(Debug, Clone)]
pub struct RunConfig {
    pub work_root: PathBuf,
    pub cache_root: PathBuf,
}

/// End-to-end autobuilder pipeline.
///
/// Currently implements:
///   1. Fetch every source in `tree.sources` (cache-first; downloads
///      on miss; sha256-verified).
///   2. Unpack each source into `config.work_root`, respecting the
///      source's `unpack_to` subpath.
///   3. Apply `pre-probe`-stage patches via `autobuilder-patch`.
///   4. Dispatch the probe set: detect which probes apply to the
///      unpacked source tree. Duplicate probe names surface here.
///   5. Apply `build`-stage patches via `autobuilder-patch`.
///   6. Collect build plans from the applying probes. Each probe
///      gets its own staging directory under
///      `work_root/staging/<probe-name>`, so plan execution can
///      install into a probe-private tree.
///   7. Cross-probe `owned_files()` overlap check. Any
///      `PathPattern` claimed by two or more applying probes is a
///      hard error (`Error::ProbeOverlap`). The check uses exact-
///      string pattern matching; full glob-intersection is a
///      future refinement when a real upstream surfaces a case
///      the exact-match heuristic misses.
///   8. Execute each `ProbePlan` through `pkg_build::run` into the
///      probe-private staging dir from step 6. Per-probe
///      `BuildOutput`s are collected; pkg-build errors surface as
///      `Error::BuildFailed { probe, message }`. The outputs are
///      kept for the upcoming classify, license, emit and sign
///      stages.
///   9. Apply `post-build`-stage patches via `autobuilder-patch`.
///      Operates on `work_root` (the source tree). The
///      autobuilder-patch spec describes these as "between build
///      and install"; given pkg-build runs build+install in one
///      pass, the practical reading is "after all build phases
///      finish, before classify/emit reads the tree."
///  10. Classify the aggregated staging file set into subpackages
///      via `autobuilder-classify`. Files from every probe's
///      `BuildOutput.files` are concatenated (the overlap check
///      at step 7 guarantees no path is claimed twice), then run
///      through a classifier built from
///      `default_classifier()` + `tree.overrides.classify`.
///  11. License discovery via `autobuilder-license::detect` on the
///      source tree. Filename-based candidate recognition (LICENSE,
///      COPYING, NOTICE, etc.) feeds askalono for SPDX matching;
///      the aggregate goes onto every emitted subpackage manifest
///      and low-confidence files surface as warnings.
///  12. Merge per-probe staging trees into a single `_merged`
///      directory under `work_root/staging/_merged/`. Regular
///      files are hardlinked (with a copy fallback); symlinks are
///      recreated; directories are created with their declared
///      mode. The unified file list is the input that
///      `pkg-payload::write_payload` walks to build each
///      subpackage's `.pkg-data` blob.
///
/// Returns `Error::NotImplemented` after step 12 -- the emit and
/// sign stages are pending.
///
/// `probes` is a caller-supplied slice rather than an internal
/// registry: autobuilder-core owns the `Probe` trait, so depending
/// on every probe crate to materialize a default set would invert
/// the dependency direction and create a cycle. The runner
/// (`pr-autobuilder-runner`) composes the probe set and hands it
/// in; tests pass small stub sets directly.
pub fn run(
    tree: &UpstreamTree,
    probes: &[Box<dyn Probe>],
    config: &RunConfig,
    _signing_key: Option<&PrivateKey>,
) -> Result<BuildResult, Error> {
    fs::create_dir_all(&config.work_root).map_err(|source| Error::Read {
        path: config.work_root.clone(),
        source,
    })?;

    let fetched = fetch_all(&tree.sources, &config.cache_root)?;
    for (source, archive_path) in &fetched {
        let dest = config.work_root.join(&source.unpack_to);
        unpack(archive_path, &dest)?;
    }

    apply_stage(&tree.patches, PatchStage::PreProbe, &config.work_root)?;

    let applying = detect_applying(probes, &config.work_root)?;

    apply_stage(&tree.patches, PatchStage::Build, &config.work_root)?;

    let plans = collect_build_plans(&applying, tree, &config.work_root);

    check_owned_files_overlap(&applying, &config.work_root)?;

    let outputs = execute_build_plans(plans, &config.work_root)?;

    apply_stage(&tree.patches, PatchStage::PostBuild, &config.work_root)?;

    let _subpackages = classify_outputs(&outputs, &tree.overrides.classify);

    let _licenses = discover_licenses(&config.work_root)?;

    let (_merged_root, _merged_files) = merge_staging(&config.work_root, &outputs)?;

    Err(Error::NotImplemented)
}

/// Materialize every probe's installed file at the same relative
/// path inside `work_root/staging/_merged`, returning the merged
/// directory and the unified `FileEntry` list.
///
/// Regular files are hardlinked when possible (falls back to a
/// byte-copy on cross-device or other ENOTSUP errors). Symlinks
/// are recreated by re-symlink-ing the same target. Directories
/// are created with their declared mode. The cross-probe overlap
/// check at step 7 guarantees that no two probes contribute the
/// same path, so the merge never has to choose between conflicting
/// owners.
fn merge_staging(
    work_root: &PathBuf,
    outputs: &[(String, BuildOutput)],
) -> Result<(PathBuf, Vec<FileEntry>), Error> {
    let merged = work_root.join("staging").join("_merged");
    std::fs::create_dir_all(&merged).map_err(|source| Error::Read {
        path: merged.clone(),
        source,
    })?;

    let mut files: Vec<FileEntry> = Vec::new();
    for (_probe, output) in outputs {
        for fe in &output.files {
            let rel = strip_leading_slash(fe.path());
            let dst = merged.join(&rel);
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent).map_err(|source| Error::Read {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
            match fe {
                FileEntry::Directory(d) => {
                    std::fs::create_dir_all(&dst).map_err(|source| Error::Read {
                        path: dst.clone(),
                        source,
                    })?;
                    std::fs::set_permissions(
                        &dst,
                        std::fs::Permissions::from_mode(d.mode),
                    )
                    .map_err(|source| Error::Read {
                        path: dst.clone(),
                        source,
                    })?;
                }
                FileEntry::Regular(_) => {
                    let src = output.staging.join(&rel);
                    if dst.exists() {
                        continue;
                    }
                    if std::fs::hard_link(&src, &dst).is_err() {
                        std::fs::copy(&src, &dst).map_err(|source| Error::Read {
                            path: dst.clone(),
                            source,
                        })?;
                    }
                }
                FileEntry::Symlink(s) => {
                    if dst.exists() {
                        continue;
                    }
                    std::os::unix::fs::symlink(&s.target, &dst).map_err(|source| {
                        Error::Read {
                            path: dst.clone(),
                            source,
                        }
                    })?;
                }
            }
            files.push(fe.clone());
        }
    }
    Ok((merged, files))
}

fn strip_leading_slash(p: &str) -> String {
    p.strip_prefix('/').unwrap_or(p).to_string()
}

/// Walk the source tree for LICENSE-style files and produce a
/// `LicenseReport` (aggregate SPDX, per-file matches, conflicts,
/// low-confidence list). Mapped to `Error::LicenseDiscovery` on
/// failure; an empty source tree yields a `NOASSERTION` aggregate
/// without erroring.
fn discover_licenses(source_tree: &PathBuf) -> Result<LicenseReport, Error> {
    detect_license(source_tree).map_err(|e| Error::LicenseDiscovery {
        message: e.to_string(),
    })
}

/// Concatenate `FileEntry`s from every probe's `BuildOutput` and
/// route them through the path-glob classifier.
///
/// The classifier is built from `autobuilder_classify::default_classifier()`
/// layered with per-package `ClassifyOverrides` (from
/// `overrides.toml`). The result is keyed by subpackage name
/// (`"libs"`, `"devel"`, `"lang/de_DE"`, ...); the package name
/// is folded in at the manifest-emit stage, not here.
fn classify_outputs(
    outputs: &[(String, BuildOutput)],
    overrides: &autobuilder_classify::ClassifyOverrides,
) -> BTreeMap<String, Vec<FileEntry>> {
    let classifier = from_overrides(&default_classifier(), overrides);
    let mut files: Vec<FileEntry> = Vec::new();
    for (_probe, output) in outputs {
        files.extend(output.files.iter().cloned());
    }
    classifier.classify(&files)
}

/// Run each `ProbePlan` through `pkg_build::run` into its probe-
/// private staging dir, returning one `BuildOutput` per probe.
///
/// Staging directories live under `work_root/staging/<probe-name>`
/// (matching `collect_build_plans`). They are created here right
/// before `pkg_build::run` runs, because pkg-build expects the
/// directory to exist when it walks staging afterwards.
fn execute_build_plans(
    plans: Vec<ProbePlan>,
    work_root: &PathBuf,
) -> Result<Vec<(String, BuildOutput)>, Error> {
    let staging_root = work_root.join("staging");
    let mut outputs = Vec::with_capacity(plans.len());
    for ProbePlan { probe, plan } in plans {
        let staging = staging_root.join(&probe);
        std::fs::create_dir_all(&staging).map_err(|source| Error::Read {
            path: staging.clone(),
            source,
        })?;
        let output = pkg_build::run(plan, &staging).map_err(|e| Error::BuildFailed {
            probe: probe.clone(),
            message: e.to_string(),
        })?;
        outputs.push((probe, output));
    }
    Ok(outputs)
}

/// Fail if two applying probes claim ownership of the same
/// `PathPattern` (exact-string match).
///
/// Patterns are compared as strings, not interpreted as globs.
/// Glob intersection (`/usr/bin/*` vs `/usr/bin/foo`) is a future
/// refinement; the exact-match check catches the common case
/// where two probes naively declare ownership of `/usr/bin/*`.
/// Looking at the probe set ordering: the first probe that
/// declared a pattern is `probe_a`; the later one is `probe_b`.
fn check_owned_files_overlap(applying: &[&dyn Probe], source_tree: &PathBuf) -> Result<(), Error> {
    let mut owner: BTreeMap<String, String> = BTreeMap::new();
    for probe in applying {
        for pattern in probe.owned_files(source_tree) {
            let key = pattern.0;
            if let Some(prev) = owner.get(&key) {
                return Err(Error::ProbeOverlap {
                    probe_a: prev.clone(),
                    probe_b: probe.name().to_string(),
                    pattern: key,
                });
            }
            owner.insert(key, probe.name().to_string());
        }
    }
    Ok(())
}

/// Build a `ProbePlan` for each applying probe.
///
/// Each probe gets a fresh `BuildEnv` whose `staging` points at
/// `work_root/staging/<probe-name>` -- a probe-private directory
/// where its install phase will land files. Plans from different
/// probes therefore install into disjoint trees; the cross-probe
/// overlap check (next commit) compares those trees.
///
/// `extra_env` is taken verbatim from `tree.overrides.extra_env`.
/// `source_date_epoch` and `arch` use placeholder values
/// (`0` / `"x86_64"`) for the MVP: SOURCE_DATE_EPOCH derivation
/// (max source-tree mtime) and arch selection (RunConfig field or
/// host detection) are both deliberately punted until the build
/// execution stage forces the discussion.
fn collect_build_plans(
    applying: &[&dyn Probe],
    tree: &UpstreamTree,
    work_root: &PathBuf,
) -> Vec<ProbePlan> {
    let staging_root = work_root.join("staging");
    applying
        .iter()
        .map(|p| {
            let env = BuildEnv {
                extra_env: tree.overrides.extra_env.clone(),
                source_date_epoch: 0,
                arch: "x86_64".to_string(),
                staging: staging_root.join(p.name()),
            };
            ProbePlan {
                probe: p.name().to_string(),
                plan: p.build_plan(work_root, &env),
            }
        })
        .collect()
}
