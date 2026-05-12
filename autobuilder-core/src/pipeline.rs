use std::fs;
use std::path::PathBuf;

use autobuilder_patch::{PatchStage, apply_stage};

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
///      install into a probe-private tree (the cross-probe overlap
///      check then compares those trees). The plans are
///      discarded for now -- the build-execution commit will run
///      them through `pkg-build`.
///
/// Returns `Error::NotImplemented` after step 6 -- the build,
/// post-build patches, classify, license, emit, and sign stages
/// are pending.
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

    let _plans = collect_build_plans(&applying, tree, &config.work_root);

    Err(Error::NotImplemented)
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
